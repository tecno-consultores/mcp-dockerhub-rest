#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Clean-room Rule Zero Docker smoke test for @sinfallas/mcp-dockerhub-rest.
# Verifies end-user npmjs install via real symlink bin (or offline tarball via SMOKE_LOCAL_TGZ=<path>),
# CLI flags (--version, --help, doctor --offline --json, mcp-config, install-skill --dry-run),
# zero leaked secrets, live MCP stdio handshake (sre-ro 19 & full 36 tools),
# and live Stateless Streamable HTTP (/healthz, POST /mcp, /metrics, SIGTERM).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"
if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
  echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1." >&2
  exit 2
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unexpected extra argument '$2'." >&2
  exit 2
fi

case "${1:-}" in
  -h | --help)
    cat <<'EOF'
Usage: ./scripts/smoke-npmjs-install.sh [VERSION_OR_TAG]

Runs a clean-room non-root ephemeral Docker smoke test against registry.npmjs.org
for @sinfallas/mcp-dockerhub-rest (zero local files mounted).
Set SMOKE_LOCAL_TGZ=/path/to/pkg.tgz to run offline against a packed tarball.
EOF
    exit 0
    ;;
  -*)
    echo "Unknown option: $1" >&2
    exit 1
    ;;
esac

PKG_TAG="${1:-latest}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

# shellcheck disable=SC2016
SMOKE_RUNNER_JS='
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const localTgz = process.env.SMOKE_LOCAL_TGZ || "";
const localNodeModules = process.env.SMOKE_LOCAL_NODE_MODULES || "";
const pkg = `@sinfallas/mcp-dockerhub-rest@${process.env.PKG_TAG || "latest"}`;
const dummySecret = "dckr_" + "pat_" + "SmokeDummySecret0123456789";

let cliBin = "";
let tempStageDir = "";

function verifyPackageContents(pkgDir) {
  for (const required of ["dist/cli.js", "dist/index.js", "assets/SKILL.md", "schemas/dockerhub-endpoints-v2.json", "README.md"]) {
    if (!fs.existsSync(path.join(pkgDir, required))) {
      throw new Error(`Package missing required file: ${required}`);
    }
  }
  for (const forbidden of ["specs", "tests", ".env"]) {
    if (fs.existsSync(path.join(pkgDir, forbidden))) {
      throw new Error(`Package contains forbidden path: ${forbidden}`);
    }
  }
}

if (localTgz) {
  tempStageDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-dh-smoke-tgz-"));
  execFileSync("tar", ["-xzf", localTgz, "-C", tempStageDir], { stdio: "ignore" });
  const extractedPkgDir = path.join(tempStageDir, "package");
  verifyPackageContents(extractedPkgDir);
  if (localNodeModules && !fs.existsSync(path.join(extractedPkgDir, "node_modules"))) {
    fs.symlinkSync(localNodeModules, path.join(extractedPkgDir, "node_modules"));
  }
  const binDir = path.join(tempStageDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });
  cliBin = path.join(binDir, "mcp-dockerhub-rest");
  fs.symlinkSync(path.join(extractedPkgDir, "dist", "cli.js"), cliBin);
} else {
  tempStageDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-dh-smoke-npm-"));
  fs.writeFileSync(path.join(tempStageDir, "package.json"), JSON.stringify({ name: "smoke-runner", private: true }));
  execFileSync("pnpm", ["add", "--ignore-scripts", pkg], {
    cwd: tempStageDir,
    stdio: "pipe",
    timeout: 120_000,
    env: {
      ...process.env,
      HOME: "/tmp",
      PNPM_HOME: "/tmp/.pnpm",
      pnpm_config_store_dir: "/tmp/.pnpm-store",
      pnpm_config_manage_package_manager_versions: "false",
    },
  });
  const installedPkgDir = path.join(tempStageDir, "node_modules", "@sinfallas", "mcp-dockerhub-rest");
  verifyPackageContents(installedPkgDir);
  cliBin = path.join(tempStageDir, "node_modules", ".bin", "mcp-dockerhub-rest");
}

function runCli(args, envExtra = {}) {
  return execFileSync(cliBin, args, {
    encoding: "utf8",
    timeout: 60_000,
    env: { ...process.env, ...envExtra },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function checkStdioMode(label, profile, expectedTools) {
  return new Promise((resolve, reject) => {
    const env = {
      ...process.env,
      DOCKERHUB_USERNAME: "smokeuser",
      DOCKERHUB_TOKEN: dummySecret,
      DOCKERHUB_PROFILE: profile,
      DOCKERHUB_OFFLINE: "true",
    };
    const child = spawn(cliBin, ["serve", "--stdio"], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdoutBuf = "";
    let stderrBuf = "";
    const responses = new Map();
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${label}: timed out waiting for JSON-RPC responses`));
    }, 60_000);

    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
      const lines = stdoutBuf.split("\n");
      stdoutBuf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const msg = JSON.parse(line);
        if (msg.id !== undefined) responses.set(msg.id, msg);
        if (msg.id === 1) {
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "prompts/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 4, method: "resources/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({
            jsonrpc: "2.0",
            id: 5,
            method: "tools/call",
            params: { name: "hub_whoami", arguments: {} },
          }) + "\n");
        }
        if (responses.has(2) && responses.has(3) && responses.has(4) && responses.has(5)) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill("SIGTERM");
          const tools = responses.get(2)?.result?.tools ?? [];
          const prompts = responses.get(3)?.result?.prompts ?? [];
          const resources = responses.get(4)?.result?.resources ?? [];
          const whoami = responses.get(5)?.result;
          const allText = JSON.stringify([...responses.values()]) + stderrBuf;
          if (allText.includes(dummySecret)) {
            reject(new Error(`${label}: secret leaked in stdout/stderr`));
            return;
          }
          if (tools.length !== expectedTools || prompts.length !== 4 || resources.length !== 4) {
            reject(new Error(`${label}: expected ${expectedTools}/4/4, got ${tools.length}/${prompts.length}/${resources.length}`));
            return;
          }
          if (!whoami || whoami.isError) {
            reject(new Error(`${label}: hub_whoami failed`));
            return;
          }
          resolve({ tools: tools.length, prompts: prompts.length, resources: resources.length });
        }
      }
    });
    child.stderr.on("data", (c) => { stderrBuf += c.toString("utf8"); });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.stdin.write(JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "npmjs-smoke", version: "1.0.0" } },
    }) + "\n");
  });
}

async function checkHttpMode() {
  const token = "smoke-http-bearer-token-0123456789abcdef";
  const child = spawn(cliBin, ["serve", "--transport=http", "--host", "127.0.0.1", "--port", "0"], {
    env: { ...process.env, DOCKERHUB_OFFLINE: "true", MCP_HTTP_TOKEN: token },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    const baseUrl = await new Promise((resolve, reject) => {
      let stderrBuf = "";
      const timer = setTimeout(() => reject(new Error(`HTTP startup timeout: ${stderrBuf}`)), 15_000);
      child.stderr.on("data", (c) => {
        stderrBuf += c.toString("utf8");
        const m = /http:\/\/127\.0\.0\.1:(\d+)\/mcp/.exec(stderrBuf);
        if (m && m[1]) {
          clearTimeout(timer);
          resolve(`http://127.0.0.1:${m[1]}`);
        }
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`HTTP exited early (${code}): ${stderrBuf}`));
      });
    });
    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "tools/list", params: {} }),
    });
    if (unauth.status !== 401) throw new Error(`HTTP unauth /mcp returned ${unauth.status}, expected 401`);
    const health = await fetch(`${baseUrl}/healthz`, { headers: { authorization: `Bearer ${token}` } });
    if (health.status !== 200) throw new Error(`HTTP /healthz returned ${health.status}`);
    const mcp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "hub_whoami", arguments: {} } }),
    });
    if (mcp.status !== 200) throw new Error(`HTTP /mcp returned ${mcp.status}`);
    const mcpJson = await mcp.json();
    if (!mcpJson?.result || mcpJson.result.isError) {
      throw new Error(`HTTP /mcp hub_whoami returned invalid/error payload: ${JSON.stringify(mcpJson)}`);
    }
    const metrics = await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${token}` } });
    if (metrics.status !== 200) throw new Error(`HTTP /metrics returned ${metrics.status}`);
    const metricsText = await metrics.text();
    if (!metricsText.includes("mcp_dockerhub_http_requests_total")) {
      throw new Error("HTTP /metrics missing mcp_dockerhub_http_requests_total counter");
    }
    const exitCode = await new Promise((resolve) => {
      child.once("exit", (code) => resolve(code));
      child.kill("SIGTERM");
    });
    if (exitCode !== 0) throw new Error(`HTTP server did not exit cleanly on SIGTERM (code=${exitCode})`);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
}

(async () => {
  try {
    const version = runCli(["--version"]).trim();
    if (!/^\d+\.\d+\.\d+/.test(version)) throw new Error(`Unexpected --version: ${version}`);
    console.log("PASS --version (via symlink):", version);

    const help = runCli(["--help"]);
    for (const cmd of ["serve", "doctor", "init-inventory", "install-skill", "mcp-config", "export-compliance", "repo", "tag", "prune", "plan", "audit", "upgrade", "completion"]) {
      if (!help.includes(cmd)) throw new Error(`--help missing subcommand: ${cmd}`);
    }
    console.log("PASS --help all subcommands present");

    const doc = JSON.parse(runCli(["doctor", "--offline", "--json"]));
    if (!doc.ok || doc.offline !== true) throw new Error(`doctor failed: ${JSON.stringify(doc)}`);
    console.log("PASS doctor --offline --json");

    const cfg = JSON.parse(runCli(["mcp-config", "--client", "antigravity"]));
    if (!cfg?.mcpServers?.["dockerhub-rest"]) throw new Error("mcp-config invalid");
    console.log("PASS mcp-config");

    const skillDry = runCli(["install-skill", "--target", "antigravity", "--dry-run", "--json"]);
    if (!skillDry.includes("dockerhub-operator")) throw new Error("install-skill --dry-run invalid");
    console.log("PASS install-skill --dry-run");

    const ro = await checkStdioMode("stdio-sre-ro", "sre-ro", 19);
    console.log("PASS stdio sre-ro:", JSON.stringify(ro));

    const full = await checkStdioMode("stdio-full", "full", 36);
    console.log("PASS stdio full:", JSON.stringify(full));

    await checkHttpMode();
    console.log("PASS streamable http (/healthz, /mcp, /metrics, SIGTERM)");

    console.log("✅ CLEAN-ROOM NPMJS SMOKE TEST PASSED");
  } finally {
    if (tempStageDir) fs.rmSync(tempStageDir, { recursive: true, force: true });
  }
})().catch((err) => {
  console.error("FAIL [smoke]:", err.message);
  process.exit(1);
});
'

DOCKER_EXTRA_ARGS=()
if [ -n "${SMOKE_LOCAL_TGZ:-}" ]; then
  if [ ! -f "${SMOKE_LOCAL_TGZ}" ] || [ -L "${SMOKE_LOCAL_TGZ}" ]; then
    echo "ERROR: SMOKE_LOCAL_TGZ must be an existing non-symlink tarball file: '${SMOKE_LOCAL_TGZ}'" >&2
    exit 2
  fi
  RESOLVED_TGZ="$(cd -P "$(dirname "${SMOKE_LOCAL_TGZ}")" && pwd)/$(basename "${SMOKE_LOCAL_TGZ}")"
  echo "▶ Running offline Docker smoke test against local tarball ${RESOLVED_TGZ}..."
  DOCKER_EXTRA_ARGS+=(
    --network none
    -v "${RESOLVED_TGZ}:/tmp/local-pkg.tgz:ro"
    -e "SMOKE_LOCAL_TGZ=/tmp/local-pkg.tgz"
  )
  if [ -n "${SMOKE_LOCAL_NODE_MODULES:-}" ]; then
    if [ ! -d "${SMOKE_LOCAL_NODE_MODULES}" ]; then
      echo "ERROR: SMOKE_LOCAL_NODE_MODULES must be an existing directory: '${SMOKE_LOCAL_NODE_MODULES}'" >&2
      exit 2
    fi
    RESOLVED_NM="$(cd -P "${SMOKE_LOCAL_NODE_MODULES}" && pwd)"
    DOCKER_EXTRA_ARGS+=(
      -v "${RESOLVED_NM}:/tmp/local-nm:ro"
      -e "SMOKE_LOCAL_NODE_MODULES=/tmp/local-nm"
    )
  fi
else
  echo "▶ Running clean-room npmjs install smoke test for @sinfallas/mcp-dockerhub-rest@${PKG_TAG}..."
fi

docker run --rm --restart=no --init \
  --read-only \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m \
  --memory=2g --cpus=2.0 --pids-limit=256 \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e NPM_CONFIG_CACHE=/tmp/.npm \
  -e PKG_TAG="${PKG_TAG}" \
  ${DOCKER_EXTRA_ARGS[@]+"${DOCKER_EXTRA_ARGS[@]}"} \
  -w /tmp \
  "${NODE_IMAGE}" \
  node -e "${SMOKE_RUNNER_JS}"
