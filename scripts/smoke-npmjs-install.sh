#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Clean-room Rule Zero Docker smoke test for @sinfallas/mcp-dockerhub-rest.
# Verifies end-user npmjs install (or offline tarball via SMOKE_LOCAL_TGZ=<path>),
# CLI flags (--version, --help, doctor --offline --json, mcp-config, install-skill --dry-run),
# zero leaked secrets, and live MCP stdio handshake across sre-ro (19 tools) and full (36 tools).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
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
let cliPrefixArgs = [];
let tempStageDir = "";

if (localTgz) {
  tempStageDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-dh-smoke-tgz-"));
  execFileSync("tar", ["-xzf", localTgz, "-C", tempStageDir], { stdio: "ignore" });
  const extractedPkgDir = path.join(tempStageDir, "package");
  for (const forbidden of ["specs", "tests", ".env"]) {
    if (fs.existsSync(path.join(extractedPkgDir, forbidden))) {
      throw new Error(`Tarball contains forbidden path: ${forbidden}`);
    }
  }
  if (localNodeModules && !fs.existsSync(path.join(extractedPkgDir, "node_modules"))) {
    fs.symlinkSync(localNodeModules, path.join(extractedPkgDir, "node_modules"));
  }
  cliBin = process.execPath;
  cliPrefixArgs = [path.join(extractedPkgDir, "dist", "cli.js")];
} else {
  tempStageDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-dh-smoke-npm-"));
  fs.writeFileSync(path.join(tempStageDir, "package.json"), JSON.stringify({ name: "smoke-runner", private: true }));
  execFileSync("pnpm", ["add", "--ignore-scripts", pkg], {
    cwd: tempStageDir,
    stdio: "pipe",
    timeout: 120_000,
    env: {
      ...process.env,
      pnpm_config_store_dir: "/tmp/.pnpm-store",
      pnpm_config_manage_package_manager_versions: "false",
    },
  });
  const installedPkgDir = path.join(tempStageDir, "node_modules", "@sinfallas", "mcp-dockerhub-rest");
  for (const forbidden of ["specs", "tests", ".env"]) {
    if (fs.existsSync(path.join(installedPkgDir, forbidden))) {
      throw new Error(`Published npm package contains forbidden path: ${forbidden}`);
    }
  }
  cliBin = path.join(tempStageDir, "node_modules", ".bin", "mcp-dockerhub-rest");
  cliPrefixArgs = [];
}

function runCli(args, envExtra = {}) {
  return execFileSync(cliBin, [...cliPrefixArgs, ...args], {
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
    const child = spawn(cliBin, [...cliPrefixArgs, "serve", "--stdio"], {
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

(async () => {
  try {
    const version = runCli(["--version"]).trim();
    if (!/^\d+\.\d+\.\d+/.test(version)) throw new Error(`Unexpected --version: ${version}`);
    console.log("PASS --version:", version);

    const help = runCli(["--help"]);
    for (const cmd of ["serve", "doctor", "init-inventory", "install-skill", "mcp-config", "export-compliance", "repo", "tag", "prune", "audit", "upgrade", "completion"]) {
      if (!help.includes(cmd)) throw new Error(`--help missing subcommand: ${cmd}`);
    }
    console.log("PASS --help all 12 subcommands present");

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
  echo "▶ Running offline Docker smoke test against local tarball ${SMOKE_LOCAL_TGZ}..."
  DOCKER_EXTRA_ARGS+=(
    --network none
    -v "${SMOKE_LOCAL_TGZ}:/tmp/local-pkg.tgz:ro"
    -e "SMOKE_LOCAL_TGZ=/tmp/local-pkg.tgz"
  )
  if [ -n "${SMOKE_LOCAL_NODE_MODULES:-}" ]; then
    DOCKER_EXTRA_ARGS+=(
      -v "${SMOKE_LOCAL_NODE_MODULES}:/tmp/local-nm:ro"
      -e "SMOKE_LOCAL_NODE_MODULES=/tmp/local-nm"
    )
  fi
else
  echo "▶ Running clean-room npmjs install smoke test for @sinfallas/mcp-dockerhub-rest@${PKG_TAG}..."
fi

docker run --rm --restart=no \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e NPM_CONFIG_CACHE=/tmp/.npm \
  -e PKG_TAG="${PKG_TAG}" \
  ${DOCKER_EXTRA_ARGS[@]+"${DOCKER_EXTRA_ARGS[@]}"} \
  -w /tmp \
  "${NODE_IMAGE}" \
  node -e "${SMOKE_RUNNER_JS}"
