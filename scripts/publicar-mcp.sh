#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root Docker sovereign publisher for @sinfallas/mcp-dockerhub-rest.
# Enforces Guards G1 (CHANGELOG Unreleased), G2 (pnpm pack + symlink smoke), G4 (secret scan),
# clean main-branch check, SemVer manifest parity, npmjs.org publishing, and Official MCP Registry publishing.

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

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_REPO_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
MCP_PUBLISHER_VERSION="v1.8.16"
MCP_PUBLISHER_SHA256_AMD64="6e2f799550cf843c6fd3350498d56cc49be3dc0af1e6237eb0e6435c7a9d5c05"
MCP_PUBLISHER_SHA256_ARM64="5a967e51a24389b496f65e02fc9ce6bb187763c1de59e37a8f3018323e295a6a"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

# Allowlist strictly publish credential keys from .env (prevents ambient env hijack via .env)
load_env_file_safe() {
  local env_file="$1"
  [ -e "${env_file}" ] || [ -L "${env_file}" ] || return 0
  if [ -L "${env_file}" ]; then
    echo "ERROR: Refusing to read symlinked .env file '${env_file}'." >&2
    exit 6
  fi
  local mode_oct
  mode_oct="$(stat -c '%a' "${env_file}" 2>/dev/null || stat -f '%Lp' "${env_file}" 2>/dev/null || echo '777')"
  if ! [[ "${mode_oct}" =~ ^[0-7]{3,4}$ ]] || [ $((8#${mode_oct} & 8#077)) -ne 0 ]; then
    echo "ERROR: .env file '${env_file}' has unsafe permissions ${mode_oct}; chmod 0600 required." >&2
    exit 6
  fi
  local line key val
  while IFS= read -r line || [ -n "${line}" ]; do
    line="${line%$'\r'}"
    case "${line}" in
      "" | \#*) continue ;;
    esac
    if [[ "${line}" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"
      case "${key}" in
        NPM_TOKEN | MCP_GITHUB_TOKEN) ;;
        *) continue ;;
      esac
      val="${val%\"}"
      val="${val#\"}"
      val="${val%\'}"
      val="${val#\'}"
      if [ -z "${!key:-}" ]; then
        export "${key}=${val}"
      fi
    fi
  done < "${env_file}"
}

DRY_RUN=false
PUBLISH_REGISTRY=false
REGISTRY_ONLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --registry) PUBLISH_REGISTRY=true; shift ;;
    --registry-only) PUBLISH_REGISTRY=true; REGISTRY_ONLY=true; shift ;;
    -h | --help)
      echo "Usage: ./scripts/publicar-mcp.sh [--dry-run] [--registry] [--registry-only]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      exit 2
      ;;
  esac
done

load_env_file_safe "${REPO_ROOT}/.env"

verify_clean_main_for_publish() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    return 0
  fi
  local branch dirty
  branch="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD)"
  if [[ "${branch}" != "main" ]]; then
    echo "ERROR: Live publishing requires branch 'main' (current: '${branch}')." >&2
    exit 6
  fi
  dirty="$(git -C "${REPO_ROOT}" status --porcelain)"
  if [[ -n "${dirty}" ]]; then
    echo "ERROR: Working tree is dirty. Commit certified changes before live publish." >&2
    exit 6
  fi
}

verify_guard_g1_changelog() {
  for chlog in "${REPO_ROOT}/CHANGELOG.md" "${REPO_ROOT}/CHANGELOG.es.md"; do
    if ! grep -q '^## \[Unreleased\]' "${chlog}"; then
      echo "ERROR [Guard G1]: Missing '## [Unreleased]' heading in ${chlog}" >&2
      exit 1
    fi
  done
  echo "✅ [Guard G1] CHANGELOG.md & CHANGELOG.es.md preserve '## [Unreleased]'."
}

verify_manifest_parity() {
  docker run --rm --restart=no --init --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --memory=2g --cpus=2.0 --pids-limit=256 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    node -e '
      const fs = require("node:fs");
      const { execFileSync } = require("node:child_process");
      const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
      const srv = JSON.parse(fs.readFileSync("server.json", "utf8"));
      const calm = JSON.parse(fs.readFileSync("architecture/mcp-dockerhub-rest.calm.json", "utf8"));
      const catalog = JSON.parse(fs.readFileSync("schemas/dockerhub-endpoints-v2.json", "utf8"));
      const cliVer = execFileSync(process.execPath, ["dist/cli.js", "--version"], { encoding: "utf8" }).trim();
      if (typeof srv.description !== "string" || srv.description.length > 100) {
        console.error(`server.json description exceeds 100 chars (${String(srv.description).length})`);
        process.exit(1);
      }
      const checks = [
        ["server.json name vs mcpName", srv.name, pkg.mcpName],
        ["server.json version", srv.version, pkg.version],
        ["server.json packages[0].identifier", srv.packages?.[0]?.identifier, pkg.name],
        ["server.json packages[0].version", srv.packages?.[0]?.version, pkg.version],
        ["calm version", calm.metadata?.[0]?.["qa-11x"]?.version, pkg.version],
        ["endpoints catalog version", catalog.version, pkg.version],
        ["dist/cli.js --version", cliVer, pkg.version],
      ];
      for (const [label, actual, expected] of checks) {
        if (actual !== expected) {
          console.error(`Parity mismatch in ${label}: expected ${expected}, got ${actual}`);
          process.exit(1);
        }
      }
      console.log(`✅ Manifest parity OK for ${pkg.name}@${pkg.version}`);
    '
}

publish_npm() {
  # Guard G2: always run tarball allowlist & symlink CLI smoke before BOTH dry-run and live publish
  "${REPO_ROOT}/scripts/qa.sh" pack
  if [[ "${DRY_RUN}" == "true" ]]; then
    return 0
  fi
  if [[ -z "${NPM_TOKEN:-}" ]]; then
    echo "ERROR: NPM_TOKEN is required in .env (0600) or environment for local Docker npm publish." >&2
    exit 4
  fi
  local -a masks=()
  local f
  for f in "${REPO_ROOT}"/.env* "${REPO_ROOT}"/accounts.yaml "${REPO_ROOT}"/accounts.yml "${REPO_ROOT}"/accounts.json "${REPO_ROOT}"/rbac.yaml "${REPO_ROOT}"/rbac.yml "${REPO_ROOT}"/rbac.json; do
    [ -e "${f}" ] || continue
    case "$(basename "${f}")" in
      *.example | *.sample | *.template) continue ;;
    esac
    masks+=(-v "/dev/null:/app/$(basename "${f}"):ro")
  done
  docker run --rm --restart=no --init \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
    --memory=4g --cpus=2.0 --pids-limit=512 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_AUTH_TOKEN="${NPM_TOKEN}" \
    -v "${REPO_ROOT}:/app:ro" \
    ${masks[@]+"${masks[@]}"} \
    -w /app "${NODE_IMAGE}" \
    bash -euo pipefail -c '
      umask 077
      trap "rm -f /tmp/.npmrc" EXIT
      printf "//registry.npmjs.org/:_authToken=%s\nregistry=https://registry.npmjs.org/\n" "${NODE_AUTH_TOKEN}" > /tmp/.npmrc
      chmod 600 /tmp/.npmrc
      export NPM_CONFIG_USERCONFIG=/tmp/.npmrc
      export npm_config_userconfig=/tmp/.npmrc
      pnpm publish --access public --ignore-scripts
    '
}

publish_mcp_registry() {
  local arch url sha mode
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64)
      url="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_amd64.tar.gz"
      sha="${MCP_PUBLISHER_SHA256_AMD64}"
      ;;
    aarch64 | arm64)
      url="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_arm64.tar.gz"
      sha="${MCP_PUBLISHER_SHA256_ARM64}"
      ;;
    *)
      echo "ERROR: Unsupported architecture '${arch}'." >&2
      exit 1
      ;;
  esac
  mode="publish"
  if [[ "${DRY_RUN}" == "true" ]]; then
    mode="validate"
  fi
  if [[ "${mode}" == "publish" && -z "${MCP_GITHUB_TOKEN:-}" ]]; then
    echo "ERROR: MCP_GITHUB_TOKEN (GitHub Classic PAT with read:org) is required for MCP Registry publish." >&2
    exit 4
  fi
  local -a reg_masks=()
  local rf
  for rf in "${REPO_ROOT}"/.env* "${REPO_ROOT}"/accounts.yaml "${REPO_ROOT}"/accounts.yml "${REPO_ROOT}"/accounts.json "${REPO_ROOT}"/rbac.yaml "${REPO_ROOT}"/rbac.yml "${REPO_ROOT}"/rbac.json; do
    [ -e "${rf}" ] || continue
    case "$(basename "${rf}")" in
      *.example | *.sample | *.template) continue ;;
    esac
    reg_masks+=(-v "/dev/null:/app/$(basename "${rf}"):ro")
  done
  docker run --rm --restart=no --init \
    --read-only \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m \
    --memory=2g --cpus=2.0 --pids-limit=256 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e MCP_PUB_URL="${url}" -e MCP_PUB_SHA="${sha}" \
    -e MCP_MODE="${mode}" -e MCP_GITHUB_TOKEN="${MCP_GITHUB_TOKEN:-}" \
    -v "${REPO_ROOT}:/app:ro" \
    ${reg_masks[@]+"${reg_masks[@]}"} \
    -w /app "${NODE_IMAGE}" \
    sh -c 'set -eu; set +x; umask 077; curl -fsSL "$MCP_PUB_URL" -o /tmp/m.tgz; printf "%s  /tmp/m.tgz\n" "$MCP_PUB_SHA" | sha256sum -c - >/dev/null; tar -xzf /tmp/m.tgz -C /tmp mcp-publisher; /tmp/mcp-publisher validate /app/server.json; if [ "$MCP_MODE" = publish ]; then /tmp/mcp-publisher login github --token "$MCP_GITHUB_TOKEN" && /tmp/mcp-publisher publish /app/server.json; fi'
}

verify_clean_main_for_publish
verify_guard_g1_changelog
bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
"${REPO_ROOT}/scripts/qa.sh" build
verify_manifest_parity

if [[ "${REGISTRY_ONLY}" != "true" ]]; then
  publish_npm
fi
if [[ "${PUBLISH_REGISTRY}" == "true" ]]; then
  publish_mcp_registry
fi
