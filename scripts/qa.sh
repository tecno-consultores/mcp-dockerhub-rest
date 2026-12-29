#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root ephemeral Docker QA runner (single source of truth for Makefile & CI).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"
if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
  echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
  exit 2
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unknown extra argument '$2'." >&2
  exit 2
fi

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_REPO_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
QA_LOCK_FILE="${MCP_DOCKERHUB_QA_LOCK_FILE:-/tmp/mcp-dockerhub-rest-qa.lock}"

validate_lock_file() {
  local raw="$1"
  local canon_tmp
  canon_tmp="$(cd -P /tmp && pwd)"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" != /tmp/* && "${raw}" != "${canon_tmp}/"* ]]; then
    echo "ERROR: Refusing unsafe QA lock file path: '${raw}'" >&2
    exit 2
  fi
  local probe="${raw}"
  while [ "${probe}" != "/" ]; do
    if [ -L "${probe}" ]; then
      echo "ERROR: Refusing symlink in QA lock file path: '${probe}'" >&2
      exit 2
    fi
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -d "${raw}" ]; then
    echo "ERROR: QA lock file path cannot be a directory: '${raw}'" >&2
    exit 2
  fi
}

with_qa_lock() {
  validate_lock_file "${QA_LOCK_FILE}"
  if ! command -v flock >/dev/null 2>&1; then
    echo "ERROR: Rule Zero requires 'flock' for serialized container execution." >&2
    exit 2
  fi
  (
    umask 077
    exec 9>"${QA_LOCK_FILE}"
    chmod 0600 "${QA_LOCK_FILE}" 2>/dev/null || true
    if ! flock -n 9; then
      echo "ERROR: Concurrent QA Docker run blocked (QA_MAX_CONCURRENT_CONTAINERS=1; lock held: ${QA_LOCK_FILE})." >&2
      exit 2
    fi
    "$@"
  )
}

collect_secret_masks() {
  local -n _out_masks="$1"
  local f
  for f in "${REPO_ROOT}"/.env* "${REPO_ROOT}"/accounts.yaml "${REPO_ROOT}"/accounts.yml "${REPO_ROOT}"/accounts.json "${REPO_ROOT}"/rbac.yaml "${REPO_ROOT}"/rbac.yml "${REPO_ROOT}"/rbac.json; do
    [ -e "${f}" ] || continue
    case "$(basename "${f}")" in
      *.example | *.sample | *.template) continue ;;
    esac
    _out_masks+=(-v "/dev/null:/app/$(basename "${f}"):ro")
  done
}

run_qa_offline() {
  QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f "${REPO_ROOT}/docker-compose.qa.yml" \
    run --rm -T qa-runner "$@"
}

run_qa_net() {
  local -a masks=()
  collect_secret_masks masks
  docker run --rm --restart=no --init \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m \
    --memory=4g --cpus=2.0 --pids-limit=512 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_OPTIONS="--max-old-space-size=3072" \
    -v "${REPO_ROOT}:/app" \
    ${masks[@]+"${masks[@]}"} \
    -w /app \
    "${NODE_IMAGE}" "$@"
}

run_qa_net_ro() {
  local -a masks=()
  collect_secret_masks masks
  docker run --rm --restart=no --init \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
    --memory=2g --cpus=2.0 --pids-limit=256 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -v "${REPO_ROOT}:/app:ro" \
    ${masks[@]+"${masks[@]}"} \
    -w /app \
    "${NODE_IMAGE}" "$@"
}

run_pack() {
  local skip_build="${1:-false}"
  local build_prefix=""
  if [ "${skip_build}" != "true" ]; then
    build_prefix="pnpm run build && "
  fi
  run_qa_offline sh -c "${build_prefix}"'
    pnpm pack --dry-run &&
    TMP_DIR=$(mktemp -d /tmp/mcp-dockerhub-smoke.XXXXXX) &&
    trap "rm -rf $TMP_DIR" EXIT &&
    TGZ=$(pnpm pack --pack-destination "$TMP_DIR" | tail -n 1) &&
    mkdir -p "$TMP_DIR/extract" "$TMP_DIR/bin" &&
    tar -xzf "$TGZ" -C "$TMP_DIR/extract" &&
    test -f "$TMP_DIR/extract/package/dist/cli.js" &&
    test -f "$TMP_DIR/extract/package/dist/index.js" &&
    test -f "$TMP_DIR/extract/package/assets/SKILL.md" &&
    test -f "$TMP_DIR/extract/package/schemas/dockerhub-endpoints-v2.json" &&
    test -f "$TMP_DIR/extract/package/README.md" &&
    test ! -d "$TMP_DIR/extract/package/specs" &&
    test ! -d "$TMP_DIR/extract/package/tests" &&
    test ! -f "$TMP_DIR/extract/package/.env" &&
    node -e "const fs=require(\"node:fs\"),path=require(\"node:path\"),pkg=JSON.parse(fs.readFileSync(\"/app/package.json\",\"utf8\")),out=\"$TMP_DIR/extract/package/node_modules\";fs.mkdirSync(out,{recursive:true});for(const dep of Object.keys(pkg.dependencies||{})){const src=fs.realpathSync(path.join(\"/app/node_modules\",dep)),dst=path.join(out,dep);fs.mkdirSync(path.dirname(dst),{recursive:true});fs.symlinkSync(src,dst);}if(fs.existsSync(path.join(out,\"vitest\"))||fs.existsSync(path.join(out,\"typescript\")))process.exit(1);" &&
    ln -s "$TMP_DIR/extract/package/dist/cli.js" "$TMP_DIR/bin/mcp-dockerhub-rest" &&
    "$TMP_DIR/bin/mcp-dockerhub-rest" --version &&
    "$TMP_DIR/bin/mcp-dockerhub-rest" --help >/dev/null &&
    "$TMP_DIR/bin/mcp-dockerhub-rest" doctor --offline --json >/dev/null
  '
}

run_cmd() {
  case "$1" in
    lock) run_qa_net pnpm install --ignore-scripts ;;
    install) run_qa_net pnpm install --frozen-lockfile --ignore-scripts ;;
    build) run_qa_offline pnpm run build ;;
    typecheck) run_qa_offline pnpm run typecheck ;;
    lint)
      run_qa_offline sh -c "pnpm run typecheck && pnpm run lint"
      bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
      ;;
    format) run_qa_offline pnpm run format:check ;;
    format:write) run_qa_offline pnpm run format ;;
    unit) run_qa_offline pnpm run test:unit ;;
    mutation)
      run_qa_offline sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$PATH"; fi && pnpm run test:mutation'
      ;;
    security)
      run_qa_net_ro pnpm audit --prod --audit-level=high
      bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
      bash "${REPO_ROOT}/scripts/auditar-infra.sh"
      ;;
    pack) run_pack false ;;
    all)
      run_qa_offline sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit"
      bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
      run_pack true
      ;;
  esac
}

CMD="${1:-all}"
case "${CMD}" in
  -h | --help)
    echo "Usage: ./scripts/qa.sh [lock|install|build|typecheck|lint|format|format:write|unit|mutation|security|pack|all]"
    exit 0
    ;;
  lock | install | build | typecheck | lint | format | format:write | unit | mutation | security | pack | all)
    with_qa_lock run_cmd "${CMD}"
    ;;
  *)
    echo "ERROR: Unknown target '${CMD}'" >&2
    exit 2
    ;;
esac
