#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise IaC + Vulnerability + Secret audit (Trivy non-root read-only Docker).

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
  echo "ERROR: Unknown flag: $2" >&2
  exit 1
fi

OFFLINE=false
case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/auditar-infra.sh [--offline]"
    echo "Runs Trivy IaC misconfig, secret, and vulnerability scans in non-root read-only Docker."
    exit 0
    ;;
  --offline)
    OFFLINE=true
    ;;
  *)
    echo "ERROR: Unknown flag: $1" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_REPO_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
TRIVY_IMAGE="aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
TRIVY_CACHE="${HOME}/.cache/trivy"
mkdir -p "${TRIVY_CACHE}" 2>/dev/null || true
if [ ! -w "${TRIVY_CACHE}" ]; then
  TRIVY_CACHE="${HOME}/.cache/trivy-qa-${QA_UID}"
  mkdir -p "${TRIVY_CACHE}"
fi

SKIP_FILES=".env,.env.local,.env.deploy,accounts.yaml,accounts.yml,accounts.json,rbac.yaml,rbac.yml,rbac.json"
SKIP_DIRS="node_modules,dist,coverage,.stryker-tmp,.git,reports,.agents/.cache,.agents/artifacts"

declare -a SECRET_MASKS=()
for f in "${REPO_ROOT}"/.env* "${REPO_ROOT}"/accounts.yaml "${REPO_ROOT}"/accounts.yml "${REPO_ROOT}"/accounts.json "${REPO_ROOT}"/rbac.yaml "${REPO_ROOT}"/rbac.yml "${REPO_ROOT}"/rbac.json; do
  [ -e "${f}" ] || continue
  case "$(basename "${f}")" in
    *.example | *.sample | *.template) continue ;;
  esac
  SECRET_MASKS+=(-v "/dev/null:/app/$(basename "${f}"):ro")
done

echo "▶ [QA-11X] Auditing Compose & IaC misconfigurations + secrets (offline)..."
docker run --rm --restart=no --init --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
  --cpus="${QA_CPU_LIMIT:-2.0}" \
  --memory="${QA_MEM_LIMIT:-2g}" \
  --pids-limit="${QA_PIDS_LIMIT:-256}" \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" \
  ${SECRET_MASKS[@]+"${SECRET_MASKS[@]}"} \
  -w /app \
  "${TRIVY_IMAGE}" fs --scanners misconfig,secret --severity HIGH,CRITICAL --exit-code 1 \
  --cache-dir /tmp/trivy-cache \
  --skip-files "${SKIP_FILES}" \
  --skip-dirs "${SKIP_DIRS}" \
  /app

if [ "${OFFLINE}" = false ]; then
  echo "▶ [QA-11X] Auditing lockfile vulnerabilities with Trivy DB..."
  docker run --rm --restart=no --init \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e TRIVY_CACHE_DIR=/cache \
    -v "${TRIVY_CACHE}:/cache" \
    -v "${REPO_ROOT}:/app:ro" \
    ${SECRET_MASKS[@]+"${SECRET_MASKS[@]}"} \
    -w /app \
    "${TRIVY_IMAGE}" fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
    --skip-files "${SKIP_FILES}" \
    --skip-dirs "${SKIP_DIRS}" \
    /app
fi

echo "✅ [QA-11X] Trivy infrastructure & vulnerability audit PASSED (0 HIGH/CRITICAL)."
