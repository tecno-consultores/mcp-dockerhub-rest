#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise secret hygiene gate (Rule Zero offline non-root read-only scanner).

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

case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/verificar-secretos.sh [--help]"
    echo "Scans tracked repository files for accidental plaintext credentials, secret symlinks, or private keys."
    exit 0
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

if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r secret_candidate; do
    [ -z "${secret_candidate}" ] && continue
    case "${secret_candidate}" in
      .env.example | */.env.example | *.example | *.sample | *.template | tests/*) continue ;;
      *)
        echo "ERROR: Local secret/inventory file '${secret_candidate}' is tracked in git!" >&2
        exit 1
        ;;
    esac
  done < <(git -C "${REPO_ROOT}" ls-files \
    '.env*' '**/.env*' \
    'accounts.yaml' '**/accounts.yaml' 'accounts.yml' '**/accounts.yml' 'accounts.json' '**/accounts.json' \
    'rbac.yaml' '**/rbac.yaml' 'rbac.yml' '**/rbac.yml' 'rbac.json' '**/rbac.json' \
    '*.pem' '**/*.pem' '*.key' '**/*.key')
fi

while IFS= read -r -d '' local_secret; do
  base_name="$(basename "${local_secret}")"
  case "${base_name}" in
    *.example | *.template | *.sample) continue ;;
  esac
  if [ -L "${local_secret}" ]; then
    echo "ERROR: Local secret symlink '${local_secret}' is forbidden (SEG-01)." >&2
    exit 1
  fi
  mode_oct="$(stat -c '%a' "${local_secret}" 2>/dev/null || stat -f '%Lp' "${local_secret}" 2>/dev/null || echo '777')"
  if ! [[ "${mode_oct}" =~ ^[0-7]{3,4}$ ]] || [ $((8#${mode_oct} & 8#077)) -ne 0 ]; then
    echo "ERROR: Local secret file '${local_secret}' has unsafe permissions ${mode_oct}; chmod 0600 required (SEG-01)." >&2
    exit 1
  fi
done < <(find "${REPO_ROOT}" -maxdepth 4 \
  \( -name '.env' -o -name '.env.*' -o -name 'accounts.yaml' -o -name 'accounts.yml' -o -name 'accounts.json' -o -name 'rbac.yaml' -o -name 'rbac.yml' -o -name 'rbac.json' -o -name '*.pem' -o -name '*.key' \) \
  \( -type f -o -type l \) -not -path '*/.git/*' -not -path '*/node_modules/*' -not -path '*/.agents/*' -not -path '*/tests/*' -print0 2>/dev/null)

echo "▶ [QA-11X] Running offline Trivy secret scan..."
docker run --rm --restart=no --init --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
  --cpus="${QA_CPU_LIMIT:-2.0}" \
  --memory="${QA_MEM_LIMIT:-2g}" \
  --pids-limit="${QA_PIDS_LIMIT:-256}" \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${TRIVY_IMAGE}" fs --scanners secret --severity HIGH,CRITICAL --exit-code 1 \
  --cache-dir /tmp/trivy-cache \
  --skip-files .env,.env.local,.env.deploy,accounts.yaml,accounts.yml,accounts.json,rbac.yaml,rbac.yml,rbac.json \
  --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,reports,.agents/.cache,.agents/artifacts \
  /app

echo "✅ [QA-11X] Secret scan clean (0 HIGH/CRITICAL findings)."
