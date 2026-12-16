#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.discord_webhook.env"

LEVEL="${1:-INFO}"
MESSAGE="${2:-No message provided}"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[notify.sh] Warning: ${ENV_FILE} not found; skipping Discord notification." >&2
  exit 0
fi

# shellcheck disable=SC1090
source "${ENV_FILE}"
WEBHOOK_URL="${DISCORD_WEBHOOK_URL:-${WEBHOOK_URL:-}}"

if [[ -z "${WEBHOOK_URL}" ]]; then
  echo "[notify.sh] Warning: DISCORD_WEBHOOK_URL not set in ${ENV_FILE}; skipping." >&2
  exit 0
fi

PAYLOAD=$(python3 -c 'import json, sys; print(json.dumps({"content": f"**[MCSA-Lite v2.0 | {sys.argv[1]}]** {sys.argv[2]}"}))' "${LEVEL}" "${MESSAGE}")

HTTP_CODE=$(curl -sS -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -X POST \
  -d "${PAYLOAD}" \
  "${WEBHOOK_URL}")

echo "[notify.sh] Discord webhook HTTP ${HTTP_CODE}"
if [[ "${HTTP_CODE}" != "200" && "${HTTP_CODE}" != "204" ]]; then
  echo "[notify.sh] Error: Unexpected HTTP status ${HTTP_CODE}" >&2
  exit 1
fi
