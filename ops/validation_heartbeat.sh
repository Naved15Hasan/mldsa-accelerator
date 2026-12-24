#!/usr/bin/env bash
# Posts a Discord heartbeat every 3h during the validation campaign.
# Each workstream writes one line to docs/validation/status/<ws>.txt ("<STATE> <detail>").
# The loop exits once docs/validation/status/CAMPAIGN_DONE exists.
REPO="$(cd "$(dirname "$0")/.." && pwd)"
while [ ! -f "$REPO/docs/validation/status/CAMPAIGN_DONE" ]; do
  msg="Validation campaign (Phase A / P0) heartbeat $(date -u +%H:%MZ)"
  for f in "$REPO"/docs/validation/status/*.txt; do
    [ -f "$f" ] && msg+=$'\n'"• $(basename "$f" .txt): $(head -c 220 "$f")"
  done
  bash "$REPO/ops/notify.sh" HEARTBEAT "$msg" || true
  sleep 10800
done
