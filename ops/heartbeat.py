#!/usr/bin/env python3
"""Periodic Discord heartbeat for the MCSA-Lite v2.0 orchestrator (run from cron every N hours).

Independent of the orchestrator process so it also reports when the orchestrator is dead.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

REPO = Path("/mnt/FPGA_DISK/naved/mcsa-lite-v2")
sys.path.insert(0, str(REPO / "ops"))
from orchestrator import extract_gate_metrics  # noqa: E402

import yaml  # noqa: E402


def sh(cmd: list[str]) -> str:
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, check=False).stdout.strip()


def main() -> int:
    state = json.loads((REPO / "ops/STATE.json").read_text())
    control = json.loads((REPO / "ops/CONTROL.json").read_text())
    tasks = [t["id"] for t in yaml.safe_load((REPO / "ops/WORK_QUEUE.yaml").read_text())["tasks"]]
    completed = set(state.get("completed", []))
    waived = state.get("waived", {})
    failed = state.get("failed", {})
    blocked = state.get("blocked", {})

    alive = bool(sh(["pgrep", "-f", "ops/orchestrator.py"]))
    svc = sh(["systemctl", "is-active", "mcsa-orchestrator.service"]) or "unknown"
    worker_running = bool(sh(["pgrep", "-f", "claude -p"])) or bool(sh(["pgrep", "-f", "agy --dangerously"]))
    vivado_running = bool(sh(["pgrep", "-f", "vivado -mode batch"]))

    cur = state.get("in_progress")
    nxt = next((t for t in tasks if t not in completed and t not in waived and t not in failed and t not in blocked), None)
    focus = cur or nxt
    attempt = state.get("retries", {}).get(focus, 0) if focus else 0

    progress_tail = [l.strip() for l in (REPO / "ops/PROGRESS.md").read_text().splitlines() if l.startswith("- [")][-3:]
    gate_log = REPO / "logs" / f"gate_{focus}.log"
    metrics = extract_gate_metrics(gate_log.read_text(errors="replace")) if focus and gate_log.is_file() else "(no gate run yet)"
    last_commit = sh(["git", "log", "-1", "--format=%h %s (%cr)"])

    status = "🟢 running" if alive else "🔴 orchestrator NOT running"
    launch = f"systemd: {svc}" if svc == "active" else "detached process (no systemd)"
    if worker_running:
        activity = "worker turn" + (" + Vivado" if vivado_running else "")
    elif cur and alive:
        activity = "official acceptance gate running" + (" (Vivado)" if vivado_running else "")
    else:
        activity = "idle/sleeping"
    progress_all = (REPO / "ops/PROGRESS.md").read_text()
    resolved = {w for w in waived if f"RECHECK {w}:" in progress_all and "PASS" in progress_all.split(f"RECHECK {w}:")[-1][:200]}
    lines = [
        f"💓 Heartbeat {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M}Z — {status} ({launch}, mode={control.get('mode')}, "
        f"worker={control.get('worker', 'claude')}/{control.get('default_model')})",
        f"Progress: {len(completed)}/{len(tasks)} passed, {len(waived)} waived, {len(failed)} failed, {len(blocked)} blocked. Activity: {activity}",
        f"Focus: `{focus}` (attempt {attempt + (1 if cur else 0)})" if focus else "Focus: none (queue finished or stuck)",
        f"Last gate metrics:\n```\n{metrics[:700]}\n```",
        "Recent log:\n" + "\n".join(progress_tail),
        f"Last commit: {last_commit}",
    ]
    pending = [w for w in waived if w not in resolved]
    if pending:
        lines.append(f"🟡 Waivers pending review: {', '.join(pending)}")
    if resolved:
        lines.append(f"✅ Waivers resolved by full gate re-check: {', '.join(sorted(resolved))}")
    if failed or blocked:
        lines.append(f"🛑 Needs you: {', '.join(list(failed) + list(blocked))}")
    msg = "\n".join(lines)
    if len(msg) > 1900:
        msg = msg[:1880] + "\n…"
    subprocess.run(["bash", str(REPO / "ops/notify.sh"), "HEARTBEAT", msg], cwd=REPO, check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
