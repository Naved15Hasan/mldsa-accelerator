#!/usr/bin/env python3
"""Autonomous 24/7 Sprint 1 Orchestrator for MCSA-Lite v2.0."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path("/mnt/FPGA_DISK/naved/mcsa-lite-v2")
VIVADO_SETTINGS = "/mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh"

OPS_DIR = REPO_ROOT / "ops"
WORK_QUEUE_PATH = OPS_DIR / "WORK_QUEUE.yaml"
CONTROL_PATH = OPS_DIR / "CONTROL.json"
STATE_PATH = OPS_DIR / "STATE.json"
PROGRESS_PATH = OPS_DIR / "PROGRESS.md"
NOTIFY_SH = OPS_DIR / "notify.sh"
PROMPTS_DIR = OPS_DIR / "prompts"
SCHEMA_PATH = PROMPTS_DIR / "04_handoff_schema.json"
LOGS_DIR = REPO_ROOT / "logs"

PROTECTED_FILES = [
    REPO_ROOT / "docs/mcsa_sprint_1_ssot_nexys_a7_100t_poc.md",
    REPO_ROOT / "docs/mcsa_lite_v2_0_ranked_nexys_a7_100t_action_plan.md",
    REPO_ROOT / ".agents/rules/00-mcsa-ssot-laws.md",
    WORK_QUEUE_PATH,
    CONTROL_PATH,
    OPS_DIR / "orchestrator.py",
    OPS_DIR / "check_vivado_signoff.py",
]

QUOTA_ERROR_MARKERS = (
    "RESOURCE_EXHAUSTED",
    "Individual quota reached",
    '"error_code":429',
    "code 429",
)
RESET_DURATION_RE = re.compile(r"Resets in\s+(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", re.IGNORECASE)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def notify(level: str, message: str) -> None:
    print(f"[{utc_now_iso()}] [{level}] {message}", flush=True)
    if NOTIFY_SH.is_file():
        subprocess.run(["bash", str(NOTIFY_SH), level, message], cwd=REPO_ROOT, check=False)


def append_progress(line: str) -> None:
    with PROGRESS_PATH.open("a", encoding="utf-8") as f:
        f.write(f"- [{utc_now_iso()}] {line}\n")


def git_checkpoint(task_id: str, summary: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=REPO_ROOT, check=False)
    msg = f"[auto:{task_id}] {summary[:72]}" if summary else f"[auto:{task_id}] Gate passed"
    subprocess.run(["git", "commit", "-m", msg], cwd=REPO_ROOT, check=False)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_protected_hashes() -> dict[Path, str]:
    return {p: sha256_file(p) for p in PROTECTED_FILES if p.is_file()}


def verify_protected_hashes(baseline: dict[Path, str]) -> list[str]:
    violations: list[str] = []
    for path, expected in baseline.items():
        if not path.is_file():
            violations.append(f"MISSING: {path.relative_to(REPO_ROOT)}")
        elif sha256_file(path) != expected:
            violations.append(f"MODIFIED: {path.relative_to(REPO_ROOT)}")
    return violations


def sleep_interruptible(total_seconds: int) -> bool:
    """Sleep in 30s slices while honoring CONTROL.json STOP. Returns False if stopped."""
    deadline = time.time() + max(0, total_seconds)
    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            return True
        time.sleep(min(30.0, remaining))
        try:
            if load_json(CONTROL_PATH).get("mode", "RUN").upper() == "STOP":
                return False
        except Exception:
            pass


def is_quota_error(rc: int, output: str) -> bool:
    if rc == 3:
        return True
    return any(marker in output for marker in QUOTA_ERROR_MARKERS)


def parse_reset_seconds(output: str) -> int | None:
    m = RESET_DURATION_RE.search(output)
    if not m:
        return None
    hours = int(m.group(1) or 0)
    mins = int(m.group(2) or 0)
    secs = int(m.group(3) or 0)
    total = hours * 3600 + mins * 60 + secs
    return (total + 60) if total > 0 else None


def parse_agy_handoff(stdout: str) -> dict[str, Any]:
    """Extract structured_output JSON from agy --output-format json stdout."""
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            outer = json.loads(line)
        except Exception:
            continue
        if isinstance(outer.get("structured_output"), dict):
            return outer["structured_output"]
        resp = outer.get("response")
        if isinstance(resp, str):
            try:
                inner = json.loads(resp)
                if isinstance(inner, dict):
                    return inner
            except Exception:
                pass
    return {}


def get_agy_quota() -> dict[str, Any]:
    """Query `agy usage --json` and return minimum 5h & weekly remaining percentages."""
    proc = subprocess.run(
        ["agy", "usage", "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"agy usage --json failed ({proc.returncode}): {proc.stderr.strip()}")

    payload = json.loads(proc.stdout)
    groups = payload.get("command", {}).get("data", {}).get("groups", [])

    five_h_pct: float | None = None
    weekly_pct: float | None = None
    five_h_reset: str | None = None
    weekly_reset: str | None = None

    for group in groups:
        for bucket in group.get("buckets", []):
            window = bucket.get("window")
            frac = bucket.get("remaining_fraction")
            if frac is None:
                continue
            pct = round(float(frac) * 100.0, 2)
            if window == "5h":
                if five_h_pct is None or pct < five_h_pct:
                    five_h_pct = pct
                    five_h_reset = bucket.get("reset_time")
            elif window == "weekly":
                if weekly_pct is None or pct < weekly_pct:
                    weekly_pct = pct
                    weekly_reset = bucket.get("reset_time")

    if five_h_pct is None or weekly_pct is None:
        raise ValueError(f"Could not extract 5h/weekly quota buckets from: {proc.stdout[:300]}")

    return {
        "five_hour_remaining_pct": five_h_pct,
        "weekly_remaining_pct": weekly_pct,
        "five_hour_reset_time": five_h_reset,
        "weekly_reset_time": weekly_reset,
    }


def enforce_quota_pacing(state: dict[str, Any]) -> bool:
    """Block until quota is above floor and hourly burn cap permits a turn. Returns False on STOP."""
    notified_floor = False

    while True:
        cur_ctrl = load_json(CONTROL_PATH)
        mode = cur_ctrl.get("mode", "RUN").upper()
        if mode == "STOP":
            return False
        if mode == "PAUSE":
            if not sleep_interruptible(30):
                return False
            continue

        quota = get_agy_quota()
        cur_5h = quota["five_hour_remaining_pct"]
        cur_wk = quota["weekly_remaining_pct"]

        min_5h = float(cur_ctrl.get("min_5h_floor_pct", 10.0))
        min_wk = float(cur_ctrl.get("min_weekly_floor_pct", 5.0))
        max_hourly_burn = float(cur_ctrl.get("max_hourly_burn_pct", 18.0))

        if cur_5h < min_5h or cur_wk < min_wk:
            msg = (
                f"Quota floor active (5h={cur_5h}%, weekly={cur_wk}%, "
                f"reset={quota.get('five_hour_reset_time')}). Waiting for replenishment."
            )
            if not notified_floor:
                notify("PAUSED", msg)
                notified_floor = True
            if not sleep_interruptible(600):
                return False
            continue

        if notified_floor:
            notify("INFO", f"Quota recovered (5h={cur_5h}%, weekly={cur_wk}%). Resuming sprint.")
            notified_floor = False

        now_ts = time.time()
        win_start = state.get("quota_window_start_ts")
        win_start_pct = state.get("quota_window_start_5h_pct")

        if (
            win_start is None
            or win_start_pct is None
            or (now_ts - float(win_start)) >= 3600.0
            or cur_5h > float(win_start_pct)
        ):
            state["quota_window_start_ts"] = now_ts
            state["quota_window_start_5h_pct"] = cur_5h
            save_json(STATE_PATH, state)
            return True

        burned = float(win_start_pct) - cur_5h
        if burned >= max_hourly_burn:
            sleep_s = max(60, int(3600.0 - (now_ts - float(win_start))) + 5)
            msg = f"Hourly 5h burn {burned:.2f}% >= {max_hourly_burn}%. Pacing for {sleep_s}s."
            notify("PAUSED", msg)
            if not sleep_interruptible(sleep_s):
                return False
            state["quota_window_start_ts"] = None
            state["quota_window_start_5h_pct"] = None
            save_json(STATE_PATH, state)
            continue

        return True


def select_next_task(tasks: list[dict[str, Any]], state: dict[str, Any]) -> dict[str, Any] | None:
    completed = set(state.get("completed", []))
    failed = set(state.get("failed", {}).keys())
    blocked = set(state.get("blocked", {}).keys())
    for task in tasks:
        tid = task["id"]
        if tid in completed or tid in failed or tid in blocked:
            continue
        deps = task.get("deps", [])
        if all(d in completed for d in deps):
            return task
    return None


def render_prompt(template_name: str, subs: dict[str, str]) -> str:
    text = (PROMPTS_DIR / template_name).read_text(encoding="utf-8")
    for k, v in subs.items():
        text = text.replace(f"{{{{{k}}}}}", v)
    return text


def run_gate(gate_cmd: str, task_id: str) -> tuple[bool, str]:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / f"gate_{task_id}.log"
    cmd = f"source {VIVADO_SETTINGS} && {gate_cmd}"

    proc = subprocess.run(
        ["bash", "-lc", cmd],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    log_file.write_text(output, encoding="utf-8")
    tail = "\n".join(output.splitlines()[-100:])
    return proc.returncode == 0, tail


def invoke_agy(prompt: str, model: str, effort: str, timeout_s: int, task_id: str) -> tuple[int, str, str]:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    cmd = [
        "agy",
        "--dangerously-skip-permissions",
        "--model",
        model,
        "--effort",
        effort,
        "--json-schema",
        str(SCHEMA_PATH),
        "--output-format",
        "json",
        "-p",
        prompt,
    ]
    out_log = LOGS_DIR / f"agy_{task_id}_{int(time.time())}.log"
    try:
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        stdout = proc.stdout or ""
        combined = stdout + "\n" + (proc.stderr or "")
        out_log.write_text(combined, encoding="utf-8")
        return proc.returncode, stdout, combined
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        combined = stdout + "\n" + (exc.stderr or "") + f"\n[ORCHESTRATOR] agy timed out after {timeout_s}s\n"
        out_log.write_text(combined, encoding="utf-8")
        return 124, stdout, combined


def main() -> int:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    protected_hashes = snapshot_protected_hashes()
    state = load_json(STATE_PATH)
    if state.get("started_at") is None:
        state["started_at"] = utc_now_iso()
        save_json(STATE_PATH, state)

    notify("START", "MCSA-Lite v2.0 autonomous orchestrator started (Option A + live hw_server).")
    notified_deadlock = False

    while True:
        control = load_json(CONTROL_PATH)
        mode = control.get("mode", "RUN").upper()
        if mode == "STOP":
            notify("STOP", "CONTROL.json mode=STOP. Orchestrator exiting.")
            return 0
        if mode == "PAUSE":
            time.sleep(30)
            continue

        # Re-read STATE.json each loop so manual unblocks take effect live without restarting systemd
        state = load_json(STATE_PATH)

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            msg = f"Protected file integrity violation: {', '.join(violations)}"
            notify("FAIL", msg)
            return 2

        queue = yaml.safe_load(WORK_QUEUE_PATH.read_text(encoding="utf-8"))
        tasks = queue.get("tasks", [])
        task = select_next_task(tasks, state)

        if task is None:
            completed = len(state.get("completed", []))
            if completed == len(tasks):
                notify("DONE", f"All {completed}/{len(tasks)} Sprint 1 tasks completed on live Nexys A7-100T!")
                return 0
            if not notified_deadlock:
                stuck = sorted(set(state.get("failed", {}).keys()) | set(state.get("blocked", {}).keys()))
                notify(
                    "BLOCKED",
                    f"No runnable tasks left (waiting on human unblock in ops/STATE.json for: {', '.join(stuck)}). Idling cleanly.",
                )
                notified_deadlock = True
            if not sleep_interruptible(60):
                notify("STOP", "CONTROL.json mode=STOP while awaiting human unblock.")
                return 0
            continue

        notified_deadlock = False

        if not enforce_quota_pacing(state):
            notify("STOP", "CONTROL.json mode=STOP during quota wait. Orchestrator exiting.")
            return 0

        tid = task["id"]
        gate_cmd = task["gate"]
        effort = task.get("effort", "medium")
        model = control.get("force_model") or control.get("default_model", "gemini-4-hydrogen")
        max_retries = int(control.get("max_retries_per_task", 3))
        timeout_s = int(control.get("agy_timeout_s", 1200))
        cooldown_s = int(control.get("cooldown_between_turns_s", 20))

        state["in_progress"] = tid
        state["last_updated"] = utc_now_iso()
        save_json(STATE_PATH, state)

        attempt = int(state.get("retries", {}).get(tid, 0))
        prev_hint = state.get("last_hints", {}).get(tid, "None")
        gate_log = LOGS_DIR / f"gate_{tid}.log"
        last_tail = gate_log.read_text(encoding="utf-8", errors="replace")[-3500:] if gate_log.is_file() else ""

        if task.get("prompt_mode") == "timing":
            template = "03_timing_closure.md"
            prompt = render_prompt(
                template,
                {
                    "ATTEMPT": str(attempt + 1),
                    "TASK_ID": tid,
                    "TEAM": task.get("team", ""),
                    "SUMMARY": task.get("summary", ""),
                    "GATE_CMD": gate_cmd,
                    "GATE_LOG_TAIL": last_tail or "(initial Vivado 150 MHz synthesis & implementation run)",
                    "PREV_HINT": prev_hint,
                },
            )
        elif attempt == 0:
            prompt = render_prompt(
                "01_implementer.md",
                {
                    "TASK_ID": tid,
                    "TEAM": task.get("team", ""),
                    "SUMMARY": task.get("summary", ""),
                    "GATE_CMD": gate_cmd,
                },
            )
        else:
            prompt = render_prompt(
                "02_verifier_fixer.md",
                {
                    "ATTEMPT": str(attempt),
                    "TASK_ID": tid,
                    "GATE_CMD": gate_cmd,
                    "GATE_LOG_TAIL": last_tail,
                    "PREV_HINT": prev_hint,
                },
            )

        rc, agy_stdout, agy_combined = invoke_agy(prompt, model, effort, timeout_s, tid)

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            msg = f"Protected file modified during {tid}: {', '.join(violations)}"
            notify("FAIL", msg)
            return 2

        if is_quota_error(rc, agy_combined):
            wait_s = parse_reset_seconds(agy_combined) or 900
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            msg = f"Quota hit during {tid} (rc={rc}). Retry count preserved ({attempt}/{max_retries}); sleeping {wait_s}s."
            append_progress(f"QUOTA_WAIT {tid} ({wait_s}s, retries preserved)")
            notify("PAUSED", msg)
            if not sleep_interruptible(wait_s):
                notify("STOP", "CONTROL.json mode=STOP during quota recovery sleep.")
                return 0
            continue

        state["total_turns"] = int(state.get("total_turns", 0)) + 1
        handoff = parse_agy_handoff(agy_stdout)
        summary = str(handoff.get("summary", "")).strip()
        next_hint = str(handoff.get("next_hint", "")).strip()
        if summary or next_hint:
            state.setdefault("last_hints", {})[tid] = f"Prev summary: {summary} | Next hint: {next_hint}"

        # Respect explicit agent escalation immediately without burning retries
        if handoff.get("needs_human") is True or handoff.get("status") == "BLOCKED":
            reason = str(handoff.get("blocker_reason") or summary or "Agent reported BLOCKED").strip()
            state.setdefault("blocked", {})[tid] = reason[:600]
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"BLOCKED {tid}: {reason[:200]}")
            notify("BLOCKED", f"{tid} escalated `needs_human=true` (0 retries wasted).\nReason: {reason[:500]}\nHint: {next_hint[:300]}")
            continue

        passed, tail = run_gate(gate_cmd, tid)
        if passed:
            state.setdefault("completed", []).append(tid)
            state.get("last_hints", {}).pop(tid, None)
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"PASS {tid} (gate `{gate_cmd}`, agy_rc={rc})")
            git_checkpoint(tid, summary or task.get("summary", ""))
            notify("PASS", f"{tid} passed gate `{gate_cmd}`.")
        else:
            attempt += 1
            state.setdefault("retries", {})[tid] = attempt
            if attempt > max_retries:
                state.setdefault("failed", {})[tid] = tail[-500:]
                state["in_progress"] = None
                save_json(STATE_PATH, state)
                append_progress(f"FAIL {tid} after {max_retries} retries.")
                notify("FAIL", f"{tid} failed after {max_retries} retries. Pausing task for inspection.")
            else:
                save_json(STATE_PATH, state)
                append_progress(f"RETRY {tid} (attempt {attempt}/{max_retries})")
                notify("INFO", f"{tid} gate failed; scheduling recovery attempt {attempt}/{max_retries}.")

        if not sleep_interruptible(cooldown_s):
            notify("STOP", "CONTROL.json mode=STOP during cooldown.")
            return 0


if __name__ == "__main__":
    sys.exit(main())
