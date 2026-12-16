#!/usr/bin/env python3
"""Autonomous 24/7 Sprint 1 Orchestrator for MCSA-Lite v2.0."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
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
    REPO_ROOT / ".agents/rules/00-mcsa-ssot-laws.md",
    WORK_QUEUE_PATH,
    CONTROL_PATH,
    OPS_DIR / "orchestrator.py",
    OPS_DIR / "check_vivado_signoff.py",
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def notify(level: str, message: str) -> None:
    if NOTIFY_SH.is_file():
        subprocess.run(["bash", str(NOTIFY_SH), level, message], cwd=REPO_ROOT, check=False)


def append_progress(line: str) -> None:
    with PROGRESS_PATH.open("a", encoding="utf-8") as f:
        f.write(f"- [{utc_now_iso()}] {line}\n")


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


def get_agy_quota() -> dict[str, Any]:
    """Query `agy usage --json` and return 5h & weekly remaining percentages."""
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
                five_h_pct = pct
                five_h_reset = bucket.get("reset_time")
            elif window == "weekly":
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


def enforce_quota_pacing(control: dict[str, Any], state: dict[str, Any]) -> None:
    """Enforce hourly 18% burn limit on the 5h window and minimum quota floors."""
    quota = get_agy_quota()
    cur_5h = quota["five_hour_remaining_pct"]
    cur_wk = quota["weekly_remaining_pct"]

    min_5h = float(control.get("min_5h_floor_pct", 10.0))
    min_wk = float(control.get("min_weekly_floor_pct", 5.0))
    max_hourly_burn = float(control.get("max_hourly_burn_pct", 18.0))

    if cur_5h < min_5h or cur_wk < min_wk:
        msg = f"Quota floor reached (5h={cur_5h}%, weekly={cur_wk}%). Sleeping 15m."
        print(f"[QUOTA] {msg}")
        notify("PAUSED", msg)
        time.sleep(900)
        return

    now_ts = time.time()
    win_start = state.get("quota_window_start_ts")
    win_start_pct = state.get("quota_window_start_5h_pct")

    if win_start is None or win_start_pct is None or (now_ts - float(win_start)) >= 3600.0 or cur_5h > float(win_start_pct):
        state["quota_window_start_ts"] = now_ts
        state["quota_window_start_5h_pct"] = cur_5h
        save_json(STATE_PATH, state)
        return

    burned = float(win_start_pct) - cur_5h
    if burned >= max_hourly_burn:
        sleep_s = max(60, int(3600.0 - (now_ts - float(win_start))) + 5)
        msg = f"Hourly 5h burn {burned:.2f}% >= {max_hourly_burn}%. Pacing for {sleep_s}s."
        print(f"[QUOTA] {msg}")
        notify("PAUSED", msg)
        time.sleep(sleep_s)
        state["quota_window_start_ts"] = time.time()
        state["quota_window_start_5h_pct"] = get_agy_quota()["five_hour_remaining_pct"]
        save_json(STATE_PATH, state)


def select_next_task(tasks: list[dict[str, Any]], state: dict[str, Any]) -> dict[str, Any] | None:
    completed = set(state.get("completed", []))
    failed = set(state.get("failed", {}).keys())
    for task in tasks:
        tid = task["id"]
        if tid in completed or tid in failed:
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

    if "vivado" in gate_cmd:
        cmd = f"source {VIVADO_SETTINGS} && {gate_cmd}"
    else:
        cmd = gate_cmd

    proc = subprocess.run(
        ["bash", "-lc", cmd],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    log_file.write_text(output, encoding="utf-8")
    tail = "\n".join(output.splitlines()[-80:])
    return proc.returncode == 0, tail


def invoke_agy(prompt: str, model: str, effort: str, timeout_s: int, task_id: str) -> tuple[int, str]:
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
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    out_log = LOGS_DIR / f"agy_{task_id}_{int(time.time())}.log"
    out_log.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8")
    return proc.returncode, proc.stdout or ""


def main() -> int:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    protected_hashes = snapshot_protected_hashes()
    state = load_json(STATE_PATH)
    if state.get("started_at") is None:
        state["started_at"] = utc_now_iso()
        save_json(STATE_PATH, state)

    notify("START", "MCSA-Lite v2.0 autonomous orchestrator started.")

    while True:
        control = load_json(CONTROL_PATH)
        mode = control.get("mode", "RUN").upper()
        if mode == "STOP":
            notify("STOP", "CONTROL.json mode=STOP. Orchestrator exiting.")
            return 0
        if mode == "PAUSE":
            time.sleep(30)
            continue

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            msg = f"Protected file integrity violation: {', '.join(violations)}"
            print(f"[SECURITY] {msg}", file=sys.stderr)
            notify("FAIL", msg)
            return 2

        enforce_quota_pacing(control, state)

        queue = yaml.safe_load(WORK_QUEUE_PATH.read_text(encoding="utf-8"))
        tasks = queue.get("tasks", [])
        task = select_next_task(tasks, state)

        if task is None:
            completed = len(state.get("completed", []))
            if completed == len(tasks):
                notify("DONE", f"All {completed}/{len(tasks)} Sprint 1 tasks completed!")
                return 0
            notify("FAIL", "No runnable tasks left (blocked by failed dependencies).")
            return 1

        tid = task["id"]
        gate_cmd = task["gate"]
        effort = task.get("effort", "medium")
        model = control.get("force_model") or control.get("default_model", "gemini-4-hydrogen-medium")
        max_retries = int(control.get("max_retries_per_task", 3))
        timeout_s = int(control.get("agy_timeout_s", 900))
        cooldown_s = int(control.get("cooldown_between_turns_s", 20))

        state["in_progress"] = tid
        state["last_updated"] = utc_now_iso()
        save_json(STATE_PATH, state)

        attempt = int(state.get("retries", {}).get(tid, 0))
        if attempt == 0:
            template = "03_timing_closure.md" if task.get("prompt_mode") == "timing" else "01_implementer.md"
            prompt = render_prompt(
                template,
                {
                    "TASK_ID": tid,
                    "TEAM": task.get("team", ""),
                    "SUMMARY": task.get("summary", ""),
                    "GATE_CMD": gate_cmd,
                },
            )
        else:
            last_tail = (LOGS_DIR / f"gate_{tid}.log").read_text(encoding="utf-8", errors="replace")[-3000:]
            prompt = render_prompt(
                "02_verifier_fixer.md",
                {
                    "ATTEMPT": str(attempt),
                    "TASK_ID": tid,
                    "GATE_CMD": gate_cmd,
                    "GATE_LOG_TAIL": last_tail,
                },
            )

        rc, _ = invoke_agy(prompt, model, effort, timeout_s, tid)
        state["total_turns"] = int(state.get("total_turns", 0)) + 1

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            msg = f"Protected file modified during {tid}: {', '.join(violations)}"
            print(f"[SECURITY] {msg}", file=sys.stderr)
            notify("FAIL", msg)
            return 2

        passed, tail = run_gate(gate_cmd, tid)
        if passed:
            state.setdefault("completed", []).append(tid)
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"PASS {tid} (gate `{gate_cmd}`, agy_rc={rc})")
            notify("PASS", f"{tid} passed gate `{gate_cmd}`.")
        else:
            attempt += 1
            state.setdefault("retries", {})[tid] = attempt
            if attempt > max_retries:
                state.setdefault("failed", {})[tid] = tail[-500:]
                state["in_progress"] = None
                save_json(STATE_PATH, state)
                append_progress(f"FAIL {tid} after {max_retries} retries.")
                notify("FAIL", f"{tid} failed after {max_retries} retries. Halting.")
                return 1
            save_json(STATE_PATH, state)
            append_progress(f"RETRY {tid} (attempt {attempt}/{max_retries})")
            notify("INFO", f"{tid} gate failed; scheduling recovery attempt {attempt}/{max_retries}.")

        time.sleep(cooldown_s)


if __name__ == "__main__":
    sys.exit(main())
