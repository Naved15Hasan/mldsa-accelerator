#!/usr/bin/env python3
"""Autonomous 24/7 Orchestrator for MCSA-Lite v2.0 (Sprint 1 + Sprint 2).

Worker backends (CONTROL.json "worker"):
  - "claude": headless Claude Code (`claude -p`), the default since 2026-12-23.
  - "agy":    Antigravity CLI (legacy; kept for hand-back).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import signal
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
RULES_DIR = REPO_ROOT / ".agents/rules"
LOGS_DIR = REPO_ROOT / "logs"
CLAUDE_BIN = "/home/researchadmin/.local/bin/claude"

# Functional regression that must stay green before any metric-only waiver is granted.
FUNCTIONAL_GATE = "make gate_t12_acvp_full"
SIGNOFF_HEADER = "=== MCSA-Lite v2.0 Vivado Signoff Check ==="
DISCORD_MAX = 1900

PROTECTED_FILES = [
    REPO_ROOT / "docs/mcsa_sprint_1_ssot_nexys_a7_100t_poc.md",
    REPO_ROOT / "docs/mcsa_lite_v2_0_ranked_nexys_a7_100t_action_plan.md",
    REPO_ROOT / ".agents/rules/00-mcsa-ssot-laws.md",
    WORK_QUEUE_PATH,
    CONTROL_PATH,
    OPS_DIR / "orchestrator.py",
    OPS_DIR / "check_vivado_signoff.py",
]

# ---- agy quota detection (legacy) ----
AGY_QUOTA_ERROR_MARKERS = (
    "RESOURCE_EXHAUSTED",
    "Individual quota reached",
    '"error_code":429',
    "code 429",
)
AGY_RESET_DURATION_RE = re.compile(r"Resets in\s+(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", re.IGNORECASE)

# ---- claude usage-limit detection ----
CLAUDE_LIMIT_RE = re.compile(
    r"usage limit|hit your limit|limit reached|rate[ _-]?limit|overloaded|quota|\b429\b|\b529\b",
    re.IGNORECASE,
)
CLAUDE_RESET_EPOCH_RE = re.compile(r"\|(\d{10})\b")

UNATTENDED_NOTE = """
# Unattended orchestrator mode
You are a headless worker launched by ops/orchestrator.py. No human is watching this turn.
- Never ask questions or wait for input; make the best engineering decision and document it in your handoff.
- Do not use brainstorming/planning skills that require human approval.
- Long EDA runs (Vivado ~7-10 min, Verilator/Cocotb gates) are allowed; give Bash calls generous timeouts
  (up to 600000 ms) or run them in the background and wait for completion before finishing.
- Never `git commit`, `git stash`, `git reset` or `git checkout` files: the orchestrator owns git.
- Never edit protected files: the SSOT doc, the action plan, .agents/rules/*, ops/WORK_QUEUE.yaml,
  ops/CONTROL.json, ops/orchestrator.py, ops/check_vivado_signoff.py. Never weaken Makefile gate thresholds.
- Your final answer is the structured JSON handoff only.

# Project hardware laws (binding, from .agents/rules)
"""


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
    if len(message) > DISCORD_MAX:
        message = message[: DISCORD_MAX - 20] + "\n…(truncated)"
    if NOTIFY_SH.is_file():
        subprocess.run(["bash", str(NOTIFY_SH), level, message], cwd=REPO_ROOT, check=False)


def append_progress(line: str) -> None:
    with PROGRESS_PATH.open("a", encoding="utf-8") as f:
        f.write(f"- [{utc_now_iso()}] {line}\n")


def git_checkpoint(tag: str, task_id: str, summary: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=REPO_ROOT, check=False)
    msg = f"[{tag}:{task_id}] {summary[:72]}" if summary else f"[{tag}:{task_id}] Gate passed"
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=REPO_ROOT, check=False)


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


def fmt_dur(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02d}m" if h else f"{m}m{s:02d}s"


# --------------------------------------------------------------------------- gate log metrics
def extract_gate_metrics(log_text: str) -> str:
    """Pull the human-relevant numbers out of a gate log for Discord."""
    lines = log_text.splitlines()
    out: list[str] = []
    # Vivado signoff block(s): keep the last one
    idx = [i for i, l in enumerate(lines) if SIGNOFF_HEADER in l]
    if idx:
        for l in lines[idx[-1] + 1 :]:
            if not l.strip() or l.startswith("make"):
                break
            out.append(l.rstrip())
    # pytest summaries
    pyt = [l.strip().strip("=").strip() for l in lines if re.search(r"\b\d+ (passed|failed|errors?)\b.* in [\d.]+s", l)]
    if pyt:
        out.append("pytest: " + " | ".join(pyt[-4:]))
    # latency / perf lines from soak/bench tests
    perf = [l.strip() for l in lines if re.search(r"(latency|cyc(les)?/att|ops/s|\bus\b.*mean|mean.*\bus\b)", l, re.I)]
    out.extend(perf[-6:])
    # first failing markers if nothing else explains it
    if not idx:
        fails = [l.strip() for l in lines if re.search(r"(AssertionError|FAILED |Error \d|%Error|ERROR:)", l)]
        out.extend(fails[-5:])
    return "\n".join(out)[:1200] or "(no metrics parsed)"


def signoff_only_failure(log_text: str) -> bool:
    """True when the gate failed solely on Vivado signoff thresholds (build itself completed)."""
    if SIGNOFF_HEADER not in log_text:
        return False
    block = log_text.split(SIGNOFF_HEADER)[-1]
    return "-> FAIL" in block and "ERROR:" not in block


# --------------------------------------------------------------------------- agy (legacy)
def is_agy_quota_error(rc: int, output: str) -> bool:
    if rc == 3:
        return True
    return any(marker in output for marker in AGY_QUOTA_ERROR_MARKERS)


def parse_agy_reset_seconds(output: str) -> int | None:
    m = AGY_RESET_DURATION_RE.search(output)
    if not m:
        return None
    total = int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)
    return (total + 60) if total > 0 else None


def get_agy_quota() -> dict[str, Any]:
    proc = subprocess.run(["agy", "usage", "--json"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"agy usage --json failed ({proc.returncode}): {proc.stderr.strip()}")
    payload = json.loads(proc.stdout)
    groups = payload.get("command", {}).get("data", {}).get("groups", [])
    five_h_pct = weekly_pct = None
    five_h_reset = None
    for group in groups:
        for bucket in group.get("buckets", []):
            frac = bucket.get("remaining_fraction")
            if frac is None:
                continue
            pct = round(float(frac) * 100.0, 2)
            if bucket.get("window") == "5h" and (five_h_pct is None or pct < five_h_pct):
                five_h_pct, five_h_reset = pct, bucket.get("reset_time")
            elif bucket.get("window") == "weekly" and (weekly_pct is None or pct < weekly_pct):
                weekly_pct = pct
    if five_h_pct is None or weekly_pct is None:
        raise ValueError(f"Could not extract 5h/weekly quota buckets from: {proc.stdout[:300]}")
    return {"five_hour_remaining_pct": five_h_pct, "weekly_remaining_pct": weekly_pct, "five_hour_reset_time": five_h_reset}


def enforce_quota_pacing(state: dict[str, Any], worker: str) -> bool:
    """Honor PAUSE/STOP; for agy also enforce quota floors. Returns False on STOP."""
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
        if worker != "agy":
            return True  # claude limits are detected reactively from the worker's output

        quota = get_agy_quota()
        cur_5h, cur_wk = quota["five_hour_remaining_pct"], quota["weekly_remaining_pct"]
        if cur_5h < float(cur_ctrl.get("min_5h_floor_pct", 10.0)) or cur_wk < float(cur_ctrl.get("min_weekly_floor_pct", 5.0)):
            if not notified_floor:
                notify("PAUSED", f"agy quota floor active (5h={cur_5h}%, weekly={cur_wk}%). Waiting.")
                notified_floor = True
            if not sleep_interruptible(600):
                return False
            continue
        return True


# --------------------------------------------------------------------------- worker invocation
def parse_json_objects(stdout: str) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    s = stdout.strip()
    if s.startswith("{"):
        try:
            o = json.loads(s)
            if isinstance(o, dict):
                return [o]
        except Exception:
            pass
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                o = json.loads(line)
                if isinstance(o, dict):
                    objs.append(o)
            except Exception:
                continue
    return objs


def parse_handoff(stdout: str) -> dict[str, Any]:
    """Extract the structured handoff JSON from claude/agy --output-format json stdout."""
    for outer in parse_json_objects(stdout):
        if isinstance(outer.get("structured_output"), dict):
            return outer["structured_output"]
        for key in ("result", "response"):
            val = outer.get(key)
            if isinstance(val, str):
                try:
                    inner = json.loads(val)
                    if isinstance(inner, dict) and "status" in inner:
                        return inner
                except Exception:
                    pass
    return {}


def claude_limit_wait(rc: int, stdout: str, combined: str) -> int | None:
    """Return seconds to wait if the claude worker hit a usage/rate limit, else None."""
    objs = parse_json_objects(stdout)
    if objs:
        o = objs[-1]
        if not o.get("is_error") and o.get("subtype") == "success":
            return None
        text = f"{o.get('result', '')} {o.get('api_error_status', '')} {o.get('subtype', '')}"
        if o.get("api_error_status") in (429, 529) or CLAUDE_LIMIT_RE.search(text):
            pass
        else:
            return None
    else:
        if rc == 0 or not CLAUDE_LIMIT_RE.search(combined[-4000:]):
            return None
    m = CLAUDE_RESET_EPOCH_RE.search(combined)
    if m:
        wait = int(m.group(1)) - int(time.time()) + 120
        if 0 < wait < 8 * 86400:
            return max(300, wait)
    wait = parse_clock_reset(combined)
    if wait is not None:
        return wait
    return 1800


CLAUDE_RESET_CLOCK_RE = re.compile(
    r"resets\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s*(?:\(([A-Za-z_]+/[A-Za-z_]+|UTC)\))?", re.IGNORECASE)


def parse_clock_reset(text: str) -> int | None:
    """Parse 'resets 9am (Asia/Kolkata)' -> seconds until then (+90s), clamped to [120, 6h]."""
    m = CLAUDE_RESET_CLOCK_RE.search(text)
    if not m:
        return None
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(m.group(4)) if m.group(4) else dt.datetime.now().astimezone().tzinfo
    except Exception:
        return None
    hour, minute, ampm = int(m.group(1)), int(m.group(2) or 0), (m.group(3) or "").lower()
    if ampm == "pm" and hour != 12:
        hour += 12
    elif ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return None
    now = dt.datetime.now(tz)
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += dt.timedelta(days=1)
    wait = int((target - now).total_seconds()) + 90
    if wait > int(5.5 * 3600) and "5-hour" in text:
        return 120  # reset time just passed (5-hour windows always reset within 5h)
    return max(120, min(wait, 6 * 3600))


def build_system_append() -> str:
    parts = [UNATTENDED_NOTE]
    for f in sorted(RULES_DIR.glob("*.md")):
        txt = f.read_text(encoding="utf-8")
        txt = re.sub(r"^---.*?---\s*", "", txt, flags=re.S)  # strip front-matter
        parts.append(f"## {f.name}\n{txt}")
    return "\n".join(parts)


def run_killable(cmd: list[str], timeout_s: int) -> tuple[int, str, str, bool]:
    """Run cmd in its own process group; on timeout kill the whole group (incl. spawned Vivado)."""
    proc = subprocess.Popen(cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out or "", err or "", False
    except subprocess.TimeoutExpired:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            try:
                out, err = proc.communicate(timeout=30)
                break
            except subprocess.TimeoutExpired:
                continue
        else:
            out, err = "", ""
        return 124, out or "", (err or "") + f"\n[ORCHESTRATOR] worker timed out after {timeout_s}s\n", True


def invoke_worker(worker: str, prompt: str, model: str, effort: str, timeout_s: int, task_id: str) -> tuple[int, str, str]:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    if worker == "agy":
        cmd = ["agy", "--dangerously-skip-permissions", "--model", model, "--effort", effort,
               "--json-schema", str(SCHEMA_PATH), "--output-format", "json", "-p", prompt]
    else:
        cmd = [
            CLAUDE_BIN, "-p", prompt,
            "--model", model,
            "--effort", effort,
            "--json-schema", SCHEMA_PATH.read_text(encoding="utf-8"),
            "--output-format", "json",
            "--dangerously-skip-permissions",
            "--setting-sources", "project,local",
            "--no-session-persistence",
            "--append-system-prompt", build_system_append(),
        ]
    rc, out, err, _timed_out = run_killable(cmd, timeout_s)
    combined = out + "\n" + err
    (LOGS_DIR / f"{worker}_{task_id}_{int(time.time())}.log").write_text(combined, encoding="utf-8")
    return rc, out, combined


# --------------------------------------------------------------------------- queue / prompts / gates
def satisfied_ids(state: dict[str, Any]) -> set[str]:
    return set(state.get("completed", [])) | set(state.get("waived", {}).keys())


def select_next_task(tasks: list[dict[str, Any]], state: dict[str, Any]) -> dict[str, Any] | None:
    done = satisfied_ids(state)
    skip = done | set(state.get("failed", {}).keys()) | set(state.get("blocked", {}).keys())
    for task in tasks:
        if task["id"] in skip:
            continue
        if all(d in done for d in task.get("deps", [])):
            return task
    return None


def render_prompt(template_name: str, subs: dict[str, str]) -> str:
    text = (PROMPTS_DIR / template_name).read_text(encoding="utf-8")
    for k, v in subs.items():
        text = text.replace(f"{{{{{k}}}}}", v)
    return text


def waiver_context(state: dict[str, Any]) -> str:
    w = state.get("waived", {})
    if not w:
        return ""
    lines = ["\n## Previously WAIVED tasks (metric thresholds missed, pending human review)"]
    for tid, info in w.items():
        lines.append(f"- {tid}: {str(info.get('metrics', ''))[:300]} | proposal: {str(info.get('proposal', ''))[:300]}")
    lines.append("Do not regress these further; if your gate re-checks the same metric, try to recover margin.")
    return "\n".join(lines) + "\n"


def kill_orphan_vivado() -> int:
    """Kill leftover Vivado processes running in this repo (e.g. from a timed-out worker turn)."""
    killed = 0
    for pid_dir in Path("/proc").iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            argv = (pid_dir / "cmdline").read_bytes().decode(errors="replace").split("\0")
            if int(pid_dir.name) == os.getpid() or not any(Path(tok).name == "vivado" for tok in argv[:4]):
                continue
            if Path(os.readlink(pid_dir / "cwd")).resolve() == REPO_ROOT.resolve():
                os.kill(int(pid_dir.name), signal.SIGKILL)
                killed += 1
        except (OSError, ValueError):
            continue
    return killed


def run_gate(gate_cmd: str, task_id: str, log_name: str | None = None) -> tuple[bool, str, str]:
    if kill_orphan_vivado():
        time.sleep(5)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / (log_name or f"gate_{task_id}.log")
    cmd = f"source {VIVADO_SETTINGS} && {gate_cmd}"
    proc = subprocess.run(["bash", "-lc", cmd], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    log_file.write_text(output, encoding="utf-8")
    tail = "\n".join(output.splitlines()[-100:])
    return proc.returncode == 0, tail, output


# --------------------------------------------------------------------------- main loop
def main() -> int:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    protected_hashes = snapshot_protected_hashes()
    state = load_json(STATE_PATH)
    if state.get("started_at") is None:
        state["started_at"] = utc_now_iso()
        save_json(STATE_PATH, state)

    ctrl0 = load_json(CONTROL_PATH)
    worker0 = ctrl0.get("worker", "claude")
    notify("START", f"Orchestrator started. Worker=`{worker0}` model=`{ctrl0.get('default_model')}`. "
                    f"Completed {len(state.get('completed', []))}, waived {len(state.get('waived', {}))}.")
    notified_deadlock = False
    infra_errors = 0

    while True:
        control = load_json(CONTROL_PATH)
        mode = control.get("mode", "RUN").upper()
        if mode == "STOP":
            notify("STOP", "CONTROL.json mode=STOP. Orchestrator exiting.")
            return 0
        if mode == "PAUSE":
            time.sleep(30)
            continue

        state = load_json(STATE_PATH)  # re-read so manual edits take effect live

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            notify("FAIL", f"Protected file integrity violation: {', '.join(violations)}. Orchestrator halted (no auto-restart).")
            return 0

        tasks = yaml.safe_load(WORK_QUEUE_PATH.read_text(encoding="utf-8")).get("tasks", [])
        task = select_next_task(tasks, state)

        if task is None:
            n_done = len(satisfied_ids(state) & {t["id"] for t in tasks})
            if n_done == len(tasks):
                waived = list(state.get("waived", {}).keys())
                notify("DONE", f"All {n_done}/{len(tasks)} tasks finished. Waived pending review: {', '.join(waived) or 'none'}.")
                return 0
            if not notified_deadlock:
                stuck = sorted(set(state.get("failed", {}).keys()) | set(state.get("blocked", {}).keys()))
                notify("BLOCKED", f"No runnable tasks (human unblock needed in ops/STATE.json for: {', '.join(stuck)}). Idling.")
                notified_deadlock = True
            if not sleep_interruptible(60):
                notify("STOP", "CONTROL.json mode=STOP while awaiting human unblock.")
                return 0
            continue
        notified_deadlock = False

        worker = control.get("worker", "claude")
        if not enforce_quota_pacing(state, worker):
            notify("STOP", "CONTROL.json mode=STOP during pacing. Orchestrator exiting.")
            return 0

        tid = task["id"]
        gate_cmd = task["gate"]
        effort = task.get("effort", "medium")
        model = control.get("force_model") or control.get("default_model", "claude-opus-5-5")
        max_retries = int(control.get("max_retries_per_task", 4))
        if task.get("prompt_mode") == "timing":
            timeout_s = int(control.get("worker_timeout_timing_s", control.get("agy_timeout_s", 10800)))
        else:
            timeout_s = int(control.get("worker_timeout_s", control.get("agy_timeout_s", 5400)))
        cooldown_s = int(control.get("cooldown_between_turns_s", 20))
        waiver_min_attempts = int(control.get("waiver_min_attempts", 2))

        state["in_progress"] = tid
        state["last_updated"] = utc_now_iso()
        save_json(STATE_PATH, state)

        attempt = int(state.get("retries", {}).get(tid, 0))
        prev_hint = state.get("last_hints", {}).get(tid, "None")
        gate_log = LOGS_DIR / f"gate_{tid}.log"
        last_tail = gate_log.read_text(encoding="utf-8", errors="replace")[-3500:] if gate_log.is_file() else ""

        common = {"ATTEMPT": str(attempt + 1), "MAX_ATTEMPTS": str(max_retries + 1), "TASK_ID": tid,
                  "TEAM": task.get("team", ""), "SUMMARY": task.get("summary", ""), "GATE_CMD": gate_cmd,
                  "PREV_HINT": prev_hint}
        if task.get("prompt_mode") == "timing":
            prompt = render_prompt("03_timing_closure.md", {**common, "GATE_LOG_TAIL": last_tail or "(no prior gate run)"})
        elif attempt == 0:
            prompt = render_prompt("01_implementer.md", common)
        else:
            prompt = render_prompt("02_verifier_fixer.md", {**common, "ATTEMPT": str(attempt), "GATE_LOG_TAIL": last_tail})
        prompt += waiver_context(state)

        notify("START", f"▶️ `{tid}` attempt {attempt + 1}/{max_retries + 1} — {worker}/{model} effort={effort}, "
                        f"timeout {fmt_dur(timeout_s)}.\n> {task.get('summary', '')[:300]}")
        t0 = time.time()
        rc, w_stdout, w_combined = invoke_worker(worker, prompt, model, effort, timeout_s, tid)
        t_worker = time.time() - t0

        violations = verify_protected_hashes(protected_hashes)
        if violations:
            notify("FAIL", f"Protected file modified during {tid}: {', '.join(violations)}. Orchestrator halted (no auto-restart).")
            return 0

        # ---- usage limit / quota handling (no retry burned) ----
        wait_s: int | None = None
        if worker == "agy":
            if is_agy_quota_error(rc, w_combined):
                wait_s = min(parse_agy_reset_seconds(w_combined) or 900, 900)
        else:
            wait_s = claude_limit_wait(rc, w_stdout, w_combined)
        if wait_s is not None:
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"QUOTA_WAIT {tid} ({wait_s}s, retries preserved)")
            notify("PAUSED", f"⏸️ {worker} usage limit during `{tid}` (rc={rc}). Retry count preserved; sleeping {fmt_dur(wait_s)}.")
            if not sleep_interruptible(wait_s):
                notify("STOP", "CONTROL.json mode=STOP during quota sleep.")
                return 0
            continue

        handoff = parse_handoff(w_stdout)
        timed_out = rc == 124

        # ---- worker infra failure (crash / no handoff, not a timeout): don't burn a retry or a gate run ----
        if not handoff and not timed_out:
            infra_errors += 1
            state["in_progress"] = None
            save_json(STATE_PATH, state)
            tail = w_combined.strip()[-500:]
            append_progress(f"WORKER_ERROR {tid} rc={rc} (#{infra_errors})")
            wait = 600 if infra_errors < 5 else 3600
            notify("WARN" if infra_errors < 5 else "BLOCKED",
                   f"⚠️ {worker} worker returned no handoff for `{tid}` (rc={rc}, consecutive={infra_errors}). Sleeping {fmt_dur(wait)}.\n```{tail}```")
            if not sleep_interruptible(wait):
                return 0
            continue
        infra_errors = 0

        state["total_turns"] = int(state.get("total_turns", 0)) + 1
        summary = str(handoff.get("summary", "")).strip()
        next_hint = str(handoff.get("next_hint", "")).strip()
        proposal = str(handoff.get("waiver_proposal", "") or "").strip()
        if summary or next_hint:
            state.setdefault("last_hints", {})[tid] = f"Prev summary: {summary} | Next hint: {next_hint}"
        if proposal:
            state.setdefault("waiver_proposals", {})[tid] = proposal[:800]

        if handoff.get("needs_human") is True or handoff.get("status") == "BLOCKED":
            reason = str(handoff.get("blocker_reason") or summary or "Agent reported BLOCKED").strip()
            state.setdefault("blocked", {})[tid] = reason[:600]
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"BLOCKED {tid}: {reason[:200]}")
            notify("BLOCKED", f"🛑 `{tid}` needs a human (0 retries wasted).\nReason: {reason[:700]}\nHint: {next_hint[:300]}")
            continue

        # ---- acceptance gate ----
        t1 = time.time()
        passed, tail, gate_out = run_gate(gate_cmd, tid)
        t_gate = time.time() - t1
        metrics = extract_gate_metrics(gate_out)
        timing_note = f"worker {fmt_dur(t_worker)}{' (TIMED OUT)' if timed_out else ''}, gate {fmt_dur(t_gate)}"

        if passed:
            state.setdefault("completed", []).append(tid)
            state.get("last_hints", {}).pop(tid, None)
            state["in_progress"] = None
            state["last_updated"] = utc_now_iso()
            save_json(STATE_PATH, state)
            append_progress(f"PASS {tid} (gate `{gate_cmd}`, rc={rc}, {timing_note})")
            git_checkpoint("auto", tid, summary or task.get("summary", ""))
            n_done = len(satisfied_ids(state) & {t["id"] for t in tasks})
            notify("PASS", f"✅ `{tid}` PASSED `{gate_cmd}` ({timing_note}) — {n_done}/{len(tasks)} done.\n"
                           f"```\n{metrics}\n```\n{summary[:400]}")
        else:
            attempt += 1
            state.setdefault("retries", {})[tid] = attempt
            exhausted = attempt > max_retries
            early_waiver = handoff.get("status") == "WAIVER_PROPOSED" and attempt >= waiver_min_attempts
            notify("FAIL", f"❌ `{tid}` gate FAILED attempt {attempt}/{max_retries + 1} ({timing_note}).\n"
                           f"```\n{metrics}\n```\n{summary[:400]}")

            waivable = exhausted or early_waiver
            if waivable and signoff_only_failure(gate_out) and proposal:
                # Metric-only miss: verify functional bit-exactness before soft-passing.
                notify("INFO", f"`{tid}`: checking `{FUNCTIONAL_GATE}` before granting a metric waiver…")
                f_ok, f_tail, _ = run_gate(FUNCTIONAL_GATE, tid, log_name=f"gate_{tid}_functional_check.log")
                if f_ok:
                    state.setdefault("waived", {})[tid] = {
                        "ts": utc_now_iso(), "attempts": attempt, "metrics": metrics[:800],
                        "proposal": (proposal or next_hint or "(no proposal given)")[:800],
                    }
                    state["in_progress"] = None
                    state["last_updated"] = utc_now_iso()
                    save_json(STATE_PATH, state)
                    append_progress(f"WAIVED {tid} after {attempt} attempts (metrics missed, {FUNCTIONAL_GATE} green). Pending human review.")
                    git_checkpoint("waived", tid, summary or "metric thresholds missed; functional gate green")
                    notify("WAIVED", f"🟡 `{tid}` SOFT-PASSED (pending your review). Functional `{FUNCTIONAL_GATE}` is green; "
                                     f"metric thresholds missed:\n```\n{metrics}\n```\n**Proposed:** {(proposal or next_hint)[:600]}\n"
                                     f"⚠️ Later gates re-checking the same metrics (e.g. gate_t15 LUT ceiling) may fail again. "
                                     f"To reject: move `{tid}` from `waived` to `failed` in ops/STATE.json.")
                    if not sleep_interruptible(cooldown_s):
                        return 0
                    continue
                notify("WARN", f"`{tid}`: waiver refused — `{FUNCTIONAL_GATE}` is NOT green.\n```{f_tail[-600:]}```")

            if exhausted:
                state.setdefault("failed", {})[tid] = tail[-500:]
                state["in_progress"] = None
                save_json(STATE_PATH, state)
                append_progress(f"FAIL {tid} after {max_retries} retries.")
                extra = f"\nWorker proposal: {proposal[:600]}" if proposal else ""
                notify("BLOCKED", f"🛑 `{tid}` failed after {max_retries + 1} attempts and is not waivable "
                                  f"(waivers need a metric-only signoff miss + a worker proposal + green {FUNCTIONAL_GATE}). "
                                  f"Chain paused for inspection.{extra}")
            else:
                save_json(STATE_PATH, state)
                append_progress(f"RETRY {tid} (attempt {attempt}/{max_retries})")

        if not sleep_interruptible(cooldown_s):
            notify("STOP", "CONTROL.json mode=STOP during cooldown.")
            return 0


if __name__ == "__main__":
    sys.exit(main())
