#!/usr/bin/env python3
"""Turn a docker_sim_test log into docs/validation/results/docs/docker_sim_test.json (eval_plan.md C9).

The host manifest (ops.toolchain_manifest) is embedded as required by the artifact contract; the toolchain that
actually ran the gates is the container's, so it is recorded separately under "container" (parsed from the log
and from `docker image inspect`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from ops.toolchain_manifest import manifest  # noqa: E402


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def inspect(image: str) -> dict:
    out = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True)
    if out.returncode != 0:
        return {"error": out.stderr.strip()}
    d = json.loads(out.stdout)[0]
    return {"image": image, "id": d["Id"], "size_bytes": d["Size"],
            "size_mb": round(d["Size"] / 1e6, 1), "created": d["Created"],
            "labels": d.get("Config", {}).get("Labels", {})}


def parse(log: str, gates: list[str]) -> dict:
    res: dict = {}
    m = re.search(r"^(Verilator \S+ .*)$", log, re.M)
    res["verilator"] = m.group(1) if m else None
    m = re.search(r"^cocotb (\S+) pytest (\S+) python (\S+)$", log, re.M)
    res["cocotb"], res["pytest"], res["python"] = (m.groups() if m else (None, None, None))
    per_gate = {}
    for g in gates:
        sec = re.search(rf"^=== {g} ===$(.*?)(?=^=== \S+ ===$|\Z)", log, re.M | re.S)
        body = sec.group(1) if sec else ""
        summaries = re.findall(r"^=*\s*(\d+ passed[^\n]*?|\d+ failed[^\n]*?)\s*=*\s*$", body, re.M)
        passed = sum(int(x) for x in re.findall(r"(\d+) passed", " ".join(summaries)))
        failed = sum(int(x) for x in re.findall(r"(\d+) (?:failed|error)", " ".join(summaries)))
        per_gate[g] = {
            "ran": bool(sec),
            "pass": bool(re.search(rf"^=== {g} PASS ===$", log, re.M)) and failed == 0,
            "pytest_summaries": summaries,
            "tests_passed": passed,
            "tests_failed": failed,
        }
    res["gates"] = per_gate
    return res


def cocotb_cases(sim_build: Path) -> dict:
    out = {}
    for xml in sorted(sim_build.glob("*/results*.xml")):
        txt = xml.read_text(errors="replace")
        out[str(xml.relative_to(sim_build))] = {
            "testcases": len(re.findall(r"<testcase\b", txt)),
            "failures": len(re.findall(r"<failure\b", txt)) + len(re.findall(r"<error\b", txt))}
    return out


def archive_image(image: str, outdir: Path) -> None:
    hist = subprocess.run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}\t{{.Size}}", image],
                          capture_output=True, text=True).stdout
    (outdir / "docker_image_history.txt").write_text(hist)
    insp = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True).stdout
    (outdir / "docker_image_inspect.json").write_text(insp)


BEGIN, END = "<!-- BEGIN GENERATED: record_result.py -->", "<!-- END GENERATED: record_result.py -->"


def render_md(out: dict) -> str:
    c = out["container"]
    L = [f"Generated from `docs/validation/results/docs/docker_sim_test.json` ({out['finished_utc']}).", "",
         f"- Image `{c.get('image')}`, ID `{c.get('id')}`, **{c.get('size_mb')} MB** on disk",
         f"- In-container tools: `{c.get('verilator')}`, cocotb {c.get('cocotb')}, pytest {c.get('pytest')}, "
         f"Python {c.get('python')}",
         f"- Wall time of the container run: {out['wall_s']} s (`--cpus {out['cpus']}`)", "",
         "| Gate | Result | pytest passed | pytest failed |", "|---|---|---:|---:|"]
    for g, v in out["gates"].items():
        L.append(f"| {g} | {'PASS' if v['pass'] else 'FAIL'} | {v['tests_passed']} | {v['tests_failed']} |")
    L += ["", "| cocotb results file (in `sim_build/docs_docker`) | testcases | failures |", "|---|---:|---:|"]
    for f, v in out["cocotb_results"].items():
        L.append(f"| {f} | {v['testcases']} | {v['failures']} |")
    L.append(f"| **Overall** | **{'PASS' if out['pass'] else 'FAIL'}** | |")
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--log", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--gates", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sim-build", required=True)
    ap.add_argument("--toolchain-md", default=None)
    ap.add_argument("--cpus", default="4")
    a = ap.parse_args()
    sb = Path(a.sim_build)
    gates = a.gates.split()
    log = Path(a.log).read_text(errors="replace")
    parsed = parse(log, gates)
    cc = cocotb_cases(sb)
    overall = all(v["pass"] for v in parsed["gates"].values()) and bool(cc) and all(v["failures"] == 0 for v in cc.values())
    out = {
        "workstream": "docs",
        "claim": "C9",
        "what": "gate_t03_ntt, gate_t07_packer, gate_t14_wrapper run inside the pinned simulation container "
                "against the repo mounted read-only",
        "pass": overall,
        "container": {**inspect(a.image), **{k: parsed[k] for k in ("verilator", "cocotb", "pytest", "python")}},
        "gates": parsed["gates"],
        "dockerfile_sha256": sha256(REPO / "docker/sim/Dockerfile"),
        "requirements_lock_sha256": sha256(REPO / "docker/sim/requirements.lock"),
        "cocotb_results": cocotb_cases(sb),
        "wall_s": round(float((sb / ".t_end").read_text()) - float((sb / ".t_start").read_text()), 1),
        "cpus": a.cpus,
        "finished_utc": __import__("datetime").datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ"),
        "build_log": "docs/validation/results/docs/docker_sim_build.log.gz (last `make docker_sim_build`; "
                     "a cached rebuild only shows CACHED steps) + docker_image_history.txt / docker_image_inspect.json",
        "log": "docs/validation/results/docs/docker_sim_test.log.gz",
        "log_tail": log.splitlines()[-40:],
        "manifest": manifest(),
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    archive_image(a.image, Path(a.out).parent)
    if a.toolchain_md:
        md = Path(a.toolchain_md)
        t = md.read_text()
        i, j = t.index(BEGIN) + len(BEGIN), t.index(END)
        md.write_text(t[:i] + "\n" + render_md(out) + t[j:])
    print(f"docker_sim_test: {'PASS' if overall else 'FAIL'} -> {a.out}")
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
