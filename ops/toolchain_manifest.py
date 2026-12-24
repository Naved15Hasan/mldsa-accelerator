#!/usr/bin/env python3
"""Toolchain manifest embedded in every validation result JSON (eval_plan.md §4).

Library use:  from ops.toolchain_manifest import manifest; res["manifest"] = manifest(bitstream=path)
CLI:          python3 ops/toolchain_manifest.py [--bitstream path] [--build-tag NUM_CTX1]
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional

REPO = Path(__file__).resolve().parents[1]
VIVADO_SETTINGS = Path("/mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh")


def _run(cmd, cwd=REPO) -> str:
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"unavailable ({e.__class__.__name__})"


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _place_directive() -> str:
    tcl = (REPO / "vivado/build_bitstream.tcl").read_text(errors="replace")
    m = re.search(r'^set place_dir\s+(.+)$', tcl, re.M)
    return m.group(1).strip() if m else "unknown"


def _untracked_code() -> list:
    out = _run(["git", "status", "--porcelain", "--untracked-files=all"])
    files = [ln[3:] for ln in out.splitlines() if ln.startswith("?? ")]
    skip = ("docs/validation/results/", "docs/validation/status/")
    return sorted(f for f in files if not f.startswith(skip))


def manifest(bitstream: Optional[str] = None, build_tag: str = "") -> Dict[str, object]:
    try:
        import cocotb  # type: ignore
        cocotb_v = cocotb.__version__
    except Exception:  # noqa: BLE001
        cocotb_v = "not installed"
    m: Dict[str, object] = {
        "git_commit": _run(["git", "rev-parse", "HEAD"]),
        "git_dirty": bool(_run(["git", "status", "--porcelain", "--untracked-files=no"])),
        # untracked files outside the result/status folders mean the recorded commit does not hold
        # all the code that produced the result
        "git_untracked_code": _untracked_code(),
        "verilator": _run([os.environ.get("MCSA_VERILATOR", "verilator"), "--version"]),
        "cocotb": cocotb_v,
        "python": sys.version.split()[0],
        "os": f"{platform.system()} {platform.release()} ({platform.platform()})",
        "vivado": "2024.2" if VIVADO_SETTINGS.exists() else "not found",
        "place_directive": _place_directive(),
        "argv": sys.argv,
    }
    if bitstream:
        m["bitstream"] = str(bitstream)
        m["bitstream_sha256"] = _sha256(Path(bitstream))
    if build_tag:
        m["build_tag"] = build_tag
    return m


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--build-tag", default="")
    a = ap.parse_args()
    print(json.dumps(manifest(a.bitstream, a.build_tag), indent=2))
