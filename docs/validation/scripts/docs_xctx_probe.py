#!/usr/bin/env python3
"""docs workstream: cross-context (NUM_CTX=2) timing-interference probe on the current RTL.

Reuses tb/integration/test_dual_ctx_interleave.py unchanged: builds mcsa_core NUM_CTX=2 into
sim_build/docs_dual_ctx and runs cocotb_dual_ctx_sign_verify_concurrent (+ keygen_rho_isolation), with the
test module's LOG_DIR redirected to sim_build/docs_dual_ctx/metrics so the shared logs/ files are not touched.

Usage (host): python3 docs/validation/scripts/docs_xctx_probe.py   -> sim_build/docs_dual_ctx/metrics/*.json
As cocotb MODULE (inside the simulator) this file re-exports the harness tests with LOG_DIR redirected.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
SIM_NAME = "docs_dual_ctx"
METRICS = REPO / "sim_build" / SIM_NAME / "metrics"

from tb.integration import test_dual_ctx_interleave as h  # noqa: E402

if os.environ.get("COCOTB_SIM") or "cocotb" in sys.modules and os.environ.get("TESTCASE"):
    h.LOG_DIR = METRICS
    from tb.integration.test_dual_ctx_interleave import (  # noqa: E402,F401
        cocotb_dual_ctx_sign_verify_concurrent, cocotb_dual_ctx_keygen_rho_isolation)


def main() -> int:
    build, exe, _ = h._build_sim(SIM_NAME)
    METRICS.mkdir(parents=True, exist_ok=True)
    rc = 0
    for tc in ("cocotb_dual_ctx_sign_verify_concurrent", "cocotb_dual_ctx_keygen_rho_isolation"):
        env = os.environ.copy()
        env.update(MODULE="docs_xctx_probe", TESTCASE=tc, COCOTB_SIM="1",
                   PYTHONPATH=f"{Path(__file__).parent}:{REPO}:{env.get('PYTHONPATH', '')}",
                   COCOTB_RESULTS_FILE=str(build / f"results_{tc}.xml"))
        (build / f"results_{tc}.xml").unlink(missing_ok=True)
        r = subprocess.run([str(exe)], env=env, cwd=REPO)
        xml = (build / f"results_{tc}.xml")
        ok = r.returncode == 0 and xml.exists() and "<failure" not in xml.read_text() and "<error" not in xml.read_text()
        print(f"{tc}: {'PASS' if ok else 'FAIL'}", flush=True)
        rc |= 0 if ok else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
