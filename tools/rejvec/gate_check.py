#!/usr/bin/env python3
"""Final acceptance for gate_val_rejvec (claim C2, simulation half).

Reads golden_check.json, sim_rejection.json and makehint_directed.json, folds in the exemptions
(NORM_CT0 at 65/87 structurally impossible; MAKEHINT unreachable by real data and covered only by the
directed injection test, reported separately), writes "acceptance_final" back into
sim_rejection.json and exits non-zero on any mismatch or uncovered reason.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RES = REPO / "docs/validation/results/rejvec"
OMEGA = {44: 80, 65: 55, 87: 75}


def main() -> None:
    g = json.loads((RES / "golden_check.json").read_text())
    s = json.loads((RES / "sim_rejection.json").read_text())
    mp = RES / "makehint_directed.json"
    m = json.loads(mp.read_text()) if mp.exists() else None
    problems = []
    if g["mismatches"] or g["upstream_vs_internal_errors"]:
        problems.append("golden mismatches")
    if not s["acceptance"]["zero_mismatches"]:
        problems.append("sim mismatches")
    xp = RES / "extref_check.json"
    xr = json.loads(xp.read_text()) if xp.exists() else None
    if xr and xr["total_mismatches"]:
        problems.append("extref mismatches")
    hint_stats = {}
    for lvl in (44, 65, 87):
        atts = [a for c in g["cases"] if c["level"] == lvl for a in c["attempt_detail"]]
        hint_stats[f"ML-DSA-{lvl}"] = {
            "omega": OMEGA[lvl],
            "max_hint_weight_single_poly": max(a.get("hint_weight_max_poly", 0) for a in atts),
            "max_hint_weight_total": max(a.get("hint_weight", 0) for a in atts),
        }
    makehint_ok = bool(m and m["pass"])
    for lvl, v in s["per_level"].items():
        for r in v["missing_reasons"]:
            if r == "MAKEHINT" and makehint_ok:
                continue
            problems.append(f"{lvl}: {r} not hit")
    s["acceptance_final"] = {
        "pass": not problems,
        "problems": problems,
        "vector_reasons_hit": {k: {r: n for r, n in v["reject_counts"].items()} for k, v in s["per_level"].items()},
        "exempt": {k: v["exempt_reasons"] for k, v in s["per_level"].items()},
        "makehint": {
            "hit_by_vectors": False,
            "directed_injection_pass": makehint_ok,
            "directed_cases": (m["passes"], m["ran"]) if m else None,
            "directed_pass_by_mode": m.get("pass_by_mode") if m else None,
            "hint_weight_stats_golden": hint_stats,
            "note": "MAKEHINT exercised only by directed counter/flag injection (makehint_directed.json), not by vectors",
        },
        "interface_gaps": [f"{k} {fam}: {r}=0" + (
                               " (same host_mu_stream hardware path as prehash, which hit it "
                               f"{v['by_family']['prehash']['reject_counts'][r]}x)" if fam == "internal" else "")
                           for k, v in s["per_level"].items()
                           for fam, x in v["by_family"].items() for r, n in x["reject_counts"].items()
                           if n == 0 and r not in v["exempt_reasons"] and r != "MAKEHINT"],
        "kappa_wrap": "not exercised (max final_kappa %d, 16-bit counter)" %
                      max(v["max_final_kappa"] for v in s["per_level"].values()),
        "extref": ({name: {"checked": v["checked"], "skipped": len(v["skipped"]), "mismatches": len(v["mismatches"])}
                    for name, v in xr["impls"].items()} if xr else
                   "not available (golden_check is golden/fips204_ref.py + leancrypto expected outputs only)"),
    }
    (RES / "sim_rejection.json").write_text(json.dumps(s, indent=1) + "\n")
    print(json.dumps(s["acceptance_final"], indent=1))
    sys.exit(0 if not problems else 1)


if __name__ == "__main__":
    main()
