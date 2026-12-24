#!/usr/bin/env python3
"""Negative control for run_xcheck.py: inject faults into one oracle and check the comparator flags them.

Faults (mldsa-native wrapped, one process, 24 cases per level-44 shard):
  sig_corrupt   - flip byte 0 of every produced signature            -> sign.* mismatches
  accept_all    - verify* always returns True                         -> neg_accepted + neg.* mismatches
  keygen_sk     - flip last sk byte                                   -> keygen mismatches
Result: docs/validation/results/xcheck/negative_control.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_xcheck as rx  # noqa: E402


class Faulty:
    def __init__(self, inner, fault):
        self.inner, self.fault, self.name = inner, fault, inner.name

    def supports(self, op):
        return self.inner.supports(op)

    def __getattr__(self, op):
        fn = getattr(self.inner, op)

        def w(*a):
            r = fn(*a)
            if self.fault == "sig_corrupt" and op.startswith("sign") and r:
                return bytes([r[0] ^ 1]) + r[1:]
            if self.fault == "accept_all" and op.startswith("verify"):
                return True
            if self.fault == "keygen_sk" and op == "keygen":
                return r[0], r[1][:-1] + bytes([r[1][-1] ^ 0x80])
            return r
        return w


def main():
    from ops.toolchain_manifest import manifest
    rx._load()
    real = rx._X["mldsa-native"]
    out = {}
    ok = True
    for fault in ("sig_corrupt", "accept_all", "keygen_sk"):
        rx._X["mldsa-native"] = Faulty(real, fault)
        r = rx.run_shard((rx.DEFAULT_SEED, 44, 0, 24))
        st = r["stats"]
        dis = {cls: e["mldsa-native"]["disagree"] for cls, e in st["by_class"].items() if "mldsa-native" in e}
        others = sum(e[n]["disagree"] for e in st["by_class"].values() for n in e if n != "mldsa-native")
        detected = sum(dis.values()) > 0
        if fault == "accept_all":
            detected = detected and st["neg_accepted"].get("mldsa-native", 0) > 0
        out[fault] = {"mismatches_by_class": dis, "neg_accepted": st["neg_accepted"],
                      "other_impl_disagreements": others, "disagreeing_cases": len(r["disagreements"]),
                      "detected": detected}
        ok = ok and detected and others == 0
        print(fault, "detected" if detected else "MISSED", sum(dis.values()), flush=True)
    rx._X["mldsa-native"] = real
    res = {"workstream": "xcheck", "schema": "xcheck.negative_control/1", "manifest": manifest(),
           "verdict": "PASS" if ok else "FAIL", "cases": 24, "level": "ML-DSA-44", "faulty_impl": "mldsa-native",
           "faults": out}
    (rx.OUT / "negative_control.json").write_text(json.dumps(res, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
