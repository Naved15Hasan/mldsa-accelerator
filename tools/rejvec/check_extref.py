#!/usr/bin/env python3
"""Check every leancrypto rejection vector against every external implementation in tools/extref
(KeyGen from seed, deterministic Sign on the vector's interface, Verify).

Output: docs/validation/results/rejvec/extref_check.json
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for p in (REPO, REPO / "tools" / "extref", Path(__file__).resolve().parent):
    sys.path.insert(0, str(p))

from ops.toolchain_manifest import manifest  # noqa: E402
import extref  # noqa: E402
import rejlib  # noqa: E402

OUT = REPO / "docs/validation/results/rejvec/extref_check.json"


def main() -> None:
    selftest = REPO / "docs/validation/results/extref/oracle_selftest.json"
    st = json.loads(selftest.read_text())
    impls = extref.available()
    res = {}
    total_mism = 0
    for name in impls:
        im = extref.get(name)
        caps = im.caps
        r = {"caps": caps, "checked": 0, "skipped": [], "mismatches": []}
        for fam in rejlib.HW_FAMILIES + ["upstream"]:
            for lvl in (44, 65, 87):
                for tc in rejlib.load_family(fam, lvl)["tests"]:
                    tag = f"{fam}_{lvl}_{tc['tcId']}"
                    pk, sk = im.keygen(lvl, bytes.fromhex(tc["seed"]))
                    if hashlib.sha256(pk + sk).hexdigest() != tc["key_hash"]:
                        r["mismatches"].append(tag + " keygen")
                    msg = bytes.fromhex(tc["msg"])
                    if fam in ("internal", "upstream"):
                        meth, sig = "sign_internal", (im.sign_internal(lvl, sk, msg) if caps.get("sign_internal") else None)
                        vf = (lambda s: im.verify_internal(lvl, pk, msg, s)) if caps.get("verify_internal") else None
                    elif fam == "pure":
                        meth, sig = "sign", (im.sign(lvl, sk, msg, b"") if caps.get("sign") else None)
                        vf = (lambda s: im.verify(lvl, pk, msg, b"", s)) if caps.get("verify") else None
                    elif fam == "extmu":
                        meth, sig = "sign_mu", (im.sign_mu(lvl, sk, msg) if caps.get("sign_mu") else None)
                        vf = (lambda s: im.verify_mu(lvl, pk, msg, s)) if caps.get("verify_mu") else None
                    else:  # prehash: msg is already PH(M); M' assembled by convert.py
                        mp = bytes.fromhex(tc["m_prime"])
                        meth, sig = "sign_internal(M'=prehash)", (im.sign_internal(lvl, sk, mp) if caps.get("sign_internal") else None)
                        vf = (lambda s: im.verify_internal(lvl, pk, mp, s)) if caps.get("verify_internal") else None
                    if sig is None:
                        r["skipped"].append(f"{tag} ({meth} not supported/refused)")
                        continue
                    r["checked"] += 1
                    if hashlib.sha256(sig).hexdigest() != tc["sig_hash"]:
                        r["mismatches"].append(tag + " sig")
                    if vf is not None and not vf(sig):
                        r["mismatches"].append(tag + " verify")
        total_mism += len(r["mismatches"])
        res[name] = r
        print(name, r["checked"], "checked,", len(r["skipped"]), "skipped,", len(r["mismatches"]), "mismatches")
    out = {"manifest": manifest(), "extref_selftest_verdict": st.get("verdict"),
           "extref_selftest_commit": st["manifest"]["git_commit"], "impls": res,
           "total_mismatches": total_mism}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    sys.exit(1 if total_mism else 0)


if __name__ == "__main__":
    main()
