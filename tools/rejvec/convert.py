#!/usr/bin/env python3
"""Convert the leancrypto ML-DSA rejection-loop test vectors to JSON (validation workstream `rejvec`).

Source: Stephan Mueller, leancrypto, ml-dsa/tests/dilithium_*rejection*_vectors_{44,65,87}.h
(announced on pqc-forum, Apr 2025). The C headers hold an array of

    struct dilithium_rejection_testvector {
        uint8_t seed[32]; uint8_t pk[PK]; uint8_t sk[SK]; uint8_t key_hash[32];
        uint8_t msg[32|64]; uint8_t sig_hash[32]; uint8_t sig[SIG];
    };

How leancrypto consumes each family (ml-dsa/tests/dilithium_edge_case_tester.c, non-GENERATE path):
  internal  dilithium_rejection_vectors_*.h          ctx->ml_dsa_internal = 1 : msg is M' (32 B), Sign_internal
  pure      dilithium_pure_rejection_vectors_*.h     no settings              : ML-DSA.Sign, empty context, msg 64 B
  extmu     dilithium_external_mu_rejection_*.h      ctx->external_mu = msg   : msg is mu (64 B)
  prehash   dilithium_prehash_rejection_vectors_*.h  prehash_type = SHAKE256  : HashML-DSA, msg is the
                                                     64-byte SHAKE256 digest PH(M) (leancrypto does not re-hash)
  upstream  dilithium_rejection_upstream_vectors_*.h ACVP draft "known answer tests" table: seed, key_hash,
                                                     msg, sig_hash only (no pk/sk/sig); cross-checked against internal
All signing is deterministic (rng_ctx = NULL -> rnd = 0^32), context = "".
key_hash = SHA-256(pk || sk); sig_hash = SHA-256(sig).

Usage: python3 -I tools/rejvec/convert.py --src <leancrypto checkout> --out golden/vectors/leancrypto
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

FAMILIES = {
    # family: (header template, interface, description)
    "internal": ("dilithium_rejection_vectors_{lvl}.h", "internal",
                 "ML-DSA.Sign_internal; msg = M' (fed as-is to mu = SHAKE256(tr||M'))"),
    "pure": ("dilithium_pure_rejection_vectors_{lvl}.h", "external_pure",
             "ML-DSA.Sign external pure interface, ctx = empty, M' = 0x00||0x00||msg"),
    "extmu": ("dilithium_external_mu_rejection_vectors_{lvl}.h", "external_mu",
              "ExternalMu: msg field is mu (64 B)"),
    "prehash": ("dilithium_prehash_rejection_vectors_{lvl}.h", "external_prehash_shake256",
                "HashML-DSA with SHAKE-256: msg field is PH(M) (64 B digest); "
                "M' = 0x01||0x00||OID(SHAKE-256)||msg"),
    "upstream": ("dilithium_rejection_upstream_vectors_{lvl}.h", "internal",
                 "ACVP draft KAT table (seed, key_hash, msg, sig_hash only); same cases as 'internal'"),
}
LEVELS = {44: "ML-DSA-44", 65: "ML-DSA-65", 87: "ML-DSA-87"}
SHAKE256_OID = "060960864801650304020c"

SCHEMA = {
    "file": "one file per (family, level): leancrypto_<family>_<level>.json",
    "top_level": {
        "schema": "string, 'mcsa-rejvec-v1'",
        "provenance": "{repo, commit, commit_date, file, file_sha256, license_note, announcement, converter}",
        "family": "internal|pure|extmu|prehash|upstream",
        "parameterSet": "ML-DSA-44|ML-DSA-65|ML-DSA-87",
        "interface": "internal | external_pure | external_mu | external_prehash_shake256",
        "deterministic": "true (rnd = 32 zero bytes)",
        "context": "hex string, always '' (empty)",
        "field_mapping": "C struct field -> JSON field",
        "tests": "list of test cases (below)",
    },
    "test_case": {
        "tcId": "int, 1-based index in the C array",
        "seed": "hex, 32 B KeyGen seed xi",
        "pk": "hex (absent for family 'upstream')",
        "sk": "hex (absent for family 'upstream')",
        "key_hash": "hex, SHA-256(pk||sk)",
        "msg": "hex, raw C 'msg' field (meaning depends on interface, see 'msg_role')",
        "msg_role": "M_prime | message | mu | ph_digest",
        "m_prime": "hex, M' fed to mu (internal/pure/prehash); absent for extmu",
        "sig_hash": "hex, SHA-256(sig)",
        "sig": "hex, expected signature (absent for family 'upstream')",
    },
    "how_to_sign_on_hw": {
        "internal": "host: mu = SHAKE256(tr||msg,64); stream mu with ext_mu_mode=1",
        "external_pure": "stream ctx||msg (ctx empty) with ext_mu_mode=0 (on-chip Mu-Gen)",
        "external_mu": "stream msg (=mu) with ext_mu_mode=1",
        "external_prehash_shake256": "host: mu = SHAKE256(tr||m_prime,64); stream mu with ext_mu_mode=1",
    },
}

STRUCT_RE = re.compile(r"\{\s*(?:/\*.*?\*/\s*)?(\.seed\s*=.*?)\n\t\},?\n", re.S)
FIELD_RE = re.compile(r"\.(\w+)\s*=\s*\{([^}]*)\}", re.S)


def parse_header(text: str):
    body = text.split("dilithium_rejection_testvectors[]", 1)[1]
    cases = []
    for m in STRUCT_RE.finditer(body):
        fields = {}
        for f in FIELD_RE.finditer(m.group(1)):
            vals = re.findall(r"0x([0-9a-fA-F]{2})", f.group(2))
            fields[f.group(1)] = bytes(int(v, 16) for v in vals)
        cases.append(fields)
    return cases


def git(src: Path, *args) -> str:
    return subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--src", required=True, help="leancrypto checkout")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    src, out = Path(a.src), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    commit = git(src, "rev-parse", "HEAD")
    cdate = git(src, "log", "-1", "--format=%cI")
    index = []
    for fam, (tmpl, iface, desc) in FAMILIES.items():
        for lvl, pset in LEVELS.items():
            rel = "ml-dsa/tests/" + tmpl.format(lvl=lvl)
            text = (src / rel).read_text()
            raw = parse_header(text)
            assert len(raw) == text.count(".seed"), (rel, len(raw))
            tests = []
            for i, c in enumerate(raw, 1):
                tc = {"tcId": i, "seed": c["seed"].hex()}
                if "pk" in c:
                    tc["pk"] = c["pk"].hex()
                    tc["sk"] = c["sk"].hex()
                    assert hashlib.sha256(c["pk"] + c["sk"]).digest() == c["key_hash"], (rel, i)
                tc["key_hash"] = c["key_hash"].hex()
                tc["msg"] = c["msg"].hex()
                if fam in ("internal", "upstream"):
                    tc["msg_role"] = "M_prime"
                    tc["m_prime"] = c["msg"].hex()
                elif fam == "pure":
                    tc["msg_role"] = "message"
                    tc["m_prime"] = "0000" + c["msg"].hex()
                elif fam == "extmu":
                    tc["msg_role"] = "mu"
                else:
                    tc["msg_role"] = "ph_digest"
                    tc["m_prime"] = "0100" + SHAKE256_OID + c["msg"].hex()
                tc["sig_hash"] = c["sig_hash"].hex()
                if "sig" in c:
                    tc["sig"] = c["sig"].hex()
                    assert hashlib.sha256(c["sig"]).digest() == c["sig_hash"], (rel, i)
                tests.append(tc)
            doc = {
                "schema": "mcsa-rejvec-v1",
                "schema_doc": SCHEMA,
                "provenance": {
                    "repo": "https://github.com/smuellerDD/leancrypto",
                    "commit": commit,
                    "commit_date": cdate,
                    "file": rel,
                    "file_sha256": hashlib.sha256(text.encode()).hexdigest(),
                    "license_note": "leancrypto (C) 2022-2026 Stephan Mueller; dual-licensed, recipient's choice of "
                                    "BSD-3-Clause (LICENSE.bsd) or GPL-2.0 (LICENSE.gplv2). Test data "
                                    "redistributed here under the BSD-3-Clause option with this notice.",
                    "announcement": "https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/CwzlZstSiKM",
                    "converter": "tools/rejvec/convert.py",
                },
                "family": fam,
                "family_description": desc,
                "parameterSet": pset,
                "interface": iface,
                "deterministic": True,
                "rnd": "00" * 32,
                "context": "",
                "field_mapping": {"seed": "seed", "pk": "pk", "sk": "sk", "key_hash": "key_hash",
                                  "msg": "msg (+ derived msg_role, m_prime)", "sig_hash": "sig_hash",
                                  "sig": "sig"},
                "tests": tests,
            }
            name = f"leancrypto_{fam}_{lvl}.json"
            (out / name).write_text(json.dumps(doc, indent=1) + "\n")
            index.append({"file": name, "family": fam, "parameterSet": pset, "interface": iface,
                          "count": len(tests)})
            print(f"{name}: {len(tests)} vectors")
    (out / "index.json").write_text(json.dumps(
        {"schema": "mcsa-rejvec-v1", "leancrypto_commit": commit, "files": index,
         "schema_doc": SCHEMA}, indent=1) + "\n")


if __name__ == "__main__":
    main()
