#!/usr/bin/env python3
"""Board conformance runner: every NIST ACVP + C2SP Wycheproof ML-DSA vector through the real host path.

Validation workstream ``board_conf`` (eval_plan.md claim C1, board half).

Each vector goes over the 3 Mbps UART-AXI bridge through ``host/demo_cli.py:McsaBoardDriver``,
the same host path a user of the board would use, and the result is checked bit-exact
(KeyGen pk+sk, Sign signature) or against the expected accept/reject (Verify).

The host-side dispatch is a synchronous port of ``hw_sign`` / ``hw_verify`` in
``tb/integration/test_full_acvp_wycheproof.py`` (the t12 simulation harness), with the same branch
order and the same host pre-checks:

* externalMu: the 64-byte mu goes into Mu-Gen with ext_mu_mode=1 (Verify: no HASH_TR).
* internal interface: tr is read back from the board, mu = H(tr || M) is computed on the host
  (golden model) and supplied with ext_mu_mode=1.
* preHash: tr is read back, M' = 1 || |ctx| || ctx || OID || PH(M) is built on the host, mu is computed
  on the host and supplied with ext_mu_mode=1.
* external/pure: ctx || M is streamed into the on-chip Mu-Gen (ext_mu_mode=0, ctx_len), which builds
  M' and hashes it on the board.
* hedged: rnd written to META_RND_POLY before Mu-Gen; deterministic writes nothing (rnd = 0^32 inside).

The per-vector ``mu_source`` field says whether the board's Mu-Gen hashed the message ("hw_mugen")
or the host supplied mu ("host_ref" / "vector").

Every KeyGen / Sign / Verify job runs Cold-A: all inputs are loaded first, then the Matrix-A rho tag is
invalidated (``bench_cold_warm.invalidate_mat_a``), then the job starts, and ``cache_hit == 0`` is
asserted and recorded.

Vectors the hardware interface cannot express are rejected by the host pre-checks before the board is
touched (ctx > 255 bytes, wrong pk/sk/sig length). The sim harness applies the identical pre-checks (it
does not skip them either); they are listed by (file, tcId) with the reason in the result JSON and are
not counted as hardware-verified.

Checkpointing: one fsync'ed JSONL line per vector in ``<out>.partial.jsonl``, bound to the bitstream
SHA-256; a restart skips vectors already recorded.

Usage:
  python3 host/board_vector_runner.py --build numctx1 --bitstream vivado/output/..._numctx1.bit
  python3 host/board_vector_runner.py --build numctx2 --bitstream vivado/output/....bit
  python3 host/board_vector_runner.py --check  [--require-builds numctx1,numctx2]   # gate, no board
Options: --limit-per-group N (smoke), --only SUITE[,SUITE], --port, --ctx.

Seeded Wycheproof suite (``--seed``, separate results, the default suites above are unchanged):
  wp_sign_seed: mldsa_{44,65,87}_sign_seed_test.json (287 vectors). Per vector, Cold-A: the 32-byte
  privateSeed xi is written to META_XI_POLY and KeyGen runs ON THE HARDWARE; pk and sk are read back and
  compared with the group publicKey / golden KeyGen_internal(xi). Then the hardware-derived sk is
  strict-unpacked and Sign runs (deterministic, as the noseed path), the signature is compared bit-exact
  and self-verified on the hardware. Seed length != 32 B or ctx > 255 B -> host pre-check reject (no
  board contact), same host_reject convention as the noseed suite.
  python3 host/board_vector_runner.py --seed --build numctx1 [--ctx 1]   -> conformance_seed_<tag>.json
  python3 host/board_vector_runner.py --check-seed [--require-tags numctx1,numctx2,numctx2_ctx1]
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from golden import fips204_ref as ref  # noqa: E402

ACVP_DIR = REPO / "golden" / "vectors" / "acvp"
WP_DIR = REPO / "golden" / "vectors" / "wycheproof"
RES_DIR = REPO / "docs" / "validation" / "results" / "board_conf"
BITS = {
    "numctx1": REPO / "vivado" / "output" / "mcsa_lite_v2_nexys_a7_100t_numctx1.bit",
    "numctx2": REPO / "vivado" / "output" / "mcsa_lite_v2_nexys_a7_100t.bit",
}
EXPECTED_NUM_CTX = {"numctx1": 1, "numctx2": 2}
EXPECTED_COUNTS = {"acvp_keygen": 75, "acvp_sigver": 180, "acvp_siggen": 360, "wp_verify": 631, "wp_sign": 220}
SUITES = tuple(EXPECTED_COUNTS)
# Seeded Wycheproof suite: deliberately NOT in EXPECTED_COUNTS / SUITES (own mode, own result files).
SEED_COUNTS = {"wp_sign_seed": 287}
SEED_SUITES = tuple(SEED_COUNTS)
ALL_SUITES = SUITES + SEED_SUITES
BANK_MAT_A = 0


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# =============================================================================
# Vector enumeration (same files, same order, same field handling as the t12 sim harness)
# =============================================================================
def iter_vectors(suites: Tuple[str, ...]) -> Iterator[Dict[str, Any]]:
    if "acvp_keygen" in suites:
        data = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text())
        for g in data["testGroups"]:
            for tc in g["tests"]:
                yield {"suite": "acvp_keygen", "file": "ML-DSA-keyGen-FIPS204.json", "tgId": g["tgId"],
                       "tcId": tc["tcId"], "param": g["parameterSet"], "tc": tc, "g": g}
    if "acvp_sigver" in suites:
        data = json.loads((ACVP_DIR / "ML-DSA-sigVer-FIPS204.json").read_text())
        for g in data["testGroups"]:
            for tc in g["tests"]:
                yield {"suite": "acvp_sigver", "file": "ML-DSA-sigVer-FIPS204.json", "tgId": g["tgId"],
                       "tcId": tc["tcId"], "param": g["parameterSet"], "tc": tc, "g": g}
    if "acvp_siggen" in suites:
        data = json.loads((ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text())
        for g in data["testGroups"]:
            for tc in g["tests"]:
                yield {"suite": "acvp_siggen", "file": "ML-DSA-sigGen-FIPS204.json", "tgId": g["tgId"],
                       "tcId": tc["tcId"], "param": g["parameterSet"], "tc": tc, "g": g}
    if "wp_verify" in suites:
        for lvl in (44, 65, 87):
            fn = f"mldsa_{lvl}_verify_test.json"
            data = json.loads((WP_DIR / fn).read_text())
            for gi, g in enumerate(data["testGroups"]):
                for tc in g["tests"]:
                    yield {"suite": "wp_verify", "file": fn, "tgId": gi, "tcId": tc["tcId"],
                           "param": data["algorithm"], "tc": tc, "g": g}
    if "wp_sign" in suites:
        for lvl in (44, 65, 87):
            fn = f"mldsa_{lvl}_sign_noseed_test.json"
            data = json.loads((WP_DIR / fn).read_text())
            for gi, g in enumerate(data["testGroups"]):
                for tc in g["tests"]:
                    yield {"suite": "wp_sign", "file": fn, "tgId": gi, "tcId": tc["tcId"],
                           "param": data["algorithm"], "tc": tc, "g": g}
    if "wp_sign_seed" in suites:
        for lvl in (44, 65, 87):
            fn = f"mldsa_{lvl}_sign_seed_test.json"
            data = json.loads((WP_DIR / fn).read_text())
            for gi, g in enumerate(data["testGroups"]):
                for tc in g["tests"]:
                    yield {"suite": "wp_sign_seed", "file": fn, "tgId": gi, "tcId": tc["tcId"],
                           "param": data["algorithm"], "tc": tc, "g": g}


def vkey(v: Dict[str, Any]) -> str:
    return f"{v['suite']}|{v['file']}|{v['tcId']}"


# =============================================================================
# Board-side ports of hw_sign / hw_verify (tb/integration/test_full_acvp_wycheproof.py)
# =============================================================================
class Runner:
    def __init__(self, drv, d) -> None:
        self.drv = drv
        self.d = d  # host.demo_cli module

    # --- Cold-A helpers -------------------------------------------------------------
    def invalidate_mat_a(self) -> None:
        """Same as host/bench_cold_warm.py: one host write into BANK_MAT_A clears the rho tag."""
        self.drv.host_write_bytes(BANK_MAT_A, 0, b"\x00" * 8)

    def _job(self, op: str, lvl: int, hedged: bool) -> Dict[str, Any]:
        self.invalidate_mat_a()
        st, hpm = self.drv.run_job(op, lvl, hedged=hedged, ext_mu=True)
        return {"verify_valid": bool(st.verify_valid), "cache_hit": int(st.cache_hit),
                "final_kappa": int(st.final_kappa), "total_cyc": int(hpm["total_cyc"]),
                "spec_hits": int(hpm["spec_hits"]), "ntt_busy": int(hpm["ntt_busy"]),
                "pwm_busy": int(hpm["pwm_busy"])}

    def _feed_mu(self, *, iface: str, prehash: str, ext_mu: bool, msg: bytes, ctx: bytes, mu: bytes,
                 hash_alg: Optional[str]) -> str:
        d, drv = self.d, self.drv
        if ext_mu:
            drv.stream_mu_gen(mu, ext_mu_mode=1)
            return "vector"
        if iface == "internal":
            tr = drv.host_read_bytes(d.BANK_META, d.META_TR_POLY, 64)
            drv.stream_mu_gen(ref.compute_mu(tr, msg), ext_mu_mode=1)
            return "host_ref"
        if prehash == "preHash":
            tr = drv.host_read_bytes(d.BANK_META, d.META_TR_POLY, 64)
            m_prime = ref.build_prehash_m_prime(msg, hash_alg or "none", ctx)
            drv.stream_mu_gen(ref.compute_mu(tr, m_prime), ext_mu_mode=1)
            return "host_ref"
        drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
        return "hw_mugen"

    def hw_verify(self, p, pk: bytes, sig: bytes, *, iface: str, prehash: str, ext_mu: bool,
                  msg: bytes = b"", ctx: bytes = b"", mu: bytes = b"", hash_alg: Optional[str] = None
                  ) -> Dict[str, Any]:
        lvl = int(p.name.split("-")[-1])
        if len(ctx) > 255:
            return {"got": False, "reject_path": "host_precheck", "reject_reason": f"ctx length {len(ctx)} > 255"}
        if len(pk) != p.pk_bytes:
            return {"got": False, "reject_path": "host_precheck",
                    "reject_reason": f"pk length {len(pk)} != {p.pk_bytes}"}
        if len(sig) != p.sig_bytes:
            return {"got": False, "reject_path": "host_precheck",
                    "reject_reason": f"sig length {len(sig)} != {p.sig_bytes}"}
        ok_decode = self.drv.unpack_pk_and_sig_for_verify(pk, sig, p, compute_tr=(not ext_mu))
        if not ok_decode:
            return {"got": False, "reject_path": "hw_hint_decode", "reject_reason": "AUX_OP_HINT_UNPACK poly_fail"}
        mu_source = self._feed_mu(iface=iface, prehash=prehash, ext_mu=ext_mu, msg=msg, ctx=ctx, mu=mu,
                                  hash_alg=hash_alg)
        job = self._job("verify", lvl, hedged=False)
        out = {"got": job["verify_valid"], "mu_source": mu_source, **job}
        if not job["verify_valid"]:
            out["reject_path"] = "hw_verify_job"
        return out

    def hw_sign(self, p, sk: bytes, rnd: bytes, *, deterministic: bool, iface: str, prehash: str, ext_mu: bool,
                msg: bytes = b"", ctx: bytes = b"", mu: bytes = b"", hash_alg: Optional[str] = None
                ) -> Dict[str, Any]:
        d, drv = self.d, self.drv
        lvl = int(p.name.split("-")[-1])
        if len(ctx) > 255:
            return {"sig": None, "reject_path": "host_precheck", "reject_reason": f"ctx length {len(ctx)} > 255"}
        if len(sk) != p.sk_bytes:
            return {"sig": None, "reject_path": "host_precheck",
                    "reject_reason": f"sk length {len(sk)} != {p.sk_bytes}"}
        if not drv.unpack_sk(sk, p, strict=1):
            return {"sig": None, "reject_path": "hw_strict_unpack", "reject_reason": "packer_8mode strict=1 poly_fail"}
        if not deterministic:
            drv.host_write_bytes(d.BANK_META, d.META_RND_POLY, rnd)
        mu_source = self._feed_mu(iface=iface, prehash=prehash, ext_mu=ext_mu, msg=msg, ctx=ctx, mu=mu,
                                  hash_alg=hash_alg)
        job = self._job("sign", lvl, hedged=not deterministic)
        sig = drv.pack_sig(p)
        job["attempts"] = job["final_kappa"] // p.l + 1
        job["hint_beats"] = len(drv.last_hint_beats)
        return {"sig": sig, "mu_source": mu_source, **job}

    # --- per-suite vector execution ----------------------------------------------------
    def run_vector(self, v: Dict[str, Any]) -> Dict[str, Any]:
        d, drv = self.d, self.drv
        suite, tc, g = v["suite"], v["tc"], v["g"]
        p = ref.get_params(v["param"])
        lvl = int(p.name.split("-")[-1])
        rec: Dict[str, Any] = {"suite": suite, "file": v["file"], "tgId": v["tgId"], "tcId": v["tcId"],
                               "param": p.name}
        t0 = time.perf_counter_ns()

        if suite == "acvp_keygen":
            rec.update(op="keygen")
            drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, bytes.fromhex(tc["seed"]))
            job = self._job("keygen", lvl, hedged=False)
            pk_got, sk_got = drv.pack_pk(p), drv.pack_sk(p)
            pk_ok = pk_got == bytes.fromhex(tc["pk"])
            sk_ok = sk_got == bytes.fromhex(tc["sk"])
            rec.update(job, expected="pk+sk", pk_match=pk_ok, sk_match=sk_ok,
                       pk_sha256=sha256_hex(pk_got), sk_sha256=sha256_hex(sk_got))
            rec["outcome"] = "pass" if (pk_ok and sk_ok and job["cache_hit"] == 0 and job["final_kappa"] == 0) \
                else "mismatch"

        elif suite in ("acvp_sigver", "wp_verify"):
            if suite == "acvp_sigver":
                iface, prehash, ext_mu = g["signatureInterface"], g["preHash"], bool(g["externalMu"])
                pk = bytes.fromhex(tc["pk"])
                sig = bytes.fromhex(tc["signature"])
                expected = bool(tc["testPassed"])
                msg = bytes.fromhex(tc.get("message", ""))
                ctx = bytes.fromhex(tc.get("context", ""))
                mu = bytes.fromhex(tc.get("mu", ""))
                hash_alg = tc.get("hashAlg") if prehash == "preHash" else None
                rec["reason"] = tc.get("reason")
            else:
                iface, prehash, ext_mu = "external", "pure", False
                pk = bytes.fromhex(g["publicKey"])
                sig = bytes.fromhex(tc["sig"])
                msg = bytes.fromhex(tc["msg"])
                ctx = bytes.fromhex(tc.get("ctx", ""))
                mu, hash_alg = b"", None
                expected = tc["result"] == "valid"
                rec["flags"] = tc.get("flags", [])
                rec["wp_result"] = tc["result"]
            rec.update(op="verify", iface=iface, prehash=prehash, ext_mu=ext_mu, hash_alg=hash_alg,
                       msg_len=len(msg), ctx_len=len(ctx), expected=expected)
            r = self.hw_verify(p, pk, sig, iface=iface, prehash=prehash, ext_mu=ext_mu, msg=msg, ctx=ctx, mu=mu,
                               hash_alg=hash_alg)
            rec.update(r)
            ok = (r["got"] is expected) and r.get("cache_hit", 0) == 0
            if not ok:
                rec["outcome"] = "mismatch"
            elif r.get("reject_path") == "host_precheck":
                rec["outcome"] = "host_reject"
            else:
                rec["outcome"] = "pass"

        elif suite == "wp_sign_seed":
            self._run_seed(v, p, lvl, rec)

        elif suite in ("acvp_siggen", "wp_sign"):
            if suite == "acvp_siggen":
                deterministic = bool(g["deterministic"])
                iface, prehash, ext_mu = g["signatureInterface"], g["preHash"], bool(g["externalMu"])
                sk = bytes.fromhex(tc["sk"])
                sig_exp: Optional[bytes] = bytes.fromhex(tc["signature"])
                rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
                msg = bytes.fromhex(tc.get("message", ""))
                ctx = bytes.fromhex(tc.get("context", ""))
                mu = bytes.fromhex(tc.get("mu", ""))
                hash_alg = tc.get("hashAlg") if prehash == "preHash" else None
                expected_valid = True
                pk = b""
            else:
                flags = set(tc.get("flags", []))
                is_internal = "Internal" in flags
                deterministic = "rnd" not in tc
                iface, prehash, ext_mu = ("internal" if is_internal else "external"), "pure", is_internal
                sk = bytes.fromhex(g["privateKey"])
                pk = bytes.fromhex(g.get("publicKey") or "")
                rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
                msg = bytes.fromhex(tc.get("msg", ""))
                ctx = bytes.fromhex(tc.get("ctx", ""))
                mu = bytes.fromhex(tc.get("mu", ""))
                hash_alg = None
                expected_valid = tc["result"] == "valid"
                sig_exp = bytes.fromhex(tc["sig"]) if expected_valid else None
                rec["flags"] = sorted(flags)
                rec["wp_result"] = tc["result"]
            rec.update(op="sign", iface=iface, prehash=prehash, ext_mu=ext_mu, hash_alg=hash_alg,
                       deterministic=deterministic, msg_len=len(msg), ctx_len=len(ctx),
                       expected=("sig" if expected_valid else "reject"))
            r = self.hw_sign(p, sk, rnd, deterministic=deterministic, iface=iface, prehash=prehash, ext_mu=ext_mu,
                             msg=msg, ctx=ctx, mu=mu, hash_alg=hash_alg)
            sig_got = r.pop("sig")
            rec.update(r)
            if expected_valid:
                if sig_got is None:
                    rec["outcome"] = "mismatch"
                else:
                    rec["sig_sha256"] = sha256_hex(sig_got)
                    match = sig_got == sig_exp
                    rec["sig_match"] = match
                    if not match:
                        # Localise the difference (c_tilde / z / h) for the root-cause note.
                        ct = p.c_tilde_bytes
                        zb = 32 * p.gamma1_bits * p.l
                        rec["diff_fields"] = [name for name, a, b in (
                            ("c_tilde", 0, ct), ("z", ct, ct + zb), ("h", ct + zb, len(sig_exp)))
                            if sig_got[a:b] != sig_exp[a:b]]
                        rec["sig_got_hex"] = sig_got.hex()
                    ok = match and r.get("cache_hit", 0) == 0
                    if ok and pk:
                        # Mirror the sim: verify the produced signature on the hardware too (Cold-A).
                        rv = self.hw_verify(p, pk, sig_got, iface=iface, prehash="pure", ext_mu=ext_mu,
                                            msg=msg, ctx=ctx, mu=mu)
                        rec["self_verify"] = {k: rv.get(k) for k in ("got", "cache_hit", "total_cyc", "reject_path")}
                        ok = rv["got"] is True and rv.get("cache_hit", 0) == 0
                    rec["outcome"] = "pass" if ok else "mismatch"
            else:
                if sig_got is not None:
                    rec["outcome"] = "mismatch"
                    rec["sig_got_hex"] = sig_got.hex()
                elif r.get("reject_path") == "host_precheck":
                    rec["outcome"] = "host_reject"
                else:
                    rec["outcome"] = "pass"
        else:
            raise ValueError(suite)

        rec["e2e_s"] = round((time.perf_counter_ns() - t0) / 1e9, 4)
        return rec

    def _run_seed(self, v: Dict[str, Any], p, lvl: int, rec: Dict[str, Any]) -> None:
        """wp_sign_seed: hardware KeyGen(xi) -> compare pk/sk -> Sign with the hardware-derived sk."""
        d, drv = self.d, self.drv
        tc, g = v["tc"], v["g"]
        flags = set(tc.get("flags", []))
        is_internal = "Internal" in flags
        deterministic = "rnd" not in tc
        iface, ext_mu = ("internal" if is_internal else "external"), is_internal
        xi = bytes.fromhex(g["privateSeed"])
        pk_exp = bytes.fromhex(g.get("publicKey") or "")
        rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
        msg = bytes.fromhex(tc.get("msg", ""))
        ctx = bytes.fromhex(tc.get("ctx", ""))
        mu = bytes.fromhex(tc.get("mu", ""))
        expected_valid = tc["result"] == "valid"
        sig_exp = bytes.fromhex(tc["sig"]) if expected_valid else None
        rec.update(op="keygen+sign", iface=iface, prehash="pure", ext_mu=ext_mu, deterministic=deterministic,
                   msg_len=len(msg), ctx_len=len(ctx), seed_len=len(xi), flags=sorted(flags),
                   wp_result=tc["result"], expected=("pk+sk+sig" if expected_valid else "reject"))
        # Host pre-checks first (no board contact): fixed 32-byte META_XI_POLY slot, 8-bit ctx_len.
        pre = None
        if len(xi) != 32:
            pre = f"privateSeed length {len(xi)} != 32"
        elif len(ctx) > 255:
            pre = f"ctx length {len(ctx)} > 255"
        if pre is not None:
            rec.update(reject_path="host_precheck", reject_reason=pre)
            rec["outcome"] = "mismatch" if expected_valid else "host_reject"
            return
        # 1. KeyGen on the hardware (Cold-A).
        pk_gold, sk_gold = ref.keygen_internal(xi, p)
        drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, xi)
        kj = self._job("keygen", lvl, hedged=False)
        pk_hw, sk_hw = drv.pack_pk(p), drv.pack_sk(p)
        kg = dict(kj, pk_match=(pk_hw == pk_exp), pk_match_golden=(pk_hw == pk_gold),
                  sk_match_golden=(sk_hw == sk_gold), golden_pk_eq_vector=(pk_gold == pk_exp),
                  pk_sha256=sha256_hex(pk_hw), sk_sha256=sha256_hex(sk_hw))
        rec["keygen"] = kg
        kg_ok = (kg["pk_match"] and kg["pk_match_golden"] and kg["sk_match_golden"]
                 and kj["cache_hit"] == 0 and kj["final_kappa"] == 0)
        # 2. Sign with the hardware-derived sk (strict unpack, Cold-A), as the noseed path.
        r = self.hw_sign(p, sk_hw, rnd, deterministic=deterministic, iface=iface, prehash="pure", ext_mu=ext_mu,
                         msg=msg, ctx=ctx, mu=mu)
        sig_got = r.pop("sig")
        rec.update(r)
        if not expected_valid:
            # Only reachable for an invalid vector the host pre-check does not catch (none in the files).
            if sig_got is not None:
                rec["sig_got_hex"] = sig_got.hex()
            rec["outcome"] = "pass" if (sig_got is None and kg_ok) else "mismatch"
            return
        if sig_got is None:
            rec["outcome"] = "mismatch"
            return
        rec["sig_sha256"] = sha256_hex(sig_got)
        match = sig_got == sig_exp
        rec["sig_match"] = match
        if not match:
            ct = p.c_tilde_bytes
            zb = 32 * p.gamma1_bits * p.l
            rec["diff_fields"] = [name for name, a, b in (
                ("c_tilde", 0, ct), ("z", ct, ct + zb), ("h", ct + zb, len(sig_exp)))
                if sig_got[a:b] != sig_exp[a:b]]
            rec["sig_got_hex"] = sig_got.hex()
        ok = kg_ok and match and r.get("cache_hit", 0) == 0
        if ok:
            rv = self.hw_verify(p, pk_hw, sig_got, iface=iface, prehash="pure", ext_mu=ext_mu,
                                msg=msg, ctx=ctx, mu=mu)
            rec["self_verify"] = {k: rv.get(k) for k in ("got", "cache_hit", "total_cyc", "reject_path")}
            ok = rv["got"] is True and rv.get("cache_hit", 0) == 0
        if not kg_ok:
            rec["diff_fields"] = (rec.get("diff_fields") or []) + [
                n for n, k in (("pk", "pk_match"), ("pk_golden", "pk_match_golden"), ("sk", "sk_match_golden"))
                if not kg[k]]
        rec["outcome"] = "pass" if ok else "mismatch"


# =============================================================================
# Board session / checkpointing
# =============================================================================
def open_board(port: Optional[str], baud: int, ctx: int):
    from host import demo_cli as d
    port = port or d.find_digilent_port(baud)
    ser = d.open_serial(port, baud, timeout=2.0)
    ser.reset_input_buffer()
    cl = d.UartAxiClient(ser)
    drv0 = d.McsaBoardDriver(cl)
    drv0.reset_and_check()
    num_ctx = d.read_num_ctx(cl)
    drv = drv0 if ctx == 0 else d.McsaBoardDriver(cl.for_ctx(ctx))
    if ctx != 0:
        drv.reset_and_check()
    return d, ser, drv, num_ctx, port


def load_checkpoint(path: Path, bit_sha: str) -> Dict[str, Dict[str, Any]]:
    done: Dict[str, Dict[str, Any]] = {}
    if not path.exists():
        return done
    with open(path) as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue  # torn last line after a kill
            if i == 0 or r.get("_header"):
                if r.get("bitstream_sha256") != bit_sha:
                    raise SystemExit(f"checkpoint {path} was made with bitstream {r.get('bitstream_sha256')}, "
                                     f"current is {bit_sha}: refusing to resume (move it away to restart)")
                continue
            done[r["key"]] = r
    return done


def summarize(records: List[Dict[str, Any]], expected_total: Optional[int]) -> Dict[str, Any]:
    tot: Dict[str, Any] = {"vectors": len(records)}
    for o in ("pass", "mismatch", "host_reject", "error"):
        tot[o] = sum(1 for r in records if r["outcome"] == o)
    per_suite: Dict[str, Dict[str, int]] = {}
    for r in records:
        s = per_suite.setdefault(r["suite"], {"vectors": 0, "pass": 0, "mismatch": 0, "host_reject": 0, "error": 0})
        s["vectors"] += 1
        s[r["outcome"]] += 1
    tot["per_suite"] = per_suite
    paths: Dict[str, int] = {}
    for r in records:
        rp = r.get("reject_path")
        if rp and r["outcome"] in ("pass", "host_reject"):
            paths[rp] = paths.get(rp, 0) + 1
    tot["expected_reject_paths"] = paths
    hw_jobs = [r for r in records if "cache_hit" in r]
    tot["hw_jobs"] = len(hw_jobs)
    tot["hw_jobs_cache_hit_nonzero"] = sum(1 for r in hw_jobs if r["cache_hit"] != 0)
    kg_nested = [r["keygen"] for r in records if isinstance(r.get("keygen"), dict)]
    if kg_nested:  # wp_sign_seed: hardware KeyGen job per vector, recorded under rec["keygen"]
        tot["keygen_jobs"] = len(kg_nested)
        tot["keygen_cache_hit_nonzero"] = sum(1 for k in kg_nested if k["cache_hit"] != 0)
        tot["hw_jobs_cache_hit_nonzero"] += tot["keygen_cache_hit_nonzero"]
        tot["keygen_pk_match"] = sum(1 for k in kg_nested if k["pk_match"] and k["pk_match_golden"])
        tot["keygen_sk_match"] = sum(1 for k in kg_nested if k["sk_match_golden"])
        tot["sign_sig_match"] = sum(1 for r in records if r.get("sig_match") is True)
        cyc_kg: Dict[str, List[int]] = {}
        for r in records:
            if r["outcome"] == "pass" and isinstance(r.get("keygen"), dict):
                cyc_kg.setdefault(f"keygen/{r['param']}", []).append(r["keygen"]["total_cyc"])
    tot["self_verify_jobs"] = sum(1 for r in records if "self_verify" in r)
    tot["mu_source"] = {}
    for r in records:
        if "mu_source" in r:
            tot["mu_source"][r["mu_source"]] = tot["mu_source"].get(r["mu_source"], 0) + 1
    tot["e2e_s_total"] = round(sum(r.get("e2e_s", 0.0) for r in records), 1)
    if expected_total is not None:
        tot["expected_vectors"] = expected_total
        tot["complete"] = len(records) == expected_total
    # cycles summary per (op, level), CORE boundary (HPM total_cyc, Cold-A)
    cyc: Dict[str, Dict[str, Any]] = {}
    for r in records:
        if r["outcome"] == "pass" and "total_cyc" in r and (
                r.get("op") in ("keygen", "sign") or (r.get("op") == "verify" and r.get("got") is True)):
            k = f"{r['op']}/{r['param']}"
            cyc.setdefault(k, []).append(r["total_cyc"])
        elif r["outcome"] == "pass" and "total_cyc" in r and r.get("op") == "keygen+sign":
            cyc.setdefault(f"sign/{r['param']}", []).append(r["total_cyc"])
    if kg_nested:
        cyc.update(cyc_kg)
    tot["core_cycles_cold_a"] = {k: {"n": len(v), "min": min(v), "max": max(v), "mean": round(sum(v) / len(v), 1)}
                                 for k, v in sorted(cyc.items())}
    return tot


def seed_sources() -> List[Dict[str, str]]:
    return [{"file": f"golden/vectors/wycheproof/{fn}",
             "url": f"https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/{fn}",
             "sha256": sha256_file(WP_DIR / fn)} for fn in (f"mldsa_{l}_sign_seed_test.json" for l in (44, 65, 87))]


def finalize(build: str, bit: Path, ckpt: Path, out_json: Path, extra: Dict[str, Any], full: bool,
             seed: bool = False) -> Dict[str, Any]:
    from ops.toolchain_manifest import manifest
    bit_sha = sha256_file(bit)
    done = load_checkpoint(ckpt, bit_sha)
    records = list(done.values())
    counts = SEED_COUNTS if seed else EXPECTED_COUNTS
    n_all = sum(counts.values())
    n_exp = n_all if full else None
    totals = summarize(records, n_exp)
    not_expressible = [{"suite": r["suite"], "file": r["file"], "tcId": r["tcId"], "flags": r.get("flags"),
                        "reason": r.get("reject_reason")} for r in records if r["outcome"] == "host_reject"]
    mismatches = [{k: r.get(k) for k in ("suite", "file", "tcId", "outcome", "diff_fields", "error", "got",
                                          "expected", "keygen")} for r in records if r["outcome"] in ("mismatch", "error")]
    res = {
        "workstream": "board_conf_seed" if seed else "board_conf",
        "claim": "C1 (board half)" + (": C2SP Wycheproof sign_seed (hardware KeyGen from privateSeed, then "
                                      "Sign with the hardware-derived key)" if seed else ""),
        "build": build,
        "bitstream": str(bit),
        "bitstream_sha256": bit_sha,
        "boundary": "CORE (HPM total_cyc, 150 MHz, Cold-A); e2e_s = host perf_counter around the whole vector (E2E)",
        "host_path": "host/demo_cli.py McsaBoardDriver over 3 Mbps UART-AXI; dispatch ported from "
                     "tb/integration/test_full_acvp_wycheproof.py hw_sign/hw_verify",
        "cold_a": "invalidate_mat_a (host write BANK_MAT_A poly 0 word 0) after all inputs are loaded, before "
                  "every KeyGen/Sign/Verify job; cache_hit==0 asserted on every job",
        "not_expressible_note": "Vectors with ctx > 255 B or wrong pk/sk/sig length cannot be put on the hardware "
                                "interface (8-bit ctx_len, fixed-size BRAM slots). They are rejected by the host "
                                "pre-check, exactly as in the t12 sim harness (which also does not skip them); the "
                                "expected result for all of them is reject, and they are not counted as "
                                "hardware-verified.",
        "mu_source_note": "hw_mugen: board Mu-Gen hashed ctx||msg (external/pure). host_ref: internal-interface or "
                          "preHash vector, mu computed on the host from tr read back from the board (same as the "
                          "sim harness). vector: externalMu / Wycheproof Internal, mu taken from the vector.",
        **extra,
        **({"vector_sources": seed_sources()} if seed else {}),
        "totals": totals,
        "acceptance": {"criterion": f"0 mismatches, 0 errors, all {n_all} vectors, cache_hit==0 on every job"
                                    + (" (KeyGen and Sign), hardware pk/sk == vector/golden" if seed else ""),
                       "met": bool(full and totals.get("complete") and totals["mismatch"] == 0
                                   and totals["error"] == 0 and totals["hw_jobs_cache_hit_nonzero"] == 0)},
        "not_expressible": not_expressible,
        "failures": mismatches,
        "vectors": sorted(records, key=lambda r: (ALL_SUITES.index(r["suite"]), r["file"], r["tcId"])),
        "manifest": manifest(bitstream=str(bit), build_tag=build),
    }
    out_json.write_text(json.dumps(res, indent=1) + "\n")
    gz = out_json.with_suffix(".jsonl.gz")
    with open(ckpt, "rb") as fi, gzip.open(gz, "wb") as fo:
        shutil.copyfileobj(fi, fo)
    return res


def run(a) -> int:
    build = a.build
    bit = Path(a.bitstream or BITS[build]).resolve()
    bit_sha = sha256_file(bit)
    seed = bool(getattr(a, "seed", False))
    if seed:
        suites, counts_exp, prefix = SEED_SUITES, SEED_COUNTS, "conformance_seed_"
        full = a.limit_per_group is None
    else:
        suites = tuple(a.only.split(",")) if a.only else SUITES
        counts_exp, prefix = EXPECTED_COUNTS, "conformance_"
        full = not a.only and a.limit_per_group is None
    tag = build if full else f"{build}_smoke"
    if a.ctx != 0:
        tag += f"_ctx{a.ctx}"
    RES_DIR.mkdir(parents=True, exist_ok=True)
    out_json = RES_DIR / f"{prefix}{tag}.json"
    ckpt = RES_DIR / f"{prefix}{tag}.partial.jsonl"
    done = load_checkpoint(ckpt, bit_sha)
    if not ckpt.exists():
        with open(ckpt, "w") as f:
            f.write(json.dumps({"_header": True, "build": build, "bitstream": str(bit), "bitstream_sha256": bit_sha,
                                "started": time.strftime("%Y-%m-%dT%H:%M:%S")}) + "\n")

    vectors = list(iter_vectors(suites))
    counts: Dict[str, int] = {}
    for v in vectors:
        counts[v["suite"]] = counts.get(v["suite"], 0) + 1
    for s in suites:
        assert counts.get(s) == counts_exp[s], f"{s}: expected {counts_exp[s]} vectors, found {counts.get(s)}"
    if a.limit_per_group is not None:
        seen: Dict[Tuple[str, str, Any], int] = {}
        sel = []
        for v in vectors:
            k = (v["suite"], v["file"], v["tgId"])
            if seen.get(k, 0) < a.limit_per_group:
                sel.append(v)
            seen[k] = seen.get(k, 0) + 1
        vectors = sel
    todo = [v for v in vectors if vkey(v) not in done]
    print(f"[board_conf] build={build} bit={bit.name} sha={bit_sha[:16]} vectors={len(vectors)} "
          f"already_done={len(vectors) - len(todo)} todo={len(todo)}", flush=True)

    d, ser, drv, num_ctx, port = open_board(a.port, a.baud, a.ctx)
    if num_ctx != EXPECTED_NUM_CTX[build]:
        ser.close()
        raise SystemExit(f"board reports NUM_CTX={num_ctx}, expected {EXPECTED_NUM_CTX[build]} for {build}: "
                         f"wrong bitstream flashed?")
    print(f"[board_conf] {port} NUM_CTX={num_ctx} ctx={a.ctx}", flush=True)
    runner = Runner(drv, d)
    t_start = time.time()
    n_fail = 0
    try:
        with open(ckpt, "a") as f:
            for i, v in enumerate(todo):
                rec = None
                for attempt in range(2):
                    try:
                        rec = runner.run_vector(v)
                        break
                    except Exception as e:  # noqa: BLE001  (UART timeout / NAK / driver error)
                        err = f"{type(e).__name__}: {e}"
                        print(f"[board_conf] {vkey(v)} attempt {attempt}: {err}", flush=True)
                        try:
                            ser.close()
                        except Exception:  # noqa: BLE001
                            pass
                        time.sleep(1.0)
                        d, ser, drv, num_ctx, port = open_board(a.port, a.baud, a.ctx)
                        runner = Runner(drv, d)
                        rec = {"suite": v["suite"], "file": v["file"], "tgId": v["tgId"], "tcId": v["tcId"],
                               "param": v["param"], "outcome": "error", "error": err,
                               "traceback": traceback.format_exc()[-2000:], "retries": attempt + 1}
                assert rec is not None
                rec["key"] = vkey(v)
                f.write(json.dumps(rec) + "\n")
                f.flush()
                os.fsync(f.fileno())
                if rec["outcome"] in ("mismatch", "error"):
                    n_fail += 1
                    print(f"[board_conf] FAIL {rec['key']} outcome={rec['outcome']} "
                          f"{rec.get('diff_fields') or rec.get('error') or ''}", flush=True)
                if (i + 1) % 25 == 0 or i + 1 == len(todo):
                    el = time.time() - t_start
                    print(f"[board_conf] {i + 1}/{len(todo)} done, fails={n_fail}, {el:.0f}s elapsed, "
                          f"{el / (i + 1):.2f} s/vector", flush=True)
    finally:
        try:
            ser.close()
        except Exception:  # noqa: BLE001
            pass
    res = finalize(build, bit, ckpt, out_json, {"num_ctx_hw_cfg": num_ctx, "ctx": a.ctx, "port": port,
                                                  "suites": list(suites),
                                                  "limit_per_group": a.limit_per_group}, full, seed=seed)
    t = res["totals"]
    print(f"[board_conf] wrote {out_json}: vectors={t['vectors']} pass={t['pass']} host_reject={t['host_reject']} "
          f"mismatch={t['mismatch']} error={t['error']} cache_hit!=0={t['hw_jobs_cache_hit_nonzero']} "
          f"acceptance={res['acceptance']['met']}", flush=True)
    return 0 if (t["mismatch"] == 0 and t["error"] == 0) else 1


# =============================================================================
# Gate: validate the result JSONs (no board access)
# =============================================================================
def check(a) -> int:
    builds = a.require_builds.split(",")
    ok = True
    for b in builds:
        p = RES_DIR / f"conformance_{b}.json"
        if not p.exists():
            print(f"[gate_val_board_conf] FAIL {p} missing")
            ok = False
            continue
        r = json.loads(p.read_text())
        t = r["totals"]
        cur_sha = sha256_file(BITS[b])
        errs = []
        if t.get("vectors") != sum(EXPECTED_COUNTS.values()) or not t.get("complete"):
            errs.append(f"vectors={t.get('vectors')} != 1466")
        for s, n in EXPECTED_COUNTS.items():
            if t["per_suite"].get(s, {}).get("vectors") != n:
                errs.append(f"{s} count {t['per_suite'].get(s, {}).get('vectors')} != {n}")
        if t["mismatch"] or t["error"]:
            errs.append(f"mismatch={t['mismatch']} error={t['error']}")
        if t["hw_jobs_cache_hit_nonzero"]:
            errs.append(f"{t['hw_jobs_cache_hit_nonzero']} jobs not Cold-A")
        if r["bitstream_sha256"] != cur_sha or r["manifest"].get("bitstream_sha256") != cur_sha:
            errs.append(f"bitstream sha {r['bitstream_sha256'][:16]} != current {cur_sha[:16]}")
        if r.get("num_ctx_hw_cfg") != EXPECTED_NUM_CTX[b]:
            errs.append(f"HW_CFG NUM_CTX={r.get('num_ctx_hw_cfg')}")
        if "manifest" not in r:
            errs.append("no manifest")
        nc = RES_DIR / f"negative_control_{b}.json"
        if not nc.exists() or not json.loads(nc.read_text()).get("all_detected"):
            errs.append(f"{nc.name} missing or not all corrupted expectations detected")
        if errs:
            ok = False
            print(f"[gate_val_board_conf] FAIL {b}: " + "; ".join(errs))
        else:
            print(f"[gate_val_board_conf] PASS {b}: {t['vectors']} vectors, pass={t['pass']} "
                  f"host_reject={t['host_reject']} (not expressible), mismatch=0, error=0, "
                  f"{t['hw_jobs']} Cold-A jobs, sha {cur_sha[:16]}")
    return 0 if ok else 1


SEED_TAGS = {"numctx1": ("numctx1", 0), "numctx2": ("numctx2", 0), "numctx2_ctx1": ("numctx2", 1)}


def check_seed(a) -> int:
    """Gate for the wp_sign_seed results (no board access)."""
    ok = True
    n_all = sum(SEED_COUNTS.values())
    for tag in a.require_tags.split(","):
        build, ctx = SEED_TAGS[tag]
        p = RES_DIR / f"conformance_seed_{tag}.json"
        if not p.exists():
            print(f"[gate_val_board_conf_seed] FAIL {p} missing")
            ok = False
            continue
        r = json.loads(p.read_text())
        t = r["totals"]
        cur_sha = sha256_file(BITS[build])
        errs = []
        recs = r.get("vectors", [])
        keys = {x.get("key") for x in recs}
        if t.get("vectors") != n_all or not t.get("complete") or len(recs) != n_all or len(keys) != n_all:
            errs.append(f"vectors={t.get('vectors')} records={len(recs)} unique={len(keys)} != {n_all}")
        if t["per_suite"].get("wp_sign_seed", {}).get("vectors") != n_all:
            errs.append("wp_sign_seed count")
        if t["mismatch"] or t["error"]:
            errs.append(f"mismatch={t['mismatch']} error={t['error']}")
        if t["hw_jobs_cache_hit_nonzero"] or t.get("keygen_cache_hit_nonzero", 1):
            errs.append(f"{t['hw_jobs_cache_hit_nonzero']} jobs not Cold-A")
        # Recompute from records: every valid vector ran HW KeyGen with pk/sk match + bit-exact sig +
        # self-verify; every invalid vector was refused before the board.
        n_valid = n_hr = 0
        for x in recs:
            if x["wp_result"] == "valid":
                n_valid += 1
                kg = x.get("keygen") or {}
                if not (x["outcome"] == "pass" and kg.get("pk_match") and kg.get("sk_match_golden")
                        and kg.get("pk_match_golden") and kg.get("cache_hit") == 0 and x.get("sig_match") is True
                        and x.get("cache_hit") == 0 and (x.get("self_verify") or {}).get("got") is True):
                    errs.append(f"{x['key']} not fully verified")
            else:
                if x["outcome"] != "host_reject" or "keygen" in x:
                    errs.append(f"{x['key']} invalid vector outcome {x['outcome']}")
                n_hr += 1
        if t["pass"] != n_valid or t["host_reject"] != n_hr:
            errs.append(f"pass={t['pass']} host_reject={t['host_reject']} vs valid={n_valid} invalid={n_hr}")
        if r["bitstream_sha256"] != cur_sha or r.get("manifest", {}).get("bitstream_sha256") != cur_sha:
            errs.append(f"bitstream sha {r['bitstream_sha256'][:16]} != current {cur_sha[:16]}")
        if r.get("num_ctx_hw_cfg") != EXPECTED_NUM_CTX[build] or r.get("ctx") != ctx or r.get("build") != build:
            errs.append(f"build={r.get('build')} NUM_CTX={r.get('num_ctx_hw_cfg')} ctx={r.get('ctx')}")
        if "manifest" not in r:
            errs.append("no manifest")
        nc = RES_DIR / f"negative_control_seed_{tag}.json"
        if not nc.exists() or not json.loads(nc.read_text()).get("all_detected"):
            errs.append(f"{nc.name} missing or not all corrupted expectations detected")
        if errs:
            ok = False
            print(f"[gate_val_board_conf_seed] FAIL {tag}: " + "; ".join(errs[:10]))
        else:
            print(f"[gate_val_board_conf_seed] PASS {tag}: {t['vectors']} vectors, pass={t['pass']} "
                  f"host_reject={t['host_reject']}, mismatch=0, error=0, HW KeyGen pk/sk match "
                  f"{t['keygen_pk_match']}/{t['keygen_sk_match']}, sig match {t['sign_sig_match']}, "
                  f"{t['keygen_jobs']} KeyGen + {t['hw_jobs']} Sign jobs Cold-A, sha {cur_sha[:16]}")
    return 0 if ok else 1


def negative_control_seed(a) -> int:
    """Checker self-test for wp_sign_seed: per level one valid vector with the expected publicKey bit-flipped
    and one with the expected sig bit-flipped; both must be reported as mismatches."""
    import copy
    from ops.toolchain_manifest import manifest
    bit = Path(a.bitstream or BITS[a.build]).resolve()
    picks: List[Dict[str, Any]] = []
    per: Dict[str, int] = {}
    for v in iter_vectors(SEED_SUITES):
        if v["tc"]["result"] != "valid" or per.get(v["param"], 0) >= 2:
            continue
        i = per.get(v["param"], 0)
        per[v["param"]] = i + 1
        v = dict(v)
        v["tc"], v["g"] = copy.deepcopy(v["tc"]), copy.deepcopy(v["g"])
        if i == 0:
            v["g"]["publicKey"] = _flip_hex(v["g"]["publicKey"], 100); v["how"] = "expected publicKey bit flipped"
        else:
            v["tc"]["sig"] = _flip_hex(v["tc"]["sig"], 5); v["how"] = "expected sig c_tilde bit flipped"
        picks.append(v)
    d, ser, drv, num_ctx, port = open_board(a.port, a.baud, a.ctx)
    runner = Runner(drv, d)
    out = []
    try:
        for v in picks:
            rec = runner.run_vector(v)
            out.append({"suite": v["suite"], "file": v["file"], "tcId": v["tcId"], "param": v["param"],
                        "corruption": v["how"], "outcome": rec["outcome"],
                        "detected": rec["outcome"] == "mismatch", "diff_fields": rec.get("diff_fields")})
    finally:
        ser.close()
    n_det = sum(1 for r in out if r["detected"])
    tag = a.build + (f"_ctx{a.ctx}" if a.ctx else "")
    res = {"workstream": "board_conf_seed", "kind": "negative_control", "build": a.build, "ctx": a.ctx,
           "num_ctx_hw_cfg": num_ctx, "cases": len(out), "detected": n_det, "all_detected": n_det == len(out),
           "results": out, "manifest": manifest(bitstream=str(bit), build_tag=a.build)}
    pth = RES_DIR / f"negative_control_seed_{tag}.json"
    pth.write_text(json.dumps(res, indent=1) + "\n")
    print(f"[board_conf_seed] negative control: {n_det}/{len(out)} corrupted expectations detected -> {pth}")
    return 0 if n_det == len(out) else 1


def _flip_hex(h: str, byte_idx: int) -> str:
    b = bytearray(bytes.fromhex(h))
    b[byte_idx % len(b)] ^= 0x01
    return b.hex()


def negative_control(a) -> int:
    """Checker self-test on the board: run real vectors against deliberately corrupted expectations
    (one bit flipped in the expected pk / signature, expected accept/reject inverted). Every one must be
    reported as a mismatch, otherwise the comparison path is not actually checking anything."""
    import copy
    from ops.toolchain_manifest import manifest
    bit = Path(a.bitstream or BITS[a.build]).resolve()
    picks: List[Dict[str, Any]] = []
    per: Dict[Tuple[str, str], int] = {}
    for v in iter_vectors(SUITES):
        k = (v["suite"], v["param"])
        if per.get(k, 0) >= 1:
            continue
        tc = v["tc"]
        if v["suite"] == "wp_sign" and tc["result"] != "valid":
            continue
        if v["suite"] == "wp_verify" and len(bytes.fromhex(tc["sig"])) != ref.get_params(v["param"]).sig_bytes:
            continue
        per[k] = per.get(k, 0) + 1
        v = dict(v)
        v["tc"] = tc = copy.deepcopy(tc)
        if v["suite"] == "acvp_keygen":
            tc["pk"] = _flip_hex(tc["pk"], 100); how = "pk bit flipped"
        elif v["suite"] == "acvp_siggen":
            tc["signature"] = _flip_hex(tc["signature"], -3); how = "expected sig h-field bit flipped"
        elif v["suite"] == "acvp_sigver":
            tc["testPassed"] = not tc["testPassed"]; how = "expected testPassed inverted"
        elif v["suite"] == "wp_verify":
            tc["result"] = "invalid" if tc["result"] == "valid" else "valid"; how = "expected result inverted"
        else:
            tc["sig"] = _flip_hex(tc["sig"], 5); how = "expected sig c_tilde bit flipped"
        v["how"] = how
        picks.append(v)
    d, ser, drv, num_ctx, port = open_board(a.port, a.baud, a.ctx)
    runner = Runner(drv, d)
    out = []
    try:
        for v in picks:
            rec = runner.run_vector(v)
            out.append({"suite": v["suite"], "file": v["file"], "tcId": v["tcId"], "param": v["param"],
                        "corruption": v["how"], "outcome": rec["outcome"],
                        "detected": rec["outcome"] == "mismatch", "diff_fields": rec.get("diff_fields")})
    finally:
        ser.close()
    n_det = sum(1 for r in out if r["detected"])
    res = {"workstream": "board_conf", "kind": "negative_control", "build": a.build, "num_ctx_hw_cfg": num_ctx,
           "cases": len(out), "detected": n_det, "all_detected": n_det == len(out), "results": out,
           "manifest": manifest(bitstream=str(bit), build_tag=a.build)}
    RES_DIR.mkdir(parents=True, exist_ok=True)
    pth = RES_DIR / f"negative_control_{a.build}{'_ctx%d' % a.ctx if a.ctx else ''}.json"
    pth.write_text(json.dumps(res, indent=1) + "\n")
    print(f"[board_conf] negative control: {n_det}/{len(out)} corrupted expectations detected -> {pth}")
    return 0 if n_det == len(out) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--build", choices=sorted(BITS), help="which bitstream is flashed")
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--port", default=None)
    ap.add_argument("--baud", type=int, default=3_000_000)
    ap.add_argument("--ctx", type=int, default=0, help="context bank used on the board (default 0)")
    ap.add_argument("--only", default=None, help=f"comma list of suites {SUITES}")
    ap.add_argument("--limit-per-group", type=int, default=None, help="smoke run: first N vectors per group")
    ap.add_argument("--check", action="store_true", help="validate result JSONs only (gate)")
    ap.add_argument("--require-builds", default="numctx1,numctx2")
    ap.add_argument("--negative-control", action="store_true",
                    help="checker self-test: corrupted expectations must all be reported as mismatches")
    ap.add_argument("--seed", action="store_true",
                    help="run the wp_sign_seed suite (HW KeyGen from privateSeed, then Sign) -> conformance_seed_*")
    ap.add_argument("--check-seed", action="store_true", help="validate conformance_seed_*.json only (gate)")
    ap.add_argument("--require-tags", default="numctx1,numctx2,numctx2_ctx1")
    a = ap.parse_args()
    if a.check_seed:
        return check_seed(a)
    if a.check:
        return check(a)
    if a.negative_control:
        if not a.build:
            ap.error("--build is required")
        return negative_control_seed(a) if a.seed else negative_control(a)
    if not a.build:
        ap.error("--build is required")
    return run(a)


if __name__ == "__main__":
    sys.exit(main())
