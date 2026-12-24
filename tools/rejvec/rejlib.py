"""Shared helpers for the rejvec workstream: vector loading, mu construction and the
RTL-order per-attempt reject-reason model.

RTL order (rtl/core/ctx_sequencer.sv Stage1 FSM + rtl/aux/aux_poly_units.sv):
  S1_ZPH     per j=0..l-1 : AUX_OP_NORM_Z   fails if ||z_j||_inf  >= gamma1 - beta       -> NORM_Z
  S1_S2PH    per i=0..k-1 : AUX_OP_LOWBITS_CHK fails if ||r0_i||_inf >= gamma2 - beta    -> LOWBITS_CHK
  S1_CT0PH   per i=0..k-1 : AUX_OP_NORM_CT0 fails if ||ct0_i||_inf >= gamma2              -> NORM_CT0
                            ADD, NEG, AUX_OP_MAKEHINT fails if wt(h_i) > omega (per poly;
                            hint_weight_cnt is cleared at every aux op start)            -> MAKEHINT
  S1_HINT_CHK             : AUX_OP_HINT_PACK fails if sum_i wt(h_i) > omega              -> HINT_CHK
The first failing check rejects the attempt (later checks of that attempt are not run).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[2]
VEC_DIR = REPO / "golden" / "vectors" / "leancrypto"
REASONS = ["NORM_Z", "LOWBITS_CHK", "NORM_CT0", "MAKEHINT", "HINT_CHK"]
HW_FAMILIES = ["internal", "pure", "extmu", "prehash"]


def load_family(family: str, lvl: int) -> Dict[str, Any]:
    return json.loads((VEC_DIR / f"leancrypto_{family}_{lvl}.json").read_text())


def mu_for(ref, tc: Dict[str, Any], family: str, tr: bytes) -> bytes:
    if family == "extmu":
        return bytes.fromhex(tc["msg"])
    return ref.compute_mu(tr, bytes.fromhex(tc["m_prime"]))


def classify_attempt(ref, p, att: Dict[str, Any], t0_hat=None, c_hat=None) -> Dict[str, Any]:
    """Return RTL-order reason and the FIPS-style flag set for one traced attempt."""
    z, r0 = att["z"], att["r0"]
    znorm = [ref.inf_norm(zj) for zj in z]
    r0norm = [max(abs(v) for v in poly) for poly in r0]
    f_z = [n >= p.gamma1 - p.beta for n in znorm]
    f_r0 = [n >= p.gamma2 - p.beta for n in r0norm]
    out: Dict[str, Any] = {"kappa": att["kappa"], "accepted": att["accepted"],
                           "z_norm": max(znorm), "r0_norm": max(r0norm)}
    ct0, h = att.get("ct0"), att.get("h")
    if ct0 is None and t0_hat is not None:
        # recompute ct0/h for attempts FIPS rejected early (flag-set statistics only)
        ct0 = [ref.intt(ref.poly_mul_ntt(att["c_hat"], t0_hat[i])) for i in range(p.k)]
        w_cs2 = [ref.poly_sub(att["w"][i], att["cs2"][i]) for i in range(p.k)]
        w_cs2_ct0 = [ref.poly_add(w_cs2[i], ct0[i]) for i in range(p.k)]
        h = [[ref.make_hint((ref.Q - ct0[i][x]) % ref.Q, w_cs2_ct0[i][x], p.gamma2)
              for x in range(ref.N)] for i in range(p.k)]
    reason: Optional[str] = None
    where: Optional[int] = None
    for j, f in enumerate(f_z):
        if f:
            reason, where = "NORM_Z", j
            break
    if reason is None:
        for i, f in enumerate(f_r0):
            if f:
                reason, where = "LOWBITS_CHK", i
                break
    flags = {"z": any(f_z), "r0": any(f_r0)}
    if ct0 is not None:
        ct0n = [ref.inf_norm(c) for c in ct0]
        hw = [sum(hi) for hi in h]
        flags["ct0"] = any(n >= p.gamma2 for n in ct0n)
        flags["h"] = sum(hw) > p.omega
        out["ct0_norm"] = max(ct0n)
        out["hint_weight"] = sum(hw)
        out["hint_weight_max_poly"] = max(hw)
        out["hint_weight_per_poly"] = hw
        if reason is None:
            for i in range(p.k):
                if ct0n[i] >= p.gamma2:
                    reason, where = "NORM_CT0", i
                    break
                if hw[i] > p.omega:
                    reason, where = "MAKEHINT", i
                    break
        if reason is None and sum(hw) > p.omega:
            reason = "HINT_CHK"
    out["reason"] = reason if not att["accepted"] else None
    out["poly"] = where
    out["fips_flags"] = flags
    if att["accepted"]:
        assert reason is None, out
    return out


def golden_attempts(ref, p, sk: bytes, mu: bytes) -> Tuple[bytes, List[Dict[str, Any]]]:
    trace: Dict[str, Any] = {}
    sig = ref.sign_internal(sk, mu, b"\x00" * 32, p, trace=trace)
    _, _, _, _, _, t0 = ref.sk_decode(sk, p, strict=True)
    t0_hat = [ref.ntt(poly) for poly in t0]
    atts = [classify_attempt(ref, p, a, t0_hat=t0_hat) for a in trace["attempts"]]
    return sig, atts


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def golden_forced(ref, p, sk: bytes, mu: bytes, forced: Dict[int, str]) -> Tuple[bytes, List[Dict[str, Any]]]:
    """FIPS 204 Sign_internal (deterministic) where the attempts whose kappa is in `forced` are
    rejected with the given reason (testbench fault injection). Every other attempt follows FIPS
    204 Algorithm 7 exactly; the result is therefore a valid signature for a later kappa."""
    import hashlib as _h
    rho, key_k, tr, s1, s2, t0 = ref.sk_decode(sk, p, strict=True)
    s1_hat = [ref.ntt(x) for x in s1]
    s2_hat = [ref.ntt(x) for x in s2]
    t0_hat = [ref.ntt(x) for x in t0]
    a_hat = ref.expand_a(rho, p)
    rho_pp = _h.shake_256(key_k + b"\x00" * 32 + mu).digest(64)
    kappa = 0
    atts: List[Dict[str, Any]] = []
    while True:
        y = ref.expand_mask(rho_pp, kappa, p)
        w = [ref.intt(x) for x in ref.mat_vec_mul_ntt(a_hat, [ref.ntt(x) for x in y])]
        w1 = [ref._poly_high_bits(x, p.gamma2) for x in w]
        c_tilde = _h.shake_256(mu + ref.w1_encode(w1, p)).digest(p.c_tilde_bytes)
        c_hat = ref.ntt(ref.sample_in_ball(c_tilde, p.tau))
        cs1 = [ref.intt(ref.poly_mul_ntt(c_hat, s1_hat[j])) for j in range(p.l)]
        cs2 = [ref.intt(ref.poly_mul_ntt(c_hat, s2_hat[i])) for i in range(p.k)]
        z = [ref.poly_add(y[j], cs1[j]) for j in range(p.l)]
        wcs2 = [ref.poly_sub(w[i], cs2[i]) for i in range(p.k)]
        r0 = [ref._poly_low_bits(x, p.gamma2) for x in wcs2]
        att = {"kappa": kappa, "accepted": False, "z": z, "r0": r0, "w": w, "cs2": cs2, "c_hat": c_hat}
        info = classify_attempt(ref, p, att, t0_hat=t0_hat)
        natural_reject = info["reason"] is not None
        if kappa in forced and not natural_reject:
            info["reason"] = forced[kappa]
            info["forced"] = True
            atts.append(info)
            kappa += p.l
            continue
        if natural_reject:
            atts.append(info)
            kappa += p.l
            continue
        ct0 = [ref.intt(ref.poly_mul_ntt(c_hat, t0_hat[i])) for i in range(p.k)]
        h = [[ref.make_hint((ref.Q - ct0[i][x]) % ref.Q, ref.poly_add(wcs2[i], ct0[i])[x], p.gamma2)
              for x in range(ref.N)] for i in range(p.k)]
        info["accepted"] = True
        atts.append(info)
        zc = [[ref.center_q(v) for v in poly] for poly in z]
        return ref.sig_encode(c_tilde, zc, h, p), atts
