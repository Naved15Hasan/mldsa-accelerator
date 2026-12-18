#!/usr/bin/env python3
"""Stage hex dump generator for MCSA-Lite v2.0 (Teams 1-4 & Team 6 DV).

Generates deterministic, bit-exact stage hex dumps and JSON manifests from
official NIST ACVP and C2SP Wycheproof test vectors using golden/fips204_ref.py.

Usage:
    python3 golden/dump_vectors.py --out golden/vectors/dumps
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

# Ensure repo root is importable when invoked as `python3 golden/dump_vectors.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

VECTORS_DIR = REPO_ROOT / "golden" / "vectors"
ACVP_DIR = VECTORS_DIR / "acvp"
WYCHEPROOF_DIR = VECTORS_DIR / "wycheproof"


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_json(path: Path, obj: Any) -> None:
    _write_text(path, json.dumps(obj, indent=2) + "\n")


def _write_hex_bytes(path: Path, data: bytes) -> str:
    _write_text(path, data.hex() + "\n")
    return str(path)


def _write_poly_hex(base_dir: Path, name: str, poly: Sequence[int]) -> Dict[str, str]:
    words_path = base_dir / f"{name}_words.hex"
    coeff_path = base_dir / f"{name}_coeff.hex"
    _write_text(words_path, "\n".join(ref.poly_to_hex_lines(poly, "words184")) + "\n")
    _write_text(coeff_path, "\n".join(ref.poly_to_hex_lines(poly, "coeff23")) + "\n")
    return {"words184": str(words_path), "coeff23": str(coeff_path)}


def _load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _find_acvp_keygen(pset: str) -> Dict[str, Any]:
    data = _load_json(ACVP_DIR / "ML-DSA-keyGen-FIPS204.json")
    for g in data["testGroups"]:
        if g["parameterSet"] == pset:
            return g["tests"][0]
    raise KeyError(f"No ACVP keyGen vector for {pset}")


def _find_acvp_siggen(pset: str, require_reject: bool = True) -> tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    data = _load_json(ACVP_DIR / "ML-DSA-sigGen-FIPS204.json")
    fallback = None
    for g in data["testGroups"]:
        if g["parameterSet"] != pset or g["signatureInterface"] != "external" or g["preHash"] != "pure":
            continue
        for t in g["tests"]:
            trace: Dict[str, Any] = {}
            sk = bytes.fromhex(t["sk"])
            msg = bytes.fromhex(t["message"])
            ctx = bytes.fromhex(t.get("context", ""))
            rnd = bytes.fromhex(t["rnd"]) if "rnd" in t else (b"\x00" * 32)
            ref.sign(sk, msg, pset, ctx=ctx, rnd=rnd, deterministic=g["deterministic"], trace=trace)
            if fallback is None:
                fallback = (g, t, trace)
            if not require_reject or len(trace["attempts"]) > 1:
                return g, t, trace
    assert fallback is not None
    return fallback


def _find_acvp_sigver(pset: str, want_pass: bool) -> tuple[Dict[str, Any], Dict[str, Any]]:
    data = _load_json(ACVP_DIR / "ML-DSA-sigVer-FIPS204.json")
    for g in data["testGroups"]:
        if g["parameterSet"] != pset or g["signatureInterface"] != "external" or g["preHash"] != "pure":
            continue
        for t in g["tests"]:
            if bool(t["testPassed"]) is want_pass:
                return g, t
    raise KeyError(f"No ACVP sigVer vector for {pset} pass={want_pass}")


def _dump_level(out_dir: Path, pset: str) -> Dict[str, Any]:
    lvl_tag = pset.lower().replace("-", "")  # mldsa44, mldsa65, mldsa87
    lvl_dir = out_dir / lvl_tag
    p = ref.get_params(pset)

    # 1. KeyGen stage
    kg_tc = _find_acvp_keygen(pset)
    kg_trace: Dict[str, Any] = {}
    pk, sk = ref.keygen(bytes.fromhex(kg_tc["seed"]), pset, trace=kg_trace)
    assert pk == bytes.fromhex(kg_tc["pk"]) and sk == bytes.fromhex(kg_tc["sk"])

    kg_dir = lvl_dir / "keygen"
    _write_hex_bytes(kg_dir / "xi.hex", kg_trace["xi"])
    _write_hex_bytes(kg_dir / "rho.hex", kg_trace["rho"])
    _write_hex_bytes(kg_dir / "rho_prime.hex", kg_trace["rho_prime"])
    _write_hex_bytes(kg_dir / "K.hex", kg_trace["K"])
    _write_hex_bytes(kg_dir / "tr.hex", kg_trace["tr"])
    _write_hex_bytes(kg_dir / "pk.hex", pk)
    _write_hex_bytes(kg_dir / "sk.hex", sk)
    _write_poly_hex(kg_dir, "A_hat_0_0", kg_trace["a_hat"][0][0])
    _write_poly_hex(kg_dir, "s1_0", kg_trace["s1"][0])
    _write_poly_hex(kg_dir, "s1_0_ntt", kg_trace["s1_hat"][0])
    _write_poly_hex(kg_dir, "s1_0_intt", ref.intt(kg_trace["s1_hat"][0]))
    _write_poly_hex(kg_dir, "s2_0", kg_trace["s2"][0])
    _write_poly_hex(kg_dir, "as1_0", kg_trace["as1"][0])
    _write_poly_hex(kg_dir, "t_0", kg_trace["t"][0])
    _write_poly_hex(kg_dir, "t1_0", kg_trace["t1"][0])
    _write_poly_hex(kg_dir, "t0_0", kg_trace["t0"][0])
    _write_json(
        kg_dir / "meta.json",
        {
            "parameterSet": pset,
            "tcId": kg_tc["tcId"],
            "xi": kg_trace["xi"].hex(),
            "rho": kg_trace["rho"].hex(),
            "rho_prime": kg_trace["rho_prime"].hex(),
            "K": kg_trace["K"].hex(),
            "tr": kg_trace["tr"].hex(),
            "pk_bytes": len(pk),
            "sk_bytes": len(sk),
        },
    )

    # 2. Sign stage
    sg_g, sg_tc, sg_trace = _find_acvp_siggen(pset, require_reject=True)
    assert sg_trace["sig"] == bytes.fromhex(sg_tc["signature"])
    sg_dir = lvl_dir / "sign"
    _write_hex_bytes(sg_dir / "msg.hex", bytes.fromhex(sg_tc["message"]))
    _write_hex_bytes(sg_dir / "ctx.hex", bytes.fromhex(sg_tc.get("context", "")))
    _write_hex_bytes(sg_dir / "mu.hex", sg_trace["mu"])
    _write_hex_bytes(sg_dir / "rnd.hex", sg_trace["rnd"])
    _write_hex_bytes(sg_dir / "rho_pp.hex", sg_trace["rho_pp"])
    _write_hex_bytes(sg_dir / "sig.hex", sg_trace["sig"])

    attempts = sg_trace["attempts"]
    dump_attempts = [("attempt_last", attempts[-1])]
    if len(attempts) > 1:
        dump_attempts.insert(0, ("attempt_0_reject", attempts[0]))

    for label, att in dump_attempts:
        adir = sg_dir / label
        _write_poly_hex(adir, "y_0", att["y"][0])
        _write_poly_hex(adir, "y_0_ntt", att["y_hat"][0])
        _write_poly_hex(adir, "ay_0_ntt", att["ay_hat"][0])
        _write_poly_hex(adir, "w_0", att["w"][0])
        _write_poly_hex(adir, "w1_0", att["w1"][0])
        _write_hex_bytes(adir / "c_tilde.hex", att["c_tilde"])
        _write_poly_hex(adir, "c", att["c"])
        _write_poly_hex(adir, "c_ntt", att["c_hat"])
        _write_poly_hex(adir, "cs1_0", att["cs1"][0])
        _write_poly_hex(adir, "cs2_0", att["cs2"][0])
        _write_poly_hex(adir, "z_0", att["z"][0])
        _write_poly_hex(adir, "r0_0", att["r0"][0])
        if "ct0" in att:
            _write_poly_hex(adir, "ct0_0", att["ct0"][0])
        if "h" in att:
            _write_poly_hex(adir, "h_0", att["h"][0])

    _write_json(
        sg_dir / "meta.json",
        {
            "parameterSet": pset,
            "tcId": sg_tc["tcId"],
            "deterministic": sg_g["deterministic"],
            "num_attempts": len(attempts),
            "final_kappa": sg_trace["final_kappa"],
            "l": p.l,
            "k": p.k,
            "mu": sg_trace["mu"].hex(),
            "rnd": sg_trace["rnd"].hex(),
            "rho_pp": sg_trace["rho_pp"].hex(),
            "c_tilde": attempts[-1]["c_tilde"].hex(),
            "sig_bytes": len(sg_trace["sig"]),
        },
    )

    # 3. Verify stage (valid + invalid)
    _, sv_ok_tc = _find_acvp_sigver(pset, want_pass=True)
    _, sv_bad_tc = _find_acvp_sigver(pset, want_pass=False)
    sv_trace: Dict[str, Any] = {}
    ok = ref.verify(
        bytes.fromhex(sv_ok_tc["pk"]),
        bytes.fromhex(sv_ok_tc["message"]),
        bytes.fromhex(sv_ok_tc["signature"]),
        pset,
        ctx=bytes.fromhex(sv_ok_tc.get("context", "")),
        trace=sv_trace,
    )
    assert ok is True
    bad = ref.verify(
        bytes.fromhex(sv_bad_tc["pk"]),
        bytes.fromhex(sv_bad_tc["message"]),
        bytes.fromhex(sv_bad_tc["signature"]),
        pset,
        ctx=bytes.fromhex(sv_bad_tc.get("context", "")),
    )
    assert bad is False

    sv_dir = lvl_dir / "verify"
    _write_hex_bytes(sv_dir / "pk.hex", bytes.fromhex(sv_ok_tc["pk"]))
    _write_hex_bytes(sv_dir / "sig.hex", bytes.fromhex(sv_ok_tc["signature"]))
    _write_hex_bytes(sv_dir / "mu.hex", sv_trace["mu"])
    _write_poly_hex(sv_dir, "z_0", sv_trace["z"][0])
    _write_poly_hex(sv_dir, "az_0_ntt", sv_trace["az_hat"][0])
    _write_poly_hex(sv_dir, "ct1_0_ntt", sv_trace["ct1_hat"][0])
    _write_poly_hex(sv_dir, "w_approx_0", sv_trace["w_approx"][0])
    _write_poly_hex(sv_dir, "w1_prime_0", sv_trace["w1_prime"][0])
    _write_hex_bytes(sv_dir / "c_tilde_prime.hex", sv_trace["c_tilde_prime"])
    _write_hex_bytes(sv_dir / "bad_pk.hex", bytes.fromhex(sv_bad_tc["pk"]))
    _write_hex_bytes(sv_dir / "bad_sig.hex", bytes.fromhex(sv_bad_tc["signature"]))
    _write_hex_bytes(sv_dir / "bad_msg.hex", bytes.fromhex(sv_bad_tc["message"]))
    _write_hex_bytes(sv_dir / "bad_ctx.hex", bytes.fromhex(sv_bad_tc.get("context", "")))
    _write_json(
        sv_dir / "meta.json",
        {
            "parameterSet": pset,
            "valid_tcId": sv_ok_tc["tcId"],
            "invalid_tcId": sv_bad_tc["tcId"],
            "invalid_reason": sv_bad_tc.get("reason", ""),
            "mu": sv_trace["mu"].hex(),
            "c_tilde": sv_trace["c_tilde"].hex(),
            "c_tilde_prime": sv_trace["c_tilde_prime"].hex(),
            "valid": sv_trace["valid"],
        },
    )

    return {
        "keygen_tcId": kg_tc["tcId"],
        "sign_tcId": sg_tc["tcId"],
        "sign_attempts": len(attempts),
        "verify_valid_tcId": sv_ok_tc["tcId"],
        "verify_invalid_tcId": sv_bad_tc["tcId"],
    }


def _dump_unit_vectors(out_dir: Path) -> Dict[str, str]:
    units_dir = out_dir / "units"
    units_dir.mkdir(parents=True, exist_ok=True)

    # Use ML-DSA-65 ACVP vector 1 as the primary source of real cryptographic polynomials
    kg_tc = _find_acvp_keygen("ML-DSA-65")
    kg_trace: Dict[str, Any] = {}
    ref.keygen(bytes.fromhex(kg_tc["seed"]), "ML-DSA-65", trace=kg_trace)
    _, _, sg_trace = _find_acvp_siggen("ML-DSA-65", require_reject=False)
    att = sg_trace["attempts"][-1]

    # 1. NTT / INTT unit vectors (T03_NTT_8BFU)
    ntt_cases = {
        "zero": [0] * ref.N,
        "impulse": [1] + [0] * (ref.N - 1),
        "acvp65_s1_0": [c % ref.Q for c in kg_trace["s1"][0]],
        "acvp65_y_0": [c % ref.Q for c in att["y"][0]],
    }
    ntt_json = {
        "zetas_hex": [f"{z:06x}" for z in ref.ZETAS],
        "inv_n_mod_q_hex": f"{ref.INV_N_MOD_Q:06x}",
        "cases": {},
    }
    for name, poly in ntt_cases.items():
        poly_ntt = ref.ntt(poly)
        poly_intt = ref.intt(poly_ntt)
        assert poly_intt == poly
        ntt_json["cases"][name] = {
            "in_words184": ref.poly_to_hex_lines(poly, "words184"),
            "ntt_words184": ref.poly_to_hex_lines(poly_ntt, "words184"),
            "intt_words184": ref.poly_to_hex_lines(poly_intt, "words184"),
            "in_coeff23": ref.poly_to_hex_lines(poly, "coeff23"),
            "ntt_coeff23": ref.poly_to_hex_lines(poly_ntt, "coeff23"),
        }
    _write_json(units_dir / "ntt_unit.json", ntt_json)

    # 2. PWM / MAC unit vectors (T04_PWM_8LANE)
    a00 = kg_trace["a_hat"][0][0]
    y0_hat = att["y_hat"][0]
    mac_acc = ref.poly_mul_ntt(a00, y0_hat)
    a01 = kg_trace["a_hat"][0][1]
    y1_hat = att["y_hat"][1]
    mac_acc2 = ref.poly_add(mac_acc, ref.poly_mul_ntt(a01, y1_hat))
    c_hat = att["c_hat"]
    s1_0_hat = kg_trace["s1_hat"][0]
    cs1_0_hat = ref.poly_mul_ntt(c_hat, s1_0_hat)
    t1_0_shifted_hat = ref.ntt([(c << ref.D) % ref.Q for c in kg_trace["t1"][0]])
    z0_hat = ref.ntt(att["z"][0])
    az0_hat = ref.poly_mul_ntt(a00, z0_hat)
    ct1_0_hat = ref.poly_mul_ntt(c_hat, t1_0_shifted_hat)
    ver_diff_hat = ref.poly_sub(az0_hat, ct1_0_hat)
    _write_json(
        units_dir / "pwm_unit.json",
        {
            "mac_ay": {
                "a0_words184": ref.poly_to_hex_lines(a00, "words184"),
                "y0_words184": ref.poly_to_hex_lines(y0_hat, "words184"),
                "a1_words184": ref.poly_to_hex_lines(a01, "words184"),
                "y1_words184": ref.poly_to_hex_lines(y1_hat, "words184"),
                "acc1_words184": ref.poly_to_hex_lines(mac_acc, "words184"),
                "acc2_words184": ref.poly_to_hex_lines(mac_acc2, "words184"),
            },
            "pwm_cs": {
                "c_hat_words184": ref.poly_to_hex_lines(c_hat, "words184"),
                "s1_hat_words184": ref.poly_to_hex_lines(s1_0_hat, "words184"),
                "prod_words184": ref.poly_to_hex_lines(cs1_0_hat, "words184"),
            },
            "verify_az_minus_ct1": {
                "a0_words184": ref.poly_to_hex_lines(a00, "words184"),
                "z0_hat_words184": ref.poly_to_hex_lines(z0_hat, "words184"),
                "c_hat_words184": ref.poly_to_hex_lines(c_hat, "words184"),
                "t1_shifted_hat_words184": ref.poly_to_hex_lines(t1_0_shifted_hat, "words184"),
                "diff_words184": ref.poly_to_hex_lines(ver_diff_hat, "words184"),
            },
        },
    )

    # 3. Keccak & Mu-Gen unit vectors (T05_KECCAK_MUGEN)
    tr = kg_trace["tr"]
    mugen_msgs = [
        ("empty_0B", b"", b""),
        ("short_3B", b"abc", b"ctx"),
        ("boundary_135B", bytes(i & 0xFF for i in range(135)), b""),
        ("boundary_136B", bytes((i * 3) & 0xFF for i in range(136)), b"m"),
        ("multi_512B", bytes((i * 7 + 1) & 0xFF for i in range(512)), b"mcsa-v2"),
    ]
    mugen_cases = []
    for label, msg, ctx in mugen_msgs:
        m_prime = ref.build_pure_m_prime(msg, ctx)
        mu = ref.compute_mu(tr, m_prime)
        mugen_cases.append(
            {
                "name": label,
                "tr_hex": tr.hex(),
                "ctx_hex": ctx.hex(),
                "msg_hex": msg.hex(),
                "m_prime_hex": m_prime.hex(),
                "mu_hex": mu.hex(),
            }
        )
    _write_json(
        units_dir / "keccak_mugen_unit.json",
        {
            "shake128_empty_64B": hashlib.shake_128(b"").digest(64).hex(),
            "shake256_empty_64B": hashlib.shake_256(b"").digest(64).hex(),
            "shake128_abc_64B": hashlib.shake_128(b"abc").digest(64).hex(),
            "shake256_abc_64B": hashlib.shake_256(b"abc").digest(64).hex(),
            "mugen_cases": mugen_cases,
        },
    )

    # 4. Samplers unit vectors (T06_SAMPLERS)
    kg44_tc = _find_acvp_keygen("ML-DSA-44")
    kg44_trace: Dict[str, Any] = {}
    ref.keygen(bytes.fromhex(kg44_tc["seed"]), "ML-DSA-44", trace=kg44_trace)
    _, _, sg44_trace = _find_acvp_siggen("ML-DSA-44", require_reject=False)
    att44 = sg44_trace["attempts"][-1]
    _, _, sg87_trace = _find_acvp_siggen("ML-DSA-87", require_reject=False)
    att87 = sg87_trace["attempts"][-1]
    _write_json(
        units_dir / "samplers_unit.json",
        {
            "rej_ntt_poly": {
                "rho_hex": kg_trace["rho"].hex(),
                "i": 0,
                "j": 0,
                "words184": ref.poly_to_hex_lines(kg_trace["a_hat"][0][0], "words184"),
                "coeff23": ref.poly_to_hex_lines(kg_trace["a_hat"][0][0], "coeff23"),
            },
            "rej_bounded_eta2": {
                "rho_prime_hex": kg44_trace["rho_prime"].hex(),
                "r": 0,
                "eta": 2,
                "words184": ref.poly_to_hex_lines(kg44_trace["s1"][0], "words184"),
            },
            "rej_bounded_eta4": {
                "rho_prime_hex": kg_trace["rho_prime"].hex(),
                "r": 0,
                "eta": 4,
                "words184": ref.poly_to_hex_lines(kg_trace["s1"][0], "words184"),
            },
            "expand_mask_gamma1_17": {
                "rho_pp_hex": sg44_trace["rho_pp"].hex(),
                "kappa": att44["kappa"],
                "l": 4,
                "gamma1": 1 << 17,
                "y0_words184": ref.poly_to_hex_lines(att44["y"][0], "words184"),
            },
            "expand_mask_gamma1_19": {
                "rho_pp_hex": sg_trace["rho_pp"].hex(),
                "kappa": att["kappa"],
                "l": 5,
                "gamma1": 1 << 19,
                "y0_words184": ref.poly_to_hex_lines(att["y"][0], "words184"),
            },
            "sample_in_ball_44": {
                "c_tilde_hex": att44["c_tilde"].hex(),
                "tau": 39,
                "words184": ref.poly_to_hex_lines(att44["c"], "words184"),
            },
            "sample_in_ball_65": {
                "c_tilde_hex": att["c_tilde"].hex(),
                "tau": 49,
                "words184": ref.poly_to_hex_lines(att["c"], "words184"),
            },
            "sample_in_ball_87": {
                "c_tilde_hex": att87["c_tilde"].hex(),
                "tau": 60,
                "words184": ref.poly_to_hex_lines(att87["c"], "words184"),
            },
        },
    )

    # 5. 8-mode Bit-Packer/Unpacker unit vectors (T07_PACKER_8MODE)
    p44 = ref.get_params("ML-DSA-44")
    p65 = ref.get_params("ML-DSA-65")
    packer_modes = {
        "w3_eta2": {
            "width": 3,
            "words184": ref.poly_to_hex_lines(kg44_trace["s1"][0], "words184"),
            "packed_hex": ref.bit_pack(kg44_trace["s1"][0], 2, 2).hex(),
        },
        "w4_eta4": {
            "width": 4,
            "words184": ref.poly_to_hex_lines(kg_trace["s1"][0], "words184"),
            "packed_hex": ref.bit_pack(kg_trace["s1"][0], 4, 4).hex(),
        },
        "w4_w1_65": {
            "width": 4,
            "words184": ref.poly_to_hex_lines(att["w1"][0], "words184"),
            "packed_hex": ref.simple_bit_pack(att["w1"][0], p65.w1_max).hex(),
        },
        "w6_w1_44": {
            "width": 6,
            "words184": ref.poly_to_hex_lines(att44["w1"][0], "words184"),
            "packed_hex": ref.simple_bit_pack(att44["w1"][0], p44.w1_max).hex(),
        },
        "w10_t1": {
            "width": 10,
            "words184": ref.poly_to_hex_lines(kg_trace["t1"][0], "words184"),
            "packed_hex": ref.simple_bit_pack(kg_trace["t1"][0], (1 << 10) - 1).hex(),
        },
        "w13_t0": {
            "width": 13,
            "words184": ref.poly_to_hex_lines(kg_trace["t0"][0], "words184"),
            "packed_hex": ref.bit_pack(kg_trace["t0"][0], (1 << 12) - 1, 1 << 12).hex(),
        },
        "w18_z_44": {
            "width": 18,
            "words184": ref.poly_to_hex_lines(att44["z_centered"][0], "words184"),
            "packed_hex": ref.bit_pack(att44["z_centered"][0], p44.gamma1 - 1, p44.gamma1).hex(),
        },
        "w20_z_65": {
            "width": 20,
            "words184": ref.poly_to_hex_lines(att["z_centered"][0], "words184"),
            "packed_hex": ref.bit_pack(att["z_centered"][0], p65.gamma1 - 1, p65.gamma1).hex(),
        },
        "w23_raw_q": {
            "width": 23,
            "words184": ref.poly_to_hex_lines(kg_trace["a_hat"][0][0], "words184"),
            "packed_hex": ref.simple_bit_pack(kg_trace["a_hat"][0][0], (1 << 23) - 1).hex(),
        },
    }
    _write_json(units_dir / "packer_8mode_unit.json", packer_modes)

    # 6. Aux Poly Units & Wycheproof malformed-hint vectors (T08_AUX_POLY_UNITS)
    wp44 = _load_json(WYCHEPROOF_DIR / "mldsa_44_verify_test.json")
    malformed_hints = []
    for g in wp44["testGroups"]:
        for t in g["tests"]:
            if "InvalidHintsEncoding" in t.get("flags", []):
                sig_bytes = bytes.fromhex(t["sig"])
                malformed_hints.append(
                    {
                        "tcId": t["tcId"],
                        "comment": t["comment"],
                        "omega": p44.omega,
                        "k": p44.k,
                        "hint_bytes_hex": sig_bytes[-(p44.omega + p44.k) :].hex(),
                    }
                )
                if len(malformed_hints) >= 5:
                    break
        if len(malformed_hints) >= 5:
            break

    sv_trace: Dict[str, Any] = {}
    _, sv_ok_tc = _find_acvp_sigver("ML-DSA-65", want_pass=True)
    ref.verify(
        bytes.fromhex(sv_ok_tc["pk"]),
        bytes.fromhex(sv_ok_tc["message"]),
        bytes.fromhex(sv_ok_tc["signature"]),
        "ML-DSA-65",
        ctx=bytes.fromhex(sv_ok_tc.get("context", "")),
        trace=sv_trace,
    )
    z_fail_poly = list(att["z"][0])
    z_fail_poly[255] = p65.gamma1 - p65.beta  # fail strictly at coeff 255 for norm-check DV
    _write_json(
        units_dir / "aux_poly_unit.json",
        {
            "power2round_65": {
                "t_words184": ref.poly_to_hex_lines(kg_trace["t"][0], "words184"),
                "t1_words184": ref.poly_to_hex_lines(kg_trace["t1"][0], "words184"),
                "t0_words184": ref.poly_to_hex_lines(kg_trace["t0"][0], "words184"),
            },
            "decompose_and_makehint_65": {
                "gamma2": p65.gamma2,
                "w_words184": ref.poly_to_hex_lines(att["w"][0], "words184"),
                "w1_words184": ref.poly_to_hex_lines(att["w1"][0], "words184"),
                "neg_ct0_words184": ref.poly_to_hex_lines([(ref.Q - c) % ref.Q for c in att["ct0"][0]], "words184"),
                "r0_words184": ref.poly_to_hex_lines(att["r0"][0], "words184"),
                "h_words184": ref.poly_to_hex_lines(att["h"][0], "words184"),
            },
            "usehint_65": {
                "gamma2": p65.gamma2,
                "h_words184": ref.poly_to_hex_lines(sv_trace["h"][0], "words184"),
                "w_approx_words184": ref.poly_to_hex_lines(sv_trace["w_approx"][0], "words184"),
                "w1_prime_words184": ref.poly_to_hex_lines(sv_trace["w1_prime"][0], "words184"),
            },
            "norm_check_65": {
                "z_bound": p65.gamma1 - p65.beta,
                "pass_words184": ref.poly_to_hex_lines(att["z"][0], "words184"),
                "fail_coeff255_words184": ref.poly_to_hex_lines(z_fail_poly, "words184"),
            },
            "wycheproof_malformed_hints_44": malformed_hints,
        },
    )

    return {
        "ntt": str(units_dir / "ntt_unit.json"),
        "pwm": str(units_dir / "pwm_unit.json"),
        "keccak_mugen": str(units_dir / "keccak_mugen_unit.json"),
        "samplers": str(units_dir / "samplers_unit.json"),
        "packer_8mode": str(units_dir / "packer_8mode_unit.json"),
        "aux_poly": str(units_dir / "aux_poly_unit.json"),
    }


def generate_dumps(out_dir: Path) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    levels = {}
    for pset in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        levels[pset] = _dump_level(out_dir, pset)
    units = _dump_unit_vectors(out_dir)

    manifest = {
        "format": {
            "q": ref.Q,
            "n": ref.N,
            "coeff_w": ref.COEFF_W,
            "lanes": ref.LANES,
            "word_w": ref.WORD_W,
            "poly_words": ref.POLY_WORDS,
            "words184_layout": "32 lines/poly, 46 hex chars/line; word[23*lane +: 23] = coeff[8*w + lane] mod q",
            "coeff23_layout": "256 lines/poly, 6 hex chars/line; coeff[i] mod q",
        },
        "levels": levels,
        "units": units,
    }
    _write_json(out_dir / "manifest.json", manifest)
    return manifest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate FIPS 204 stage hex dumps for MCSA-Lite v2.0")
    parser.add_argument("--out", default="golden/vectors/dumps", help="Output directory for hex dumps")
    args = parser.parse_args(argv)
    manifest = generate_dumps(Path(args.out))
    print(f"Generated stage hex dumps in {args.out}: levels={list(manifest['levels'].keys())}, units={list(manifest['units'].keys())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
