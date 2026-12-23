#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T08_AUX_POLY_UNITS (rtl/aux/aux_poly_units.sv).

Verifies:
  1. Power2Round, Decompose, HighBits, LowBits, LowBitsChk, MakeHint, UseHint
     against golden/vectors/dumps/units/aux_poly_unit.json and NIST ACVP vectors
     across ML-DSA-44, ML-DSA-65, and ML-DSA-87 via golden/fips204_ref.py.
  2. Wycheproof boundary values (Decompose special cases around q-1, gamma2,
     2*gamma2, and UseHint(1, 0)) plus ALL 26 InvalidHintsEncoding malformed-hint
     vectors across mldsa_44/65/87_verify_test.json via HintBitUnpack.
  3. HintBitPack / HintBitUnpack bit-exact round-trip across ML-DSA-44/65/87.
  4. Post-coeff-255 poly_fail_flag norm checker for NORM_Z, NORM_R0, NORM_CT0,
     and LOWBITS_CHK across all 3 security levels (exact bound-1 pass vs bound fail
     at coeffs 0, 127, 255; never asserted before done_valid).
  5. Randomized poly_mem_if stalls (35%), AXI-Stream backpressure/bubbles (35%),
     deterministic 2-cycle BRAM read latency, and ctx_id pass-through.
  6. Strict Verilator -Wall lint (CTX_W=1 and CTX_W=3).
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

DUMPS_DIR = REPO_ROOT / "golden" / "vectors" / "dumps"
ACVP_DIR = REPO_ROOT / "golden" / "vectors" / "acvp"
WYCHEPROOF_DIR = REPO_ROOT / "golden" / "vectors" / "wycheproof"

# Opcodes matching rtl/aux/aux_poly_units.sv
AUX_OP_POWER2ROUND = 0
AUX_OP_DECOMPOSE = 1
AUX_OP_HIGHBITS = 2
AUX_OP_LOWBITS = 3
AUX_OP_LOWBITS_CHK = 4
AUX_OP_MAKEHINT = 5
AUX_OP_USEHINT = 6
AUX_OP_NORM_Z = 7
AUX_OP_NORM_R0 = 8
AUX_OP_NORM_CT0 = 9
AUX_OP_HINT_UNPACK = 10
AUX_OP_HINT_PACK = 11

LVL_44 = 0
LVL_65 = 1
LVL_87 = 2


class PolyMemModel:
    """Behavioral poly_mem_if slave with deterministic 2-cycle BRAM read latency."""

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 208):
        self.dut = dut
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.mem: Dict[Tuple[int, int, int, int], int] = {}
        self.pipe: List[int | None] = [None, None]
        self._running = True

    def load_poly(self, ctx_id: int, bank_id: int, poly_idx: int, words: List[int]) -> None:
        assert len(words) == 32
        for w_idx, w_val in enumerate(words):
            self.mem[(ctx_id, bank_id, poly_idx, w_idx)] = w_val

    def read_poly(self, ctx_id: int, bank_id: int, poly_idx: int) -> List[int]:
        return [self.mem.get((ctx_id, bank_id, poly_idx, w), 0) for w in range(32)]

    async def run(self) -> None:
        self.dut.mem_req_ready.value = 1
        self.dut.mem_rvalid.value = 0
        self.dut.mem_rdata.value = 0

        while self._running:
            await RisingEdge(self.dut.clk_sys)

            resp = self.pipe[0]
            self.pipe[0] = self.pipe[1]
            self.pipe[1] = None

            if resp is not None:
                self.dut.mem_rvalid.value = 1
                self.dut.mem_rdata.value = resp
            else:
                self.dut.mem_rvalid.value = 0
                self.dut.mem_rdata.value = 0

            if int(self.dut.mem_req_valid.value) and int(self.dut.mem_req_ready.value):
                ctx = int(self.dut.mem_ctx_id.value)
                bank = int(self.dut.mem_bank_id.value)
                poly = int(self.dut.mem_poly_idx.value)
                word = int(self.dut.mem_word_idx.value)
                key = (ctx, bank, poly, word)
                if int(self.dut.mem_we.value):
                    self.mem[key] = int(self.dut.mem_wdata.value)
                else:
                    self.pipe[1] = self.mem.get(key, 0)

            if self.stall_prob > 0.0 and self.rng.random() < self.stall_prob:
                self.dut.mem_req_ready.value = 0
            else:
                self.dut.mem_req_ready.value = 1

    def stop(self) -> None:
        self._running = False


async def reset_dut(dut) -> None:
    dut.rst_n.value = 0
    dut.cmd_valid.value = 0
    dut.cmd_ctx_id.value = 0
    dut.cmd_engine_op.value = 0
    dut.cmd_sec_lvl.value = 0
    dut.cmd_src_a_bank.value = 0
    dut.cmd_src_a_poly.value = 0
    dut.cmd_src_b_bank.value = 0
    dut.cmd_src_b_poly.value = 0
    dut.cmd_dst_bank.value = 0
    dut.cmd_dst_poly.value = 0
    dut.out_tready.value = 1
    dut.in_tvalid.value = 0
    dut.in_tdata.value = 0
    dut.in_tlast.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def run_aux_cmd(
    dut,
    op: int,
    sec_lvl: int,
    src_a_bank: int = 0,
    src_a_poly: int = 0,
    src_b_bank: int = 0,
    src_b_poly: int = 0,
    dst_bank: int = 0,
    dst_poly: int = 0,
    ctx_id: int = 0,
) -> Tuple[int, int, int]:
    """Execute a memory-to-memory or norm-check aux command.

    Returns (poly_fail_flag, hint_weight, read_count).
    """
    while not int(dut.cmd_ready.value):
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = op
    dut.cmd_sec_lvl.value = sec_lvl
    dut.cmd_src_a_bank.value = src_a_bank
    dut.cmd_src_a_poly.value = src_a_poly
    dut.cmd_src_b_bank.value = src_b_bank
    dut.cmd_src_b_poly.value = src_b_poly
    dut.cmd_dst_bank.value = dst_bank
    dut.cmd_dst_poly.value = dst_poly
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    done_seen = False
    fail_flag = 0
    hw_weight = 0
    rd_count = 0

    for _ in range(4000):
        await RisingEdge(dut.clk_sys)
        if (
            int(dut.mem_req_valid.value)
            and int(dut.mem_req_ready.value)
            and not int(dut.mem_we.value)
        ):
            rd_count += 1

        if int(dut.done_valid.value):
            assert int(dut.done_ctx_id.value) == ctx_id, "ctx_id mismatch on done_valid"
            fail_flag = int(dut.poly_fail_flag.value)
            hw_weight = int(dut.hint_weight.value)
            done_seen = True
            break

        assert int(dut.poly_fail_flag.value) == 0, (
            "poly_fail_flag asserted before done_valid"
        )

    assert done_seen, f"Aux op={op} timed out waiting for done_valid"
    return fail_flag, hw_weight, rd_count


async def run_hint_unpack(
    dut,
    hint_bytes: bytes,
    sec_lvl: int,
    dst_bank: int,
    dst_poly: int,
    ctx_id: int = 0,
    bubble_prob: float = 0.0,
    rng: random.Random | None = None,
    force_early_tlast: bool = False,
) -> int:
    """Stream hint_bytes into AUX_OP_HINT_UNPACK and return poly_fail_flag."""
    padded = hint_bytes + b"\x00" * ((8 - (len(hint_bytes) % 8)) % 8)
    beats = [
        int.from_bytes(padded[i : i + 8], "little")
        for i in range(0, len(padded), 8)
    ]

    while not int(dut.cmd_ready.value):
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = AUX_OP_HINT_UNPACK
    dut.cmd_sec_lvl.value = sec_lvl
    dut.cmd_dst_bank.value = dst_bank
    dut.cmd_dst_poly.value = dst_poly
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    beat_idx = 0
    done_seen = False
    fail_flag = 0

    for _ in range(4000):
        if beat_idx < len(beats):
            if bubble_prob > 0.0 and rng is not None and rng.random() < bubble_prob:
                dut.in_tvalid.value = 0
            else:
                dut.in_tvalid.value = 1
                dut.in_tdata.value = beats[beat_idx]
                is_last = (beat_idx == len(beats) - 1) or (force_early_tlast and beat_idx == 1)
                dut.in_tlast.value = 1 if is_last else 0
        else:
            dut.in_tvalid.value = 0
            dut.in_tlast.value = 0

        await RisingEdge(dut.clk_sys)

        if int(dut.in_tvalid.value) and int(dut.in_tready.value):
            if force_early_tlast and beat_idx == 1:
                beat_idx = len(beats)
            else:
                beat_idx += 1

        if int(dut.done_valid.value):
            assert int(dut.done_ctx_id.value) == ctx_id
            fail_flag = int(dut.poly_fail_flag.value)
            done_seen = True
            break

        assert int(dut.poly_fail_flag.value) == 0, (
            "poly_fail_flag asserted before done_valid in HintBitUnpack"
        )

    dut.in_tvalid.value = 0
    dut.in_tlast.value = 0
    assert done_seen, "HintBitUnpack timed out waiting for done_valid"
    return fail_flag


async def run_hint_pack(
    dut,
    sec_lvl: int,
    src_bank: int,
    src_poly: int,
    expected_len: int,
    ctx_id: int = 0,
    bp_prob: float = 0.0,
    rng: random.Random | None = None,
) -> Tuple[bytes, int, int]:
    """Run AUX_OP_HINT_PACK and return (hint_bytes, poly_fail_flag, hint_weight)."""
    while not int(dut.cmd_ready.value):
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = AUX_OP_HINT_PACK
    dut.cmd_sec_lvl.value = sec_lvl
    dut.cmd_src_a_bank.value = src_bank
    dut.cmd_src_a_poly.value = src_poly
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    beats: List[int] = []
    saw_last = False
    done_seen = False
    fail_flag = 0
    hw_weight = 0

    for _ in range(6000):
        if bp_prob > 0.0 and rng is not None:
            dut.out_tready.value = 0 if rng.random() < bp_prob else 1
        else:
            dut.out_tready.value = 1

        await RisingEdge(dut.clk_sys)

        if int(dut.out_tvalid.value) and int(dut.out_tready.value):
            beats.append(int(dut.out_tdata.value))
            if int(dut.out_tlast.value):
                saw_last = True

        if int(dut.done_valid.value):
            assert int(dut.done_ctx_id.value) == ctx_id
            fail_flag = int(dut.poly_fail_flag.value)
            hw_weight = int(dut.hint_weight.value)
            done_seen = True
            break

        assert int(dut.poly_fail_flag.value) == 0, (
            "poly_fail_flag asserted before done_valid in HintBitPack"
        )

    dut.out_tready.value = 1
    assert done_seen, "HintBitPack timed out waiting for done_valid"
    assert saw_last, "HintBitPack did not assert out_tlast"
    raw = b"".join(w.to_bytes(8, "little") for w in beats)
    return raw[:expected_len], fail_flag, hw_weight


@cocotb.test()
async def cocotb_test_aux_poly_unit_dumps(dut):
    """Verify all vectors in golden/vectors/dumps/units/aux_poly_unit.json."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.35, seed=108)
    mem_task = cocotb.start_soon(mem.run())
    rng = random.Random(208)

    unit_data = json.loads((DUMPS_DIR / "units" / "aux_poly_unit.json").read_text())

    # 1. Power2Round (ML-DSA-65)
    p2r = unit_data["power2round_65"]
    t_words = [int(h, 16) for h in p2r["t_words184"]]
    t1_exp = [int(h, 16) for h in p2r["t1_words184"]]
    t0_exp = [int(h, 16) for h in p2r["t0_words184"]]
    mem.load_poly(0, 5, 0, t_words)
    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_POWER2ROUND, LVL_65,
        src_a_bank=5, src_a_poly=0,
        src_b_bank=5, src_b_poly=1,
        dst_bank=5, dst_poly=2,
        ctx_id=0,
    )
    assert fail == 0
    assert mem.read_poly(0, 5, 2) == t1_exp, "Power2Round t1 mismatch"
    assert mem.read_poly(0, 5, 1) == t0_exp, "Power2Round t0 mismatch"

    # 2. Decompose, HighBits, LowBits, MakeHint (ML-DSA-65)
    dm = unit_data["decompose_and_makehint_65"]
    w_words = [int(h, 16) for h in dm["w_words184"]]
    w1_exp = [int(h, 16) for h in dm["w1_words184"]]
    neg_ct0_words = [int(h, 16) for h in dm["neg_ct0_words184"]]
    r0_exp = [int(h, 16) for h in dm["r0_words184"]]
    h_exp = [int(h, 16) for h in dm["h_words184"]]

    w_coeffs = ref.words184_to_poly(w_words)
    w0_exp_words = ref.poly_to_words184([ref.decompose(c, 261888)[1] for c in w_coeffs])

    mem.load_poly(0, 3, 0, w_words)
    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_DECOMPOSE, LVL_65,
        src_a_bank=3, src_a_poly=0,
        src_b_bank=6, src_b_poly=0,
        dst_bank=6, dst_poly=1,
    )
    assert fail == 0
    assert mem.read_poly(0, 6, 1) == w1_exp, "Decompose w1 mismatch"
    assert mem.read_poly(0, 6, 0) == w0_exp_words, "Decompose w0 mismatch"

    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_HIGHBITS, LVL_65,
        src_a_bank=3, src_a_poly=0, dst_bank=6, dst_poly=2,
    )
    assert fail == 0
    assert mem.read_poly(0, 6, 2) == w1_exp, "HighBits w1 mismatch"

    # LowBits on (w - cs2) from sign dump
    sign_dir = DUMPS_DIR / "mldsa65" / "sign" / "attempt_last"
    cs2_words = [int(line, 16) for line in (sign_dir / "cs2_0_words.hex").read_text().splitlines() if line]
    cs2_coeffs = ref.words184_to_poly(cs2_words)
    w_minus_cs2 = ref.poly_sub(w_coeffs, cs2_coeffs)
    mem.load_poly(0, 3, 1, ref.poly_to_words184(w_minus_cs2))
    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_LOWBITS_CHK, LVL_65,
        src_a_bank=3, src_a_poly=1, dst_bank=6, dst_poly=3,
    )
    assert fail == 0, "Expected r0 norm check to pass on accepted attempt"
    assert mem.read_poly(0, 6, 3) == r0_exp, "LowBits r0 mismatch"

    # MakeHint(z = -ct0, r = w - cs2 + ct0)
    neg_ct0_coeffs = ref.words184_to_poly(neg_ct0_words)
    ct0_coeffs = [(ref.Q - c) % ref.Q for c in neg_ct0_coeffs]
    w_cs2_ct0 = ref.poly_add(w_minus_cs2, ct0_coeffs)
    mem.load_poly(0, 6, 4, neg_ct0_words)
    mem.load_poly(0, 6, 5, ref.poly_to_words184(w_cs2_ct0))
    fail, hw_wt, _ = await run_aux_cmd(
        dut, AUX_OP_MAKEHINT, LVL_65,
        src_a_bank=6, src_a_poly=4,
        src_b_bank=6, src_b_poly=5,
        dst_bank=6, dst_poly=6,
    )
    assert fail == 0
    assert mem.read_poly(0, 6, 6) == h_exp, "MakeHint h mismatch"
    assert hw_wt == sum(ref.words184_to_poly(h_exp)), "MakeHint weight mismatch"

    # 3. UseHint (ML-DSA-65)
    uh = unit_data["usehint_65"]
    uh_h = [int(h, 16) for h in uh["h_words184"]]
    uh_w = [int(h, 16) for h in uh["w_approx_words184"]]
    uh_w1_exp = [int(h, 16) for h in uh["w1_prime_words184"]]
    mem.load_poly(0, 6, 7, uh_h)
    mem.load_poly(0, 6, 8, uh_w)
    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_USEHINT, LVL_65,
        src_a_bank=6, src_a_poly=7,
        src_b_bank=6, src_b_poly=8,
        dst_bank=6, dst_poly=9,
    )
    assert fail == 0
    assert mem.read_poly(0, 6, 9) == uh_w1_exp, "UseHint w1_prime mismatch"

    # 4. Post-coeff-255 norm checker (ML-DSA-65)
    nc = unit_data["norm_check_65"]
    mem.load_poly(0, 6, 10, [int(h, 16) for h in nc["pass_words184"]])
    fail, _, rds = await run_aux_cmd(dut, AUX_OP_NORM_Z, LVL_65, src_a_bank=6, src_a_poly=10)
    assert fail == 0 and rds == 32

    mem.load_poly(0, 6, 11, [int(h, 16) for h in nc["fail_coeff255_words184"]])
    fail, _, rds = await run_aux_cmd(dut, AUX_OP_NORM_Z, LVL_65, src_a_bank=6, src_a_poly=11)
    assert fail == 1 and rds == 32, "Expected norm fail=1 strictly after reading all 32 words"

    # 5. Wycheproof malformed hints in aux_poly_unit.json
    for item in unit_data["wycheproof_malformed_hints_44"]:
        hb = bytes.fromhex(item["hint_bytes_hex"])
        fail = await run_hint_unpack(
            dut, hb, LVL_44, dst_bank=6, dst_poly=12, bubble_prob=0.35, rng=rng
        )
        assert fail == 1, f"Failed to reject Wycheproof tcId={item['tcId']}: {item['comment']}"

    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_all_levels_acvp_and_wycheproof(dut):
    """Verify Power2Round, Decompose boundaries, MakeHint, UseHint, HintCodec, and NormCheck across 44/65/87."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.25, seed=308)
    mem_task = cocotb.start_soon(mem.run())
    rng = random.Random(408)

    kg_json = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text())
    sv_json = json.loads((ACVP_DIR / "ML-DSA-sigVer-FIPS204.json").read_text())

    level_cfgs = [
        ("ML-DSA-44", LVL_44, "mldsa_44_verify_test.json"),
        ("ML-DSA-65", LVL_65, "mldsa_65_verify_test.json"),
        ("ML-DSA-87", LVL_87, "mldsa_87_verify_test.json"),
    ]

    for lvl_name, lvl_code, wp_fname in level_cfgs:
        p = ref.get_params(lvl_name)

        # Real ACVP KeyGen -> Power2Round on full vector t[0..k-1]
        kg_tc = next(g["tests"][0] for g in kg_json["testGroups"] if g["parameterSet"] == lvl_name)
        kg_trace: Dict = {}
        ref.keygen(bytes.fromhex(kg_tc["seed"]), lvl_name, trace=kg_trace)
        mem.load_poly(0, 4, 0, ref.poly_to_words184(kg_trace["t"][0]))
        fail, _, _ = await run_aux_cmd(
            dut, AUX_OP_POWER2ROUND, lvl_code,
            src_a_bank=4, src_a_poly=0,
            src_b_bank=5, src_b_poly=0,
            dst_bank=5, dst_poly=1,
        )
        assert fail == 0
        assert mem.read_poly(0, 5, 1) == ref.poly_to_words184(kg_trace["t1"][0])
        assert mem.read_poly(0, 5, 0) == ref.poly_to_words184(kg_trace["t0"][0])

        # Decompose & UseHint boundary sweep (incl. q-1, q-2, gamma2, 2*gamma2, use_hint(1,0))
        g2 = p.gamma2
        boundary_r = [
            0, 1, 2,
            g2 - 1, g2, g2 + 1, g2 + 2,
            2 * g2 - 1, 2 * g2, 2 * g2 + 1,
            ref.Q - 1 - g2 - 1, ref.Q - 1 - g2, ref.Q - 1 - g2 + 1,
            ref.Q - 3, ref.Q - 2, ref.Q - 1,
        ]
        while len(boundary_r) < 256:
            boundary_r.append(rng.randrange(ref.Q))
        boundary_h = [(i & 1) for i in range(256)]
        # Ensure use_hint(1, 0) and use_hint(1, q-1) are explicitly exercised
        boundary_h[0] = 1
        boundary_h[15] = 1

        exp_r1 = [ref.decompose(r, g2)[0] for r in boundary_r]
        exp_r0 = [ref.decompose(r, g2)[1] for r in boundary_r]
        exp_uh = [ref.use_hint(h, r, g2) for h, r in zip(boundary_h, boundary_r)]

        mem.load_poly(0, 3, 0, ref.poly_to_words184(boundary_r))
        mem.load_poly(0, 3, 1, ref.poly_to_words184(boundary_h))
        fail, _, _ = await run_aux_cmd(
            dut, AUX_OP_DECOMPOSE, lvl_code,
            src_a_bank=3, src_a_poly=0,
            src_b_bank=6, src_b_poly=0,
            dst_bank=6, dst_poly=1,
        )
        assert fail == 0
        assert mem.read_poly(0, 6, 1) == ref.poly_to_words184(exp_r1), f"{lvl_name} Decompose boundary r1"
        assert mem.read_poly(0, 6, 0) == ref.poly_to_words184(exp_r0), f"{lvl_name} Decompose boundary r0"

        fail, _, _ = await run_aux_cmd(
            dut, AUX_OP_USEHINT, lvl_code,
            src_a_bank=3, src_a_poly=1,
            src_b_bank=3, src_b_poly=0,
            dst_bank=6, dst_poly=2,
        )
        assert fail == 0
        assert mem.read_poly(0, 6, 2) == ref.poly_to_words184(exp_uh), f"{lvl_name} UseHint boundary"

        # Real ACVP Verify -> HintBitUnpack + HintBitPack round-trip + UseHint
        sv_tc = next(
            t
            for g in sv_json["testGroups"]
            if g["parameterSet"] == lvl_name and g["signatureInterface"] == "external" and g["preHash"] == "pure"
            for t in g["tests"]
            if t["testPassed"]
        )
        sv_trace: Dict = {}
        ok = ref.verify(
            bytes.fromhex(sv_tc["pk"]),
            bytes.fromhex(sv_tc["message"]),
            bytes.fromhex(sv_tc["signature"]),
            lvl_name,
            ctx=bytes.fromhex(sv_tc.get("context", "")),
            trace=sv_trace,
        )
        assert ok is True
        sig_bytes = bytes.fromhex(sv_tc["signature"])
        hint_bytes = sig_bytes[-(p.omega + p.k) :]

        fail = await run_hint_unpack(
            dut, hint_bytes, lvl_code, dst_bank=6, dst_poly=10, bubble_prob=0.25, rng=rng
        )
        assert fail == 0, f"{lvl_name} valid HintBitUnpack failed"
        for i in range(p.k):
            assert mem.read_poly(0, 6, 10 + i) == ref.poly_to_words184(sv_trace["h"][i])

        packed_back, pack_fail, pack_wt = await run_hint_pack(
            dut, lvl_code, src_bank=6, src_poly=10, expected_len=len(hint_bytes), bp_prob=0.25, rng=rng
        )
        assert pack_fail == 0
        assert packed_back == hint_bytes, f"{lvl_name} HintBitPack round-trip mismatch"
        assert pack_wt == sum(bit for poly in sv_trace["h"] for bit in poly)

        # UseHint on real w_approx[0]
        mem.load_poly(0, 6, 20, ref.poly_to_words184(sv_trace["w_approx"][0]))
        fail, _, _ = await run_aux_cmd(
            dut, AUX_OP_USEHINT, lvl_code,
            src_a_bank=6, src_a_poly=10,
            src_b_bank=6, src_b_poly=20,
            dst_bank=6, dst_poly=21,
        )
        assert fail == 0
        assert mem.read_poly(0, 6, 21) == ref.poly_to_words184(sv_trace["w1_prime"][0])

        # Wycheproof ALL InvalidHintsEncoding test cases for this parameter set
        wp_data = json.loads((WYCHEPROOF_DIR / wp_fname).read_text())
        wp_cnt = 0
        for g in wp_data["testGroups"]:
            for t in g["tests"]:
                if "InvalidHintsEncoding" in t.get("flags", []):
                    sig = bytes.fromhex(t["sig"])
                    if len(sig) == p.sig_bytes:
                        hb = sig[-(p.omega + p.k) :]
                        fail = await run_hint_unpack(dut, hb, lvl_code, dst_bank=6, dst_poly=30)
                        assert fail == 1, f"{lvl_name} Wycheproof tcId={t['tcId']} ({t['comment']}) not rejected!"
                        wp_cnt += 1
        assert wp_cnt > 0

        # NormCheck exact boundaries across Z, R0, CT0 (coeffs 0, 127, 255; + and -)
        norm_cases = [
            (AUX_OP_NORM_Z, p.gamma1 - p.beta),
            (AUX_OP_NORM_R0, p.gamma2 - p.beta),
            (AUX_OP_NORM_CT0, p.gamma2),
        ]
        for norm_op, bound in norm_cases:
            # Passing: alternating +(bound-1) and -(bound-1) mod q
            pass_poly = [
                (bound - 1) if (i & 1) == 0 else (ref.Q - (bound - 1))
                for i in range(256)
            ]
            mem.load_poly(0, 6, 40, ref.poly_to_words184(pass_poly))
            fail, _, rds = await run_aux_cmd(dut, norm_op, lvl_code, src_a_bank=6, src_a_poly=40)
            assert fail == 0 and rds == 32, f"{lvl_name} op={norm_op} bound-1 failed"

            # Failing at coeff 0, 127, and 255 (both +bound and -bound mod q)
            for fail_idx, val in [(0, bound), (127, ref.Q - bound), (255, bound), (255, ref.Q - bound)]:
                bad_poly = list(pass_poly)
                bad_poly[fail_idx] = val
                mem.load_poly(0, 6, 41, ref.poly_to_words184(bad_poly))
                fail, _, rds = await run_aux_cmd(dut, norm_op, lvl_code, src_a_bank=6, src_a_poly=41)
                assert fail == 1 and rds == 32, (
                    f"{lvl_name} op={norm_op} fail_idx={fail_idx} val={val} did not fail post-255"
                )

    # Extra edge cases: truncated HintBitUnpack stream, non-binary UseHint, MakeHint > omega,
    # AUX_OP_LOWBITS vs AUX_OP_LOWBITS_CHK, HintBitPack > omega, and non-zero ctx_id=1
    fail = await run_hint_unpack(
        dut, bytes(84), LVL_44, dst_bank=6, dst_poly=50, ctx_id=1, force_early_tlast=True
    )
    assert fail == 1, "Expected fail=1 on truncated HintBitUnpack stream"

    bad_h_poly = [2] + [0] * 255
    mem.load_poly(1, 6, 51, ref.poly_to_words184(bad_h_poly))
    mem.load_poly(1, 6, 52, ref.poly_to_words184([0] * 256))
    fail, _, _ = await run_aux_cmd(
        dut, AUX_OP_USEHINT, LVL_65, src_a_bank=6, src_a_poly=51, src_b_bank=6, src_b_poly=52, dst_bank=6, dst_poly=53, ctx_id=1
    )
    assert fail == 1, "Expected fail=1 on non-binary h coeff in UseHint"

    # MakeHint exceeding omega=55 (all 256 coeffs differ in HighBits)
    mem.load_poly(1, 6, 54, ref.poly_to_words184([261889] * 256))
    mem.load_poly(1, 6, 55, ref.poly_to_words184([0] * 256))
    fail, wt, _ = await run_aux_cmd(
        dut, AUX_OP_MAKEHINT, LVL_65, src_a_bank=6, src_a_poly=54, src_b_bank=6, src_b_poly=55, dst_bank=6, dst_poly=56, ctx_id=1
    )
    assert wt == 256 and fail == 1, "Expected MakeHint weight=256 and fail=1 (> omega=55)"

    # AUX_OP_LOWBITS vs AUX_OP_LOWBITS_CHK when r0 at coeff 255 == gamma2 - beta (261692 for 65)
    r0_edge = [0] * 255 + [261692]
    mem.load_poly(1, 6, 57, ref.poly_to_words184(r0_edge))
    fail_lb, _, _ = await run_aux_cmd(
        dut, AUX_OP_LOWBITS, LVL_65, src_a_bank=6, src_a_poly=57, dst_bank=6, dst_poly=58, ctx_id=1
    )
    assert fail_lb == 0 and mem.read_poly(1, 6, 58) == ref.poly_to_words184(r0_edge)
    fail_lbc, _, _ = await run_aux_cmd(
        dut, AUX_OP_LOWBITS_CHK, LVL_65, src_a_bank=6, src_a_poly=57, dst_bank=6, dst_poly=59, ctx_id=1
    )
    assert fail_lbc == 1 and mem.read_poly(1, 6, 59) == ref.poly_to_words184(r0_edge)

    # HintBitPack exceeding omega=55 (e.g. 1 poly with 60 ones)
    for i in range(6):
        h_ovf = [1] * 10 + [0] * 246
        mem.load_poly(1, 6, 20 + i, ref.poly_to_words184(h_ovf))
    _, hpk_fail, hpk_wt = await run_hint_pack(
        dut, LVL_65, src_bank=6, src_poly=20, expected_len=61, ctx_id=1
    )
    assert hpk_wt == 60 and hpk_fail == 1, "Expected HintBitPack weight=60 and fail=1 (> omega=55)"

    mem.stop()
    await mem_task


# -----------------------------------------------------------------------------
# Sprint-2 Rank 3.1: Stream-pipeline throughput, in-place aliasing & dense hints
# -----------------------------------------------------------------------------
AUX_OP_POLY_ADD = 12
AUX_OP_POLY_SUB = 13
AUX_OP_POLY_NEG = 14

CLK_PERIOD_PS = 6666

# Rank 3.1 per-poly aux_busy ceilings (cmd accept -> done_valid, zero stalls).
# Single-port bus floor = 32 x (reads + writes) per poly (64 / 96) plus fill;
# MakeHint is compute-bound at 4 half-word slots per word (128) plus fill.
STREAM_CYC_CEIL = {
    "HIGHBITS": 85,
    "LOWBITS_CHK": 85,
    "POLY_NEG": 85,
    "DECOMPOSE": 115,
    "POWER2ROUND": 115,
    "USEHINT": 115,
    "POLY_ADD": 115,
    "POLY_SUB": 115,
    "MAKEHINT": 150,
    "NORM_Z": 45,
}

# HintBitPack (k polys, prefetch-overlapped scan): ~k x (32 + 2) + clear/send fill
HPK_CYC_CEIL = {LVL_44: 200, LVL_65: 280, LVL_87: 360}


def _rand_poly(rng: random.Random, lo: int = 0, hi: int = ref.Q - 1) -> List[int]:
    return [rng.randint(lo, hi) for _ in range(256)]


def _centered_abs(c: int) -> int:
    c %= ref.Q
    return min(c, ref.Q - c)


async def _timed(coro) -> Tuple[Tuple[int, int, int], int]:
    from cocotb.utils import get_sim_time

    t0 = get_sim_time("ps")
    res = await coro
    t1 = get_sim_time("ps")
    return res, int(round((t1 - t0) / CLK_PERIOD_PS))


async def _stream_op_suite(dut, mem: PolyMemModel, rng: random.Random, lvl: int,
                           in_place: bool, cyc: Dict[str, int] | None) -> None:
    """Run every streamed ST_POLY_RUN / ST_NORM_RUN op once, bit-exact vs golden ref."""
    p = ref.get_params(lvl)
    g2 = p.gamma2
    bank = 6

    def run(op, **kw):
        return _timed(run_aux_cmd(dut, op, lvl, **kw))

    # HIGHBITS
    a = _rand_poly(rng)
    mem.load_poly(0, 3, 0, ref.poly_to_words184(a))
    (fail, _, _), n = await run(AUX_OP_HIGHBITS, src_a_bank=3, src_a_poly=0,
                                dst_bank=bank, dst_poly=0 if not in_place else 0)
    assert fail == 0
    assert mem.read_poly(0, bank, 0) == ref.poly_to_words184([ref.high_bits(c, g2) for c in a]), "HIGHBITS"
    if cyc is not None:
        cyc["HIGHBITS"] = n

    # LOWBITS_CHK (in place when requested)
    a = _rand_poly(rng)
    src = (bank, 1)
    dst = (bank, 1) if in_place else (bank, 2)
    mem.load_poly(0, src[0], src[1], ref.poly_to_words184(a))
    (fail, _, _), n = await run(AUX_OP_LOWBITS_CHK, src_a_bank=src[0], src_a_poly=src[1],
                                dst_bank=dst[0], dst_poly=dst[1])
    r0 = [ref.low_bits(c, g2) for c in a]
    assert fail == int(any(abs(x) >= g2 - p.beta for x in r0)), "LOWBITS_CHK fail flag"
    assert mem.read_poly(0, dst[0], dst[1]) == ref.poly_to_words184([x % ref.Q for x in r0]), "LOWBITS_CHK"
    if cyc is not None:
        cyc["LOWBITS_CHK"] = n

    # DECOMPOSE (r1 -> dst, r0 -> src_b)
    a = _rand_poly(rng)
    mem.load_poly(0, 3, 2, ref.poly_to_words184(a))
    (fail, _, _), n = await run(AUX_OP_DECOMPOSE, src_a_bank=3, src_a_poly=2,
                                src_b_bank=bank, src_b_poly=3, dst_bank=bank, dst_poly=4)
    assert fail == 0
    assert mem.read_poly(0, bank, 4) == ref.poly_to_words184([ref.decompose(c, g2)[0] for c in a]), "DECOMPOSE r1"
    assert mem.read_poly(0, bank, 3) == ref.poly_to_words184([ref.decompose(c, g2)[1] % ref.Q for c in a]), "DECOMPOSE r0"
    if cyc is not None:
        cyc["DECOMPOSE"] = n

    # POWER2ROUND (t1 -> dst, t0 -> src_b)
    a = _rand_poly(rng)
    mem.load_poly(0, 3, 3, ref.poly_to_words184(a))
    (fail, _, _), n = await run(AUX_OP_POWER2ROUND, src_a_bank=3, src_a_poly=3,
                                src_b_bank=bank, src_b_poly=5, dst_bank=bank, dst_poly=6)
    assert fail == 0
    assert mem.read_poly(0, bank, 6) == ref.poly_to_words184([ref.power2round(c)[0] for c in a]), "P2R t1"
    assert mem.read_poly(0, bank, 5) == ref.poly_to_words184([ref.power2round(c)[1] % ref.Q for c in a]), "P2R t0"
    if cyc is not None:
        cyc["POWER2ROUND"] = n

    # USEHINT(h = src_a, r = src_b)
    h = [rng.randint(0, 1) for _ in range(256)]
    r = _rand_poly(rng)
    mem.load_poly(0, bank, 7, ref.poly_to_words184(h))
    mem.load_poly(0, bank, 8, ref.poly_to_words184(r))
    (fail, _, _), n = await run(AUX_OP_USEHINT, src_a_bank=bank, src_a_poly=7,
                                src_b_bank=bank, src_b_poly=8, dst_bank=bank, dst_poly=9)
    assert fail == 0
    assert mem.read_poly(0, bank, 9) == ref.poly_to_words184([ref.use_hint(x, y, g2) for x, y in zip(h, r)]), "USEHINT"
    if cyc is not None:
        cyc["USEHINT"] = n

    # MAKEHINT(z = src_a, r = src_b): small z so weight stays near/below omega
    z = [rng.randint(-40, 40) % ref.Q for _ in range(256)]
    r = _rand_poly(rng)
    mem.load_poly(0, bank, 10, ref.poly_to_words184(z))
    mem.load_poly(0, bank, 11, ref.poly_to_words184(r))
    (fail, wt, _), n = await run(AUX_OP_MAKEHINT, src_a_bank=bank, src_a_poly=10,
                                 src_b_bank=bank, src_b_poly=11, dst_bank=bank, dst_poly=12)
    h_exp = [ref.make_hint(x, y, g2) for x, y in zip(z, r)]
    assert wt == sum(h_exp), "MAKEHINT weight"
    assert fail == int(sum(h_exp) > p.omega), "MAKEHINT fail flag"
    assert mem.read_poly(0, bank, 12) == ref.poly_to_words184(h_exp), "MAKEHINT"
    if cyc is not None:
        cyc["MAKEHINT"] = n

    # POLY_ADD (in place: dst == src_b, as ctx_sequencer S1_ADD_Z)
    a = _rand_poly(rng)
    b = _rand_poly(rng)
    mem.load_poly(0, 2, 13, ref.poly_to_words184(a))
    mem.load_poly(0, bank, 14, ref.poly_to_words184(b))
    dst_p = 14 if in_place else 15
    (fail, _, _), n = await run(AUX_OP_POLY_ADD, src_a_bank=2, src_a_poly=13,
                                src_b_bank=bank, src_b_poly=14, dst_bank=bank, dst_poly=dst_p)
    assert fail == 0
    assert mem.read_poly(0, bank, dst_p) == ref.poly_to_words184(ref.poly_add(a, b)), "POLY_ADD"
    if cyc is not None:
        cyc["POLY_ADD"] = n

    # POLY_SUB (in place: dst == src_a, as ctx_sequencer S1_SUB_WCS2)
    a = _rand_poly(rng)
    b = _rand_poly(rng)
    mem.load_poly(0, 4, 16, ref.poly_to_words184(a))
    mem.load_poly(0, bank, 17, ref.poly_to_words184(b))
    dst = (4, 16) if in_place else (bank, 18)
    (fail, _, _), n = await run(AUX_OP_POLY_SUB, src_a_bank=4, src_a_poly=16,
                                src_b_bank=bank, src_b_poly=17, dst_bank=dst[0], dst_poly=dst[1])
    assert fail == 0
    assert mem.read_poly(0, dst[0], dst[1]) == ref.poly_to_words184(ref.poly_sub(a, b)), "POLY_SUB"
    if cyc is not None:
        cyc["POLY_SUB"] = n

    # POLY_NEG (in place: dst == src_a, as ctx_sequencer S1_NEG_CT0)
    a = _rand_poly(rng)
    a[0] = 0  # -(0) mod q == 0 edge
    mem.load_poly(0, bank, 19, ref.poly_to_words184(a))
    dst_p = 19 if in_place else 20
    (fail, _, _), n = await run(AUX_OP_POLY_NEG, src_a_bank=bank, src_a_poly=19,
                                dst_bank=bank, dst_poly=dst_p)
    assert fail == 0
    assert mem.read_poly(0, bank, dst_p) == ref.poly_to_words184(ref.poly_sub([0] * 256, a)), "POLY_NEG"
    if cyc is not None:
        cyc["POLY_NEG"] = n

    # NORM_Z (pass case, centered |z| < gamma1 - beta)
    zb = p.gamma1 - p.beta
    z = [rng.randint(-(zb - 1), zb - 1) % ref.Q for _ in range(256)]
    mem.load_poly(0, bank, 21, ref.poly_to_words184(z))
    (fail, _, rds), n = await run(AUX_OP_NORM_Z, src_a_bank=bank, src_a_poly=21)
    assert fail == int(any(_centered_abs(c) >= zb for c in z)) and rds == 32, "NORM_Z"
    if cyc is not None:
        cyc["NORM_Z"] = n


@cocotb.test()
async def cocotb_test_stream_pipeline_throughput(dut):
    """Rank 3.1: streamed per-poly aux_busy ceilings (zero stalls), bit-exact vs golden ref."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.0, seed=508)
    mem_task = cocotb.start_soon(mem.run())
    rng = random.Random(608)

    for lvl, lvl_name in ((LVL_65, "ML-DSA-65"), (LVL_44, "ML-DSA-44"), (LVL_87, "ML-DSA-87")):
        cyc: Dict[str, int] = {}
        await _stream_op_suite(dut, mem, rng, lvl, in_place=True, cyc=cyc)

        # HintBitPack with a near-omega random hint vector (Sign-like weight)
        p = ref.get_params(lvl)
        h = [[0] * 256 for _ in range(p.k)]
        while sum(map(sum, h)) < p.omega - 5:
            h[rng.randrange(p.k)][rng.randrange(256)] = 1
        for i in range(p.k):
            mem.load_poly(0, 6, 40 + i, ref.poly_to_words184(h[i]))
        (packed, fail, hw), n_hpk = await _timed(run_hint_pack(
            dut, lvl, src_bank=6, src_poly=40, expected_len=p.omega + p.k
        ))
        assert fail == 0 and hw == sum(map(sum, h))
        assert packed == ref.hint_bit_pack(h, p.omega, p.k), f"{lvl_name} HintBitPack bytes"
        cyc["HINT_PACK"] = n_hpk
        report = ", ".join(f"{k}={v}" for k, v in cyc.items())
        dut._log.info("Rank 3.1 %s aux_busy cyc/poly: %s", lvl_name, report)
        for name, n in cyc.items():
            ceil = HPK_CYC_CEIL[lvl] if name == "HINT_PACK" else STREAM_CYC_CEIL[name]
            assert n <= ceil, f"{lvl_name} {name} took {n} cyc > Rank 3.1 ceiling {ceil}"

    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_stream_pipeline_stalls_in_place(dut):
    """Rank 3.1: in-place / out-of-place streamed ops under 35% and 70% bus stalls."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    for stall, seed in ((0.35, 708), (0.70, 709)):
        mem = PolyMemModel(dut, stall_prob=stall, seed=seed)
        mem_task = cocotb.start_soon(mem.run())
        rng = random.Random(seed + 100)
        for lvl in (LVL_44, LVL_65, LVL_87):
            for in_place in (True, False):
                await _stream_op_suite(dut, mem, rng, lvl, in_place=in_place, cyc=None)
        mem.stop()
        await mem_task
        await RisingEdge(dut.clk_sys)


@cocotb.test()
async def cocotb_test_hint_pack_dense_prefetch(dut):
    """Rank 3.1: HintBitPack prefetch + 2-ones/cycle scan on dense/sparse words, all levels."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    rng = random.Random(808)
    for stall, bp in ((0.0, 0.0), (0.35, 0.35)):
        mem = PolyMemModel(dut, stall_prob=stall, seed=809)
        mem_task = cocotb.start_soon(mem.run())
        for lvl in (LVL_44, LVL_65, LVL_87):
            p = ref.get_params(lvl)
            for case in range(4):
                h = [[0] * 256 for _ in range(p.k)]
                budget = p.omega if case != 3 else p.omega + 5
                positions = []
                if case == 0:
                    # Dense full words (8 ones), split across polys
                    for i in range(p.k):
                        positions += [(i, j) for j in range(8 * (i % 4), 8 * (i % 4) + 8)]
                elif case == 1:
                    # Odd-count clusters (3, 5, 7 ones) + isolated coefficient 255s
                    for i in range(p.k):
                        w = rng.randrange(31)
                        positions += [(i, 8 * w + t) for t in range(1 + 2 * (i % 4))]
                        positions.append((i, 255))
                else:
                    # Random scatter (case 2 exactly <= omega, case 3 > omega)
                    positions = [(rng.randrange(p.k), rng.randrange(256)) for _ in range(3 * budget)]
                uniq = []
                for pos in positions:
                    if pos not in uniq:
                        uniq.append(pos)
                for (i, j) in uniq[:budget]:
                    h[i][j] = 1
                wt = sum(map(sum, h))
                for i in range(p.k):
                    mem.load_poly(0, 6, 30 + i, ref.poly_to_words184(h[i]))
                packed, fail, hw = await run_hint_pack(
                    dut, lvl, src_bank=6, src_poly=30, expected_len=p.omega + p.k,
                    bp_prob=bp, rng=rng,
                )
                assert hw == wt, f"lvl={lvl} case={case} HintBitPack weight {hw} != {wt}"
                if wt <= p.omega:
                    assert fail == 0, f"lvl={lvl} case={case} unexpected HintBitPack fail"
                    assert packed == ref.hint_bit_pack(h, p.omega, p.k), f"lvl={lvl} case={case} HintBitPack bytes"
                else:
                    assert fail == 1, f"lvl={lvl} case={case} weight {wt} > omega not rejected"
        mem.stop()
        await mem_task
        await RisingEdge(dut.clk_sys)

# -----------------------------------------------------------------------------
# Verilator 4.038 + Cocotb 1.9.2 C++ Harness & Pytest Entrypoint
# -----------------------------------------------------------------------------
_VERILATOR_4038_MAIN = r"""
#include <stdio.h>
#include <memory>
#include <string>
#include "Vtop.h"
#include "verilated.h"
#include "verilated_vpi.h"

#if VM_TRACE
#include <verilated_vcd_c.h>
#endif

static vluint64_t main_time = 0;
double sc_time_stamp() { return main_time; }

extern "C" {
void vlog_startup_routines_bootstrap(void);
}

int main(int argc, char** argv) {
    bool traceOn = false;
    const char* traceFile = "dump.vcd";
    for (int i = 1; i < argc; i++) {
        std::string arg(argv[i]);
        if (arg == "--trace") traceOn = true;
        else if (arg == "--trace-file" && i + 1 < argc) traceFile = argv[++i];
    }

    Verilated::commandArgs(argc, argv);
    std::unique_ptr<Vtop> top(new Vtop(""));
    Verilated::fatalOnVpiError(false);

    vlog_startup_routines_bootstrap();
    VerilatedVpi::callCbs(cbStartOfSimulation);

#if VM_TRACE
    std::unique_ptr<VerilatedVcdC> tfp(new VerilatedVcdC);
    if (traceOn) {
        Verilated::traceEverOn(true);
        top->trace(tfp.get(), 99);
        tfp->open(traceFile);
    }
#endif

    while (!Verilated::gotFinish()) {
        VerilatedVpi::callTimedCbs();
        VerilatedVpi::callValueCbs();

        bool again = true;
        int guard = 0;
        while (again && guard < 16) {
            top->eval();
            VerilatedVpi::callValueCbs();
            again = VerilatedVpi::callCbs(cbReadWriteSynch);
            VerilatedVpi::callValueCbs();
            guard++;
        }
        top->eval();
        VerilatedVpi::callCbs(cbReadOnlySynch);

#if VM_TRACE
        if (traceOn) tfp->dump(main_time);
#endif

        vluint64_t next_time = VerilatedVpi::cbNextDeadline();
        if (next_time == static_cast<vluint64_t>(~0ULL)) break;
        main_time = next_time;

        VerilatedVpi::callCbs(cbNextSimTime);
        VerilatedVpi::callValueCbs();
    }

    VerilatedVpi::callCbs(cbEndOfSimulation);
    top->final();
#if VM_TRACE
    if (traceOn) tfp->close();
#endif
    return 0;
}
"""


def test_aux_poly_lint_multictx():
    """Verify zero-warning Verilator -Wall lint for CTX_W=1 and CTX_W=3."""
    for ctx_w in (1, 3):
        cmd = [
            "verilator",
            "--lint-only",
            "-Wall",
            "-Wno-DECLFILENAME",
            "--sv",
            f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
            f"-GCTX_W={ctx_w}",
            "--top-module",
            "aux_poly_units",
            str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
            str(REPO_ROOT / "rtl" / "aux" / "aux_poly_units.sv"),
        ]
        subprocess.run(cmd, check=True, cwd=REPO_ROOT)


def test_aux_poly_sim():
    """Run Cocotb + Verilator simulation suite."""
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t08_aux"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "aux" / "aux_poly_units.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "aux_poly_units",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "aux_poly_units",
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        *(["--trace"] if dump_wave else []),
        str(main_cpp),
        *[str(s) for s in sources],
    ]
    subprocess.run(cmd, check=True, cwd=sim_build)
    subprocess.run(
        ["make", "-j4", "-C", str(sim_build), "-f", "Vtop.mk", f"VM_TRACE={int(dump_wave)}"],
        check=True,
    )

    env = os.environ.copy()
    env["MODULE"] = "tb.unit.test_aux_poly"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "aux_poly_units")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "aux_poly_units.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml
