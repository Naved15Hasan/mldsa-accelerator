#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T06_SAMPLERS
(rtl/hash/rej_ntt_poly.sv, hash_keccak0.sv, hash_keccak1.sv).

Verifies:
  1. RejNTTPoly (Keccak-0) against golden/vectors/dumps/units/samplers_unit.json,
     ACVP KeyGen A_hat[0][0] dumps, and asymmetric (i != j) indices across
     ML-DSA-44, -65, and -87.
  2. Keccak-0 arbitration between Mu-Gen (AXI-Stream) and RejNTTPoly (exec_cmd_if),
     including simultaneous arrival priority and back-to-back handoff.
  3. RejBoundedPoly (eta=2, eta=4), ExpandMask (gamma1=2^17, 2^19, 16-bit kappa+r),
     c_tilde (SHAKE256(mu || w1Encode(w1)) across 44/65/87), and SampleInBall
     (tau=39, 49, 60) against samplers_unit.json and ACVP stage dumps.
  4. 35% randomized poly_mem_if mem_req_ready stalls + deterministic 2-cycle BRAM
     read latency + multi-context ctx_id isolation (CTX_W=3).
  5. Strict Verilator -Wall lint for CTX_W=1 and CTX_W=3 + 0 DSP48E1 / 0 BRAM36.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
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

# Memory bank IDs matching mcsa_pkg::mem_bank_e
BANK_MAT_A = 0
BANK_Y_PING = 1
BANK_KEYS = 5
BANK_SCRATCH = 6
BANK_META = 7

# Security level codes matching mcsa_pkg::sec_lvl_e
LVL_44 = 0
LVL_65 = 1
LVL_87 = 2

# Keccak-1 opcodes matching rtl/hash/keccak1_samplers.sv
K1_OP_REJ_BOUNDED = 0
K1_OP_EXPAND_MASK = 1
K1_OP_C_TILDE = 2
K1_OP_SAMPLE_IN_BALL = 3

META_TR_POLY = 2
META_MU_POLY = 3


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32, f"Expected 32 words in {path}, got {len(lines)}"
    return [int(ln, 16) for ln in lines]


def _load_bytes_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


def _bytes_to_words64(data: bytes) -> List[int]:
    words = []
    for off in range(0, len(data), 8):
        words.append(int.from_bytes(data[off : off + 8], "little"))
    return words


def _words64_to_bytes(words: List[int]) -> bytes:
    return b"".join((w & ((1 << 64) - 1)).to_bytes(8, "little") for w in words)


class PolyMemModel:
    """Behavioral 184-bit poly_mem_if slave with deterministic 2-cycle BRAM read latency."""

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 204):
        self.dut = dut
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.mem: Dict[Tuple[int, int, int, int], int] = {}
        self.pipe: List[int | None] = [None, None]
        self.read_count = 0
        self.write_count = 0
        self._running = True

    def load_bytes(self, ctx_id: int, bank_id: int, poly_idx: int, data: bytes) -> None:
        assert len(data) % 8 == 0
        for w_idx, w_val in enumerate(_bytes_to_words64(data)):
            self.mem[(ctx_id, bank_id, poly_idx, w_idx)] = w_val

    def read_bytes(self, ctx_id: int, bank_id: int, poly_idx: int, n_bytes: int) -> bytes:
        assert n_bytes % 8 == 0
        n_words = n_bytes // 8
        words = []
        for w in range(n_words):
            val = self.mem.get((ctx_id, bank_id, poly_idx, w), 0)
            assert (val >> 64) == 0, f"Upper bits [183:64] non-zero in meta word {w}: {val:#x}"
            words.append(val)
        return _words64_to_bytes(words)

    def load_poly(self, ctx_id: int, bank_id: int, poly_idx: int, words184: List[int]) -> None:
        assert len(words184) == 32
        for w_idx, w_val in enumerate(words184):
            self.mem[(ctx_id, bank_id, poly_idx, w_idx)] = w_val

    def read_poly(self, ctx_id: int, bank_id: int, poly_idx: int) -> List[int]:
        return [self.mem.get((ctx_id, bank_id, poly_idx, w), 0) for w in range(32)]

    async def run(self) -> None:
        self.dut.mem_req_ready.value = 1
        self.dut.mem_rvalid.value = 0
        self.dut.mem_rdata.value = 0

        while self._running:
            await RisingEdge(self.dut.clk_sys)

            rsp = self.pipe.pop(0)
            if rsp is not None:
                self.dut.mem_rvalid.value = 1
                self.dut.mem_rdata.value = rsp
            else:
                self.dut.mem_rvalid.value = 0
                self.dut.mem_rdata.value = 0

            req_v = int(self.dut.mem_req_valid.value)
            req_r = int(self.dut.mem_req_ready.value)
            next_rsp = None
            if req_v and req_r:
                ctx_id = int(self.dut.mem_ctx_id.value)
                bank_id = int(self.dut.mem_bank_id.value)
                poly_idx = int(self.dut.mem_poly_idx.value)
                word_idx = int(self.dut.mem_word_idx.value)
                we = int(self.dut.mem_we.value)
                key = (ctx_id, bank_id, poly_idx, word_idx)
                if we:
                    self.mem[key] = int(self.dut.mem_wdata.value)
                    self.write_count += 1
                else:
                    next_rsp = self.mem.get(key, 0)
                    self.read_count += 1
            self.pipe.append(next_rsp)

            if self.stall_prob > 0.0 and self.rng.random() < self.stall_prob:
                self.dut.mem_req_ready.value = 0
            else:
                self.dut.mem_req_ready.value = 1

    def stop(self) -> None:
        self._running = False


async def _reset_k0(dut) -> None:
    dut.rst_n.value = 0
    dut.s_axis_tdata.value = 0
    dut.s_axis_tkeep.value = 0
    dut.s_axis_tvalid.value = 0
    dut.s_axis_tlast.value = 0
    dut.s_axis_ctx_id.value = 0
    dut.s_axis_ext_mu_mode.value = 0
    dut.s_axis_ctx_len.value = 0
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
    dut.cmd_nonce.value = 0
    dut.mem_req_ready.value = 1
    dut.mem_rdata.value = 0
    dut.mem_rvalid.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _reset_k1(dut) -> None:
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
    dut.cmd_nonce.value = 0
    dut.mem_req_ready.value = 1
    dut.mem_rdata.value = 0
    dut.mem_rvalid.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _run_cmd(
    dut,
    ctx_id: int,
    op: int,
    sec_lvl: int,
    src_a_bank: int,
    src_a_poly: int,
    src_b_bank: int,
    src_b_poly: int,
    dst_bank: int,
    dst_poly: int,
    nonce: int = 0,
    timeout: int = 5000,
) -> int:
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = op
    dut.cmd_sec_lvl.value = sec_lvl
    dut.cmd_src_a_bank.value = src_a_bank
    dut.cmd_src_a_poly.value = src_a_poly
    dut.cmd_src_b_bank.value = src_b_bank
    dut.cmd_src_b_poly.value = src_b_poly
    dut.cmd_dst_bank.value = dst_bank
    dut.cmd_dst_poly.value = dst_poly
    dut.cmd_nonce.value = nonce
    dut.cmd_valid.value = 1

    while True:
        await RisingEdge(dut.clk_sys)
        if int(dut.cmd_ready.value) == 1:
            break
    dut.cmd_valid.value = 0

    cycles = 0
    while True:
        await RisingEdge(dut.clk_sys)
        cycles += 1
        assert cycles < timeout, f"Timeout waiting for done_valid (op={op}, ctx={ctx_id})"
        if int(dut.done_valid.value) == 1:
            assert int(dut.done_ctx_id.value) == ctx_id
            assert int(dut.poly_fail_flag.value) == 0
            return cycles


async def _run_mugen(
    dut,
    ctx_id: int,
    msg: bytes,
    ctx: bytes,
) -> int:
    payload = ctx + msg
    beats: List[Tuple[int, int, int]] = []
    if len(payload) == 0:
        beats.append((0, 0, 1))
    else:
        for off in range(0, len(payload), 8):
            chunk = payload[off : off + 8]
            tdata = int.from_bytes(chunk, "little")
            tkeep = (1 << len(chunk)) - 1
            tlast = 1 if (off + 8 >= len(payload)) else 0
            beats.append((tdata, tkeep, tlast))

    dut.s_axis_ctx_id.value = ctx_id
    dut.s_axis_ext_mu_mode.value = 0
    dut.s_axis_ctx_len.value = len(ctx)
    for tdata, tkeep, tlast in beats:
        dut.s_axis_tvalid.value = 1
        dut.s_axis_tdata.value = tdata
        dut.s_axis_tkeep.value = tkeep
        dut.s_axis_tlast.value = tlast
        while True:
            await RisingEdge(dut.clk_sys)
            if int(dut.s_axis_tready.value) == 1:
                break
    dut.s_axis_tvalid.value = 0
    dut.s_axis_tlast.value = 0

    cycles = 0
    while True:
        await RisingEdge(dut.clk_sys)
        cycles += 1
        assert cycles < 5000, "Timeout waiting for mu_done"
        if int(dut.mu_done.value) == 1:
            assert int(dut.mu_done_ctx_id.value) == ctx_id
            return cycles


# =============================================================================
# Cocotb Tests for Keccak-0 (keccak0_unit: RejNTTPoly + Mu-Gen Arbitration)
# =============================================================================
@cocotb.test()
async def cocotb_k0_rej_ntt_and_mugen_arb(dut):
    """Verify RejNTTPoly vs samplers_unit.json + asymmetric (i,j) + Mu-Gen arbitration."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_k0(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.35, seed=601)
    cocotb.start_soon(mem_model.run())

    unit_json = _load_json(DUMPS_DIR / "units" / "samplers_unit.json")
    rej_vec = unit_json["rej_ntt_poly"]

    # 1. Exact unit dump match (ML-DSA-65 A_hat[0][0])
    ctx = 5
    rho = bytes.fromhex(rej_vec["rho_hex"])
    exp_words = [int(h, 16) for h in rej_vec["words184"]]
    mem_model.load_bytes(ctx, BANK_META, 0, rho)

    nonce_00 = (rej_vec["i"] << 8) | rej_vec["j"]
    cyc = await _run_cmd(dut, ctx, 0, LVL_65, BANK_META, 0, 0, 0, BANK_MAT_A, 0, nonce=nonce_00)
    got_words = mem_model.read_poly(ctx, BANK_MAT_A, 0)
    assert got_words == exp_words, "Mismatch on samplers_unit.json rej_ntt_poly"
    dut._log.info(f"RejNTTPoly (0,0) with 35% stalls completed in {cyc} cycles")

    # 2. Asymmetric (i != j) and multi-level ACVP dumps across contexts
    for lvl_tag, lvl_code, pairs in [
        ("mldsa44", LVL_44, [(0, 0), (2, 1), (1, 3)]),
        ("mldsa65", LVL_65, [(0, 0), (4, 2), (1, 4)]),
        ("mldsa87", LVL_87, [(0, 0), (7, 5), (3, 6)]),
    ]:
        kg_dir = DUMPS_DIR / lvl_tag / "keygen"
        kg_rho = _load_bytes_hex(kg_dir / "rho.hex")
        kg_a00_exp = _load_words184_hex(kg_dir / "A_hat_0_0_words.hex")

        for idx, (row_i, col_j) in enumerate(pairs):
            c_id = (idx + 2) & 0x7
            mem_model.load_bytes(c_id, BANK_META, 0, kg_rho)
            nonce = ((row_i & 0xFF) << 8) | (col_j & 0xFF)
            await _run_cmd(dut, c_id, 0, lvl_code, BANK_META, 0, 0, 0, BANK_MAT_A, idx, nonce=nonce)
            got = mem_model.read_poly(c_id, BANK_MAT_A, idx)
            exp = ref.poly_to_words184(ref.rej_ntt_poly(kg_rho, row_i, col_j))
            assert got == exp, f"RejNTTPoly mismatch for {lvl_tag} ({row_i},{col_j})"
            if row_i == 0 and col_j == 0:
                assert got == kg_a00_exp

    # 3. Simultaneous Mu-Gen + RejNTTPoly arrival arbitration on keccak0_unit
    mugen_json = _load_json(DUMPS_DIR / "units" / "keccak_mugen_unit.json")
    case = mugen_json["mugen_cases"][1]  # short_3B
    tr_bytes = bytes.fromhex(case["tr_hex"])
    ctx_bytes = bytes.fromhex(case["ctx_hex"])
    msg_bytes = bytes.fromhex(case["msg_hex"])
    exp_mu = bytes.fromhex(case["mu_hex"])

    mem_model.load_bytes(3, BANK_META, META_TR_POLY, tr_bytes)
    mem_model.load_bytes(4, BANK_META, 0, rho)

    # Assert BOTH s_axis_tvalid (Mu-Gen) and cmd_valid (RejNTTPoly) simultaneously
    payload = ctx_bytes + msg_bytes
    dut.s_axis_ctx_id.value = 3
    dut.s_axis_ext_mu_mode.value = 0
    dut.s_axis_ctx_len.value = len(ctx_bytes)
    dut.s_axis_tdata.value = int.from_bytes(payload, "little")
    dut.s_axis_tkeep.value = (1 << len(payload)) - 1
    dut.s_axis_tlast.value = 1
    dut.s_axis_tvalid.value = 1

    dut.cmd_ctx_id.value = 4
    dut.cmd_engine_op.value = 0
    dut.cmd_sec_lvl.value = LVL_65
    dut.cmd_src_a_bank.value = BANK_META
    dut.cmd_src_a_poly.value = 0
    dut.cmd_dst_bank.value = BANK_MAT_A
    dut.cmd_dst_poly.value = 9
    dut.cmd_nonce.value = (3 << 8) | 1
    dut.cmd_valid.value = 1

    mu_accepted = False
    rej_accepted = False
    mu_done_seen = False
    rej_done_seen = False
    for _ in range(3000):
        await RisingEdge(dut.clk_sys)
        if not mu_accepted and int(dut.s_axis_tvalid.value) == 1 and int(dut.s_axis_tready.value) == 1:
            mu_accepted = True
            dut.s_axis_tvalid.value = 0
            dut.s_axis_tlast.value = 0
        if not rej_accepted and int(dut.cmd_valid.value) == 1 and int(dut.cmd_ready.value) == 1:
            assert mu_accepted, "RejNTTPoly should not preempt Mu-Gen on simultaneous idle arrival"
            rej_accepted = True
            dut.cmd_valid.value = 0
        if int(dut.mu_done.value) == 1:
            assert int(dut.mu_done_ctx_id.value) == 3
            mu_done_seen = True
        if int(dut.done_valid.value) == 1:
            assert int(dut.done_ctx_id.value) == 4
            rej_done_seen = True
        if mu_done_seen and rej_done_seen:
            break

    assert mu_done_seen and rej_done_seen, "Arbitrated Mu-Gen + RejNTTPoly did not both complete"
    assert mem_model.read_bytes(3, BANK_META, META_MU_POLY, 64) == exp_mu
    assert mem_model.read_poly(4, BANK_MAT_A, 9) == ref.poly_to_words184(ref.rej_ntt_poly(rho, 3, 1))

    # 4. Run one more Mu-Gen after RejNTTPoly to verify zero residual state
    mem_model.load_bytes(6, BANK_META, META_TR_POLY, tr_bytes)
    await _run_mugen(dut, 6, msg_bytes, ctx_bytes)
    assert mem_model.read_bytes(6, BANK_META, META_MU_POLY, 64) == exp_mu

    mem_model.stop()


# =============================================================================
# Cocotb Tests for Keccak-1 (keccak1_samplers)
# =============================================================================
@cocotb.test()
async def cocotb_k1_unit_dumps(dut):
    """Verify all 4 Keccak-1 operations against samplers_unit.json (no stalls)."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_k1(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0, seed=602)
    cocotb.start_soon(mem_model.run())

    unit_json = _load_json(DUMPS_DIR / "units" / "samplers_unit.json")

    # 1. RejBoundedPoly eta=2 and eta=4
    for key, lvl in [("rej_bounded_eta2", LVL_44), ("rej_bounded_eta4", LVL_65)]:
        vec = unit_json[key]
        rho_p = bytes.fromhex(vec["rho_prime_hex"])
        exp_words = [int(h, 16) for h in vec["words184"]]
        mem_model.load_bytes(1, BANK_META, 0, rho_p)
        cyc = await _run_cmd(
            dut, 1, K1_OP_REJ_BOUNDED, lvl, BANK_META, 0, 0, 0, BANK_KEYS, 0, nonce=vec["r"]
        )
        got = mem_model.read_poly(1, BANK_KEYS, 0)
        assert got == exp_words, f"Mismatch on {key}"
        dut._log.info(f"{key} completed in {cyc} cycles")

    # 2. ExpandMask gamma1=2^17 and gamma1=2^19
    for key, lvl in [("expand_mask_gamma1_17", LVL_44), ("expand_mask_gamma1_19", LVL_65)]:
        vec = unit_json[key]
        rho_pp = bytes.fromhex(vec["rho_pp_hex"])
        exp_words = [int(h, 16) for h in vec["y0_words184"]]
        mem_model.load_bytes(2, BANK_META, 1, rho_pp)
        cyc = await _run_cmd(
            dut, 2, K1_OP_EXPAND_MASK, lvl, BANK_META, 1, 0, 0, BANK_Y_PING, 0, nonce=vec["kappa"]
        )
        got = mem_model.read_poly(2, BANK_Y_PING, 0)
        assert got == exp_words, f"Mismatch on {key}"
        dut._log.info(f"{key} completed in {cyc} cycles")

    # 3. SampleInBall 44, 65, 87
    for key, lvl in [
        ("sample_in_ball_44", LVL_44),
        ("sample_in_ball_65", LVL_65),
        ("sample_in_ball_87", LVL_87),
    ]:
        vec = unit_json[key]
        c_tilde = bytes.fromhex(vec["c_tilde_hex"])
        exp_words = [int(h, 16) for h in vec["words184"]]
        mem_model.load_bytes(3, BANK_META, 5, c_tilde)
        cyc = await _run_cmd(
            dut, 3, K1_OP_SAMPLE_IN_BALL, lvl, BANK_META, 5, 0, 0, BANK_SCRATCH, 2
        )
        got = mem_model.read_poly(3, BANK_SCRATCH, 2)
        assert got == exp_words, f"Mismatch on {key}"
        dut._log.info(f"{key} completed in {cyc} cycles")

    mem_model.stop()


@cocotb.test()
async def cocotb_k1_acvp_c_tilde_and_stress(dut):
    """Verify c_tilde + all samplers across ACVP -44/-65/-87 with 35% stalls & CTX_W=3."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_k1(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.35, seed=603)
    cocotb.start_soon(mem_model.run())

    acvp_sig = _load_json(ACVP_DIR / "ML-DSA-sigGen-FIPS204.json")

    for pset, lvl_code, ctx_id in [
        ("ML-DSA-44", LVL_44, 2),
        ("ML-DSA-65", LVL_65, 5),
        ("ML-DSA-87", LVL_87, 7),
    ]:
        lvl_tag = pset.lower().replace("-", "")
        p = ref.get_params(pset)

        # Find matching ACVP test vector from manifest
        sg_meta = _load_json(DUMPS_DIR / lvl_tag / "sign" / "meta.json")
        tc_id = sg_meta["tcId"]
        tc = None
        det = True
        for g in acvp_sig["testGroups"]:
            if g["parameterSet"] == pset and g["signatureInterface"] == "external" and g["preHash"] == "pure":
                for t in g["tests"]:
                    if t["tcId"] == tc_id:
                        tc = t
                        det = g["deterministic"]
                        break
            if tc is not None:
                break
        assert tc is not None

        trace: dict = {}
        sk = bytes.fromhex(tc["sk"])
        msg = bytes.fromhex(tc["message"])
        ctx_b = bytes.fromhex(tc.get("context", ""))
        rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
        ref.sign(sk, msg, pset, ctx=ctx_b, rnd=rnd, deterministic=det, trace=trace)

        mu = trace["mu"]
        rho_pp = trace["rho_pp"]
        att = trace["attempts"][-1]
        kappa = att["kappa"]

        # Test c_tilde: SHAKE256(mu || w1Encode(w1))
        w1_base_poly = 8
        mem_model.load_bytes(ctx_id, BANK_META, META_MU_POLY, mu)
        for i in range(p.k):
            mem_model.load_poly(ctx_id, BANK_SCRATCH, w1_base_poly + i, ref.poly_to_words184(att["w1"][i]))

        # Also check stage dump w1_0 matches
        assert ref.poly_to_words184(att["w1"][0]) == _load_words184_hex(
            DUMPS_DIR / lvl_tag / "sign" / "attempt_last" / "w1_0_words.hex"
        )

        # Pre-poison destination c_tilde with sentinel to verify exact word writes
        mem_model.load_bytes(ctx_id, BANK_META, 5, b"\xAA" * 64)
        cyc_ct = await _run_cmd(
            dut, ctx_id, K1_OP_C_TILDE, lvl_code,
            BANK_META, META_MU_POLY, BANK_SCRATCH, w1_base_poly, BANK_META, 5
        )
        got_c_tilde = mem_model.read_bytes(ctx_id, BANK_META, 5, p.c_tilde_bytes)
        assert got_c_tilde == att["c_tilde"], f"c_tilde mismatch for {pset}"
        if p.c_tilde_bytes < 64:
            # Verify upper words were untouched
            tail = mem_model.read_bytes(ctx_id, BANK_META, 5, 64)[p.c_tilde_bytes :]
            assert tail == b"\xAA" * (64 - p.c_tilde_bytes)

        # Test SampleInBall on the computed c_tilde
        cyc_sib = await _run_cmd(
            dut, ctx_id, K1_OP_SAMPLE_IN_BALL, lvl_code,
            BANK_META, 5, 0, 0, BANK_SCRATCH, 20
        )
        assert mem_model.read_poly(ctx_id, BANK_SCRATCH, 20) == _load_words184_hex(
            DUMPS_DIR / lvl_tag / "sign" / "attempt_last" / "c_words.hex"
        )

        # Test ExpandMask with both real kappa+r and high 16-bit nonce (0xBEE0 + 3)
        mem_model.load_bytes(ctx_id, BANK_META, 6, rho_pp)
        await _run_cmd(
            dut, ctx_id, K1_OP_EXPAND_MASK, lvl_code,
            BANK_META, 6, 0, 0, BANK_Y_PING, 0, nonce=kappa
        )
        assert mem_model.read_poly(ctx_id, BANK_Y_PING, 0) == _load_words184_hex(
            DUMPS_DIR / lvl_tag / "sign" / "attempt_last" / "y_0_words.hex"
        )

        high_kappa = 0xBEE0
        high_r = p.l - 1
        exp_high_y = ref.expand_mask(rho_pp, high_kappa, p)[high_r]
        await _run_cmd(
            dut, ctx_id, K1_OP_EXPAND_MASK, lvl_code,
            BANK_META, 6, 0, 0, BANK_Y_PING, high_r, nonce=(high_kappa + high_r)
        )
        assert mem_model.read_poly(ctx_id, BANK_Y_PING, high_r) == ref.poly_to_words184(exp_high_y)

        # Test RejBoundedPoly for s1[l-1] and s2[k-1] (r > 0)
        kg_meta = _load_json(DUMPS_DIR / lvl_tag / "keygen" / "meta.json")
        kg_rho_p = bytes.fromhex(kg_meta["rho_prime"])
        mem_model.load_bytes(ctx_id, BANK_META, 7, kg_rho_p)
        for r_idx in (p.l - 1, p.l + p.k - 1):
            exp_s = ref.rej_bounded_poly(kg_rho_p, r_idx, p.eta)
            await _run_cmd(
                dut, ctx_id, K1_OP_REJ_BOUNDED, lvl_code,
                BANK_META, 7, 0, 0, BANK_KEYS, r_idx, nonce=r_idx
            )
            assert mem_model.read_poly(ctx_id, BANK_KEYS, r_idx) == ref.poly_to_words184(exp_s)

        dut._log.info(f"{pset} (ctx={ctx_id}, 35% stalls): c_tilde={cyc_ct} cyc, sample_in_ball={cyc_sib} cyc")

    # Verify ctx isolation: ctx 2, 5, 7 all preserved their own c_tilde in BANK_META poly 5
    for pset, ctx_id in [("ML-DSA-44", 2), ("ML-DSA-65", 5), ("ML-DSA-87", 7)]:
        lvl_tag = pset.lower().replace("-", "")
        p = ref.get_params(pset)
        exp_ct = _load_bytes_hex(DUMPS_DIR / lvl_tag / "sign" / "attempt_last" / "c_tilde.hex")
        assert mem_model.read_bytes(ctx_id, BANK_META, 5, p.c_tilde_bytes) == exp_ct

    mem_model.stop()


# =============================================================================
# Verilator 4.038 + Cocotb Runner
# =============================================================================
_VERILATOR_4038_MAIN = r"""
#include <verilated.h>
#include <verilated_vpi.h>
#include "Vtop.h"
#if VM_TRACE
#include <verilated_vcd_c.h>
#endif
#include <cstring>
#include <memory>
#include <string>

static vluint64_t main_time = 0;
double sc_time_stamp() { return static_cast<double>(main_time); }

extern "C" void vlog_startup_routines_bootstrap();

int main(int argc, char** argv) {
    Verilated::commandArgs(argc, argv);
    bool traceOn = false;
    std::string traceFile = "sim.vcd";
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--trace") == 0) traceOn = true;
        else if (std::strcmp(argv[i], "--trace-file") == 0 && i + 1 < argc) traceFile = argv[++i];
    }

    auto top = std::make_unique<Vtop>("");
    Verilated::fatalOnVpiError(false);
#if VM_TRACE
    Verilated::traceEverOn(traceOn);
    auto tfp = std::make_unique<VerilatedVcdC>();
    if (traceOn) {
        top->trace(tfp.get(), 99);
        tfp->open(traceFile.c_str());
    }
#endif

    vlog_startup_routines_bootstrap();
    VerilatedVpi::callCbs(cbStartOfSimulation);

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


def _build_and_run_verilator(
    build_name: str,
    top_module: str,
    sources: List[Path],
    testcases: str,
    extra_verilator_flags: List[str] | None = None,
) -> None:
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / build_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", top_module,
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", top_module,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        *(extra_verilator_flags or []),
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
    env["MODULE"] = "tb.unit.test_samplers"
    env["TESTCASE"] = testcases
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / top_module)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{top_module}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml


def test_keccak0_unit_sim():
    """Run Cocotb + Verilator simulation suite for hash_keccak0 (CTX_W=3)."""
    _build_and_run_verilator(
        build_name="t06_hash_keccak0",
        top_module="hash_keccak0",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
            REPO_ROOT / "rtl" / "hash" / "mu_gen.sv",
            REPO_ROOT / "rtl" / "hash" / "rej_ntt_poly.sv",
            REPO_ROOT / "rtl" / "hash" / "hash_keccak0.sv",
        ],
        testcases="cocotb_k0_rej_ntt_and_mugen_arb",
        extra_verilator_flags=["-GCTX_W=3"],
    )


def test_keccak1_samplers_sim():
    """Run Cocotb + Verilator simulation suite for hash_keccak1 (CTX_W=3)."""
    _build_and_run_verilator(
        build_name="t06_hash_keccak1",
        top_module="hash_keccak1",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
            REPO_ROOT / "rtl" / "hash" / "hash_keccak1.sv",
        ],
        testcases="cocotb_k1_unit_dumps,cocotb_k1_acvp_c_tilde_and_stress",
        extra_verilator_flags=["-GCTX_W=3"],
    )


def test_rtl_static_lint_and_budgets():
    """Verify strict Verilator lint for CTX_W=1 and CTX_W=3 + 0 DSP / 0 BRAM36."""
    k0_sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
        REPO_ROOT / "rtl" / "hash" / "mu_gen.sv",
        REPO_ROOT / "rtl" / "hash" / "rej_ntt_poly.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak0.sv",
    ]
    k1_sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak1.sv",
    ]
    for top_mod, srcs in [("hash_keccak0", k0_sources), ("hash_keccak1", k1_sources)]:
        for ctx_w in (1, 3):
            subprocess.run(
                [
                    "verilator",
                    "--lint-only",
                    "-Wall",
                    "-Wno-DECLFILENAME",
                    "--sv",
                    f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
                    f"-GCTX_W={ctx_w}",
                    "--top-module",
                    top_mod,
                    *[str(s) for s in srcs],
                ],
                check=True,
                cwd=REPO_ROOT,
            )

    for src in (
        REPO_ROOT / "rtl" / "hash" / "rej_ntt_poly.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak0.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak1.sv",
    ):
        txt = src.read_text(encoding="utf-8")
        no_comments = re.sub(r"//.*", "", txt)
        assert not re.search(r"\bDSP48E[12]\b", no_comments)
        assert not re.search(r"\bRAMB36", no_comments)
