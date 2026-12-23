#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T04_PWM_8LANE (rtl/math/pwm_8lane*.sv).

Verifies:
  1. 100% bit-exact MUL, MAC, MSUB, MSUB_SH13, and MUL_SH13 against
     golden/vectors/dumps/units/pwm_unit.json and golden/fips204_ref.py.
  2. Full ACVP Sign (A*y, c*s1, c*s2, c*t0) & Verify (A*z - c*t1*2^13) stage
     dumps across ML-DSA-44, ML-DSA-65, and ML-DSA-87.
  3. 35% randomized poly_mem_if mem_req_ready stalls + deterministic 2-cycle BRAM
     read latency + stateless multi-context ctx_id interleaving.
  4. Boundary/edge arithmetic cases (0, q-1, 2^23 threshold in sh13).
  5. Static <= 16 DSP48E1 and 0 BRAM36 budget + CTX_W=3 multi-context lint.
  6. S2_06 Rank 3.2: PWM_OP_ROW_MAC (row-local w[i] accumulation, one W write per
     row) in single-port mode, plus the slice-parallel NUM_MEM_PORTS=4 build
     (tb/unit/tb_pwm_8lane_4p_wrap.sv + tb/unit/cocotb_pwm_8lane_4p.py): unit
     vectors, full KeyGen/Sign/Verify matrix products for ML-DSA-44/65/87, the
     ML-DSA-65 MATMUL <= 1,150-cycle budget, per-port stalls and ctx interleave.
"""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

DUMPS_DIR = REPO_ROOT / "golden" / "vectors" / "dumps"

# Engine opcodes matching rtl/math/pwm_8lane.sv
PWM_OP_MUL = 0
PWM_OP_MAC = 1
PWM_OP_MSUB = 2
PWM_OP_MSUB_SH13 = 3
PWM_OP_MUL_SH13 = 4
PWM_OP_ROW_MAC = 5


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32, f"Expected 32 words in {path}, got {len(lines)}"
    return [int(ln, 16) for ln in lines]


def _load_bytes_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


def _unpack_words184(words: List[int]) -> List[int]:
    return ref.words184_to_poly(words)


class PolyMemModel:
    """Behavioral poly_mem_if slave with deterministic 2-cycle BRAM read latency."""

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 204):
        self.dut = dut
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.mem: Dict[tuple, int] = {}  # (ctx_id, bank_id, poly_idx, word_idx) -> 184b int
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

            # Drive read response from 2-cycle pipeline
            rsp = self.pipe.pop(0)
            if rsp is not None:
                self.dut.mem_rvalid.value = 1
                self.dut.mem_rdata.value = rsp
            else:
                self.dut.mem_rvalid.value = 0
                self.dut.mem_rdata.value = 0

            # Sample accepted request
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
                else:
                    next_rsp = self.mem.get(key, 0)
            self.pipe.append(next_rsp)

            # Next-cycle ready (optionally inject stalls)
            if self.stall_prob > 0.0 and self.rng.random() < self.stall_prob:
                self.dut.mem_req_ready.value = 0
            else:
                self.dut.mem_req_ready.value = 1

    def stop(self) -> None:
        self._running = False


async def _reset_dut(dut) -> None:
    dut.rst_n.value = 0
    dut.cmd_valid.value = 0
    dut.cmd_ctx_id.value = 0
    dut.cmd_engine_op.value = 0
    dut.cmd_sec_lvl.value = 1
    dut.cmd_src_a_bank.value = 0
    dut.cmd_src_a_poly.value = 0
    dut.cmd_src_b_bank.value = 0
    dut.cmd_src_b_poly.value = 0
    dut.cmd_dst_bank.value = 0
    dut.cmd_dst_poly.value = 0
    dut.mem_req_ready.value = 1
    dut.mem_rdata.value = 0
    dut.mem_rvalid.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _run_op(
    dut,
    mem_model: PolyMemModel,
    op: int,
    src_a_words: List[int],
    src_b_words: List[int],
    dst_init_words: List[int] | None = None,
    src_a_bank: int = 0,
    src_a_poly: int = 0,
    src_b_bank: int = 1,
    src_b_poly: int = 0,
    dst_bank: int = 3,
    dst_poly: int = 0,
    ctx_id: int = 0,
    sec_lvl: int = 1,
) -> tuple[List[int], int]:
    mem_model.load_poly(ctx_id, src_a_bank, src_a_poly, src_a_words)
    mem_model.load_poly(ctx_id, src_b_bank, src_b_poly, src_b_words)
    if dst_init_words is not None:
        mem_model.load_poly(ctx_id, dst_bank, dst_poly, dst_init_words)

    while int(dut.cmd_ready.value) == 0:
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

    cyc = 0
    while True:
        await RisingEdge(dut.clk_sys)
        cyc += 1
        if int(dut.done_valid.value) == 1:
            assert int(dut.done_ctx_id.value) == ctx_id
            assert int(dut.poly_fail_flag.value) == 0
            assert int(dut.pwm_busy.value) == 0
            break
        assert int(dut.pwm_busy.value) == 1
        assert cyc < 2000, "Timeout waiting for pwm_8lane done_valid"

    return mem_model.read_poly(ctx_id, dst_bank, dst_poly), cyc


@cocotb.test()
async def cocotb_test_pwm_unit_vectors(dut):
    """Test all modes against golden/vectors/dumps/units/pwm_unit.json."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem_model.run())

    unit = json.loads((DUMPS_DIR / "units" / "pwm_unit.json").read_text(encoding="utf-8"))

    # 1. pwm_cs: c_hat * s1_hat (PWM_OP_MUL)
    cs = unit["pwm_cs"]
    c_w = [int(h, 16) for h in cs["c_hat_words184"]]
    s1_w = [int(h, 16) for h in cs["s1_hat_words184"]]
    exp_cs_w = [int(h, 16) for h in cs["prod_words184"]]

    got_cs_w, mul_cyc = await _run_op(dut, mem_model, PWM_OP_MUL, c_w, s1_w, dst_bank=6, dst_poly=1)
    assert got_cs_w == exp_cs_w, f"pwm_cs mismatch: got[0]={_unpack_words184(got_cs_w)[:4]}"
    assert mul_cyc <= 98, f"MUL cycle count exceeded: {mul_cyc}"

    # 2. mac_ay: acc1 = a0 * y0 (MUL), acc2 = acc1 + a1 * y1 (MAC)
    ay = unit["mac_ay"]
    a0_w = [int(h, 16) for h in ay["a0_words184"]]
    y0_w = [int(h, 16) for h in ay["y0_words184"]]
    a1_w = [int(h, 16) for h in ay["a1_words184"]]
    y1_w = [int(h, 16) for h in ay["y1_words184"]]
    exp_acc1_w = [int(h, 16) for h in ay["acc1_words184"]]
    exp_acc2_w = [int(h, 16) for h in ay["acc2_words184"]]

    got_acc1_w, cyc1 = await _run_op(dut, mem_model, PWM_OP_MUL, a0_w, y0_w, dst_bank=3, dst_poly=0)
    assert got_acc1_w == exp_acc1_w, "mac_ay acc1 mismatch"
    assert cyc1 <= 98, f"MAC first-term cycle count exceeded: {cyc1}"

    got_acc2_w, cyc2 = await _run_op(dut, mem_model, PWM_OP_MAC, a1_w, y1_w, dst_bank=3, dst_poly=0)
    assert got_acc2_w == exp_acc2_w, "mac_ay acc2 mismatch"
    assert cyc2 <= 130, f"MAC accumulate cycle count exceeded: {cyc2}"

    # 3. verify_az_minus_ct1: az0 - c_hat * t1_shifted_hat (PWM_OP_MSUB)
    ver = unit["verify_az_minus_ct1"]
    va0_w = [int(h, 16) for h in ver["a0_words184"]]
    vz0_w = [int(h, 16) for h in ver["z0_hat_words184"]]
    vc_w = [int(h, 16) for h in ver["c_hat_words184"]]
    vt1_sh_w = [int(h, 16) for h in ver["t1_shifted_hat_words184"]]
    exp_diff_w = [int(h, 16) for h in ver["diff_words184"]]

    got_az0_w, _ = await _run_op(dut, mem_model, PWM_OP_MUL, va0_w, vz0_w, dst_bank=4, dst_poly=2)
    got_diff_w, cyc_msub = await _run_op(dut, mem_model, PWM_OP_MSUB, vc_w, vt1_sh_w, dst_bank=4, dst_poly=2)
    assert got_diff_w == exp_diff_w, "verify_az_minus_ct1 MSUB mismatch"
    assert cyc_msub <= 130, f"MSUB cycle count exceeded: {cyc_msub}"

    # 4. Verify PWM_OP_MSUB_SH13 & PWM_OP_MUL_SH13 using unshifted NTT(t1_0) from mldsa65 keygen dump
    t1_0 = _unpack_words184(_load_words184_hex(DUMPS_DIR / "mldsa65" / "keygen" / "t1_0_words.hex"))
    t1_0_hat_w = ref.poly_to_words184(ref.ntt(t1_0))

    got_ct1_sh_w, cyc_mul13 = await _run_op(
        dut, mem_model, PWM_OP_MUL_SH13, vc_w, t1_0_hat_w, dst_bank=6, dst_poly=5
    )
    exp_ct1_sh_w = ref.poly_to_words184(
        ref.poly_mul_ntt(_unpack_words184(vc_w), _unpack_words184(vt1_sh_w))
    )
    assert got_ct1_sh_w == exp_ct1_sh_w, "PWM_OP_MUL_SH13 mismatch against shifted t1_hat"
    assert cyc_mul13 <= 98

    got_diff_sh13_w, cyc_msub13 = await _run_op(
        dut,
        mem_model,
        PWM_OP_MSUB_SH13,
        vc_w,
        t1_0_hat_w,
        dst_init_words=got_az0_w,
        dst_bank=4,
        dst_poly=3,
    )
    assert got_diff_sh13_w == exp_diff_w, "PWM_OP_MSUB_SH13 mismatch against verify_az_minus_ct1"
    assert cyc_msub13 <= 130

    dut._log.info(
        f"[pwm_unit] MUL={mul_cyc} cyc, MAC={cyc2} cyc, MSUB={cyc_msub} cyc, "
        f"MSUB_SH13={cyc_msub13} cyc — BIT-EXACT PASS"
    )

    mem_model.stop()
    await mem_task


def _find_siggen_sk(tc_id: int) -> bytes:
    acvp = json.loads((REPO_ROOT / "golden" / "vectors" / "acvp" / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
    for grp in acvp["testGroups"]:
        for tc in grp["tests"]:
            if tc["tcId"] == tc_id:
                return bytes.fromhex(tc["sk"])
    raise KeyError(f"SigGen tcId={tc_id} not found")


@cocotb.test()
async def cocotb_test_acvp_all_levels_full_ops(dut):
    """Verify full A*s1 (KeyGen), A*y + c*s1/c*s2/c*t0 (Sign), and A*z - c*t1*2^13 (Verify) across ML-DSA-44/65/87."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem_model.run())

    level_map = [
        ("ML-DSA-44", "mldsa44", 0),
        ("ML-DSA-65", "mldsa65", 1),
        ("ML-DSA-87", "mldsa87", 2),
    ]

    for pset, lvl_tag, sec_lvl in level_map:
        p = ref.get_params(pset)
        kg_dir = DUMPS_DIR / lvl_tag / "keygen"
        sg_dir = DUMPS_DIR / lvl_tag / "sign"
        sg_last = sg_dir / "attempt_last"
        sv_dir = DUMPS_DIR / lvl_tag / "verify"

        # KeyGen: full A[0] * s1 row accumulation (l polys) -> check vs as1_0_words.hex
        kg_sk = _load_bytes_hex(kg_dir / "sk.hex")
        kg_rho, _, _, kg_s1, _, _ = ref.sk_decode(kg_sk, p, strict=True)
        kg_a_hat = ref.expand_a(kg_rho, p)
        for j in range(p.l):
            op = PWM_OP_MUL if j == 0 else PWM_OP_MAC
            a_w = ref.poly_to_words184(kg_a_hat[0][j])
            s1_w = ref.poly_to_words184(ref.ntt(kg_s1[j]))
            got_as1_hat_w, _ = await _run_op(
                dut, mem_model, op, a_w, s1_w,
                src_a_bank=0, src_a_poly=j,
                src_b_bank=5, src_b_poly=j,
                dst_bank=3, dst_poly=0,
                sec_lvl=sec_lvl,
            )
        exp_as1_hat_w = ref.poly_to_words184(ref.ntt(_unpack_words184(_load_words184_hex(kg_dir / "as1_0_words.hex"))))
        assert got_as1_hat_w == exp_as1_hat_w, f"{pset} KeyGen A*s1 row MAC mismatch"

        # Sign: reconstruct full y_hat vector and A_hat[0] row from matching ACVP SigGen sk
        sg_meta = json.loads((sg_dir / "meta.json").read_text(encoding="utf-8"))
        sk = _find_siggen_sk(sg_meta["tcId"])
        rho, _, _, s1, s2, t0 = ref.sk_decode(sk, p, strict=True)
        a_hat = ref.expand_a(rho, p)

        mu_sg = _load_bytes_hex(sg_dir / "mu.hex")
        rnd_sg = _load_bytes_hex(sg_dir / "rnd.hex")
        sg_trace: Dict = {}
        ref.sign_internal(sk, mu_sg, rnd_sg, p, trace=sg_trace)
        att = sg_trace["attempts"][-1]
        assert att["c_tilde"].hex() == sg_meta["c_tilde"]

        # Full A[0] * y row accumulation (l polys) -> verify against dumped ay_0_ntt_words.hex
        for j in range(p.l):
            op = PWM_OP_MUL if j == 0 else PWM_OP_MAC
            a_w = ref.poly_to_words184(a_hat[0][j])
            y_w = ref.poly_to_words184(att["y_hat"][j])
            got_ay_w, _ = await _run_op(
                dut, mem_model, op, a_w, y_w,
                src_a_bank=0, src_a_poly=j,
                src_b_bank=1, src_b_poly=j,
                dst_bank=3, dst_poly=0,
                sec_lvl=sec_lvl,
            )
        exp_ay0_w = _load_words184_hex(sg_last / "ay_0_ntt_words.hex")
        assert got_ay_w == exp_ay0_w, f"{pset} full A*y row MAC mismatch"

        # c * s1[0], c * s2[0], c * t0[0] (in NTT domain, then compare against INTT reference)
        c_hat_w = _load_words184_hex(sg_last / "c_ntt_words.hex")
        s1_0_hat_w = ref.poly_to_words184(ref.ntt(s1[0]))
        s2_0_hat_w = ref.poly_to_words184(ref.ntt(s2[0]))
        t0_0_hat_w = ref.poly_to_words184(ref.ntt(t0[0]))

        got_cs1_hat_w, _ = await _run_op(dut, mem_model, PWM_OP_MUL, c_hat_w, s1_0_hat_w, dst_bank=6, dst_poly=0, sec_lvl=sec_lvl)
        got_cs2_hat_w, _ = await _run_op(dut, mem_model, PWM_OP_MUL, c_hat_w, s2_0_hat_w, dst_bank=6, dst_poly=1, sec_lvl=sec_lvl)
        got_ct0_hat_w, _ = await _run_op(dut, mem_model, PWM_OP_MUL, c_hat_w, t0_0_hat_w, dst_bank=6, dst_poly=2, sec_lvl=sec_lvl)

        assert got_cs1_hat_w == ref.poly_to_words184(ref.ntt(_unpack_words184(_load_words184_hex(sg_last / "cs1_0_words.hex")))), f"{pset} c*s1 mismatch"
        assert got_cs2_hat_w == ref.poly_to_words184(ref.ntt(_unpack_words184(_load_words184_hex(sg_last / "cs2_0_words.hex")))), f"{pset} c*s2 mismatch"
        if (sg_last / "ct0_0_words.hex").exists():
            assert got_ct0_hat_w == ref.poly_to_words184(ref.ntt(_unpack_words184(_load_words184_hex(sg_last / "ct0_0_words.hex")))), f"{pset} c*t0 mismatch"

        # Verify: A[0]*z - c*t1[0]*2^13 via both MSUB (pre-shifted) and MSUB_SH13 (unshifted)
        pk_sv = _load_bytes_hex(sv_dir / "pk.hex")
        sig_sv = _load_bytes_hex(sv_dir / "sig.hex")
        rho_sv, t1_sv = ref.pk_decode(pk_sv, p)
        c_tilde_sv, z_sv, _ = ref.sig_decode(sig_sv, p)
        a_sv_hat = ref.expand_a(rho_sv, p)
        c_sv_hat_w = ref.poly_to_words184(ref.ntt(ref.sample_in_ball(c_tilde_sv, p.tau)))

        for j in range(p.l):
            op = PWM_OP_MUL if j == 0 else PWM_OP_MAC
            a_w = ref.poly_to_words184(a_sv_hat[0][j])
            z_w = ref.poly_to_words184(ref.ntt(z_sv[j]))
            got_az0_w, _ = await _run_op(dut, mem_model, op, a_w, z_w, dst_bank=4, dst_poly=0, sec_lvl=sec_lvl)

        assert got_az0_w == _load_words184_hex(sv_dir / "az_0_ntt_words.hex"), f"{pset} verify A*z mismatch"

        t1_shifted_hat_w = ref.poly_to_words184(ref.ntt([(c << ref.D) % ref.Q for c in t1_sv[0]]))
        t1_unshifted_hat_w = ref.poly_to_words184(ref.ntt(t1_sv[0]))
        exp_w_approx_hat_w = ref.poly_to_words184(ref.ntt(_unpack_words184(_load_words184_hex(sv_dir / "w_approx_0_words.hex"))))

        got_w_msub, _ = await _run_op(
            dut, mem_model, PWM_OP_MSUB, c_sv_hat_w, t1_shifted_hat_w,
            dst_init_words=got_az0_w, dst_bank=4, dst_poly=1, sec_lvl=sec_lvl,
        )
        assert got_w_msub == exp_w_approx_hat_w, f"{pset} verify MSUB mismatch"

        got_w_msub13, _ = await _run_op(
            dut, mem_model, PWM_OP_MSUB_SH13, c_sv_hat_w, t1_unshifted_hat_w,
            dst_init_words=got_az0_w, dst_bank=4, dst_poly=2, sec_lvl=sec_lvl,
        )
        assert got_w_msub13 == exp_w_approx_hat_w, f"{pset} verify MSUB_SH13 mismatch"

        dut._log.info(f"[{pset}] A*y, c*s1/s2/t0, Verify (MSUB & MSUB_SH13) — BIT-EXACT PASS")

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_backpressure_and_ctx_interleave(dut):
    """Stress poly_mem_if with 35% stalls and interleaved ctx_id=0/1 stateless jobs."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.35, seed=2026)
    mem_task = cocotb.start_soon(mem_model.run())

    unit = json.loads((DUMPS_DIR / "units" / "pwm_unit.json").read_text(encoding="utf-8"))
    ay = unit["mac_ay"]
    ver = unit["verify_az_minus_ct1"]

    a0_w = [int(h, 16) for h in ay["a0_words184"]]
    y0_w = [int(h, 16) for h in ay["y0_words184"]]
    a1_w = [int(h, 16) for h in ay["a1_words184"]]
    y1_w = [int(h, 16) for h in ay["y1_words184"]]
    exp_acc2_w = [int(h, 16) for h in ay["acc2_words184"]]

    va0_w = [int(h, 16) for h in ver["a0_words184"]]
    vz0_w = [int(h, 16) for h in ver["z0_hat_words184"]]
    vc_w = [int(h, 16) for h in ver["c_hat_words184"]]
    t1_0 = _unpack_words184(_load_words184_hex(DUMPS_DIR / "mldsa65" / "keygen" / "t1_0_words.hex"))
    t1_0_hat_w = ref.poly_to_words184(ref.ntt(t1_0))
    exp_diff_w = [int(h, 16) for h in ver["diff_words184"]]

    # Step 1 (ctx 0): acc1 = a0 * y0
    await _run_op(dut, mem_model, PWM_OP_MUL, a0_w, y0_w, dst_bank=3, dst_poly=0, ctx_id=0)
    # Step 2 (ctx 1): az0 = va0 * vz0 (interleaved on same bank/poly index in ctx 1)
    await _run_op(dut, mem_model, PWM_OP_MUL, va0_w, vz0_w, dst_bank=3, dst_poly=0, ctx_id=1)
    # Step 3 (ctx 0): acc2 = acc1 + a1 * y1
    got_ctx0, _ = await _run_op(dut, mem_model, PWM_OP_MAC, a1_w, y1_w, dst_bank=3, dst_poly=0, ctx_id=0)
    # Step 4 (ctx 1): diff = az0 - vc * t1_0 * 2^13
    got_ctx1, _ = await _run_op(dut, mem_model, PWM_OP_MSUB_SH13, vc_w, t1_0_hat_w, dst_bank=3, dst_poly=0, ctx_id=1)

    assert got_ctx0 == exp_acc2_w, "Backpressure/interleave ctx 0 MAC mismatch"
    assert got_ctx1 == exp_diff_w, "Backpressure/interleave ctx 1 MSUB_SH13 mismatch"

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_edge_cases(dut):
    """Test arithmetic edge cases (0, q-1, 2^23 threshold for sh13, wrap-around sub)."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem_model.run())

    q = ref.Q
    edge_vals = [
        0, 1, 2, 1023, 1024, 1025, 8191, 8192,
        (1 << 22), (1 << 23) - 8192, q - 2, q - 1,
    ]
    a_poly = [edge_vals[i % len(edge_vals)] for i in range(ref.N)]
    b_poly = [edge_vals[(i * 5 + 3) % len(edge_vals)] for i in range(ref.N)]
    d_poly = [edge_vals[(i * 7 + 1) % len(edge_vals)] for i in range(ref.N)]

    a_w = ref.poly_to_words184(a_poly)
    b_w = ref.poly_to_words184(b_poly)
    d_w = ref.poly_to_words184(d_poly)

    # MUL
    got_mul, _ = await _run_op(dut, mem_model, PWM_OP_MUL, a_w, b_w, dst_bank=5, dst_poly=0)
    assert got_mul == ref.poly_to_words184(ref.poly_mul_ntt(a_poly, b_poly)), "Edge MUL mismatch"

    # MAC
    got_mac, _ = await _run_op(dut, mem_model, PWM_OP_MAC, a_w, b_w, dst_init_words=d_w, dst_bank=5, dst_poly=1)
    assert got_mac == ref.poly_to_words184(ref.poly_add(d_poly, ref.poly_mul_ntt(a_poly, b_poly))), "Edge MAC mismatch"

    # MSUB (tests dst < prod wrap-around and dst == prod == 0)
    got_msub, _ = await _run_op(dut, mem_model, PWM_OP_MSUB, a_w, b_w, dst_init_words=d_w, dst_bank=5, dst_poly=2)
    assert got_msub == ref.poly_to_words184(ref.poly_sub(d_poly, ref.poly_mul_ntt(a_poly, b_poly))), "Edge MSUB mismatch"

    # MSUB_SH13
    prod_sh13 = [((x * y) << ref.D) % q for x, y in zip(a_poly, b_poly)]
    got_msub13, _ = await _run_op(dut, mem_model, PWM_OP_MSUB_SH13, a_w, b_w, dst_init_words=d_w, dst_bank=5, dst_poly=3)
    assert got_msub13 == ref.poly_to_words184(ref.poly_sub(d_poly, prod_sh13)), "Edge MSUB_SH13 mismatch"

    # MUL_SH13
    got_mul13, _ = await _run_op(dut, mem_model, PWM_OP_MUL_SH13, a_w, b_w, dst_bank=5, dst_poly=4)
    assert got_mul13 == ref.poly_to_words184(prod_sh13), "Edge MUL_SH13 mismatch"

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_row_mac_single_port(dut):
    """PWM_OP_ROW_MAC on the shared single port: full Sign A*y rows (ML-DSA-65) with and without stalls."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    p = ref.get_params("ML-DSA-65")
    sg_dir = DUMPS_DIR / "mldsa65" / "sign"
    sg_meta = json.loads((sg_dir / "meta.json").read_text(encoding="utf-8"))
    sk = _find_siggen_sk(sg_meta["tcId"])
    rho, _, _, _, _, _ = ref.sk_decode(sk, p, strict=True)
    a_hat = ref.expand_a(rho, p)
    trace: Dict = {}
    ref.sign_internal(sk, _load_bytes_hex(sg_dir / "mu.hex"), _load_bytes_hex(sg_dir / "rnd.hex"), p, trace=trace)
    att = trace["attempts"][-1]

    for stall_prob, rows in ((0.0, (0, 1)), (0.35, (p.k - 1,))):
        mem_model = PolyMemModel(dut, stall_prob=stall_prob, seed=3206)
        mem_task = cocotb.start_soon(mem_model.run())
        for i in rows:
            for j in range(p.l):
                mem_model.load_poly(0, 0, i * p.l + j, ref.poly_to_words184(a_hat[i][j]))
                mem_model.load_poly(0, 1, j, ref.poly_to_words184(att["y_hat"][j]))
            # ROW_MAC streams A[i*l .. i*l+l-1] and B[0 .. l-1]; the stale dst
            # contents (y_hat[1]) must not leak into the row accumulator.
            got_w, cyc = await _run_op(
                dut, mem_model, PWM_OP_ROW_MAC,
                ref.poly_to_words184(a_hat[i][0]), ref.poly_to_words184(att["y_hat"][0]),
                dst_init_words=ref.poly_to_words184(att["y_hat"][1]),
                src_a_bank=0, src_a_poly=i * p.l,
                src_b_bank=1, src_b_poly=0,
                dst_bank=3, dst_poly=i, sec_lvl=1,
            )
            assert got_w == ref.poly_to_words184(att["ay_hat"][i]), f"single-port ROW_MAC row {i} mismatch"
            if i == 0:
                assert got_w == _load_words184_hex(sg_dir / "attempt_last" / "ay_0_ntt_words.hex")
            if stall_prob == 0.0:
                # 2 reads/word x 32 words x l polys + 32 writes on one port
                assert cyc <= 64 * p.l + 50, f"single-port ROW_MAC took {cyc} cyc"
        dut._log.info(f"[pwm_unit] single-port ROW_MAC (stall={stall_prob}) last row {cyc} cyc — BIT-EXACT PASS")
        mem_model.stop()
        await mem_task


def test_pwm_8lane_dsp_and_bram_budget():
    """Verify static DSP48E1 allocation is 16 (8 lanes x 2 DSP48E1) and 0 BRAM36."""
    mul_src = (REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv").read_text(encoding="utf-8")
    top_src = (REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv").read_text(encoding="utf-8")

    dsp_per_mul = len(re.findall(r"\bDSP48E1\s*#\(", mul_src))
    assert dsp_per_mul == 2, f"Expected 2 DSP48E1 per multiplier, found {dsp_per_mul}"
    assert "pwm_8lane_mul_modq" in top_src
    assert re.search(r"for\s*\(\s*gl\s*=\s*0\s*;\s*gl\s*<\s*8\s*;", top_src), "Expected 8 generated lanes"
    total_dsps = 8 * dsp_per_mul
    assert total_dsps <= 16, f"DSP48E1 budget exceeded: {total_dsps} > 16"
    assert top_src.count('ram_style = "distributed"') == 3, "Expected distributed LUTRAMs (0 BRAM36)"


def test_pwm_8lane_multictx_lint():
    """Verify zero-warning Verilator lint when parameterized for multi-context (CTX_W=3 / NUM_CTX=8)."""
    cmd = [
        "verilator",
        "--lint-only",
        "-Wall",
        "-Wno-DECLFILENAME",
        "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        "-GCTX_W=3",
        "--top-module",
        "pwm_8lane",
        str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
        str(REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv"),
        str(REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv"),
    ]
    subprocess.run(cmd, check=True, cwd=REPO_ROOT)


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


def test_pwm_8lane_sim():
    """Run Cocotb + Verilator simulation suite."""
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t04_pwm"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "pwm_8lane",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "pwm_8lane",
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
    env["MODULE"] = "tb.unit.test_pwm_8lane"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "pwm_8lane")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "pwm_8lane.vcd")]
    # A sim that aborts before cocotb starts exits 0 without writing results:
    # never let a stale results.xml from an earlier run stand in for it.
    (sim_build / "results.xml").unlink(missing_ok=True)
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml


def test_pwm_8lane_4p_lint():
    """Zero-warning lint of the slice-parallel build (NUM_MEM_PORTS=4, mcsa_core masks) incl. CTX_W=3."""
    base = [
        "verilator", "--lint-only", "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
    ]
    rtl = [
        str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
        str(REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv"),
        str(REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv"),
    ]
    for ctx_w in ("1", "3"):
        subprocess.run(
            base + [f"-GCTX_W={ctx_w}", "-GNUM_MEM_PORTS=4", "-GA_PORT_MASK=4'b1001",
                    "-GB_PORT_MASK=4'b1110", "-GD_PORT_MASK=4'b0100", "-GW_PORT_MASK=4'b1100",
                    "--top-module", "pwm_8lane"] + rtl,
            check=True, cwd=REPO_ROOT,
        )
    subprocess.run(
        base + ["--top-module", "tb_pwm_8lane_4p_wrap"] + rtl
        + [str(REPO_ROOT / "tb" / "unit" / "tb_pwm_8lane_4p_wrap.sv")],
        check=True, cwd=REPO_ROOT,
    )


def test_pwm_8lane_4p_sim():
    """Run the slice-parallel (NUM_MEM_PORTS=4) Cocotb + Verilator suite (tb/unit/cocotb_pwm_8lane_4p.py)."""
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t04_pwm_4p"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv",
        REPO_ROOT / "tb" / "unit" / "tb_pwm_8lane_4p_wrap.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "tb_pwm_8lane_4p_wrap",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "pwm_8lane_4p",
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
    env["MODULE"] = "tb.unit.cocotb_pwm_8lane_4p"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "pwm_8lane_4p")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "pwm_8lane_4p.vcd")]
    # A sim that aborts before cocotb starts exits 0 without writing results:
    # never let a stale results.xml from an earlier run stand in for it.
    (sim_build / "results.xml").unlink(missing_ok=True)
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml
    assert results_xml.count("<testcase") == 4, results_xml
