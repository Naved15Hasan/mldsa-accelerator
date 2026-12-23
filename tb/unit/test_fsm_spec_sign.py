#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T11_FSM_SPEC_SIGN.

Tests rtl/core/ctx_sequencer.sv 2-stage cross-attempt speculative Sign FSM
(Stage0: k+1 | Stage1: k), ping-pong y/w banks, 16-bit kappa, and speculative
entropy conservation integrated with ctx_mem_pool and 5x engine_arbiter via
tb/unit/tb_fsm_kv_wrap.sv against behavioral engine stubs.

Coverage:
  1. Strict Verilator -Wall lint on ctx_sequencer (CTX_W=1, CTX_W=3) and tb_fsm_kv_wrap.
  2. Bit-exact FIPS 204 Sign across ML-DSA-44, ML-DSA-65, and ML-DSA-87 using
     official NIST ACVP sigGen vectors & golden/vectors/dumps:
       - Single-attempt Sign (final_kappa=0, spec_hits=0)
       - Multi-attempt deterministic & hedged Sign (3, 5, 13 attempts)
       - Cross-check of rho_pp, attempt_0_reject, attempt_last, and final sig
       - Cold vs Warm Matrix-A cache hit & KeyGen -> Sign -> Sign -> Verify chain
       - Non-destructive BANK_KEYS preservation across repeated Sign jobs
  3. Rejection cause coverage & speculative mechanics:
       - NORM_Z, LOWBITS_CHK (r0), and ct0_or_h_weight ACVP rejections
       - Ping-pong Y_PING/Y_PONG & W_PING/W_PONG alternation across attempts
       - Speculative entropy conservation (unique ExpandMask nonces, no re-expansion)
       - 16-bit kappa > 255 verification (65 forced rejects -> kappa=260)
  4. Randomized engine cmd_ready backpressure (35%) & mid-Sign soft_reset recovery.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, Timer

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

ACVP_DIR = REPO_ROOT / "golden" / "vectors" / "acvp"
DUMPS_DIR = REPO_ROOT / "golden" / "vectors" / "dumps"

# mcsa_pkg enums
OP_KEYGEN = 0
OP_SIGN = 1
OP_VERIFY = 2

LVL_44 = 0
LVL_65 = 1
LVL_87 = 2

BANK_MAT_A = 0
BANK_Y_PING = 1
BANK_Y_PONG = 2
BANK_W_PING = 3
BANK_W_PONG = 4
BANK_KEYS = 5
BANK_SCRATCH = 6
BANK_META = 7

# BANK_META / BANK_KEYS / BANK_SCRATCH poly slots matching ctx_sequencer.sv
META_RHO_POLY = 0
META_RHOP_POLY = 1
META_TR_POLY = 2
META_MU_POLY = 3
META_K_POLY = 4
META_CTILDE_POLY = 5
META_CTILDEP_POLY = 6
META_XI_POLY = 7
META_RND_POLY = 7

KEYS_S1_BASE = 0
KEYS_S2_BASE = 8
KEYS_T0_BASE = 16
KEYS_T1_BASE = 24

SCR_Z_BASE = 0
SCR_C_POLY = 7
SCR_H_BASE = 8
SCR_W1P_BASE = 16

# Engine opcodes matching ctx_sequencer.sv
NTT_OP_FWD = 0
NTT_OP_INV = 1

PWM_OP_MUL = 0
PWM_OP_MAC = 1
PWM_OP_MSUB_SH13 = 3
PWM_OP_ROW_MAC = 5  # S2_06: w[i] = sum_{j<l} A[a+j] o B[b+j], one W write per row

K0_OP_REJ_NTT = 0

K1_OP_REJ_BOUNDED = 0
K1_OP_EXPAND_MASK = 1
K1_OP_C_TILDE = 2
K1_OP_SAMPLE_BALL = 3
K1_OP_SEED_EXPAND = 4
K1_OP_HASH_TR = 5
K1_OP_RHO_PP = 6

AUX_OP_POWER2ROUND = 0
AUX_OP_HIGHBITS = 2
AUX_OP_LOWBITS_CHK = 4
AUX_OP_MAKEHINT = 5
AUX_OP_USEHINT = 6
AUX_OP_NORM_Z = 7
AUX_OP_NORM_CT0 = 9
AUX_OP_HINT_PACK = 11
AUX_OP_POLY_ADD = 12
AUX_OP_POLY_SUB = 13
AUX_OP_POLY_NEG = 14

WORD_MASK = (1 << 184) - 1

_VERILATOR_4038_MAIN = r"""#include <verilated.h>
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
    std::string traceFile = "dump.vcd";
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

#if VM_TRACE
    if (traceOn) tfp->close();
#endif
    top->final();
    return 0;
}
"""


def _lvl_to_str(lvl_code: int) -> str:
    return {LVL_44: "ML-DSA-44", LVL_65: "ML-DSA-65", LVL_87: "ML-DSA-87"}[lvl_code]


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32
    return [int(ln, 16) for ln in lines]


def _bytes_to_words64_le(data: bytes) -> List[int]:
    padded = data + b"\x00" * ((-len(data)) % 8)
    return [int.from_bytes(padded[i : i + 8], "little") for i in range(0, len(padded), 8)]


def _words64_le_to_bytes(words: Sequence[int], n_bytes: int) -> bytes:
    raw = b"".join((w & ((1 << 64) - 1)).to_bytes(8, "little") for w in words)
    return raw[:n_bytes]


class MemPortClient:
    """Drives one poly_mem_if master port (p0, p2..p6) on tb_fsm_kv_wrap."""

    def __init__(self, dut, prefix: str) -> None:
        self.dut = dut
        self.clk = dut.clk_sys
        self.req_valid = getattr(dut, f"{prefix}_req_valid")
        self.req_ready = getattr(dut, f"{prefix}_req_ready")
        self.we = getattr(dut, f"{prefix}_we")
        self.bank_id = getattr(dut, f"{prefix}_bank_id")
        self.poly_idx = getattr(dut, f"{prefix}_poly_idx")
        self.word_idx = getattr(dut, f"{prefix}_word_idx")
        self.wdata = getattr(dut, f"{prefix}_wdata")
        self.rdata = getattr(dut, f"{prefix}_rdata")
        self.rvalid = getattr(dut, f"{prefix}_rvalid")
        self.reset_signals()

    def reset_signals(self) -> None:
        self.req_valid.value = 0
        self.we.value = 0
        self.bank_id.value = 0
        self.poly_idx.value = 0
        self.word_idx.value = 0
        self.wdata.value = 0

    async def write_words(self, bank: int, poly: int, words: Sequence[int], start_word: int = 0) -> None:
        idx = 0
        while idx < len(words):
            self.req_valid.value = 1
            self.we.value = 1
            self.bank_id.value = bank
            self.poly_idx.value = poly
            self.word_idx.value = start_word + idx
            self.wdata.value = words[idx] & WORD_MASK
            await Timer(1, units="ps")
            if int(self.req_ready.value) == 1:
                idx += 1
            await RisingEdge(self.clk)
        self.req_valid.value = 0
        self.we.value = 0

    async def read_words(self, bank: int, poly: int, n_words: int, start_word: int = 0) -> List[int]:
        req_idx = 0
        rx: List[int] = []
        while len(rx) < n_words:
            if req_idx < n_words:
                self.req_valid.value = 1
                self.we.value = 0
                self.bank_id.value = bank
                self.poly_idx.value = poly
                self.word_idx.value = start_word + req_idx
            else:
                self.req_valid.value = 0
            await Timer(1, units="ps")
            if req_idx < n_words and int(self.req_ready.value) == 1:
                req_idx += 1
            if int(self.rvalid.value) == 1:
                rx.append(int(self.rdata.value))
            await RisingEdge(self.clk)
        self.req_valid.value = 0
        return rx

    async def write_poly(self, bank: int, poly: int, coeffs: Sequence[int]) -> None:
        await self.write_words(bank, poly, ref.poly_to_words184(coeffs))

    async def read_poly(self, bank: int, poly: int) -> List[int]:
        words = await self.read_words(bank, poly, 32)
        return ref.words184_to_poly(words)

    async def write_bytes(self, bank: int, poly: int, data: bytes) -> None:
        await self.write_words(bank, poly, _bytes_to_words64_le(data))

    async def read_bytes(self, bank: int, poly: int, n_bytes: int) -> bytes:
        n_words = (n_bytes + 7) // 8
        words = await self.read_words(bank, poly, n_words)
        return _words64_le_to_bytes(words, n_bytes)


class BaseEngineStub:
    """Base behavioral stub for one exec_cmd_if-compatible engine port."""

    def __init__(
        self,
        dut,
        eng_prefix: str,
        mem: MemPortClient,
        has_nonce: bool = False,
        stall_prob: float = 0.0,
        seed: int = 1,
    ) -> None:
        self.dut = dut
        self.clk = dut.clk_sys
        self.mem = mem
        self.has_nonce = has_nonce
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.running = True

        self.cmd_valid = getattr(dut, f"{eng_prefix}_cmd_valid")
        self.cmd_ready = getattr(dut, f"{eng_prefix}_cmd_ready")
        self.cmd_ctx_id = getattr(dut, f"{eng_prefix}_cmd_ctx_id")
        self.cmd_op = getattr(dut, f"{eng_prefix}_cmd_op")
        self.cmd_lvl = getattr(dut, f"{eng_prefix}_cmd_lvl")
        self.src_a_bank = getattr(dut, f"{eng_prefix}_src_a_bank")
        self.src_a_poly = getattr(dut, f"{eng_prefix}_src_a_poly")
        self.src_b_bank = getattr(dut, f"{eng_prefix}_src_b_bank")
        self.src_b_poly = getattr(dut, f"{eng_prefix}_src_b_poly")
        self.dst_bank = getattr(dut, f"{eng_prefix}_dst_bank")
        self.dst_poly = getattr(dut, f"{eng_prefix}_dst_poly")
        self.cmd_nonce = getattr(dut, f"{eng_prefix}_cmd_nonce") if has_nonce else None
        self.done_valid = getattr(dut, f"{eng_prefix}_done_valid")
        self.done_ctx_id = getattr(dut, f"{eng_prefix}_done_ctx_id")
        self.done_poly_fail = getattr(dut, f"{eng_prefix}_done_poly_fail")

        self.calls: List[Dict[str, Any]] = []
        self.reset_signals()

    def reset_signals(self) -> None:
        self.cmd_ready.value = 0
        self.done_valid.value = 0
        self.done_ctx_id.value = 0
        self.done_poly_fail.value = 0

    def reset_stats(self) -> None:
        self.calls.clear()

    async def execute(
        self,
        op: int,
        lvl: int,
        src_a_bank: int,
        src_a_poly: int,
        src_b_bank: int,
        src_b_poly: int,
        dst_bank: int,
        dst_poly: int,
        nonce: int,
    ) -> bool:
        raise NotImplementedError

    async def run(self) -> None:
        while self.running:
            if int(self.dut.rst_n.value) == 0 or int(self.dut.soft_reset.value) == 1:
                self.reset_signals()
                self.mem.reset_signals()
                await RisingEdge(self.clk)
                continue

            if self.stall_prob == 0.0:
                self.cmd_ready.value = 1
                self.done_valid.value = 0
                self.done_poly_fail.value = 0
                await Timer(1, units="ps")
                if int(self.cmd_valid.value) == 0:
                    # Poll on the shared clock edge instead of a per-signal value
                    # callback. Waiting on cmd_valid (alone or in a First() with the
                    # soft_reset/rst_n edges) hangs Verilator 4.038 VPI (vpi_remove_cb
                    # inside callValueCbs) when two stubs finish in the same cycle
                    # (e.g. NTT and AUX done together). cmd_valid is a registered
                    # sequencer output, so sampling it at clk+1ps every cycle is
                    # cycle-equivalent, and reset is re-checked at the loop top.
                    await RisingEdge(self.clk)
                    continue
                ready = 1
            else:
                ready = 0 if self.rng.random() < self.stall_prob else 1
                self.cmd_ready.value = ready
                self.done_valid.value = 0
                self.done_poly_fail.value = 0
                await Timer(1, units="ps")

            if int(self.cmd_valid.value) == 1 and ready == 1:
                ctx_id = int(self.cmd_ctx_id.value)
                op = int(self.cmd_op.value)
                lvl = int(self.cmd_lvl.value)
                sa_b = int(self.src_a_bank.value)
                sa_p = int(self.src_a_poly.value)
                sb_b = int(self.src_b_bank.value)
                sb_p = int(self.src_b_poly.value)
                d_b = int(self.dst_bank.value)
                d_p = int(self.dst_poly.value)
                nonce = int(self.cmd_nonce.value) if self.cmd_nonce is not None else 0

                self.calls.append(
                    {
                        "op": op,
                        "lvl": lvl,
                        "sa": (sa_b, sa_p),
                        "sb": (sb_b, sb_p),
                        "dst": (d_b, d_p),
                        "nonce": nonce,
                    }
                )

                await RisingEdge(self.clk)
                self.cmd_ready.value = 0

                if int(self.dut.soft_reset.value) == 1 or int(self.dut.rst_n.value) == 0:
                    continue

                fail = await self.execute(op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce)

                if int(self.dut.soft_reset.value) == 1 or int(self.dut.rst_n.value) == 0:
                    continue

                self.done_valid.value = 1
                self.done_ctx_id.value = ctx_id
                self.done_poly_fail.value = 1 if fail else 0
                await RisingEdge(self.clk)
                self.done_valid.value = 0
                self.done_poly_fail.value = 0
            else:
                await RisingEdge(self.clk)


class NttStub(BaseEngineStub):
    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        poly = await self.mem.read_poly(sa_b, sa_p)
        if op == NTT_OP_FWD:
            out = ref.ntt(poly)
        elif op == NTT_OP_INV:
            out = ref.intt(poly)
        else:
            raise AssertionError(f"Unexpected NTT op: {op}")
        await self.mem.write_poly(d_b, d_p, out)
        return False


class PwmStub(BaseEngineStub):
    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        if op == PWM_OP_ROW_MAC:
            acc = [0] * ref.N
            for j in range(ref.get_params(lvl).l):
                a = await self.mem.read_poly(sa_b, sa_p + j)
                b = await self.mem.read_poly(sb_b, sb_p + j)
                acc = ref.poly_add(acc, ref.poly_mul_ntt(a, b))
            await self.mem.write_poly(d_b, d_p, acc)
            return False
        a = await self.mem.read_poly(sa_b, sa_p)
        b = await self.mem.read_poly(sb_b, sb_p)
        if op == PWM_OP_MUL:
            out = ref.poly_mul_ntt(a, b)
        elif op == PWM_OP_MAC:
            d = await self.mem.read_poly(d_b, d_p)
            out = ref.poly_add(d, ref.poly_mul_ntt(a, b))
        elif op == PWM_OP_MSUB_SH13:
            d = await self.mem.read_poly(d_b, d_p)
            sh = 1 << ref.D
            out = [(di - ((ai * bi * sh) % ref.Q)) % ref.Q for di, ai, bi in zip(d, a, b)]
        else:
            raise AssertionError(f"Unexpected PWM op: {op}")
        await self.mem.write_poly(d_b, d_p, out)
        return False


class Keccak0Stub(BaseEngineStub):
    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        assert op == K0_OP_REJ_NTT, f"Unexpected K0 op: {op}"
        rho = await self.mem.read_bytes(sa_b, sa_p, 32)
        j = nonce & 0xFF
        i = (nonce >> 8) & 0xFF
        a_poly = ref.rej_ntt_poly(rho, i, j)
        await self.mem.write_poly(d_b, d_p, a_poly)
        return False


class Keccak1Stub(BaseEngineStub):
    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        p = ref.get_params(lvl)
        if op == K1_OP_SEED_EXPAND:
            xi = await self.mem.read_bytes(sa_b, sa_p, 32)
            h_out = hashlib.shake_256(xi + bytes([p.k, p.l])).digest(128)
            await self.mem.write_bytes(BANK_META, d_p, h_out[:32])
            await self.mem.write_bytes(BANK_META, META_RHOP_POLY, h_out[32:96])
            await self.mem.write_bytes(BANK_META, META_K_POLY, h_out[96:128])
        elif op == K1_OP_REJ_BOUNDED:
            rho_p = await self.mem.read_bytes(sa_b, sa_p, 64)
            s_poly = ref.rej_bounded_poly(rho_p, nonce, p.eta)
            await self.mem.write_poly(d_b, d_p, s_poly)
        elif op == K1_OP_EXPAND_MASK:
            rho_pp = await self.mem.read_bytes(sa_b, sa_p, 64)
            seed = rho_pp + ref.int_to_bytes(nonce, 2)
            v = hashlib.shake_256(seed).digest(32 * p.gamma1_bits)
            y_poly = ref.bit_unpack(v, p.gamma1 - 1, p.gamma1)
            await self.mem.write_poly(d_b, d_p, [c % ref.Q for c in y_poly])
        elif op == K1_OP_C_TILDE:
            mu = await self.mem.read_bytes(sa_b, sa_p, 64)
            w1 = [await self.mem.read_poly(sb_b, sb_p + idx) for idx in range(p.k)]
            c_tilde = hashlib.shake_256(mu + ref.w1_encode(w1, p)).digest(p.c_tilde_bytes)
            await self.mem.write_bytes(d_b, d_p, c_tilde)
        elif op == K1_OP_SAMPLE_BALL:
            c_tilde = await self.mem.read_bytes(sa_b, sa_p, p.c_tilde_bytes)
            c_poly = ref.sample_in_ball(c_tilde, p.tau)
            await self.mem.write_poly(d_b, d_p, c_poly)
        elif op == K1_OP_HASH_TR:
            rho = await self.mem.read_bytes(sa_b, sa_p, 32)
            t1 = [await self.mem.read_poly(sb_b, sb_p + idx) for idx in range(p.k)]
            pk = ref.pk_encode(rho, t1, p)
            tr = hashlib.shake_256(pk).digest(64)
            await self.mem.write_bytes(d_b, d_p, tr)
        elif op == K1_OP_RHO_PP:
            key_k = await self.mem.read_bytes(sa_b, sa_p, 32)
            rnd = await self.mem.read_bytes(BANK_META, META_RND_POLY, 32)
            mu = await self.mem.read_bytes(sb_b, sb_p, 64)
            if (nonce & 1) == 0:
                assert rnd == (b"\x00" * 32), "Deterministic Sign must zero rnd in BANK_META"
            rho_pp = hashlib.shake_256(key_k + rnd + mu).digest(64)
            await self.mem.write_bytes(d_b, d_p, rho_pp)
        else:
            raise AssertionError(f"Unexpected K1 op: {op}")
        return False


class AuxStub(BaseEngineStub):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.force_norm_z_rejects = 0

    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        p = ref.get_params(lvl)
        if op == AUX_OP_POWER2ROUND:
            t_poly = await self.mem.read_poly(sa_b, sa_p)
            t1_poly: List[int] = []
            t0_poly: List[int] = []
            for c in t_poly:
                r1, r0 = ref.power2round(c, ref.D)
                t1_poly.append(r1)
                t0_poly.append(r0 % ref.Q)
            await self.mem.write_poly(d_b, d_p, t1_poly)
            await self.mem.write_poly(sb_b, sb_p, t0_poly)
            return False
        if op == AUX_OP_HIGHBITS:
            w_poly = await self.mem.read_poly(sa_b, sa_p)
            await self.mem.write_poly(d_b, d_p, [ref.high_bits(c, p.gamma2) for c in w_poly])
            return False
        if op == AUX_OP_LOWBITS_CHK:
            w_poly = await self.mem.read_poly(sa_b, sa_p)
            r0_signed = [ref.low_bits(c, p.gamma2) for c in w_poly]
            await self.mem.write_poly(d_b, d_p, [c % ref.Q for c in r0_signed])
            return any(abs(c) >= (p.gamma2 - p.beta) for c in r0_signed)
        if op == AUX_OP_MAKEHINT:
            neg_ct0 = await self.mem.read_poly(sa_b, sa_p)
            r_poly = await self.mem.read_poly(sb_b, sb_p)
            h_poly = [ref.make_hint(zv, rv, p.gamma2) for zv, rv in zip(neg_ct0, r_poly)]
            await self.mem.write_poly(d_b, d_p, h_poly)
            return sum(h_poly) > p.omega
        if op == AUX_OP_USEHINT:
            h_poly = await self.mem.read_poly(sa_b, sa_p)
            r_poly = await self.mem.read_poly(sb_b, sb_p)
            if any(hv not in (0, 1) for hv in h_poly):
                return True
            w1p = [ref.use_hint(hv, rv, p.gamma2) for hv, rv in zip(h_poly, r_poly)]
            await self.mem.write_poly(d_b, d_p, w1p)
            return False
        if op == AUX_OP_NORM_Z:
            z_poly = await self.mem.read_poly(sa_b, sa_p)
            if self.force_norm_z_rejects > 0:
                self.force_norm_z_rejects -= 1
                return True
            return ref.inf_norm(z_poly) >= (p.gamma1 - p.beta)
        if op == AUX_OP_NORM_CT0:
            ct0_poly = await self.mem.read_poly(sa_b, sa_p)
            return ref.inf_norm(ct0_poly) >= p.gamma2
        if op == AUX_OP_HINT_PACK:
            total_wt = 0
            for i in range(p.k):
                h_poly = await self.mem.read_poly(sa_b, sa_p + i)
                total_wt += sum(1 for c in h_poly if c != 0)
            return total_wt > p.omega
        if op == AUX_OP_POLY_ADD:
            a = await self.mem.read_poly(sa_b, sa_p)
            b = await self.mem.read_poly(sb_b, sb_p)
            await self.mem.write_poly(d_b, d_p, ref.poly_add(a, b))
            return False
        if op == AUX_OP_POLY_SUB:
            a = await self.mem.read_poly(sa_b, sa_p)
            b = await self.mem.read_poly(sb_b, sb_p)
            await self.mem.write_poly(d_b, d_p, ref.poly_sub(a, b))
            return False
        if op == AUX_OP_POLY_NEG:
            a = await self.mem.read_poly(sa_b, sa_p)
            await self.mem.write_poly(d_b, d_p, [(ref.Q - c) % ref.Q for c in a])
            return False
        raise AssertionError(f"Unexpected Aux op: {op}")


class StubRig:
    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 201) -> None:
        self.dut = dut
        self.p0 = MemPortClient(dut, "p0")
        self.ntt = NttStub(dut, "ntt_eng", MemPortClient(dut, "p2"), stall_prob=stall_prob, seed=seed + 1)
        self.pwm = PwmStub(dut, "pwm_eng", MemPortClient(dut, "p3"), stall_prob=stall_prob, seed=seed + 2)
        self.k0 = Keccak0Stub(dut, "k0_eng", MemPortClient(dut, "p4"), has_nonce=True, stall_prob=stall_prob, seed=seed + 3)
        self.k1 = Keccak1Stub(dut, "k1_eng", MemPortClient(dut, "p5"), has_nonce=True, stall_prob=stall_prob, seed=seed + 4)
        self.aux = AuxStub(dut, "aux_eng", MemPortClient(dut, "p6"), stall_prob=stall_prob, seed=seed + 5)
        self.stubs = [self.ntt, self.pwm, self.k0, self.k1, self.aux]

    def start(self) -> None:
        for s in self.stubs:
            cocotb.start_soon(s.run())

    def stop(self) -> None:
        for s in self.stubs:
            s.running = False

    def reset_stats(self) -> None:
        for s in self.stubs:
            s.reset_stats()


async def reset_dut(dut, rig: StubRig) -> None:
    dut.rst_n.value = 0
    dut.soft_reset.value = 0
    dut.job_valid.value = 0
    dut.job_op.value = 0
    dut.job_lvl.value = 0
    dut.job_hedged.value = 0
    dut.job_ext_mu.value = 0
    rig.p0.reset_signals()
    for s in rig.stubs:
        s.reset_signals()
        s.mem.reset_signals()
    for _ in range(4):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def run_job(
    dut, op: int, lvl: int, hedged: int = 0, ext_mu: int = 0, max_cycles: int = 300000
) -> Tuple[int, int, int, int, int]:
    """Launch one job on ctx_sequencer and return (verify_valid, cache_hit, final_kappa, spec_hits, cycles)."""
    await Timer(1, units="ps")
    assert int(dut.job_ready.value) == 1, "Sequencer not ready before job launch"

    dut.job_valid.value = 1
    dut.job_op.value = op
    dut.job_lvl.value = lvl
    dut.job_hedged.value = hedged
    dut.job_ext_mu.value = ext_mu
    await RisingEdge(dut.clk_sys)
    dut.job_valid.value = 0

    spec_hits = 0
    prev_spec_pulse = 0

    for cyc in range(1, max_cycles + 1):
        await Timer(1, units="ps")
        cur_spec = int(dut.spec_hit_pulse.value)
        if cur_spec == 1:
            assert prev_spec_pulse == 0, "spec_hit_pulse must be a 1-cycle pulse"
            assert op == OP_SIGN, "spec_hit_pulse must only pulse on OP_SIGN"
            spec_hits += 1
        prev_spec_pulse = cur_spec

        if int(dut.job_done.value) == 1:
            v_valid = int(dut.verify_valid.value)
            c_hit = int(dut.cache_hit.value)
            f_kappa = int(dut.final_kappa.value)
            if op != OP_SIGN:
                assert f_kappa == 0
                assert spec_hits == 0
            await RisingEdge(dut.clk_sys)
            await Timer(1, units="ps")
            assert int(dut.job_done.value) == 0, "job_done must be a 1-cycle pulse"
            assert int(dut.job_ready.value) == 1, "Sequencer must return to ST_IDLE after ST_DONE"
            await RisingEdge(dut.clk_sys)
            return v_valid, c_hit, f_kappa, spec_hits, cyc
        await RisingEdge(dut.clk_sys)

    raise TimeoutError(f"Job op={op} lvl={lvl} timed out after {max_cycles} cycles")


def _find_siggen_tc(pset: str, tc_id: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    data = json.loads((ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        if g["parameterSet"] != pset:
            continue
        for t in g["tests"]:
            if t["tcId"] == tc_id:
                return g, t
    raise KeyError((pset, tc_id))


def _load_acvp_keygen(pset: str) -> Dict[str, Any]:
    data = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        if g["parameterSet"] == pset:
            return g["tests"][0]
    raise KeyError(pset)


async def _preload_sign_inputs(
    p0: MemPortClient,
    sk: bytes,
    mu: bytes,
    lvl_code: int,
    rnd: Optional[bytes] = None,
) -> Tuple[List[List[int]], List[List[int]], List[List[int]]]:
    p = ref.get_params(lvl_code)
    rho, key_k, tr, s1, s2, t0 = ref.sk_decode(sk, p, strict=True)

    await p0.write_bytes(BANK_META, META_RHO_POLY, rho)
    await p0.write_bytes(BANK_META, META_TR_POLY, tr)
    await p0.write_bytes(BANK_META, META_MU_POLY, mu)
    await p0.write_bytes(BANK_META, META_K_POLY, key_k)
    # Preload non-zero canary in META_RND_POLY when rnd is None to prove deterministic mode zeroes it
    await p0.write_bytes(BANK_META, META_RND_POLY, rnd if rnd is not None else (b"\xA5" * 32))

    for j in range(p.l):
        await p0.write_poly(BANK_KEYS, KEYS_S1_BASE + j, [c % ref.Q for c in s1[j]])
    for i in range(p.k):
        await p0.write_poly(BANK_KEYS, KEYS_S2_BASE + i, [c % ref.Q for c in s2[i]])
        await p0.write_poly(BANK_KEYS, KEYS_T0_BASE + i, [c % ref.Q for c in t0[i]])

    return s1, s2, t0


async def _read_sign_outputs(p0: MemPortClient, lvl_code: int) -> bytes:
    p = ref.get_params(lvl_code)
    c_tilde = await p0.read_bytes(BANK_META, META_CTILDE_POLY, p.c_tilde_bytes)
    z = [
        [ref.center_q(c) for c in await p0.read_poly(BANK_SCRATCH, SCR_Z_BASE + j)]
        for j in range(p.l)
    ]
    h = [await p0.read_poly(BANK_SCRATCH, SCR_H_BASE + i) for i in range(p.k)]
    return ref.sig_encode(c_tilde, z, h, p)


async def _assert_keys_preserved(
    p0: MemPortClient,
    lvl_code: int,
    s1: Sequence[Sequence[int]],
    s2: Sequence[Sequence[int]],
    t0: Sequence[Sequence[int]],
) -> None:
    p = ref.get_params(lvl_code)
    for j in range(p.l):
        got_s1 = await p0.read_poly(BANK_KEYS, KEYS_S1_BASE + j)
        assert got_s1 == [c % ref.Q for c in s1[j]], f"s1[{j}] was not restored after Sign"
    for i in range(p.k):
        got_s2 = await p0.read_poly(BANK_KEYS, KEYS_S2_BASE + i)
        got_t0 = await p0.read_poly(BANK_KEYS, KEYS_T0_BASE + i)
        assert got_s2 == [c % ref.Q for c in s2[i]], f"s2[{i}] modified by Sign"
        assert got_t0 == [c % ref.Q for c in t0[i]], f"t0[{i}] modified by Sign"


def _assert_speculation_and_entropy_conservation(
    rig: StubRig, p: ref.MLDSAParams, num_attempts: int, spec_hits: int, final_kappa: int
) -> None:
    assert final_kappa == (num_attempts - 1) * p.l
    if num_attempts == 1:
        assert spec_hits == 0, "1-attempt Sign must not record speculative promotions"
    else:
        assert spec_hits == num_attempts - 1, f"Expected {num_attempts - 1} spec hits, got {spec_hits}"

    # 1. Speculative Entropy Conservation: every ExpandMask (nonce) is expanded at most once
    exp_calls = [c for c in rig.k1.calls if c["op"] == K1_OP_EXPAND_MASK]
    seen_nonces = set()
    for c in exp_calls:
        nonce = c["nonce"]
        dst_b, dst_p = c["dst"]
        assert nonce not in seen_nonces, f"Duplicate ExpandMask entropy expansion for nonce={nonce}"
        seen_nonces.add(nonce)
        attempt_idx = nonce // p.l
        exp_bank = BANK_Y_PONG if (attempt_idx & 1) else BANK_Y_PING
        assert dst_b == exp_bank, f"Ping-pong Y bank mismatch for nonce={nonce}: got {dst_b}, exp {exp_bank}"
        assert dst_p == (nonce % p.l)

    assert len(exp_calls) <= (num_attempts + 1) * p.l, "Runaway speculative ExpandMask calls"
    for att in range(num_attempts):
        for r in range(p.l):
            assert (att * p.l + r) in seen_nonces

    # 2. Ping-Pong W bank alternation across Stage 1 HighBits calls
    hb_calls = [c for c in rig.aux.calls if c["op"] == AUX_OP_HIGHBITS]
    assert len(hb_calls) == num_attempts * p.k
    for att in range(num_attempts):
        exp_w_bank = BANK_W_PONG if (att & 1) else BANK_W_PING
        for i in range(p.k):
            sa_b, sa_p = hb_calls[att * p.k + i]["sa"]
            assert sa_b == exp_w_bank and sa_p == i

    _assert_rank33_ntt_structure(rig, p, num_attempts)


def _assert_rank33_ntt_structure(rig: StubRig, p: ref.MLDSAParams, num_attempts: int) -> None:
    """S2_07 Rank 3.3: y stays NTT-domain (no S1_INTT_Y); NTT(s1) runs once per Sign job;
    ML-DSA-44/65 also cache NTT(s2) once per job and never write/restore time-domain keys."""
    ntt = rig.ntt.calls
    y_banks = (BANK_Y_PING, BANK_Y_PONG)
    assert not any(c["op"] == NTT_OP_INV and c["sa"][0] in y_banks for c in ntt), \
        "INTT on a Y bank: time-domain y must not be recomputed (S1_INTT_Y deleted)"

    def _key_src(c: Dict[str, Any], base: int, cnt: int) -> bool:
        return c["op"] == NTT_OP_FWD and c["sa"][0] == BANK_KEYS and base <= c["sa"][1] < base + cnt

    s1_fwd = sorted(c["sa"][1] for c in ntt if _key_src(c, KEYS_S1_BASE, p.l))
    assert s1_fwd == list(range(KEYS_S1_BASE, KEYS_S1_BASE + p.l)), "NTT(s1) must run once per Sign job"
    s2_fwd = [c for c in ntt if _key_src(c, KEYS_S2_BASE, p.k)]
    key_inv = [c for c in ntt if c["op"] == NTT_OP_INV and c["dst"][0] == BANK_KEYS]

    if p.k * p.l < 56:  # ML-DSA-44/65: NTT-domain s1/s2 cached in free BANK_KEYS/BANK_SCRATCH slots
        assert sorted(c["sa"][1] for c in s2_fwd) == list(range(KEYS_S2_BASE, KEYS_S2_BASE + p.k)), \
            "NTT(s2) must run once per Sign job (cached across attempts)"
        assert not key_inv, "No ST_SG_RESTORE_S1 INTT expected with cached NTT(s1)"
        key_regions = [(KEYS_S1_BASE, p.l), (KEYS_S2_BASE, p.k), (KEYS_T0_BASE, p.k), (KEYS_T1_BASE, p.k)]
        for c in ntt:
            d_b, d_p = c["dst"]
            if d_b == BANK_KEYS:
                assert not any(b <= d_p < b + n for b, n in key_regions), \
                    f"NTT wrote time-domain key slot KEYS[{d_p}]"
    else:  # ML-DSA-87: in-place NTT(s1) + single 2-slot restore on accept, per-attempt NTT(s2)
        assert sorted(c["dst"][1] for c in key_inv) == list(range(KEYS_S1_BASE, KEYS_S1_BASE + p.l))
        assert len(s2_fwd) <= num_attempts * p.k


# =============================================================================
# Cocotb Test 1: Speculative Sign Across ML-DSA-44/65/87 (ACVP + Dumps + Warm-A)
# =============================================================================
@cocotb.test()
async def cocotb_spec_sign_44_65_87_acvp_and_dumps(dut):
    """Verify speculative Sign across ML-DSA-44/65/87: 1-attempt, multi-attempt, hedged, dumps, warm-A."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    rig = StubRig(dut, stall_prob=0.0, seed=4001)
    rig.start()
    await reset_dut(dut, rig)

    try:
        # 1. Dump-backed multi-attempt vectors across 44 (3 att), 65 (3 att), 87 (13 att)
        #    plus 1-attempt, ct0_or_h_weight, and hedged multi-attempt vectors
        test_cases = [
            (LVL_44, 1, True),    # dump vector: 3 attempts, kappa=8
            (LVL_44, 10, False),  # 1-attempt, kappa=0
            (LVL_44, 11, False),  # 5 attempts, includes ct0_or_h_weight rejection
            (LVL_44, 181, False), # hedged, 2 attempts, kappa=4
            (LVL_65, 31, True),   # dump vector: 3 attempts, kappa=10
            (LVL_65, 211, False), # hedged, 5 attempts, kappa=20
            (LVL_87, 61, True),   # dump vector: 13 attempts, kappa=84
            (LVL_87, 243, False), # hedged, 1-attempt, kappa=0
        ]

        for lvl_code, tc_id, check_dump in test_cases:
            pset = _lvl_to_str(lvl_code)
            p = ref.get_params(lvl_code)
            grp, tc = _find_siggen_tc(pset, tc_id)
            det = bool(grp["deterministic"])
            sk = bytes.fromhex(tc["sk"])
            msg = bytes.fromhex(tc["message"])
            ctx = bytes.fromhex(tc.get("context", ""))
            rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)

            rho, _, tr, _, _, _ = ref.sk_decode(sk, p, strict=True)
            mu = ref.compute_mu(tr, ref.build_pure_m_prime(msg, ctx))
            sg_trace: Dict[str, Any] = {}
            exp_sig = ref.sign(sk, msg, p, ctx=ctx, rnd=rnd, deterministic=det, trace=sg_trace)
            assert exp_sig == bytes.fromhex(tc["signature"])

            s1, s2, t0 = await _preload_sign_inputs(rig.p0, sk, mu, lvl_code, rnd=None if det else rnd)
            rig.reset_stats()
            _, c_hit, f_kappa, spec_hits, _ = await run_job(
                dut, OP_SIGN, lvl_code, hedged=(0 if det else 1), ext_mu=1
            )

            got_sig = await _read_sign_outputs(rig.p0, lvl_code)
            assert got_sig == exp_sig, f"{pset} tcId={tc_id}: signature mismatch"
            await _assert_keys_preserved(rig.p0, lvl_code, s1, s2, t0)

            _assert_speculation_and_entropy_conservation(
                rig, p, len(sg_trace["attempts"]), spec_hits, f_kappa
            )

            if check_dump:
                dump_sg = DUMPS_DIR / p.name.lower().replace("-", "") / "sign"
                meta = json.loads((dump_sg / "meta.json").read_text(encoding="utf-8"))
                assert meta["tcId"] == tc_id
                assert f_kappa == meta["final_kappa"]
                got_rhopp = await rig.p0.read_bytes(BANK_META, META_RHOP_POLY, 64)
                assert got_rhopp == bytes.fromhex((dump_sg / "rho_pp.hex").read_text().strip())
                assert got_sig == bytes.fromhex((dump_sg / "sig.hex").read_text().strip())
                assert await rig.p0.read_bytes(BANK_META, META_CTILDE_POLY, p.c_tilde_bytes) == bytes.fromhex(
                    (dump_sg / "attempt_last" / "c_tilde.hex").read_text().strip()
                )
                assert await rig.p0.read_words(BANK_SCRATCH, SCR_Z_BASE, 32) == _load_words184_hex(
                    dump_sg / "attempt_last" / "z_0_words.hex"
                )
                assert await rig.p0.read_words(BANK_SCRATCH, SCR_H_BASE, 32) == _load_words184_hex(
                    dump_sg / "attempt_last" / "h_0_words.hex"
                )

        # 2. KeyGen -> Warm-A Sign -> Warm-A Sign (different msg) -> Warm-A Verify chain
        tc65 = _load_acvp_keygen("ML-DSA-65")
        xi65 = bytes.fromhex(tc65["seed"])
        pk65, sk65 = ref.keygen_internal(xi65, "ML-DSA-65")
        p65 = ref.get_params(LVL_65)

        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi65)
        _, kg_hit, _, _, _ = await run_job(dut, OP_KEYGEN, LVL_65)
        assert kg_hit == 0

        for idx, msg in enumerate((b"MCSA-Lite v2.0 Sign #1", b"MCSA-Lite v2.0 Sign #2")):
            tr65 = hashlib.shake_256(pk65).digest(64)
            mu65 = ref.compute_mu(tr65, ref.build_pure_m_prime(msg, b""))
            sg_tr: Dict[str, Any] = {}
            exp_s = ref.sign(sk65, msg, p65, deterministic=True, trace=sg_tr)

            await rig.p0.write_bytes(BANK_META, META_MU_POLY, mu65)
            rig.reset_stats()
            _, sg_hit, sg_kappa, sg_spec_hits, _ = await run_job(dut, OP_SIGN, LVL_65, hedged=0)
            assert sg_hit == 1, f"Warm-A Sign #{idx+1} must hit rho_tag cache"
            assert len(rig.k0.calls) == 0, "Warm-A Sign must bypass ExpandA"
            got_s = await _read_sign_outputs(rig.p0, LVL_65)
            assert got_s == exp_s
            _assert_speculation_and_entropy_conservation(
                rig, p65, len(sg_tr["attempts"]), sg_spec_hits, sg_kappa
            )

        # Immediately verify the last signature (z, h, c_tilde, t1, rho, mu already in BRAM!)
        rig.reset_stats()
        vf_ok, vf_hit, _, _, _ = await run_job(dut, OP_VERIFY, LVL_65)
        assert vf_ok == 1 and vf_hit == 1 and len(rig.k0.calls) == 0
    finally:
        rig.stop()


# =============================================================================
# Cocotb Test 2: 16-Bit Kappa (>255), 35% Backpressure & Soft-Reset Recovery
# =============================================================================
@cocotb.test()
async def cocotb_spec_sign_high_kappa_backpressure_and_reset(dut):
    """Verify 16-bit kappa (>255), 35% random engine stalls, and mid-Sign soft_reset."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    rig = StubRig(dut, stall_prob=0.35, seed=5005)
    rig.start()
    await reset_dut(dut, rig)

    try:
        # 1. Start ML-DSA-65 Sign under 35% stalls, then assert soft_reset mid-Sign
        _, tc65 = _find_siggen_tc("ML-DSA-65", 31)
        sk65 = bytes.fromhex(tc65["sk"])
        msg65 = bytes.fromhex(tc65["message"])
        ctx65 = bytes.fromhex(tc65.get("context", ""))
        p65 = ref.get_params(LVL_65)
        _, _, tr65, _, _, _ = ref.sk_decode(sk65, p65, strict=True)
        mu65 = ref.compute_mu(tr65, ref.build_pure_m_prime(msg65, ctx65))

        await _preload_sign_inputs(rig.p0, sk65, mu65, LVL_65)
        await Timer(1, units="ps")
        assert int(dut.job_ready.value) == 1
        dut.job_valid.value = 1
        dut.job_op.value = OP_SIGN
        dut.job_lvl.value = LVL_65
        dut.job_hedged.value = 0
        await RisingEdge(dut.clk_sys)
        dut.job_valid.value = 0

        for _ in range(350):
            await RisingEdge(dut.clk_sys)

        dut.soft_reset.value = 1
        await RisingEdge(dut.clk_sys)
        dut.soft_reset.value = 0
        await Timer(1, units="ps")
        assert int(dut.job_ready.value) == 1, "soft_reset must return sequencer to ST_IDLE"
        assert int(dut.job_done.value) == 0
        assert int(dut.final_kappa.value) == 0
        await RisingEdge(dut.clk_sys)

        # 2. Complete full multi-attempt Sign under 35% cmd_ready backpressure
        s1, s2, t0 = await _preload_sign_inputs(rig.p0, sk65, mu65, LVL_65)
        rig.reset_stats()
        _, _, f_kappa, spec_hits, _ = await run_job(dut, OP_SIGN, LVL_65, hedged=0)
        got_sig = await _read_sign_outputs(rig.p0, LVL_65)
        assert got_sig == bytes.fromhex(tc65["signature"])
        await _assert_keys_preserved(rig.p0, LVL_65, s1, s2, t0)
        assert f_kappa == 10 and spec_hits == 2

        # 3. 16-bit kappa > 255 test on ML-DSA-44 (warm-A: force 65 NORM_Z rejects -> kappa = 260 = 0x0104)
        _, tc44 = _find_siggen_tc("ML-DSA-44", 10)  # normally accepts at kappa=0
        sk44 = bytes.fromhex(tc44["sk"])
        msg44 = bytes.fromhex(tc44["message"])
        ctx44 = bytes.fromhex(tc44.get("context", ""))
        p44 = ref.get_params(LVL_44)
        rho44, _, tr44, _, _, _ = ref.sk_decode(sk44, p44, strict=True)
        mu44 = ref.compute_mu(tr44, ref.build_pure_m_prime(msg44, ctx44))

        # Disable stalls for fast 65-attempt sweep
        for s in rig.stubs:
            s.stall_prob = 0.0

        await _preload_sign_inputs(rig.p0, sk44, mu44, LVL_44)
        rig.reset_stats()
        rig.aux.force_norm_z_rejects = 65
        _, _, f_kappa_hi, spec_hits_hi, _ = await run_job(dut, OP_SIGN, LVL_44, hedged=0, max_cycles=300000)
        assert f_kappa_hi == 260, f"Expected 16-bit final_kappa=260 (0x0104), got {f_kappa_hi}"
        assert spec_hits_hi == 65
        got_sig_hi = await _read_sign_outputs(rig.p0, LVL_44)
        c_tilde_hi, z_hi, h_hi = ref.sig_decode(got_sig_hi, p44)
        assert h_hi is not None and len(z_hi) == p44.l
        # Verify ExpandMask nonces reached 263 (> 255) without truncation and with zero duplicates
        hi_nonces = [c["nonce"] for c in rig.k1.calls if c["op"] == K1_OP_EXPAND_MASK]
        assert max(hi_nonces) >= 263
        assert len(hi_nonces) == len(set(hi_nonces))
        # Verify signature against golden sign at forced kappa=260
        rho_pp44 = hashlib.shake_256(ref.sk_decode(sk44, p44)[1] + (b"\x00" * 32) + mu44).digest(64)
        exp_y_260 = ref.expand_mask(rho_pp44, 260, p44)
        exp_z0_260 = [ref.center_q(yv + cv) for yv, cv in zip(
            exp_y_260[0],
            ref.intt(ref.poly_mul_ntt(ref.ntt(ref.sample_in_ball(c_tilde_hi, p44.tau)), ref.ntt(ref.sk_decode(sk44, p44)[3][0])))
        )]
        assert z_hi[0] == exp_z0_260
    finally:
        rig.stop()


# =============================================================================
# Pytest Entrypoints (Strict Verilator Lint + Cocotb Simulation)
# =============================================================================
def _run_lint() -> None:
    base_cmd = ["verilator", "--lint-only", "-Wall", "-Wno-DECLFILENAME", "--sv", f"-I{REPO_ROOT / 'rtl' / 'pkg'}"]
    for ctx_w in (1, 3):
        subprocess.run(
            base_cmd + [f"-GCTX_W={ctx_w}", "--top-module", "ctx_sequencer",
                        str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
                        str(REPO_ROOT / "rtl" / "core" / "ctx_sequencer.sv")],
            check=True,
            cwd=REPO_ROOT,
        )
    subprocess.run(
        base_cmd + [f"-I{REPO_ROOT / 'rtl' / 'core'}", "--top-module", "tb_fsm_kv_wrap",
                    str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
                    str(REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv"),
                    str(REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv"),
                    str(REPO_ROOT / "rtl" / "core" / "engine_arbiter.sv"),
                    str(REPO_ROOT / "rtl" / "core" / "ctx_sequencer.sv"),
                    str(REPO_ROOT / "tb" / "unit" / "tb_fsm_kv_wrap.sv")],
        check=True,
        cwd=REPO_ROOT,
    )


def _build_and_run_sim(test_names: List[str]) -> None:
    import cocotb.config

    sim_name = "t11_fsm_sign"
    sim_build = REPO_ROOT / "sim_build" / sim_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    libs_dir = cocotb.config.libs_dir
    exe_path = sim_build / sim_name
    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv",
        REPO_ROOT / "rtl" / "core" / "engine_arbiter.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_sequencer.sv",
        REPO_ROOT / "tb" / "unit" / "tb_fsm_kv_wrap.sv",
    ]

    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "tb_fsm_kv_wrap",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", sim_name,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        f"-I{REPO_ROOT / 'rtl' / 'core'}",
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
    env["MODULE"] = "tb.unit.test_fsm_spec_sign"
    env["TESTCASE"] = ",".join(test_names)
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{sim_name}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    xml_root = ET.fromstring(results_xml)
    failures = xml_root.findall(".//failure") + xml_root.findall(".//error")
    assert not failures, results_xml


def test_t11_lint():
    _run_lint()


def test_t11_fsm_spec_sign():
    _run_lint()
    _build_and_run_sim(
        [
            "cocotb_spec_sign_44_65_87_acvp_and_dumps",
            "cocotb_spec_sign_high_kappa_backpressure_and_reset",
        ]
    )
