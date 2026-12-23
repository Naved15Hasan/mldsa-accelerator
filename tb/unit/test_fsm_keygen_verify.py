#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T10_FSM_KEYGEN_VERIFY.

Tests rtl/core/ctx_sequencer.sv integrated with ctx_mem_pool and 5x engine_arbiter
via tb/unit/tb_fsm_kv_wrap.sv against behavioral engine stubs (NTT, PWM, Keccak-0,
Keccak-1, Aux Poly Units) operating over real poly_mem_if ports (p2..p6) with
deterministic 2-cycle BRAM read latency.

Coverage:
  1. Strict Verilator -Wall lint on ctx_sequencer (CTX_W=1, CTX_W=3) and tb_fsm_kv_wrap.
  2. Straight-line KeyGen across ML-DSA-44, ML-DSA-65, and ML-DSA-87 using official
     NIST ACVP vectors & golden/vectors/dumps:
       - Cold Matrix-A expansion (k*l RejNTTPoly calls, cache_hit=0, rho_tag updated)
       - Warm Matrix-A cache hit (same rho & sec_lvl -> 0 RejNTTPoly calls, cache_hit=1)
       - Cache miss on same rho with different sec_lvl or different rho at same sec_lvl
       - Bit-exact verification of rho, rho_prime, K, A_hat, s1, s2, t0, t1, tr, pk, sk.
  3. Straight-line Verify across ML-DSA-44, ML-DSA-65, and ML-DSA-87 using official
     NIST ACVP sigVer & C2SP Wycheproof vectors:
       - Cold Matrix-A valid verification (verify_valid=1, cache_hit=0)
       - Warm Matrix-A valid verification (after KeyGen or prior Verify -> cache_hit=1,
         0 RejNTTPoly calls, lower cycle count)
       - Invalid signature c_tilde mismatch (verify_valid=0)
       - Wycheproof InfinityNormViolation early abort in ST_VF_NORM_Z (0 ExpandA/NTT calls)
       - Wycheproof InvalidHintsEncoding / UseHint poly_fail_flag early abort in ST_VF_USEHINT
  4. Randomized engine cmd_ready backpressure & soft_reset mid-job recovery.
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
WYCHEPROOF_DIR = REPO_ROOT / "golden" / "vectors" / "wycheproof"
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
K1_OP_C_TILDE = 2
K1_OP_SAMPLE_BALL = 3
K1_OP_SEED_EXPAND = 4
K1_OP_HASH_TR = 5

AUX_OP_POWER2ROUND = 0
AUX_OP_USEHINT = 6
AUX_OP_NORM_Z = 7
AUX_OP_POLY_ADD = 12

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
        elif op == K1_OP_HASH_TR:
            rho = await self.mem.read_bytes(sa_b, sa_p, 32)
            t1 = [await self.mem.read_poly(sb_b, sb_p + idx) for idx in range(p.k)]
            pk = ref.pk_encode(rho, t1, p)
            tr = hashlib.shake_256(pk).digest(64)
            await self.mem.write_bytes(d_b, d_p, tr)
        elif op == K1_OP_SAMPLE_BALL:
            c_tilde = await self.mem.read_bytes(sa_b, sa_p, p.c_tilde_bytes)
            c_poly = ref.sample_in_ball(c_tilde, p.tau)
            await self.mem.write_poly(d_b, d_p, c_poly)
        elif op == K1_OP_C_TILDE:
            mu = await self.mem.read_bytes(sa_b, sa_p, 64)
            w1p = [await self.mem.read_poly(sb_b, sb_p + idx) for idx in range(p.k)]
            c_tilde_p = hashlib.shake_256(mu + ref.w1_encode(w1p, p)).digest(p.c_tilde_bytes)
            await self.mem.write_bytes(d_b, d_p, c_tilde_p)
        else:
            raise AssertionError(f"Unexpected K1 op: {op}")
        return False


class AuxStub(BaseEngineStub):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.force_usehint_fail_idx: Optional[int] = None

    async def execute(self, op, lvl, sa_b, sa_p, sb_b, sb_p, d_b, d_p, nonce) -> bool:
        p = ref.get_params(lvl)
        if op == AUX_OP_POLY_ADD:
            a = await self.mem.read_poly(sa_b, sa_p)
            b = await self.mem.read_poly(sb_b, sb_p)
            await self.mem.write_poly(d_b, d_p, ref.poly_add(a, b))
            return False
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
        if op == AUX_OP_NORM_Z:
            z_poly = await self.mem.read_poly(sa_b, sa_p)
            return ref.inf_norm(z_poly) >= (p.gamma1 - p.beta)
        if op == AUX_OP_USEHINT:
            h_poly = await self.mem.read_poly(sa_b, sa_p)
            r_poly = await self.mem.read_poly(sb_b, sb_p)
            poly_i = sa_p - SCR_H_BASE
            if self.force_usehint_fail_idx is not None and poly_i == self.force_usehint_fail_idx:
                return True
            if any(hv not in (0, 1) for hv in h_poly):
                return True
            w1p = [ref.use_hint(hv, rv, p.gamma2) for hv, rv in zip(h_poly, r_poly)]
            await self.mem.write_poly(d_b, d_p, w1p)
            return False
        raise AssertionError(f"Unexpected Aux op: {op}")


class StubRig:
    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 101) -> None:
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


async def run_job(dut, op: int, lvl: int, max_cycles: int = 30000) -> Tuple[int, int, int]:
    """Launch one job on ctx_sequencer and return (verify_valid, cache_hit, cycles)."""
    await Timer(1, units="ps")
    assert int(dut.job_ready.value) == 1, "Sequencer not ready before job launch"

    dut.job_valid.value = 1
    dut.job_op.value = op
    dut.job_lvl.value = lvl
    dut.job_hedged.value = 0
    dut.job_ext_mu.value = 0
    await RisingEdge(dut.clk_sys)
    dut.job_valid.value = 0

    for cyc in range(1, max_cycles + 1):
        await Timer(1, units="ps")
        if int(dut.job_done.value) == 1:
            v_valid = int(dut.verify_valid.value)
            c_hit = int(dut.cache_hit.value)
            assert int(dut.final_kappa.value) == 0
            assert int(dut.spec_hit_pulse.value) == 0
            await RisingEdge(dut.clk_sys)
            await Timer(1, units="ps")
            assert int(dut.job_done.value) == 0, "job_done must be a 1-cycle pulse"
            assert int(dut.job_ready.value) == 1, "Sequencer must return to ST_IDLE after ST_DONE"
            await RisingEdge(dut.clk_sys)
            return v_valid, c_hit, cyc
        await RisingEdge(dut.clk_sys)

    raise TimeoutError(f"Job op={op} lvl={lvl} timed out after {max_cycles} cycles")


def _load_acvp_keygen(pset: str) -> Dict[str, Any]:
    data = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        if g["parameterSet"] == pset:
            return g["tests"][0]
    raise KeyError(pset)


def _load_acvp_sigver_pair(pset: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    p = ref.get_params(pset)
    data = json.loads((ACVP_DIR / "ML-DSA-sigVer-FIPS204.json").read_text(encoding="utf-8"))
    ok_tc = None
    bad_tc = None
    for g in data["testGroups"]:
        if g["parameterSet"] != pset or g["signatureInterface"] != "external" or g["preHash"] != "pure":
            continue
        for t in g["tests"]:
            if t["testPassed"] and ok_tc is None:
                ok_tc = t
            elif (not t["testPassed"]) and bad_tc is None:
                sig_bytes = bytes.fromhex(t["signature"])
                if len(sig_bytes) == p.sig_bytes:
                    _, z, h = ref.sig_decode(sig_bytes, p)
                    if h is not None and ref.inf_norm(z) < p.gamma1 - p.beta:
                        bad_tc = t
            if ok_tc is not None and bad_tc is not None:
                return ok_tc, bad_tc
    raise KeyError(pset)


def _find_wycheproof_vector(lvl_num: int, flag: str) -> Tuple[bytes, bytes, bytes]:
    data = json.loads((WYCHEPROOF_DIR / f"mldsa_{lvl_num}_verify_test.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            if flag in t.get("flags", []) and t["result"] == "invalid":
                msg = bytes.fromhex(t["msg"])
                sig = bytes.fromhex(t["sig"])
                if len(pk) == ref.get_params(lvl_num).pk_bytes and len(sig) == ref.get_params(lvl_num).sig_bytes:
                    return pk, msg, sig
    raise KeyError(f"No Wycheproof vector for ML-DSA-{lvl_num} flag={flag}")


async def _preload_verify_inputs(
    p0: MemPortClient,
    pk: bytes,
    msg: bytes,
    sig: bytes,
    lvl_code: int,
    ctx: bytes = b"",
    force_malformed_h: bool = False,
) -> Tuple[bytes, bytes, bytes]:
    p = ref.get_params(lvl_code)
    rho, t1 = ref.pk_decode(pk, p)
    c_tilde, z, h = ref.sig_decode(sig, p)
    tr = hashlib.shake_256(pk).digest(64)
    mu = ref.compute_mu(tr, ref.build_pure_m_prime(msg, ctx))

    await p0.write_bytes(BANK_META, META_RHO_POLY, rho)
    await p0.write_bytes(BANK_META, META_MU_POLY, mu)
    await p0.write_bytes(BANK_META, META_CTILDE_POLY, c_tilde)

    for i in range(p.k):
        await p0.write_poly(BANK_KEYS, KEYS_T1_BASE + i, t1[i])

    for j in range(p.l):
        await p0.write_poly(BANK_SCRATCH, SCR_Z_BASE + j, [c % ref.Q for c in z[j]])

    if h is None:
        assert force_malformed_h
        h_polys = [[0] * ref.N for _ in range(p.k)]
        h_polys[p.k - 1][7] = 2  # invalid binary hint marker -> UseHint stub sets poly_fail_flag
    else:
        h_polys = h

    for i in range(p.k):
        await p0.write_poly(BANK_SCRATCH, SCR_H_BASE + i, h_polys[i])

    return rho, mu, c_tilde


async def _verify_keygen_outputs(
    p0: MemPortClient,
    xi: bytes,
    lvl_code: int,
    expected_pk: bytes,
    expected_sk: bytes,
    check_full_a: bool = True,
) -> None:
    p = ref.get_params(lvl_code)
    kg_trace: Dict[str, Any] = {}
    pk, sk = ref.keygen_internal(xi, p, trace=kg_trace)
    assert pk == expected_pk and sk == expected_sk

    got_rho = await p0.read_bytes(BANK_META, META_RHO_POLY, 32)
    got_rhop = await p0.read_bytes(BANK_META, META_RHOP_POLY, 64)
    got_k = await p0.read_bytes(BANK_META, META_K_POLY, 32)
    got_tr = await p0.read_bytes(BANK_META, META_TR_POLY, 64)
    assert got_rho == kg_trace["rho"]
    assert got_rhop == kg_trace["rho_prime"]
    assert got_k == kg_trace["K"]
    assert got_tr == kg_trace["tr"]

    if check_full_a:
        for i in range(p.k):
            for j in range(p.l):
                got_a = await p0.read_poly(BANK_MAT_A, i * p.l + j)
                assert got_a == kg_trace["a_hat"][i][j], f"A_hat[{i}][{j}] mismatch"
    else:
        assert await p0.read_poly(BANK_MAT_A, 0) == kg_trace["a_hat"][0][0]
        assert await p0.read_poly(BANK_MAT_A, p.k * p.l - 1) == kg_trace["a_hat"][p.k - 1][p.l - 1]

    for j in range(p.l):
        got_s1 = await p0.read_poly(BANK_KEYS, KEYS_S1_BASE + j)
        assert got_s1 == [c % ref.Q for c in kg_trace["s1"][j]], f"s1[{j}] mismatch"

    for i in range(p.k):
        got_s2 = await p0.read_poly(BANK_KEYS, KEYS_S2_BASE + i)
        got_t1 = await p0.read_poly(BANK_KEYS, KEYS_T1_BASE + i)
        got_t0 = await p0.read_poly(BANK_KEYS, KEYS_T0_BASE + i)
        assert got_s2 == [c % ref.Q for c in kg_trace["s2"][i]], f"s2[{i}] mismatch"
        assert got_t1 == kg_trace["t1"][i], f"t1[{i}] mismatch"
        assert got_t0 == [c % ref.Q for c in kg_trace["t0"][i]], f"t0[{i}] mismatch"

    # Cross-check against golden/vectors/dumps stage hex files
    dump_kg = DUMPS_DIR / p.name.lower().replace("-", "") / "keygen"
    assert got_rho == bytes.fromhex((dump_kg / "rho.hex").read_text().strip())
    assert got_tr == bytes.fromhex((dump_kg / "tr.hex").read_text().strip())
    assert await p0.read_words(BANK_MAT_A, 0, 32) == _load_words184_hex(dump_kg / "A_hat_0_0_words.hex")
    assert await p0.read_words(BANK_KEYS, KEYS_T1_BASE, 32) == _load_words184_hex(dump_kg / "t1_0_words.hex")


# =============================================================================
# Cocotb Test 1: KeyGen Across ML-DSA-44/65/87 (Cold & Warm Matrix-A + Tag Miss)
# =============================================================================
@cocotb.test()
async def cocotb_keygen_44_65_87_cold_and_warm(dut):
    """Verify straight-line KeyGen FSM across ML-DSA-44/65/87 with cold & warm Matrix-A."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    rig = StubRig(dut, stall_prob=0.0, seed=1001)
    rig.start()
    await reset_dut(dut, rig)

    try:
        # 1. Cold KeyGen across ML-DSA-44, 65, 87
        for lvl_code in (LVL_44, LVL_65, LVL_87):
            pset = _lvl_to_str(lvl_code)
            p = ref.get_params(lvl_code)
            tc = _load_acvp_keygen(pset)
            xi = bytes.fromhex(tc["seed"])

            rig.reset_stats()
            await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi)
            _, cache_hit, cyc_cold = await run_job(dut, OP_KEYGEN, lvl_code)

            assert cache_hit == 0, f"{pset}: expected cold-A cache_hit=0"
            assert int(dut.rho_tag_valid_vec.value) == 1
            assert len(rig.k0.calls) == p.k * p.l, f"{pset}: expected {p.k * p.l} RejNTTPoly calls"
            await _verify_keygen_outputs(rig.p0, xi, lvl_code, bytes.fromhex(tc["pk"]), bytes.fromhex(tc["sk"]))

            # 2. Immediate Warm-A KeyGen re-run with identical xi & sec_lvl
            rig.reset_stats()
            _, cache_hit_warm, cyc_warm = await run_job(dut, OP_KEYGEN, lvl_code)
            assert cache_hit_warm == 1, f"{pset}: expected warm-A cache_hit=1"
            assert len(rig.k0.calls) == 0, f"{pset}: warm-A must bypass RejNTTPoly"
            assert cyc_warm < cyc_cold
            await _verify_keygen_outputs(
                rig.p0, xi, lvl_code, bytes.fromhex(tc["pk"]), bytes.fromhex(tc["sk"]), check_full_a=False
            )

        # 3. Cache miss check: same xi (same rho if level matched, different level -> miss!)
        # Currently cached: ML-DSA-87 from last iteration. Run ML-DSA-65 with ML-DSA-87 xi.
        tc87 = _load_acvp_keygen("ML-DSA-87")
        xi87 = bytes.fromhex(tc87["seed"])
        pk65_alt, sk65_alt = ref.keygen_internal(xi87, "ML-DSA-65")
        rig.reset_stats()
        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi87)
        _, cache_hit_lvl_miss, _ = await run_job(dut, OP_KEYGEN, LVL_65)
        assert cache_hit_lvl_miss == 0, "Different sec_lvl must miss rho_tag cache"
        assert len(rig.k0.calls) == 6 * 5
        # Verify outputs directly against golden (without dump check since xi87 != acvp65)
        got_tr = await rig.p0.read_bytes(BANK_META, META_TR_POLY, 64)
        assert got_tr == hashlib.shake_256(pk65_alt).digest(64)
        assert len(sk65_alt) == ref.get_params(LVL_65).sk_bytes

        # 4. Cache miss check: same sec_lvl (65), different xi -> different rho -> miss
        tc65 = _load_acvp_keygen("ML-DSA-65")
        xi65 = bytes.fromhex(tc65["seed"])
        rig.reset_stats()
        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi65)
        _, cache_hit_rho_miss, _ = await run_job(dut, OP_KEYGEN, LVL_65)
        assert cache_hit_rho_miss == 0, "Different rho at same sec_lvl must miss"
        assert len(rig.k0.calls) == 6 * 5
        await _verify_keygen_outputs(rig.p0, xi65, LVL_65, bytes.fromhex(tc65["pk"]), bytes.fromhex(tc65["sk"]))
    finally:
        rig.stop()


# =============================================================================
# Cocotb Test 2: Verify Across ML-DSA-44/65/87 (Cold/Warm A & Failure Modes)
# =============================================================================
@cocotb.test()
async def cocotb_verify_44_65_87_cold_warm_and_failures(dut):
    """Verify straight-line Verify FSM: ACVP pass/fail, warm-A, KeyGen->Verify warm-A, Wycheproof aborts."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    rig = StubRig(dut, stall_prob=0.0, seed=2002)
    rig.start()
    await reset_dut(dut, rig)

    try:
        for lvl_code, lvl_num in ((LVL_44, 44), (LVL_65, 65), (LVL_87, 87)):
            pset = _lvl_to_str(lvl_code)
            p = ref.get_params(lvl_code)
            ok_tc, bad_tc = _load_acvp_sigver_pair(pset)

            # 1. Cold Matrix-A valid Verify
            pk_ok = bytes.fromhex(ok_tc["pk"])
            msg_ok = bytes.fromhex(ok_tc["message"])
            sig_ok = bytes.fromhex(ok_tc["signature"])
            ctx_ok = bytes.fromhex(ok_tc.get("context", ""))

            sv_trace: Dict[str, Any] = {}
            assert ref.verify(pk_ok, msg_ok, sig_ok, p, ctx=ctx_ok, trace=sv_trace) is True

            await _preload_verify_inputs(rig.p0, pk_ok, msg_ok, sig_ok, lvl_code, ctx=ctx_ok)
            rig.reset_stats()
            v_valid, c_hit, cyc_cold = await run_job(dut, OP_VERIFY, lvl_code)
            assert v_valid == 1, f"{pset}: ACVP valid sig rejected"
            assert c_hit == 0, f"{pset}: first Verify must be cold-A"
            assert len(rig.k0.calls) == p.k * p.l

            # Check intermediate w1_prime & c_tilde_prime against golden
            got_ctp = await rig.p0.read_bytes(BANK_META, META_CTILDEP_POLY, p.c_tilde_bytes)
            assert got_ctp == sv_trace["c_tilde_prime"]
            for i in range(p.k):
                got_w1p = await rig.p0.read_poly(BANK_SCRATCH, SCR_W1P_BASE + i)
                assert got_w1p == sv_trace["w1_prime"][i]

            # 2. Warm Matrix-A valid Verify (same pk/rho & sec_lvl)
            await _preload_verify_inputs(rig.p0, pk_ok, msg_ok, sig_ok, lvl_code, ctx=ctx_ok)
            rig.reset_stats()
            v_valid_w, c_hit_w, cyc_warm = await run_job(dut, OP_VERIFY, lvl_code)
            assert v_valid_w == 1
            assert c_hit_w == 1, f"{pset}: repeat Verify must hit warm-A"
            assert len(rig.k0.calls) == 0, f"{pset}: warm-A Verify must skip ExpandA"
            assert cyc_warm < cyc_cold

            # 3. ACVP Invalid signature (c_tilde mismatch / tampered) — warm-A if same pk
            pk_bad = bytes.fromhex(bad_tc["pk"])
            msg_bad = bytes.fromhex(bad_tc["message"])
            sig_bad = bytes.fromhex(bad_tc["signature"])
            ctx_bad = bytes.fromhex(bad_tc.get("context", ""))
            assert ref.verify(pk_bad, msg_bad, sig_bad, p, ctx=ctx_bad) is False

            await _preload_verify_inputs(rig.p0, pk_bad, msg_bad, sig_bad, lvl_code, ctx=ctx_bad)
            rig.reset_stats()
            v_bad, _, _ = await run_job(dut, OP_VERIFY, lvl_code)
            assert v_bad == 0, f"{pset}: ACVP invalid sig unexpectedly verified"
            assert any(c["op"] == K1_OP_C_TILDE for c in rig.k1.calls), "Expected c_tilde comparison failure"

            # 4. Wycheproof InfinityNormViolation -> early abort in ST_VF_NORM_Z
            wp_pk, wp_msg, wp_sig = _find_wycheproof_vector(lvl_num, "InfinityNormViolation")
            assert ref.verify(wp_pk, wp_msg, wp_sig, p) is False
            await _preload_verify_inputs(rig.p0, wp_pk, wp_msg, wp_sig, lvl_code)
            rig.reset_stats()
            v_norm_fail, _, _ = await run_job(dut, OP_VERIFY, lvl_code)
            assert v_norm_fail == 0, f"{pset}: InfinityNormViolation must fail"
            assert len(rig.ntt.calls) == 0, "NORM_Z fail must abort before NTT_Z"
            assert len(rig.k0.calls) == 0, "NORM_Z fail must abort before ExpandA"
            assert len(rig.pwm.calls) == 0, "NORM_Z fail must abort before MATMUL"

            # 5. Wycheproof InvalidHintsEncoding -> early abort in ST_VF_USEHINT via poly_fail_flag
            wh_pk, wh_msg, wh_sig = _find_wycheproof_vector(lvl_num, "InvalidHintsEncoding")
            assert ref.verify(wh_pk, wh_msg, wh_sig, p) is False
            await _preload_verify_inputs(rig.p0, wh_pk, wh_msg, wh_sig, lvl_code, force_malformed_h=True)
            rig.reset_stats()
            v_hint_fail, _, _ = await run_job(dut, OP_VERIFY, lvl_code)
            assert v_hint_fail == 0, f"{pset}: InvalidHintsEncoding must fail"
            assert all(c["op"] != K1_OP_C_TILDE for c in rig.k1.calls), "USEHINT fail must abort before C_TILDE"

        # 6. Cross-op Warm-A: KeyGen(xi) -> Sign-generated sig -> Verify(pk, msg, sig) hits Warm-A!
        tc65 = _load_acvp_keygen("ML-DSA-65")
        xi65 = bytes.fromhex(tc65["seed"])
        pk65, sk65 = ref.keygen_internal(xi65, "ML-DSA-65")
        test_msg = b"MCSA-Lite v2.0 KeyGen-to-Verify warm-A test"
        sig65 = ref.sign(sk65, test_msg, "ML-DSA-65", deterministic=True)

        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi65)
        _, kg_hit, _ = await run_job(dut, OP_KEYGEN, LVL_65)
        assert kg_hit == 0

        await _preload_verify_inputs(rig.p0, pk65, test_msg, sig65, LVL_65)
        rig.reset_stats()
        vf_ok, vf_hit, _ = await run_job(dut, OP_VERIFY, LVL_65)
        assert vf_ok == 1
        assert vf_hit == 1, "Verify using pk from immediately preceding KeyGen must hit warm-A"
        assert len(rig.k0.calls) == 0
    finally:
        rig.stop()


# =============================================================================
# Cocotb Test 3: Backpressure Stalls & Soft-Reset Recovery
# =============================================================================
@cocotb.test()
async def cocotb_backpressure_and_soft_reset(dut):
    """Verify sequencer under random cmd_ready backpressure and mid-job soft_reset."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    rig = StubRig(dut, stall_prob=0.35, seed=3003)
    rig.start()
    await reset_dut(dut, rig)

    try:
        # 1. Start ML-DSA-44 KeyGen with 35% engine cmd_ready stalls, then assert soft_reset mid-job
        tc44 = _load_acvp_keygen("ML-DSA-44")
        xi44 = bytes.fromhex(tc44["seed"])
        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi44)

        await Timer(1, units="ps")
        assert int(dut.job_ready.value) == 1
        dut.job_valid.value = 1
        dut.job_op.value = OP_KEYGEN
        dut.job_lvl.value = LVL_44
        await RisingEdge(dut.clk_sys)
        dut.job_valid.value = 0

        # Let FSM advance into ExpandA / ExpandS
        for _ in range(120):
            await RisingEdge(dut.clk_sys)

        dut.soft_reset.value = 1
        await RisingEdge(dut.clk_sys)
        dut.soft_reset.value = 0
        await Timer(1, units="ps")
        assert int(dut.job_ready.value) == 1, "soft_reset must return sequencer to ST_IDLE"
        assert int(dut.job_done.value) == 0
        await RisingEdge(dut.clk_sys)

        # 2. Run full KeyGen + Verify under 35% cmd_ready backpressure
        await rig.p0.write_bytes(BANK_META, META_XI_POLY, xi44)
        _, _, _ = await run_job(dut, OP_KEYGEN, LVL_44)
        await _verify_keygen_outputs(rig.p0, xi44, LVL_44, bytes.fromhex(tc44["pk"]), bytes.fromhex(tc44["sk"]))

        ok44, _ = _load_acvp_sigver_pair("ML-DSA-44")
        await _preload_verify_inputs(
            rig.p0,
            bytes.fromhex(ok44["pk"]),
            bytes.fromhex(ok44["message"]),
            bytes.fromhex(ok44["signature"]),
            LVL_44,
            ctx=bytes.fromhex(ok44.get("context", "")),
        )
        v_ok, _, _ = await run_job(dut, OP_VERIFY, LVL_44)
        assert v_ok == 1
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

    sim_name = "t10_fsm_kv"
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
    env["MODULE"] = "tb.unit.test_fsm_keygen_verify"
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


def test_t10_lint():
    _run_lint()


def test_t10_fsm_keygen_verify():
    _run_lint()
    _build_and_run_sim(
        [
            "cocotb_keygen_44_65_87_cold_and_warm",
            "cocotb_verify_44_65_87_cold_warm_and_failures",
            "cocotb_backpressure_and_soft_reset",
        ]
    )
