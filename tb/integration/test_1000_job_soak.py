#!/usr/bin/env python3
"""Cocotb + Verilator 1,000-job randomized warm/cold-A soak & performance gate (T13_PERF_AND_SOAK).

Tests rtl/core/mcsa_core.sv (100% real Teams 1-4 RTL, zero behavioral stubs):
  1. Strict Verilator -Wall lint on mcsa_core (NUM_CTX=1, 2, 8).
  2. 1,000-job deterministic randomized warm-A / cold-A soak across:
       - Operations: OP_KEYGEN, OP_SIGN (det & hedged, pure & ext_mu), OP_VERIFY (valid & invalid)
       - Security levels: ML-DSA-44, ML-DSA-65, ML-DSA-87
       - Cache states: Warm-A chains (same rho + sec_lvl -> cache_hit=1) and
         Cold-A transitions (different rho or different sec_lvl -> cache_hit=0)
  3. 100% bit-exact cryptographic verification against golden/fips204_ref.py on all 1,000 jobs.
  4. Exact cycle-accurate latency telemetry @ 150 MHz (6.667 ns period) written to
     logs/t13_soak_report.json and logs/s2_09_p3_scorecard.json, asserting the
     Action Plan "Priority 3 Combined Nexys Target Scorecard" (S2_09_P3_SOAK_SCORECARD),
     ML-DSA-65 @ 150 MHz:
       - Warm-A Sign (FIPS 204 5.10-attempt mean)  140.0 .. 200.0 us
       - Warm-A Verify mean                       <=  35.0 us (~30 us)
       - Cold-A KeyGen mean                       <=  85.0 us (~77 us)
       - Warm-A KeyGen mean                       <=  45.0 us (~38 us)
     plus 100% bit-exactness (every one of the 1,000 jobs + every Warm-A Sign replay)
     and the SSOT resource ceiling (exactly 32 DSP48E1, <= 44 BRAM36) audited
     structurally on the elaborated mcsa_nexys_top netlist (Verilator --xml-only).
  5. Deterministic cycles-per-signing-attempt (Action Plan Rank 2.2):
       - Every Warm-A Sign job is replayed back-to-back on identical (sk, mu, rnd);
         the replay must reproduce the exact cycle count, kappa and signature
         (zero cycle jitter in the rejection loop).
       - Single-attempt (kappa=0) Sign latency is a per-(level, cache-state) constant.
       - Every rejected attempt costs strictly more than 0 and no more than one full
         accepted single-attempt Sign.
       - The FIPS 204 expected-repetition mean (4.25 / 5.10 / 3.85 attempts) is
         reconstructed from the measured per-attempt cost (ratio estimator, immune to
         small-sample geometric noise) and checked against the same SSOT targets
         alongside the raw sample mean.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import cocotb
from cocotb.triggers import First, RisingEdge, Timer
from cocotb.utils import get_sim_time

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

# ---------------------------------------------------------------------------
# Hardware Constants (matching rtl/pkg/mcsa_pkg.sv & ctx_sequencer.sv)
# ---------------------------------------------------------------------------
OP_KEYGEN = 0
OP_SIGN = 1
OP_VERIFY = 2

LVL_44 = 0
LVL_65 = 1
LVL_87 = 2

BANK_KEYS = 5
BANK_SCRATCH = 6
BANK_META = 7

META_RHO_POLY = 0
META_TR_POLY = 2
META_K_POLY = 4
META_CTILDE_POLY = 5
META_XI_POLY = 7
META_RND_POLY = 7

KEYS_S1_BASE = 0
KEYS_S2_BASE = 8
KEYS_T0_BASE = 16
KEYS_T1_BASE = 24

SCR_Z_BASE = 0
SCR_H_BASE = 8

MODE_W3 = 0
MODE_W4 = 1
MODE_W10 = 3
MODE_W13 = 4
MODE_W18 = 5
MODE_W20 = 6

K1_OP_HASH_TR = 5
AUX_OP_HINT_UNPACK = 10

WORD_MASK = (1 << 184) - 1
CLK_FREQ_MHZ = 150.0
CLK_PERIOD_PS = 6666  # 150 MHz (6.666 ns)

TOTAL_SOAK_JOBS = 1000
DEFAULT_SHARDS = 20
SOAK_SEED = 20261216

# Action Plan "Priority 3 Combined Nexys Target Scorecard" (ML-DSA-65 @ 150 MHz).
# Supersede the Sprint-1 Option-A bounds (475 / 75 / 155 us) waived in S2_04.
TARGET_MLDSA65_WARM_SIGN_MODEL_MIN_US = 140.0  # 5.10-att mean band: 140-200 us (5,000-7,100 ops/s)
TARGET_MLDSA65_WARM_SIGN_MODEL_MAX_US = 200.0
TARGET_MLDSA65_WARM_VERIFY_MEAN_US = 35.0   # ~30 us (~33,000 ops/s)
TARGET_MLDSA65_COLD_KEYGEN_MEAN_US = 85.0   # ~77 us (~13,000 ops/s)
TARGET_MLDSA65_WARM_KEYGEN_MEAN_US = 45.0   # ~38 us (~26,000 ops/s)

# SSOT Sec 2 / hardware law 5 resource ceiling (Sprint 1 budget, NUM_CTX=1 Nexys build)
SSOT_DSP48E1_COUNT = 32      # 8 BFU x 2 cascaded DSP48E1 (NTT) + 8 lanes x 2 (PWM)
SSOT_MAX_BRAM36 = 44

# FIPS 204 Table 1 expected number of Sign rejection-loop repetitions
FIPS204_EXPECTED_SIGN_ATTEMPTS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.10, "ML-DSA-87": 3.85}
# Max spread (cycles) of single-attempt Sign latency within one (level, cache-state)
# bucket; covers only the det/hedged rho'' derivation difference (a few Keccak cycles).
SIGN_BASE_DETERMINISM_TOL_CYC = 32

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
    top->clk_sys = 0;
    vluint64_t next_clk_time = 3333ULL;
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

        vluint64_t next_vpi = VerilatedVpi::cbNextDeadline();
        if (next_clk_time <= next_vpi) {
            main_time = next_clk_time;
            top->clk_sys = !top->clk_sys;
            next_clk_time += 3333ULL;
        } else {
            main_time = next_vpi;
        }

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


def _bytes_to_words64_le(data: bytes) -> List[int]:
    padded = data + b"\x00" * ((-len(data)) % 8)
    return [int.from_bytes(padded[i : i + 8], "little") for i in range(0, len(padded), 8)]


def _words64_le_to_bytes(words: Sequence[int], n_bytes: int) -> bytes:
    raw = b"".join((w & ((1 << 64) - 1)).to_bytes(8, "little") for w in words)
    return raw[:n_bytes]


class SoakDriver:
    """High-speed Cocotb driver for mcsa_core with cycle-accurate telemetry."""

    def __init__(self, dut) -> None:
        self.dut = dut
        self.clk = dut.clk_sys
        self.last_hint_beats: List[int] = []
        self._hint_listener_started = False

    async def reset(self) -> None:
        d = self.dut
        d.rst_n.value = 0
        d.soft_reset.value = 0
        d.job_valid.value = 0
        d.job_op.value = 0
        d.job_lvl.value = 0
        d.job_hedged.value = 0
        d.job_ext_mu.value = 0

        d.host_mem_req_valid.value = 0
        d.host_mem_we.value = 0
        d.host_mem_ctx_id.value = 0
        d.host_mem_bank_id.value = 0
        d.host_mem_poly_idx.value = 0
        d.host_mem_word_idx.value = 0
        d.host_mem_wdata.value = 0

        d.s_axis_tdata.value = 0
        d.s_axis_tkeep.value = 0
        d.s_axis_tvalid.value = 0
        d.s_axis_tlast.value = 0
        d.s_axis_ctx_id.value = 0
        d.s_axis_ext_mu_mode.value = 0
        d.s_axis_ctx_len.value = 0

        d.pack_cmd_valid.value = 0
        d.pack_cmd_ctx_id.value = 0
        d.pack_cmd_engine_op.value = 0
        d.pack_cmd_width_mode.value = 0
        d.pack_cmd_sec_lvl.value = 0
        d.pack_cmd_src_a_bank.value = 0
        d.pack_cmd_src_a_poly.value = 0
        d.pack_cmd_dst_bank.value = 0
        d.pack_cmd_dst_poly.value = 0
        d.pack_out_tready.value = 1
        d.pack_in_tvalid.value = 0
        d.pack_in_tdata.value = 0
        d.pack_in_tlast.value = 0

        d.aux_out_tready.value = 1
        d.aux_in_tvalid.value = 0
        d.aux_in_tdata.value = 0
        d.aux_in_tlast.value = 0

        d.host_aux_cmd_valid.value = 0
        d.host_aux_cmd_ctx_id.value = 0
        d.host_aux_cmd_op.value = 0
        d.host_aux_cmd_lvl.value = 0
        d.host_aux_src_a_bank.value = 0
        d.host_aux_src_a_poly.value = 0
        d.host_aux_src_b_bank.value = 0
        d.host_aux_src_b_poly.value = 0
        d.host_aux_dst_bank.value = 0
        d.host_aux_dst_poly.value = 0

        d.host_k1_cmd_valid.value = 0
        d.host_k1_cmd_ctx_id.value = 0
        d.host_k1_cmd_op.value = 0
        d.host_k1_cmd_lvl.value = 0
        d.host_k1_src_a_bank.value = 0
        d.host_k1_src_a_poly.value = 0
        d.host_k1_src_b_bank.value = 0
        d.host_k1_src_b_poly.value = 0
        d.host_k1_dst_bank.value = 0
        d.host_k1_dst_poly.value = 0
        d.host_k1_cmd_nonce.value = 0

        for _ in range(5):
            await RisingEdge(self.clk)
        d.rst_n.value = 1
        await RisingEdge(self.clk)

        if not self._hint_listener_started:
            self._hint_listener_started = True
            cocotb.start_soon(self._aux_hint_listener())

    async def _aux_hint_listener(self) -> None:
        d = self.dut
        while True:
            if int(d.aux_out_tvalid.value) == 0:
                await RisingEdge(d.aux_out_tvalid)
            beats: List[int] = []
            while True:
                await RisingEdge(self.clk)
                if int(d.aux_out_tvalid.value) == 1 and int(d.aux_out_tready.value) == 1:
                    beats.append(int(d.aux_out_tdata.value))
                    if int(d.aux_out_tlast.value) == 1:
                        break
            self.last_hint_beats = beats

    async def host_write_words(self, bank: int, poly: int, words: Sequence[int], start_word: int = 0) -> None:
        d = self.dut
        d.host_mem_we.value = 1
        d.host_mem_ctx_id.value = 0
        d.host_mem_bank_id.value = bank
        d.host_mem_poly_idx.value = poly
        idx = 0
        while idx < len(words):
            d.host_mem_req_valid.value = 1
            d.host_mem_word_idx.value = start_word + idx
            d.host_mem_wdata.value = words[idx] & WORD_MASK
            await RisingEdge(self.clk)
            if int(d.host_mem_req_ready.value) == 1:
                idx += 1
        d.host_mem_req_valid.value = 0
        d.host_mem_we.value = 0

    async def host_read_words(self, bank: int, poly: int, n_words: int, start_word: int = 0) -> List[int]:
        d = self.dut
        d.host_mem_we.value = 0
        d.host_mem_ctx_id.value = 0
        d.host_mem_bank_id.value = bank
        d.host_mem_poly_idx.value = poly
        req_idx = 0
        rx: List[int] = []
        while len(rx) < n_words:
            if req_idx < n_words:
                d.host_mem_req_valid.value = 1
                d.host_mem_word_idx.value = start_word + req_idx
            else:
                d.host_mem_req_valid.value = 0
            await RisingEdge(self.clk)
            if req_idx < n_words and int(d.host_mem_req_ready.value) == 1:
                req_idx += 1
            if int(d.host_mem_rvalid.value) == 1:
                rx.append(int(d.host_mem_rdata.value))
        d.host_mem_req_valid.value = 0
        return rx

    async def host_write_bytes(self, bank: int, poly: int, data: bytes) -> None:
        await self.host_write_words(bank, poly, _bytes_to_words64_le(data))

    async def host_read_bytes(self, bank: int, poly: int, n_bytes: int) -> bytes:
        n_words = (n_bytes + 7) // 8
        words = await self.host_read_words(bank, poly, n_words)
        return _words64_le_to_bytes(words, n_bytes)

    async def packer_pack_poly(
        self, width_mode: int, centered: int, src_bank: int, src_poly: int, lvl: int
    ) -> bytes:
        d = self.dut
        while int(d.pack_cmd_ready.value) == 0:
            await RisingEdge(self.clk)
        d.pack_cmd_valid.value = 1
        d.pack_cmd_ctx_id.value = 0
        d.pack_cmd_engine_op.value = (centered << 1) | 0
        d.pack_cmd_width_mode.value = width_mode
        d.pack_cmd_sec_lvl.value = lvl
        d.pack_cmd_src_a_bank.value = src_bank
        d.pack_cmd_src_a_poly.value = src_poly
        d.pack_out_tready.value = 1
        await RisingEdge(self.clk)
        d.pack_cmd_valid.value = 0

        beats: List[int] = []
        while True:
            await RisingEdge(self.clk)
            if int(d.pack_out_tvalid.value) == 1 and int(d.pack_out_tready.value) == 1:
                beats.append(int(d.pack_out_tdata.value))
            if int(d.pack_done_valid.value) == 1:
                assert int(d.pack_poly_fail_flag.value) == 0
                break
        return b"".join(w.to_bytes(8, "little") for w in beats)

    async def packer_unpack_poly(
        self, packed_bytes: bytes, width_mode: int, centered: int, dst_bank: int, dst_poly: int, lvl: int, strict: int = 0
    ) -> int:
        d = self.dut
        assert len(packed_bytes) % 8 == 0
        beats = [int.from_bytes(packed_bytes[i : i + 8], "little") for i in range(0, len(packed_bytes), 8)]

        while int(d.pack_cmd_ready.value) == 0:
            await RisingEdge(self.clk)
        d.pack_cmd_valid.value = 1
        d.pack_cmd_ctx_id.value = 0
        d.pack_cmd_engine_op.value = (strict << 2) | (centered << 1) | 1
        d.pack_cmd_width_mode.value = width_mode
        d.pack_cmd_sec_lvl.value = lvl
        d.pack_cmd_dst_bank.value = dst_bank
        d.pack_cmd_dst_poly.value = dst_poly
        await RisingEdge(self.clk)
        d.pack_cmd_valid.value = 0

        beat_idx = 0
        while beat_idx < len(beats):
            d.pack_in_tvalid.value = 1
            d.pack_in_tdata.value = beats[beat_idx]
            d.pack_in_tlast.value = 1 if (beat_idx == len(beats) - 1) else 0
            await RisingEdge(self.clk)
            if int(d.pack_in_tready.value) == 1:
                beat_idx += 1

        d.pack_in_tvalid.value = 0
        d.pack_in_tlast.value = 0
        while True:
            await RisingEdge(self.clk)
            if int(d.pack_done_valid.value) == 1:
                return int(d.pack_poly_fail_flag.value)

    async def run_hint_unpack(self, hint_bytes: bytes, lvl: int, dst_bank: int = BANK_SCRATCH, dst_poly: int = SCR_H_BASE) -> int:
        d = self.dut
        padded = hint_bytes + b"\x00" * ((-len(hint_bytes)) % 8)
        beats = [int.from_bytes(padded[i : i + 8], "little") for i in range(0, len(padded), 8)]

        while int(d.host_aux_cmd_ready.value) == 0:
            await RisingEdge(self.clk)
        d.host_aux_cmd_valid.value = 1
        d.host_aux_cmd_ctx_id.value = 0
        d.host_aux_cmd_op.value = AUX_OP_HINT_UNPACK
        d.host_aux_cmd_lvl.value = lvl
        d.host_aux_dst_bank.value = dst_bank
        d.host_aux_dst_poly.value = dst_poly
        await RisingEdge(self.clk)
        d.host_aux_cmd_valid.value = 0

        beat_idx = 0
        while beat_idx < len(beats):
            d.aux_in_tvalid.value = 1
            d.aux_in_tdata.value = beats[beat_idx]
            d.aux_in_tlast.value = 1 if (beat_idx == len(beats) - 1) else 0
            await RisingEdge(self.clk)
            if int(d.aux_in_tready.value) == 1:
                beat_idx += 1

        d.aux_in_tvalid.value = 0
        d.aux_in_tlast.value = 0
        while True:
            await RisingEdge(self.clk)
            if int(d.host_aux_done_valid.value) == 1:
                return int(d.host_aux_done_poly_fail.value)

    async def run_hash_tr(self, lvl: int) -> None:
        d = self.dut
        while int(d.host_k1_cmd_ready.value) == 0:
            await RisingEdge(self.clk)
        d.host_k1_cmd_valid.value = 1
        d.host_k1_cmd_ctx_id.value = 0
        d.host_k1_cmd_op.value = K1_OP_HASH_TR
        d.host_k1_cmd_lvl.value = lvl
        d.host_k1_src_a_bank.value = BANK_META
        d.host_k1_src_a_poly.value = META_RHO_POLY
        d.host_k1_src_b_bank.value = BANK_KEYS
        d.host_k1_src_b_poly.value = KEYS_T1_BASE
        d.host_k1_dst_bank.value = BANK_META
        d.host_k1_dst_poly.value = META_TR_POLY
        d.host_k1_cmd_nonce.value = 0
        await RisingEdge(self.clk)
        d.host_k1_cmd_valid.value = 0
        await RisingEdge(d.host_k1_done_valid)
        await RisingEdge(self.clk)

    async def stream_mu_gen(self, payload: bytes, ext_mu_mode: int, ctx_len: int = 0) -> None:
        d = self.dut
        d.s_axis_ctx_id.value = 0
        d.s_axis_ext_mu_mode.value = ext_mu_mode
        d.s_axis_ctx_len.value = ctx_len

        if len(payload) == 0:
            beats = [(0, 0)]
        else:
            beats = []
            for off in range(0, len(payload), 8):
                chunk = payload[off : off + 8]
                keep = (1 << len(chunk)) - 1
                word = int.from_bytes(chunk.ljust(8, b"\x00"), "little")
                beats.append((word, keep))

        idx = 0
        while idx < len(beats):
            word, keep = beats[idx]
            d.s_axis_tvalid.value = 1
            d.s_axis_tdata.value = word
            d.s_axis_tkeep.value = keep
            d.s_axis_tlast.value = 1 if (idx == len(beats) - 1) else 0
            await RisingEdge(self.clk)
            if int(d.s_axis_tready.value) == 1:
                idx += 1

        d.s_axis_tvalid.value = 0
        d.s_axis_tlast.value = 0
        while True:
            await RisingEdge(self.clk)
            if int(d.mu_done.value) == 1:
                break

    async def run_job_timed(
        self, op: int, lvl: int, hedged: int = 0, ext_mu: int = 1, max_cycles: int = 5_000_000
    ) -> Tuple[int, int, int, int, int]:
        """Launch job on mcsa_core and return (verify_valid, cache_hit, final_kappa, cycles, spec_hits)."""
        d = self.dut
        while int(d.job_ready.value) == 0:
            await RisingEdge(self.clk)

        self.last_hint_beats = []
        t_start = get_sim_time("ps")
        d.job_valid.value = 1
        d.job_op.value = op
        d.job_lvl.value = lvl
        d.job_hedged.value = hedged
        d.job_ext_mu.value = ext_mu
        await RisingEdge(self.clk)
        d.job_valid.value = 0

        spec_hits = 0
        deadline = t_start + max_cycles * CLK_PERIOD_PS
        while True:
            rem_ps = max(1, deadline - get_sim_time("ps"))
            trig = await First(
                RisingEdge(d.job_done),
                RisingEdge(d.spec_hit_pulse),
                Timer(rem_ps, units="ps"),
            )
            if int(d.spec_hit_pulse.value) == 1:
                spec_hits += 1
            if int(d.job_done.value) == 1:
                break
            if get_sim_time("ps") >= deadline:
                raise TimeoutError(f"Job op={op} lvl={lvl} timed out ({trig})")

        t_done = get_sim_time("ps")
        cycles = round((t_done - t_start) / CLK_PERIOD_PS)
        v_valid = int(d.verify_valid.value)
        c_hit = int(d.cache_hit.value)
        f_kappa = int(d.final_kappa.value)
        await RisingEdge(self.clk)
        return v_valid, c_hit, f_kappa, cycles, spec_hits

    async def pack_pk(self, p: ref.MLDSAParams) -> bytes:
        rho = await self.host_read_bytes(BANK_META, META_RHO_POLY, 32)
        t1_chunks = [
            await self.packer_pack_poly(MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code)
            for i in range(p.k)
        ]
        return rho + b"".join(t1_chunks)

    async def pack_sk(self, p: ref.MLDSAParams) -> bytes:
        rho = await self.host_read_bytes(BANK_META, META_RHO_POLY, 32)
        key_k = await self.host_read_bytes(BANK_META, META_K_POLY, 32)
        tr = await self.host_read_bytes(BANK_META, META_TR_POLY, 64)
        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        s1_chunks = [
            await self.packer_pack_poly(s_mode, 1, BANK_KEYS, KEYS_S1_BASE + j, p.sec_lvl_code)
            for j in range(p.l)
        ]
        s2_chunks = [
            await self.packer_pack_poly(s_mode, 1, BANK_KEYS, KEYS_S2_BASE + i, p.sec_lvl_code)
            for i in range(p.k)
        ]
        t0_chunks = [
            await self.packer_pack_poly(MODE_W13, 1, BANK_KEYS, KEYS_T0_BASE + i, p.sec_lvl_code)
            for i in range(p.k)
        ]
        return rho + key_k + tr + b"".join(s1_chunks) + b"".join(s2_chunks) + b"".join(t0_chunks)

    async def unpack_sk(self, sk: bytes, p: ref.MLDSAParams, strict: int = 1) -> bool:
        if len(sk) != p.sk_bytes:
            return False
        off = 0
        rho = sk[off : off + 32]; off += 32
        key_k = sk[off : off + 32]; off += 32
        tr = sk[off : off + 64]; off += 64

        await self.host_write_bytes(BANK_META, META_RHO_POLY, rho)
        await self.host_write_bytes(BANK_META, META_K_POLY, key_k)
        await self.host_write_bytes(BANK_META, META_TR_POLY, tr)

        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        s_step = 32 * p.eta_bits
        for j in range(p.l):
            fail = await self.packer_unpack_poly(
                sk[off : off + s_step], s_mode, 1, BANK_KEYS, KEYS_S1_BASE + j, p.sec_lvl_code, strict=strict
            )
            off += s_step
            if fail:
                return False
        for i in range(p.k):
            fail = await self.packer_unpack_poly(
                sk[off : off + s_step], s_mode, 1, BANK_KEYS, KEYS_S2_BASE + i, p.sec_lvl_code, strict=strict
            )
            off += s_step
            if fail:
                return False

        t0_step = 32 * ref.D
        for i in range(p.k):
            fail = await self.packer_unpack_poly(
                sk[off : off + t0_step], MODE_W13, 1, BANK_KEYS, KEYS_T0_BASE + i, p.sec_lvl_code, strict=strict
            )
            off += t0_step
            if fail:
                return False
        return True

    async def pack_sig(self, p: ref.MLDSAParams) -> bytes:
        c_tilde = await self.host_read_bytes(BANK_META, META_CTILDE_POLY, p.c_tilde_bytes)
        z_mode = MODE_W18 if p.sec_lvl_code == LVL_44 else MODE_W20
        z_chunks = [
            await self.packer_pack_poly(z_mode, 1, BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code)
            for j in range(p.l)
        ]
        hint_raw = b"".join(w.to_bytes(8, "little") for w in self.last_hint_beats)
        h_bytes = hint_raw[: p.omega + p.k]
        assert len(h_bytes) == p.omega + p.k
        return c_tilde + b"".join(z_chunks) + h_bytes

    async def unpack_pk_and_sig_for_verify(
        self, pk: bytes, sig: bytes, p: ref.MLDSAParams, compute_tr: bool = True
    ) -> bool:
        if len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
            return False

        rho = pk[:32]
        await self.host_write_bytes(BANK_META, META_RHO_POLY, rho)
        t1_step = 32 * 10
        for i in range(p.k):
            await self.packer_unpack_poly(
                pk[32 + i * t1_step : 32 + (i + 1) * t1_step],
                MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code, strict=0,
            )

        if compute_tr:
            await self.run_hash_tr(p.sec_lvl_code)

        off = 0
        c_tilde = sig[off : off + p.c_tilde_bytes]
        off += p.c_tilde_bytes
        await self.host_write_bytes(BANK_META, META_CTILDE_POLY, c_tilde)

        z_mode = MODE_W18 if p.sec_lvl_code == LVL_44 else MODE_W20
        z_step = 32 * p.gamma1_bits
        for j in range(p.l):
            await self.packer_unpack_poly(
                sig[off : off + z_step], z_mode, 1, BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code, strict=0
            )
            off += z_step

        hint_fail = await self.run_hint_unpack(sig[off:], p.sec_lvl_code)
        return hint_fail == 0


# ---------------------------------------------------------------------------
# Deterministic 1,000-Job Randomized Warm/Cold-A Workload Generator
# ---------------------------------------------------------------------------
def _build_shard_plan(num_shards: int, shard_idx: int) -> List[Dict[str, Any]]:
    """Build deterministic randomized warm/cold-A job sequence for one shard."""
    rng = random.Random(SOAK_SEED + shard_idx * 7919)
    base_count = TOTAL_SOAK_JOBS // num_shards
    extra = 1 if shard_idx < (TOTAL_SOAK_JOBS % num_shards) else 0
    target_jobs = base_count + extra

    # Pre-generate deterministic keypool (xi seeds per security level)
    # Include shared seeds across levels to test same-rho/different-lvl cache miss!
    xis: List[bytes] = [
        hashlib.sha256(f"mcsa-t13-xi-{shard_idx}-{i}".encode()).digest()
        for i in range(8)
    ]

    plan: List[Dict[str, Any]] = []
    # Build burst episodes of length 1..5 on a chosen (xi, lvl) to exercise both
    # warm-A chains and cold-A switches across all 3 levels and ops.
    last_rho_lvl: Optional[Tuple[int, int]] = None
    while len(plan) < target_jobs:
        # Weighted security levels: 25% -44, 50% -65, 25% -87
        lvl_code = rng.choices([LVL_44, LVL_65, LVL_87], weights=[25, 50, 25], k=1)[0]
        xi_idx = rng.randrange(len(xis))

        # Cold-A entry (or deliberate warm-A continuation if randomly chosen)
        burst_len = min(rng.randint(2, 5), target_jobs - len(plan))
        for step in range(burst_len):
            if step == 0 and last_rho_lvl != (xi_idx, lvl_code):
                # Start burst with KeyGen (~45%), Sign (~30%), or Verify (~25%)
                op = rng.choices([OP_KEYGEN, OP_SIGN, OP_VERIFY], weights=[45, 30, 25], k=1)[0]
            else:
                # Warm-A follow-on: Sign (~50%), Verify (~40%), KeyGen (~10%)
                op = rng.choices([OP_SIGN, OP_VERIFY, OP_KEYGEN], weights=[50, 40, 10], k=1)[0]

            hedged = rng.randint(0, 1) if op == OP_SIGN else 0
            ext_mu = rng.randint(0, 1) if op in (OP_SIGN, OP_VERIFY) else 0
            tamper = (op == OP_VERIFY) and (rng.random() < 0.12)
            msg_len = rng.choice([0, 7, 32, 64, 137])
            ctx_len = rng.choice([0, 4, 16])
            msg = bytes(rng.getrandbits(8) for _ in range(msg_len))
            ctx = bytes(rng.getrandbits(8) for _ in range(ctx_len))
            rnd = bytes(rng.getrandbits(8) for _ in range(32)) if hedged else (b"\x00" * 32)

            plan.append(
                {
                    "job_id": len(plan),
                    "op": op,
                    "lvl": lvl_code,
                    "xi_idx": xi_idx,
                    "xi": xis[xi_idx],
                    "hedged": hedged,
                    "ext_mu": ext_mu,
                    "tamper": tamper,
                    "msg": msg,
                    "ctx": ctx,
                    "rnd": rnd,
                }
            )
            last_rho_lvl = (xi_idx, lvl_code)

    return plan


@cocotb.test()
async def cocotb_1000_job_soak_shard(dut):
    """Execute one shard of the 1,000-job randomized warm/cold-A soak on mcsa_core."""
    drv = SoakDriver(dut)
    await drv.reset()

    num_shards = int(os.environ.get("MCSA_NUM_SHARDS", str(DEFAULT_SHARDS)))
    shard_idx = int(os.environ.get("MCSA_SHARD_IDX", "0"))
    out_dir = Path(os.environ["MCSA_SOAK_OUT_DIR"])
    plan = _build_shard_plan(num_shards, shard_idx)

    # Golden keypair cache per (xi_idx, lvl)
    kp_cache: Dict[Tuple[int, int], Tuple[bytes, bytes, bytes, bytes]] = {}

    def get_keypair(xi_idx: int, xi: bytes, lvl_code: int) -> Tuple[bytes, bytes, bytes, bytes]:
        key = (xi_idx, lvl_code)
        if key not in kp_cache:
            p = ref.get_params(lvl_code)
            pk, sk = ref.keygen_internal(xi, p)
            rho = pk[:32]
            tr = sk[64:128]
            kp_cache[key] = (pk, sk, rho, tr)
        return kp_cache[key]

    # Track hardware cache state (rho, lvl) and whether BANK_KEYS holds matching sk
    cached_rho_lvl: Optional[Tuple[bytes, int]] = None
    resident_sk_key: Optional[Tuple[int, int]] = None

    records: List[Dict[str, Any]] = []
    for item in plan:
        replay_cycles: Optional[int] = None
        replay_bit_exact: Optional[bool] = None
        op = item["op"]
        lvl_code = item["lvl"]
        p = ref.get_params(lvl_code)
        pk, sk, rho, tr = get_keypair(item["xi_idx"], item["xi"], lvl_code)

        if op == OP_KEYGEN:
            expected_hit = 1 if (cached_rho_lvl == (rho, lvl_code)) else 0
            await drv.host_write_bytes(BANK_META, META_XI_POLY, item["xi"])
            v_valid, c_hit, f_kappa, cycles, spec_hits = await drv.run_job_timed(OP_KEYGEN, lvl_code)
            assert c_hit == expected_hit, (
                f"Shard {shard_idx} job {item['job_id']} KeyGen cache_hit={c_hit}, expected={expected_hit}"
            )
            assert f_kappa == 0
            pk_got = await drv.pack_pk(p)
            sk_got = await drv.pack_sk(p)
            assert pk_got == pk, f"KeyGen pk mismatch on {p.name}"
            assert sk_got == sk, f"KeyGen sk mismatch on {p.name}"
            golden_digest = hashlib.sha256(pk + sk).hexdigest()
            hw_digest = hashlib.sha256(pk_got + sk_got).hexdigest()
            cached_rho_lvl = (rho, lvl_code)
            resident_sk_key = (item["xi_idx"], lvl_code)

        elif op == OP_SIGN:
            expected_hit = 1 if (cached_rho_lvl == (rho, lvl_code)) else 0
            if resident_sk_key != (item["xi_idx"], lvl_code):
                ok_sk = await drv.unpack_sk(sk, p, strict=1)
                assert ok_sk is True
                resident_sk_key = (item["xi_idx"], lvl_code)
            if item["hedged"]:
                await drv.host_write_bytes(BANK_META, META_RND_POLY, item["rnd"])

            if item["ext_mu"]:
                m_prime = ref.build_pure_m_prime(item["msg"], item["ctx"])
                mu_val = ref.compute_mu(tr, m_prime)
                await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
                sig_exp = ref.sign_internal(sk, mu_val, item["rnd"], p)
            else:
                await drv.stream_mu_gen(item["ctx"] + item["msg"], ext_mu_mode=0, ctx_len=len(item["ctx"]))
                sig_exp = ref.sign(
                    sk, item["msg"], p, ctx=item["ctx"],
                    deterministic=(not item["hedged"]), rnd=item["rnd"],
                )

            v_valid, c_hit, f_kappa, cycles, spec_hits = await drv.run_job_timed(
                OP_SIGN, lvl_code, hedged=item["hedged"], ext_mu=1
            )
            assert c_hit == expected_hit, (
                f"Shard {shard_idx} job {item['job_id']} Sign cache_hit={c_hit}, expected={expected_hit}"
            )
            if f_kappa > 0:
                assert spec_hits >= 1, f"Multi-attempt Sign (kappa={f_kappa}) must trigger Stage0 promotion"
            sig_got = await drv.pack_sig(p)
            assert sig_got == sig_exp, f"Sign mismatch on {p.name} job={item['job_id']}"
            golden_digest = hashlib.sha256(sig_exp).hexdigest()
            hw_digest = hashlib.sha256(sig_got).hexdigest()
            cached_rho_lvl = (rho, lvl_code)

            # Deterministic cycles/attempt: replay the identical Warm-A job (same sk,
            # mu, rnd still resident) and require a cycle-exact, bit-exact repeat.
            if c_hit:
                r_valid, r_hit, r_kappa, r_cycles, r_spec = await drv.run_job_timed(
                    OP_SIGN, lvl_code, hedged=item["hedged"], ext_mu=1
                )
                assert r_hit == 1, f"Sign replay lost Warm-A cache on {p.name} job={item['job_id']}"
                assert r_kappa == f_kappa, (
                    f"Sign replay kappa {r_kappa} != {f_kappa} on {p.name} job={item['job_id']}"
                )
                assert r_cycles == cycles, (
                    f"Sign replay not cycle-deterministic on {p.name} job={item['job_id']}: "
                    f"{r_cycles} vs {cycles} cycles (kappa={f_kappa})"
                )
                if r_kappa > 0:
                    assert r_spec >= 1, f"Multi-attempt Sign replay (kappa={r_kappa}) must trigger Stage0 promotion"
                assert r_valid == v_valid
                sig_replay = await drv.pack_sig(p)
                assert sig_replay == sig_exp, f"Sign replay mismatch on {p.name} job={item['job_id']}"
                replay_cycles = r_cycles
                replay_bit_exact = True

        else:  # OP_VERIFY
            m_prime = ref.build_pure_m_prime(item["msg"], item["ctx"])
            mu_val = ref.compute_mu(tr, m_prime)
            sig = ref.sign_internal(sk, mu_val, b"\x00" * 32, p)
            expected_valid = True
            if item["tamper"]:
                # Flip a bit in c_tilde (so NormZ & HintUnpack pass and full Verify pipeline runs)
                sig_arr = bytearray(sig)
                sig_arr[0] ^= 0x01
                sig = bytes(sig_arr)
                expected_valid = False

            expected_hit = 1 if (cached_rho_lvl == (rho, lvl_code)) else 0
            # Verify overwrites KEYS_T1_BASE (not S1/S2/T0), so mark resident_sk_key preserved
            # only if we re-unpack sk on next sign, or track cleanly:
            ok_dec = await drv.unpack_pk_and_sig_for_verify(pk, sig, p, compute_tr=(not item["ext_mu"]))
            assert ok_dec is True

            if item["ext_mu"]:
                await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
            else:
                await drv.stream_mu_gen(item["ctx"] + item["msg"], ext_mu_mode=0, ctx_len=len(item["ctx"]))

            v_valid, c_hit, f_kappa, cycles, spec_hits = await drv.run_job_timed(
                OP_VERIFY, lvl_code, hedged=0, ext_mu=1
            )
            assert bool(v_valid) is expected_valid, (
                f"Verify mismatch on {p.name} job={item['job_id']} (expected={expected_valid})"
            )
            assert c_hit == expected_hit, (
                f"Shard {shard_idx} job {item['job_id']} Verify cache_hit={c_hit}, expected={expected_hit}"
            )
            golden_digest = hashlib.sha256(bytes([int(expected_valid)])).hexdigest()
            hw_digest = hashlib.sha256(bytes([int(bool(v_valid))])).hexdigest()
            cached_rho_lvl = (rho, lvl_code)

        records.append(
            {
                "shard": shard_idx,
                "job_id": item["job_id"],
                "op": ["KEYGEN", "SIGN", "VERIFY"][op],
                "lvl": p.name,
                "warm_a": bool(c_hit),
                "hedged": bool(item["hedged"]),
                "ext_mu": bool(item["ext_mu"]),
                "verify_valid": bool(v_valid),
                "kappa": f_kappa,
                "attempts": (f_kappa // p.l) + 1 if op == OP_SIGN else 0,
                "spec_hits": spec_hits,
                "cycles": cycles,
                "replay_cycles": replay_cycles,
                "replay_bit_exact": replay_bit_exact,
                "golden_sha256": golden_digest,
                "hw_sha256": hw_digest,
                "bit_exact": hw_digest == golden_digest,
                "latency_us": cycles / CLK_FREQ_MHZ,
            }
        )

    out_path = out_dir / f"shard_{shard_idx:02d}.json"
    out_path.write_text(json.dumps(records), encoding="utf-8")


# ---------------------------------------------------------------------------
# Verilator Lint & Parallel Soak Runner
# ---------------------------------------------------------------------------
def _rtl_sources() -> List[Path]:
    return [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_mul_modq.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_bfu.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_tw_rom.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane_mul_modq.sv",
        REPO_ROOT / "rtl" / "math" / "pwm_8lane.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
        REPO_ROOT / "rtl" / "hash" / "mu_gen.sv",
        REPO_ROOT / "rtl" / "hash" / "rej_ntt_poly.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak0.sv",
        REPO_ROOT / "rtl" / "hash" / "hash_keccak1.sv",
        REPO_ROOT / "rtl" / "aux" / "packer_8mode.sv",
        REPO_ROOT / "rtl" / "aux" / "aux_poly_units.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv",
        REPO_ROOT / "rtl" / "core" / "engine_arbiter.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_sequencer.sv",
        REPO_ROOT / "rtl" / "core" / "mcsa_core.sv",
    ]


def _run_lint() -> None:
    sources = [str(s) for s in _rtl_sources()]
    for num_ctx in (1, 2, 8):
        subprocess.run(
            [
                "verilator",
                "--lint-only",
                "-Wall",
                "-Wno-DECLFILENAME",
                "--sv",
                f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
                f"-I{REPO_ROOT / 'rtl' / 'core'}",
                f"-GNUM_CTX={num_ctx}",
                "--top-module",
                "mcsa_core",
                *sources,
            ],
            check=True,
            cwd=REPO_ROOT,
        )


def _build_sim() -> Tuple[Path, Path, bool]:
    import cocotb.config

    sim_name = "t13_soak"
    sim_build = REPO_ROOT / "sim_build" / sim_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    libs_dir = cocotb.config.libs_dir
    exe_path = sim_build / sim_name
    sources = _rtl_sources()

    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-O3",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "mcsa_core",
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
    # verilated.mk builds Vtop__ALL.a with `ar -cr` (append): objects left over from an
    # older RTL file split cause duplicate-symbol link errors, so always relink fresh.
    for stale in sim_build.glob("*.a"):
        stale.unlink()
    subprocess.run(
        [
            "make", "-j8", "-C", str(sim_build), "-f", "Vtop.mk",
            f"VM_TRACE={int(dump_wave)}",
            "OPT_FAST=-O2",
        ],
        check=True,
    )
    return sim_build, exe_path, dump_wave


def _run_shard(
    sim_build: Path, exe_path: Path, out_dir: Path, dump_wave: bool, num_shards: int, shard_idx: int
) -> None:
    env = os.environ.copy()
    env["MODULE"] = "tb.integration.test_1000_job_soak"
    env["TESTCASE"] = "cocotb_1000_job_soak_shard"
    env["MCSA_NUM_SHARDS"] = str(num_shards)
    env["MCSA_SHARD_IDX"] = str(shard_idx)
    env["MCSA_SOAK_OUT_DIR"] = str(out_dir)
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    results_path = sim_build / f"results_shard_{shard_idx:02d}.xml"
    # Never let a stale results.xml from a previous run mask a sim that aborts at
    # startup (Verilator 4.038 VPI scope quirk) -> false pass.
    results_path.unlink(missing_ok=True)
    (out_dir / f"shard_{shard_idx:02d}.json").unlink(missing_ok=True)
    env["COCOTB_RESULTS_FILE"] = str(results_path)
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"t13_soak_shard_{shard_idx:02d}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = results_path.read_text(encoding="utf-8")
    xml_root = ET.fromstring(results_xml)
    testcases = xml_root.findall(".//testcase")
    assert testcases, f"No testcases executed in {results_path}"
    failures = xml_root.findall(".//failure") + xml_root.findall(".//error")
    assert not failures, results_xml


def _summarize_bucket(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    cycs = sorted(r["cycles"] for r in rows)
    n = len(cycs)
    mean_cyc = statistics.mean(cycs)
    p50_cyc = statistics.median(cycs)
    p95_cyc = cycs[min(n - 1, int(0.95 * n))]
    p99_cyc = cycs[min(n - 1, int(0.99 * n))]
    return {
        "count": n,
        "min_cyc": cycs[0],
        "p50_cyc": p50_cyc,
        "mean_cyc": round(mean_cyc, 2),
        "p95_cyc": p95_cyc,
        "p99_cyc": p99_cyc,
        "max_cyc": cycs[-1],
        "min_us": round(cycs[0] / CLK_FREQ_MHZ, 2),
        "p50_us": round(p50_cyc / CLK_FREQ_MHZ, 2),
        "mean_us": round(mean_cyc / CLK_FREQ_MHZ, 2),
        "p95_us": round(p95_cyc / CLK_FREQ_MHZ, 2),
        "p99_us": round(p99_cyc / CLK_FREQ_MHZ, 2),
        "max_us": round(cycs[-1] / CLK_FREQ_MHZ, 2),
    }


def _sign_attempt_model(all_records: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], List[str]]:
    """Deterministic cycles-per-signing-attempt analysis (Action Plan Rank 2.2).

    For each (level, cache-state) Sign bucket:
      base_cyc        = latency of a Sign accepted on its first attempt (kappa=0)
      extra_cyc/att   = sum(cycles - base_cyc) / sum(attempts - 1) over multi-attempt jobs
      model_mean_cyc  = base_cyc + (E[attempts] - 1) * extra_cyc/att, E[] from FIPS 204
    Returns (model summary, list of determinism violations).
    """
    errors: List[str] = []
    model: Dict[str, Any] = {}
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for rec in all_records:
        if rec["op"] != "SIGN":
            continue
        cache_lbl = "WARM_A" if rec["warm_a"] else "COLD_A"
        buckets.setdefault(f"{rec['lvl']}:SIGN:{cache_lbl}", []).append(rec)

    for key, rows in sorted(buckets.items()):
        lvl_name = key.split(":")[0]
        for r in rows:
            if r["replay_cycles"] is not None and r["replay_cycles"] != r["cycles"]:
                errors.append(f"{key} job {r['shard']}/{r['job_id']} replay {r['replay_cycles']} != {r['cycles']} cyc")
        singles = [r["cycles"] for r in rows if r["attempts"] == 1]
        if not singles:
            errors.append(f"{key}: no single-attempt (kappa=0) Sign job to anchor cycles/attempt")
            continue
        base_lo, base_hi = min(singles), max(singles)
        if base_hi - base_lo > SIGN_BASE_DETERMINISM_TOL_CYC:
            errors.append(
                f"{key}: single-attempt Sign latency not deterministic ({base_lo}..{base_hi} cyc, "
                f"tol {SIGN_BASE_DETERMINISM_TOL_CYC})"
            )
        base_cyc = statistics.mean(singles)
        multi = [r for r in rows if r["attempts"] > 1]
        extra_num = 0.0
        extra_den = 0
        per_att_min: Optional[float] = None
        per_att_max: Optional[float] = None
        for r in multi:
            extra = (r["cycles"] - base_cyc) / (r["attempts"] - 1)
            if not (0.0 < extra <= base_hi):
                errors.append(
                    f"{key} job {r['shard']}/{r['job_id']}: {extra:.1f} cyc per rejected attempt outside "
                    f"(0, {base_hi}] (cycles={r['cycles']}, attempts={r['attempts']})"
                )
            per_att_min = extra if per_att_min is None else min(per_att_min, extra)
            per_att_max = extra if per_att_max is None else max(per_att_max, extra)
            extra_num += r["cycles"] - base_cyc
            extra_den += r["attempts"] - 1
        extra_per_att = (extra_num / extra_den) if extra_den else None
        e_att = FIPS204_EXPECTED_SIGN_ATTEMPTS[lvl_name]
        model_mean_cyc = base_cyc + (e_att - 1.0) * extra_per_att if extra_per_att is not None else None
        model[key] = {
            "jobs": len(rows),
            "single_attempt_jobs": len(singles),
            "replayed_jobs": sum(1 for r in rows if r["replay_cycles"] is not None),
            "sample_mean_attempts": round(statistics.mean(r["attempts"] for r in rows), 3),
            "base_cyc": round(base_cyc, 1),
            "base_spread_cyc": base_hi - base_lo,
            "extra_cyc_per_rejected_attempt": round(extra_per_att, 1) if extra_per_att is not None else None,
            "extra_cyc_per_rejected_attempt_min": round(per_att_min, 1) if per_att_min is not None else None,
            "extra_cyc_per_rejected_attempt_max": round(per_att_max, 1) if per_att_max is not None else None,
            "fips204_expected_attempts": e_att,
            "model_mean_cyc": round(model_mean_cyc, 1) if model_mean_cyc is not None else None,
            "model_mean_us": round(model_mean_cyc / CLK_FREQ_MHZ, 2) if model_mean_cyc is not None else None,
        }
    return model, errors


# ---------------------------------------------------------------------------
# Structural SSOT resource audit (32 DSP48E1, <= 44 BRAM36) on the elaborated
# Nexys top-level (NUM_CTX=1 shipping configuration). Vivado is not run inside the
# soak gate (rules/10); instead Verilator --xml-only elaborates mcsa_nexys_top with
# all parameters/generates resolved and the audit counts:
#   * DSP48E1: explicit DSP48E1 primitive instantiations (the SSOT mandates
#     hand-instantiated cascaded DSP48E1 multipliers) x elaborated instance count.
#   * BRAM36: every array tagged (* ram_style/rom_style = "block" *) mapped onto
#     whole RAMB36E1 tiles at the widest aspect ratio that fits its depth
#     (512x72 SDP .. 32Kx1), x elaborated instance count. This is an upper bound
#     on what Vivado packs (it may also use RAMB18 halves).
# A post-route utilization report is cross-checked as well when it is newer than
# every RTL source (otherwise it is reported as stale and informational only).
# ---------------------------------------------------------------------------
_RAMB36_ASPECTS = ((512, 72), (1024, 36), (2048, 18), (4096, 9), (8192, 4), (16384, 2), (32768, 1))


def _bram36_tiles(width: int, depth: int) -> int:
    for max_depth, max_w in _RAMB36_ASPECTS:
        if depth <= max_depth:
            return -(-width // max_w)
    return -(-depth // 32768) * width


def _strip_sv_comments(text: str) -> str:
    import re

    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _sv_module_spans(text: str) -> List[Tuple[str, int, int]]:
    import re

    spans = []
    for m in re.finditer(r"^\s*module\s+(\w+)", text, flags=re.M):
        end = text.find("endmodule", m.end())
        spans.append((m.group(1), m.start(), len(text) if end < 0 else end))
    return spans


def _xml_dtype_width_depth(dtypes: Dict[str, ET.Element], dtype_id: str) -> Tuple[int, int]:
    """Return (element bit width, unpacked depth) of an elaborated Verilator dtype."""

    def const_val(node: ET.Element) -> int:
        name = node.get("name", "")
        return int(name.split("'")[-1].lstrip("sh").replace("_", ""), 16) if "'" in name else int(name)

    def basic_width(dt: ET.Element) -> int:
        while dt.tag in ("refdtype", "typedefdtype") and dt.get("sub_dtype_id"):
            dt = dtypes[dt.get("sub_dtype_id")]
        if dt.tag == "basicdtype":
            if dt.get("left") is None:
                return 1
            return abs(int(dt.get("left")) - int(dt.get("right"))) + 1
        if dt.tag == "packarraydtype":
            rng = dt.find("range")
            consts = rng.findall("const")
            n = abs(const_val(consts[0]) - const_val(consts[1])) + 1
            return n * basic_width(dtypes[dt.get("sub_dtype_id")])
        raise AssertionError(f"Unsupported dtype <{dt.tag}> in BRAM audit")

    dt = dtypes[dtype_id]
    depth = 1
    while dt.tag == "unpackarraydtype":
        consts = dt.find("range").findall("const")
        depth *= abs(const_val(consts[0]) - const_val(consts[1])) + 1
        dt = dtypes[dt.get("sub_dtype_id")]
    return basic_width(dt), depth


def _parse_post_route_util(util_rpt: Path) -> Optional[Dict[str, Any]]:
    import re

    if not util_rpt.exists():
        return None
    text = util_rpt.read_text(encoding="utf-8", errors="replace")
    dsp = re.search(r"^\|\s*DSPs\s*\|\s*(\d+)", text, flags=re.M)
    bram = re.search(r"^\|\s*Block RAM Tile\s*\|\s*([\d.]+)", text, flags=re.M)
    if not (dsp and bram):
        return None
    rtl_mtime = max(f.stat().st_mtime for f in (REPO_ROOT / "rtl").rglob("*.sv"))
    return {
        "report": str(util_rpt.relative_to(REPO_ROOT)),
        "dsp48e1": int(dsp.group(1)),
        "bram36_tiles": float(bram.group(1)),
        "fresh": util_rpt.stat().st_mtime >= rtl_mtime,
    }


def _resource_audit() -> Dict[str, Any]:
    import re

    xml_dir = REPO_ROOT / "sim_build" / "s2_09_resource_audit"
    xml_dir.mkdir(parents=True, exist_ok=True)
    xml_path = xml_dir / "mcsa_nexys_top.xml"
    xml_path.unlink(missing_ok=True)
    rtl = REPO_ROOT / "rtl"
    subprocess.run(
        [
            "verilator", "--xml-only", "--xml-output", str(xml_path), "--sv",
            "-Wno-fatal", "-Wno-lint", "-Wno-style",
            f"-I{rtl / 'pkg'}", "-y", str(rtl / "core"), "-y", str(rtl / "math"),
            "-y", str(rtl / "hash"), "-y", str(rtl / "aux"),
            "--top-module", "mcsa_nexys_top",
            str(rtl / "pkg" / "mcsa_pkg.sv"), *sorted(str(f) for f in (rtl / "top").glob("*.sv")),
        ],
        check=True,
        cwd=xml_dir,
        stdout=subprocess.DEVNULL,
    )
    root = ET.parse(xml_path).getroot()
    files = {f.get("id"): f.get("filename") for f in root.iter("file")}
    dtypes = {d.get("id"): d for d in root.find("netlist").find("typetable")}
    modules = {m.get("name"): m for m in root.find("netlist").findall("module")}

    # Elaborated instance counts per (parameterised) module name
    inst_count: Dict[str, int] = {}
    for cell in root.find("cells").iter("cell"):
        inst_count[cell.get("submodname")] = inst_count.get(cell.get("submodname"), 0) + 1

    # Source scan: DSP48E1 instantiations and block-RAM tagged declarations per module
    src_dsp: Dict[str, int] = {}
    src_bram: Dict[str, List[str]] = {}
    attr_re = re.compile(r"\(\*\s*(?:ram|rom)_style\s*=\s*\"block\"\s*\*\)")
    for fname in {m.get("fl")[: len(m.get("fl")) - len(m.get("fl").lstrip("abcdefghijklmnopqrstuvwxyz"))]
                  for m in modules.values()}:
        path = Path(files[fname])
        text = _strip_sv_comments(path.read_text(encoding="utf-8"))
        for mod, start, end in _sv_module_spans(text):
            body = text[start:end]
            src_dsp[mod] = len(re.findall(r"\bDSP48E1\s*(?:#\s*\(|\w+\s*\()", body))
            names = []
            for am in attr_re.finditer(body):
                rest = [ln for ln in body[am.end():].splitlines() if ln.strip() and not ln.strip().startswith("`")]
                decl = rest[0].split(";")[0].rstrip(", ")
                decl = re.sub(r"\[[^\]]*\]", " ", decl)
                names.append(decl.split()[-1])
            src_bram[mod] = names

    dsp_rows = []
    bram_rows = []
    for mname, mod in sorted(modules.items()):
        orig = mod.get("origName")
        n_inst = inst_count.get(mname, 0)
        if n_inst == 0:
            continue
        if src_dsp.get(orig):
            dsp_rows.append({"module": mname, "instances": n_inst, "dsp_per_inst": src_dsp[orig],
                             "dsp48e1": n_inst * src_dsp[orig]})
        mvars = {v.get("name"): v for v in mod.iter("var")}
        for vname in src_bram.get(orig, []):
            assert vname in mvars, f"BRAM audit: {orig}.{vname} not found in elaborated netlist"
            width, depth = _xml_dtype_width_depth(dtypes, mvars[vname].get("dtype_id"))
            if depth == 1:
                # case-statement ROM on a registered output: depth = 2**|addr|
                assert "addr" in mvars, f"BRAM audit: ROM {orig}.{vname} has no addr input"
                aw, _ = _xml_dtype_width_depth(dtypes, mvars["addr"].get("dtype_id"))
                depth = 1 << aw
            tiles = _bram36_tiles(width, depth)
            bram_rows.append({"module": mname, "memory": vname, "width": width, "depth": depth,
                              "instances": n_inst, "bram36_per_inst": tiles, "bram36": n_inst * tiles})

    return {
        "method": "verilator --xml-only elaboration of mcsa_nexys_top (NUM_CTX=1)",
        "dsp48e1_total": sum(r["dsp48e1"] for r in dsp_rows),
        "dsp48e1_by_module": dsp_rows,
        "bram36_upper_bound_total": sum(r["bram36"] for r in bram_rows),
        "bram36_by_memory": bram_rows,
        "post_route_crosscheck": _parse_post_route_util(REPO_ROOT / "logs" / "post_route_util.rpt"),
    }


def _assert_resource_budget(audit: Dict[str, Any]) -> None:
    errs = []
    if audit["dsp48e1_total"] != SSOT_DSP48E1_COUNT:
        errs.append(f"structural DSP48E1 count {audit['dsp48e1_total']} != SSOT {SSOT_DSP48E1_COUNT}")
    if audit["bram36_upper_bound_total"] > SSOT_MAX_BRAM36:
        errs.append(f"structural BRAM36 upper bound {audit['bram36_upper_bound_total']} > SSOT {SSOT_MAX_BRAM36}")
    pr = audit["post_route_crosscheck"]
    if pr is not None and pr["fresh"]:
        if pr["dsp48e1"] > SSOT_DSP48E1_COUNT:
            errs.append(f"post-route DSP48E1 {pr['dsp48e1']} > SSOT {SSOT_DSP48E1_COUNT}")
        if pr["bram36_tiles"] > SSOT_MAX_BRAM36:
            errs.append(f"post-route BRAM36 tiles {pr['bram36_tiles']} > SSOT {SSOT_MAX_BRAM36}")
    assert not errs, "SSOT resource ceiling violated:\n  - " + "\n  - ".join(errs)


def test_t13_lint() -> None:
    _run_lint()


def test_s2_09_resource_budget() -> None:
    _assert_resource_budget(_resource_audit())


def test_t13_1000_job_soak() -> None:
    _run_lint()
    sim_build, exe_path, dump_wave = _build_sim()

    out_dir = sim_build / "soak_shards"
    out_dir.mkdir(parents=True, exist_ok=True)
    for old_f in out_dir.glob("shard_*.json"):
        old_f.unlink()

    num_shards = DEFAULT_SHARDS
    workers = 1 if dump_wave else min(num_shards, os.cpu_count() or 16)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_run_shard, sim_build, exe_path, out_dir, dump_wave, num_shards, idx)
            for idx in range(num_shards)
        ]
        for fut in futs:
            fut.result()

    all_records: List[Dict[str, Any]] = []
    for idx in range(num_shards):
        shard_records = json.loads((out_dir / f"shard_{idx:02d}.json").read_text(encoding="utf-8"))
        all_records.extend(shard_records)

    assert len(all_records) == TOTAL_SOAK_JOBS, f"Expected {TOTAL_SOAK_JOBS} jobs, got {len(all_records)}"

    # Aggregate statistics per (op, lvl, warm/cold-A)
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for rec in all_records:
        cache_lbl = "WARM_A" if rec["warm_a"] else "COLD_A"
        key = f"{rec['lvl']}:{rec['op']}:{cache_lbl}"
        buckets.setdefault(key, []).append(rec)

    summary = {k: _summarize_bucket(v) for k, v in sorted(buckets.items())}

    # Ensure both warm-A and cold-A coverage across all 3 levels and ops
    for lvl_name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        for op_name in ("KEYGEN", "SIGN", "VERIFY"):
            assert f"{lvl_name}:{op_name}:COLD_A" in summary, f"Missing cold-A coverage for {lvl_name}:{op_name}"
            assert f"{lvl_name}:{op_name}:WARM_A" in summary, f"Missing warm-A coverage for {lvl_name}:{op_name}"

    attempt_model, determinism_errors = _sign_attempt_model(all_records)
    resource_audit = _resource_audit()

    # 100% bit-exactness scorecard (shard asserts already abort on the first mismatch;
    # this re-derives the rate from the per-job hardware-vs-golden digests).
    bit_exact_jobs = sum(1 for r in all_records if r["bit_exact"] and r["hw_sha256"] == r["golden_sha256"])
    replay_rows = [r for r in all_records if r["replay_cycles"] is not None]
    bit_exact_replays = sum(1 for r in replay_rows if r["replay_bit_exact"] is True)

    report_dir = REPO_ROOT / "logs"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "t13_soak_report.json"
    report_payload = {
        "total_jobs": len(all_records),
        "clk_freq_mhz": CLK_FREQ_MHZ,
        "warm_a_jobs": sum(1 for r in all_records if r["warm_a"]),
        "cold_a_jobs": sum(1 for r in all_records if not r["warm_a"]),
        "targets_us": {
            "ML-DSA-65:SIGN:WARM_A_model_mean_min": TARGET_MLDSA65_WARM_SIGN_MODEL_MIN_US,
            "ML-DSA-65:SIGN:WARM_A_model_mean_max": TARGET_MLDSA65_WARM_SIGN_MODEL_MAX_US,
            "ML-DSA-65:VERIFY:WARM_A_mean": TARGET_MLDSA65_WARM_VERIFY_MEAN_US,
            "ML-DSA-65:KEYGEN:COLD_A_mean": TARGET_MLDSA65_COLD_KEYGEN_MEAN_US,
            "ML-DSA-65:KEYGEN:WARM_A_mean": TARGET_MLDSA65_WARM_KEYGEN_MEAN_US,
        },
        "bit_exact_jobs": bit_exact_jobs,
        "bit_exact_replays": bit_exact_replays,
        "replayed_jobs": len(replay_rows),
        "buckets": summary,
        "sign_cycles_per_attempt": attempt_model,
        "resources": resource_audit,
    }
    report_path.write_text(json.dumps(report_payload, indent=2) + "\n", encoding="utf-8")

    # Print summary table
    print("\n=== T13 1,000-Job Randomized Warm/Cold-A Soak Summary (@ 150 MHz) ===")
    for k, st in summary.items():
        print(
            f"  {k:28s} n={st['count']:3d}  mean={st['mean_us']:7.2f} us ({st['mean_cyc']:9.1f} cyc)  "
            f"p50={st['p50_us']:7.2f} us  p99={st['p99_us']:7.2f} us"
        )

    print("\n=== Deterministic Sign cycles/attempt (FIPS 204 expected-repetition model) ===")
    for k, st in attempt_model.items():
        print(
            f"  {k:28s} base={st['base_cyc']:9.1f} cyc (spread {st['base_spread_cyc']})  "
            f"+{st['extra_cyc_per_rejected_attempt']} cyc/rejected-att  "
            f"E[att]={st['fips204_expected_attempts']:.2f} -> model mean={st['model_mean_us']} us  "
            f"(sample mean att={st['sample_mean_attempts']}, replayed={st['replayed_jobs']})"
        )

    # Deterministic cycles-per-signing-attempt invariants (Rank 2.2)
    assert not determinism_errors, "Sign cycles/attempt determinism violated:\n  - " + "\n  - ".join(
        determinism_errors[:20]
    )
    for lvl_name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        st = attempt_model[f"{lvl_name}:SIGN:WARM_A"]
        assert st["replayed_jobs"] == st["jobs"], f"{lvl_name} Warm-A Sign replay coverage incomplete"
        assert st["extra_cyc_per_rejected_attempt"] is not None, f"{lvl_name} Warm-A Sign has no multi-attempt jobs"

    # ------------------------------------------------------------------
    # S2_09 Priority 3 Combined Nexys Target Scorecard (ML-DSA-65 @ 150 MHz)
    # ------------------------------------------------------------------
    sg65 = attempt_model["ML-DSA-65:SIGN:WARM_A"]
    sg65_model = sg65["model_mean_us"]
    sg65_sample = summary["ML-DSA-65:SIGN:WARM_A"]["mean_us"]
    vf65_warm = summary["ML-DSA-65:VERIFY:WARM_A"]["mean_us"]
    kg65_cold = summary["ML-DSA-65:KEYGEN:COLD_A"]["mean_us"]
    kg65_warm = summary["ML-DSA-65:KEYGEN:WARM_A"]["mean_us"]

    def _row(metric: str, value: float, lo: Optional[float], hi: float, basis: str) -> Dict[str, Any]:
        ok = value <= hi and (lo is None or value >= lo)
        return {
            "metric": metric,
            "value_us": value,
            "ops_per_s": round(1e6 / value, 1),
            "target_min_us": lo,
            "target_max_us": hi,
            "basis": basis,
            "pass": ok,
        }

    scorecard_rows = [
        _row("ML-DSA-65 Warm-A Sign (5.10-att mean)", sg65_model, TARGET_MLDSA65_WARM_SIGN_MODEL_MIN_US,
             TARGET_MLDSA65_WARM_SIGN_MODEL_MAX_US,
             f"base {sg65['base_cyc']} cyc + 4.10 x {sg65['extra_cyc_per_rejected_attempt']} cyc/rejected-att "
             f"(n={sg65['jobs']}, sample mean {sg65_sample} us @ {sg65['sample_mean_attempts']} att)"),
        _row("ML-DSA-65 Warm-A Verify", vf65_warm, None, TARGET_MLDSA65_WARM_VERIFY_MEAN_US,
             f"sample mean, n={summary['ML-DSA-65:VERIFY:WARM_A']['count']}"),
        _row("ML-DSA-65 Cold-A KeyGen", kg65_cold, None, TARGET_MLDSA65_COLD_KEYGEN_MEAN_US,
             f"sample mean, n={summary['ML-DSA-65:KEYGEN:COLD_A']['count']}"),
        _row("ML-DSA-65 Warm-A KeyGen", kg65_warm, None, TARGET_MLDSA65_WARM_KEYGEN_MEAN_US,
             f"sample mean, n={summary['ML-DSA-65:KEYGEN:WARM_A']['count']}"),
    ]
    scorecard = {
        "task": "S2_09_P3_SOAK_SCORECARD",
        "clk_freq_mhz": CLK_FREQ_MHZ,
        "total_jobs": len(all_records),
        "bit_exact_jobs": bit_exact_jobs,
        "bit_exact_pct": round(100.0 * bit_exact_jobs / len(all_records), 3),
        "replayed_warm_a_sign_jobs": len(replay_rows),
        "bit_exact_replays": bit_exact_replays,
        "latency": scorecard_rows,
        "resources": {
            "dsp48e1": resource_audit["dsp48e1_total"],
            "dsp48e1_required": SSOT_DSP48E1_COUNT,
            "bram36_upper_bound": resource_audit["bram36_upper_bound_total"],
            "bram36_max": SSOT_MAX_BRAM36,
            "post_route_crosscheck": resource_audit["post_route_crosscheck"],
        },
    }
    (report_dir / "s2_09_p3_scorecard.json").write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")

    print("\n=== S2_09 Priority 3 Combined Nexys Target Scorecard (ML-DSA-65 @ 150 MHz) ===")
    print(f"  bit-exact jobs     {bit_exact_jobs}/{len(all_records)}  replays {bit_exact_replays}/{len(replay_rows)}")
    for row in scorecard_rows:
        band = (f"{row['target_min_us']:.0f}-{row['target_max_us']:.0f}" if row["target_min_us"] is not None
                else f"<= {row['target_max_us']:.0f}")
        print(f"  {row['metric']:40s} {row['value_us']:7.2f} us ({row['ops_per_s']:9.1f} ops/s)  "
              f"target {band} us  {'PASS' if row['pass'] else 'FAIL'}")
    print(f"  DSP48E1 {resource_audit['dsp48e1_total']} (== {SSOT_DSP48E1_COUNT})  "
          f"BRAM36 <= {resource_audit['bram36_upper_bound_total']} (<= {SSOT_MAX_BRAM36})  "
          f"post-route {resource_audit['post_route_crosscheck']}")

    # 100% bit-exactness across all 1,000 jobs and every Warm-A Sign replay
    assert bit_exact_jobs == TOTAL_SOAK_JOBS, f"Bit-exactness {bit_exact_jobs}/{TOTAL_SOAK_JOBS} jobs"
    assert bit_exact_replays == len(replay_rows), f"Replay bit-exactness {bit_exact_replays}/{len(replay_rows)}"

    # SSOT resource ceiling: exactly 32 DSP48E1, <= 44 BRAM36
    _assert_resource_budget(resource_audit)

    failures = [
        f"{row['metric']} {row['value_us']:.2f} us outside target "
        f"[{row['target_min_us']}, {row['target_max_us']}] us ({row['basis']})"
        for row in scorecard_rows
        if not row["pass"]
    ]
    assert not failures, "Priority 3 scorecard latency targets missed:\n  - " + "\n  - ".join(failures)
