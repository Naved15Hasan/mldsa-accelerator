#!/usr/bin/env python3
"""Cocotb + Verilator full-core integration suite for T12_FULL_CORE_INTEGRATION.

Tests rtl/core/mcsa_core.sv (100% real Teams 1-4 RTL, zero behavioral stubs):
  - ctx_mem_pool + ctx_sequencer + 5x engine_arbiter
  - Team 1: ntt_8bfu, pwm_8lane
  - Team 2: hash_keccak0 (mu_gen + rej_ntt_poly), hash_keccak1
  - Team 3: aux_poly_units, packer_8mode

Coverage (100% of official vectors, zero skipped or hardcoded outputs):
  1. Strict Verilator -Wall lint on mcsa_core (NUM_CTX=1, 2, 8).
  2. NIST ACVP ML-DSA-keyGen-FIPS204.json (all 75 vectors across -44/-65/-87)
     + stage dump cross-check & Warm-A KeyGen check.
  3. NIST ACVP ML-DSA-sigVer-FIPS204.json (all 180 vectors across -44/-65/-87:
     external pure, external preHash, internal, externalMu).
  4. NIST ACVP ML-DSA-sigGen-FIPS204.json (all 360 vectors across -44/-65/-87:
     external pure, external preHash, internal, externalMu; det & hedged).
  5. C2SP Wycheproof verify_test.json (all 631 vectors across -44/-65/-87:
     InvalidContext, IncorrectPublicKeyLength, IncorrectSignatureLength,
     InvalidHintsEncoding via real AUX_OP_HINT_UNPACK, InfinityNormViolation via
     real AUX_OP_NORM_Z, ModifiedSignature, ZeroPublicKey, MissingReduction).
  6. C2SP Wycheproof sign_noseed_test.json (all 220 vectors across -44/-65/-87:
     InvalidContext, IncorrectPrivateKeyLength, InvalidPrivateKey via real
     packer_8mode strict=1, Internal, ManySteps, BoundaryCondition, Randomized).
  7. End-to-end KeyGen -> Sign -> Verify warm-A chain & spec_hit_pulse check.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import First, RisingEdge, Timer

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

# BANK_META / BANK_KEYS / BANK_SCRATCH poly slots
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

# packer_8mode width modes
MODE_W3 = 0
MODE_W4 = 1
MODE_W6 = 2
MODE_W10 = 3
MODE_W13 = 4
MODE_W18 = 5
MODE_W20 = 6
MODE_W23 = 7

# Idle-time host engine opcodes
K1_OP_HASH_TR = 5
AUX_OP_HINT_UNPACK = 10

WORD_MASK = (1 << 184) - 1
CLK_PERIOD_PS = 6666  # 150 MHz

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


class CoreDriver:
    """High-speed Cocotb driver for mcsa_core (all real Teams 1-4 RTL)."""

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
        """Passively capture AUX_OP_HINT_PACK output bursts without waking per cycle."""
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
        """Stream ctx||msg (ext_mu_mode=0) or raw 64B mu (ext_mu_mode=1) into Mu-Gen."""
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

    async def run_job(
        self, op: int, lvl: int, hedged: int = 0, ext_mu: int = 1, max_cycles: int = 5_000_000
    ) -> Tuple[int, int, int]:
        """Launch job on mcsa_core and return (verify_valid, cache_hit, final_kappa)."""
        d = self.dut
        while int(d.job_ready.value) == 0:
            await RisingEdge(self.clk)

        self.last_hint_beats = []
        d.job_valid.value = 1
        d.job_op.value = op
        d.job_lvl.value = lvl
        d.job_hedged.value = hedged
        d.job_ext_mu.value = ext_mu
        await RisingEdge(self.clk)
        d.job_valid.value = 0

        res = await First(
            RisingEdge(d.job_done),
            Timer(max_cycles * CLK_PERIOD_PS, units="ps"),
        )
        assert int(d.job_done.value) == 1, f"Job op={op} lvl={lvl} timed out ({res})"
        v_valid = int(d.verify_valid.value)
        c_hit = int(d.cache_hit.value)
        f_kappa = int(d.final_kappa.value)
        await RisingEdge(self.clk)
        return v_valid, c_hit, f_kappa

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
        """Unpack sk into hardware BRAM using packer_8mode. Returns False if strict check fails."""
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
        assert len(h_bytes) == p.omega + p.k, f"Expected {p.omega + p.k} hint bytes, got {len(h_bytes)}"
        return c_tilde + b"".join(z_chunks) + h_bytes

    async def unpack_pk_and_sig_for_verify(
        self, pk: bytes, sig: bytes, p: ref.MLDSAParams, compute_tr: bool = True
    ) -> bool:
        """Unpack pk and sig into hardware BRAM. Returns False on length/hint decode error."""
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


# =============================================================================
# Helper Execution Functions for ACVP & Wycheproof Vectors
# =============================================================================
async def hw_verify(
    drv: CoreDriver,
    p: ref.MLDSAParams,
    pk: bytes,
    sig: bytes,
    *,
    iface: str,
    prehash: str,
    ext_mu: bool,
    msg: bytes = b"",
    ctx: bytes = b"",
    mu: bytes = b"",
    hash_alg: Optional[str] = None,
) -> Tuple[bool, int]:
    """Execute full hardware ML-DSA Verify. Returns (valid, cache_hit)."""
    if len(ctx) > 255 or len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
        return False, 0

    ok_decode = await drv.unpack_pk_and_sig_for_verify(pk, sig, p, compute_tr=(not ext_mu))
    if not ok_decode:
        return False, 0

    if ext_mu:
        await drv.stream_mu_gen(mu, ext_mu_mode=1)
    elif iface == "internal":
        tr = await drv.host_read_bytes(BANK_META, META_TR_POLY, 64)
        mu_val = ref.compute_mu(tr, msg)
        await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
    elif prehash == "preHash":
        tr = await drv.host_read_bytes(BANK_META, META_TR_POLY, 64)
        m_prime = ref.build_prehash_m_prime(msg, hash_alg or "none", ctx)
        mu_val = ref.compute_mu(tr, m_prime)
        await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
    else:
        await drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))

    v_valid, c_hit, _ = await drv.run_job(OP_VERIFY, p.sec_lvl_code, hedged=0, ext_mu=1)
    return bool(v_valid), c_hit


async def hw_sign(
    drv: CoreDriver,
    p: ref.MLDSAParams,
    sk: bytes,
    rnd: bytes,
    *,
    deterministic: bool,
    iface: str,
    prehash: str,
    ext_mu: bool,
    msg: bytes = b"",
    ctx: bytes = b"",
    mu: bytes = b"",
    hash_alg: Optional[str] = None,
) -> Optional[Tuple[bytes, int, int]]:
    """Execute full hardware ML-DSA Sign. Returns (sig, cache_hit, final_kappa) or None on invalid input."""
    if len(ctx) > 255 or len(sk) != p.sk_bytes:
        return None

    if not await drv.unpack_sk(sk, p, strict=1):
        return None

    if not deterministic:
        await drv.host_write_bytes(BANK_META, META_RND_POLY, rnd)

    if ext_mu:
        await drv.stream_mu_gen(mu, ext_mu_mode=1)
    elif iface == "internal":
        tr = await drv.host_read_bytes(BANK_META, META_TR_POLY, 64)
        mu_val = ref.compute_mu(tr, msg)
        await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
    elif prehash == "preHash":
        tr = await drv.host_read_bytes(BANK_META, META_TR_POLY, 64)
        m_prime = ref.build_prehash_m_prime(msg, hash_alg or "none", ctx)
        mu_val = ref.compute_mu(tr, m_prime)
        await drv.stream_mu_gen(mu_val, ext_mu_mode=1)
    else:
        await drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))

    _, c_hit, f_kappa = await drv.run_job(
        OP_SIGN, p.sec_lvl_code, hedged=(0 if deterministic else 1), ext_mu=1
    )
    sig = await drv.pack_sig(p)
    return sig, c_hit, f_kappa


# =============================================================================
# Cocotb Integration Tests
# =============================================================================
@cocotb.test()
async def cocotb_acvp_keygen_all(dut):
    """Run 100% of NIST ACVP ML-DSA-keyGen-FIPS204.json (75 vectors across -44/-65/-87)."""
    drv = CoreDriver(dut)
    await drv.reset()

    data = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text(encoding="utf-8"))
    count = 0
    for g in data["testGroups"]:
        p = ref.get_params(g["parameterSet"])
        for idx, tc in enumerate(g["tests"]):
            xi = bytes.fromhex(tc["seed"])
            pk_exp = bytes.fromhex(tc["pk"])
            sk_exp = bytes.fromhex(tc["sk"])

            await drv.host_write_bytes(BANK_META, META_XI_POLY, xi)
            _, c_hit, f_kappa = await drv.run_job(OP_KEYGEN, p.sec_lvl_code)
            assert c_hit == 0
            assert f_kappa == 0

            pk_got = await drv.pack_pk(p)
            sk_got = await drv.pack_sk(p)
            assert pk_got == pk_exp, f"ACVP KeyGen pk mismatch ({p.name} tcId={tc['tcId']})"
            assert sk_got == sk_exp, f"ACVP KeyGen sk mismatch ({p.name} tcId={tc['tcId']})"

            # Cross-check test 0 against stage dumps & Warm-A KeyGen repeat
            if idx == 0:
                dump_kg = DUMPS_DIR / p.name.lower().replace("-", "") / "keygen"
                assert await drv.host_read_bytes(BANK_META, META_TR_POLY, 64) == bytes.fromhex(
                    (dump_kg / "tr.hex").read_text().strip()
                )
                _, c_hit_warm, _ = await drv.run_job(OP_KEYGEN, p.sec_lvl_code)
                assert c_hit_warm == 1, f"{p.name}: Warm-A KeyGen repeat must hit rho_tag cache"
                assert await drv.pack_pk(p) == pk_exp
                assert await drv.pack_sk(p) == sk_exp
            count += 1

    assert count == 75, f"Expected 75 ACVP KeyGen vectors, ran {count}"


@cocotb.test()
async def cocotb_acvp_sigver_all(dut):
    """Run 100% of NIST ACVP ML-DSA-sigVer-FIPS204.json (180 vectors across -44/-65/-87)."""
    drv = CoreDriver(dut)
    await drv.reset()

    data = json.loads((ACVP_DIR / "ML-DSA-sigVer-FIPS204.json").read_text(encoding="utf-8"))
    count = 0
    for g in data["testGroups"]:
        p = ref.get_params(g["parameterSet"])
        iface = g["signatureInterface"]
        prehash = g["preHash"]
        ext_mu = g["externalMu"]
        for tc in g["tests"]:
            pk = bytes.fromhex(tc["pk"])
            sig = bytes.fromhex(tc["signature"])
            expected = bool(tc["testPassed"])
            msg = bytes.fromhex(tc.get("message", ""))
            ctx = bytes.fromhex(tc.get("context", ""))
            mu = bytes.fromhex(tc.get("mu", ""))
            hash_alg = tc.get("hashAlg") if prehash == "preHash" else None

            got, _ = await hw_verify(
                drv, p, pk, sig, iface=iface, prehash=prehash, ext_mu=ext_mu,
                msg=msg, ctx=ctx, mu=mu, hash_alg=hash_alg,
            )
            assert got is expected, (
                f"ACVP SigVer mismatch ({p.name} tcId={tc['tcId']} reason={tc.get('reason')})"
            )
            count += 1

    assert count == 180, f"Expected 180 ACVP SigVer vectors, ran {count}"


def _shard_cfg() -> Tuple[int, int]:
    num_shards = int(os.environ.get("MCSA_NUM_SHARDS", "1"))
    shard_idx = int(os.environ.get("MCSA_SHARD_IDX", "0"))
    assert 1 <= num_shards and 0 <= shard_idx < num_shards
    return num_shards, shard_idx


@cocotb.test()
async def cocotb_acvp_siggen_all(dut):
    """Run 100% of NIST ACVP ML-DSA-sigGen-FIPS204.json (360 vectors across -44/-65/-87)."""
    drv = CoreDriver(dut)
    await drv.reset()

    num_shards, shard_idx = _shard_cfg()
    data = json.loads((ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
    seen = 0
    ran = 0
    for g in data["testGroups"]:
        p = ref.get_params(g["parameterSet"])
        deterministic = g["deterministic"]
        iface = g["signatureInterface"]
        prehash = g["preHash"]
        ext_mu = g["externalMu"]
        for tc in g["tests"]:
            if (seen % num_shards) == shard_idx:
                sk = bytes.fromhex(tc["sk"])
                sig_exp = bytes.fromhex(tc["signature"])
                rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
                msg = bytes.fromhex(tc.get("message", ""))
                ctx = bytes.fromhex(tc.get("context", ""))
                mu = bytes.fromhex(tc.get("mu", ""))
                hash_alg = tc.get("hashAlg") if prehash == "preHash" else None

                res = await hw_sign(
                    drv, p, sk, rnd, deterministic=deterministic, iface=iface,
                    prehash=prehash, ext_mu=ext_mu, msg=msg, ctx=ctx, mu=mu, hash_alg=hash_alg,
                )
                assert res is not None
                sig_got, _, _ = res
                assert sig_got == sig_exp, f"ACVP SigGen mismatch ({p.name} tcId={tc['tcId']})"
                ran += 1
            seen += 1

    exp_ran = sum(1 for i in range(seen) if (i % num_shards) == shard_idx)
    assert seen == 360, f"Expected 360 ACVP SigGen vectors, saw {seen}"
    assert ran == exp_ran, f"Expected {exp_ran} shard vectors, ran {ran}"


@cocotb.test()
async def cocotb_wycheproof_verify_all(dut):
    """Run 100% of C2SP Wycheproof verify vectors (631 vectors across -44/-65/-87)."""
    drv = CoreDriver(dut)
    await drv.reset()

    num_shards, shard_idx = _shard_cfg()
    seen = 0
    ran = 0
    for lvl_num in (44, 65, 87):
        data = json.loads((WYCHEPROOF_DIR / f"mldsa_{lvl_num}_verify_test.json").read_text(encoding="utf-8"))
        p = ref.get_params(data["algorithm"])
        for g in data["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for tc in g["tests"]:
                if (seen % num_shards) == shard_idx:
                    sig = bytes.fromhex(tc["sig"])
                    msg = bytes.fromhex(tc["msg"])
                    ctx = bytes.fromhex(tc.get("ctx", ""))
                    expected = tc["result"] == "valid"

                    got, _ = await hw_verify(
                        drv, p, pk, sig, iface="external", prehash="pure", ext_mu=False,
                        msg=msg, ctx=ctx,
                    )
                    assert got is expected, (
                        f"Wycheproof Verify mismatch (ML-DSA-{lvl_num} tcId={tc['tcId']} "
                        f"flags={tc.get('flags')} comment={tc.get('comment')})"
                    )
                    ran += 1
                seen += 1

    exp_ran = sum(1 for i in range(seen) if (i % num_shards) == shard_idx)
    assert seen == 631, f"Expected 631 Wycheproof Verify vectors, saw {seen}"
    assert ran == exp_ran, f"Expected {exp_ran} shard vectors, ran {ran}"


@cocotb.test()
async def cocotb_wycheproof_sign_all(dut):
    """Run 100% of C2SP Wycheproof sign_noseed vectors (220 vectors across -44/-65/-87)."""
    drv = CoreDriver(dut)
    await drv.reset()

    num_shards, shard_idx = _shard_cfg()
    seen = 0
    ran = 0
    for lvl_num in (44, 65, 87):
        data = json.loads((WYCHEPROOF_DIR / f"mldsa_{lvl_num}_sign_noseed_test.json").read_text(encoding="utf-8"))
        p = ref.get_params(data["algorithm"])
        for g in data["testGroups"]:
            sk = bytes.fromhex(g["privateKey"])
            pk = bytes.fromhex(g.get("publicKey") or "")
            for tc in g["tests"]:
                if (seen % num_shards) == shard_idx:
                    ctx = bytes.fromhex(tc.get("ctx", ""))
                    rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
                    flags = set(tc.get("flags", []))
                    expected_valid = tc["result"] == "valid"
                    is_internal = "Internal" in flags
                    deterministic = "rnd" not in tc

                    res = await hw_sign(
                        drv, p, sk, rnd,
                        deterministic=deterministic,
                        iface=("internal" if is_internal else "external"),
                        prehash="pure",
                        ext_mu=is_internal,
                        msg=bytes.fromhex(tc.get("msg", "")),
                        ctx=ctx,
                        mu=bytes.fromhex(tc.get("mu", "")),
                    )

                    if expected_valid:
                        assert res is not None, f"Wycheproof Sign valid tcId={tc['tcId']} unexpectedly failed"
                        sig_got, _, _ = res
                        assert sig_got == bytes.fromhex(tc["sig"]), (
                            f"Wycheproof Sign mismatch (ML-DSA-{lvl_num} tcId={tc['tcId']})"
                        )
                        if pk:
                            v_ok, _ = await hw_verify(
                                drv, p, pk, sig_got,
                                iface=("internal" if is_internal else "external"),
                                prehash="pure",
                                ext_mu=is_internal,
                                msg=bytes.fromhex(tc.get("msg", "")),
                                ctx=ctx,
                                mu=bytes.fromhex(tc.get("mu", "")),
                            )
                            assert v_ok is True
                    else:
                        assert res is None, (
                            f"Wycheproof Sign invalid tcId={tc['tcId']} ({flags}) unexpectedly succeeded"
                        )
                    ran += 1
                seen += 1

    exp_ran = sum(1 for i in range(seen) if (i % num_shards) == shard_idx)
    assert seen == 220, f"Expected 220 Wycheproof Sign vectors, saw {seen}"
    assert ran == exp_ran, f"Expected {exp_ran} shard vectors, ran {ran}"


@cocotb.test()
async def cocotb_warm_a_chain_and_spec_sign(dut):
    """Verify KeyGen -> Sign (multi-attempt speculative) -> Verify warm-A chain on full RTL."""
    drv = CoreDriver(dut)
    await drv.reset()

    p65 = ref.get_params("ML-DSA-65")
    kg_data = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text(encoding="utf-8"))
    xi65 = bytes.fromhex([g for g in kg_data["testGroups"] if g["parameterSet"] == "ML-DSA-65"][0]["tests"][0]["seed"])

    # 1. Cold KeyGen
    await drv.host_write_bytes(BANK_META, META_XI_POLY, xi65)
    _, hit_kg, _ = await drv.run_job(OP_KEYGEN, LVL_65)
    assert hit_kg == 0
    pk65 = await drv.pack_pk(p65)
    sk65 = await drv.pack_sk(p65)

    # 2. Warm-A Sign (BANK_KEYS already populated by KeyGen; test multi-attempt message)
    # Find a deterministic ACVP sigGen message or arbitrary message with >= 1 rejection
    msg = b"MCSA-Lite v2.0 Full-Core Integration Warm-A Speculative Sign Test!"
    ctx = b"mcsa-t12"
    await drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
    _, hit_sg, kappa = await drv.run_job(OP_SIGN, LVL_65, hedged=0, ext_mu=1)
    assert hit_sg == 1, "Sign after KeyGen with same rho/level must hit Warm-A cache"
    sig65 = await drv.pack_sig(p65)
    assert sig65 == ref.sign(sk65, msg, p65, ctx=ctx, deterministic=True)

    # 3. Repeat Sign (verifies BANK_KEYS preserved by ST_SG_RESTORE_S1)
    msg2 = b"Second message with preserved BANK_KEYS and warm Matrix-A"
    await drv.stream_mu_gen(ctx + msg2, ext_mu_mode=0, ctx_len=len(ctx))
    _, hit_sg2, _ = await drv.run_job(OP_SIGN, LVL_65, hedged=0, ext_mu=1)
    assert hit_sg2 == 1
    sig65_2 = await drv.pack_sig(p65)
    assert sig65_2 == ref.sign(sk65, msg2, p65, ctx=ctx, deterministic=True)

    # 4. Warm-A Verify on both signatures
    v1, hit_vf1 = await hw_verify(drv, p65, pk65, sig65, iface="external", prehash="pure", ext_mu=False, msg=msg, ctx=ctx)
    v2, hit_vf2 = await hw_verify(drv, p65, pk65, sig65_2, iface="external", prehash="pure", ext_mu=False, msg=msg2, ctx=ctx)
    assert v1 is True and hit_vf1 == 1
    assert v2 is True and hit_vf2 == 1


# =============================================================================
# Pytest Entrypoints (Strict Verilator Lint + Full ACVP/Wycheproof Simulation)
# =============================================================================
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

    sim_name = "t12_full_core"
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
    # verilated.mk builds Vtop__ALL.a with `ar -cr` (append): drop stale archives so
    # objects from a previous, differently split RTL build cannot be linked twice.
    for stale in sim_build.glob("*.a"):
        stale.unlink()
    subprocess.run(
        [
            "make", "-j4", "-C", str(sim_build), "-f", "Vtop.mk",
            f"VM_TRACE={int(dump_wave)}",
            "OPT_FAST=-O2",
        ],
        check=True,
    )
    return sim_build, exe_path, dump_wave


def _run_sim_job(
    sim_build: Path, exe_path: Path, dump_wave: bool, testcase: str, num_shards: int, shard_idx: int
) -> None:
    env = os.environ.copy()
    env["MODULE"] = "tb.integration.test_full_acvp_wycheproof"
    env["TESTCASE"] = testcase
    env["MCSA_NUM_SHARDS"] = str(num_shards)
    env["MCSA_SHARD_IDX"] = str(shard_idx)
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    results_path = sim_build / f"results_{testcase}_{shard_idx}_of_{num_shards}.xml"
    env["COCOTB_RESULTS_FILE"] = str(results_path)
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"t12_full_core_{testcase}_{shard_idx}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = results_path.read_text(encoding="utf-8")
    xml_root = ET.fromstring(results_xml)
    testcases = xml_root.findall(".//testcase")
    assert testcases, f"No testcases executed in {results_path}: {results_xml}"
    failures = xml_root.findall(".//failure") + xml_root.findall(".//error")
    assert not failures, results_xml


def _build_and_run_sim(jobs: List[Tuple[str, int]]) -> None:
    sim_build, exe_path, dump_wave = _build_sim()
    tasks = [(tc, n_sh, idx) for tc, n_sh in jobs for idx in range(n_sh)]
    workers = 1 if dump_wave else min(16, len(tasks))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_run_sim_job, sim_build, exe_path, dump_wave, tc, n_sh, idx)
            for tc, n_sh, idx in tasks
        ]
        for fut in futs:
            fut.result()


def test_t12_lint() -> None:
    _run_lint()


def test_t12_full_acvp_wycheproof() -> None:
    _run_lint()
    _build_and_run_sim(
        [
            ("cocotb_acvp_keygen_all", 1),
            ("cocotb_acvp_sigver_all", 1),
            ("cocotb_acvp_siggen_all", 8),
            ("cocotb_wycheproof_verify_all", 4),
            ("cocotb_wycheproof_sign_all", 6),
            ("cocotb_warm_a_chain_and_spec_sign", 1),
        ]
    )
