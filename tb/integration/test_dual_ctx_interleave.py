#!/usr/bin/env python3
"""Cocotb + Verilator dual-context (NUM_CTX=2) interleaving suite for S2_11_P4_NUMCTX2_CORE.

DUT: rtl/core/mcsa_core.sv elaborated with NUM_CTX=2 (100% real Teams 1-4 RTL, zero stubs).
Every expected value comes from official NIST ACVP JSON vectors or the golden FIPS 204
model (golden/fips204_ref.py); nothing is hardcoded.

Action Plan Ranks 4.1 / 4.2 checks:
  1. cocotb_dual_ctx_sign_verify_concurrent
       Sign on one context and Verify on the other are launched in the same cycle
       (all three levels, both context roles, mixed levels). Signatures must equal the
       ACVP sigGen value, verify_valid the ACVP sigVer verdict, results must equal the
       solo (single-context) runs, and the concurrent makespan must be shorter than the
       serialized solo sum (real engine interleaving, not serialization).
  2. cocotb_dual_ctx_mugen_interleave
       While context A runs a cold-A Sign (Keccak-0 RejNTTPoly ExpandA), the host
       prepares context B entirely concurrently: packer pk/sig unpack, HINT_UNPACK via
       the host aux port, HASH_TR via the host Keccak-1 port, Mu-Gen hashing of
       ctx||msg over AXI-Stream (Keccak-0 shared with A's ExpandA), then launches
       Verify on B before A finishes. Round 2 repeats both jobs concurrently warm-A:
       both contexts must report rho_tag cache hits while the other is busy (the
       pre-S2_11 shared directory mux forced ctx 0 hits to 0 when ctx 1 was busy).
  3. cocotb_dual_ctx_keygen_rho_isolation
       Concurrent cold KeyGen on both contexts (ACVP keyGen pk/sk), concurrent warm
       repeat (both hit), seed swap (no cross-context hits), concurrent Sign + Sign
       (golden ref.sign), and Sign concurrent with a cold ML-DSA-87 KeyGen.
  4. cocotb_dual_ctx_host_engine_storm
       Back-to-back host HASH_TR (Keccak-1) and HINT_UNPACK (Aux) on ctx B for the
       whole of a ctx A Sign, then ctx B Verify. A per-cycle monitor checks that
       every shared-engine command handshake is owned by exactly one source
       (host or engine_arbiter), including the engine's done/re-arm cycle.
  5. cocotb_pool_loc_rho_lanes (tb_dual_ctx_pool_wrap: ctx_mem_pool NUM_CTX=2)
       Directed unit check of the two Rank 4.1 / 4.2 structures: same-cycle
       slice-local lanes on both contexts (same address, no contention, 2-cycle
       latency), host/lane RR contention on one (ctx, slice), out-of-sandbox lane
       sink, per-context soft_reset squash, simultaneous rho_tag updates and
       concurrent per-context checks, MAT_A-write invalidation of one tag only.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import Event, First, Lock, RisingEdge, Timer

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402
from tb.integration import test_full_acvp_wycheproof as t12  # noqa: E402

ACVP_DIR = REPO_ROOT / "golden" / "vectors" / "acvp"
LOG_DIR = REPO_ROOT / "logs"

NUM_CTX = 2
CTX_MASK = (1 << NUM_CTX) - 1

# mcsa_pkg enums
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
CLK_PERIOD_PS = 6666  # 150 MHz
JOB_TIMEOUT_CYC = 2_000_000


@dataclass
class DoneInfo:
    cycle: int
    verify_valid: int
    cache_hit: int
    kappa: int


@dataclass
class JobResult:
    ctx: int
    op: int
    start: int
    done: DoneInfo

    @property
    def cycles(self) -> int:
        return self.done.cycle - self.start


class DualCoreDriver:
    """Context-aware mcsa_core (NUM_CTX=2) driver.

    Shared host ports (memory, packer, host aux, host Keccak-1, Mu-Gen AXI-Stream) are
    guarded by per-resource locks so coroutines preparing different contexts interleave
    safely. Every command port keeps valid asserted until the ready handshake (required
    once host and context commands share engines). A single per-cycle monitor records
    per-context job completions, ctx-tagged HINT_PACK bursts and dual-busy overlap.
    """

    def __init__(self, dut) -> None:
        self.dut = dut
        self.clk = dut.clk_sys
        self.cycle = 0
        self.both_busy_cycles = 0
        self.mux_violations: List[Tuple[str, int, int, int, int]] = []
        self.host_cmd_hs: Dict[str, int] = {"k1": 0, "aux": 0}
        self.mem_lock = Lock("mem")
        self.pack_lock = Lock("pack")
        self.axis_lock = Lock("axis")
        self.aux_lock = Lock("aux")
        self.k1_lock = Lock("k1")
        self.done_evt = [Event(f"done{c}") for c in range(NUM_CTX)]
        self.done_info: List[Optional[DoneInfo]] = [None] * NUM_CTX
        self.hint_last: List[Optional[List[int]]] = [None] * NUM_CTX
        self.mu_done_evt = [Event(f"mu{c}") for c in range(NUM_CTX)]
        self._hint_cur: Optional[List[int]] = None
        self._hint_ctx = 0
        self._job = {"valid": 0, "op": 0, "lvl": 0, "hedged": 0, "ext_mu": 0}
        self._monitor_started = False

    # ------------------------------------------------------------------ reset
    async def reset(self) -> None:
        d = self.dut
        d.rst_n.value = 0
        d.soft_reset.value = 0
        self._job = {"valid": 0, "op": 0, "lvl": 0, "hedged": 0, "ext_mu": 0}
        self._write_job()

        for name in (
            "host_mem_req_valid", "host_mem_we", "host_mem_ctx_id", "host_mem_bank_id",
            "host_mem_poly_idx", "host_mem_word_idx", "host_mem_wdata", "host_mem_slice_vld",
            "s_axis_tdata", "s_axis_tkeep", "s_axis_tvalid", "s_axis_tlast", "s_axis_ctx_id",
            "s_axis_ext_mu_mode", "s_axis_ctx_len",
            "pack_cmd_valid", "pack_cmd_ctx_id", "pack_cmd_engine_op", "pack_cmd_width_mode",
            "pack_cmd_sec_lvl", "pack_cmd_src_a_bank", "pack_cmd_src_a_poly", "pack_cmd_dst_bank",
            "pack_cmd_dst_poly", "pack_in_tvalid", "pack_in_tdata", "pack_in_tlast",
            "aux_in_tvalid", "aux_in_tdata", "aux_in_tlast",
            "host_aux_cmd_valid", "host_aux_cmd_ctx_id", "host_aux_cmd_op", "host_aux_cmd_lvl",
            "host_aux_src_a_bank", "host_aux_src_a_poly", "host_aux_src_b_bank",
            "host_aux_src_b_poly", "host_aux_dst_bank", "host_aux_dst_poly",
            "host_k1_cmd_valid", "host_k1_cmd_ctx_id", "host_k1_cmd_op", "host_k1_cmd_lvl",
            "host_k1_src_a_bank", "host_k1_src_a_poly", "host_k1_src_b_bank",
            "host_k1_src_b_poly", "host_k1_dst_bank", "host_k1_dst_poly", "host_k1_cmd_nonce",
        ):
            getattr(d, name).value = 0
        d.pack_out_tready.value = 1
        d.aux_out_tready.value = 1

        for _ in range(5):
            await RisingEdge(self.clk)
        d.rst_n.value = 1
        await RisingEdge(self.clk)
        if not self._monitor_started:
            self._monitor_started = True
            cocotb.start_soon(self._monitor())

    # ---------------------------------------------------------------- monitor
    async def _monitor(self) -> None:
        """Per-cycle sampler (polls the shared clock edge only: no per-signal value
        callbacks, avoiding the Verilator 4.038 multi-callback VPI hang)."""
        d = self.dut
        while True:
            await RisingEdge(self.clk)
            self.cycle += 1
            ready = int(d.job_ready.value)
            if ((~ready) & CTX_MASK) == CTX_MASK:
                self.both_busy_cycles += 1

            done = int(d.job_done.value)
            if done:
                vv = int(d.verify_valid.value)
                ch = int(d.cache_hit.value)
                fk = int(d.final_kappa.value)
                for c in range(NUM_CTX):
                    if (done >> c) & 1:
                        self.done_info[c] = DoneInfo(
                            cycle=self.cycle,
                            verify_valid=(vv >> c) & 1,
                            cache_hit=(ch >> c) & 1,
                            kappa=(fk >> (16 * c)) & 0xFFFF,
                        )
                        self.done_evt[c].set()

            if int(d.mu_done.value):
                self.mu_done_evt[int(d.mu_done_ctx_id.value)].set()

            # Shared-engine host/arbiter command muxes (Keccak-1, Aux): every engine
            # command handshake must be seen by exactly one source, never by none.
            for eng in ("k1", "aux"):
                e_hs = int(getattr(d, f"{eng}_eng_cmd_valid").value) and int(getattr(d, f"{eng}_eng_cmd_ready").value)
                a_hs = int(getattr(d, f"arb_{eng}_cmd_valid").value) and int(getattr(d, f"arb_{eng}_cmd_ready").value)
                h_hs = int(getattr(d, f"host_{eng}_cmd_valid").value) and int(getattr(d, f"host_{eng}_cmd_ready").value)
                if h_hs:
                    self.host_cmd_hs[eng] += 1
                if bool(e_hs) != bool(a_hs or h_hs) or (a_hs and h_hs):
                    self.mux_violations.append((eng, self.cycle, int(e_hs), int(a_hs), int(h_hs)))
                    assert False, f"{eng} host/arbiter command mux handshake mismatch @cycle {self.cycle}: eng={e_hs} arb={a_hs} host={h_hs}"

            if int(d.aux_out_tvalid.value) and int(d.aux_out_tready.value):
                c = int(d.aux_out_ctx_id.value)
                if self._hint_cur is None:
                    self._hint_cur = []
                    self._hint_ctx = c
                assert c == self._hint_ctx, "aux_out_ctx_id changed inside a HINT_PACK burst"
                self._hint_cur.append(int(d.aux_out_tdata.value))
                if int(d.aux_out_tlast.value):
                    self.hint_last[c] = self._hint_cur
                    self._hint_cur = None

    # ------------------------------------------------------------- job control
    def _write_job(self) -> None:
        d = self.dut
        d.job_valid.value = self._job["valid"]
        d.job_op.value = self._job["op"]
        d.job_lvl.value = self._job["lvl"]
        d.job_hedged.value = self._job["hedged"]
        d.job_ext_mu.value = self._job["ext_mu"]

    def _set_job(self, ctx: int, op: int, lvl: int, hedged: int, ext_mu: int) -> None:
        j = self._job
        j["valid"] |= 1 << ctx
        j["op"] = (j["op"] & ~(3 << (2 * ctx))) | (op << (2 * ctx))
        j["lvl"] = (j["lvl"] & ~(3 << (2 * ctx))) | (lvl << (2 * ctx))
        j["hedged"] = (j["hedged"] & ~(1 << ctx)) | (hedged << ctx)
        j["ext_mu"] = (j["ext_mu"] & ~(1 << ctx)) | (ext_mu << ctx)
        self._write_job()

    def ctx_busy(self, ctx: int) -> bool:
        return ((int(self.dut.job_ready.value) >> ctx) & 1) == 0

    async def start_jobs(self, jobs: Sequence[Tuple[int, int, int, int]]) -> int:
        """Launch (ctx, op, lvl, hedged) jobs in the same cycle (ext_mu=1). Returns start cycle."""
        d = self.dut
        ctxs = [j[0] for j in jobs]
        while any(((int(d.job_ready.value) >> c) & 1) == 0 for c in ctxs):
            await RisingEdge(self.clk)
        for c, op, lvl, hedged in jobs:
            self.done_evt[c].clear()
            self.done_info[c] = None
            self.hint_last[c] = None
            self._set_job(c, op, lvl, hedged, 1)
        await RisingEdge(self.clk)
        accepted = int(d.job_ready.value)  # pre-edge ready of the accepting edge
        for c in ctxs:
            assert (accepted >> c) & 1, f"ctx {c} job not accepted"
            self._job["valid"] &= ~(1 << c)
        self._write_job()
        return self.cycle

    async def wait_done(self, ctx: int, start: int, op: int) -> JobResult:
        await First(self.done_evt[ctx].wait(), Timer(JOB_TIMEOUT_CYC * CLK_PERIOD_PS, units="ps"))
        info = self.done_info[ctx]
        assert info is not None, f"ctx {ctx} op={op} timed out after {JOB_TIMEOUT_CYC} cycles"
        return JobResult(ctx=ctx, op=op, start=start, done=info)

    async def run_job(self, ctx: int, op: int, lvl: int, hedged: int = 0) -> JobResult:
        start = await self.start_jobs([(ctx, op, lvl, hedged)])
        return await self.wait_done(ctx, start, op)

    # ----------------------------------------------------------- host memory
    async def host_write_words(self, ctx: int, bank: int, poly: int, words: Sequence[int]) -> None:
        d = self.dut
        async with self.mem_lock:
            d.host_mem_we.value = 1
            d.host_mem_ctx_id.value = ctx
            d.host_mem_bank_id.value = bank
            d.host_mem_poly_idx.value = poly
            idx = 0
            while idx < len(words):
                d.host_mem_req_valid.value = 1
                d.host_mem_word_idx.value = idx
                d.host_mem_wdata.value = words[idx] & WORD_MASK
                await RisingEdge(self.clk)
                if int(d.host_mem_req_ready.value) == 1:
                    idx += 1
            d.host_mem_req_valid.value = 0
            d.host_mem_we.value = 0

    async def host_read_words(self, ctx: int, bank: int, poly: int, n_words: int) -> List[int]:
        d = self.dut
        async with self.mem_lock:
            d.host_mem_we.value = 0
            d.host_mem_ctx_id.value = ctx
            d.host_mem_bank_id.value = bank
            d.host_mem_poly_idx.value = poly
            req_idx = 0
            rx: List[int] = []
            while len(rx) < n_words:
                if req_idx < n_words:
                    d.host_mem_req_valid.value = 1
                    d.host_mem_word_idx.value = req_idx
                else:
                    d.host_mem_req_valid.value = 0
                await RisingEdge(self.clk)
                if req_idx < n_words and int(d.host_mem_req_ready.value) == 1:
                    req_idx += 1
                if int(d.host_mem_rvalid.value) == 1:
                    rx.append(int(d.host_mem_rdata.value))
            d.host_mem_req_valid.value = 0
            return rx

    async def host_write_bytes(self, ctx: int, bank: int, poly: int, data: bytes) -> None:
        await self.host_write_words(ctx, bank, poly, t12._bytes_to_words64_le(data))

    async def host_read_bytes(self, ctx: int, bank: int, poly: int, n_bytes: int) -> bytes:
        words = await self.host_read_words(ctx, bank, poly, (n_bytes + 7) // 8)
        return t12._words64_le_to_bytes(words, n_bytes)

    # ---------------------------------------------------------------- packer
    async def _pack_cmd(self, ctx: int, op: int, width_mode: int, lvl: int,
                        src_bank: int = 0, src_poly: int = 0, dst_bank: int = 0, dst_poly: int = 0) -> None:
        d = self.dut
        d.pack_cmd_ctx_id.value = ctx
        d.pack_cmd_engine_op.value = op
        d.pack_cmd_width_mode.value = width_mode
        d.pack_cmd_sec_lvl.value = lvl
        d.pack_cmd_src_a_bank.value = src_bank
        d.pack_cmd_src_a_poly.value = src_poly
        d.pack_cmd_dst_bank.value = dst_bank
        d.pack_cmd_dst_poly.value = dst_poly
        d.pack_cmd_valid.value = 1
        while True:
            await RisingEdge(self.clk)
            if int(d.pack_cmd_ready.value) == 1:
                break
        d.pack_cmd_valid.value = 0

    async def packer_pack_poly(self, ctx: int, width_mode: int, centered: int,
                               src_bank: int, src_poly: int, lvl: int) -> bytes:
        d = self.dut
        async with self.pack_lock:
            await self._pack_cmd(ctx, (centered << 1) | 0, width_mode, lvl, src_bank=src_bank, src_poly=src_poly)
            beats: List[int] = []
            while True:
                await RisingEdge(self.clk)
                if int(d.pack_out_tvalid.value) == 1 and int(d.pack_out_tready.value) == 1:
                    beats.append(int(d.pack_out_tdata.value))
                if int(d.pack_done_valid.value) == 1:
                    assert int(d.pack_done_ctx_id.value) == ctx
                    assert int(d.pack_poly_fail_flag.value) == 0
                    break
            return b"".join(w.to_bytes(8, "little") for w in beats)

    async def packer_unpack_poly(self, ctx: int, packed: bytes, width_mode: int, centered: int,
                                 dst_bank: int, dst_poly: int, lvl: int, strict: int = 0) -> int:
        d = self.dut
        assert len(packed) % 8 == 0
        beats = [int.from_bytes(packed[i: i + 8], "little") for i in range(0, len(packed), 8)]
        async with self.pack_lock:
            await self._pack_cmd(ctx, (strict << 2) | (centered << 1) | 1, width_mode, lvl,
                                 dst_bank=dst_bank, dst_poly=dst_poly)
            idx = 0
            while idx < len(beats):
                d.pack_in_tvalid.value = 1
                d.pack_in_tdata.value = beats[idx]
                d.pack_in_tlast.value = 1 if idx == len(beats) - 1 else 0
                await RisingEdge(self.clk)
                if int(d.pack_in_tready.value) == 1:
                    idx += 1
            d.pack_in_tvalid.value = 0
            d.pack_in_tlast.value = 0
            while True:
                await RisingEdge(self.clk)
                if int(d.pack_done_valid.value) == 1:
                    assert int(d.pack_done_ctx_id.value) == ctx
                    return int(d.pack_poly_fail_flag.value)

    # ------------------------------------------------- host aux / Keccak-1 ports
    async def run_hint_unpack(self, ctx: int, hint_bytes: bytes, lvl: int) -> int:
        d = self.dut
        padded = hint_bytes + b"\x00" * ((-len(hint_bytes)) % 8)
        beats = [int.from_bytes(padded[i: i + 8], "little") for i in range(0, len(padded), 8)]
        async with self.aux_lock:
            d.host_aux_cmd_ctx_id.value = ctx
            d.host_aux_cmd_op.value = AUX_OP_HINT_UNPACK
            d.host_aux_cmd_lvl.value = lvl
            d.host_aux_dst_bank.value = BANK_SCRATCH
            d.host_aux_dst_poly.value = SCR_H_BASE
            d.host_aux_cmd_valid.value = 1
            while True:
                await RisingEdge(self.clk)
                if int(d.host_aux_cmd_ready.value) == 1:
                    break
            d.host_aux_cmd_valid.value = 0
            idx = 0
            while idx < len(beats):
                d.aux_in_tvalid.value = 1
                d.aux_in_tdata.value = beats[idx]
                d.aux_in_tlast.value = 1 if idx == len(beats) - 1 else 0
                await RisingEdge(self.clk)
                if int(d.aux_in_tready.value) == 1:
                    idx += 1
            d.aux_in_tvalid.value = 0
            d.aux_in_tlast.value = 0
            while True:
                await RisingEdge(self.clk)
                if int(d.host_aux_done_valid.value) == 1:
                    assert int(d.host_aux_done_ctx_id.value) == ctx
                    return int(d.host_aux_done_poly_fail.value)

    async def run_hash_tr(self, ctx: int, lvl: int) -> int:
        """HASH_TR via the host Keccak-1 port; returns the completion cycle."""
        d = self.dut
        async with self.k1_lock:
            d.host_k1_cmd_ctx_id.value = ctx
            d.host_k1_cmd_op.value = K1_OP_HASH_TR
            d.host_k1_cmd_lvl.value = lvl
            d.host_k1_src_a_bank.value = BANK_META
            d.host_k1_src_a_poly.value = META_RHO_POLY
            d.host_k1_src_b_bank.value = BANK_KEYS
            d.host_k1_src_b_poly.value = KEYS_T1_BASE
            d.host_k1_dst_bank.value = BANK_META
            d.host_k1_dst_poly.value = META_TR_POLY
            d.host_k1_cmd_nonce.value = 0
            d.host_k1_cmd_valid.value = 1
            while True:
                await RisingEdge(self.clk)
                if int(d.host_k1_cmd_ready.value) == 1:
                    break
            d.host_k1_cmd_valid.value = 0
            while True:
                await RisingEdge(self.clk)
                if int(d.host_k1_done_valid.value) == 1:
                    assert int(d.host_k1_done_ctx_id.value) == ctx
                    return self.cycle

    async def stream_mu_gen(self, ctx: int, payload: bytes, ext_mu_mode: int, ctx_len: int = 0) -> int:
        """Stream ctx||msg (hashed by Mu-Gen with this context's tr) or a raw 64-byte mu.
        Returns the mu_done cycle."""
        d = self.dut
        if len(payload) == 0:
            beats = [(0, 0)]
        else:
            beats = []
            for off in range(0, len(payload), 8):
                chunk = payload[off: off + 8]
                beats.append((int.from_bytes(chunk.ljust(8, b"\x00"), "little"), (1 << len(chunk)) - 1))
        async with self.axis_lock:
            self.mu_done_evt[ctx].clear()
            d.s_axis_ctx_id.value = ctx
            d.s_axis_ext_mu_mode.value = ext_mu_mode
            d.s_axis_ctx_len.value = ctx_len
            idx = 0
            while idx < len(beats):
                word, keep = beats[idx]
                d.s_axis_tvalid.value = 1
                d.s_axis_tdata.value = word
                d.s_axis_tkeep.value = keep
                d.s_axis_tlast.value = 1 if idx == len(beats) - 1 else 0
                await RisingEdge(self.clk)
                if int(d.s_axis_tready.value) == 1:
                    idx += 1
            d.s_axis_tvalid.value = 0
            d.s_axis_tlast.value = 0
            await First(self.mu_done_evt[ctx].wait(), Timer(200_000 * CLK_PERIOD_PS, units="ps"))
            assert self.mu_done_evt[ctx].is_set(), f"Mu-Gen for ctx {ctx} timed out"
            return self.cycle

    # ------------------------------------------------- key / signature (un)pack
    async def unpack_sk(self, ctx: int, sk: bytes, p: ref.MLDSAParams) -> None:
        assert len(sk) == p.sk_bytes
        off = 0
        await self.host_write_bytes(ctx, BANK_META, META_RHO_POLY, sk[0:32])
        await self.host_write_bytes(ctx, BANK_META, META_K_POLY, sk[32:64])
        await self.host_write_bytes(ctx, BANK_META, META_TR_POLY, sk[64:128])
        off = 128
        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        s_step = 32 * p.eta_bits
        for base, n in ((KEYS_S1_BASE, p.l), (KEYS_S2_BASE, p.k)):
            for i in range(n):
                fail = await self.packer_unpack_poly(ctx, sk[off: off + s_step], s_mode, 1,
                                                     BANK_KEYS, base + i, p.sec_lvl_code, strict=1)
                assert fail == 0
                off += s_step
        t0_step = 32 * ref.D
        for i in range(p.k):
            fail = await self.packer_unpack_poly(ctx, sk[off: off + t0_step], MODE_W13, 1,
                                                 BANK_KEYS, KEYS_T0_BASE + i, p.sec_lvl_code, strict=1)
            assert fail == 0
            off += t0_step

    async def unpack_pk_sig(self, ctx: int, pk: bytes, sig: bytes, p: ref.MLDSAParams) -> Tuple[int, int]:
        """Unpack pk / sig, HINT_UNPACK and HASH_TR for Verify. Returns (hint_fail, hash_tr_cycle)."""
        assert len(pk) == p.pk_bytes and len(sig) == p.sig_bytes
        await self.host_write_bytes(ctx, BANK_META, META_RHO_POLY, pk[:32])
        t1_step = 32 * 10
        for i in range(p.k):
            await self.packer_unpack_poly(ctx, pk[32 + i * t1_step: 32 + (i + 1) * t1_step],
                                          MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code)
        tr_cycle = await self.run_hash_tr(ctx, p.sec_lvl_code)
        off = p.c_tilde_bytes
        await self.host_write_bytes(ctx, BANK_META, META_CTILDE_POLY, sig[:off])
        z_mode = MODE_W18 if p.sec_lvl_code == LVL_44 else MODE_W20
        z_step = 32 * p.gamma1_bits
        for j in range(p.l):
            await self.packer_unpack_poly(ctx, sig[off: off + z_step], z_mode, 1,
                                          BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code)
            off += z_step
        hint_fail = await self.run_hint_unpack(ctx, sig[off:], p.sec_lvl_code)
        return hint_fail, tr_cycle

    async def pack_pk(self, ctx: int, p: ref.MLDSAParams) -> bytes:
        rho = await self.host_read_bytes(ctx, BANK_META, META_RHO_POLY, 32)
        t1 = [await self.packer_pack_poly(ctx, MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code)
              for i in range(p.k)]
        return rho + b"".join(t1)

    async def pack_sk(self, ctx: int, p: ref.MLDSAParams) -> bytes:
        rho = await self.host_read_bytes(ctx, BANK_META, META_RHO_POLY, 32)
        key_k = await self.host_read_bytes(ctx, BANK_META, META_K_POLY, 32)
        tr = await self.host_read_bytes(ctx, BANK_META, META_TR_POLY, 64)
        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        chunks = []
        for base, n, mode in ((KEYS_S1_BASE, p.l, s_mode), (KEYS_S2_BASE, p.k, s_mode), (KEYS_T0_BASE, p.k, MODE_W13)):
            for i in range(n):
                chunks.append(await self.packer_pack_poly(ctx, mode, 1, BANK_KEYS, base + i, p.sec_lvl_code))
        return rho + key_k + tr + b"".join(chunks)

    async def pack_sig(self, ctx: int, p: ref.MLDSAParams) -> bytes:
        c_tilde = await self.host_read_bytes(ctx, BANK_META, META_CTILDE_POLY, p.c_tilde_bytes)
        z_mode = MODE_W18 if p.sec_lvl_code == LVL_44 else MODE_W20
        z = [await self.packer_pack_poly(ctx, z_mode, 1, BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code)
             for j in range(p.l)]
        beats = self.hint_last[ctx]
        assert beats is not None, f"no ctx-{ctx} HINT_PACK burst captured"
        h = b"".join(w.to_bytes(8, "little") for w in beats)[: p.omega + p.k]
        assert len(h) == p.omega + p.k
        return c_tilde + b"".join(z) + h


# =============================================================================
# ACVP vector selection & job preparation helpers
# =============================================================================
_ACVP_CACHE: Dict[str, dict] = {}


def _acvp(name: str) -> dict:
    if name not in _ACVP_CACHE:
        _ACVP_CACHE[name] = json.loads((ACVP_DIR / name).read_text(encoding="utf-8"))
    return _ACVP_CACHE[name]


def _find_tc(name: str, tc_id: int) -> Tuple[dict, dict]:
    for g in _acvp(name)["testGroups"]:
        for tc in g["tests"]:
            if tc["tcId"] == tc_id:
                return g, tc
    raise KeyError(f"{name}: tcId {tc_id} not found")


@dataclass
class SignCase:
    p: ref.MLDSAParams
    sk: bytes
    rnd: bytes
    hedged: int
    msg: bytes
    ctx_str: bytes
    expected: bytes
    tag: str


@dataclass
class VerifyCase:
    p: ref.MLDSAParams
    pk: bytes
    sig: bytes
    msg: bytes
    ctx_str: bytes
    expected: bool
    tag: str


def siggen_case(tc_id: int) -> SignCase:
    """ACVP sigGen external/pure vector (Mu-Gen hashes ctx||msg in hardware)."""
    g, tc = _find_tc("ML-DSA-sigGen-FIPS204.json", tc_id)
    assert g["signatureInterface"] == "external" and g["preHash"] == "pure"
    hedged = 0 if g["deterministic"] else 1
    return SignCase(
        p=ref.get_params(g["parameterSet"]),
        sk=bytes.fromhex(tc["sk"]),
        rnd=bytes.fromhex(tc["rnd"]) if hedged else b"\x00" * 32,
        hedged=hedged,
        msg=bytes.fromhex(tc["message"]),
        ctx_str=bytes.fromhex(tc.get("context", "")),
        expected=bytes.fromhex(tc["signature"]),
        tag=f"sigGen tcId={tc_id} {g['parameterSet']} {'hedged' if hedged else 'det'}",
    )


def sigver_case(tc_id: int) -> VerifyCase:
    """ACVP sigVer external/pure vector."""
    g, tc = _find_tc("ML-DSA-sigVer-FIPS204.json", tc_id)
    assert g["signatureInterface"] == "external" and g["preHash"] == "pure"
    return VerifyCase(
        p=ref.get_params(g["parameterSet"]),
        pk=bytes.fromhex(tc["pk"]),
        sig=bytes.fromhex(tc["signature"]),
        msg=bytes.fromhex(tc["message"]),
        ctx_str=bytes.fromhex(tc.get("context", "")),
        expected=bool(tc["testPassed"]),
        tag=f"sigVer tcId={tc_id} {g['parameterSet']} ({tc.get('reason')})",
    )


def keygen_case(tc_id: int) -> Tuple[ref.MLDSAParams, bytes, bytes, bytes]:
    g, tc = _find_tc("ML-DSA-keyGen-FIPS204.json", tc_id)
    return ref.get_params(g["parameterSet"]), bytes.fromhex(tc["seed"]), bytes.fromhex(tc["pk"]), bytes.fromhex(tc["sk"])


async def prep_sign(drv: DualCoreDriver, ctx: int, case: SignCase, load_sk: bool = True) -> int:
    """Load sk (+rnd) into ctx and hash ctx||msg through Mu-Gen. Returns mu_done cycle."""
    if load_sk:
        await drv.unpack_sk(ctx, case.sk, case.p)
    if case.hedged:
        await drv.host_write_bytes(ctx, BANK_META, META_RND_POLY, case.rnd)
    return await drv.stream_mu_gen(ctx, case.ctx_str + case.msg, ext_mu_mode=0, ctx_len=len(case.ctx_str))


async def prep_verify(drv: DualCoreDriver, ctx: int, case: VerifyCase) -> Dict[str, int]:
    """Unpack pk/sig, HINT_UNPACK, HASH_TR and Mu-Gen for Verify. Returns step cycles."""
    hint_fail, tr_cycle = await drv.unpack_pk_sig(ctx, case.pk, case.sig, case.p)
    mu_cycle = await drv.stream_mu_gen(ctx, case.ctx_str + case.msg, ext_mu_mode=0, ctx_len=len(case.ctx_str))
    return {"hint_fail": hint_fail, "hash_tr": tr_cycle, "mu_done": mu_cycle}


def check_sign(case: SignCase, sig: bytes, where: str) -> None:
    assert sig == case.expected, f"{where}: {case.tag} signature mismatch"


def check_verify(case: VerifyCase, res: JobResult, hint_fail: int, where: str) -> None:
    got = (hint_fail == 0) and bool(res.done.verify_valid)
    assert got is case.expected, f"{where}: {case.tag} verify_valid={got} expected={case.expected}"


def _log_metrics(name: str, data: dict) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    (LOG_DIR / f"s2_11_dual_ctx_{name}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


# =============================================================================
# Cocotb Tests
# =============================================================================
@cocotb.test()
async def cocotb_dual_ctx_sign_verify_concurrent(dut):
    """Same-cycle Sign (ctx A) + Verify (ctx B): all levels, both roles, mixed levels."""
    drv = DualCoreDriver(dut)
    await drv.reset()
    metrics: Dict[str, dict] = {}

    # (sign ctx, sigGen tcId, sigVer tcId, solo baseline?)
    pairs = [
        (0, 32, 32, True),    # ML-DSA-65 det Sign  || ML-DSA-65 Verify (valid)
        (1, 61, 2, False),    # ML-DSA-87 det Sign  || ML-DSA-44 Verify (modified z)
        (0, 182, 62, False),  # ML-DSA-44 hedged    || ML-DSA-87 Verify (modified hint)
    ]
    for sctx, sg_id, sv_id, solo in pairs:
        vctx = 1 - sctx
        sc = siggen_case(sg_id)
        vc = sigver_case(sv_id)
        key = f"sign{sg_id}_ctx{sctx}__verify{sv_id}_ctx{vctx}"
        m: Dict[str, int] = {}

        solo_sig = None
        if solo:
            # Single-context baselines: cold-A first, then warm-A (the concurrent run
            # below is warm-A on both contexts, so it is compared to warm-A solo runs)
            for phase in ("cold", "warm"):
                await prep_sign(drv, sctx, sc)
                s_res = await drv.run_job(sctx, OP_SIGN, sc.p.sec_lvl_code, sc.hedged)
                solo_sig = await drv.pack_sig(sctx, sc.p)
                check_sign(sc, solo_sig, f"solo-{phase}")
                vp = await prep_verify(drv, vctx, vc)
                v_res = await drv.run_job(vctx, OP_VERIFY, vc.p.sec_lvl_code)
                check_verify(vc, v_res, vp["hint_fail"], f"solo-{phase}")
                exp_hit = 1 if phase == "warm" else 0
                assert s_res.done.cache_hit == exp_hit and v_res.done.cache_hit == exp_hit
                m.update({f"solo_{phase}_sign_cyc": s_res.cycles, f"solo_{phase}_verify_cyc": v_res.cycles,
                          "solo_kappa": s_res.done.kappa})

        # Prepare both contexts, then launch Sign and Verify in the same cycle
        await prep_sign(drv, sctx, sc, load_sk=True)
        vp = await prep_verify(drv, vctx, vc)
        busy0 = drv.both_busy_cycles
        start = await drv.start_jobs([(sctx, OP_SIGN, sc.p.sec_lvl_code, sc.hedged),
                                      (vctx, OP_VERIFY, vc.p.sec_lvl_code, 0)])
        s_res, v_res = (await drv.wait_done(sctx, start, OP_SIGN), await drv.wait_done(vctx, start, OP_VERIFY))
        overlap = drv.both_busy_cycles - busy0
        sig = await drv.pack_sig(sctx, sc.p)
        check_sign(sc, sig, "concurrent")
        check_verify(vc, v_res, vp["hint_fail"], "concurrent")
        assert overlap > 0, f"{key}: contexts never busy simultaneously"
        makespan = max(s_res.done.cycle, v_res.done.cycle) - start
        m.update(conc_sign_cyc=s_res.cycles, conc_verify_cyc=v_res.cycles, makespan=makespan,
                 both_busy=overlap, kappa=s_res.done.kappa)
        if solo:
            assert sig == solo_sig
            assert s_res.done.kappa == m["solo_kappa"], "kappa must not depend on interleaving"
            assert s_res.done.cache_hit == 1 and v_res.done.cache_hit == 1, "warm-A hits while both busy"
            serial = m["solo_warm_sign_cyc"] + m["solo_warm_verify_cyc"]
            assert makespan < serial, f"{key}: concurrent makespan {makespan} >= serialized warm-A {serial}"
            m["speedup_x1000"] = (1000 * serial) // makespan
        dut._log.info(f"{key}: {m}")
        metrics[key] = m
    _log_metrics("sign_verify", metrics)


@cocotb.test()
async def cocotb_dual_ctx_mugen_interleave(dut):
    """Host prepares ctx B (unpack, HINT_UNPACK, HASH_TR, Mu-Gen) and runs Verify while ctx A signs."""
    drv = DualCoreDriver(dut)
    await drv.reset()
    metrics: Dict[str, dict] = {}

    # (sign ctx, sigGen tcId (hedged), sigVer tcId)
    for sctx, sg_id, sv_id in ((0, 211, 33), (1, 242, 63)):
        vctx = 1 - sctx
        sc = siggen_case(sg_id)
        vc = sigver_case(sv_id)
        key = f"sign{sg_id}_ctx{sctx}__mugen_verify{sv_id}_ctx{vctx}"
        m: Dict[str, int] = {}

        for rnd_i, warm in enumerate((False, True)):
            await prep_sign(drv, sctx, sc, load_sk=not warm)
            s_start = await drv.start_jobs([(sctx, OP_SIGN, sc.p.sec_lvl_code, sc.hedged)])

            # Entire Verify preparation + launch for ctx B while ctx A is signing
            vp = await prep_verify(drv, vctx, vc)
            assert drv.ctx_busy(sctx), f"{key}: ctx {sctx} Sign finished before ctx {vctx} prep (no interleave)"
            assert vp["hash_tr"] > s_start and vp["mu_done"] > s_start
            v_start = await drv.start_jobs([(vctx, OP_VERIFY, vc.p.sec_lvl_code, 0)])
            v_res = await drv.wait_done(vctx, v_start, OP_VERIFY)
            s_res = await drv.wait_done(sctx, s_start, OP_SIGN)
            assert v_start < s_res.done.cycle, f"{key}: Verify started after Sign completed"

            sig = await drv.pack_sig(sctx, sc.p)
            check_sign(sc, sig, f"round{rnd_i}")
            check_verify(vc, v_res, vp["hint_fail"], f"round{rnd_i}")
            exp_hit = 1 if warm else 0
            assert s_res.done.cache_hit == exp_hit, f"{key} round{rnd_i}: ctx {sctx} cache_hit={s_res.done.cache_hit}"
            assert v_res.done.cache_hit == exp_hit, f"{key} round{rnd_i}: ctx {vctx} cache_hit={v_res.done.cache_hit}"
            assert int(dut.rho_tag_valid_vec.value) == CTX_MASK
            m[f"r{rnd_i}_sign_cyc"] = s_res.cycles
            m[f"r{rnd_i}_verify_cyc"] = v_res.cycles
            m[f"r{rnd_i}_prep_cyc"] = v_start - s_start
            m[f"r{rnd_i}_mu_done_rel"] = vp["mu_done"] - s_start
            m[f"r{rnd_i}_hash_tr_rel"] = vp["hash_tr"] - s_start
        m["host_k1_cmd_hs"] = drv.host_cmd_hs["k1"]
        m["host_aux_cmd_hs"] = drv.host_cmd_hs["aux"]
        assert not drv.mux_violations, f"{key}: host/arbiter mux handshake mismatches {drv.mux_violations[:4]}"
        dut._log.info(f"{key}: {m}")
        metrics[key] = m
    _log_metrics("mugen_interleave", metrics)


@cocotb.test()
async def cocotb_dual_ctx_host_engine_storm(dut):
    """Back-to-back host HASH_TR (Keccak-1) and HINT_UNPACK (Aux) on ctx B for the whole
    of a ctx A Sign: stresses the shared-engine host/arbiter command muxes (the engine
    re-arms in its done cycle while the other source has a command waiting)."""
    drv = DualCoreDriver(dut)
    await drv.reset()
    metrics: Dict[str, dict] = {}

    # (sign ctx, sigGen tcId, sigVer tcId)
    for sctx, sg_id, sv_id in ((0, 32, 32), (1, 211, 2)):
        vctx = 1 - sctx
        sc = siggen_case(sg_id)
        vc = sigver_case(sv_id)
        vp = vc.p
        key = f"sign{sg_id}_ctx{sctx}__storm_verify{sv_id}_ctx{vctx}"
        hint_bytes = vc.sig[vp.c_tilde_bytes + vp.l * 32 * vp.gamma1_bits:]
        k1_base, aux_base = drv.host_cmd_hs["k1"], drv.host_cmd_hs["aux"]

        await prep_sign(drv, sctx, sc)
        hint_fail, _ = await drv.unpack_pk_sig(vctx, vc.pk, vc.sig, vp)
        s_start = await drv.start_jobs([(sctx, OP_SIGN, sc.p.sec_lvl_code, sc.hedged)])

        async def k1_storm() -> int:
            n, gap = 0, 0
            while not drv.done_evt[sctx].is_set():
                await drv.run_hash_tr(vctx, vp.sec_lvl_code)
                n += 1
                for _ in range(gap):
                    await RisingEdge(drv.clk)
                gap = (gap + 1) % 4
            return n

        async def aux_storm() -> int:
            n, gap = 0, 0
            while not drv.done_evt[sctx].is_set():
                hf = await drv.run_hint_unpack(vctx, hint_bytes, vp.sec_lvl_code)
                assert hf == hint_fail, f"{key}: HINT_UNPACK poly_fail changed under contention"
                n += 1
                for _ in range(gap):
                    await RisingEdge(drv.clk)
                gap = (gap + 1) % 3
            return n

        k1_task = cocotb.start_soon(k1_storm())
        aux_task = cocotb.start_soon(aux_storm())
        s_res = await drv.wait_done(sctx, s_start, OP_SIGN)
        n_tr = await k1_task
        n_hu = await aux_task
        assert n_tr >= 2 and n_hu >= 2, f"{key}: storm too short (HASH_TR {n_tr}, HINT_UNPACK {n_hu})"
        assert not drv.mux_violations, f"{key}: host/arbiter mux handshake mismatches {drv.mux_violations[:4]}"
        check_sign(sc, await drv.pack_sig(sctx, sc.p), key)

        # ctx B finishes its Verify with the stormed tr / hint polys
        await drv.stream_mu_gen(vctx, vc.ctx_str + vc.msg, ext_mu_mode=0, ctx_len=len(vc.ctx_str))
        v_res = await drv.run_job(vctx, OP_VERIFY, vp.sec_lvl_code)
        check_verify(vc, v_res, hint_fail, key)
        m = {
            "sign_cyc": s_res.cycles,
            "kappa": s_res.done.kappa,
            "hash_tr_cmds": n_tr,
            "hint_unpack_cmds": n_hu,
            "host_k1_cmd_hs": drv.host_cmd_hs["k1"] - k1_base,
            "host_aux_cmd_hs": drv.host_cmd_hs["aux"] - aux_base,
        }
        dut._log.info(f"{key}: {m}")
        metrics[key] = m
    _log_metrics("host_engine_storm", metrics)


@cocotb.test()
async def cocotb_dual_ctx_keygen_rho_isolation(dut):
    """Concurrent KeyGen (cold/warm/swapped), concurrent Sign+Sign, Sign || cold KeyGen-87."""
    drv = DualCoreDriver(dut)
    await drv.reset()
    metrics: Dict[str, int] = {}

    kg = [keygen_case(1), keygen_case(2)]  # two ML-DSA-44 keys (distinct rho)
    p44 = kg[0][0]

    async def keygen_both(order: Sequence[int], exp_hit: int, label: str) -> None:
        for c in range(NUM_CTX):
            await drv.host_write_bytes(c, BANK_META, META_XI_POLY, kg[order[c]][1])
        start = await drv.start_jobs([(c, OP_KEYGEN, LVL_44, 0) for c in range(NUM_CTX)])
        res = [await drv.wait_done(c, start, OP_KEYGEN) for c in range(NUM_CTX)]
        for c in range(NUM_CTX):
            assert res[c].done.cache_hit == exp_hit, f"{label}: ctx {c} cache_hit={res[c].done.cache_hit}"
            assert await drv.pack_pk(c, p44) == kg[order[c]][2], f"{label}: ctx {c} pk mismatch"
            assert await drv.pack_sk(c, p44) == kg[order[c]][3], f"{label}: ctx {c} sk mismatch"
            metrics[f"{label}_ctx{c}_cyc"] = res[c].cycles
        assert int(dut.rho_tag_valid_vec.value) == CTX_MASK

    await keygen_both((0, 1), 0, "kg_cold")
    await keygen_both((0, 1), 1, "kg_warm")     # both hit while the other context is busy
    await keygen_both((1, 0), 0, "kg_swapped")  # no cross-context rho_tag hits

    # Concurrent warm Sign + Sign (golden FIPS 204 reference signatures)
    msgs = [b"S2_11 dual-context Sign on ctx 0", b"S2_11 dual-context Sign on ctx 1 (other key)"]
    ctx_strs = [b"ctx0", b"mcsa-s2-11"]
    for c in range(NUM_CTX):
        await drv.stream_mu_gen(c, ctx_strs[c] + msgs[c], ext_mu_mode=0, ctx_len=len(ctx_strs[c]))
    start = await drv.start_jobs([(c, OP_SIGN, LVL_44, 0) for c in range(NUM_CTX)])
    res = [await drv.wait_done(c, start, OP_SIGN) for c in range(NUM_CTX)]
    order = (1, 0)
    for c in range(NUM_CTX):
        assert res[c].done.cache_hit == 1
        sig = await drv.pack_sig(c, p44)
        exp = ref.sign(kg[order[c]][3], msgs[c], p44, ctx=ctx_strs[c], deterministic=True)
        assert sig == exp, f"Sign+Sign: ctx {c} signature mismatch"
        metrics[f"sign_sign_ctx{c}_cyc"] = res[c].cycles

    # ctx 0 warm Sign || ctx 1 cold ML-DSA-87 KeyGen (K0 ExpandA vs Sign engines)
    p87, xi87, pk87, sk87 = keygen_case(51)
    msg = b"Sign concurrent with a cold ML-DSA-87 KeyGen"
    await drv.stream_mu_gen(0, msg, ext_mu_mode=0, ctx_len=0)
    await drv.host_write_bytes(1, BANK_META, META_XI_POLY, xi87)
    start = await drv.start_jobs([(0, OP_SIGN, LVL_44, 0), (1, OP_KEYGEN, LVL_87, 0)])
    s_res = await drv.wait_done(0, start, OP_SIGN)
    k_res = await drv.wait_done(1, start, OP_KEYGEN)
    assert s_res.done.cache_hit == 1 and k_res.done.cache_hit == 0
    assert await drv.pack_sig(0, p44) == ref.sign(kg[1][3], msg, p44, ctx=b"", deterministic=True)
    assert await drv.pack_pk(1, p87) == pk87
    assert await drv.pack_sk(1, p87) == sk87
    metrics.update(sign44_vs_kg87_sign_cyc=s_res.cycles, sign44_vs_kg87_kg_cyc=k_res.cycles,
                   both_busy_total=drv.both_busy_cycles)
    dut._log.info(f"keygen_rho_isolation: {metrics}")
    _log_metrics("keygen_rho", metrics)


# =============================================================================
# Directed ctx_mem_pool NUM_CTX=2 check (tb_dual_ctx_pool_wrap: LOC_PORT lanes +
# per-context rho_tag directory lanes, generic untrusted / non-pre-sliced decode)
# =============================================================================
@cocotb.test()
async def cocotb_pool_loc_rho_lanes(dut):
    """Same-cycle slice-local lanes, sandbox sink, 2-cycle latency, simultaneous rho updates."""
    import random

    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    rng = random.Random(20261224)
    clk = dut.clk_sys
    lanes = ("l0", "l1")

    def sig(lane: str, name: str):
        return getattr(dut, f"{lane}_{name}")

    def idle_lane(lane: str) -> None:
        for n in ("req_valid", "we", "ctx_id", "bank_id", "poly_idx", "word_idx", "wdata"):
            sig(lane, n).value = 0

    def drive(lane: str, valid: int, we: int, ctx: int, bank: int, poly: int, word: int, wdata: int = 0) -> None:
        sig(lane, "req_valid").value = valid
        sig(lane, "we").value = we
        sig(lane, "ctx_id").value = ctx
        sig(lane, "bank_id").value = bank
        sig(lane, "poly_idx").value = poly
        sig(lane, "word_idx").value = word
        sig(lane, "wdata").value = wdata

    def drive_host(valid: int, we: int, ctx: int, bank: int, poly: int, word: int, wdata: int = 0) -> None:
        dut.h_req_valid.value = valid
        dut.h_we.value = we
        dut.h_ctx_id.value = ctx
        dut.h_bank_id.value = bank
        dut.h_poly_idx.value = poly
        dut.h_word_idx.value = word
        dut.h_wdata.value = wdata

    dut.rst_n.value = 0
    dut.soft_reset.value = 0
    drive_host(0, 0, 0, 0, 0, 0)
    for ln in lanes:
        idle_lane(ln)
    for r in ("r0", "r1"):
        for n in ("chk_ctx_id", "chk_val", "chk_lvl", "upd_valid", "upd_ctx_id", "upd_val", "upd_lvl"):
            getattr(dut, f"{r}_{n}").value = 0
    dut.rho_inv_valid.value = 0
    dut.rho_inv_ctx_id.value = 0
    for _ in range(4):
        await RisingEdge(clk)
    dut.rst_n.value = 1
    await RisingEdge(clk)

    async def edge_check_inert() -> None:
        await RisingEdge(clk)
        assert int(dut.p1_req_ready.value) == 1 and int(dut.p1_rvalid.value) == 0, "LOC_PORT mem_* slot not inert"

    # 1. Same-cycle writes: lane c -> context c, identical bank/poly/word (no contention)
    vals = [rng.getrandbits(184) for _ in range(2)]
    for c, ln in enumerate(lanes):
        drive(ln, 1, 1, c, BANK_META, 3, 5, vals[c])
    await edge_check_inert()
    assert int(dut.l0_req_ready.value) == 1 and int(dut.l1_req_ready.value) == 1, "lanes must not contend"
    for ln in lanes:
        idle_lane(ln)
    await edge_check_inert()

    # 2. Same-cycle reads: deterministic 2-cycle latency, per-context data
    for c, ln in enumerate(lanes):
        drive(ln, 1, 0, c, BANK_META, 3, 5)
    await edge_check_inert()
    assert int(dut.l0_req_ready.value) == 1 and int(dut.l1_req_ready.value) == 1
    for ln in lanes:
        idle_lane(ln)
    await edge_check_inert()
    assert int(dut.l0_rvalid.value) == 0 and int(dut.l1_rvalid.value) == 0, "rvalid earlier than 2 cycles"
    await edge_check_inert()
    assert int(dut.l0_rvalid.value) == 1 and int(dut.l1_rvalid.value) == 1
    assert int(dut.l0_rdata.value) == vals[0] and int(dut.l1_rdata.value) == vals[1], "context sandbox broken"

    # 3. Shared host port sees the same per-context words; host write to ctx 0 KEYS
    drive_host(1, 0, 1, BANK_META, 3, 5)
    await edge_check_inert()
    assert int(dut.h_req_ready.value) == 1
    drive_host(0, 0, 0, 0, 0, 0)
    await edge_check_inert()
    await edge_check_inert()
    assert int(dut.h_rvalid.value) == 1 and int(dut.h_rdata.value) == vals[1]

    # 4. Host + lane 0 on the same (ctx 0, slice 3): RR contention, 1 grant/cycle, exact latency
    key_word = rng.getrandbits(184)
    drive_host(1, 1, 0, BANK_KEYS, 2, 1, key_word)
    await edge_check_inert()
    drive_host(0, 0, 0, 0, 0, 0)
    pend = {"h", "l0"}
    got: Dict[str, int] = {}
    pipe: List[set] = [set(), set()]
    for _ in range(8):
        if "h" in pend:
            drive_host(1, 0, 0, BANK_KEYS, 2, 1)
        else:
            drive_host(0, 0, 0, 0, 0, 0)
        if "l0" in pend:
            drive("l0", 1, 0, 0, BANK_META, 3, 5)
        else:
            idle_lane("l0")
        await edge_check_inert()
        acc = set()
        if "h" in pend and int(dut.h_req_ready.value):
            acc.add("h")
        if "l0" in pend and int(dut.l0_req_ready.value):
            acc.add("l0")
        assert len(acc) <= 1, "same (ctx, slice) granted twice in one cycle"
        due = pipe.pop(0)
        assert (int(dut.h_rvalid.value) == 1) == ("h" in due)
        assert (int(dut.l0_rvalid.value) == 1) == ("l0" in due)
        if "h" in due:
            got["h"] = int(dut.h_rdata.value)
        if "l0" in due:
            got["l0"] = int(dut.l0_rdata.value)
        pend -= acc
        pipe.append(acc)
    assert not pend and got == {"h": key_word, "l0": vals[0]}

    # Host on ctx 1 + lane 0 on ctx 0 (same slice id): different arbiters, both granted
    drive_host(1, 0, 1, BANK_META, 3, 5)
    drive("l0", 1, 0, 0, BANK_META, 3, 5)
    await edge_check_inert()
    assert int(dut.h_req_ready.value) == 1 and int(dut.l0_req_ready.value) == 1
    drive_host(0, 0, 0, 0, 0, 0)
    idle_lane("l0")
    await edge_check_inert()
    await edge_check_inert()
    assert int(dut.h_rdata.value) == vals[1] and int(dut.l0_rdata.value) == vals[0]

    # 5. Sandbox: lane 0 claiming ctx 1 is safe-sunk (no write); lane 1 claiming ctx 0
    #    reads zero with deterministic latency
    drive("l0", 1, 1, 1, BANK_META, 3, 5, rng.getrandbits(184))
    drive("l1", 1, 0, 0, BANK_META, 3, 5)
    await edge_check_inert()
    assert int(dut.l0_req_ready.value) == 1 and int(dut.l1_req_ready.value) == 1
    idle_lane("l0")
    idle_lane("l1")
    await edge_check_inert()
    await edge_check_inert()
    assert int(dut.l1_rvalid.value) == 1 and int(dut.l1_rdata.value) == 0, "out-of-sandbox read leaked data"
    for c, ln in enumerate(lanes):
        drive(ln, 1, 0, c, BANK_META, 3, 5)
    await edge_check_inert()
    for ln in lanes:
        idle_lane(ln)
    await edge_check_inert()
    await edge_check_inert()
    assert int(dut.l0_rdata.value) == vals[0] and int(dut.l1_rdata.value) == vals[1], "sandboxed write landed"

    # 6. soft_reset[1] squashes lane 1's in-flight read only
    for c, ln in enumerate(lanes):
        drive(ln, 1, 0, c, BANK_META, 3, 5)
    await edge_check_inert()
    for ln in lanes:
        idle_lane(ln)
    dut.soft_reset.value = 0b10
    await edge_check_inert()
    dut.soft_reset.value = 0
    await edge_check_inert()
    assert int(dut.l0_rvalid.value) == 1 and int(dut.l1_rvalid.value) == 0

    # 7. Per-context rho_tag lanes: simultaneous updates + concurrent checks (Rank 4.1)
    rho_a = keygen_case(1)[2][:32]
    rho_b = keygen_case(26)[2][:32]
    ra, rb = int.from_bytes(rho_a, "little"), int.from_bytes(rho_b, "little")
    dut.r0_upd_valid.value = 1
    dut.r0_upd_ctx_id.value = 0
    dut.r0_upd_val.value = ra
    dut.r0_upd_lvl.value = LVL_65
    dut.r1_upd_valid.value = 1
    dut.r1_upd_ctx_id.value = 1
    dut.r1_upd_val.value = rb
    dut.r1_upd_lvl.value = LVL_87
    await edge_check_inert()
    dut.r0_upd_valid.value = 0
    dut.r1_upd_valid.value = 0
    dut.r0_chk_ctx_id.value = 0
    dut.r0_chk_val.value = ra
    dut.r0_chk_lvl.value = LVL_65
    dut.r1_chk_ctx_id.value = 1
    dut.r1_chk_val.value = rb
    dut.r1_chk_lvl.value = LVL_87
    await edge_check_inert()
    assert int(dut.rho_tag_valid_vec.value) == 0b11, "simultaneous rho updates dropped"
    assert int(dut.r0_hit.value) == 1 and int(dut.r1_hit.value) == 1, "concurrent per-context checks must both hit"

    dut.r0_chk_val.value = rb  # cross-context value -> miss
    dut.r0_chk_lvl.value = LVL_87
    dut.r1_chk_ctx_id.value = 0  # out-of-sandbox check -> miss
    await edge_check_inert()
    assert int(dut.r0_hit.value) == 0 and int(dut.r1_hit.value) == 0

    dut.r0_upd_valid.value = 1  # out-of-sandbox update -> ignored
    dut.r0_upd_ctx_id.value = 1
    dut.r0_upd_val.value = rb
    dut.r0_upd_lvl.value = LVL_87
    await edge_check_inert()
    dut.r0_upd_valid.value = 0
    dut.r0_chk_val.value = ra
    dut.r0_chk_lvl.value = LVL_65
    dut.r1_chk_ctx_id.value = 1
    await edge_check_inert()
    assert int(dut.r0_hit.value) == 1 and int(dut.r1_hit.value) == 1, "sandboxed rho update landed"

    # MAT_A write through lane 1 invalidates context 1's tag only
    drive("l1", 1, 1, 1, 0, 0, 0, rng.getrandbits(184))  # BANK_MAT_A = 0
    await edge_check_inert()
    idle_lane("l1")
    await edge_check_inert()
    assert int(dut.rho_tag_valid_vec.value) == 0b01
    assert int(dut.r0_hit.value) == 1 and int(dut.r1_hit.value) == 0


# =============================================================================
# Pytest Entrypoints (Strict Verilator Lint + Parallel Dual-Context Simulation)
# =============================================================================
SIM_NAME = "s2_11_dual_ctx"
POOL_SIM_NAME = "s2_11_dual_ctx_pool"
POOL_TESTCASE = "cocotb_pool_loc_rho_lanes"
TESTCASES = [
    "cocotb_dual_ctx_sign_verify_concurrent",
    "cocotb_dual_ctx_mugen_interleave",
    "cocotb_dual_ctx_host_engine_storm",
    "cocotb_dual_ctx_keygen_rho_isolation",
]


def _lint_ctx2() -> None:
    subprocess.run(
        [
            "verilator", "--lint-only", "-Wall", "-Wno-DECLFILENAME", "--sv",
            f"-I{REPO_ROOT / 'rtl' / 'pkg'}", f"-I{REPO_ROOT / 'rtl' / 'core'}",
            f"-GNUM_CTX={NUM_CTX}", "--top-module", "mcsa_core",
            *[str(s) for s in t12._rtl_sources()],
        ],
        check=True,
        cwd=REPO_ROOT,
    )


def _pool_sources() -> List[Path]:
    return [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv",
        REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv",
        REPO_ROOT / "tb" / "integration" / "tb_dual_ctx_pool_wrap.sv",
    ]


def _build_sim(sim_name: str = SIM_NAME, top: str = "mcsa_core",
               sources: Optional[List[Path]] = None, params: Optional[Dict[str, int]] = None) -> Tuple[Path, Path, bool]:
    import cocotb.config

    sources = t12._rtl_sources() if sources is None else sources
    params = {"NUM_CTX": NUM_CTX} if params is None else params
    sim_build = REPO_ROOT / "sim_build" / sim_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"
    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(t12._VERILATOR_4038_MAIN, encoding="utf-8")
    libs_dir = cocotb.config.libs_dir
    exe_path = sim_build / sim_name
    cmd = [
        "verilator", "-cc", "--exe", "-O3",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", top,
        *[f"-G{k}={v}" for k, v in params.items()],
        "--vpi", "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", sim_name,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}", f"-I{REPO_ROOT / 'rtl' / 'core'}",
        *(["--trace"] if dump_wave else []),
        str(main_cpp),
        *[str(s) for s in sources],
    ]
    subprocess.run(cmd, check=True, cwd=sim_build)
    for stale in sim_build.glob("*.a"):  # verilated.mk appends to Vtop__ALL.a (ar -cr)
        stale.unlink()
    subprocess.run(
        ["make", "-j8", "-C", str(sim_build), "-f", "Vtop.mk", f"VM_TRACE={int(dump_wave)}", "OPT_FAST=-O2"],
        check=True,
    )
    return sim_build, exe_path, dump_wave


def _run_case(sim_build: Path, exe_path: Path, dump_wave: bool, testcase: str) -> None:
    env = os.environ.copy()
    env["MODULE"] = "tb.integration.test_dual_ctx_interleave"
    env["TESTCASE"] = testcase
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    results_path = sim_build / f"results_{testcase}.xml"
    if results_path.exists():
        results_path.unlink()  # never accept a stale results file
    env["COCOTB_RESULTS_FILE"] = str(results_path)
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{testcase}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)
    assert results_path.exists(), f"{testcase}: simulation produced no results file"
    root = ET.fromstring(results_path.read_text(encoding="utf-8"))
    cases = root.findall(".//testcase")
    assert [c.get("name") for c in cases] == [testcase], f"{testcase}: unexpected testcases {cases}"
    failures = root.findall(".//failure") + root.findall(".//error")
    assert not failures, results_path.read_text(encoding="utf-8")


def test_s2_11_dual_ctx_lint() -> None:
    _lint_ctx2()


def test_s2_11_dual_ctx_interleave() -> None:
    _lint_ctx2()
    with ThreadPoolExecutor(max_workers=2) as pool:
        core_f = pool.submit(_build_sim)
        pool_f = pool.submit(_build_sim, POOL_SIM_NAME, "tb_dual_ctx_pool_wrap", _pool_sources(), {"NUM_CTX": NUM_CTX})
        core_build, pool_build = core_f.result(), pool_f.result()
    runs = [(core_build, tc) for tc in TESTCASES] + [(pool_build, POOL_TESTCASE)]
    workers = 1 if core_build[2] else len(runs)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_run_case, b[0], b[1], b[2], tc) for b, tc in runs]
        for fut in futs:
            fut.result()
