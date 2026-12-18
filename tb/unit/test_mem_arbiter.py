#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T09_CTX_MEM_AND_ARBITER.

Verifies:
  1. ctx_mem_pool (NUM_CTX=1, NUM_PORTS=1):
     - All 8 mem_bank_e banks (BANK_MAT_A..BANK_META) with real FIPS 204 hex dumps
       from golden/vectors/dumps/ (ML-DSA-44/65/87) — zero cross-bank aliasing.
     - Exact deterministic 2-cycle BRAM read latency & full-rate 32-word streaming.
     - Write-followed-by-read hazard accuracy and invalid-address sandboxing.
     - 256-bit rho_tag Matrix-A cache hit/miss, sec_lvl matching, explicit
       invalidation, and automatic invalidation on BANK_MAT_A writes.
  2. ctx_mem_pool (NUM_CTX=2, NUM_PORTS=4):
     - Context sandboxing ({ctx_id, local_addr}) across identical bank/poly/word.
     - Parallel zero-stall multi-port access across distinct BRAM slices.
     - Round-robin arbitration and 2-cycle latency preservation under same-slice contention.
     - Per-context independent rho_tag tracking.
  3. engine_arbiter (NUM_CTX=1, NUM_ENG=1):
     - Zero-cycle combinational wire pass-through on command, sideband, and done buses.
  4. engine_arbiter (NUM_CTX=4, NUM_ENG=3):
     - Non-blocking OOO scheduling, round-robin fairness, out-of-order completion.
     - Lossless done/poly_fail_flag delivery on simultaneous multi-engine completions
       for the same context.
"""

from __future__ import annotations

import os
import random
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge, Timer

REPO_ROOT = Path(__file__).resolve().parents[2]
DUMPS_DIR = REPO_ROOT / "golden" / "vectors" / "dumps"

# Bank IDs matching mcsa_pkg::mem_bank_e
BANK_MAT_A = 0
BANK_Y_PING = 1
BANK_Y_PONG = 2
BANK_W_PING = 3
BANK_W_PONG = 4
BANK_KEYS = 5
BANK_SCRATCH = 6
BANK_META = 7

LVL_44 = 0
LVL_65 = 1
LVL_87 = 2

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

    VerilatedVpi::callCbs(cbEndOfSimulation);
    top->final();
#if VM_TRACE
    if (traceOn) tfp->close();
#endif
    return 0;
}
"""


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32, f"Expected 32 words in {path}, got {len(lines)}"
    return [int(ln, 16) for ln in lines]


def _load_hex_bytes_le_256(path: Path) -> int:
    raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
    assert len(raw) == 32
    return int.from_bytes(raw, "little")


def _pack_lanes(vals: List[int], width: int) -> int:
    mask = (1 << width) - 1
    out = 0
    for i, v in enumerate(vals):
        out |= (v & mask) << (i * width)
    return out


def _unpack_lane(val: int, idx: int, width: int) -> int:
    return (val >> (idx * width)) & ((1 << width) - 1)


# =============================================================================
# Test Suite 1: ctx_mem_pool (NUM_CTX=1, NUM_PORTS=1)
# =============================================================================
async def _reset_mem_pool(dut, four_port: bool = False) -> None:
    dut.rst_n.value = 0
    dut.mem_req_valid.value = 0
    dut.mem_we.value = 0
    dut.mem_ctx_id.value = 0
    dut.mem_bank_id.value = 0
    dut.mem_poly_idx.value = 0
    dut.mem_word_idx.value = 0
    if four_port:
        dut.p0_wdata.value = 0
        dut.p1_wdata.value = 0
        dut.p2_wdata.value = 0
        dut.p3_wdata.value = 0
    else:
        dut.mem_wdata.value = 0
    dut.rho_chk_ctx_id.value = 0
    dut.rho_chk_val.value = 0
    dut.rho_chk_lvl.value = 0
    dut.rho_upd_valid.value = 0
    dut.rho_upd_ctx_id.value = 0
    dut.rho_upd_val.value = 0
    dut.rho_upd_lvl.value = 0
    dut.rho_inv_valid.value = 0
    dut.rho_inv_ctx_id.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _write_word_1p(dut, ctx: int, bank: int, poly: int, word: int, data: int) -> None:
    dut.mem_req_valid.value = 1
    dut.mem_we.value = 1
    dut.mem_ctx_id.value = ctx
    dut.mem_bank_id.value = bank
    dut.mem_poly_idx.value = poly
    dut.mem_word_idx.value = word
    dut.mem_wdata.value = data
    await RisingEdge(dut.clk_sys)
    while int(dut.mem_req_ready.value) == 0:
        await RisingEdge(dut.clk_sys)
    dut.mem_req_valid.value = 0
    dut.mem_we.value = 0


async def _read_word_exact_2cyc_1p(dut, ctx: int, bank: int, poly: int, word: int) -> int:
    dut.mem_req_valid.value = 1
    dut.mem_we.value = 0
    dut.mem_ctx_id.value = ctx
    dut.mem_bank_id.value = bank
    dut.mem_poly_idx.value = poly
    dut.mem_word_idx.value = word
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_req_ready.value) == 1
    dut.mem_req_valid.value = 0

    # +1 cycle after acceptance: rvalid MUST still be 0
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0, "Expected 0 at cycle +1 (2-cycle BRAM read latency)"

    # +2 cycles after acceptance: rvalid MUST be 1 with data
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 1, "Expected rvalid=1 at cycle +2"
    val = int(dut.mem_rdata.value)

    # +3 cycles after acceptance: rvalid MUST return to 0
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0, "Expected rvalid=0 at cycle +3"
    return val


@cocotb.test()
async def cocotb_mem_pool_1x1_banks_latency_and_rho(dut):
    """Verify all 8 banks, 2-cycle BRAM latency, streaming, RAW, sandboxing, and rho_tag."""
    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    await _reset_mem_pool(dut)

    # Load golden ML-DSA-87 dump polynomials
    kg87 = DUMPS_DIR / "mldsa87" / "keygen"
    a_words = _load_words184_hex(kg87 / "A_hat_0_0_words.hex")
    s1_words = _load_words184_hex(kg87 / "s1_0_words.hex")
    s2_words = _load_words184_hex(kg87 / "s2_0_words.hex")
    t0_words = _load_words184_hex(kg87 / "t0_0_words.hex")
    t1_words = _load_words184_hex(kg87 / "t1_0_words.hex")
    rho87 = _load_hex_bytes_le_256(kg87 / "rho.hex")
    rho65 = _load_hex_bytes_le_256(DUMPS_DIR / "mldsa65" / "keygen" / "rho.hex")
    rho44 = _load_hex_bytes_le_256(DUMPS_DIR / "mldsa44" / "keygen" / "rho.hex")

    # 1. Exact 2-cycle latency check on single read after write
    await _write_word_1p(dut, 0, BANK_MAT_A, 0, 0, a_words[0])
    got = await _read_word_exact_2cyc_1p(dut, 0, BANK_MAT_A, 0, 0)
    assert got == a_words[0], f"Mismatch: {got:#x} != {a_words[0]:#x}"

    # 2. Write across all 8 banks at boundary poly indices without aliasing
    rng = random.Random(20409)
    expected: Dict[Tuple[int, int, int], int] = {}
    targets = [
        (BANK_MAT_A, 0, a_words),
        (BANK_MAT_A, 55, [w ^ 0x12345 for w in a_words]),
        (BANK_Y_PING, 0, s1_words),
        (BANK_Y_PING, 6, [w ^ 0x55555 for w in s1_words]),
        (BANK_Y_PONG, 0, s2_words),
        (BANK_Y_PONG, 6, [w ^ 0xAAAAA for w in s2_words]),
        (BANK_W_PING, 0, t0_words),
        (BANK_W_PING, 7, [w ^ 0x33333 for w in t0_words]),
        (BANK_W_PONG, 0, t1_words),
        (BANK_W_PONG, 7, [w ^ 0x77777 for w in t1_words]),
        (BANK_KEYS, 0, s1_words),
        (BANK_KEYS, 31, s2_words),
        (BANK_SCRATCH, 0, t0_words),
        (BANK_SCRATCH, 23, t1_words),
        (BANK_META, 0, [rho87 & WORD_MASK] + [rng.getrandbits(184) for _ in range(31)]),
        (BANK_META, 7, [rng.getrandbits(184) for _ in range(32)]),
    ]

    # Full-speed 32-word back-to-back streaming writes
    for bank, poly, words in targets:
        for w_idx, w_val in enumerate(words):
            expected[(bank, poly, w_idx)] = w_val
            dut.mem_req_valid.value = 1
            dut.mem_we.value = 1
            dut.mem_ctx_id.value = 0
            dut.mem_bank_id.value = bank
            dut.mem_poly_idx.value = poly
            dut.mem_word_idx.value = w_idx
            dut.mem_wdata.value = w_val
            await RisingEdge(dut.clk_sys)
            assert int(dut.mem_req_ready.value) == 1
    dut.mem_req_valid.value = 0
    dut.mem_we.value = 0
    await RisingEdge(dut.clk_sys)

    # Full-speed 32-word back-to-back streaming reads with 2-cycle pipeline check
    for bank, poly, words in targets:
        rx: List[int] = []
        for cyc in range(34):
            if cyc < 32:
                dut.mem_req_valid.value = 1
                dut.mem_we.value = 0
                dut.mem_ctx_id.value = 0
                dut.mem_bank_id.value = bank
                dut.mem_poly_idx.value = poly
                dut.mem_word_idx.value = cyc
            else:
                dut.mem_req_valid.value = 0
            await RisingEdge(dut.clk_sys)
            if cyc >= 2:
                assert int(dut.mem_rvalid.value) == 1, f"Dropped rvalid at bank={bank} poly={poly} cyc={cyc}"
                rx.append(int(dut.mem_rdata.value))
            else:
                assert int(dut.mem_rvalid.value) == 0
        assert rx == words, f"Streaming read mismatch for bank={bank}, poly={poly}"

    # 3. Back-to-back Write -> Read RAW hazard test (T write, T+1 read same address)
    sentinel = rng.getrandbits(184)
    dut.mem_req_valid.value = 1
    dut.mem_we.value = 1
    dut.mem_ctx_id.value = 0
    dut.mem_bank_id.value = BANK_SCRATCH
    dut.mem_poly_idx.value = 10
    dut.mem_word_idx.value = 5
    dut.mem_wdata.value = sentinel
    await RisingEdge(dut.clk_sys)

    dut.mem_req_valid.value = 1
    dut.mem_we.value = 0
    await RisingEdge(dut.clk_sys)
    dut.mem_req_valid.value = 0

    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 1
    assert int(dut.mem_rdata.value) == sentinel

    # 4. Out-of-range / invalid bank sandboxing
    await _write_word_1p(dut, 0, 8, 0, 0, (1 << 184) - 1)
    await _write_word_1p(dut, 0, BANK_SCRATCH, 24, 0, (1 << 184) - 1)
    inv_rd = await _read_word_exact_2cyc_1p(dut, 0, BANK_SCRATCH, 24, 0)
    assert inv_rd == 0, "Invalid address read must return 0"
    # Verify valid BANK_META[0][0] was untouched by out-of-range BANK_SCRATCH[24] write
    meta0 = await _read_word_exact_2cyc_1p(dut, 0, BANK_META, 0, 0)
    assert meta0 == expected[(BANK_META, 0, 0)], "Out-of-range write aliased BANK_META!"

    # 5. 256-bit rho_tag Matrix-A Cache tests
    assert int(dut.rho_tag_valid_vec.value) == 0
    dut.rho_chk_ctx_id.value = 0
    dut.rho_chk_val.value = rho87
    dut.rho_chk_lvl.value = LVL_87
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 0

    # Commit rho87 / LVL_87
    dut.rho_upd_valid.value = 1
    dut.rho_upd_ctx_id.value = 0
    dut.rho_upd_val.value = rho87
    dut.rho_upd_lvl.value = LVL_87
    await RisingEdge(dut.clk_sys)
    dut.rho_upd_valid.value = 0
    await Timer(1, units="ns")
    assert int(dut.rho_tag_valid_vec.value) == 1
    assert int(dut.rho_cache_hit.value) == 1

    # Different sec_lvl must miss
    dut.rho_chk_lvl.value = LVL_65
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 0

    # 1-bit difference in rho must miss
    dut.rho_chk_lvl.value = LVL_87
    dut.rho_chk_val.value = rho87 ^ (1 << 255)
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 0

    # Restore match -> hit
    dut.rho_chk_val.value = rho87
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 1

    # Writing to BANK_Y_PING must NOT invalidate rho_tag
    await _write_word_1p(dut, 0, BANK_Y_PING, 0, 0, 0xCAFEBABE)
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 1

    # Writing to BANK_MAT_A MUST invalidate rho_tag automatically
    await _write_word_1p(dut, 0, BANK_MAT_A, 1, 0, 0xDEADBEEF)
    await Timer(1, units="ns")
    assert int(dut.rho_tag_valid_vec.value) == 0
    assert int(dut.rho_cache_hit.value) == 0

    # Re-commit rho65 and test explicit rho_inv_valid
    dut.rho_upd_valid.value = 1
    dut.rho_upd_val.value = rho65
    dut.rho_upd_lvl.value = LVL_65
    await RisingEdge(dut.clk_sys)
    dut.rho_upd_valid.value = 0
    dut.rho_chk_val.value = rho65
    dut.rho_chk_lvl.value = LVL_65
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 1

    dut.rho_inv_valid.value = 1
    dut.rho_inv_ctx_id.value = 0
    await RisingEdge(dut.clk_sys)
    dut.rho_inv_valid.value = 0
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 0
    assert rho44 != rho65


# =============================================================================
# Test Suite 2: ctx_mem_pool (NUM_CTX=2, NUM_PORTS=4)
# =============================================================================
@cocotb.test()
async def cocotb_mem_pool_2x4_multiport_and_ctx_isolation(dut):
    """Verify multi-context isolation, parallel slice execution, and RR contention."""
    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    await _reset_mem_pool(dut, four_port=True)

    num_ports = 4
    ctx_w = 1
    rng = random.Random(99204)

    def _set_wdata(vals_list: List[int]) -> None:
        dut.p0_wdata.value = vals_list[0]
        dut.p1_wdata.value = vals_list[1]
        dut.p2_wdata.value = vals_list[2]
        dut.p3_wdata.value = vals_list[3]

    def _get_rdata(port_idx: int) -> int:
        return int(getattr(dut, f"p{port_idx}_rdata").value)

    # 1. Parallel 4-port write to 4 DIFFERENT slices in the SAME cycle (zero stalls)
    vals = [rng.getrandbits(184) for _ in range(4)]
    banks = [BANK_MAT_A, BANK_Y_PING, BANK_W_PING, BANK_KEYS]
    dut.mem_req_valid.value = 0b1111
    dut.mem_we.value = 0b1111
    dut.mem_ctx_id.value = _pack_lanes([0, 0, 0, 0], ctx_w)
    dut.mem_bank_id.value = _pack_lanes(banks, 4)
    dut.mem_poly_idx.value = _pack_lanes([2, 3, 4, 5], 6)
    dut.mem_word_idx.value = _pack_lanes([7, 8, 9, 10], 5)
    _set_wdata(vals)
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_req_ready.value) == 0b1111, "Distinct slices must grant all 4 ports in 1 cycle"

    # Also write different data to ctx=1 at identical bank/poly/word to test sandboxing
    vals_c1 = [v ^ ((1 << 184) - 1) for v in vals]
    dut.mem_ctx_id.value = _pack_lanes([1, 1, 1, 1], ctx_w)
    _set_wdata(vals_c1)
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_req_ready.value) == 0b1111
    dut.mem_req_valid.value = 0
    dut.mem_we.value = 0
    await RisingEdge(dut.clk_sys)

    # 2. Parallel 4-port read from 4 slices on ctx=0, then ctx=1 in consecutive cycles
    dut.mem_req_valid.value = 0b1111
    dut.mem_we.value = 0
    dut.mem_ctx_id.value = _pack_lanes([0, 0, 0, 0], ctx_w)
    dut.mem_bank_id.value = _pack_lanes(banks, 4)
    dut.mem_poly_idx.value = _pack_lanes([2, 3, 4, 5], 6)
    dut.mem_word_idx.value = _pack_lanes([7, 8, 9, 10], 5)
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_req_ready.value) == 0b1111

    dut.mem_ctx_id.value = _pack_lanes([1, 1, 1, 1], ctx_w)
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_req_ready.value) == 0b1111
    assert int(dut.mem_rvalid.value) == 0
    dut.mem_req_valid.value = 0

    # +2 after ctx=0 req: all 4 ports return ctx=0 data
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0b1111
    for p in range(num_ports):
        assert _get_rdata(p) == vals[p]

    # +2 after ctx=1 req: all 4 ports return ctx=1 data
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0b1111
    for p in range(num_ports):
        assert _get_rdata(p) == vals_c1[p]

    # 3. Cross-context concurrent access to SAME bank (ctx=0 and ctx=1 both hit BANK_MAT_A)
    dut.mem_req_valid.value = 0b0011
    dut.mem_we.value = 0b0000
    dut.mem_ctx_id.value = _pack_lanes([0, 1, 0, 0], ctx_w)
    dut.mem_bank_id.value = _pack_lanes([BANK_MAT_A] * 4, 4)
    dut.mem_poly_idx.value = _pack_lanes([2, 2, 0, 0], 6)
    dut.mem_word_idx.value = _pack_lanes([7, 7, 0, 0], 5)
    await RisingEdge(dut.clk_sys)
    assert (int(dut.mem_req_ready.value) & 0b0011) == 0b0011, "Different ctx must not contend"
    dut.mem_req_valid.value = 0
    await RisingEdge(dut.clk_sys)
    await RisingEdge(dut.clk_sys)
    assert int(dut.mem_rvalid.value) == 0b0011
    assert _get_rdata(0) == vals[0]
    assert _get_rdata(1) == vals_c1[0]

    # 4. Same-(ctx, slice) contention across all 4 ports: verify RR fairness & exact 2-cyc latency
    words_shared = [rng.getrandbits(184) for _ in range(4)]
    for i, wv in enumerate(words_shared):
        dut.mem_req_valid.value = 0b0001
        dut.mem_we.value = 0b0001
        dut.mem_ctx_id.value = 0
        dut.mem_bank_id.value = BANK_SCRATCH
        dut.mem_poly_idx.value = i
        dut.mem_word_idx.value = i
        _set_wdata([wv, 0, 0, 0])
        await RisingEdge(dut.clk_sys)
    dut.mem_req_valid.value = 0
    dut.mem_we.value = 0
    await RisingEdge(dut.clk_sys)

    # All 4 ports request (ctx=0, BANK_SCRATCH) simultaneously
    pending = {0, 1, 2, 3}
    grant_order: List[int] = []
    pipe: List[int] = [0, 0]
    received: Dict[int, int] = {}

    dut.mem_we.value = 0
    dut.mem_ctx_id.value = _pack_lanes([0, 0, 0, 0], ctx_w)
    dut.mem_bank_id.value = _pack_lanes([BANK_SCRATCH] * 4, 4)
    dut.mem_poly_idx.value = _pack_lanes([0, 1, 2, 3], 6)
    dut.mem_word_idx.value = _pack_lanes([0, 1, 2, 3], 5)

    for _ in range(8):
        mask = sum(1 << p for p in pending)
        dut.mem_req_valid.value = mask
        await RisingEdge(dut.clk_sys)

        rv = int(dut.mem_rvalid.value)
        expected_rv = pipe.pop(0)
        assert rv == expected_rv, f"rvalid mismatch: {rv:#b} != {expected_rv:#b}"
        if rv:
            for p in range(4):
                if (rv >> p) & 1:
                    received[p] = _get_rdata(p)

        rdy = int(dut.mem_req_ready.value)
        accepted_mask = mask & rdy
        assert bin(accepted_mask).count("1") <= 1
        if accepted_mask:
            p_win = accepted_mask.bit_length() - 1
            grant_order.append(p_win)
            pending.remove(p_win)
        pipe.append(accepted_mask)

    assert len(grant_order) == 4 and set(grant_order) == {0, 1, 2, 3}
    for p in range(4):
        assert received[p] == words_shared[p]

    # 5. Per-context independent rho_tag
    rho_c0 = _load_hex_bytes_le_256(DUMPS_DIR / "mldsa44" / "keygen" / "rho.hex")
    rho_c1 = _load_hex_bytes_le_256(DUMPS_DIR / "mldsa65" / "keygen" / "rho.hex")

    dut.rho_upd_valid.value = 1
    dut.rho_upd_ctx_id.value = 0
    dut.rho_upd_val.value = rho_c0
    dut.rho_upd_lvl.value = LVL_44
    await RisingEdge(dut.clk_sys)

    dut.rho_upd_ctx_id.value = 1
    dut.rho_upd_val.value = rho_c1
    dut.rho_upd_lvl.value = LVL_65
    await RisingEdge(dut.clk_sys)
    dut.rho_upd_valid.value = 0

    # Check both hit independently
    dut.rho_chk_ctx_id.value = 0
    dut.rho_chk_val.value = rho_c0
    dut.rho_chk_lvl.value = LVL_44
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 1

    dut.rho_chk_ctx_id.value = 1
    dut.rho_chk_val.value = rho_c1
    dut.rho_chk_lvl.value = LVL_65
    await Timer(1, units="ns")
    assert int(dut.rho_cache_hit.value) == 1
    assert int(dut.rho_tag_valid_vec.value) == 0b11

    # Invalidate ctx 0 only -> ctx 1 must remain valid
    dut.rho_inv_valid.value = 1
    dut.rho_inv_ctx_id.value = 0
    await RisingEdge(dut.clk_sys)
    dut.rho_inv_valid.value = 0
    await Timer(1, units="ns")
    assert int(dut.rho_tag_valid_vec.value) == 0b10
    assert int(dut.rho_cache_hit.value) == 1


# =============================================================================
# Test Suite 3: engine_arbiter (NUM_CTX=1, NUM_ENG=1 Pass-Through)
# =============================================================================
@cocotb.test()
async def cocotb_arbiter_1x1_passthrough(dut):
    """Verify zero-cycle combinational pass-through when NUM_CTX=1, NUM_ENG=1."""
    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    dut.rst_n.value = 0
    dut.ctx_cmd_valid.value = 0
    dut.ctx_cmd_engine_op.value = 0
    dut.ctx_cmd_sec_lvl.value = 0
    dut.ctx_cmd_src_a_bank.value = 0
    dut.ctx_cmd_src_a_poly.value = 0
    dut.ctx_cmd_src_b_bank.value = 0
    dut.ctx_cmd_src_b_poly.value = 0
    dut.ctx_cmd_dst_bank.value = 0
    dut.ctx_cmd_dst_poly.value = 0
    dut.ctx_cmd_sideband.value = 0
    dut.eng_cmd_ready.value = 1
    dut.eng_done_valid.value = 0
    dut.eng_done_ctx_id.value = 0
    dut.eng_done_poly_fail.value = 0
    for _ in range(3):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)

    # Combinational pass-through check (no clock edge!)
    dut.ctx_cmd_valid.value = 1
    dut.ctx_cmd_engine_op.value = 9
    dut.ctx_cmd_sec_lvl.value = 2
    dut.ctx_cmd_src_a_bank.value = BANK_MAT_A
    dut.ctx_cmd_src_a_poly.value = 42
    dut.ctx_cmd_src_b_bank.value = BANK_Y_PING
    dut.ctx_cmd_src_b_poly.value = 5
    dut.ctx_cmd_dst_bank.value = BANK_W_PING
    dut.ctx_cmd_dst_poly.value = 7
    dut.ctx_cmd_sideband.value = 0xBEEF
    dut.eng_cmd_ready.value = 1
    await Timer(1, units="ns")

    assert int(dut.eng_cmd_valid.value) == 1
    assert int(dut.ctx_cmd_ready.value) == 1
    assert int(dut.eng_cmd_ctx_id.value) == 0
    assert int(dut.eng_cmd_engine_op.value) == 9
    assert int(dut.eng_cmd_sec_lvl.value) == 2
    assert int(dut.eng_cmd_src_a_bank.value) == BANK_MAT_A
    assert int(dut.eng_cmd_src_a_poly.value) == 42
    assert int(dut.eng_cmd_src_b_bank.value) == BANK_Y_PING
    assert int(dut.eng_cmd_src_b_poly.value) == 5
    assert int(dut.eng_cmd_dst_bank.value) == BANK_W_PING
    assert int(dut.eng_cmd_dst_poly.value) == 7
    assert int(dut.eng_cmd_sideband.value) == 0xBEEF

    await RisingEdge(dut.clk_sys)
    dut.ctx_cmd_valid.value = 0
    dut.eng_cmd_ready.value = 0
    await Timer(1, units="ns")
    assert int(dut.ctx_inflight.value) == 1
    assert int(dut.ctx_cmd_ready.value) == 0

    # Done pass-through (combinational 0-cycle)
    dut.eng_done_valid.value = 1
    dut.eng_done_poly_fail.value = 1
    await Timer(1, units="ns")
    assert int(dut.ctx_done_valid.value) == 1
    assert int(dut.ctx_done_poly_fail.value) == 1

    await RisingEdge(dut.clk_sys)
    dut.eng_done_valid.value = 0
    dut.eng_done_poly_fail.value = 0
    await Timer(1, units="ns")
    assert int(dut.ctx_inflight.value) == 0


# =============================================================================
# Test Suite 4: engine_arbiter (NUM_CTX=4, NUM_ENG=3 OOO Scheduler)
# =============================================================================
@cocotb.test()
async def cocotb_arbiter_4x3_ooo_and_simultaneous_done(dut):
    """Verify OOO scheduling, RR fairness, and lossless multi-engine done routing."""
    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    num_ctx = 4
    num_eng = 3
    ctx_w = 2

    dut.rst_n.value = 0
    dut.ctx_cmd_valid.value = 0
    dut.ctx_cmd_engine_op.value = 0
    dut.ctx_cmd_sec_lvl.value = 0
    dut.ctx_cmd_src_a_bank.value = 0
    dut.ctx_cmd_src_a_poly.value = 0
    dut.ctx_cmd_src_b_bank.value = 0
    dut.ctx_cmd_src_b_poly.value = 0
    dut.ctx_cmd_dst_bank.value = 0
    dut.ctx_cmd_dst_poly.value = 0
    dut.ctx_cmd_sideband.value = 0
    dut.eng_cmd_ready.value = 0b111
    dut.eng_done_valid.value = 0
    dut.eng_done_ctx_id.value = 0
    dut.eng_done_poly_fail.value = 0
    for _ in range(3):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)

    # 1. Non-blocking OOO: ctx 0 is idle; ctx 1 (long 20 cyc) & ctx 3 (short 3 cyc) launch
    dut.ctx_cmd_valid.value = 0b1010  # ctx 1 and ctx 3
    dut.ctx_cmd_sideband.value = _pack_lanes([0, 0x1111, 0, 0x3333], 16)
    dut.ctx_cmd_engine_op.value = _pack_lanes([0, 5, 0, 9], 4)

    dispatched: Dict[int, Tuple[int, int]] = {}
    for _ in range(3):
        await RisingEdge(dut.clk_sys)
        ev = int(dut.eng_cmd_valid.value)
        er = int(dut.eng_cmd_ready.value)
        for e in range(num_eng):
            if (ev >> e) & 1 and (er >> e) & 1:
                c_got = _unpack_lane(int(dut.eng_cmd_ctx_id.value), e, ctx_w)
                sb_got = _unpack_lane(int(dut.eng_cmd_sideband.value), e, 16)
                dispatched[e] = (c_got, sb_got)
                # Clear valid for accepted ctx
                cur_v = int(dut.ctx_cmd_valid.value)
                dut.ctx_cmd_valid.value = cur_v & ~(1 << c_got)
                # Mark engine busy
                dut.eng_cmd_ready.value = int(dut.eng_cmd_ready.value) & ~(1 << e)

    assert len(dispatched) == 2
    ctx_to_eng = {c: (e, sb) for e, (c, sb) in dispatched.items()}
    assert set(ctx_to_eng.keys()) == {1, 3}
    assert ctx_to_eng[1][1] == 0x1111 and ctx_to_eng[3][1] == 0x3333
    assert int(dut.ctx_inflight.value) == 0b1010

    # Short job (ctx 3) completes BEFORE long job (ctx 1) -> OOO completion
    e3 = ctx_to_eng[3][0]
    e1 = ctx_to_eng[1][0]
    dut.eng_done_valid.value = 1 << e3
    dut.eng_done_ctx_id.value = _pack_lanes([3 if e == e3 else 0 for e in range(num_eng)], ctx_w)
    dut.eng_done_poly_fail.value = 1 << e3
    await Timer(1, units="ns")
    assert int(dut.ctx_done_valid.value) == 0b1000
    assert int(dut.ctx_done_poly_fail.value) == 0b1000
    await RisingEdge(dut.clk_sys)
    dut.eng_done_valid.value = 0
    dut.eng_done_poly_fail.value = 0
    dut.eng_cmd_ready.value = 0b111 & ~(1 << e1)

    await Timer(1, units="ns")
    assert int(dut.ctx_inflight.value) == 0b0010

    # Now finish ctx 1
    dut.eng_done_valid.value = 1 << e1
    dut.eng_done_ctx_id.value = _pack_lanes([1 if e == e1 else 0 for e in range(num_eng)], ctx_w)
    dut.eng_done_poly_fail.value = 0
    await RisingEdge(dut.clk_sys)
    dut.eng_done_valid.value = 0
    dut.eng_cmd_ready.value = 0b111
    await Timer(1, units="ns")
    assert int(dut.ctx_inflight.value) == 0b0000

    # 2. Simultaneous 3-engine completion for SAME context (ctx 2)
    dut.ctx_cmd_valid.value = 0b0100  # ctx 2 issues 3 back-to-back commands
    eng_used: List[int] = []
    for i in range(3):
        dut.ctx_cmd_sideband.value = _pack_lanes([0, 0, 0x2000 + i, 0], 16)
        await RisingEdge(dut.clk_sys)
        ev = int(dut.eng_cmd_valid.value)
        assert bin(ev).count("1") == 1
        e_hit = ev.bit_length() - 1
        eng_used.append(e_hit)
        dut.eng_cmd_ready.value = int(dut.eng_cmd_ready.value) & ~(1 << e_hit)

    dut.ctx_cmd_valid.value = 0
    assert set(eng_used) == {0, 1, 2}, f"Expected all 3 engines used, got {eng_used}"

    # All 3 engines finish simultaneously for ctx 2 with poly_fail = [1, 0, 1]
    dut.eng_done_valid.value = 0b111
    dut.eng_done_ctx_id.value = _pack_lanes([2, 2, 2], ctx_w)
    dut.eng_done_poly_fail.value = 0b101  # eng 0 fail=1, eng 1 fail=0, eng 2 fail=1

    fails_seen: List[int] = []
    for cyc in range(4):
        await ReadOnly()
        if (int(dut.ctx_done_valid.value) >> 2) & 1:
            fails_seen.append((int(dut.ctx_done_poly_fail.value) >> 2) & 1)
        await RisingEdge(dut.clk_sys)
        if cyc == 0:
            dut.eng_done_valid.value = 0
            dut.eng_done_poly_fail.value = 0
            dut.eng_cmd_ready.value = 0b111

    assert fails_seen == [1, 0, 1], f"Expected lossless [1, 0, 1] done queue drain, got {fails_seen}"
    assert int(dut.ctx_inflight.value) == 0

    # 3. Round-robin fairness check across all 4 contexts with 1 ready engine
    dut.eng_cmd_ready.value = 0b001  # Only engine 0 ready
    dut.ctx_cmd_valid.value = 0b1111
    winners: List[int] = []
    for _ in range(8):
        await RisingEdge(dut.clk_sys)
        cr = int(dut.ctx_cmd_ready.value)
        assert bin(cr).count("1") == 1
        winners.append(cr.bit_length() - 1)
    dut.ctx_cmd_valid.value = 0
    # Over 8 consecutive cycles with all 4 contexts valid, each context must win exactly twice
    for c in range(num_ctx):
        assert winners.count(c) == 2, f"Unfair RR distribution: {winners}"


# =============================================================================
# Pytest Entrypoints (Builds & Runs 4 Parameterized Verilator Simulations)
# =============================================================================
def _build_and_run_sim(
    sim_name: str,
    top_module: str,
    sources: List[Path],
    test_names: List[str],
    params: Dict[str, int] | None = None,
) -> None:
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / sim_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    param_flags = [f"-G{k}={v}" for k, v in (params or {}).items()]
    libs_dir = cocotb.config.libs_dir
    exe_path = sim_build / sim_name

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
        "-o", sim_name,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        *param_flags,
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
    env["MODULE"] = "tb.unit.test_mem_arbiter"
    env["TESTCASE"] = ",".join(test_names)
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{sim_name}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml


def test_ctx_mem_pool_1x1():
    _build_and_run_sim(
        sim_name="t09_mem_1x1",
        top_module="ctx_mem_pool",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv",
            REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv",
        ],
        test_names=["cocotb_mem_pool_1x1_banks_latency_and_rho"],
        params={"NUM_CTX": 1, "NUM_PORTS": 1, "CACHE_MAT_A": 1},
    )


def test_ctx_mem_pool_2x4():
    _build_and_run_sim(
        sim_name="t09_mem_2x4",
        top_module="tb_ctx_mem_pool_4p_wrap",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "core" / "ctx_mem_pool_slice.sv",
            REPO_ROOT / "rtl" / "core" / "ctx_mem_pool.sv",
            REPO_ROOT / "tb" / "unit" / "tb_ctx_mem_pool_4p_wrap.sv",
        ],
        test_names=["cocotb_mem_pool_2x4_multiport_and_ctx_isolation"],
        params={"NUM_CTX": 2, "CACHE_MAT_A": 1},
    )


def test_engine_arbiter_1x1():
    _build_and_run_sim(
        sim_name="t09_arb_1x1",
        top_module="engine_arbiter",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "core" / "engine_arbiter.sv",
        ],
        test_names=["cocotb_arbiter_1x1_passthrough"],
        params={"NUM_CTX": 1, "NUM_ENG": 1},
    )


def test_engine_arbiter_4x3():
    _build_and_run_sim(
        sim_name="t09_arb_4x3",
        top_module="engine_arbiter",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "core" / "engine_arbiter.sv",
        ],
        test_names=["cocotb_arbiter_4x3_ooo_and_simultaneous_done"],
        params={"NUM_CTX": 4, "NUM_ENG": 3},
    )
