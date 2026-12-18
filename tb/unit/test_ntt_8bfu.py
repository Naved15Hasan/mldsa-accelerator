#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T03_NTT_8BFU (rtl/math/ntt_8bfu*.sv).

Verifies:
  1. 100% bit-exact Forward NTT & Inverse NTT against golden/vectors/dumps/units/ntt_unit.json
  2. 100% bit-exact stage hex dumps across ML-DSA-44 / -65 / -87 (KeyGen & Sign)
  3. Randomized poly_mem_if backpressure (mem_req_ready stalls) + deterministic 2-cycle read latency
  4. Active cycle budget & static <= 16 DSP48E1 structural check
"""

from __future__ import annotations

import json
import os
import random
import re
from pathlib import Path
from typing import Dict, List

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]
DUMPS_DIR = REPO_ROOT / "golden" / "vectors" / "dumps"


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32, f"Expected 32 words in {path}, got {len(lines)}"
    return [int(ln, 16) for ln in lines]


def _unpack_words184(words: List[int]) -> List[int]:
    mask = (1 << 23) - 1
    out: List[int] = []
    for w in words:
        for lane in range(8):
            out.append((w >> (23 * lane)) & mask)
    return out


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
    is_intt: bool,
    in_words: List[int],
    src_bank: int = 1,
    src_poly: int = 2,
    dst_bank: int = 3,
    dst_poly: int = 4,
    ctx_id: int = 0,
) -> tuple[List[int], int]:
    mem_model.load_poly(ctx_id, src_bank, src_poly, in_words)

    while int(dut.cmd_ready.value) == 0:
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = 1 if is_intt else 0
    dut.cmd_sec_lvl.value = 1
    dut.cmd_src_a_bank.value = src_bank
    dut.cmd_src_a_poly.value = src_poly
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
            break
        assert cyc < 2000, "Timeout waiting for ntt_8bfu done_valid"

    return mem_model.read_poly(ctx_id, dst_bank, dst_poly), cyc


@cocotb.test()
async def cocotb_test_ntt_unit_vectors(dut):
    """Test all cases in golden/vectors/dumps/units/ntt_unit.json (NTT + INTT)."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem_model.run())

    unit = json.loads((DUMPS_DIR / "units" / "ntt_unit.json").read_text(encoding="utf-8"))
    for name, case in unit["cases"].items():
        in_w = [int(h, 16) for h in case["in_words184"]]
        exp_ntt_w = [int(h, 16) for h in case["ntt_words184"]]
        exp_intt_w = [int(h, 16) for h in case["intt_words184"]]

        got_ntt_w, ntt_cyc = await _run_op(dut, mem_model, is_intt=False, in_words=in_w)
        assert got_ntt_w == exp_ntt_w, (
            f"NTT mismatch on {name}: got[0..3]={_unpack_words184(got_ntt_w)[:4]} "
            f"exp[0..3]={_unpack_words184(exp_ntt_w)[:4]}"
        )
        assert ntt_cyc <= 220, f"NTT cycle budget exceeded on {name}: {ntt_cyc}"

        got_intt_w, intt_cyc = await _run_op(dut, mem_model, is_intt=True, in_words=got_ntt_w)
        assert got_intt_w == exp_intt_w, (
            f"INTT mismatch on {name}: got[0..3]={_unpack_words184(got_intt_w)[:4]} "
            f"exp[0..3]={_unpack_words184(exp_intt_w)[:4]}"
        )
        assert intt_cyc <= 225, f"INTT cycle budget exceeded on {name}: {intt_cyc}"
        dut._log.info(f"[{name}] NTT={ntt_cyc} cyc, INTT={intt_cyc} cyc — BIT-EXACT PASS")

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_acvp_stage_dumps_all_levels(dut):
    """Verify bit-exact match against KeyGen and Sign stage dumps across ML-DSA-44/65/87."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem_model.run())

    for lvl in ("mldsa44", "mldsa65", "mldsa87"):
        kg_dir = DUMPS_DIR / lvl / "keygen"
        s1_in = _load_words184_hex(kg_dir / "s1_0_words.hex")
        s1_ntt = _load_words184_hex(kg_dir / "s1_0_ntt_words.hex")
        s1_intt = _load_words184_hex(kg_dir / "s1_0_intt_words.hex")

        got_ntt, _ = await _run_op(dut, mem_model, is_intt=False, in_words=s1_in, src_bank=5, dst_bank=6)
        assert got_ntt == s1_ntt, f"{lvl} keygen s1_0 NTT mismatch"

        got_intt, _ = await _run_op(dut, mem_model, is_intt=True, in_words=got_ntt, src_bank=6, dst_bank=5)
        assert got_intt == s1_intt, f"{lvl} keygen s1_0 INTT mismatch"

        sg_dir = DUMPS_DIR / lvl / "sign" / "attempt_last"
        for poly_name in ("y_0", "c"):
            p_in = _load_words184_hex(sg_dir / f"{poly_name}_words.hex")
            p_ntt = _load_words184_hex(sg_dir / f"{poly_name}_ntt_words.hex")
            got_p_ntt, _ = await _run_op(dut, mem_model, is_intt=False, in_words=p_in, src_bank=1, dst_bank=3)
            assert got_p_ntt == p_ntt, f"{lvl} sign {poly_name} NTT mismatch"

        sv_dir = DUMPS_DIR / lvl / "verify"
        z_in = _load_words184_hex(sv_dir / "z_0_words.hex")
        got_z_ntt, _ = await _run_op(dut, mem_model, is_intt=False, in_words=z_in, src_bank=6, dst_bank=1)
        got_z_rt, _ = await _run_op(dut, mem_model, is_intt=True, in_words=got_z_ntt, src_bank=1, dst_bank=6)
        assert got_z_rt == z_in, f"{lvl} verify z_0 NTT->INTT round-trip mismatch"

        dut._log.info(f"[{lvl}] KeyGen + Sign + Verify stage hex dumps — BIT-EXACT PASS")

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_backpressure_stalls(dut):
    """Stress poly_mem_if with 35% random mem_req_ready stalls during LOAD and STORE."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)

    mem_model = PolyMemModel(dut, stall_prob=0.35, seed=99)
    mem_task = cocotb.start_soon(mem_model.run())

    unit = json.loads((DUMPS_DIR / "units" / "ntt_unit.json").read_text(encoding="utf-8"))
    case = unit["cases"]["acvp65_y_0"]
    in_w = [int(h, 16) for h in case["in_words184"]]
    exp_ntt_w = [int(h, 16) for h in case["ntt_words184"]]
    exp_intt_w = [int(h, 16) for h in case["intt_words184"]]

    got_ntt, _ = await _run_op(dut, mem_model, is_intt=False, in_words=in_w, src_bank=2, src_poly=6, dst_bank=4, dst_poly=7)
    assert got_ntt == exp_ntt_w, "Backpressure NTT mismatch"

    got_intt, _ = await _run_op(dut, mem_model, is_intt=True, in_words=got_ntt, src_bank=4, src_poly=7, dst_bank=6, dst_poly=1)
    assert got_intt == exp_intt_w, "Backpressure INTT mismatch"

    mem_model.stop()
    await mem_task


def test_ntt_8bfu_dsp_budget():
    """Verify static DSP48E1 allocation is <= 16 (8 BFUs x 2 cascaded DSP48E1)."""
    mul_src = (REPO_ROOT / "rtl" / "math" / "ntt_8bfu_mul_modq.sv").read_text(encoding="utf-8")
    bfu_src = (REPO_ROOT / "rtl" / "math" / "ntt_8bfu_bfu.sv").read_text(encoding="utf-8")
    top_src = (REPO_ROOT / "rtl" / "math" / "ntt_8bfu.sv").read_text(encoding="utf-8")

    dsp_per_mul = len(re.findall(r"\bDSP48E1\s*#\(", mul_src))
    assert dsp_per_mul == 2, f"Expected 2 DSP48E1 per multiplier, found {dsp_per_mul}"
    assert "ntt_8bfu_mul_modq" in bfu_src
    assert re.search(r"for\s*\(\s*gr\s*=\s*0\s*;\s*gr\s*<\s*8\s*;", top_src), "Expected 8 generated BFUs"
    total_dsps = 8 * dsp_per_mul
    assert total_dsps <= 16, f"DSP48E1 budget exceeded: {total_dsps} > 16"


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


def test_ntt_8bfu_sim():
    """Run Cocotb + Verilator simulation suite."""
    import subprocess
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t03_ntt"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_tw_rom.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_mul_modq.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu_bfu.sv",
        REPO_ROOT / "rtl" / "math" / "ntt_8bfu.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "ntt_8bfu",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "ntt_8bfu",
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
    env["MODULE"] = "tb.unit.test_ntt_8bfu"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "ntt_8bfu")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "ntt_8bfu.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml

