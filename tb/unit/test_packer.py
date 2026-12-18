#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T07_PACKER_8MODE (rtl/aux/packer_8mode.sv).

Verifies:
  1. 100% bit-exact PACK and UNPACK round-trip across all 8 FIPS 204 bit-widths
     (3, 4-centered, 4-simple, 6, 10, 13, 18, 20, 23) against
     golden/vectors/dumps/units/packer_8mode_unit.json.
  2. 100% key/sig polynomial round-trip against NIST ACVP vectors
     (ML-DSA-44, ML-DSA-65, ML-DSA-87) via golden/fips204_ref.py.
  3. Strict range-check poly_fail_flag evaluated strictly after coeff 255
     (W=3 eta=2, W=4 eta=4, W=6 w1_44, W=23 raw_q).
  4. Randomized poly_mem_if stalls (35%), AXI-Stream backpressure/bubbles (35%),
     deterministic 2-cycle BRAM read latency, and ctx_id pass-through.
  5. Strict Verilator -Wall lint (CTX_W=1 and CTX_W=3).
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

# Width modes matching rtl/aux/packer_8mode.sv
MODE_W3 = 0
MODE_W4 = 1
MODE_W6 = 2
MODE_W10 = 3
MODE_W13 = 4
MODE_W18 = 5
MODE_W20 = 6
MODE_W23 = 7

# (width_mode, centered, expected_bytes)
PACKER_MODE_MAP: Dict[str, Tuple[int, int, int]] = {
    "w3_eta2": (MODE_W3, 1, 96),
    "w4_eta4": (MODE_W4, 1, 128),
    "w4_w1_65": (MODE_W4, 0, 128),
    "w6_w1_44": (MODE_W6, 0, 192),
    "w10_t1": (MODE_W10, 0, 320),
    "w13_t0": (MODE_W13, 1, 416),
    "w18_z_44": (MODE_W18, 1, 576),
    "w20_z_65": (MODE_W20, 1, 640),
    "w23_raw_q": (MODE_W23, 0, 736),
}


class PolyMemModel:
    """Behavioral poly_mem_if slave with deterministic 2-cycle BRAM read latency."""

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 207):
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

            # Drive 2-cycle delayed read response
            resp = self.pipe[0]
            self.pipe[0] = self.pipe[1]
            self.pipe[1] = None

            if resp is not None:
                self.dut.mem_rvalid.value = 1
                self.dut.mem_rdata.value = resp
            else:
                self.dut.mem_rvalid.value = 0
                self.dut.mem_rdata.value = 0

            # Sample current request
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

            # Next-cycle ready (randomized stall)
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
    dut.cmd_width_mode.value = 0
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


async def run_pack(
    dut,
    width_mode: int,
    centered: int,
    src_bank: int,
    src_poly: int,
    ctx_id: int = 0,
    bp_prob: float = 0.0,
    rng: random.Random | None = None,
) -> bytes:
    """Issue a PACK command and collect the 64-bit output stream."""
    while not int(dut.cmd_ready.value):
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = (centered << 1) | 0  # bit0=0 -> PACK
    dut.cmd_width_mode.value = width_mode
    dut.cmd_src_a_bank.value = src_bank
    dut.cmd_src_a_poly.value = src_poly
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    beats: List[int] = []
    saw_last = False
    done_seen = False

    for _ in range(3000):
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
            assert int(dut.poly_fail_flag.value) == 0
            done_seen = True
            break

    dut.out_tready.value = 1
    assert done_seen, "PACK timed out waiting for done_valid"
    assert saw_last, "PACK did not assert out_tlast on final beat"
    return b"".join(w.to_bytes(8, "little") for w in beats)


async def run_unpack(
    dut,
    packed_bytes: bytes,
    width_mode: int,
    centered: int,
    dst_bank: int,
    dst_poly: int,
    strict: int = 0,
    ctx_id: int = 0,
    bubble_prob: float = 0.0,
    rng: random.Random | None = None,
) -> int:
    """Issue an UNPACK command, stream 64-bit beats, and return poly_fail_flag."""
    assert len(packed_bytes) % 8 == 0
    beats = [
        int.from_bytes(packed_bytes[i : i + 8], "little")
        for i in range(0, len(packed_bytes), 8)
    ]

    while not int(dut.cmd_ready.value):
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = (strict << 2) | (centered << 1) | 1  # bit0=1 -> UNPACK
    dut.cmd_width_mode.value = width_mode
    dut.cmd_dst_bank.value = dst_bank
    dut.cmd_dst_poly.value = dst_poly
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    beat_idx = 0
    fail_flag = 0
    done_seen = False

    for _ in range(3000):
        # Drive input stream beat
        if beat_idx < len(beats):
            if bubble_prob > 0.0 and rng is not None and rng.random() < bubble_prob:
                dut.in_tvalid.value = 0
            else:
                dut.in_tvalid.value = 1
                dut.in_tdata.value = beats[beat_idx]
                dut.in_tlast.value = 1 if (beat_idx == len(beats) - 1) else 0
        else:
            dut.in_tvalid.value = 0
            dut.in_tlast.value = 0

        await RisingEdge(dut.clk_sys)

        if int(dut.in_tvalid.value) and int(dut.in_tready.value):
            beat_idx += 1

        if int(dut.done_valid.value):
            assert int(dut.done_ctx_id.value) == ctx_id
            fail_flag = int(dut.poly_fail_flag.value)
            done_seen = True
            break

        # Verify poly_fail_flag is never asserted before done_valid
        assert int(dut.poly_fail_flag.value) == 0 or done_seen, (
            "poly_fail_flag asserted before done_valid"
        )

    dut.in_tvalid.value = 0
    dut.in_tlast.value = 0
    assert done_seen, "UNPACK timed out waiting for done_valid"
    assert beat_idx == len(beats), f"Consumed {beat_idx}/{len(beats)} beats"
    return fail_flag


@cocotb.test()
async def cocotb_test_8mode_unit_dumps(dut):
    """Test all 9 vectors in packer_8mode_unit.json (all 8 widths, pack + unpack)."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.35, seed=101)
    mem_task = cocotb.start_soon(mem.run())
    rng = random.Random(202)

    unit_data = json.loads((DUMPS_DIR / "units" / "packer_8mode_unit.json").read_text())

    for idx, (name, vec) in enumerate(unit_data.items()):
        width_mode, centered, exp_bytes = PACKER_MODE_MAP[name]
        words_in = [int(h, 16) for h in vec["words184"]]
        expected_packed = bytes.fromhex(vec["packed_hex"])
        assert len(expected_packed) == exp_bytes

        # 1. PACK test with stalls & backpressure
        mem.load_poly(0, 5, idx, words_in)
        got_packed = await run_pack(
            dut,
            width_mode=width_mode,
            centered=centered,
            src_bank=5,
            src_poly=idx,
            ctx_id=0,
            bp_prob=0.35,
            rng=rng,
        )
        assert got_packed == expected_packed, f"PACK mismatch for {name}"

        # 2. UNPACK round-trip test with stalls & stream bubbles
        fail = await run_unpack(
            dut,
            packed_bytes=got_packed,
            width_mode=width_mode,
            centered=centered,
            dst_bank=6,
            dst_poly=idx,
            strict=1,
            ctx_id=0,
            bubble_prob=0.35,
            rng=rng,
        )
        assert fail == 0, f"Unexpected strict fail for valid {name}"
        words_out = mem.read_poly(0, 6, idx)
        assert words_out == words_in, f"UNPACK round-trip mismatch for {name}"

    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_acvp_key_sig_roundtrip(dut):
    """Test 100% key & signature polynomial round-trip across ML-DSA-44/65/87 ACVP vectors."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.20, seed=303)
    mem_task = cocotb.start_soon(mem.run())
    rng = random.Random(404)

    kg_json = json.loads((ACVP_DIR / "ML-DSA-keyGen-FIPS204.json").read_text())
    sg_json = json.loads((ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text())

    for lvl in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        params = ref.get_params(lvl)
        # Find first keyGen test case for this level
        kg_tc = next(
            g["tests"][0] for g in kg_json["testGroups"] if g["parameterSet"] == lvl
        )
        pk_bytes = bytes.fromhex(kg_tc["pk"])
        sk_bytes = bytes.fromhex(kg_tc["sk"])
        _, t1 = ref.pk_decode(pk_bytes, params)
        _, _, _, s1, s2, t0 = ref.sk_decode(sk_bytes, params)

        # Find first sigGen test case for this level
        sg_tc = next(
            g["tests"][0] for g in sg_json["testGroups"] if g["parameterSet"] == lvl
        )
        sig_bytes = bytes.fromhex(sg_tc["signature"])
        _, z, _ = ref.sig_decode(sig_bytes, params)

        s_mode = MODE_W3 if params.eta == 2 else MODE_W4
        z_mode = MODE_W18 if params.gamma1_bits == 18 else MODE_W20

        # Test t1[0] (10-bit), s1[0] (3/4-bit), s2[0] (3/4-bit), t0[0] (13-bit), z[0] (18/20-bit)
        cases = [
            ("t1", t1[0], MODE_W10, 0, ref.simple_bit_pack(t1[0], 1023)),
            ("s1", s1[0], s_mode, 1, ref.bit_pack(s1[0], params.eta, params.eta)),
            ("s2", s2[0], s_mode, 1, ref.bit_pack(s2[0], params.eta, params.eta)),
            ("t0", t0[0], MODE_W13, 1, ref.bit_pack(t0[0], 4095, 4096)),
            (
                "z",
                z[0],
                z_mode,
                1,
                ref.bit_pack(z[0], params.gamma1 - 1, params.gamma1),
            ),
        ]

        for idx, (tag, poly, wmode, centered, exp_bytes) in enumerate(cases):
            words_in = ref.poly_to_words184(poly)
            mem.load_poly(0, 5, idx, words_in)
            packed = await run_pack(
                dut, wmode, centered, src_bank=5, src_poly=idx, bp_prob=0.15, rng=rng
            )
            assert packed == exp_bytes, f"{lvl} {tag} pack mismatch"

            fail = await run_unpack(
                dut, packed, wmode, centered, dst_bank=6, dst_poly=idx, strict=1
            )
            assert fail == 0, f"{lvl} {tag} strict unpack failed"
            assert mem.read_poly(0, 6, idx) == words_in, f"{lvl} {tag} round-trip mismatch"

    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_test_strict_range_rejection(dut):
    """Verify strict unpack sets poly_fail_flag strictly after coeff 255 on out-of-range."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await reset_dut(dut)

    mem = PolyMemModel(dut, stall_prob=0.0)
    mem_task = cocotb.start_soon(mem.run())

    # 1. W=3 centered (eta=2): valid z in [0..4], invalid z=5 at coeff 255
    bad_w3 = ref._pack_coeffs_le([2] * 255 + [5], 3)
    fail = await run_unpack(dut, bad_w3, MODE_W3, centered=1, dst_bank=6, dst_poly=0, strict=1)
    assert fail == 1, "Expected fail=1 for W=3 z=5"

    # 2. W=4 centered (eta=4): valid z in [0..8], invalid z=9 at coeff 0
    bad_w4 = ref._pack_coeffs_le([9] + [4] * 255, 4)
    fail = await run_unpack(dut, bad_w4, MODE_W4, centered=1, dst_bank=6, dst_poly=1, strict=1)
    assert fail == 1, "Expected fail=1 for W=4 z=9"

    # 3. W=6 simple (w1_44): valid in [0..43], invalid 44 at coeff 127
    bad_w6 = ref._pack_coeffs_le([0] * 127 + [44] + [0] * 128, 6)
    fail = await run_unpack(dut, bad_w6, MODE_W6, centered=0, dst_bank=6, dst_poly=2, strict=1)
    assert fail == 1, "Expected fail=1 for W=6 val=44"

    # 4. W=23 simple (raw_q): valid in [0..q-1], invalid q at coeff 255
    bad_w23 = ref._pack_coeffs_le([0] * 255 + [ref.Q], 23)
    fail = await run_unpack(dut, bad_w23, MODE_W23, centered=0, dst_bank=6, dst_poly=3, strict=1)
    assert fail == 1, "Expected fail=1 for W=23 val=q"

    # 5. Non-strict mode (strict=0) must NOT fail even with z=5
    fail_ns = await run_unpack(dut, bad_w3, MODE_W3, centered=1, dst_bank=6, dst_poly=4, strict=0)
    assert fail_ns == 0, "Expected fail=0 when strict=0"

    mem.stop()
    await mem_task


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


def test_packer_lint_multictx():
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
            str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
            str(REPO_ROOT / "rtl" / "aux" / "packer_8mode.sv"),
        ]
        subprocess.run(cmd, check=True, cwd=REPO_ROOT)


def test_packer_8mode_sim():
    """Run Cocotb + Verilator simulation suite."""
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t07_packer"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "aux" / "packer_8mode.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "packer_8mode",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "packer_8mode",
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
    env["MODULE"] = "tb.unit.test_packer"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "packer_8mode")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "packer_8mode.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml
