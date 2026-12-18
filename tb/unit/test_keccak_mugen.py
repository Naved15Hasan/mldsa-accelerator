#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T05_KECCAK_MUGEN
(rtl/hash/keccak_f1600.sv, keccak_sponge.sv, mu_gen.sv, mu_gen_standalone.sv).

Verifies:
  1. keccak_f1600 + keccak_sponge against NIST SHAKE128/256 vectors from
     golden/vectors/dumps/units/keccak_mugen_unit.json and hashlib reference.
  2. Rate-boundary & multi-block absorb/squeeze (0B, 1B, 135B, 136B, 137B,
     167B, 168B, 169B, 400B+ squeeze), sparse in_keep, and backpressure stalls.
  3. mu_gen_standalone against all mugen_cases in keccak_mugen_unit.json,
     real ACVP ML-DSA-44/65/87 sign vectors, 2048B + 255B-ctx messages, and
     ExternalMu bypass mode (ext_mu_mode=1).
  4. 35% randomized poly_mem_if mem_req_ready stalls + deterministic 2-cycle BRAM
     read latency + AXI-Stream tvalid bubbles + multi-context ctx_id (CTX_W=3).
  5. Verilator strict -Wall lint for CTX_W=1 and CTX_W=3 + 0 DSP48E1 / 0 BRAM36.
"""

from __future__ import annotations

import hashlib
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

BANK_META = 7
META_TR_POLY = 2
META_MU_POLY = 3


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _bytes_to_words64(data: bytes) -> List[int]:
    words = []
    for off in range(0, len(data), 8):
        chunk = data[off : off + 8]
        words.append(int.from_bytes(chunk, "little"))
    return words


def _words64_to_bytes(words: List[int]) -> bytes:
    return b"".join(w.to_bytes(8, "little") for w in words)


class MetaMemModel:
    """Behavioral poly_mem_if slave with deterministic 2-cycle BRAM read latency."""

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 204):
        self.dut = dut
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.mem: Dict[Tuple[int, int, int, int], int] = {}
        self.pipe: List[int | None] = [None, None]
        self.read_count = 0
        self.write_count = 0
        self._running = True

    def load_bytes64(self, ctx_id: int, bank_id: int, poly_idx: int, data: bytes) -> None:
        assert len(data) == 64
        for w_idx, w_val in enumerate(_bytes_to_words64(data)):
            self.mem[(ctx_id, bank_id, poly_idx, w_idx)] = w_val

    def read_bytes64(self, ctx_id: int, bank_id: int, poly_idx: int) -> bytes:
        words = [self.mem.get((ctx_id, bank_id, poly_idx, w), 0) & ((1 << 64) - 1) for w in range(8)]
        return _words64_to_bytes(words)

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


# =============================================================================
# Cocotb Tests for keccak_sponge (+ keccak_f1600)
# =============================================================================
async def _reset_sponge(dut) -> None:
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.mode_shake256.value = 0
    dut.in_valid.value = 0
    dut.in_data.value = 0
    dut.in_keep.value = 0
    dut.in_last.value = 0
    dut.out_ready.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _run_shake(
    dut,
    msg: bytes,
    out_bytes: int,
    shake256: bool,
    rng: random.Random | None = None,
    stall_prob: float = 0.0,
    sparse_keep: bool = False,
) -> bytes:
    assert out_bytes % 8 == 0
    n_out_words = out_bytes // 8

    # Start pulse
    dut.start.value = 1
    dut.mode_shake256.value = 1 if shake256 else 0
    dut.in_valid.value = 0
    dut.out_ready.value = 0
    await RisingEdge(dut.clk_sys)
    dut.start.value = 0

    # Build beat schedule (tdata, tkeep, tlast)
    beats: List[Tuple[int, int, int]] = []
    if len(msg) == 0:
        beats.append((0, 0, 1))
    else:
        pos = 0
        while pos < len(msg):
            if sparse_keep and rng is not None:
                # Choose an arbitrary sparse subset of 1..8 lanes in [0..7]
                lanes = sorted(rng.sample(range(8), rng.randint(1, min(8, len(msg) - pos))))
                tdata = 0
                tkeep = 0
                for ln in lanes:
                    tdata |= msg[pos] << (8 * ln)
                    tkeep |= 1 << ln
                    pos += 1
                    if pos >= len(msg):
                        break
            else:
                chunk_len = min(8, len(msg) - pos)
                if rng is not None and chunk_len == 8 and rng.random() < 0.25:
                    chunk_len = rng.randint(1, 7)
                chunk = msg[pos : pos + chunk_len]
                tdata = int.from_bytes(chunk, "little")
                tkeep = (1 << chunk_len) - 1
                pos += chunk_len
            is_last = 1 if pos >= len(msg) else 0
            beats.append((tdata, tkeep, is_last))

    # Stream absorb beats
    for tdata, tkeep, tlast in beats:
        while rng is not None and rng.random() < stall_prob:
            dut.in_valid.value = 0
            await RisingEdge(dut.clk_sys)
        dut.in_valid.value = 1
        dut.in_data.value = tdata
        dut.in_keep.value = tkeep
        dut.in_last.value = tlast
        while True:
            await RisingEdge(dut.clk_sys)
            if int(dut.in_ready.value) == 1:
                break
    dut.in_valid.value = 0
    dut.in_data.value = 0
    dut.in_keep.value = 0
    dut.in_last.value = 0

    # Stream squeeze words
    out_words: List[int] = []
    cycles = 0
    while len(out_words) < n_out_words:
        if rng is not None and rng.random() < stall_prob:
            dut.out_ready.value = 0
        else:
            dut.out_ready.value = 1
        await RisingEdge(dut.clk_sys)
        cycles += 1
        assert cycles < 20000, "Timeout waiting for keccak_sponge output"
        if int(dut.out_valid.value) == 1 and int(dut.out_ready.value) == 1:
            out_words.append(int(dut.out_data.value))
    dut.out_ready.value = 0
    return _words64_to_bytes(out_words)


@cocotb.test()
async def cocotb_keccak_nist_vectors(dut):
    """Verify SHAKE128/256 against NIST vectors in keccak_mugen_unit.json."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_sponge(dut)

    unit_json = _load_json(DUMPS_DIR / "units" / "keccak_mugen_unit.json")

    got_128_empty = await _run_shake(dut, b"", 64, shake256=False)
    assert got_128_empty.hex() == unit_json["shake128_empty_64B"]

    got_256_empty = await _run_shake(dut, b"", 64, shake256=True)
    assert got_256_empty.hex() == unit_json["shake256_empty_64B"]

    got_128_abc = await _run_shake(dut, b"abc", 64, shake256=False)
    assert got_128_abc.hex() == unit_json["shake128_abc_64B"]

    got_256_abc = await _run_shake(dut, b"abc", 64, shake256=True)
    assert got_256_abc.hex() == unit_json["shake256_abc_64B"]


@cocotb.test()
async def cocotb_keccak_boundaries_and_stalls(dut):
    """Test SHAKE128/256 rate boundaries, multi-block XOF, sparse in_keep, and stalls."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_sponge(dut)

    rng = random.Random(202605)
    # Cover rate-1, rate, rate+1, small unaligned, and multi-block lengths
    test_specs = [
        (False, 1, 64, False),
        (False, 7, 168, False),
        (False, 8, 200, False),
        (False, 167, 64, False),
        (False, 168, 344, True),
        (False, 169, 400, True),
        (True, 1, 64, False),
        (True, 135, 64, False),
        (True, 136, 280, True),
        (True, 137, 400, True),
        (True, 512, 128, True),
    ]
    for shake256, in_len, out_len, sparse in test_specs:
        msg = bytes(rng.getrandbits(8) for _ in range(in_len))
        exp = (hashlib.shake_256(msg) if shake256 else hashlib.shake_128(msg)).digest(out_len)
        got = await _run_shake(
            dut,
            msg,
            out_len,
            shake256=shake256,
            rng=rng,
            stall_prob=0.30,
            sparse_keep=sparse,
        )
        assert got == exp, f"Mismatch shake256={shake256} len={in_len} out={out_len}"

    # Verify early restart via `start` mid-squeeze works cleanly
    msg_a = bytes(range(40))
    _ = await _run_shake(dut, msg_a, 16, shake256=True)  # consume only 16B
    msg_b = b"restart-check"
    got_b = await _run_shake(dut, msg_b, 64, shake256=False)
    assert got_b == hashlib.shake_128(msg_b).digest(64)


# =============================================================================
# Cocotb Tests for mu_gen_standalone (+ mu_gen)
# =============================================================================
async def _reset_mugen(dut) -> None:
    dut.rst_n.value = 0
    dut.s_axis_tdata.value = 0
    dut.s_axis_tkeep.value = 0
    dut.s_axis_tvalid.value = 0
    dut.s_axis_tlast.value = 0
    dut.s_axis_ctx_id.value = 0
    dut.s_axis_ext_mu_mode.value = 0
    dut.s_axis_ctx_len.value = 0
    dut.mem_req_ready.value = 1
    dut.mem_rdata.value = 0
    dut.mem_rvalid.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _run_mugen_tx(
    dut,
    mem_model: MetaMemModel,
    ctx_id: int,
    payload: bytes,
    ctx_len: int = 0,
    ext_mu_mode: bool = False,
    tr_bytes: bytes | None = None,
    rng: random.Random | None = None,
    bubble_prob: float = 0.0,
) -> Tuple[bytes, int]:
    if not ext_mu_mode:
        assert tr_bytes is not None and len(tr_bytes) == 64
        mem_model.load_bytes64(ctx_id, BANK_META, META_TR_POLY, tr_bytes)
    else:
        assert len(payload) == 64

    # Clear target mu slot with sentinel before transaction
    mem_model.load_bytes64(ctx_id, BANK_META, META_MU_POLY, b"\xAA" * 64)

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

    done_seen = False
    done_ctx = -1
    cycles = 0

    for idx, (tdata, tkeep, tlast) in enumerate(beats):
        while rng is not None and rng.random() < bubble_prob:
            dut.s_axis_tvalid.value = 0
            await RisingEdge(dut.clk_sys)
            cycles += 1
            if int(dut.mu_done.value) == 1:
                done_seen = True
                done_ctx = int(dut.done_ctx_id.value)

        dut.s_axis_tvalid.value = 1
        dut.s_axis_tdata.value = tdata
        dut.s_axis_tkeep.value = tkeep
        dut.s_axis_tlast.value = tlast
        dut.s_axis_ctx_id.value = ctx_id if idx == 0 else 0
        dut.s_axis_ext_mu_mode.value = (1 if ext_mu_mode else 0) if idx == 0 else 0
        dut.s_axis_ctx_len.value = ctx_len if idx == 0 else 0

        while True:
            await RisingEdge(dut.clk_sys)
            cycles += 1
            if int(dut.mu_done.value) == 1:
                done_seen = True
                done_ctx = int(dut.done_ctx_id.value)
            if int(dut.s_axis_tready.value) == 1:
                break

    dut.s_axis_tvalid.value = 0
    dut.s_axis_tdata.value = 0
    dut.s_axis_tkeep.value = 0
    dut.s_axis_tlast.value = 0

    while not done_seen:
        await RisingEdge(dut.clk_sys)
        cycles += 1
        assert cycles < 30000, "Timeout waiting for mu_done"
        if int(dut.mu_done.value) == 1:
            done_seen = True
            done_ctx = int(dut.done_ctx_id.value)

    assert done_ctx == ctx_id, f"done_ctx_id mismatch: got {done_ctx}, expected {ctx_id}"
    # Allow 1 cycle for mem_model write registration if mu_done coincided with final write
    await RisingEdge(dut.clk_sys)
    return mem_model.read_bytes64(ctx_id, BANK_META, META_MU_POLY), cycles


@cocotb.test()
async def cocotb_mugen_unit_dumps(dut):
    """Verify mu_gen against all cases in keccak_mugen_unit.json."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_mugen(dut)

    mem_model = MetaMemModel(dut, stall_prob=0.0, seed=101)
    mem_task = cocotb.start_soon(mem_model.run())

    unit_json = _load_json(DUMPS_DIR / "units" / "keccak_mugen_unit.json")
    for case in unit_json["mugen_cases"]:
        tr = bytes.fromhex(case["tr_hex"])
        ctx = bytes.fromhex(case["ctx_hex"])
        msg = bytes.fromhex(case["msg_hex"])
        exp_mu = bytes.fromhex(case["mu_hex"])

        got_mu, cyc = await _run_mugen_tx(
            dut,
            mem_model,
            ctx_id=0,
            payload=ctx + msg,
            ctx_len=len(ctx),
            ext_mu_mode=False,
            tr_bytes=tr,
        )
        assert got_mu == exp_mu, f"Mu-Gen mismatch on {case['name']}: {got_mu.hex()} != {exp_mu.hex()}"
        dut._log.info(f"[Mu-Gen] {case['name']}: PASS in {cyc} cycles")

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_mugen_acvp_levels(dut):
    """Verify mu_gen against real NIST ACVP ML-DSA-44/65/87 sign stage dumps."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_mugen(dut)

    mem_model = MetaMemModel(dut, stall_prob=0.0, seed=202)
    mem_task = cocotb.start_soon(mem_model.run())

    siggen_json = _load_json(ACVP_DIR / "ML-DSA-sigGen-FIPS204.json")
    sk_by_tcid = {}
    for g in siggen_json["testGroups"]:
        for t in g["tests"]:
            sk_by_tcid[t["tcId"]] = bytes.fromhex(t["sk"])

    for idx, lvl_tag in enumerate(["mldsa44", "mldsa65", "mldsa87"]):
        sg_dir = DUMPS_DIR / lvl_tag / "sign"
        meta = _load_json(sg_dir / "meta.json")
        sk = sk_by_tcid[meta["tcId"]]
        tr = sk[64:128]
        ctx = bytes.fromhex((sg_dir / "ctx.hex").read_text(encoding="utf-8").strip())
        msg = bytes.fromhex((sg_dir / "msg.hex").read_text(encoding="utf-8").strip())
        exp_mu = bytes.fromhex((sg_dir / "mu.hex").read_text(encoding="utf-8").strip())

        got_mu, _ = await _run_mugen_tx(
            dut,
            mem_model,
            ctx_id=idx + 1,
            payload=ctx + msg,
            ctx_len=len(ctx),
            ext_mu_mode=False,
            tr_bytes=tr,
        )
        assert got_mu == exp_mu, f"ACVP sign mu mismatch for {lvl_tag}"

    mem_model.stop()
    await mem_task


@cocotb.test()
async def cocotb_mugen_ext_mu_and_stress(dut):
    """Test ExternalMu bypass, 2048B + 255B ctx, 35% stalls, and CTX_W=3 interleaving."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_mugen(dut)

    mem_model = MetaMemModel(dut, stall_prob=0.35, seed=303)
    mem_task = cocotb.start_soon(mem_model.run())
    rng = random.Random(204204)

    # 1. ExternalMu bypass (assert zero tr reads occur!)
    for ctx_id in [0, 3, 7]:
        ext_mu = bytes(rng.getrandbits(8) for _ in range(64))
        reads_before = mem_model.read_count
        got_mu, cyc = await _run_mugen_tx(
            dut,
            mem_model,
            ctx_id=ctx_id,
            payload=ext_mu,
            ext_mu_mode=True,
            rng=rng,
            bubble_prob=0.35,
        )
        assert mem_model.read_count == reads_before, "ExternalMu bypass must not read tr!"
        assert got_mu == ext_mu, f"ExternalMu mismatch for ctx_id={ctx_id}"
        dut._log.info(f"[ExternalMu] ctx={ctx_id}: PASS in {cyc} cycles (35% stalls)")

    # 2. Long message (2048B) + max ctx_len (255B) + multi-context isolation
    saved_mus: Dict[int, bytes] = {}
    for ctx_id, msg_len, ctx_len in [(2, 2048, 255), (5, 0, 17), (1, 272, 0), (6, 136, 64)]:
        tr = bytes(rng.getrandbits(8) for _ in range(64))
        ctx = bytes(rng.getrandbits(8) for _ in range(ctx_len))
        msg = bytes(rng.getrandbits(8) for _ in range(msg_len))
        exp_mu = ref.compute_mu(tr, ref.build_pure_m_prime(msg, ctx))

        got_mu, cyc = await _run_mugen_tx(
            dut,
            mem_model,
            ctx_id=ctx_id,
            payload=ctx + msg,
            ctx_len=ctx_len,
            ext_mu_mode=False,
            tr_bytes=tr,
            rng=rng,
            bubble_prob=0.35,
        )
        assert got_mu == exp_mu, f"Stress Mu-Gen mismatch ctx={ctx_id} msg={msg_len} ctx_len={ctx_len}"
        saved_mus[ctx_id] = exp_mu
        dut._log.info(f"[Stress] ctx={ctx_id} ctx_len={ctx_len} msg_len={msg_len}: PASS in {cyc} cyc")

    # Verify per-context memory sandboxing (earlier contexts untouched)
    for ctx_id, exp_mu in saved_mus.items():
        assert mem_model.read_bytes64(ctx_id, BANK_META, META_MU_POLY) == exp_mu

    mem_model.stop()
    await mem_task


# =============================================================================
# Verilator 4.038 VPI Main Harness & Pytest Entrypoints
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
    env["MODULE"] = "tb.unit.test_keccak_mugen"
    env["TESTCASE"] = testcases
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / top_module)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{top_module}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml


def test_keccak_sponge_sim():
    """Run Cocotb + Verilator simulation suite for keccak_sponge + keccak_f1600."""
    _build_and_run_verilator(
        build_name="t05_keccak_sponge",
        top_module="keccak_sponge",
        sources=[
            REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
        ],
        testcases="cocotb_keccak_nist_vectors,cocotb_keccak_boundaries_and_stalls",
    )


def test_mu_gen_sim():
    """Run Cocotb + Verilator simulation suite for mu_gen_standalone (CTX_W=3)."""
    _build_and_run_verilator(
        build_name="t05_mu_gen",
        top_module="mu_gen_standalone",
        sources=[
            REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
            REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
            REPO_ROOT / "rtl" / "hash" / "mu_gen.sv",
            REPO_ROOT / "rtl" / "hash" / "mu_gen_standalone.sv",
        ],
        testcases="cocotb_mugen_unit_dumps,cocotb_mugen_acvp_levels,cocotb_mugen_ext_mu_and_stress",
        extra_verilator_flags=["-GCTX_W=3"],
    )


def test_rtl_static_lint_and_budgets():
    """Verify strict Verilator lint for CTX_W=1 and CTX_W=3 and 0 DSP / 0 BRAM36."""
    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_f1600.sv",
        REPO_ROOT / "rtl" / "hash" / "keccak_sponge.sv",
        REPO_ROOT / "rtl" / "hash" / "mu_gen.sv",
        REPO_ROOT / "rtl" / "hash" / "mu_gen_standalone.sv",
    ]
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
                "mu_gen_standalone",
                *[str(s) for s in sources],
            ],
            check=True,
            cwd=REPO_ROOT,
        )

    import re
    for src in sources[1:]:
        txt = src.read_text(encoding="utf-8")
        no_comments = re.sub(r"//.*", "", txt)
        assert not re.search(r"\bDSP48E[12]\b", no_comments)
        assert not re.search(r"\bRAMB36", no_comments)
