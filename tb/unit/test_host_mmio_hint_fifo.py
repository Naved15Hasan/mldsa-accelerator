"""
Unit test: mcsa_host_mmio per-context HINT_PACK FIFO (MMIO 0x94/0x98/0x9C).

Regression for the silicon-only Sign bug found on 2026-12-24 (ML-DSA-44 ACVP
SigGen tgId 1 tcId 11): a Sign job can stream a HINT_PACK packet for an attempt
that is then rejected (hint weight > omega) before the accepted attempt's
packet. The old FIFO kept both, saturated at 16 entries, and the host read the
rejected packet's beats as h. The integration TB taps aux_out directly and keeps
only the last tlast-terminated packet, so it never exercised this FIFO.

Expected behaviour: the FIFO always holds only the latest packet (a push that
follows a tlast beat restarts it). Runs for NUM_CTX=1 and NUM_CTX=2.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List, Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]

REG_FIFO_LO = 0x94
REG_FIFO_HI = 0x98
REG_FIFO_CTL = 0x9C  # rd: {cnt[4:0], 0, head_tlast, !empty}; wr: bit0 pop, bit1 clear


def _addr(ctx: int, reg: int) -> int:
    return (ctx << 8) | reg


async def axi_write(dut, addr: int, data: int) -> None:
    dut.s_axi_awaddr.value = addr
    dut.s_axi_awvalid.value = 1
    dut.s_axi_wdata.value = data
    dut.s_axi_wstrb.value = 0xF
    dut.s_axi_wvalid.value = 1
    dut.s_axi_bready.value = 1
    aw_done = w_done = False
    while not (aw_done and w_done):
        await RisingEdge(dut.clk_sys)
        if int(dut.s_axi_awready.value) and not aw_done:
            aw_done = True
        if int(dut.s_axi_wready.value) and not w_done:
            w_done = True
        if aw_done:
            dut.s_axi_awvalid.value = 0
        if w_done:
            dut.s_axi_wvalid.value = 0
    while not int(dut.s_axi_bvalid.value):
        await RisingEdge(dut.clk_sys)
    await RisingEdge(dut.clk_sys)


async def axi_read(dut, addr: int) -> int:
    dut.s_axi_araddr.value = addr
    dut.s_axi_arvalid.value = 1
    dut.s_axi_rready.value = 1
    while True:
        await RisingEdge(dut.clk_sys)
        if int(dut.s_axi_arready.value):
            break
    dut.s_axi_arvalid.value = 0
    while not int(dut.s_axi_rvalid.value):
        await RisingEdge(dut.clk_sys)
    val = int(dut.s_axi_rdata.value)
    await RisingEdge(dut.clk_sys)
    return val


async def push_packet(dut, ctx: int, words: List[int]) -> None:
    for i, w in enumerate(words):
        dut.aux_out_tdata.value = w
        dut.aux_out_tlast.value = int(i == len(words) - 1)
        dut.aux_out_ctx_id.value = ctx
        dut.aux_out_tvalid.value = 1
        await RisingEdge(dut.clk_sys)
    dut.aux_out_tvalid.value = 0
    dut.aux_out_tlast.value = 0
    await RisingEdge(dut.clk_sys)


async def fifo_count(dut, ctx: int) -> int:
    return (await axi_read(dut, _addr(ctx, REG_FIFO_CTL)) >> 3) & 0x1F


async def drain(dut, ctx: int) -> List[Tuple[int, int]]:
    out = []
    while True:
        ctl = await axi_read(dut, _addr(ctx, REG_FIFO_CTL))
        if not (ctl & 1):
            return out
        lo = await axi_read(dut, _addr(ctx, REG_FIFO_LO))
        hi = await axi_read(dut, _addr(ctx, REG_FIFO_HI))
        out.append(((hi << 32) | lo, (ctl >> 1) & 1))
        await axi_write(dut, _addr(ctx, REG_FIFO_CTL), 0x1)
        assert len(out) <= 16, "FIFO never drained"


def _pkt(tag: int, n: int = 11) -> List[int]:
    return [(tag << 56) | (i << 8) | 0xA5 for i in range(n)]


async def _setup(dut) -> int:
    num_ctx = int(os.environ.get("HFIFO_NUM_CTX", "1"))
    cocotb.start_soon(Clock(dut.clk_sys, 10, units="ns").start())
    for sig in ("s_axi_awvalid", "s_axi_wvalid", "s_axi_arvalid", "aux_out_tvalid", "aux_out_tlast"):
        getattr(dut, sig).value = 0
    dut.s_axi_bready.value = 1
    dut.s_axi_rready.value = 1
    dut.aux_out_ctx_id.value = 0
    dut.rst_n.value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    for _ in range(2):
        await RisingEdge(dut.clk_sys)
    hw_ctx = (await axi_read(dut, 0xAC)) & 0xFF  # HW_CFG low byte = elaborated NUM_CTX
    assert hw_ctx == num_ctx, f"DUT elaborated NUM_CTX={hw_ctx}, test expects {num_ctx}"
    for c in range(num_ctx):
        await axi_write(dut, _addr(c, REG_FIFO_CTL), 0x2)
    return num_ctx


@cocotb.test()
async def single_packet_roundtrip(dut):
    num_ctx = await _setup(dut)
    for c in range(num_ctx):
        a = _pkt(0x10 + c)
        await push_packet(dut, c, a)
        got = await drain(dut, c)
        assert [w for w, _ in got] == a, f"ctx{c}: {got}"
        assert [t for _, t in got] == [0] * 10 + [1], f"ctx{c} tlast: {got}"


@cocotb.test()
async def rejected_attempt_packet_is_dropped(dut):
    """Two (and three) back-to-back packets: only the last one must be read."""
    num_ctx = await _setup(dut)
    for c in range(num_ctx):
        rej, acc = _pkt(0x20 + c), _pkt(0x30 + c)
        await push_packet(dut, c, rej)
        await push_packet(dut, c, acc)
        assert await fifo_count(dut, c) == 11
        got = await drain(dut, c)
        assert [w for w, _ in got] == acc, f"ctx{c}: got {[hex(w) for w, _ in got]}"
        assert got[-1][1] == 1

        await push_packet(dut, c, _pkt(0x40 + c))
        await push_packet(dut, c, _pkt(0x50 + c))
        await push_packet(dut, c, _pkt(0x60 + c))
        got = await drain(dut, c)
        assert [w for w, _ in got] == _pkt(0x60 + c), f"ctx{c}: 3-packet case"


@cocotb.test()
async def packets_are_routed_per_context(dut):
    num_ctx = await _setup(dut)
    if num_ctx < 2:
        return
    await push_packet(dut, 1, _pkt(0x6F))
    assert await fifo_count(dut, 0) == 0, "ctx1 packet leaked into ctx0"
    await axi_write(dut, _addr(1, REG_FIFO_CTL), 0x2)
    assert await fifo_count(dut, 1) == 0
    await push_packet(dut, 0, _pkt(0x70))
    await push_packet(dut, 1, _pkt(0x71))
    await push_packet(dut, 1, _pkt(0x72))  # restarts ctx1 only
    assert [w for w, _ in await drain(dut, 0)] == _pkt(0x70)
    assert [w for w, _ in await drain(dut, 1)] == _pkt(0x72)


@cocotb.test()
async def clear_resets_and_unterminated_stream_saturates(dut):
    num_ctx = await _setup(dut)
    c = num_ctx - 1
    await push_packet(dut, c, _pkt(0x80))
    await axi_write(dut, _addr(c, REG_FIFO_CTL), 0x2)
    assert await fifo_count(dut, c) == 0
    # 18 beats with no tlast: no restart, FIFO saturates at 16 (pre-fix behaviour kept)
    words = _pkt(0x90, 18)
    for w in words:
        dut.aux_out_tdata.value = w
        dut.aux_out_tlast.value = 0
        dut.aux_out_ctx_id.value = c
        dut.aux_out_tvalid.value = 1
        await RisingEdge(dut.clk_sys)
    dut.aux_out_tvalid.value = 0
    await RisingEdge(dut.clk_sys)
    assert await fifo_count(dut, c) == 16
    got = await drain(dut, c)
    assert [w for w, _ in got] == words[:16]


def _run(num_ctx: int) -> None:
    import subprocess
    import cocotb.config
    from tb.unit.test_uart_csr_burst import _VERILATOR_4038_MAIN

    sim_build = REPO_ROOT / "sim_build" / f"host_mmio_hint_fifo_ctx{num_ctx}"
    sim_build.mkdir(parents=True, exist_ok=True)
    main_cpp = sim_build / "verilator_main.cpp"
    # Verilator 4.038 ignores -GNUM_CTX on this top, so NUM_CTX=2 goes through a wrapper.
    top = "mcsa_host_mmio" if num_ctx == 1 else "tb_host_mmio_ctx2_wrap"
    main_cpp.write_text(_VERILATOR_4038_MAIN.replace("mcsa_wrapper", top), encoding="utf-8")
    results = sim_build / "results.xml"
    if results.exists():
        results.unlink()  # never trust a stale results.xml

    libs_dir = cocotb.config.libs_dir
    cmd = [
        os.environ.get("MCSA_VERILATOR", "verilator"),
        "-cc", "--exe", "-Mdir", str(sim_build), "-DCOCOTB_SIM=1",
        "--top-module", top,
        "--vpi", "--public-flat-rw", "--prefix", "Vtop", "-o", top,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv", f"-I{REPO_ROOT / 'rtl' / 'pkg'}",
        str(main_cpp),
        str(REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv"),
        str(REPO_ROOT / "rtl" / "top" / "mcsa_host_mmio.sv"),
        *([str(REPO_ROOT / "tb" / "unit" / "tb_host_mmio_ctx2_wrap.sv")] if num_ctx == 2 else []),
    ]
    subprocess.run(cmd, check=True, cwd=sim_build)
    for stale in sim_build.glob("*.a"):  # verilated.mk appends to Vtop__ALL.a
        stale.unlink()
    subprocess.run(["make", "-j4", "-C", str(sim_build), "-f", "Vtop.mk"], check=True)

    env = os.environ.copy()
    env["MODULE"] = "tb.unit.test_host_mmio_hint_fifo"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(results)
    env["HFIFO_NUM_CTX"] = str(num_ctx)
    subprocess.run([str(sim_build / top)], check=True, env=env, cwd=REPO_ROOT)

    xml = results.read_text(encoding="utf-8")
    assert xml.count("<testcase") == 4, xml
    assert "failure" not in xml and "error" not in xml, xml


def test_hint_fifo_numctx1():
    _run(1)


def test_hint_fifo_numctx2():
    _run(2)
