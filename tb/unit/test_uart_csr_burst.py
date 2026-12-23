#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for T14_WRAPPER_UART_CSR_HPM (rtl/top/*.sv).

Verifies:
  1. 3 Mbps UART-to-AXI4-Lite bridge (8N1 TX/RX, ACK/NAK, little-endian R/W)
  2. CSR map (0x000-0x03C) R/W, reset defaults, and SLVERR on RO/unmapped access
  3. Mode 1 single-job dispatch, status latching, and 64-bit HPM counters + clear
  4. Mode 2 10,000-job back-to-back Burst Generator at full clk_sys line rate
  5. Edge cases: BURST_CNT == 0 immediate completion and mid-burst Soft Reset
  6. Mode 2 BURST_VALID_CNT (0x018): per-job verify_valid accounting over a burst
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]

CLK_FREQ_HZ = 150_000_000
BAUD_RATE = 3_000_000
CLKS_PER_BIT = CLK_FREQ_HZ // BAUD_RATE  # 50 cycles

CMD_WRITE = 0x57  # 'W'
CMD_READ = 0x52   # 'R'
RESP_ACK = 0x06
RESP_NAK = 0x15

ADDR_CTRL = 0x0000
ADDR_JOB_CFG = 0x0004
ADDR_STATUS = 0x0008
ADDR_BURST_CNT = 0x0010
ADDR_BURST_DONE_CNT = 0x0014
ADDR_BURST_VALID_CNT = 0x0018
ADDR_HPM_TOTAL_LO = 0x0020
ADDR_HPM_TOTAL_HI = 0x0024
ADDR_HPM_NTT_LO = 0x0028
ADDR_HPM_NTT_HI = 0x002C
ADDR_HPM_PWM_LO = 0x0030
ADDR_HPM_PWM_HI = 0x0034
ADDR_HPM_SPEC_LO = 0x0038
ADDR_HPM_SPEC_HI = 0x003C


async def wait_cycles(dut, cycles: int) -> None:
    for _ in range(cycles):
        await RisingEdge(dut.clk_sys)


async def uart_send_byte(dut, byte_val: int) -> None:
    """Drive 1 byte (8N1, LSB first) onto dut.uart_rx."""
    dut.uart_rx.value = 0  # Start bit
    await wait_cycles(dut, CLKS_PER_BIT)
    for bit_idx in range(8):
        dut.uart_rx.value = (byte_val >> bit_idx) & 0x1
        await wait_cycles(dut, CLKS_PER_BIT)
    dut.uart_rx.value = 1  # Stop bit
    await wait_cycles(dut, CLKS_PER_BIT)


async def uart_recv_byte(dut, timeout_cycles: int = 20000) -> int:
    """Sample 1 byte (8N1, LSB first) from dut.uart_tx."""
    for _ in range(timeout_cycles):
        if int(dut.uart_tx.value) == 0:
            break
        await RisingEdge(dut.clk_sys)
    else:
        raise TimeoutError("Timed out waiting for UART TX start bit")

    # Align to center of start bit, verify still low
    await wait_cycles(dut, CLKS_PER_BIT // 2)
    assert int(dut.uart_tx.value) == 0, "False UART start bit detected"

    val = 0
    for bit_idx in range(8):
        await wait_cycles(dut, CLKS_PER_BIT)
        val |= (int(dut.uart_tx.value) & 0x1) << bit_idx

    await wait_cycles(dut, CLKS_PER_BIT)
    assert int(dut.uart_tx.value) == 1, "UART stop bit framing error"
    return val


async def uart_write_csr(dut, addr: int, data: int) -> int:
    """Send UART Write command and return ACK/NAK byte."""
    frame = [
        CMD_WRITE,
        addr & 0xFF,
        (addr >> 8) & 0xFF,
        data & 0xFF,
        (data >> 8) & 0xFF,
        (data >> 16) & 0xFF,
        (data >> 24) & 0xFF,
    ]
    for b in frame:
        await uart_send_byte(dut, b)
    return await uart_recv_byte(dut)


async def uart_read_csr(dut, addr: int) -> Tuple[int, int]:
    """Send UART Read command and return (ack_byte, rdata_u32)."""
    frame = [CMD_READ, addr & 0xFF, (addr >> 8) & 0xFF]
    for b in frame:
        await uart_send_byte(dut, b)
    ack = await uart_recv_byte(dut)
    b0 = await uart_recv_byte(dut)
    b1 = await uart_recv_byte(dut)
    b2 = await uart_recv_byte(dut)
    b3 = await uart_recv_byte(dut)
    rdata = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    return ack, rdata


async def uart_read_hpm64(dut, lo_addr: int, hi_addr: int) -> int:
    ack_lo, lo = await uart_read_csr(dut, lo_addr)
    assert ack_lo == RESP_ACK
    ack_hi, hi = await uart_read_csr(dut, hi_addr)
    assert ack_hi == RESP_ACK
    return lo | (hi << 32)


class CoreResponderModel:
    """Behavioral ML-DSA core responder for mcsa_wrapper verification."""

    def __init__(self, dut, job_latency: int = 8, invalid_every: int = 0) -> None:
        self.dut = dut
        self.job_latency = job_latency
        # When > 0, every invalid_every-th Verify job reports verify_valid=0
        self.invalid_every = invalid_every
        self.valid_jobs = 0
        self.running = True
        self.jobs_seen = 0
        self.soft_reset_seen = 0
        self.last_cfg = None

    async def run(self) -> None:
        active = False
        cnt = 0
        self.dut.core_job_ready.value = 1
        self.dut.core_job_done.value = 0
        self.dut.core_verify_valid.value = 0
        self.dut.core_cache_hit.value = 0
        self.dut.core_final_kappa.value = 0
        self.dut.core_ntt_busy.value = 0
        self.dut.core_pwm_busy.value = 0
        self.dut.core_spec_hit_pulse.value = 0

        def verify_result() -> int:
            if self.last_cfg[0] != 2:
                return 0
            if self.invalid_every > 0 and (self.jobs_seen % self.invalid_every) == 0:
                return 0
            self.valid_jobs += 1
            return 1

        while self.running:
            await RisingEdge(self.dut.clk_sys)

            if int(self.dut.core_soft_reset.value):
                self.soft_reset_seen += 1
                active = False
                cnt = 0
                self.dut.core_job_ready.value = 1
                self.dut.core_job_done.value = 0
                self.dut.core_ntt_busy.value = 0
                self.dut.core_pwm_busy.value = 0
                self.dut.core_spec_hit_pulse.value = 0
                continue

            self.dut.core_job_done.value = 0
            self.dut.core_spec_hit_pulse.value = 0

            if not active:
                if int(self.dut.core_job_valid.value) and int(self.dut.core_job_ready.value):
                    self.jobs_seen += 1
                    self.last_cfg = (
                        int(self.dut.core_job_op.value),
                        int(self.dut.core_job_lvl.value),
                        int(self.dut.core_job_hedged.value),
                        int(self.dut.core_job_ext_mu.value),
                    )
                    if self.job_latency <= 1:
                        self.dut.core_job_done.value = 1
                        self.dut.core_verify_valid.value = verify_result()
                        self.dut.core_cache_hit.value = self.last_cfg[2] | self.last_cfg[3]
                        self.dut.core_final_kappa.value = self.last_cfg[1] + 1
                        self.dut.core_spec_hit_pulse.value = 1
                    else:
                        active = True
                        cnt = 1
                        self.dut.core_job_ready.value = 0
                        self.dut.core_ntt_busy.value = 1
                        self.dut.core_pwm_busy.value = 0
            else:
                # Deterministic HPM activity profile
                self.dut.core_ntt_busy.value = 1 if cnt < (self.job_latency - 2) else 0
                self.dut.core_pwm_busy.value = 1 if (1 <= cnt < self.job_latency - 1) else 0
                if cnt == 1:
                    self.dut.core_spec_hit_pulse.value = 1

                if cnt >= self.job_latency - 1:
                    active = False
                    cnt = 0
                    self.dut.core_job_ready.value = 1
                    self.dut.core_job_done.value = 1
                    self.dut.core_verify_valid.value = verify_result()
                    self.dut.core_cache_hit.value = self.last_cfg[2] | self.last_cfg[3]
                    self.dut.core_final_kappa.value = self.last_cfg[1] + 3
                    self.dut.core_ntt_busy.value = 0
                    self.dut.core_pwm_busy.value = 0
                else:
                    cnt += 1


async def reset_dut(dut) -> None:
    dut.rst_n.value = 0
    dut.uart_rx.value = 1
    dut.core_job_ready.value = 1
    dut.core_job_done.value = 0
    dut.core_verify_valid.value = 0
    dut.core_cache_hit.value = 0
    dut.core_final_kappa.value = 0
    dut.core_ntt_busy.value = 0
    dut.core_pwm_busy.value = 0
    dut.core_spec_hit_pulse.value = 0
    await wait_cycles(dut, 10)
    dut.rst_n.value = 1
    await wait_cycles(dut, 10)


@cocotb.test()
async def cocotb_test_uart_csr_rw_and_slverr(dut):
    """Verify UART-AXI R/W, reset defaults, and SLVERR on RO/unmapped CSRs."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    await reset_dut(dut)

    # Check reset defaults
    ack, burst_cnt = await uart_read_csr(dut, ADDR_BURST_CNT)
    assert ack == RESP_ACK
    assert burst_cnt == 10000, f"Expected default BURST_CNT=10000, got {burst_cnt}"

    ack, status = await uart_read_csr(dut, ADDR_STATUS)
    assert ack == RESP_ACK
    assert status == 0, f"Expected STATUS=0 after reset, got 0x{status:08x}"

    # Write and read back JOB_CFG
    cfg_val = 0b11_10_01  # ext_mu=1, hedged=1, lvl=2(87), op=1(Sign)
    assert await uart_write_csr(dut, ADDR_JOB_CFG, cfg_val) == RESP_ACK
    ack, rd = await uart_read_csr(dut, ADDR_JOB_CFG)
    assert ack == RESP_ACK
    assert rd == cfg_val

    # Write and read back BURST_CNT
    assert await uart_write_csr(dut, ADDR_BURST_CNT, 0x1234_5678) == RESP_ACK
    ack, rd = await uart_read_csr(dut, ADDR_BURST_CNT)
    assert ack == RESP_ACK
    assert rd == 0x1234_5678

    # Toggle CTRL.burst_mode_en (bit 2)
    assert await uart_write_csr(dut, ADDR_CTRL, 0x4) == RESP_ACK
    ack, rd = await uart_read_csr(dut, ADDR_CTRL)
    assert ack == RESP_ACK
    assert rd == 0x4
    assert int(dut.burst_mode_en.value) == 1

    # SLVERR on RO register write and unmapped register R/W
    assert await uart_write_csr(dut, ADDR_STATUS, 0xFFFF_FFFF) == RESP_NAK
    assert await uart_write_csr(dut, 0x00FC, 0xCAFE_BABE) == RESP_NAK
    ack, rd = await uart_read_csr(dut, 0x00FC)
    assert ack == RESP_NAK
    assert rd == 0xDEAD_BEEF


@cocotb.test()
async def cocotb_test_mode1_single_job_and_hpm(dut):
    """Verify Mode 1 single job dispatch, STATUS latching, and 64-bit HPM counters."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    await reset_dut(dut)

    responder = CoreResponderModel(dut, job_latency=8)
    cocotb.start_soon(responder.run())

    # Configure: Verify (op=2), ML-DSA-65 (lvl=1), hedged=1, ext_mu=1 -> 0b11_01_10 = 0x36
    assert await uart_write_csr(dut, ADDR_JOB_CFG, 0x36) == RESP_ACK
    # Mode 1 (burst_mode_en=0), Start Job (bit 0)
    assert await uart_write_csr(dut, ADDR_CTRL, 0x1) == RESP_ACK

    # Wait for job completion
    for _ in range(50):
        if int(dut.sys_busy.value) == 0 and responder.jobs_seen == 1:
            break
        await RisingEdge(dut.clk_sys)
    else:
        raise TimeoutError("Mode 1 job did not complete")

    assert responder.last_cfg == (2, 1, 1, 1), f"Unexpected job cfg: {responder.last_cfg}"

    ack, status = await uart_read_csr(dut, ADDR_STATUS)
    assert ack == RESP_ACK
    busy = (status >> 0) & 1
    done = (status >> 1) & 1
    verify_valid = (status >> 2) & 1
    cache_hit = (status >> 3) & 1
    kappa = (status >> 4) & 0xFFFF
    assert busy == 0
    assert done == 1
    assert verify_valid == 1
    assert cache_hit == 1
    assert kappa == 4, f"Expected kappa=4, got {kappa}"

    ack, done_cnt = await uart_read_csr(dut, ADDR_BURST_DONE_CNT)
    assert ack == RESP_ACK
    assert done_cnt == 1

    # Verify HPM counters recorded nonzero hardware cycles & events
    hpm_total = await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI)
    hpm_ntt = await uart_read_hpm64(dut, ADDR_HPM_NTT_LO, ADDR_HPM_NTT_HI)
    hpm_pwm = await uart_read_hpm64(dut, ADDR_HPM_PWM_LO, ADDR_HPM_PWM_HI)
    hpm_spec = await uart_read_hpm64(dut, ADDR_HPM_SPEC_LO, ADDR_HPM_SPEC_HI)

    assert hpm_total > 0, "HPM_TOTAL_CYC should be > 0"
    assert hpm_ntt > 0, "HPM_NTT_BUSY should be > 0"
    assert hpm_pwm > 0, "HPM_PWM_BUSY should be > 0"
    assert hpm_spec == 1, f"Expected HPM_SPEC_HITS=1, got {hpm_spec}"

    # Clear HPM counters via CTRL[3]
    assert await uart_write_csr(dut, ADDR_CTRL, 0x8) == RESP_ACK
    assert await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI) == 0
    assert await uart_read_hpm64(dut, ADDR_HPM_NTT_LO, ADDR_HPM_NTT_HI) == 0
    assert await uart_read_hpm64(dut, ADDR_HPM_PWM_LO, ADDR_HPM_PWM_HI) == 0
    assert await uart_read_hpm64(dut, ADDR_HPM_SPEC_LO, ADDR_HPM_SPEC_HI) == 0

    responder.running = False


@cocotb.test()
async def cocotb_test_mode2_10k_burst_line_rate(dut):
    """Verify Mode 2 10,000-job back-to-back Burst Generator at full clk_sys line rate."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    await reset_dut(dut)

    # 1-cycle responder exercises line-rate BG_DISPATCH <-> BG_WAIT_DONE turnaround
    responder = CoreResponderModel(dut, job_latency=1)
    cocotb.start_soon(responder.run())

    # Clear HPM, ensure default BURST_CNT = 10000, Sign ML-DSA-65
    assert await uart_write_csr(dut, ADDR_JOB_CFG, 0x05) == RESP_ACK
    ack, bcnt = await uart_read_csr(dut, ADDR_BURST_CNT)
    assert ack == RESP_ACK and bcnt == 10000

    # Enable Burst Mode (bit 2) + Start Job (bit 0)
    assert await uart_write_csr(dut, ADDR_CTRL, 0x5) == RESP_ACK

    for _ in range(50000):
        if int(dut.sys_busy.value) == 0 and responder.jobs_seen == 10000:
            break
        await RisingEdge(dut.clk_sys)
    else:
        raise TimeoutError(f"10k burst timed out at {responder.jobs_seen} jobs")

    ack, done_cnt = await uart_read_csr(dut, ADDR_BURST_DONE_CNT)
    assert ack == RESP_ACK
    assert done_cnt == 10000, f"Expected BURST_DONE_CNT=10000, got {done_cnt}"

    ack, status = await uart_read_csr(dut, ADDR_STATUS)
    assert ack == RESP_ACK
    assert (status & 0x3) == 0x2, f"Expected busy=0, done=1, got status=0x{status:08x}"

    hpm_total = await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI)
    hpm_spec = await uart_read_hpm64(dut, ADDR_HPM_SPEC_LO, ADDR_HPM_SPEC_HI)
    # 10,000 jobs * 2 cycles/job (BG_DISPATCH -> BG_WAIT_DONE)
    assert hpm_total == 20000, f"Expected exact line-rate 20000 cycles, got {hpm_total}"
    assert hpm_spec == 10000, f"Expected 10000 spec hits, got {hpm_spec}"

    responder.running = False


@cocotb.test()
async def cocotb_test_mode2_verify_valid_cnt(dut):
    """Verify BURST_VALID_CNT counts exactly the Mode-2 Verify jobs that returned verify_valid=1."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    await reset_dut(dut)

    for n_jobs, invalid_every, latency in ((1000, 0, 1), (1000, 97, 1), (64, 5, 12)):
        responder = CoreResponderModel(dut, job_latency=latency, invalid_every=invalid_every)
        cocotb.start_soon(responder.run())
        # Verify ML-DSA-65 (op=2, lvl=1)
        assert await uart_write_csr(dut, ADDR_JOB_CFG, 0x06) == RESP_ACK
        assert await uart_write_csr(dut, ADDR_BURST_CNT, n_jobs) == RESP_ACK
        assert await uart_write_csr(dut, ADDR_CTRL, 0x5) == RESP_ACK
        for _ in range(n_jobs * (latency + 4) + 5000):
            if int(dut.sys_busy.value) == 0 and responder.jobs_seen == n_jobs:
                break
            await RisingEdge(dut.clk_sys)
        else:
            raise TimeoutError(f"verify burst timed out at {responder.jobs_seen} jobs")

        ack, done_cnt = await uart_read_csr(dut, ADDR_BURST_DONE_CNT)
        assert ack == RESP_ACK and done_cnt == n_jobs, f"BURST_DONE_CNT={done_cnt}, expected {n_jobs}"
        ack, valid_cnt = await uart_read_csr(dut, ADDR_BURST_VALID_CNT)
        assert ack == RESP_ACK
        assert valid_cnt == responder.valid_jobs, (
            f"BURST_VALID_CNT={valid_cnt}, responder reported {responder.valid_jobs} valid verifies"
        )
        if invalid_every == 0:
            assert valid_cnt == n_jobs
        else:
            assert valid_cnt == n_jobs - (n_jobs // invalid_every)
        responder.running = False
        await wait_cycles(dut, 4)

    # A Sign burst must never count as a valid verify; start_job clears the counter
    responder = CoreResponderModel(dut, job_latency=1)
    cocotb.start_soon(responder.run())
    assert await uart_write_csr(dut, ADDR_JOB_CFG, 0x05) == RESP_ACK
    assert await uart_write_csr(dut, ADDR_BURST_CNT, 100) == RESP_ACK
    assert await uart_write_csr(dut, ADDR_CTRL, 0x5) == RESP_ACK
    for _ in range(5000):
        if int(dut.sys_busy.value) == 0 and responder.jobs_seen == 100:
            break
        await RisingEdge(dut.clk_sys)
    ack, valid_cnt = await uart_read_csr(dut, ADDR_BURST_VALID_CNT)
    assert ack == RESP_ACK and valid_cnt == 0, f"Sign burst BURST_VALID_CNT={valid_cnt}, expected 0"

    # Soft reset clears the counter; the register is read-only (SLVERR -> NAK on write)
    assert await uart_write_csr(dut, ADDR_BURST_VALID_CNT, 0x1234) == RESP_NAK
    assert await uart_write_csr(dut, ADDR_CTRL, 0x2) == RESP_ACK
    ack, valid_cnt = await uart_read_csr(dut, ADDR_BURST_VALID_CNT)
    assert ack == RESP_ACK and valid_cnt == 0
    responder.running = False


@cocotb.test()
async def cocotb_test_mode2_zero_burst_and_soft_reset(dut):
    """Verify BURST_CNT=0 immediate completion and mid-burst Soft Reset recovery."""
    cocotb.start_soon(Clock(dut.clk_sys, 6666, units="ps").start())
    await reset_dut(dut)

    responder = CoreResponderModel(dut, job_latency=200)
    cocotb.start_soon(responder.run())

    # 1. BURST_CNT == 0 should complete immediately without dispatching any job
    assert await uart_write_csr(dut, ADDR_BURST_CNT, 0) == RESP_ACK
    assert await uart_write_csr(dut, ADDR_CTRL, 0x5) == RESP_ACK
    await wait_cycles(dut, 10)
    assert responder.jobs_seen == 0
    ack, status = await uart_read_csr(dut, ADDR_STATUS)
    assert ack == RESP_ACK and (status & 0x3) == 0x2

    # 2. Start a long burst and issue Soft Reset (CTRL[1]) mid-flight
    assert await uart_write_csr(dut, ADDR_BURST_CNT, 50) == RESP_ACK
    assert await uart_write_csr(dut, ADDR_CTRL, 0x5) == RESP_ACK
    await wait_cycles(dut, 20)
    assert int(dut.sys_busy.value) == 1

    # Soft reset (keep burst_mode_en=0, set bit 1)
    assert await uart_write_csr(dut, ADDR_CTRL, 0x2) == RESP_ACK
    await wait_cycles(dut, 5)
    assert int(dut.sys_busy.value) == 0
    assert responder.soft_reset_seen >= 1

    ack, done_cnt = await uart_read_csr(dut, ADDR_BURST_DONE_CNT)
    assert ack == RESP_ACK and done_cnt == 0
    assert await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI) == 0

    responder.running = False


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


def test_uart_csr_burst_sim():
    """Run Cocotb + Verilator simulation suite for mcsa_wrapper."""
    import subprocess
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / "t14_wrapper"
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN, encoding="utf-8")

    sources = [
        REPO_ROOT / "rtl" / "pkg" / "mcsa_pkg.sv",
        REPO_ROOT / "rtl" / "top" / "uart_axi_bridge.sv",
        REPO_ROOT / "rtl" / "top" / "mcsa_csr_hpm.sv",
        REPO_ROOT / "rtl" / "top" / "burst_gen.sv",
        REPO_ROOT / "rtl" / "top" / "mcsa_wrapper.sv",
    ]

    libs_dir = cocotb.config.libs_dir
    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", "mcsa_wrapper",
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", "mcsa_wrapper",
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
    env["MODULE"] = "tb.unit.test_uart_csr_burst"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(sim_build / "mcsa_wrapper")]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / "mcsa_wrapper.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    assert "failure" not in results_xml and "error" not in results_xml, results_xml
