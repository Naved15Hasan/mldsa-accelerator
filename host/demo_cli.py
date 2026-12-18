#!/usr/bin/env python3
"""MCSA-Lite v2.0 Host CLI over 3 Mbps UART-AXI Bridge.

Supports Mode 1 (single job / live ACVP control), Mode 2 (10k-job on-chip
Burst Generator benchmark), HPM 64-bit telemetry readout, and --self-test.
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
from dataclasses import dataclass
from typing import Dict, Optional, Protocol

# ---------------------------------------------------------------------------
# Core CSR Map (SSOT Section 6, Base 0x0000)
# ---------------------------------------------------------------------------
CSR_CTRL = 0x000
CSR_JOB_CFG = 0x004
CSR_STATUS = 0x008
CSR_BURST_CNT = 0x010
CSR_BURST_DONE_CNT = 0x014
CSR_HPM_TOTAL_LO = 0x020
CSR_HPM_TOTAL_HI = 0x024
CSR_HPM_NTT_LO = 0x028
CSR_HPM_NTT_HI = 0x02C
CSR_HPM_PWM_LO = 0x030
CSR_HPM_PWM_HI = 0x034
CSR_HPM_SPEC_LO = 0x038
CSR_HPM_SPEC_HI = 0x03C

CTRL_START = 1 << 0
CTRL_SOFT_RST = 1 << 1
CTRL_BURST_EN = 1 << 2
CTRL_HPM_CLR = 1 << 3

OP_MAP = {"keygen": 0, "sign": 1, "verify": 2}
LVL_MAP = {44: 0, 65: 1, 87: 2}

CMD_WRITE = 0x57  # 'W'
CMD_READ = 0x52   # 'R'
RESP_ACK = 0x06
RESP_NAK = 0x15

CLK_FREQ_MHZ = 150.0


class ByteTransport(Protocol):
    def write(self, data: bytes) -> int: ...
    def read(self, size: int = 1) -> bytes: ...


def encode_write_frame(addr: int, value: int) -> bytes:
    """Encode a 7-byte UART-AXI write frame (little-endian)."""
    return struct.pack("<BHI", CMD_WRITE, addr & 0xFFFF, value & 0xFFFFFFFF)


def encode_read_frame(addr: int) -> bytes:
    """Encode a 3-byte UART-AXI read frame (little-endian)."""
    return struct.pack("<BH", CMD_READ, addr & 0xFFFF)


def pack_job_cfg(op: str, lvl: int, hedged: bool = False, ext_mu: bool = False) -> int:
    """Pack JOB_CFG register bits [5:0]."""
    op_code = OP_MAP[op.lower()]
    lvl_code = LVL_MAP[lvl]
    return (
        (op_code & 0x3)
        | ((lvl_code & 0x3) << 2)
        | ((1 if hedged else 0) << 4)
        | ((1 if ext_mu else 0) << 5)
    )


@dataclass
class StatusReg:
    busy: bool
    done: bool
    verify_valid: bool
    cache_hit: bool
    final_kappa: int

    @classmethod
    def from_word(cls, word: int) -> "StatusReg":
        return cls(
            busy=bool((word >> 0) & 1),
            done=bool((word >> 1) & 1),
            verify_valid=bool((word >> 2) & 1),
            cache_hit=bool((word >> 3) & 1),
            final_kappa=(word >> 4) & 0xFFFF,
        )


class UartAxiClient:
    """Client for the MCSA-Lite v2.0 3 Mbps UART-AXI4-Lite bridge."""

    def __init__(self, transport: ByteTransport) -> None:
        self.transport = transport

    def write_csr(self, addr: int, value: int) -> None:
        self.transport.write(encode_write_frame(addr, value))
        ack = self.transport.read(1)
        if len(ack) != 1:
            raise TimeoutError(f"UART timeout waiting for write ACK at 0x{addr:03X}")
        if ack[0] != RESP_ACK:
            raise RuntimeError(f"UART write NAK (0x{ack[0]:02X}) at 0x{addr:03X}")

    def read_csr(self, addr: int) -> int:
        self.transport.write(encode_read_frame(addr))
        resp = self.transport.read(5)
        if len(resp) != 5:
            raise TimeoutError(f"UART timeout waiting for read response at 0x{addr:03X}")
        if resp[0] != RESP_ACK:
            raise RuntimeError(f"UART read NAK (0x{resp[0]:02X}) at 0x{addr:03X}")
        return struct.unpack("<I", resp[1:5])[0]

    def read_hpm64(self, lo_addr: int) -> int:
        lo = self.read_csr(lo_addr)
        hi = self.read_csr(lo_addr + 4)
        return (hi << 32) | lo

    def read_hpm(self) -> Dict[str, float]:
        total_cyc = self.read_hpm64(CSR_HPM_TOTAL_LO)
        ntt_busy = self.read_hpm64(CSR_HPM_NTT_LO)
        pwm_busy = self.read_hpm64(CSR_HPM_PWM_LO)
        spec_hits = self.read_hpm64(CSR_HPM_SPEC_LO)
        return {
            "total_cyc": total_cyc,
            "ntt_busy": ntt_busy,
            "pwm_busy": pwm_busy,
            "spec_hits": spec_hits,
            "elapsed_us": total_cyc / CLK_FREQ_MHZ,
        }

    def soft_reset(self) -> None:
        self.write_csr(CSR_CTRL, CTRL_SOFT_RST)

    def clear_hpm(self) -> None:
        self.write_csr(CSR_CTRL, CTRL_HPM_CLR)

    def wait_done(self, timeout_s: float = 10.0, poll_interval_s: float = 0.001) -> StatusReg:
        deadline = time.monotonic() + timeout_s
        while True:
            st = StatusReg.from_word(self.read_csr(CSR_STATUS))
            if not st.busy and st.done:
                return st
            if time.monotonic() >= deadline:
                raise TimeoutError("Timed out waiting for MCSA job completion")
            if poll_interval_s > 0:
                time.sleep(poll_interval_s)

    def run_single_job(
        self,
        op: str = "sign",
        lvl: int = 65,
        hedged: bool = False,
        ext_mu: bool = True,
        timeout_s: float = 5.0,
    ) -> Dict[str, object]:
        self.clear_hpm()
        self.write_csr(CSR_JOB_CFG, pack_job_cfg(op, lvl, hedged=hedged, ext_mu=ext_mu))
        self.write_csr(CSR_CTRL, CTRL_START)
        st = self.wait_done(timeout_s=timeout_s)
        hpm = self.read_hpm()
        return {"status": st, "hpm": hpm}

    def run_burst(
        self,
        count: int = 10000,
        op: str = "sign",
        lvl: int = 65,
        hedged: bool = False,
        ext_mu: bool = True,
        timeout_s: float = 30.0,
    ) -> Dict[str, object]:
        self.clear_hpm()
        self.write_csr(CSR_JOB_CFG, pack_job_cfg(op, lvl, hedged=hedged, ext_mu=ext_mu))
        self.write_csr(CSR_BURST_CNT, count)
        self.write_csr(CSR_CTRL, CTRL_BURST_EN | CTRL_START)
        st = self.wait_done(timeout_s=timeout_s)
        done_cnt = self.read_csr(CSR_BURST_DONE_CNT)
        hpm = self.read_hpm()
        mean_us = (hpm["elapsed_us"] / done_cnt) if done_cnt > 0 else 0.0
        return {
            "status": st,
            "burst_done_cnt": done_cnt,
            "hpm": hpm,
            "mean_job_us": mean_us,
        }


class MockSerialTransport:
    """In-memory behavioral model of uart_axi_bridge + mcsa_csr_hpm + burst_gen."""

    def __init__(self) -> None:
        self._rx_buf = bytearray()
        self._tx_buf = bytearray()
        self.regs: Dict[int, int] = {
            CSR_CTRL: 0,
            CSR_JOB_CFG: 0,
            CSR_STATUS: 0,
            CSR_BURST_CNT: 10000,
            CSR_BURST_DONE_CNT: 0,
        }
        self.hpm = {
            "total": 0,
            "ntt": 0,
            "pwm": 0,
            "spec": 0,
        }
        self._hi_shadow: Dict[int, int] = {}

    def _exec_job_burst(self, n_jobs: int) -> None:
        cfg = self.regs[CSR_JOB_CFG]
        op = cfg & 0x3
        lvl = (cfg >> 2) & 0x3
        cyc_per_job = 8
        for _ in range(n_jobs):
            self.hpm["total"] += cyc_per_job
            self.hpm["ntt"] += 6
            self.hpm["pwm"] += 6
            if op == 1:
                self.hpm["spec"] += 1
        self.regs[CSR_BURST_DONE_CNT] = n_jobs
        verify_valid = 1 if op == 2 else 0
        cache_hit = 1 if ((cfg >> 4) & 0x3) else 0
        kappa = lvl + 1
        self.regs[CSR_STATUS] = (
            (0 << 0)
            | (1 << 1)
            | (verify_valid << 2)
            | (cache_hit << 3)
            | ((kappa & 0xFFFF) << 4)
        )

    def write(self, data: bytes) -> int:
        self._rx_buf.extend(data)
        while len(self._rx_buf) > 0:
            cmd = self._rx_buf[0]
            if cmd == CMD_WRITE:
                if len(self._rx_buf) < 7:
                    break
                _, addr, val = struct.unpack("<BHI", bytes(self._rx_buf[:7]))
                del self._rx_buf[:7]
                if addr == CSR_CTRL:
                    if val & CTRL_SOFT_RST:
                        self.regs[CSR_STATUS] = 0
                        self.regs[CSR_BURST_DONE_CNT] = 0
                        self.hpm = {"total": 0, "ntt": 0, "pwm": 0, "spec": 0}
                    if val & CTRL_HPM_CLR:
                        self.hpm = {"total": 0, "ntt": 0, "pwm": 0, "spec": 0}
                    self.regs[CSR_CTRL] = val & CTRL_BURST_EN
                    if val & CTRL_START:
                        n_jobs = self.regs[CSR_BURST_CNT] if (val & CTRL_BURST_EN) else 1
                        self._exec_job_burst(n_jobs)
                    self._tx_buf.append(RESP_ACK)
                elif addr in (CSR_JOB_CFG, CSR_BURST_CNT):
                    self.regs[addr] = val & (0x3F if addr == CSR_JOB_CFG else 0xFFFFFFFF)
                    self._tx_buf.append(RESP_ACK)
                else:
                    self._tx_buf.append(RESP_NAK)
            elif cmd == CMD_READ:
                if len(self._rx_buf) < 3:
                    break
                _, addr = struct.unpack("<BH", bytes(self._rx_buf[:3]))
                del self._rx_buf[:3]
                hpm_lo_map = {
                    CSR_HPM_TOTAL_LO: "total",
                    CSR_HPM_NTT_LO: "ntt",
                    CSR_HPM_PWM_LO: "pwm",
                    CSR_HPM_SPEC_LO: "spec",
                }
                hpm_hi_map = {
                    CSR_HPM_TOTAL_HI: CSR_HPM_TOTAL_LO,
                    CSR_HPM_NTT_HI: CSR_HPM_NTT_LO,
                    CSR_HPM_PWM_HI: CSR_HPM_PWM_LO,
                    CSR_HPM_SPEC_HI: CSR_HPM_SPEC_LO,
                }
                if addr in self.regs:
                    self._tx_buf.append(RESP_ACK)
                    self._tx_buf.extend(struct.pack("<I", self.regs[addr]))
                elif addr in hpm_lo_map:
                    val64 = self.hpm[hpm_lo_map[addr]]
                    self._hi_shadow[addr] = (val64 >> 32) & 0xFFFFFFFF
                    self._tx_buf.append(RESP_ACK)
                    self._tx_buf.extend(struct.pack("<I", val64 & 0xFFFFFFFF))
                elif addr in hpm_hi_map:
                    val32 = self._hi_shadow.get(hpm_hi_map[addr], 0)
                    self._tx_buf.append(RESP_ACK)
                    self._tx_buf.extend(struct.pack("<I", val32))
                else:
                    self._tx_buf.append(RESP_NAK)
                    self._tx_buf.extend(struct.pack("<I", 0xDEADBEEF))
            else:
                del self._rx_buf[0]
        return len(data)

    def read(self, size: int = 1) -> bytes:
        out = bytes(self._tx_buf[:size])
        del self._tx_buf[:size]
        return out


def run_self_test() -> int:
    transport = MockSerialTransport()
    client = UartAxiClient(transport)

    # 1. Verify frame encoding
    assert encode_write_frame(0x010, 10000) == b"W\x10\x00\x10\x27\x00\x00"
    assert encode_read_frame(0x020) == b"R\x20\x00"

    # 2. Verify Mode 1 single job
    res1 = client.run_single_job(op="verify", lvl=65, hedged=False, ext_mu=True)
    assert res1["status"].done and res1["status"].verify_valid
    assert res1["hpm"]["total_cyc"] > 0

    # 3. Verify Mode 2 10k-job burst
    res2 = client.run_burst(count=10000, op="sign", lvl=65, ext_mu=True)
    assert res2["burst_done_cnt"] == 10000
    assert res2["hpm"]["spec_hits"] == 10000
    assert res2["hpm"]["ntt_busy"] > 0
    assert res2["hpm"]["pwm_busy"] > 0

    print("host/demo_cli.py --self-test: PASS (Mode 1 + Mode 2 10k-job burst + 64b HPM)")
    return 0


def open_serial(port: str, baud: int) -> ByteTransport:
    try:
        import serial  # type: ignore
    except ImportError as exc:
        raise SystemExit("pyserial is required for hardware UART mode") from exc
    return serial.Serial(port=port, baudrate=baud, timeout=1.0)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MCSA-Lite v2.0 3 Mbps UART-AXI Host CLI")
    parser.add_argument("--self-test", action="store_true", help="Run offline protocol & CSR self-test")
    parser.add_argument("--port", default="/dev/ttyUSB1", help="Serial device (default: /dev/ttyUSB1)")
    parser.add_argument("--baud", type=int, default=3_000_000, help="UART baud rate (default: 3000000)")
    parser.add_argument("--mode", choices=["single", "burst", "status", "hpm"], default="burst")
    parser.add_argument("--op", choices=["keygen", "sign", "verify"], default="sign")
    parser.add_argument("--lvl", type=int, choices=[44, 65, 87], default=65)
    parser.add_argument("--count", type=int, default=10000, help="Burst job count for Mode 2")
    parser.add_argument("--hedged", action="store_true", help="Enable hedged signing")
    parser.add_argument("--ext-mu", action="store_true", help="Enable ExternalMu bypass")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    ser = open_serial(args.port, args.baud)
    client = UartAxiClient(ser)
    if args.mode == "status":
        st = StatusReg.from_word(client.read_csr(CSR_STATUS))
        print(st)
    elif args.mode == "hpm":
        print(client.read_hpm())
    elif args.mode == "single":
        print(client.run_single_job(op=args.op, lvl=args.lvl, hedged=args.hedged, ext_mu=args.ext_mu))
    elif args.mode == "burst":
        print(client.run_burst(count=args.count, op=args.op, lvl=args.lvl, hedged=args.hedged, ext_mu=args.ext_mu))
    return 0


if __name__ == "__main__":
    sys.exit(main())
