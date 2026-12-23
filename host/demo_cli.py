#!/usr/bin/env python3
"""MCSA-Lite v2.0 Host CLI over 3 Mbps UART-AXI Bridge.

Supports Mode 1 (single job / live ACVP control), Mode 2 (10k-job on-chip
Burst Generator benchmark), HPM 64-bit telemetry readout, and --self-test.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402

# ---------------------------------------------------------------------------
# Core CSR Map (SSOT Section 6, Base 0x0000)
# ---------------------------------------------------------------------------
CSR_CTRL = 0x000
CSR_JOB_CFG = 0x004
CSR_STATUS = 0x008
CSR_BURST_CNT = 0x010
CSR_BURST_DONE_CNT = 0x014
CSR_BURST_VALID_CNT = 0x018  # RO: Mode-2 jobs that finished with verify_valid=1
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

# Mode-2 Sign reference: FIPS 204 Table 1 expected ML-DSA-65 repetitions = 5.10, so the
# burst is seeded with a deterministic NIST ACVP vector whose rejection loop runs exactly
# 5 attempts (final kappa = 4 * l = 20) instead of a lucky short vector.
MODE2_LVL = 65
MODE2_SIGN_ATTEMPTS = 5
MODE2_EXPECTED_ATTEMPTS = 5.10
MODE2_BURST_JOBS = 10000
# Burst jobs vs. the Mode-1 reference job of the identical vector: allowed per-job cycle
# delta (burst_gen BG_WAIT_DONE -> BG_DISPATCH turnaround only).
MODE2_DET_TOL_CYC_PER_JOB = 4

# ---------------------------------------------------------------------------
# Host MMIO Map (0x1000..0x10AF, rtl/top/mcsa_host_mmio.sv)
# ---------------------------------------------------------------------------
MMIO_STATUS = 0x1000
MMIO_MEM_CMD = 0x1004
MMIO_MEM_WDATA0 = 0x1010
MMIO_MEM_RDATA0 = 0x1030
MMIO_AXIS_LO = 0x1050
MMIO_AXIS_HI = 0x1054
MMIO_AXIS_CTRL = 0x1058
MMIO_PACK_CMD = 0x1060
MMIO_PACK_IN_LO = 0x1064
MMIO_PACK_IN_HI = 0x1068
MMIO_PACK_IN_CTRL = 0x106C
MMIO_PACK_OUT_LO = 0x1070
MMIO_PACK_OUT_HI = 0x1074
MMIO_PACK_OUT_CTRL = 0x1078
MMIO_AUX_CMD_LO = 0x1080
MMIO_AUX_CMD_HI = 0x1084
MMIO_AUX_IN_LO = 0x1088
MMIO_AUX_IN_HI = 0x108C
MMIO_AUX_IN_CTRL = 0x1090
MMIO_AUX_OUT_LO = 0x1094
MMIO_AUX_OUT_HI = 0x1098
MMIO_AUX_OUT_CTRL = 0x109C
MMIO_K1_CMD_LO = 0x10A0
MMIO_K1_CMD_HI = 0x10A4

# mcsa_pkg enums & BRAM slot layout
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

    def batch_ops(self, ops: Sequence[Tuple[str, int, int]], chunk_size: int = 30) -> List[int]:
        """Pipeline UART-AXI write ('W', addr, val) and read ('R', addr, 0) frames to amortize USB latency."""
        results: List[int] = []
        for start in range(0, len(ops), chunk_size):
            chunk = ops[start : start + chunk_size]
            tx = bytearray()
            expected_rx = 0
            for kind, addr, val in chunk:
                if kind == "W":
                    tx.extend(encode_write_frame(addr, val))
                    tx.extend(b"\x00\x00")  # pace past 1-byte TX ACK
                    expected_rx += 1
                else:
                    tx.extend(encode_read_frame(addr))
                    tx.extend(b"\x00" * 6)  # pace past 5-byte TX RDATA
                    expected_rx += 5
            self.transport.write(bytes(tx))
            rx = bytearray()
            while len(rx) < expected_rx:
                part = self.transport.read(expected_rx - len(rx))
                if not part:
                    raise TimeoutError(f"UART timeout in batch_ops (got {len(rx)}/{expected_rx} bytes)")
                rx.extend(part)
            off = 0
            for kind, addr, _ in chunk:
                if kind == "W":
                    if rx[off] != RESP_ACK:
                        raise RuntimeError(f"UART batch write NAK (0x{rx[off]:02X}) at 0x{addr:03X}")
                    off += 1
                else:
                    if rx[off] != RESP_ACK:
                        raise RuntimeError(f"UART batch read NAK (0x{rx[off]:02X}) at 0x{addr:03X}")
                    results.append(struct.unpack("<I", rx[off + 1 : off + 5])[0])
                    off += 5
        return results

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
        valid_cnt = self.read_csr(CSR_BURST_VALID_CNT)
        hpm = self.read_hpm()
        mean_us = (hpm["elapsed_us"] / done_cnt) if done_cnt > 0 else 0.0
        return {
            "status": st,
            "burst_done_cnt": done_cnt,
            "burst_valid_cnt": valid_cnt,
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
            CSR_BURST_VALID_CNT: 0,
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
        self.regs[CSR_BURST_VALID_CNT] = n_jobs if verify_valid else 0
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
                        self.regs[CSR_BURST_VALID_CNT] = 0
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


def select_mode2_sign_vector(sg_data: Dict[str, object], attempts: int = MODE2_SIGN_ATTEMPTS) -> Dict[str, object]:
    """Pick the first deterministic ML-DSA-65 NIST ACVP SigGen vector whose rejection loop
    takes exactly `attempts` iterations (final kappa = (attempts-1)*l), as computed by the
    bit-exact golden model (the golden signature must equal the ACVP signature).

    ExternalMu (internal-interface, 64-byte mu) vectors are preferred so the UART only has to
    stream mu; pure external and internal-message groups are fallbacks (mu derived on host).
    """
    p = ref.get_params(f"ML-DSA-{MODE2_LVL}")
    target_kappa = (attempts - 1) * p.l
    groups = [
        g for g in sg_data["testGroups"]  # type: ignore[index]
        if g["parameterSet"] == p.name and g.get("deterministic", False)
        and (g["signatureInterface"] == "internal" or g.get("preHash") == "pure")
    ]
    groups.sort(key=lambda g: (0 if g.get("externalMu") else 1, 0 if g["signatureInterface"] == "internal" else 1))
    for g in groups:
        for tc in g["tests"]:
            sk = bytes.fromhex(tc["sk"])
            tr = ref.sk_decode(sk, p, strict=True)[2]
            if g.get("externalMu"):
                mu = bytes.fromhex(tc["mu"])
            elif g["signatureInterface"] == "internal":
                mu = ref.compute_mu(tr, bytes.fromhex(tc["message"]))
            else:
                m_prime = ref.build_pure_m_prime(bytes.fromhex(tc["message"]), bytes.fromhex(tc.get("context", "")))
                mu = ref.compute_mu(tr, m_prime)
            trace: Dict[str, object] = {}
            sig = ref.sign_internal(sk, mu, b"\x00" * 32, p, trace=trace)
            if trace["final_kappa"] != target_kappa:
                continue
            if sig != bytes.fromhex(tc["signature"]):
                raise RuntimeError(f"Golden model disagrees with ACVP SigGen tcId={tc['tcId']}")
            return {
                "tcId": tc["tcId"],
                "tgId": g["tgId"],
                "params": p,
                "sk": sk,
                "pk": bytes.fromhex(tc["pk"]),
                "mu": mu,
                "sig": sig,
                "final_kappa": trace["final_kappa"],
                "attempts": attempts,
            }
    raise RuntimeError(f"No deterministic {p.name} ACVP SigGen vector with {attempts} attempts (kappa={target_kappa})")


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
    assert res2["burst_valid_cnt"] == 0
    assert res2["hpm"]["spec_hits"] == 10000
    assert res2["hpm"]["ntt_busy"] > 0
    assert res2["hpm"]["pwm_busy"] > 0

    # 4. Mode 2 Verify burst: BURST_VALID_CNT (0x018) must account for every job
    res3 = client.run_burst(count=10000, op="verify", lvl=65, ext_mu=True)
    assert res3["burst_done_cnt"] == 10000 and res3["burst_valid_cnt"] == 10000
    assert res3["status"].verify_valid
    # BURST_VALID_CNT is read-only
    try:
        client.write_csr(CSR_BURST_VALID_CNT, 0)
        raise AssertionError("BURST_VALID_CNT write must NAK")
    except RuntimeError:
        pass

    # 5. Mode-2 Sign reference vector: golden model selects a 5-attempt (kappa=20) ACVP vector
    acvp_path = REPO_ROOT / "golden" / "vectors" / "acvp" / "ML-DSA-sigGen-FIPS204.json"
    vec = select_mode2_sign_vector(json.loads(acvp_path.read_text(encoding="utf-8")))
    assert vec["final_kappa"] == (MODE2_SIGN_ATTEMPTS - 1) * vec["params"].l == 20
    assert ref.verify_internal(vec["pk"], vec["mu"], vec["sig"], vec["params"])

    print(
        "host/demo_cli.py --self-test: PASS (Mode 1 + Mode 2 10k-job Sign/Verify burst + "
        f"BURST_VALID_CNT + 64b HPM; Mode-2 Sign ref tcId={vec['tcId']} kappa={vec['final_kappa']})"
    )
    return 0


def open_serial(port: str, baud: int, timeout: float = 1.0) -> ByteTransport:
    try:
        import serial  # type: ignore
    except ImportError as exc:
        raise SystemExit("pyserial is required for hardware UART mode") from exc
    ser = serial.Serial(port=port, baudrate=baud, timeout=timeout)
    try:
        import fcntl
        buf = bytearray(72)
        fcntl.ioctl(ser.fileno(), 0x541E, buf)  # TIOCGSERIAL
        flags = struct.unpack_from("i", buf, 16)[0]
        struct.pack_into("i", buf, 16, flags | 0x2000)  # ASYNC_LOW_LATENCY
        fcntl.ioctl(ser.fileno(), 0x541F, buf)  # TIOCSSERIAL
    except Exception:
        pass
    return ser


def find_digilent_port(baud: int = 3_000_000) -> str:
    """Auto-detect the Digilent USB-UART port (FT2232HQ Channel B) and verify UART-AXI ACK."""
    try:
        import serial.tools.list_ports  # type: ignore
    except ImportError as exc:
        raise SystemExit("pyserial is required for --auto-port") from exc

    candidates: List[str] = []
    for p in serial.tools.list_ports.comports():
        desc = (p.description or "").lower()
        hwid = (p.hwid or "").lower()
        if "0403:6010" in hwid or "digilent" in desc:
            candidates.append(p.device)

    # Prefer Channel B (:1.1) or higher ttyUSB index first (Channel A is JTAG)
    candidates.sort(key=lambda d: (0 if "USB1" in d else 1, d))
    if not candidates:
        raise RuntimeError("No Digilent USB-UART device (VID:PID 0403:6010) found")

    # Right after JTAG configuration the FT2232 UART channel can deliver a stale/garbled
    # first frame, so keep probing for a short settle window before giving up.
    deadline = time.monotonic() + 10.0
    while True:
        for dev in candidates:
            try:
                ser = open_serial(dev, baud, timeout=0.25)
                try:
                    ser.reset_input_buffer()
                    client = UartAxiClient(ser)
                    _ = client.read_csr(MMIO_STATUS)
                    return dev
                finally:
                    ser.close()
            except Exception:
                continue
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    raise RuntimeError(f"Digilent ports found ({candidates}) but none responded to UART-AXI probe at {baud} bps")


class McsaBoardDriver:
    """Live hardware driver for mcsa_nexys_top over 3 Mbps UART-AXI (CSR + MMIO)."""

    def __init__(self, client: UartAxiClient) -> None:
        self.client = client
        self.last_hint_beats: List[int] = []
        # Clear upper 128 bits of host_mem_wdata once
        for i in range(2, 6):
            self.client.write_csr(MMIO_MEM_WDATA0 + 4 * i, 0)

    def reset_and_check(self) -> None:
        self.client.soft_reset()
        # Drain any stale MMIO stream/FIFO state from prior interrupted sessions
        for _ in range(128):
            if not (self.client.read_csr(MMIO_PACK_OUT_CTRL) & 0x1):
                break
            self.client.write_csr(MMIO_PACK_OUT_CTRL, 1)
        self.client.write_csr(MMIO_AUX_OUT_CTRL, 0x2)
        st = self.client.read_csr(MMIO_STATUS)
        if not (st & 0x1):
            raise RuntimeError(f"Core not ready after soft reset (MMIO_STATUS=0x{st:08X})")

    def host_write_bytes(self, bank: int, poly: int, data: bytes) -> None:
        n_words = (len(data) + 7) // 8
        ops: List[Tuple[str, int, int]] = []
        for idx in range(n_words):
            chunk = data[idx * 8 : (idx + 1) * 8].ljust(8, b"\x00")
            lo, hi = struct.unpack("<II", chunk)
            cmd = (1 << 15) | ((bank & 0xF) << 11) | ((poly & 0x3F) << 5) | (idx & 0x1F)
            ops.append(("W", MMIO_MEM_WDATA0, lo))
            ops.append(("W", MMIO_MEM_WDATA0 + 4, hi))
            ops.append(("W", MMIO_MEM_CMD, cmd))
        self.client.batch_ops(ops)

    def host_read_bytes(self, bank: int, poly: int, n_bytes: int) -> bytes:
        n_words = (n_bytes + 7) // 8
        ops: List[Tuple[str, int, int]] = []
        for idx in range(n_words):
            cmd = ((bank & 0xF) << 11) | ((poly & 0x3F) << 5) | (idx & 0x1F)
            ops.append(("W", MMIO_MEM_CMD, cmd))
            ops.append(("R", MMIO_MEM_RDATA0, 0))
            ops.append(("R", MMIO_MEM_RDATA0 + 4, 0))
        words = self.client.batch_ops(ops)
        out = bytearray()
        for i in range(n_words):
            out.extend(struct.pack("<II", words[2 * i], words[2 * i + 1]))
        return bytes(out[:n_bytes])

    def packer_pack_poly(self, width_mode: int, centered: int, src_bank: int, src_poly: int, lvl: int) -> bytes:
        width_bits = {0: 3, 1: 4, 2: 6, 3: 10, 4: 13, 5: 18, 6: 20, 7: 23}[width_mode]
        n_beats = 4 * width_bits
        cmd = (
            (((centered << 1) | 0) & 0xF)
            | ((width_mode & 0x7) << 4)
            | ((lvl & 0x3) << 7)
            | ((src_bank & 0xF) << 9)
            | ((src_poly & 0x3F) << 13)
        )
        self.client.write_csr(MMIO_PACK_CMD, cmd)
        while not (self.client.read_csr(MMIO_PACK_OUT_CTRL) & 0x1):
            pass
        ops: List[Tuple[str, int, int]] = []
        for _ in range(n_beats):
            ops.append(("R", MMIO_PACK_OUT_LO, 0))
            ops.append(("R", MMIO_PACK_OUT_HI, 0))
            ops.append(("W", MMIO_PACK_OUT_CTRL, 1))
        words = self.client.batch_ops(ops)
        st = self.client.read_csr(MMIO_PACK_CMD)
        while not (st & 0x2):
            st = self.client.read_csr(MMIO_PACK_CMD)
        if st & 0x4:
            raise RuntimeError("packer_pack_poly reported poly_fail_flag")
        out = bytearray()
        for i in range(n_beats):
            out.extend(struct.pack("<II", words[2 * i], words[2 * i + 1]))
        return bytes(out)

    def packer_unpack_poly(
        self, packed_bytes: bytes, width_mode: int, centered: int, dst_bank: int, dst_poly: int, lvl: int, strict: int = 0
    ) -> int:
        assert len(packed_bytes) % 8 == 0
        cmd = (
            (((strict << 2) | (centered << 1) | 1) & 0xF)
            | ((width_mode & 0x7) << 4)
            | ((lvl & 0x3) << 7)
            | ((dst_bank & 0xF) << 19)
            | ((dst_poly & 0x3F) << 23)
        )
        ops: List[Tuple[str, int, int]] = [("W", MMIO_PACK_CMD, cmd)]
        n_beats = len(packed_bytes) // 8
        for i in range(n_beats):
            lo, hi = struct.unpack("<II", packed_bytes[i * 8 : (i + 1) * 8])
            ops.append(("W", MMIO_PACK_IN_LO, lo))
            ops.append(("W", MMIO_PACK_IN_HI, hi))
            ops.append(("W", MMIO_PACK_IN_CTRL, 1 if (i == n_beats - 1) else 0))
        self.client.batch_ops(ops)
        while True:
            st = self.client.read_csr(MMIO_PACK_CMD)
            if st & 0x2:
                return 1 if (st & 0x4) else 0

    def run_hint_unpack(self, hint_bytes: bytes, lvl: int, dst_bank: int = BANK_SCRATCH, dst_poly: int = SCR_H_BASE) -> int:
        padded = hint_bytes + b"\x00" * ((-len(hint_bytes)) % 8)
        cmd_lo = (AUX_OP_HINT_UNPACK & 0xF) | ((lvl & 0x3) << 4)
        cmd_hi = (dst_bank & 0xF) | ((dst_poly & 0x3F) << 4)
        ops: List[Tuple[str, int, int]] = [("W", MMIO_AUX_CMD_LO, cmd_lo), ("W", MMIO_AUX_CMD_HI, cmd_hi)]
        n_beats = len(padded) // 8
        for i in range(n_beats):
            lo, hi = struct.unpack("<II", padded[i * 8 : (i + 1) * 8])
            ops.append(("W", MMIO_AUX_IN_LO, lo))
            ops.append(("W", MMIO_AUX_IN_HI, hi))
            ops.append(("W", MMIO_AUX_IN_CTRL, 1 if (i == n_beats - 1) else 0))
        self.client.batch_ops(ops)
        while True:
            st = self.client.read_csr(MMIO_AUX_CMD_HI)
            if st & 0x2:
                return 1 if (st & 0x4) else 0

    def run_hash_tr(self, lvl: int) -> None:
        cmd_lo = (
            (K1_OP_HASH_TR & 0xF)
            | ((lvl & 0x3) << 4)
            | ((BANK_META & 0xF) << 6)
            | ((META_RHO_POLY & 0x3F) << 10)
            | ((BANK_KEYS & 0xF) << 16)
            | ((KEYS_T1_BASE & 0x3F) << 20)
        )
        cmd_hi = (BANK_META & 0xF) | ((META_TR_POLY & 0x3F) << 4)
        self.client.batch_ops([("W", MMIO_K1_CMD_LO, cmd_lo), ("W", MMIO_K1_CMD_HI, cmd_hi)])
        while not (self.client.read_csr(MMIO_K1_CMD_HI) & 0x2):
            pass

    def stream_mu_gen(self, payload: bytes, ext_mu_mode: int, ctx_len: int = 0) -> None:
        ops: List[Tuple[str, int, int]] = [("W", MMIO_AXIS_CTRL, 1 << 18)]  # clr mu_done
        if len(payload) == 0:
            beats = [(0, 0, 0)]
        else:
            beats = []
            for off in range(0, len(payload), 8):
                chunk = payload[off : off + 8]
                keep = (1 << len(chunk)) - 1
                lo, hi = struct.unpack("<II", chunk.ljust(8, b"\x00"))
                beats.append((lo, hi, keep))
        for i, (lo, hi, keep) in enumerate(beats):
            tlast = 1 if (i == len(beats) - 1) else 0
            ctrl = (keep & 0xFF) | ((ctx_len & 0xFF) << 8) | ((ext_mu_mode & 1) << 16) | (tlast << 17)
            ops.append(("W", MMIO_AXIS_LO, lo))
            ops.append(("W", MMIO_AXIS_HI, hi))
            ops.append(("W", MMIO_AXIS_CTRL, ctrl))
        self.client.batch_ops(ops)
        while not (self.client.read_csr(MMIO_AXIS_CTRL) & 0x2):
            pass

    def run_job(self, op_name: str, lvl: int, hedged: bool = False, ext_mu: bool = True) -> Tuple[StatusReg, Dict[str, float]]:
        self.client.write_csr(MMIO_AUX_OUT_CTRL, 0x2)  # clear hint FIFO
        res = self.client.run_single_job(op=op_name, lvl=lvl, hedged=hedged, ext_mu=ext_mu)
        self.last_hint_beats = []
        while True:
            ctrl = self.client.read_csr(MMIO_AUX_OUT_CTRL)
            if not (ctrl & 0x1):
                break
            lo = self.client.read_csr(MMIO_AUX_OUT_LO)
            hi = self.client.read_csr(MMIO_AUX_OUT_HI)
            self.last_hint_beats.append((hi << 32) | lo)
            self.client.write_csr(MMIO_AUX_OUT_CTRL, 0x1)
        return res["status"], res["hpm"]

    def drain_hint_fifo(self) -> List[int]:
        beats: List[int] = []
        while True:
            ctrl = self.client.read_csr(MMIO_AUX_OUT_CTRL)
            if not (ctrl & 0x1):
                break
            lo = self.client.read_csr(MMIO_AUX_OUT_LO)
            hi = self.client.read_csr(MMIO_AUX_OUT_HI)
            beats.append((hi << 32) | lo)
            self.client.write_csr(MMIO_AUX_OUT_CTRL, 0x1)
        return beats

    def pack_pk(self, p: ref.MLDSAParams) -> bytes:
        rho = self.host_read_bytes(BANK_META, META_RHO_POLY, 32)
        t1 = [self.packer_pack_poly(MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code) for i in range(p.k)]
        return rho + b"".join(t1)

    def pack_sk(self, p: ref.MLDSAParams) -> bytes:
        rho = self.host_read_bytes(BANK_META, META_RHO_POLY, 32)
        key_k = self.host_read_bytes(BANK_META, META_K_POLY, 32)
        tr = self.host_read_bytes(BANK_META, META_TR_POLY, 64)
        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        s1 = [self.packer_pack_poly(s_mode, 1, BANK_KEYS, KEYS_S1_BASE + j, p.sec_lvl_code) for j in range(p.l)]
        s2 = [self.packer_pack_poly(s_mode, 1, BANK_KEYS, KEYS_S2_BASE + i, p.sec_lvl_code) for i in range(p.k)]
        t0 = [self.packer_pack_poly(MODE_W13, 1, BANK_KEYS, KEYS_T0_BASE + i, p.sec_lvl_code) for i in range(p.k)]
        return rho + key_k + tr + b"".join(s1) + b"".join(s2) + b"".join(t0)

    def unpack_sk(self, sk: bytes, p: ref.MLDSAParams, strict: int = 1) -> bool:
        if len(sk) != p.sk_bytes:
            return False
        off = 0
        rho = sk[off : off + 32]; off += 32
        key_k = sk[off : off + 32]; off += 32
        tr = sk[off : off + 64]; off += 64
        self.host_write_bytes(BANK_META, META_RHO_POLY, rho)
        self.host_write_bytes(BANK_META, META_K_POLY, key_k)
        self.host_write_bytes(BANK_META, META_TR_POLY, tr)
        s_mode = MODE_W3 if p.eta == 2 else MODE_W4
        s_step = 32 * p.eta_bits
        for j in range(p.l):
            if self.packer_unpack_poly(sk[off : off + s_step], s_mode, 1, BANK_KEYS, KEYS_S1_BASE + j, p.sec_lvl_code, strict=strict):
                return False
            off += s_step
        for i in range(p.k):
            if self.packer_unpack_poly(sk[off : off + s_step], s_mode, 1, BANK_KEYS, KEYS_S2_BASE + i, p.sec_lvl_code, strict=strict):
                return False
            off += s_step
        t0_step = 32 * ref.D
        for i in range(p.k):
            if self.packer_unpack_poly(sk[off : off + t0_step], MODE_W13, 1, BANK_KEYS, KEYS_T0_BASE + i, p.sec_lvl_code, strict=strict):
                return False
            off += t0_step
        return True

    def pack_sig(self, p: ref.MLDSAParams) -> bytes:
        c_tilde = self.host_read_bytes(BANK_META, META_CTILDE_POLY, p.c_tilde_bytes)
        z_mode = MODE_W18 if p.sec_lvl_code == 0 else MODE_W20
        z_chunks = [self.packer_pack_poly(z_mode, 1, BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code) for j in range(p.l)]
        hint_raw = b"".join(w.to_bytes(8, "little") for w in self.last_hint_beats)
        h_bytes = hint_raw[: p.omega + p.k]
        if len(h_bytes) != p.omega + p.k:
            raise RuntimeError(f"Expected {p.omega + p.k} hint bytes, got {len(h_bytes)}")
        return c_tilde + b"".join(z_chunks) + h_bytes

    def unpack_pk_and_sig_for_verify(self, pk: bytes, sig: bytes, p: ref.MLDSAParams, compute_tr: bool = True) -> bool:
        if len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
            return False
        self.host_write_bytes(BANK_META, META_RHO_POLY, pk[:32])
        t1_step = 32 * 10
        for i in range(p.k):
            self.packer_unpack_poly(pk[32 + i * t1_step : 32 + (i + 1) * t1_step], MODE_W10, 0, BANK_KEYS, KEYS_T1_BASE + i, p.sec_lvl_code, strict=0)
        if compute_tr:
            self.run_hash_tr(p.sec_lvl_code)
        off = 0
        self.host_write_bytes(BANK_META, META_CTILDE_POLY, sig[off : off + p.c_tilde_bytes])
        off += p.c_tilde_bytes
        z_mode = MODE_W18 if p.sec_lvl_code == 0 else MODE_W20
        z_step = 32 * p.gamma1_bits
        for j in range(p.l):
            self.packer_unpack_poly(sig[off : off + z_step], z_mode, 1, BANK_SCRATCH, SCR_Z_BASE + j, p.sec_lvl_code, strict=0)
            off += z_step
        return self.run_hint_unpack(sig[off:], p.sec_lvl_code) == 0


def run_mode2_bursts(drv: "McsaBoardDriver", sg_data: Dict[str, object], count: int = MODE2_BURST_JOBS) -> Dict[str, object]:
    """Mode-2 Burst Generator: 10,000x ML-DSA-65 Warm-A Sign and Verify with honest telemetry.

    Sign is seeded with a deterministic 5-attempt (kappa=20) NIST ACVP vector, checked
    cycle-exact against a Mode-1 run of the same vector and bit-exact after the burst.
    Verify unpacks the matching ACVP pk/sig and requires BURST_VALID_CNT == count.
    """
    client = drv.client
    vec = select_mode2_sign_vector(sg_data)
    p: ref.MLDSAParams = vec["params"]  # type: ignore[assignment]
    sig_ref: bytes = vec["sig"]  # type: ignore[assignment]
    kappa_ref = int(vec["final_kappa"])  # type: ignore[arg-type]
    out: Dict[str, object] = {"sign_vector": {"tgId": vec["tgId"], "tcId": vec["tcId"], "kappa": kappa_ref,
                                              "attempts": vec["attempts"], "fips204_expected_attempts": MODE2_EXPECTED_ATTEMPTS}}

    # ---------------- Sign ----------------
    assert drv.unpack_sk(vec["sk"], p, strict=1), "Mode-2 sk unpack failed"  # type: ignore[arg-type]
    drv.stream_mu_gen(vec["mu"], ext_mu_mode=1)  # type: ignore[arg-type]
    # Mode-1 reference runs: first may be Cold-A, second must be Warm-A (burst condition)
    for warm_pass in (False, True):
        st, hpm_ref = drv.run_job("sign", MODE2_LVL, hedged=False, ext_mu=True)
        assert st.final_kappa == kappa_ref, f"Mode-1 ref Sign kappa={st.final_kappa}, expected {kappa_ref}"
        assert drv.pack_sig(p) == sig_ref, "Mode-1 ref Sign signature mismatch vs NIST ACVP"
        if warm_pass:
            assert st.cache_hit, "Mode-1 ref Sign expected Warm-A cache hit"
    ref_cyc = int(hpm_ref["total_cyc"])
    ref_spec = int(hpm_ref["spec_hits"])
    assert ref_spec >= 1, "5-attempt Sign must trigger Stage0 speculative promotions"

    client.write_csr(MMIO_AUX_OUT_CTRL, 0x2)  # clear hint FIFO; burst jobs 1..2 refill it
    res = client.run_burst(count=count, op="sign", lvl=MODE2_LVL, ext_mu=True, timeout_s=120.0)
    st = res["status"]
    hpm = res["hpm"]
    assert res["burst_done_cnt"] == count, f"Sign burst done {res['burst_done_cnt']} != {count}"
    assert res["burst_valid_cnt"] == 0, "Sign burst must not count verify_valid"
    assert st.final_kappa == kappa_ref, f"Sign burst final kappa={st.final_kappa}, expected {kappa_ref}"
    assert st.cache_hit, "Sign burst expected Warm-A cache hit"
    assert hpm["ntt_busy"] > 0 and hpm["pwm_busy"] > 0
    assert hpm["spec_hits"] == count * ref_spec, (
        f"Sign burst Stage0 promotions {hpm['spec_hits']} != {count} x {ref_spec}"
    )
    delta_cyc = int(hpm["total_cyc"]) - count * ref_cyc
    assert abs(delta_cyc) <= count * MODE2_DET_TOL_CYC_PER_JOB, (
        f"Sign burst not cycle-deterministic: total {hpm['total_cyc']} vs {count} x {ref_cyc} (delta {delta_cyc})"
    )
    # Bit-exact check of the burst output: c_tilde/z of job #count, hint of jobs #1/#2
    beats = drv.drain_hint_fifo()
    hint_words = (p.omega + p.k + 7) // 8
    assert len(beats) >= hint_words, f"Sign burst left {len(beats)} hint beats, need {hint_words}"
    if len(beats) >= 2 * hint_words:
        assert beats[:hint_words] == beats[hint_words : 2 * hint_words], "Burst jobs #1/#2 hints differ"
    drv.last_hint_beats = beats[:hint_words]
    assert drv.pack_sig(p) == sig_ref, "Sign burst final signature mismatch vs NIST ACVP"

    mean_cyc = hpm["total_cyc"] / count
    cyc_per_att = mean_cyc / int(vec["attempts"])  # type: ignore[arg-type]
    ops_per_s = count / (hpm["elapsed_us"] / 1e6)
    print(
        f"[MODE 2] Burst {count:,}x {p.name} SIGN (ACVP tcId={vec['tcId']}, kappa={kappa_ref}, "
        f"{vec['attempts']} attempts vs FIPS 204 mean {MODE2_EXPECTED_ATTEMPTS:.2f}): "
        f"total_cyc={hpm['total_cyc']:,}, mean={res['mean_job_us']:.2f} us/job ({mean_cyc:,.1f} cyc, "
        f"ref job {ref_cyc:,} cyc, delta {delta_cyc:+d}), {cyc_per_att:,.1f} cyc/attempt, {ops_per_s:,.1f} ops/s, "
        f"NTT={100.0 * hpm['ntt_busy'] / hpm['total_cyc']:.1f}%, PWM={100.0 * hpm['pwm_busy'] / hpm['total_cyc']:.1f}%, "
        f"spec_hits={hpm['spec_hits']:,}, sig bit-exact"
    )
    out["sign"] = {
        "burst_done_cnt": res["burst_done_cnt"], "final_kappa": st.final_kappa, "mean_job_us": res["mean_job_us"],
        "mean_job_cyc": mean_cyc, "ref_job_cyc": ref_cyc, "burst_delta_cyc": delta_cyc,
        "cyc_per_attempt": cyc_per_att, "ops_per_sec": ops_per_s,
        "ntt_util_pct": 100.0 * hpm["ntt_busy"] / hpm["total_cyc"],
        "pwm_util_pct": 100.0 * hpm["pwm_busy"] / hpm["total_cyc"], **hpm,
    }

    # ---------------- Verify ----------------
    assert drv.unpack_pk_and_sig_for_verify(vec["pk"], sig_ref, p, compute_tr=False), "Mode-2 pk/sig unpack failed"  # type: ignore[arg-type]
    drv.stream_mu_gen(vec["mu"], ext_mu_mode=1)  # type: ignore[arg-type]
    st, hpm_ref = drv.run_job("verify", MODE2_LVL, hedged=False, ext_mu=True)
    assert st.verify_valid, "Mode-1 ref Verify of matching ACVP pk/sig returned verify_valid=0"
    assert st.cache_hit, "Mode-1 ref Verify expected Warm-A cache hit"
    ref_cyc = int(hpm_ref["total_cyc"])

    res = client.run_burst(count=count, op="verify", lvl=MODE2_LVL, ext_mu=True, timeout_s=60.0)
    st = res["status"]
    hpm = res["hpm"]
    assert res["burst_done_cnt"] == count, f"Verify burst done {res['burst_done_cnt']} != {count}"
    assert res["burst_valid_cnt"] == count, (
        f"Verify burst: only {res['burst_valid_cnt']}/{count} jobs returned verify_valid=1"
    )
    assert st.verify_valid and st.cache_hit, f"Verify burst final status {st}"
    assert hpm["ntt_busy"] > 0 and hpm["pwm_busy"] > 0
    delta_cyc = int(hpm["total_cyc"]) - count * ref_cyc
    assert abs(delta_cyc) <= count * MODE2_DET_TOL_CYC_PER_JOB, (
        f"Verify burst not cycle-deterministic: total {hpm['total_cyc']} vs {count} x {ref_cyc} (delta {delta_cyc})"
    )
    mean_cyc = hpm["total_cyc"] / count
    ops_per_s = count / (hpm["elapsed_us"] / 1e6)
    print(
        f"[MODE 2] Burst {count:,}x {p.name} VERIFY (ACVP tcId={vec['tcId']} pk/sig): "
        f"verify_valid={res['burst_valid_cnt']:,}/{count:,}, total_cyc={hpm['total_cyc']:,}, "
        f"mean={res['mean_job_us']:.2f} us/job ({mean_cyc:,.1f} cyc, ref job {ref_cyc:,} cyc, delta {delta_cyc:+d}), "
        f"{ops_per_s:,.1f} ops/s, NTT={100.0 * hpm['ntt_busy'] / hpm['total_cyc']:.1f}%, "
        f"PWM={100.0 * hpm['pwm_busy'] / hpm['total_cyc']:.1f}%"
    )
    out["verify"] = {
        "burst_done_cnt": res["burst_done_cnt"], "burst_valid_cnt": res["burst_valid_cnt"],
        "mean_job_us": res["mean_job_us"], "mean_job_cyc": mean_cyc, "ref_job_cyc": ref_cyc,
        "burst_delta_cyc": delta_cyc, "ops_per_sec": ops_per_s,
        "ntt_util_pct": 100.0 * hpm["ntt_busy"] / hpm["total_cyc"],
        "pwm_util_pct": 100.0 * hpm["pwm_busy"] / hpm["total_cyc"], **hpm,
    }

    # Negative control: a tampered c_tilde must give BURST_VALID_CNT == 0 (counter not stuck)
    bad = bytearray(sig_ref)
    bad[0] ^= 0x01
    assert drv.unpack_pk_and_sig_for_verify(vec["pk"], bytes(bad), p, compute_tr=False)  # type: ignore[arg-type]
    drv.stream_mu_gen(vec["mu"], ext_mu_mode=1)  # type: ignore[arg-type]
    n_neg = 100
    res = client.run_burst(count=n_neg, op="verify", lvl=MODE2_LVL, ext_mu=True, timeout_s=10.0)
    assert res["burst_done_cnt"] == n_neg and res["burst_valid_cnt"] == 0, (
        f"Tampered Verify burst: valid {res['burst_valid_cnt']}/{res['burst_done_cnt']} (expected 0/{n_neg})"
    )
    assert not res["status"].verify_valid
    print(f"[MODE 2] Negative control {n_neg}x tampered-c_tilde VERIFY: verify_valid=0/{n_neg} (PASS)")
    out["verify_negative"] = {"burst_done_cnt": res["burst_done_cnt"], "burst_valid_cnt": res["burst_valid_cnt"]}
    return out


def run_live_board(port: str, baud: int, json_out: Optional[str] = None) -> int:
    """Run live Mode-1 NIST ACVP checks + Mode-2 10,000-job Burst Generator HPM on Nexys A7-100T."""
    acvp_dir = REPO_ROOT / "golden" / "vectors" / "acvp"
    ser = open_serial(port, baud, timeout=2.0)
    try:
        client = UartAxiClient(ser)
        drv = McsaBoardDriver(client)
        drv.reset_and_check()
        print(f"[LIVE] Connected to Nexys A7-100T on {port} @ {baud:,} bps (150 MHz clk_sys)")

        telemetry: Dict[str, object] = {"port": port, "baud": baud, "mode1_acvp": {}, "mode2_burst": {}}

        # --- Mode 1: NIST ACVP KeyGen (-44, -65, -87) + Warm-A cache hit ---
        kg_data = json.loads((acvp_dir / "ML-DSA-keyGen-FIPS204.json").read_text(encoding="utf-8"))
        kg_passed = 0
        for g in kg_data["testGroups"]:
            p = ref.get_params(g["parameterSet"])
            lvl_num = int(p.name.split("-")[-1])
            tc = g["tests"][0]
            xi = bytes.fromhex(tc["seed"])
            drv.host_write_bytes(BANK_META, META_XI_POLY, xi)
            st, hpm = drv.run_job("keygen", lvl_num)
            assert drv.pack_pk(p) == bytes.fromhex(tc["pk"]), f"{p.name} KeyGen pk mismatch"
            assert drv.pack_sk(p) == bytes.fromhex(tc["sk"]), f"{p.name} KeyGen sk mismatch"
            st_warm, _ = drv.run_job("keygen", lvl_num)
            assert st_warm.cache_hit, f"{p.name} warm KeyGen expected cache_hit"
            kg_passed += 1
            print(f"[MODE 1] ACVP KeyGen {p.name} (tcId={tc['tcId']}): PASS ({hpm['total_cyc']} cyc, {hpm['elapsed_us']:.2f} us, warm_hit=True)")
        telemetry["mode1_acvp"]["keygen_passed"] = kg_passed

        # --- Mode 1: NIST ACVP SigGen (-44, -65, -87) ---
        sg_data = json.loads((acvp_dir / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
        sg_passed = 0
        seen_lvls = set()
        for g in sg_data["testGroups"]:
            p = ref.get_params(g["parameterSet"])
            if p.name in seen_lvls or g["signatureInterface"] != "external" or g.get("preHash") != "pure":
                continue
            seen_lvls.add(p.name)
            lvl_num = int(p.name.split("-")[-1])
            tc = g["tests"][0]
            sk = bytes.fromhex(tc["sk"])
            msg = bytes.fromhex(tc["message"])
            ctx = bytes.fromhex(tc.get("context", ""))
            rnd = bytes.fromhex(tc.get("rnd", "00" * 32))
            det = bool(g.get("deterministic", True))
            assert drv.unpack_sk(sk, p, strict=1)
            if not det:
                drv.host_write_bytes(BANK_META, META_RND_POLY, rnd)
            drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
            st, hpm = drv.run_job("sign", lvl_num, hedged=(not det), ext_mu=True)
            sig_got = drv.pack_sig(p)
            assert sig_got == bytes.fromhex(tc["signature"]), f"{p.name} SigGen mismatch"
            sg_passed += 1
            print(f"[MODE 1] ACVP SigGen {p.name} (tcId={tc['tcId']}, kappa={st.final_kappa}): PASS ({hpm['total_cyc']} cyc, {hpm['elapsed_us']:.2f} us)")
        telemetry["mode1_acvp"]["siggen_passed"] = sg_passed

        # --- Mode 1: NIST ACVP SigVer (-44, -65, -87, positive + negative) ---
        sv_data = json.loads((acvp_dir / "ML-DSA-sigVer-FIPS204.json").read_text(encoding="utf-8"))
        sv_passed = 0
        for g in sv_data["testGroups"]:
            if g["signatureInterface"] != "external" or g.get("preHash") != "pure":
                continue
            p = ref.get_params(g["parameterSet"])
            lvl_num = int(p.name.split("-")[-1])
            # Pick first passing and first failing test in this group
            picked = []
            for want in (True, False):
                for tc in g["tests"]:
                    if bool(tc["testPassed"]) is want:
                        picked.append(tc)
                        break
            for tc in picked:
                pk = bytes.fromhex(tc["pk"])
                sig = bytes.fromhex(tc["signature"])
                msg = bytes.fromhex(tc["message"])
                ctx = bytes.fromhex(tc.get("context", ""))
                ok_dec = drv.unpack_pk_and_sig_for_verify(pk, sig, p, compute_tr=True)
                if ok_dec:
                    drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
                    st, hpm = drv.run_job("verify", lvl_num, hedged=False, ext_mu=True)
                    got = bool(st.verify_valid)
                else:
                    got = False
                assert got is bool(tc["testPassed"]), f"{p.name} SigVer tcId={tc['tcId']} mismatch"
                sv_passed += 1
            print(f"[MODE 1] ACVP SigVer {p.name} (pos+neg): PASS")
            if sv_passed >= 6:
                break
        telemetry["mode1_acvp"]["sigver_passed"] = sv_passed

        # --- Mode 2: 10,000-Job Hardware Burst Generator (Sign & Verify ML-DSA-65) ---
        telemetry["mode2_burst"] = run_mode2_bursts(drv, sg_data)

        if json_out:
            Path(json_out).write_text(json.dumps(telemetry, indent=2), encoding="utf-8")
            print(f"[LIVE] Telemetry saved to {json_out}")
        print("host/demo_cli.py --live-board: PASS (Mode-1 ACVP + Mode-2 10k-job 5-attempt Sign / 10k-valid Verify Burst HPM)")
        return 0
    finally:
        ser.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MCSA-Lite v2.0 3 Mbps UART-AXI Host CLI")
    parser.add_argument("--self-test", action="store_true", help="Run offline protocol & CSR self-test")
    parser.add_argument("--live-board", action="store_true", help="Run live Mode-1 ACVP & Mode-2 10k-job burst on Nexys A7-100T")
    parser.add_argument("--auto-port", action="store_true", help="Auto-detect Digilent USB-UART port at 3 Mbps")
    parser.add_argument("--port", default="/dev/ttyUSB1", help="Serial device (default: /dev/ttyUSB1)")
    parser.add_argument("--baud", type=int, default=3_000_000, help="UART baud rate (default: 3000000)")
    parser.add_argument("--mode", choices=["single", "burst", "status", "hpm"], default="burst")
    parser.add_argument("--op", choices=["keygen", "sign", "verify"], default="sign")
    parser.add_argument("--lvl", type=int, choices=[44, 65, 87], default=65)
    parser.add_argument("--count", type=int, default=10000, help="Burst job count for Mode 2")
    parser.add_argument("--hedged", action="store_true", help="Enable hedged signing")
    parser.add_argument("--ext-mu", action="store_true", help="Enable ExternalMu bypass")
    parser.add_argument("--json-out", default=None, help="Optional path to save live-board telemetry JSON")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    port = find_digilent_port(args.baud) if args.auto_port else args.port

    if args.live_board:
        return run_live_board(port=port, baud=args.baud, json_out=args.json_out)

    ser = open_serial(port, args.baud)
    try:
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
    finally:
        ser.close()


if __name__ == "__main__":
    sys.exit(main())
