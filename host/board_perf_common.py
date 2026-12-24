#!/usr/bin/env python3
"""Shared helpers for the board_perf validation workstream (eval_plan.md C5 E2E, C6, C7).

* Board open / NUM_CTX check (host/demo_cli.py McsaBoardDriver over the 3 Mbps UART-AXI bridge).
* Low-UART-traffic job helpers: the job start, HPM read and the HINT_PACK drain are issued as
  pipelined ``batch_ops`` frames (the hint FIFO always holds exactly ceil((omega+k)/8) beats per
  accepted Sign, which is checked: valid bit on every beat and FIFO empty afterwards).
* External reference (tools/extref, mldsa-native v2.1.0) and golden-model helpers.
* Statistics: summary stats, geometric attempts model, chi-square GOF, least-squares fit.

Nothing here changes the board's behaviour: it only re-orders the same CSR/MMIO accesses that
McsaBoardDriver.run_job / pack_sig issue into fewer USB round trips.
"""
from __future__ import annotations

import hashlib
import math
import os
import random
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO), str(REPO / "tools" / "extref")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from host import demo_cli as d  # noqa: E402
from golden import fips204_ref as ref  # noqa: E402

BANK_MAT_A = 0
CLK_HZ = d.CLK_FREQ_MHZ * 1e6
LEVELS = (44, 65, 87)
L_PARAM = {44: 4, 65: 5, 87: 7}
EXPECTED_ATTEMPTS = {44: 4.25, 65: 5.10, 87: 3.85}   # FIPS 204 Table 1
BITSTREAMS = {
    "numctx1": REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit",
    "numctx2": REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t.bit",
}
BUILD_NUM_CTX = {"numctx1": 1, "numctx2": 2}
RESULTS = REPO / "docs/validation/results/board_perf"


def params(lvl: int) -> ref.MLDSAParams:
    return ref.get_params(f"ML-DSA-{lvl}")


def hint_words(p: ref.MLDSAParams) -> int:
    return (p.omega + p.k + 7) // 8


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
# Board access
# =============================================================================
def open_board(port: Optional[str] = None, baud: int = 3_000_000):
    port = port or d.find_digilent_port(baud)
    ser = d.open_serial(port, baud, timeout=2.0)
    try:
        ser.reset_input_buffer()
    except Exception:  # noqa: BLE001
        pass
    cl = d.UartAxiClient(ser)
    drv = d.McsaBoardDriver(cl)
    drv.reset_and_check()
    num_ctx = d.read_num_ctx(cl)
    return ser, cl, drv, num_ctx, port


def ctx_driver(cl0: d.UartAxiClient, ctx: int) -> d.McsaBoardDriver:
    drv = d.McsaBoardDriver(cl0.for_ctx(ctx))
    if ctx != 0:
        drv.reset_and_check()
    return drv


def invalidate_mat_a(drv: d.McsaBoardDriver) -> None:
    """Same as host/bench_cold_warm.py: a host write into BANK_MAT_A clears the rho tag -> Cold-A."""
    drv.host_write_bytes(BANK_MAT_A, 0, b"\x00" * 8)


def mu_ops(payload: bytes, ext_mu_mode: int, ctx_len: int = 0) -> List[Tuple[str, int, int]]:
    """UART ops of McsaBoardDriver.stream_mu_gen (without the final mu_done poll)."""
    ops: List[Tuple[str, int, int]] = [("W", d.MMIO_AXIS_CTRL, 1 << 18)]
    if len(payload) == 0:
        beats = [(0, 0, 0)]
    else:
        beats = []
        for off in range(0, len(payload), 8):
            chunk = payload[off: off + 8]
            lo, hi = struct.unpack("<II", chunk.ljust(8, b"\x00"))
            beats.append((lo, hi, (1 << len(chunk)) - 1))
    for i, (lo, hi, keep) in enumerate(beats):
        tlast = 1 if i == len(beats) - 1 else 0
        ctrl = (keep & 0xFF) | ((ctx_len & 0xFF) << 8) | ((ext_mu_mode & 1) << 16) | (tlast << 17)
        ops += [("W", d.MMIO_AXIS_LO, lo), ("W", d.MMIO_AXIS_HI, hi), ("W", d.MMIO_AXIS_CTRL, ctrl)]
    return ops


def write_bytes_ops(bank: int, poly: int, data: bytes) -> List[Tuple[str, int, int]]:
    """UART ops of McsaBoardDriver.host_write_bytes."""
    ops: List[Tuple[str, int, int]] = []
    for idx in range((len(data) + 7) // 8):
        lo, hi = struct.unpack("<II", data[idx * 8:(idx + 1) * 8].ljust(8, b"\x00"))
        cmd = (1 << 15) | ((bank & 0xF) << 11) | ((poly & 0x3F) << 5) | (idx & 0x1F)
        ops += [("W", d.MMIO_MEM_WDATA0, lo), ("W", d.MMIO_MEM_WDATA0 + 4, hi), ("W", d.MMIO_MEM_CMD, cmd)]
    return ops


def wait_mu_done(cl: d.UartAxiClient, timeout_s: float = 2.0) -> None:
    t_end = time.monotonic() + timeout_s
    while not (cl.read_csr(d.MMIO_AXIS_CTRL) & 0x2):
        if time.monotonic() > t_end:
            raise TimeoutError("Mu-Gen mu_done timeout")


def start_ops(op: str, lvl: int, hedged: bool) -> List[Tuple[str, int, int]]:
    return [("W", d.MMIO_AUX_OUT_CTRL, 0x2),          # clear HINT_PACK FIFO
            ("W", d.CSR_CTRL, d.CTRL_HPM_CLR),
            ("W", d.CSR_JOB_CFG, d.pack_job_cfg(op, lvl, hedged=hedged, ext_mu=True)),
            ("W", d.CSR_CTRL, d.CTRL_START)]


def wait_status(cl: d.UartAxiClient, timeout_s: float = 5.0) -> d.StatusReg:
    t_end = time.monotonic() + timeout_s
    while True:
        st = d.StatusReg.from_word(cl.read_csr(d.CSR_STATUS))
        if st.done and not st.busy:
            return st
        if time.monotonic() > t_end:
            raise TimeoutError("job completion timeout")


def read_hpm_fast(cl: d.UartAxiClient) -> Dict[str, int]:
    w = cl.batch_ops([("R", d.CSR_HPM_TOTAL_LO, 0), ("R", d.CSR_HPM_TOTAL_HI, 0),
                      ("R", d.CSR_HPM_SPEC_LO, 0), ("R", d.CSR_HPM_SPEC_HI, 0)])
    return {"total_cyc": (w[1] << 32) | w[0], "spec_hits": (w[3] << 32) | w[2]}


def drain_hint_fast(drv: d.McsaBoardDriver, p: ref.MLDSAParams) -> None:
    """Pipelined HINT_PACK drain of exactly hint_words(p) beats; checks valid on each and empty after."""
    n = hint_words(p)
    ops: List[Tuple[str, int, int]] = []
    for _ in range(n):
        ops += [("R", d.MMIO_AUX_OUT_CTRL, 0), ("R", d.MMIO_AUX_OUT_LO, 0), ("R", d.MMIO_AUX_OUT_HI, 0),
                ("W", d.MMIO_AUX_OUT_CTRL, 0x1)]
    ops.append(("R", d.MMIO_AUX_OUT_CTRL, 0))
    w = drv.client.batch_ops(ops)
    beats = []
    for i in range(n):
        ctrl, lo, hi = w[3 * i: 3 * i + 3]
        if not (ctrl & 0x1):
            raise RuntimeError(f"HINT_PACK FIFO empty at beat {i}/{n}")
        beats.append((hi << 32) | lo)
    if w[-1] & 0x1:
        raise RuntimeError(f"HINT_PACK FIFO holds more than {n} beats")
    drv.last_hint_beats = beats


def run_job_fast(drv: d.McsaBoardDriver, op: str, lvl: int, hedged: bool = False,
                 pre_ops: Sequence[Tuple[str, int, int]] = (), timeout_s: float = 5.0
                 ) -> Tuple[d.StatusReg, Dict[str, int]]:
    """Same CSR sequence as McsaBoardDriver.run_job (hint FIFO clear, HPM clear, JOB_CFG, START, poll)."""
    cl = drv.client
    cl.batch_ops(list(pre_ops) + start_ops(op, lvl, hedged))
    st = wait_status(cl, timeout_s)
    return st, read_hpm_fast(cl)


def read_sig(drv: d.McsaBoardDriver, p: ref.MLDSAParams) -> bytes:
    drain_hint_fast(drv, p)
    return drv.pack_sig(p)


# =============================================================================
# External reference (mldsa-native) / golden
# =============================================================================
_EXT = None


def ext():
    global _EXT
    if _EXT is None:
        import extref  # type: ignore
        _EXT = extref.get("mldsa-native")
    return _EXT


def extref_pins() -> Dict[str, Any]:
    try:
        import extref  # type: ignore
        return extref.pins()
    except Exception as e:  # noqa: BLE001
        return {"error": repr(e)}


def extref_selfcheck() -> Dict[str, Any]:
    """Positive + tampered-signature negative case so a silently broken checker cannot pass jobs."""
    im = ext()
    out: Dict[str, Any] = {}
    for lvl in LEVELS:
        pk, sk = im.keygen(lvl, bytes(range(32)))
        msg, ctx = b"board_perf selfcheck", b"ctx"
        sig = im.sign(lvl, sk, msg, ctx)
        gsig = ref.sign(sk, msg, lvl, ctx=ctx)
        bad = bytes([sig[0] ^ 1]) + sig[1:]
        out[lvl] = {"sign_eq_golden": sig == gsig, "verify_pos": bool(im.verify(lvl, pk, msg, ctx, sig)),
                    "verify_neg": bool(im.verify(lvl, pk, msg, ctx, bad))}
        if not (out[lvl]["sign_eq_golden"] and out[lvl]["verify_pos"] and not out[lvl]["verify_neg"]):
            raise RuntimeError(f"extref self-check failed: {out}")
    return out


def golden_kappa(args: Tuple[int, str, str, str, str]) -> int:
    """Final kappa of the golden-model Sign trace (pure external interface)."""
    lvl, sk_hex, msg_hex, ctx_hex, rnd_hex = args
    tr: Dict[str, Any] = {}
    rnd = bytes.fromhex(rnd_hex)
    ref.sign(bytes.fromhex(sk_hex), bytes.fromhex(msg_hex), lvl, ctx=bytes.fromhex(ctx_hex),
             rnd=rnd, deterministic=(rnd == bytes(32)), trace=tr)
    return int(tr["final_kappa"])


# =============================================================================
# Statistics
# =============================================================================
def summary(xs: Sequence[float]) -> Dict[str, float]:
    import numpy as np
    a = np.asarray(xs, dtype=float)
    if a.size == 0:
        return {"n": 0}
    return {"n": int(a.size), "mean": float(a.mean()), "median": float(np.median(a)),
            "p90": float(np.percentile(a, 90)), "p99": float(np.percentile(a, 99)),
            "min": float(a.min()), "max": float(a.max()),
            "stddev": float(a.std(ddof=1)) if a.size > 1 else 0.0}


def linfit(xs: Sequence[float], ys: Sequence[float]) -> Dict[str, float]:
    import numpy as np
    x = np.asarray(xs, float)
    y = np.asarray(ys, float)
    if x.size < 2 or float(x.std()) == 0.0:
        return {"base": float(y.mean()) if y.size else 0.0, "per_attempt": 0.0, "r2": 0.0,
                "resid_rms": 0.0, "resid_max_abs": 0.0, "n": int(x.size)}
    b, a = np.polyfit(x, y, 1)
    r = y - (a + b * x)
    ss_tot = float(((y - y.mean()) ** 2).sum())
    return {"base": float(a), "per_attempt": float(b), "r2": 1.0 - float((r ** 2).sum()) / ss_tot if ss_tot else 1.0,
            "resid_rms": float(math.sqrt((r ** 2).mean())), "resid_max_abs": float(abs(r).max()), "n": int(x.size)}


def attempts_gof(attempts: Sequence[int], expected_mean: float) -> Dict[str, Any]:
    """Geometric acceptance model P(A = k) = (1-p)^(k-1) p, p = 1/E[A] (FIPS 204 Table 1).

    Pearson chi-square with adjacent bins pooled so every expected count >= 5 (the last bin
    is the open tail k >= k_max). Also a z-test of the sample mean against E[A]
    (geometric variance (1-p)/p^2).
    """
    from scipy import stats
    n = len(attempts)
    p = 1.0 / expected_mean
    kmax = max(attempts)
    hist = {k: 0 for k in range(1, kmax + 1)}
    for a in attempts:
        hist[a] += 1
    exp = {k: n * (1 - p) ** (k - 1) * p for k in range(1, kmax + 1)}
    # pool into bins from k=1 upwards; the last bin takes the tail k >= start
    bins: List[Dict[str, Any]] = []
    cur_lo, cur_o, cur_e = 1, 0, 0.0
    for k in range(1, kmax + 1):
        cur_o += hist[k]
        cur_e += exp[k]
        if cur_e >= 5.0 and n * (1 - p) ** k >= 5.0:   # close bin only if the remaining tail can still be >= 5
            bins.append({"k_lo": cur_lo, "k_hi": k, "observed": cur_o, "expected": cur_e})
            cur_lo, cur_o, cur_e = k + 1, 0, 0.0
    tail_e = n * (1 - p) ** (cur_lo - 1)   # P(A >= cur_lo)
    bins.append({"k_lo": cur_lo, "k_hi": None, "observed": cur_o + 0, "expected": tail_e})
    # observed in the tail bin = all attempts >= cur_lo
    bins[-1]["observed"] = sum(1 for a in attempts if a >= cur_lo)
    chi2 = sum((b["observed"] - b["expected"]) ** 2 / b["expected"] for b in bins)
    dof = len(bins) - 1   # p fixed by the standard, not estimated
    mean = sum(attempts) / n
    var = (1 - p) / p ** 2
    z = (mean - expected_mean) / math.sqrt(var / n)
    # same binning, p estimated from the sample (p_hat = 1/mean, one dof less): shape test without the E value
    p_hat = 1.0 / mean
    chi2_fit = 0.0
    for b in bins:
        lo, hi = b["k_lo"], b["k_hi"]
        e = n * ((1 - p_hat) ** (lo - 1) - ((1 - p_hat) ** hi if hi is not None else 0.0))
        chi2_fit += (b["observed"] - e) ** 2 / e
    return {"model": "geometric", "p_accept": p,
            "fitted_p_gof": {"p_hat": p_hat, "chi2": chi2_fit, "dof": dof - 1,
                             "p_value": float(stats.chi2.sf(chi2_fit, dof - 1))}, "expected_mean": expected_mean, "n": n,
            "sample_mean": mean, "sample_mean_ci95": [mean - 1.96 * math.sqrt(var / n), mean + 1.96 * math.sqrt(var / n)],
            "mean_z": z, "mean_p_value": float(2 * stats.norm.sf(abs(z))),
            "histogram": {str(k): v for k, v in hist.items()},
            "expected_histogram": {str(k): exp[k] for k in exp},
            "chi2_bins": bins, "chi2": chi2, "chi2_dof": dof, "chi2_p_value": float(stats.chi2.sf(chi2, dof)),
            "accept": bool(stats.chi2.sf(chi2, dof) > 0.01)}


# =============================================================================
# Random job inputs (seeded, reproducible)
# =============================================================================
def rand_msg_ctx(rng: random.Random) -> Tuple[bytes, bytes]:
    """Message length spread: 70 % 0-64 B, 25 % 65-256 B, 5 % 257-1024 B. ctx: 50 % empty, else 1-32 B."""
    u = rng.random()
    if u < 0.70:
        mlen = rng.randint(0, 64)
    elif u < 0.95:
        mlen = rng.randint(65, 256)
    else:
        mlen = rng.randint(257, 1024)
    clen = 0 if rng.random() < 0.5 else rng.randint(1, 32)
    return rng.randbytes(mlen), rng.randbytes(clen)


def notify(level: str, msg: str) -> None:
    os.system(f"bash {REPO}/ops/notify.sh {level} {_shq(msg)} >/dev/null 2>&1")


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"
