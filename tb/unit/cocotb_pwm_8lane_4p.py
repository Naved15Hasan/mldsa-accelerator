#!/usr/bin/env python3
"""Cocotb tests for pwm_8lane in slice-parallel mode (S2_06 Rank 3.2).

DUT: tb/unit/tb_pwm_8lane_4p_wrap.sv (pwm_8lane NUM_MEM_PORTS=4 with the same
A/B/D port masks as mcsa_core). Port s is bound to ctx_mem_pool BRAM slice s
(0: MAT_A, 1: Y_PING/PONG, 2: W_PING/PONG, 3: KEYS/SCRATCH/META); the memory
model asserts that every request lands on the port of its bank's slice and
that writes only use the W/KSM ports.

Run by tb/unit/test_pwm_8lane.py::test_pwm_8lane_4p_sim (MODULE=tb.unit.cocotb_pwm_8lane_4p).

Verifies (bit-exact against golden/vectors/dumps + golden/fips204_ref.py):
  1. MUL / MAC / MSUB / MSUB_SH13 / MUL_SH13 unit vectors with sequencer bank
     placements (parallel A|B|W ports, shared W port, all-KSM single port).
  2. PWM_OP_ROW_MAC full matrix-vector products (KeyGen A*s1, Sign A*y, Verify
     A*z) for ML-DSA-44/65/87, W written exactly once per row, and the ML-DSA-65
     MATMUL cycle budget (<= 1,150 cycles for k=6 rows).
  3. 35% per-port random mem_req_ready stalls + ctx_id interleaving.
  4. Arithmetic edge cases on the shared single KSM port.
"""

from __future__ import annotations

import json
import random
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

PWM_OP_MUL = 0
PWM_OP_MAC = 1
PWM_OP_MSUB = 2
PWM_OP_MSUB_SH13 = 3
PWM_OP_MUL_SH13 = 4
PWM_OP_ROW_MAC = 5

# mcsa_pkg::mem_bank_e
BANK_MAT_A = 0
BANK_Y_PING = 1
BANK_Y_PONG = 2
BANK_W_PING = 3
BANK_W_PONG = 4
BANK_KEYS = 5
BANK_SCRATCH = 6
BANK_META = 7

BANK_SLICE = {
    BANK_MAT_A: 0,
    BANK_Y_PING: 1, BANK_Y_PONG: 1,
    BANK_W_PING: 2, BANK_W_PONG: 2,
    BANK_KEYS: 3, BANK_SCRATCH: 3, BANK_META: 3,
}
WRITE_PORTS = (2, 3)  # PWM write slices (W, KSM)

NPORTS = 4
CTX_W = 1

# ML-DSA-65 MATMUL budget from the ranked action plan (Rank 3.2 exit criterion)
MLDSA65_MATMUL_MAX_CYC = 1150


def _load_words184_hex(path: Path) -> List[int]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 32, f"Expected 32 words in {path}, got {len(lines)}"
    return [int(ln, 16) for ln in lines]


def _load_bytes_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


def _field(vec: int, idx: int, width: int) -> int:
    return (vec >> (idx * width)) & ((1 << width) - 1)


class SlicePortMemModel:
    """Four independent poly_mem_if slaves (one per BRAM slice) sharing one store.

    Each port has the same response timing as the single-port PolyMemModel in
    test_pwm_8lane.py (deterministic fixed read latency) and optional random
    per-port mem_req_ready stalls.
    """

    def __init__(self, dut, stall_prob: float = 0.0, seed: int = 204):
        self.dut = dut
        self.stall_prob = stall_prob
        self.rng = random.Random(seed)
        self.mem: Dict[Tuple[int, int, int, int], int] = {}
        self.pipe: List[List[int | None]] = [[None, None] for _ in range(NPORTS)]
        self.writes: Dict[Tuple[int, int, int], int] = {}  # (ctx, bank, poly) -> word writes
        self.rd_words = [0] * NPORTS
        self.wr_words = [0] * NPORTS
        self._running = True
        self._rdata = [getattr(dut, f"p{s}_rdata") for s in range(NPORTS)]
        self._wdata = [getattr(dut, f"p{s}_wdata") for s in range(NPORTS)]

    def load_poly(self, ctx_id: int, bank_id: int, poly_idx: int, words: List[int]) -> None:
        assert len(words) == 32
        for w_idx, w_val in enumerate(words):
            self.mem[(ctx_id, bank_id, poly_idx, w_idx)] = w_val

    def read_poly(self, ctx_id: int, bank_id: int, poly_idx: int) -> List[int]:
        return [self.mem.get((ctx_id, bank_id, poly_idx, w), 0) for w in range(32)]

    async def run(self) -> None:
        dut = self.dut
        dut.mem_req_ready.value = (1 << NPORTS) - 1
        dut.mem_rvalid.value = 0
        for s in range(NPORTS):
            self._rdata[s].value = 0

        while self._running:
            await RisingEdge(dut.clk_sys)

            rvalid = 0
            for s in range(NPORTS):
                rsp = self.pipe[s].pop(0)
                if rsp is not None:
                    rvalid |= 1 << s
                    self._rdata[s].value = rsp
                else:
                    self._rdata[s].value = 0
            dut.mem_rvalid.value = rvalid

            req_v = int(dut.mem_req_valid.value)
            req_r = int(dut.mem_req_ready.value)
            we_v = int(dut.mem_we.value)
            ctx_v = int(dut.mem_ctx_id.value)
            bank_v = int(dut.mem_bank_id.value)
            poly_v = int(dut.mem_poly_idx.value)
            word_v = int(dut.mem_word_idx.value)
            for s in range(NPORTS):
                nxt = None
                if (req_v >> s) & 1 and (req_r >> s) & 1:
                    ctx_id = _field(ctx_v, s, CTX_W)
                    bank_id = _field(bank_v, s, 4)
                    poly_idx = _field(poly_v, s, 6)
                    word_idx = _field(word_v, s, 5)
                    assert BANK_SLICE.get(bank_id) == s, (
                        f"port {s} request for bank {bank_id} (slice {BANK_SLICE.get(bank_id)})"
                    )
                    key = (ctx_id, bank_id, poly_idx, word_idx)
                    if (we_v >> s) & 1:
                        assert s in WRITE_PORTS, f"write on read-only port {s}"
                        self.mem[key] = int(self._wdata[s].value)
                        wk = (ctx_id, bank_id, poly_idx)
                        self.writes[wk] = self.writes.get(wk, 0) + 1
                        self.wr_words[s] += 1
                    else:
                        nxt = self.mem.get(key, 0)
                        self.rd_words[s] += 1
                self.pipe[s].append(nxt)

            ready = 0
            for s in range(NPORTS):
                if not (self.stall_prob > 0.0 and self.rng.random() < self.stall_prob):
                    ready |= 1 << s
            dut.mem_req_ready.value = ready

    def stop(self) -> None:
        self._running = False


async def _reset_dut(dut) -> None:
    dut.rst_n.value = 0
    dut.soft_reset.value = 0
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
    dut.mem_req_ready.value = (1 << NPORTS) - 1
    dut.mem_rvalid.value = 0
    for s in range(NPORTS):
        getattr(dut, f"p{s}_rdata").value = 0
    for _ in range(5):
        await RisingEdge(dut.clk_sys)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk_sys)


async def _issue(
    dut, op: int, src_a: Tuple[int, int], src_b: Tuple[int, int], dst: Tuple[int, int],
    ctx_id: int = 0, sec_lvl: int = 1,
) -> int:
    """Issue one command and wait for done_valid; returns cycles from issue to done."""
    while int(dut.cmd_ready.value) == 0:
        await RisingEdge(dut.clk_sys)

    dut.cmd_valid.value = 1
    dut.cmd_ctx_id.value = ctx_id
    dut.cmd_engine_op.value = op
    dut.cmd_sec_lvl.value = sec_lvl
    dut.cmd_src_a_bank.value, dut.cmd_src_a_poly.value = src_a
    dut.cmd_src_b_bank.value, dut.cmd_src_b_poly.value = src_b
    dut.cmd_dst_bank.value, dut.cmd_dst_poly.value = dst
    await RisingEdge(dut.clk_sys)
    dut.cmd_valid.value = 0

    cyc = 0
    while True:
        await RisingEdge(dut.clk_sys)
        cyc += 1
        if int(dut.done_valid.value) == 1:
            assert int(dut.done_ctx_id.value) == ctx_id
            assert int(dut.poly_fail_flag.value) == 0
            assert int(dut.pwm_busy.value) == 0
            break
        assert int(dut.pwm_busy.value) == 1
        assert cyc < 4000, "Timeout waiting for pwm_8lane done_valid"
    return cyc


async def _run_op(
    dut, mem: SlicePortMemModel, op: int, a_words: List[int], b_words: List[int],
    src_a: Tuple[int, int], src_b: Tuple[int, int], dst: Tuple[int, int],
    dst_init: List[int] | None = None, ctx_id: int = 0, sec_lvl: int = 1,
) -> Tuple[List[int], int]:
    mem.load_poly(ctx_id, src_a[0], src_a[1], a_words)
    mem.load_poly(ctx_id, src_b[0], src_b[1], b_words)
    if dst_init is not None:
        mem.load_poly(ctx_id, dst[0], dst[1], dst_init)
    cyc = await _issue(dut, op, src_a, src_b, dst, ctx_id=ctx_id, sec_lvl=sec_lvl)
    return mem.read_poly(ctx_id, dst[0], dst[1]), cyc


async def _run_matmul(
    dut, mem: SlicePortMemModel, a_hat: List[List[List[int]]], vec_hat: List[List[int]],
    k: int, l: int, sec_lvl: int, b_bank: int = BANK_Y_PING, w_bank: int = BANK_W_PING,
    ctx_id: int = 0,
) -> Tuple[List[List[int]], int]:
    """Sequencer-equivalent MATMUL: one PWM_OP_ROW_MAC per row, A[i][j] at MAT_A poly i*l+j."""
    for i in range(k):
        for j in range(l):
            mem.load_poly(ctx_id, BANK_MAT_A, i * l + j, ref.poly_to_words184(a_hat[i][j]))
    for j in range(l):
        mem.load_poly(ctx_id, b_bank, j, ref.poly_to_words184(vec_hat[j]))
    for i in range(k):
        mem.load_poly(ctx_id, w_bank, i, [0] * 32)
        mem.writes.pop((ctx_id, w_bank, i), None)

    total = 0
    for i in range(k):
        total += 1 + await _issue(
            dut, PWM_OP_ROW_MAC, (BANK_MAT_A, i * l), (b_bank, 0), (w_bank, i),
            ctx_id=ctx_id, sec_lvl=sec_lvl,
        )
    for i in range(k):
        assert mem.writes.get((ctx_id, w_bank, i), 0) == 32, (
            f"W[{i}] must be written exactly once per row (32 words), got {mem.writes.get((ctx_id, w_bank, i), 0)}"
        )
    rows = [mem.read_poly(ctx_id, w_bank, i) for i in range(k)]
    return rows, total


def _matvec_ntt(a_hat, vec_hat, k: int, l: int) -> List[List[int]]:
    out = []
    for i in range(k):
        acc = [0] * ref.N
        for j in range(l):
            acc = ref.poly_add(acc, ref.poly_mul_ntt(a_hat[i][j], vec_hat[j]))
        out.append(acc)
    return out


def _find_siggen_sk(tc_id: int) -> bytes:
    acvp = json.loads((REPO_ROOT / "golden" / "vectors" / "acvp" / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
    for grp in acvp["testGroups"]:
        for tc in grp["tests"]:
            if tc["tcId"] == tc_id:
                return bytes.fromhex(tc["sk"])
    raise KeyError(f"SigGen tcId={tc_id} not found")


@cocotb.test()
async def cocotb_4p_unit_vectors(dut):
    """pwm_unit.json vectors with mcsa_core sequencer bank placements on slice ports."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)
    mem = SlicePortMemModel(dut)
    mem_task = cocotb.start_soon(mem.run())

    unit = json.loads((DUMPS_DIR / "units" / "pwm_unit.json").read_text(encoding="utf-8"))

    # c*s1 placement (S1_MUL_CS1): A=SCRATCH, B=KEYS, W=SCRATCH -> all streams on port 3
    cs = unit["pwm_cs"]
    c_w = [int(h, 16) for h in cs["c_hat_words184"]]
    s1_w = [int(h, 16) for h in cs["s1_hat_words184"]]
    got, cyc_ksm = await _run_op(
        dut, mem, PWM_OP_MUL, c_w, s1_w, (BANK_SCRATCH, 24), (BANK_KEYS, 0), (BANK_SCRATCH, 8)
    )
    assert got == [int(h, 16) for h in cs["prod_words184"]], "pwm_cs (single KSM port) mismatch"
    assert cyc_ksm <= 110, f"single-port-slice MUL took {cyc_ksm} cyc"

    # A*y placement: A=MAT_A (p0), B=Y (p1), W=W (p2) -> fully parallel streams
    ay = unit["mac_ay"]
    a0_w = [int(h, 16) for h in ay["a0_words184"]]
    y0_w = [int(h, 16) for h in ay["y0_words184"]]
    a1_w = [int(h, 16) for h in ay["a1_words184"]]
    y1_w = [int(h, 16) for h in ay["y1_words184"]]
    got1, cyc_mul = await _run_op(
        dut, mem, PWM_OP_MUL, a0_w, y0_w, (BANK_MAT_A, 0), (BANK_Y_PING, 0), (BANK_W_PING, 0)
    )
    assert got1 == [int(h, 16) for h in ay["acc1_words184"]], "mac_ay acc1 mismatch"
    assert cyc_mul <= 52, f"slice-parallel MUL took {cyc_mul} cyc (expected 32 + ~18 fill/drain)"

    got2, cyc_mac = await _run_op(
        dut, mem, PWM_OP_MAC, a1_w, y1_w, (BANK_MAT_A, 1), (BANK_Y_PING, 1), (BANK_W_PING, 0)
    )
    assert got2 == [int(h, 16) for h in ay["acc2_words184"]], "mac_ay acc2 mismatch"
    assert cyc_mac <= 80, f"slice-parallel MAC took {cyc_mac} cyc"

    # Verify placement (ST_VF_MSUB_CT1): A=SCRATCH (p3), B=W_PONG (p2), D/W=W_PING (p2)
    ver = unit["verify_az_minus_ct1"]
    va0_w = [int(h, 16) for h in ver["a0_words184"]]
    vz0_w = [int(h, 16) for h in ver["z0_hat_words184"]]
    vc_w = [int(h, 16) for h in ver["c_hat_words184"]]
    vt1_sh_w = [int(h, 16) for h in ver["t1_shifted_hat_words184"]]
    exp_diff_w = [int(h, 16) for h in ver["diff_words184"]]

    got_az0, _ = await _run_op(
        dut, mem, PWM_OP_MUL, va0_w, vz0_w, (BANK_MAT_A, 2), (BANK_Y_PING, 2), (BANK_W_PING, 2)
    )
    got_diff, cyc_msub = await _run_op(
        dut, mem, PWM_OP_MSUB, vc_w, vt1_sh_w, (BANK_SCRATCH, 24), (BANK_W_PONG, 2), (BANK_W_PING, 2)
    )
    assert got_diff == exp_diff_w, "verify_az_minus_ct1 MSUB mismatch"
    assert cyc_msub <= 110, f"MSUB (shared W port) took {cyc_msub} cyc"

    t1_0 = ref.words184_to_poly(_load_words184_hex(DUMPS_DIR / "mldsa65" / "keygen" / "t1_0_words.hex"))
    t1_0_hat_w = ref.poly_to_words184(ref.ntt(t1_0))
    got_ct1, _ = await _run_op(
        dut, mem, PWM_OP_MUL_SH13, vc_w, t1_0_hat_w, (BANK_SCRATCH, 24), (BANK_W_PONG, 3), (BANK_SCRATCH, 9)
    )
    assert got_ct1 == ref.poly_to_words184(
        ref.poly_mul_ntt(ref.words184_to_poly(vc_w), ref.words184_to_poly(vt1_sh_w))
    ), "PWM_OP_MUL_SH13 mismatch"

    got_diff13, cyc_msub13 = await _run_op(
        dut, mem, PWM_OP_MSUB_SH13, vc_w, t1_0_hat_w, (BANK_SCRATCH, 24), (BANK_W_PONG, 3), (BANK_W_PING, 3),
        dst_init=got_az0,
    )
    assert got_diff13 == exp_diff_w, "PWM_OP_MSUB_SH13 mismatch"
    assert cyc_msub13 <= 110, f"MSUB_SH13 (shared W port) took {cyc_msub13} cyc"

    dut._log.info(
        f"[pwm_4p] MUL(A|B|W parallel)={cyc_mul} MAC={cyc_mac} MUL(all KSM)={cyc_ksm} "
        f"MSUB={cyc_msub} MSUB_SH13={cyc_msub13} cyc — BIT-EXACT PASS"
    )
    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_4p_row_mac_matmul_all_levels(dut):
    """ROW_MAC KeyGen A*s1, Sign A*y and Verify A*z full matrices (ML-DSA-44/65/87) + cycle budget."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)
    mem = SlicePortMemModel(dut)
    mem_task = cocotb.start_soon(mem.run())

    budget: Dict[str, int] = {}
    for pset, lvl_tag, sec_lvl in (("ML-DSA-44", "mldsa44", 0), ("ML-DSA-65", "mldsa65", 1), ("ML-DSA-87", "mldsa87", 2)):
        p = ref.get_params(pset)
        kg_dir = DUMPS_DIR / lvl_tag / "keygen"
        sg_dir = DUMPS_DIR / lvl_tag / "sign"
        sv_dir = DUMPS_DIR / lvl_tag / "verify"

        # KeyGen: A_hat * NTT(s1) (B in Y_PING as in ST_KG_NTT_S1 -> ST_KG_MATMUL)
        kg_rho, _, _, kg_s1, _, _ = ref.sk_decode(_load_bytes_hex(kg_dir / "sk.hex"), p, strict=True)
        kg_a_hat = ref.expand_a(kg_rho, p)
        assert ref.poly_to_words184(kg_a_hat[0][0]) == _load_words184_hex(kg_dir / "A_hat_0_0_words.hex")
        s1_hat = [ref.ntt(s) for s in kg_s1]
        rows, cyc_kg = await _run_matmul(dut, mem, kg_a_hat, s1_hat, p.k, p.l, sec_lvl)
        exp_rows = _matvec_ntt(kg_a_hat, s1_hat, p.k, p.l)
        assert rows[0] == ref.poly_to_words184(
            ref.ntt(ref.words184_to_poly(_load_words184_hex(kg_dir / "as1_0_words.hex")))
        ), f"{pset} KeyGen A*s1 row 0 mismatch vs dump"
        for i in range(p.k):
            assert rows[i] == ref.poly_to_words184(exp_rows[i]), f"{pset} KeyGen A*s1 row {i} mismatch"

        # Sign: A_hat * y_hat into ping-pong banks (S0 stage uses Y_PONG/W_PONG on odd attempts)
        sg_meta = json.loads((sg_dir / "meta.json").read_text(encoding="utf-8"))
        sk = _find_siggen_sk(sg_meta["tcId"])
        rho, _, _, _, _, _ = ref.sk_decode(sk, p, strict=True)
        a_hat = ref.expand_a(rho, p)
        trace: Dict = {}
        ref.sign_internal(sk, _load_bytes_hex(sg_dir / "mu.hex"), _load_bytes_hex(sg_dir / "rnd.hex"), p, trace=trace)
        att = trace["attempts"][-1]
        assert att["c_tilde"].hex() == sg_meta["c_tilde"]
        rows, cyc_sg = await _run_matmul(
            dut, mem, a_hat, att["y_hat"], p.k, p.l, sec_lvl, b_bank=BANK_Y_PONG, w_bank=BANK_W_PONG
        )
        assert rows[0] == _load_words184_hex(sg_dir / "attempt_last" / "ay_0_ntt_words.hex"), f"{pset} A*y row 0 vs dump"
        for i in range(p.k):
            assert rows[i] == ref.poly_to_words184(att["ay_hat"][i]), f"{pset} Sign A*y row {i} mismatch"

        # Verify: A_hat * NTT(z)
        rho_sv, _ = ref.pk_decode(_load_bytes_hex(sv_dir / "pk.hex"), p)
        _, z_sv, _ = ref.sig_decode(_load_bytes_hex(sv_dir / "sig.hex"), p)
        a_sv_hat = ref.expand_a(rho_sv, p)
        z_hat = [ref.ntt(z) for z in z_sv]
        rows, cyc_vf = await _run_matmul(dut, mem, a_sv_hat, z_hat, p.k, p.l, sec_lvl)
        assert rows[0] == _load_words184_hex(sv_dir / "az_0_ntt_words.hex"), f"{pset} Verify A*z row 0 vs dump"
        exp_rows = _matvec_ntt(a_sv_hat, z_hat, p.k, p.l)
        for i in range(p.k):
            assert rows[i] == ref.poly_to_words184(exp_rows[i]), f"{pset} Verify A*z row {i} mismatch"

        budget[pset] = max(cyc_kg, cyc_sg, cyc_vf)
        dut._log.info(
            f"[pwm_4p] {pset} ROW_MAC MATMUL k={p.k} l={p.l}: KeyGen={cyc_kg} Sign={cyc_sg} "
            f"Verify={cyc_vf} cyc ({budget[pset] / p.k:.1f} cyc/row) — BIT-EXACT PASS"
        )

    assert budget["ML-DSA-65"] <= MLDSA65_MATMUL_MAX_CYC, (
        f"ML-DSA-65 MATMUL {budget['ML-DSA-65']} cyc > {MLDSA65_MATMUL_MAX_CYC}"
    )
    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_4p_backpressure_and_ctx_interleave(dut):
    """35% per-port mem_req_ready stalls with interleaved ctx_id 0/1 ROW_MAC and MSUB_SH13 jobs."""
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)
    mem = SlicePortMemModel(dut, stall_prob=0.35, seed=2026)
    mem_task = cocotb.start_soon(mem.run())

    p = ref.get_params("ML-DSA-65")
    rng = random.Random(0x5206)
    jobs = {}
    for ctx in (0, 1):
        a_hat = [[[rng.randrange(ref.Q) for _ in range(ref.N)] for _ in range(p.l)] for _ in range(2)]
        y_hat = [[rng.randrange(ref.Q) for _ in range(ref.N)] for _ in range(p.l)]
        jobs[ctx] = (a_hat, y_hat)
        for i in range(2):
            for j in range(p.l):
                mem.load_poly(ctx, BANK_MAT_A, i * p.l + j, ref.poly_to_words184(a_hat[i][j]))
        for j in range(p.l):
            mem.load_poly(ctx, BANK_Y_PING, j, ref.poly_to_words184(y_hat[j]))

    # Interleave rows of two contexts on identical bank/poly indices
    for i in range(2):
        for ctx in (0, 1):
            await _issue(dut, PWM_OP_ROW_MAC, (BANK_MAT_A, i * p.l), (BANK_Y_PING, 0), (BANK_W_PING, i), ctx_id=ctx)
    for ctx in (0, 1):
        a_hat, y_hat = jobs[ctx]
        exp = _matvec_ntt(a_hat, y_hat, 2, p.l)
        for i in range(2):
            assert mem.read_poly(ctx, BANK_W_PING, i) == ref.poly_to_words184(exp[i]), f"ctx {ctx} row {i} mismatch"

    # Verify-style MSUB_SH13 under stalls: W_PING[0] -= c * t1 * 2^13 (B and D/W share the W port)
    ver = json.loads((DUMPS_DIR / "units" / "pwm_unit.json").read_text(encoding="utf-8"))["verify_az_minus_ct1"]
    vc_w = [int(h, 16) for h in ver["c_hat_words184"]]
    t1_0 = ref.words184_to_poly(_load_words184_hex(DUMPS_DIR / "mldsa65" / "keygen" / "t1_0_words.hex"))
    t1_0_hat = ref.ntt(t1_0)
    for ctx in (1, 0):
        d_before = ref.words184_to_poly(mem.read_poly(ctx, BANK_W_PING, 0))
        got, _ = await _run_op(
            dut, mem, PWM_OP_MSUB_SH13, vc_w, ref.poly_to_words184(t1_0_hat),
            (BANK_SCRATCH, 24), (BANK_W_PONG, 0), (BANK_W_PING, 0), ctx_id=ctx,
        )
        prod_sh13 = [((x * y) << ref.D) % ref.Q for x, y in zip(ref.words184_to_poly(vc_w), t1_0_hat)]
        assert got == ref.poly_to_words184(ref.poly_sub(d_before, prod_sh13)), f"ctx {ctx} MSUB_SH13 mismatch"

    # Unit vector under stalls: exact pwm_unit.json diff
    va0_w = [int(h, 16) for h in ver["a0_words184"]]
    vz0_w = [int(h, 16) for h in ver["z0_hat_words184"]]
    got_az0, _ = await _run_op(
        dut, mem, PWM_OP_MUL, va0_w, vz0_w, (BANK_MAT_A, 40), (BANK_Y_PONG, 6), (BANK_W_PONG, 7), ctx_id=1
    )
    got_diff, _ = await _run_op(
        dut, mem, PWM_OP_MSUB_SH13, vc_w, ref.poly_to_words184(t1_0_hat),
        (BANK_SCRATCH, 25), (BANK_W_PONG, 1), (BANK_W_PONG, 7), ctx_id=1,
    )
    assert got_az0 == ref.poly_to_words184(ref.poly_mul_ntt(ref.words184_to_poly(va0_w), ref.words184_to_poly(vz0_w)))
    assert got_diff == [int(h, 16) for h in ver["diff_words184"]], "stalled MSUB_SH13 vs pwm_unit.json mismatch"

    mem.stop()
    await mem_task


@cocotb.test()
async def cocotb_4p_edge_cases(dut):
    """Edge values (0, q-1, 2^23 sh13 threshold) with A and B sharing the single KSM port.

    MUL/MUL_SH13/ROW_MAC keep W on the KSM port too (all streams on one port);
    MAC/MSUB/MSUB_SH13 read/write the accumulator on the W slice (the only
    D-read port in the mcsa_core configuration).
    """
    cocotb.start_soon(Clock(dut.clk_sys, 6.666, units="ns").start())
    await _reset_dut(dut)
    mem = SlicePortMemModel(dut, stall_prob=0.2, seed=77)
    mem_task = cocotb.start_soon(mem.run())

    q = ref.Q
    edge_vals = [0, 1, 2, 1023, 1024, 1025, 8191, 8192, (1 << 22), (1 << 23) - 8192, q - 2, q - 1]
    a_poly = [edge_vals[i % len(edge_vals)] for i in range(ref.N)]
    b_poly = [edge_vals[(i * 5 + 3) % len(edge_vals)] for i in range(ref.N)]
    d_poly = [edge_vals[(i * 7 + 1) % len(edge_vals)] for i in range(ref.N)]
    a_w, b_w, d_w = (ref.poly_to_words184(x) for x in (a_poly, b_poly, d_poly))
    prod = ref.poly_mul_ntt(a_poly, b_poly)
    prod_sh13 = [((x * y) << ref.D) % q for x, y in zip(a_poly, b_poly)]

    ksm_a, ksm_b = (BANK_SCRATCH, 26), (BANK_KEYS, 3)
    got, _ = await _run_op(dut, mem, PWM_OP_MUL, a_w, b_w, ksm_a, ksm_b, (BANK_SCRATCH, 10))
    assert got == ref.poly_to_words184(prod), "Edge MUL mismatch"
    got, _ = await _run_op(dut, mem, PWM_OP_MAC, a_w, b_w, ksm_a, ksm_b, (BANK_W_PING, 4), dst_init=d_w)
    assert got == ref.poly_to_words184(ref.poly_add(d_poly, prod)), "Edge MAC mismatch"
    got, _ = await _run_op(dut, mem, PWM_OP_MSUB, a_w, b_w, ksm_a, ksm_b, (BANK_W_PONG, 5), dst_init=d_w)
    assert got == ref.poly_to_words184(ref.poly_sub(d_poly, prod)), "Edge MSUB mismatch"
    got, _ = await _run_op(dut, mem, PWM_OP_MSUB_SH13, a_w, b_w, ksm_a, ksm_b, (BANK_W_PING, 6), dst_init=d_w)
    assert got == ref.poly_to_words184(ref.poly_sub(d_poly, prod_sh13)), "Edge MSUB_SH13 mismatch"
    got, _ = await _run_op(dut, mem, PWM_OP_MUL_SH13, a_w, b_w, ksm_a, ksm_b, (BANK_SCRATCH, 14))
    assert got == ref.poly_to_words184(prod_sh13), "Edge MUL_SH13 mismatch"

    # ROW_MAC with A and B both on the KSM port (l=4, ML-DSA-44) and edge-value operands
    l44 = ref.get_params("ML-DSA-44").l
    a_row = [[edge_vals[(i * (j + 3) + j) % len(edge_vals)] for i in range(ref.N)] for j in range(l44)]
    b_row = [[edge_vals[(i * (j + 5) + 2 * j + 1) % len(edge_vals)] for i in range(ref.N)] for j in range(l44)]
    for j in range(l44):
        mem.load_poly(0, BANK_SCRATCH, 16 + j, ref.poly_to_words184(a_row[j]))
        mem.load_poly(0, BANK_KEYS, 8 + j, ref.poly_to_words184(b_row[j]))
    await _issue(dut, PWM_OP_ROW_MAC, (BANK_SCRATCH, 16), (BANK_KEYS, 8), (BANK_SCRATCH, 15), sec_lvl=0)
    exp = _matvec_ntt([a_row], b_row, 1, l44)[0]
    assert mem.read_poly(0, BANK_SCRATCH, 15) == ref.poly_to_words184(exp), "Edge ROW_MAC (KSM port) mismatch"

    mem.stop()
    await mem_task
