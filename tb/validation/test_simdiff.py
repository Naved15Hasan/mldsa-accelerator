#!/usr/bin/env python3
"""simdiff (eval_plan C4): cocotb segment runner for the random differential campaign.

One simulator process = one *segment*: a seeded random job stream (tb/validation/simdiff_gen.py)
executed on rtl/core/mcsa_core.sv, every result compared against the EXTERNAL oracle
(mldsa-native via tools/extref). A mismatch does not stop the segment: its exact inputs are saved
and it is re-computed with pqcrystals-ref and golden/fips204_ref.py for classification.

Tests (select with TESTCASE):
  cocotb_simdiff_ctx1   NUM_CTX=1 core, SoakDriver from tb/integration/test_1000_job_soak.py
  cocotb_simdiff_ctx2   NUM_CTX=2 core (-GNUM_CTX=2), DualCoreDriver from
                        tb/integration/test_dual_ctx_interleave.py; two independent job streams, one
                        per context, run concurrently (one context's job overlaps the other's host
                        traffic and core job)

Environment: SIMDIFF_SEED, SIMDIFF_NJOBS, SIMDIFF_OUT (output prefix, e.g. .../seg_ctx1_00012),
             SIMDIFF_DIRECTED=1 prepends the key-residency sequence KeyGen A, Sign A, Verify B, Sign A.

Outputs: <prefix>.json (counters, output hash chain), <prefix>.jsonl.gz (one record per job),
         <prefix>_mismatch_<n>.json (full inputs + classification) for every mismatch / error.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import sys
import time
import traceback
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import cocotb
from cocotb.triggers import RisingEdge

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402  (parameter tables only, never expected values)
import tb.integration.test_1000_job_soak as soak  # noqa: E402
from tb.validation import simdiff_gen as gen  # noqa: E402

OP_CODE = {"KEYGEN": soak.OP_KEYGEN, "SIGN": soak.OP_SIGN, "VERIFY": soak.OP_VERIFY}


# ----------------------------------------------------------------------------------------------
class SegmentStats:
    def __init__(self, test: str, seed: int, njobs: int, out_prefix: Path) -> None:
        self.t0 = time.time()
        self.test, self.seed, self.njobs, self.prefix = test, seed, njobs, out_prefix
        self.c: Dict[str, Counter] = defaultdict(Counter)
        self.attempts: Dict[str, Counter] = defaultdict(Counter)
        self.cycles: Dict[str, List[int]] = defaultdict(list)
        self.chain = hashlib.sha256(f"simdiff|{test}|{seed}".encode()).digest()
        self.n_done = 0
        self.mismatches: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, Any]] = []
        self.jsonl_path = Path(str(out_prefix) + ".jsonl")
        self.jsonl = open(self.jsonl_path, "w", encoding="utf-8")

    def record(self, ctx: int, job: gen.Job, hw_out: Any, ok: bool, cache_hit: Optional[int],
               exp_hit: Optional[int], kappa: int, cycles: int, decode_reject: bool, uploads: Dict[str, int]) -> None:
        lv = str(job.lv)
        s = job.summary()
        hw_b = _out_bytes(hw_out)
        exp_b = _out_bytes(job.expected)
        hw_h = hashlib.sha256(hw_b).hexdigest() if hw_b is not None else None
        exp_h = hashlib.sha256(exp_b).hexdigest() if exp_b is not None else None
        self.chain = hashlib.sha256(self.chain + f"{ctx}|{job.idx}|{job.op}|{lv}|{hw_h}".encode()).digest()
        self.n_done += 1
        c = self.c
        c["jobs"][lv] += 1
        c["jobs_op"][f"{job.op}:{lv}"] += 1
        c["mismatch"][lv] += 0 if ok else 1
        if job.op == "SIGN":
            c["sign_variant"][f"{lv}:{'hedged' if job.hedged else 'det'}:{'extmu' if job.ext_mu else 'pure'}"] += 1
            att = kappa // gen.PARAMS[job.lv][1] + 1
            self.attempts[lv][att] += 1
        if job.op == "VERIFY":
            c["verify_variant"][f"{lv}:{job.corrupt or 'valid'}:{'extmu' if job.ext_mu else 'pure'}"] += 1
            c["verify_expected"][f"{lv}:{job.expected}"] += 1
            if decode_reject:
                c["verify_decode_reject"][lv] += 1
        if cache_hit is not None:
            c["cache"][f"{job.op}:{lv}:{'hit' if cache_hit else 'miss'}"] += 1
            if exp_hit is not None and exp_hit != cache_hit:
                c["cache_model_mismatch"][lv] += 1
            if not decode_reject:
                self.cycles[f"{job.op}:{lv}:{'warm' if cache_hit else 'cold'}"].append(cycles)
        c["key_src"][job.key_src] += 1
        if job.op != "KEYGEN":
            ml = len(job.msg)
            c["msg_len_bucket"][_bucket(ml)] += 1
            c["ctx_len_bucket"][_bucket(len(job.ctx), (0, 1, 16, 128, 254, 255, 256))] += 1
            if s["rate_cls"] is not None:
                c["rate_boundary"][f"{lv}:{s['rate_cls']}"] += 1
            c["msg_len_max"]["max"] = max(c["msg_len_max"]["max"], ml)
            if job.bubbles:
                c["axis_bubbles"][lv] += 1
        for k, v in uploads.items():
            c["uploads"][k] += v
        rec = dict(s)
        rec.update({"ctx": ctx, "ok": ok, "hw": hw_h, "exp": exp_h, "cache_hit": cache_hit, "exp_hit": exp_hit,
                    "kappa": kappa, "cycles": cycles, "decode_reject": decode_reject})
        self.jsonl.write(json.dumps(rec, separators=(",", ":")) + "\n")
        if self.n_done % 10 == 0:
            self.jsonl.flush()
        if not ok:
            self.save_problem("mismatch", ctx, job, hw_out)

    def save_problem(self, kind: str, ctx: int, job: gen.Job, hw_out: Any, err: str = "") -> None:
        inp = job.full_inputs()
        hw_repr = _out_repr(hw_out)
        try:
            cls = gen.classify_mismatch(inp, hw_repr)
        except Exception as e:  # noqa: BLE001
            cls = {"class": "UNRESOLVED", "classify_error": repr(e)}
        n = len(self.mismatches) + len(self.errors)
        item = {"kind": kind, "segment": self.prefix.name, "ctx": ctx, "inputs": inp, "hw": hw_repr,
                "expected": _out_repr(job.expected), "classification": cls, "error": err}
        (self.prefix.parent / f"{self.prefix.name}_{kind}_{n}.json").write_text(json.dumps(item, indent=1))
        (self.mismatches if kind == "mismatch" else self.errors).append(
            {"idx": job.idx, "ctx": ctx, "op": job.op, "lv": job.lv, "class": cls.get("class"), "error": err[:300]})

    def finish(self, status: str) -> None:
        self.jsonl.close()
        gz = Path(str(self.prefix) + ".jsonl.gz")
        with open(self.jsonl_path, "rb") as fi, gzip.open(gz, "wb") as fo:
            fo.write(fi.read())
        self.jsonl_path.unlink()
        cyc = {k: {"n": len(v), "mean": round(sum(v) / len(v), 1), "min": min(v), "max": max(v)}
               for k, v in sorted(self.cycles.items()) if v}
        out = {
            "workstream": "simdiff", "test": self.test, "seed": self.seed, "njobs_planned": self.njobs,
            "njobs_done": self.n_done, "status": status, "oracle": gen.ORACLE_NAME,
            "wall_s": round(time.time() - self.t0, 1),
            "counters": {k: dict(v) for k, v in self.c.items()},
            "attempts_hist": {lv: {str(a): n for a, n in sorted(h.items())} for lv, h in self.attempts.items()},
            "cycles": cyc,
            "output_hash_chain": self.chain.hex(),
            "mismatches": self.mismatches, "errors": self.errors,
        }
        tmp = Path(str(self.prefix) + ".json.tmp")
        tmp.write_text(json.dumps(out, indent=1))
        tmp.rename(Path(str(self.prefix) + ".json"))


def _bucket(n: int, edges=(0, 1, 64, 136, 256, 1024, 4096, 8192, 8193)) -> str:
    prev = 0
    for e in edges:
        if n < e:
            return f"[{prev},{e})"
        prev = e
    return f">={prev}"


def _out_bytes(o: Any) -> Optional[bytes]:
    if o is None:
        return None
    if isinstance(o, bool):
        return bytes([int(o)])
    if isinstance(o, tuple):
        return b"".join(o)
    return bytes(o)


def _out_repr(o: Any) -> Any:
    if o is None or isinstance(o, bool):
        return o
    return _out_bytes(o).hex()


# ----------------------------------------------------------------------------------------------
class CtxModel:
    """Host-side model of what one context's memory holds (key residency) and its rho-cache tag."""

    def __init__(self) -> None:
        self.resident: Optional[str] = None   # kid whose sk state (rho, K, tr, s1, s2, t0) is loaded
        self.cached: Optional[Tuple[bytes, int]] = None

    def exp_hit(self, rho: bytes, lv: int) -> int:
        return int(self.cached == (rho, lv))


def directed_jobs(stream: gen.JobStream) -> List[gen.Job]:
    """KeyGen A, Sign A, Verify B (valid, other key, same level), Sign A: Sign A must re-upload sk."""
    a = stream.fresh_key(65)
    b = stream.fresh_key(65)
    return [stream.next_job("KEYGEN", a), stream.next_job("SIGN", a),
            stream.next_job("VERIFY", b, corrupt=None), stream.next_job("SIGN", a)]


async def stream_with_bubbles(drv: soak.SoakDriver, payload: bytes, ctx_len: int, rng: random.Random) -> None:
    """Pure-mode Mu-Gen stream (ctx || msg) with random tvalid bubbles (AXI-Stream handshake stress)."""
    d = drv.dut
    d.s_axis_ctx_id.value = 0
    d.s_axis_ext_mu_mode.value = 0
    d.s_axis_ctx_len.value = ctx_len
    beats = [(0, 0)] if not payload else [
        (int.from_bytes(payload[o:o + 8].ljust(8, b"\x00"), "little"), (1 << len(payload[o:o + 8])) - 1)
        for o in range(0, len(payload), 8)]
    idx = 0
    while idx < len(beats):
        if rng.random() < 0.25:
            d.s_axis_tvalid.value = 0
            await RisingEdge(drv.clk)
            continue
        word, keep = beats[idx]
        d.s_axis_tvalid.value = 1
        d.s_axis_tdata.value = word
        d.s_axis_tkeep.value = keep
        d.s_axis_tlast.value = 1 if idx == len(beats) - 1 else 0
        await RisingEdge(drv.clk)
        if int(d.s_axis_tready.value) == 1:
            idx += 1
    d.s_axis_tvalid.value = 0
    d.s_axis_tlast.value = 0
    while True:
        await RisingEdge(drv.clk)
        if int(d.mu_done.value) == 1:
            break


# ----------------------------------------------------------------------------------------------
async def run_job_ctx1(drv: soak.SoakDriver, m: CtxModel, job: gen.Job, rng: random.Random):
    """Returns (hw_out, cache_hit, exp_hit, kappa, cycles, decode_reject, uploads)."""
    p = ref.get_params(job.lv)
    code = gen.LVL_CODE[job.lv]
    key = job.key
    up: Dict[str, int] = {}
    if job.op == "KEYGEN":
        exp_hit = m.exp_hit(key.rho, job.lv)
        await drv.host_write_bytes(soak.BANK_META, soak.META_XI_POLY, key.xi)
        _, c_hit, kappa, cyc, _ = await drv.run_job_timed(soak.OP_KEYGEN, code)
        pk = await drv.pack_pk(p)
        sk = await drv.pack_sk(p)
        m.resident, m.cached = key.kid, (key.rho, job.lv)
        return (pk, sk), c_hit, exp_hit, kappa, cyc, False, up
    if job.op == "SIGN":
        exp_hit = m.exp_hit(key.rho, job.lv)
        if m.resident != key.kid:
            if not await drv.unpack_sk(key.sk, p, strict=1):
                raise RuntimeError("hardware strict sk unpack rejected an oracle-generated sk")
            up["sk_upload"] = 1
            m.resident = key.kid
        else:
            up["sk_resident"] = 1
        if job.hedged:
            await drv.host_write_bytes(soak.BANK_META, soak.META_RND_POLY, job.rnd)
        if job.ext_mu:
            await drv.stream_mu_gen(job.mu, ext_mu_mode=1)
        elif job.bubbles:
            await stream_with_bubbles(drv, job.ctx + job.msg, len(job.ctx), rng)
        else:
            await drv.stream_mu_gen(job.ctx + job.msg, ext_mu_mode=0, ctx_len=len(job.ctx))
        _, c_hit, kappa, cyc, _ = await drv.run_job_timed(soak.OP_SIGN, code, hedged=int(job.hedged), ext_mu=1)
        m.cached = (key.rho, job.lv)
        sig = await drv.pack_sig(p)
        return sig, c_hit, exp_hit, kappa, cyc, False, up
    # VERIFY
    pk = job.pk_used
    ok = await drv.unpack_pk_and_sig_for_verify(pk, job.sig_used, p, compute_tr=(not job.ext_mu))
    if pk != key.pk or (m.resident is not None and m.resident != key.kid):
        m.resident = None   # META rho (and tr) now belong to another / a corrupted pk
    if not ok:
        return False, None, None, 0, 0, True, up
    exp_hit = m.exp_hit(pk[:32], job.lv)
    if job.ext_mu:
        await drv.stream_mu_gen(job.mu, ext_mu_mode=1)
    elif job.bubbles:
        await stream_with_bubbles(drv, job.ctx + job.msg, len(job.ctx), rng)
    else:
        await drv.stream_mu_gen(job.ctx + job.msg, ext_mu_mode=0, ctx_len=len(job.ctx))
    v, c_hit, kappa, cyc, _ = await drv.run_job_timed(soak.OP_VERIFY, code, hedged=0, ext_mu=1)
    m.cached = (pk[:32], job.lv)
    return bool(v), c_hit, exp_hit, kappa, cyc, False, up


def _env() -> Tuple[int, int, Path, bool]:
    seed = int(os.environ["SIMDIFF_SEED"])
    njobs = int(os.environ["SIMDIFF_NJOBS"])
    prefix = Path(os.environ["SIMDIFF_OUT"])
    prefix.parent.mkdir(parents=True, exist_ok=True)
    return seed, njobs, prefix, os.environ.get("SIMDIFF_DIRECTED", "1") == "1"


INJECT = {int(x) for x in os.environ.get("SIMDIFF_INJECT_HW_FLIP", "").split(",") if x.strip()}


def _inject(hw: Any) -> Any:
    """Flip one bit of a hardware output (negative control for the mismatch path)."""
    if isinstance(hw, bool):
        return not hw
    b = bytearray(_out_bytes(hw))
    b[len(b) // 2] ^= 0x10
    return bytes(b)


def _compare(job: gen.Job, hw_out: Any) -> bool:
    if hw_out is None or job.expected is None:
        return hw_out is None and job.expected is None
    if isinstance(job.expected, bool):
        return bool(hw_out) == job.expected
    return _out_bytes(hw_out) == _out_bytes(job.expected)


@cocotb.test()
async def cocotb_simdiff_ctx1(dut):
    seed, njobs, prefix, directed = _env()
    st = SegmentStats("ctx1", seed, njobs, prefix)
    drv = soak.SoakDriver(dut)
    await drv.reset()
    stream = gen.JobStream(seed)
    rng = random.Random(seed ^ 0x5EED)
    m = CtxModel()
    pending = directed_jobs(stream) if directed else []
    status = "complete"
    while st.n_done + len(st.errors) < njobs:
        job = pending.pop(0) if pending else stream.next_job()
        try:
            hw, c_hit, e_hit, kappa, cyc, drej, up = await run_job_ctx1(drv, m, job, rng)
        except Exception as e:  # noqa: BLE001
            st.save_problem("error", 0, job, None, err=traceback.format_exc())
            dut._log.error(f"simdiff job {job.idx} {job.op} ML-DSA-{job.lv} raised {e!r}; resetting core")
            if len(st.errors) >= 3:
                status = "aborted_errors"
                break
            await drv.reset()
            m = CtxModel()
            continue
        if job.idx in INJECT:   # detection-path self-test only (SIMDIFF_INJECT_HW_FLIP)
            hw = _inject(hw)
            st.c["self_test_injection"][str(job.idx)] += 1
        st.record(0, job, hw, _compare(job, hw), c_hit, e_hit, kappa, cyc, drej, up)
    st.finish(status)
    assert not st.mismatches and not st.errors, f"{len(st.mismatches)} mismatches, {len(st.errors)} errors"


# ----------------------------------------------------------------------------------------------
async def run_job_ctx2(drv, ctx: int, m: CtxModel, job: gen.Job):
    from tb.integration import test_dual_ctx_interleave as dci
    p = ref.get_params(job.lv)
    code = gen.LVL_CODE[job.lv]
    key = job.key
    up: Dict[str, int] = {}
    if job.op == "KEYGEN":
        exp_hit = m.exp_hit(key.rho, job.lv)
        await drv.host_write_bytes(ctx, dci.BANK_META, dci.META_XI_POLY, key.xi)
        res = await drv.run_job(ctx, dci.OP_KEYGEN, code)
        pk = await drv.pack_pk(ctx, p)
        sk = await drv.pack_sk(ctx, p)
        m.resident, m.cached = key.kid, (key.rho, job.lv)
        return (pk, sk), res.done.cache_hit, exp_hit, res.done.kappa, res.cycles, False, up
    if job.op == "SIGN":
        exp_hit = m.exp_hit(key.rho, job.lv)
        if m.resident != key.kid:
            await drv.unpack_sk(ctx, key.sk, p)
            up["sk_upload"] = 1
            m.resident = key.kid
        else:
            up["sk_resident"] = 1
        if job.hedged:
            await drv.host_write_bytes(ctx, dci.BANK_META, dci.META_RND_POLY, job.rnd)
        if job.ext_mu:
            await drv.stream_mu_gen(ctx, job.mu, ext_mu_mode=1)
        else:
            await drv.stream_mu_gen(ctx, job.ctx + job.msg, ext_mu_mode=0, ctx_len=len(job.ctx))
        res = await drv.run_job(ctx, dci.OP_SIGN, code, hedged=int(job.hedged))
        m.cached = (key.rho, job.lv)
        sig = await drv.pack_sig(ctx, p)
        return sig, res.done.cache_hit, exp_hit, res.done.kappa, res.cycles, False, up
    pk = job.pk_used
    hint_fail, _ = await drv.unpack_pk_sig(ctx, pk, job.sig_used, p)   # always runs HASH_TR
    if pk != key.pk or (m.resident is not None and m.resident != key.kid):
        m.resident = None
    if hint_fail:
        return False, None, None, 0, 0, True, up
    exp_hit = m.exp_hit(pk[:32], job.lv)
    if job.ext_mu:
        await drv.stream_mu_gen(ctx, job.mu, ext_mu_mode=1)
    else:
        await drv.stream_mu_gen(ctx, job.ctx + job.msg, ext_mu_mode=0, ctx_len=len(job.ctx))
    res = await drv.run_job(ctx, dci.OP_VERIFY, code)
    m.cached = (pk[:32], job.lv)
    return bool(res.done.verify_valid), res.done.cache_hit, exp_hit, res.done.kappa, res.cycles, False, up


@cocotb.test()
async def cocotb_simdiff_ctx2(dut):
    from tb.integration import test_dual_ctx_interleave as dci
    seed, njobs, prefix, directed = _env()
    st = SegmentStats("ctx2", seed, njobs, prefix)
    drv = dci.DualCoreDriver(dut)
    await drv.reset()
    stop = {"flag": False}
    per_ctx = [njobs // 2 + (njobs % 2), njobs // 2]

    async def worker(ctx: int) -> None:
        stream = gen.JobStream(seed * 2 + ctx + 1)
        m = CtxModel()
        pending = directed_jobs(stream) if (directed and ctx == 0) else []
        done = 0
        while done < per_ctx[ctx] and not stop["flag"]:
            job = pending.pop(0) if pending else stream.next_job()
            try:
                hw, c_hit, e_hit, kappa, cyc, drej, up = await run_job_ctx2(drv, ctx, m, job)
            except Exception:  # noqa: BLE001
                st.save_problem("error", ctx, job, None, err=traceback.format_exc())
                stop["flag"] = True   # no per-context recovery: end the segment
                return
            st.record(ctx, job, hw, _compare(job, hw), c_hit, e_hit, kappa, cyc, drej, up)
            done += 1

    w0 = cocotb.start_soon(worker(0))
    w1 = cocotb.start_soon(worker(1))
    await w0
    await w1
    st.c["dual"]["both_busy_cycles"] = drv.both_busy_cycles
    st.c["dual"]["total_cycles"] = drv.cycle
    st.finish("complete" if not stop["flag"] else "aborted_errors")
    assert not st.mismatches and not st.errors, f"{len(st.mismatches)} mismatches, {len(st.errors)} errors"
