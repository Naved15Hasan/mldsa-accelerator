#!/usr/bin/env python3
"""Board run of every leancrypto ML-DSA rejection vector (validation workstream ``board_rej``).

eval_plan.md claim C2, board half. Vectors: golden/vectors/leancrypto/*.json (rejvec workstream,
leancrypto commit in index.json). Expected attempt counts: the golden model's per-attempt trace in
docs/validation/results/rejvec/golden_check.json (golden/fips204_ref.py, cross-checked there against the
vectors' sig_hash), cross-checked again here against the simulated core
(docs/validation/results/rejvec/sim_rejection_cases.jsonl.gz) where a sim case exists.

Host path: host/board_vector_runner.py Runner (port of the t12 sim harness hw_sign/hw_verify) over
host/demo_cli.py McsaBoardDriver, 3 Mbps UART-AXI. Every job is Cold-A (invalidate_mat_a after all
inputs are loaded, cache_hit == 0 asserted). Deterministic signing (rnd = 0^32), empty context.

Per family (how_to_sign_on_hw in the vector schema):
  internal  M' from the vector; host reads tr back from the board, mu = H(tr||M'), ext_mu_mode=1
  prehash   same as internal with the vector's prebuilt M' (= 1||0||OID||SHAKE256(msg))
  pure      ctx||msg streamed into the on-chip Mu-Gen (ext_mu_mode=0, ctx_len=0)
  extmu     msg is mu, streamed with ext_mu_mode=1
  upstream  only seed/key_hash/msg/sig_hash are given: board KeyGen(seed) (Cold-A), SHA-256(pk||sk) must
            equal key_hash, then the board signs with the board-produced sk via the internal path and
            SHA-256(sig) must equal sig_hash.
Every produced signature is also verified on the board (Cold-A Verify job, same interface).

Per vector we record attempts = final_kappa / l + 1 (HPM status), HPM total_cyc (CORE boundary) and
spec_hits, and compare the attempts with the golden expectation.

Usage:
  python3 host/board_rejvec.py --build numctx1 [--ctx 0]     # board (under the board lock)
  python3 host/board_rejvec.py --check                         # gate, no board access
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from golden import fips204_ref as ref  # noqa: E402
from host import board_vector_runner as bvr  # noqa: E402

VEC_DIR = REPO / "golden" / "vectors" / "leancrypto"
REJVEC_RES = REPO / "docs" / "validation" / "results" / "rejvec"
RES_DIR = REPO / "docs" / "validation" / "results" / "board_rej"
FAMILIES = ["internal", "pure", "extmu", "prehash", "upstream"]
LEVELS = (44, 65, 87)
EXPECTED_TOTAL = 87  # 66 hardware-family vectors + 21 upstream (index.json counts)
HW_PATH = {"internal": "host_mu_stream", "prehash": "host_mu_stream", "pure": "onchip_mugen",
           "extmu": "external_mu_stream", "upstream": "board_keygen+host_mu_stream"}


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_vectors() -> List[Dict[str, Any]]:
    idx = json.loads((VEC_DIR / "index.json").read_text())
    counts = {(f["family"], int(f["parameterSet"].split("-")[-1])): f["count"] for f in idx["files"]}
    out = []
    for fam in FAMILIES:
        for lvl in LEVELS:
            d = json.loads((VEC_DIR / f"leancrypto_{fam}_{lvl}.json").read_text())
            assert d["deterministic"] and d["context"] == "", (fam, lvl)
            assert len(d["tests"]) == counts[(fam, lvl)], (fam, lvl, len(d["tests"]))
            for tc in d["tests"]:
                out.append({"family": fam, "level": lvl, "tcId": tc["tcId"], "tc": tc,
                            "interface": d["interface"]})
    assert len(out) == EXPECTED_TOTAL, len(out)
    return out


def load_expectations() -> Dict[str, Dict[str, Any]]:
    g = json.loads((REJVEC_RES / "golden_check.json").read_text())
    exp: Dict[str, Dict[str, Any]] = {}
    for c in g["cases"]:
        exp[f"{c['family']}|{c['level']}|{c['tcId']}"] = {
            "attempts": c["attempts"], "final_kappa": c["final_kappa"], "reasons": c["reasons"],
            "golden_errors": c["errors"]}
    sim_p = REJVEC_RES / "sim_rejection_cases.jsonl.gz"
    if sim_p.exists():
        with gzip.open(sim_p, "rt") as f:
            for line in f:
                s = json.loads(line)
                k = f"{s['family']}|{s['level']}|{s['tcId']}"
                if k in exp:
                    exp[k]["sim_attempts"] = s.get("attempts")
                    exp[k]["sim_final_kappa"] = s.get("final_kappa")
                    exp[k]["sim_sig_match"] = s.get("sig_match")
                    rj = s.get("rejects", [])
                    exp[k]["sim_spec_hit_rejects"] = sum(int(x.get("spec_hit") or 0) for x in rj)
                    exp[k]["sim_reasons"] = [x.get("reason") for x in rj]
    return exp


def vkey(v: Dict[str, Any]) -> str:
    return f"{v['family']}|{v['level']}|{v['tcId']}"


def run_vector(runner: "bvr.Runner", v: Dict[str, Any], exp: Dict[str, Any]) -> Dict[str, Any]:
    d, drv = runner.d, runner.drv
    fam, lvl, tc = v["family"], v["level"], v["tc"]
    p = ref.get_params(lvl)
    rec: Dict[str, Any] = {"family": fam, "level": lvl, "tcId": tc["tcId"], "param": p.name,
                           "hw_path": HW_PATH[fam]}
    t0 = time.perf_counter_ns()
    msg = bytes.fromhex(tc["msg"])
    if fam == "upstream":
        drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, bytes.fromhex(tc["seed"]))
        kg = runner._job("keygen", lvl, hedged=False)
        pk, sk = drv.pack_pk(p), drv.pack_sk(p)
        rec["keygen"] = {"cache_hit": kg["cache_hit"], "total_cyc": kg["total_cyc"],
                         "key_hash_match": sha256_hex(pk + sk) == tc["key_hash"]}
    else:
        pk, sk = bytes.fromhex(tc["pk"]), bytes.fromhex(tc["sk"])

    if fam in ("internal", "prehash", "upstream"):
        kw = dict(iface="internal", prehash="pure", ext_mu=False, msg=bytes.fromhex(tc["m_prime"]))
    elif fam == "pure":
        kw = dict(iface="external", prehash="pure", ext_mu=False, msg=msg, ctx=b"")
    elif fam == "extmu":
        kw = dict(iface="internal", prehash="pure", ext_mu=True, mu=msg)
    else:
        raise ValueError(fam)

    r = runner.hw_sign(p, sk, b"\x00" * 32, deterministic=True, **kw)
    sig = r.pop("sig")
    rec.update(r)
    rec["sig_sha256"] = sha256_hex(sig) if sig is not None else None
    if sig is None:
        rec["sig_match"] = False
    elif "sig" in tc:
        rec["sig_match"] = sig.hex() == tc["sig"]
    else:
        rec["sig_match"] = rec["sig_sha256"] == tc["sig_hash"]
    rec["sig_hash_match"] = rec["sig_sha256"] == tc["sig_hash"]
    if sig is not None and not rec["sig_match"] and "sig" in tc:
        exp_sig = bytes.fromhex(tc["sig"])
        ct, zb = p.c_tilde_bytes, 32 * p.gamma1_bits * p.l
        rec["diff_fields"] = [n for n, a, b in (("c_tilde", 0, ct), ("z", ct, ct + zb), ("h", ct + zb, len(exp_sig)))
                              if sig[a:b] != exp_sig[a:b]]
        rec["sig_got_hex"] = sig.hex()

    rec["attempts_expected"] = exp["attempts"]
    rec["final_kappa_expected"] = exp["final_kappa"]
    rec["rejected_attempts"] = rec.get("attempts", 0) - 1
    rec["expected_reject_reasons"] = exp["reasons"]
    rec["attempts_match"] = rec.get("attempts") == exp["attempts"] and rec.get("final_kappa") == exp["final_kappa"]
    if "sim_attempts" in exp:
        rec["sim_attempts"] = exp["sim_attempts"]
        rec["sim_agrees"] = exp["sim_attempts"] == exp["attempts"]
        rec["sim_reasons_agree_golden"] = exp.get("sim_reasons") == exp["reasons"]
        # informational: speculative Stage-0 hits counted by the sim probe vs the board HPM spec counter
        rec["sim_spec_hit_rejects"] = exp.get("sim_spec_hit_rejects")

    if sig is not None and rec["sig_match"]:
        rv = runner.hw_verify(p, pk, sig, **kw)
        rec["self_verify"] = {k: rv.get(k) for k in ("got", "cache_hit", "total_cyc", "reject_path", "mu_source")}
    ok = (rec["sig_match"] and rec["sig_hash_match"] and rec["attempts_match"] and rec.get("cache_hit") == 0
          and rec.get("self_verify", {}).get("got") is True and rec["self_verify"].get("cache_hit") == 0
          and not exp["golden_errors"])
    if fam == "upstream":
        ok = ok and rec["keygen"]["key_hash_match"] and rec["keygen"]["cache_hit"] == 0
    rec["outcome"] = "pass" if ok else "mismatch"
    rec["e2e_s"] = round((time.perf_counter_ns() - t0) / 1e9, 4)
    return rec


def summarize(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    tot: Dict[str, Any] = {"vectors": len(records), "expected_vectors": EXPECTED_TOTAL,
                           "complete": len(records) == EXPECTED_TOTAL}
    for o in ("pass", "mismatch", "error"):
        tot[o] = sum(1 for r in records if r["outcome"] == o)
    tot["sig_mismatch"] = sum(1 for r in records if r.get("sig_match") is False)
    tot["attempts_mismatch"] = sum(1 for r in records if r.get("attempts_match") is False)
    tot["cache_hit_nonzero"] = sum(1 for r in records if r.get("cache_hit", 0) != 0
                                   or r.get("self_verify", {}).get("cache_hit", 0) != 0
                                   or r.get("keygen", {}).get("cache_hit", 0) != 0)
    tot["sim_disagree"] = sum(1 for r in records if r.get("sim_agrees") is False)
    per_level: Dict[str, Any] = {}
    for lvl in LEVELS:
        rs = [r for r in records if r["level"] == lvl and r["outcome"] != "error"]
        ok = [r for r in rs if r["outcome"] == "pass"]
        reasons: Dict[str, int] = {}
        for r in ok:
            for x in r["expected_reject_reasons"]:
                reasons[x] = reasons.get(x, 0) + 1
        hint_esc = [r for r in ok if "HINT_CHK" in r["expected_reject_reasons"]]
        cyc = [r["total_cyc"] for r in ok]
        fam: Dict[str, Any] = {}
        for f in FAMILIES:
            fr = [r for r in rs if r["family"] == f]
            if fr:
                fam[f] = {"vectors": len(fr), "pass": sum(1 for r in fr if r["outcome"] == "pass"),
                          "max_attempts": max(r.get("attempts", 0) for r in fr),
                          "hw_path": HW_PATH[f]}
        per_level[f"ML-DSA-{lvl}"] = {
            "vectors": len(rs), "pass": len(ok),
            "max_attempts": max((r["attempts"] for r in ok), default=0),
            "max_rejected_before_accept": max((r["attempts"] - 1 for r in ok), default=0),
            "max_final_kappa": max((r["final_kappa"] for r in ok), default=0),
            "total_rejected_attempts": sum(r["attempts"] - 1 for r in ok),
            "reject_reasons_covered_golden_rtl_order": reasons,
            "hint_fifo_escape": {
                "vectors_accepted_after_rejects": sum(1 for r in ok if r["attempts"] > 1),
                "vectors_with_HINT_CHK_reject_before_accept": len(hint_esc),
                "max_rejected_before_accept_with_HINT_CHK": max((r["attempts"] - 1 for r in hint_esc), default=0)},
            "core_cycles_sign_cold_a": ({"n": len(cyc), "min": min(cyc), "max": max(cyc),
                                         "mean": round(sum(cyc) / len(cyc), 1)} if cyc else None),
            "by_family": fam,
        }
    tot["per_level"] = per_level
    tot["e2e_s_total"] = round(sum(r.get("e2e_s", 0.0) for r in records), 1)
    return tot


def out_paths(build: str, ctx: int):
    tag = f"rejection_{build}" + (f"_ctx{ctx}" if ctx else "")
    return RES_DIR / f"{tag}.json", RES_DIR / f"{tag}.partial.jsonl"


def run(a) -> int:
    build = a.build
    bit = Path(a.bitstream or bvr.BITS[build]).resolve()
    bit_sha = bvr.sha256_file(bit)
    RES_DIR.mkdir(parents=True, exist_ok=True)
    out_json, ckpt = out_paths(build, a.ctx)
    done = bvr.load_checkpoint(ckpt, bit_sha)
    if not ckpt.exists():
        with open(ckpt, "w") as f:
            f.write(json.dumps({"_header": True, "build": build, "bitstream": str(bit), "bitstream_sha256": bit_sha,
                                "ctx": a.ctx, "started": time.strftime("%Y-%m-%dT%H:%M:%S")}) + "\n")
    vectors = load_vectors()
    exps = load_expectations()
    if a.only:
        sel = set(a.only.split(","))
        vectors = [v for v in vectors if v["family"] in sel or vkey(v) in sel]
    todo = [v for v in vectors if vkey(v) not in done]
    print(f"[board_rej] build={build} sha={bit_sha[:16]} ctx={a.ctx} vectors={len(vectors)} todo={len(todo)}",
          flush=True)
    d, ser, drv, num_ctx, port = bvr.open_board(a.port, a.baud, a.ctx)
    if num_ctx != bvr.EXPECTED_NUM_CTX[build]:
        ser.close()
        raise SystemExit(f"board reports NUM_CTX={num_ctx}, expected {bvr.EXPECTED_NUM_CTX[build]}")
    runner = bvr.Runner(drv, d)
    n_fail = 0
    try:
        with open(ckpt, "a") as f:
            for v in todo:
                rec = None
                for attempt in range(2):
                    try:
                        rec = run_vector(runner, v, exps[vkey(v)])
                        break
                    except Exception as e:  # noqa: BLE001
                        err = f"{type(e).__name__}: {e}"
                        print(f"[board_rej] {vkey(v)} try {attempt}: {err}", flush=True)
                        try:
                            ser.close()
                        except Exception:  # noqa: BLE001
                            pass
                        time.sleep(1.0)
                        d, ser, drv, num_ctx, port = bvr.open_board(a.port, a.baud, a.ctx)
                        runner = bvr.Runner(drv, d)
                        rec = {"family": v["family"], "level": v["level"], "tcId": v["tcId"], "outcome": "error",
                               "error": err, "traceback": traceback.format_exc()[-2000:], "retries": attempt + 1}
                assert rec is not None
                rec["key"] = vkey(v)
                f.write(json.dumps(rec) + "\n")
                f.flush()
                if rec["outcome"] != "pass":
                    n_fail += 1
                    print(f"[board_rej] FAIL {rec['key']} {rec.get('error') or ''} attempts={rec.get('attempts')} "
                          f"exp={rec.get('attempts_expected')} sig_match={rec.get('sig_match')}", flush=True)
    finally:
        try:
            ser.close()
        except Exception:  # noqa: BLE001
            pass
    return finalize(a, build, bit, num_ctx, port)


def finalize(a, build: str, bit: Path, num_ctx: int, port: Optional[str]) -> int:
    from ops.toolchain_manifest import manifest
    bit_sha = bvr.sha256_file(bit)
    out_json, ckpt = out_paths(build, a.ctx)
    records = list(bvr.load_checkpoint(ckpt, bit_sha).values())
    records.sort(key=lambda r: (FAMILIES.index(r["family"]), r["level"], r["tcId"]))
    tot = summarize(records)
    full = not a.only
    res = {
        "workstream": "board_rej",
        "claim": "C2 (board half)",
        "build": build, "ctx": a.ctx, "num_ctx_hw_cfg": num_ctx, "port": port,
        "bitstream": str(bit), "bitstream_sha256": bit_sha,
        "vectors_source": "golden/vectors/leancrypto (leancrypto commit "
                          + json.loads((VEC_DIR / "index.json").read_text())["leancrypto_commit"] + ")",
        "expected_attempts_source": "docs/validation/results/rejvec/golden_check.json (golden/fips204_ref.py "
                                    "trace, RTL-order reasons); sim cross-check from sim_rejection_cases.jsonl.gz",
        "boundary": "CORE (HPM total_cyc, 150 MHz, Cold-A Sign job); e2e_s = host perf_counter around the whole "
                    "vector incl. upload, self-verify and readback (E2E)",
        "attempts_definition": "attempts = final_kappa / l + 1 from the board status register; "
                               "rejected_attempts = attempts - 1",
        "expected_count_note": "The leancrypto C test vectors carry no rejection count (struct: seed, pk, sk, "
                               "key_hash, msg, sig_hash, sig). The expected attempts/final kappa come from the "
                               "golden FIPS 204 trace, which reproduces every vector's sig_hash; the simulated RTL "
                               "(rejvec) independently reports the same attempts for all 66 hardware-family cases.",
        "reasons_note": "The board exposes no per-attempt reject reason; the reasons listed per vector are the "
                        "golden model's RTL-order prediction for the attempts the board reports. The board check "
                        "is bit-exact signature + exact attempt count + exact final kappa; per-reason hits are "
                        "asserted in simulation (rejvec/sim_rejection.json).",
        "cold_a": "invalidate_mat_a after all inputs loaded, before every KeyGen/Sign/Verify job; cache_hit==0 "
                  "asserted on every job",
        "totals": tot,
        "acceptance": {"criterion": "all 87 vectors, every signature bit-exact, attempts == expected, "
                                    "board self-verify accepts, cache_hit==0 on every job, 0 errors",
                       "met": bool(full and tot["complete"] and tot["pass"] == EXPECTED_TOTAL)},
        "failures": [{k: r.get(k) for k in ("key", "outcome", "error", "attempts", "attempts_expected",
                                             "sig_match", "diff_fields")} for r in records if r["outcome"] != "pass"],
        "vectors": records,
        "manifest": manifest(bitstream=str(bit), build_tag=build),
    }
    if full:
        out_json.write_text(json.dumps(res, indent=1) + "\n")
        with open(ckpt, "rb") as fi, gzip.open(out_json.with_suffix(".jsonl.gz"), "wb") as fo:
            fo.write(fi.read())
        print(f"[board_rej] wrote {out_json}", flush=True)
    for lv, s in tot["per_level"].items():
        print(f"[board_rej] {lv}: pass {s['pass']}/{s['vectors']} max_attempts={s['max_attempts']} "
              f"max_N={s['max_rejected_before_accept']} cyc={s['core_cycles_sign_cold_a']}", flush=True)
    print(f"[board_rej] total pass={tot['pass']} mismatch={tot['mismatch']} error={tot['error']} "
          f"acceptance={res['acceptance']['met']}", flush=True)
    return 0 if (tot["mismatch"] == 0 and tot["error"] == 0) else 1


def check(a) -> int:
    ok = True
    for spec in a.require.split(","):
        build, _, ctx = spec.partition(":")
        ctx_i = int(ctx or 0)
        p, _ = out_paths(build, ctx_i)
        if not p.exists():
            print(f"[gate_val_board_rej] FAIL {p} missing")
            ok = False
            continue
        r = json.loads(p.read_text())
        t = r["totals"]
        errs = []
        cur = bvr.sha256_file(bvr.BITS[build])
        if not r["acceptance"]["met"]:
            errs.append("acceptance not met")
        if t["vectors"] != EXPECTED_TOTAL or t["pass"] != EXPECTED_TOTAL:
            errs.append(f"pass {t['pass']}/{t['vectors']} (need {EXPECTED_TOTAL})")
        if t["attempts_mismatch"] or t["sig_mismatch"] or t["cache_hit_nonzero"] or t["sim_disagree"]:
            errs.append(f"attempts_mismatch={t['attempts_mismatch']} sig_mismatch={t['sig_mismatch']} "
                        f"cache_hit!=0={t['cache_hit_nonzero']} sim_disagree={t['sim_disagree']}")
        if r["bitstream_sha256"] != cur or r.get("manifest", {}).get("bitstream_sha256") != cur:
            errs.append(f"bitstream sha {r['bitstream_sha256'][:16]} != current {cur[:16]}")
        if r.get("num_ctx_hw_cfg") != bvr.EXPECTED_NUM_CTX[build]:
            errs.append(f"NUM_CTX={r.get('num_ctx_hw_cfg')}")
        # every level must have accepted after >= 1 rejected attempt, and every family must be present
        for lv, s in t["per_level"].items():
            if s["max_rejected_before_accept"] < 1:
                errs.append(f"{lv}: no vector accepted after a rejected attempt")
            for f in FAMILIES:
                if f not in s["by_family"]:
                    errs.append(f"{lv}: family {f} missing")
        if errs:
            ok = False
            print(f"[gate_val_board_rej] FAIL {p.name}: " + "; ".join(errs))
        else:
            mx = {lv: s["max_rejected_before_accept"] for lv, s in t["per_level"].items()}
            print(f"[gate_val_board_rej] PASS {p.name}: {t['pass']}/{EXPECTED_TOTAL} bit-exact, attempts exact, "
                  f"Cold-A, max rejected-before-accept {mx}, sha {cur[:16]}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--build", choices=sorted(bvr.BITS))
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--port", default=None)
    ap.add_argument("--baud", type=int, default=3_000_000)
    ap.add_argument("--ctx", type=int, default=0)
    ap.add_argument("--only", default=None, help="comma list of families or family|level|tcId keys (smoke)")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--finalize-only", action="store_true",
                    help="rebuild the result JSON from the checkpoint without touching the board")
    ap.add_argument("--require", default="numctx1,numctx2,numctx2:1")
    a = ap.parse_args()
    if a.check:
        return check(a)
    if not a.build:
        ap.error("--build is required")
    if a.finalize_only:
        bit = Path(a.bitstream or bvr.BITS[a.build]).resolve()
        return finalize(a, a.build, bit, bvr.EXPECTED_NUM_CTX[a.build], None)
    return run(a)


if __name__ == "__main__":
    sys.exit(main())
