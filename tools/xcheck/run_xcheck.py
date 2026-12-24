#!/usr/bin/env python3
"""Claim C3 cross-check: golden/fips204_ref.py vs external ML-DSA implementations (workstream xcheck).

Random cases come from a seeded SHAKE-256 stream; case i of level L is fully determined by
    stream_i = SHAKE256("mcsa-xcheck/1" || seed(32) || L (u16 LE) || i (u64 LE))
so any case is reproducible alone (`--repro LEVEL IDX`) and shards are independent and restartable.

Per case (every implementation runs its own pipeline on its own outputs):
  KeyGen_internal(xi)                       -> pk, sk          (random xi)
  one Sign variant drawn from the stream:   {deterministic, hedged} x {external pure (ctx 0..255),
                                            internal (arbitrary M'), ExternalMu (random 64 B mu)}
  Verify of that signature                  -> must be True
  negatives: single-bit flips in pk, sig, msg (M' / mu for internal / ExternalMu), ctx (external,
             non-empty ctx) -> each must be False in every implementation.
Every output (pk, sk, sig, verify bits) is compared byte-for-byte with golden. Per (implementation,
operation class) an accumulator SHA-256 over (idx || sha256(output)) in case-index order is stored.

Implementations: golden, mldsa-native (AVX2), mldsa-native-c, pqcrystals-ref (no ExternalMu),
dilithium-py (independent pure Python). Independent external families: mldsa-native, dilithium-py.

Usage:
  run_xcheck.py --n 1000 --tag quick               # quick gate (10^3 / level)
  run_xcheck.py --n 100000 --tag full --workers 10 # full run (resumable; shards in results/xcheck/work_<tag>)
  run_xcheck.py --bench                            # golden + dilithium-py single-thread throughput
  run_xcheck.py --repro 65 1234 [--seed HEX]       # re-run one case and print every impl's outputs
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sys
import time
import traceback
from multiprocessing import Pool
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "golden"))
sys.path.insert(0, str(REPO / "tools" / "extref"))

OUT = REPO / "docs" / "validation" / "results" / "xcheck"
DEFAULT_SEED = "c3a1e5d0f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabb"
DOMAIN = b"mcsa-xcheck/1"
LEVELS = (44, 65, 87)
EXT_IMPLS = ("mldsa-native", "mldsa-native-c", "pqcrystals-ref", "dilithium-py")
ALL_IMPLS = ("golden",) + EXT_IMPLS
INDEPENDENT_FAMILIES = ("mldsa-native", "dilithium-py")
ZERO32 = bytes(32)
RATE = 136
MAXMSG = 8192
TR_PREFIX = 64 + 2  # tr || 0x00 || |ctx| absorbed before ctx || msg in mu (pure external)

# ------------------------------------------------------------------------------------------------
# case generation


class Stream:
    def __init__(self, seed: bytes, level: int, idx: int, size: int = 9216):
        self.buf = hashlib.shake_256(DOMAIN + seed + level.to_bytes(2, "little") + idx.to_bytes(8, "little")).digest(size)
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.buf):  # never expected; extend deterministically
            raise RuntimeError("stream exhausted")
        b = self.buf[self.pos:self.pos + n]
        self.pos += n
        return b

    def u(self, n: int) -> int:
        """Uniform-ish integer in [0, n) from 8 bytes (bias < 2^-50)."""
        return int.from_bytes(self.take(8), "little") % n


_BOUND_LENS = sorted({RATE * k + d for k in range(1, MAXMSG // RATE + 1) for d in (-1, 0, 1)
                      if 0 <= RATE * k + d <= MAXMSG})


def _len_from_stream(s: Stream, prefix: int) -> tuple:
    """Message length + the generator mode that produced it. prefix = bytes absorbed before msg in mu."""
    r = s.u(100)
    if r < 30:
        return s.u(MAXMSG + 1), "uniform"
    if r < 50:
        return _BOUND_LENS[s.u(len(_BOUND_LENS))], "msg_136k+-1"
    if r < 70:  # total absorbed length (prefix + msg) at 136k-1 / 136k / 136k+1
        cands = [RATE * k + d - prefix for k in range(1, (MAXMSG + prefix) // RATE + 2) for d in (-1, 0, 1)]
        cands = [c for c in cands if 0 <= c <= MAXMSG]
        return cands[s.u(len(cands))], "absorb_136k+-1"
    if r < 80:
        return s.u(33), "small"
    if r < 85:
        return 0, "zero"
    if r < 90:
        return MAXMSG, "max"
    return s.u(301), "short"


def gen_case(seed: bytes, level: int, idx: int) -> dict:
    s = Stream(seed, level, idx)
    c = {"level": level, "idx": idx, "xi": s.take(32)}
    r = s.u(4)
    c["iface"] = "ext" if r < 2 else ("int" if r == 2 else "mu")
    c["det"] = bool(s.u(2))
    rnd = s.take(32)
    c["rnd"] = ZERO32 if c["det"] else rnd
    c["ctx"] = b""
    if c["iface"] == "ext":
        r = s.u(10)
        clen = 0 if r == 0 else (255 if r == 1 else s.u(256))
        c["ctx"] = s.take(clen)
        mlen, mode = _len_from_stream(s, TR_PREFIX + clen)
        c["msg"] = s.take(mlen)
    elif c["iface"] == "int":
        mlen, mode = _len_from_stream(s, 64)  # mu = SHAKE256(tr || M')
        c["msg"] = s.take(mlen)  # arbitrary M'
    else:
        mode = "mu64"
        c["msg"] = s.take(64)  # mu
    c["len_mode"] = mode
    # negative flip positions (bit index drawn per target; resolved against the target's length)
    c["flip_r"] = {t: int.from_bytes(s.take(8), "little") for t in ("pk", "sig", "msg", "ctx")}
    return c


def neg_targets(c: dict) -> list:
    t = ["pk", "sig"]
    if len(c["msg"]):
        t.append("msg")
    if c["iface"] == "ext" and len(c["ctx"]):
        t.append("ctx")
    return t


def flip(b: bytes, r: int) -> tuple:
    pos = r % (8 * len(b))
    ba = bytearray(b)
    ba[pos >> 3] ^= 1 << (pos & 7)
    return bytes(ba), pos


# ------------------------------------------------------------------------------------------------
# implementations

_G = None
_X = {}


def _load():
    global _G
    if _G is None:
        import fips204_ref as g  # noqa: E402
        import extref  # noqa: E402
        _G = g
        for n in EXT_IMPLS:
            _X[n] = extref.get(n)
    return _G, _X


class Golden:
    """Adapter giving golden the extref-style call signature."""

    def __init__(self, g):
        self.g = g
        self.name = "golden"

    def supports(self, op):
        return True

    def keygen(self, lv, xi):
        return self.g.keygen_internal(xi, lv)

    def sign(self, lv, sk, msg, ctx, rnd):
        return self.g.sign(sk, msg, lv, ctx=ctx, rnd=rnd, deterministic=(rnd == ZERO32))

    def sign_internal(self, lv, sk, m_prime, rnd):
        mu = self.g.compute_mu(sk[64:128], m_prime)
        return self.g.sign_internal(sk, mu, rnd, lv)

    def sign_mu(self, lv, sk, mu, rnd):
        return self.g.sign(sk, mu, lv, rnd=rnd, deterministic=(rnd == ZERO32), external_mu=True)

    def verify(self, lv, pk, msg, ctx, sig):
        return self.g.verify(pk, msg, sig, lv, ctx=ctx)

    def verify_internal(self, lv, pk, m_prime, sig):
        mu = self.g.compute_mu(hashlib.shake_256(pk).digest(64), m_prime)
        return self.g.verify_internal(pk, mu, sig, lv)

    def verify_mu(self, lv, pk, mu, sig):
        return self.g.verify(pk, mu, sig, lv, external_mu=True)


_SIGN = {"ext": "sign", "int": "sign_internal", "mu": "sign_mu"}
_VER = {"ext": "verify", "int": "verify_internal", "mu": "verify_mu"}


def _call(fn, *a):
    try:
        return fn(*a), None
    except Exception as e:  # noqa: BLE001
        return None, f"{e.__class__.__name__}: {e}"


def _ser(v) -> bytes:
    if v is None:
        return b"NONE"
    if isinstance(v, bool):
        return b"\x01" if v else b"\x00"
    if isinstance(v, tuple):
        return b"".join(len(x).to_bytes(4, "little") + x for x in v)
    return bytes(v)


def run_impl(im, c: dict) -> dict:
    """Return {class: (serialized output bytes, error|None)} for one implementation on one case."""
    lv, iface = c["level"], c["iface"]
    out = {}
    kp, err = _call(im.keygen, lv, c["xi"])
    out["keygen"] = (_ser(kp) if err is None else b"EXC:" + err.encode(), err)
    if err is not None:
        return out
    pk, sk = kp
    scls = f"sign.{'det' if c['det'] else 'hedged'}.{iface}"
    if not im.supports(_SIGN[iface]):
        return out
    sargs = (lv, sk, c["msg"], c["ctx"], c["rnd"]) if iface == "ext" else (lv, sk, c["msg"], c["rnd"])
    sig, err = _call(getattr(im, _SIGN[iface]), *sargs)
    out[scls] = (_ser(sig) if err is None else b"EXC:" + err.encode(), err)
    if err is not None or sig is None:
        return out
    vf = getattr(im, _VER[iface])

    def ver(pk_, msg_, ctx_, sig_):
        a = (lv, pk_, msg_, ctx_, sig_) if iface == "ext" else (lv, pk_, msg_, sig_)
        return _call(vf, *a)

    v, err = ver(pk, c["msg"], c["ctx"], sig)
    out[f"verify.{iface}"] = (_ser(bool(v)) if err is None else b"EXC:" + err.encode(), err)
    for t in neg_targets(c):
        P, M, C, S = pk, c["msg"], c["ctx"], sig
        if t == "pk":
            P, pos = flip(pk, c["flip_r"][t])
        elif t == "sig":
            S, pos = flip(sig, c["flip_r"][t])
        elif t == "msg":
            M, pos = flip(M, c["flip_r"][t])
        else:
            C, pos = flip(C, c["flip_r"][t])
        v, err = ver(P, M, C, S)
        out[f"neg.{t}.{iface}"] = (_ser(bool(v)) + pos.to_bytes(4, "little") if err is None
                                   else b"EXC:" + err.encode(), err)
    return out


def _hexcase(c: dict) -> dict:
    return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in c.items()}


def run_shard(job):
    seed_hex, level, start, stop = job
    g, X = _load()
    impls = {"golden": Golden(g), **X}
    seed = bytes.fromhex(seed_hex)
    cases = []
    dis = []
    stats = {"cases": 0, "by_class": {}, "valid_rejected": {}, "neg_accepted": {}, "exceptions": {},
             "iface": {}, "len_mode": {}, "det": {"det": 0, "hedged": 0}, "msg_len_hist_kib": [0] * 9,
             "ctx_len_zero": 0, "ctx_len_255": 0, "neg_by_target": {}, "mu_pk_flip_accepted": {}, "time_by_impl": {n: 0.0 for n in impls}}
    for idx in range(start, stop):
        c = gen_case(seed, level, idx)
        res = {}
        for n, im in impls.items():
            t0 = time.perf_counter()
            res[n] = run_impl(im, c)
            stats["time_by_impl"][n] += time.perf_counter() - t0
        st = stats
        st["cases"] += 1
        st["iface"][c["iface"]] = st["iface"].get(c["iface"], 0) + 1
        st["len_mode"][c["len_mode"]] = st["len_mode"].get(c["len_mode"], 0) + 1
        st["det"]["det" if c["det"] else "hedged"] += 1
        st["msg_len_hist_kib"][min(8, len(c["msg"]) // 1024)] += 1
        st["ctx_len_zero"] += c["iface"] == "ext" and len(c["ctx"]) == 0
        st["ctx_len_255"] += len(c["ctx"]) == 255
        gold = res["golden"]
        digests = {}
        case_dis = []
        for n, r in res.items():
            for cls, (b, err) in r.items():
                d = hashlib.sha256(b).hexdigest()
                digests.setdefault(n, {})[cls] = d
                bc = st["by_class"].setdefault(cls, {})
                e = bc.setdefault(n, {"n": 0, "disagree": 0})
                e["n"] += 1
                if err is not None:
                    st["exceptions"][n] = st["exceptions"].get(n, 0) + 1
                if cls.startswith("verify.") and b != b"\x01":
                    st["valid_rejected"][n] = st["valid_rejected"].get(n, 0) + 1
                if cls.startswith("neg."):
                    tg = cls.split(".")[1]
                    st["neg_by_target"][tg] = st["neg_by_target"].get(tg, 0) + (n == "golden")
                    if b[:1] != b"\x00" and cls == "neg.pk.mu":
                        # ExternalMu: mu was bound to the original tr = H(pk) by the caller; Verify does not
                        # recompute tr, so a low-order t1 bit flip moves w_approx by c*2^(13+j) and can stay
                        # inside the same HighBits bucket -> valid by FIPS 204 Alg. 8. Agreement is still
                        # required; acceptances are recorded with the flipped t1 bit (rho flips must reject).
                        pos = int.from_bytes(b[1:5], "little")
                        where = "rho" if pos < 256 else f"t1_bit{(pos - 256) % 10}"
                        k = st["mu_pk_flip_accepted"].setdefault(n, {})
                        k[where] = k.get(where, 0) + 1
                    elif b[:1] != b"\x00":
                        st["neg_accepted"][n] = st["neg_accepted"].get(n, 0) + 1
                        case_dis.append({"impl": n, "class": cls, "kind": "neg_accepted"})
                if n != "golden":
                    gb = gold.get(cls, (None, None))[0]
                    if gb != b:
                        e["disagree"] += 1
                        case_dis.append({"impl": n, "class": cls, "kind": "mismatch",
                                         "golden_sha256": None if gb is None else hashlib.sha256(gb).hexdigest(),
                                         "impl_sha256": d, "err": err})
            # classes golden produced but the impl (which supports them) did not
        for n, r in res.items():
            if n == "golden":
                continue
            im = impls[n]
            for cls in gold:
                if cls not in r:
                    base = cls.split(".")[0]
                    iface = cls.split(".")[-1]
                    op = "keygen" if base == "keygen" else (_SIGN[iface] if base == "sign" else _VER[iface])
                    if im.supports(op):
                        st["by_class"].setdefault(cls, {}).setdefault(n, {"n": 0, "disagree": 0})
                        st["by_class"][cls][n]["n"] += 1
                        st["by_class"][cls][n]["disagree"] += 1
                        case_dis.append({"impl": n, "class": cls, "kind": "missing_output"})
        if case_dis:
            dis.append({"case": _hexcase(c), "seed": seed_hex, "issues": case_dis})
        cases.append({"i": idx, "if": c["iface"], "det": int(c["det"]), "ml": len(c["msg"]), "cl": len(c["ctx"]),
                      "lm": c["len_mode"], "d": digests})
    return {"level": level, "start": start, "stop": stop, "stats": stats, "disagreements": dis, "cases": cases}


# ------------------------------------------------------------------------------------------------
# aggregation


def _merge(a: dict, b: dict) -> dict:
    for k, v in b.items():
        if isinstance(v, dict):
            _merge(a.setdefault(k, {}), v)
        elif isinstance(v, list):
            if k not in a:
                a[k] = [0] * len(v)
            a[k] = [x + y for x, y in zip(a[k], v)]
        else:
            a[k] = a.get(k, 0) + v
    return a


def run_level(level: int, n: int, seed_hex: str, workers: int, shard: int, workdir: Path, pool) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    jobs = [(seed_hex, level, s, min(n, s + shard)) for s in range(0, n, shard)]
    todo = [j for j in jobs if not (workdir / f"L{level}_{j[2]:07d}.json.gz").exists()]
    t0 = time.time()
    done = len(jobs) - len(todo)
    prog = workdir / f"L{level}_progress.txt"
    for r in pool.imap_unordered(run_shard, todo):
        p = workdir / f"L{level}_{r['start']:07d}.json.gz"
        tmp = p.with_suffix(".tmp")
        with gzip.open(tmp, "wt") as f:
            json.dump(r, f)
        tmp.rename(p)
        done += 1
        el = time.time() - t0
        prog.write_text(f"L{level} shards {done}/{len(jobs)} elapsed {el:.0f}s "
                        f"rate {(done - (len(jobs) - len(todo))) * shard / max(el, 1e-9):.1f} cases/s\n")
    wall = time.time() - t0
    # fold in case-index order
    stats: dict = {}
    dis = []
    acc = {}
    log_path = OUT / f"cases_L{level}_{workdir.name.replace('work_', '')}.jsonl.gz"
    with gzip.open(log_path, "wt") as log:
        for j in jobs:
            with gzip.open(workdir / f"L{level}_{j[2]:07d}.json.gz", "rt") as f:
                r = json.load(f)
            _merge(stats, r["stats"])
            dis.extend(r["disagreements"])
            for cs in r["cases"]:
                ib = cs["i"].to_bytes(8, "little")
                for impl, cl in cs["d"].items():
                    for cls, d in cl.items():
                        acc.setdefault(impl, {}).setdefault(cls, hashlib.sha256(b"xcheck-acc/1"))
                        acc[impl][cls].update(ib + bytes.fromhex(d))
                g = cs["d"]["golden"]
                agree = all(cs["d"].get(im, {}).get(k, g[k]) == g[k] for im in EXT_IMPLS for k in g)
                log.write(json.dumps({"i": cs["i"], "if": cs["if"], "det": cs["det"], "ml": cs["ml"], "cl": cs["cl"],
                                      "lm": cs["lm"], "classes": sorted(g), "agree": agree,
                                      "golden_digest": hashlib.sha256("".join(g[k] for k in sorted(g)).encode())
                                      .hexdigest()[:32]}) + "\n")
    accs = {impl: {cls: h.hexdigest() for cls, h in sorted(cl.items())} for impl, cl in sorted(acc.items())}
    acc_match = {}
    for impl in EXT_IMPLS:
        for cls, hv in accs.get(impl, {}).items():
            acc_match.setdefault(impl, {})[cls] = (hv == accs["golden"].get(cls))
    total_dis = sum(e["disagree"] for cl in stats.get("by_class", {}).values() for e in cl.values())
    neg_acc = sum(stats.get("neg_accepted", {}).values())
    return {"level": f"ML-DSA-{level}", "cases": n, "wall_s": round(wall, 1), "shards_resumed": len(jobs) - len(todo),
            "case_log": str(log_path.relative_to(REPO)), "stats": stats,
            "disagreement_count": total_dis, "disagreeing_cases": len(dis),
            "neg_accepted_total": neg_acc, "valid_rejected_total": sum(stats.get("valid_rejected", {}).values()),
            "accumulators": accs, "accumulator_match_golden": acc_match,
            "all_accumulators_match": all(all(v.values()) for v in acc_match.values()),
            "disagreements": dis[:200]}


def bench(sec: float = 5.0) -> dict:
    g, X = _load()
    impls = {"golden": Golden(g), "dilithium-py": X["dilithium-py"], "mldsa-native": X["mldsa-native"]}
    out = {}
    for lv in LEVELS:
        for n, im in impls.items():
            d = {}
            pk, sk = im.keygen(lv, os.urandom(32))
            for op, fn in (("keygen", lambda: im.keygen(lv, os.urandom(32))),
                           ("sign_hedged_1KiB", lambda: im.sign(lv, sk, os.urandom(1024), b"", os.urandom(32))),
                           ("verify_1KiB", None)):
                if op == "verify_1KiB":
                    m = os.urandom(1024)
                    s = im.sign(lv, sk, m, b"", ZERO32)
                    fn = lambda: im.verify(lv, pk, m, b"", s)  # noqa: E731
                t0, k = time.perf_counter(), 0
                while time.perf_counter() - t0 < sec:
                    fn()
                    k += 1
                d[op] = round(k / (time.perf_counter() - t0), 2)
            out.setdefault(f"ML-DSA-{lv}", {})[n] = d
            print(lv, n, d, flush=True)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--n", type=int, default=1000, help="cases per level")
    ap.add_argument("--levels", default="44,65,87")
    ap.add_argument("--seed", default=DEFAULT_SEED, help="32-byte hex seed")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--shard", type=int, default=250)
    ap.add_argument("--tag", default="quick")
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--repro", nargs=2, type=int, metavar=("LEVEL", "IDX"))
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    from ops.toolchain_manifest import manifest
    if a.repro:
        g, X = _load()
        c = gen_case(bytes.fromhex(a.seed), a.repro[0], a.repro[1])
        print(json.dumps({"case": _hexcase(c)}, indent=1))
        for n, im in {"golden": Golden(g), **X}.items():
            r = run_impl(im, c)
            print(n, {k: (hashlib.sha256(v[0]).hexdigest()[:16], v[1]) for k, v in r.items()})
        return 0
    if a.bench:
        res = {"workstream": "xcheck", "schema": "xcheck.throughput/1", "manifest": manifest(),
               "note": "single process, ops/s; sign = hedged, 1 KiB msg, empty ctx", "ops_per_s": bench()}
        (OUT / "golden_throughput.json").write_text(json.dumps(res, indent=1))
        return 0
    levels = [int(x) for x in a.levels.split(",")]
    workdir = OUT / f"work_{a.tag}"
    t0 = time.time()
    per = {}
    with Pool(a.workers) as pool:
        for lv in levels:
            per[f"ML-DSA-{lv}"] = run_level(lv, a.n, a.seed, a.workers, a.shard, workdir, pool)
            r = per[f"ML-DSA-{lv}"]
            print(f"L{lv}: {a.n} cases {r['wall_s']}s disagreements={r['disagreement_count']} "
                  f"neg_accepted={r['neg_accepted_total']} acc_match={r['all_accumulators_match']}", flush=True)
    import extref
    ok = all(not any("rho" in h for h in r["stats"].get("mu_pk_flip_accepted", {}).values()) for r in per.values())
    ok = ok and all(r["disagreement_count"] == 0 and r["neg_accepted_total"] == 0 and r["valid_rejected_total"] == 0
             and r["all_accumulators_match"] and r["disagreeing_cases"] == 0 for r in per.values())
    target = 100000
    verdict = "PASS" if ok and a.n >= target else ("FAIL" if not ok else "PASS_QUICK")
    res = {
        "workstream": "xcheck", "schema": "xcheck.c3/1", "claim": "C3", "tag": a.tag, "verdict": verdict,
        "manifest": manifest(),
        "seed": a.seed,
        "case_derivation": "stream_i = SHAKE256(b'mcsa-xcheck/1' || seed || u16le(level) || u64le(i)).digest(9216); "
                           "see gen_case() in tools/xcheck/run_xcheck.py",
        "cases_per_level": a.n, "target_per_level": target, "workers": a.workers,
        "wall_s": round(time.time() - t0, 1),
        "impls": list(ALL_IMPLS), "independent_external_families": list(INDEPENDENT_FAMILIES),
        "extref_pins": extref.pins(),
        "independence_note": ("mldsa-native / mldsa-native-c are one implementation (two backends) and pqcrystals-ref is its "
                              "ancestor; dilithium-py is the only family not derived from pq-crystals C. For dilithium-py and "
                              "pqcrystals-ref the pure-interface M' prefix (0x00||len(ctx)||ctx) is built by the shared extref "
                              "wrapper, so pure-interface agreement rests mainly on mldsa-native, which builds M' natively. "
                              "pqcrystals-ref has no ExternalMu entry point (mu classes compared against 3 external impls)."),
        "coverage_design": {
            "interfaces": "ext (pure, ctx 0..255; 10% ctx=0, 10% ctx=255) 50%, internal (arbitrary M') 25%, ExternalMu 25%",
            "sign_variants": "deterministic (rnd=0^32) / hedged (rnd from stream) 50/50",
            "msg_len_modes": "uniform 0..8192 30%, msg len 136k+-1 20%, absorbed len (tr||M' prefix + msg) 136k+-1 20%, "
                             "0..32 10%, 0 5%, 8192 5%, 0..300 10%",
            "negatives": "every case: 1-bit flip in pk, sig, msg/M'/mu (if non-empty), ctx (ext, if non-empty); "
                         "flip bit uniform over the target",
            "mu_pk_flip": "neg.pk.mu is compared across impls but excluded from the must-reject count: with ExternalMu "
                          "the verifier does not recompute tr=H(pk), so low-order t1 bit flips can verify (FIPS 204 math, "
                          "not an implementation defect); acceptances are histogrammed by flipped t1 bit in "
                          "stats.mu_pk_flip_accepted (any 'rho' entry would be a defect)",
            "accumulator": "per (impl, class): SHA256('xcheck-acc/1' || for i in order: u64le(i) || sha256(output_i))",
        },
        "levels": per,
        "pass_criteria": "0 cross-impl disagreements, 0 negatives accepted (neg.pk.mu: 0 rho-flip acceptances), 0 valid signatures rejected, "
                         "all per-class accumulators equal to golden",
    }
    outp = OUT / f"xcheck_{a.tag}.json"
    outp.write_text(json.dumps(res, indent=1))
    alld = [d for r in per.values() for d in r["disagreements"]]
    if alld:
        with gzip.open(OUT / f"disagreements_{a.tag}.jsonl.gz", "wt") as f:
            for d in alld:
                f.write(json.dumps(d) + "\n")
    if not a.keep_work and verdict != "FAIL":
        shutil.rmtree(workdir, ignore_errors=True)
    print(f"verdict {verdict} -> {outp.relative_to(REPO)}")
    return 0 if verdict != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())
