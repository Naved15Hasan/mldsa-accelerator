#!/usr/bin/env python3
"""Cocotb + Verilator run of the C2SP Wycheproof ML-DSA sign_seed vectors on the full core (t12 harness).

Workstream board_conf_seed (eval_plan.md C1, sim half for the seeded vectors). Reuses the t12 CoreDriver,
hw_sign and hw_verify from tb/integration/test_full_acvp_wycheproof.py; own build dir sim_build/seedvec_t12.

Per vector (287 over -44/-65/-87): host pre-check (privateSeed length != 32, ctx > 255 -> reject, same as the
board runner), else KeyGen(xi) on the RTL, pk == group publicKey and sk == golden KeyGen_internal(xi),
Matrix-A rho tag invalidated (Cold-A), Sign with the RTL-derived sk (deterministic, strict unpack), signature
bit-exact vs the vector, then Verify of the produced signature on the RTL.

Run: MCSA_SEED_WORKERS=4 python3 -m pytest -q tb/integration/test_wp_seed_sim.py
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cocotb

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402
from tb.integration.test_full_acvp_wycheproof import (  # noqa: E402
    BANK_MAT_A, BANK_META, META_XI_POLY, OP_KEYGEN, WYCHEPROOF_DIR, CoreDriver, _VERILATOR_4038_MAIN,
    _rtl_sources, _shard_cfg, hw_sign, hw_verify,
)

SIM_NAME = "seedvec_t12"
SIM_BUILD = REPO_ROOT / "sim_build" / SIM_NAME
OUT = REPO_ROOT / "docs" / "validation" / "results" / "sim_conf_seed" / "sim_seed.json"
N_SEED = 287


@cocotb.test()
async def cocotb_wycheproof_sign_seed_all(dut):
    drv = CoreDriver(dut)
    await drv.reset()
    num_shards, shard_idx = _shard_cfg()
    out_path = Path(os.environ["MCSA_SEED_OUT"])
    seen = ran = 0
    fails = []
    with open(out_path, "w") as fo:
        for lvl in (44, 65, 87):
            fn = f"mldsa_{lvl}_sign_seed_test.json"
            data = json.loads((WYCHEPROOF_DIR / fn).read_text(encoding="utf-8"))
            p = ref.get_params(data["algorithm"])
            for g in data["testGroups"]:
                xi = bytes.fromhex(g["privateSeed"])
                pk_exp = bytes.fromhex(g.get("publicKey") or "")
                for tc in g["tests"]:
                    if (seen % num_shards) == shard_idx:
                        flags = set(tc.get("flags", []))
                        internal = "Internal" in flags
                        det = "rnd" not in tc
                        rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else bytes(32)
                        msg = bytes.fromhex(tc.get("msg", ""))
                        ctx = bytes.fromhex(tc.get("ctx", ""))
                        mu = bytes.fromhex(tc.get("mu", ""))
                        valid = tc["result"] == "valid"
                        rec = {"file": fn, "tcId": tc["tcId"], "param": p.name, "wp_result": tc["result"],
                               "flags": sorted(flags)}
                        if len(xi) != 32 or len(ctx) > 255:
                            rec["outcome"] = "host_reject" if not valid else "mismatch"
                            rec["reject_reason"] = (f"privateSeed length {len(xi)} != 32" if len(xi) != 32
                                                    else f"ctx length {len(ctx)} > 255")
                        else:
                            pk_g, sk_g = ref.keygen_internal(xi, p)
                            await drv.host_write_bytes(BANK_MAT_A, 0, b"\x00" * 8)
                            await drv.host_write_bytes(BANK_META, META_XI_POLY, xi)
                            _, hit_kg, kap_kg = await drv.run_job(OP_KEYGEN, p.sec_lvl_code)
                            pk_hw, sk_hw = await drv.pack_pk(p), await drv.pack_sk(p)
                            rec["keygen"] = {"cache_hit": int(hit_kg), "pk_match": pk_hw == pk_exp,
                                             "pk_match_golden": pk_hw == pk_g, "sk_match_golden": sk_hw == sk_g}
                            await drv.host_write_bytes(BANK_MAT_A, 0, b"\x00" * 8)  # Cold-A sign
                            res = await hw_sign(drv, p, sk_hw, rnd, deterministic=det,
                                                iface=("internal" if internal else "external"), prehash="pure",
                                                ext_mu=internal, msg=msg, ctx=ctx, mu=mu)
                            kg_ok = (rec["keygen"]["pk_match"] and rec["keygen"]["pk_match_golden"]
                                     and rec["keygen"]["sk_match_golden"] and int(hit_kg) == 0)
                            if res is None:
                                rec["outcome"] = "mismatch" if valid else ("pass" if kg_ok else "mismatch")
                            else:
                                sig, hit_sg, kap = res
                                rec.update(sign_cache_hit=int(hit_sg), attempts=int(kap) // p.l + 1,
                                           sig_sha256=hashlib.sha256(sig).hexdigest(),
                                           sig_match=(valid and sig == bytes.fromhex(tc["sig"])))
                                ok = valid and kg_ok and rec["sig_match"] and int(hit_sg) == 0
                                if ok:
                                    v_ok, _ = await hw_verify(drv, p, pk_hw, sig,
                                                              iface=("internal" if internal else "external"),
                                                              prehash="pure", ext_mu=internal, msg=msg, ctx=ctx,
                                                              mu=mu)
                                    rec["self_verify"] = bool(v_ok)
                                    ok = v_ok is True
                                rec["outcome"] = "pass" if ok else "mismatch"
                        fo.write(json.dumps(rec) + "\n")
                        fo.flush()
                        if rec["outcome"] == "mismatch":
                            fails.append(f"{fn}:{tc['tcId']}")
                        ran += 1
                    seen += 1
    exp_ran = sum(1 for i in range(seen) if (i % num_shards) == shard_idx)
    assert seen == N_SEED, f"expected {N_SEED} seeded vectors, saw {seen}"
    assert ran == exp_ran, f"expected {exp_ran} shard vectors, ran {ran}"
    assert not fails, f"seeded vector mismatches: {fails}"


def _build() -> Path:
    import cocotb.config
    SIM_BUILD.mkdir(parents=True, exist_ok=True)
    (SIM_BUILD / "verilator_main.cpp").write_text(_VERILATOR_4038_MAIN, encoding="utf-8")
    libs_dir = cocotb.config.libs_dir
    # Stale Vtop__ALL.a from an earlier build would be appended to (ar -cr): drop it before verilating.
    for stale in SIM_BUILD.glob("*.a"):
        stale.unlink()
    cmd = ["verilator", "-cc", "--exe", "-O3", "-Mdir", str(SIM_BUILD), "-DCOCOTB_SIM=1",
           "--top-module", "mcsa_core", "--vpi", "--public-flat-rw", "--prefix", "Vtop", "-o", SIM_NAME,
           "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
           "-Wall", "-Wno-DECLFILENAME", "--sv",
           f"-I{REPO_ROOT / 'rtl' / 'pkg'}", f"-I{REPO_ROOT / 'rtl' / 'core'}",
           str(SIM_BUILD / "verilator_main.cpp"), *[str(s) for s in _rtl_sources()]]
    subprocess.run(cmd, check=True, cwd=SIM_BUILD)
    for stale in SIM_BUILD.glob("*.a"):
        stale.unlink()
    subprocess.run(["make", "-j4", "-C", str(SIM_BUILD), "-f", "Vtop.mk", "VM_TRACE=0", "OPT_FAST=-O2"], check=True)
    return SIM_BUILD / SIM_NAME


def _run_shard(exe: Path, n: int, i: int) -> Path:
    env = os.environ.copy()
    env.update(MODULE="tb.integration.test_wp_seed_sim", TESTCASE="cocotb_wycheproof_sign_seed_all",
               MCSA_NUM_SHARDS=str(n), MCSA_SHARD_IDX=str(i),
               PYTHONPATH=f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}")
    xml = SIM_BUILD / f"results_seed_{i}_of_{n}.xml"
    jl = SIM_BUILD / f"seed_{i}_of_{n}.jsonl"
    for f in (xml, jl):
        if f.exists():
            f.unlink()  # never let a stale results.xml / jsonl pass for this run
    env["COCOTB_RESULTS_FILE"] = str(xml)
    env["MCSA_SEED_OUT"] = str(jl)
    subprocess.run([str(exe)], check=True, env=env, cwd=REPO_ROOT)
    root = ET.fromstring(xml.read_text(encoding="utf-8"))
    assert root.findall(".//testcase"), f"no testcase in {xml}"
    assert not (root.findall(".//failure") + root.findall(".//error")), xml.read_text()
    return jl


def test_wp_seed_sim() -> None:
    workers = int(os.environ.get("MCSA_SEED_WORKERS", "4"))
    t0 = time.time()
    exe = _build()
    t_build = time.time() - t0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_run_shard, exe, workers, i) for i in range(workers)]
        errs, files = [], []
        for f in futs:
            try:
                files.append(f.result())
            except Exception as e:  # noqa: BLE001
                errs.append(repr(e)[:500])
    recs = []
    for i in range(workers):
        jl = SIM_BUILD / f"seed_{i}_of_{workers}.jsonl"
        if jl.exists():
            recs += [json.loads(x) for x in jl.read_text().splitlines() if x.strip()]
    tot = {o: sum(1 for r in recs if r["outcome"] == o) for o in ("pass", "host_reject", "mismatch")}
    per_lvl = {}
    for r in recs:
        d = per_lvl.setdefault(r["param"], {"vectors": 0, "pass": 0, "host_reject": 0, "mismatch": 0})
        d["vectors"] += 1
        d[r["outcome"]] += 1
    from ops.toolchain_manifest import manifest
    res = {"workstream": "board_conf_seed", "claim": "C1 (sim half, Wycheproof sign_seed)",
           "harness": "tb/integration/test_wp_seed_sim.py (t12 CoreDriver on rtl/core/mcsa_core.sv, NUM_CTX=1 "
                      "default, Verilator)", "shards": workers, "build_s": round(t_build, 1),
           "wall_s": round(time.time() - t0, 1), "vectors": len(recs), "unique": len({(r['file'], r['tcId'])
                                                                                       for r in recs}),
           "totals": tot, "per_level": per_lvl, "shard_errors": errs,
           "keygen_cache_hit_nonzero": sum(1 for r in recs if r.get("keygen", {}).get("cache_hit")),
           "sign_cache_hit_nonzero": sum(1 for r in recs if r.get("sign_cache_hit")),
           "pass_criterion": "287 vectors, 0 mismatch, every valid vector KeyGen pk/sk + sig bit-exact + verify",
           "met": len(recs) == N_SEED and tot["mismatch"] == 0 and not errs,
           "records": sorted(recs, key=lambda r: (r["file"], r["tcId"])),
           "manifest": manifest(build_tag="sim_seedvec_t12")}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, indent=1) + "\n")
    assert res["met"], {k: res[k] for k in ("vectors", "totals", "shard_errors")}
