#!/usr/bin/env python3
"""docs workstream: per-rejection-reason timing probe for the speculative Sign loop (NUM_CTX=1 mcsa_core).

Runs NIST ACVP sigGen vectors through the unchanged tb/integration/test_full_acvp_wycheproof.py driver
(CoreDriver / hw_sign; every signature is checked against the ACVP expected value) while a per-cycle monitor
samples the context-0 sequencer: each Stage-1 reject is recorded with its reason (decoded from s1_state_q and
ph_csub_q exactly as rtl/core/ctx_sequencer.sv decodes s1_reject), the polynomial index at which it fired
(ph_a2_q / s1_i_q) and its cycle offset from the start of that Stage-1 attempt.

Host:   python3 docs/validation/scripts/docs_reject_probe.py [--shards 4]
        -> sim_build/docs_reject_probe/events_<shard>.jsonl  (one JSON line per Sign job)
In sim: MODULE=docs_reject_probe (this file), TESTCASE=cocotb_docs_reject_probe.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
SIM_NAME = "docs_reject_probe"
SIM_BUILD = REPO / "sim_build" / SIM_NAME

# ctx_sequencer s1_state_e encoding
S1_IDLE, S1_FINISH_S0, S1_HIGHBITS, S1_CTILDE, S1_SAMPLE_C, S1_NTT_C, S1_ZPH, S1_S2PH, S1_CT0PH, S1_HINT_CHK = range(10)
ST_SG_RUN = 14


def _reason(s1_state: int, csub: int) -> str:
    if s1_state == S1_ZPH:
        return "NORM_Z"
    if s1_state == S1_S2PH:
        return "LOWBITS_CHK"
    if s1_state == S1_CT0PH:
        return "NORM_CT0" if csub == 0 else "MAKEHINT"
    if s1_state == S1_HINT_CHK:
        return "HINT_CHK"
    return f"S1_{s1_state}"


if os.environ.get("TESTCASE") == "cocotb_docs_reject_probe":
    import cocotb
    from cocotb.triggers import RisingEdge

    from golden import fips204_ref as ref
    from tb.integration import test_full_acvp_wycheproof as t12

    class _Mon:
        def __init__(self, dut):
            base = "gen_seq__BRA__0__KET__.u_seq."  # Verilator 4.038 generate-scope name (as tb/rejvec)
            self.sig = {n: dut._id(base + n, extended=False)
                        for n in ("state_q", "s1_state_q", "s1_reject", "s1_accept", "ph_csub_q", "ph_a2_q", "s1_i_q")}
            self.clk = dut.clk_sys
            self.cycle = 0
            self.events = []
            self.att_start = None
            self.prev_s1 = 0

        async def run(self):
            g = self.sig
            while True:
                await RisingEdge(self.clk)
                self.cycle += 1
                st = int(g['state_q'].value)
                if st != ST_SG_RUN:
                    self.prev_s1 = 0
                    continue
                s1 = int(g['s1_state_q'].value)
                if self.att_start is None and s1 != S1_IDLE:
                    self.att_start = self.cycle
                if int(g['s1_reject'].value):
                    self.events.append({
                        "kind": "reject", "reason": _reason(s1, int(g['ph_csub_q'].value)),
                        "poly": int(g['ph_a2_q'].value) if s1 in (S1_ZPH, S1_S2PH) else int(g['s1_i_q'].value),
                        "att_cyc": self.cycle - (self.att_start or self.cycle), "cycle": self.cycle})
                    self.att_start = self.cycle  # promoted Stage0 work becomes the next Stage1 attempt
                elif int(g['s1_accept'].value):
                    self.events.append({"kind": "accept", "att_cyc": self.cycle - (self.att_start or self.cycle),
                                        "cycle": self.cycle})

    @cocotb.test()
    async def cocotb_docs_reject_probe(dut):
        n_sh, idx = int(os.environ.get("MCSA_NUM_SHARDS", "1")), int(os.environ.get("MCSA_SHARD_IDX", "0"))
        out = Path(os.environ["DOCS_PROBE_OUT"])
        drv = t12.CoreDriver(dut)
        await drv.reset()
        mon = _Mon(dut)
        cocotb.start_soon(mon.run())
        data = json.loads((t12.ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
        seen = 0
        with out.open("w") as fh:
            for g in data["testGroups"]:
                p = ref.get_params(g["parameterSet"])
                for tc in g["tests"]:
                    seen += 1
                    if (seen - 1) % n_sh != idx:
                        continue
                    rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else b"\x00" * 32
                    mon.events, mon.att_start = [], None
                    t_mark = mon.cycle
                    res = await t12.hw_sign(
                        drv, p, bytes.fromhex(tc["sk"]), rnd, deterministic=g["deterministic"],
                        iface=g["signatureInterface"], prehash=g["preHash"], ext_mu=g["externalMu"],
                        msg=bytes.fromhex(tc.get("message", "")), ctx=bytes.fromhex(tc.get("context", "")),
                        mu=bytes.fromhex(tc.get("mu", "")),
                        hash_alg=tc.get("hashAlg") if g["preHash"] == "preHash" else None)
                    assert res is not None
                    sig, c_hit, kappa = res
                    ok = sig == bytes.fromhex(tc["signature"])
                    rej = [e for e in mon.events if e["kind"] == "reject"]
                    acc = [e for e in mon.events if e["kind"] == "accept"]
                    rec = {"level": p.name, "tcId": tc["tcId"], "tgId": g["tgId"],
                           "deterministic": g["deterministic"], "iface": g["signatureInterface"],
                           "preHash": g["preHash"], "externalMu": g["externalMu"], "cache_hit": c_hit,
                           "kappa": kappa, "attempts": kappa // p.l + 1, "sig_match": ok,
                           "rejects": rej, "accept_att_cyc": acc[0]["att_cyc"] if acc else None,
                           "sim_cycles_incl_host": mon.cycle - t_mark}
                    fh.write(json.dumps(rec) + "\n")
                    fh.flush()
                    assert ok, f"ACVP SigGen mismatch {p.name} tcId={tc['tcId']}"
                    assert len(rej) == rec["attempts"] - 1, f"tcId={tc['tcId']}: {len(rej)} rejects vs kappa {kappa}"


def _build():
    import cocotb.config
    from tb.integration import test_full_acvp_wycheproof as t12
    SIM_BUILD.mkdir(parents=True, exist_ok=True)
    (SIM_BUILD / "verilator_main.cpp").write_text(t12._VERILATOR_4038_MAIN, encoding="utf-8")
    libs = cocotb.config.libs_dir
    cmd = ["verilator", "-cc", "--exe", "-O3", "-Mdir", str(SIM_BUILD), "-DCOCOTB_SIM=1", "--top-module", "mcsa_core",
           "--vpi", "--public-flat-rw", "--prefix", "Vtop", "-o", SIM_NAME,
           "-LDFLAGS", f"-Wl,-rpath,{libs} -L{libs} -lcocotbvpi_verilator", "-Wall", "-Wno-DECLFILENAME", "--sv",
           f"-I{REPO / 'rtl' / 'pkg'}", f"-I{REPO / 'rtl' / 'core'}", str(SIM_BUILD / "verilator_main.cpp"),
           *[str(s) for s in t12._rtl_sources()]]
    subprocess.run(cmd, check=True, cwd=SIM_BUILD)
    for stale in SIM_BUILD.glob("*.a"):
        stale.unlink()
    subprocess.run(["make", "-j4", "-C", str(SIM_BUILD), "-f", "Vtop.mk", "VM_TRACE=0", "OPT_FAST=-O2"], check=True)


def _run(n_sh: int, idx: int) -> bool:
    env = os.environ.copy()
    xml = SIM_BUILD / f"results_{idx}.xml"
    xml.unlink(missing_ok=True)
    env.update(MODULE="docs_reject_probe", TESTCASE="cocotb_docs_reject_probe", MCSA_NUM_SHARDS=str(n_sh),
               MCSA_SHARD_IDX=str(idx), DOCS_PROBE_OUT=str(SIM_BUILD / f"events_{idx}.jsonl"),
               COCOTB_RESULTS_FILE=str(xml),
               PYTHONPATH=f"{Path(__file__).parent}:{REPO}:{env.get('PYTHONPATH', '')}")
    with (SIM_BUILD / f"sim_{idx}.log").open("w") as log:
        r = subprocess.run([str(SIM_BUILD / SIM_NAME)], env=env, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
    txt = xml.read_text() if xml.exists() else ""
    return r.returncode == 0 and "<testcase" in txt and "<failure" not in txt and "<error" not in txt


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=4)
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    if not a.no_build:
        _build()
    with ThreadPoolExecutor(max_workers=a.shards) as pool:
        oks = list(pool.map(lambda i: _run(a.shards, i), range(a.shards)))
    print("shards:", oks, flush=True)
    return 0 if all(oks) else 1


if __name__ == "__main__":
    sys.exit(main())
