#!/usr/bin/env python3
"""rejvec workstream: leancrypto ML-DSA rejection-loop vectors through mcsa_core (Verilator 4.038 + cocotb).

Per vector: bit-exact signature vs leancrypto, final_kappa vs golden, and the per-attempt reject
reason sequence observed on rtl/core/ctx_sequencer.sv (probe: s1_reject decoded from s1_state_q /
ph_csub_q, polynomial index from ph_a1_q / ph_a2_q) vs the golden RTL-order model
(tools/rejvec/rejlib.py). Speculative Stage-0 interaction: spec_hit_pulse after each reject and
whether Stage-0 had already finished (s0_post_fin).

Driven by tools/rejvec/run_sim.py (env REJVEC_JOBS = JSON list of [family, level, tcId], REJVEC_OUT =
JSONL result path).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

import cocotb
from cocotb.clock import Clock  # noqa: F401
from cocotb.triggers import RisingEdge

REPO = Path(__file__).resolve().parents[2]
for p in (REPO, REPO / "tools" / "rejvec"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from golden import fips204_ref as ref  # noqa: E402
from tb.integration.test_full_acvp_wycheproof import CoreDriver, hw_sign  # noqa: E402
import rejlib  # noqa: E402

S1_NAMES = {6: "NORM_Z", 7: "LOWBITS_CHK", 9: "HINT_CHK"}


def _decode(st: int, csub: int):
    if st == 8:
        return "NORM_CT0" if csub == 0 else ("MAKEHINT" if csub == 3 else f"CT0PH_csub{csub}")
    return S1_NAMES.get(st, f"S1_STATE_{st}")


class Probe:
    def __init__(self, dut):
        self.dut = dut
        # Verilator 4.038 VPI: generate scopes are not iterable; resolve each signal by its full path
        base = "gen_seq__BRA__0__KET__.u_seq."
        sig = lambda n: dut._id(base + n, extended=False)  # noqa: E731
        self.seq = type("Seq", (), {n: sig(n) for n in (
            "s1_reject", "s1_accept", "s1_state_q", "ph_csub_q", "ph_a1_q", "ph_a2_q",
            "s1_kappa_q", "s0_kappa_q", "s0_post_fin")})
        self.active = False
        self.events = []
        self.cycles = 0

    async def run(self):
        d, s = self.dut, self.seq
        pending = None
        while True:
            await RisingEdge(d.clk_sys)
            if not self.active:
                pending = None
                continue
            self.cycles += 1
            if pending is not None:
                pending["spec_hit"] = int(d.spec_hit_pulse.value)
                self.events.append(pending)
                pending = None
            if int(s.s1_reject.value) == 1:
                st = int(s.s1_state_q.value)
                csub = int(s.ph_csub_q.value)
                pending = {
                    "kind": "reject",
                    "reason": _decode(st, csub),
                    "poly": int(s.ph_a1_q.value) if st == 8 else (int(s.ph_a2_q.value) if st in (6, 7) else None),
                    "kappa": int(s.s1_kappa_q.value),
                    "s0_kappa": int(s.s0_kappa_q.value),
                    "s0_post_fin": int(s.s0_post_fin.value),
                    "cycle": self.cycles,
                }
            elif int(s.s1_accept.value) == 1:
                self.events.append({"kind": "accept", "kappa": int(s.s1_kappa_q.value), "cycle": self.cycles})


@cocotb.test()
async def rejvec_run(dut):
    jobs = json.loads(os.environ["REJVEC_JOBS"])
    out = Path(os.environ["REJVEC_OUT"])
    golden = json.loads((REPO / "docs/validation/results/rejvec/golden_check.json").read_text())
    gidx = {(c["family"], c["level"], c["tcId"]): c for c in golden["cases"]}
    drv = CoreDriver(dut)
    await drv.reset()
    probe = Probe(dut)
    cocotb.start_soon(probe.run())
    fails = 0
    with out.open("a") as fo:
        for fam, lvl, tcid in jobs:
            vec = rejlib.load_family(fam, lvl)
            tc = [t for t in vec["tests"] if t["tcId"] == tcid][0]
            g = gidx[(fam, lvl, tcid)]
            p = ref.get_params(lvl)
            sk = bytes.fromhex(tc["sk"])
            msg = bytes.fromhex(tc["msg"])
            kw = dict(deterministic=True, ext_mu=False, prehash="pure", ctx=b"")
            if fam == "pure":
                kw.update(iface="external", msg=msg)            # on-chip Mu-Gen, ext_mu_mode=0
                path = "onchip_mugen"
            elif fam == "extmu":
                kw.update(iface="external", ext_mu=True, mu=msg)  # raw mu, ext_mu_mode=1
                path = "external_mu_stream"
            else:  # internal / prehash: host mu = SHAKE256(tr||M'), ext_mu_mode=1
                kw.update(iface="internal", msg=bytes.fromhex(tc["m_prime"]))
                path = "host_mu_stream"
            probe.events = []
            probe.cycles = 0
            t0 = time.time()
            probe.active = True
            res = await hw_sign(drv, p, sk, b"\x00" * 32, **kw)
            probe.active = False
            assert res is not None
            sig, c_hit, f_kappa = res
            rej = [e for e in probe.events if e["kind"] == "reject"]
            acc = [e for e in probe.events if e["kind"] == "accept"]
            exp = [a for a in g["attempt_detail"][:-1]]
            seq_ok = [e["reason"] for e in rej] == [a["reason"] for a in exp]
            kappa_seq_ok = [e["kappa"] for e in rej] == [a["kappa"] for a in exp]
            poly_ok = [e["poly"] for e in rej] == [a["poly"] for a in exp]
            r = {
                "family": fam, "level": lvl, "tcId": tcid, "hw_path": path,
                "sig_match": sig.hex() == tc["sig"],
                "sig_sha256": hashlib.sha256(sig).hexdigest(),
                "final_kappa": f_kappa, "final_kappa_golden": g["final_kappa"],
                "kappa_match": f_kappa == g["final_kappa"],
                "attempts": len(rej) + 1, "attempts_golden": g["attempts"],
                "rejects_vs_kappa_ok": len(rej) == f_kappa // p.l,
                "accept_events": len(acc),
                "reason_seq_match": seq_ok, "reject_kappa_seq_match": kappa_seq_ok,
                "reject_poly_seq_match": poly_ok,
                "cache_hit": c_hit,
                "rejects": rej,
                "wall_s": round(time.time() - t0, 1),
            }
            ok = all([r["sig_match"], r["kappa_match"], r["rejects_vs_kappa_ok"], seq_ok, kappa_seq_ok,
                      poly_ok, len(acc) == 1])
            r["pass"] = ok
            fails += 0 if ok else 1
            fo.write(json.dumps(r) + "\n")
            fo.flush()
            dut._log.info(f"rejvec {fam}_{lvl} tc{tcid}: pass={ok} attempts={r['attempts']} kappa={f_kappa}")
    assert fails == 0, f"{fails} rejvec case(s) failed"


@cocotb.test()
async def rejvec_makehint_directed(dut):
    """Directed fault-injection test for the MAKEHINT reject branch (not reached by any vector: it
    needs one polynomial with > omega hints). At the target attempt (s1_kappa_q == kappa) and
    polynomial (ph_a1_q == poly), in the first non-IDLE cycle of that MAKEHINT op, the testbench
    deposits into rtl/aux/aux_poly_units.sv:
      mode "fail_accum": fail_accum = 1                  (sequencer reject handling only)
      mode "wcnt_over" : hint_weight_cnt = omega+1-w_i   (real per-poly comparator, final count omega+1)
      mode "wcnt_at"   : hint_weight_cnt = omega-w_i     (final count == omega: must NOT reject, '>' not '>=')
    where w_i is the golden hint weight of polynomial i in that attempt. Expected for the reject modes:
    reason MAKEHINT, in-flight Stage1 work dropped, Stage0 promoted, final signature = next
    FIPS-accepted attempt (rejlib.golden_forced); for wcnt_at: the unmodified leancrypto signature."""
    jobs = json.loads(os.environ["REJVEC_MKH_JOBS"])
    out = Path(os.environ["REJVEC_OUT"])
    drv = CoreDriver(dut)
    await drv.reset()
    probe = Probe(dut)
    cocotb.start_soon(probe.run())
    aux_state = dut._id("u_aux.state", extended=False)
    aux_mkh = dut._id("u_aux.op_is_makehint", extended=False)
    aux_fail = dut._id("u_aux.fail_accum", extended=False)
    aux_wcnt = dut._id("u_aux.hint_weight_cnt", extended=False)
    s = probe.seq
    fails = 0
    with out.open("a") as fo:
        for fam, lvl, tcid, tkappa, tpoly, mode in jobs:
            tc = [t for t in rejlib.load_family(fam, lvl)["tests"] if t["tcId"] == tcid][0]
            p = ref.get_params(lvl)
            sk, mu, pk = bytes.fromhex(tc["sk"]), bytes.fromhex(tc["msg"]), bytes.fromhex(tc["pk"])
            _, nat_atts = rejlib.golden_forced(ref, p, sk, mu, {})
            assert nat_atts[-1]["kappa"] == tkappa and nat_atts[-1]["accepted"]
            w_i = nat_atts[-1]["hint_weight_per_poly"][tpoly]
            if mode == "wcnt_at":
                exp_sig, exp_atts = rejlib.golden_forced(ref, p, sk, mu, {})
                assert exp_sig.hex() == tc["sig"]
                dep_target, dep_val = aux_wcnt, p.omega - w_i
            else:
                exp_sig, exp_atts = rejlib.golden_forced(ref, p, sk, mu, {tkappa: "MAKEHINT"})
                dep_target, dep_val = ((aux_fail, 1) if mode == "fail_accum" else (aux_wcnt, p.omega + 1 - w_i))
            injected = {"n": 0}

            async def injector():
                while probe.active:
                    await RisingEdge(dut.clk_sys)
                    if (injected["n"] == 0 and int(s.s1_state_q.value) == 8 and int(s.ph_csub_q.value) == 3
                            and int(s.s1_kappa_q.value) == tkappa and int(s.ph_a1_q.value) == tpoly
                            and int(aux_mkh.value) == 1 and int(aux_state.value) != 0):
                        dep_target.value = dep_val
                        injected["n"] += 1

            probe.events = []
            probe.cycles = 0
            probe.active = True
            inj = cocotb.start_soon(injector())
            res = await hw_sign(drv, p, sk, b"\x00" * 32, deterministic=True, iface="external",
                                prehash="pure", ext_mu=True, mu=mu, ctx=b"")
            probe.active = False
            await RisingEdge(dut.clk_sys)
            inj.kill()
            sig, c_hit, f_kappa = res
            rej = [e for e in probe.events if e["kind"] == "reject"]
            exp_rej = exp_atts[:-1]
            r = {
                "family": fam, "level": lvl, "tcId": tcid, "target_kappa": tkappa, "target_poly": tpoly,
                "mode": mode, "omega": p.omega, "golden_poly_hint_weight": w_i,
                "deposit": dep_val, "injections": injected["n"],
                "sig_match_leancrypto": sig.hex() == tc["sig"],
                "sig_match_forced_golden": sig == exp_sig,
                "sig_valid_ref_verify": ref.verify(pk, mu, sig, p, external_mu=True),
                "final_kappa": f_kappa, "final_kappa_golden": exp_atts[-1]["kappa"],
                "reason_seq_match": [e["reason"] for e in rej] == [a["reason"] for a in exp_rej],
                "reject_kappa_seq_match": [e["kappa"] for e in rej] == [a["kappa"] for a in exp_rej],
                "makehint_reject": [e for e in rej if e["reason"] == "MAKEHINT"],
                "attempts": len(rej) + 1,
            }
            r["pass"] = (r["injections"] == 1 and r["sig_match_forced_golden"] and r["sig_valid_ref_verify"]
                         and f_kappa == r["final_kappa_golden"] and r["reason_seq_match"]
                         and r["reject_kappa_seq_match"]
                         and ((mode == "wcnt_at" and not r["makehint_reject"] and r["sig_match_leancrypto"]) or
                              (mode != "wcnt_at" and len(r["makehint_reject"]) == 1
                               and r["makehint_reject"][0]["poly"] == tpoly)))
            fails += 0 if r["pass"] else 1
            fo.write(json.dumps(r) + "\n")
            fo.flush()
            dut._log.info(f"makehint {mode} {fam}_{lvl} tc{tcid} k={tkappa} poly={tpoly}: pass={r['pass']}")
    assert fails == 0
