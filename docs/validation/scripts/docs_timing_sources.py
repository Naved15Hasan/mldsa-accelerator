#!/usr/bin/env python3
"""docs workstream: build docs/validation/results/docs/timing_sources.json and the generated tables in
docs/validation/timing_sources.md (between the GENERATED markers).

Inputs (all raw, nothing typed by hand except the RTL-derived source catalogue below):
  - docs/bench/cold_warm_numctx{1,2}.json            board HPM cycles (Cold-A / Warm-A, ACVP vectors)
  - sim_build/docs_reject_probe/events_*.jsonl       per-attempt reject reason / abort cycle (docs_reject_probe.py)
  - sim_build/docs_dual_ctx/metrics/*.json           NUM_CTX=2 solo vs concurrent cycles (docs_xctx_probe.py)
The two probe outputs are archived as results/docs/reject_probe_events.jsonl.gz and xctx_probe.json.

Usage: python3 docs/validation/scripts/docs_timing_sources.py
"""
from __future__ import annotations

import gzip
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from ops.toolchain_manifest import manifest  # noqa: E402

OUT = REPO / "docs/validation/results/docs"
MD = REPO / "docs/validation/timing_sources.md"
BEGIN, END = "<!-- BEGIN GENERATED: docs_timing_sources.py -->", "<!-- END GENERATED: docs_timing_sources.py -->"
LEVELS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
BIT1 = REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit"
BIT2 = REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t.bit"


# ---------------------------------------------------------------------------------------------------------------
# Raw-data reductions
# ---------------------------------------------------------------------------------------------------------------
def board() -> dict:
    res = {}
    for tag, f in (("NUM_CTX1", "cold_warm_numctx1.json"), ("NUM_CTX2", "cold_warm_numctx2.json")):
        d = json.loads((REPO / "docs/bench" / f).read_text())
        per = {}
        for lvl, L in d["levels"].items():
            kg, vf, sg = L["keygen"], L["verify"], L["sign"]
            vec = sg["vectors"]
            by_att = defaultdict(list)
            for v in vec:
                by_att[v["attempts"]].append(v["cold_cyc"])
            spread = {a: max(c) - min(c) for a, c in by_att.items() if len(c) >= 2}
            per[lvl] = {
                "keygen_cold": kg["cold_cyc"], "keygen_warm": kg["warm_cyc"],
                "verify_cold": vf["cold_cyc"], "verify_warm": vf["warm_cyc"],
                "keygen_cold_minus_warm": kg["cold_cyc"] - kg["warm_cyc"],
                "verify_cold_minus_warm": vf["cold_cyc"] - vf["warm_cyc"],
                "sign_cold_minus_warm_mean": round(st.mean(v["cold_cyc"] - v["warm_cyc"] for v in vec), 1),
                "sign_per_attempt_cyc": round(sg["cold_fit"]["per_att"], 1),
                "sign_base_cyc": round(sg["cold_fit"]["base"], 1),
                "sign_fit_max_resid_cyc": round(sg["cold_fit"]["max_resid"], 1),
                "sign_spread_at_equal_attempts_cyc": spread,
                "sign_max_spread_at_equal_attempts_cyc": max(spread.values()) if spread else None,
                "sign_vectors": len(vec),
                "sign_attempts_range": [min(v["attempts"] for v in vec), max(v["attempts"] for v in vec)],
            }
        res[tag] = {"source": f"docs/bench/{f}", "clk_mhz": d["clk_mhz"], "levels": per}
    return res


def reject_probe() -> dict:
    files = sorted((REPO / "sim_build/docs_reject_probe").glob("events_*.jsonl"))
    recs = [json.loads(line) for f in files for line in f.read_text().splitlines() if line.strip()]
    if recs:
        with gzip.open(OUT / "reject_probe_events.jsonl.gz", "wt") as fh:
            for r in recs:
                fh.write(json.dumps(r) + "\n")
    elif (OUT / "reject_probe_events.jsonl.gz").exists():
        recs = [json.loads(x) for x in gzip.open(OUT / "reject_probe_events.jsonl.gz", "rt").read().splitlines()]
    per = {}
    for lvl in LEVELS:
        R = [r for r in recs if r["level"] == lvl]
        if not R:
            continue
        reasons = defaultdict(list)
        polys = defaultdict(list)
        for r in R:
            for e in r["rejects"]:
                reasons[e["reason"]].append(e["att_cyc"])
                polys[e["reason"]].append(e["poly"])
        acc = [r["accept_att_cyc"] for r in R if r["accept_att_cyc"] is not None]
        tab = {}
        for k, v in sorted(reasons.items()):
            tab[k] = {"n": len(v), "min": min(v), "median": int(st.median(v)), "max": max(v),
                      "poly_idx_min": min(polys[k]), "poly_idx_max": max(polys[k])}
        tab["ACCEPT"] = {"n": len(acc), "min": min(acc), "median": int(st.median(acc)), "max": max(acc)}
        by_poly = defaultdict(lambda: defaultdict(list))
        for r in R:
            for e in r["rejects"]:
                by_poly[e["reason"]][e["poly"]].append(e["att_cyc"])
        first_poly = defaultdict(lambda: defaultdict(list))
        for r in R:
            for n, e in enumerate(r["rejects"]):
                if n == 0:  # first attempt of the job: no promoted Stage-0 work in flight
                    first_poly[e["reason"]][e["poly"]].append(e["att_cyc"])
        for k in by_poly:
            tab[k]["median_by_poly_idx"] = {str(i): [len(v), int(st.median(v))] for i, v in sorted(by_poly[k].items())}
            tab[k]["first_attempt_median_by_poly_idx"] = {str(i): [len(v), int(st.median(v))]
                                                          for i, v in sorted(first_poly[k].items())}
        per[lvl] = {"sign_jobs": len(R), "sig_match": sum(r["sig_match"] for r in R),
                    "rejects": sum(len(r["rejects"]) for r in R), "per_reason_attempt_cycles": tab}
    return {"source": "docs/validation/scripts/docs_reject_probe.py (simulated mcsa_core NUM_CTX=1, Verilator 4.038; "
                      "all 360 ACVP sigGen vectors, every signature checked against ACVP)",
            "raw": "docs/validation/results/docs/reject_probe_events.jsonl.gz",
            "jobs": len(recs), "levels": per}


def xctx_probe() -> dict:
    mdir = REPO / "sim_build/docs_dual_ctx/metrics"
    raw = {}
    for f in sorted(mdir.glob("*.json")):
        raw[f.stem] = json.loads(f.read_text())
    if raw:
        (OUT / "xctx_probe.json").write_text(json.dumps({"raw": raw, "manifest": manifest()}, indent=2) + "\n")
    else:
        raw = json.loads((OUT / "xctx_probe.json").read_text())["raw"]
    sv = raw["s2_11_dual_ctx_sign_verify"]["sign32_ctx0__verify32_ctx1"]
    kg = raw["s2_11_dual_ctx_keygen_rho"]
    return {
        "source": "docs/validation/scripts/docs_xctx_probe.py (tb/integration/test_dual_ctx_interleave.py unchanged, "
                  "mcsa_core NUM_CTX=2, simulated, current RTL)",
        "raw": "docs/validation/results/docs/xctx_probe.json",
        "sign65_warm_solo_cyc": sv["solo_warm_sign_cyc"], "sign65_warm_with_verify65_on_other_ctx_cyc": sv["conc_sign_cyc"],
        "sign65_slowdown_cyc": sv["conc_sign_cyc"] - sv["solo_warm_sign_cyc"],
        "verify65_warm_solo_cyc": sv["solo_warm_verify_cyc"], "verify65_warm_with_sign65_on_other_ctx_cyc": sv["conc_verify_cyc"],
        "verify65_slowdown_cyc": sv["conc_verify_cyc"] - sv["solo_warm_verify_cyc"],
        "verify65_slowdown_pct": round(100 * (sv["conc_verify_cyc"] - sv["solo_warm_verify_cyc"]) / sv["solo_warm_verify_cyc"], 1),
        "sign65_slowdown_pct": round(100 * (sv["conc_sign_cyc"] - sv["solo_warm_sign_cyc"]) / sv["solo_warm_sign_cyc"], 1),
        "keygen65_cold_concurrent_ctx0_ctx1_cyc": [kg["kg_cold_ctx0_cyc"], kg["kg_cold_ctx1_cyc"]],
        "keygen65_warm_concurrent_ctx0_ctx1_cyc": [kg["kg_warm_ctx0_cyc"], kg["kg_warm_ctx1_cyc"]],
    }


# ---------------------------------------------------------------------------------------------------------------
# RTL-derived catalogue. "class": public | public-linkable | secret | secret-derived-negligible | constant
# ---------------------------------------------------------------------------------------------------------------
def catalogue(B: dict, R: dict, X: dict) -> list:
    b1 = B["NUM_CTX1"]["levels"]
    rp = R["levels"]

    def per_att():
        return {l: b1[l]["sign_per_attempt_cyc"] for l in LEVELS}

    def reason_med(lvl):
        t = rp.get(lvl, {}).get("per_reason_attempt_cycles", {})
        return {k: v["median"] for k, v in t.items()}

    def reason_range(lvl):
        t = rp.get(lvl, {}).get("per_reason_attempt_cycles", {})
        lo = min((v["min"] for v in t.values()), default=None)
        hi = max((v["max"] for v in t.values()), default=None)
        return lo, hi

    lo65, hi65 = reason_range("ML-DSA-65")
    return [
        {
            "id": "T01", "name": "Sign attempt count (kappa)",
            "component": "ctx_sequencer ST_SG_RUN loop", "rtl": ["rtl/core/ctx_sequencer.sv:2276-2318"],
            "depends_on": "number of rejected attempts before acceptance (y, c, s1, s2, t0 through the four checks)",
            "class": "public",
            "fips204": "Treated as non-sensitive: the loop count of ML-DSA.Sign_internal (Alg. 7) is not hidden by "
                       "FIPS 204 or the reference implementation; rejection probability is designed to be independent of sk.",
            "magnitude": {"value": per_att(), "unit": "cycles per extra attempt (board, Cold-A, NUM_CTX=1, LSQ fit)",
                          "basis": "board"},
            "observable_via": "total latency (CORE, E2E); directly as CSR final_kappa and HPM_SPEC",
            "leaks": "attempt count of each signature (public by design); with T02 it is not the only Sign timing variable",
            "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T02", "name": "Rejection reason and failing polynomial within an attempt (early abort)",
            "component": "ctx_sequencer s1_reject decode + poly-granular abort; aux_poly_units poly_fail_flag",
            "rtl": ["rtl/core/ctx_sequencer.sv:757-774", "rtl/core/ctx_sequencer.sv:1551-1630",
                    "rtl/aux/aux_poly_units.sv:1369-1385"],
            "depends_on": "which check fails first (||z||, ||r0||, ||ct0||, MakeHint weight, total hint weight) and at "
                          "which polynomial index; these are functions of the UNRELEASED z, r0, ct0, h of rejected attempts",
            "class": "secret",
            "fips204": "Not covered by the 'attempt count is public' argument: rejected attempts' z / w-cs2 / ct0 are "
                       "never output. Conservative classification: secret-dependent.",
            "magnitude": {"value": {l: reason_med(l) for l in LEVELS if l in rp},
                          "unit": "median cycles from start of the Stage-1 attempt to its reject (per reason) / accept",
                          "range_ML-DSA-65": [lo65, hi65], "basis": "simulation (docs_reject_probe, 360 ACVP vectors)",
                          "board_corroboration": {l: b1[l]["sign_max_spread_at_equal_attempts_cyc"] for l in LEVELS},
                          "board_corroboration_unit": "max spread of Cold-A Sign cycles among ACVP vectors with the SAME "
                                                      "attempt count (board, NUM_CTX=1)"},
            "observable_via": "total latency (CORE/E2E) and HPM_TOTAL; with NUM_CTX=2 also through T12/T13 on the other context",
            "leaks": "per-signature sequence of rejection reasons/positions (rejected-signature information)",
            "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T03", "name": "rho-cache hit/miss (Cold-A vs Warm-A)",
            "component": "ctx_mem_pool per-context rho_tag directory; ctx_sequencer ST_KV_CHECK_RHO / PREP_CHK_RHO",
            "rtl": ["rtl/core/ctx_mem_pool.sv:12-13,105-120", "rtl/core/ctx_sequencer.sv:1902-1921"],
            "depends_on": "whether (rho, level) equals the tag left by the previous job in the SAME context and no host "
                          "write to BANK_MAT_A happened since",
            "class": "public-linkable",
            "fips204": "rho is public (part of pk), but the hit reveals key reuse across consecutive jobs (linkability).",
            "magnitude": {"value": {l: {"keygen": b1[l]["keygen_cold_minus_warm"], "sign": b1[l]["sign_cold_minus_warm_mean"],
                                        "verify": b1[l]["verify_cold_minus_warm"]} for l in LEVELS},
                          "unit": "Cold-A minus Warm-A cycles (board, NUM_CTX=1)", "basis": "board"},
            "observable_via": "latency; CSR STATUS cache_hit bit",
            "leaks": "same key / same public key as the previous job in this context. Tags are per context (S2_11): "
                     "no cross-context hit, verified by cocotb_dual_ctx_keygen_rho_isolation",
            "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T04", "name": "ExpandA rejection sampling (RejNTTPoly)",
            "component": "hash_keccak0 + rej_ntt_poly (Cold-A only)", "rtl": ["rtl/hash/rej_ntt_poly.sv", "rtl/hash/hash_keccak0.sv"],
            "depends_on": "rho (number of 3-byte candidates >= q per polynomial)",
            "class": "public",
            "fips204": "rho is public; RejNTTPoly timing leaks nothing secret.",
            "magnitude": {"value": "included in T03 delta; per-polynomial variation is a few SHAKE128 blocks",
                          "unit": "cycles", "basis": "rtl-estimate"},
            "observable_via": "latency (Cold-A only)", "leaks": "nothing beyond pk", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T05", "name": "ExpandS rejection sampling (RejBoundedPoly) in KeyGen",
            "component": "hash_keccak1 K1_REJ_BOUNDED", "rtl": ["rtl/hash/hash_keccak1.sv:386-480,737-739"],
            "depends_on": "rho' (secret seed): number of rejected nibbles (>=15 for eta=2, >=9 for eta=4)",
            "class": "secret-derived-negligible",
            "fips204": "Seed is secret, but whether a nibble is rejected is independent of the accepted coefficient values; "
                       "the count reveals no information about s1/s2 coefficients. KeyGen runs once per key.",
            "magnitude": {"value": "0-1 extra Keccak-f (24 cyc) + absorb per polynomial, overlapped with ExpandA by the "
                                   "S2_08 kv tracks", "unit": "cycles", "basis": "rtl-estimate"},
            "observable_via": "KeyGen latency", "leaks": "count of rejected nibbles", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T06", "name": "SampleInBall rejection and swap cycles",
            "component": "hash_keccak1 K1_BALL_SQUEEZE", "rtl": ["rtl/hash/hash_keccak1.sv:575-597,745-747"],
            "depends_on": "c_tilde: rejected bytes j > i and the j == i (no swap) case",
            "class": "public",
            "fips204": "c_tilde of the accepted attempt is in the signature (public). For rejected attempts c_tilde is an "
                       "unreleased hash output of (mu, w1): secret-derived but a hash output, negligible.",
            "magnitude": {"value": "tens of cycles per call (1 cyc per rejected byte, +2 per swap)", "unit": "cycles",
                          "basis": "rtl-estimate"},
            "observable_via": "Sign / Verify latency", "leaks": "bits of c_tilde", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T07", "name": "ExpandMask (no rejection)",
            "component": "hash_keccak1 K1_EXPAND_MASK", "rtl": ["rtl/hash/hash_keccak1.sv:741-743,1275"],
            "depends_on": "level only (fixed 18 / 20 bytes per 8-coefficient word)",
            "class": "constant",
            "fips204": "No data-dependent timing (checked in RTL).", "magnitude": {"value": 0, "unit": "cycles", "basis": "rtl"},
            "observable_via": "-", "leaks": "nothing", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T08", "name": "Mu-Gen message absorption",
            "component": "mu_gen / hash_keccak0 (CORE+MUGEN boundary)", "rtl": ["rtl/hash/mu_gen.sv"],
            "depends_on": "len(ctx) + len(M) (one SHAKE256 block per 136 bytes); ExternalMu skips it",
            "class": "public", "fips204": "Message and context lengths are public.",
            "magnitude": {"value": "one Keccak-f (24 cyc) + 17 beats per 136-byte block", "unit": "cycles",
                          "basis": "rtl-estimate"},
            "observable_via": "CORE+MUGEN / E2E latency", "leaks": "message length", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T09", "name": "Verify early exit (NORM_Z fail, malformed / UseHint fail)",
            "component": "ctx_sequencer ST_VF_NORM_Z, ST_VF_DRAIN; aux HINT_UNPACK",
            "rtl": ["rtl/core/ctx_sequencer.sv:1962-1997"],
            "depends_on": "public signature contents (z range, hint encoding)",
            "class": "public",
            "fips204": "Inputs are public. The final c_tilde comparison reads every word (no early exit on mismatch).",
            "magnitude": {"value": "Verify with out-of-range z ends after the NORM_Z pass (~36 cyc/poly x l) instead of the "
                                   "full Verify", "unit": "cycles", "basis": "rtl-estimate"},
            "observable_via": "Verify latency", "leaks": "why a public signature is invalid", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T10", "name": "HintBitPack scan",
            "component": "aux_poly_units ST_HPK_SCAN (run in S1_HINT_CHK of every attempt that reaches it)",
            "rtl": ["rtl/aux/aux_poly_units.sv:30-33,1001-1007", "rtl/core/ctx_sequencer.sv:1345-1350"],
            "depends_on": "number of set hint bits per 8-coefficient word (1 cyc/word if <= 2 ones)",
            "class": "public",
            "fips204": "h of the accepted attempt is in the signature. For an attempt rejected at HINT_CHK h is unreleased "
                       "(covered by T02).",
            "magnitude": {"value": "a few cycles per dense word", "unit": "cycles", "basis": "rtl-estimate"},
            "observable_via": "Sign latency", "leaks": "hint density", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T11", "name": "ML-DSA-87 per-attempt NTT(s2) and s1 restore",
            "component": "ctx_sequencer ST_SG_RESTORE_S1, S1_S2PH", "rtl": ["rtl/core/ctx_sequencer.sv:40-48,2326-2341"],
            "depends_on": "level only (87 has no free slots for the s1^/s2^ cache)",
            "class": "public", "fips204": "Level is public.",
            "magnitude": {"value": "included in the per-attempt slope of ML-DSA-87", "unit": "cycles", "basis": "board"},
            "observable_via": "latency", "leaks": "nothing", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T12", "name": "NUM_CTX=2 shared-engine arbitration (cross-context interference)",
            "component": "5 x engine_arbiter (REG_CTX_SEL round-robin, REG_CMD_SLOT) in front of single NTT, PWM, Keccak-0, "
                         "Keccak-1, Aux engines", "rtl": ["rtl/core/engine_arbiter.sv:12-33,129-170", "rtl/core/mcsa_core.sv:707-880"],
            "depends_on": "the other context's engine demand over time: its op, level, Cold/Warm, attempt count (T01) and "
                          "abort points (T02)",
            "class": "secret",
            "fips204": "Out of FIPS 204 scope. A co-tenant measuring its own latency sees a function of the victim's "
                       "secret-dependent schedule (T02), i.e. a cross-context timing channel.",
            "magnitude": {"value": {"verify65_slowdown_cyc": X["verify65_slowdown_cyc"], "verify65_slowdown_pct": X["verify65_slowdown_pct"],
                                    "sign65_slowdown_cyc": X["sign65_slowdown_cyc"], "sign65_slowdown_pct": X["sign65_slowdown_pct"]},
                          "unit": "cycles added to a Warm-A job when the other context runs concurrently", "basis": "simulation (docs_xctx_probe)"},
            "observable_via": "co-tenant's own job latency (CORE/E2E), HPM_TOTAL of its own bank",
            "leaks": "victim activity and, through T02, secret-dependent Sign schedule", "builds": ["NUM_CTX2"],
        },
        {
            "id": "T13", "name": "HPM NTT/PWM busy counters count both contexts",
            "component": "mcsa_csr_hpm per-context bank fed by global core_ntt_busy / core_pwm_busy",
            "rtl": ["rtl/top/mcsa_nexys_top.sv:274-313", "rtl/top/mcsa_csr_hpm.sv:217-232"],
            "depends_on": "shared engine busy cycles of ANY context; not gated by the bank's own hpm_active",
            "class": "secret",
            "fips204": "Out of scope. Each context's bank exposes the other context's exact NTT/PWM utilisation "
                       "(cycle-exact counter, no timing measurement needed).",
            "magnitude": {"value": "cycle-exact", "unit": "cycles", "basis": "rtl"},
            "observable_via": "CSR 0x028-0x037 of any bank", "leaks": "co-tenant engine utilisation (inherits T01/T02)",
            "builds": ["NUM_CTX2"],
        },
        {
            "id": "T14", "name": "Host-visible exact timing CSRs (HPM_TOTAL, final_kappa, cache_hit, HPM_SPEC)",
            "component": "mcsa_csr_hpm", "rtl": ["rtl/top/mcsa_csr_hpm.sv:62-75,217-232"],
            "depends_on": "T01-T03 of the bank's context",
            "class": "secret",
            "fips204": "Converts T02 into a cycle-exact oracle for anyone with UART/MMIO access (the host is trusted "
                       "today; no access control between context banks).",
            "magnitude": {"value": "cycle-exact", "unit": "cycles", "basis": "rtl"},
            "observable_via": "CSR reads over UART", "leaks": "exact Sign duration and attempt count", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T15", "name": "Host-port memory arbitration",
            "component": "ctx_mem_pool per-(ctx, slice) round-robin; single host port shared by all contexts",
            "rtl": ["rtl/core/ctx_mem_pool.sv:14-33", "rtl/top/mcsa_host_mmio.sv:5-16"],
            "depends_on": "host traffic to a context's slices while that context runs; host traffic of another context "
                          "only through the shared host port and UART",
            "class": "public", "fips204": "Host traffic pattern is chosen by the (trusted) host.",
            "magnitude": {"value": "per-access RR wait; engine sequencer lanes are slice-local (no cross-context BRAM contention)",
                          "unit": "cycles", "basis": "rtl"},
            "observable_via": "latency", "leaks": "host activity", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T16", "name": "UART / E2E transport",
            "component": "uart_axi_bridge, host USB-UART", "rtl": ["rtl/top/uart_axi_bridge.sv"],
            "depends_on": "public sizes (pk/sk/sig/message bytes), host OS scheduling, USB latency",
            "class": "public", "fips204": "Sizes are public; jitter is host-side.",
            "magnitude": {"value": "E2E is dominated by 3 Mbps UART transfer (milliseconds) and hides nothing: it adds "
                                   "noise but T01/T02 remain visible as a shift", "unit": "-", "basis": "rtl-estimate"},
            "observable_via": "E2E", "leaks": "nothing beyond sizes", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
        {
            "id": "T17", "name": "Datapath engines: NTT/INTT, PWM, Keccak-f, aux per-polynomial passes",
            "component": "ntt_8bfu (2-slot, 129 cyc/poly), pwm_8lane, keccak_f1600 (1 round/cycle, 24 cyc/perm), "
                         "aux_poly_units ST_POLY_RUN / ST_NORM_RUN",
            "rtl": ["rtl/math/ntt_8bfu.sv", "rtl/math/pwm_8lane.sv", "rtl/hash/keccak_f1600.sv:1-30",
                    "rtl/aux/aux_poly_units.sv:15-41"],
            "depends_on": "level and command only; schedules are counter-driven. Norm checks raise poly_fail_flag only "
                          "after coefficient 255 (never early inside a polynomial). Stalls come only from "
                          "memory / engine arbitration (T12, T15)",
            "class": "constant", "fips204": "No coefficient-value-dependent timing found in the RTL.",
            "magnitude": {"value": 0, "unit": "cycles", "basis": "rtl"},
            "observable_via": "-", "leaks": "nothing (timing); power/EM is out of scope", "builds": ["NUM_CTX1", "NUM_CTX2"],
        },
    ]


def render_md(J: dict) -> str:
    L = []
    L.append("### Inventory (generated from `results/docs/timing_sources.json`)\n")
    L.append("| ID | Source | Depends on | Class | Magnitude | Basis | Observable via | Builds |")
    L.append("|---|---|---|---|---|---|---|---|")
    for s in J["sources"]:
        mag = s["magnitude"]["value"]
        if isinstance(mag, dict):
            if s["id"] == "T01":
                mag = ", ".join(f"{k[-2:]}: {v:,.0f}" for k, v in mag.items()) + " cyc/attempt"
            elif s["id"] == "T02":
                mag = "see per-reason table" + (f"; board spread at equal attempts up to "
                                                f"{max(v for v in s['magnitude']['board_corroboration'].values() if v):,} cyc")
            elif s["id"] == "T03":
                mag = "; ".join(f"{k[-2:]}: KG {v['keygen']:,} / SG {v['sign']:,.0f} / VF {v['verify']:,}" for k, v in mag.items()) + " cyc"
            elif s["id"] == "T12":
                mag = (f"Verify-65 +{mag['verify65_slowdown_cyc']:,} cyc (+{mag['verify65_slowdown_pct']} %), "
                       f"Sign-65 +{mag['sign65_slowdown_cyc']:,} cyc (+{mag['sign65_slowdown_pct']} %)")
        L.append(f"| {s['id']} | {s['name']} | {s['depends_on']} | **{s['class']}** | {mag} | {s['magnitude']['basis']} | "
                 f"{s['observable_via']} | {', '.join(s['builds'])} |")
    L.append("")
    L.append("### T02 per-reason Stage-1 attempt duration (simulation, `docs_reject_probe.py`)\n")
    rp = J["measurements"]["sim_reject_probe"]
    L.append(f"{rp['jobs']} ACVP sigGen jobs (all levels, deterministic and hedged, every signature matched ACVP). "
             "Cycles from the start of a Stage-1 attempt to its reject (or accept); `poly` is the polynomial index counter "
             "at the reject.\n")
    L.append("| Level | Outcome | n | min | median | max | poly idx range |")
    L.append("|---|---|---:|---:|---:|---:|---|")
    for lvl, d in rp["levels"].items():
        for k, v in d["per_reason_attempt_cycles"].items():
            pr = f"{v['poly_idx_min']}-{v['poly_idx_max']}" if "poly_idx_min" in v else "-"
            L.append(f"| {lvl} | {k} | {v['n']} | {v['min']:,} | {v['median']:,} | {v['max']:,} | {pr} |")
    L.append("")
    L.append("Median attempt cycles by failing polynomial index (`n / median`):\n")
    L.append("| Level | Reason | " + " | ".join(f"idx {i}" for i in range(8)) + " |")
    L.append("|---|---|" + "---:|" * 8)
    for lvl, d in rp["levels"].items():
        for k, v in d["per_reason_attempt_cycles"].items():
            if "median_by_poly_idx" not in v:
                continue
            cells = [f"{v['median_by_poly_idx'][str(i)][0]} / {v['median_by_poly_idx'][str(i)][1]:,}"
                     if str(i) in v["median_by_poly_idx"] else "" for i in range(8)]
            L.append(f"| {lvl} | {k} | " + " | ".join(cells) + " |")
    L.append("")
    L.append("First attempt of each job only (no promoted Stage-0 work in flight), `n / median`:\n")
    L.append("| Level | Reason | " + " | ".join(f"idx {i}" for i in range(8)) + " |")
    L.append("|---|---|" + "---:|" * 8)
    for lvl, d in rp["levels"].items():
        for k, v in d["per_reason_attempt_cycles"].items():
            fp = v.get("first_attempt_median_by_poly_idx")
            if not fp:
                continue
            cells = [f"{fp[str(i)][0]} / {fp[str(i)][1]:,}" if str(i) in fp else "" for i in range(8)]
            L.append(f"| {lvl} | {k} | " + " | ".join(cells) + " |")
    L.append("")
    L.append("### Board corroboration (Cold-A Sign, NUM_CTX=1, `docs/bench/cold_warm_numctx1.json`)\n")
    L.append("| Level | per-attempt slope (cyc) | max LSQ residual (cyc) | max spread among vectors with equal attempts (cyc) |")
    L.append("|---|---:|---:|---:|")
    for lvl, d in J["measurements"]["board"]["NUM_CTX1"]["levels"].items():
        L.append(f"| {lvl} | {d['sign_per_attempt_cyc']:,} | {d['sign_fit_max_resid_cyc']:,} | "
                 f"{d['sign_max_spread_at_equal_attempts_cyc']:,} |")
    L.append("")
    return "\n".join(L)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    B, R, X = board(), reject_probe(), xctx_probe()
    J = {
        "workstream": "docs", "what": "Inventory of data-dependent timing sources in MCSA-Lite v2.0 RTL",
        "classes": {
            "public": "depends only on public values (FIPS 204)",
            "public-linkable": "public values, but reveals a relation between jobs (e.g. key reuse)",
            "secret": "depends on secret or unreleased secret-dependent values",
            "secret-derived-negligible": "secret-seeded but statistically independent of the secret coefficients",
            "constant": "no data-dependent timing",
        },
        "measurements": {"board": B, "sim_reject_probe": R, "sim_xctx": X},
        "sources": catalogue(B, R, X),
        "bitstreams_of_board_data": {"NUM_CTX1": str(BIT1.relative_to(REPO)), "NUM_CTX2": str(BIT2.relative_to(REPO))},
        "manifest": manifest(),
    }
    (OUT / "timing_sources.json").write_text(json.dumps(J, indent=2) + "\n")
    md = MD.read_text()
    a, b = md.index(BEGIN) + len(BEGIN), md.index(END)
    MD.write_text(md[:a] + "\n" + render_md(J) + md[b:])
    print(f"timing_sources: {len(J['sources'])} sources, {R['jobs']} probe jobs -> {OUT / 'timing_sources.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
