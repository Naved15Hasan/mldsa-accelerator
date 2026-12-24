# MCSA-Lite v2.0: inventory of data-dependent timing sources

*Workstream:* docs (Phase A, eval plan §1 "Security"). *Baseline:* commit `5bcab58` working tree, RTL unchanged
since `10d36fa`. *Raw data:* `docs/validation/results/docs/timing_sources.json` (every table below is generated
from it by `docs/validation/scripts/docs_timing_sources.py`; do not edit the generated block by hand).

This is an inventory. It is not a side-channel evaluation, and Phase A makes **no** constant-time or side-channel
claim (eval plan §1). Each source was found by reading the RTL. The files read were `ctx_sequencer`,
`engine_arbiter`, `ctx_mem_pool`, `hash_keccak0/1`, `rej_ntt_poly`, `mu_gen`, `aux_poly_units`, `mcsa_csr_hpm`,
`mcsa_host_mmio`, `mcsa_nexys_top` and `uart_axi_bridge`. Each entry says what the timing depends on, whether
that is public or secret under FIPS 204, how large it is, and what it leaks to whom.

## How the magnitudes were obtained

| Basis | Meaning |
|---|---|
| `board` | HPM `total_cyc` on the Nexys A7 at 150 MHz, from `docs/bench/cold_warm_numctx{1,2}.json` (ACVP vectors; bitstream SHA-256 b018b1b7… NUM_CTX=1, 45863962… NUM_CTX=2) |
| `simulation (docs_reject_probe)` | `docs/validation/scripts/docs_reject_probe.py`: simulated `mcsa_core` (NUM_CTX=1, Verilator 4.038, cocotb 1.9.2), **all 360 ACVP sigGen vectors**. Each signature is checked against ACVP and the reject count is checked against `final_kappa`. A per-cycle monitor on `gen_seq[0].u_seq` records the reject reason as `s1_reject` decodes it, the polynomial index, and the cycle offset from the start of the Stage-1 attempt. Raw: `results/docs/reject_probe_events.jsonl.gz` |
| `simulation (docs_xctx_probe)` | `docs/validation/scripts/docs_xctx_probe.py`: runs the unchanged `tb/integration/test_dual_ctx_interleave.py` on `mcsa_core` NUM_CTX=2 (current RTL), measuring solo vs. concurrent cycles. Raw: `results/docs/xctx_probe.json` |
| `rtl` / `rtl-estimate` | Read from the RTL: exact where the structure fixes it, an estimate where it is labelled so. No number in these rows was measured |

## Classification

- **public**: depends only on values that FIPS 204 treats as public: pk, ρ, message and context length, the
  released signature, the parameter set, and the number of Sign iterations.
- **public-linkable**: built from public values, but it reveals a relation between jobs (for example, key reuse).
- **secret**: depends on sk, on ρ′/ρ″/y, or on values that depend on them and are never released
  (z, r0, ct0, h of *rejected* attempts).
- **secret-derived-negligible**: seeded by a secret, but statistically independent of the secret coefficients.
- **constant**: checked in the RTL to have no data-dependent timing.

The distinction that matters most is between T01 and T02:

- **T01, the attempt count, is public by design.** FIPS 204 and the reference implementation do not hide the
  number of iterations of the Sign loop.
- **T02 is a different source.** Within each attempt, the speculative pipeline aborts at the first polynomial
  whose check fails. The time an attempt takes therefore encodes *which* check failed (‖z‖ / ‖r0‖ / ‖ct0‖ /
  hint weight) and *at which polynomial index*.
- **Those are functions of unreleased secret-dependent values.** The "attempt count is public" argument does
  not cover them. Sign timing on this design is therefore secret-dependent beyond the attempt count.
- **The data shows it.** In the ML-DSA-44 table below, a NORM_Z abort takes a median 2,555 cycles, a LOWBITS
  abort 3,755, and an accepted attempt 6,390. For ML-DSA-44 the duration also rises steadily with the failing
  polynomial index: NORM_Z medians are 2,213 / 2,458 / 2,555 / 2,685 cycles for index 0-3. For -65/-87 the
  index is not the only factor in later attempts. On the first attempt of each job, no promoted Stage-0 work
  is in flight, and the duration rises monotonically with the failing index at every level (for example,
  ML-DSA-87 LOWBITS 5,074 → 7,643 cycles for idx 0 → 7). In later attempts the promoted Stage-0 pipeline
  may still be unfinished (S1_FINISH_S0), which adds a variable offset (see the first-attempt table).
- **Not covered by the data:** ACVP vectors never triggered NORM_CT0 or MAKEHINT rejects, and triggered
  HINT_CHK only 3 times (ML-DSA-44). The cost of those three reasons is therefore known only from the RTL
  structure. They abort later, in the ct0 phase.

<!-- BEGIN GENERATED: docs_timing_sources.py -->
### Inventory (generated from `results/docs/timing_sources.json`)

| ID | Source | Depends on | Class | Magnitude | Basis | Observable via | Builds |
|---|---|---|---|---|---|---|---|
| T01 | Sign attempt count (kappa) | number of rejected attempts before acceptance (y, c, s1, s2, t0 through the four checks) | **public** | 44: 3,280, 65: 4,336, 87: 6,271 cyc/attempt | board | total latency (CORE, E2E); directly as CSR final_kappa and HPM_SPEC | NUM_CTX1, NUM_CTX2 |
| T02 | Rejection reason and failing polynomial within an attempt (early abort) | which check fails first (||z||, ||r0||, ||ct0||, MakeHint weight, total hint weight) and at which polynomial index; these are functions of the UNRELEASED z, r0, ct0, h of rejected attempts | **secret** | see per-reason table; board spread at equal attempts up to 4,949 cyc | simulation (docs_reject_probe, 360 ACVP vectors) | total latency (CORE/E2E) and HPM_TOTAL; with NUM_CTX=2 also through T12/T13 on the other context | NUM_CTX1, NUM_CTX2 |
| T03 | rho-cache hit/miss (Cold-A vs Warm-A) | whether (rho, level) equals the tag left by the previous job in the SAME context and no host write to BANK_MAT_A happened since | **public-linkable** | 44: KG 3,837 / SG 3,956 / VF 4,233; 65: KG 7,550 / SG 8,274 / VF 8,408; 87: KG 15,721 / SG 16,534 / VF 16,031 cyc | board | latency; CSR STATUS cache_hit bit | NUM_CTX1, NUM_CTX2 |
| T04 | ExpandA rejection sampling (RejNTTPoly) | rho (number of 3-byte candidates >= q per polynomial) | **public** | included in T03 delta; per-polynomial variation is a few SHAKE128 blocks | rtl-estimate | latency (Cold-A only) | NUM_CTX1, NUM_CTX2 |
| T05 | ExpandS rejection sampling (RejBoundedPoly) in KeyGen | rho' (secret seed): number of rejected nibbles (>=15 for eta=2, >=9 for eta=4) | **secret-derived-negligible** | 0-1 extra Keccak-f (24 cyc) + absorb per polynomial, overlapped with ExpandA by the S2_08 kv tracks | rtl-estimate | KeyGen latency | NUM_CTX1, NUM_CTX2 |
| T06 | SampleInBall rejection and swap cycles | c_tilde: rejected bytes j > i and the j == i (no swap) case | **public** | tens of cycles per call (1 cyc per rejected byte, +2 per swap) | rtl-estimate | Sign / Verify latency | NUM_CTX1, NUM_CTX2 |
| T07 | ExpandMask (no rejection) | level only (fixed 18 / 20 bytes per 8-coefficient word) | **constant** | 0 | rtl | - | NUM_CTX1, NUM_CTX2 |
| T08 | Mu-Gen message absorption | len(ctx) + len(M) (one SHAKE256 block per 136 bytes); ExternalMu skips it | **public** | one Keccak-f (24 cyc) + 17 beats per 136-byte block | rtl-estimate | CORE+MUGEN / E2E latency | NUM_CTX1, NUM_CTX2 |
| T09 | Verify early exit (NORM_Z fail, malformed / UseHint fail) | public signature contents (z range, hint encoding) | **public** | Verify with out-of-range z ends after the NORM_Z pass (~36 cyc/poly x l) instead of the full Verify | rtl-estimate | Verify latency | NUM_CTX1, NUM_CTX2 |
| T10 | HintBitPack scan | number of set hint bits per 8-coefficient word (1 cyc/word if <= 2 ones) | **public** | a few cycles per dense word | rtl-estimate | Sign latency | NUM_CTX1, NUM_CTX2 |
| T11 | ML-DSA-87 per-attempt NTT(s2) and s1 restore | level only (87 has no free slots for the s1^/s2^ cache) | **public** | included in the per-attempt slope of ML-DSA-87 | board | latency | NUM_CTX1, NUM_CTX2 |
| T12 | NUM_CTX=2 shared-engine arbitration (cross-context interference) | the other context's engine demand over time: its op, level, Cold/Warm, attempt count (T01) and abort points (T02) | **secret** | Verify-65 +2,308 cyc (+57.4 %), Sign-65 +1,573 cyc (+9.5 %) | simulation (docs_xctx_probe) | co-tenant's own job latency (CORE/E2E), HPM_TOTAL of its own bank | NUM_CTX2 |
| T13 | HPM NTT/PWM busy counters count both contexts | shared engine busy cycles of ANY context; not gated by the bank's own hpm_active | **secret** | cycle-exact | rtl | CSR 0x028-0x037 of any bank | NUM_CTX2 |
| T14 | Host-visible exact timing CSRs (HPM_TOTAL, final_kappa, cache_hit, HPM_SPEC) | T01-T03 of the bank's context | **secret** | cycle-exact | rtl | CSR reads over UART | NUM_CTX1, NUM_CTX2 |
| T15 | Host-port memory arbitration | host traffic to a context's slices while that context runs; host traffic of another context only through the shared host port and UART | **public** | per-access RR wait; engine sequencer lanes are slice-local (no cross-context BRAM contention) | rtl | latency | NUM_CTX1, NUM_CTX2 |
| T16 | UART / E2E transport | public sizes (pk/sk/sig/message bytes), host OS scheduling, USB latency | **public** | E2E is dominated by 3 Mbps UART transfer (milliseconds) and hides nothing: it adds noise but T01/T02 remain visible as a shift | rtl-estimate | E2E | NUM_CTX1, NUM_CTX2 |
| T17 | Datapath engines: NTT/INTT, PWM, Keccak-f, aux per-polynomial passes | level and command only; schedules are counter-driven. Norm checks raise poly_fail_flag only after coefficient 255 (never early inside a polynomial). Stalls come only from memory / engine arbitration (T12, T15) | **constant** | 0 | rtl | - | NUM_CTX1, NUM_CTX2 |

### T02 per-reason Stage-1 attempt duration (simulation, `docs_reject_probe.py`)

360 ACVP sigGen jobs (all levels, deterministic and hedged, every signature matched ACVP). Cycles from the start of a Stage-1 attempt to its reject (or accept); `poly` is the polynomial index counter at the reject.

| Level | Outcome | n | min | median | max | poly idx range |
|---|---|---:|---:|---:|---:|---|
| ML-DSA-44 | HINT_CHK | 3 | 6,389 | 6,391 | 6,396 | 0-0 |
| ML-DSA-44 | LOWBITS_CHK | 137 | 3,378 | 3,755 | 4,613 | 0-3 |
| ML-DSA-44 | NORM_Z | 192 | 2,207 | 2,555 | 3,478 | 0-3 |
| ML-DSA-44 | ACCEPT | 120 | 6,382 | 6,390 | 7,038 | - |
| ML-DSA-65 | LOWBITS_CHK | 285 | 3,813 | 4,778 | 6,769 | 0-5 |
| ML-DSA-65 | NORM_Z | 253 | 2,399 | 3,235 | 5,179 | 0-4 |
| ML-DSA-65 | ACCEPT | 120 | 8,511 | 8,535 | 10,181 | - |
| ML-DSA-87 | LOWBITS_CHK | 175 | 5,068 | 6,919 | 9,984 | 0-7 |
| ML-DSA-87 | NORM_Z | 149 | 2,901 | 4,161 | 7,198 | 0-6 |
| ML-DSA-87 | ACCEPT | 120 | 12,051 | 12,073 | 14,588 | - |

Median attempt cycles by failing polynomial index (`n / median`):

| Level | Reason | idx 0 | idx 1 | idx 2 | idx 3 | idx 4 | idx 5 | idx 6 | idx 7 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | HINT_CHK | 3 / 6,391 |  |  |  |  |  |  |  |
| ML-DSA-44 | LOWBITS_CHK | 33 / 3,385 | 49 / 3,568 | 28 / 3,756 | 27 / 3,970 |  |  |  |  |
| ML-DSA-44 | NORM_Z | 62 / 2,213 | 45 / 2,458 | 49 / 2,555 | 36 / 2,685 |  |  |  |  |
| ML-DSA-65 | LOWBITS_CHK | 73 / 3,830 | 69 / 4,042 | 42 / 4,852 | 38 / 4,520 | 29 / 4,767 | 34 / 4,999 |  |  |
| ML-DSA-65 | NORM_Z | 59 / 3,563 | 53 / 2,806 | 57 / 2,841 | 48 / 3,012 | 36 / 3,247 |  |  |  |
| ML-DSA-87 | LOWBITS_CHK | 29 / 5,085 | 23 / 5,335 | 29 / 6,602 | 26 / 6,138 | 17 / 6,679 | 25 / 6,933 | 9 / 8,771 | 17 / 7,656 |
| ML-DSA-87 | NORM_Z | 25 / 2,909 | 17 / 4,339 | 19 / 4,016 | 19 / 3,688 | 26 / 3,937 | 18 / 4,501 | 25 / 4,170 |  |

First attempt of each job only (no promoted Stage-0 work in flight), `n / median`:

| Level | Reason | idx 0 | idx 1 | idx 2 | idx 3 | idx 4 | idx 5 | idx 6 | idx 7 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | LOWBITS_CHK | 9 / 3,381 | 15 / 3,566 | 8 / 3,753 | 5 / 3,966 |  |  |  |  |
| ML-DSA-44 | NORM_Z | 23 / 2,211 | 10 / 2,451 | 15 / 2,552 | 9 / 2,683 |  |  |  |  |
| ML-DSA-65 | LOWBITS_CHK | 13 / 3,818 | 15 / 4,034 | 4 / 4,280 | 9 / 4,515 | 5 / 4,749 | 5 / 4,994 |  |  |
| ML-DSA-65 | NORM_Z | 14 / 2,403 | 8 / 2,793 | 9 / 2,836 | 9 / 3,004 | 7 / 3,232 |  |  |  |
| ML-DSA-87 | LOWBITS_CHK | 9 / 5,074 | 8 / 5,330 | 7 / 5,871 | 9 / 6,130 | 7 / 6,666 | 10 / 6,923 | 3 / 7,453 | 4 / 7,643 |
| ML-DSA-87 | NORM_Z | 11 / 2,906 | 1 / 3,379 | 4 / 3,450 | 3 / 3,681 | 7 / 3,924 | 3 / 4,020 | 5 / 4,152 |  |

### Board corroboration (Cold-A Sign, NUM_CTX=1, `docs/bench/cold_warm_numctx1.json`)

| Level | per-attempt slope (cyc) | max LSQ residual (cyc) | max spread among vectors with equal attempts (cyc) |
|---|---:|---:|---:|
| ML-DSA-44 | 3,279.7 | 1,731.7 | 1,915 |
| ML-DSA-65 | 4,336.4 | 1,085.1 | 1,098 |
| ML-DSA-87 | 6,271.1 | 3,346.0 | 4,949 |
<!-- END GENERATED: docs_timing_sources.py -->

## Notes on individual sources

- **T02 board corroboration is confounded.** The board spread among vectors with equal attempt counts
  (up to 4,949 cycles for ML-DSA-87) also contains T04, because every ACVP vector has a different ρ, so Cold-A
  ExpandA differs. Use the simulation table as the clean per-reason evidence and the board row only as an
  upper-bound cross-check.
- **T02 attempt boundaries.** Because of the speculation, a "Stage-1 attempt" starts when the previous
  attempt is rejected, and the promoted Stage-0 work becomes the new Stage-1. The per-reason numbers are
  therefore the increments an observer of total latency sees, not isolated attempt latencies.
- **T03 is per context.** The ρ tags are per context (S2_11 Rank 4.1). A context never hits on another
  context's ρ, which `cocotb_dual_ctx_keygen_rho_isolation` checks with a seed swap (it passed in the probe
  run). The leak is within one context: whether consecutive jobs used the same key, which makes them linkable.
- **T12 numbers come from one configuration.** They are from Warm-A ML-DSA-65 Sign on one context running
  concurrently with ML-DSA-65 Verify on the other, launched in the same cycle. The interference depends on what
  the other context is doing at each moment. Through T02 that schedule is secret-dependent, which makes it a
  cross-context channel. The single number here shows the effect is large (Verify +57 %). It does not
  characterise the channel's capacity.
- **T13 is a direct counter, not a timing measurement.** `core_ntt_busy` / `core_pwm_busy` are global signals,
  and every context's CSR bank counts them (`mcsa_nexys_top.sv` 274-313). The counters are not gated by that
  bank's `hpm_active` (`mcsa_csr_hpm.sv` 228-230). Either tenant can read the other's cycle-exact NTT/PWM
  utilisation. This is a design property, not a functional bug, so no BUG_*.md was filed.
- **T14: the host is trusted (see `docs/threat_model.md`).** `HPM_TOTAL`, `final_kappa`, `cache_hit` and
  `HPM_SPEC` turn T01-T03 into a cycle-exact oracle for anyone with UART access. In NUM_CTX=2 there is no access
  control between the context banks.
- **No Verify data-dependence on secret values.** Verify handles only public data. Its early exits (T09) depend
  on the public signature. The c̃ comparison reads all words with no early exit
  (`ctx_sequencer.sv` ST_VF_CMP_CTILDE).

## Reproduce

```
python3 docs/validation/scripts/docs_reject_probe.py --shards 4   # ~3 min on 4 cores, 360 ACVP Sign jobs
python3 docs/validation/scripts/docs_xctx_probe.py                # NUM_CTX=2 solo vs concurrent
python3 docs/validation/scripts/docs_timing_sources.py            # JSON + tables above
```
