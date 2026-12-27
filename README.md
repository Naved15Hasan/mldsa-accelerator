# ML-DSA Multi-Context Speculative Accelerator — FIPS 204 

A clean-room SystemVerilog accelerator for **FIPS 204 ML-DSA** (ML-DSA-44/65/87: KeyGen, Sign
(hedged/deterministic), Verify, ExternalMu) running on a **Digilent Nexys A7-100T**
(`XC7A100T-1CSG324C`) at **150 MHz**. It is checked bit-exact against NIST ACVP and C2SP Wycheproof
vectors, both in simulation and on the board.

- **Fast on a small part:** ML-DSA-65 core latency averages 252 µs for Sign and is 83 µs for Verify, in 34,492 LUTs
  and 32 DSPs.
- **Checked against independent implementations:** 330,000 random RTL jobs against mldsa-native, 0 mismatches.
- **Optional second context:** the `NUM_CTX=2` build runs Sign alongside KeyGen or Verify.

Status: active development. This is a research design and makes no side-channel or fault-resistance claim
(see [Limitations](#limitations)).

## Results (measured on the board, 150 MHz, `NUM_CTX=1` build)

The headline is **Cold-A**: Matrix A is regenerated from rho on every job. **Warm-A** is a
separate result for a repeated key (Sign / KeyGen) or public key (Verify), where Matrix A
comes from the on-chip rho-tagged cache. Sign is the cycle model `base + per_attempt × attempts`,
fitted over all 15 deterministic ACVP vectors per level and evaluated at the FIPS 204 expected
attempt count (4.25 / 5.10 / 3.85). Every board signature in that run is bit-exact against ACVP.
A separate run of 1,000 Cold-A Signs per level measured means of 22,933 / 37,750 / 52,897 cycles.

Cycle counts cover the core only. They leave out message hashing (Mu-Gen), key and signature packing, and the
UART link; see [`measurement_boundaries.md`](docs/validation/measurement_boundaries.md).

| Level | Op | Cold-A cycles | Cold-A µs | Cold-A LUT·µs (×10⁶) | Warm-A cycles | Warm-A µs |
|---|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | KeyGen | 6,735 | **44.9** | 1.55 | 2,898 | 19.3 |
| ML-DSA-44 | Sign | 23,102 | **154.0** | 5.31 | 19,146 | 127.6 |
| ML-DSA-44 | Verify | 7,134 | **47.6** | 1.64 | 2,901 | 19.3 |
| ML-DSA-65 | KeyGen | 11,788 | **78.6** | 2.71 | 4,238 | 28.3 |
| ML-DSA-65 | Sign | 37,711 | **251.4** | 8.67 | 29,437 | 196.2 |
| ML-DSA-65 | Verify | 12,413 | **82.8** | 2.85 | 4,005 | 26.7 |
| ML-DSA-87 | KeyGen | 20,874 | **139.2** | 4.80 | 5,153 | 34.4 |
| ML-DSA-87 | Sign | 52,012 | **346.7** | 11.96 | 35,478 | 236.5 |
| ML-DSA-87 | Verify | 21,823 | **145.5** | 5.02 | 5,792 | 38.6 |

The full tables are in [`docs/bench/results.md`](docs/bench/results.md). They cover both builds,
plus DSP·µs and BRAM·µs and the Sign fit per level. For comparison, the Sprint 1 baseline
(ML-DSA-65, Warm-A) was Sign 482.9 µs and Verify 76.3 µs.

| Build | WNS / TNS / WHS | LUTs | FFs | DSP48E1 | BRAM36 |
|---|---|---:|---:|---:|---:|
| `NUM_CTX=1` | +0.148 / 0 / +0.111 ns | 34,492 | 21,647 | 32 | 30 |
| `NUM_CTX=2` (dual-context) | +0.139 / 0 / +0.111 ns | 40,327 | 24,433 | 32 | 57 |

Both builds have 0 `ULMTCS-1` / `REQP-1839` / `REQP-1840` / `RBOR-1` DRCs. The dual-context build
runs Sign on one context concurrently with KeyGen / Verify / Mu-Gen on the other. Its Cold-A
cycle counts are 0.3–1.7% higher than `NUM_CTX=1`.

> **Erratum (2026-12-24):** bitstreams before this date could return a wrong hint `h` for rare Sign
> inputs, because a rejected attempt's hint packet stayed in the host hint FIFO. Earlier board checks
> used only the first ACVP vector per level and missed it. See
> [`docs/hint_fifo_silicon_bug.md`](docs/hint_fifo_silicon_bug.md).

## Verification

| Check | Where | Result |
|---|---|---|
| NIST ACVP + Wycheproof, 1,466 vectors | Board, both builds | 1,421 run with 0 mismatches; 45 invalid inputs refused by the host as expected |
| Wycheproof seeded Sign, 287 vectors | Board, both builds | 275 bit-exact; 12 refused by the host as expected |
| Rejection loop, 87 leancrypto vectors (66 distinct) | Board, both builds | 87 bit-exact, up to 100 rejected attempts before accept |
| Random jobs against mldsa-native | RTL simulation | 330,000 jobs, 0 mismatches |
| Python golden model against other ML-DSA implementations | Software | 100,000 cases per level, 0 disagreements |

Full results and their caveats are in [`docs/validation/summary.md`](docs/validation/summary.md), with a critical
review in [`audit.md`](docs/validation/audit.md). Published designs are compared in
[`comparison.md`](docs/validation/comparison.md).

## Architecture

- **NTT/INTT:** 8 butterfly units, lazy-reduced `[0, 4q)` datapath, 2 cascaded DSP48E1 per BFU,
  2-slot back-to-back issue (~129 cyc/poly).
- **PWM/MAC:** 8 lanes, 16 DSP48E1, 4 parallel memory ports with row-local accumulation.
- **Hashing:** two 1-round Keccak-f[1600] cores — Keccak-0 (Mu-Gen, RejNTTPoly), Keccak-1
  (ExpandMask, RejBoundedPoly, c_tilde, SampleInBall).
- **Aux units:** streamed Power2Round / Decompose / MakeHint / UseHint / norm checks (~65 cyc/poly).
- **Control:** per-context sequencer with speculative 2-stage cross-attempt Sign, overlapped
  KeyGen/Verify stages, Matrix-A BRAM cache with `rho` tag; engines shared through `engine_arbiter`.
- **Memory:** 184-bit words (8 × 23-bit coefficients), deterministic 2-cycle BRAM read latency,
  `{ctx_id, addr}` sandboxed per-context slices.
- **Board wrapper:** 3 Mbps UART→AXI bridge, CSR map, 64-bit HPM counters, on-chip 10,000-job
  burst generator.

## Repository layout

| Path | Contents |
|---|---|
| `rtl/` | SystemVerilog: `pkg/`, `math/` (NTT, PWM), `hash/` (Keccak, samplers), `aux/`, `core/`, `top/` |
| `golden/` | Bit-exact Python FIPS 204 reference model (`fips204_ref.py`), ACVP/Wycheproof vectors, stage dumps |
| `tb/` | Cocotb + Verilator unit and integration tests (ACVP/Wycheproof, 1,000-job soak, dual-context) |
| `vivado/` | Build / programming Tcl, XDC constraints, bitstream in `output/` |
| `host/demo_cli.py` | Host CLI: `--self-test`, `--live-board --auto-port` (Mode-1 ACVP, Mode-2 burst + HPM) |
| `tools/` | Independent-oracle, cross-check and rejection-vector tooling |
| `mk/` | Validation gates, included by the top-level `Makefile` |
| `docker/sim/` | Pinned simulation container |
| `docs/` | Spec, validation results, benchmarks, threat model, toolchain, timing root-cause analysis |
| `ops/` | Autonomous orchestrator, work queue, gate state and progress log |
| `handoff_pkg/` | Sprint 1 hand-off package (reports, profiling, audit) |

## Running

Simulation needs Verilator and Python 3 with cocotb 1.9.2 and pytest. The reference setup is Verilator 4.038;
[`docs/toolchain.md`](docs/toolchain.md) lists every version and the pinned container. Synthesis and board gates
need Vivado 2024.2, and `VIVADO_SETTINGS` in the `Makefile` must point to your install.

Quick checks, no board needed:

```bash
make lint_all          # full-design lint, both builds
make gate_t02_golden   # Python reference model against the ACVP vectors
make gate_t03_ntt      # NTT unit test
```

Full runs:

```bash
make gate_t12_acvp_full        # full-core NIST ACVP + Wycheproof, bit-exact
make gate_t13_soak             # 1,000-job randomized soak + latency report
make gate_s2_10_p3_silicon     # Vivado 150 MHz signoff + flash + live board checks (NUM_CTX=1)
make gate_s2_12_ctx2_silicon   # dual-context signoff + live dual-context checks
python3 host/demo_cli.py --self-test
python3 host/demo_cli.py --live-board --auto-port
```

Every task's acceptance gate is a `make gate_*` target; see `ops/WORK_QUEUE.yaml` and `ops/PROGRESS.md`.

## Limitations

- No constant-time, side-channel or fault-resistance claim, and no key zeroization. See
  [`docs/threat_model.md`](docs/threat_model.md).
- No on-chip random number generator: the host supplies the KeyGen seed and the Sign randomness.
- The 3 Mbps UART dominates end-to-end time. The latencies above are core latencies.
