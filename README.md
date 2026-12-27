# ML-DSA Multi-Context Speculative Accelerator — FIPS 204 

A clean-room SystemVerilog accelerator for **FIPS 204 ML-DSA** (ML-DSA-44/65/87: KeyGen, Sign
(hedged/deterministic), Verify, ExternalMu) running on a **Digilent Nexys A7-100T**
(`XC7A100T-1CSG324C`) at **150 MHz**, verified bit-exact against NIST ACVP and C2SP Wycheproof
vectors in simulation, and against all deterministic ACVP Sign vectors on silicon.

## Results (measured on the board, 150 MHz, `NUM_CTX=1` build)

The headline is **Cold-A**: Matrix A is regenerated from rho on every job. **Warm-A** is a
separate result for a repeated key (Sign / KeyGen) or public key (Verify), where Matrix A
comes from the on-chip rho-tagged cache. Sign is the cycle model `base + per_attempt × attempts`,
fitted over all 15 deterministic ACVP vectors per level and evaluated at the FIPS 204 expected
attempt count (4.25 / 5.10 / 3.85). Every board signature in that run is bit-exact against ACVP.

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
| `docs/` | Spec (SSOT), ranked action plan, Sprint 1 report, NUM_CTX=2 timing root-cause analysis |
| `ops/` | Autonomous orchestrator, work queue, gate state and progress log |
| `handoff_pkg/` | Sprint 1 hand-off package (reports, profiling, audit) |

## Running

Requirements: Verilator, Python 3 with cocotb/pytest, Vivado 2024.2 (for synthesis/board gates).

```bash
make gate_t12_acvp_full        # full-core NIST ACVP + Wycheproof, bit-exact
make gate_t13_soak             # 1,000-job randomized soak + latency report
make gate_s2_10_p3_silicon     # Vivado 150 MHz signoff + flash + live board checks (NUM_CTX=1)
make gate_s2_12_ctx2_silicon   # dual-context signoff + live dual-context checks
python3 host/demo_cli.py --self-test
python3 host/demo_cli.py --live-board --auto-port
```

Every task's acceptance gate is a `make gate_*` target; see `ops/WORK_QUEUE.yaml` and `ops/PROGRESS.md`.
