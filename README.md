# MCSA-Lite v2.0 — FIPS 204 ML-DSA Hardware Accelerator

A clean-room SystemVerilog accelerator for **FIPS 204 ML-DSA** (ML-DSA-44/65/87: KeyGen, Sign
(hedged/deterministic), Verify, ExternalMu) running on a **Digilent Nexys A7-100T**
(`XC7A100T-1CSG324C`) at **150 MHz**, verified bit-exact against NIST ACVP and C2SP Wycheproof
vectors in simulation and on silicon.

## Results (ML-DSA-65, 150 MHz, measured on the board)

| Operation | Sprint 1 baseline | Current | 
|---|---|---|
| Warm-A Sign (5.10-attempt FIPS 204 mean) | 482.9 µs | **197.96 µs** (~5,050 ops/s) |
| Warm-A Verify | 76.3 µs | **26.70 µs** (~37,450 ops/s) |
| Cold-A KeyGen | 156.1 µs | **78.6 µs** |
| Warm-A KeyGen | 89.2 µs | **28.3 µs** (simulation scorecard) |

| Build | WNS / TNS | LUTs | DSP48E1 | BRAM36 |
|---|---|---|---|---|
| `NUM_CTX=1` | +0.329 ns / 0 | 34,465 | 32 | 30 |
| `NUM_CTX=2` (dual-context) | +0.162 ns / 0 | 40,322 | 32 | 57 |

Both builds have 0 `ULMTCS-1` / `REQP-1839` / `REQP-1840` / `RBOR-1` DRCs. The dual-context build
runs Sign on one context concurrently with KeyGen / Verify / Mu-Gen on the other, bit-exact on silicon.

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
