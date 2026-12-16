# ML-DSA Multi-Context Speculative Accelerator (MCSA-Lite v2.0)
## Sprint 1 Single Source of Truth (SSOT) — Nexys A7-100T PoC Specification

| Document Field | Specification |
| :--- | :--- |
| **Document Status** | Sprint 1 Locked (`v2.0-PoC`) |
| **Target Standard** | NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) |
| **Sprint 1 Mission** | Deliver a standalone, high-performance FIPS 204 hardware accelerator on Artix-7 that scales directly to ZCU102 with zero RTL rewrites |
| **Target Platform** | Digilent Nexys A7-100T (`XC7A100T-1CSG324C`) |
| **Clocking Architecture** | Single Synchronous Clock Domain: `clk_sys` = $150\text{ MHz}$ (Zero internal CDC) |
| **Sprint 1 Parameters** | `NUM_CTX=1` (parameterized for `2` / `8`), `CACHE_MAT_A=1`, `NUM_NTT=1` (8-BFU), `PWM_LANES=8`, `NUM_KECCAK=2` (1-round) |
| **RTL Language** | Clean-Room SystemVerilog-2012 (Zero Vendor-Locked Encrypted IP) |
| **Security Scope (Sprint 1)** | **No physical SCA/FIA or formal CT claims for PoC.** Architectural hooks preserved for ZCU102. |

---

## 1. Executive Summary & Sprint 1 Objectives

**MCSA-Lite v2.0** is the Sprint 1 proof-of-concept build of the ML-DSA Multi-Context Speculative Accelerator. Rather than building a throwaway Artix-7 prototype, Sprint 1 implements the **exact parameterized ZCU102 `v2.0` microarchitecture** scaled down via top-level SystemVerilog parameters to fit comfortably on an `XC7A100T-1` at $150\text{ MHz}$.

### Sprint 1 Acceptance Criteria
1. **100% Standalone FIPS 204 Functional Compliance:** Bit-exact `KeyGen`, `Sign` (hedged and deterministic), and `Verify` across all three security levels (`ML-DSA-44`, `-65`, `-87`), passing official NIST ACVP JSON test vectors and C2SP Wycheproof malformed-signature edge cases live on hardware.
2. **Arbitrary-Length Message Support:** Hardware streaming `Mu-Gen` front-end accepting messages from $0\text{ B}$ to $\infty$ over `AXI-Stream`, plus `ExternalMu` bypass.
3. **Warm-$\mathbf{A}$ Hardware Acceleration:** On-chip 12-BRAM36 Matrix-$\mathbf{A}$ cache with automatic 256-bit $\rho$-tag matching and 2-stage cross-attempt speculative signing (`Stage0`/`Stage1`).
4. **Verified Line-Rate Hardware Telemetry:** On-chip Burst Generator + Hardware Performance Monitor (HPM) proving $\sim 100\ \mu\text{s}$ warm-$\mathbf{A}$ ML-DSA-65 signing and $\sim 21\ \mu\text{s}$ verification over $10,000+$ continuous operations at $150\text{ MHz}$.
5. **Zero-Rewrite Path to `NUM_CTX=2` and ZCU102 (`NUM_CTX=8`):** All datapath modules are strictly stateless, carry `ctx_id` on every bus, and connect through a dedicated `engine_arbiter.sv` wrapper.

---

## 2. Architectural Decisions & ZCU102 Scaling Matrix

| Architectural Pillar | Sprint 1: Nexys A7-100T (`v2.0-PoC`) | Sprint 2: Nexys Upgrade | Final: ZCU102 (`XCZU9EG-2`) |
| :--- | :--- | :--- | :--- |
| **Clock Domain** | Single $150\text{ MHz}$ | Single $150\text{ MHz}$ | Single $300\text{--}333\text{ MHz}$ |
| **`NUM_CTX`** | `1` (pass-through arbiter) | `2` (OOO scoreboard active) | `8` (OOO scoreboard active) |
| **`CACHE_MAT_A`** | `1` (12 BRAM36 + $\rho$-tag) | `1` (24 BRAM36 + 2-entry CAM) | `1` (96 BRAM36 + 8-entry CAM) |
| **NTT / INTT Pool** | `1` $\times$ 8-BFU (128 cyc/poly) | `1` $\times$ 8-BFU | `3` $\times$ 8-BFU |
| **PWM / MAC Engine** | `1` $\times$ 8-Lane (32 cyc/poly) | `1` $\times$ 8-Lane | `1` $\times$ 16-Lane (16 cyc/poly) |
| **Keccak-$f[1600]$ Pool** | `2` $\times$ 1-Round | `2` $\times$ 1-Round | `4` $\times$ 1-Round |
| **Host Interface** | 3 Mbps UART-AXI + On-Chip Burst Gen | 3 Mbps UART-AXI + Burst Gen | AXI4-HPC (SQ/CQ) + AXI4-HP (Data) |

### Explicit Sprint 1 Scope Cuts (Deferred to ZCU102)
* **Deferred Features:** 32-byte seed ($\xi$) on-chip key regeneration inside `Sign`, hardware `ZEROIZE` BRAM scrubber, and Ethernet packet ingestion.
* **Deferred Security Verification:** CellIFT, Xenon, PROLEAD, FIESTA, and TVLA timing audits.
* **Preserved Hooks:** Polynomial-granular `poly_fail_flag` early abort, 16-bit FIPS 204 `kappa` counter separate from `iter_cnt`, and `{ctx_id, local_addr}` BRAM address sandboxing remain built into the RTL.

---

## 3. Top-Level Block Diagram & Microarchitecture

```text
+---------------------------------------------------------------------------------------------------+
|                           MCSA-LITE v2.0 TOP-LEVEL (NEXYS A7-100T @ 150 MHz)                      |
|                                                                                                   |
|  +-----------------------+    +----------------------------------------------------------------+  |
|  | 3 Mbps UART-to-AXI    |    |  CSR, HPM Telemetry & On-Chip 10k-Job Burst Generator          |  |
|  | Bridge (Live ACVP)    |<-->|  (Job Control, Cycle/Retry Counters, p50/p99 Histogram)        |  |
|  +-----------------------+    +-------------------------------+--------------------------------+  |
|                                                               |                                   |
|  +-----------------------+    +-------------------------------v--------------------------------+  |
|  | Streaming Mu-Gen      |    |  Context Sequencer (NUM_CTX=1) & rho-Tag Cache Directory       |  |
|  | (64b AXI-Stream)      |    |  - KeyGen / Verify Straight-Line FSMs                          |  |
|  | -> Keccak-0 (1-Rd)    |    |  - Sign 2-Stage Speculative Loop (Stage0: k+1 | Stage1: k)     |  |
|  +-----------+-----------+    |  - 16-bit FIPS 204 kappa + Speculative Entropy Conservation    |  |
|              |                +-------------------------------+--------------------------------+  |
|              |                                                | exec_cmd_if                       |
|              v                                                v                                   |
|  +-----------------------+    +----------------------------------------------------------------+  |
|  | Context BRAM Pool     |    |  Engine Arbiter Wrapper (engine_arbiter.sv)                    |  |
|  | (NUM_CTX x 28 BRAM36) |<-->|  [NUM_CTX=1: Wire Pass-Through | NUM_CTX>=2: OOO Scheduler]    |  |
|  | - 184b Wide (8 coeff) |    +---------+----------------------+----------------------+--------+  |
|  | - Matrix-A Cache (12B)|              |                      |                      |           |
|  | - Ping-Pong y/w (6B)  |              v                      v                      v           |
|  | - Keys/Scratch (10B)  |    +-------------------+  +-------------------+  +------------------+  |
|  +-----------------------+    | 1x 8-BFU NTT/INTT |  | 1x 8-Lane PWM/MAC |  | Keccak-1 (1-Rd)  |  |
|              ^                | - Lazy [0, 4q)    |  | - 32 cyc/poly     |  | + Samplers       |  |
|              |                | - 128 cyc/poly    |  | - A*y, c*s, A*z   |  | + 8-Mode Packer  |  |
|              +----------------+ - 2-DSP Cascade   |  | - 16 DSP48E1      |  | + Aux Poly Units |  |
|             poly_mem_if (184b)+-------------------+  +-------------------+  +------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### Core Submodule Requirements
1. **8-BFU Redundant-Range NTT/INTT Engine:** Operates in the lazy redundant range $[0, 4q)$ ($25$-bit datapath), deferring final conditional subtraction to the last stage. Completes 256-coefficient NTT or INTT in **128 cycles**. Uses **2 cascaded `DSP48E1` slices per BFU** (splitting the 23-bit twiddle into `[22:17]` and `[16:0]` via `PCOUT >> 17`) followed by shift-and-add reduction modulo $q = 2^{23} - 2^{13} + 1$.
2. **8-Lane PWM / MAC Engine:** Processes 8 coefficients/cycle (**32 cycles/polynomial**) using 16 `DSP48E1` slices. Supports multiply-accumulate ($\mathbf{A}\mathbf{y}$), pointwise multiply ($\hat{c}\hat{\mathbf{s}}_1, \hat{c}\hat{\mathbf{s}}_2, \hat{c}\hat{\mathbf{t}}_0$), and multiply-subtract ($\mathbf{A}\hat{\mathbf{z}} - \hat{c}\hat{\mathbf{t}}_1 \cdot 2^{13}$ for `Verify`).
3. **2$\times$ 1-Round Keccak-$f[1600]$ Engines:**
   * **Keccak-0:** Dedicated to the 64-bit `AXI-Stream` `Mu-Gen` front-end (arbitrary-length `ctx || M` hashing into 64-byte $\mu$) and `RejNTTPoly` (cold Matrix-$\mathbf{A}$ expansion).
   * **Keccak-1:** Handles `ExpandMask` ($\mathbf{y}$), `RejBoundedPoly` ($\mathbf{s}_1, \mathbf{s}_2$), challenge hash $\tilde{c}$, and `SampleInBall` ($c$).
4. **8-Mode Bit-Packer/Unpacker & Aux Poly Units:** Unified shift-accumulator supporting all 8 FIPS 204 bit-widths ($3, 4, 6, 10, 13, 18, 20, 23\text{ bits}$). Dedicated pipelined units for `Power2Round`, `Decompose`, `MakeHint`, `UseHint` (including malformed-hint rejection), and polynomial-granular norm checking (`poly_fail_flag` evaluated strictly after coefficient 255).
5. **Context Memory & $\rho$-Tag Cache:** Each context owns **28 BRAM36** organized as **184-bit words** (8 packed 23-bit coefficients per cycle, 32 words = 1 polynomial). A 256-bit `rho_tag` register tracks the seed of the cached Matrix $\mathbf{A}$; on a match, Matrix-$\mathbf{A}$ generation is bypassed automatically.

---

## 4. Day-1 Frozen Interfaces (ICD)

All 6 teams must freeze these four interfaces by **End of Day 2**. No RTL module in Teams 1–3 may store per-context state internally.

### 4.1 Global Package (`mcsa_pkg.sv`)
```systemverilog
package mcsa_pkg;
  parameter int NUM_CTX   = 1;
  parameter int CTX_W     = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1;
  parameter int COEFF_W   = 23;
  parameter int LANES     = 8;
  parameter int WORD_W    = COEFF_W * LANES; // 184 bits = 8 coeffs/cycle

  typedef enum logic [1:0] {
    OP_KEYGEN = 2'd0,
    OP_SIGN   = 2'd1,
    OP_VERIFY = 2'd2
  } op_type_e;

  typedef enum logic [1:0] {
    LVL_44 = 2'd0, // k=4, l=4, tau=39, eta=2
    LVL_65 = 2'd1, // k=6, l=5, tau=49, eta=4
    LVL_87 = 2'd2  // k=8, l=7, tau=60, eta=2
  } sec_lvl_e;

  typedef enum logic [3:0] {
    BANK_MAT_A   = 4'd0, // 56 polys max (12 BRAM36)
    BANK_Y_PING  = 4'd1, // 7 polys
    BANK_Y_PONG  = 4'd2, // 7 polys
    BANK_W_PING  = 4'd3, // 8 polys
    BANK_W_PONG  = 4'd4, // 8 polys
    BANK_KEYS    = 4'd5, // s1, s2, t0, t1
    BANK_SCRATCH = 4'd6, // z, r0, c, ct0, w1
    BANK_META    = 4'd7  // rho, K, tr, mu, rnd, c_tilde
  } mem_bank_e;
endpackage
```

### 4.2 Unified Polynomial Memory Bus (`poly_mem_if`)
Every BRAM access moves 8 coefficients/cycle (32 cycles per polynomial):
* **Address:** `{ctx_id[CTX_W-1:0], bank_id[3:0], poly_idx[5:0], word_idx[4:0]}`
* **Control:** `req_valid`, `req_ready`, `we` (`1`=write, `0`=read), `wdata[183:0]`, `rdata[183:0]`, `rvalid` (deterministic 2-cycle BRAM read latency).

### 4.3 Compute Command / Done Bus (`exec_cmd_if`)
* **Command (`valid`/`ready`):** `{ctx_id[CTX_W-1:0], engine_op[3:0], sec_lvl[1:0], src_a_bank[3:0], src_a_poly[5:0], src_b_bank[3:0], src_b_poly[5:0], dst_bank[3:0], dst_poly[5:0]}`
* **Response (1-cycle pulse):** `{done_valid, done_ctx_id[CTX_W-1:0], poly_fail_flag}`

### 4.4 Streaming Message Front-End (`axi4s_msg_if`)
* Standard 64-bit `AXI-Stream`: `tdata[63:0]`, `tkeep[7:0]`, `tvalid`, `tready`, `tlast`.
* Sideband inputs latched on first beat: `ctx_id`, `ext_mu_mode` (`1` = bypass hashing, load 64-byte $\mu$ directly), `ctx_len[7:0]`.
* Output: 1-cycle `mu_done` pulse + `ctx_id` once the 64-byte $\mu$ is committed to `BANK_META`.

---

## 5. Nexys A7-100T Resource Budget & Performance Scorecard

### 5.1 FPGA Resource Budget (`XC7A100T-1`: 63,400 LUTs, 240 DSP48E1, 135 BRAM36)

| Submodule | Est. LUTs | DSP48E1 | BRAM36 |
| :--- | :---: | :---: | :---: |
| **1$\times$ 8-BFU Redundant NTT/INTT** | ~7,500 | 16 | 8 |
| **1$\times$ 8-Lane PWM / MAC** | ~2,500 | 16 | 0 |
| **2$\times$ 1-Round Keccak + Samplers + `Mu-Gen`** | ~7,000 | 0 | 2 |
| **8-Mode Bit-Packer + Aux Poly Units** | ~4,500 | 0 | 2 |
| **Context BRAM Slice (`NUM_CTX=1`)** | ~3,000 | 0 | 28 |
| **Sequencer, $\rho$-Cache, Arbiter, UART, Burst Gen, HPM** | ~4,500 | 0 | 4 |
| **Sprint 1 Total (`NUM_CTX=1`)** | **~29,000 (46%)** | **32 (13%)** | **44 (33%)** |
| *Sprint 2 Projection (`NUM_CTX=2`)* | *~33,000 (52%)* | *32 (13%)* | *72 (53%)* |

### 5.2 Target Performance Scorecard (@ $150\text{ MHz}$, Warm $\mathbf{A}$, Short Msg / `ExternalMu`)

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| :--- | :---: | :---: | :---: |
| **Sign Mean Latency** | ~65 $\mu\text{s}$ | **~95–105 $\mu\text{s}$** | ~125–140 $\mu\text{s}$ |
| **Sign Throughput (`NUM_CTX=1`)** | ~15,000 Sign/s | **~9,500 Sign/s** | ~7,200 Sign/s |
| **Verify Latency (Warm $\mathbf{A}$ / Cold $\mathbf{A}$)** | ~14 $\mu\text{s}$ / ~20 $\mu\text{s}$ | **~21 $\mu\text{s}$ / ~29 $\mu\text{s}$** | ~31 $\mu\text{s}$ / ~48 $\mu\text{s}$ |
| **KeyGen Latency (Full Cold)** | ~24 $\mu\text{s}$ | **~40 $\mu\text{s}$** | ~65 $\mu\text{s}$ |

---

## 6. Dual-Mode Demo Harness & CSR Map

To overcome the 3 Mbps USB-UART bandwidth ceiling while still proving real end-to-end cryptographic correctness, the Nexys wrapper implements two modes:
* **Mode 1 — Live Verification (UART-to-AXI):** PC Python host streams real NIST ACVP JSON vectors and arbitrary-length messages over 3 Mbps USB-UART; FPGA returns live signatures/keys for cross-verification against OpenSSL/Python.
* **Mode 2 — Line-Rate Hardware Flex (On-Chip Burst Generator):** A CSR-triggered hardware feeder dispatches $10,000+$ back-to-back warm-$\mathbf{A}$ (or cold-$\mathbf{A}$) jobs at full $150\text{ MHz}$ speed while the HPM records exact hardware cycles, retry counts, and $p_{50}/p_{99}$ latency histograms.

### Core CSR Map (Base `0x0000`)
| Offset | Register | Access | Function |
| :--- | :--- | :---: | :--- |
| `0x000` | `CTRL` | R/W | `[0]` Start Job, `[1]` Soft Reset, `[2]` Burst Mode Enable, `[3]` HPM Clear |
| `0x004` | `JOB_CFG` | R/W | `[1:0]` Op (`KeyGen`/`Sign`/`Verify`), `[3:2]` Level (`44`/`65`/`87`), `[4]` Hedged, `[5]` `ExternalMu` |
| `0x008` | `STATUS` | RO | `[0]` Busy, `[1]` Done, `[2]` Verify Valid, `[3]` Warm-$\mathbf{A}$ Cache Hit, `[19:4]` Final `kappa` (16-bit) |
| `0x010` | `BURST_CNT` | R/W | Number of back-to-back jobs for Mode 2 hardware benchmark (e.g., `10000`) |
| `0x020` | `HPM_TOTAL_CYC` | RO | 64-bit total elapsed cycles at $150\text{ MHz}$ |
| `0x028` | `HPM_NTT_BUSY` | RO | 64-bit active cycles of NTT/INTT engine |
| `0x030` | `HPM_PWM_BUSY` | RO | 64-bit active cycles of PWM/MAC engine |
| `0x038` | `HPM_SPEC_HITS` | RO | 64-bit count of speculative `Stage0` promotions |

---

## 7. Concurrent 6-Team Execution Split & 4-Week Schedule

| Team | Primary Ownership | Standalone Verification Gate |
| :--- | :--- | :--- |
| **Team 1: Math Engines** | 8-BFU NTT/INTT, 8-Lane PWM/MAC, 2-DSP cascade, shift-add mod-$q$ | 100% match vs. Team 6 raw polynomial hex dumps |
| **Team 2: Hash & Samplers** | 2$\times$ 1-Round Keccak, `Mu-Gen` AXI-Stream, `RejNTT`, `RejBounded`, `ExpandMask`, `SampleInBall` | 100% match vs. NIST SHAKE vectors + Team 6 sampler dumps |
| **Team 3: Packer & Aux** | 8-mode Bit-Packer/Unpacker, `Power2Round`, `Decompose`, `MakeHint`, `UseHint`, Norm Checker | 100% round-trip key/sig pack & Wycheproof hint checks |
| **Team 4: Memory & Brain** | `ctx_mem_pool` (28 BRAM36), $\rho$-tag cache, `engine_arbiter.sv`, `KeyGen`/`Verify`/Speculative `Sign` FSMs | Full FSM pass using fast behavioral stubs in Week 2 |
| **Team 5: Board & Host** | 3 Mbps UART-AXI, CSRs, HPM, On-Chip Burst Gen, Vivado $150\text{ MHz}$ flow, PC Demo UI | Clean $150\text{ MHz}$ bitstream + live board telemetry |
| **Team 6: Golden & DV** | Bit-exact Python FIPS 204 model (with stage hex dumps), Verilator/Cocotb top-level, NIST ACVP & Wycheproof | 100% ACVP + Wycheproof + 1,000-job random mix soak |

### 4-Week Sprint 1 Milestones
* **Week 1:** Freeze `mcsa_pkg.sv` & ICD (Days 1–2). Team 6 delivers Python Golden Model + stage hex dumps (Day 3). Teams 1–4 code core RTL; Team 5 builds empty $150\text{ MHz}$ Vivado shell + UART/CSR wrapper.
* **Week 2:** Teams 1–3 pass 100% standalone unit tests and run early Vivado synthesis checks. Team 4 verifies `KeyGen`, `Verify`, and speculative `Sign` FSMs using behavioral stubs. Team 6 finishes Cocotb top-level + ACVP parser.
* **Week 3:** **Full Core Integration.** Connect Teams 1–3 into Team 4. Bring up `KeyGen` $\rightarrow$ `Verify` $\rightarrow$ `Sign`. Run full NIST ACVP suite (`-44`, `-65`, `-87`) and Wycheproof edge cases in simulation.
* **Week 4:** Timing closure at $150\text{ MHz}$ on `XC7A100T`, 1,000-job randomized warm/cold-$\mathbf{A}$ soak, Nexys A7-100T board bring-up, live UART ACVP verification, and 10,000-job Burst Generator client demo.
