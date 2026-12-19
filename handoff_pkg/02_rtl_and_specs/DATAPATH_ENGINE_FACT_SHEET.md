# Package 2 — Datapath Engine Fact Sheet & Memory Port Map

All specs below are extracted directly from the checked-in SystemVerilog RTL under `02_rtl_and_specs/rtl/`.

---

## 1. Datapath Engine Fact Sheet

### `ntt_8bfu` (`rtl/math/ntt_8bfu.sv`, `ntt_8bfu_bfu.sv`, `ntt_8bfu_mul_modq.sv`, `ntt_8bfu_tw_rom.sv`)
- **Geometry & Storage:** 8 parallel BFUs over a **2-slot x 16 conflict-free distributed LUTRAM bank array** (`32 x 24-bit` entries per bank; total `636` LUTRAMs post-route). Polynomials are **copied in via 32 READs (`SLOT_LOAD`) and written out via 32 WRITEs (`SLOT_STORE`)** on `P_NTT`; the 3 `RAMB36E1` blocks implement the `256 x 184-bit` synchronous twiddle ROM (`ntt_8bfu_tw_rom`).
- **Redundant Range & DSP Pipeline:** BFUs compute in 25-bit lazy redundant `[0, 4q)` internally (`INPUT_2Q=1` assumes `[0, 2q)` inputs from initialized slots and emits canonical `[0, 2q)` 24-bit outputs; `canon_2q_to_q` converts to `[0, q)` during `SLOT_STORE`). Each BFU uses `ntt_8bfu_mul_modq` (**6-cycle latency**: 4-cycle 2-DSP48E1 `PCOUT >> 17` cascade + 2-cycle shift-and-add mod `q = 2^23 - 2^13 + 1`, **`16 DSP48E1`** total). Full BFU pipeline is **8 clock cycles**; INTT `1/256 mod q` scaling uses zero-DSP 3:2 CSA+CPA in `ST_STORE`.
- **Latency & Stall Behavior:** Overlap between `SLOT_LOAD`, `SLOT_EXEC`, and `SLOT_STORE` gives `129–131` cyc/poly back-to-back throughput (`128` issue cycles + `3`-cycle pipeline hazard gap between stage `1->2` FWD / `6->7` INV), **but** `ctx_sequencer` waits for `done_valid` before issuing each command, giving **`215` cycles/poly** (observed: `1,075` cyc for `l=5` `NTT`, `1,290` cyc for `k=6` `INTT`). Stalls only on `mem_req_ready` (`P_NTT`) and never raises `poly_fail_flag`.

### `pwm_8lane` (`rtl/math/pwm_8lane.sv`, `pwm_8lane_mul_modq.sv`)
- **Configuration in Core:** Instantiated in `mcsa_core.sv` with default **`NUM_MEM_PORTS = 1`** (though RTL supports `NUM_MEM_PORTS = 4` for `43` cyc/poly concurrent A/B/D_rd/D_wr). Uses **`16 DSP48E1`** (8 x 2-DSP 6-cycle `PCOUT >> 17` modular multipliers) and `0 BRAM36` (`432` LUTRAMs for operand/output buffering).
- **Supported Modes (`cmd_engine_op[2:0]`):** `0 = MUL (A*B)`, `1 = MAC (D + A*B)`, `2 = MSUB (D - A*B)`, `3 = MSUB_SH13 (D - A*B*2^13 mod q)`, `4 = MUL_SH13 (A*B*2^13 mod q)`. Uses unified 3:2 CSA+CPA accumulators and zero-DSP `*2^13 mod q` shift-reduction.
- **Measured Cycles/Poly (`NUM_MEM_PORTS=1`):** Sequential single-port transfers (`A -> B [-> D] -> D_wr`) yield **`98` cyc/poly** (`MUL` e.g. `cs1/cs2/ct0`), **`107–157` cyc/poly** (avg `123.6` cyc across 30 `MAC` polys in `MATMUL`), and **`130` cyc/poly** (`780 / 6` for `MSUB_SH13`). Stalls only on `mem_req_ready[0]` (`P_PWM`).

### `hash_keccak0` & `hash_keccak1` (`rtl/hash/hash_keccak0.sv`, `hash_keccak1.sv`, `keccak_f1600.sv`, `keccak_sponge.sv`, `mu_gen.sv`, `rej_ntt_poly.sv`)
- **Permutation Core:** Both instantiate 1-round/cycle `keccak_f1600` (**`24` cycles per permutation**, `0 DSP48E1`, `0 BRAM36`). SHAKE128 rate = `168 B` (`21` lanes), SHAKE256 rate = `136 B` (`17` lanes); sponge 64-bit staging adds ~`2–3` overhead cycles per squeeze block and 1 cyc/lane absorb.
- **Exact Measured Cycles (`ML-DSA-65` Trace):**
  - `Mu-Gen` (`hash_keccak0` / `mu_gen.sv`, 64-bit AXI-Stream): `~9` cycles in `ext_mu_mode=1` direct copy; **`75` cycles** for short pure messages (`tr[64B] + prefix + ctx + msg` -> `BANK_META[META_MU_POLY]`), scaling with `ceil(msg_bytes / 8)` + `24` cyc per additional `136 B` SHAKE256 block.
  - `RejNTTPoly` (`hash_keccak0` / `rej_ntt_poly.sv`, `P_K0`): Samples **2 candidates/cycle** (6B/cyc dual-lane mod-`q` check when `>= 6 B` buffered; 1 cand/cyc at `3..5 B`). Measured **`10,026` cycles** for `k*l = 30` polys (`~334.2` cyc/poly avg including `32B` `rho` read + SHAKE128 permutations + 32 word writes).
  - `RejBoundedPoly` (`hash_keccak1`, `P_K1`): Decodes up to **4 nibbles/cycle** (`eta=2` / `eta=4`). Measured **`2,049` cycles** for `l+k = 11` polys (`~186.3` cyc/poly avg).
  - `ExpandMask` (`hash_keccak1`): Packs `18b` (`ML-DSA-44`) or `20b` (`ML-DSA-65/87`) words directly without rejection. Measured **`263–264` cyc/poly** (exact 5-poly `ML-DSA-65` run = `1,321` cycles across 640B SHAKE256 squeeze + `rho''` + nonce absorb).
  - `c_tilde` (`hash_keccak1`): Absorbs `mu` (`64 B`) + `w1` (`k` polys packed `4b`/`6b`) and squeezes `c_tilde` (`32/48/64 B`) into `BANK_META`. Measured **`578` cycles** (`ML-DSA-65`, `6*128B + 64B = 832 B` across 7 SHAKE256 perms).
  - `SampleInBall` (`hash_keccak1`): Uses 8-bank distributed LUTRAM (`256 x 2b`) Fisher-Yates swapper; measured **`296–305` cycles** (`ML-DSA-65`, `tau=49`).

### `packer_8mode` (`rtl/aux/packer_8mode.sv`)
- **Throughput:** Processes **1 coefficient/cycle** into/out of an 88-bit shift-accumulator across all 8 FIPS 204 widths (`3, 4, 6, 10, 13, 18, 20, 23` bits = **`3–23 bits/cycle`**, corresponding to `12, 16, 24, 40, 52, 72, 80, 92` 64-bit stream beats per 256-coeff poly). Stalls only on `out_tready`/`in_tvalid` AXI-Stream handshakes or `P_PACK` memory stalls; `strict=1` unpack asserts `poly_fail_flag` cleanly after coeff 255.
- **Interfaces:** Exposes `P_PACK` onto `ctx_mem_pool` and 64-bit AXI-Stream + command CSR interface directly to `mcsa_host_mmio` (`0x1060..0x1078`). Does not run during sequencer execution (`packer_busy=0` in-job).

### `aux_poly_units` (`rtl/aux/aux_poly_units.sv`)
- **Throughput & Measured Cycles/Poly (`ML-DSA-65` Trace):** Zero DSP48E1, zero BRAM36 (exact shift-and-add division by `93` and `1023`).
  - `NORM_Z`, `NORM_R0`, `NORM_CT0`: **8 coefficients/cycle** (`1` 184-bit word/cyc), **`71` cyc/poly** (32 reads + pipeline).
  - `POLY_ADD`, `POLY_SUB`: **4 coefficients/cycle** (`comp_step` 0..2), **`328` cyc/poly** (`2` reads + compute + write). `POLY_NEG`: **`169` cyc/poly**.
  - `Power2Round`, `Decompose`/`HighBits`/`LowBits`/`LowBitsChk`, `UseHint`: **Word-serialized micro-pipeline (`comp_step` `0..6`)**: **`297` cyc/poly** (`HIGHBITS`, `LOWBITS_CHK`), **`301` cyc/poly** (`USEHINT`), **`361` cyc/poly** (`Power2Round`, 2 writes `t1`+`t0` per word).
  - `MakeHint` (`comp_step` `0..8`, two passes over 4 coeffs/step): **`365` cyc/poly**. `HintUnpack` / `HintPack`: 8-bank distributed byte LUTRAM (`cfg_omega + cfg_k` bytes; measured `1,566` cyc for `S1_HINT_CHK` = `6` polys packed to stream).
- **Early-Abort Granularity:** **Strictly polynomial-granular** (`poly_fail_flag` is latched only after coefficient 255 / word 31 or full hint block finishes; never aborted mid-polynomial). Between polynomials of a vector (`z`, `r0`, `h`), `ctx_sequencer` immediately triggers `s1_reject` as soon as one polynomial fails.

---

## 2. Memory Port & Arbitration Map (`ctx_mem_pool` / `ctx_mem_pool_slice`)
- **Per-Context Memory Organization (`27.0 BRAM36/ctx` = `26 RAMB36E1 + 2 RAMB18E1 <= 28` ceiling):**
  All 8 logical `mem_bank_e` banks map to **4 independent single-port (1R/W per cycle, 184-bit wide) synchronous BRAM partitions** with registered Stage-2 output (`s2_rdata_q`), enforcing deterministic **2-cycle BRAM read latency**:
  - **Slice 0 (`SLICE_MATA`):** `BANK_MAT_A` (`2048 x 184b`, `10.5 BRAM36`, `64` poly slots / `56` max used for 8x7)
  - **Slice 1 (`SLICE_Y`):** `BANK_Y_PING` + `BANK_Y_PONG` (`512 x 184b`, `3.0 BRAM36`, `16` poly slots)
  - **Slice 2 (`SLICE_W`):** `BANK_W_PING` + `BANK_W_PONG` (`512 x 184b`, `3.0 BRAM36`, `16` poly slots)
  - **Slice 3 (`SLICE_KSM`):** `BANK_KEYS` (32p) + `BANK_SCRATCH` (24p) + `BANK_META` (8p) (`2048 x 184b` split into 54b + 54b + 36b + 40b partitions, `10.5 BRAM36`, `64` poly slots)
- **8 Exposed External Ports & Legal Same-Cycle Concurrency (`mcsa_core.sv` `calc_port_slice_mask`):**

| Port | Master | Read Slices (`PORT_RD_SLICE_MASK`) | Write Slices (`PORT_WR_SLICE_MASK`) | Can Run Conflict-Free in Same Cycle When... |
|---|---|---|---|---|
| `P0` | `Host` (`mcsa_host_mmio`) | All (`0,1,2,3`) | All (`0,1,2,3`) | Idle or targeting a disjoint slice from active engines |
| `P1` | `Seq` (`ctx_sequencer`) | `Slice 3` (`META`) only | `Slice 3[63:0]` only | Parallel with `NTT`/`PWM`/`K0`/`K1`/`Aux` on Slices `0,1,2` |
| `P2` | `NTT` (`ntt_8bfu`) | `Slices 1,2,3` (never `MAT_A`) | `Slices 1,2,3` | e.g., Stage0 `NTT(y)` on `Slice 1/2` while `K1` reads `KSM` or `Aux` reads/writes another slice |
| `P3` | `PWM` (`pwm_8lane`) | All (`0,1,2,3`) | `Slices 2,3` (`W`, `KSM`) | e.g., Stage0 `MATMUL` reads `MAT_A` (`0`) + `Y` (`1`) -> writes `W` (`2`) while `Aux`/`K1` use `Slice 3` |
| `P4` | `K0` (`hash_keccak0`) | `Slice 3` (`META`) only | `Slice 0` (full), `Slice 3[63:0]` (`MU`) | Expands `MAT_A` (`0`) while `NTT`/`PWM`/`Aux` use Slices `1,2,3` |
| `P5` | `K1` (`hash_keccak1`) | `Slice 3` (`KSM`) only | `Slices 1,3` (`Y`, `KSM`) | Stage0 `ExpandMask` writes `S0_Y` (`Slice 1`) while `Aux`/`PWM` operate on `Slice 2/3` |
| `P6` | `Aux` (`aux_poly_units`) | `Slices 1,2,3` (never `MAT_A`) | `Slices 1,2,3` | Runs concurrent with `PWM` (`Slice 0/1/2`) or `K0` (`Slice 0`) on disjoint slices |
| `P7` | `Packer` (`packer_8mode`) | `Slices 1,2,3` (never `MAT_A`) | `Slices 1,2,3` | Idle host unpack/pack (`PK`/`SK`/`SIG`) |

*(When two active ports target the **same** slice `0..3` on the same clock cycle, `ctx_mem_rr5` / `ctx_mem_rr8_split` grants one port per cycle and deasserts `mem_req_ready` on losers — observed across the entire 1,000-job soak as only `0.91%` of cycles.)*
