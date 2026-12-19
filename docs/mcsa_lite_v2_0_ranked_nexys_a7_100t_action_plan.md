# MCSA-Lite v2.0 — Ranked Nexys A7-100T Action Plan

**Target Platform:** Digilent Nexys A7-100T (`XC7A100T-1CSG324C`) @ `150 MHz` (`6.667 ns`)  
**Objective:** Achieve complete, audit-ready timing margin, honest on-board benchmark telemetry, and full hardware cycle efficiency on Nexys A7-100T without adding DSPs or BRAMs.

---

## Priority 1 — Physical Timing, Control-Set & DRC Hardening (Must-Fix Baseline)

These items eliminate the fragile `+0.008 ns` setup margin, reclaim wasted LUTs/slices, and remove BRAM async-reset corruption warnings before any further RTL edits.

### Rank 1.1: Remove `sp_start_q` Synthesis Replication in `hash_keccak1.sv`
* **Target File:** `rtl/hash/hash_keccak1.sv` (line 98)
* **Issue:** `(* equivalent_register_removal = "no", max_fanout = 64 *)` on `sp_start_q` forces 25 replicated reset nets across `keccak_f1600`'s 1,600-bit `state_q`, creating `851` extra control sets (`1,259` total, `ULMTCS-1` warning) and inflating `u_k1_sponge` by `+1,578` LUTs over `u_k0_sponge`.
* **Action:** Delete the `max_fanout` / `equivalent_register_removal` pragma on `sp_start_q` (matching `u_k0/sp_start`, which closes cleanly at `+0.261 ns` slack).
* **Exit Criteria:** Total control sets `< 500`, `ULMTCS-1` cleared, `u_k1_sponge` LUTs drop to `~2,800`.

### Rank 1.2: Break the 4 Critical `150 MHz` Setup Clusters
* **Target Files:** `rtl/top/mcsa_host_mmio.sv`, `rtl/core/mcsa_core.sv`, `rtl/hash/rej_ntt_poly.sv`, `rtl/math/ntt_8bfu.sv`
* **Issue:** All Top-15 setup paths (`+0.008` to `+0.158 ns`) are `73%–83%` routing delay across four localized couplings.
* **Action:**
  1. Insert 1 pipeline register slice between `u_host_mmio` and `u_core` Port 0 (fixes Paths #1, #5, #6, #7, #14 with zero UART impact).
  2. Gate `k1_sel_host` in `mcsa_core.sv` on a registered `core_idle` flag instead of combinational `!arb_k1_cmd_valid` (fixes Paths #3, #10, #12).
  3. Pre-decode `in_sample_state_q` (1-bit FF) in `rej_ntt_poly.sv` to shorten the `state_q -> consume_bytes -> sbuf_q` chain (fixes Path #2).
  4. Decouple `u_ntt/store_ptr` update from combinational `mem_req_ready[P_NTT]` (fixes Paths #9, #11, #13).
* **Exit Criteria:** Post-route `WNS >= +0.400 ns`, `WHS >= +0.050 ns`, `TNS == 0.000 ns`.

### Rank 1.3: Strip Async Resets from Datapath & BRAM-Address Registers
* **Target Files:** `rtl/math/ntt_8bfu*.sv`, `rtl/math/pwm_8lane*.sv`, `rtl/core/ctx_mem_pool.sv`, `rtl/aux/aux_poly_units.sv`, `rtl/hash/*.sv`
* **Issue:** `17,214` async-reset FFs (`71.7%` of all registers) cause `40+` `REQP-1839/1840` RAMB async-control DRC warnings, `3` `RBOR-1` warnings on `u_tw_rom`, and `+0.142 ns` recovery slack on `**async_default**`.
* **Action:** Remove `or negedge rst_n` from datapath pipelines, data buffers, and BRAM address/enable registers; retain synchronous reset strictly on FSM states, valid flags, and control pointers.
* **Exit Criteria:** `0` `REQP-1839/1840` warnings, `0` `RBOR-1` warnings, `**async_default**` recovery slack `>= +0.500 ns`.

### Rank 1.4: Fix Mid-Job `soft_reset` Propagation
* **Target Files:** `rtl/core/mcsa_core.sv`, `rtl/top/mcsa_nexys_top.sv`
* **Issue:** `CTRL[1]` (`soft_reset_pulse`) resets `burst_gen` and `ctx_sequencer`, but leaves `u_ntt`, `u_pwm`, `u_k0`, `u_k1`, `u_aux`, and `u_mem_pool` running—allowing stale `done_valid` pulses to corrupt an idle sequencer.
* **Action:** Route `soft_reset` synchronously into all core datapath engines and `ctx_mem_pool` read-pipeline valid flags (or gate `soft_reset` to drain/clear all active engines cleanly).
* **Exit Criteria:** Unit test asserting clean recovery when `soft_reset` fires mid-`Sign` and mid-`Verify`.

---

## Priority 2 — Benchmark Credibility & CI Gate Hygiene

These items ensure every number presented from the Nexys board and CI suite is statistically honest and regression-safe.

### Rank 2.1: Fix Mode-2 Burst Sign & Verify Validity in `host/demo_cli.py`
* **Target Files:** `host/demo_cli.py`, `rtl/top/burst_gen.sv`
* **Issue:** Mode-2 Sign repeats a single lucky 3-attempt vector (`tcId=31`, `kappa=10`), understating true 5.10-attempt ML-DSA-65 latency by `25.2%` (`361.19 us` vs. `482.85 us` true mean). Mode-2 Verify runs without unpacking a matching `pk`/`sig` and never asserts `verify_valid == 1`.
* **Action:**
  1. Seed Mode-2 Sign with a deterministic 5-attempt reference vector (`kappa=20`) — or add a lightweight `rnd` LFSR in `burst_gen.sv` under hedged mode so 10,000 hardware runs sample the true geometric rejection distribution.
  2. Unpack a valid matching `pk`/`sig` before Mode-2 Verify and assert `status.verify_valid == True`.
* **Exit Criteria:** On-board Mode-2 Sign mean matches the 5.10-attempt statistical mean; Mode-2 Verify asserts `verify_valid == 1` across all 10,000 jobs.

### Rank 2.2: Fix `gate_t13_soak` Statistical Assertions & Full Regression Signoff
* **Target Files:** `tb/integration/test_1000_job_soak.py`, `Makefile`
* **Issue:** `gate_t13_soak` currently fails on small-sample geometric noise (`n=181` Sign jobs has `±6.7%` standard error) and `gate_t01–t08` were not re-run after final `ctx_mem_pool.sv` edits.
* **Action:**
  1. Assert deterministic **cycles per signing attempt** alongside mean latency bounds in `test_1000_job_soak.py`.
  2. Re-run the complete `gate_t01` through `gate_t16` suite on the final RTL.
* **Exit Criteria:** `16/16` gates green (`0` assertion failures).

---

## Priority 3 — Nexys Cycle-Efficiency Unlock (2.5×–3.5× Speedup, Zero Extra DSPs)

These items eliminate the self-inflicted serialization bottlenecks identified in the ML-DSA-65 traces while keeping the exact same `32` DSP48E1 and `30` BRAM36 footprint.

### Rank 3.1: Stream-Pipeline `aux_poly_units.sv` Across All 32 Words
* **Target File:** `rtl/aux/aux_poly_units.sv`
* **Issue:** `aux_busy` accounts for `43.1%` of Warm-$\mathbf{A}$ Sign (`23,374` cyc in `tcId=31`) because `ST_POLY_RUN` serializes Read $\to$ Compute $\to$ Write per word (`297–365` cyc/poly) and `ST_HPK_READ`/`SCAN` stalls reads during hint scanning (`1,566` cyc).
* **Action:** Overlap word reads (`rd_word_idx`), S0–S3 compute, and word writes (`wr_word_idx`) continuously across the 32 words of each polynomial; overlap hint memory reads with `ST_HPK_SCAN`.
* **Expected Impact:** Cuts `aux_busy` by `~3.5×–4×` (`POLY_ADD/SUB`, `HIGHBITS`, `LOWBITS_CHK`, `USEHINT`, `MAKEHINT` drop toward `~75–110` cyc/poly).

### Rank 3.2: Enable Multi-Port `pwm_8lane.sv` & Row-Local Accumulation
* **Target Files:** `rtl/core/mcsa_core.sv`, `rtl/math/pwm_8lane.sv`, `rtl/core/ctx_mem_pool.sv`
* **Issue:** `mcsa_core.sv` instantiates `pwm_8lane` with `NUM_MEM_PORTS=1` (`98–157` cyc/poly, `3,708` cyc for ML-DSA-65 `MATMUL`), despite `pwm_8lane` already supporting `NUM_MEM_PORTS=4` (`43` cyc/poly) and `ctx_mem_pool_slice` already splitting `MAT_A`, `Y`, and `W` into independent BRAM slices.
* **Action:** Connect `pwm_8lane` directly to parallel slice ports for `A`, `B`, and `D`, and accumulate each row `w[i]` locally in `buf_dst` across `j = 0..l-1` before writing `W` once per row.
* **Expected Impact:** Cuts ML-DSA-65 `MATMUL` from `3,708` cycles to `~1,150` cycles (`>3×` speedup on PWM).

### Rank 3.3: Enable 2-Slot Back-to-Back NTT Issuing & Eliminate Redundant Sign NTTs
* **Target File:** `rtl/core/ctx_sequencer.sv`
* **Issue:** `ctx_sequencer` waits for `ntt_done_valid` before issuing the next polynomial, forcing `ntt_8bfu` to run at `215` cyc/poly instead of its built-in 2-slot `129` cyc/poly rate. Additionally, Sign overwrites `y` in-place (forcing `S1_INTT_Y`), recomputes `NTT(s2)` on every attempt, and round-trips `s1` via `ST_SG_RESTORE_S1` on every job.
* **Action:**
  1. Track 2-deep issue/done counts in `ctx_sequencer` on vector NTT/INTT loops (`NTT_S1`, `INTT_AS1`, `NTT_Z`, `NTT_T1`, `INTT_W`, `S0_NTT_Y`, `S0_INTT_W`).
  2. Preserve time-domain `y` (or avoid in-place overwrite) to delete `S1_INTT_Y`, and cache NTT-domain `s1`/`s2` in unused `BANK_KEYS` slots during warm-key Sign bursts to eliminate per-attempt `S1_NTT_S2` and `ST_SG_RESTORE_S1`.
* **Expected Impact:** Cuts `ntt_busy` in Sign by `~45%–55%`.

### Rank 3.4: Overlap Disjoint Stages in `KeyGen` and `Verify`
* **Target File:** `rtl/core/ctx_sequencer.sv`
* **Issue:** `KeyGen` and `Verify` execute strictly one engine at a time even when consecutive stages use disjoint engines and disjoint BRAM slices.
* **Action:**
  1. In Cold `KeyGen`, run `ST_KG_EXPAND_S` (`K1`) and `ST_KG_NTT_S1` (`NTT`) concurrently with `ST_KV_EXPAND_A` (`K0`).
  2. In `Verify`, run `ST_VF_SAMPLE_C` (`K1`) $\to$ `ST_VF_NTT_C` (`NTT`) $\to$ `ST_VF_NTT_T1` (`NTT`) concurrently with `ST_VF_MATMUL` (`PWM`).
* **Expected Impact:** Saves `~3,100` cycles on Cold `KeyGen` and `~1,800` cycles on `Verify`.

### Priority 3 Combined Nexys Target Scorecard (`@ 150 MHz`, Same `32` DSPs / `30` BRAMs)
| ML-DSA-65 Operation | Current Measured | Post-Priority 3 Target |
| :--- | :---: | :---: |
| **Warm-$\mathbf{A}$ Sign (5.10-att mean)** | `482.9 us` (`2,071 ops/s`) | **`140–200 us` (`5,000–7,100 ops/s`)** |
| **Warm-$\mathbf{A}$ Verify** | `76.3 us` (`13,110 ops/s`) | **`~30 us` (`~33,000 ops/s`)** |
| **Cold-$\mathbf{A}$ KeyGen** | `156.1 us` (`6,400 ops/s`) | **`~77 us` (`~13,000 ops/s`)** |
| **Warm-$\mathbf{A}$ KeyGen** | `89.2 us` (`11,185 ops/s`) | **`~38 us` (`~26,000 ops/s`)** |

---

## Priority 4 — Clean `NUM_CTX = 2` Enablement on Nexys (Optional Showcase Upgrade)

Only execute after Priorities 1–3 are closed and verified on silicon.

### Rank 4.1: Fix `gen_rho_multi` Directory Contention in `mcsa_core.sv`
* **Target Files:** `rtl/core/mcsa_core.sv` (lines 221–249), `rtl/core/ctx_mem_pool.sv`
* **Issue:** Shared `pool_rho_chk_*` / `pool_rho_upd_*` logic forces `rho_cache_hit = 0` on Context 0 whenever Context 1 is busy and silently drops simultaneous `rho_upd_valid` pulses.
* **Action:** Replace the muxed single-port directory interface with parallel per-context `rho_chk` and `rho_upd` vectors.

### Rank 4.2: Make `P_SEQ[c]` Slice-Local to Eliminate `gen_wide_arb`
* **Target Files:** `rtl/core/mcsa_core.sv`, `rtl/core/ctx_mem_pool.sv`
* **Issue:** Increasing `NUM_CTX` from `1` to `2` bumps `NUM_MEM_PORTS` from `8` to `9`, silently switching `ctx_mem_pool` from the timing-closed `gen_fast8_arb` to the untested `gen_wide_arb` branch.
* **Action:** Wire each `ctx_sequencer[c]` directly as a local port on its own context slice `c` so every slice stays permanently locked at `8` ports for all `NUM_CTX`, and remove `gen_wide_arb`.

### Rank 4.3: Co-Simulate & Bring Up `NUM_CTX = 2` on Nexys A7-100T
* **Target Files:** `rtl/top/mcsa_host_mmio.sv`, `rtl/top/mcsa_nexys_top.sv`, `tb/integration/`
* **Action:** Expose `ctx_id` selection in `mcsa_host_mmio.sv`, add a Cocotb dual-context concurrent interleaving testbench on `mcsa_core.sv`, and close `150 MHz` on `XC7A100T` (`~57` BRAM36 = `42%`, `~36k–38k` LUTs = `57%–60%`).
* **Exit Criteria:** Concurrent dual-context `Sign` + `Verify` / `Mu-Gen` passes bit-exact in Verilator and live on Nexys A7-100T.
