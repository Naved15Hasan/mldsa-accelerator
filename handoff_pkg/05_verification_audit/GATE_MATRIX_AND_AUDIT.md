# Package 5 — Verification Coverage & Code Quality Audit

## 1. Complete Gate Matrix (`gate_t01` through `gate_t16`)

| Gate (`Makefile`) | Task ID | Scope | Last Log Date / Commit | Measured Runtime | Re-run After Final `ctx_mem_pool.sv` Edit? |
|---|---|---|---|---|---|
| `gate_t01_pkg_icd` | `T01_PKG_ICD` | Verilator `-Wall` lint on `mcsa_pkg.sv`, `*_if.sv`, `tb_pkg_icd_lint.sv` | Dec 16 07:54 (`40a8bfa`) | `< 1s` (`agy` 27s) | **No** (unchanged since Dec 16) |
| `gate_t02_golden` | `T02_GOLDEN_MODEL` | Pytest ACVP reference (`test_fips204_acvp.py`) + hex dump generation | Dec 16 08:13 (pre-`3ca8415`) | `~17m` total (`agy`) | **No** (Python golden model) |
| `gate_t03_ntt` | `T03_NTT_8BFU` | `ntt_8bfu` Verilator lint + Cocotb `test_ntt_8bfu.py` (`2 passed`) | Dec 16 08:24 | `2.57s` | **No** (module unchanged) |
| `gate_t04_pwm` | `T04_PWM_8LANE` | `pwm_8lane` Verilator lint + Cocotb `test_pwm_8lane.py` (`3 passed`) | Dec 16 08:53 | `3.23s` | **No** (module unchanged) |
| `gate_t05_keccak` | `T05_KECCAK_MUGEN` | `keccak*` / `mu_gen*` lint + `test_keccak_mugen.py` (`3 passed`) | Dec 16 09:03 | `4.98s` | **No** (module unchanged) |
| `gate_t06_samplers` | `T06_SAMPLERS` | `hash_keccak0/1` lint + `test_samplers.py` (`3 passed`) | Dec 16 09:12 | `5.36s` | **No** (module unchanged) |
| `gate_t07_packer` | `T07_PACKER_8MODE` | `packer_8mode` lint + `test_packer.py` (`2 passed`) | Dec 16 09:51 | `3.54s` | **No** (module unchanged) |
| `gate_t08_aux` | `T08_AUX_POLY_UNITS` | `aux_poly_units` lint + `test_aux_poly.py` (`2 passed`) | Dec 16 09:58 | `4.59s` | **No** (module unchanged) |
| `gate_t09_mem_arb` | `T09_CTX_MEM_AND_ARBITER` | `ctx_mem_pool*` & `engine_arbiter` lint + `test_mem_arbiter.py` (`4 passed`) | Dec 18 (`gate_t09` manual re-run) | `25.31s` (`Dec 18` run) | **Yes — PASS** (+ 14,336-vec Python check) |
| `gate_t10_fsm_kv` | `T10_FSM_KEYGEN_VERIFY` | `ctx_sequencer` KeyGen/Verify lint + `test_fsm_keygen_verify.py` (`2 passed`) | Dec 18 (`gate_t10` manual re-run) | `47.18s` (`Dec 18` run) | **Yes — PASS** |
| `gate_t11_fsm_sign` | `T11_FSM_SPEC_SIGN` | `ctx_sequencer` Speculative Sign lint + `test_fsm_spec_sign.py` (`2 passed`) | Dec 18 (`gate_t11` manual re-run) | `107.43s` (`Dec 18` run) | **Yes — PASS** |
| `gate_t12_acvp_full` | `T12_FULL_CORE_INTEGRATION` | `mcsa_core` lint (`NUM_CTX=1,2,8`) + 1,466 ACVP & Wycheproof vectors (`2 passed`) | Dec 18 (`gate_t12` manual re-run) | `275.48s` (`Dec 18` run) | **Yes — PASS** |
| `gate_t13_soak` | `T13_PERF_AND_SOAK` | 1,000-job randomized Warm/Cold-A soak + latency targets (`test_1000_job_soak.py`) | Dec 18 23:23 (`Dec 16` in `gate_T13*`) | `134.21s` (`2m15s`) | **Yes — 1000/1000 Functional PASS; FAIL on 3 ML-DSA-65 latency assertions** (`156.25>155us`, `76.26>75us`, `504.33>475us`) |
| `gate_t14_wrapper` | `T14_WRAPPER_UART_CSR_HPM` | `mcsa_nexys_top` / `mcsa_wrapper` lint + `test_uart_csr_burst.py` (`1 passed`) | Dec 18 (`gate_t14` manual re-run) | `15.69s` (`Dec 18` run) | **Yes — PASS** |
| `gate_t15_vivado_150mhz` | `T15_VIVADO_SYNTH_TIMING` | Full Vivado synth/impl/bitstream + `check_vivado_signoff.py` | Dec 19 01:46 (`3ca8415`) | `~6m19s` (`23:30` run) | **Yes — PASS** (`WNS=+0.008 ns`, `TNS=0`, `33809` LUTs) |
| `gate_t16_release` | `T16_BITSTREAM_AND_DEMO_PKG` | Program Nexys A7-100T + `demo_cli.py --self-test` + `--live-board` Mode-1/Mode-2 | Dec 19 01:55 (`eee32e5`) | `< 1m` | **Yes — PASS** (on-board Mode-1 ACVP + Mode-2 10k bursts) |

*(Note: Automated `logs/gate_T01..T14.log` files preserve their Dec 16 timestamps from the initial orchestrator pass; gates `t09`–`t14` were manually re-run after editing `ctx_mem_pool.sv`.)*

---

## 2. Integration Test Scope (`tb/integration/test_full_acvp_wycheproof.py`)

**Total Official Vectors Exercised:** `1,466` vectors (`615` NIST ACVP FIPS 204 + `851` C2SP Wycheproof), **0 failures** across all 21 Verilator/Cocotb shards, plus `cocotb_warm_a_chain_and_spec_sign`.

- **Hedged vs. Deterministic Signing:**
  - ACVP `ML-DSA-sigGen-FIPS204.json`: `180` deterministic + `180` hedged (`360` total across `-44/-65/-87`).
  - Wycheproof `sign_noseed_test`: `220` vectors across `-44/-65/-87` mixing deterministic (`"rnd" not in tc`) and randomized/hedged (`"rnd" in tc`, `"Randomized"` flag).
- **`ExternalMu` vs. Raw / PreHash / Internal Messages & Length Bounds:**
  - ACVP `sigGen` (`360`): `90` `externalMu=True`, `90` `preHash`, `180` `signatureInterface=internal`; `msg` lengths **`1 B` to `8,192 B`**.
  - ACVP `sigVer` (`180`): `45` `externalMu=True`, `45` `preHash`, `90` `signatureInterface=internal`; `msg` lengths **`1 B` to `8,192 B`**.
  - Wycheproof `verify_test` (`631`): `msg` lengths **`0 B` to `47 B`**; `sign_noseed_test` (`220`): `msg` lengths **`11 B` to `32 B`**.
  - *Implementation detail (`hw_sign`/`hw_verify` lines 668–723):* `pure external` streams `ctx + msg` directly into `hash_keccak0` (`mu_gen`, `ext_mu_mode=0`); `preHash` (`build_prehash_m_prime`), `internal` (`compute_mu`), and input length checks (`len(ctx) > 255`, `len(pk)`, `len(sig)`, `len(sk)`) are handled/checked by the Python driver before launching `OP_SIGN`/`OP_VERIFY` with `ext_mu=1`.
- **Non-Empty `ctx` Strings:**
  - Exercised in **`167`** ACVP `sigGen` vectors (`1 B .. 255 B`), **`83`** ACVP `sigVer` vectors (`1 B .. 255 B`), plus Wycheproof `verify_test`/`sign_noseed_test` (`0 B .. 256 B`, testing both valid non-empty `ctx` and invalid `256 B` rejection), and `ctx = b"mcsa-t12"` in `cocotb_warm_a_chain_and_spec_sign`.
- **Warm-$\mathbf{A}$ $\rho$-Hit and $\rho$-Miss Transitions:**
  - `cocotb_acvp_keygen_all` runs Cold KeyGen (`cache_hit == 0`) followed immediately by Warm KeyGen repeat (`cache_hit == 1`) on all 3 levels (`-44/-65/-87`), then switches keys (`rho`-miss).
  - `cocotb_warm_a_chain_and_spec_sign` runs Cold KeyGen (`hit=0`) -> Warm Sign (`hit=1`, speculative multi-attempt) -> second Warm Sign (`hit=1`, verifying `ST_SG_RESTORE_S1` preserved `BANK_KEYS`) -> two Warm Verifies (`hit=1`).
  - Both ACVP suites (`sigGen`/`sigVer`) switch keys across testGroups (`rho`-miss); `test_1000_job_soak.py` covers `723` Warm-A and `277` Cold-A randomized transitions.
- **Invalid/Malformed Wycheproof Signatures & Boundary `MakeHint` Cases:**
  - Wycheproof `verify_test` (`631` vectors across `-44/-65/-87`): includes `InvalidHintsEncoding` (verified in real RTL `AUX_OP_HINT_UNPACK`), `InfinityNormViolation` (real RTL `AUX_OP_NORM_Z`), `ModifiedSignature`, `InvalidSignature`, `ZeroPublicKey`, `MissingReduction` (`-87`), `BoundaryCondition`, `ManySteps`, `InvalidContext`, `IncorrectPublicKeyLength`, `IncorrectSignatureLength`.
  - Wycheproof `sign_noseed_test` (`220` vectors across `-44/-65/-87`): includes `InvalidPrivateKey` (verified in real RTL `packer_8mode` `strict=1`), `InvalidContext`, `IncorrectPrivateKeyLength`, `Internal`, `ManySteps`, `BoundaryCondition`, `Randomized`.

---

## 3. Lint & Technical Debt Inventory
Full output saved in [`rtl_lint_tech_debt.txt`](./rtl_lint_tech_debt.txt).
- **`TODO` / `FIXME` / `HACK` / `XXX` in `rtl/`:** **`0` matches**.
- **Verilator pragmas (`53` lines total):**
  - `51`x `/* verilator lint_off UNUSED */` (explicitly sinking unused struct/bus fields or MSBs across `rtl/` so `verilator --lint-only -Wall -Wno-DECLFILENAME` passes with zero warnings).
  - `2`x `/* verilator lint_off WIDTH */` inside `rtl/core/engine_arbiter.sv` (lines `141`, `160`).
