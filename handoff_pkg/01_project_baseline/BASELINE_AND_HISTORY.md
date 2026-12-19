# Package 1 — Project State, Scope & Repo Baseline

## 1. Included Artifacts
- `PROGRESS.md` (from `ops/PROGRESS.md`)
- `STATE.json` (from `ops/STATE.json`)
- `WORK_QUEUE.yaml` (from `ops/WORK_QUEUE.yaml`)
- `CONTROL.json` (from `ops/CONTROL.json`)
- `mcsa_sprint_1_ssot_nexys_a7_100t_poc.md` (from `docs/mcsa_sprint_1_ssot_nexys_a7_100t_poc.md`)
- `sprint_1_showcase_report.md` (from `docs/sprint_1_showcase_report.md`)
- `Makefile` & `check_vivado_signoff.py` (from `ops/check_vivado_signoff.py`)

## 2. Repository Directory Tree (`find rtl tb vivado ops host golden docs -maxdepth 3`)
*Note: There is no `sw/` directory in this repository; host CLI/driver software resides under `host/demo_cli.py`.*

```text
docs/
  mcsa_sprint_1_ssot_nexys_a7_100t_poc.md
  sprint_1_showcase_report.md
golden/
  dump_vectors.py
  fips204_ref.py
  test_fips204_acvp.py
  vectors/acvp/
    ML-DSA-keyGen-FIPS204.json
    ML-DSA-sigGen-FIPS204.json
    ML-DSA-sigVer-FIPS204.json
  vectors/wycheproof/
    mldsa_{44,65,87}_sign_noseed_test.json
    mldsa_{44,65,87}_verify_test.json
  vectors/dumps/ (manifest.json, mldsa44, mldsa65, mldsa87, units)
host/
  demo_cli.py
ops/
  CONTROL.json
  PROGRESS.md
  STATE.json
  WORK_QUEUE.yaml
  check_vivado_signoff.py
  notify.sh
  orchestrator.py (+ .bak, .bak2)
  prompts/{01_implementer.md, 02_verifier_fixer.md, 03_timing_closure.md, 04_handoff_schema.json}
rtl/
  pkg/{mcsa_pkg.sv, poly_mem_if.sv, exec_cmd_if.sv, axi4s_msg_if.sv}
  core/{mcsa_core.sv, ctx_sequencer.sv, ctx_mem_pool.sv, ctx_mem_pool_slice.sv, engine_arbiter.sv}
  math/{ntt_8bfu.sv, ntt_8bfu_bfu.sv, ntt_8bfu_mul_modq.sv, ntt_8bfu_tw_rom.sv, pwm_8lane.sv, pwm_8lane_mul_modq.sv}
  hash/{keccak_f1600.sv, keccak_sponge.sv, mu_gen.sv, mu_gen_standalone.sv, rej_ntt_poly.sv, hash_keccak0.sv, hash_keccak1.sv}
  aux/{packer_8mode.sv, aux_poly_units.sv}
  top/{mcsa_nexys_top.sv, mcsa_wrapper.sv, mcsa_csr_hpm.sv, mcsa_host_mmio.sv, uart_axi_bridge.sv, burst_gen.sv}
tb/
  integration/{test_full_acvp_wycheproof.py, test_1000_job_soak.py}
  unit/{tb_pkg_icd_lint.sv, tb_ctx_mem_pool_4p_wrap.sv, tb_fsm_kv_wrap.sv, test_ntt_8bfu.py, test_pwm_8lane.py, test_keccak_mugen.py, test_samplers.py, test_packer.py, test_aux_poly.py, test_mem_arbiter.py, test_fsm_keygen_verify.py, test_fsm_spec_sign.py, test_uart_csr_burst.py}
vivado/
  build_bitstream.tcl
  program_nexys.tcl
  constraints/nexys_a7_100t.xdc
  build/{post_synth.dcp, post_route.dcp}
  output/mcsa_lite_v2_nexys_a7_100t.bit
```

## 3. Git History (`git log -n 25 --oneline`)
All 5 commits present on `master`:
```text
eee32e5 (HEAD -> master) [auto:T16_BITSTREAM_AND_DEMO_PKG] Programmed Nexys A7-100T via vivado/program_nexys.tcl, implemented --aut
3ca8415 [auto:T15_VIVADO_SYNTH_TIMING] Verified 150 MHz (6.667 ns) XC7A100T-1CSG324C post-route closure (WNS=0.
40ad820 [manual:T13_PERF_AND_SOAK] Option A: lock v2.0-rev1 soak regression bounds
40a8bfa [auto:T01_PKG_ICD] Checkpoint after STATE.json fix
8229884 chore: baseline MCSA-Lite v2.0 autonomous Sprint 1 environment
```

### Summary of Latest `rtl/core/ctx_mem_pool.sv` Post-Edit Changes (T15 Timing Closure)
1. **Split 4-bit chunked round-robin arbiters (`ctx_mem_rr8_split`):** Replaced 3-level winner encoding (`ctx_mem_rr8_id`: `LUT6 -> LUT5 -> MUXF7`) with parallel `win_id_lo` (`req8[3:0]`, `ptr3[2:0]`), `win_id_hi` (`req8[7:4]`, `ptr3[2:0]`), and `win_sel_hi` driving separate 4-to-1 lower/upper bank muxes. Preserves identical cycle-for-cycle arbitration.
2. **Removed redundant `r8_c[i] &` masking on BRAM write enables:** `ctx_mem_pool_slice.sv` already gates BRAM writes with `cs_en`, so removing `r8_c[i] &` from `we_eff_s`, `we_eff_lo_b`, and `we_eff_hi` trimmed 1 LUT level off `WEA` inputs.
3. **Selective synthesis hierarchy unblocking:** Removed `(* keep_hierarchy = "yes" *)` from `ctx_mem_rr5`/`ctx_mem_rr8`/`ctx_mem_rr8_split` instances and pinned `(* dont_touch = "true" *)` onto pointer FFs and chunk outputs (`g5_*`, `win_id_*`, `win_sel_hi_*`), allowing `synth_design` to replicate upstream `max_fanout = 8` slice-valid FFs without dissolving chunk isolation during `opt_design`.

## 4. Team Ownership & Schedule Context
- **Pod Ownership (from `ops/WORK_QUEUE.yaml`):**
  - `T0_ICD`: `T01_PKG_ICD`
  - `T1_MATH`: `T03_NTT_8BFU`, `T04_PWM_8LANE`
  - `T2_HASH`: `T05_KECCAK_MUGEN`, `T06_SAMPLERS`
  - `T3_AUX`: `T07_PACKER_8MODE`, `T08_AUX_POLY_UNITS`
  - `T4_CORE`: `T09_CTX_MEM_AND_ARBITER`, `T10_FSM_KEYGEN_VERIFY`, `T11_FSM_SPEC_SIGN`
  - `T5_BOARD`: `T14_WRAPPER_UART_CSR_HPM`, `T15_VIVADO_SYNTH_TIMING`, `T16_BITSTREAM_AND_DEMO_PKG`
  - `T6_DV`: `T02_GOLDEN_MODEL`, `T12_FULL_CORE_INTEGRATION`, `T13_PERF_AND_SOAK`
- **Status (`ops/STATE.json`, `ops/PROGRESS.md`):** All 16 tasks (`T01`–`T16`) are listed under `completed` in `STATE.json`, including physical Nexys A7-100T programming and live Mode-1/Mode-2 board verification (`T16`). However, `make gate_t13_soak` (`T13_PERF_AND_SOAK`) fails its three ML-DSA-65 SSOT Sec 5.2 mean-latency assertions (`156.25 vs 155.0 us` Cold KeyGen, `76.26 vs 75.0 us` Warm Verify, `504.33 vs 475.0 us` Warm Sign), while all 1,000 soak jobs pass functionally. External calendar dates / days remaining before client PoC review are not stored in the repository.
