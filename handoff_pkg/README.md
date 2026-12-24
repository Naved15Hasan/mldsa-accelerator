# MCSA-Lite v2.0 — Complete Diagnostic Handoff Package Index

> **Frozen Sprint 1 snapshot (reports and analysis only).** Source-code copies that used to live here
> (`02_rtl_and_specs/rtl/`, `Makefile`, Tcl/XDC, tests, `demo_cli.py`, `mcsa_lite_v2_handoff.zip`) were removed
> because they drifted from the live tree. The exact sources these reports describe are at git tag
> **`sprint1-baseline`** (`git checkout sprint1-baseline`); current sources live in `rtl/`, `tb/`, `vivado/`, `host/`.


This archive bundles all requested **Diagnostic Packages 1–6** (including freshly extracted Vivado post-route reports from `vivado/build/post_route.dcp` and cycle-accurate Verilator/C++ profiling traces + 1,000-job HPM telemetry).

## Quick Map to Batches A / B / C & Packages 1–6

- **`01_project_baseline/` (Package 1 / Batch A):**
  - `PROGRESS.md`, `STATE.json`, `WORK_QUEUE.yaml`, `CONTROL.json`
  - `mcsa_sprint_1_ssot_nexys_a7_100t_poc.md`, `sprint_1_showcase_report.md`
  - `Makefile`, `check_vivado_signoff.py`
  - `BASELINE_AND_HISTORY.md` (repo tree noting absence of `sw/`, 5-commit `git log`, `ctx_mem_pool.sv` post-edit diff summary, team ownership & status)
- **`02_rtl_and_specs/` (Package 2 / Batch A + B):**
  - `DATAPATH_ENGINE_FACT_SHEET.md` (verified RTL metrics for `ntt_8bfu`, `pwm_8lane`, `hash_keccak0/1`, `packer_8mode`, `aux_poly_units`, and 4-slice `ctx_mem_pool` arbitration map)
  - RTL sources: see tag `sprint1-baseline` (`rtl/`)
- **`03_cycle_and_soak_profiling/` (Package 3 / Batch A):**
  - `single_op_traces_mldsa65.md` + `single_op_jobs.jsonl` + `single_op_transitions.csv` (real Verilator cycle-by-cycle traces & HPM dumps for ML-DSA-65 KeyGen Cold/Warm, Verify Cold/Warm, Sign Warm `tcId=31`)
  - `SOAK_1000_AND_HPM_SUMMARY.md` + `soak_1000_hpm_full.json` (real 1,000-job `SOAK_SEED=20261216` replay with per-job HPM active/stall/abort counters, message/ctx/ext_mu/hedged distributions, and per-bucket mean `kappa`)
  - `t13_soak_report.json`, `test_1000_job_soak.py`
  - `MULTI_CONTEXT_STATUS.md` (`NUM_CTX=2,4,8` functional vs lint coverage)
- **`04_vivado_reports/` (Package 4 / Batch C):**
  - `VIVADO_IMPLEMENTATION_SUMMARY.md` (Timing/Clock Summary, Top 15 Setup, Top 10 Hold, Top 5 `async_default`, Constraints/Tcl settings, Methodology/DRC/Control Sets/High-Fanout/Congestion, Power)
  - Raw reports extracted from `vivado/build/post_route.dcp`: `post_route_timing_top15.rpt`, `post_route_methodology.rpt`, `post_route_drc.rpt`, `post_route_control_sets.rpt`, `post_route_high_fanout_nets.rpt`, `post_route_power.rpt`, `post_route_congestion.rpt`, `post_route_util_hier3.rpt`
  - Authoritative build artifacts: `post_route_timing.rpt`, `post_route_util.rpt`, `nexys_a7_100t.xdc`, `build_bitstream.tcl`, `program_nexys.tcl`
- **`05_verification_audit/` (Package 5 / Batch C):**
  - `GATE_MATRIX_AND_AUDIT.md` (`gate_t01`–`gate_t16` matrix, `test_full_acvp_wycheproof.py` coverage audit, lint/tech-debt inventory)
  - `rtl_lint_tech_debt.txt`, `test_full_acvp_wycheproof.py`, `gate_logs/`
- **`06_board_and_wrapper/` (Package 6 / Batch B + C):**
  - `BOARD_AND_WRAPPER_SPEC.md` (live Nexys A7-100T bring-up results, CSR `0x0000..0x003C` + `0x1000..0x10A4` maps, 3 Mbps UART-AXI protocol, `burst_gen` FSM, and `host/demo_cli.py` summary)
  - `vivado_program.log`, `gate_T16_BITSTREAM_AND_DEMO_PKG.log`, `t16_live_telemetry.json`, `demo_cli.py`
