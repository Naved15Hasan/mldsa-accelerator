# Package 3 — Multi-Context (`NUM_CTX > 1`) Status Report

## Summary Matrix

| Scope | `NUM_CTX = 1` | `NUM_CTX = 2` | `NUM_CTX = 4` | `NUM_CTX = 8` | Evidence / Source |
|---|---|---|---|---|---|
| `ctx_mem_pool` + `ctx_mem_pool_slice` RTL & Arbitration | Functionally Verified | **Functionally Verified** (`4` ports, BRAM isolation, concurrent R/W & `rho_tag` hit/miss) | Supported structurally (`CTX_W=2`) | Supported structurally (`CTX_W=3`) | `tb/unit/test_mem_arbiter.py`, `tb/unit/tb_ctx_mem_pool_4p_wrap.sv`, `logs/gate_T09_CTX_MEM_AND_ARBITER.log` |
| `engine_arbiter` RTL | Functionally Verified (`1x1` wire pass-through) | Supported structurally | **Functionally Verified** (`NUM_CTX=4, NUM_ENG=3` multi-context OOO dispatch & contention) | Supported structurally | `tb/unit/test_mem_arbiter.py`, `logs/gate_T09_CTX_MEM_AND_ARBITER.log` |
| Full `mcsa_core` (`NUM_CTX > 1`) | **Functionally Verified** (ACVP, Wycheproof, 1k soak) + FPGA Bitstream | **Verilator `-Wall` Lint Only** (not co-simulated) | Not parameterized in lint/sim tests | **Verilator `-Wall` Lint Only** (not co-simulated) | `tb/integration/test_full_acvp_wycheproof.py`, `tb/integration/test_1000_job_soak.py` |
| Board Wrapper (`mcsa_nexys_top` / `mcsa_host_mmio`) | **Functionally Verified & Live on Nexys A7-100T** | Hard-tied `'0` on `ctx_id` (`mcsa_host_mmio.sv` lines 131–135) | — | — | `rtl/top/mcsa_host_mmio.sv`, `rtl/top/mcsa_nexys_top.sv` |

## Known Details & Blockers for Multi-Context Bring-Up (ZCU102 Next Phase)
1. **Verified Multi-Context Components:** `make gate_t09_mem_arb` (`4/4` tests passed after the final `ctx_mem_pool.sv` timing edit) explicitly tests `ctx_mem_pool` with `NUM_CTX=2, NUM_PORTS=4` (checking context sandboxing `{ctx_id, local_addr}` and per-context `rho_tag` caching) and `engine_arbiter` with `NUM_CTX=4, NUM_ENG=3`.
2. **Lint-Only Full Core (`NUM_CTX=2, 8`):** Both `test_full_acvp_wycheproof.py` (`gate_t12_acvp_full`) and `test_1000_job_soak.py` (`gate_t13_soak`) elaborate `mcsa_core` under `verilator --lint-only -Wall -Wno-DECLFILENAME` with `-GNUM_CTX=2` and `-GNUM_CTX=8`, confirming zero width/elaboration warnings.
3. **Current Multi-Context Gap (`mcsa_core` + Wrapper):**
   - No Cocotb simulation testbench currently drives concurrent `job_valid[1:0]` / multi-context interleaving on full `mcsa_core` (`NUM_CTX=2` or `8`).
   - In `rtl/top/mcsa_host_mmio.sv`, `host_mem_ctx_id`, `s_axis_ctx_id`, `pack_cmd_ctx_id`, `host_aux_cmd_ctx_id`, and `host_k1_cmd_ctx_id` are tied to `'0` for Sprint 1 `NUM_CTX=1`.
   - `rtl/core/mcsa_core.sv` (`gen_rho_multi`, lines 221–250) selects `pool_rho_chk_*` using a combinational loop over `!job_ready[c]`; under multi-context concurrent `ST_KV_CHECK_RHO` launches, priority/arbiter serialization on the `rho` directory should be verified by simulation.
   - Resource scaling note: `XC7A100T-1CSG324C` has `135` BRAM36 (`27 BRAM36/ctx` + `3` NTT ROM = `57` BRAM36 for 2 contexts would fit BRAM, **but** per-context LUTs in `u_aux`/`u_seq`/`u_mem_pool` target ZCU102 rather than `XC7A100T`'s `63,400` LUT budget).
