# Package 4 — Vivado Physical Implementation, Timing & Power Summary

Generated from the final routed checkpoint [`vivado/build/post_route.dcp`](../../vivado/build/post_route.dcp) (Vivado v2024.2, `xc7a100tcsg324-1`).

---

## 1. Design Timing Summary & Clock Summary
From `post_route_timing_top15.rpt` (identical summary metrics to `logs/post_route_timing.rpt`):

| Clock / Path Group | Period (ns) | Freq (MHz) | WNS (ns) | TNS (ns) | Failing EP / Total EP | WHS (ns) | THS (ns) | WPWS (ns) | TPWS (ns) | Total Clock EP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `clk_150m_unbuf` (Intra) | `6.667` | `150.000` | `+0.008` | `0.000` | `0 / 59,377` | `+0.010` | `0.000` | `+2.083` | `0.000` | `26,372` |
| `**async_default**` | `6.667` | `150.000` | `+0.142` | `0.000` | `0 / 17,212` | `+0.496` | `0.000` | — | — | — |
| `sys_clk_pin` (`clk_100m`) | `10.000` | `100.000` | — | — | — | — | — | `+3.000` | `0.000` | `1` |
| `clk_fb` | `10.000` | `100.000` | — | — | — | — | — | `+8.751` | `0.000` | `2` |

`check_timing`: `0` `no_clock`, `0` `constant_clock`, `0` `unconstrained_internal_endpoints`, `2` `no_input_delay` (`uart_rx`, `rst_n`), `4` `no_output_delay` (`uart_tx`, `led[*]`).

---

## 2. Top 15 Worst Setup Paths (`clk_150m_unbuf`)

| # | Slack | Logic Levels | Data Path Delay (Logic / Route) | Source -> Destination |
|---:|---:|---|---:|---|
| 1 | `+0.008 ns` | `4` (`LUT3=1 LUT5=2 LUT6=1`) | `5.955 ns` (`1.244` / `4.711`) | `u_host_mmio/host_mem_slice_vld_q_reg[1]_rep__10/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_yw_reg_2/DIADI[3]` |
| 2 | `+0.017 ns` | `5` (`LUT2=1 LUT5=2 LUT6=2`) | `6.500 ns` (`1.773` / `4.727`) | `u_core/u_k0/u_rej_ntt_poly/FSM_sequential_state_q_reg[0]/C` -> `u_core/u_k0/u_rej_ntt_poly/sbuf_q_reg[77]/D` |
| 3 | `+0.054 ns` | `5` (`LUT3=2 LUT5=1 LUT6=2`) | `6.463 ns` (`1.076` / `5.387`) | `u_core/gen_seq[0].u_seq/s0_state_q_reg[1]/C` -> `u_core/u_k1/is_lvl44_q_reg_rep__47/D` |
| 4 | `+0.065 ns` | `3` (`LUT4=1 LUT5=1 MUXF7=1`) | `5.618 ns` (`1.270` / `4.348`) | `u_core/u_aux/req_slice_vld_q_reg[3]/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_ksm_lo_reg_2/DIPADIP[1]` |
| 5 | `+0.072 ns` | `4` (`LUT3=1 LUT5=2 LUT6=1`) | `5.942 ns` (`1.244` / `4.698`) | `u_host_mmio/host_mem_slice_vld_q_reg[1]_rep__10/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_yw_reg_1/DIADI[18]` |
| 6 | `+0.088 ns` | `4` (`LUT3=1 LUT5=2 LUT6=1`) | `5.926 ns` (`1.244` / `4.682`) | `u_host_mmio/host_mem_slice_vld_q_reg[1]_rep__10/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_yw_reg_1/DIADI[23]` |
| 7 | `+0.120 ns` | `4` (`LUT5=2 LUT6=2`) | `5.841 ns` (`1.014` / `4.827`) | `u_host_mmio/host_mem_slice_vld_q_reg[1]_rep__7/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_yw_reg_2/DIADI[1]` |
| 8 | `+0.121 ns` | `3` (`LUT4=1 LUT5=1 MUXF7=1`) | `5.563 ns` (`1.270` / `4.293`) | `u_core/u_aux/req_slice_vld_q_reg[3]/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_ksm_lo_reg_2/DIADI[11]` |
| 9 | `+0.136 ns` | `6` (`LUT2=2 LUT3=1 LUT4=2 LUT6=1`) | `6.352 ns` (`1.490` / `4.862`) | `u_core/u_aux/req_slice_vld_q_reg[3]/C` -> `u_core/u_ntt/store_ptr_reg/D` |
| 10 | `+0.137 ns` | `5` (`LUT3=2 LUT5=1 LUT6=2`) | `6.412 ns` (`1.076` / `5.336`) | `u_core/gen_seq[0].u_seq/s0_state_q_reg[1]/C` -> `u_core/u_k1/is_lvl44_q_reg_rep__44/D` |
| 11 | `+0.145 ns` | `6` (`LUT2=2 LUT3=1 LUT4=2 LUT6=1`) | `6.357 ns` (`1.490` / `4.867`) | `u_core/u_aux/req_slice_vld_q_reg[3]/C` -> `u_core/u_ntt/store_ptr_reg_rep__12/D` |
| 12 | `+0.146 ns` | `5` (`LUT3=2 LUT5=1 LUT6=2`) | `6.388 ns` (`1.076` / `5.312`) | `u_core/gen_seq[0].u_seq/s0_state_q_reg[1]/C` -> `u_core/u_k1/is_lvl44_q_reg_rep__45/D` |
| 13 | `+0.148 ns` | `6` (`LUT2=2 LUT3=1 LUT4=2 LUT6=1`) | `6.352 ns` (`1.490` / `4.862`) | `u_core/u_aux/req_slice_vld_q_reg[3]/C` -> `u_core/u_ntt/store_ptr_reg_rep__16/D` |
| 14 | `+0.153 ns` | `4` (`LUT3=1 LUT5=2 LUT6=1`) | `5.716 ns` (`1.244` / `4.472`) | `u_host_mmio/host_mem_slice_vld_q_reg[1]_rep__10/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_yw_reg_0/DIADI[11]` |
| 15 | `+0.158 ns` | `4` (`LUT5=3 LUT6=1`) | `5.716 ns` (`0.952` / `4.764`) | `u_core/u_packer/req_slice_vld_q_reg[2]_rep__7/C` -> `u_core/u_mem_pool/gen_ctx_slice[0].u_slice/ram_ww_reg_0/DIADI[14]` |

## 3. Top 10 Worst Hold Paths (`clk_150m_unbuf`)

| # | Slack | Logic Levels | Data Path Delay (Logic / Route) | Source -> Destination |
|---:|---:|---|---:|---|
| 1 | `+0.010 ns` | `0` | `0.339 ns` (`0.141` / `0.198`) | `u_core/u_ntt/pipe_slot_reg_c_4/C` -> `u_core/u_ntt/pipe_slot_reg_c_5/D` |
| 2 | `+0.025 ns` | `0` | `0.401 ns` (`0.164` / `0.237`) | `u_core/u_ntt/exec_stage_reg[0]_replica_4/C` -> `u_core/u_ntt/pipe_s_reg[5][0]_srl6_.../D` |
| 3 | `+0.033 ns` | `1` (`LUT5=1`) | `0.463 ns` (`0.226` / `0.237`) | `u_core/u_aux/wr2_buf_reg[75]/C` -> `u_core/u_aux/req_wdata_q_reg[75]/D` |
| 4 | `+0.036 ns` | `1` (`LUT2=1`) | `0.393 ns` (`0.186` / `0.207`) | `u_core/u_mem_pool/s2_rdata_q_reg[0][63]/C` -> `u_host_mmio/mem_rdata_q_reg[63]/D` |
| 5 | `+0.039 ns` | `1` (`LUT3=1`) | `0.348 ns` (`0.189` / `0.159`) | `u_core/u_aux/gen_aux_lane[3].s1b_d65_q1_reg[3]/C` -> `u_core/u_aux/gen_aux_lane[3].s2_q1_reg[3]/D` |
| 6 | `+0.040 ns` | `0` | `0.355 ns` (`0.164` / `0.191`) | `u_core/u_mem_pool/s2_rdata_q_reg[7][122]/C` -> `u_core/u_packer/prefetch_word_reg[122]/D` |
| 7 | `+0.042 ns` | `0` | `0.380 ns` (`0.141` / `0.239`) | `u_core/u_mem_pool/s2_rdata_q_reg[7][42]/C` -> `u_core/u_packer/prefetch_word_reg[42]/D` |
| 8 | `+0.043 ns` | `0` | `0.401 ns` (`0.128` / `0.273`) | `u_core/u_ntt/st_pack_d4_reg[158]/C` -> `u_core/u_ntt/out_fifo_reg_0_15_156_161/RAMB/I` |
| 9 | `+0.045 ns` | `0` | `0.434 ns` (`0.164` / `0.270`) | `u_core/u_mem_pool/s2_rdata_q_reg[3][133]/C` -> `u_core/u_pwm/buf_dst_reg_0_31_132_137/RAMA_D1/I` |
| 10 | `+0.049 ns` | `0` | `0.436 ns` (`0.164` / `0.272`) | `u_core/u_mem_pool/s2_rdata_q_reg[3][97]/C` -> `u_core/u_pwm/buf_dst_reg_0_31_96_101/RAMA_D1/I` |

## 4. Top 5 `**async_default**` Paths (Recovery Setup + Removal Hold)

**Setup (`**async_default**`, `17,212` endpoints):**
1. `+0.142 ns`, `LL=1 (LUT1)`, DP=`6.102 ns` (`0.580`/`5.522`): `u_core/gen_pipe_rst.rst_ntt_n_q_reg/C` -> `u_core/u_ntt/gen_bfu[7].u_bfu/u_out_r_reg[12]/CLR`
2. `+0.142 ns`, `LL=1 (LUT1)`, DP=`6.102 ns` (`0.580`/`5.522`): `u_core/gen_pipe_rst.rst_ntt_n_q_reg/C` -> `u_core/u_ntt/gen_bfu[7].u_bfu/u_out_r_reg[14]/CLR`
3. `+0.146 ns`, `LL=1 (LUT1)`, DP=`6.103 ns` (`0.580`/`5.523`): `u_core/gen_pipe_rst.rst_ntt_n_q_reg/C` -> `u_core/u_ntt/gen_bfu[0].u_bfu/u_pipe2q_reg[4][16]/CLR`
4. `+0.146 ns`, `LL=1 (LUT1)`, DP=`6.103 ns` (`0.580`/`5.523`): `u_core/gen_pipe_rst.rst_ntt_n_q_reg/C` -> `u_core/u_ntt/gen_bfu[0].u_bfu/u_pipe2q_reg[4][17]/CLR`
5. `+0.146 ns`, `LL=1 (LUT1)`, DP=`6.103 ns` (`0.580`/`5.523`): `u_core/gen_pipe_rst.rst_ntt_n_q_reg/C` -> `u_core/u_ntt/gen_bfu[0].u_bfu/u_pipe2q_reg[4][4]/CLR`

**Hold (`**async_default**`):**
1–4. `+0.496 ns`, `LL=1 (LUT1)`, DP=`0.465 ns`: `u_core/gen_pipe_rst.rst_k0_n_q_reg/C` -> `u_core/u_k0/u_k0_sponge/k_xor_lane_oh_q_reg[16..19]/CLR`
5. `+0.518 ns`, `LL=1 (LUT1)`, DP=`0.704 ns`: `u_core/gen_pipe_rst.rst_k1_n_q_reg/C` -> `u_core/u_k1/nonce_q_reg[15]/CLR`

---

## 5. Constraints & Build Directives
- **XDC (`nexys_a7_100t.xdc`):** `sys_clk_pin` (`clk_100m`, `10.000 ns`, pin `E3`), MMCM inside `mcsa_nexys_top` generates `150.000 MHz` (`6.667 ns`) `clk_sys`; `set_false_path` applied strictly to external `rst_n` input, `uart_rx`/`uart_tx`, and `led[*]`.
- **Tcl Strategy (`build_bitstream.tcl`):** Non-project batch flow:
  - `synth_design -top mcsa_nexys_top -part xc7a100tcsg324-1 -flatten_hierarchy rebuilt -global_retiming on`
  - `opt_design -directive Explore`
  - `place_design -directive Explore`
  - `phys_opt_design -directive AggressiveExplore`
  - `route_design -directive Explore`
  - Conditional post-route `phys_opt_design -directive Explore` + `route_design -directive Explore` if `WNS < 0.0` (skipped on final build since `WNS = +0.008 ns`).

---

## 6. Methodology, DRC, Control Sets, High Fanout & Congestion
- **Methodology (`post_route_methodology.rpt`):** `32` warnings (`0` critical/errors):
  - `SYNTH-6` (`31` warnings): `ram_ksm_*`, `ram_mata*`, `ram_ww*`, `ram_yw*`, `ntt_8bfu_tw_rom` without Vivado-merged BRAM output register (intentional: Stage-2 `s2_rdata_q` FF lives outside BRAM in `ctx_mem_pool` to multiplex slices before consumers).
  - `ULMTCS-1` (`1` warning): Total control sets `1,259` (vs `393` minimum; `851` from `max_fanout` synth replication, `15` from `phys_opt`).
- **DRC (`post_route_drc.rpt`):** `0` errors (`157` warnings + `32` `AVAL-4` DSP advisories: `PDRC-132..146` LUT5/6 pair notices, `RBOR-1` x3 for TW ROM, `REQP-1839/1840` RAMB async control advisories, `RTSTAT-10` x1).
- **Congestion (`post_route_congestion.rpt`):** `* No congestion windows are found above level 5` (both placer & router).
- **Top Control Sets (`post_route_control_sets.rpt`, total `1,259`):** Top load sets are CE-less/CE-gated async-reset domains driven by replicated reset nets (`(no CE, rst_pwm_n_q)` `1,445` loads, `(no CE, rst_ntt_n_q)` `651` loads, `rst_ntt_n_q_reg_repN_*` `244–430` loads, `rst_k1_n_q` `414`, `rst_k0_n_q` `412`, `u_aux/i___13_n_0` `333`). Full top-10+ list is in `post_route_control_sets.rpt`.
- **High-Fanout Nets (`post_route_high_fanout_nets.rpt`, Top 15):** Full table saved in `post_route_high_fanout_nets.rpt`; largest nets are synchronous local reset trees (`u_core/u_aux/i___13_n_0` `fo=3,546` slack `+0.542 ns`, `rst_k0_n_q` `fo=1,918`, `rst_pwm_n_q` `fo=1,898`, `u_host_mmio/rst_sync2_reg` `fo=1,836`, `u_core/u_k0/sp_start` `fo=1,753` slack `+0.261 ns`, `rst_k1_n_q` `fo=1,658`, `rst_ntt_n_q` `fo=1,530` slack `+0.142 ns`).

---

## 7. Post-Route Power (`post_route_power.rpt`, Vector-less Typical)
- **Total On-Chip Power:** **`1.740 W`** — **Dynamic:** `1.635 W` (`94.0%`), **Device Static:** `0.105 W` (`6.0%`), Junction Temp `32.9 °C` (`ThetaJA = 4.6 °C/W`).
- **By Resource:** Signals `0.754 W`, Slice Logic `0.491 W`, Clocks `0.132 W`, MMCM `0.117 W`, BRAM `0.092 W`, DSP48E1 `0.045 W`, I/O `0.004 W`.
- **By Hierarchy (`Dynamic` = `1.635 W`):**
  - `u_core`: `1.495 W` (`u_ntt` `0.536 W`, `u_k0` `0.300 W`, `u_k1` `0.256 W`, `u_pwm` `0.186 W`, `u_mem_pool` `0.171 W`, `u_aux` `0.033 W`, `u_packer` `0.011 W`, `gen_seq[0].u_seq` `0.004 W`)
  - Wrapper/MMIO/Bridge/Burst: `u_host_mmio` `0.012 W`, `u_csr_hpm` `0.004 W`, `u_uart_axi_bridge` `0.002 W`, `u_burst_gen` `0.001 W`.
