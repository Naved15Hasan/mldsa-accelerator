# Package 6 — Board Bring-Up, Wrapper Architecture & Host CLI Spec

## 1. Physical Hardware Bring-Up Status (Digilent Nexys A7-100T)
- **Status:** **Programmed & Verified Live (`PASS`)** on `xc7a100t_0` (`T16_BITSTREAM_AND_DEMO_PKG`, commit `eee32e5`).
- **Programming (`logs/vivado_program.log`, `vivado/program_nexys.tcl`):**
  - JTAG Target: `localhost:3121/xilinx_tcf/Digilent/210292B9CCC2A` (`xc7a100t_0`)
  - Result: `End of startup status: HIGH`, `SUCCESS: Programmed xc7a100t_0 with .../mcsa_lite_v2_nexys_a7_100t.bit` (`3,825,899` bytes).
- **Live USB-UART Connection:** Auto-detected `/dev/ttyUSB1` (`FT2232HQ`, `VID:PID=0403:6010`, `SER=210292B9CCC2A`) at **`3,000,000` bps (`8N1`)**.
- **Mode-1 Live ACVP Verification (`logs/t16_live_telemetry.json`, `docs/sprint_1_showcase_report.md`):**
  - KeyGen (`-44` `tcId=1`: `13,657` cyc / `91.05 us`; `-65` `tcId=26`: `23,408` cyc / `156.05 us`; `-87` `tcId=51`: `37,947` cyc / `252.98 us`) — `pk`, `sk`, and Warm-A `rho_tag` hit all verified exact.
  - SigGen (`-44` `tcId=1`: `40,218` cyc / `kappa=8`; `-65` `tcId=31`: `61,734` cyc / `kappa=10`; `-87` `tcId=61`: `249,345` cyc / `kappa=84`) — exact match.
  - SigVer (`-44/-65/-87`, `6/6` positive & negative vectors) — exact match.
- **Mode-2 10,000-Job On-Board Hardware Burst Telemetry (`ML-DSA-65 Warm-A`, `ext_mu=True`):**
  - **SIGN (`10,000` jobs):** `total_cyc = 541,787,556` (`361.19 us/job`, `2,768.6 ops/s`), `ntt_busy = 242,260,008` (`44.71%`), `pwm_busy = 175,580,000` (`32.41%`), `spec_hits = 20,000` (`2` per job).
  - **VERIFY (`10,000` jobs):** `total_cyc = 114,420,000` (`76.28 us/job`, `13,109.6 ops/s`), `ntt_busy = 38,340,000` (`33.51%`), `pwm_busy = 44,160,000` (`38.59%`), `spec_hits = 0`.

---

## 2. Wrapper & Host Interface Architecture

### 2.1 Top-Level Hierarchy (`rtl/top/mcsa_nexys_top.sv`, `mcsa_wrapper.sv`)
- `mcsa_nexys_top`: `MMCME2_BASE` + `BUFG` generates `150.0 MHz` `clk_sys` from `100 MHz` external `clk_100m` (`CLFBOUT_MULT_F=12.0`, `CLKOUT0_DIVIDE_F=8.0`), synchronizes reset, and routes AXI4-Lite addresses `0x0000..0x0FFF` to `mcsa_wrapper` (`mcsa_csr_hpm` + `burst_gen`) and `0x1000..0x1FFF` to `mcsa_host_mmio`.

### 2.2 UART-AXI Bridge (`rtl/top/uart_axi_bridge.sv`)
- **Physical Link:** `3,000,000` baud (`CLKS_PER_BIT = 50` @ `150 MHz`), `8N1`, 2-FF RX synchronizer, **no hardware RTS/CTS flow control** (uses synchronous request-response ACK pacing per transaction).
- **Binary Framing (Little-Endian):**
  - **Write:** `'W'` (`0x57`) + `ADDR[15:0]` (2B LE) + `WDATA[31:0]` (4B LE) → returns 1B `RESP_ACK` (`0x06`, if `bresp==2'b00`) or `RESP_NAK` (`0x15`).
  - **Read:** `'R'` (`0x52`) + `ADDR[15:0]` (2B LE) → returns 1B `RESP_ACK` (`0x06`) / `RESP_NAK` (`0x15`) + `RDATA[31:0]` (4B LE).

### 2.3 Core Control CSR & 64-Bit HPM Map (`rtl/top/mcsa_csr_hpm.sv`, `0x0000..0x003C`)
*(Note: RTL implements **4** 64-bit HPM counters: Total, NTT, PWM, Spec-Hits; separate `HPM_KECCAK_ACTIVE` / `HPM_EARLY_ABORTS` CSRs do not exist in hardware.)*

| Offset | Register | R/W | Fields / Behavior |
|---|---|---|---|
| `0x0000` | `CTRL` | R/W | `[0]` `start_job_pulse` (self-clearing), `[1]` `soft_reset_pulse`, `[2]` `burst_mode_en`, `[3]` `hpm_clear_pulse` |
| `0x0004` | `JOB_CFG` | R/W | `[1:0]` `job_op` (`0=KG,1=SG,2=VF`), `[3:2]` `job_lvl` (`0=44,1=65,2=87`), `[4]` `job_hedged`, `[5]` `job_ext_mu` |
| `0x0008` | `STATUS` | RO | `[0]` `sys_busy`, `[1]` `done_latched`, `[2]` `verify_valid_latched`, `[3]` `cache_hit_latched`, `[19:4]` `final_kappa[15:0]` |
| `0x0010` | `BURST_CNT` | R/W | `32`-bit target job count (`default = 10000`) |
| `0x0014` | `BURST_DONE_CNT` | RO | `32`-bit completed burst jobs from `burst_gen` |
| `0x0020`/`24` | `HPM_TOTAL_LO/HI` | RO | `64`-bit cycles while `hpm_active` (`sys_busy`); reading `LO` snapshots `HI` into shadow reg for atomic 64b read |
| `0x0028`/`2C` | `HPM_NTT_LO/HI` | RO | `64`-bit cycles while `core_ntt_busy`; atomic `HI` shadow on `LO` read |
| `0x0030`/`34` | `HPM_PWM_LO/HI` | RO | `64`-bit cycles while `core_pwm_busy`; atomic `HI` shadow on `LO` read |
| `0x0038`/`3C` | `HPM_SPEC_LO/HI` | RO | `64`-bit count of `core_spec_hit_pulse` speculative Stage0 promotions; atomic `HI` shadow on `LO` read |

### 2.4 Host MMIO Bridge (`rtl/top/mcsa_host_mmio.sv`, `0x1000..0x10A4`)
- *Sprint 1 (`NUM_CTX=1`) ties all `*_ctx_id` outputs to `'0`.*
- `0x1000`: Read core status (`[0]` `core_job_ready`, `[1]` `k0_busy`, `[2]` `k1_busy`, `[3]` `aux_busy`, `[4]` `packer_busy`, `[5]` `mu_done_q`, `[6]` `core_rho_tag_valid`); Write `[0]` clears `mu_done_q`.
- `0x1004`: Host Port-0 `poly_mem_if` command (`[4:0]` word, `[10:5]` poly, `[14:11]` bank, `[15]` `we`; RO `[0]` req_valid, `[1]` mem_rvalid_q). Validates legal bank/poly ranges before issuing to `ctx_mem_pool` (returning zeroed `mem_rdata_q` after 2 cycles on invalid reads).
- `0x1010..0x1024`: 192-bit (6x32b LE) `host_mem_wdata` staging (`[183:0]` sent); `0x1030..0x1044`: `mem_rdata_q`.
- `0x1050..0x1058`: 64-bit `mu_gen` AXI-Stream (`TDATA_LO/HI` + `TKEEP/CTX_LEN/EXT_MU/TLAST/CLR_DONE`).
- `0x1060..0x1078`: `packer_8mode` command (`0x1060`), 64b input stream (`0x1064..6C`), 64b output stream (`0x1070..78`).
- `0x1080..0x109C`: Idle host `aux_poly_units` command (`0x1080..84`), hint input (`0x1088..90`), and **16-entry distributed-RAM hint output FIFO** (`0x1094..9C`) so host hint draining never stalls `Sign`.
- `0x10A0..0x10A4`: Idle host `hash_keccak1` command trigger (used e.g. for `K1_OP_HASH_TR`).

### 2.5 Burst Generator (`rtl/top/burst_gen.sv`)
- 3-state FSM (`BG_IDLE`, `BG_DISPATCH`, `BG_WAIT_DONE`): on `start_job_pulse`, dispatches `1` job (`burst_mode_en=0`) or `burst_cnt` back-to-back jobs (`burst_mode_en=1`) over `core_job_valid`/`core_job_ready`/`core_job_done` at full `150 MHz` line rate (zero UART turnaround between jobs), asserting `sys_done_pulse` after the final `core_job_done` and exposing live progress in `burst_done_cnt`.

### 2.6 Host Software (`host/demo_cli.py`, replacing `sw/`)
- Self-contained Python 3 CLI (`host/demo_cli.py`, `900` lines; **no `sw/` directory exists**):
  - `--self-test`: offline UART-AXI framing & CSR self-test.
  - `--live-board --auto-port`: auto-detects the Digilent FT2232HQ USB-UART at 3 Mbps, executes live Mode-1 NIST ACVP KeyGen/SigGen/SigVer checks against `golden/vectors/acvp/`, and runs Mode-2 `10,000`-job Warm-A Sign + Verify bursts via `burst_gen`, recording HPM telemetry to `--json-out` ([`t16_live_telemetry.json`](./t16_live_telemetry.json)).
