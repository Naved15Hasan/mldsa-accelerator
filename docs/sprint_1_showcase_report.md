# MCSA-Lite v2.0 — Sprint 1 Final Showcase Report

**Target Device:** Digilent Nexys A7-100T (`XC7A100T-1CSG324C`)  
**System Clock:** `clk_sys` = 150.0 MHz (6.667 ns period, MMCM from 100 MHz board oscillator)  
**Host Interface:** 3,000,000 bps (3 Mbps) FT2232HQ USB-UART to AXI4-Lite Bridge (`/dev/ttyUSB1`)  
**Standard:** FIPS 204 ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)  

---

## 1. Post-Route Timing & Resource Utilization (Vivado 2024.2)

From [`logs/post_route_timing.rpt`](../logs/post_route_timing.rpt) and [`logs/post_route_util.rpt`](../logs/post_route_util.rpt):

| Metric | Observed Value | Ceiling / Target | Status |
| :--- | :--- | :--- | :--- |
| **WNS (150 MHz)** | `+0.008 ns` | `>= 0.000 ns` | PASS (0 failing endpoints / 76,589) |
| **WHS** | `+0.010 ns` | `>= 0.000 ns` | PASS (0 failing endpoints / 76,589) |
| **WPWS** | `+2.083 ns` | `>= 0.000 ns` | PASS (0 failing endpoints / 26,375) |
| **Slice LUTs** | `33,809` (53.33%) | `<= 55,000` (XC7A100T: 63,400) | PASS |
| **Slice Registers** | `24,021` (18.94%) | 126,800 available | PASS |
| **Block RAM Tile (BRAM36)** | `30` (22.22%) | `<= 90` (XC7A100T: 135) | PASS |
| **DSP48E1** | `32` (13.33%) | `<= 120` (XC7A100T: 240) | PASS |

Bitstream artifact: [`vivado/output/mcsa_lite_v2_nexys_a7_100t.bit`](../vivado/output/mcsa_lite_v2_nexys_a7_100t.bit) (3,825,899 bytes).

---

## 2. Live Hardware Bring-Up (`vivado/program_nexys.tcl`)

- **JTAG Target:** `localhost:3121/xilinx_tcf/Digilent/210292B9CCC2A` (`xc7a100t_0`)
- **Result:** `SUCCESS: Programmed xc7a100t_0` (`End of startup status: HIGH`)
- **Auto-Detected UART:** `/dev/ttyUSB1` (`USB VID:PID=0403:6010 SER=210292B9CCC2A`) at `3,000,000 bps`

---

## 3. Mode-1 Live NIST ACVP Cryptographic Verification (On-Board)

Executed via [`host/demo_cli.py`](../host/demo_cli.py) `--live-board --auto-port` against official vectors in `golden/vectors/acvp/`:

| Operation | Parameter Set | ACVP Test ID | Cycles @ 150 MHz | Latency (us) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **KeyGen** | `ML-DSA-44` | `tcId=1` | 13,657 | 91.05 | `pk` & `sk` exact match; Warm-A `rho_tag` hit verified |
| **KeyGen** | `ML-DSA-65` | `tcId=26` | 23,408 | 156.05 | `pk` & `sk` exact match; Warm-A `rho_tag` hit verified |
| **KeyGen** | `ML-DSA-87` | `tcId=51` | 37,947 | 252.98 | `pk` & `sk` exact match; Warm-A `rho_tag` hit verified |
| **SigGen** | `ML-DSA-44` | `tcId=1` | 40,218 | 268.12 | `kappa=8`, signature exact match |
| **SigGen** | `ML-DSA-65` | `tcId=31` | 61,734 | 411.56 | `kappa=10`, signature exact match |
| **SigGen** | `ML-DSA-87` | `tcId=61` | 249,345 | 1,662.30 | `kappa=84`, signature exact match |
| **SigVer** | `ML-DSA-44/65/87` | pos + neg | — | — | 6/6 positive & negative vectors matched |

---

## 4. Mode-2 10,000-Job Hardware Burst Generator HPM Telemetry (On-Board)

Executed at full 150 MHz line rate via on-chip `burst_gen` + 64-bit `mcsa_csr_hpm` counters (Warm-A `ML-DSA-65`, `ext_mu=True`):

| Workload (10,000 Jobs) | `burst_done_cnt` | `HPM_TOTAL_CYC` | Mean Latency | Throughput | `NTT` Util | `PWM` Util | `HPM_SPEC_HITS` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-65 SIGN** | 10,000 | 541,787,556 | 361.19 us/job | 2,768.6 ops/s | 44.7% | 32.4% | 20,000 |
| **ML-DSA-65 VERIFY** | 10,000 | 114,420,000 | 76.28 us/job | 13,109.6 ops/s | 33.5% | 38.6% | 0 |

Raw telemetry JSON: [`logs/t16_live_telemetry.json`](../logs/t16_live_telemetry.json).

---

## 5. Release Gate Verification

`make gate_t16_release` executes:
1. Bitstream existence check (`vivado/output/mcsa_lite_v2_nexys_a7_100t.bit`)
2. Live FPGA programming via `vivado/program_nexys.tcl`
3. Offline protocol & CSR self-test (`python3 host/demo_cli.py --self-test`)
4. Live board Mode-1 NIST ACVP + Mode-2 10,000-job Burst HPM (`python3 host/demo_cli.py --live-board --auto-port`)
