# MCSA-Lite v2.0 toolchain (eval plan C9)

This page lists the exact tool versions behind every Phase A result. Every result JSON also embeds a
machine-generated manifest (`ops/toolchain_manifest.py`): git commit and dirty flag, Verilator / cocotb /
Python / OS / Vivado versions, the place directive, argv, and the bitstream SHA-256 for board results. That
manifest is authoritative for its result; this page is the human-readable reference. It was collected on
2026-12-24.

## 1. Reference host (all simulation and board results)

| Item | Version |
|---|---|
| OS | Ubuntu 22.04.5 LTS, Linux 6.8.0-149-generic, x86_64 (32 cores, 62 GB RAM) |
| Verilator (reference simulator) | **4.038** — `Verilator 4.038 2020-07-11 rev v4.036-114-g0cd4a57ad`, Ubuntu package `verilator 4.038-1` at `/usr/bin/verilator`. Commit `0cd4a57ad` is the commit the upstream `v4.038` tag points at |
| Verilator (lint cross-check only) | 5.054 (`/mnt/FPGA_DISK/naved/tools/verilator5`, `rev vUNKNOWN-built20261224-e4c9411`), used by `make lint_all MCSA_VERILATOR=…` (commit `10d36fa`). No simulation result uses it |
| C++ compiler for Verilated models | g++ 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04.5), GNU Make 4.3 |
| Python | CPython 3.10.12 (`python3.10 3.10.12-1~22.04.19`) |
| cocotb | 1.9.2 (`~/.local`, VPI library `cocotbvpi_verilator`) |
| pytest (as imported by `python3 -m pytest`) | **6.2.5** (Ubuntu `python3-pytest 6.2.5-1ubuntu2`) with pluggy 0.13.0, py 1.10.0, toml 0.10.2, iniconfig 1.1.1, attrs 25.4.0, packaging 26.3, find_libpython 0.5.1 |
| Golden model | `golden/fips204_ref.py` (in-repo; hashlib SHAKE from CPython 3.10.12 / OpenSSL) |
| Docker (container flow) | Docker Engine 29.9.0 |

**Do not take the pytest version from `pip freeze`.** The `pip` on `PATH` belongs to Python 3.9
(`~/.local/lib/python3.9`) and reports pytest 8.4.2. The 3.10 interpreter that runs the gates imports
pytest 6.2.5, as `python3 -c "import pytest; print(pytest.__version__)"` shows. The container pins the 3.10 set.

## 2. FPGA implementation (bitstreams used for every board result)

| Item | Value |
|---|---|
| Vivado | **v2024.2 (64-bit), SW Build 5239630 on Fri Nov 08 22:34:34 MST 2024** (`/mnt/FPGA_DISK/Xilinx/Vivado/2024.2`) |
| Device | XC7A100T-1CSG324C (`xc7a100tcsg324-1`), Digilent Nexys A7-100T |
| Clock | 150 MHz `clk_sys` from MMCM (`u_mmcm/CLKOUT0`); setup uncertainty padded +0.600 ns, hold +0.090 ns during implementation |
| Flow script | `vivado/build_bitstream.tcl` (`-generic NUM_CTX=1` or `2`) |
| Synthesis | `synth_design -flatten_hierarchy rebuilt -global_retiming on`. Keccak-1 sponge is synthesised out of context (`-generic CONTIGUOUS_KEEP=1 RATE_LANES=17 SHIFT_MODE=1`) and linked as a checkpoint |
| opt | `opt_design -directive Explore`, then `opt_design -control_set_merge` |
| **Place** | `place_design -directive ExtraTimingOpt` (both builds; override with `MCSA_PLACE_DIRECTIVE`) |
| phys_opt | `phys_opt_design -directive AggressiveExplore` |
| Route | `route_design -directive Explore` |
| Conditional pass 2 | if padded WNS < 0.450 ns or WHS < 0: `phys_opt_design -directive ExploreWithHoldFix` + `route_design -directive Explore`, keep the better pass. NUM_CTX=2 skips pass 2 when unpadded WNS ≥ 0.100 ns |
| Signoff (from `docs/bench/results.md`) | WNS +0.148 ns (NUM_CTX=1) / +0.139 ns (NUM_CTX=2), TNS 0, WHS +0.111 ns |
| Bitstream NUM_CTX=1 | `vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit`, SHA-256 `b018b1b76650c2ba705058b04bf5f002507285e083eba8028203937c8295f6a8` |
| Bitstream NUM_CTX=2 | `vivado/output/mcsa_lite_v2_nexys_a7_100t.bit`, SHA-256 `458639622e92e73971822b2adfb551760f9a0732537a1a74851cb75012b0013a` |
| Programming | `vivado/program_nexys.tcl` (Vivado 2024.2 hardware manager, JTAG over the board's USB) |
| Host link | USB-UART `/dev/ttyUSB1`, 3 000 000 baud, `host/demo_cli.py` (`UartAxiClient`, `McsaBoardDriver`), pyserial 3.5 |

## 3. Pinned simulation container

`docker/sim/Dockerfile` with `docker/sim/requirements.lock`; Makefile fragment `mk/docs.mk`.

| Item | Pin |
|---|---|
| Base image | `ubuntu@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f` (22.04.5) |
| Verilator | built from upstream tag `v4.038`. The build asserts `HEAD == 0cd4a57ad94d253bf0162c569c1b0031a8ce4ff4`, the same source commit as the host package. It installs to `/opt/verilator` and reports `Verilator 4.038 2020-07-11 rev v4.038` |
| Parser generator (build-time only) | GNU bison 3.5.1 from `ftp.gnu.org`, tarball SHA-256 `3e7e097bd9709a2d5e40e69446b74b149733b3de864fadb7a9b54eca7b2a4dd0` (see note) |
| Runtime compiler | g++ 11.4.0-1ubuntu1~22.04.5, GNU Make 4.3, perl 5.34.0 |
| Python | 3.10.12 (`python3.10 3.10.12-1~22.04.19`) |
| Python packages | `--require-hashes --no-deps`: cocotb 1.9.2, find_libpython 0.5.1, pytest 6.2.5, pluggy 0.13.0, py 1.10.0, toml 0.10.2, iniconfig 1.1.1, attrs 25.4.0, packaging 26.3. This is the host set from §1 |
| Image | `mcsa-lite-v2-sim:v4.038-cocotb1.9.2`; ID and size are in the generated Result block below (from `docker image inspect`). Layer history: `docs/validation/results/docs/docker_image_history.txt` |

**Why bison 3.5.1.** Ubuntu 22.04 ships bison 3.8.2, which cannot build Verilator 4.038.

- Verilator's `src/bisonpre` rewrites the temporary basename `V3ParseBison_pretmp.` to `verilog.`.
- bison ≥ 3.8 emits `#include "V3ParseBison_pretmp.h"`, which that rewrite turns into
  `#include "verilog.h"`. The build then stops with `fatal error: verilog.h: No such file or directory`. This was
  reproduced twice; it is deterministic, not a parallel-make race.
- Rather than patch the Verilator source, the builder stage generates the parser with bison 3.5.1, the bison
  that was current when 4.038 was released. bison is not in the runtime image.

**Pinning limits.** apt packages are not snapshot-pinned: `apt-get install` takes the current jammy-updates
versions on top of the digest-pinned base. The archived `docker_sim_build.log.gz` is from the last (cached)
rebuild, so the stage-1 Verilator compile appears there as CACHED. The full compile ran on 2026-12-24 (about
3 min on 4 jobs); layer provenance is in `docker_image_history.txt` and `docker_image_inspect.json`. The versions actually installed are recorded above and in
`docs/validation/results/docs/docker_sim_test.json`. For bit-exact rebuilds later, pin apt to
`snapshot.ubuntu.com` at the build date.

### Use

```
make docker_sim_build     # build the image (log: docs/validation/results/docs/docker_sim_build.log.gz)
make docker_sim_test      # gate_t03_ntt, gate_t07_packer, gate_t14_wrapper inside the container
make docker_sim_shell     # interactive shell with the same mounts
```

`docker_sim_test` mounts the repo read-only at `/repo` and runs as the calling user.

- **Only `/repo/sim_build` is writable.** It maps to the host's `sim_build/docs_docker`, so a container run never
  touches the host's `sim_build/t*` directories.
- **Nothing is written into the tree.** `PYTHONDONTWRITEBYTECODE=1` and `-p no:cacheprovider` keep bytecode and
  pytest caches out of the mounted repo.
- **Results.** It writes `docs/validation/results/docs/docker_sim_test.json`, which holds the image ID and size,
  the in-container tool versions, per-gate pytest counts, SHA-256 of the Dockerfile and lock file, and the host
  manifest.
- **Other gates.** `DOCKER_SIM_GATES="gate_t04_pwm …"` selects other gates.

### Result

<!-- BEGIN GENERATED: record_result.py -->
Generated from `docs/validation/results/docs/docker_sim_test.json` (2026-12-24 10:06:15Z).

- Image `mcsa-lite-v2-sim:v4.038-cocotb1.9.2`, ID `sha256:6046c538417569d384cfcff5fa56b2a0f4a29ff96882d3e616c382397bfde5de`, **800.1 MB** on disk
- In-container tools: `Verilator 4.038 2020-07-11 rev v4.038`, cocotb 1.9.2, pytest 6.2.5, Python 3.10.12
- Wall time of the container run: 48.7 s (`--cpus 4`)

| Gate | Result | pytest passed | pytest failed |
|---|---|---:|---:|
| gate_t03_ntt | PASS | 2 | 0 |
| gate_t07_packer | PASS | 2 | 0 |
| gate_t14_wrapper | PASS | 3 | 0 |

| cocotb results file (in `sim_build/docs_docker`) | testcases | failures |
|---|---:|---:|
| host_mmio_hint_fifo_ctx1/results.xml | 4 | 0 |
| host_mmio_hint_fifo_ctx2/results.xml | 4 | 0 |
| t03_ntt/results.xml | 3 | 0 |
| t07_packer/results.xml | 3 | 0 |
| t14_wrapper/results.xml | 5 | 0 |
| **Overall** | **PASS** | |
<!-- END GENERATED: record_result.py -->
