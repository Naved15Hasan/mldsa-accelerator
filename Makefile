SHELL := /bin/bash
ROOT_DIR ?= $(CURDIR)
VIVADO_ENV ?= :
MCSA_VERILATOR ?= verilator
VERILATOR := $(MCSA_VERILATOR) --lint-only -Wall -Wno-DECLFILENAME --sv -Irtl/pkg

gate_t01_pkg_icd:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/pkg/poly_mem_if.sv rtl/pkg/exec_cmd_if.sv rtl/pkg/axi4s_msg_if.sv tb/unit/tb_pkg_icd_lint.sv

gate_t02_golden:
	python3 -m pytest golden/test_fips204_acvp.py -q
	python3 golden/dump_vectors.py --out golden/vectors/dumps

gate_t03_ntt:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/math/ntt_8bfu*.sv
	python3 -m pytest tb/unit/test_ntt_8bfu.py -q

gate_t04_pwm:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/math/pwm_8lane*.sv
	python3 -m pytest tb/unit/test_pwm_8lane.py -q

gate_t05_keccak:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/hash/keccak*.sv rtl/hash/mu_gen*.sv
	python3 -m pytest tb/unit/test_keccak_mugen.py -q

gate_t06_samplers:
	$(VERILATOR) --top-module hash_keccak0 rtl/pkg/mcsa_pkg.sv rtl/hash/*.sv
	$(VERILATOR) --top-module hash_keccak1 rtl/pkg/mcsa_pkg.sv rtl/hash/*.sv
	python3 -m pytest tb/unit/test_samplers.py -q

gate_t07_packer:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/aux/packer*.sv
	python3 -m pytest tb/unit/test_packer.py -q

gate_t08_aux:
	$(VERILATOR) --top-module packer_8mode rtl/pkg/mcsa_pkg.sv rtl/aux/*.sv
	$(VERILATOR) --top-module aux_poly_units rtl/pkg/mcsa_pkg.sv rtl/aux/*.sv
	python3 -m pytest tb/unit/test_aux_poly.py -q

gate_t09_mem_arb:
	$(VERILATOR) --top-module ctx_mem_pool rtl/pkg/mcsa_pkg.sv rtl/core/ctx_mem_pool*.sv
	$(VERILATOR) --top-module engine_arbiter rtl/pkg/mcsa_pkg.sv rtl/core/engine_arbiter.sv
	python3 -m pytest tb/unit/test_mem_arbiter.py -q

gate_t10_fsm_kv:
	$(VERILATOR) --top-module ctx_sequencer rtl/pkg/mcsa_pkg.sv rtl/core/ctx_sequencer.sv
	$(VERILATOR) -Irtl/core --top-module tb_fsm_kv_wrap rtl/pkg/mcsa_pkg.sv rtl/core/ctx_mem_pool*.sv rtl/core/engine_arbiter.sv rtl/core/ctx_sequencer.sv tb/unit/tb_fsm_kv_wrap.sv
	python3 -m pytest tb/unit/test_fsm_keygen_verify.py -q

gate_t11_fsm_sign:
	$(VERILATOR) --top-module ctx_sequencer rtl/pkg/mcsa_pkg.sv rtl/core/ctx_sequencer.sv
	$(VERILATOR) -Irtl/core --top-module tb_fsm_kv_wrap rtl/pkg/mcsa_pkg.sv rtl/core/ctx_mem_pool*.sv rtl/core/engine_arbiter.sv rtl/core/ctx_sequencer.sv tb/unit/tb_fsm_kv_wrap.sv
	python3 -m pytest tb/unit/test_fsm_spec_sign.py -q

gate_t12_acvp_full:
	python3 -m pytest tb/integration/test_full_acvp_wycheproof.py -q

gate_t13_soak:
	python3 -m pytest tb/integration/test_1000_job_soak.py -q

gate_t14_wrapper:
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux --top-module mcsa_nexys_top rtl/pkg/mcsa_pkg.sv rtl/top/*.sv
	$(VERILATOR) --top-module mcsa_wrapper rtl/pkg/mcsa_pkg.sv rtl/top/uart_axi_bridge.sv rtl/top/mcsa_csr_hpm.sv rtl/top/burst_gen.sv rtl/top/mcsa_wrapper.sv
	python3 -m pytest tb/unit/test_uart_csr_burst.py -q
	python3 -m pytest tb/unit/test_host_mmio_hint_fifo.py -q

gate_t15_vivado_150mhz:
	vivado -mode batch -source vivado/build_bitstream.tcl -log logs/vivado_build.log
	python3 ops/check_vivado_signoff.py --timing logs/post_route_timing.rpt --util logs/post_route_util.rpt \
		--min-wns 0.0 --max-luts 55000 --max-dsps 120 --max-brams 90

gate_t16_release:
	test -f $(ROOT_DIR)/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit
	$(VIVADO_ENV) && vivado -mode batch -source $(ROOT_DIR)/vivado/program_nexys.tcl \
		-log $(ROOT_DIR)/logs/vivado_program.log -journal $(ROOT_DIR)/logs/vivado_program.jou
	python3 $(ROOT_DIR)/host/demo_cli.py --self-test
	python3 $(ROOT_DIR)/host/demo_cli.py --live-board --auto-port

# ==============================================================================
# Sprint 2 Gates (Ranked Nexys A7-100T Action Plan)
# ==============================================================================
VIVADO_SETTINGS := /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh

gate_s2_01_p1_timing:
	$(VERILATOR) --top-module hash_keccak1 rtl/pkg/mcsa_pkg.sv rtl/hash/*.sv
	$(VERILATOR) --top-module ntt_8bfu rtl/pkg/mcsa_pkg.sv rtl/math/ntt_8bfu*.sv
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux --top-module mcsa_nexys_top rtl/pkg/mcsa_pkg.sv rtl/top/*.sv
	$(MAKE) gate_t06_samplers
	$(MAKE) gate_t12_acvp_full

gate_s2_02_p1_reset:
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux --top-module mcsa_nexys_top rtl/pkg/mcsa_pkg.sv rtl/top/*.sv
	python3 -m pytest tb/unit/test_soft_reset.py -q
	$(MAKE) gate_t12_acvp_full

gate_s2_03_p1_vivado:
	source $(VIVADO_SETTINGS) && vivado -mode batch -source vivado/build_bitstream.tcl -log logs/vivado_build.log
	python3 ops/check_vivado_signoff.py \
		--timing logs/post_route_timing.rpt \
		--util logs/post_route_util.rpt \
		--control-sets logs/post_route_control_sets.rpt \
		--drc logs/post_route_drc.rpt \
		--util-hier logs/post_route_util_hier.rpt \
		--async-timing logs/post_route_async_timing.rpt \
		--min-wns 0.400 \
		--min-whs 0.050 \
		--max-control-sets 499 \
		--forbid-drc ULMTCS-1,REQP-1839,REQP-1840,RBOR-1 \
		--min-async-recovery 0.500 \
		--max-module-luts u_k1_sponge:3200 \
		--max-luts 35000 \
		--max-dsps 32 \
		--max-brams 44

gate_s2_04_p2_bench:
	$(MAKE) gate_t01_pkg_icd gate_t02_golden gate_t03_ntt gate_t04_pwm gate_t05_keccak gate_t06_samplers gate_t07_packer gate_t08_aux gate_t09_mem_arb gate_t10_fsm_kv gate_t11_fsm_sign gate_t12_acvp_full gate_t13_soak gate_t14_wrapper
	test -f $(ROOT_DIR)/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit
	source $(VIVADO_SETTINGS) && vivado -mode batch -source $(ROOT_DIR)/vivado/program_nexys.tcl \
		-log $(ROOT_DIR)/logs/vivado_program.log -journal $(ROOT_DIR)/logs/vivado_program.jou
	python3 $(ROOT_DIR)/host/demo_cli.py --self-test
	python3 $(ROOT_DIR)/host/demo_cli.py --live-board --auto-port

gate_s2_05_p3_aux:
	$(MAKE) gate_t08_aux
	$(MAKE) gate_t12_acvp_full

gate_s2_06_p3_pwm:
	$(MAKE) gate_t04_pwm
	$(MAKE) gate_t09_mem_arb
	$(MAKE) gate_t12_acvp_full

gate_s2_07_p3_ntt:
	$(MAKE) gate_t10_fsm_kv
	$(MAKE) gate_t11_fsm_sign
	$(MAKE) gate_t12_acvp_full

gate_s2_08_p3_kv:
	$(MAKE) gate_t10_fsm_kv
	$(MAKE) gate_t12_acvp_full

gate_s2_09_p3_soak:
	python3 -m pytest tb/integration/test_1000_job_soak.py -q

gate_s2_10_p3_silicon:
	source $(VIVADO_SETTINGS) && vivado -mode batch -source vivado/build_bitstream.tcl -log logs/vivado_build.log
	python3 ops/check_vivado_signoff.py \
		--timing logs/post_route_timing.rpt \
		--util logs/post_route_util.rpt \
		--control-sets logs/post_route_control_sets.rpt \
		--drc logs/post_route_drc.rpt \
		--util-hier logs/post_route_util_hier.rpt \
		--async-timing logs/post_route_async_timing.rpt \
		--min-wns 0.200 \
		--min-whs 0.050 \
		--max-control-sets 499 \
		--forbid-drc ULMTCS-1,REQP-1839,REQP-1840,RBOR-1 \
		--min-async-recovery 0.500 \
		--max-luts 35000 \
		--max-dsps 32 \
		--max-brams 44
	source $(VIVADO_SETTINGS) && vivado -mode batch -source $(ROOT_DIR)/vivado/program_nexys.tcl \
		-log $(ROOT_DIR)/logs/vivado_program.log -journal $(ROOT_DIR)/logs/vivado_program.jou
	python3 $(ROOT_DIR)/host/demo_cli.py --self-test
	python3 $(ROOT_DIR)/host/demo_cli.py --live-board --auto-port

gate_s2_11_ctx2_core:
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux --top-module mcsa_core -GNUM_CTX=2 rtl/pkg/mcsa_pkg.sv rtl/core/mcsa_core.sv
	python3 -m pytest tb/integration/test_dual_ctx_interleave.py -q
	$(MAKE) gate_t12_acvp_full

gate_s2_12_ctx2_silicon:
	source $(VIVADO_SETTINGS) && vivado -mode batch -source vivado/build_bitstream.tcl -log logs/vivado_build.log
	python3 ops/check_vivado_signoff.py \
		--timing logs/post_route_timing.rpt \
		--util logs/post_route_util.rpt \
		--control-sets logs/post_route_control_sets.rpt \
		--drc logs/post_route_drc.rpt \
		--async-timing logs/post_route_async_timing.rpt \
		--min-wns 0.000 \
		--min-whs 0.000 \
		--forbid-drc ULMTCS-1,REQP-1839,REQP-1840,RBOR-1 \
		--max-luts 45000 \
		--max-dsps 32 \
		--max-brams 60
	source $(VIVADO_SETTINGS) && vivado -mode batch -source $(ROOT_DIR)/vivado/program_nexys.tcl \
		-log $(ROOT_DIR)/logs/vivado_program.log -journal $(ROOT_DIR)/logs/vivado_program.jou
	python3 $(ROOT_DIR)/host/demo_cli.py --self-test
	python3 $(ROOT_DIR)/host/demo_cli.py --live-board --auto-port

# Full-design lint for both context configurations (clean on Verilator 4.038 and 5.054).
# Select the tool with: make lint_all MCSA_VERILATOR=/path/to/verilator
lint_all:
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux -GNUM_CTX=1 --top-module mcsa_nexys_top rtl/pkg/mcsa_pkg.sv rtl/top/*.sv
	$(VERILATOR) -y rtl/core -y rtl/math -y rtl/hash -y rtl/aux -GNUM_CTX=2 --top-module mcsa_nexys_top rtl/pkg/mcsa_pkg.sv rtl/top/*.sv

# Validation-campaign gate fragments (one file per workstream)
-include mk/*.mk
