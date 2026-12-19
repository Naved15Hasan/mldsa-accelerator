SHELL := /bin/bash
ROOT_DIR ?= $(CURDIR)
VIVADO_ENV ?= :
VERILATOR := verilator --lint-only -Wall -Wno-DECLFILENAME --sv -Irtl/pkg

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
