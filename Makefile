SHELL := /bin/bash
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
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/hash/*.sv
	python3 -m pytest tb/unit/test_samplers.py -q

gate_t07_packer:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/aux/packer*.sv
	python3 -m pytest tb/unit/test_packer.py -q

gate_t08_aux:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/aux/*.sv
	python3 -m pytest tb/unit/test_aux_poly.py -q

gate_t09_mem_arb:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/core/ctx_mem_pool*.sv rtl/core/engine_arbiter.sv
	python3 -m pytest tb/unit/test_mem_arbiter.py -q

gate_t10_fsm_kv:
	python3 -m pytest tb/unit/test_fsm_keygen_verify.py -q

gate_t11_fsm_sign:
	python3 -m pytest tb/unit/test_fsm_spec_sign.py -q

gate_t12_acvp_full:
	python3 -m pytest tb/integration/test_full_acvp_wycheproof.py -q

gate_t13_soak:
	python3 -m pytest tb/integration/test_1000_job_soak.py -q

gate_t14_wrapper:
	$(VERILATOR) rtl/pkg/mcsa_pkg.sv rtl/top/*.sv
	python3 -m pytest tb/unit/test_uart_csr_burst.py -q

gate_t15_vivado_150mhz:
	vivado -mode batch -source vivado/build_bitstream.tcl -log logs/vivado_build.log
	python3 ops/check_vivado_signoff.py --timing logs/post_route_timing.rpt --util logs/post_route_util.rpt \
		--min-wns 0.0 --max-luts 35000 --max-dsps 32 --max-brams 44

gate_t16_release:
	test -f vivado/output/mcsa_lite_v2_nexys_a7_100t.bit
	python3 host/demo_cli.py --self-test
