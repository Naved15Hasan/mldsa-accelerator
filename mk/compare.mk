# Workstream "compare" (eval_plan C5 boundary labelling, C8 fair comparison).
COMPARE_DIR   := docs/validation/results/compare
COMPARE_BIT1  := $(CURDIR)/vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit
COMPARE_LOCK  := /mnt/FPGA_DISK/naved/locks/board.lock
COMPARE_TCL   := sim_build/compare_program_numctx1.tcl

.PHONY: gate_compare_report gate_compare_e2e

# Regenerate boundaries.json, then measurement_boundaries.md + comparison.md from the JSON files.
gate_compare_report:
	python3 host/compare_boundaries.py
	python3 host/compare_prior_work.py
	python3 host/compare_report.py --check

# E2E board run (NUM_CTX=1): flash, then time the whole host flow per job. Holds the board lock.
gate_compare_e2e:
	mkdir -p sim_build $(COMPARE_DIR)
	sed '1s|.*|set bitfile "$(COMPARE_BIT1)"|' vivado/program_nexys.tcl > $(COMPARE_TCL)
	flock -w 14400 $(COMPARE_LOCK) bash -c '\
	  bash -lc "source /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh && vivado -mode batch -nojournal -source $(COMPARE_TCL)" > sim_build/compare_program.log 2>&1 && \
	  grep -q SUCCESS sim_build/compare_program.log && \
	  python3 host/compare_e2e.py --bitstream $(COMPARE_BIT1) --build-tag NUM_CTX1 --reps 5 --json $(COMPARE_DIR)/e2e_numctx1.json'
