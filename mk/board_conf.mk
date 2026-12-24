# board_conf workstream (eval_plan.md C1, board half): full NIST ACVP + C2SP Wycheproof set on the board.
BOARD_LOCK ?= /mnt/FPGA_DISK/naved/locks/board.lock

# Gate: validates docs/validation/results/board_conf/conformance_numctx{1,2}.json (no board access):
# 1466 vectors per build, 0 mismatches, 0 errors, every job Cold-A, bitstream SHA-256 == current .bit.
gate_val_board_conf:
	python3 host/board_vector_runner.py --check --require-builds numctx1,numctx2

# Board runs (resumable; hold the board lock for flash + whole run). Measured: ~0.16 s per vector,
# about 4 minutes per build (1466 vectors) plus a 15-case negative control.
val_board_conf_run_numctx1:
	flock $(BOARD_LOCK) host/board_conf_session.sh numctx1

val_board_conf_run_numctx2:
	flock $(BOARD_LOCK) host/board_conf_session.sh numctx2

.PHONY: gate_val_board_conf val_board_conf_run_numctx1 val_board_conf_run_numctx2
