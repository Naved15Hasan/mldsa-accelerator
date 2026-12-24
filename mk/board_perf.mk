# board_perf workstream (eval_plan.md C5 E2E part, C6 Sign distribution, C7 throughput).
BOARD_LOCK ?= /mnt/FPGA_DISK/naved/locks/board.lock

# Gate (no board access): result JSONs for both builds exist, bitstream SHA-256 == current .bit,
# >= 1e4 Warm-A + 1e3 Cold-A Sign jobs per level with 0 mismatches and 0 golden-kappa mismatches,
# throughput streams + 70/30 mix + NUM_CTX=2 gain, E2E table >= 100 Cold-A jobs per level per op.
gate_val_board_perf_quick:
	python3 host/board_perf_check.py --builds numctx1,numctx2

# Board runs (hold the lock for flash + whole block; about 1 h per build). Then the golden kappa
# check is run off-board by the finalize step.
val_board_perf_run_numctx1:
	flock $(BOARD_LOCK) host/board_perf_session.sh numctx1 "throughput e2e sign_dist" --skip-golden
	python3 host/bench_sign_dist.py --build numctx1 --finalize-only

val_board_perf_run_numctx2:
	flock $(BOARD_LOCK) host/board_perf_session.sh numctx2 "throughput e2e sign_dist" --skip-golden
	python3 host/bench_sign_dist.py --build numctx2 --finalize-only

.PHONY: gate_val_board_perf_quick val_board_perf_run_numctx1 val_board_perf_run_numctx2
