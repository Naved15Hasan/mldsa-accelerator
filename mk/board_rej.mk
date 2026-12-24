# board_rej workstream (eval_plan.md C2, board half): every leancrypto rejection vector on the board,
# both bitstreams (NUM_CTX=2 on ctx 0 and ctx 1), Cold-A, bit-exact, attempts == golden expectation.
BOARD_LOCK ?= /mnt/FPGA_DISK/naved/locks/board.lock

# Gate (no board access): validates docs/validation/results/board_rej/rejection_numctx1.json,
# rejection_numctx2.json and rejection_numctx2_ctx1.json against the current bitstreams' SHA-256.
gate_val_board_rej:
	python3 host/board_rejvec.py --check --require numctx1,numctx2,numctx2:1

# Board runs (resumable; flash + run under the board lock).
val_board_rej_run_numctx1:
	flock $(BOARD_LOCK) host/board_rej_session.sh numctx1

val_board_rej_run_numctx2:
	flock $(BOARD_LOCK) host/board_rej_session.sh numctx2

.PHONY: gate_val_board_rej val_board_rej_run_numctx1 val_board_rej_run_numctx2
