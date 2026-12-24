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

# C2SP Wycheproof sign_seed (287 vectors: hardware KeyGen from privateSeed, then Sign with the HW key).
# Gate validates conformance_seed_{numctx1,numctx2,numctx2_ctx1}.json offline: 287 vectors each, 0 mismatch,
# 0 error, HW pk/sk == vector/golden, bit-exact sig + self-verify, Cold-A on every KeyGen and Sign job,
# bitstream SHA-256 == current .bit, seed negative control all detected; plus the oracle_seed.json agreement.
gate_val_board_conf_seed:
	python3 host/board_vector_runner.py --check-seed --require-tags numctx1,numctx2,numctx2_ctx1
	python3 -c "import json,sys; d=json.load(open('docs/validation/results/board_conf/oracle_seed.json')); ok=d['all_agree'] and d['vectors']==287 and 'manifest' in d; print('[gate_val_board_conf_seed] oracle', 'PASS' if ok else 'FAIL', d['agreement']); sys.exit(0 if ok else 1)"

# Golden + external oracle check of the sign_seed vectors (4 CPU cores, ~30 s).
val_board_conf_seed_oracle:
	taskset -c 0-3 python3 tools/wp_seed_oracle.py --workers 4

val_board_conf_seed_run_numctx1:
	flock $(BOARD_LOCK) host/board_conf_seed_session.sh numctx1

val_board_conf_seed_run_numctx2:
	flock $(BOARD_LOCK) host/board_conf_seed_session.sh numctx2

.PHONY: gate_val_board_conf val_board_conf_run_numctx1 val_board_conf_run_numctx2 gate_val_board_conf_seed \
	val_board_conf_seed_oracle val_board_conf_seed_run_numctx1 val_board_conf_seed_run_numctx2
