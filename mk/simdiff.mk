# Workstream simdiff (eval_plan.md C4): random differential campaign of mcsa_core in Verilator 4.038 +
# cocotb 1.9.2, expected values from the external oracle mldsa-native (tools/extref).
# Code: tb/validation/{simdiff_gen,test_simdiff,simdiff_run}.py. Results: docs/validation/results/simdiff/.
#
#   make gate_val_simdiff_quick   fresh ~240-job campaign (>= 50 jobs/level, one NUM_CTX=2 segment) + negative control
#   make val_simdiff_full         full campaign (resumable; 1100 segments x 300 jobs, 1 in 20 segments NUM_CTX=2)
#   make gate_val_simdiff         check the full campaign summary (0 mismatches, >= 1e5 jobs per level)
SIMDIFF_RUN     := python3 tb/validation/simdiff_run.py
SIMDIFF_RES     := docs/validation/results/simdiff
SIMDIFF_WORKERS ?= 13
SIMDIFF_SEGS    ?= 1100
SIMDIFF_SEGJOBS ?= 300

.PHONY: gate_val_simdiff_quick val_simdiff_full gate_val_simdiff simdiff_build

simdiff_build:
	$(SIMDIFF_RUN) build

gate_val_simdiff_quick: export SIMDIFF_BUILD_PREFIX = simdiff_quick
gate_val_simdiff_quick:
	rm -rf $(SIMDIFF_RES)/quick $(SIMDIFF_RES)/progress_quick.jsonl
	$(SIMDIFF_RUN) build
	$(SIMDIFF_RUN) run --campaign quick --segments 6 --seg-jobs 40 --ctx2-every 6 --workers 6
	$(SIMDIFF_RUN) check --campaign quick --min-per-level 50
	$(SIMDIFF_RUN) negctl

val_simdiff_full:
	$(SIMDIFF_RUN) run --campaign full --segments $(SIMDIFF_SEGS) --seg-jobs $(SIMDIFF_SEGJOBS) --ctx2-every 20 \
		--workers $(SIMDIFF_WORKERS)
	$(SIMDIFF_RUN) aggregate --campaign full

gate_val_simdiff:
	$(SIMDIFF_RUN) check --campaign full --min-per-level 100000 --expect-segments $(SIMDIFF_SEGS)
