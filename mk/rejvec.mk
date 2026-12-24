# Validation workstream "rejvec" (claim C2, simulation half): leancrypto ML-DSA rejection-loop vectors.
# Vectors are committed JSON (golden/vectors/leancrypto); re-conversion needs a leancrypto checkout:
#   make val_rejvec_convert LEANCRYPTO_SRC=/path/to/leancrypto
REJVEC_PY ?= python3
LEANCRYPTO_SRC ?= /mnt/FPGA_DISK/naved/rejvec_ext/lc

.PHONY: gate_val_rejvec val_rejvec_convert val_rejvec_golden val_rejvec_extref val_rejvec_sim val_rejvec_makehint

val_rejvec_convert:
	$(REJVEC_PY) -I tools/rejvec/convert.py --src $(LEANCRYPTO_SRC) --out golden/vectors/leancrypto

val_rejvec_golden:
	$(REJVEC_PY) tools/rejvec/check_golden.py

# needs the extref oracles (make gate_val_extref); skipped with a notice if they are not built
val_rejvec_extref:
	@if [ -f docs/validation/results/extref/oracle_selftest.json ]; then $(REJVEC_PY) tools/rejvec/check_extref.py; \
	else echo "rejvec: extref oracles not available, skipping extref cross-check"; fi

val_rejvec_makehint: val_rejvec_golden val_rejvec_extref
	$(REJVEC_PY) tools/rejvec/run_sim.py --makehint

val_rejvec_sim: val_rejvec_makehint
	$(REJVEC_PY) tools/rejvec/run_sim.py --no-build --shards 4 --tag full

gate_val_rejvec: val_rejvec_sim
	$(REJVEC_PY) tools/rejvec/gate_check.py
