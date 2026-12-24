# Workstream xcheck (claim C3): golden/fips204_ref.py vs external ML-DSA implementations (tools/extref).
# gate_val_xcheck_quick: 10^3 seeded random cases per level (KeyGen, Sign det+hedged over external/internal/
#   ExternalMu, Verify + 1-bit-flip negatives), golden vs mldsa-native(+C), pqcrystals-ref, dilithium-py.
#   Then a negative control (tools/xcheck/negctl.py) injects faults into one oracle and checks they are caught.
# gate_val_xcheck_full:  10^5 cases per level (about 1.5 h on 10 processes).
# Requires the extref oracles (make gate_val_extref / extref_build); this file does not rebuild them.
XCHECK_PY ?= python3
XCHECK_WORKERS ?= 10

.PHONY: gate_val_xcheck_quick gate_val_xcheck_full val_xcheck_bench

gate_val_xcheck_quick:
	$(XCHECK_PY) tools/xcheck/run_xcheck.py --n 1000 --shard 50 --workers $(XCHECK_WORKERS) --tag quick
	$(XCHECK_PY) tools/xcheck/negctl.py

gate_val_xcheck_full:
	$(XCHECK_PY) tools/xcheck/run_xcheck.py --n 100000 --shard 250 --workers $(XCHECK_WORKERS) --tag full

val_xcheck_bench:
	$(XCHECK_PY) tools/xcheck/run_xcheck.py --bench
