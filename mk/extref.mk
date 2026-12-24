# Workstream extref: external ML-DSA oracles (mldsa-native, pq-crystals ref, dilithium-py).
# gate_val_extref: build the pinned oracles if missing, then self-test them on all ACVP + Wycheproof
# vectors they can express (result: docs/validation/results/extref/oracle_selftest.json).
EXTREF_DIR := tools/extref
EXTREF_STAMP := $(EXTREF_DIR)/build/pins.json

.PHONY: extref_build gate_val_extref

$(EXTREF_STAMP): $(EXTREF_DIR)/fetch_build.sh
	JOBS=8 bash $(EXTREF_DIR)/fetch_build.sh

extref_build: $(EXTREF_STAMP)

gate_val_extref: $(EXTREF_STAMP)
	EXTREF_WORKERS=8 python3 $(EXTREF_DIR)/selftest.py
