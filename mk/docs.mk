# Validation workstream "docs": pinned simulation container (eval_plan.md C9).
#
#   make docker_sim_build   build the image mcsa-lite-v2-sim:<tag> from docker/sim/Dockerfile
#   make docker_sim_test    run gate_t03_ntt, gate_t07_packer and gate_t14_wrapper inside the container
#
# The repo is mounted read-only at /repo; only /repo/sim_build is writable and maps to
# sim_build/docs_docker on the host, so container runs never touch the host's sim_build/t* directories.
# The container runs as the calling user (no root-owned files). Results: docs/validation/results/docs/.

DOCKER_SIM_IMAGE ?= mcsa-lite-v2-sim
DOCKER_SIM_TAG   ?= v4.038-cocotb1.9.2
DOCKER_SIM_JOBS  ?= 4
DOCKER_SIM_GATES ?= gate_t03_ntt gate_t07_packer gate_t14_wrapper
DOCKER_SIM_BUILD_DIR := $(ROOT_DIR)/sim_build/docs_docker
DOCKER_SIM_RESULTS   := $(ROOT_DIR)/docs/validation/results/docs

.PHONY: docker_sim_build docker_sim_test docker_sim_shell

docker_sim_build:
	mkdir -p $(DOCKER_SIM_RESULTS)
	set -o pipefail; docker build --progress=plain --build-arg BUILD_JOBS=$(DOCKER_SIM_JOBS) \
		-t $(DOCKER_SIM_IMAGE):$(DOCKER_SIM_TAG) $(ROOT_DIR)/docker/sim 2>&1 | gzip > $(DOCKER_SIM_RESULTS)/docker_sim_build.log.gz
	docker image inspect --format '{{.Id}} {{.Size}}' $(DOCKER_SIM_IMAGE):$(DOCKER_SIM_TAG)

docker_sim_test:
	rm -rf $(DOCKER_SIM_BUILD_DIR) && mkdir -p $(DOCKER_SIM_BUILD_DIR) $(DOCKER_SIM_RESULTS)
	date +%s.%N > $(DOCKER_SIM_BUILD_DIR)/.t_start
	set -o pipefail; docker run --rm --user $$(id -u):$$(id -g) --cpus $(DOCKER_SIM_JOBS) \
		-v $(ROOT_DIR):/repo:ro -v $(DOCKER_SIM_BUILD_DIR):/repo/sim_build \
		-w /repo $(DOCKER_SIM_IMAGE):$(DOCKER_SIM_TAG) \
		bash -c 'verilator --version && python3 -c "import cocotb,pytest,sys; print(\"cocotb\",cocotb.__version__,\"pytest\",pytest.__version__,\"python\",sys.version.split()[0])" && \
			for g in $(DOCKER_SIM_GATES); do echo "=== $$g ==="; make --no-print-directory $$g ROOT_DIR=/repo || exit 1; echo "=== $$g PASS ==="; done' \
		2>&1 | tee $(DOCKER_SIM_BUILD_DIR)/docker_sim_test.log; rc=$$?; date +%s.%N > $(DOCKER_SIM_BUILD_DIR)/.t_end; \
		gzip -c $(DOCKER_SIM_BUILD_DIR)/docker_sim_test.log > $(DOCKER_SIM_RESULTS)/docker_sim_test.log.gz; exit $$rc
	python3 $(ROOT_DIR)/docker/sim/record_result.py --log $(DOCKER_SIM_BUILD_DIR)/docker_sim_test.log \
		--image $(DOCKER_SIM_IMAGE):$(DOCKER_SIM_TAG) --gates "$(DOCKER_SIM_GATES)" \
		--sim-build $(DOCKER_SIM_BUILD_DIR) --out $(DOCKER_SIM_RESULTS)/docker_sim_test.json \
		--toolchain-md $(ROOT_DIR)/docs/toolchain.md

docker_sim_shell:
	docker run --rm -it --user $$(id -u):$$(id -g) -v $(ROOT_DIR):/repo:ro \
		-v $(DOCKER_SIM_BUILD_DIR):/repo/sim_build -w /repo $(DOCKER_SIM_IMAGE):$(DOCKER_SIM_TAG) bash
