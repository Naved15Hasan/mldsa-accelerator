# MCSA-Lite v2.0 pinned simulation container (eval_plan.md C9).
#
#   Ubuntu 22.04 (digest-pinned) + Verilator 4.038 built from the v4.038 tag + cocotb 1.9.2 + pytest 6.2.5 (the host set).
#
# Build:  make docker_sim_build            (see mk/docs.mk)
# Test:   make docker_sim_test             (runs gate_t03_ntt, gate_t07_packer, gate_t14_wrapper
#                                           inside the container against the repo mounted read-only)
#
# The reference host reports "Verilator 4.038 2020-07-11 rev v4.036-114-g0cd4a57ad"; 0cd4a57ad is the commit
# the v4.038 tag points at, so the container builds the same simulator source.

ARG UBUNTU_DIGEST=sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

# ---------------------------------------------------------------------------------------------------------------
# Stage 1: build Verilator 4.038 from source
# ---------------------------------------------------------------------------------------------------------------
FROM ubuntu@${UBUNTU_DIGEST} AS verilator-build

ARG VERILATOR_TAG=v4.038
ARG VERILATOR_COMMIT=0cd4a57ad94d253bf0162c569c1b0031a8ce4ff4
ARG BUILD_JOBS=4
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils m4 git autoconf make g++ flex libfl-dev zlib1g-dev perl python3 \
 && rm -rf /var/lib/apt/lists/*

# Verilator 4.038's src/bisonpre rewrites the bison temp basename "V3ParseBison_pretmp." to "verilog.", which with
# Ubuntu 22.04's bison 3.8.2 also turns the new '#include "V3ParseBison_pretmp.h"' into '#include "verilog.h"'
# (fatal: verilog.h: No such file or directory). Rather than patch Verilator, its parser is generated with
# GNU bison 3.5.1 (contemporary with Verilator 4.038, 2020), built from the hash-pinned GNU tarball. bison is a
# build-time tool only; it is not in the runtime image.
ARG BISON_VERSION=3.5.1
ARG BISON_SHA256=3e7e097bd9709a2d5e40e69446b74b149733b3de864fadb7a9b54eca7b2a4dd0
RUN curl -sSfL -o /tmp/bison.tar.xz https://ftp.gnu.org/gnu/bison/bison-${BISON_VERSION}.tar.xz \
 && echo "${BISON_SHA256}  /tmp/bison.tar.xz" | sha256sum -c - \
 && mkdir /tmp/bison && tar -xJf /tmp/bison.tar.xz -C /tmp/bison --strip-components=1 \
 && cd /tmp/bison && ./configure --prefix=/usr/local --disable-nls >/dev/null && make -j${BUILD_JOBS} >/dev/null \
 && make install >/dev/null && cd / && rm -rf /tmp/bison /tmp/bison.tar.xz && bison --version | head -1

RUN git clone --depth 1 --branch ${VERILATOR_TAG} https://github.com/verilator/verilator.git /src/verilator \
 && cd /src/verilator \
 && test "$(git rev-parse HEAD)" = "${VERILATOR_COMMIT}" \
 && autoconf \
 && ./configure --prefix=/opt/verilator \
 && bison --version | grep -q 'GNU Bison) 3.5.1' \
 && make -j${BUILD_JOBS} \
 && make install \
 && rm -rf /src/verilator \
 && /opt/verilator/bin/verilator --version

# ---------------------------------------------------------------------------------------------------------------
# Stage 2: runtime image (compiler toolchain is needed at run time: Verilator emits C++ that the tests build)
# ---------------------------------------------------------------------------------------------------------------
FROM ubuntu@${UBUNTU_DIGEST}

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        make g++ perl python3 python3-dev python3-pip libfl2 zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

COPY --from=verilator-build /opt/verilator /opt/verilator
# Installed (configure --prefix) Verilator locates its own root; VERILATOR_ROOT must stay unset.
ENV PATH=/opt/verilator/bin:${PATH}

COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock \
 && rm /tmp/requirements.lock \
 && python3 -c "import cocotb, pytest; print('cocotb', cocotb.__version__, 'pytest', pytest.__version__)"

# Tests must not write bytecode or pytest caches into the (read-only) mounted repo.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTEST_ADDOPTS="-p no:cacheprovider" \
    HOME=/tmp

LABEL org.opencontainers.image.title="mcsa-lite-v2-sim" \
      org.opencontainers.image.description="Pinned Verilator 4.038 + cocotb 1.9.2 simulation flow for MCSA-Lite v2.0" \
      mcsa.verilator="4.038 (0cd4a57ad94d253bf0162c569c1b0031a8ce4ff4)" \
      mcsa.cocotb="1.9.2" \
      mcsa.pytest="6.2.5"

WORKDIR /repo
CMD ["bash"]
