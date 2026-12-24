#!/usr/bin/env bash
# Fetch and build the external ML-DSA oracles used by the validation campaign (workstream extref).
#
#   (a) mldsa-native (pq-code-package), C, pinned tag/commit below. Built as one shared library per
#       parameter set in two flavours: portable C ("c") and the x86_64 AVX2 native backend ("x86").
#   (b) dilithium-py (GiacomoPope), pure Python, pinned wheel version + SHA-256. NOT derived from the
#       pq-crystals C code.
#   (c) pq-crystals reference (github.com/pq-crystals/dilithium, ref/), pinned commit, one shared
#       library per mode (2/3/5 = ML-DSA-44/65/87) with an injectable randombytes() so that
#       KeyGen(xi) is deterministic.
#
# Everything goes to tools/extref/build/ (gitignored). Idempotent: re-running skips finished steps
# unless FORCE=1. Writes tools/extref/build/pins.json with the exact versions built.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="${HERE}/build"
SRC="${B}/src"
LIB="${B}/lib"
PYD="${B}/pydeps"
CC="${CC:-gcc}"
JOBS="${JOBS:-8}"

MLDSA_NATIVE_URL="https://github.com/pq-code-package/mldsa-native"
MLDSA_NATIVE_TAG="v2.1.0"
MLDSA_NATIVE_COMMIT="c9999d77599a9f0f0281ad745ad59a83f177b22c"

PQC_URL="https://github.com/pq-crystals/dilithium"
PQC_COMMIT="d35ba3fe5449bee3e6d43e1f296c3ca818bd36be"   # master, 2026-06-03 (FIPS 204 final API)

DPY_VERSION="1.5.1"
DPY_WHEEL_SHA256="${DPY_WHEEL_SHA256:-21ab0cbd56e959d22b9dca59bd8af0e2a6f73703b14ad71d483ecf70438c73d7}"

mkdir -p "${SRC}" "${LIB}" "${PYD}"

checkout() {  # url dir commit [tag]
  local url="$1" dir="$2" commit="$3" tag="${4:-}"
  if [[ ! -d "${dir}/.git" ]]; then
    if [[ -n "${tag}" ]]; then
      git clone -q --depth 1 --branch "${tag}" "${url}" "${dir}"
    else
      git clone -q "${url}" "${dir}"
    fi
  fi
  if [[ "$(git -C "${dir}" rev-parse HEAD)" != "${commit}" ]]; then
    git -C "${dir}" fetch -q --depth 1 origin "${commit}" || git -C "${dir}" fetch -q origin
    git -C "${dir}" -c advice.detachedHead=false checkout -q "${commit}"
  fi
  local got; got="$(git -C "${dir}" rev-parse HEAD)"
  [[ "${got}" == "${commit}" ]] || { echo "pin mismatch in ${dir}: ${got} != ${commit}" >&2; exit 1; }
}

# ---------------------------------------------------------------- (a) mldsa-native
checkout "${MLDSA_NATIVE_URL}" "${SRC}/mldsa-native" "${MLDSA_NATIVE_COMMIT}" "${MLDSA_NATIVE_TAG}"
MN="${SRC}/mldsa-native/mldsa"
MN_CFLAGS=(-O3 -fPIC -shared -std=c99 -fomit-frame-pointer -DMLD_CONFIG_NO_RANDOMIZED_API -I"${MN}")
pids=()
for lvl in 44 65 87; do
  out_c="${LIB}/libmldsa_native${lvl}_c.so"
  if [[ "${FORCE:-0}" == 1 || ! -f "${out_c}" ]]; then
    "${CC}" "${MN_CFLAGS[@]}" -DMLD_CONFIG_PARAMETER_SET=${lvl} -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa${lvl} \
      "${MN}/mldsa_native.c" -o "${out_c}" & pids+=($!)
  fi
  out_x="${LIB}/libmldsa_native${lvl}_x86.so"
  if [[ "${FORCE:-0}" == 1 || ! -f "${out_x}" ]]; then
    "${CC}" "${MN_CFLAGS[@]}" -DMLD_CONFIG_PARAMETER_SET=${lvl} -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa${lvl} \
      -DMLD_FORCE_X86_64 -mavx2 -mbmi2 -mpopcnt \
      -DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLD_CONFIG_USE_NATIVE_BACKEND_FIPS202 \
      "${MN}/mldsa_native.c" "${MN}/mldsa_native_asm.S" -o "${out_x}" & pids+=($!)
  fi
done

# ---------------------------------------------------------------- (c) pq-crystals reference
checkout "${PQC_URL}" "${SRC}/pqcrystals-dilithium" "${PQC_COMMIT}"
PQ="${SRC}/pqcrystals-dilithium/ref"
# Injectable randombytes: extref_set_random() preloads the bytes the next randombytes() calls return.
cat > "${B}/pqc_randombytes_inject.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <string.h>
static uint8_t g_buf[256];
static size_t g_len = 0, g_pos = 0;
void extref_set_random(const uint8_t *in, size_t len) {
  if (len > sizeof g_buf) len = sizeof g_buf;
  memcpy(g_buf, in, len); g_len = len; g_pos = 0;
}
void randombytes(uint8_t *out, size_t outlen) {
  size_t i;
  for (i = 0; i < outlen; i++) out[i] = (g_pos < g_len) ? g_buf[g_pos++] : 0;
}
EOF
PQ_SRCS=(sign.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c symmetric-shake.c fips202.c)
for mode in 2 3 5; do
  out="${LIB}/libpqcrystals_ref${mode}.so"
  if [[ "${FORCE:-0}" == 1 || ! -f "${out}" ]]; then
    ( cd "${PQ}" && "${CC}" -O3 -fPIC -shared -fomit-frame-pointer -DDILITHIUM_MODE=${mode} \
        "${PQ_SRCS[@]}" "${B}/pqc_randombytes_inject.c" -o "${out}" ) & pids+=($!)
  fi
done

# ---------------------------------------------------------------- (b) dilithium-py
if [[ "${FORCE:-0}" == 1 || ! -d "${PYD}/dilithium_py" ]]; then
  rm -rf "${B}/wheels" && mkdir -p "${B}/wheels"
  python3 -m pip download -q --no-deps --only-binary=:all: "dilithium-py==${DPY_VERSION}" -d "${B}/wheels"
  python3 -m pip install -q --no-deps --upgrade --target "${PYD}" "${B}"/wheels/dilithium_py-${DPY_VERSION}-*.whl
fi
WHL="$(ls "${B}"/wheels/dilithium_py-${DPY_VERSION}-*.whl 2>/dev/null | head -1 || true)"
WHL_SHA="$( [[ -n "${WHL}" ]] && sha256sum "${WHL}" | cut -d' ' -f1 || echo unknown)"
if [[ -n "${DPY_WHEEL_SHA256}" && "${WHL_SHA}" != "${DPY_WHEEL_SHA256}" ]]; then
  echo "dilithium-py wheel hash mismatch: ${WHL_SHA}" >&2; exit 1
fi

rc=0
for p in "${pids[@]}"; do wait "${p}" || rc=1; done
[[ ${rc} == 0 ]] || { echo "extref build FAILED" >&2; exit 1; }

python3 - "${B}/pins.json" <<EOF
import json, sys, hashlib, glob, os, subprocess
libs = {os.path.basename(p): hashlib.sha256(open(p,'rb').read()).hexdigest()
        for p in sorted(glob.glob("${LIB}/*.so"))}
pins = {
  "mldsa-native": {"url": "${MLDSA_NATIVE_URL}", "tag": "${MLDSA_NATIVE_TAG}", "commit": "${MLDSA_NATIVE_COMMIT}",
                   "flavours": {"c": "portable C", "x86": "x86_64 AVX2 native arith+FIPS202 backend"}},
  "pq-crystals-ref": {"url": "${PQC_URL}", "branch": "master", "commit": "${PQC_COMMIT}", "dir": "ref/",
                      "note": "randombytes() replaced by an injectable buffer (KeyGen(xi) determinism)"},
  "dilithium-py": {"pypi": "dilithium-py", "version": "${DPY_VERSION}", "wheel_sha256": "${WHL_SHA}",
                   "upstream": "https://github.com/GiacomoPope/dilithium-py"},
  "cc": subprocess.run(["${CC}", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
  "libs_sha256": libs,
}
json.dump(pins, open(sys.argv[1], "w"), indent=2)
print("extref build OK:", ", ".join(libs))
EOF
