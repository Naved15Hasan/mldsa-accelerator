# Silicon-only Sign bug: rejected-attempt hint packet in the MMIO hint FIFO

**Found:** 2026-12-24, while benchmarking Cold-A/Warm-A Sign on the Nexys A7 over every
deterministic ACVP SigGen vector (`host/bench_cold_warm.py`).
**Affected:** every bitstream up to and including S2_12 (NUM_CTX=1 and NUM_CTX=2).
**Fixed in:** `rtl/top/mcsa_host_mmio.sv` (`gen_hint_fifo`), with the regression test
`tb/unit/test_host_mmio_hint_fifo.py`, which is part of `make gate_t14_wrapper`.

## Symptom

ML-DSA-44 ACVP SigGen tgId 1 tcId 11 (482-byte message, 100-byte context, kappa = 16,
so 5 attempts) produced a wrong signature on the board. This happened in every mode:
Cold-A, Warm-A, and with mu streamed or supplied externally. The other 14 vectors in that
group passed. `c_tilde` and `z` were bit-exact. The difference was confined to the hint
field `h` (84 of its 84 bytes).

The host had read **16** beats from the hint FIFO. A correct `h` for ML-DSA-44 is 11 beats
(omega + k = 84 bytes). The first 11 beats were a complete, well-formed packet from an
earlier attempt. The last 5 beats were the first 5 beats of the correct packet.

## Root cause

The speculative Sign runs HINT_PACK for an attempt and only then applies the final
`hint weight <= omega` check. When an attempt passes the z / r0 norm checks but fails the
omega check, its packet has already been streamed into the host-visible 16-entry hint
FIFO. The accepted attempt then streams a second 11-beat packet. The FIFO stopped
accepting at 16 entries, so the host read 11 beats of the rejected packet plus 5 beats of
the accepted one.

Any Sign whose rejected attempts include an omega-only rejection hits this bug, at any
security level. It is rare per vector, which is why the earlier board checks never saw it:
they used only the first ACVP vector per level.

## Why simulation missed it

The integration testbench (`tb/integration/test_full_acvp_wycheproof.py`,
`_aux_hint_listener`) taps `aux_out` at the `mcsa_core` boundary. It keeps only the last
tlast-terminated packet and never instantiates the MMIO FIFO. It therefore always saw the
right `h`. That listener passing on all 360 SigGen vectors also confirms the property the
fix relies on: **the last packet of a Sign job is the accepted attempt's packet.**

## Fix

Each per-context FIFO now records whether the last beat it accepted carried `tlast`. A
push that arrives after a `tlast` starts a new packet: the FIFO restarts, so the new beat
goes to entry 0 and the count becomes 1. The FIFO therefore always holds only the latest
packet (at most 11 beats for any level). An unterminated stream still saturates at 16
entries, as before. A host clear (`0x9C` bit 1) also clears the packet-done flag.

## Verification

- `tb/unit/test_host_mmio_hint_fifo.py` runs for NUM_CTX=1 and NUM_CTX=2. It covers:
  - a single packet round trip;
  - 2 and 3 back-to-back packets, where only the last one is read;
  - per-context isolation;
  - clear, and saturation of an unterminated stream.

  The rejected-packet case fails on the pre-fix RTL and passes on the fix.
- Verilator 4.038 ignores `-GNUM_CTX` when `mcsa_host_mmio` is the top level. The
  NUM_CTX=2 case therefore elaborates through `tb/unit/tb_host_mmio_ctx2_wrap.sv`, and each
  test asserts the elaborated `HW_CFG.NUM_CTX` before it runs.
- On the board, all deterministic ACVP SigGen vectors (15 per level × 3 levels) are checked
  bit-exact by `host/bench_cold_warm.py` on the rebuilt bitstreams. See `docs/bench/`.
