---
trigger: always_on
---
# MCSA-Lite v2.0 Non-Negotiable Hardware Laws

1. **SSOT Authority:** `docs/mcsa_sprint_1_ssot_nexys_a7_100t_poc.md` is immutable truth. Never alter acceptance criteria, weaken assertions, or mock out NIST ACVP/Wycheproof vectors.
2. **Target & Clocking:** Digilent Nexys A7-100T (`XC7A100T-1CSG324C`), single synchronous `clk_sys` at 150 MHz (6.667 ns period). Zero internal CDC, zero latches, zero vendor-locked encrypted IP. Pure clean-room SystemVerilog-2012.
3. **Zero-Rewrite ZCU102 Scalability:**
   - All datapath modules (Teams 1–3) MUST be strictly stateless with respect to context.
   - Carry `ctx_id` (`CTX_W` wide) on every `poly_mem_if`, `exec_cmd_if`, and `axi4s_msg_if` transaction.
   - Connect engines exclusively through `engine_arbiter.sv` (wire pass-through when `NUM_CTX == 1`).
   - Preserve `{ctx_id, local_addr}` BRAM sandboxing, 16-bit FIPS 204 `kappa` separate from `iter_cnt`, and polynomial-granular `poly_fail_flag` evaluated strictly after coefficient 255.
4. **Frozen Datapath Specs:**
   - Memory bus: 184-bit words (8 x 23-bit coeffs/cycle, 32 words/poly), deterministic **2-cycle BRAM read latency**.
   - NTT/INTT: 8-BFU lazy redundant range `[0, 4q)` (25-bit internal), 128 cyc/poly, 2 cascaded `DSP48E1` per BFU (`PCOUT >> 17`), shift-and-add mod `q = 2^23 - 2^13 + 1`.
   - PWM/MAC: 8-lane (32 cyc/poly, 16 `DSP48E1`).
   - Keccak: 2x 1-round `Keccak-f[1600]` (Keccak-0: Mu-Gen + `RejNTTPoly`; Keccak-1: `ExpandMask`, `RejBoundedPoly`, `c_tilde`, `SampleInBall`).
5. **Budget Ceiling (Sprint 1):** Total <= 29,000 LUTs (target), 32 DSP48E1, 44 BRAM36 (28 BRAM36 per context slice, 12 BRAM36 Matrix-A cache with 256-bit `rho_tag`).
