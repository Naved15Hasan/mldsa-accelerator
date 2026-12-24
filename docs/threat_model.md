# MCSA-Lite v2.0 threat model

*Scope:* the RTL in `rtl/` at commit `5bcab58` (RTL unchanged since `10d36fa`). Two builds: NUM_CTX=1 and
NUM_CTX=2, both on the Nexys A7-100T at 150 MHz, host attached over a 3 Mbps UART. The companion inventory of
data-dependent timing is `docs/validation/timing_sources.md` (IDs T01-T16 below refer to it).

**Phase A claim.** MCSA-Lite v2.0 is evaluated for functional conformance (FIPS 204), latency and throughput
only (eval plan C1-C9). It makes **no** claim of constant-time behaviour, side-channel resistance or fault
resistance. This document records what an attacker could target, what the design does today, and what is out of
scope. It is not evidence of security.

## 1. System and trust boundary

```
 host PC (trusted) ── USB-UART 3 Mbps ── uart_axi_bridge ── AXI4-Lite ─┬─ mcsa_csr_hpm  (one bank per context)
                                                                       └─ mcsa_host_mmio (context-banked window)
                                                                               │
                                       mcsa_core: ctx_sequencer[NUM_CTX] ── engine_arbiter x5 ── NTT, PWM,
                                       Keccak-0 (Mu-Gen, ExpandA), Keccak-1, Aux; ctx_mem_pool (per-context BRAM slices)
```

**The host is inside the trust boundary today.** It:

- supplies all randomness: ξ for KeyGen, and rnd for hedged Sign. There is no on-chip TRNG.
- loads sk/pk through the packer, and reads back pk, sk and signatures.
- computes HashML-DSA pre-hashes, and μ for the internal / ExternalMu interfaces. On-chip Mu-Gen hashes ctx‖M
  only for the external pure interface (`hw_sign` in `tb/integration/test_full_acvp_wycheproof.py`).
- chooses Cold-A or Warm-A by writing, or not writing, `BANK_MAT_A`.

**The UART is unauthenticated and unencrypted.** Anyone who can drive it *is* the host.

**Only the FPGA fabric is outside the host's control.** Everything the host can do over MMIO is allowed
behaviour (§4, A4).

## 2. Assets

| Asset | Where on chip | Lifetime | Who can read it today |
|---|---|---|---|
| sk = (ρ, K, tr, s1, s2, t0) | `BANK_KEYS` s1/s2/t0/t1 (time domain, never modified); `BANK_META` ρ, K, tr | until overwritten; **no zeroization** | host via MMIO (any context bank) |
| NTT-domain ŝ1/ŝ2 cache (ML-DSA-44/65) | free `BANK_KEYS` / `BANK_SCRATCH` slots, computed once per Sign | until overwritten | host via MMIO |
| ξ (KeyGen seed), ρ′ | `BANK_META` poly 7 / poly 1 | until overwritten | host |
| rnd, ρ″ | `BANK_META` poly 7 / poly 1 (det. Sign: rnd zeroed by `PREP_ZERO_RND`) | until overwritten | host |
| y (mask), ŷ | `BANK_Y_PING/PONG`; y stays in the NTT domain (S2_07) | **the last attempt's ŷ remains after the job** | host via MMIO: ŷ, z and c reveal s1 |
| w, w1, r0, ct0, z, h of every attempt | `BANK_W_PING/PONG`, `BANK_SCRATCH` | until overwritten | host via MMIO |
| Rejected attempts' hint stream | per-context 16-entry HINT_PACK FIFO | dropped on reject since `0b4b9d4` | none (before `0b4b9d4`, a rejected attempt's packet could reach the host) |
| μ, c̃ | `BANK_META` poly 3 / 5 | until overwritten | host |
| ρ-cache (Matrix A + 256-bit tag + level) | `BANK_MAT_A` + per-context tag in `ctx_mem_pool` | until a `BANK_MAT_A` write or a different ρ | contents are public (derived from pk); hit/miss reveals key reuse (T03) |
| Timing / telemetry | `HPM_TOTAL`, `HPM_NTT`, `HPM_PWM`, `HPM_SPEC`, `final_kappa`, `cache_hit` | per job | host; in NUM_CTX=2 any bank (T13, T14) |

## 3. Attackers considered

| ID | Attacker | Capability | In scope for Phase A? |
|---|---|---|---|
| A1 | Remote timing observer | measures end-to-end latency of signing requests (E2E boundary), possibly many | **Documented only** (timing_sources.md); no claim |
| A2 | Local power / EM | probes on the FPGA supply or near the package | **Out of scope** (no CW305/SAKURA, eval plan §6) |
| A3 | Fault injection | clock / voltage glitch, laser, EM fault | **Out of scope** (no glitch hardware, eval plan §6) |
| A4 | Malicious host | full UART/MMIO control | **Out of model**: the host is trusted (§1); consequences listed below |
| A5 | Malicious co-tenant context (NUM_CTX=2) | owns one context bank; the other context belongs to a victim | **Documented only**; the hardware does not isolate contexts against it (below) |

### A1: remote timing

- **Attempt count (T01).** Sign latency reveals the number of attempts, which is public by design.
- **Rejection reason and position (T02).** Within each attempt, the speculative pipeline aborts at the first
  failing polynomial. The time an attempt takes therefore encodes which check failed and where.
  - Simulated medians for ML-DSA-44: NORM_Z abort 2,555 cycles, LOWBITS_CHK 3,755, accept 6,390.
  - Those depend on unreleased secret-dependent z, r0 and ct0.
- **Cold vs Warm (T03).** Cold-A vs Warm-A reveals whether two consecutive jobs used the same key.
- **E2E is not a shield.** E2E adds UART noise (milliseconds) and shifts the distribution, but does not remove
  the variation.
- **What would help.** Fixed-schedule attempts (always run the full z / r0 / ct0 / hint phases before
  deciding), or padding each attempt to its worst case. Both cost latency. Neither is implemented.

### A2: power / EM

There are no countermeasures: no masking, no shuffling, no hiding. NTT, PWM, the aux norm checks and the Keccak
datapaths process unmasked secret polynomials (s1, s2, t0, y), and one Keccak round runs per cycle on the
secret seeds ρ′/ρ″/K. The design should be assumed vulnerable to standard SPA/DPA/template attacks on ML-DSA.
TVLA and attacks are out of scope (eval plan §6).

### A3: fault injection

The design has no fault countermeasures:

- no redundant computation;
- no verify-after-sign;
- no integrity check on sk in BRAM;
- no protection of the loop / abort control (`s1_reject`, `s1_accept`, `final_kappa`).

**Deterministic Sign is a known DFA target.** Signing the same message twice with one fault yields a
differential pair. Hedged Sign removes that, but its rnd comes from the host. Skipping a rejection check
(forcing `s1_accept`) releases a signature that should have been rejected, which is the
"loop-abort / skipped-check" class of attacks.

### A4: malicious host (consequences of trusting it)

- **Reads every secret directly.** It can read `BANK_KEYS` (sk), `BANK_META` (K, ρ′, ρ″) and
  `BANK_Y_PING/PONG` (ŷ of the last attempt) over MMIO for any context. The host-address check in
  `mcsa_host_mmio.sv` (`h_addr_ok`) bounds poly indices only; it is not access control.
- **Controls the randomness.** It chooses rnd and ξ, so it can force deterministic or repeated randomness.
- **Has an exact timing oracle.** It reads exact cycle counts (T14).
- **Binds μ to the public key, or fails to.** In the internal and ExternalMu Verify interfaces the
  accelerator takes μ as given and does not recompute tr = H(pk). μ only binds the key if the host
  computed it from the tr of the *same* pk it uploads. If the host gets this wrong, a modified pk can
  verify. The xcheck campaign found that flips of low t1 bits are accepted in 3,616 of 74,856 such
  negatives (docs/validation/results/xcheck/), and every reference implementation behaves the same
  way. This is FIPS 204 behaviour for ExternalMu, not a defect, but the caller must uphold it.

Moving the host outside the trust boundary would need several additions together:

- an on-chip TRNG;
- sk import that is write-only (or wrapped);
- read-protection of the KEYS / META / Y / W / SCRATCH banks;
- zeroization of BRAM after each job and on soft reset. Soft reset today only squashes in-flight memory
  requests (`ctx_mem_pool.sv` ~1600) and does not clear contents.

### A5: malicious co-tenant context (NUM_CTX=2)

**What the hardware provides (helps):**

- **Per-context BRAM slices**, sandboxed by `{ctx_id, bank, poly, word}`. A sequencer lane can only address its
  own context; out-of-sandbox requests are sunk.
- **Per-context ρ tags.** There are no cross-context cache hits; seed swaps were checked in
  `cocotb_dual_ctx_keygen_rho_isolation`, which this workstream re-ran on the current RTL (PASS).
- **Per-context Mu-Gen completion flags and HINT_PACK FIFOs.**
- **Per-context CSR banks** for job control.

**What the hardware does not provide (hurts):**

- **No access control between context banks.** Context c's MMIO window is selected only by address bits
  `[8 +: CTX_W]`. A tenant with raw UART access can read the other tenant's sk. Isolation therefore requires
  a trusted host driver that mediates every MMIO access.
- **Shared engines leak timing (T12).** One NTT, PWM, Keccak-0, Keccak-1 and Aux engine are round-robin shared.
  The victim's secret-dependent schedule (T02) modulates the co-tenant's own latency. Measured in simulation:
  Verify-65 4,024 → 6,332 cycles (+57 %) and Sign-65 16,602 → 18,175 cycles (+9.5 %) when the other context
  runs concurrently.
- **Shared HPM counters (T13).** Every bank's `HPM_NTT` / `HPM_PWM` counts the shared engines' busy cycles for
  *both* contexts, giving a cycle-exact co-tenant activity counter with no timing measurement needed.
- **Global soft reset.** CTRL[1] from any bank resets every context (`mcsa_nexys_top.sv`, `soft_reset_any`).
  A co-tenant can abort the victim's job at will, which is denial of service and also a fault-like
  primitive (A3).
- **Shared host Keccak-1 / Aux ports.** In NUM_CTX=2, host HASH_TR / HINT_UNPACK for one context interleave with
  the other context's Keccak-1 / Aux work (`gen_k1_host_interleave`). This is another interference path, seen
  in the S2_11 host-engine storm test.

## 4. Mechanisms that help or hurt (summary)

| Mechanism (RTL) | Effect | Against |
|---|---|---|
| Poly-granular early abort in the speculative Sign loop (`ctx_sequencer` s1_reject) | **hurts**: rejection reason / position in timing (T02) | A1, A5 |
| ρ-cache hit path (`ctx_mem_pool` tags, `ST_KV_CHECK_RHO`) | **hurts**: key-reuse linkability (T03); per-context tags **help** against A5 cache cross-talk | A1 / A5 |
| Exact HPM / `final_kappa` / `cache_hit` CSRs | **hurts**: cycle-exact oracle (T14) | A4, A5 |
| HPM NTT/PWM busy counters fed by global busy (`mcsa_nexys_top` 274-313) | **hurts**: cross-context counter (T13) | A5 |
| Round-robin shared engines (`engine_arbiter` REG_CTX_SEL) | **hurts**: cross-context interference (T12); fair RR at least bounds starvation | A5 |
| No BRAM zeroization; soft reset does not clear | **hurts**: secrets and last ŷ persist | A4, A5 (with raw MMIO) |
| Context-banked MMIO without access control | **hurts** | A5 |
| Global soft reset | **hurts**: DoS / abort primitive | A5, A3 |
| Host-supplied rnd / ξ, deterministic mode | **hurts** if the host's RNG is weak; deterministic mode is DFA-prone | A3, A4 |
| Per-context BRAM sandbox, per-context ρ tags, per-context hint FIFOs and μ flags | **helps** | A5 |
| Hint FIFO drops rejected attempts' packets (`0b4b9d4`) | **helps**: rejected-attempt hint data never reaches the host | A1/A4 (rejected-signature leakage) |
| Strict range checks on unpack (packer `strict`), Wycheproof malformed-hint rejection (aux HINT_UNPACK) | **helps**: malformed sk / pk / sig are rejected | malformed-input attacks |
| Full-length c̃ comparison in Verify (no early exit) | **helps**: Verify outcome timing does not reveal the mismatch position | A1 (Verify works on public data anyway) |
| ExpandMask has no rejection; ExpandS rejection is independent of accepted values | **neutral** (T05, T07) | A1 |

## 5. Explicitly out of scope (Phase A)

- Power/EM TVLA and attacks, and physical fault injection (no CW305 / SAKURA / glitch hardware).
- Formal side-channel or fault proofs.
- Constant-time redesign of the Sign loop.
- Host-side security (OS, driver, RNG quality).
- An independent human security review.
- Supply chain and bitstream confidentiality / authentication. The 7-series bitstream is not encrypted; JTAG is
  open on the Nexys board.

These follow in Phase B or need hardware or accounts that are not available (eval plan §6).
