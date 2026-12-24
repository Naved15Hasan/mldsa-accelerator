# S2_12 NUM_CTX=2 — 150 MHz Timing Root-Cause Analysis

Source: worker scratch build `/tmp/s212_a/vivado/build/post_route_pass1.dcp` (2026-12-24 ~04:05Z),
re-timed **unpadded** (setup/hold uncertainty reset to 0) with `report_timing_summary` +
`get_timing_paths -max_paths 2000 -nworst 1 -slack_lesser_than 0`.

| Metric | NUM_CTX=1 (S2_10) | NUM_CTX=2 (this run) | S2_12 target |
|---|---|---|---|
| WNS | +0.329 ns | **-0.772 ns** | >= 0.000 |
| TNS | 0 | -370.8 ns (2,091 endpoints) | 0 |
| WHS | +0.113 | +0.112 | >= 0 |
| Slice LUTs | 34,465 | 40,369 | <= 45,000 |
| BRAM36 | 30 | 57 | <= 60 |

Failing paths: median **5 logic levels, 82% route delay** (max 9 levels). This is a placement/distance
problem layered on two new combinational structures that only exist when NUM_CTX > 1.

## Family A — sequencer -> engine_arbiter -> engine config (worst paths, -0.77 ns, 8-9 levels)
- e.g. `gen_seq[0].u_seq/ph_a1_q_reg[3] -> u_pwm/a_w_reg[0]` (-0.772, 9 LUTs, 5.65 ns route),
  `gen_seq[0|1].u_seq/ph_a1_q -> u_aux/cfg_omega_q / u_aux/state_reg` (-0.68/-0.63).
- Cause: `rtl/core/engine_arbiter.sv` `gen_ooo_scheduler` (NUM_CTX>1) is fully combinational:
  ctx_cmd_valid -> eligibility (inflight_cnt compare) -> round-robin ctx+eng pick -> cmd_fire ->
  per-field mux of every command field -> engine capture regs; and eng_cmd_ready -> cmd_fire ->
  ctx_cmd_ready -> both sequencers' next-state. With NUM_CTX=1 this was a wire pass-through.
  Both sequencers (grown by S2_07/S2_08 overlap logic) now sit physically far from shared engines.
- Fix (no SSOT impact): register the arbiter's engine-side output — 1-entry skid/register slice
  after the RR pick (registered `eng_cmd_valid` + fields, `ctx_cmd_ready` from slice-empty), and
  register `ctx_done_valid` routing. Cost: +1 cycle per engine *command* (commands are per-poly
  ops of 65-129+ cycles) — expect <1% latency change; NUM_CTX=1 pass-through path unchanged.

## Family B — engine/host request -> per-ctx memory slice BRAM inputs (bulk of TNS)
- Endpoint counts: u_pwm->slice[1] 151, u_rej_ntt_poly->slice[1] 122, u_pwm->slice[0] 115,
  u_packer->slice[0] 110, u_aux->slice[1] 108, u_aux->slice[0] 89, u_ntt->slice[1] 61;
  host: `u_host_mmio/host_mem_ctx_q_reg[0] -> slice[0].ram_yw_reg_1/DIPADIP` (-0.711, 5 LUTs, 84% route).
- Cause: every engine port now fans out by ctx_id to two slices (57 BRAMs spread over the die);
  the ctx_id bit selects address/data/we and then the slice-local port arbiter drives BRAM pins.
  High fanout of a single ctx_id/select flop + long BRAM routes.
- Fixes that preserve the frozen **2-cycle BRAM read latency** (SSOT law 4):
  1. Pre-decode ctx_id at the *source* register into one-hot per-slice request-valid flops, and
     duplicate the address/wdata source registers per slice (same cycle -> no added latency);
     use `max_fanout`/register duplication on `host_mem_ctx_q` and engine ctx_id regs.
  2. Host MMIO path is not latency-critical: add a pipeline register on host -> slice (as S2_01
     did for Port 0 at NUM_CTX=1).
  3. Floorplan: Pblock per ctx slice (its BRAM columns + port mux/arb) and keep shared engines
     between them; phys_opt fanout replication on remaining select nets.
  Do NOT add a request register inside the pool (would make reads 3 cycles).

## Secondary (small, likely fixed by A/B placement relief)
- u_k0_sponge internal (-0.25), u_k1 internal (-0.30), u_pwm internal (-0.21).

## Suggested order
A (arbiter register slice) -> B2 (host pipe) -> B1 (source-side select decode/duplication) -> B3 Pblocks,
re-time unpadded after each; keep `gate_s2_11_ctx2_core` + `gate_t12_acvp_full` bit-exact and re-run
NUM_CTX=1 soak to confirm no regression.

---

## Resolution (implemented, S2_12)

All structural changes are NUM_CTX>1-only (generate on `SLV_CTX`/`REG_CTX_SEL`): the NUM_CTX=1
netlist/latency is unchanged and `gate_t12_acvp_full` stays bit-exact.

1. **Family B — per-(ctx, slice) pre-decoded request valids.** Every requester (`ntt_8bfu`,
   `pwm_8lane` group lanes, `hash_keccak0` Mu-Gen/RejNTTPoly, `hash_keccak1`, `aux_poly_units`,
   `packer_8mode`, `mcsa_host_mmio`) now registers `mem_slice_vld[c*4+s] = slice_valid & (ctx==c)`
   alongside its request (same cycle, same enable; `max_fanout` 8/16). `ctx_mem_pool`
   `PRE_CTX_SLICE` consumes them directly, so the ctx_id compare LUT + its ~92-fanout net leave the
   request -> RR arbitration -> BRAM path. Each engine carries an `ifndef SYNTHESIS` `$fatal` twin
   check (`slice_valid & ctx match`), exercised by `test_dual_ctx_interleave`. The frozen 2-cycle
   BRAM read latency is untouched (no register inside the pool).
   Host MMIO: the port-0 request clears on `host_mem_req_ready` instead of using it as a CE.
2. **Family A — `engine_arbiter` `REG_CTX_SEL` + `REG_CMD_SLOT`.** Registered round-robin context
   select plus a 1-entry registered command slot: `ctx_cmd_ready` is a pure register function,
   `eng_cmd_valid = slot_vld_q & eng_cmd_ready` (S2_11 host-mux handshake invariant kept), so the
   sequencer command cone ends at the slot (+1 cycle per engine command). `ALLOW_MULTI_INFLIGHT_CTX`
   lets a context queue behind its own in-flight command (as the NUM_CTX=1 pass-through does):
   the S2_11 one-in-flight rule had cost the NTT 2-slot overlap (board Sign 237 us -> 199 us,
   Verify 34.9 us -> 26.8 us once lifted).
3. **Secondary:** `aux_poly_units` HintBitPack ring landing register (pool rdata -> gt1 -> LUTRAM),
   `ntt_8bfu` `pipe_is_intt` `max_fanout=64`.
4. **Placement:** the doubled pool fabric left level-4 E/W routing congestion near the BRAM
   columns with `place_design -directive Explore`. Sweep on the final netlist (same
   post_synth.dcp, real WNS): Explore -0.087, AltSpreadLogic_high +0.093, ExtraTimingOpt
   +0.052 / +0.132 / full-flow +0.163 at 0.5 / 0.7 / 0.6 ns over-constraint.
   `vivado/build_bitstream.tcl` uses ExtraTimingOpt for NUM_CTX>1 (Explore for NUM_CTX=1;
   `MCSA_PLACE_DIRECTIVE` overrides).
5. **Vivado 2024.2 crash guard:** the optional post-route pass 2 (`phys_opt_design -directive
   ExploreWithHoldFix` + re-route) segfaulted in `HAPSPinSwap -> HARTReEntrantRoute` in 2 of 6
   NUM_CTX=2 runs (incl. an in-repo gate run whose pass 1 was already +0.162 ns). For NUM_CTX>1 the
   build now ships pass 1 when its unpadded signoff WNS >= +0.100 ns and hold is clean; pass 2
   (keep-best) still runs otherwise. NUM_CTX=1 flow unchanged.

| Build | WNS (real) | TNS | Failing endpoints |
|---|---|---|---|
| S2_11 RTL (above) | -0.772 | -370.8 | 2,091 |
| + pre-decoded valids, registered ctx select | -0.692 | -20.8 | 155 |
| + cmd slot, aux ring, NTT fanout | -0.124 | -0.67 | 10 |
| + multi-inflight, ExtraTimingOpt (final, in-repo gate) | **+0.162** | **0** | 0 |

Final signoff (`make gate_s2_12_ctx2_silicon`, in repo, pass 1 shipped): WNS +0.162, TNS 0,
WHS +0.100, 40,322 LUT, 32 DSP48E1, 57 BRAM36, no ULMTCS-1/REQP-1839/REQP-1840/RBOR-1. Silicon (NUM_CTX=2 bitstream): Mode-2 Sign 199.33 us/job
(29,899 cyc; NUM_CTX=1 S2_10 197.96), Verify 26.81 us (26.70), KeyGen-65 78.81 us; dual-context
Sign || KeyGen + Verify prep + Verify, same-batch Sign || Verify (makespan x1.24 vs serialized) and
tampered-Verify || Sign all bit-exact.
