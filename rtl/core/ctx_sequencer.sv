// =============================================================================
// File        : rtl/core/ctx_sequencer.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Per-Context Sequencer for FIPS 204 KeyGen, Verify, and
//               2-Stage Cross-Attempt Speculative Sign (T10 + T11).
//               - Pure parameterized per-context controller (scales from
//                 NUM_CTX=1 to NUM_CTX=8 via my_ctx_id).
//               - Connects upstream of engine_arbiter.sv across 5 engines:
//                 NTT/INTT, PWM/MAC, Keccak-0, Keccak-1, and Aux Poly Units.
//               - Queries ctx_mem_pool 256-bit rho_tag cache directory and
//                 bypasses Matrix-A expansion automatically on warm-A hits.
//               - Sign 2-Stage Speculative Loop (Stage0: k+1 | Stage1: k):
//                 * Ping-pong BANK_Y_PING/PONG & BANK_W_PING/PONG.
//                 * Concurrent Stage0 (ExpandMask -> NTT(y) -> A*y -> INTT(w))
//                   on idle k1/ntt/pwm engines with strict Stage1 priority and
//                   valid/ready command-lock stability under backpressure.
//                 * Speculative entropy conservation: partial or complete
//                   Stage0 progress is promoted directly to Stage1 without
//                   re-running ExpandMask/NTT/MatMul; halted cleanly on accept.
//                 * 16-bit FIPS 204 kappa counter separate from attempt count.
//                 * Polynomial-granular poly_fail_flag early abort on z, r0,
//                   ct0, MakeHint, and total hint-weight check.
//               - Deterministic 2-cycle BRAM read latency on BANK_META reads.
//
//               S2_07 (Action Plan Rank 3.3) NTT 2-slot issue + Sign NTT cuts:
//               - ntt_8bfu is driven through a 2-deep in-order tag FIFO
//                 ({owner, fwd/inv} per slot; owners S1/S0/PREP/DROP), so the
//                 engine's built-in 2-slot LOAD/EXEC/STORE overlap runs at its
//                 129 cyc/poly rate. NTT commands pass through a registered
//                 command stage (loaded only while the FIFO has a free slot;
//                 engine-facing valid/payload are register outputs, issue
//                 counters advance from a registered load pulse) so the
//                 arbitration cone never feeds the fire -> counter-CE path.
//                 Vector loops (KG_NTT_S1, KG_INTT_AS1,
//                 VF_NTT_Z, VF_NTT_T1, VF_INTT_W, SG_RESTORE_S1) keep separate
//                 issue (v_iss_q) and done (idx_*) counts; Stage0 / promoted
//                 Stage0 (S1_FINISH_S0) are counter dataflow pipelines where
//                 NTT(y[j]) starts as soon as ExpandMask(y[j]) is done and
//                 INTT(w[i]) as soon as matrix row i is done.
//               - S1_INTT_Y is deleted: y stays in the NTT domain and
//                 z = INTT(NTT(y) + c^ o s1^) (== y + c*s1 mod q, canonical).
//               - NTT-domain s1^/s2^ are computed once per Sign job (PREP track,
//                 out-of-place into unused BANK_KEYS/BANK_SCRATCH slots) for
//                 ML-DSA-44/65: no per-attempt NTT(s2) and no ST_SG_RESTORE_S1;
//                 time-domain s1/s2/t0/t1 in BANK_KEYS are never modified.
//                 ML-DSA-87 (k*l=56 fills every free slot that does not
//                 invalidate the MAT_A rho_tag) keeps in-place NTT(s1) with a
//                 2-slot restore and per-attempt NTT(s2).
//               - Stage1 z / s2 / ct0 loops are pipelined phases (per-step
//                 issue/done counters); on reject, in-flight Stage1 engine ops
//                 are re-tagged DROP and their completions are discarded, and
//                 a staged (not yet accepted) Stage1 NTT/PWM command is
//                 cancelled. Dropped writes to SCR_W1P are drained before the
//                 next attempt's HighBits (w1p_hazard_q); dropped SCR_Z/SCR_H
//                 writes are ordered ahead of the next attempt by the in-order
//                 NTT FIFO and the single in-flight PWM.
//
//               S2_08 (Action Plan Rank 3.4) KeyGen / Verify stage overlap:
//               - KeyGen and Verify are no longer one-engine-at-a-time state
//                 chains. After SeedExpand (KeyGen) / NORM_Z pass (Verify) a
//                 per-engine dataflow pipeline ("kv tracks", kv_*_q counters)
//                 runs concurrently with the rho read / cache check / ExpandA
//                 (K0) states:
//                   KeyGen: K1   RejBounded s1[0..l-1], s2[0..k-1]
//                           NTT  NTT(s1[j]) as soon as s1[j] is sampled,
//                                then INTT(w[i]) as soon as row i is done
//                           PWM  ROW_MAC row i as soon as all s1^ are done and
//                                Matrix-A row i is expanded (or cached)
//                           AUX  ADD_S2[i] -> P2R[i] as soon as INTT(w[i]) and
//                                s2[i] are done; HASH_TR after the last P2R
//                   Verify: K1   SampleInBall(c)
//                           NTT  NTT(z[j]), NTT(t1[i]) -> W_PONG, NTT(c),
//                                then INTT(w[i]) as soon as MSUB row i is done
//                           PWM  ROW_MAC row i (all z^ done, A row i ready),
//                                then MSUB_SH13 row i (c^ and all t1^ done)
//                           AUX  UseHint[i] as soon as INTT(w[i]) is done;
//                                C_TILDE / compare after the last UseHint
//                 Every edge is a RAW dependency on a done counter between
//                 disjoint poly slots (no slot is rewritten while a consumer
//                 may still read it).
//               - A UseHint poly_fail stops new kv issues and drains in-flight
//                 / locked engine commands (ST_VF_DRAIN) before ST_DONE.
// =============================================================================

module ctx_sequencer #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,
  input  logic [CTX_W-1:0]    my_ctx_id,

  // Job Control & Telemetry (compatible with mcsa_wrapper / burst_gen)
  input  logic                job_valid,
  output logic                job_ready,
  input  logic [1:0]          job_op,       // mcsa_pkg::op_type_e
  input  logic [1:0]          job_lvl,      // mcsa_pkg::sec_lvl_e
  input  logic                job_hedged,   // 1 = hedged Sign (rnd in BANK_META), 0 = det (rnd=0)
  input  logic                job_ext_mu,   // mu already loaded in BANK_META by Mu-Gen/Host
  output logic                job_done,
  output logic                verify_valid,
  output logic                cache_hit,
  output logic [15:0]         final_kappa,
  output logic                spec_hit_pulse,

  // 256-bit Matrix-A rho_tag Cache Directory Interface (to ctx_mem_pool)
  output logic [CTX_W-1:0]    rho_chk_ctx_id,
  output logic [255:0]        rho_chk_val,
  output logic [1:0]          rho_chk_lvl,
  input  logic                rho_cache_hit,
  output logic                rho_upd_valid,
  output logic [CTX_W-1:0]    rho_upd_ctx_id,
  output logic [255:0]        rho_upd_val,
  output logic [1:0]          rho_upd_lvl,

  // Unified Polynomial Memory Bus Master (reads/writes BANK_META)
  output logic                mem_req_valid,
  input  logic                mem_req_ready,
  output logic                mem_we,
  output logic [CTX_W-1:0]    mem_ctx_id,
  output logic [3:0]          mem_bank_id,
  output logic [5:0]          mem_poly_idx,
  output logic [4:0]          mem_word_idx,
  output logic [WORD_W-1:0]   mem_wdata,
  input  logic [WORD_W-1:0]   mem_rdata,
  input  logic                mem_rvalid,

  // Engine 0: NTT / INTT
  output logic                ntt_cmd_valid,
  input  logic                ntt_cmd_ready,
  output logic [3:0]          ntt_cmd_engine_op,
  output logic [1:0]          ntt_cmd_sec_lvl,
  output logic [3:0]          ntt_cmd_src_a_bank,
  output logic [5:0]          ntt_cmd_src_a_poly,
  output logic [3:0]          ntt_cmd_src_b_bank,
  output logic [5:0]          ntt_cmd_src_b_poly,
  output logic [3:0]          ntt_cmd_dst_bank,
  output logic [5:0]          ntt_cmd_dst_poly,
  input  logic                ntt_done_valid,
  input  logic                ntt_done_poly_fail,

  // Engine 1: PWM / MAC
  output logic                pwm_cmd_valid,
  input  logic                pwm_cmd_ready,
  output logic [3:0]          pwm_cmd_engine_op,
  output logic [1:0]          pwm_cmd_sec_lvl,
  output logic [3:0]          pwm_cmd_src_a_bank,
  output logic [5:0]          pwm_cmd_src_a_poly,
  output logic [3:0]          pwm_cmd_src_b_bank,
  output logic [5:0]          pwm_cmd_src_b_poly,
  output logic [3:0]          pwm_cmd_dst_bank,
  output logic [5:0]          pwm_cmd_dst_poly,
  input  logic                pwm_done_valid,
  input  logic                pwm_done_poly_fail,

  // Engine 2: Keccak-0 (RejNTTPoly)
  output logic                k0_cmd_valid,
  input  logic                k0_cmd_ready,
  output logic [3:0]          k0_cmd_engine_op,
  output logic [1:0]          k0_cmd_sec_lvl,
  output logic [3:0]          k0_cmd_src_a_bank,
  output logic [5:0]          k0_cmd_src_a_poly,
  output logic [3:0]          k0_cmd_src_b_bank,
  output logic [5:0]          k0_cmd_src_b_poly,
  output logic [3:0]          k0_cmd_dst_bank,
  output logic [5:0]          k0_cmd_dst_poly,
  output logic [15:0]         k0_cmd_nonce,
  input  logic                k0_done_valid,
  input  logic                k0_done_poly_fail,

  // Engine 3: Keccak-1 (Samplers & Hash)
  output logic                k1_cmd_valid,
  input  logic                k1_cmd_ready,
  output logic [3:0]          k1_cmd_engine_op,
  output logic [1:0]          k1_cmd_sec_lvl,
  output logic [3:0]          k1_cmd_src_a_bank,
  output logic [5:0]          k1_cmd_src_a_poly,
  output logic [3:0]          k1_cmd_src_b_bank,
  output logic [5:0]          k1_cmd_src_b_poly,
  output logic [3:0]          k1_cmd_dst_bank,
  output logic [5:0]          k1_cmd_dst_poly,
  output logic [15:0]         k1_cmd_nonce,
  input  logic                k1_done_valid,
  input  logic                k1_done_poly_fail,

  // Engine 4: Aux Poly Units
  output logic                aux_cmd_valid,
  input  logic                aux_cmd_ready,
  output logic [3:0]          aux_cmd_engine_op,
  output logic [1:0]          aux_cmd_sec_lvl,
  output logic [3:0]          aux_cmd_src_a_bank,
  output logic [5:0]          aux_cmd_src_a_poly,
  output logic [3:0]          aux_cmd_src_b_bank,
  output logic [5:0]          aux_cmd_src_b_poly,
  output logic [3:0]          aux_cmd_dst_bank,
  output logic [5:0]          aux_cmd_dst_poly,
  input  logic                aux_done_valid,
  input  logic                aux_done_poly_fail
);

  import mcsa_pkg::*;

  // ---------------------------------------------------------------------------
  // Engine Opcode Constants (Matching T03-T08 RTL + T10/T11 Core Extensions)
  // ---------------------------------------------------------------------------
  localparam logic [3:0] NTT_OP_FWD         = 4'd0;
  localparam logic [3:0] NTT_OP_INV         = 4'd1;

  localparam logic [3:0] PWM_OP_MUL         = 4'd0;
  localparam logic [3:0] PWM_OP_MSUB_SH13   = 4'd3;
  // S2_06 Rank 3.2: one command per matrix row, w[i] = sum_{j<l} A[i][j] o y[j]
  // (A row base src_a_poly = i*l, y base src_b_poly = 0, l from cmd_sec_lvl);
  // pwm_8lane accumulates the row locally and writes W[i] exactly once.
  localparam logic [3:0] PWM_OP_ROW_MAC     = 4'd5;

  localparam logic [3:0] K0_OP_REJ_NTT      = 4'd0;

  localparam logic [3:0] K1_OP_REJ_BOUNDED  = 4'd0;
  localparam logic [3:0] K1_OP_EXPAND_MASK  = 4'd1;
  localparam logic [3:0] K1_OP_C_TILDE      = 4'd2;
  localparam logic [3:0] K1_OP_SAMPLE_BALL  = 4'd3;
  localparam logic [3:0] K1_OP_SEED_EXPAND  = 4'd4;
  localparam logic [3:0] K1_OP_HASH_TR      = 4'd5;
  localparam logic [3:0] K1_OP_RHO_PP       = 4'd6;

  localparam logic [3:0] AUX_OP_POWER2ROUND = 4'd0;
  localparam logic [3:0] AUX_OP_HIGHBITS    = 4'd2;
  localparam logic [3:0] AUX_OP_LOWBITS_CHK = 4'd4;
  localparam logic [3:0] AUX_OP_MAKEHINT    = 4'd5;
  localparam logic [3:0] AUX_OP_USEHINT     = 4'd6;
  localparam logic [3:0] AUX_OP_NORM_Z      = 4'd7;
  localparam logic [3:0] AUX_OP_NORM_CT0    = 4'd9;
  localparam logic [3:0] AUX_OP_HINT_PACK   = 4'd11;
  localparam logic [3:0] AUX_OP_POLY_ADD    = 4'd12;
  localparam logic [3:0] AUX_OP_POLY_SUB    = 4'd13;
  localparam logic [3:0] AUX_OP_POLY_NEG    = 4'd14;

  // ---------------------------------------------------------------------------
  // BANK_META & BANK_KEYS / BANK_SCRATCH Fixed Poly Slots
  // ---------------------------------------------------------------------------
  localparam logic [5:0] META_RHO_POLY      = 6'd0;
  localparam logic [5:0] META_RHOP_POLY     = 6'd1; // rho' (KeyGen) / rho'' (Sign)
  localparam logic [5:0] META_TR_POLY       = 6'd2;
  localparam logic [5:0] META_MU_POLY       = 6'd3;
  localparam logic [5:0] META_K_POLY        = 6'd4;
  localparam logic [5:0] META_CTILDE_POLY   = 6'd5;
  localparam logic [5:0] META_CTILDEP_POLY  = 6'd6;
  localparam logic [5:0] META_XI_POLY       = 6'd7; // xi (KeyGen)
  localparam logic [5:0] META_RND_POLY      = 6'd7; // rnd (Sign, 32B)

  localparam logic [5:0] KEYS_S1_BASE       = 6'd0;
  localparam logic [5:0] KEYS_S2_BASE       = 6'd8;
  localparam logic [5:0] KEYS_T0_BASE       = 6'd16;
  localparam logic [5:0] KEYS_T1_BASE       = 6'd24;

  localparam logic [5:0] SCR_Z_BASE         = 6'd0;
  localparam logic [5:0] SCR_C_POLY         = 6'd7;
  localparam logic [5:0] SCR_H_BASE         = 6'd8;
  localparam logic [5:0] SCR_W1P_BASE       = 6'd16;

  // Keccak-1 owner (1 bit: only Stage1 / Stage0 ever use it)
  localparam logic       OWNER_S1           = 1'b0;
  localparam logic       OWNER_S0           = 1'b1;

  // NTT / PWM owner tags (S2_07): PREP = per-job NTT(s1)/NTT(s2) cache track,
  // DROP = Stage1 op of a rejected attempt (completion discarded).
  localparam logic [1:0] OWN_S1             = 2'd0;
  localparam logic [1:0] OWN_S0             = 2'd1;
  localparam logic [1:0] OWN_PREP           = 2'd2;
  localparam logic [1:0] OWN_DROP           = 2'd3;

  // Aux stream selector within a Stage1 phase
  localparam logic       AUXK_A1            = 1'b0; // ADD_Z / SUB_WCS2 / ct0 chain
  localparam logic       AUXK_A2            = 1'b1; // NORM_Z / LOWBITS_CHK

  // Consume unused status/control signals cleanly for strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_signals;
  assign _unused_signals = &{1'b0, job_ext_mu,
                             ntt_done_poly_fail, pwm_done_poly_fail,
                             k0_done_poly_fail, k1_done_poly_fail,
                             mem_rdata[WORD_W-1:64]};
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // NTT-Domain Key Cache Map (S2_07): {bank[3:0], poly[5:0]} of s1^[idx]
  // (is_s2 = 0) or s2^[idx] (is_s2 = 1). Only slots unused by every flow at
  // that level (time-domain s1/s2/t0/t1, z, c, h, w1) are used:
  //   ML-DSA-44: s1^ -> KEYS 4..7, s2^ -> KEYS 12..15
  //   ML-DSA-65: s1^ -> KEYS 5,6,7,14,15, s2^ -> KEYS 22,23,30,31 + SCRATCH 14,15
  //   ML-DSA-87: s1^ in place (KEYS_S1, restored on accept), per-attempt
  //              NTT(s2[i]) -> SCR_H[i]
  // ---------------------------------------------------------------------------
  function automatic logic [9:0] hat_loc(input logic [1:0] lvl, input logic is_s2,
                                         input logic [3:0] idx);
    logic [3:0] b;
    logic [5:0] p;
    b = BANK_KEYS;
    p = 6'd0;
    case (lvl)
      LVL_44: begin
        p = (is_s2 ? 6'd12 : 6'd4) + {2'b00, idx};
      end
      LVL_65: begin
        if (!is_s2) begin
          case (idx[2:0])
            3'd0:    p = 6'd5;
            3'd1:    p = 6'd6;
            3'd2:    p = 6'd7;
            3'd3:    p = 6'd14;
            default: p = 6'd15;
          endcase
        end else begin
          case (idx[2:0])
            3'd0:    p = 6'd22;
            3'd1:    p = 6'd23;
            3'd2:    p = 6'd30;
            3'd3:    p = 6'd31;
            3'd4:    begin b = BANK_SCRATCH; p = 6'd14; end
            default: begin b = BANK_SCRATCH; p = 6'd15; end
          endcase
        end
      end
      default: begin // LVL_87
        if (!is_s2) begin
          p = KEYS_S1_BASE + {2'b00, idx};
        end else begin
          b = BANK_SCRATCH;
          p = SCR_H_BASE + {2'b00, idx};
        end
      end
    endcase
    return {b, p};
  endfunction

  function automatic logic [1:0] own_promote(input logic [1:0] o);
    case (o)
      OWN_S0:  return OWN_S1;
      OWN_S1:  return OWN_DROP;
      default: return o;
    endcase
  endfunction

  // ---------------------------------------------------------------------------
  // Top-Level FSM States (KeyGen, Verify, Sign)
  // ---------------------------------------------------------------------------
  typedef enum logic [4:0] {
    ST_IDLE           = 5'd0,
    ST_KG_SEED_EXPAND = 5'd1,
    ST_KV_READ_RHO    = 5'd2,
    ST_KV_CHECK_RHO   = 5'd3,
    ST_KV_EXPAND_A    = 5'd4,
    ST_KG_PIPE        = 5'd5,  // S2_08: wait for the KeyGen kv tracks (last P2R)
    ST_KG_HASH_TR     = 5'd6,
    ST_VF_NORM_Z      = 5'd7,
    ST_VF_PIPE        = 5'd8,  // S2_08: wait for the Verify kv tracks (last UseHint)
    ST_VF_DRAIN       = 5'd9,  // S2_08: UseHint fail -> drain kv engine ops
    ST_VF_CTILDE      = 5'd10,
    ST_VF_CMP_CTILDE  = 5'd11,
    ST_DONE           = 5'd12,
    ST_SG_PREP        = 5'd13,
    ST_SG_RUN         = 5'd14,
    ST_SG_RESTORE_S1  = 5'd15, // ML-DSA-87 only (S2_07)
    ST_SG_DRAIN       = 5'd16
  } fsm_state_e;

  // kv NTT forward-stream phases (issue side kv_nph_q, done side kv_dph_q)
  localparam logic [1:0] KVN_P0   = 2'd0; // KeyGen NTT(s1[j]) / Verify NTT(z[j])
  localparam logic [1:0] KVN_T1   = 2'd1; // Verify NTT(t1[i]) -> W_PONG[i]
  localparam logic [1:0] KVN_C    = 2'd2; // Verify NTT(c) in place
  localparam logic [1:0] KVN_FIN  = 2'd3;

  // Sign Stage-1 (Attempt k) Sub-FSM States (S2_07 pipelined phases)
  typedef enum logic [3:0] {
    S1_IDLE      = 4'd0,
    S1_FINISH_S0 = 4'd1, // finish promoted Stage0 pipeline (finp_q)
    S1_HIGHBITS  = 4'd2,
    S1_CTILDE    = 4'd3,
    S1_SAMPLE_C  = 4'd4,
    S1_NTT_C     = 4'd5,
    S1_ZPH       = 4'd6, // per j: MUL(c^,s1^) -> ADD(y^) -> INTT -> NORM_Z
    S1_S2PH      = 4'd7, // per i: [NTT(s2)] -> MUL(c^,s2^) -> INTT -> SUB(w) -> LOWBITS_CHK
    S1_CT0PH     = 4'd8, // per i: NTT(t0) -> MUL -> INTT -> NORM_CT0 -> ADD -> NEG -> MAKEHINT
    S1_HINT_CHK  = 4'd9
  } s1_state_e;

  // Sign Prep Sub-FSM States (rnd zero / rho check / ExpandA track)
  typedef enum logic [2:0] {
    PREP_ZERO_RND = 3'd0,
    PREP_READ_RHO = 3'd1,
    PREP_CHK_RHO  = 3'd2,
    PREP_EXPAND_A = 3'd3,
    PREP_RHO_DONE = 3'd4
  } prep_rho_e;

  // Stage0 dataflow pipeline: ExpandMask(y) -> NTT(y) -> A*y rows -> INTT(w)
  typedef struct packed {
    logic       act;     // pipeline launched
    logic [3:0] em;      // ExpandMask polys done
    logic [3:0] ny_iss;  // NTT(y) issued
    logic [3:0] ny_done; // NTT(y) done
    logic [3:0] mm;      // matrix rows done
    logic [5:0] mata;    // MAT_A row base of next row
    logic [3:0] iw_iss;  // INTT(w) issued
    logic [3:0] iw_done; // INTT(w) done
  } spipe_t;

  function automatic spipe_t spipe_start();
    spipe_t p;
    p     = '0;
    p.act = 1'b1;
    return p;
  endfunction

  // {em_rdy, ny_rdy, mm_rdy, iw_rdy} (readiness reads only a subset of fields)
  /* verilator lint_off UNUSED */
  function automatic logic [3:0] spipe_rdy(input spipe_t p, input logic [3:0] l,
                                           input logic [3:0] k, input logic mata_ok);
    logic em_r, ny_r, mm_r, iw_r;
    em_r = p.act && (p.em < l);
    ny_r = p.act && (p.ny_iss < l) && (p.em > p.ny_iss);
    mm_r = p.act && (p.mm < k) && (p.ny_done == l) && mata_ok;
    iw_r = p.act && (p.iw_iss < k) && (p.mm > p.iw_iss);
    return {em_r, ny_r, mm_r, iw_r};
  endfunction

  function automatic logic spipe_fin(input spipe_t p, input logic [3:0] k);
    return p.act && (p.iw_done == k);
  endfunction
  /* verilator lint_on UNUSED */

  function automatic spipe_t spipe_step(input spipe_t p, input logic k1_d,
                                        input logic nf_iss, input logic ni_iss,
                                        input logic nf_d, input logic ni_d,
                                        input logic pwm_d, input logic [3:0] l);
    spipe_t n;
    n = p;
    if (k1_d)   n.em      = p.em + 4'd1;
    if (nf_iss) n.ny_iss  = p.ny_iss + 4'd1;
    if (nf_d)   n.ny_done = p.ny_done + 4'd1;
    if (pwm_d) begin
      n.mm   = p.mm + 4'd1;
      n.mata = p.mata + {2'b00, l};
    end
    if (ni_iss) n.iw_iss  = p.iw_iss + 4'd1;
    if (ni_d)   n.iw_done = p.iw_done + 4'd1;
    return n;
  endfunction

`ifdef SYNTHESIS
  (* fsm_encoding = "one_hot" *)
`endif
  fsm_state_e state_q;

  // ---------------------------------------------------------------------------
  // Latched Job Config & Telemetry Registers
  // ---------------------------------------------------------------------------
  logic [1:0]   job_op_q;
  logic [1:0]   job_lvl_q;
  logic         job_hedged_q;
  logic         verify_valid_q;
  logic         cache_hit_q;
  logic [15:0]  final_kappa_q;
  logic         spec_hit_pulse_q;

  // Security-level derived bounds
  logic [3:0]   cfg_k;
  logic [3:0]   cfg_l;
  logic [3:0]   cfg_c_tilde_words; // 4 (44), 6 (65), 8 (87)
  logic [3:0]   cfg_lk;            // l + k (KeyGen RejBounded polys)
  logic         hat_cache;         // out-of-place s1^/s2^ cache (44/65)

  always_comb begin
    case (job_lvl_q)
      LVL_44: begin
        cfg_k             = 4'd4;
        cfg_l             = 4'd4;
        cfg_c_tilde_words = 4'd4;
        cfg_lk            = 4'd8;
        hat_cache         = 1'b1;
      end
      LVL_65: begin
        cfg_k             = 4'd6;
        cfg_l             = 4'd5;
        cfg_c_tilde_words = 4'd6;
        cfg_lk            = 4'd11;
        hat_cache         = 1'b1;
      end
      default: begin // LVL_87
        cfg_k             = 4'd8;
        cfg_l             = 4'd7;
        cfg_c_tilde_words = 4'd8;
        cfg_lk            = 4'd15;
        hat_cache         = 1'b0;
      end
    endcase
  end

  // ---------------------------------------------------------------------------
  // Engine In-Flight, Ownership & Command-Lock Registers
  // ---------------------------------------------------------------------------
  // NTT: 2-deep in-order tag FIFO ({owner[1:0], inv}) matching ntt_8bfu slots
  logic [1:0]   ntt_cnt_q;
  logic [2:0]   ntt_tag0_q, ntt_tag1_q;
  // NTT registered command stage (timing): loaded from the arbitration below
  // only while the tag FIFO has a free slot, presented to the engine from
  // registers. DROP-owned (rejected Stage1) or halted-Stage0 entries are
  // cancelled before they can fire.
  logic         ntt_rv_q;
  logic [1:0]   ntt_r_own_q;
  logic         ntt_r_inv_q;
  logic [3:0]   ntt_r_sa_b_q, ntt_r_d_b_q;
  logic [5:0]   ntt_r_sa_p_q, ntt_r_d_p_q;
  // Deferred issue-count pulse (one cycle after a load; the stage is full
  // that cycle, so no second load can see the stale counts)
  logic         ntt_ld_q;
  logic [1:0]   ntt_ld_own_q;
  logic         ntt_ld_inv_q;
  // PWM: single in-flight
  logic         pwm_inflight_q, pwm_lock_q;
  logic [1:0]   pwm_owner_q, pwm_lock_own_q;
  logic         k0_inflight_q;
  logic         k1_inflight_q,  k1_owner_q,  k1_lock_q,  k1_lock_owner_q;
  logic         aux_inflight_q, aux_kind_q;

  // KeyGen / Verify Loop Tracking Registers
  logic [3:0]   idx_i_q;
  logic [3:0]   idx_j_q;
  logic [3:0]   v_iss_q;          // vector NTT loop issue count
  logic [5:0]   mat_a_poly_q;

  // S2_08 KeyGen / Verify kv dataflow tracks (shared; job_op_q selects use)
  logic         kv_act_q;         // tracks launched (SeedExpand / NORM_Z done)
  logic         kv_stop_q;        // Verify UseHint fail: no new kv issues
  logic [3:0]   kv_k1_q;          // K1 ops done (KeyGen: s1/s2 polys, Verify: c)
  logic [3:0]   kv_arow_q;        // Matrix-A rows expanded (k on cache hit)
  logic [1:0]   kv_nph_q;         // NTT fwd stream: next issue phase / index
  logic [3:0]   kv_nidx_q;
  logic [1:0]   kv_dph_q;         // NTT fwd stream: next done phase / index
  logic [3:0]   kv_didx_q;
  logic [3:0]   kv_nii_q;         // INTT(w[i]) issued / done
  logic [3:0]   kv_ndi_q;
  logic         kv_mph_q;         // PWM stream: 0 = ROW_MAC, 1 = MSUB (Verify)
  logic         kv_mfin_q;        // PWM stream finished
  logic [3:0]   kv_midx_q;        // PWM row of the next / in-flight command
  logic [5:0]   kv_mata_q;        // Matrix-A row base of the next ROW_MAC
  logic [3:0]   kv_mdone_q;       // PWM rows ready for INTT (ROW_MAC / MSUB)
  logic [3:0]   kv_xrow_q;        // Aux stream row (ADD_S2/P2R or UseHint)
  logic         kv_xp2r_q;        // KeyGen: 0 = ADD_S2[row] next, 1 = P2R[row]

  // Metadata Read / Compare & rho_tag Registers
  logic [255:0] rho_q;
  logic [2:0]   meta_req_cnt_q;
  logic [2:0]   meta_rsp_cnt_q;
  logic         rho_upd_valid_q;
  logic         rho_hit_q;
  logic         rho_hit_vld_q;

  logic [4:0]   cmp_req_idx_q;
  logic [4:0]   cmp_rsp_idx_q;
  logic [63:0]  cmp_buf_q;
  logic         cmp_mismatch_q;

  wire [4:0] cmp_total_reads = {cfg_c_tilde_words, 1'b0};

  // Sign Prep Registers
  prep_rho_e    prep_rho_state_q;
  logic [2:0]   prep_rnd_cnt_q;
  logic         prep_mata_done_q;
  logic [3:0]   prep_mata_i_q;
  logic [3:0]   prep_mata_j_q;
  logic [5:0]   prep_mata_poly_q;
  logic         prep_rhopp_active_q;
  logic         prep_rhopp_done_q;

  // Per-job NTT(s1)/NTT(s2) cache track (PREP owner; runs through ST_SG_RUN)
  logic         hat_iss_ph_q;   // 0 = s1 phase, 1 = s2 phase
  logic [3:0]   hat_iss_idx_q;
  logic         hat_iss_fin_q;
  logic         hat_done_ph_q;
  logic [3:0]   hat_done_idx_q;
  logic         hat_s1_done_q;
  logic         hat_all_done_q;

  // Sign Speculative Stage-0 & Stage-1 Registers
  spipe_t       s0p_q;          // Stage0 (attempt k+1) pipeline
  spipe_t       finp_q;         // promoted Stage0 pipeline finished by Stage1
  logic         s0_halt_q;
  logic [15:0]  s0_kappa_q;

`ifdef SYNTHESIS
  (* fsm_encoding = "one_hot" *)
`endif
  s1_state_e    s1_state_q;
  logic         s1_bank_q;        // 0 = Y_PING/W_PING, 1 = Y_PONG/W_PONG
  logic [15:0]  s1_kappa_q;
  logic [3:0]   s1_i_q;

  // Stage1 phase step counters (reset on phase entry)
  logic [3:0]   ph_m_q;           // PWM MUL done (single in-flight: next issue index)
  logic [3:0]   ph_f_iss_q;       // NTT forward issued / done
  logic [3:0]   ph_f_done_q;
  logic [3:0]   ph_i_iss_q;       // NTT inverse issued / done
  logic [3:0]   ph_i_done_q;
  logic [3:0]   ph_a1_q;          // Aux stream 1 done (ct0: chain polys done)
  logic [3:0]   ph_a2_q;          // Aux stream 2 done
  logic [1:0]   ph_csub_q;        // ct0 aux chain sub-step
  logic         w1p_hazard_q;     // dropped ct0-phase NTT/PWM writes to SCR_W1P pending

  // Bank Mapping Helpers
  wire       s0_bank   = (state_q == ST_SG_PREP) ? 1'b0 : ~s1_bank_q;
  wire [3:0] s1_y_bank = s1_bank_q ? BANK_Y_PONG : BANK_Y_PING;
  wire [3:0] s1_w_bank = s1_bank_q ? BANK_W_PONG : BANK_W_PING;
  wire [3:0] s0_y_bank = s0_bank   ? BANK_Y_PONG : BANK_Y_PING;
  wire [3:0] s0_w_bank = s0_bank   ? BANK_W_PONG : BANK_W_PING;

  // Telemetry & rho_tag Outputs
  assign job_ready      = (state_q == ST_IDLE);
  assign job_done       = (state_q == ST_DONE);
  assign verify_valid   = verify_valid_q;
  assign cache_hit      = cache_hit_q;
  assign final_kappa    = final_kappa_q;
  assign spec_hit_pulse = spec_hit_pulse_q;

  assign rho_chk_ctx_id = my_ctx_id;
  assign rho_chk_val    = rho_q;
  assign rho_chk_lvl    = job_lvl_q;

  assign rho_upd_valid  = rho_upd_valid_q;
  assign rho_upd_ctx_id = my_ctx_id;
  assign rho_upd_val    = rho_q;
  assign rho_upd_lvl    = job_lvl_q;

  // ---------------------------------------------------------------------------
  // Unified Polynomial Memory Bus Registered Request Stage (BANK_META R / rnd)
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic        seq_req_vld_q;
  logic        seq_req_we_q;
  logic [5:0]  seq_req_poly_q;
  logic [4:0]  seq_req_word_q;
  logic        seq_rnd_fin_q;

  assign mem_req_valid = seq_req_vld_q;
  assign mem_we        = seq_req_we_q;
  assign mem_ctx_id    = my_ctx_id;
  assign mem_bank_id   = BANK_META;
  assign mem_poly_idx  = seq_req_poly_q;
  assign mem_word_idx  = seq_req_word_q;
  assign mem_wdata     = {WORD_W{1'b0}};

  // ---------------------------------------------------------------------------
  // NTT Tag FIFO Head Decode & Engine Completion Attribution
  // ---------------------------------------------------------------------------
  wire       ntt_head_vld  = (ntt_cnt_q != 2'd0);
  wire [1:0] ntt_head_own  = ntt_tag0_q[2:1];
  wire       ntt_head_inv  = ntt_tag0_q[0];
  wire       ntt_done_any  = ntt_done_valid && ntt_head_vld;
  wire       ntt_has_space = (ntt_cnt_q != 2'd2);
  // A staged command never fires once dropped (rejected Stage1) or halted (Stage0)
  wire       ntt_r_cancel  = (ntt_r_own_q == OWN_DROP) || ((ntt_r_own_q == OWN_S0) && s0_halt_q);
  wire       ntt_has_drop  = (ntt_head_vld && (ntt_tag0_q[2:1] == OWN_DROP)) ||
                             ((ntt_cnt_q == 2'd2) && (ntt_tag1_q[2:1] == OWN_DROP));

  wire s1_ntt_done   = ntt_done_any && (ntt_head_own == OWN_S1);
  wire s1_ntt_done_f = s1_ntt_done && !ntt_head_inv;
  wire s1_ntt_done_i = s1_ntt_done &&  ntt_head_inv;
  wire s0_ntt_done_f = ntt_done_any && (ntt_head_own == OWN_S0) && !ntt_head_inv;
  wire s0_ntt_done_i = ntt_done_any && (ntt_head_own == OWN_S0) &&  ntt_head_inv;
  wire prep_ntt_done = ntt_done_any && (ntt_head_own == OWN_PREP);

  wire s1_pwm_done   = pwm_inflight_q && pwm_done_valid && (pwm_owner_q == OWN_S1);
  wire s0_pwm_done   = pwm_inflight_q && pwm_done_valid && (pwm_owner_q == OWN_S0);
  wire s1_k1_done    = k1_inflight_q  && k1_done_valid  && (k1_owner_q  == OWNER_S1);
  wire s0_k1_done    = k1_inflight_q  && k1_done_valid  && (k1_owner_q  == OWNER_S0);
  wire aux_done_now  = aux_inflight_q && aux_done_valid;

  wire in_sign       = (state_q == ST_SG_PREP) || (state_q == ST_SG_RUN);

  // Stage0 / promoted-Stage0 pipeline readiness
  logic [3:0] s0r;   // {em, ny, mm, iw}
  logic [3:0] finr;
  always_comb begin
    s0r  = spipe_rdy(s0p_q,  cfg_l, cfg_k, prep_mata_done_q);
    finr = spipe_rdy(finp_q, cfg_l, cfg_k, 1'b1);
  end

  // ---------------------------------------------------------------------------
  // Stage1 Phase Step Readiness (per-poly dependency counters)
  // ---------------------------------------------------------------------------
  logic z_m_rdy, z_a1_rdy, z_i_rdy, z_a2_rdy;
  logic s_f_rdy, s_m_rdy, s_i_rdy, s_a1_rdy, s_a2_rdy;
  logic c_f_rdy, c_m_rdy, c_i_rdy, c_a1_rdy;

  always_comb begin
    // z phase: MUL(c^, s1^[j]) -> ADD(y^[j]) -> INTT -> NORM_Z
    z_m_rdy  = (ph_m_q < cfg_l) && hat_s1_done_q &&
               ({1'b0, ph_m_q} < ({1'b0, ph_a1_q} + 5'd2));
    z_a1_rdy = (ph_a1_q < cfg_l) && (ph_m_q > ph_a1_q);
    z_i_rdy  = (ph_i_iss_q < cfg_l) && (ph_a1_q > ph_i_iss_q);
    z_a2_rdy = (ph_a2_q < cfg_l) && (ph_i_done_q > ph_a2_q);

    // s2 phase: [NTT(s2[i]) (87)] -> MUL(c^, s2^[i]) -> INTT -> SUB(w) -> LOWBITS_CHK
    s_f_rdy  = !hat_cache && (ph_f_iss_q < cfg_k) &&
               ({1'b0, ph_f_iss_q} < ({1'b0, ph_m_q} + 5'd2));
    s_m_rdy  = (ph_m_q < cfg_k) &&
               (hat_cache ? hat_all_done_q : (ph_f_done_q > ph_m_q)) &&
               ({1'b0, ph_m_q} < ({1'b0, ph_a1_q} + 5'd3));
    s_i_rdy  = (ph_i_iss_q < cfg_k) && (ph_m_q > ph_i_iss_q);
    s_a1_rdy = (ph_a1_q < cfg_k) && (ph_i_done_q > ph_a1_q);
    s_a2_rdy = (ph_a2_q < cfg_k) && (ph_a1_q > ph_a2_q);

    // ct0 phase: NTT(t0[i]) -> MUL(c^) -> INTT -> {NORM_CT0, ADD, NEG, MAKEHINT}
    c_f_rdy  = (ph_f_iss_q < cfg_k) &&
               ({1'b0, ph_f_iss_q} < ({1'b0, ph_a1_q} + 5'd3));
    c_m_rdy  = (ph_m_q < cfg_k) && (ph_f_done_q > ph_m_q);
    c_i_rdy  = (ph_i_iss_q < cfg_k) && (ph_m_q > ph_i_iss_q);
    c_a1_rdy = (ph_a1_q < cfg_k) && (ph_i_done_q > ph_a1_q);
  end

  // ---------------------------------------------------------------------------
  // S2_08 KeyGen / Verify kv Track Readiness (registered counters only)
  // ---------------------------------------------------------------------------
  wire kv_kg = (job_op_q == OP_KEYGEN);

  logic kv_k1_want, kv_nf_want, kv_ni_want, kv_pwm_want, kv_aux_want;

  always_comb begin
    // K1: KeyGen RejBounded s1[0..l-1] then s2[0..k-1]; Verify SampleInBall(c).
    // A locked (valid, not yet accepted) command stays valid after a stop.
    kv_k1_want  = kv_act_q && (!kv_stop_q || k1_lock_q) &&
                  (kv_kg ? (kv_k1_q < cfg_lk) : (kv_k1_q == 4'd0));
    // NTT forward stream: KeyGen NTT(s1[j]) once s1[j] is sampled;
    // Verify NTT(z[j]), NTT(t1[i]), then NTT(c) once c is sampled
    kv_nf_want  = kv_act_q && !kv_stop_q && (kv_nph_q != KVN_FIN) &&
                  (kv_kg ? (kv_k1_q > kv_nidx_q)
                         : ((kv_nph_q != KVN_C) || (kv_k1_q != 4'd0)));
    // INTT(w[i]) once PWM row i (KeyGen ROW_MAC / Verify MSUB) is done
    kv_ni_want  = kv_act_q && !kv_stop_q && (kv_nii_q < kv_mdone_q);
    // PWM: ROW_MAC row i needs every NTT(s1)/NTT(z) done and A row i ready;
    // Verify MSUB_SH13 row i needs the whole forward stream (t1^, c^) done
    kv_pwm_want = kv_act_q && !kv_mfin_q && (!kv_stop_q || pwm_lock_q) &&
                  (!kv_mph_q ? ((kv_dph_q != KVN_P0) && (kv_arow_q > kv_midx_q))
                             : (kv_dph_q == KVN_FIN));
    // Aux: KeyGen ADD_S2[i] (INTT(w[i]) and s2[i] done) -> P2R[i];
    // Verify UseHint[i] (INTT(w[i]) done)
    kv_aux_want = kv_act_q && !kv_stop_q && (kv_xrow_q < cfg_k) &&
                  (kv_kg ? (kv_xp2r_q ||
                            ((kv_ndi_q > kv_xrow_q) && (kv_k1_q > (cfg_l + kv_xrow_q))))
                         : (kv_ndi_q > kv_xrow_q));
  end

  // ---------------------------------------------------------------------------
  // Stage1 Accept / Reject Decode (Aux poly_fail_flag, polynomial granular)
  // ---------------------------------------------------------------------------
  logic s1_reject;
  logic s1_accept;

  always_comb begin
    s1_reject = 1'b0;
    if ((state_q == ST_SG_RUN) && aux_done_now && aux_done_poly_fail) begin
      case (s1_state_q)
        S1_ZPH, S1_S2PH: s1_reject = (aux_kind_q == AUXK_A2);
        S1_CT0PH:        s1_reject = (ph_csub_q == 2'd0) || (ph_csub_q == 2'd3);
        S1_HINT_CHK:     s1_reject = 1'b1;
        default:         s1_reject = 1'b0;
      endcase
    end
    s1_accept = (state_q == ST_SG_RUN) && (s1_state_q == S1_HINT_CHK) &&
                aux_done_now && !aux_done_poly_fail;
  end

  // ---------------------------------------------------------------------------
  // Combinational Engine Request Arbitration (Stage1 Priority + Lock)
  // ---------------------------------------------------------------------------
  logic       ntt_s1_want, ntt_s0_want, ntt_prep_want, ntt_prep_hi, ntt_sel_want;
  logic [1:0] ntt_sel_owner;
  logic       pwm_s1_want, pwm_s0_want;
  logic [1:0] pwm_sel_owner;
  logic       k1_s1_want,  k1_s0_want,  k1_sel_owner;
  logic       aux_sel_kind;

  // Stage1-side NTT command
  logic       s1n_inv;
  logic [3:0] s1n_sa_b, s1n_d_b;
  logic [5:0] s1n_sa_p, s1n_d_p;

  // Next NTT command for the registered stage (ntt_ld = load it this cycle)
  logic       ntt_ld;
  logic       ntt_nx_inv;
  logic [3:0] ntt_nx_sa_b, ntt_nx_d_b;
  logic [5:0] ntt_nx_sa_p, ntt_nx_d_p;

  always_comb begin
    // ======================= NTT / INTT =======================
    ntt_s1_want = 1'b0;
    s1n_inv     = 1'b0;
    s1n_sa_b    = BANK_KEYS;
    s1n_sa_p    = 6'd0;
    s1n_d_b     = BANK_Y_PING;
    s1n_d_p     = 6'd0;

    case (state_q)
      ST_SG_RESTORE_S1: begin
        ntt_s1_want = (v_iss_q < cfg_l);
        s1n_inv     = 1'b1;
        s1n_sa_b    = BANK_KEYS;
        s1n_sa_p    = KEYS_S1_BASE + {2'b00, v_iss_q};
        s1n_d_b     = BANK_KEYS;
        s1n_d_p     = KEYS_S1_BASE + {2'b00, v_iss_q};
      end
      ST_SG_RUN: begin
        case (s1_state_q)
          S1_FINISH_S0: begin
            if (finr[2]) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b0;
              s1n_sa_b    = s1_y_bank;
              s1n_sa_p    = {2'b00, finp_q.ny_iss};
              s1n_d_b     = s1_y_bank;
              s1n_d_p     = {2'b00, finp_q.ny_iss};
            end else if (finr[0]) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b1;
              s1n_sa_b    = s1_w_bank;
              s1n_sa_p    = {2'b00, finp_q.iw_iss};
              s1n_d_b     = s1_w_bank;
              s1n_d_p     = {2'b00, finp_q.iw_iss};
            end
          end
          S1_NTT_C: begin
            ntt_s1_want = (ph_f_iss_q == 4'd0);
            s1n_inv     = 1'b0;
            s1n_sa_b    = BANK_SCRATCH;
            s1n_sa_p    = SCR_C_POLY;
            s1n_d_b     = BANK_SCRATCH;
            s1n_d_p     = SCR_C_POLY;
          end
          S1_ZPH: begin
            ntt_s1_want = z_i_rdy;
            s1n_inv     = 1'b1;
            s1n_sa_b    = BANK_SCRATCH;
            s1n_sa_p    = SCR_Z_BASE + {2'b00, ph_i_iss_q};
            s1n_d_b     = BANK_SCRATCH;
            s1n_d_p     = SCR_Z_BASE + {2'b00, ph_i_iss_q};
          end
          S1_S2PH: begin
            if (s_i_rdy) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b1;
              s1n_sa_b    = BANK_SCRATCH;
              s1n_sa_p    = SCR_H_BASE + {2'b00, ph_i_iss_q};
              s1n_d_b     = BANK_SCRATCH;
              s1n_d_p     = SCR_H_BASE + {2'b00, ph_i_iss_q};
            end else if (s_f_rdy) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b0;
              s1n_sa_b    = BANK_KEYS;
              s1n_sa_p    = KEYS_S2_BASE + {2'b00, ph_f_iss_q};
              s1n_d_b     = BANK_SCRATCH;
              s1n_d_p     = SCR_H_BASE + {2'b00, ph_f_iss_q};
            end
          end
          S1_CT0PH: begin
            if (c_i_rdy) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b1;
              s1n_sa_b    = BANK_SCRATCH;
              s1n_sa_p    = SCR_W1P_BASE + {2'b00, ph_i_iss_q};
              s1n_d_b     = BANK_SCRATCH;
              s1n_d_p     = SCR_W1P_BASE + {2'b00, ph_i_iss_q};
            end else if (c_f_rdy) begin
              ntt_s1_want = 1'b1;
              s1n_inv     = 1'b0;
              s1n_sa_b    = BANK_KEYS;
              s1n_sa_p    = KEYS_T0_BASE + {2'b00, ph_f_iss_q};
              s1n_d_b     = BANK_SCRATCH;
              s1n_d_p     = SCR_W1P_BASE + {2'b00, ph_f_iss_q};
            end
          end
          default: begin
          end
        endcase
      end
      default: begin
        // S2_08 KeyGen / Verify kv NTT stream (forward stream first)
        if (kv_nf_want) begin
          ntt_s1_want = 1'b1;
          s1n_inv     = 1'b0;
          case (kv_nph_q)
            KVN_T1: begin
              s1n_sa_b = BANK_KEYS;
              s1n_sa_p = KEYS_T1_BASE + {2'b00, kv_nidx_q};
              s1n_d_b  = BANK_W_PONG;
              s1n_d_p  = {2'b00, kv_nidx_q};
            end
            KVN_C: begin
              s1n_sa_b = BANK_SCRATCH;
              s1n_sa_p = SCR_C_POLY;
              s1n_d_b  = BANK_SCRATCH;
              s1n_d_p  = SCR_C_POLY;
            end
            default: begin // KVN_P0
              s1n_sa_b = kv_kg ? BANK_KEYS : BANK_SCRATCH;
              s1n_sa_p = (kv_kg ? KEYS_S1_BASE : SCR_Z_BASE) + {2'b00, kv_nidx_q};
              s1n_d_b  = BANK_Y_PING;
              s1n_d_p  = {2'b00, kv_nidx_q};
            end
          endcase
        end else if (kv_ni_want) begin
          ntt_s1_want = 1'b1;
          s1n_inv     = 1'b1;
          s1n_sa_b    = BANK_W_PING;
          s1n_sa_p    = {2'b00, kv_nii_q};
          s1n_d_b     = BANK_W_PING;
          s1n_d_p     = {2'b00, kv_nii_q};
        end
      end
    endcase

    // PREP NTT(s1)/NTT(s2) cache track: s1 phase above Stage0, s2 phase below
    ntt_prep_want = in_sign && !hat_iss_fin_q;
    ntt_prep_hi   = ntt_prep_want && !hat_iss_ph_q;

    ntt_s0_want = !s0_halt_q && in_sign && (s0r[2] || s0r[0]);

    // Priority at load time: Stage1 > PREP s1^ > Stage0 > PREP s2^. The stage
    // loads only when the FIFO has a free slot, so the choice is made at most
    // one cycle before the engine accepts it (no long priority inversion).
    if (ntt_s1_want) begin
      ntt_sel_owner = OWN_S1;
    end else if (ntt_prep_hi) begin
      ntt_sel_owner = OWN_PREP;
    end else if (ntt_s0_want) begin
      ntt_sel_owner = OWN_S0;
    end else if (ntt_prep_want) begin
      ntt_sel_owner = OWN_PREP;
    end else begin
      ntt_sel_owner = OWN_S1;
    end

    ntt_sel_want = ntt_s1_want || ntt_s0_want || ntt_prep_want;
    ntt_ld       = !ntt_rv_q && ntt_has_space && ntt_sel_want;

    if (ntt_sel_owner == OWN_S0) begin
      if (s0r[2]) begin
        ntt_nx_inv  = 1'b0;
        ntt_nx_sa_b = s0_y_bank;
        ntt_nx_sa_p = {2'b00, s0p_q.ny_iss};
        ntt_nx_d_b  = s0_y_bank;
        ntt_nx_d_p  = {2'b00, s0p_q.ny_iss};
      end else begin
        ntt_nx_inv  = 1'b1;
        ntt_nx_sa_b = s0_w_bank;
        ntt_nx_sa_p = {2'b00, s0p_q.iw_iss};
        ntt_nx_d_b  = s0_w_bank;
        ntt_nx_d_p  = {2'b00, s0p_q.iw_iss};
      end
    end else if (ntt_sel_owner == OWN_PREP) begin
      ntt_nx_inv  = 1'b0;
      ntt_nx_sa_b = BANK_KEYS;
      ntt_nx_sa_p = (hat_iss_ph_q ? KEYS_S2_BASE : KEYS_S1_BASE) + {2'b00, hat_iss_idx_q};
      {ntt_nx_d_b, ntt_nx_d_p} = hat_loc(job_lvl_q, hat_iss_ph_q, hat_iss_idx_q);
    end else begin
      ntt_nx_inv  = s1n_inv;
      ntt_nx_sa_b = s1n_sa_b;
      ntt_nx_sa_p = s1n_sa_p;
      ntt_nx_d_b  = s1n_d_b;
      ntt_nx_d_p  = s1n_d_p;
    end

    // Engine-facing command: registered stage outputs only
    ntt_cmd_valid      = ntt_rv_q && !ntt_r_cancel;
    ntt_cmd_engine_op  = ntt_r_inv_q ? NTT_OP_INV : NTT_OP_FWD;
    ntt_cmd_sec_lvl    = job_lvl_q;
    ntt_cmd_src_a_bank = ntt_r_sa_b_q;
    ntt_cmd_src_a_poly = ntt_r_sa_p_q;
    ntt_cmd_src_b_bank = 4'd0;
    ntt_cmd_src_b_poly = 6'd0;
    ntt_cmd_dst_bank   = ntt_r_d_b_q;
    ntt_cmd_dst_poly   = ntt_r_d_p_q;

    // ======================= PWM / MAC =======================
    pwm_s1_want        = 1'b0;
    pwm_cmd_engine_op  = PWM_OP_MUL;
    pwm_cmd_sec_lvl    = job_lvl_q;
    pwm_cmd_src_a_bank = BANK_SCRATCH;
    pwm_cmd_src_a_poly = SCR_C_POLY;
    pwm_cmd_src_b_bank = BANK_SCRATCH;
    pwm_cmd_src_b_poly = 6'd0;
    pwm_cmd_dst_bank   = BANK_SCRATCH;
    pwm_cmd_dst_poly   = 6'd0;

    case (state_q)
      ST_SG_RUN: begin
        case (s1_state_q)
          S1_FINISH_S0: pwm_s1_want = finr[1];
          S1_ZPH:       pwm_s1_want = z_m_rdy;
          S1_S2PH:      pwm_s1_want = s_m_rdy;
          S1_CT0PH:     pwm_s1_want = c_m_rdy;
          default:      pwm_s1_want = 1'b0;
        endcase
      end
      default: begin
        pwm_s1_want = kv_pwm_want;
      end
    endcase

    pwm_s0_want = (!s0_halt_q || (pwm_lock_q && (pwm_lock_own_q == OWN_S0))) &&
                  (in_sign || (pwm_lock_q && (pwm_lock_own_q == OWN_S0))) &&
                  s0r[1];

    pwm_sel_owner = pwm_lock_q ? pwm_lock_own_q : (pwm_s1_want ? OWN_S1 : OWN_S0);

    pwm_cmd_valid = !pwm_inflight_q &&
                    (pwm_lock_q ? ((pwm_lock_own_q == OWN_S1) ? pwm_s1_want : pwm_s0_want)
                                : (pwm_s1_want || pwm_s0_want));

    if (pwm_sel_owner == OWN_S0) begin
      pwm_cmd_engine_op  = PWM_OP_ROW_MAC;
      pwm_cmd_src_a_bank = BANK_MAT_A;
      pwm_cmd_src_a_poly = s0p_q.mata;
      pwm_cmd_src_b_bank = s0_y_bank;
      pwm_cmd_src_b_poly = 6'd0;
      pwm_cmd_dst_bank   = s0_w_bank;
      pwm_cmd_dst_poly   = {2'b00, s0p_q.mm};
    end else begin
      case (state_q)
        ST_SG_RUN: begin
          case (s1_state_q)
            S1_FINISH_S0: begin
              pwm_cmd_engine_op  = PWM_OP_ROW_MAC;
              pwm_cmd_src_a_bank = BANK_MAT_A;
              pwm_cmd_src_a_poly = finp_q.mata;
              pwm_cmd_src_b_bank = s1_y_bank;
              pwm_cmd_src_b_poly = 6'd0;
              pwm_cmd_dst_bank   = s1_w_bank;
              pwm_cmd_dst_poly   = {2'b00, finp_q.mm};
            end
            S1_ZPH: begin
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              {pwm_cmd_src_b_bank, pwm_cmd_src_b_poly} = hat_loc(job_lvl_q, 1'b0, ph_m_q);
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_Z_BASE + {2'b00, ph_m_q};
            end
            S1_S2PH: begin
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              {pwm_cmd_src_b_bank, pwm_cmd_src_b_poly} = hat_loc(job_lvl_q, 1'b1, ph_m_q);
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_H_BASE + {2'b00, ph_m_q};
            end
            default: begin // S1_CT0PH
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              pwm_cmd_src_b_bank = BANK_SCRATCH;
              pwm_cmd_src_b_poly = SCR_W1P_BASE + {2'b00, ph_m_q};
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, ph_m_q};
            end
          endcase
        end
        default: begin
          // S2_08 kv PWM stream
          if (!kv_mph_q) begin
            pwm_cmd_engine_op  = PWM_OP_ROW_MAC;
            pwm_cmd_src_a_bank = BANK_MAT_A;
            pwm_cmd_src_a_poly = kv_mata_q;
            pwm_cmd_src_b_bank = BANK_Y_PING;
            pwm_cmd_src_b_poly = 6'd0;
            pwm_cmd_dst_bank   = BANK_W_PING;
            pwm_cmd_dst_poly   = {2'b00, kv_midx_q};
          end else begin
            pwm_cmd_engine_op  = PWM_OP_MSUB_SH13;
            pwm_cmd_src_a_bank = BANK_SCRATCH;
            pwm_cmd_src_a_poly = SCR_C_POLY;
            pwm_cmd_src_b_bank = BANK_W_PONG;
            pwm_cmd_src_b_poly = {2'b00, kv_midx_q};
            pwm_cmd_dst_bank   = BANK_W_PING;
            pwm_cmd_dst_poly   = {2'b00, kv_midx_q};
          end
        end
      endcase
    end

    // ======================= Keccak-0 (RejNTTPoly) =======================
    k0_cmd_valid      = 1'b0;
    k0_cmd_engine_op  = K0_OP_REJ_NTT;
    k0_cmd_sec_lvl    = job_lvl_q;
    k0_cmd_src_a_bank = BANK_META;
    k0_cmd_src_a_poly = META_RHO_POLY;
    k0_cmd_src_b_bank = 4'd0;
    k0_cmd_src_b_poly = 6'd0;
    k0_cmd_dst_bank   = BANK_MAT_A;
    k0_cmd_dst_poly   = mat_a_poly_q;
    k0_cmd_nonce      = {4'd0, idx_i_q, 4'd0, idx_j_q};

    if (!k0_inflight_q) begin
      if (state_q == ST_KV_EXPAND_A) begin
        k0_cmd_valid    = 1'b1;
        k0_cmd_dst_poly = mat_a_poly_q;
        k0_cmd_nonce    = {4'd0, idx_i_q, 4'd0, idx_j_q};
      end else if ((state_q == ST_SG_PREP) && (prep_rho_state_q == PREP_EXPAND_A)) begin
        k0_cmd_valid    = 1'b1;
        k0_cmd_dst_poly = prep_mata_poly_q;
        k0_cmd_nonce    = {4'd0, prep_mata_i_q, 4'd0, prep_mata_j_q};
      end
    end

    // ======================= Keccak-1 (Samplers & Hash) =======================
    k1_s1_want = 1'b0;
    if ((state_q == ST_KG_SEED_EXPAND) || (state_q == ST_KG_HASH_TR) ||
        (state_q == ST_VF_CTILDE)) begin
      k1_s1_want = 1'b1;
    end else if ((state_q == ST_SG_PREP) && prep_rhopp_active_q && !prep_rhopp_done_q) begin
      k1_s1_want = 1'b1;
    end else if (state_q == ST_SG_RUN) begin
      if ((s1_state_q == S1_CTILDE) || (s1_state_q == S1_SAMPLE_C) ||
          ((s1_state_q == S1_FINISH_S0) && finr[3])) begin
        k1_s1_want = 1'b1;
      end
    end else if (!in_sign) begin
      k1_s1_want = kv_k1_want;
    end

    k1_s0_want = (!s0_halt_q || (k1_lock_q && (k1_lock_owner_q == OWNER_S0))) &&
                 (in_sign || (k1_lock_q && (k1_lock_owner_q == OWNER_S0))) &&
                 s0r[3];

    k1_sel_owner = k1_lock_q ? k1_lock_owner_q : (k1_s1_want ? OWNER_S1 : OWNER_S0);

    k1_cmd_valid      = !k1_inflight_q &&
                        (k1_lock_q ? ((k1_lock_owner_q == OWNER_S1) ? k1_s1_want : k1_s0_want)
                                   : (k1_s1_want || k1_s0_want));
    k1_cmd_engine_op  = K1_OP_REJ_BOUNDED;
    k1_cmd_sec_lvl    = job_lvl_q;
    k1_cmd_src_a_bank = BANK_META;
    k1_cmd_src_a_poly = META_RHOP_POLY;
    k1_cmd_src_b_bank = 4'd0;
    k1_cmd_src_b_poly = 6'd0;
    k1_cmd_dst_bank   = BANK_KEYS;
    k1_cmd_dst_poly   = 6'd0;
    k1_cmd_nonce      = 16'd0;

    if (k1_sel_owner == OWNER_S0) begin
      k1_cmd_engine_op  = K1_OP_EXPAND_MASK;
      k1_cmd_src_a_bank = BANK_META;
      k1_cmd_src_a_poly = META_RHOP_POLY;
      k1_cmd_dst_bank   = s0_y_bank;
      k1_cmd_dst_poly   = {2'b00, s0p_q.em};
      k1_cmd_nonce      = s0_kappa_q + {12'd0, s0p_q.em};
    end else begin
      case (state_q)
        ST_KG_SEED_EXPAND: begin
          k1_cmd_engine_op  = K1_OP_SEED_EXPAND;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_XI_POLY;
          k1_cmd_dst_bank   = BANK_META;
          k1_cmd_dst_poly   = META_RHO_POLY;
        end
        ST_KG_HASH_TR: begin
          k1_cmd_engine_op  = K1_OP_HASH_TR;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_RHO_POLY;
          k1_cmd_src_b_bank = BANK_KEYS;
          k1_cmd_src_b_poly = KEYS_T1_BASE;
          k1_cmd_dst_bank   = BANK_META;
          k1_cmd_dst_poly   = META_TR_POLY;
        end
        ST_VF_CTILDE: begin
          k1_cmd_engine_op  = K1_OP_C_TILDE;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_MU_POLY;
          k1_cmd_src_b_bank = BANK_SCRATCH;
          k1_cmd_src_b_poly = SCR_W1P_BASE;
          k1_cmd_dst_bank   = BANK_META;
          k1_cmd_dst_poly   = META_CTILDEP_POLY;
        end
        ST_SG_PREP: begin
          k1_cmd_engine_op  = K1_OP_RHO_PP;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_K_POLY;
          k1_cmd_src_b_bank = BANK_META;
          k1_cmd_src_b_poly = META_MU_POLY;
          k1_cmd_dst_bank   = BANK_META;
          k1_cmd_dst_poly   = META_RHOP_POLY;
          k1_cmd_nonce      = {15'd0, job_hedged_q};
        end
        ST_SG_RUN: begin
          if (s1_state_q == S1_FINISH_S0) begin
            k1_cmd_engine_op  = K1_OP_EXPAND_MASK;
            k1_cmd_src_a_bank = BANK_META;
            k1_cmd_src_a_poly = META_RHOP_POLY;
            k1_cmd_dst_bank   = s1_y_bank;
            k1_cmd_dst_poly   = {2'b00, finp_q.em};
            k1_cmd_nonce      = s1_kappa_q + {12'd0, finp_q.em};
          end else if (s1_state_q == S1_CTILDE) begin
            k1_cmd_engine_op  = K1_OP_C_TILDE;
            k1_cmd_src_a_bank = BANK_META;
            k1_cmd_src_a_poly = META_MU_POLY;
            k1_cmd_src_b_bank = BANK_SCRATCH;
            k1_cmd_src_b_poly = SCR_W1P_BASE;
            k1_cmd_dst_bank   = BANK_META;
            k1_cmd_dst_poly   = META_CTILDE_POLY;
          end else begin // S1_SAMPLE_C
            k1_cmd_engine_op  = K1_OP_SAMPLE_BALL;
            k1_cmd_src_a_bank = BANK_META;
            k1_cmd_src_a_poly = META_CTILDE_POLY;
            k1_cmd_dst_bank   = BANK_SCRATCH;
            k1_cmd_dst_poly   = SCR_C_POLY;
          end
        end
        default: begin
          // S2_08 kv K1 track (KeyGen RejBounded / Verify SampleInBall)
          if (kv_kg) begin
            k1_cmd_engine_op  = K1_OP_REJ_BOUNDED;
            k1_cmd_src_a_bank = BANK_META;
            k1_cmd_src_a_poly = META_RHOP_POLY;
            k1_cmd_dst_bank   = BANK_KEYS;
            k1_cmd_dst_poly   = (kv_k1_q < cfg_l) ? (KEYS_S1_BASE + {2'b00, kv_k1_q})
                                                  : (KEYS_S2_BASE + {2'b00, kv_k1_q - cfg_l});
            k1_cmd_nonce      = {12'd0, kv_k1_q};
          end else begin
            k1_cmd_engine_op  = K1_OP_SAMPLE_BALL;
            k1_cmd_src_a_bank = BANK_META;
            k1_cmd_src_a_poly = META_CTILDE_POLY;
            k1_cmd_dst_bank   = BANK_SCRATCH;
            k1_cmd_dst_poly   = SCR_C_POLY;
          end
        end
      endcase
    end

    // ======================= Aux Poly Units (Stage1 / KeyGen / Verify) =======================
    aux_cmd_valid      = 1'b0;
    aux_sel_kind       = AUXK_A1;
    aux_cmd_engine_op  = AUX_OP_POWER2ROUND;
    aux_cmd_sec_lvl    = job_lvl_q;
    aux_cmd_src_a_bank = BANK_W_PING;
    aux_cmd_src_a_poly = 6'd0;
    aux_cmd_src_b_bank = BANK_KEYS;
    aux_cmd_src_b_poly = 6'd0;
    aux_cmd_dst_bank   = BANK_KEYS;
    aux_cmd_dst_poly   = 6'd0;

    if (!aux_inflight_q) begin
      case (state_q)
        ST_VF_NORM_Z: begin
          aux_cmd_valid      = 1'b1;
          aux_cmd_engine_op  = AUX_OP_NORM_Z;
          aux_cmd_src_a_bank = BANK_SCRATCH;
          aux_cmd_src_a_poly = SCR_Z_BASE + {2'b00, idx_j_q};
        end
        ST_SG_RUN: begin
          case (s1_state_q)
            S1_HIGHBITS: begin
              aux_cmd_valid      = !w1p_hazard_q;
              aux_cmd_engine_op  = AUX_OP_HIGHBITS;
              aux_cmd_src_a_bank = s1_w_bank;
              aux_cmd_src_a_poly = {2'b00, s1_i_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
            S1_ZPH: begin
              if (z_a2_rdy) begin
                aux_cmd_valid      = 1'b1;
                aux_sel_kind       = AUXK_A2;
                aux_cmd_engine_op  = AUX_OP_NORM_Z;
                aux_cmd_src_a_bank = BANK_SCRATCH;
                aux_cmd_src_a_poly = SCR_Z_BASE + {2'b00, ph_a2_q};
              end else if (z_a1_rdy) begin
                // z^ = y^ + c^ o s1^ (NTT domain; INTT follows)
                aux_cmd_valid      = 1'b1;
                aux_cmd_engine_op  = AUX_OP_POLY_ADD;
                aux_cmd_src_a_bank = s1_y_bank;
                aux_cmd_src_a_poly = {2'b00, ph_a1_q};
                aux_cmd_src_b_bank = BANK_SCRATCH;
                aux_cmd_src_b_poly = SCR_Z_BASE + {2'b00, ph_a1_q};
                aux_cmd_dst_bank   = BANK_SCRATCH;
                aux_cmd_dst_poly   = SCR_Z_BASE + {2'b00, ph_a1_q};
              end
            end
            S1_S2PH: begin
              if (s_a2_rdy) begin
                aux_cmd_valid      = 1'b1;
                aux_sel_kind       = AUXK_A2;
                aux_cmd_engine_op  = AUX_OP_LOWBITS_CHK;
                aux_cmd_src_a_bank = s1_w_bank;
                aux_cmd_src_a_poly = {2'b00, ph_a2_q};
                aux_cmd_dst_bank   = BANK_SCRATCH;
                aux_cmd_dst_poly   = SCR_H_BASE + {2'b00, ph_a2_q};
              end else if (s_a1_rdy) begin
                aux_cmd_valid      = 1'b1;
                aux_cmd_engine_op  = AUX_OP_POLY_SUB;
                aux_cmd_src_a_bank = s1_w_bank;
                aux_cmd_src_a_poly = {2'b00, ph_a1_q};
                aux_cmd_src_b_bank = BANK_SCRATCH;
                aux_cmd_src_b_poly = SCR_H_BASE + {2'b00, ph_a1_q};
                aux_cmd_dst_bank   = s1_w_bank;
                aux_cmd_dst_poly   = {2'b00, ph_a1_q};
              end
            end
            S1_CT0PH: begin
              aux_cmd_valid = c_a1_rdy;
              case (ph_csub_q)
                2'd0: begin
                  aux_cmd_engine_op  = AUX_OP_NORM_CT0;
                  aux_cmd_src_a_bank = BANK_SCRATCH;
                  aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, ph_a1_q};
                end
                2'd1: begin
                  aux_cmd_engine_op  = AUX_OP_POLY_ADD;
                  aux_cmd_src_a_bank = s1_w_bank;
                  aux_cmd_src_a_poly = {2'b00, ph_a1_q};
                  aux_cmd_src_b_bank = BANK_SCRATCH;
                  aux_cmd_src_b_poly = SCR_W1P_BASE + {2'b00, ph_a1_q};
                  aux_cmd_dst_bank   = s1_w_bank;
                  aux_cmd_dst_poly   = {2'b00, ph_a1_q};
                end
                2'd2: begin
                  aux_cmd_engine_op  = AUX_OP_POLY_NEG;
                  aux_cmd_src_a_bank = BANK_SCRATCH;
                  aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, ph_a1_q};
                  aux_cmd_dst_bank   = BANK_SCRATCH;
                  aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, ph_a1_q};
                end
                default: begin
                  aux_cmd_engine_op  = AUX_OP_MAKEHINT;
                  aux_cmd_src_a_bank = BANK_SCRATCH;
                  aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, ph_a1_q};
                  aux_cmd_src_b_bank = s1_w_bank;
                  aux_cmd_src_b_poly = {2'b00, ph_a1_q};
                  aux_cmd_dst_bank   = BANK_SCRATCH;
                  aux_cmd_dst_poly   = SCR_H_BASE + {2'b00, ph_a1_q};
                end
              endcase
            end
            S1_HINT_CHK: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_HINT_PACK;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_H_BASE;
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_H_BASE;
            end
            default: begin
            end
          endcase
        end
        default: begin
          // S2_08 kv Aux track
          if (!in_sign && kv_aux_want) begin
            aux_cmd_valid = 1'b1;
            if (!kv_kg) begin
              aux_cmd_engine_op  = AUX_OP_USEHINT;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_H_BASE + {2'b00, kv_xrow_q};
              aux_cmd_src_b_bank = BANK_W_PING;
              aux_cmd_src_b_poly = {2'b00, kv_xrow_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, kv_xrow_q};
            end else if (!kv_xp2r_q) begin
              aux_cmd_engine_op  = AUX_OP_POLY_ADD;
              aux_cmd_src_a_bank = BANK_W_PING;
              aux_cmd_src_a_poly = {2'b00, kv_xrow_q};
              aux_cmd_src_b_bank = BANK_KEYS;
              aux_cmd_src_b_poly = KEYS_S2_BASE + {2'b00, kv_xrow_q};
              aux_cmd_dst_bank   = BANK_W_PING;
              aux_cmd_dst_poly   = {2'b00, kv_xrow_q};
            end else begin
              aux_cmd_engine_op  = AUX_OP_POWER2ROUND;
              aux_cmd_src_a_bank = BANK_W_PING;
              aux_cmd_src_a_poly = {2'b00, kv_xrow_q};
              aux_cmd_src_b_bank = BANK_KEYS;
              aux_cmd_src_b_poly = KEYS_T0_BASE + {2'b00, kv_xrow_q};
              aux_cmd_dst_bank   = BANK_KEYS;
              aux_cmd_dst_poly   = KEYS_T1_BASE + {2'b00, kv_xrow_q};
            end
          end
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Handshakes & Stage0 / Promoted-Stage0 Pipeline Post-Event Projection
  // ---------------------------------------------------------------------------
  wire ntt_cmd_fire  = ntt_cmd_valid && ntt_cmd_ready;
  wire pwm_cmd_fire  = pwm_cmd_valid && pwm_cmd_ready;
  wire k0_cmd_fire   = k0_cmd_valid  && k0_cmd_ready;
  wire k1_cmd_fire   = k1_cmd_valid  && k1_cmd_ready;
  wire aux_cmd_fire  = aux_cmd_valid && aux_cmd_ready;

  // NTT issue events: deferred one cycle after the stage load (registered
  // owner/kind), so issue counters never sit behind the arbitration cone.
  wire s1_ntt_iss   = ntt_ld_q && (ntt_ld_own_q == OWN_S1);
  wire s1_ntt_iss_f = s1_ntt_iss && !ntt_ld_inv_q;
  wire s1_ntt_iss_i = s1_ntt_iss &&  ntt_ld_inv_q;
  wire s0_ntt_iss_f = ntt_ld_q && (ntt_ld_own_q == OWN_S0) && !ntt_ld_inv_q;
  wire s0_ntt_iss_i = ntt_ld_q && (ntt_ld_own_q == OWN_S0) &&  ntt_ld_inv_q;
  wire prep_ntt_iss = ntt_ld_q && (ntt_ld_own_q == OWN_PREP);

  spipe_t s0p_post;
  spipe_t finp_post;
  always_comb begin
    s0p_post = s0p_q;
    if (!s0_halt_q) begin
      s0p_post = spipe_step(s0p_q, s0_k1_done, s0_ntt_iss_f, s0_ntt_iss_i,
                            s0_ntt_done_f, s0_ntt_done_i, s0_pwm_done, cfg_l);
    end
    finp_post = spipe_step(finp_q, s1_k1_done, s1_ntt_iss_f, s1_ntt_iss_i,
                           s1_ntt_done_f, s1_ntt_done_i, s1_pwm_done, cfg_l);
  end

  wire s0_post_fin  = spipe_fin(s0p_post, cfg_k);
  wire fin_post_fin = spipe_fin(finp_post, cfg_k);
  wire s1_in_phase  = (s1_state_q == S1_NTT_C) || (s1_state_q == S1_ZPH) ||
                      (s1_state_q == S1_S2PH)  || (s1_state_q == S1_CT0PH);

  wire all_engines_idle = (ntt_cnt_q == 2'd0) && !pwm_inflight_q && !k0_inflight_q &&
                          !k1_inflight_q  && !aux_inflight_q &&
                          !ntt_rv_q       && !pwm_lock_q     && !k1_lock_q;

  // ---------------------------------------------------------------------------
  // Sequential FSM
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state_q             <= ST_IDLE;
      job_hedged_q        <= 1'b0;
      verify_valid_q      <= 1'b0;
      cache_hit_q         <= 1'b0;
      final_kappa_q       <= 16'd0;
      spec_hit_pulse_q    <= 1'b0;

      ntt_cnt_q           <= 2'd0;
      ntt_tag0_q          <= {OWN_S1, 1'b0};
      ntt_tag1_q          <= {OWN_S1, 1'b0};
      ntt_rv_q            <= 1'b0;
      ntt_r_own_q         <= OWN_S1;
      ntt_r_inv_q         <= 1'b0;
      ntt_r_sa_b_q        <= 4'd0;
      ntt_r_sa_p_q        <= 6'd0;
      ntt_r_d_b_q         <= 4'd0;
      ntt_r_d_p_q         <= 6'd0;
      ntt_ld_q            <= 1'b0;
      ntt_ld_own_q        <= OWN_S1;
      ntt_ld_inv_q        <= 1'b0;
      pwm_inflight_q      <= 1'b0;
      pwm_owner_q         <= OWN_S1;
      pwm_lock_q          <= 1'b0;
      pwm_lock_own_q      <= OWN_S1;
      k0_inflight_q       <= 1'b0;
      k1_inflight_q       <= 1'b0;
      k1_owner_q          <= OWNER_S1;
      k1_lock_q           <= 1'b0;
      k1_lock_owner_q     <= OWNER_S1;
      aux_inflight_q      <= 1'b0;
      aux_kind_q          <= AUXK_A1;

      idx_i_q             <= 4'd0;
      idx_j_q             <= 4'd0;
      v_iss_q             <= 4'd0;
      seq_req_vld_q       <= 1'b0;
      seq_req_we_q        <= 1'b0;
      seq_req_poly_q      <= META_RHO_POLY;
      seq_req_word_q      <= 5'd0;
      seq_rnd_fin_q       <= 1'b0;
      mat_a_poly_q        <= 6'd0;
      kv_act_q            <= 1'b0;
      kv_stop_q           <= 1'b0;
      kv_k1_q             <= 4'd0;
      kv_arow_q           <= 4'd0;
      kv_nph_q            <= KVN_P0;
      kv_nidx_q           <= 4'd0;
      kv_dph_q            <= KVN_P0;
      kv_didx_q           <= 4'd0;
      kv_nii_q            <= 4'd0;
      kv_ndi_q            <= 4'd0;
      kv_mph_q            <= 1'b0;
      kv_mfin_q           <= 1'b0;
      kv_midx_q           <= 4'd0;
      kv_mata_q           <= 6'd0;
      kv_mdone_q          <= 4'd0;
      kv_xrow_q           <= 4'd0;
      kv_xp2r_q           <= 1'b0;
      meta_req_cnt_q      <= 3'd0;
      meta_rsp_cnt_q      <= 3'd0;
      rho_upd_valid_q     <= 1'b0;
      rho_hit_q           <= 1'b0;
      rho_hit_vld_q       <= 1'b0;
      cmp_req_idx_q       <= 5'd0;
      cmp_rsp_idx_q       <= 5'd0;
      cmp_buf_q           <= 64'd0;
      cmp_mismatch_q      <= 1'b0;

      prep_rho_state_q    <= PREP_ZERO_RND;
      prep_rnd_cnt_q      <= 3'd0;
      prep_mata_done_q    <= 1'b0;
      prep_mata_i_q       <= 4'd0;
      prep_mata_j_q       <= 4'd0;
      prep_mata_poly_q    <= 6'd0;
      prep_rhopp_active_q <= 1'b0;
      prep_rhopp_done_q   <= 1'b0;

      hat_iss_ph_q        <= 1'b0;
      hat_iss_idx_q       <= 4'd0;
      hat_iss_fin_q       <= 1'b1;
      hat_done_ph_q       <= 1'b0;
      hat_done_idx_q      <= 4'd0;
      hat_s1_done_q       <= 1'b0;
      hat_all_done_q      <= 1'b0;

      s0p_q               <= '0;
      finp_q              <= '0;
      s0_halt_q           <= 1'b0;
      s0_kappa_q          <= 16'd0;

      s1_state_q          <= S1_IDLE;
      s1_bank_q           <= 1'b0;
      s1_kappa_q          <= 16'd0;
      s1_i_q              <= 4'd0;
      ph_m_q              <= 4'd0;
      ph_f_iss_q          <= 4'd0;
      ph_f_done_q         <= 4'd0;
      ph_i_iss_q          <= 4'd0;
      ph_i_done_q         <= 4'd0;
      ph_a1_q             <= 4'd0;
      ph_a2_q             <= 4'd0;
      ph_csub_q           <= 2'd0;
      w1p_hazard_q        <= 1'b0;

      if (!rst_n) begin
        job_op_q          <= OP_KEYGEN;
        job_lvl_q         <= LVL_44;
        rho_q             <= 256'd0;
      end
    end else begin
      rho_upd_valid_q  <= 1'b0;
      spec_hit_pulse_q <= 1'b0;

      // -----------------------------------------------------------------------
      // NTT 2-deep in-order tag FIFO (pop on done, push on fire, promote on
      // Stage1 reject: S0 -> S1 (promoted work), S1 -> DROP (dead attempt))
      // -----------------------------------------------------------------------
      begin
        logic [2:0] t0, t1, pt;
        logic [1:0] c;
        t0 = ntt_tag0_q;
        t1 = ntt_tag1_q;
        c  = ntt_cnt_q;
        pt = {ntt_r_own_q, ntt_r_inv_q};
        if (ntt_done_any) begin
          t0 = t1;
          c  = c - 2'd1;
        end
        if (ntt_cmd_fire) begin
          if (c == 2'd0) begin
            t0 = pt;
          end else begin
            t1 = pt;
          end
          c = c + 2'd1;
        end
        if (s1_reject) begin
          t0 = {own_promote(t0[2:1]), t0[0]};
          t1 = {own_promote(t1[2:1]), t1[0]};
        end
        ntt_tag0_q <= t0;
        ntt_tag1_q <= t1;
        ntt_cnt_q  <= c;
      end

      // NTT registered command stage: load (only with a free FIFO slot), hold
      // stable until accepted, re-tag on Stage1 reject (staged Stage1 -> DROP,
      // staged Stage0 -> promoted Stage1). DROP / halted-Stage0 entries are
      // cancelled (never presented). Issue counters see ntt_ld_q next cycle.
      ntt_ld_q <= 1'b0;
      if (ntt_ld) begin
        ntt_rv_q     <= 1'b1;
        ntt_r_own_q  <= s1_reject ? own_promote(ntt_sel_owner) : ntt_sel_owner;
        ntt_r_inv_q  <= ntt_nx_inv;
        ntt_r_sa_b_q <= ntt_nx_sa_b;
        ntt_r_sa_p_q <= ntt_nx_sa_p;
        ntt_r_d_b_q  <= ntt_nx_d_b;
        ntt_r_d_p_q  <= ntt_nx_d_p;
        ntt_ld_q     <= 1'b1;
        ntt_ld_own_q <= s1_reject ? own_promote(ntt_sel_owner) : ntt_sel_owner;
        ntt_ld_inv_q <= ntt_nx_inv;
      end else if (ntt_cmd_fire || (ntt_rv_q && ntt_r_cancel)) begin
        ntt_rv_q     <= 1'b0;
      end else if (s1_reject) begin
        ntt_r_own_q  <= own_promote(ntt_r_own_q);
      end

      if (pwm_cmd_fire) begin
        pwm_inflight_q <= 1'b1;
        pwm_owner_q    <= s1_reject ? own_promote(pwm_sel_owner) : pwm_sel_owner;
      end else if (pwm_inflight_q && pwm_done_valid) begin
        pwm_inflight_q <= 1'b0;
      end else if (s1_reject) begin
        pwm_owner_q    <= own_promote(pwm_owner_q);
      end
      pwm_lock_q <= pwm_cmd_valid && !pwm_cmd_ready && !(s1_reject && (pwm_sel_owner == OWN_S1));
      if (pwm_cmd_valid && !pwm_cmd_ready) begin
        pwm_lock_own_q <= s1_reject ? own_promote(pwm_sel_owner) : pwm_sel_owner;
      end

      if (k0_cmd_fire) begin
        k0_inflight_q <= 1'b1;
      end else if (k0_inflight_q && k0_done_valid) begin
        k0_inflight_q <= 1'b0;
      end

      if (k1_cmd_fire) begin
        k1_inflight_q <= 1'b1;
        k1_owner_q    <= (s1_reject && (k1_sel_owner == OWNER_S0)) ? OWNER_S1 : k1_sel_owner;
      end else if (k1_inflight_q && k1_done_valid) begin
        k1_inflight_q <= 1'b0;
      end else if (s1_reject && (k1_owner_q == OWNER_S0)) begin
        k1_owner_q    <= OWNER_S1;
      end
      k1_lock_q <= k1_cmd_valid && !k1_cmd_ready;
      if (k1_cmd_valid && !k1_cmd_ready) begin
        k1_lock_owner_q <= (s1_reject && (k1_sel_owner == OWNER_S0)) ? OWNER_S1 : k1_sel_owner;
      end

      if (aux_cmd_fire) begin
        aux_inflight_q <= 1'b1;
        aux_kind_q     <= aux_sel_kind;
      end else if (aux_done_now) begin
        aux_inflight_q <= 1'b0;
      end

      // -----------------------------------------------------------------------
      // Per-job NTT(s1)/NTT(s2) cache track (PREP owner)
      // -----------------------------------------------------------------------
      if (prep_ntt_iss) begin
        if (!hat_iss_ph_q) begin
          if (hat_iss_idx_q == (cfg_l - 4'd1)) begin
            hat_iss_idx_q <= 4'd0;
            if (hat_cache) begin
              hat_iss_ph_q  <= 1'b1;
            end else begin
              hat_iss_fin_q <= 1'b1;
            end
          end else begin
            hat_iss_idx_q <= hat_iss_idx_q + 4'd1;
          end
        end else begin
          if (hat_iss_idx_q == (cfg_k - 4'd1)) begin
            hat_iss_fin_q <= 1'b1;
          end else begin
            hat_iss_idx_q <= hat_iss_idx_q + 4'd1;
          end
        end
      end
      if (prep_ntt_done) begin
        if (!hat_done_ph_q) begin
          if (hat_done_idx_q == (cfg_l - 4'd1)) begin
            hat_done_idx_q <= 4'd0;
            hat_s1_done_q  <= 1'b1;
            if (hat_cache) begin
              hat_done_ph_q  <= 1'b1;
            end else begin
              hat_all_done_q <= 1'b1;
            end
          end else begin
            hat_done_idx_q <= hat_done_idx_q + 4'd1;
          end
        end else begin
          if (hat_done_idx_q == (cfg_k - 4'd1)) begin
            hat_all_done_q <= 1'b1;
          end else begin
            hat_done_idx_q <= hat_done_idx_q + 4'd1;
          end
        end
      end

      // -----------------------------------------------------------------------
      // S2_08 KeyGen / Verify kv track progress (every engine op outside Sign
      // is owner S1; HASH_TR / C_TILDE K1 ops start after the kv K1 track)
      // -----------------------------------------------------------------------
      if (kv_act_q) begin
        if (s1_k1_done && (state_q != ST_KG_HASH_TR) && (state_q != ST_VF_CTILDE)) begin
          kv_k1_q <= kv_k1_q + 4'd1;
        end
        // NTT forward stream: issue side
        if (s1_ntt_iss_f) begin
          case (kv_nph_q)
            KVN_P0: begin
              if (kv_nidx_q == (cfg_l - 4'd1)) begin
                kv_nidx_q <= 4'd0;
                kv_nph_q  <= kv_kg ? KVN_FIN : KVN_T1;
              end else begin
                kv_nidx_q <= kv_nidx_q + 4'd1;
              end
            end
            KVN_T1: begin
              if (kv_nidx_q == (cfg_k - 4'd1)) begin
                kv_nidx_q <= 4'd0;
                kv_nph_q  <= KVN_C;
              end else begin
                kv_nidx_q <= kv_nidx_q + 4'd1;
              end
            end
            default: begin
              kv_nph_q <= KVN_FIN;
            end
          endcase
        end
        // NTT forward stream: done side (in-order tag FIFO)
        if (s1_ntt_done_f) begin
          case (kv_dph_q)
            KVN_P0: begin
              if (kv_didx_q == (cfg_l - 4'd1)) begin
                kv_didx_q <= 4'd0;
                kv_dph_q  <= kv_kg ? KVN_FIN : KVN_T1;
              end else begin
                kv_didx_q <= kv_didx_q + 4'd1;
              end
            end
            KVN_T1: begin
              if (kv_didx_q == (cfg_k - 4'd1)) begin
                kv_didx_q <= 4'd0;
                kv_dph_q  <= KVN_C;
              end else begin
                kv_didx_q <= kv_didx_q + 4'd1;
              end
            end
            default: begin
              kv_dph_q <= KVN_FIN;
            end
          endcase
        end
        if (s1_ntt_iss_i) begin
          kv_nii_q <= kv_nii_q + 4'd1;
        end
        if (s1_ntt_done_i) begin
          kv_ndi_q <= kv_ndi_q + 4'd1;
        end
        // PWM stream: ROW_MAC rows, then (Verify) MSUB_SH13 rows
        if (s1_pwm_done) begin
          if (kv_kg || kv_mph_q) begin
            kv_mdone_q <= kv_mdone_q + 4'd1;
          end
          if (!kv_mph_q) begin
            kv_mata_q <= kv_mata_q + {2'b00, cfg_l};
          end
          if (kv_midx_q == (cfg_k - 4'd1)) begin
            kv_midx_q <= 4'd0;
            if (kv_kg || kv_mph_q) begin
              kv_mfin_q <= 1'b1;
            end else begin
              kv_mph_q  <= 1'b1;
            end
          end else begin
            kv_midx_q <= kv_midx_q + 4'd1;
          end
        end
        // Aux stream: KeyGen ADD_S2[i] -> P2R[i]; Verify UseHint[i] (a fail is
        // handled in ST_VF_PIPE and never advances the row)
        if (aux_done_now) begin
          if (kv_kg) begin
            kv_xp2r_q <= !kv_xp2r_q;
            if (kv_xp2r_q) begin
              kv_xrow_q <= kv_xrow_q + 4'd1;
            end
          end else if (!aux_done_poly_fail) begin
            kv_xrow_q <= kv_xrow_q + 4'd1;
          end
        end
      end

      // Dropped ct0-phase writes to SCR_W1P must land before the next HighBits
      if (w1p_hazard_q && !ntt_has_drop && !(pwm_inflight_q && (pwm_owner_q == OWN_DROP))) begin
        w1p_hazard_q <= 1'b0;
      end

      case (state_q)
        ST_IDLE: begin
          ntt_cnt_q      <= 2'd0;
          ntt_rv_q       <= 1'b0;
          ntt_ld_q       <= 1'b0;
          pwm_inflight_q <= 1'b0;
          pwm_lock_q     <= 1'b0;
          k0_inflight_q  <= 1'b0;
          k1_inflight_q  <= 1'b0;
          k1_lock_q      <= 1'b0;
          aux_inflight_q <= 1'b0;
          seq_req_vld_q  <= 1'b0;
          seq_rnd_fin_q  <= 1'b0;
          w1p_hazard_q   <= 1'b0;

          if (job_valid) begin
            job_op_q         <= job_op;
            job_lvl_q        <= job_lvl;
            job_hedged_q     <= job_hedged;
            verify_valid_q   <= 1'b0;
            cache_hit_q      <= 1'b0;
            final_kappa_q    <= 16'd0;
            idx_i_q          <= 4'd0;
            idx_j_q          <= 4'd0;
            v_iss_q          <= 4'd0;
            mat_a_poly_q     <= 6'd0;
            kv_act_q         <= 1'b0;
            kv_stop_q        <= 1'b0;
            kv_k1_q          <= 4'd0;
            kv_arow_q        <= 4'd0;
            kv_nph_q         <= KVN_P0;
            kv_nidx_q        <= 4'd0;
            kv_dph_q         <= KVN_P0;
            kv_didx_q        <= 4'd0;
            kv_nii_q         <= 4'd0;
            kv_ndi_q         <= 4'd0;
            kv_mph_q         <= 1'b0;
            kv_mfin_q        <= 1'b0;
            kv_midx_q        <= 4'd0;
            kv_mata_q        <= 6'd0;
            kv_mdone_q       <= 4'd0;
            kv_xrow_q        <= 4'd0;
            kv_xp2r_q        <= 1'b0;
            meta_req_cnt_q   <= 3'd0;
            meta_rsp_cnt_q   <= 3'd0;
            cmp_req_idx_q    <= 5'd0;
            cmp_rsp_idx_q    <= 5'd0;
            cmp_mismatch_q   <= 1'b0;

            if (job_op == OP_KEYGEN) begin
              state_q <= ST_KG_SEED_EXPAND;
            end else if (job_op == OP_VERIFY) begin
              state_q <= ST_VF_NORM_Z;
            end else if (job_op == OP_SIGN) begin
              prep_rho_state_q    <= job_hedged ? PREP_READ_RHO : PREP_ZERO_RND;
              prep_rnd_cnt_q      <= 3'd0;
              prep_mata_done_q    <= 1'b0;
              prep_mata_i_q       <= 4'd0;
              prep_mata_j_q       <= 4'd0;
              prep_mata_poly_q    <= 6'd0;
              prep_rhopp_active_q <= job_hedged;
              prep_rhopp_done_q   <= 1'b0;
              hat_iss_ph_q        <= 1'b0;
              hat_iss_idx_q       <= 4'd0;
              hat_iss_fin_q       <= 1'b0;
              hat_done_ph_q       <= 1'b0;
              hat_done_idx_q      <= 4'd0;
              hat_s1_done_q       <= 1'b0;
              hat_all_done_q      <= 1'b0;
              s0p_q               <= '0;
              finp_q              <= '0;
              s0_halt_q           <= 1'b0;
              s0_kappa_q          <= 16'd0;
              s1_state_q          <= S1_IDLE;
              s1_bank_q           <= 1'b0;
              s1_kappa_q          <= 16'd0;
              s1_i_q              <= 4'd0;
              state_q             <= ST_SG_PREP;
            end else begin
              state_q <= ST_DONE;
            end
          end
        end

        // ---------------------------------------------------------------------
        // KeyGen Seed Expansion & Shared Matrix-A Cache Check / ExpandA
        // ---------------------------------------------------------------------
        ST_KG_SEED_EXPAND: begin
          if (s1_k1_done) begin
            meta_req_cnt_q <= 3'd0;
            meta_rsp_cnt_q <= 3'd0;
            kv_act_q       <= 1'b1; // launch the KeyGen kv tracks (rho' ready)
            state_q        <= ST_KV_READ_RHO;
          end
        end

        ST_KV_READ_RHO: begin
          if (seq_req_vld_q && mem_req_ready) begin
            seq_req_vld_q <= 1'b0;
          end else if (!seq_req_vld_q && (meta_req_cnt_q < 3'd4)) begin
            seq_req_vld_q  <= 1'b1;
            seq_req_we_q   <= 1'b0;
            seq_req_poly_q <= META_RHO_POLY;
            seq_req_word_q <= {2'b00, meta_req_cnt_q};
            meta_req_cnt_q <= meta_req_cnt_q + 3'd1;
          end
          if (mem_rvalid) begin
            rho_q[meta_rsp_cnt_q[1:0]*64 +: 64] <= mem_rdata[63:0];
            meta_rsp_cnt_q                      <= meta_rsp_cnt_q + 3'd1;
            if (meta_rsp_cnt_q == 3'd3) begin
              state_q <= ST_KV_CHECK_RHO;
            end
          end
        end

        ST_KV_CHECK_RHO: begin
          if (!rho_hit_vld_q) begin
            rho_hit_q     <= rho_cache_hit;
            rho_hit_vld_q <= 1'b1;
          end else begin
            rho_hit_vld_q    <= 1'b0;
            idx_i_q          <= 4'd0;
            idx_j_q          <= 4'd0;
            mat_a_poly_q     <= 6'd0;

            if (rho_hit_q) begin
              cache_hit_q <= 1'b1;
              kv_arow_q   <= cfg_k; // every Matrix-A row cached
              state_q     <= kv_kg ? ST_KG_PIPE : ST_VF_PIPE;
            end else begin
              cache_hit_q <= 1'b0;
              state_q     <= ST_KV_EXPAND_A;
            end
          end
        end

        ST_KV_EXPAND_A: begin
          if (k0_inflight_q && k0_done_valid) begin
            mat_a_poly_q <= mat_a_poly_q + 6'd1;
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q   <= 4'd0;
              kv_arow_q <= kv_arow_q + 4'd1; // Matrix-A row i ready for ROW_MAC
              if (idx_i_q == (cfg_k - 4'd1)) begin
                idx_i_q          <= 4'd0;
                mat_a_poly_q     <= 6'd0;
                rho_upd_valid_q  <= 1'b1;
                state_q          <= kv_kg ? ST_KG_PIPE : ST_VF_PIPE;
              end else begin
                idx_i_q <= idx_i_q + 4'd1;
              end
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        // ---------------------------------------------------------------------
        // KeyGen kv Dataflow Join (S2_08): K1 s1/s2, NTT(s1), ROW_MAC, INTT,
        // ADD_S2, P2R tracks run from SeedExpand on (overlapping ExpandA)
        // ---------------------------------------------------------------------
        ST_KG_PIPE: begin
          if (kv_xrow_q == cfg_k) begin
            state_q <= ST_KG_HASH_TR;
          end
        end

        ST_KG_HASH_TR: begin
          if (s1_k1_done) begin
            state_q <= ST_DONE;
          end
        end

        // ---------------------------------------------------------------------
        // Verify Straight-Line Pipeline (2-slot vector NTT/INTT loops)
        // ---------------------------------------------------------------------
        ST_VF_NORM_Z: begin
          if (aux_done_now) begin
            if (aux_done_poly_fail) begin
              verify_valid_q <= 1'b0;
              state_q        <= ST_DONE;
            end else if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q        <= 4'd0;
              meta_req_cnt_q <= 3'd0;
              meta_rsp_cnt_q <= 3'd0;
              kv_act_q       <= 1'b1; // launch the Verify kv tracks
              state_q        <= ST_KV_READ_RHO;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        // Verify kv Dataflow Join (S2_08): SampleInBall, NTT(z/t1/c), ROW_MAC,
        // MSUB, INTT(w), UseHint tracks run from the NORM_Z pass on
        ST_VF_PIPE: begin
          if (aux_done_now && aux_done_poly_fail) begin
            kv_stop_q <= 1'b1;
            state_q   <= ST_VF_DRAIN;
          end else if (kv_xrow_q == cfg_k) begin
            state_q   <= ST_VF_CTILDE;
          end
        end

        // UseHint poly_fail: let in-flight / locked kv engine ops retire
        ST_VF_DRAIN: begin
          if (all_engines_idle) begin
            verify_valid_q <= 1'b0;
            state_q        <= ST_DONE;
          end
        end

        ST_VF_CTILDE: begin
          if (s1_k1_done) begin
            cmp_req_idx_q  <= 5'd0;
            cmp_rsp_idx_q  <= 5'd0;
            cmp_mismatch_q <= 1'b0;
            state_q        <= ST_VF_CMP_CTILDE;
          end
        end

        ST_VF_CMP_CTILDE: begin
          if (seq_req_vld_q && mem_req_ready) begin
            seq_req_vld_q <= 1'b0;
          end else if (!seq_req_vld_q && (cmp_req_idx_q < cmp_total_reads)) begin
            seq_req_vld_q  <= 1'b1;
            seq_req_we_q   <= 1'b0;
            seq_req_poly_q <= cmp_req_idx_q[0] ? META_CTILDEP_POLY : META_CTILDE_POLY;
            seq_req_word_q <= {2'b00, cmp_req_idx_q[3:1]};
            cmp_req_idx_q  <= cmp_req_idx_q + 5'd1;
          end
          if (mem_rvalid) begin
            if (!cmp_rsp_idx_q[0]) begin
              cmp_buf_q <= mem_rdata[63:0];
            end else begin
              logic word_diff;
              word_diff = (mem_rdata[63:0] != cmp_buf_q);
              if (word_diff) begin
                cmp_mismatch_q <= 1'b1;
              end
              if (cmp_rsp_idx_q == (cmp_total_reads - 5'd1)) begin
                verify_valid_q <= !(cmp_mismatch_q || word_diff);
                state_q        <= ST_DONE;
              end
            end
            cmp_rsp_idx_q <= cmp_rsp_idx_q + 5'd1;
          end
        end

        // ---------------------------------------------------------------------
        // Sign Prep: Concurrent (rnd_zero/rho_check/ExpandA) + rho_pp
        //            + NTT(s1)/NTT(s2) cache track (above)
        //            + Attempt 0 Stage0 pipeline (ExpandMask/NTT(y)/A*y/INTT(w))
        // ---------------------------------------------------------------------
        ST_SG_PREP: begin
          // Track 1: rnd clear -> rho read -> cache check -> ExpandA (if miss)
          case (prep_rho_state_q)
            PREP_ZERO_RND: begin
              if (seq_req_vld_q && mem_req_ready) begin
                seq_req_vld_q <= 1'b0;
                if (seq_rnd_fin_q) begin
                  seq_rnd_fin_q       <= 1'b0;
                  prep_rhopp_active_q <= 1'b1;
                  meta_req_cnt_q      <= 3'd0;
                  meta_rsp_cnt_q      <= 3'd0;
                  prep_rho_state_q    <= PREP_READ_RHO;
                end
              end else if (!seq_req_vld_q && !job_hedged_q && (prep_rnd_cnt_q < 3'd4)) begin
                seq_req_vld_q  <= 1'b1;
                seq_req_we_q   <= 1'b1;
                seq_req_poly_q <= META_RND_POLY;
                seq_req_word_q <= {2'b00, prep_rnd_cnt_q};
                if (prep_rnd_cnt_q == 3'd3) begin
                  seq_rnd_fin_q <= 1'b1;
                end else begin
                  prep_rnd_cnt_q <= prep_rnd_cnt_q + 3'd1;
                end
              end
            end
            PREP_READ_RHO: begin
              if (seq_req_vld_q && mem_req_ready) begin
                seq_req_vld_q <= 1'b0;
              end else if (!seq_req_vld_q && (meta_req_cnt_q < 3'd4)) begin
                seq_req_vld_q  <= 1'b1;
                seq_req_we_q   <= 1'b0;
                seq_req_poly_q <= META_RHO_POLY;
                seq_req_word_q <= {2'b00, meta_req_cnt_q};
                meta_req_cnt_q <= meta_req_cnt_q + 3'd1;
              end
              if (mem_rvalid) begin
                rho_q[meta_rsp_cnt_q[1:0]*64 +: 64] <= mem_rdata[63:0];
                meta_rsp_cnt_q                      <= meta_rsp_cnt_q + 3'd1;
                if (meta_rsp_cnt_q == 3'd3) begin
                  prep_rho_state_q <= PREP_CHK_RHO;
                end
              end
            end
            PREP_CHK_RHO: begin
              if (!rho_hit_vld_q) begin
                rho_hit_q     <= rho_cache_hit;
                rho_hit_vld_q <= 1'b1;
              end else begin
                rho_hit_vld_q <= 1'b0;
                if (rho_hit_q) begin
                  cache_hit_q      <= 1'b1;
                  prep_mata_done_q <= 1'b1;
                  prep_rho_state_q <= PREP_RHO_DONE;
                end else begin
                  cache_hit_q      <= 1'b0;
                  prep_mata_i_q    <= 4'd0;
                  prep_mata_j_q    <= 4'd0;
                  prep_mata_poly_q <= 6'd0;
                  prep_rho_state_q <= PREP_EXPAND_A;
                end
              end
            end
            PREP_EXPAND_A: begin
              if (k0_inflight_q && k0_done_valid) begin
                prep_mata_poly_q <= prep_mata_poly_q + 6'd1;
                if (prep_mata_j_q == (cfg_l - 4'd1)) begin
                  prep_mata_j_q <= 4'd0;
                  if (prep_mata_i_q == (cfg_k - 4'd1)) begin
                    prep_mata_i_q    <= 4'd0;
                    prep_mata_poly_q <= 6'd0;
                    rho_upd_valid_q  <= 1'b1;
                    prep_mata_done_q <= 1'b1;
                    prep_rho_state_q <= PREP_RHO_DONE;
                  end else begin
                    prep_mata_i_q <= prep_mata_i_q + 4'd1;
                  end
                end else begin
                  prep_mata_j_q <= prep_mata_j_q + 4'd1;
                end
              end
            end
            default: begin
            end
          endcase

          // Track 2 & 4: rho_pp -> attempt 0 Stage0 pipeline -> Stage1 + attempt 1
          if (s0_post_fin) begin
            state_q    <= ST_SG_RUN;
            s1_state_q <= S1_HIGHBITS;
            s1_bank_q  <= 1'b0;
            s1_kappa_q <= 16'd0;
            s1_i_q     <= 4'd0;
            s0p_q      <= spipe_start();
            s0_kappa_q <= {12'd0, cfg_l};
          end else if (prep_rhopp_active_q && !prep_rhopp_done_q && s1_k1_done) begin
            prep_rhopp_done_q   <= 1'b1;
            prep_rhopp_active_q <= 1'b0;
            s0p_q               <= spipe_start();
            s0_kappa_q          <= 16'd0;
          end else begin
            s0p_q <= s0p_post;
          end
        end

        // ---------------------------------------------------------------------
        // Sign 2-Stage Speculative Execution (Stage0: k+1 | Stage1: k)
        // ---------------------------------------------------------------------
        ST_SG_RUN: begin
          // Stage 0 concurrent background advance
          s0p_q <= s0p_post;

          // Mirror Stage-0 post state while Stage-1 is not finishing a promotion
          if (s1_state_q != S1_FINISH_S0) begin
            finp_q <= s0p_post;
          end

          // Stage1 phase step counters (overridden by phase entry resets below)
          if (s1_in_phase) begin
            if (s1_ntt_iss_f) ph_f_iss_q  <= ph_f_iss_q  + 4'd1;
            if (s1_ntt_iss_i) ph_i_iss_q  <= ph_i_iss_q  + 4'd1;
            if (s1_ntt_done_f) ph_f_done_q <= ph_f_done_q + 4'd1;
            if (s1_ntt_done_i) ph_i_done_q <= ph_i_done_q + 4'd1;
            if (s1_pwm_done)   ph_m_q      <= ph_m_q      + 4'd1;
            if (aux_done_now && (s1_state_q != S1_CT0PH)) begin
              if (aux_kind_q == AUXK_A2) begin
                ph_a2_q <= ph_a2_q + 4'd1;
              end else begin
                ph_a1_q <= ph_a1_q + 4'd1;
              end
            end
          end

          // Stage 1 foreground advance
          case (s1_state_q)
            S1_FINISH_S0: begin
              finp_q <= finp_post;
              // k1 is free once the promoted ExpandMask completes: launch k+2
              if (!s0p_q.act && (finp_post.em == cfg_l)) begin
                s0p_q <= spipe_start();
              end
              if (fin_post_fin) begin
                s1_i_q     <= 4'd0;
                s1_state_q <= S1_HIGHBITS;
              end
            end

            S1_HIGHBITS: begin
              if (aux_done_now) begin
                if (s1_i_q == (cfg_k - 4'd1)) begin
                  s1_i_q     <= 4'd0;
                  s1_state_q <= S1_CTILDE;
                end else begin
                  s1_i_q <= s1_i_q + 4'd1;
                end
              end
            end

            S1_CTILDE: begin
              if (s1_k1_done) begin
                s1_state_q <= S1_SAMPLE_C;
              end
            end

            S1_SAMPLE_C: begin
              if (s1_k1_done) begin
                ph_m_q      <= 4'd0;
                ph_f_iss_q  <= 4'd0;
                ph_f_done_q <= 4'd0;
                ph_i_iss_q  <= 4'd0;
                ph_i_done_q <= 4'd0;
                ph_a1_q     <= 4'd0;
                ph_a2_q     <= 4'd0;
                ph_csub_q   <= 2'd0;
                s1_state_q  <= S1_NTT_C;
              end
            end

            S1_NTT_C: begin
              if (s1_ntt_done) begin
                ph_m_q      <= 4'd0;
                ph_f_iss_q  <= 4'd0;
                ph_f_done_q <= 4'd0;
                ph_i_iss_q  <= 4'd0;
                ph_i_done_q <= 4'd0;
                ph_a1_q     <= 4'd0;
                ph_a2_q     <= 4'd0;
                ph_csub_q   <= 2'd0;
                s1_state_q  <= S1_ZPH;
              end
            end

            S1_ZPH: begin
              if (aux_done_now && (aux_kind_q == AUXK_A2) && !aux_done_poly_fail &&
                  (ph_a2_q == (cfg_l - 4'd1))) begin
                ph_m_q      <= 4'd0;
                ph_f_iss_q  <= 4'd0;
                ph_f_done_q <= 4'd0;
                ph_i_iss_q  <= 4'd0;
                ph_i_done_q <= 4'd0;
                ph_a1_q     <= 4'd0;
                ph_a2_q     <= 4'd0;
                ph_csub_q   <= 2'd0;
                s1_state_q  <= S1_S2PH;
              end
            end

            S1_S2PH: begin
              if (aux_done_now && (aux_kind_q == AUXK_A2) && !aux_done_poly_fail &&
                  (ph_a2_q == (cfg_k - 4'd1))) begin
                ph_m_q      <= 4'd0;
                ph_f_iss_q  <= 4'd0;
                ph_f_done_q <= 4'd0;
                ph_i_iss_q  <= 4'd0;
                ph_i_done_q <= 4'd0;
                ph_a1_q     <= 4'd0;
                ph_a2_q     <= 4'd0;
                ph_csub_q   <= 2'd0;
                s1_state_q  <= S1_CT0PH;
              end
            end

            S1_CT0PH: begin
              if (aux_done_now && !s1_reject) begin
                if (ph_csub_q == 2'd3) begin
                  ph_csub_q <= 2'd0;
                  ph_a1_q   <= ph_a1_q + 4'd1;
                  if (ph_a1_q == (cfg_k - 4'd1)) begin
                    s1_state_q <= S1_HINT_CHK;
                  end
                end else begin
                  ph_csub_q <= ph_csub_q + 2'd1;
                end
              end
            end

            S1_HINT_CHK: begin
            end

            default: begin
              s1_state_q <= S1_HIGHBITS;
            end
          endcase

          // Speculative Promotion on Stage 1 Reject (Entropy Conservation)
          if (s1_reject) begin
            logic s0_had_work;
            s0_had_work = s0p_q.act &&
                          ((s0p_post.em != 4'd0) ||
                           (k1_inflight_q && (k1_owner_q == OWNER_S0) && !k1_done_valid) ||
                           (k1_cmd_fire && (k1_sel_owner == OWNER_S0)));
            spec_hit_pulse_q <= s0_had_work;

            s1_bank_q    <= ~s1_bank_q;
            s1_kappa_q   <= s0_kappa_q;
            s0_kappa_q   <= s0_kappa_q + {12'd0, cfg_l};
            s1_i_q       <= 4'd0;
            // Dropped ct0-phase NTT/PWM ops may still write SCR_W1P
            w1p_hazard_q <= (s1_state_q == S1_CT0PH);

            if (s0_post_fin) begin
              // Stage0 already complete: straight into Stage1 HighBits, launch k+2
              s1_state_q <= S1_HIGHBITS;
              s0p_q      <= spipe_start();
            end else begin
              // Stage1 finishes the promoted pipeline (finp_q mirrored above);
              // launch k+2 now only if the promoted ExpandMask no longer needs k1
              s1_state_q <= S1_FINISH_S0;
              if (s0p_post.em == cfg_l) begin
                s0p_q <= spipe_start();
              end else begin
                s0p_q <= '0;
              end
            end
          end else if (s1_accept) begin
            // Halt Stage 0 immediately without issuing further speculative ops
            final_kappa_q <= s1_kappa_q;
            s0_halt_q     <= 1'b1;
            idx_j_q       <= 4'd0;
            v_iss_q       <= 4'd0;
            state_q       <= hat_cache ? ST_SG_DRAIN : ST_SG_RESTORE_S1;
          end
        end

        // ---------------------------------------------------------------------
        // Sign Accept Cleanup (ML-DSA-87 only): restore s1 via 2-slot INTT
        // ---------------------------------------------------------------------
        ST_SG_RESTORE_S1: begin
          if (s1_ntt_iss) begin
            v_iss_q <= v_iss_q + 4'd1;
          end
          if (s1_ntt_done) begin
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q <= 4'd0;
              v_iss_q <= 4'd0;
              state_q <= ST_SG_DRAIN;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        // Drain halted Stage0 / dropped Stage1 engine ops before ST_DONE
        ST_SG_DRAIN: begin
          if (all_engines_idle) begin
            s0p_q   <= '0;
            state_q <= ST_DONE;
          end
        end

        ST_DONE: begin
          kv_act_q <= 1'b0;
          state_q  <= ST_IDLE;
        end

        default: begin
          state_q <= ST_IDLE;
        end
      endcase
    end
  end

endmodule : ctx_sequencer
