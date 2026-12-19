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
  localparam logic [3:0] PWM_OP_MAC         = 4'd1;
  localparam logic [3:0] PWM_OP_MSUB_SH13   = 4'd3;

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

  localparam logic       OWNER_S1           = 1'b0;
  localparam logic       OWNER_S0           = 1'b1;

  // Consume unused status/control signals cleanly for strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_signals;
  assign _unused_signals = &{1'b0, job_ext_mu,
                             ntt_done_poly_fail, pwm_done_poly_fail,
                             k0_done_poly_fail, k1_done_poly_fail,
                             mem_rdata[WORD_W-1:64]};
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // Top-Level FSM States (KeyGen, Verify, Sign)
  // ---------------------------------------------------------------------------
  typedef enum logic [4:0] {
    ST_IDLE           = 5'd0,
    ST_KG_SEED_EXPAND = 5'd1,
    ST_KV_READ_RHO    = 5'd2,
    ST_KV_CHECK_RHO   = 5'd3,
    ST_KV_EXPAND_A    = 5'd4,
    ST_KG_EXPAND_S    = 5'd5,
    ST_KG_NTT_S1      = 5'd6,
    ST_KG_MATMUL      = 5'd7,
    ST_KG_INTT_AS1    = 5'd8,
    ST_KG_ADD_S2      = 5'd9,
    ST_KG_P2R         = 5'd10,
    ST_KG_HASH_TR     = 5'd11,
    ST_VF_NORM_Z      = 5'd12,
    ST_VF_NTT_Z       = 5'd13,
    ST_VF_MATMUL      = 5'd14,
    ST_VF_SAMPLE_C    = 5'd15,
    ST_VF_NTT_C       = 5'd16,
    ST_VF_NTT_T1      = 5'd17,
    ST_VF_MSUB_CT1    = 5'd18,
    ST_VF_INTT_W      = 5'd19,
    ST_VF_USEHINT     = 5'd20,
    ST_VF_CTILDE      = 5'd21,
    ST_VF_CMP_CTILDE  = 5'd22,
    ST_DONE           = 5'd23,
    ST_SG_PREP        = 5'd24,
    ST_SG_RUN         = 5'd25,
    ST_SG_RESTORE_S1  = 5'd26,
    ST_SG_DRAIN       = 5'd27
  } fsm_state_e;

  // Sign Stage-0 (Speculative k+1) Sub-FSM States
  typedef enum logic [2:0] {
    S0_IDLE        = 3'd0,
    S0_EXPAND_MASK = 3'd1,
    S0_NTT_Y       = 3'd2,
    S0_MATMUL      = 3'd3,
    S0_INTT_W      = 3'd4,
    S0_READY       = 3'd5
  } s0_state_e;

  // Sign Stage-1 (Attempt k) Sub-FSM States
  typedef enum logic [4:0] {
    S1_IDLE        = 5'd0,
    S1_FINISH_S0   = 5'd1,
    S1_HIGHBITS    = 5'd2,
    S1_CTILDE      = 5'd3,
    S1_SAMPLE_C    = 5'd4,
    S1_NTT_C       = 5'd5,
    S1_MUL_CS1     = 5'd6,
    S1_INTT_CS1    = 5'd7,
    S1_INTT_Y      = 5'd8,
    S1_ADD_Z       = 5'd9,
    S1_NORM_Z      = 5'd10,
    S1_NTT_S2      = 5'd11,
    S1_MUL_CS2     = 5'd12,
    S1_INTT_CS2    = 5'd13,
    S1_SUB_WCS2    = 5'd14,
    S1_LOWBITS_CHK = 5'd15,
    S1_NTT_T0      = 5'd16,
    S1_MUL_CT0     = 5'd17,
    S1_INTT_CT0    = 5'd18,
    S1_NORM_CT0    = 5'd19,
    S1_ADD_WCT0    = 5'd20,
    S1_NEG_CT0     = 5'd21,
    S1_MAKEHINT    = 5'd22,
    S1_HINT_CHK    = 5'd23
  } s1_state_e;

  // Sign Prep Sub-FSM States (parallel RHO/ExpandA, rho_pp, NTT(s1))
  typedef enum logic [2:0] {
    PREP_ZERO_RND = 3'd0,
    PREP_READ_RHO = 3'd1,
    PREP_CHK_RHO  = 3'd2,
    PREP_EXPAND_A = 3'd3,
    PREP_RHO_DONE = 3'd4
  } prep_rho_e;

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

  always_comb begin
    case (job_lvl_q)
      LVL_44: begin
        cfg_k             = 4'd4;
        cfg_l             = 4'd4;
        cfg_c_tilde_words = 4'd4;
      end
      LVL_65: begin
        cfg_k             = 4'd6;
        cfg_l             = 4'd5;
        cfg_c_tilde_words = 4'd6;
      end
      default: begin // LVL_87
        cfg_k             = 4'd8;
        cfg_l             = 4'd7;
        cfg_c_tilde_words = 4'd8;
      end
    endcase
  end

  // ---------------------------------------------------------------------------
  // Shared Engine In-Flight, Ownership & Command-Lock Registers
  // ---------------------------------------------------------------------------
  logic         ntt_inflight_q, ntt_owner_q, ntt_lock_q, ntt_lock_owner_q;
  logic         pwm_inflight_q, pwm_owner_q, pwm_lock_q, pwm_lock_owner_q;
  logic         k0_inflight_q;
  logic         k1_inflight_q,  k1_owner_q,  k1_lock_q,  k1_lock_owner_q;
  logic         aux_inflight_q;

  // KeyGen / Verify Loop Tracking Registers
  logic [3:0]   idx_i_q;
  logic [3:0]   idx_j_q;
  logic [5:0]   mat_a_poly_q;
  logic         expand_s_phase_q; // 0 = s1 (l polys), 1 = s2 (k polys)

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
  logic         prep_s1_active_q;
  logic         prep_s1_done_q;
  logic [3:0]   prep_s1_j_q;

  // Sign Speculative Stage-0 & Stage-1 Registers
`ifdef SYNTHESIS
  (* fsm_encoding = "one_hot" *)
`endif
  s0_state_e    s0_state_q;
  logic         s0_halt_q;
  logic [15:0]  s0_kappa_q;
  logic [3:0]   s0_i_q;
  logic [3:0]   s0_j_q;
  logic [5:0]   s0_mat_a_poly_q;

`ifdef SYNTHESIS
  (* fsm_encoding = "one_hot" *)
`endif
  s1_state_e    s1_state_q;
  logic         s1_bank_q;        // 0 = Y_PING/W_PING, 1 = Y_PONG/W_PONG
  logic [15:0]  s1_kappa_q;
  logic [3:0]   s1_i_q;
  logic [3:0]   s1_j_q;
  s0_state_e    s1_fin_step_q;
  logic [3:0]   s1_fin_i_q;
  logic [3:0]   s1_fin_j_q;
  logic [5:0]   s1_fin_mata_q;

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
  // Combinational Engine Request Arbitration (Stage1 Priority + Lock)
  // ---------------------------------------------------------------------------
  logic ntt_s1_want, ntt_s0_want, ntt_sel_owner;
  logic pwm_s1_want, pwm_s0_want, pwm_sel_owner;
  logic k1_s1_want,  k1_s0_want,  k1_sel_owner;

  always_comb begin
    // ---- NTT / INTT ----
    ntt_s1_want = 1'b0;
    if ((state_q == ST_KG_NTT_S1) || (state_q == ST_KG_INTT_AS1) ||
        (state_q == ST_VF_NTT_Z)  || (state_q == ST_VF_NTT_C)    ||
        (state_q == ST_VF_NTT_T1) || (state_q == ST_VF_INTT_W)   ||
        (state_q == ST_SG_RESTORE_S1)) begin
      ntt_s1_want = 1'b1;
    end else if ((state_q == ST_SG_PREP) && prep_s1_active_q && !prep_s1_done_q) begin
      ntt_s1_want = 1'b1;
    end else if (state_q == ST_SG_RUN) begin
      if ((s1_state_q == S1_NTT_C)    || (s1_state_q == S1_INTT_CS1) ||
          (s1_state_q == S1_INTT_Y)   || (s1_state_q == S1_NTT_S2)   ||
          (s1_state_q == S1_INTT_CS2) || (s1_state_q == S1_NTT_T0)   ||
          (s1_state_q == S1_INTT_CT0)) begin
        ntt_s1_want = 1'b1;
      end else if ((s1_state_q == S1_FINISH_S0) &&
                   ((s1_fin_step_q == S0_NTT_Y) || (s1_fin_step_q == S0_INTT_W))) begin
        ntt_s1_want = 1'b1;
      end
    end

    ntt_s0_want = (!s0_halt_q || (ntt_lock_q && (ntt_lock_owner_q == OWNER_S0))) &&
                  ((state_q == ST_SG_PREP) || (state_q == ST_SG_RUN) ||
                   (ntt_lock_q && (ntt_lock_owner_q == OWNER_S0))) &&
                  (((s0_state_q == S0_NTT_Y) && prep_s1_done_q) || (s0_state_q == S0_INTT_W));

    ntt_sel_owner = ntt_lock_q ? ntt_lock_owner_q : (ntt_s1_want ? OWNER_S1 : OWNER_S0);

    ntt_cmd_valid      = !ntt_inflight_q &&
                         (ntt_lock_q ? ((ntt_lock_owner_q == OWNER_S1) ? ntt_s1_want : ntt_s0_want)
                                     : (ntt_s1_want || ntt_s0_want));
    ntt_cmd_engine_op  = NTT_OP_FWD;
    ntt_cmd_sec_lvl    = job_lvl_q;
    ntt_cmd_src_a_bank = BANK_KEYS;
    ntt_cmd_src_a_poly = 6'd0;
    ntt_cmd_src_b_bank = 4'd0;
    ntt_cmd_src_b_poly = 6'd0;
    ntt_cmd_dst_bank   = BANK_Y_PING;
    ntt_cmd_dst_poly   = 6'd0;

    if (ntt_sel_owner == OWNER_S0) begin
      if (s0_state_q == S0_NTT_Y) begin
        ntt_cmd_engine_op  = NTT_OP_FWD;
        ntt_cmd_src_a_bank = s0_y_bank;
        ntt_cmd_src_a_poly = {2'b00, s0_j_q};
        ntt_cmd_dst_bank   = s0_y_bank;
        ntt_cmd_dst_poly   = {2'b00, s0_j_q};
      end else begin // S0_INTT_W
        ntt_cmd_engine_op  = NTT_OP_INV;
        ntt_cmd_src_a_bank = s0_w_bank;
        ntt_cmd_src_a_poly = {2'b00, s0_i_q};
        ntt_cmd_dst_bank   = s0_w_bank;
        ntt_cmd_dst_poly   = {2'b00, s0_i_q};
      end
    end else begin
      case (state_q)
        ST_KG_NTT_S1: begin
          ntt_cmd_engine_op  = NTT_OP_FWD;
          ntt_cmd_src_a_bank = BANK_KEYS;
          ntt_cmd_src_a_poly = KEYS_S1_BASE + {2'b00, idx_j_q};
          ntt_cmd_dst_bank   = BANK_Y_PING;
          ntt_cmd_dst_poly   = {2'b00, idx_j_q};
        end
        ST_KG_INTT_AS1, ST_VF_INTT_W: begin
          ntt_cmd_engine_op  = NTT_OP_INV;
          ntt_cmd_src_a_bank = BANK_W_PING;
          ntt_cmd_src_a_poly = {2'b00, idx_i_q};
          ntt_cmd_dst_bank   = BANK_W_PING;
          ntt_cmd_dst_poly   = {2'b00, idx_i_q};
        end
        ST_VF_NTT_Z: begin
          ntt_cmd_engine_op  = NTT_OP_FWD;
          ntt_cmd_src_a_bank = BANK_SCRATCH;
          ntt_cmd_src_a_poly = SCR_Z_BASE + {2'b00, idx_j_q};
          ntt_cmd_dst_bank   = BANK_Y_PING;
          ntt_cmd_dst_poly   = {2'b00, idx_j_q};
        end
        ST_VF_NTT_C: begin
          ntt_cmd_engine_op  = NTT_OP_FWD;
          ntt_cmd_src_a_bank = BANK_SCRATCH;
          ntt_cmd_src_a_poly = SCR_C_POLY;
          ntt_cmd_dst_bank   = BANK_SCRATCH;
          ntt_cmd_dst_poly   = SCR_C_POLY;
        end
        ST_VF_NTT_T1: begin
          ntt_cmd_engine_op  = NTT_OP_FWD;
          ntt_cmd_src_a_bank = BANK_KEYS;
          ntt_cmd_src_a_poly = KEYS_T1_BASE + {2'b00, idx_i_q};
          ntt_cmd_dst_bank   = BANK_W_PONG;
          ntt_cmd_dst_poly   = {2'b00, idx_i_q};
        end
        ST_SG_PREP: begin
          ntt_cmd_engine_op  = NTT_OP_FWD;
          ntt_cmd_src_a_bank = BANK_KEYS;
          ntt_cmd_src_a_poly = KEYS_S1_BASE + {2'b00, prep_s1_j_q};
          ntt_cmd_dst_bank   = BANK_KEYS;
          ntt_cmd_dst_poly   = KEYS_S1_BASE + {2'b00, prep_s1_j_q};
        end
        ST_SG_RESTORE_S1: begin
          ntt_cmd_engine_op  = NTT_OP_INV;
          ntt_cmd_src_a_bank = BANK_KEYS;
          ntt_cmd_src_a_poly = KEYS_S1_BASE + {2'b00, idx_j_q};
          ntt_cmd_dst_bank   = BANK_KEYS;
          ntt_cmd_dst_poly   = KEYS_S1_BASE + {2'b00, idx_j_q};
        end
        ST_SG_RUN: begin
          case (s1_state_q)
            S1_FINISH_S0: begin
              if (s1_fin_step_q == S0_NTT_Y) begin
                ntt_cmd_engine_op  = NTT_OP_FWD;
                ntt_cmd_src_a_bank = s1_y_bank;
                ntt_cmd_src_a_poly = {2'b00, s1_fin_j_q};
                ntt_cmd_dst_bank   = s1_y_bank;
                ntt_cmd_dst_poly   = {2'b00, s1_fin_j_q};
              end else begin
                ntt_cmd_engine_op  = NTT_OP_INV;
                ntt_cmd_src_a_bank = s1_w_bank;
                ntt_cmd_src_a_poly = {2'b00, s1_fin_i_q};
                ntt_cmd_dst_bank   = s1_w_bank;
                ntt_cmd_dst_poly   = {2'b00, s1_fin_i_q};
              end
            end
            S1_NTT_C: begin
              ntt_cmd_engine_op  = NTT_OP_FWD;
              ntt_cmd_src_a_bank = BANK_SCRATCH;
              ntt_cmd_src_a_poly = SCR_C_POLY;
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_C_POLY;
            end
            S1_INTT_CS1: begin
              ntt_cmd_engine_op  = NTT_OP_INV;
              ntt_cmd_src_a_bank = BANK_SCRATCH;
              ntt_cmd_src_a_poly = SCR_Z_BASE + {2'b00, s1_j_q};
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_Z_BASE + {2'b00, s1_j_q};
            end
            S1_INTT_Y: begin
              ntt_cmd_engine_op  = NTT_OP_INV;
              ntt_cmd_src_a_bank = s1_y_bank;
              ntt_cmd_src_a_poly = {2'b00, s1_j_q};
              ntt_cmd_dst_bank   = s1_y_bank;
              ntt_cmd_dst_poly   = {2'b00, s1_j_q};
            end
            S1_NTT_S2: begin
              ntt_cmd_engine_op  = NTT_OP_FWD;
              ntt_cmd_src_a_bank = BANK_KEYS;
              ntt_cmd_src_a_poly = KEYS_S2_BASE + {2'b00, s1_i_q};
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_H_BASE + {2'b00, s1_i_q};
            end
            S1_INTT_CS2: begin
              ntt_cmd_engine_op  = NTT_OP_INV;
              ntt_cmd_src_a_bank = BANK_SCRATCH;
              ntt_cmd_src_a_poly = SCR_H_BASE + {2'b00, s1_i_q};
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_H_BASE + {2'b00, s1_i_q};
            end
            S1_NTT_T0: begin
              ntt_cmd_engine_op  = NTT_OP_FWD;
              ntt_cmd_src_a_bank = BANK_KEYS;
              ntt_cmd_src_a_poly = KEYS_T0_BASE + {2'b00, s1_i_q};
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
            default: begin // S1_INTT_CT0
              ntt_cmd_engine_op  = NTT_OP_INV;
              ntt_cmd_src_a_bank = BANK_SCRATCH;
              ntt_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
              ntt_cmd_dst_bank   = BANK_SCRATCH;
              ntt_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
          endcase
        end
        default: begin
        end
      endcase
    end

    // ---- PWM / MAC ----
    pwm_s1_want = 1'b0;
    if ((state_q == ST_KG_MATMUL) || (state_q == ST_VF_MATMUL) || (state_q == ST_VF_MSUB_CT1)) begin
      pwm_s1_want = 1'b1;
    end else if (state_q == ST_SG_RUN) begin
      if ((s1_state_q == S1_MUL_CS1) || (s1_state_q == S1_MUL_CS2) || (s1_state_q == S1_MUL_CT0) ||
          ((s1_state_q == S1_FINISH_S0) && (s1_fin_step_q == S0_MATMUL))) begin
        pwm_s1_want = 1'b1;
      end
    end

    pwm_s0_want = (!s0_halt_q || (pwm_lock_q && (pwm_lock_owner_q == OWNER_S0))) &&
                  ((state_q == ST_SG_PREP) || (state_q == ST_SG_RUN) ||
                   (pwm_lock_q && (pwm_lock_owner_q == OWNER_S0))) &&
                  (s0_state_q == S0_MATMUL) && prep_mata_done_q;

    pwm_sel_owner = pwm_lock_q ? pwm_lock_owner_q : (pwm_s1_want ? OWNER_S1 : OWNER_S0);

    pwm_cmd_valid      = !pwm_inflight_q &&
                         (pwm_lock_q ? ((pwm_lock_owner_q == OWNER_S1) ? pwm_s1_want : pwm_s0_want)
                                     : (pwm_s1_want || pwm_s0_want));
    pwm_cmd_engine_op  = PWM_OP_MUL;
    pwm_cmd_sec_lvl    = job_lvl_q;
    pwm_cmd_src_a_bank = BANK_MAT_A;
    pwm_cmd_src_a_poly = 6'd0;
    pwm_cmd_src_b_bank = BANK_Y_PING;
    pwm_cmd_src_b_poly = 6'd0;
    pwm_cmd_dst_bank   = BANK_W_PING;
    pwm_cmd_dst_poly   = 6'd0;

    if (pwm_sel_owner == OWNER_S0) begin
      pwm_cmd_engine_op  = (s0_j_q == 4'd0) ? PWM_OP_MUL : PWM_OP_MAC;
      pwm_cmd_src_a_bank = BANK_MAT_A;
      pwm_cmd_src_a_poly = s0_mat_a_poly_q;
      pwm_cmd_src_b_bank = s0_y_bank;
      pwm_cmd_src_b_poly = {2'b00, s0_j_q};
      pwm_cmd_dst_bank   = s0_w_bank;
      pwm_cmd_dst_poly   = {2'b00, s0_i_q};
    end else begin
      case (state_q)
        ST_KG_MATMUL, ST_VF_MATMUL: begin
          pwm_cmd_engine_op  = (idx_j_q == 4'd0) ? PWM_OP_MUL : PWM_OP_MAC;
          pwm_cmd_src_a_bank = BANK_MAT_A;
          pwm_cmd_src_a_poly = mat_a_poly_q;
          pwm_cmd_src_b_bank = BANK_Y_PING;
          pwm_cmd_src_b_poly = {2'b00, idx_j_q};
          pwm_cmd_dst_bank   = BANK_W_PING;
          pwm_cmd_dst_poly   = {2'b00, idx_i_q};
        end
        ST_VF_MSUB_CT1: begin
          pwm_cmd_engine_op  = PWM_OP_MSUB_SH13;
          pwm_cmd_src_a_bank = BANK_SCRATCH;
          pwm_cmd_src_a_poly = SCR_C_POLY;
          pwm_cmd_src_b_bank = BANK_W_PONG;
          pwm_cmd_src_b_poly = {2'b00, idx_i_q};
          pwm_cmd_dst_bank   = BANK_W_PING;
          pwm_cmd_dst_poly   = {2'b00, idx_i_q};
        end
        ST_SG_RUN: begin
          case (s1_state_q)
            S1_FINISH_S0: begin
              pwm_cmd_engine_op  = (s1_fin_j_q == 4'd0) ? PWM_OP_MUL : PWM_OP_MAC;
              pwm_cmd_src_a_bank = BANK_MAT_A;
              pwm_cmd_src_a_poly = s1_fin_mata_q;
              pwm_cmd_src_b_bank = s1_y_bank;
              pwm_cmd_src_b_poly = {2'b00, s1_fin_j_q};
              pwm_cmd_dst_bank   = s1_w_bank;
              pwm_cmd_dst_poly   = {2'b00, s1_fin_i_q};
            end
            S1_MUL_CS1: begin
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              pwm_cmd_src_b_bank = BANK_KEYS;
              pwm_cmd_src_b_poly = KEYS_S1_BASE + {2'b00, s1_j_q};
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_Z_BASE + {2'b00, s1_j_q};
            end
            S1_MUL_CS2: begin
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              pwm_cmd_src_b_bank = BANK_SCRATCH;
              pwm_cmd_src_b_poly = SCR_H_BASE + {2'b00, s1_i_q};
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_H_BASE + {2'b00, s1_i_q};
            end
            default: begin // S1_MUL_CT0
              pwm_cmd_engine_op  = PWM_OP_MUL;
              pwm_cmd_src_a_bank = BANK_SCRATCH;
              pwm_cmd_src_a_poly = SCR_C_POLY;
              pwm_cmd_src_b_bank = BANK_SCRATCH;
              pwm_cmd_src_b_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
              pwm_cmd_dst_bank   = BANK_SCRATCH;
              pwm_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
          endcase
        end
        default: begin
        end
      endcase
    end

    // ---- Keccak-0 (RejNTTPoly) ----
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

    // ---- Keccak-1 (Samplers & Hash) ----
    k1_s1_want = 1'b0;
    if ((state_q == ST_KG_SEED_EXPAND) || (state_q == ST_KG_EXPAND_S) ||
        (state_q == ST_KG_HASH_TR)     || (state_q == ST_VF_SAMPLE_C) ||
        (state_q == ST_VF_CTILDE)) begin
      k1_s1_want = 1'b1;
    end else if ((state_q == ST_SG_PREP) && prep_rhopp_active_q && !prep_rhopp_done_q) begin
      k1_s1_want = 1'b1;
    end else if (state_q == ST_SG_RUN) begin
      if ((s1_state_q == S1_CTILDE) || (s1_state_q == S1_SAMPLE_C) ||
          ((s1_state_q == S1_FINISH_S0) && (s1_fin_step_q == S0_EXPAND_MASK))) begin
        k1_s1_want = 1'b1;
      end
    end

    k1_s0_want = (!s0_halt_q || (k1_lock_q && (k1_lock_owner_q == OWNER_S0))) &&
                 ((state_q == ST_SG_PREP) || (state_q == ST_SG_RUN) ||
                  (k1_lock_q && (k1_lock_owner_q == OWNER_S0))) &&
                 (s0_state_q == S0_EXPAND_MASK);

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
      k1_cmd_dst_poly   = {2'b00, s0_j_q};
      k1_cmd_nonce      = s0_kappa_q + {12'd0, s0_j_q};
    end else begin
      case (state_q)
        ST_KG_SEED_EXPAND: begin
          k1_cmd_engine_op  = K1_OP_SEED_EXPAND;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_XI_POLY;
          k1_cmd_dst_bank   = BANK_META;
          k1_cmd_dst_poly   = META_RHO_POLY;
        end
        ST_KG_EXPAND_S: begin
          k1_cmd_engine_op  = K1_OP_REJ_BOUNDED;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_RHOP_POLY;
          k1_cmd_dst_bank   = BANK_KEYS;
          if (!expand_s_phase_q) begin
            k1_cmd_dst_poly = KEYS_S1_BASE + {2'b00, idx_j_q};
            k1_cmd_nonce    = {12'd0, idx_j_q};
          end else begin
            k1_cmd_dst_poly = KEYS_S2_BASE + {2'b00, idx_i_q};
            k1_cmd_nonce    = {12'd0, cfg_l + idx_i_q};
          end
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
        ST_VF_SAMPLE_C: begin
          k1_cmd_engine_op  = K1_OP_SAMPLE_BALL;
          k1_cmd_src_a_bank = BANK_META;
          k1_cmd_src_a_poly = META_CTILDE_POLY;
          k1_cmd_dst_bank   = BANK_SCRATCH;
          k1_cmd_dst_poly   = SCR_C_POLY;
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
            k1_cmd_dst_poly   = {2'b00, s1_fin_j_q};
            k1_cmd_nonce      = s1_kappa_q + {12'd0, s1_fin_j_q};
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
        end
      endcase
    end

    // ---- Aux Poly Units (Stage1 / KeyGen / Verify only) ----
    aux_cmd_valid      = 1'b0;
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
        ST_KG_ADD_S2: begin
          aux_cmd_valid      = 1'b1;
          aux_cmd_engine_op  = AUX_OP_POLY_ADD;
          aux_cmd_src_a_bank = BANK_W_PING;
          aux_cmd_src_a_poly = {2'b00, idx_i_q};
          aux_cmd_src_b_bank = BANK_KEYS;
          aux_cmd_src_b_poly = KEYS_S2_BASE + {2'b00, idx_i_q};
          aux_cmd_dst_bank   = BANK_W_PING;
          aux_cmd_dst_poly   = {2'b00, idx_i_q};
        end
        ST_KG_P2R: begin
          aux_cmd_valid      = 1'b1;
          aux_cmd_engine_op  = AUX_OP_POWER2ROUND;
          aux_cmd_src_a_bank = BANK_W_PING;
          aux_cmd_src_a_poly = {2'b00, idx_i_q};
          aux_cmd_src_b_bank = BANK_KEYS;
          aux_cmd_src_b_poly = KEYS_T0_BASE + {2'b00, idx_i_q};
          aux_cmd_dst_bank   = BANK_KEYS;
          aux_cmd_dst_poly   = KEYS_T1_BASE + {2'b00, idx_i_q};
        end
        ST_VF_NORM_Z: begin
          aux_cmd_valid      = 1'b1;
          aux_cmd_engine_op  = AUX_OP_NORM_Z;
          aux_cmd_src_a_bank = BANK_SCRATCH;
          aux_cmd_src_a_poly = SCR_Z_BASE + {2'b00, idx_j_q};
        end
        ST_VF_USEHINT: begin
          aux_cmd_valid      = 1'b1;
          aux_cmd_engine_op  = AUX_OP_USEHINT;
          aux_cmd_src_a_bank = BANK_SCRATCH;
          aux_cmd_src_a_poly = SCR_H_BASE + {2'b00, idx_i_q};
          aux_cmd_src_b_bank = BANK_W_PING;
          aux_cmd_src_b_poly = {2'b00, idx_i_q};
          aux_cmd_dst_bank   = BANK_SCRATCH;
          aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, idx_i_q};
        end
        ST_SG_RUN: begin
          case (s1_state_q)
            S1_HIGHBITS: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_HIGHBITS;
              aux_cmd_src_a_bank = s1_w_bank;
              aux_cmd_src_a_poly = {2'b00, s1_i_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
            S1_ADD_Z: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_POLY_ADD;
              aux_cmd_src_a_bank = s1_y_bank;
              aux_cmd_src_a_poly = {2'b00, s1_j_q};
              aux_cmd_src_b_bank = BANK_SCRATCH;
              aux_cmd_src_b_poly = SCR_Z_BASE + {2'b00, s1_j_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_Z_BASE + {2'b00, s1_j_q};
            end
            S1_NORM_Z: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_NORM_Z;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_Z_BASE + {2'b00, s1_j_q};
            end
            S1_SUB_WCS2: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_POLY_SUB;
              aux_cmd_src_a_bank = s1_w_bank;
              aux_cmd_src_a_poly = {2'b00, s1_i_q};
              aux_cmd_src_b_bank = BANK_SCRATCH;
              aux_cmd_src_b_poly = SCR_H_BASE + {2'b00, s1_i_q};
              aux_cmd_dst_bank   = s1_w_bank;
              aux_cmd_dst_poly   = {2'b00, s1_i_q};
            end
            S1_LOWBITS_CHK: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_LOWBITS_CHK;
              aux_cmd_src_a_bank = s1_w_bank;
              aux_cmd_src_a_poly = {2'b00, s1_i_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_H_BASE + {2'b00, s1_i_q};
            end
            S1_NORM_CT0: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_NORM_CT0;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
            S1_ADD_WCT0: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_POLY_ADD;
              aux_cmd_src_a_bank = s1_w_bank;
              aux_cmd_src_a_poly = {2'b00, s1_i_q};
              aux_cmd_src_b_bank = BANK_SCRATCH;
              aux_cmd_src_b_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
              aux_cmd_dst_bank   = s1_w_bank;
              aux_cmd_dst_poly   = {2'b00, s1_i_q};
            end
            S1_NEG_CT0: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_POLY_NEG;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_W1P_BASE + {2'b00, s1_i_q};
            end
            S1_MAKEHINT: begin
              aux_cmd_valid      = 1'b1;
              aux_cmd_engine_op  = AUX_OP_MAKEHINT;
              aux_cmd_src_a_bank = BANK_SCRATCH;
              aux_cmd_src_a_poly = SCR_W1P_BASE + {2'b00, s1_i_q};
              aux_cmd_src_b_bank = s1_w_bank;
              aux_cmd_src_b_poly = {2'b00, s1_i_q};
              aux_cmd_dst_bank   = BANK_SCRATCH;
              aux_cmd_dst_poly   = SCR_H_BASE + {2'b00, s1_i_q};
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
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Stage-0 Post-Done Combinational Projection (Race-Free S0 -> S1 Promotion)
  // ---------------------------------------------------------------------------
  s0_state_e   s0_post_state;
  logic [3:0]  s0_post_i;
  logic [3:0]  s0_post_j;
  logic [5:0]  s0_post_mata;
  logic        s0_ntt_done;
  logic        s0_pwm_done;
  logic        s0_k1_done;

  assign s0_ntt_done = ntt_inflight_q && ntt_done_valid && (ntt_owner_q == OWNER_S0);
  assign s0_pwm_done = pwm_inflight_q && pwm_done_valid && (pwm_owner_q == OWNER_S0);
  assign s0_k1_done  = k1_inflight_q  && k1_done_valid  && (k1_owner_q  == OWNER_S0);

  always_comb begin
    s0_post_state = s0_state_q;
    s0_post_i     = s0_i_q;
    s0_post_j     = s0_j_q;
    s0_post_mata  = s0_mat_a_poly_q;

    if (!s0_halt_q) begin
      case (s0_state_q)
        S0_EXPAND_MASK: begin
          if (s0_k1_done) begin
            if (s0_j_q == (cfg_l - 4'd1)) begin
              s0_post_j     = 4'd0;
              s0_post_state = S0_NTT_Y;
            end else begin
              s0_post_j = s0_j_q + 4'd1;
            end
          end
        end
        S0_NTT_Y: begin
          if (s0_ntt_done) begin
            if (s0_j_q == (cfg_l - 4'd1)) begin
              s0_post_j     = 4'd0;
              s0_post_i     = 4'd0;
              s0_post_mata  = 6'd0;
              s0_post_state = S0_MATMUL;
            end else begin
              s0_post_j = s0_j_q + 4'd1;
            end
          end
        end
        S0_MATMUL: begin
          if (s0_pwm_done) begin
            s0_post_mata = s0_mat_a_poly_q + 6'd1;
            if (s0_j_q == (cfg_l - 4'd1)) begin
              s0_post_j = 4'd0;
              if (s0_i_q == (cfg_k - 4'd1)) begin
                s0_post_i     = 4'd0;
                s0_post_mata  = 6'd0;
                s0_post_state = S0_INTT_W;
              end else begin
                s0_post_i = s0_i_q + 4'd1;
              end
            end else begin
              s0_post_j = s0_j_q + 4'd1;
            end
          end
        end
        S0_INTT_W: begin
          if (s0_ntt_done) begin
            if (s0_i_q == (cfg_k - 4'd1)) begin
              s0_post_i     = 4'd0;
              s0_post_state = S0_READY;
            end else begin
              s0_post_i = s0_i_q + 4'd1;
            end
          end
        end
        default: begin
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Sequential FSM
  // ---------------------------------------------------------------------------
  wire ntt_cmd_fire = ntt_cmd_valid && ntt_cmd_ready;
  wire pwm_cmd_fire = pwm_cmd_valid && pwm_cmd_ready;
  wire k0_cmd_fire  = k0_cmd_valid  && k0_cmd_ready;
  wire k1_cmd_fire  = k1_cmd_valid  && k1_cmd_ready;
  wire aux_cmd_fire = aux_cmd_valid && aux_cmd_ready;

  wire s1_ntt_done = ntt_inflight_q && ntt_done_valid && (ntt_owner_q == OWNER_S1);
  wire s1_pwm_done = pwm_inflight_q && pwm_done_valid && (pwm_owner_q == OWNER_S1);
  wire s1_k1_done  = k1_inflight_q  && k1_done_valid  && (k1_owner_q  == OWNER_S1);

  wire all_engines_idle = !ntt_inflight_q && !pwm_inflight_q && !k0_inflight_q &&
                          !k1_inflight_q  && !aux_inflight_q &&
                          !ntt_lock_q     && !pwm_lock_q     && !k1_lock_q;

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      state_q             <= ST_IDLE;
      job_op_q            <= OP_KEYGEN;
      job_lvl_q           <= LVL_44;
      job_hedged_q        <= 1'b0;
      verify_valid_q      <= 1'b0;
      cache_hit_q         <= 1'b0;
      final_kappa_q       <= 16'd0;
      spec_hit_pulse_q    <= 1'b0;

      ntt_inflight_q      <= 1'b0;
      ntt_owner_q         <= OWNER_S1;
      ntt_lock_q          <= 1'b0;
      ntt_lock_owner_q    <= OWNER_S1;
      pwm_inflight_q      <= 1'b0;
      pwm_owner_q         <= OWNER_S1;
      pwm_lock_q          <= 1'b0;
      pwm_lock_owner_q    <= OWNER_S1;
      k0_inflight_q       <= 1'b0;
      k1_inflight_q       <= 1'b0;
      k1_owner_q          <= OWNER_S1;
      k1_lock_q           <= 1'b0;
      k1_lock_owner_q     <= OWNER_S1;
      aux_inflight_q      <= 1'b0;

      idx_i_q             <= 4'd0;
      idx_j_q             <= 4'd0;
      seq_req_vld_q       <= 1'b0;
      seq_req_we_q        <= 1'b0;
      seq_req_poly_q      <= META_RHO_POLY;
      seq_req_word_q      <= 5'd0;
      seq_rnd_fin_q       <= 1'b0;
      mat_a_poly_q        <= 6'd0;
      expand_s_phase_q    <= 1'b0;
      rho_q               <= 256'd0;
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
      prep_s1_active_q    <= 1'b0;
      prep_s1_done_q      <= 1'b0;
      prep_s1_j_q         <= 4'd0;

      s0_state_q          <= S0_IDLE;
      s0_halt_q           <= 1'b0;
      s0_kappa_q          <= 16'd0;
      s0_i_q              <= 4'd0;
      s0_j_q              <= 4'd0;
      s0_mat_a_poly_q     <= 6'd0;

      s1_state_q          <= S1_IDLE;
      s1_bank_q           <= 1'b0;
      s1_kappa_q          <= 16'd0;
      s1_i_q              <= 4'd0;
      s1_j_q              <= 4'd0;
      s1_fin_step_q       <= S0_IDLE;
      s1_fin_i_q          <= 4'd0;
      s1_fin_j_q          <= 4'd0;
      s1_fin_mata_q       <= 6'd0;
    end else if (soft_reset) begin
      state_q             <= ST_IDLE;
      job_hedged_q        <= 1'b0;
      verify_valid_q      <= 1'b0;
      cache_hit_q         <= 1'b0;
      final_kappa_q       <= 16'd0;
      spec_hit_pulse_q    <= 1'b0;

      ntt_inflight_q      <= 1'b0;
      ntt_owner_q         <= OWNER_S1;
      ntt_lock_q          <= 1'b0;
      ntt_lock_owner_q    <= OWNER_S1;
      pwm_inflight_q      <= 1'b0;
      pwm_owner_q         <= OWNER_S1;
      pwm_lock_q          <= 1'b0;
      pwm_lock_owner_q    <= OWNER_S1;
      k0_inflight_q       <= 1'b0;
      k1_inflight_q       <= 1'b0;
      k1_owner_q          <= OWNER_S1;
      k1_lock_q           <= 1'b0;
      k1_lock_owner_q     <= OWNER_S1;
      aux_inflight_q      <= 1'b0;

      idx_i_q             <= 4'd0;
      idx_j_q             <= 4'd0;
      seq_req_vld_q       <= 1'b0;
      seq_req_we_q        <= 1'b0;
      seq_req_poly_q      <= META_RHO_POLY;
      seq_req_word_q      <= 5'd0;
      seq_rnd_fin_q       <= 1'b0;
      mat_a_poly_q        <= 6'd0;
      expand_s_phase_q    <= 1'b0;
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
      prep_s1_active_q    <= 1'b0;
      prep_s1_done_q      <= 1'b0;
      prep_s1_j_q         <= 4'd0;

      s0_state_q          <= S0_IDLE;
      s0_halt_q           <= 1'b0;
      s0_kappa_q          <= 16'd0;
      s0_i_q              <= 4'd0;
      s0_j_q              <= 4'd0;
      s0_mat_a_poly_q     <= 6'd0;

      s1_state_q          <= S1_IDLE;
      s1_bank_q           <= 1'b0;
      s1_kappa_q          <= 16'd0;
      s1_i_q              <= 4'd0;
      s1_j_q              <= 4'd0;
      s1_fin_step_q       <= S0_IDLE;
      s1_fin_i_q          <= 4'd0;
      s1_fin_j_q          <= 4'd0;
      s1_fin_mata_q       <= 6'd0;
    end else begin
      rho_upd_valid_q  <= 1'b0;
      spec_hit_pulse_q <= 1'b0;

      // Engine handshake & lock tracking (default cycle updates; overridden on S0->S1 promote)
      if (ntt_cmd_fire) begin
        ntt_inflight_q <= 1'b1;
        ntt_owner_q    <= ntt_sel_owner;
        ntt_lock_q     <= 1'b0;
      end else begin
        if (ntt_inflight_q && ntt_done_valid) begin
          ntt_inflight_q <= 1'b0;
        end
        if (ntt_cmd_valid && !ntt_cmd_ready) begin
          ntt_lock_q       <= 1'b1;
          ntt_lock_owner_q <= ntt_sel_owner;
        end
      end

      if (pwm_cmd_fire) begin
        pwm_inflight_q <= 1'b1;
        pwm_owner_q    <= pwm_sel_owner;
        pwm_lock_q     <= 1'b0;
      end else begin
        if (pwm_inflight_q && pwm_done_valid) begin
          pwm_inflight_q <= 1'b0;
        end
        if (pwm_cmd_valid && !pwm_cmd_ready) begin
          pwm_lock_q       <= 1'b1;
          pwm_lock_owner_q <= pwm_sel_owner;
        end
      end

      if (k0_cmd_fire) begin
        k0_inflight_q <= 1'b1;
      end else if (k0_inflight_q && k0_done_valid) begin
        k0_inflight_q <= 1'b0;
      end

      if (k1_cmd_fire) begin
        k1_inflight_q <= 1'b1;
        k1_owner_q    <= k1_sel_owner;
        k1_lock_q     <= 1'b0;
      end else begin
        if (k1_inflight_q && k1_done_valid) begin
          k1_inflight_q <= 1'b0;
        end
        if (k1_cmd_valid && !k1_cmd_ready) begin
          k1_lock_q       <= 1'b1;
          k1_lock_owner_q <= k1_sel_owner;
        end
      end

      if (aux_cmd_fire) begin
        aux_inflight_q <= 1'b1;
      end else if (aux_inflight_q && aux_done_valid) begin
        aux_inflight_q <= 1'b0;
      end

      case (state_q)
        ST_IDLE: begin
          ntt_inflight_q <= 1'b0;
          ntt_lock_q     <= 1'b0;
          pwm_inflight_q <= 1'b0;
          pwm_lock_q     <= 1'b0;
          k0_inflight_q  <= 1'b0;
          k1_inflight_q  <= 1'b0;
          k1_lock_q      <= 1'b0;
          aux_inflight_q <= 1'b0;
          seq_req_vld_q  <= 1'b0;
          seq_rnd_fin_q  <= 1'b0;

          if (job_valid) begin
            job_op_q         <= job_op;
            job_lvl_q        <= job_lvl;
            job_hedged_q     <= job_hedged;
            verify_valid_q   <= 1'b0;
            cache_hit_q      <= 1'b0;
            final_kappa_q    <= 16'd0;
            idx_i_q          <= 4'd0;
            idx_j_q          <= 4'd0;
            mat_a_poly_q     <= 6'd0;
            expand_s_phase_q <= 1'b0;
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
              prep_s1_active_q    <= 1'b1;
              prep_s1_done_q      <= 1'b0;
              prep_s1_j_q         <= 4'd0;
              s0_state_q          <= S0_IDLE;
              s0_halt_q           <= 1'b0;
              s0_kappa_q          <= 16'd0;
              s0_i_q              <= 4'd0;
              s0_j_q              <= 4'd0;
              s0_mat_a_poly_q     <= 6'd0;
              s1_state_q          <= S1_IDLE;
              s1_bank_q           <= 1'b0;
              s1_kappa_q          <= 16'd0;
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
            expand_s_phase_q <= 1'b0;

            if (rho_hit_q) begin
              cache_hit_q <= 1'b1;
              state_q     <= (job_op_q == OP_KEYGEN) ? ST_KG_EXPAND_S : ST_VF_NTT_Z;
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
              idx_j_q <= 4'd0;
              if (idx_i_q == (cfg_k - 4'd1)) begin
                idx_i_q          <= 4'd0;
                mat_a_poly_q     <= 6'd0;
                expand_s_phase_q <= 1'b0;
                rho_upd_valid_q  <= 1'b1;
                state_q          <= (job_op_q == OP_KEYGEN) ? ST_KG_EXPAND_S : ST_VF_NTT_Z;
              end else begin
                idx_i_q <= idx_i_q + 4'd1;
              end
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        // ---------------------------------------------------------------------
        // KeyGen Straight-Line Pipeline
        // ---------------------------------------------------------------------
        ST_KG_EXPAND_S: begin
          if (s1_k1_done) begin
            if (!expand_s_phase_q) begin
              if (idx_j_q == (cfg_l - 4'd1)) begin
                idx_j_q          <= 4'd0;
                idx_i_q          <= 4'd0;
                expand_s_phase_q <= 1'b1;
              end else begin
                idx_j_q <= idx_j_q + 4'd1;
              end
            end else begin
              if (idx_i_q == (cfg_k - 4'd1)) begin
                idx_i_q <= 4'd0;
                idx_j_q <= 4'd0;
                state_q <= ST_KG_NTT_S1;
              end else begin
                idx_i_q <= idx_i_q + 4'd1;
              end
            end
          end
        end

        ST_KG_NTT_S1: begin
          if (s1_ntt_done) begin
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q      <= 4'd0;
              idx_i_q      <= 4'd0;
              mat_a_poly_q <= 6'd0;
              state_q      <= ST_KG_MATMUL;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_KG_MATMUL: begin
          if (s1_pwm_done) begin
            mat_a_poly_q <= mat_a_poly_q + 6'd1;
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q <= 4'd0;
              if (idx_i_q == (cfg_k - 4'd1)) begin
                idx_i_q      <= 4'd0;
                mat_a_poly_q <= 6'd0;
                state_q      <= ST_KG_INTT_AS1;
              end else begin
                idx_i_q <= idx_i_q + 4'd1;
              end
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_KG_INTT_AS1: begin
          if (s1_ntt_done) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_KG_ADD_S2;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_KG_ADD_S2: begin
          if (aux_inflight_q && aux_done_valid) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_KG_P2R;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_KG_P2R: begin
          if (aux_inflight_q && aux_done_valid) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_KG_HASH_TR;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_KG_HASH_TR: begin
          if (s1_k1_done) begin
            state_q <= ST_DONE;
          end
        end

        // ---------------------------------------------------------------------
        // Verify Straight-Line Pipeline
        // ---------------------------------------------------------------------
        ST_VF_NORM_Z: begin
          if (aux_inflight_q && aux_done_valid) begin
            if (aux_done_poly_fail) begin
              verify_valid_q <= 1'b0;
              state_q        <= ST_DONE;
            end else if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q        <= 4'd0;
              meta_req_cnt_q <= 3'd0;
              meta_rsp_cnt_q <= 3'd0;
              state_q        <= ST_KV_READ_RHO;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_VF_NTT_Z: begin
          if (s1_ntt_done) begin
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q      <= 4'd0;
              idx_i_q      <= 4'd0;
              mat_a_poly_q <= 6'd0;
              state_q      <= ST_VF_MATMUL;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_VF_MATMUL: begin
          if (s1_pwm_done) begin
            mat_a_poly_q <= mat_a_poly_q + 6'd1;
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q <= 4'd0;
              if (idx_i_q == (cfg_k - 4'd1)) begin
                idx_i_q      <= 4'd0;
                mat_a_poly_q <= 6'd0;
                state_q      <= ST_VF_SAMPLE_C;
              end else begin
                idx_i_q <= idx_i_q + 4'd1;
              end
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_VF_SAMPLE_C: begin
          if (s1_k1_done) begin
            state_q <= ST_VF_NTT_C;
          end
        end

        ST_VF_NTT_C: begin
          if (s1_ntt_done) begin
            idx_i_q <= 4'd0;
            state_q <= ST_VF_NTT_T1;
          end
        end

        ST_VF_NTT_T1: begin
          if (s1_ntt_done) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_VF_MSUB_CT1;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_VF_MSUB_CT1: begin
          if (s1_pwm_done) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_VF_INTT_W;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_VF_INTT_W: begin
          if (s1_ntt_done) begin
            if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_VF_USEHINT;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
          end
        end

        ST_VF_USEHINT: begin
          if (aux_inflight_q && aux_done_valid) begin
            if (aux_done_poly_fail) begin
              verify_valid_q <= 1'b0;
              state_q        <= ST_DONE;
            end else if (idx_i_q == (cfg_k - 4'd1)) begin
              idx_i_q <= 4'd0;
              state_q <= ST_VF_CTILDE;
            end else begin
              idx_i_q <= idx_i_q + 4'd1;
            end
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
        // Sign Prep: Concurrent (rnd_zero/rho_check/ExpandA) + rho_pp + NTT(s1)
        //            + Attempt 0 Stage0 (ExpandMask -> NTT(y) -> A*y -> INTT(w))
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

          // Track 2 & 4: rho_pp -> launch Attempt 0 on Stage 0, advance Stage 0 -> launch Stage 1 + Attempt 1
          if (s0_state_q == S0_READY) begin
            state_q         <= ST_SG_RUN;
            s1_state_q      <= S1_HIGHBITS;
            s1_bank_q       <= 1'b0;
            s1_kappa_q      <= 16'd0;
            s1_i_q          <= 4'd0;
            s1_j_q          <= 4'd0;
            s0_state_q      <= S0_EXPAND_MASK;
            s0_kappa_q      <= {12'd0, cfg_l};
            s0_i_q          <= 4'd0;
            s0_j_q          <= 4'd0;
            s0_mat_a_poly_q <= 6'd0;
          end else if (prep_rhopp_active_q && !prep_rhopp_done_q && s1_k1_done) begin
            prep_rhopp_done_q   <= 1'b1;
            prep_rhopp_active_q <= 1'b0;
            s0_state_q          <= S0_EXPAND_MASK;
            s0_kappa_q          <= 16'd0;
            s0_i_q              <= 4'd0;
            s0_j_q              <= 4'd0;
            s0_mat_a_poly_q     <= 6'd0;
          end else begin
            s0_state_q      <= s0_post_state;
            s0_i_q          <= s0_post_i;
            s0_j_q          <= s0_post_j;
            s0_mat_a_poly_q <= s0_post_mata;
          end

          // Track 3: NTT(s1[0..l-1]) in-place in BANK_KEYS
          if (prep_s1_active_q && !prep_s1_done_q && s1_ntt_done) begin
            if (prep_s1_j_q == (cfg_l - 4'd1)) begin
              prep_s1_done_q   <= 1'b1;
              prep_s1_active_q <= 1'b0;
            end else begin
              prep_s1_j_q <= prep_s1_j_q + 4'd1;
            end
          end
        end

        // ---------------------------------------------------------------------
        // Sign 2-Stage Speculative Execution (Stage0: k+1 | Stage1: k)
        // ---------------------------------------------------------------------
        ST_SG_RUN: begin
          logic s1_reject;
          logic s1_accept;
          s1_reject = 1'b0;
          s1_accept = 1'b0;

          // Stage 0 concurrent background advance
          s0_state_q      <= s0_post_state;
          s0_i_q          <= s0_post_i;
          s0_j_q          <= s0_post_j;
          s0_mat_a_poly_q <= s0_post_mata;

          // Mirror Stage-0 post state unconditionally while Stage-1 is active
          // (decouples s1_fin_* CE/D cones from s1_reject and s0_post_state == S0_READY)
          if (s1_state_q != S1_FINISH_S0) begin
            s1_fin_step_q <= s0_post_state;
            s1_fin_i_q    <= s0_post_i;
            s1_fin_j_q    <= s0_post_j;
            s1_fin_mata_q <= s0_post_mata;
          end

          // Stage 1 foreground advance
          case (s1_state_q)
            S1_FINISH_S0: begin
              case (s1_fin_step_q)
                S0_EXPAND_MASK: begin
                  if (s1_k1_done) begin
                    if (s1_fin_j_q == (cfg_l - 4'd1)) begin
                      s1_fin_j_q    <= 4'd0;
                      s1_fin_step_q <= S0_NTT_Y;
                      // k1 is now free: launch Stage 0 for k+2 if idle
                      if (s0_state_q == S0_IDLE) begin
                        s0_state_q      <= S0_EXPAND_MASK;
                        s0_i_q          <= 4'd0;
                        s0_j_q          <= 4'd0;
                        s0_mat_a_poly_q <= 6'd0;
                      end
                    end else begin
                      s1_fin_j_q <= s1_fin_j_q + 4'd1;
                    end
                  end
                end
                S0_NTT_Y: begin
                  if (s1_ntt_done) begin
                    if (s1_fin_j_q == (cfg_l - 4'd1)) begin
                      s1_fin_j_q    <= 4'd0;
                      s1_fin_i_q    <= 4'd0;
                      s1_fin_mata_q <= 6'd0;
                      s1_fin_step_q <= S0_MATMUL;
                    end else begin
                      s1_fin_j_q <= s1_fin_j_q + 4'd1;
                    end
                  end
                end
                S0_MATMUL: begin
                  if (s1_pwm_done) begin
                    s1_fin_mata_q <= s1_fin_mata_q + 6'd1;
                    if (s1_fin_j_q == (cfg_l - 4'd1)) begin
                      s1_fin_j_q <= 4'd0;
                      if (s1_fin_i_q == (cfg_k - 4'd1)) begin
                        s1_fin_i_q    <= 4'd0;
                        s1_fin_mata_q <= 6'd0;
                        s1_fin_step_q <= S0_INTT_W;
                      end else begin
                        s1_fin_i_q <= s1_fin_i_q + 4'd1;
                      end
                    end else begin
                      s1_fin_j_q <= s1_fin_j_q + 4'd1;
                    end
                  end
                end
                S0_INTT_W: begin
                  if (s1_ntt_done) begin
                    if (s1_fin_i_q == (cfg_k - 4'd1)) begin
                      s1_fin_i_q <= 4'd0;
                      s1_i_q     <= 4'd0;
                      s1_j_q     <= 4'd0;
                      s1_state_q <= S1_HIGHBITS;
                    end else begin
                      s1_fin_i_q <= s1_fin_i_q + 4'd1;
                    end
                  end
                end
                default: begin
                  s1_i_q     <= 4'd0;
                  s1_j_q     <= 4'd0;
                  s1_state_q <= S1_HIGHBITS;
                end
              endcase
            end

            S1_HIGHBITS: begin
              if (aux_inflight_q && aux_done_valid) begin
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
                s1_state_q <= S1_NTT_C;
              end
            end

            S1_NTT_C: begin
              if (s1_ntt_done) begin
                s1_j_q     <= 4'd0;
                s1_state_q <= S1_MUL_CS1;
              end
            end

            S1_MUL_CS1: begin
              if (s1_pwm_done) begin
                s1_state_q <= S1_INTT_CS1;
              end
            end

            S1_INTT_CS1: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_INTT_Y;
              end
            end

            S1_INTT_Y: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_ADD_Z;
              end
            end

            S1_ADD_Z: begin
              if (aux_inflight_q && aux_done_valid) begin
                s1_state_q <= S1_NORM_Z;
              end
            end

            S1_NORM_Z: begin
              if (aux_inflight_q && aux_done_valid) begin
                if (aux_done_poly_fail) begin
                  s1_reject = 1'b1;
                end else if (s1_j_q == (cfg_l - 4'd1)) begin
                  s1_j_q     <= 4'd0;
                  s1_i_q     <= 4'd0;
                  s1_state_q <= S1_NTT_S2;
                end else begin
                  s1_j_q     <= s1_j_q + 4'd1;
                  s1_state_q <= S1_MUL_CS1;
                end
              end
            end

            S1_NTT_S2: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_MUL_CS2;
              end
            end

            S1_MUL_CS2: begin
              if (s1_pwm_done) begin
                s1_state_q <= S1_INTT_CS2;
              end
            end

            S1_INTT_CS2: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_SUB_WCS2;
              end
            end

            S1_SUB_WCS2: begin
              if (aux_inflight_q && aux_done_valid) begin
                s1_state_q <= S1_LOWBITS_CHK;
              end
            end

            S1_LOWBITS_CHK: begin
              if (aux_inflight_q && aux_done_valid) begin
                if (aux_done_poly_fail) begin
                  s1_reject = 1'b1;
                end else if (s1_i_q == (cfg_k - 4'd1)) begin
                  s1_i_q     <= 4'd0;
                  s1_state_q <= S1_NTT_T0;
                end else begin
                  s1_i_q     <= s1_i_q + 4'd1;
                  s1_state_q <= S1_NTT_S2;
                end
              end
            end

            S1_NTT_T0: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_MUL_CT0;
              end
            end

            S1_MUL_CT0: begin
              if (s1_pwm_done) begin
                s1_state_q <= S1_INTT_CT0;
              end
            end

            S1_INTT_CT0: begin
              if (s1_ntt_done) begin
                s1_state_q <= S1_NORM_CT0;
              end
            end

            S1_NORM_CT0: begin
              if (aux_inflight_q && aux_done_valid) begin
                if (aux_done_poly_fail) begin
                  s1_reject = 1'b1;
                end else begin
                  s1_state_q <= S1_ADD_WCT0;
                end
              end
            end

            S1_ADD_WCT0: begin
              if (aux_inflight_q && aux_done_valid) begin
                s1_state_q <= S1_NEG_CT0;
              end
            end

            S1_NEG_CT0: begin
              if (aux_inflight_q && aux_done_valid) begin
                s1_state_q <= S1_MAKEHINT;
              end
            end

            S1_MAKEHINT: begin
              if (aux_inflight_q && aux_done_valid) begin
                if (aux_done_poly_fail) begin
                  s1_reject = 1'b1;
                end else if (s1_i_q == (cfg_k - 4'd1)) begin
                  s1_i_q     <= 4'd0;
                  s1_state_q <= S1_HINT_CHK;
                end else begin
                  s1_i_q     <= s1_i_q + 4'd1;
                  s1_state_q <= S1_NTT_T0;
                end
              end
            end

            S1_HINT_CHK: begin
              if (aux_inflight_q && aux_done_valid) begin
                if (aux_done_poly_fail) begin
                  s1_reject = 1'b1;
                end else begin
                  s1_accept = 1'b1;
                end
              end
            end

            default: begin
              s1_state_q <= S1_HIGHBITS;
            end
          endcase

          // Speculative Promotion on Stage 1 Reject (Entropy Conservation)
          if (s1_reject) begin
            logic s0_had_work;
            s0_had_work = (s0_post_state != S0_IDLE) &&
                          ((s0_post_state != S0_EXPAND_MASK) || (s0_post_j != 4'd0) ||
                           (k1_inflight_q && (k1_owner_q == OWNER_S0) && !k1_done_valid) ||
                           (k1_cmd_fire && (k1_sel_owner == OWNER_S0)));
            spec_hit_pulse_q <= s0_had_work;

            s1_bank_q  <= ~s1_bank_q;
            s1_kappa_q <= s0_kappa_q;
            s0_kappa_q <= s0_kappa_q + {12'd0, cfg_l};
            s1_i_q     <= 4'd0;
            s1_j_q     <= 4'd0;

            // Transfer ownership of any in-flight or locked Stage0 engine to Stage1
            if ((ntt_inflight_q && !ntt_done_valid && (ntt_owner_q == OWNER_S0)) ||
                (ntt_cmd_fire && (ntt_sel_owner == OWNER_S0))) begin
              ntt_owner_q <= OWNER_S1;
            end
            if ((ntt_lock_q && !ntt_cmd_fire && (ntt_lock_owner_q == OWNER_S0)) ||
                (ntt_cmd_valid && !ntt_cmd_ready && (ntt_sel_owner == OWNER_S0))) begin
              ntt_lock_owner_q <= OWNER_S1;
            end

            if ((pwm_inflight_q && !pwm_done_valid && (pwm_owner_q == OWNER_S0)) ||
                (pwm_cmd_fire && (pwm_sel_owner == OWNER_S0))) begin
              pwm_owner_q <= OWNER_S1;
            end
            if ((pwm_lock_q && !pwm_cmd_fire && (pwm_lock_owner_q == OWNER_S0)) ||
                (pwm_cmd_valid && !pwm_cmd_ready && (pwm_sel_owner == OWNER_S0))) begin
              pwm_lock_owner_q <= OWNER_S1;
            end

            if ((k1_inflight_q && !k1_done_valid && (k1_owner_q == OWNER_S0)) ||
                (k1_cmd_fire && (k1_sel_owner == OWNER_S0))) begin
              k1_owner_q <= OWNER_S1;
            end
            if ((k1_lock_q && !k1_cmd_fire && (k1_lock_owner_q == OWNER_S0)) ||
                (k1_cmd_valid && !k1_cmd_ready && (k1_sel_owner == OWNER_S0))) begin
              k1_lock_owner_q <= OWNER_S1;
            end

            // Reset s0 indices unconditionally on s1_reject (s1_fin_* already mirrored above)
            s0_i_q          <= 4'd0;
            s0_j_q          <= 4'd0;
            s0_mat_a_poly_q <= 6'd0;
            if ((s0_state_q == S0_READY) ||
                (!s0_halt_q && (s0_state_q == S0_INTT_W) && s0_ntt_done && (s0_i_q == (cfg_k - 4'd1)))) begin
              s1_state_q      <= S1_HIGHBITS;
              s0_state_q      <= S0_EXPAND_MASK;
            end else begin
              s1_state_q      <= S1_FINISH_S0;
              if ((s0_state_q == S0_EXPAND_MASK) &&
                  !(!s0_halt_q && s0_k1_done && (s0_j_q == (cfg_l - 4'd1)))) begin
                s0_state_q <= S0_IDLE;
              end else begin
                s0_state_q <= S0_EXPAND_MASK;
              end
            end
          end else if (s1_accept) begin
            // Halt Stage 0 immediately without issuing further speculative ops
            final_kappa_q <= s1_kappa_q;
            s0_halt_q     <= 1'b1;
            idx_j_q       <= 4'd0;
            state_q       <= ST_SG_RESTORE_S1;
          end
        end

        // ---------------------------------------------------------------------
        // Sign Accept Cleanup: Restore s1 via INTT & Drain Speculative Engines
        // ---------------------------------------------------------------------
        ST_SG_RESTORE_S1: begin
          if (!ntt_lock_q && (s0_state_q != S0_IDLE) &&
              !(pwm_lock_q && (pwm_lock_owner_q == OWNER_S0)) &&
              !(k1_lock_q  && (k1_lock_owner_q  == OWNER_S0))) begin
            s0_state_q <= S0_IDLE;
          end
          if (s1_ntt_done) begin
            if (idx_j_q == (cfg_l - 4'd1)) begin
              idx_j_q <= 4'd0;
              state_q <= ST_SG_DRAIN;
            end else begin
              idx_j_q <= idx_j_q + 4'd1;
            end
          end
        end

        ST_SG_DRAIN: begin
          if (!ntt_lock_q && !pwm_lock_q && !k1_lock_q) begin
            s0_state_q <= S0_IDLE;
          end
          if (all_engines_idle) begin
            state_q <= ST_DONE;
          end
        end

        ST_DONE: begin
          state_q <= ST_IDLE;
        end

        default: begin
          state_q <= ST_IDLE;
        end
      endcase
    end
  end

endmodule : ctx_sequencer
