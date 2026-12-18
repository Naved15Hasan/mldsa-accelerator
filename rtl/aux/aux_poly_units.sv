// =============================================================================
// File        : rtl/aux/aux_poly_units.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Pipelined Auxiliary Polynomial & Norm-Check Engine (T08).
//               Implements:
//                 - Power2Round (FIPS 204 Alg 35)
//                 - Decompose / HighBits / LowBits (FIPS 204 Alg 36-38)
//                 - MakeHint (FIPS 204 Alg 39)
//                 - UseHint (FIPS 204 Alg 40)
//                 - HintBitUnpack w/ Wycheproof malformed-hint rejection (Alg 21)
//                 - HintBitPack (FIPS 204 Alg 20)
//                 - Post-coeff-255 poly_fail_flag norm checker (z, r0, ct0)
//
//               Architectural Guarantees:
//                 - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//                 - 0 DSP48E1 (exact shift-and-add division by 93 & 1023), 0 BRAM36.
//                 - Deterministic 2-cycle BRAM read latency on poly_mem_if.
//                 - poly_fail_flag evaluated strictly after coefficient 255 /
//                   full hint block (never asserted early).
//
//               Command Encoding (cmd_engine_op[3:0]):
//                 4'd0  (AUX_OP_POWER2ROUND) : dst = t1, src_b = t0 from src_a
//                 4'd1  (AUX_OP_DECOMPOSE)   : dst = r1, src_b = r0 from src_a
//                 4'd2  (AUX_OP_HIGHBITS)    : dst = r1 from src_a
//                 4'd3  (AUX_OP_LOWBITS)     : dst = r0 from src_a
//                 4'd4  (AUX_OP_LOWBITS_CHK) : dst = r0 from src_a + r0 norm check
//                 4'd5  (AUX_OP_MAKEHINT)    : dst = MakeHint(src_a=z, src_b=r)
//                 4'd6  (AUX_OP_USEHINT)     : dst = UseHint(src_a=h, src_b=r)
//                 4'd7  (AUX_OP_NORM_Z)      : check ||src_a||_inf >= gamma1 - beta
//                 4'd8  (AUX_OP_NORM_R0)     : check ||src_a||_inf >= gamma2 - beta
//                 4'd9  (AUX_OP_NORM_CT0)    : check ||src_a||_inf >= gamma2
//                 4'd10 (AUX_OP_HINT_UNPACK) : in_stream -> k polys at dst
//                 4'd11 (AUX_OP_HINT_PACK)   : k polys at src_a -> out_stream
//                 4'd12 (AUX_OP_POLY_ADD)    : dst = (src_a + src_b) mod q
//                 4'd13 (AUX_OP_POLY_SUB)    : dst = (src_a - src_b) mod q
//                 4'd14 (AUX_OP_POLY_NEG)    : dst = (-src_a) mod q
// =============================================================================

module aux_poly_units #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic                clk_sys,
  input  logic                rst_n,

  // Compute Command / Done Bus (exec_cmd_if-compatible)
  input  logic                cmd_valid,
  output logic                cmd_ready,
  input  logic [CTX_W-1:0]    cmd_ctx_id,
  input  logic [3:0]          cmd_engine_op,
  input  logic [1:0]          cmd_sec_lvl,
  input  logic [3:0]          cmd_src_a_bank,
  input  logic [5:0]          cmd_src_a_poly,
  input  logic [3:0]          cmd_src_b_bank,
  input  logic [5:0]          cmd_src_b_poly,
  input  logic [3:0]          cmd_dst_bank,
  input  logic [5:0]          cmd_dst_poly,
  output logic                done_valid,
  output logic [CTX_W-1:0]    done_ctx_id,
  output logic                poly_fail_flag,

  // Unified Polynomial Memory Bus (poly_mem_if-compatible)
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
  output logic [3:0]          mem_slice_vld,

  // Packed 64-bit Hint Stream (HintBitPack / HintBitUnpack)
  output logic                out_tvalid,
  input  logic                out_tready,
  output logic [63:0]         out_tdata,
  output logic                out_tlast,

  input  logic                in_tvalid,
  output logic                in_tready,
  input  logic [63:0]         in_tdata,
  input  logic                in_tlast,

  // Telemetry
  output logic [8:0]          hint_weight,
  output logic                aux_busy
);

  import mcsa_pkg::*;

  // ---------------------------------------------------------------------------
  // Operation Codes
  // ---------------------------------------------------------------------------
  localparam logic [3:0] AUX_OP_POWER2ROUND = 4'd0;
  localparam logic [3:0] AUX_OP_DECOMPOSE   = 4'd1;
  localparam logic [3:0] AUX_OP_HIGHBITS    = 4'd2;
  localparam logic [3:0] AUX_OP_LOWBITS     = 4'd3;
  localparam logic [3:0] AUX_OP_LOWBITS_CHK = 4'd4;
  localparam logic [3:0] AUX_OP_MAKEHINT    = 4'd5;
  localparam logic [3:0] AUX_OP_USEHINT     = 4'd6;
  localparam logic [3:0] AUX_OP_NORM_Z      = 4'd7;
  localparam logic [3:0] AUX_OP_NORM_R0     = 4'd8;
  localparam logic [3:0] AUX_OP_NORM_CT0    = 4'd9;
  localparam logic [3:0] AUX_OP_HINT_UNPACK = 4'd10;
  localparam logic [3:0] AUX_OP_HINT_PACK   = 4'd11;
  localparam logic [3:0] AUX_OP_POLY_ADD    = 4'd12;
  localparam logic [3:0] AUX_OP_POLY_SUB    = 4'd13;
  localparam logic [3:0] AUX_OP_POLY_NEG    = 4'd14;

  // Field & Threshold Constants
  localparam logic [23:0] Q_MOD_24    = 24'd8380417;
  localparam logic [22:0] HALF_Q      = 23'd4190208; // (q - 1) / 2
  localparam logic [22:0] Q_MINUS_1   = 23'd8380416;
  localparam logic [22:0] Q_MINUS_8K  = 23'd8372225; // q - 2^13

  // ---------------------------------------------------------------------------
  // FSM States
  // ---------------------------------------------------------------------------
  typedef enum logic [3:0] {
    ST_IDLE           = 4'd0,
    ST_NORM_RUN       = 4'd1,
    ST_POLY_RUN       = 4'd2,
    ST_HINT_CLR       = 4'd3,
    ST_HUNP_RECV      = 4'd4,
    ST_HUNP_INIT_POLY = 4'd5,
    ST_HUNP_SCAN      = 4'd6,
    ST_HUNP_WRITE     = 4'd7,
    ST_HUNP_PAD       = 4'd8,
    ST_HPK_READ       = 4'd9,
    ST_HPK_SCAN       = 4'd10,
    ST_HPK_WR_LIM     = 4'd11,
    ST_HPK_SEND       = 4'd12,
    ST_DONE           = 4'd13
  } state_e;

  state_e state;

  // ---------------------------------------------------------------------------
  // Latched Command Registers
  // ---------------------------------------------------------------------------
  logic [CTX_W-1:0] ctx_id_q;
  logic [3:0]       src_a_bank_q;
  logic [5:0]       src_a_poly_q;
  logic [3:0]       src_b_bank_q;
  logic [5:0]       src_b_poly_q;
  logic [3:0]       dst_bank_q;
  logic [5:0]       dst_poly_q;
  logic [5:0]       cur_src_a_poly_q;
  logic [5:0]       cur_dst_poly_q;

  // Security-level derived constants (combinational from cmd_* at launch, latched into *_q)
  logic        cfg_is_44_c;
  logic [3:0]  cfg_k_c;
  logic [6:0]  cfg_omega_c;
  logic [3:0]  cfg_hint_beats_c;
  logic [22:0] cfg_z_bound_c;
  logic [22:0] cfg_r0_bound_c;
  logic [22:0] cfg_ct0_bound_c;
  logic [22:0] cfg_norm_bound_c;

  logic        cfg_is_44_q;
  logic [3:0]  cfg_k_q;
  logic [6:0]  cfg_omega_q;
  logic [3:0]  cfg_hint_beats_q;
  logic [18:0] cfg_r0_bound_q;
  logic [18:0] cfg_r0_bound_m1_q;
  logic [22:0] cfg_norm_bound_q;
  logic [22:0] cfg_norm_hi_bound_q;
  logic [18:0] cfg_g2_q;
  logic [18:0] cfg_two_g2_q;
  logic [5:0]  cfg_m_q;
  logic [5:0]  cfg_m_m1_q;

  assign cfg_is_44_c = (cmd_sec_lvl == LVL_44);

  always_comb begin
    case (cmd_sec_lvl)
      LVL_44: begin
        cfg_k_c          = 4'd4;
        cfg_omega_c      = 7'd80;
        cfg_hint_beats_c = 4'd11; // ceil(84 / 8)
        cfg_z_bound_c    = 23'd130994;
        cfg_r0_bound_c   = 23'd95154;
        cfg_ct0_bound_c  = 23'd95232;
      end
      LVL_65: begin
        cfg_k_c          = 4'd6;
        cfg_omega_c      = 7'd55;
        cfg_hint_beats_c = 4'd8;  // ceil(61 / 8)
        cfg_z_bound_c    = 23'd524092;
        cfg_r0_bound_c   = 23'd261692;
        cfg_ct0_bound_c  = 23'd261888;
      end
      default: begin // LVL_87
        cfg_k_c          = 4'd8;
        cfg_omega_c      = 7'd75;
        cfg_hint_beats_c = 4'd11; // ceil(83 / 8)
        cfg_z_bound_c    = 23'd524168;
        cfg_r0_bound_c   = 23'd261768;
        cfg_ct0_bound_c  = 23'd261888;
      end
    endcase
  end

  always_comb begin
    case (cmd_engine_op)
      AUX_OP_NORM_Z:   cfg_norm_bound_c = cfg_z_bound_c;
      AUX_OP_NORM_CT0: cfg_norm_bound_c = cfg_ct0_bound_c;
      default:         cfg_norm_bound_c = cfg_r0_bound_c;
    endcase
  end

  // Registered operation classification helpers (latched in ST_IDLE on cmd_valid)
  logic op_need_src_b;
  logic op_need_wr2;
  logic op_is_p2r;
  logic op_is_makehint;
  logic op_is_usehint;
  logic op_use_b_for_r;
  logic op_is_lowbits;
  logic op_is_lowbits_chk;
  logic op_is_poly_add;
  logic op_is_poly_neg;
  logic op_is_vec_arith;
  logic s3_lowbits_fail_q;
  logic usehint_bad_h_q;

  assign cmd_ready = (state == ST_IDLE);
  assign aux_busy  = (state != ST_IDLE);

  // ---------------------------------------------------------------------------
  // Shared Counters, Accumulators & Word Buffers
  // ---------------------------------------------------------------------------
  logic [5:0]         rd_word_idx;     // 0..32
  logic [5:0]         chk_word_cnt;    // 0..32 (NormCheck)
  logic               rd_inflight;
  logic               rd_target;       // 0 = buf_a, 1 = buf_b
  logic [WORD_W-1:0]  buf_a;
  logic               buf_a_v;
  logic [WORD_W-1:0]  buf_b;
  logic               buf_b_v;

  logic [WORD_W-1:0]  comp_a;
  logic [WORD_W-1:0]  comp_b;
  logic [5:0]         comp_word_idx;   // 0..32
  logic               comp_active;
  logic [3:0]         comp_step;       // 0..8

  logic [WORD_W-1:0]  wr1_buf;
  logic [WORD_W-1:0]  wr2_buf;
  logic               wr1_pending;
  logic               wr2_pending;
  logic [4:0]         wr_word_idx;

  logic               fail_accum;
  logic               hint_fail_q;
  logic [8:0]         hint_weight_cnt;
  logic [2:0]         mkh_pass_wt_q;
  logic               mkh_wt_vld_q;

  // ---------------------------------------------------------------------------
  // 8-Lane Fast Norm Checker (ST_NORM_RUN, 3-Stage Pipeline)
  // ---------------------------------------------------------------------------
  logic [WORD_W-1:0] norm_word_s1;
  logic              norm_vld_s1;
  logic [7:0]        norm_fail_vec;
  logic [7:0]        norm_fail_vec_s2;
  logic              norm_vld_s2;

  genvar g_n;
  generate
    for (g_n = 0; g_n < 8; g_n = g_n + 1) begin : gen_norm_lane
      logic [22:0] n_coeff;
      assign n_coeff = norm_word_s1[g_n*23 +: 23];
      assign norm_fail_vec[g_n] = (n_coeff >= Q_MOD) ||
                                  ((n_coeff >= cfg_norm_bound_q) && (n_coeff <= cfg_norm_hi_bound_q));
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // 4-Lane Pipelined Aux Arithmetic Datapath (S0 -> S1 -> S1B -> S2 -> S3)
  //   Covers: Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint
  // ---------------------------------------------------------------------------
  logic        pipe_in_vld;
  logic        pipe_in_hi_half;   // 0 = lanes [3:0], 1 = lanes [7:4]
  logic        pipe_in_mkh_pass2; // 1 = (r + z) mod q pass in MakeHint
  logic [3:0]  pipe_in_h_vec;
  logic [91:0] pipe_in_r_vec;     // 4 x 23-bit base operand
  logic [91:0] pipe_in_z_vec;     // 4 x 23-bit addend for MakeHint pass2

  // Select 4 operands into S0 (FSM state/comp_active only drives pipe_in_vld CE)
  always_comb begin
    pipe_in_hi_half   = comp_step[0];
    pipe_in_mkh_pass2 = op_is_makehint && comp_step[1];
    pipe_in_vld       = (state == ST_POLY_RUN) && comp_active && !op_is_vec_arith &&
                        (op_is_makehint ? (comp_step <= 4'd3) : (comp_step <= 4'd1));

    for (int lane = 0; lane < 4; lane = lane + 1) begin
      int idx;
      idx = (comp_step[0] ? 4 : 0) + lane;
      pipe_in_h_vec[lane]          = op_is_usehint ? comp_a[idx*23] : 1'b0;
      pipe_in_r_vec[lane*23 +: 23] = op_use_b_for_r ? comp_b[idx*23 +: 23]
                                                    : comp_a[idx*23 +: 23];
      pipe_in_z_vec[lane*23 +: 23] = comp_a[idx*23 +: 23];
    end
  end

  // Track UseHint non-binary h (>1) separately from pipeline
  logic usehint_bad_h_pulse;
  always_comb begin
    usehint_bad_h_pulse = 1'b0;
    if ((state == ST_POLY_RUN) && comp_active && op_is_usehint && (comp_step <= 4'd1)) begin
      for (int lane = 0; lane < 4; lane = lane + 1) begin
        int idx;
        idx = (comp_step[0] ? 4 : 0) + lane;
        if (comp_a[idx*23 + 1 +: 22] != 22'd0) begin
          usehint_bad_h_pulse = 1'b1;
        end
      end
    end
  end

  // Pipeline Stage 0, Stage 1, Stage 1B, Stage 2 & Stage 3 control registers
  logic       s0_vld, s0_hi_half, s0_mkh_pass2;
  logic [3:0] s0_h_vec;
  logic       s1_vld, s1_hi_half, s1_mkh_pass2;
  logic [3:0] s1_h_vec;
  logic       s1b_vld, s1b_hi_half, s1b_mkh_pass2;
  logic [3:0] s1b_h_vec;
  logic       s2_vld, s2_hi_half, s2_mkh_pass2;
  logic [3:0] s2_h_vec;
  logic       s3_vld, s3_hi_half, s3_mkh_pass2;
  logic [3:0] s3_h_vec;

  // Per-lane S3 outputs
  logic [91:0] s3_out1_vec; // 4 x 23-bit (r1, or r0 for LowBits, or w1' for UseHint)
  logic [91:0] s3_out2_vec; // 4 x 23-bit (r0 for P2R / Decompose)
  logic [23:0] s3_r1_raw_vec; // 4 x 6-bit r1 for MakeHint
  logic [3:0]  s3_r0_fail_vec;

  // Saved MakeHint pass-0 r1 values for all 8 coefficients of current word
  logic [47:0] mkh_r1_saved; // 8 x 6-bit

  genvar g_l;
  generate
    for (g_l = 0; g_l < 4; g_l = g_l + 1) begin : gen_aux_lane
      // --- Stage 0: optional (r + z) mod q via parallel 3:2 CSA + CPA ---
      logic [22:0] rx_in, zx_in, rz_mod_c, s0_x, sum_rz_c, rz_csa_c;
      logic [23:0] rz_a24, rz_b24, rz_csa_s, rz_sub;
      assign rx_in    = pipe_in_r_vec[g_l*23 +: 23];
      assign zx_in    = pipe_in_z_vec[g_l*23 +: 23];
      assign sum_rz_c = rx_in + zx_in;
      assign rz_a24   = {1'b0, rx_in};
      assign rz_b24   = {1'b0, zx_in};
      assign rz_csa_s = rz_a24 ^ rz_b24 ^ 24'h801FFF;
      assign rz_csa_c = (rx_in & zx_in) | (rx_in & 23'h001FFF) | (zx_in & 23'h001FFF);
      assign rz_sub   = rz_csa_s + {rz_csa_c, 1'b0};
      assign rz_mod_c = rz_sub[23] ? sum_rz_c : rz_sub[22:0];

      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          s0_x <= 23'd0;
        end else if (pipe_in_vld) begin
          s0_x <= pipe_in_mkh_pass2 ? rz_mod_c : rx_in;
        end
      end

      // --- Stage 0->1 combinational (from registered s0_x) ---
      // Power2Round split
      logic [12:0] p2r_lo;
      logic [9:0]  p2r_hi;
      logic        p2r_gt_half;
      logic [9:0]  p2r_r1_c;
      logic [22:0] p2r_r0_c;

      assign p2r_lo      = s0_x[12:0];
      assign p2r_hi      = s0_x[22:13];
      assign p2r_gt_half = p2r_lo[12] && (p2r_lo[11:0] != 12'd0);
      assign p2r_r1_c    = p2r_gt_half ? (p2r_hi + 10'd1) : p2r_hi;
      assign p2r_r0_c    = p2r_gt_half ? (Q_MINUS_8K + {10'd0, p2r_lo}) : {10'd0, p2r_lo};

      // Decompose LVL_44 partial products (r_hi12 * 2819)
      logic [10:0] d44_lo;
      logic [11:0] d44_hi;
      logic [23:0] d44_term_a;
      logic [13:0] d44_term_b;

      assign d44_lo     = s0_x[10:0];
      assign d44_hi     = s0_x[22:11];
      assign d44_term_a = {1'b0, d44_hi, 11'd0} + {3'b0, d44_hi, 9'd0} + {4'b0, d44_hi, 8'd0};
      assign d44_term_b = {1'b0, d44_hi, 1'b0}  + {2'b0, d44_hi};

      // Decompose LVL_65/87 base-1024 folding (mod 1023)
      logic [8:0]  d65_lo;
      logic [13:0] d65_hi;
      logic [3:0]  d65_a4;
      logic [9:0]  d65_b10;
      logic [10:0] d65_s11;

      assign d65_lo  = s0_x[8:0];
      assign d65_hi  = s0_x[22:9];
      assign d65_a4  = d65_hi[13:10];
      assign d65_b10 = d65_hi[9:0];
      assign d65_s11 = {7'b0, d65_a4} + {1'b0, d65_b10};

      // Stage 1 Registers
      logic [9:0]  s1_p2r_r1;
      logic [22:0] s1_p2r_r0;
      logic [10:0] s1_d44_lo;
      logic [11:0] s1_d44_hi;
      logic [23:0] s1_d44_term_a;
      logic [13:0] s1_d44_term_b;
      logic [8:0]  s1_d65_lo;
      logic [3:0]  s1_d65_a4;
      logic [10:0] s1_d65_s11;

      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          s1_p2r_r1     <= 10'd0;
          s1_p2r_r0     <= 23'd0;
          s1_d44_lo     <= 11'd0;
          s1_d44_hi     <= 12'd0;
          s1_d44_term_a <= 24'd0;
          s1_d44_term_b <= 14'd0;
          s1_d65_lo     <= 9'd0;
          s1_d65_a4     <= 4'd0;
          s1_d65_s11    <= 11'd0;
        end else if (s0_vld) begin
          s1_p2r_r1     <= p2r_r1_c;
          s1_p2r_r0     <= p2r_r0_c;
          s1_d44_lo     <= d44_lo;
          s1_d44_hi     <= d44_hi;
          s1_d44_term_a <= d44_term_a;
          s1_d44_term_b <= d44_term_b;
          s1_d65_lo     <= d65_lo;
          s1_d65_a4     <= d65_a4;
          s1_d65_s11    <= d65_s11;
        end
      end

      // --- Stage 1->1B combinational: 24b add d44_prod -> d44_q1, plus d65 adjust ---
      logic [23:0] d44_prod;
      logic [5:0]  d44_q1;
      logic        d65_ge_1023;
      logic [5:0]  d65_q1;
      logic [10:0] d65_rem_hi;
      logic [18:0] d65_rem;

      assign d44_prod    = s1_d44_term_a + {10'b0, s1_d44_term_b};
      assign d44_q1      = d44_prod[23:18];
      assign d65_ge_1023 = (s1_d65_s11 >= 11'd1023);
      assign d65_q1      = d65_ge_1023 ? ({2'b0, s1_d65_a4} + 6'd1) : {2'b0, s1_d65_a4};
      assign d65_rem_hi  = d65_ge_1023 ? (s1_d65_s11 - 11'd1023) : s1_d65_s11;
      assign d65_rem     = {d65_rem_hi[9:0], s1_d65_lo};

      // Stage 1B Registers
      logic [9:0]  s1b_p2r_r1;
      logic [22:0] s1b_p2r_r0;
      logic [5:0]  s1b_d44_q1;
      logic [10:0] s1b_d44_lo;
      logic [11:0] s1b_d44_hi;
      logic [5:0]  s1b_d65_q1;
      logic [18:0] s1b_d65_rem;

      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          s1b_p2r_r1  <= 10'd0;
          s1b_p2r_r0  <= 23'd0;
          s1b_d44_q1  <= 6'd0;
          s1b_d44_lo  <= 11'd0;
          s1b_d44_hi  <= 12'd0;
          s1b_d65_q1  <= 6'd0;
          s1b_d65_rem <= 19'd0;
        end else if (s1_vld) begin
          s1b_p2r_r1  <= s1_p2r_r1;
          s1b_p2r_r0  <= s1_p2r_r0;
          s1b_d44_q1  <= d44_q1;
          s1b_d44_lo  <= s1_d44_lo;
          s1b_d44_hi  <= s1_d44_hi;
          s1b_d65_q1  <= d65_q1;
          s1b_d65_rem <= d65_rem;
        end
      end

      // --- Stage 1B->2 combinational: q1*93 sub + cfg mux ---
      logic [12:0] d44_q1x93;
      logic [11:0] d44_rem_hi;
      logic [18:0] d44_rem;

      assign d44_q1x93  = {1'b0, s1b_d44_q1, 6'd0} + {3'b0, s1b_d44_q1, 4'd0} +
                          {4'b0, s1b_d44_q1, 3'd0} + {5'b0, s1b_d44_q1, 2'd0} +
                          {7'b0, s1b_d44_q1};
      assign d44_rem_hi = s1b_d44_hi - d44_q1x93[11:0];
      assign d44_rem    = {1'b0, d44_rem_hi[6:0], s1b_d44_lo};

      // Stage 2 Registers
      logic [9:0]  s2_p2r_r1;
      logic [22:0] s2_p2r_r0;
      logic [5:0]  s2_q1;
      logic [18:0] s2_rem;

      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          s2_p2r_r1 <= 10'd0;
          s2_p2r_r0 <= 23'd0;
          s2_q1     <= 6'd0;
          s2_rem    <= 19'd0;
        end else if (s1b_vld) begin
          s2_p2r_r1 <= s1b_p2r_r1;
          s2_p2r_r0 <= s1b_p2r_r0;
          s2_q1     <= cfg_is_44_q ? s1b_d44_q1 : s1b_d65_q1;
          s2_rem    <= cfg_is_44_q ? d44_rem    : s1b_d65_rem;
        end
      end

      // Unused high bits of d44_q1x93 / d44_rem_hi / d65_rem_hi
      /* verilator lint_off UNUSED */
      logic _unused_lane_bits;
      assign _unused_lane_bits = &{1'b0, d44_prod[17:0], d44_q1x93[12],
                                   d44_rem_hi[11:7], d65_rem_hi[10]};
      /* verilator lint_on UNUSED */

      // --- Stage 2 combinational (rem_gt_g2, r0_mag, dec_r1 -> registered into S3) ---
      logic        rem_gt_g2;
      logic [5:0]  q1_adj;
      logic [18:0] r0_mag;
      logic        at_q_m1;
      logic [5:0]  dec_r1;

      assign rem_gt_g2  = (s2_rem > cfg_g2_q);
      assign q1_adj     = rem_gt_g2 ? (s2_q1 + 6'd1) : s2_q1;
      assign r0_mag     = rem_gt_g2 ? (cfg_two_g2_q - s2_rem) : s2_rem;
      assign at_q_m1    = (q1_adj == cfg_m_q);
      assign dec_r1     = at_q_m1 ? 6'd0 : q1_adj;

      // Stage 3 Registers (splits 18-level S2 chain cleanly into two balanced stages)
      logic [9:0]  s3_p2r_r1;
      logic [22:0] s3_p2r_r0;
      logic        s3_rem_gt_g2;
      logic        s3_at_q_m1;
      logic        s3_rem_nz;
      logic [5:0]  s3_dec_r1;
      logic [18:0] s3_r0_mag;

      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          s3_p2r_r1    <= 10'd0;
          s3_p2r_r0    <= 23'd0;
          s3_rem_gt_g2 <= 1'b0;
          s3_at_q_m1   <= 1'b0;
          s3_rem_nz    <= 1'b0;
          s3_dec_r1    <= 6'd0;
          s3_r0_mag    <= 19'd0;
        end else if (s2_vld) begin
          s3_p2r_r1    <= s2_p2r_r1;
          s3_p2r_r0    <= s2_p2r_r0;
          s3_rem_gt_g2 <= rem_gt_g2;
          s3_at_q_m1   <= at_q_m1;
          s3_rem_nz    <= (s2_rem != 19'd0);
          s3_dec_r1    <= dec_r1;
          s3_r0_mag    <= r0_mag;
        end
      end

      // --- Stage 3 combinational (r0 mod-q adjust, UseHint, norm bound check) ---
      logic [22:0] q_sub_r0;
      logic [22:0] dec_r0_modq;
      logic        dec_r0_gt_zero;
      logic [5:0]  usehint_r1;

      assign q_sub_r0 = (s3_at_q_m1 ? Q_MINUS_1 : Q_MOD) - {4'd0, s3_r0_mag};

      always_comb begin
        if (s3_at_q_m1) begin
          dec_r0_modq    = s3_rem_gt_g2 ? q_sub_r0 : Q_MINUS_1;
          dec_r0_gt_zero = 1'b0;
        end else begin
          dec_r0_modq    = s3_rem_gt_g2 ? q_sub_r0 : {4'd0, s3_r0_mag};
          dec_r0_gt_zero = !s3_rem_gt_g2 && s3_rem_nz;
        end
      end

      always_comb begin
        if (!s3_h_vec[g_l]) begin
          usehint_r1 = s3_dec_r1;
        end else if (dec_r0_gt_zero) begin
          usehint_r1 = (s3_dec_r1 == cfg_m_m1_q) ? 6'd0 : (s3_dec_r1 + 6'd1);
        end else begin
          usehint_r1 = (s3_dec_r1 == 6'd0) ? cfg_m_m1_q : (s3_dec_r1 - 6'd1);
        end
      end

      assign s3_r1_raw_vec[g_l*6 +: 6] = s3_dec_r1;
      assign s3_r0_fail_vec[g_l]       = s3_at_q_m1
                                         ? (s3_rem_gt_g2 && (s3_r0_mag >= cfg_r0_bound_m1_q))
                                         : (s3_r0_mag >= cfg_r0_bound_q);

      always_comb begin
        if (op_is_p2r) begin
          s3_out1_vec[g_l*23 +: 23] = {13'd0, s3_p2r_r1};
          s3_out2_vec[g_l*23 +: 23] = s3_p2r_r0;
        end else if (op_is_usehint) begin
          s3_out1_vec[g_l*23 +: 23] = {17'd0, usehint_r1};
          s3_out2_vec[g_l*23 +: 23] = 23'd0;
        end else if (op_is_lowbits) begin
          s3_out1_vec[g_l*23 +: 23] = dec_r0_modq;
          s3_out2_vec[g_l*23 +: 23] = 23'd0;
        end else begin
          s3_out1_vec[g_l*23 +: 23] = {17'd0, s3_dec_r1};
          s3_out2_vec[g_l*23 +: 23] = dec_r0_modq;
        end
      end
    end
  endgenerate

  // Pipeline control registers S0, S1, S1B, S2 & S3
  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      s0_vld        <= 1'b0;
      s0_hi_half    <= 1'b0;
      s0_mkh_pass2  <= 1'b0;
      s0_h_vec      <= 4'd0;
      s1_vld        <= 1'b0;
      s1_hi_half    <= 1'b0;
      s1_mkh_pass2  <= 1'b0;
      s1_h_vec      <= 4'd0;
      s1b_vld       <= 1'b0;
      s1b_hi_half   <= 1'b0;
      s1b_mkh_pass2 <= 1'b0;
      s1b_h_vec     <= 4'd0;
      s2_vld        <= 1'b0;
      s2_hi_half    <= 1'b0;
      s2_mkh_pass2  <= 1'b0;
      s2_h_vec      <= 4'd0;
      s3_vld        <= 1'b0;
      s3_hi_half    <= 1'b0;
      s3_mkh_pass2  <= 1'b0;
      s3_h_vec      <= 4'd0;
    end else begin
      s0_vld        <= pipe_in_vld;
      s0_hi_half    <= pipe_in_hi_half;
      s0_mkh_pass2  <= pipe_in_mkh_pass2;
      s0_h_vec      <= pipe_in_h_vec;
      s1_vld        <= s0_vld;
      s1_hi_half    <= s0_hi_half;
      s1_mkh_pass2  <= s0_mkh_pass2;
      s1_h_vec      <= s0_h_vec;
      s1b_vld       <= s1_vld;
      s1b_hi_half   <= s1_hi_half;
      s1b_mkh_pass2 <= s1_mkh_pass2;
      s1b_h_vec     <= s1_h_vec;
      s2_vld        <= s1b_vld;
      s2_hi_half    <= s1b_hi_half;
      s2_mkh_pass2  <= s1b_mkh_pass2;
      s2_h_vec      <= s1b_h_vec;
      s3_vld        <= s2_vld;
      s3_hi_half    <= s2_hi_half;
      s3_mkh_pass2  <= s2_mkh_pass2;
      s3_h_vec      <= s2_h_vec;
    end
  end

  // ---------------------------------------------------------------------------
  // HintBitUnpack / HintBitPack Buffers (8 x 16x8 Distributed LUTRAMs) & State
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [7:0]   y_lane_ram [0:7][0:15];
  logic         y_ram_we    [0:7];
  logic [3:0]   y_ram_waddr [0:7];
  logic [7:0]   y_ram_wdata [0:7];
  logic [7:0]   y_lane_dout [0:7];
  logic [6:0]   y_byte_raddr_q;
  logic [3:0]   y_row_raddr;
  logic [7:0]   y_byte_rdata;
  logic [63:0]  hpk_beat_data;

  logic [255:0] h_bitmap;
  logic [3:0]   hint_beat_cnt;
  logic [3:0]   hint_poly_i;
  logic [6:0]   hint_idx;
  logic [6:0]   hint_idx_p1_q;
  logic [6:0]   hint_rem_q;
  logic [6:0]   cfg_omega_p1_q;
  logic         hint_lt_omega_q;
  logic         hint_p1_lt_omega_q;
  logic [7:0]   hint_cur_limit;
  logic [7:0]   hint_prev_pos;
  logic         hint_first_in_poly;
  logic [6:0]   hint_pad_idx;
  logic         hint_clr_to_hpk;
  logic [7:0]   y_byte_q;
  logic         hunp_rd_vld_q;
  logic         hunp_scan_more_q;
  logic [6:0]   hunp_lim_raddr_q;
  logic [7:0]   hpk_bits_q;
  logic [7:0]   hpk_gt1_q;
  logic [1:0]   hpk_pair_idx; // 0..3 (2 lanes/cycle = 4 cycles/word)
  logic         hpk_have_word;

  // Output stream holding registers (HintBitPack)
  logic        out_tvalid_q;
  logic [63:0] out_tdata_q;
  logic        out_tlast_q;

  assign out_tvalid = out_tvalid_q;
  assign out_tdata  = out_tdata_q;
  assign out_tlast  = out_tlast_q;
  assign in_tready  = (state == ST_HUNP_RECV);

  // Build 184-bit write word from h_bitmap for HintBitUnpack
  logic [WORD_W-1:0] hunp_wdata;
  always_comb begin
    hunp_wdata = '0;
    for (int lane = 0; lane < 8; lane = lane + 1) begin
      hunp_wdata[lane*23] = h_bitmap[{wr_word_idx, lane[2:0]}];
    end
  end

  // Read & write crossbars for 8 x 16x8 distributed y_lane_ram (registered read addr)
  always_comb begin
    y_row_raddr = y_byte_raddr_q[6:3];

    for (int b = 0; b < 8; b = b + 1) begin
      y_lane_dout[b]          = y_lane_ram[b][y_row_raddr];
      hpk_beat_data[b*8 +: 8] = y_lane_dout[b];
    end
    y_byte_rdata = y_lane_dout[y_byte_raddr_q[2:0]];

    for (int b = 0; b < 8; b = b + 1) begin
      y_ram_we[b]    = 1'b0;
      y_ram_waddr[b] = 4'd0;
      y_ram_wdata[b] = 8'd0;
    end

    if (state == ST_HINT_CLR) begin
      for (int b = 0; b < 8; b = b + 1) begin
        y_ram_we[b]    = 1'b1;
        y_ram_waddr[b] = hint_beat_cnt;
        y_ram_wdata[b] = 8'd0;
      end
    end else if ((state == ST_HUNP_RECV) && in_tvalid) begin
      for (int b = 0; b < 8; b = b + 1) begin
        y_ram_we[b]    = 1'b1;
        y_ram_waddr[b] = hint_beat_cnt;
        y_ram_wdata[b] = in_tdata[b*8 +: 8];
      end
    end else if (state == ST_HPK_SCAN) begin
      logic        sc_b0, sc_b1;
      logic [7:0]  sc_idx0, sc_idx1;
      sc_b0       = hpk_bits_q[0];
      sc_b1       = hpk_bits_q[1];
      sc_idx0     = {wr_word_idx, hpk_pair_idx, 1'b0};
      sc_idx1     = {wr_word_idx, hpk_pair_idx, 1'b1};

      if (sc_b0 && sc_b1) begin
        if (hint_lt_omega_q) begin
          y_ram_we[hint_idx[2:0]]    = 1'b1;
          y_ram_waddr[hint_idx[2:0]] = hint_idx[6:3];
          y_ram_wdata[hint_idx[2:0]] = sc_idx0;
        end
        if (hint_p1_lt_omega_q) begin
          y_ram_we[hint_idx_p1_q[2:0]]    = 1'b1;
          y_ram_waddr[hint_idx_p1_q[2:0]] = hint_idx_p1_q[6:3];
          y_ram_wdata[hint_idx_p1_q[2:0]] = sc_idx1;
        end
      end else if (sc_b0) begin
        if (hint_lt_omega_q) begin
          y_ram_we[hint_idx[2:0]]    = 1'b1;
          y_ram_waddr[hint_idx[2:0]] = hint_idx[6:3];
          y_ram_wdata[hint_idx[2:0]] = sc_idx0;
        end
      end else if (sc_b1) begin
        if (hint_lt_omega_q) begin
          y_ram_we[hint_idx[2:0]]    = 1'b1;
          y_ram_waddr[hint_idx[2:0]] = hint_idx[6:3];
          y_ram_wdata[hint_idx[2:0]] = sc_idx1;
        end
      end
    end else if (state == ST_HPK_WR_LIM) begin
      logic [6:0] lim_waddr_b;
      lim_waddr_b = cfg_omega_q + {3'd0, hint_poly_i};
      y_ram_we[lim_waddr_b[2:0]]    = 1'b1;
      y_ram_waddr[lim_waddr_b[2:0]] = lim_waddr_b[6:3];
      y_ram_wdata[lim_waddr_b[2:0]] = {1'b0, hint_idx};
    end
  end

  always_ff @(posedge clk_sys) begin
    for (int b = 0; b < 8; b = b + 1) begin
      if (y_ram_we[b]) begin
        y_lane_ram[b][y_ram_waddr[b]] <= y_ram_wdata[b];
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Poly Memory Bus 1-Word Registered Output Stage (Decouples mem_req loops)
  // ---------------------------------------------------------------------------
  logic              poly_issue_rd;
  logic              norm_issue_rd;
  logic              hpk_issue_rd;
  logic              int_req_valid;
  logic              int_we;
  logic [3:0]        int_bank_id;
  logic [3:0]        int_slice_hit;
  logic [5:0]        int_poly_idx;
  logic [4:0]        int_word_idx;
  logic [WORD_W-1:0] int_wdata;

`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic              req_vld_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0]        req_slice_vld_q;
  logic              req_we_q;
  logic [3:0]        req_bank_q;
  logic [5:0]        req_poly_q;
  logic [4:0]        req_word_q;
  logic [WORD_W-1:0] req_wdata_q;

  function automatic logic [3:0] aux_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

  assign norm_issue_rd = (state == ST_NORM_RUN) && (rd_word_idx < 6'd32);
  assign poly_issue_rd = (state == ST_POLY_RUN) && !wr1_pending && !wr2_pending &&
                         !rd_inflight && (rd_word_idx < 6'd32) &&
                         (!buf_a_v || (op_need_src_b && !buf_b_v));
  assign hpk_issue_rd  = (state == ST_HPK_READ) && !rd_inflight && !hpk_have_word &&
                         (rd_word_idx < 6'd32);

  always_comb begin
    int_req_valid = 1'b0;
    int_we        = 1'b0;
    int_bank_id   = src_a_bank_q;
    int_poly_idx  = src_a_poly_q;
    int_word_idx  = 5'd0;
    int_wdata     = '0;

    if (state == ST_NORM_RUN) begin
      if (norm_issue_rd) begin
        int_req_valid = 1'b1;
        int_we        = 1'b0;
        int_bank_id   = src_a_bank_q;
        int_poly_idx  = src_a_poly_q;
        int_word_idx  = rd_word_idx[4:0];
      end
    end else if (state == ST_POLY_RUN) begin
      if (wr1_pending) begin
        int_req_valid = 1'b1;
        int_we        = 1'b1;
        int_bank_id   = dst_bank_q;
        int_poly_idx  = dst_poly_q;
        int_word_idx  = wr_word_idx;
        int_wdata     = wr1_buf;
      end else if (wr2_pending) begin
        int_req_valid = 1'b1;
        int_we        = 1'b1;
        int_bank_id   = src_b_bank_q;
        int_poly_idx  = src_b_poly_q;
        int_word_idx  = wr_word_idx;
        int_wdata     = wr2_buf;
      end else if (poly_issue_rd) begin
        int_req_valid = 1'b1;
        int_we        = 1'b0;
        int_bank_id   = buf_a_v ? src_b_bank_q : src_a_bank_q;
        int_poly_idx  = buf_a_v ? src_b_poly_q : src_a_poly_q;
        int_word_idx  = rd_word_idx[4:0];
      end
    end else if (state == ST_HUNP_WRITE) begin
      int_req_valid = 1'b1;
      int_we        = 1'b1;
      int_bank_id   = dst_bank_q;
      int_poly_idx  = cur_dst_poly_q;
      int_word_idx  = wr_word_idx;
      int_wdata     = hunp_wdata;
    end else if (state == ST_HPK_READ) begin
      if (hpk_issue_rd) begin
        int_req_valid = 1'b1;
        int_we        = 1'b0;
        int_bank_id   = src_a_bank_q;
        int_poly_idx  = cur_src_a_poly_q;
        int_word_idx  = rd_word_idx[4:0];
      end
    end
    int_slice_hit = aux_bank_slice4(int_bank_id);
  end

  assign mem_req_valid = req_vld_q;
  assign mem_slice_vld = req_slice_vld_q;
  assign mem_we        = req_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = req_bank_q;
  assign mem_poly_idx  = req_poly_q;
  assign mem_word_idx  = req_word_q;
  assign mem_wdata     = req_wdata_q;

  // ---------------------------------------------------------------------------
  // 4-Lane Pipelined Mod-q Vector Arithmetic (POLY_ADD, POLY_SUB, POLY_NEG)
  //   Stage 1 (comp_step 0,1): raw_ab + 3:2 CSA from comp_a[91:0]/comp_b[91:0]
  //   Stage 2 (comp_step 1,2): adj_sum CPA + select -> wr1_buf (cuts 12->8 lvls)
  // ---------------------------------------------------------------------------
  localparam logic [23:0] AUX_NEG_Q_24 = 24'h801FFF; // 2^24 - Q_MOD
  localparam logic [23:0] AUX_Q_MOD_24 = {1'b0, Q_MOD};

  logic [23:0] va_raw_c   [0:3];
  logic [23:0] va_csa_s_c [0:3];
  logic [22:0] va_csa_c_c [0:3];
  logic [23:0] va_raw_q   [0:3];
  logic [23:0] va_csa_s_q [0:3];
  logic [22:0] va_csa_c_q [0:3];
  logic [91:0] vec_arith_half;

  always_comb begin
    for (int lane = 0; lane < 4; lane = lane + 1) begin
      logic [22:0] a_c, b_c, a_eff, b_eff;
      logic [23:0] eff_b24, adj_k24;
      a_c              = comp_a[lane*23 +: 23];
      b_c              = comp_b[lane*23 +: 23];
      a_eff            = op_is_poly_neg ? 23'd0 : a_c;
      b_eff            = op_is_poly_neg ? a_c   : b_c;
      eff_b24          = op_is_poly_add ? {1'b0, b_eff} : {1'b1, ~b_eff};
      va_raw_c[lane]   = {1'b0, a_eff} + eff_b24 + {23'd0, !op_is_poly_add};
      adj_k24          = op_is_poly_add ? AUX_NEG_Q_24 : AUX_Q_MOD_24;
      va_csa_s_c[lane] = {1'b0, a_eff} ^ {1'b0, eff_b24[22:0]} ^ adj_k24;
      va_csa_c_c[lane] = (a_eff & eff_b24[22:0]) |
                         (a_eff & adj_k24[22:0]) |
                         (eff_b24[22:0] & adj_k24[22:0]);
    end
  end

  always_comb begin
    vec_arith_half = 92'd0;
    for (int lane = 0; lane < 4; lane = lane + 1) begin
      logic [23:0] adj_sum;
      logic        use_adj;
      adj_sum = va_csa_s_q[lane] + {va_csa_c_q[lane], !op_is_poly_add};
      use_adj = op_is_poly_add ? !adj_sum[23] : va_raw_q[lane][23];
      vec_arith_half[lane*23 +: 23] = use_adj ? adj_sum[22:0] : va_raw_q[lane][22:0];
    end
  end

  // ---------------------------------------------------------------------------
  // Main Sequential FSM & Datapath Control
  // ---------------------------------------------------------------------------
  logic poly_can_pop;
  assign poly_can_pop = (state == ST_POLY_RUN) && !comp_active &&
                        !wr1_pending && !wr2_pending &&
                        (comp_word_idx < 6'd32) &&
                        buf_a_v && (!op_need_src_b || buf_b_v);

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      state               <= ST_IDLE;
      ctx_id_q            <= '0;
      op_need_src_b       <= 1'b0;
      op_need_wr2         <= 1'b0;
      op_is_p2r           <= 1'b0;
      op_is_makehint      <= 1'b0;
      op_is_usehint       <= 1'b0;
      op_use_b_for_r      <= 1'b0;
      op_is_lowbits       <= 1'b0;
      op_is_lowbits_chk   <= 1'b0;
      op_is_poly_add      <= 1'b0;
      op_is_poly_neg      <= 1'b0;
      op_is_vec_arith     <= 1'b0;
      s3_lowbits_fail_q   <= 1'b0;
      usehint_bad_h_q     <= 1'b0;
      cfg_is_44_q         <= 1'b0;
      cfg_k_q             <= 4'd6;
      cfg_omega_q         <= 7'd55;
      cfg_hint_beats_q    <= 4'd8;
      cfg_r0_bound_q      <= 19'd261692;
      cfg_r0_bound_m1_q   <= 19'd261691;
      cfg_norm_bound_q    <= 23'd261692;
      cfg_norm_hi_bound_q <= Q_MOD - 23'd261692;
      cfg_g2_q            <= 19'd261888;
      cfg_two_g2_q        <= 19'd523776;
      cfg_m_q             <= 6'd16;
      cfg_m_m1_q          <= 6'd15;
      src_a_bank_q        <= 4'd0;
      src_a_poly_q        <= 6'd0;
      src_b_bank_q        <= 4'd0;
      src_b_poly_q        <= 6'd0;
      dst_bank_q          <= 4'd0;
      dst_poly_q          <= 6'd0;
      cur_src_a_poly_q    <= 6'd0;
      cur_dst_poly_q      <= 6'd0;
      rd_word_idx         <= 6'd0;
      chk_word_cnt        <= 6'd0;
      rd_inflight         <= 1'b0;
      rd_target           <= 1'b0;
      buf_a               <= '0;
      buf_a_v             <= 1'b0;
      buf_b               <= '0;
      buf_b_v             <= 1'b0;
      comp_a              <= '0;
      comp_b              <= '0;
      comp_word_idx       <= 6'd0;
      comp_active         <= 1'b0;
      comp_step           <= 4'd0;
      for (int lane = 0; lane < 4; lane = lane + 1) begin
        va_raw_q[lane]   <= 24'd0;
        va_csa_s_q[lane] <= 24'd0;
        va_csa_c_q[lane] <= 23'd0;
      end
      wr1_buf             <= '0;
      wr2_buf             <= '0;
      wr1_pending         <= 1'b0;
      wr2_pending         <= 1'b0;
      wr_word_idx         <= 5'd0;
      req_vld_q           <= 1'b0;
      req_slice_vld_q     <= 4'd0;
      req_we_q            <= 1'b0;
      req_bank_q          <= 4'd0;
      req_poly_q          <= 6'd0;
      req_word_q          <= 5'd0;
      req_wdata_q         <= '0;
      fail_accum          <= 1'b0;
      hint_fail_q         <= 1'b0;
      hint_weight_cnt     <= 9'd0;
      mkh_pass_wt_q       <= 3'd0;
      mkh_wt_vld_q        <= 1'b0;
      hint_weight         <= 9'd0;
      norm_word_s1        <= '0;
      norm_vld_s1         <= 1'b0;
      norm_fail_vec_s2    <= 8'd0;
      norm_vld_s2         <= 1'b0;
      mkh_r1_saved        <= 48'd0;
      h_bitmap            <= 256'd0;
      hint_beat_cnt       <= 4'd0;
      hint_poly_i         <= 4'd0;
      hint_idx            <= 7'd0;
      hint_idx_p1_q       <= 7'd1;
      hint_rem_q          <= 7'd80;
      cfg_omega_p1_q      <= 7'd81;
      hint_lt_omega_q     <= 1'b1;
      hint_p1_lt_omega_q  <= 1'b1;
      hint_cur_limit      <= 8'd0;
      hint_prev_pos       <= 8'd0;
      hint_first_in_poly  <= 1'b1;
      hint_pad_idx        <= 7'd0;
      hint_clr_to_hpk     <= 1'b0;
      y_byte_q            <= 8'd0;
      y_byte_raddr_q      <= 7'd0;
      hunp_rd_vld_q       <= 1'b0;
      hunp_scan_more_q    <= 1'b0;
      hunp_lim_raddr_q    <= 7'd55;
      hpk_bits_q          <= 8'd0;
      hpk_gt1_q           <= 8'd0;
      hpk_pair_idx        <= 2'd0;
      hpk_have_word       <= 1'b0;
      out_tvalid_q        <= 1'b0;
      out_tdata_q         <= 64'd0;
      out_tlast_q         <= 1'b0;
      done_valid          <= 1'b0;
      done_ctx_id         <= '0;
      poly_fail_flag      <= 1'b0;
    end else begin
      done_valid <= 1'b0;

      if (req_vld_q && mem_req_ready) begin
        req_vld_q       <= 1'b0;
        req_slice_vld_q <= 4'd0;
      end else if (!req_vld_q && int_req_valid) begin
        req_vld_q       <= 1'b1;
        req_slice_vld_q <= int_slice_hit;
        req_we_q        <= int_we;
        req_bank_q  <= int_bank_id;
        req_poly_q  <= int_poly_idx;
        req_word_q  <= int_word_idx;
        req_wdata_q <= int_wdata;
      end

      if (out_tvalid_q && out_tready) begin
        out_tvalid_q <= 1'b0;
        out_tlast_q  <= 1'b0;
      end

      case (state)
        ST_IDLE: begin
          norm_vld_s1         <= 1'b0;
          norm_vld_s2         <= 1'b0;
          s3_lowbits_fail_q   <= 1'b0;
          usehint_bad_h_q     <= 1'b0;
          mkh_pass_wt_q       <= 3'd0;
          mkh_wt_vld_q        <= 1'b0;
          // Unconditional idle capture keeps cmd_valid off address/config CE pins
          ctx_id_q            <= cmd_ctx_id;
          op_is_poly_add      <= (cmd_engine_op == AUX_OP_POLY_ADD);
          op_is_poly_neg      <= (cmd_engine_op == AUX_OP_POLY_NEG);
          op_is_vec_arith     <= (cmd_engine_op == AUX_OP_POLY_ADD) ||
                                 (cmd_engine_op == AUX_OP_POLY_SUB) ||
                                 (cmd_engine_op == AUX_OP_POLY_NEG);
          op_need_src_b       <= (cmd_engine_op == AUX_OP_MAKEHINT) ||
                                 (cmd_engine_op == AUX_OP_USEHINT)  ||
                                 (cmd_engine_op == AUX_OP_POLY_ADD) ||
                                 (cmd_engine_op == AUX_OP_POLY_SUB);
          op_need_wr2         <= (cmd_engine_op == AUX_OP_POWER2ROUND) ||
                                 (cmd_engine_op == AUX_OP_DECOMPOSE);
          op_is_p2r           <= (cmd_engine_op == AUX_OP_POWER2ROUND);
          op_is_makehint      <= (cmd_engine_op == AUX_OP_MAKEHINT);
          op_is_usehint       <= (cmd_engine_op == AUX_OP_USEHINT);
          op_use_b_for_r      <= (cmd_engine_op == AUX_OP_MAKEHINT) ||
                                 (cmd_engine_op == AUX_OP_USEHINT);
          op_is_lowbits       <= (cmd_engine_op == AUX_OP_LOWBITS) ||
                                 (cmd_engine_op == AUX_OP_LOWBITS_CHK);
          op_is_lowbits_chk   <= (cmd_engine_op == AUX_OP_LOWBITS_CHK);
          cfg_is_44_q         <= cfg_is_44_c;
          cfg_k_q             <= cfg_k_c;
          cfg_omega_q         <= cfg_omega_c;
          cfg_omega_p1_q      <= cfg_omega_c + 7'd1;
          cfg_hint_beats_q    <= cfg_hint_beats_c;
          cfg_r0_bound_q      <= cfg_r0_bound_c[18:0];
          cfg_norm_bound_q    <= cfg_norm_bound_c;
          cfg_g2_q            <= cfg_is_44_c ? 19'd95232  : 19'd261888;
          cfg_two_g2_q        <= cfg_is_44_c ? 19'd190464 : 19'd523776;
          cfg_m_q             <= cfg_is_44_c ? 6'd44      : 6'd16;
          cfg_m_m1_q          <= cfg_is_44_c ? 6'd43      : 6'd15;
          hunp_lim_raddr_q    <= cfg_omega_c;
          hunp_rd_vld_q       <= 1'b0;
          hunp_scan_more_q    <= 1'b0;
          src_a_bank_q        <= cmd_src_a_bank;
          src_a_poly_q        <= cmd_src_a_poly;
          src_b_bank_q        <= cmd_src_b_bank;
          src_b_poly_q        <= cmd_src_b_poly;
          dst_bank_q          <= cmd_dst_bank;
          dst_poly_q          <= cmd_dst_poly;
          cur_src_a_poly_q    <= cmd_src_a_poly;
          cur_dst_poly_q      <= cmd_dst_poly;
          rd_word_idx         <= 6'd0;
          chk_word_cnt        <= 6'd0;
          rd_inflight         <= 1'b0;
          rd_target           <= 1'b0;
          buf_a_v             <= 1'b0;
          buf_b_v             <= 1'b0;
          comp_word_idx       <= 6'd0;
          comp_active         <= 1'b0;
          comp_step           <= 4'd0;
          wr1_pending         <= 1'b0;
          wr2_pending         <= 1'b0;
          wr_word_idx         <= 5'd0;
          fail_accum          <= 1'b0;
          hint_fail_q         <= 1'b0;
          hint_weight_cnt     <= 9'd0;
          hint_beat_cnt       <= 4'd0;
          hint_poly_i         <= 4'd0;
          hint_idx            <= 7'd0;
          hint_idx_p1_q       <= 7'd1;
          hint_rem_q          <= cfg_omega_c;
          hint_lt_omega_q     <= 1'b1;
          hint_p1_lt_omega_q  <= 1'b1;
          hint_first_in_poly  <= 1'b1;
          hint_pad_idx        <= 7'd0;
          hpk_have_word       <= 1'b0;
          hpk_gt1_q           <= 8'd0;
          hpk_pair_idx        <= 2'd0;
          if (cmd_valid) begin
            poly_fail_flag      <= 1'b0;

            if ((cmd_engine_op == AUX_OP_NORM_Z) ||
                (cmd_engine_op == AUX_OP_NORM_R0) ||
                (cmd_engine_op == AUX_OP_NORM_CT0)) begin
              state <= ST_NORM_RUN;
            end else if (cmd_engine_op == AUX_OP_HINT_UNPACK) begin
              hint_clr_to_hpk <= 1'b0;
              state           <= ST_HINT_CLR;
            end else if (cmd_engine_op == AUX_OP_HINT_PACK) begin
              hint_clr_to_hpk <= 1'b1;
              state           <= ST_HINT_CLR;
            end else begin
              state <= ST_POLY_RUN;
            end
          end
        end

        // ---------------------------------------------------------------------
        // Fast 8-Lane Streaming Norm Checker (post-coeff-255 poly_fail_flag)
        // ---------------------------------------------------------------------
        ST_NORM_RUN: begin
          // Precompute upper norm bound one cycle later from registered cfg_norm_bound_q
          // (breaks seq -> CARRY4 subtractor critical path; ready 2 cycles before norm_vld_s1)
          cfg_norm_hi_bound_q <= Q_MOD - cfg_norm_bound_q;
          if (norm_issue_rd && !req_vld_q) begin
            rd_word_idx <= rd_word_idx + 6'd1;
          end

          norm_vld_s1 <= mem_rvalid;
          if (mem_rvalid) begin
            norm_word_s1 <= mem_rdata;
          end

          norm_vld_s2 <= norm_vld_s1;
          if (norm_vld_s1) begin
            norm_fail_vec_s2 <= norm_fail_vec;
          end

          if (norm_vld_s2) begin
            fail_accum   <= fail_accum | (|norm_fail_vec_s2);
            chk_word_cnt <= chk_word_cnt + 6'd1;
            if (chk_word_cnt == 6'd31) begin
              state <= ST_DONE;
            end
          end
        end

        // ---------------------------------------------------------------------
        // Decoupled Word-Pipelined Poly Compute (P2R, Decompose, Hints)
        // ---------------------------------------------------------------------
        ST_POLY_RUN: begin
          cfg_r0_bound_m1_q <= cfg_r0_bound_q - 19'd1;
          // 1. Write completion tracking (accepted into registered output stage)
          if (wr1_pending && !req_vld_q) begin
            wr1_pending <= 1'b0;
          end else if (!wr1_pending && wr2_pending && !req_vld_q) begin
            wr2_pending <= 1'b0;
          end

          // 2. Read request issue & 2-cycle read capture
          if (poly_issue_rd && !req_vld_q) begin
            rd_inflight <= 1'b1;
            rd_target   <= buf_a_v; // 0 -> buf_a, 1 -> buf_b
            if (!op_need_src_b || buf_a_v) begin
              rd_word_idx <= rd_word_idx + 6'd1;
            end
          end

          if (mem_rvalid) begin
            rd_inflight <= 1'b0;
            if (!rd_target) begin
              buf_a   <= mem_rdata;
              buf_a_v <= 1'b1;
            end else begin
              buf_b   <= mem_rdata;
              buf_b_v <= 1'b1;
            end
          end

          // 3. Pop next word into compute when ready
          if (poly_can_pop) begin
            comp_a      <= buf_a;
            comp_b      <= buf_b;
            buf_a_v     <= 1'b0;
            buf_b_v     <= 1'b0;
            comp_active <= 1'b1;
            comp_step   <= 4'd0;
            wr_word_idx <= comp_word_idx[4:0];
          end else if (comp_active) begin
            if (op_is_vec_arith) begin
              if (!comp_step[1]) begin
                for (int lane = 0; lane < 4; lane = lane + 1) begin
                  va_raw_q[lane]   <= va_raw_c[lane];
                  va_csa_s_q[lane] <= va_csa_s_c[lane];
                  va_csa_c_q[lane] <= va_csa_c_c[lane];
                end
                if (!comp_step[0]) begin
                  comp_a[91:0] <= comp_a[183:92];
                  comp_b[91:0] <= comp_b[183:92];
                end
              end
              if (comp_step == 4'd1) begin
                wr1_buf[91:0] <= vec_arith_half;
              end else if (comp_step == 4'd2) begin
                wr1_buf[183:92] <= vec_arith_half;
              end
            end
            comp_step <= comp_step + 4'd1;
            if ((op_is_makehint  && (comp_step == 4'd8)) ||
                (op_is_vec_arith && (comp_step == 4'd2)) ||
                (!op_is_makehint && !op_is_vec_arith && (comp_step == 4'd6))) begin
              comp_active   <= 1'b0;
              comp_word_idx <= comp_word_idx + 6'd1;
              wr1_pending   <= 1'b1;
              wr2_pending   <= op_need_wr2;
            end
          end

          usehint_bad_h_q <= usehint_bad_h_pulse;
          if (usehint_bad_h_q) begin
            fail_accum <= 1'b1;
          end

          // 4. Capture Stage-3 results into write word buffers
          mkh_wt_vld_q <= s3_vld && op_is_makehint && s3_mkh_pass2;
          if (s3_vld) begin
            if (op_is_makehint) begin
              if (!s3_mkh_pass2) begin
                if (!s3_hi_half) begin
                  mkh_r1_saved[23:0] <= s3_r1_raw_vec;
                end else begin
                  mkh_r1_saved[47:24] <= s3_r1_raw_vec;
                end
              end else begin
                logic [2:0] pass_wt;
                pass_wt = 3'd0;
                for (int lane = 0; lane < 4; lane = lane + 1) begin
                  logic [5:0] prev_r1;
                  logic       h_bit;
                  int         dst_idx;
                  dst_idx = (s3_hi_half ? 4 : 0) + lane;
                  prev_r1 = mkh_r1_saved[dst_idx*6 +: 6];
                  h_bit   = (prev_r1 != s3_r1_raw_vec[lane*6 +: 6]);
                  wr1_buf[dst_idx*23 +: 23] <= {22'd0, h_bit};
                  pass_wt = pass_wt + {2'd0, h_bit};
                end
                mkh_pass_wt_q <= pass_wt;
              end
            end else begin
              if (!s3_hi_half) begin
                wr1_buf[91:0] <= s3_out1_vec;
                wr2_buf[91:0] <= s3_out2_vec;
              end else begin
                wr1_buf[183:92] <= s3_out1_vec;
                wr2_buf[183:92] <= s3_out2_vec;
              end
            end
          end

          // Pipelined MakeHint weight accumulation
          if (mkh_wt_vld_q) begin
            hint_weight_cnt <= hint_weight_cnt + {6'd0, mkh_pass_wt_q};
          end

          // Pipelined LowBitsChk norm check -> fail_accum (breaks 11-level compare+OR)
          s3_lowbits_fail_q <= s3_vld && !op_is_makehint && op_is_lowbits_chk && (|s3_r0_fail_vec);
          if (s3_lowbits_fail_q) begin
            fail_accum <= 1'b1;
          end

          // 5. All 32 words written & output buffer drained -> DONE
          if ((comp_word_idx == 6'd32) && !comp_active && !wr1_pending && !wr2_pending && !req_vld_q && !s3_lowbits_fail_q && !usehint_bad_h_q && !mkh_wt_vld_q) begin
            if (op_is_makehint && (hint_weight_cnt > {2'd0, cfg_omega_q})) begin
              fail_accum <= 1'b1;
            end
            state <= ST_DONE;
          end
        end

        // ---------------------------------------------------------------------
        // Hint Buffer Zero-Clear (11 cycles across 8 x 16x8 LUTRAMs)
        // ---------------------------------------------------------------------
        ST_HINT_CLR: begin
          if (hint_beat_cnt == 4'd10) begin
            hint_beat_cnt <= 4'd0;
            state         <= hint_clr_to_hpk ? ST_HPK_READ : ST_HUNP_RECV;
          end else begin
            hint_beat_cnt <= hint_beat_cnt + 4'd1;
          end
        end

        // ---------------------------------------------------------------------
        // HintBitUnpack (FIPS 204 Alg 21 + Wycheproof Malformed-Hint Rejection)
        // ---------------------------------------------------------------------
        ST_HUNP_RECV: begin
          if (in_tvalid) begin
            if (hint_beat_cnt == (cfg_hint_beats_q - 4'd1)) begin
              hint_poly_i        <= 4'd0;
              hint_idx           <= 7'd0;
              hint_idx_p1_q      <= 7'd1;
              hint_rem_q         <= cfg_omega_q;
              hint_lt_omega_q    <= 1'b1;
              hint_p1_lt_omega_q <= 1'b1;
              hunp_rd_vld_q      <= 1'b0;
              y_byte_raddr_q     <= cfg_omega_q;
              state              <= ST_HUNP_INIT_POLY;
            end else if (in_tlast) begin
              // Truncated hint stream -> reject deterministically after draining
              hint_fail_q        <= 1'b1;
              hint_poly_i        <= 4'd0;
              hint_idx           <= 7'd0;
              hint_idx_p1_q      <= 7'd1;
              hint_rem_q         <= cfg_omega_q;
              hint_lt_omega_q    <= 1'b1;
              hint_p1_lt_omega_q <= 1'b1;
              hunp_rd_vld_q      <= 1'b0;
              y_byte_raddr_q     <= cfg_omega_q;
              state              <= ST_HUNP_INIT_POLY;
            end else begin
              hint_beat_cnt <= hint_beat_cnt + 4'd1;
            end
          end
        end

        ST_HUNP_INIT_POLY: begin
          if (!hunp_rd_vld_q) begin
            y_byte_q      <= y_byte_rdata;
            hunp_rd_vld_q <= 1'b1;
          end else begin
            hunp_rd_vld_q      <= 1'b0;
            h_bitmap           <= 256'd0;
            hint_first_in_poly <= 1'b1;
            if ((y_byte_q < {1'b0, hint_idx}) || (y_byte_q > {1'b0, cfg_omega_q})) begin
              hint_fail_q      <= 1'b1;
              hint_cur_limit   <= {1'b0, hint_idx};
              hunp_scan_more_q <= 1'b0;
            end else begin
              hint_cur_limit   <= y_byte_q;
              hunp_scan_more_q <= ({1'b0, hint_idx} < y_byte_q);
            end
            y_byte_raddr_q <= hint_idx;
            state          <= ST_HUNP_SCAN;
          end
        end

        ST_HUNP_SCAN: begin
          if (hunp_scan_more_q) begin
            if (!hunp_rd_vld_q) begin
              y_byte_q      <= y_byte_rdata;
              hunp_rd_vld_q <= 1'b1;
            end else begin
              hunp_rd_vld_q <= 1'b0;
              if (!hint_first_in_poly && (y_byte_q <= hint_prev_pos)) begin
                hint_fail_q <= 1'b1;
              end
              h_bitmap[y_byte_q] <= 1'b1;
              hint_prev_pos      <= y_byte_q;
              hint_first_in_poly <= 1'b0;
              hint_idx           <= hint_idx + 7'd1;
              hint_idx_p1_q      <= hint_idx + 7'd2;
              hint_rem_q         <= hint_rem_q - 7'd1;
              hint_lt_omega_q    <= (hint_rem_q > 7'd1);
              hint_p1_lt_omega_q <= (hint_rem_q > 7'd2);
              hunp_scan_more_q   <= (({1'b0, hint_idx} + 8'd1) < hint_cur_limit);
              y_byte_raddr_q     <= hint_idx + 7'd1;
            end
          end else begin
            hunp_rd_vld_q    <= 1'b0;
            hunp_scan_more_q <= 1'b0;
            wr_word_idx      <= 5'd0;
            state            <= ST_HUNP_WRITE;
          end
        end

        ST_HUNP_WRITE: begin
          if (!req_vld_q) begin
            if (wr_word_idx == 5'd31) begin
              hunp_rd_vld_q <= 1'b0;
              if (hint_poly_i == (cfg_k_q - 4'd1)) begin
                hint_pad_idx   <= hint_idx;
                y_byte_raddr_q <= hint_idx;
                state          <= ST_HUNP_PAD;
              end else begin
                hint_poly_i      <= hint_poly_i + 4'd1;
                hunp_lim_raddr_q <= hunp_lim_raddr_q + 7'd1;
                y_byte_raddr_q   <= hunp_lim_raddr_q + 7'd1;
                cur_dst_poly_q   <= cur_dst_poly_q + 6'd1;
                state            <= ST_HUNP_INIT_POLY;
              end
            end else begin
              wr_word_idx <= wr_word_idx + 5'd1;
            end
          end
        end

        ST_HUNP_PAD: begin
          if (hint_pad_idx < cfg_omega_q) begin
            if (!hunp_rd_vld_q) begin
              y_byte_q      <= y_byte_rdata;
              hunp_rd_vld_q <= 1'b1;
            end else begin
              hunp_rd_vld_q <= 1'b0;
              if (y_byte_q != 8'd0) begin
                hint_fail_q <= 1'b1;
              end
              hint_pad_idx   <= hint_pad_idx + 7'd1;
              y_byte_raddr_q <= hint_pad_idx + 7'd1;
            end
          end else if (!req_vld_q) begin
            state <= ST_DONE;
          end
        end

        // ---------------------------------------------------------------------
        // HintBitPack (FIPS 204 Alg 20, 2 lanes/cycle)
        // ---------------------------------------------------------------------
        ST_HPK_READ: begin
          if (hpk_issue_rd && !req_vld_q) begin
            rd_inflight <= 1'b1;
            rd_word_idx <= rd_word_idx + 6'd1;
          end
          if (mem_rvalid) begin
            logic [7:0] bits_c;
            logic [7:0] gt1_c;
            for (int ln = 0; ln < 8; ln = ln + 1) begin
              logic [22:0] c_ln;
              logic        ln_gt1;
              c_ln       = mem_rdata[ln*23 +: 23];
              ln_gt1     = |c_ln[22:1];
              gt1_c[ln]  = ln_gt1;
              bits_c[ln] = c_ln[0] && !ln_gt1;
            end
            rd_inflight   <= 1'b0;
            hpk_bits_q    <= bits_c;
            hpk_gt1_q     <= gt1_c;
            hpk_have_word <= 1'b1;
            hpk_pair_idx  <= 2'd0;
            state         <= ST_HPK_SCAN;
          end
        end

        ST_HPK_SCAN: begin
          logic        b0, b1;
          logic [1:0]  inc;
          logic [6:0]  hint_idx_p2, hint_idx_p3;
          logic [6:0]  rem_m1, rem_m2;
          logic [6:0]  nxt_hint_idx, nxt_hint_idx_p1, nxt_hint_rem;

          if (|hpk_gt1_q) begin
            hint_fail_q <= 1'b1;
          end

          b0  = hpk_bits_q[0];
          b1  = hpk_bits_q[1];
          inc = {1'b0, b0} + {1'b0, b1};

          hint_weight_cnt <= hint_weight_cnt + {7'd0, inc};

          hint_idx_p2 = hint_idx + 7'd2;
          hint_idx_p3 = hint_idx + 7'd3;
          rem_m1      = hint_rem_q - 7'd1;
          rem_m2      = hint_rem_q - 7'd2;

          nxt_hint_idx    = hint_idx;
          nxt_hint_idx_p1 = hint_idx_p1_q;
          nxt_hint_rem    = hint_rem_q;
          if (b0 && b1) begin
            if (!hint_lt_omega_q) begin
              hint_fail_q <= 1'b1;
            end
            if (hint_p1_lt_omega_q) begin
              nxt_hint_idx    = hint_idx_p2;
              nxt_hint_idx_p1 = hint_idx_p3;
              nxt_hint_rem    = rem_m2;
            end else begin
              hint_fail_q     <= 1'b1;
              nxt_hint_idx    = cfg_omega_q;
              nxt_hint_idx_p1 = cfg_omega_p1_q;
              nxt_hint_rem    = 7'd0;
            end
          end else if (b0 || b1) begin
            if (hint_lt_omega_q) begin
              nxt_hint_idx    = hint_idx_p1_q;
              nxt_hint_idx_p1 = hint_idx_p2;
              nxt_hint_rem    = rem_m1;
            end else begin
              hint_fail_q <= 1'b1;
            end
          end
          hint_idx           <= nxt_hint_idx;
          hint_idx_p1_q      <= nxt_hint_idx_p1;
          hint_rem_q         <= nxt_hint_rem;
          hint_lt_omega_q    <= (|nxt_hint_rem);
          hint_p1_lt_omega_q <= (|nxt_hint_rem[6:1]);
          hpk_bits_q         <= {2'b00, hpk_bits_q[7:2]};

          if (hpk_pair_idx == 2'd3) begin
            hpk_have_word <= 1'b0;
            if (wr_word_idx == 5'd31) begin
              state <= ST_HPK_WR_LIM;
            end else begin
              wr_word_idx <= wr_word_idx + 5'd1;
              state       <= ST_HPK_READ;
            end
          end else begin
            hpk_pair_idx <= hpk_pair_idx + 2'd1;
          end
        end

        ST_HPK_WR_LIM: begin
          wr_word_idx <= 5'd0;
          rd_word_idx <= 6'd0;
          if (hint_poly_i == (cfg_k_q - 4'd1)) begin
            hint_beat_cnt  <= 4'd0;
            y_byte_raddr_q <= 7'd0;
            state          <= ST_HPK_SEND;
          end else begin
            hint_poly_i      <= hint_poly_i + 4'd1;
            cur_src_a_poly_q <= cur_src_a_poly_q + 6'd1;
            state            <= ST_HPK_READ;
          end
        end

        ST_HPK_SEND: begin
          if (!out_tvalid_q || out_tready) begin
            if (hint_beat_cnt < cfg_hint_beats_q) begin
              out_tvalid_q   <= 1'b1;
              out_tdata_q    <= hpk_beat_data;
              out_tlast_q    <= (hint_beat_cnt == (cfg_hint_beats_q - 4'd1));
              hint_beat_cnt  <= hint_beat_cnt + 4'd1;
              y_byte_raddr_q <= {hint_beat_cnt + 4'd1, 3'd0};
            end else if (!out_tvalid_q) begin
              state <= ST_DONE;
            end
          end
        end

        // ---------------------------------------------------------------------
        // Single-Cycle Completion Pulse (with post-coeff-255 poly_fail_flag)
        // ---------------------------------------------------------------------
        ST_DONE: begin
          done_valid     <= 1'b1;
          done_ctx_id    <= ctx_id_q;
          poly_fail_flag <= fail_accum | hint_fail_q;
          hint_weight    <= hint_weight_cnt;
          state          <= ST_IDLE;
        end

        default: state <= ST_IDLE;
      endcase
    end
  end

endmodule : aux_poly_units
