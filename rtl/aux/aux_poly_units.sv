// =============================================================================
// File        : rtl/aux/aux_poly_units.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Stream-Pipelined Auxiliary Polynomial & Norm-Check Engine
//               (T08, Sprint-2 Rank 3.1).
//               Implements:
//                 - Power2Round (FIPS 204 Alg 35)
//                 - Decompose / HighBits / LowBits (FIPS 204 Alg 36-38)
//                 - MakeHint (FIPS 204 Alg 39)
//                 - UseHint (FIPS 204 Alg 40)
//                 - HintBitUnpack w/ Wycheproof malformed-hint rejection (Alg 21)
//                 - HintBitPack (FIPS 204 Alg 20)
//                 - Post-coeff-255 poly_fail_flag norm checker (z, r0, ct0)
//                 - Mod-q POLY_ADD / POLY_SUB / POLY_NEG
//
//               Rank 3.1 streaming micro-architecture (ST_POLY_RUN):
//                 Three fully decoupled, continuously overlapped sub-pipelines
//                 linked by word-indexed 32-deep distributed-RAM word buffers
//                 (one polynomial deep, so no back-pressure / credits needed):
//                   1. Read issue  : rd_word_idx (src_a / src_b alternation),
//                                    1 request per cycle, writes have priority.
//                   2. Compute     : 2 half-word slots per word (4 for
//                                    MakeHint) through S0 -> S1 -> S1B -> S2
//                                    -> S3 (or the 2-stage mod-q vector unit),
//                                    started as soon as a word has landed.
//                   3. Write issue : wr word index (dst / src_b alternation)
//                                    as soon as a word's results have landed.
//                 Bus-bound at 32 x (reads + writes) cycles/poly
//                 (~64-96 + ~12 fill), MakeHint compute-bound at ~128 + fill.
//               ST_NORM_RUN streams 1 read/cycle (~36 cyc/poly).
//               HintBitPack prefetches words into a 32 x 9-bit ring while
//               ST_HPK_SCAN consumes up to 2 set hint bits/cycle (1 cyc/word
//               for words with <= 2 ones), overlapping memory reads with scan.
//
//               Architectural Guarantees:
//                 - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//                 - 0 DSP48E1 (exact shift-and-add division by 93 & 1023), 0 BRAM36.
//                 - Latency-agnostic in-order consumption of the deterministic
//                   2-cycle BRAM read latency on poly_mem_if.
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
  parameter int CTX_W   = mcsa_pkg::CTX_W,
  parameter int WORD_W  = mcsa_pkg::WORD_W,
  // S2_12: contexts in mem_slice_vld (NUM_CTX >= 2: one registered 4-bit slice
  // valid group per context, mem_slice_vld[c*4 +: 4] = slice valid & (ctx == c))
  parameter int SLV_CTX = 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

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
  output logic [SLV_CTX*4-1:0] mem_slice_vld,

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
  /* verilator lint_off UNUSED */ // opcode encoding (decoded as default)
  localparam logic [3:0] AUX_OP_HIGHBITS    = 4'd2;
  /* verilator lint_on UNUSED */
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
    ST_HPK_SCAN       = 4'd9,
    ST_HPK_WR_LIM     = 4'd10,
    ST_HPK_SEND       = 4'd11,
    ST_DONE           = 4'd12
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
  // Stream Counters & Accumulators
  //   rd_word_idx  : words whose read(s) were issued        (NORM / POLY)
  //   arr_word_idx : words fully landed in the input RAMs    (POLY)
  //   comp_word_idx: words fully issued into the compute pipe (POLY)
  //   out_word_idx : words fully landed in the output RAMs   (POLY)
  //   pw_wr_idx    : words fully written back to poly memory (POLY)
  //   Invariant: pw_wr_idx <= out_word_idx <= comp_word_idx <= arr_word_idx
  //              <= rd_word_idx <= 32 (all in-order, one polynomial deep).
  // ---------------------------------------------------------------------------
  logic [5:0]         rd_word_idx;     // 0..32
  logic               rd_phase;        // 0 = src_a, 1 = src_b
  logic [5:0]         arr_word_idx;    // 0..32
  logic               arr_phase;       // 0 = src_a, 1 = src_b
  logic [5:0]         comp_word_idx;   // 0..32
  logic [1:0]         comp_step;       // half-word slot within word (0..3)
  logic [5:0]         out_word_idx;    // 0..32
  logic [5:0]         pw_wr_idx;       // 0..32
  logic               pw_wr_phase;     // 0 = dst, 1 = src_b (2nd output)
  logic [5:0]         chk_word_cnt;    // 0..32 (NormCheck)
  logic [5:0]         wr_word_idx;     // HintBitUnpack words written (0..32)

  logic               fail_accum;
  logic               hint_fail_q;
  logic [8:0]         hint_weight_cnt;
  logic [2:0]         mkh_pass_wt_q;
  logic               mkh_wt_vld_q;

  // ---------------------------------------------------------------------------
  // Word-Indexed Distributed-RAM Stream Buffers (32 x word, 1 poly deep)
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] in_a_ram [0:31];
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] in_b_ram [0:31];
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [91:0]       out1_lo_ram [0:31];
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [91:0]       out1_hi_ram [0:31];
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [91:0]       out2_lo_ram [0:31];
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [91:0]       out2_hi_ram [0:31];

  // Read landing (in-order): a, or a then b for two-source ops
  logic              in_last_rd;
  logic              in_we_a;
  logic              in_we_b;

  assign in_last_rd = !op_need_src_b || arr_phase;
  assign in_we_a    = (state == ST_POLY_RUN) && mem_rvalid && !(op_need_src_b && arr_phase);
  assign in_we_b    = (state == ST_POLY_RUN) && mem_rvalid && op_need_src_b && arr_phase;

  always_ff @(posedge clk_sys) begin
    if (in_we_a) begin
      in_a_ram[arr_word_idx[4:0]] <= mem_rdata;
    end
    if (in_we_b) begin
      in_b_ram[arr_word_idx[4:0]] <= mem_rdata;
    end
  end

  // Compute slot issue: next half-word slot of word comp_word_idx once landed
  logic              slot_go;
  logic              slot_last;
  logic [WORD_W-1:0] in_a_rd;
  logic [WORD_W-1:0] in_b_rd;

  assign slot_go   = (state == ST_POLY_RUN) && (comp_word_idx != arr_word_idx);
  assign slot_last = op_is_makehint ? (comp_step == 2'd3) : comp_step[0];
  assign in_a_rd   = in_a_ram[comp_word_idx[4:0]];
  assign in_b_rd   = in_b_ram[comp_word_idx[4:0]];

  // Slot operand registers (SL stage, 4 x 23-bit half-word per source)
  logic        sl_vld_q;
  logic        sl_half_q;
  logic        sl_pass2_q;
  logic [91:0] sl_a_q;
  logic [91:0] sl_b_q;

  always_ff @(posedge clk_sys) begin
    if (slot_go) begin
      sl_a_q     <= comp_step[0] ? in_a_rd[183:92] : in_a_rd[91:0];
      sl_b_q     <= comp_step[0] ? in_b_rd[183:92] : in_b_rd[91:0];
      sl_half_q  <= comp_step[0];
      sl_pass2_q <= op_is_makehint && comp_step[1];
    end
  end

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
  // 4-Lane Pipelined Aux Arithmetic Datapath (SL -> S0 -> S1 -> S1B -> S2 -> S3)
  //   Covers: Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint
  // ---------------------------------------------------------------------------
  logic        pipe_in_vld;
  logic        pipe_in_hi_half;   // 0 = lanes [3:0], 1 = lanes [7:4]
  logic        pipe_in_mkh_pass2; // 1 = (r + z) mod q pass in MakeHint
  logic [3:0]  pipe_in_h_vec;
  logic [91:0] pipe_in_r_vec;     // 4 x 23-bit base operand
  logic [91:0] pipe_in_z_vec;     // 4 x 23-bit addend for MakeHint pass2

  always_comb begin
    pipe_in_hi_half   = sl_half_q;
    pipe_in_mkh_pass2 = sl_pass2_q;
    pipe_in_vld       = sl_vld_q && !op_is_vec_arith;
    pipe_in_r_vec     = op_use_b_for_r ? sl_b_q : sl_a_q;
    pipe_in_z_vec     = sl_a_q;
    for (int lane = 0; lane < 4; lane = lane + 1) begin
      pipe_in_h_vec[lane] = op_is_usehint ? sl_a_q[lane*23] : 1'b0;
    end
  end

  // Track UseHint non-binary h (>1) separately from pipeline
  logic usehint_bad_h_pulse;
  always_comb begin
    usehint_bad_h_pulse = 1'b0;
    if (sl_vld_q && op_is_usehint) begin
      for (int lane = 0; lane < 4; lane = lane + 1) begin
        if (sl_a_q[lane*23 + 1 +: 22] != 22'd0) begin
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

      always_ff @(posedge clk_sys) begin
        if (pipe_in_vld) begin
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

      always_ff @(posedge clk_sys) begin
        if (s0_vld) begin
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

      always_ff @(posedge clk_sys) begin
        if (s1_vld) begin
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

      always_ff @(posedge clk_sys) begin
        if (s1b_vld) begin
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

      always_ff @(posedge clk_sys) begin
        if (s2_vld) begin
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

  // Pipeline valid flags (synchronous reset) & sideband pipeline (unreset)
  logic va_vld_q;
  logic va_hi_q;

  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      sl_vld_q <= 1'b0;
      va_vld_q <= 1'b0;
      s0_vld   <= 1'b0;
      s1_vld   <= 1'b0;
      s1b_vld  <= 1'b0;
      s2_vld   <= 1'b0;
      s3_vld   <= 1'b0;
    end else begin
      sl_vld_q <= slot_go;
      va_vld_q <= sl_vld_q && op_is_vec_arith;
      s0_vld   <= pipe_in_vld;
      s1_vld   <= s0_vld;
      s1b_vld  <= s1_vld;
      s2_vld   <= s1b_vld;
      s3_vld   <= s2_vld;
    end
  end

  always_ff @(posedge clk_sys) begin
    s0_hi_half    <= pipe_in_hi_half;
    s0_mkh_pass2  <= pipe_in_mkh_pass2;
    s0_h_vec      <= pipe_in_h_vec;
    s1_hi_half    <= s0_hi_half;
    s1_mkh_pass2  <= s0_mkh_pass2;
    s1_h_vec      <= s0_h_vec;
    s1b_hi_half   <= s1_hi_half;
    s1b_mkh_pass2 <= s1_mkh_pass2;
    s1b_h_vec     <= s1_h_vec;
    s2_hi_half    <= s1b_hi_half;
    s2_mkh_pass2  <= s1b_mkh_pass2;
    s2_h_vec      <= s1b_h_vec;
    s3_hi_half    <= s2_hi_half;
    s3_mkh_pass2  <= s2_mkh_pass2;
    s3_h_vec      <= s2_h_vec;
  end

  // ---------------------------------------------------------------------------
  // 4-Lane Pipelined Mod-q Vector Arithmetic (POLY_ADD, POLY_SUB, POLY_NEG)
  //   Stage VA1 (from SL regs): raw_ab + 3:2 CSA -> va_*_q
  //   Stage VA2: adj_sum CPA + select -> output RAM half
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
      a_c              = sl_a_q[lane*23 +: 23];
      b_c              = sl_b_q[lane*23 +: 23];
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

  always_ff @(posedge clk_sys) begin
    if (sl_vld_q) begin
      va_hi_q <= sl_half_q;
      for (int lane = 0; lane < 4; lane = lane + 1) begin
        va_raw_q[lane]   <= va_raw_c[lane];
        va_csa_s_q[lane] <= va_csa_s_c[lane];
        va_csa_c_q[lane] <= va_csa_c_c[lane];
      end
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
  // MakeHint pass-2 compare & Output RAM Write-back (in-order word landing)
  // ---------------------------------------------------------------------------
  logic [91:0] mkh_hbits_half;
  logic [2:0]  mkh_wt_c;

  always_comb begin
    mkh_hbits_half = 92'd0;
    mkh_wt_c       = 3'd0;
    for (int lane = 0; lane < 4; lane = lane + 1) begin
      logic [5:0] prev_r1;
      logic       h_bit;
      prev_r1 = s3_hi_half ? mkh_r1_saved[(4 + lane)*6 +: 6] : mkh_r1_saved[lane*6 +: 6];
      h_bit   = (prev_r1 != s3_r1_raw_vec[lane*6 +: 6]);
      mkh_hbits_half[lane*23] = h_bit;
      mkh_wt_c = mkh_wt_c + {2'd0, h_bit};
    end
  end

  logic        out_vld;
  logic        out_hi;
  logic        out_word_done;
  logic [91:0] out1_wdata;

  assign out_vld       = va_vld_q || s3_vld;
  assign out_hi        = op_is_vec_arith ? va_hi_q : s3_hi_half;
  assign out_word_done = out_vld && out_hi && (!op_is_makehint || s3_mkh_pass2);
  assign out1_wdata    = op_is_vec_arith ? vec_arith_half :
                         (op_is_makehint ? mkh_hbits_half : s3_out1_vec);

  always_ff @(posedge clk_sys) begin
    if (out_vld && !out_hi) begin
      out1_lo_ram[out_word_idx[4:0]] <= out1_wdata;
      out2_lo_ram[out_word_idx[4:0]] <= s3_out2_vec;
    end
    if (out_vld && out_hi) begin
      out1_hi_ram[out_word_idx[4:0]] <= out1_wdata;
      out2_hi_ram[out_word_idx[4:0]] <= s3_out2_vec;
    end

    if (s3_vld && op_is_makehint) begin
      if (!s3_mkh_pass2) begin
        if (!s3_hi_half) begin
          mkh_r1_saved[23:0] <= s3_r1_raw_vec;
        end else begin
          mkh_r1_saved[47:24] <= s3_r1_raw_vec;
        end
      end else begin
        mkh_pass_wt_q <= mkh_wt_c;
      end
    end
  end

  // Write-back source (word pw_wr_idx fully landed when pw_wr_idx != out_word_idx)
  logic [WORD_W-1:0] out1_rd;
  logic [WORD_W-1:0] out2_rd;
  assign out1_rd = {out1_hi_ram[pw_wr_idx[4:0]], out1_lo_ram[pw_wr_idx[4:0]]};
  assign out2_rd = {out2_hi_ram[pw_wr_idx[4:0]], out2_lo_ram[pw_wr_idx[4:0]]};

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
  logic [6:0]   lim_waddr_b;   // ST_HPK_WR_LIM write address (omega + poly index)
  assign lim_waddr_b = cfg_omega_q + {3'd0, hint_poly_i};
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

  // HintBitPack read-prefetch ring (32 x {gt1_any, 8 hint bits}) & scan state
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [8:0]   hpk_ring [0:31];
  logic [8:0]   hpk_rd_g;      // global words read-issued   (0 .. k*32)
  logic [8:0]   hpk_arr_g;     // global words landed in ring
  logic [8:0]   hpk_ld_g;      // global words loaded into scan register
  logic [5:0]   hpk_credit_q;  // free ring slots (32 - read-issued-not-loaded)
  logic         hpk_rd_done_q; // all k*32 words read-issued
  logic [5:0]   hpk_rd_poly_q;
  logic [4:0]   hpk_word_q;
  logic [7:0]   hpk_bits_q;    // remaining (unscanned) hint bits of word
  logic         hpk_have_word;
  logic         hpk_active;
  logic         hpk_ld_avail;
  logic         hpk_load;
  logic         hpk_fin;
  logic [8:0]   hpk_ring_rd;
  logic [8:0]   hpk_ring_wd;
  logic [7:0]   hpk_bits1;
  logic [7:0]   hpk_bits_rem;
  logic [7:0]   hpk_oh0;
  logic [7:0]   hpk_oh1;
  logic         hpk_b0;
  logic         hpk_b1;
  logic [2:0]   hpk_f0;
  logic [2:0]   hpk_f1;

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
      hunp_wdata[lane*23] = h_bitmap[{wr_word_idx[4:0], lane[2:0]}];
    end
  end

  // HintBitPack prefetch / landing / scan helpers
  assign hpk_active   = ((state == ST_HINT_CLR) && hint_clr_to_hpk) ||
                        (state == ST_HPK_SCAN) || (state == ST_HPK_WR_LIM);
  assign hpk_ld_avail = (hpk_ld_g != hpk_arr_g);
  assign hpk_ring_rd  = hpk_ring[hpk_ld_g[4:0]];

  always_comb begin
    logic [7:0] gt1_c;
    logic [7:0] bits_c;
    for (int ln = 0; ln < 8; ln = ln + 1) begin
      gt1_c[ln]  = |mem_rdata[ln*23 + 1 +: 22];
      bits_c[ln] = mem_rdata[ln*23] && !gt1_c[ln];
    end
    hpk_ring_wd = {|gt1_c, bits_c};
  end

  // S2_12 (SLV_CTX > 1): the pool read data reaches aux through the per-context
  // slice select, so the ring landing gets its own register stage there
  // (word lands, and hpk_arr_g advances, one cycle after mem_rvalid).
  localparam bit HPK_LND_REG = (SLV_CTX > 1);
  logic       hpk_lnd_vld_q;
  logic [8:0] hpk_lnd_wd_q;
  logic       hpk_land;
  logic [8:0] hpk_land_wd;
  assign hpk_land    = HPK_LND_REG ? hpk_lnd_vld_q : (hpk_active && mem_rvalid);
  assign hpk_land_wd = HPK_LND_REG ? hpk_lnd_wd_q  : hpk_ring_wd;

  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset || !HPK_LND_REG) begin
      hpk_lnd_vld_q <= 1'b0;
    end else begin
      hpk_lnd_vld_q <= hpk_active && mem_rvalid;
    end
    hpk_lnd_wd_q <= hpk_ring_wd;
  end

  always_ff @(posedge clk_sys) begin
    if (hpk_land) begin
      hpk_ring[hpk_arr_g[4:0]] <= hpk_land_wd;
    end
  end

  // Two lowest set bits of the remaining word (ascending coefficient order)
  always_comb begin
    hpk_bits1    = hpk_bits_q & (hpk_bits_q - 8'd1);
    hpk_bits_rem = hpk_bits1 & (hpk_bits1 - 8'd1);
    hpk_oh0      = hpk_bits_q ^ hpk_bits1;
    hpk_oh1      = hpk_bits1 ^ hpk_bits_rem;
    hpk_b0       = |hpk_bits_q;
    hpk_b1       = |hpk_bits1;
    hpk_f0       = {|(hpk_oh0 & 8'hF0), |(hpk_oh0 & 8'hCC), |(hpk_oh0 & 8'hAA)};
    hpk_f1       = {|(hpk_oh1 & 8'hF0), |(hpk_oh1 & 8'hCC), |(hpk_oh1 & 8'hAA)};
  end

  assign hpk_fin  = (state == ST_HPK_SCAN) && hpk_have_word && (hpk_bits_rem == 8'd0);
  assign hpk_load = (state == ST_HPK_SCAN) && hpk_ld_avail &&
                    (!hpk_have_word || (hpk_fin && (hpk_word_q != 5'd31)));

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
    end else if ((state == ST_HPK_SCAN) && hpk_have_word) begin
      if (hpk_b0 && hint_lt_omega_q) begin
        y_ram_we[hint_idx[2:0]]    = 1'b1;
        y_ram_waddr[hint_idx[2:0]] = hint_idx[6:3];
        y_ram_wdata[hint_idx[2:0]] = {hpk_word_q, hpk_f0};
      end
      if (hpk_b1 && hint_p1_lt_omega_q) begin
        y_ram_we[hint_idx_p1_q[2:0]]    = 1'b1;
        y_ram_waddr[hint_idx_p1_q[2:0]] = hint_idx_p1_q[6:3];
        y_ram_wdata[hint_idx_p1_q[2:0]] = {hpk_word_q, hpk_f1};
      end
    end else if (state == ST_HPK_WR_LIM) begin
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
  // Poly Memory Bus Registered Request Stage (full-throughput, 1 req/cycle)
  //   The request register reloads whenever it is empty or being accepted.
  //   All issue decisions (int_*) are made from registered state only.
  // ---------------------------------------------------------------------------
  logic              norm_issue_rd;
  logic              pw_wr_can;
  logic              pw_rd_can;
  logic              hpk_issue_rd;
  logic              int_req_valid;
  logic              int_we;
  logic [3:0]        int_bank_id;
  logic [3:0]        int_slice_hit;
  logic [5:0]        int_poly_idx;
  logic [4:0]        int_word_idx;
  logic [WORD_W-1:0] int_wdata;
  logic              req_load;
  logic              req_fire;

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

  assign norm_issue_rd = (state == ST_NORM_RUN) && !rd_word_idx[5];
  assign pw_wr_can     = (state == ST_POLY_RUN) && (pw_wr_idx != out_word_idx);
  assign pw_rd_can     = (state == ST_POLY_RUN) && !rd_word_idx[5];
  assign hpk_issue_rd  = hpk_active && !hpk_rd_done_q && (hpk_credit_q != 6'd0);

  always_comb begin
    int_req_valid = 1'b0;
    int_we        = 1'b0;
    int_bank_id   = src_a_bank_q;
    int_poly_idx  = src_a_poly_q;
    int_word_idx  = rd_word_idx[4:0];
    int_wdata     = out1_rd;

    if (state == ST_NORM_RUN) begin
      int_req_valid = norm_issue_rd;
    end else if (state == ST_POLY_RUN) begin
      if (pw_wr_can) begin
        int_req_valid = 1'b1;
        int_we        = 1'b1;
        int_bank_id   = pw_wr_phase ? src_b_bank_q : dst_bank_q;
        int_poly_idx  = pw_wr_phase ? src_b_poly_q : dst_poly_q;
        int_word_idx  = pw_wr_idx[4:0];
        int_wdata     = pw_wr_phase ? out2_rd : out1_rd;
      end else if (pw_rd_can) begin
        int_req_valid = 1'b1;
        int_bank_id   = rd_phase ? src_b_bank_q : src_a_bank_q;
        int_poly_idx  = rd_phase ? src_b_poly_q : src_a_poly_q;
      end
    end else if (state == ST_HUNP_WRITE) begin
      int_req_valid = !wr_word_idx[5];
      int_we        = 1'b1;
      int_bank_id   = dst_bank_q;
      int_poly_idx  = cur_dst_poly_q;
      int_word_idx  = wr_word_idx[4:0];
      int_wdata     = hunp_wdata;
    end else if (hpk_active) begin
      int_req_valid = hpk_issue_rd;
      int_poly_idx  = hpk_rd_poly_q;
      int_word_idx  = hpk_rd_g[4:0];
    end
    int_slice_hit = int_req_valid ? aux_bank_slice4(int_bank_id) : 4'd0;
  end

  assign req_load = !req_vld_q || mem_req_ready;
  assign req_fire = int_req_valid && req_load;

  assign mem_req_valid = req_vld_q;
  assign mem_we        = req_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = req_bank_q;
  assign mem_poly_idx  = req_poly_q;
  assign mem_word_idx  = req_word_q;
  assign mem_wdata     = req_wdata_q;

  // ---------------------------------------------------------------------------
  // S2_12: Per-(Context, Slice) Registered Request Valids (SLV_CTX >= 2)
  //   mem_slice_vld[c*4 +: 4] == req_slice_vld_q & (mem_ctx_id == c), registered in
  //   parallel with req_slice_vld_q, so ctx_mem_pool's per-context arbiters need no
  //   ctx_id compare on the request -> BRAM path. ctx_id_q reloads from cmd_ctx_id
  //   in every ST_IDLE cycle; ctx_id_nxt is its next-state value.
  // ---------------------------------------------------------------------------
  generate
    if (SLV_CTX == 1) begin : gen_slv_1ctx
      assign mem_slice_vld = req_slice_vld_q;
    end else begin : gen_slv_nctx
      logic [CTX_W-1:0]     ctx_id_nxt;
`ifdef SYNTHESIS
      (* max_fanout = 16 *)
`endif
      logic [SLV_CTX*4-1:0] req_cslice_q;
      assign ctx_id_nxt = (state == ST_IDLE) ? cmd_ctx_id : ctx_id_q;
      always_ff @(posedge clk_sys) begin
        if (!rst_n || soft_reset) begin
          req_cslice_q <= '0;
        end else if (req_load) begin
          for (int c = 0; c < SLV_CTX; c++) begin
            req_cslice_q[c*4 +: 4] <= (int'(ctx_id_nxt) == c) ? int_slice_hit : 4'd0;
          end
        end
      end
      assign mem_slice_vld = req_cslice_q;
`ifndef SYNTHESIS
      always_ff @(posedge clk_sys) begin
        if (rst_n) begin
          for (int c = 0; c < SLV_CTX; c++) begin
            if (req_cslice_q[c*4 +: 4] != ((int'(ctx_id_q) == c) ? req_slice_vld_q : 4'd0)) begin
              $fatal(1, "aux_poly_units: per-context slice valid diverged (ctx %0d)", c);
            end
          end
        end
      end
`endif
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Main Sequential FSM & Datapath Control
  // ---------------------------------------------------------------------------

  // Control FSM, valid flags & pointers (synchronous reset only)
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state               <= ST_IDLE;
      s3_lowbits_fail_q   <= 1'b0;
      usehint_bad_h_q     <= 1'b0;
      rd_word_idx         <= 6'd0;
      rd_phase            <= 1'b0;
      arr_word_idx        <= 6'd0;
      arr_phase           <= 1'b0;
      comp_word_idx       <= 6'd0;
      comp_step           <= 2'd0;
      out_word_idx        <= 6'd0;
      pw_wr_idx           <= 6'd0;
      pw_wr_phase         <= 1'b0;
      chk_word_cnt        <= 6'd0;
      wr_word_idx         <= 6'd0;
      req_vld_q           <= 1'b0;
      req_slice_vld_q     <= 4'd0;
      req_we_q            <= 1'b0;
      fail_accum          <= 1'b0;
      hint_fail_q         <= 1'b0;
      hint_weight_cnt     <= 9'd0;
      mkh_wt_vld_q        <= 1'b0;
      norm_vld_s1         <= 1'b0;
      norm_vld_s2         <= 1'b0;
      hint_beat_cnt       <= 4'd0;
      hint_poly_i         <= 4'd0;
      hint_idx            <= 7'd0;
      hint_idx_p1_q       <= 7'd1;
      hint_rem_q          <= 7'd80;
      hint_lt_omega_q     <= 1'b1;
      hint_p1_lt_omega_q  <= 1'b1;
      hint_first_in_poly  <= 1'b1;
      hint_pad_idx        <= 7'd0;
      hint_clr_to_hpk     <= 1'b0;
      hunp_rd_vld_q       <= 1'b0;
      hunp_scan_more_q    <= 1'b0;
      hpk_rd_g            <= 9'd0;
      hpk_arr_g           <= 9'd0;
      hpk_ld_g            <= 9'd0;
      hpk_credit_q        <= 6'd32;
      hpk_rd_done_q       <= 1'b0;
      hpk_have_word       <= 1'b0;
      out_tvalid_q        <= 1'b0;
      out_tlast_q         <= 1'b0;
      done_valid          <= 1'b0;
      poly_fail_flag      <= 1'b0;
    end else begin
      done_valid <= 1'b0;

      if (req_load) begin
        req_vld_q       <= int_req_valid;
        req_slice_vld_q <= int_slice_hit;
        req_we_q        <= int_we;
      end

      if (out_tvalid_q && out_tready) begin
        out_tvalid_q <= 1'b0;
        out_tlast_q  <= 1'b0;
      end

      // HintBitPack read prefetch & ring landing (overlaps CLR / SCAN / WR_LIM)
      if (hpk_active) begin
        if (hpk_issue_rd && req_fire) begin
          hpk_rd_g <= hpk_rd_g + 9'd1;
          if ((hpk_rd_g[4:0] == 5'd31) && (hpk_rd_g[8:5] == (cfg_k_q - 4'd1))) begin
            hpk_rd_done_q <= 1'b1;
          end
        end
        if (HPK_LND_REG ? hpk_lnd_vld_q : mem_rvalid) begin
          hpk_arr_g <= hpk_arr_g + 9'd1;
        end
        if ((hpk_issue_rd && req_fire) && !hpk_load) begin
          hpk_credit_q <= hpk_credit_q - 6'd1;
        end else if (!(hpk_issue_rd && req_fire) && hpk_load) begin
          hpk_credit_q <= hpk_credit_q + 6'd1;
        end
      end

      case (state)
        ST_IDLE: begin
          norm_vld_s1         <= 1'b0;
          norm_vld_s2         <= 1'b0;
          s3_lowbits_fail_q   <= 1'b0;
          usehint_bad_h_q     <= 1'b0;
          mkh_wt_vld_q        <= 1'b0;
          hunp_rd_vld_q       <= 1'b0;
          hunp_scan_more_q    <= 1'b0;
          rd_word_idx         <= 6'd0;
          rd_phase            <= 1'b0;
          arr_word_idx        <= 6'd0;
          arr_phase           <= 1'b0;
          comp_word_idx       <= 6'd0;
          comp_step           <= 2'd0;
          out_word_idx        <= 6'd0;
          pw_wr_idx           <= 6'd0;
          pw_wr_phase         <= 1'b0;
          chk_word_cnt        <= 6'd0;
          wr_word_idx         <= 6'd0;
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
          hpk_rd_g            <= 9'd0;
          hpk_arr_g           <= 9'd0;
          hpk_ld_g            <= 9'd0;
          hpk_credit_q        <= 6'd32;
          hpk_rd_done_q       <= 1'b0;
          hpk_have_word       <= 1'b0;
          if (cmd_valid) begin
            poly_fail_flag <= 1'b0;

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

        ST_NORM_RUN: begin
          if (req_fire) begin
            rd_word_idx <= rd_word_idx + 6'd1;
          end

          norm_vld_s1 <= mem_rvalid;
          norm_vld_s2 <= norm_vld_s1;

          if (norm_vld_s2) begin
            fail_accum   <= fail_accum | (|norm_fail_vec_s2);
            chk_word_cnt <= chk_word_cnt + 6'd1;
            if (chk_word_cnt == 6'd31) begin
              state <= ST_DONE;
            end
          end
        end

        ST_POLY_RUN: begin
          // (1) Request issue: write-back has priority over read-ahead
          if (req_fire) begin
            if (pw_wr_can) begin
              if (!op_need_wr2 || pw_wr_phase) begin
                pw_wr_idx   <= pw_wr_idx + 6'd1;
                pw_wr_phase <= 1'b0;
              end else begin
                pw_wr_phase <= 1'b1;
              end
            end else begin
              if (!op_need_src_b || rd_phase) begin
                rd_word_idx <= rd_word_idx + 6'd1;
                rd_phase    <= 1'b0;
              end else begin
                rd_phase    <= 1'b1;
              end
            end
          end

          // (2) In-order read landing into the input word RAMs
          if (mem_rvalid) begin
            if (in_last_rd) begin
              arr_word_idx <= arr_word_idx + 6'd1;
              arr_phase    <= 1'b0;
            end else begin
              arr_phase    <= 1'b1;
            end
          end

          // (3) Compute slot issue (2 half-word slots/word, 4 for MakeHint)
          if (slot_go) begin
            if (slot_last) begin
              comp_word_idx <= comp_word_idx + 6'd1;
              comp_step     <= 2'd0;
            end else begin
              comp_step     <= comp_step + 2'd1;
            end
          end

          // (4) In-order result landing into the output word RAMs
          if (out_word_done) begin
            out_word_idx <= out_word_idx + 6'd1;
          end

          usehint_bad_h_q <= usehint_bad_h_pulse;
          if (usehint_bad_h_q) begin
            fail_accum <= 1'b1;
          end

          mkh_wt_vld_q <= s3_vld && op_is_makehint && s3_mkh_pass2;

          if (mkh_wt_vld_q) begin
            hint_weight_cnt <= hint_weight_cnt + {6'd0, mkh_pass_wt_q};
          end

          s3_lowbits_fail_q <= s3_vld && !op_is_makehint && op_is_lowbits_chk && (|s3_r0_fail_vec);
          if (s3_lowbits_fail_q) begin
            fail_accum <= 1'b1;
          end

          if ((pw_wr_idx == 6'd32) && !req_vld_q && !s3_lowbits_fail_q && !usehint_bad_h_q && !mkh_wt_vld_q) begin
            if (op_is_makehint && (hint_weight_cnt > {2'd0, cfg_omega_q})) begin
              fail_accum <= 1'b1;
            end
            state <= ST_DONE;
          end
        end

        ST_HINT_CLR: begin
          if (hint_beat_cnt == 4'd10) begin
            hint_beat_cnt <= 4'd0;
            state         <= hint_clr_to_hpk ? ST_HPK_SCAN : ST_HUNP_RECV;
          end else begin
            hint_beat_cnt <= hint_beat_cnt + 4'd1;
          end
        end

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
              state              <= ST_HUNP_INIT_POLY;
            end else if (in_tlast) begin
              hint_fail_q        <= 1'b1;
              hint_poly_i        <= 4'd0;
              hint_idx           <= 7'd0;
              hint_idx_p1_q      <= 7'd1;
              hint_rem_q         <= cfg_omega_q;
              hint_lt_omega_q    <= 1'b1;
              hint_p1_lt_omega_q <= 1'b1;
              hunp_rd_vld_q      <= 1'b0;
              state              <= ST_HUNP_INIT_POLY;
            end else begin
              hint_beat_cnt <= hint_beat_cnt + 4'd1;
            end
          end
        end

        ST_HUNP_INIT_POLY: begin
          if (!hunp_rd_vld_q) begin
            hunp_rd_vld_q <= 1'b1;
          end else begin
            hunp_rd_vld_q      <= 1'b0;
            hint_first_in_poly <= 1'b1;
            if ((y_byte_q < {1'b0, hint_idx}) || (y_byte_q > {1'b0, cfg_omega_q})) begin
              hint_fail_q      <= 1'b1;
              hunp_scan_more_q <= 1'b0;
            end else begin
              hunp_scan_more_q <= ({1'b0, hint_idx} < y_byte_q);
            end
            state <= ST_HUNP_SCAN;
          end
        end

        ST_HUNP_SCAN: begin
          if (hunp_scan_more_q) begin
            if (!hunp_rd_vld_q) begin
              hunp_rd_vld_q <= 1'b1;
            end else begin
              hunp_rd_vld_q <= 1'b0;
              if (!hint_first_in_poly && (y_byte_q <= hint_prev_pos)) begin
                hint_fail_q <= 1'b1;
              end
              hint_first_in_poly <= 1'b0;
              hint_idx           <= hint_idx + 7'd1;
              hint_idx_p1_q      <= hint_idx + 7'd2;
              hint_rem_q         <= hint_rem_q - 7'd1;
              hint_lt_omega_q    <= (hint_rem_q > 7'd1);
              hint_p1_lt_omega_q <= (hint_rem_q > 7'd2);
              hunp_scan_more_q   <= (({1'b0, hint_idx} + 8'd1) < hint_cur_limit);
            end
          end else begin
            hunp_rd_vld_q    <= 1'b0;
            hunp_scan_more_q <= 1'b0;
            wr_word_idx      <= 6'd0;
            state            <= ST_HUNP_WRITE;
          end
        end

        ST_HUNP_WRITE: begin
          // State advance keyed off the registered word count (not mem_req_ready)
          if (req_fire) begin
            wr_word_idx <= wr_word_idx + 6'd1;
          end
          if (wr_word_idx[5]) begin
            hunp_rd_vld_q <= 1'b0;
            if (hint_poly_i == (cfg_k_q - 4'd1)) begin
              hint_pad_idx <= hint_idx;
              state        <= ST_HUNP_PAD;
            end else begin
              hint_poly_i <= hint_poly_i + 4'd1;
              state       <= ST_HUNP_INIT_POLY;
            end
          end
        end

        ST_HUNP_PAD: begin
          if (hint_pad_idx < cfg_omega_q) begin
            if (!hunp_rd_vld_q) begin
              hunp_rd_vld_q <= 1'b1;
            end else begin
              hunp_rd_vld_q <= 1'b0;
              if (y_byte_q != 8'd0) begin
                hint_fail_q <= 1'b1;
              end
              hint_pad_idx <= hint_pad_idx + 7'd1;
            end
          end else if (!req_vld_q) begin
            state <= ST_DONE;
          end
        end

        ST_HPK_SCAN: begin
          logic [6:0]  hint_idx_p2, hint_idx_p3;
          logic [6:0]  rem_m1, rem_m2;
          logic [6:0]  nxt_hint_idx, nxt_hint_idx_p1, nxt_hint_rem;

          // Scan-register load (prefetched word) / retire
          if (hpk_load) begin
            hpk_have_word <= 1'b1;
            hpk_ld_g      <= hpk_ld_g + 9'd1;
            if (hpk_ring_rd[8]) begin
              hint_fail_q <= 1'b1;
            end
          end else if (hpk_fin) begin
            hpk_have_word <= 1'b0;
          end

          if (hpk_fin && (hpk_word_q == 5'd31)) begin
            state <= ST_HPK_WR_LIM;
          end

          hint_idx_p2 = hint_idx + 7'd2;
          hint_idx_p3 = hint_idx + 7'd3;
          rem_m1      = hint_rem_q - 7'd1;
          rem_m2      = hint_rem_q - 7'd2;

          nxt_hint_idx    = hint_idx;
          nxt_hint_idx_p1 = hint_idx_p1_q;
          nxt_hint_rem    = hint_rem_q;

          if (hpk_have_word) begin
            hint_weight_cnt <= hint_weight_cnt + {8'd0, hpk_b0} + {8'd0, hpk_b1};

            if (hpk_b1) begin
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
            end else if (hpk_b0) begin
              if (hint_lt_omega_q) begin
                nxt_hint_idx    = hint_idx_p1_q;
                nxt_hint_idx_p1 = hint_idx_p2;
                nxt_hint_rem    = rem_m1;
              end else begin
                hint_fail_q <= 1'b1;
              end
            end
          end

          hint_idx           <= nxt_hint_idx;
          hint_idx_p1_q      <= nxt_hint_idx_p1;
          hint_rem_q         <= nxt_hint_rem;
          hint_lt_omega_q    <= (|nxt_hint_rem);
          hint_p1_lt_omega_q <= (|nxt_hint_rem[6:1]);
        end

        ST_HPK_WR_LIM: begin
          if (hint_poly_i == (cfg_k_q - 4'd1)) begin
            hint_beat_cnt <= 4'd0;
            state         <= ST_HPK_SEND;
          end else begin
            hint_poly_i <= hint_poly_i + 4'd1;
            state       <= ST_HPK_SCAN;
          end
        end

        ST_HPK_SEND: begin
          if (!out_tvalid_q || out_tready) begin
            if (hint_beat_cnt < cfg_hint_beats_q) begin
              out_tvalid_q  <= 1'b1;
              out_tlast_q   <= (hint_beat_cnt == (cfg_hint_beats_q - 4'd1));
              hint_beat_cnt <= hint_beat_cnt + 4'd1;
            end else if (!out_tvalid_q) begin
              state <= ST_DONE;
            end
          end
        end

        ST_DONE: begin
          done_valid     <= 1'b1;
          poly_fail_flag <= fail_accum | hint_fail_q;
          state          <= ST_IDLE;
        end

        default: state <= ST_IDLE;
      endcase
    end
  end

  // Datapath buffers, descriptors & BRAM/bus address/data registers (unreset)
  always_ff @(posedge clk_sys) begin
    // Data/address regs reload with the request register (don't-care when
    // !int_req_valid since req_vld_q drops) to keep int_req_valid off the CE.
    if (req_load) begin
      req_bank_q  <= int_bank_id;
      req_poly_q  <= int_poly_idx;
      req_word_q  <= int_word_idx;
      req_wdata_q <= int_wdata;
    end

    if (hpk_active && hpk_issue_rd && req_fire && (hpk_rd_g[4:0] == 5'd31)) begin
      hpk_rd_poly_q <= hpk_rd_poly_q + 6'd1;
    end

    case (state)
      ST_IDLE: begin
        // (mkh_pass_wt_q is owned by the stage-3 always_ff above; a second
        //  driver here made Vivado tie it to GND -> no omega rejection on HW.
        //  It is always rewritten the cycle before mkh_wt_vld_q consumes it.)
        ctx_id_q          <= cmd_ctx_id;
        op_is_poly_add    <= (cmd_engine_op == AUX_OP_POLY_ADD);
        op_is_poly_neg    <= (cmd_engine_op == AUX_OP_POLY_NEG);
        op_is_vec_arith   <= (cmd_engine_op == AUX_OP_POLY_ADD) ||
                             (cmd_engine_op == AUX_OP_POLY_SUB) ||
                             (cmd_engine_op == AUX_OP_POLY_NEG);
        op_need_src_b     <= (cmd_engine_op == AUX_OP_MAKEHINT) ||
                             (cmd_engine_op == AUX_OP_USEHINT)  ||
                             (cmd_engine_op == AUX_OP_POLY_ADD) ||
                             (cmd_engine_op == AUX_OP_POLY_SUB);
        op_need_wr2       <= (cmd_engine_op == AUX_OP_POWER2ROUND) ||
                             (cmd_engine_op == AUX_OP_DECOMPOSE);
        op_is_p2r         <= (cmd_engine_op == AUX_OP_POWER2ROUND);
        op_is_makehint    <= (cmd_engine_op == AUX_OP_MAKEHINT);
        op_is_usehint     <= (cmd_engine_op == AUX_OP_USEHINT);
        op_use_b_for_r    <= (cmd_engine_op == AUX_OP_MAKEHINT) ||
                             (cmd_engine_op == AUX_OP_USEHINT);
        op_is_lowbits     <= (cmd_engine_op == AUX_OP_LOWBITS) ||
                             (cmd_engine_op == AUX_OP_LOWBITS_CHK);
        op_is_lowbits_chk <= (cmd_engine_op == AUX_OP_LOWBITS_CHK);
        cfg_is_44_q       <= cfg_is_44_c;
        cfg_k_q           <= cfg_k_c;
        cfg_omega_q       <= cfg_omega_c;
        cfg_omega_p1_q    <= cfg_omega_c + 7'd1;
        cfg_hint_beats_q  <= cfg_hint_beats_c;
        cfg_r0_bound_q    <= cfg_r0_bound_c[18:0];
        cfg_norm_bound_q  <= cfg_norm_bound_c;
        cfg_g2_q          <= cfg_is_44_c ? 19'd95232  : 19'd261888;
        cfg_two_g2_q      <= cfg_is_44_c ? 19'd190464 : 19'd523776;
        cfg_m_q           <= cfg_is_44_c ? 6'd44      : 6'd16;
        cfg_m_m1_q        <= cfg_is_44_c ? 6'd43      : 6'd15;
        hunp_lim_raddr_q  <= cfg_omega_c;
        src_a_bank_q      <= cmd_src_a_bank;
        src_a_poly_q      <= cmd_src_a_poly;
        src_b_bank_q      <= cmd_src_b_bank;
        src_b_poly_q      <= cmd_src_b_poly;
        dst_bank_q        <= cmd_dst_bank;
        dst_poly_q        <= cmd_dst_poly;
        cur_dst_poly_q    <= cmd_dst_poly;
        hpk_rd_poly_q     <= cmd_src_a_poly;
      end

      ST_NORM_RUN: begin
        cfg_norm_hi_bound_q <= Q_MOD - cfg_norm_bound_q;
        if (mem_rvalid) begin
          norm_word_s1 <= mem_rdata;
        end
        if (norm_vld_s1) begin
          norm_fail_vec_s2 <= norm_fail_vec;
        end
      end

      ST_POLY_RUN: begin
        cfg_r0_bound_m1_q <= cfg_r0_bound_q - 19'd1;
      end

      ST_HUNP_RECV: begin
        if (in_tvalid && ((hint_beat_cnt == (cfg_hint_beats_q - 4'd1)) || in_tlast)) begin
          y_byte_raddr_q <= cfg_omega_q;
        end
      end

      ST_HUNP_INIT_POLY: begin
        if (!hunp_rd_vld_q) begin
          y_byte_q <= y_byte_rdata;
        end else begin
          h_bitmap <= 256'd0;
          if ((y_byte_q < {1'b0, hint_idx}) || (y_byte_q > {1'b0, cfg_omega_q})) begin
            hint_cur_limit <= {1'b0, hint_idx};
          end else begin
            hint_cur_limit <= y_byte_q;
          end
          y_byte_raddr_q <= hint_idx;
        end
      end

      ST_HUNP_SCAN: begin
        if (hunp_scan_more_q) begin
          if (!hunp_rd_vld_q) begin
            y_byte_q <= y_byte_rdata;
          end else begin
            h_bitmap[y_byte_q] <= 1'b1;
            hint_prev_pos      <= y_byte_q;
            y_byte_raddr_q     <= hint_idx + 7'd1;
          end
        end
      end

      ST_HUNP_WRITE: begin
        if (wr_word_idx[5]) begin
          if (hint_poly_i == (cfg_k_q - 4'd1)) begin
            y_byte_raddr_q <= hint_idx;
          end else begin
            hunp_lim_raddr_q <= hunp_lim_raddr_q + 7'd1;
            y_byte_raddr_q   <= hunp_lim_raddr_q + 7'd1;
            cur_dst_poly_q   <= cur_dst_poly_q + 6'd1;
          end
        end
      end

      ST_HUNP_PAD: begin
        if (hint_pad_idx < cfg_omega_q) begin
          if (!hunp_rd_vld_q) begin
            y_byte_q <= y_byte_rdata;
          end else begin
            y_byte_raddr_q <= hint_pad_idx + 7'd1;
          end
        end
      end

      ST_HPK_SCAN: begin
        if (hpk_load) begin
          hpk_bits_q <= hpk_ring_rd[7:0];
          hpk_word_q <= hpk_ld_g[4:0];
        end else if (hpk_have_word) begin
          hpk_bits_q <= hpk_bits_rem;
        end
      end

      ST_HPK_WR_LIM: begin
        if (hint_poly_i == (cfg_k_q - 4'd1)) begin
          y_byte_raddr_q <= 7'd0;
        end
      end

      ST_HPK_SEND: begin
        if ((!out_tvalid_q || out_tready) && (hint_beat_cnt < cfg_hint_beats_q)) begin
          out_tdata_q    <= hpk_beat_data;
          y_byte_raddr_q <= {hint_beat_cnt + 4'd1, 3'd0};
        end
      end

      ST_DONE: begin
        done_ctx_id <= ctx_id_q;
        hint_weight <= hint_weight_cnt;
      end

      default: begin
      end
    endcase
  end

endmodule : aux_poly_units
