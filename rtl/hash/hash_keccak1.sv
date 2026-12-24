// =============================================================================
// File        : rtl/hash/hash_keccak1.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Keccak-1 Cryptographic Sampler & Challenge-Hash Engine.
//               Integrates 1x keccak_f1600 + keccak_sponge serving:
//                 - cmd_engine_op == 4'd0: RejBoundedPoly (FIPS 204 Alg 31)
//                 - cmd_engine_op == 4'd1: ExpandMask     (FIPS 204 Alg 34)
//                 - cmd_engine_op == 4'd2: c_tilde        (SHAKE256(mu || w1))
//                 - cmd_engine_op == 4'd3: SampleInBall   (FIPS 204 Alg 29)
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - 0 DSP48E1, 0 BRAM36.
// =============================================================================

module hash_keccak1 #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W,
  // S2_12: contexts in mem_slice_vld (NUM_CTX >= 2: registered per-context 4-bit
  // slice valid groups, mem_slice_vld[c*4 +: 4] = slice valid & (mem_ctx_id == c))
  parameter int SLV_CTX = 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

  // Compute Command / Done Bus (exec_cmd_if-compatible + 16-bit nonce)
  input  logic                cmd_valid,
  output logic                cmd_ready,
  input  logic [CTX_W-1:0]    cmd_ctx_id,
  input  logic [3:0]          cmd_engine_op,  // 0=RejBounded, 1=ExpandMask, 2=c_tilde, 3=SampleInBall
  input  logic [1:0]          cmd_sec_lvl,    // LVL_44, LVL_65, LVL_87
  input  logic [3:0]          cmd_src_a_bank,
  input  logic [5:0]          cmd_src_a_poly,
  input  logic [3:0]          cmd_src_b_bank,
  input  logic [5:0]          cmd_src_b_poly,
  input  logic [3:0]          cmd_dst_bank,
  input  logic [5:0]          cmd_dst_poly,
  input  logic [15:0]         cmd_nonce,      // r (RejBounded) or kappa+r (ExpandMask)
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

  // Status
  output logic                k1_busy
);

  import mcsa_pkg::*;

  localparam logic [3:0] K1_OP_REJ_BOUNDED    = 4'd0;
  /* verilator lint_off UNUSED */ // opcode encoding (decoded as default)
  localparam logic [3:0] K1_OP_EXPAND_MASK    = 4'd1;
  /* verilator lint_on UNUSED */
  localparam logic [3:0] K1_OP_C_TILDE        = 4'd2;
  localparam logic [3:0] K1_OP_SAMPLE_IN_BALL = 4'd3;
  localparam logic [3:0] K1_OP_SEED_EXPAND    = 4'd4;
  localparam logic [3:0] K1_OP_HASH_TR        = 4'd5;
  localparam logic [3:0] K1_OP_RHO_PP         = 4'd6;

  typedef enum logic [3:0] {
    K1_IDLE            = 4'd0,
    K1_ABS_A           = 4'd1,
    K1_ABS_NONCE       = 4'd2,
    K1_ABS_W1          = 4'd3,
    K1_C_TILDE_SQUEEZE = 4'd4,
    K1_REJ_BOUNDED     = 4'd5,
    K1_EXPAND_MASK     = 4'd6,
    K1_BALL_SQUEEZE    = 4'd7,
    K1_BALL_WRITE      = 4'd8,
    K1_ABS_T1          = 4'd9,
    K1_ABS_RND         = 4'd10,
    K1_ABS_MU          = 4'd11,
    K1_BALL_CLR        = 4'd12,
    K1_DISPATCH        = 4'd13
  } k1_state_e;

`ifdef SYNTHESIS
  (* fsm_encoding = "one_hot" *)
`endif
  k1_state_e state_q;

  // Latched job descriptors
  logic [CTX_W-1:0] ctx_id_q;
  logic [3:0]       op_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [1:0]       sec_lvl_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic             is_lvl44_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic             is_eta4_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [4:0]       mask_word_bytes_q;
  logic [3:0]       src_a_bank_q;
  logic [5:0]       src_a_poly_q;
  logic [3:0]       src_b_bank_q;
  logic [5:0]       src_b_poly_q;
  logic [3:0]       dst_bank_q;
  logic [5:0]       dst_poly_q;
  logic [15:0]      nonce_q;

  // Completion pulse registers
  logic             done_valid_q;
  logic [CTX_W-1:0] done_ctx_id_q;

  // Sponge wires
  logic        sp_start_q;
  logic        sp_in_valid;
  logic        sp_in_ready;
  logic [63:0] sp_in_data;
  logic [7:0]  sp_in_keep;
  logic        sp_in_last;
  logic        sp_out_valid;
  logic        sp_out_ready;
  logic [63:0] sp_out_data;
  logic        sp_busy;

  /* verilator lint_off UNUSED */
  logic _unused_sp_busy;
  assign _unused_sp_busy = sp_busy;
  /* verilator lint_on UNUSED */

  // SHAKE256-only rotate-ring sponge; hierarchy kept so cross-boundary k1 FSM
  // logic is never folded into (and mis-attributed to) the sponge.
`ifdef SYNTHESIS
  (* keep_hierarchy = "yes" *)
`endif
  keccak_sponge #(
    .CONTIGUOUS_KEEP (1'b1),
    .RATE_LANES      (17),
    .SHIFT_MODE      (1'b1)
  ) u_k1_sponge (
    .clk_sys       (clk_sys),
    .rst_n         (rst_n),
    .soft_reset    (soft_reset),
    .start         (sp_start_q),
    .mode_shake256 (1'b1),
    .in_valid      (sp_in_valid),
    .in_ready      (sp_in_ready),
    .in_data       (sp_in_data),
    .in_keep       (sp_in_keep),
    .in_last       (sp_in_last),
    .out_valid     (sp_out_valid),
    .out_ready     (sp_out_ready),
    .out_data      (sp_out_data),
    .busy          (sp_busy)
  );

  // ---------------------------------------------------------------------------
  // Security-Level & Op Derived Parameters (pre-registered in K1_IDLE)
  // ---------------------------------------------------------------------------
  logic [3:0] a_words_m1_q;      // 3, 5, 7 (a_words_target - 1)
  logic [3:0] k_target_q;        // 4, 6, 8
  logic [3:0] l_target_q;        // 4, 5, 7
  logic [8:0] w1_words_m1_q;     // 127, 191, 255 (w1_words_target - 1)
  logic       rd_more_req_q;     // 1 while current absorb state has unissued reads
  logic [4:0] c_tilde_last_word; // 3, 5, 7
  logic [4:0] meta_squeeze_last_word;

  function automatic logic [3:0] k1_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

  always_comb begin
    case (sec_lvl_q)
      LVL_44:  c_tilde_last_word = 5'd3;
      LVL_65:  c_tilde_last_word = 5'd5;
      default: c_tilde_last_word = 5'd7;
    endcase

    case (op_q)
      K1_OP_SEED_EXPAND: meta_squeeze_last_word = 5'd15; // 128B (rho, rho', K)
      K1_OP_HASH_TR,
      K1_OP_RHO_PP:      meta_squeeze_last_word = 5'd7;  // 64B (tr or rho'')
      default:           meta_squeeze_last_word = c_tilde_last_word;
    endcase
  end

  // ---------------------------------------------------------------------------
  // 4-Entry Read FIFO for poly_mem_if 2-Cycle Latency (Shared Absorb Path)
  // ---------------------------------------------------------------------------
  logic [79:0] rd_fifo [0:3];
  logic [1:0]  rd_wr_ptr_q;
  logic [1:0]  rd_rd_ptr_q;
  logic [2:0]  rd_fifo_cnt_q;
  logic [2:0]  rd_inflight_q;
  logic [8:0]  rd_req_cnt_q;
  logic [8:0]  rd_sent_cnt_q;
  logic [3:0]  w1_req_poly_q;
  logic [4:0]  w1_req_word_q;
  logic        t1_hi_beat_q;

  logic        rd_in_abs_state;
  logic        rd_issue_req;
  logic        rd_req_ack;
  logic        rd_push;
  logic        rd_pop;
  logic [63:0] w1_packed_rdata;
  logic [79:0] t1_packed_rdata;

  always_comb begin
    w1_packed_rdata = 64'd0;
    t1_packed_rdata = 80'd0;
    if (sec_lvl_q == LVL_44) begin
      for (int ln = 0; ln < 8; ln++) begin
        w1_packed_rdata[ln*6 +: 6] = mem_rdata[ln*23 +: 6];
      end
    end else begin
      for (int ln = 0; ln < 8; ln++) begin
        w1_packed_rdata[ln*4 +: 4] = mem_rdata[ln*23 +: 4];
      end
    end
    for (int ln = 0; ln < 8; ln++) begin
      t1_packed_rdata[ln*10 +: 10] = mem_rdata[ln*23 +: 10];
    end
  end

  /* verilator lint_off UNUSED */
  logic _unused_mem_rdata_hi;
  assign _unused_mem_rdata_hi = &{1'b0, mem_rdata[WORD_W-1:64]};
  /* verilator lint_on UNUSED */

  logic        w1_hi_poly_step; // unused placeholder
  logic [5:0]  cur_w1_poly_q;

  assign rd_in_abs_state = (state_q == K1_ABS_A)  || (state_q == K1_ABS_W1)  ||
                           (state_q == K1_ABS_T1) || (state_q == K1_ABS_RND) ||
                           (state_q == K1_ABS_MU);

  assign rd_issue_req = rd_in_abs_state && rd_more_req_q &&
                        ((rd_fifo_cnt_q + rd_inflight_q) < 3'd4);
  assign rd_req_ack   = rd_issue_req && !req_vld_q;
  assign rd_push      = rd_in_abs_state && mem_rvalid;
  assign rd_pop       = (((state_q == K1_ABS_A)   || (state_q == K1_ABS_W1) ||
                          (state_q == K1_ABS_RND) || (state_q == K1_ABS_MU)) &&
                         (rd_fifo_cnt_q != 3'd0) && !sp_start_q && sp_in_ready) ||
                        ((state_q == K1_ABS_T1) && (rd_fifo_cnt_q != 3'd0) &&
                         t1_hi_beat_q && sp_in_ready);

  // ---------------------------------------------------------------------------
  // Shared Byte-Aligned Buffer (RejBoundedPoly + ExpandMask) & Write Holding Reg
  // ---------------------------------------------------------------------------
  logic [191:0] bit_buf_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [4:0]   byte_cnt_q;      // Valid bytes in bit_buf_q (0..28)
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [4:0]   rb_byte_cnt_q;   // Dedicated RejBoundedPoly copy (breaks fo=251)
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic         rb_has_ge2_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic         rb_has_ge1_q;

  logic [3:0]   wbuf_q [0:11];
  logic [3:0]   wbuf_cnt_q;
  logic [8:0]   coeff_cnt_q;
  logic [4:1]   rb_cap_ge_q;
  logic [4:0]   wr_word_idx_q;

  // Decoupled 1-word read/write staging register (breaks all mem_req loops)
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
  logic [WORD_W-1:0] wr_buf_data_q;
  logic              wr_fin_q;
  /* verilator lint_off UNUSED */
  logic _unused_k1_misc;
  assign _unused_k1_misc = &{1'b0, w1_req_poly_q, w1_hi_poly_step};
  /* verilator lint_on UNUSED */
  assign w1_hi_poly_step = 1'b0;

  // SampleInBall Single-Port Distributed LUTRAM (8 banks x 32 words x 2-bit {nz, neg})
  logic         ball_ram_we;
  logic [2:0]   ball_ram_wlane;
  logic [4:0]   ball_rw_addr;
  logic [1:0]   ball_ram_wdata;
  logic         ball_clr_we;
  logic [1:0]   ball_dout [0:7];
  logic [1:0]   ball_j_rdata;
  logic [7:0]   ball_wr_nz;
  logic [7:0]   ball_wr_neg;

  logic [63:0]  ball_signs_q;
  logic         ball_got_signs_q;
  logic [63:0]  ball_word_q;
  logic [2:0]   ball_byte_idx_q;
  logic         ball_word_valid_q;
  logic [7:0]   ball_i_q;
  logic [1:0]   ball_swap_phase_q; // 0=check, 1=write ball_i, 2=write j
  logic [1:0]   ball_saved_val_q;
  logic [7:0]   ball_swap_j_q;
  logic [4:0]   ball_clr_idx_q;

  // ---------------------------------------------------------------------------
  // RejBoundedPoly Combinational Nibble Decoder (up to 4 nibbles/cycle)
  // ---------------------------------------------------------------------------
  // Decode nibble to compact 4-bit bounded code [0..8] + valid flag:
  //   0..4 -> +4..0, 5..8 -> q-1..q-4 (shared across eta=2 and eta=4).
  function automatic logic [4:0] decode_bounded_nibble(
    input logic [3:0] nib,
    input logic       eta4_mode
  );
    // Returns {valid, code_4b}
    logic [3:0] code;
    logic       vld;
    begin
      if (eta4_mode) begin
        vld  = (nib < 4'd9);
        code = nib;
      end else begin
        vld = (nib < 4'd15);
        case (nib)
          4'd0, 4'd5, 4'd10: code = 4'd2;
          4'd1, 4'd6, 4'd11: code = 4'd3;
          4'd2, 4'd7, 4'd12: code = 4'd4;
          4'd3, 4'd8, 4'd13: code = 4'd5;
          4'd4, 4'd9, 4'd14: code = 4'd6;
          default:           code = 4'd4;
        endcase
      end
      return {vld, code};
    end
  endfunction

  function automatic logic [22:0] bounded_code_to_coeff(
    input logic [3:0] code
  );
    begin
      case (code)
        4'd0:    return 23'd4;
        4'd1:    return 23'd3;
        4'd2:    return 23'd2;
        4'd3:    return 23'd1;
        4'd4:    return 23'd0;
        4'd5:    return Q_MOD - 23'd1;
        4'd6:    return Q_MOD - 23'd2;
        4'd7:    return Q_MOD - 23'd3;
        4'd8:    return Q_MOD - 23'd4;
        default: return 23'd0;
      endcase
    end
  endfunction

  logic        rb_wbuf_can_consume;
  logic        rb_mem_wr_ack;
  logic        rb_sp_word_accept;
  logic [1:0]  rb_consume_bytes;
  logic [4:0]  rb_dec [0:3];
  logic        rb_raw_vld [0:3];
  logic [3:0]  rb_cand [0:3];
  logic [4:1]  rb_cand_ge;
  logic [8:0]  cc_p1, cc_p2, cc_p3, cc_p4;
  logic [3:0]  wb_p1, wb_p2, wb_p3, wb_p4;
  logic [4:0]  rb_rem_bytes;
  logic [111:0] rb_buf_shifted;
  logic [111:0] rb_buf_next;
  logic [4:0]  rb_cnt_next;
  logic [2:0]  rb_raw_cnt_w;
  logic        rb_go_w;
  logic [3:0]  rb_wbuf_post_pop [0:11];
  logic [3:0]  rb_wbuf_cnt_post_pop;

  always_comb begin
    logic [2:0] rb_raw_cnt;
    logic       rb_go;
    logic       rb_pre_ge1, rb_pre_ge2, rb_pre_ge3, rb_pre_ge4;
    logic       v0, v1, v2, v3;
    rb_wbuf_can_consume = (wbuf_cnt_q < 4'd8) || (!req_vld_q && !wr_fin_q);
    rb_mem_wr_ack       = (state_q == K1_REJ_BOUNDED) && (wbuf_cnt_q >= 4'd8) &&
                          !req_vld_q && !wr_fin_q;
    rb_sp_word_accept   = (state_q == K1_REJ_BOUNDED) && sp_out_valid && sp_out_ready;

    rb_go      = (state_q == K1_REJ_BOUNDED) && rb_wbuf_can_consume;

    for (int nb = 0; nb < 4; nb++) begin
      rb_dec[nb]  = decode_bounded_nibble(bit_buf_q[nb*4 +: 4], is_eta4_q);
      rb_cand[nb] = 4'd0;
    end

    v0 = rb_dec[0][4];
    v1 = rb_dec[1][4];
    v2 = rb_dec[2][4];
    v3 = rb_dec[3][4];
    rb_raw_vld[0] = v0 && rb_has_ge1_q;
    rb_raw_vld[1] = v1 && rb_has_ge1_q;
    rb_raw_vld[2] = v2 && rb_has_ge2_q;
    rb_raw_vld[3] = v3 && rb_has_ge2_q;

    rb_pre_ge1 = rb_go && rb_cap_ge_q[1] && rb_has_ge1_q;
    rb_pre_ge2 = rb_go && rb_cap_ge_q[2] && rb_has_ge1_q;
    rb_pre_ge3 = rb_go && rb_cap_ge_q[3] && rb_has_ge2_q;
    rb_pre_ge4 = rb_go && rb_cap_ge_q[4] && rb_has_ge2_q;
    rb_cand_ge[1] = rb_pre_ge1 && ((v0 || v1) || (rb_has_ge2_q && (v2 || v3)));
    rb_cand_ge[2] = rb_pre_ge2 && (rb_has_ge2_q ? ((v0 && (v1 || v2 || v3)) || (v1 && (v2 || v3)) || (v2 && v3)) : (v0 && v1));
    rb_cand_ge[3] = rb_pre_ge3 && ((v0 && v1 && (v2 || v3)) || ((v0 || v1) && v2 && v3));
    rb_cand_ge[4] = rb_pre_ge4 && v0 && v1 && v2 && v3;

    rb_consume_bytes = (rb_go && rb_cap_ge_q[1] && rb_has_ge1_q)
                       ? (rb_has_ge2_q ? 2'd2 : 2'd1) : 2'd0;

    // Direct 1-LUT4 raw popcount (cuts chained add to coeff_cnt_q)
    case ({rb_raw_vld[3], rb_raw_vld[2], rb_raw_vld[1], rb_raw_vld[0]})
      4'b0000:                   rb_raw_cnt = 3'd0;
      4'b0001, 4'b0010,
      4'b0100, 4'b1000:          rb_raw_cnt = 3'd1;
      4'b0011, 4'b0101, 4'b0110,
      4'b1001, 4'b1010, 4'b1100: rb_raw_cnt = 3'd2;
      4'b0111, 4'b1011,
      4'b1101, 4'b1110:          rb_raw_cnt = 3'd3;
      default:                   rb_raw_cnt = 3'd4;
    endcase

    rb_raw_cnt_w = rb_raw_cnt;
    rb_go_w      = rb_go;

    // Position-pack valid candidates solely from {v0,v1,v2} (take_cand_j already gates by rb_cand_ge)
    rb_cand[0] = v0 ? rb_dec[0][3:0] : (v1 ? rb_dec[1][3:0] : (v2 ? rb_dec[2][3:0] : rb_dec[3][3:0]));
    rb_cand[1] = v0 ? (v1 ? rb_dec[1][3:0] : (v2 ? rb_dec[2][3:0] : rb_dec[3][3:0]))
                    : (v1 ? (v2 ? rb_dec[2][3:0] : rb_dec[3][3:0]) : rb_dec[3][3:0]);
    rb_cand[2] = (v0 && v1) ? (v2 ? rb_dec[2][3:0] : rb_dec[3][3:0]) : rb_dec[3][3:0];
    rb_cand[3] = rb_dec[3][3:0];

    rb_rem_bytes = rb_byte_cnt_q - {3'd0, rb_consume_bytes};
    case (rb_consume_bytes)
      2'd2:    rb_buf_shifted = {16'd0, bit_buf_q[111:16]};
      2'd1:    rb_buf_shifted = {8'd0,  bit_buf_q[111:8]};
      default: rb_buf_shifted = bit_buf_q[111:0];
    endcase

    for (int b = 0; b < 14; b++) begin
      if (rb_sp_word_accept &&
          ({1'b0, b[3:0]} >= rb_rem_bytes) &&
          ({1'b0, b[3:0]} < (rb_rem_bytes + 5'd8))) begin
        logic [2:0] sp_b_sel;
        sp_b_sel = b[2:0] - rb_rem_bytes[2:0];
        rb_buf_next[b*8 +: 8] = sp_out_data[sp_b_sel*8 +: 8];
      end else begin
        rb_buf_next[b*8 +: 8] = rb_buf_shifted[b*8 +: 8];
      end
    end
    if (rb_sp_word_accept) begin
      rb_cnt_next = rb_rem_bytes + 5'd8;
    end else begin
      rb_cnt_next = rb_rem_bytes;
    end

    if (rb_mem_wr_ack) begin
      for (int i = 0; i < 4; i++) begin
        rb_wbuf_post_pop[i] = wbuf_q[i + 8];
      end
      for (int i = 4; i < 12; i++) begin
        rb_wbuf_post_pop[i] = 4'd0;
      end
      rb_wbuf_cnt_post_pop = wbuf_cnt_q - 4'd8;
    end else begin
      for (int i = 0; i < 12; i++) begin
        rb_wbuf_post_pop[i] = wbuf_q[i];
      end
      rb_wbuf_cnt_post_pop = wbuf_cnt_q;
    end

    cc_p1 = coeff_cnt_q + 9'd1;
    cc_p2 = coeff_cnt_q + 9'd2;
    cc_p3 = coeff_cnt_q + 9'd3;
    cc_p4 = coeff_cnt_q + 9'd4;
    wb_p1 = rb_wbuf_cnt_post_pop + 4'd1;
    wb_p2 = rb_wbuf_cnt_post_pop + 4'd2;
    wb_p3 = rb_wbuf_cnt_post_pop + 4'd3;
    wb_p4 = rb_wbuf_cnt_post_pop + 4'd4;
  end

  // ---------------------------------------------------------------------------
  // ExpandMask 8-Lane Combinational Unpacker: (gamma1 - z) mod q
  //   Parallel subtractor for (Q_MOD + gamma1 - z) removes chained carry.
  // ---------------------------------------------------------------------------
  localparam logic [22:0] K1_Q_PLUS_G44_23 = 23'd122881; // (Q_MOD + 2^17) mod 2^23
  localparam logic [22:0] K1_Q_PLUS_G65_23 = 23'd516097; // (Q_MOD + 2^19) mod 2^23

  logic [WORD_W-1:0] mask_wdata;
  always_comb begin
    logic [19:0] gamma1_20;
    logic [22:0] q_plus_g;
    logic [19:0] z_val;
    logic [20:0] diff_z;
    logic [22:0] neg_branch;
    logic [22:0] coeff_val;
    mask_wdata = {WORD_W{1'b0}};
    gamma1_20  = is_lvl44_q ? 20'd131072 : 20'd524288;
    q_plus_g   = is_lvl44_q ? K1_Q_PLUS_G44_23 : K1_Q_PLUS_G65_23;
    for (int ln = 0; ln < 8; ln++) begin
      z_val      = is_lvl44_q ? {2'b00, bit_buf_q[ln*18 +: 18]} : bit_buf_q[ln*20 +: 20];
      diff_z     = {1'b0, gamma1_20} - {1'b0, z_val};
      neg_branch = q_plus_g - {3'd0, z_val};
      coeff_val  = diff_z[20] ? neg_branch : {2'b00, diff_z};
      mask_wdata[ln*23 +: 23] = coeff_val;
    end
  end

  // ---------------------------------------------------------------------------
  // SampleInBall Single-Port Distributed RAM Read & 8-Lane Writeback Decoder
  // ---------------------------------------------------------------------------
  logic [7:0]        ball_j_comb;
  logic [WORD_W-1:0] ball_wdata;

  assign ball_j_comb = ball_word_q[7:0];

  always_comb begin
    logic [1:0] entry_ln;
    if (state_q == K1_BALL_CLR) begin
      ball_rw_addr = ball_clr_idx_q;
    end else if (state_q == K1_BALL_WRITE) begin
      ball_rw_addr = wr_word_idx_q;
    end else if (ball_swap_phase_q == 2'd1) begin
      ball_rw_addr = ball_i_q[7:3];
    end else if (ball_swap_phase_q == 2'd2) begin
      ball_rw_addr = ball_swap_j_q[7:3];
    end else begin
      ball_rw_addr = ball_j_comb[7:3];
    end

    ball_j_rdata = ball_dout[ball_j_comb[2:0]];
    ball_wdata   = {WORD_W{1'b0}};
    for (int ln = 0; ln < 8; ln++) begin
      entry_ln        = ball_dout[ln];
      ball_wr_nz[ln]  = entry_ln[1];
      ball_wr_neg[ln] = entry_ln[0];
      if (!ball_wr_nz[ln]) begin
        ball_wdata[ln*23 +: 23] = 23'd0;
      end else if (ball_wr_neg[ln]) begin
        ball_wdata[ln*23 +: 23] = Q_MOD - 23'd1;
      end else begin
        ball_wdata[ln*23 +: 23] = 23'd1;
      end
    end

    ball_clr_we    = (state_q == K1_BALL_CLR);
    ball_ram_we    = 1'b0;
    ball_ram_wlane = 3'd0;
    ball_ram_wdata = 2'b00;

    if (state_q == K1_BALL_SQUEEZE) begin
      if ((ball_swap_phase_q == 2'd0) && ball_got_signs_q && ball_word_valid_q &&
          (ball_j_comb == ball_i_q)) begin
        ball_ram_we    = 1'b1;
        ball_ram_wlane = ball_j_comb[2:0];
        ball_ram_wdata = {1'b1, ball_signs_q[0]};
      end else if (ball_swap_phase_q == 2'd1) begin
        ball_ram_we    = 1'b1;
        ball_ram_wlane = ball_i_q[2:0];
        ball_ram_wdata = ball_saved_val_q;
      end else if (ball_swap_phase_q == 2'd2) begin
        ball_ram_we    = 1'b1;
        ball_ram_wlane = ball_swap_j_q[2:0];
        ball_ram_wdata = {1'b1, ball_signs_q[0]};
      end
    end
  end

  genvar gb_ball;
  generate
    for (gb_ball = 0; gb_ball < 8; gb_ball++) begin : gen_ball_ram
`ifdef SYNTHESIS
      (* ram_style = "distributed" *)
`endif
      logic [1:0] mem [0:31];

      always_ff @(posedge clk_sys) begin
        if (ball_clr_we || (ball_ram_we && (ball_ram_wlane == gb_ball[2:0]))) begin
          mem[ball_rw_addr] <= ball_clr_we ? 2'b00 : ball_ram_wdata;
        end
      end

      assign ball_dout[gb_ball] = mem[ball_rw_addr];
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Top-Level Combinational Bus Routing
  // ---------------------------------------------------------------------------
  assign done_valid     = done_valid_q;
  assign done_ctx_id    = done_ctx_id_q;
  assign poly_fail_flag = 1'b0;
  assign k1_busy        = (state_q != K1_IDLE);

  assign mem_req_valid = req_vld_q;
  // ---------------------------------------------------------------------------
  // S2_12: Per-(Context, Slice) Registered Request Valids (SLV_CTX >= 2)
  //   req_cslice_q is assigned next to every req_slice_vld_q assignment with the
  //   context ctx_id_q will hold after the same edge (ctx_id_nxt), so
  //   mem_slice_vld[c*4 +: 4] == req_slice_vld_q & (mem_ctx_id == c) every cycle and
  //   ctx_mem_pool's per-context arbiters need no ctx_id compare.
  // ---------------------------------------------------------------------------
  function automatic logic [SLV_CTX*4-1:0] slv_split(input logic [3:0] sv, input logic [CTX_W-1:0] cx);
    logic [SLV_CTX*4-1:0] r;
    r = '0;
    for (int c = 0; c < SLV_CTX; c++) begin
      if ((SLV_CTX == 1) || (int'(cx) == c)) r[c*4 +: 4] = sv;
    end
    return r;
  endfunction

  logic [CTX_W-1:0]     ctx_id_nxt;
  /* verilator lint_off UNUSED */
`ifdef SYNTHESIS
  (* max_fanout = 16 *)
`endif
  logic [SLV_CTX*4-1:0] req_cslice_q;
  /* verilator lint_on UNUSED */
  assign ctx_id_nxt = (state_q == K1_IDLE) ? cmd_ctx_id : ctx_id_q;

  generate
    if (SLV_CTX == 1) begin : gen_slv_1ctx
      assign mem_slice_vld = req_slice_vld_q;
    end else begin : gen_slv_nctx
      assign mem_slice_vld = req_cslice_q;
`ifndef SYNTHESIS
      always_ff @(posedge clk_sys) begin
        if (rst_n) begin
          for (int c = 0; c < SLV_CTX; c++) begin
            if (req_cslice_q[c*4 +: 4] != ((int'(mem_ctx_id) == c) ? req_slice_vld_q : 4'd0)) begin
              $fatal(1, "hash_keccak1: per-context slice valid diverged (ctx %0d)", c);
            end
          end
        end
      end
`endif
    end
  endgenerate

  assign mem_we        = req_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = req_bank_q;
  assign mem_poly_idx  = req_poly_q;
  assign mem_word_idx  = req_word_q;
  assign mem_wdata     = wr_buf_data_q;

  always_comb begin
    cmd_ready     = (state_q == K1_IDLE);

    sp_in_valid   = 1'b0;
    sp_in_data    = 64'd0;
    sp_in_keep    = 8'h00;
    sp_in_last    = 1'b0;
    sp_out_ready  = 1'b0;

    case (state_q)
      K1_ABS_A: begin
        sp_in_valid   = !sp_start_q && (rd_fifo_cnt_q != 3'd0);
        sp_in_data    = rd_fifo[rd_rd_ptr_q][63:0];
        sp_in_keep    = 8'hFF;
        sp_in_last    = (op_q == K1_OP_SAMPLE_IN_BALL) &&
                        (rd_sent_cnt_q == {5'd0, a_words_m1_q});
      end

      K1_ABS_NONCE: begin
        sp_in_valid = 1'b1;
        sp_in_data  = (op_q == K1_OP_SEED_EXPAND)
                      ? {48'd0, 4'd0, l_target_q, 4'd0, k_target_q}
                      : {48'd0, nonce_q};
        sp_in_keep  = 8'h03;
        sp_in_last  = 1'b1;
      end

      K1_ABS_W1: begin
        sp_in_valid   = (rd_fifo_cnt_q != 3'd0);
        sp_in_data    = rd_fifo[rd_rd_ptr_q][63:0];
        sp_in_keep    = (sec_lvl_q == LVL_44) ? 8'h3F : 8'h0F;
        sp_in_last    = (rd_sent_cnt_q == w1_words_m1_q);
      end

      K1_ABS_T1: begin
        sp_in_valid   = (rd_fifo_cnt_q != 3'd0);
        sp_in_data    = t1_hi_beat_q ? {48'd0, rd_fifo[rd_rd_ptr_q][79:64]}
                                     : rd_fifo[rd_rd_ptr_q][63:0];
        sp_in_keep    = t1_hi_beat_q ? 8'h03 : 8'hFF;
        sp_in_last    = t1_hi_beat_q && (rd_sent_cnt_q == w1_words_m1_q);
      end

      K1_ABS_RND: begin
        sp_in_valid   = (rd_fifo_cnt_q != 3'd0);
        sp_in_data    = rd_fifo[rd_rd_ptr_q][63:0];
        sp_in_keep    = 8'hFF;
        sp_in_last    = 1'b0;
      end

      K1_ABS_MU: begin
        sp_in_valid   = (rd_fifo_cnt_q != 3'd0);
        sp_in_data    = rd_fifo[rd_rd_ptr_q][63:0];
        sp_in_keep    = 8'hFF;
        sp_in_last    = (rd_sent_cnt_q == 9'd7);
      end

      K1_C_TILDE_SQUEEZE: begin
        sp_out_ready  = !req_vld_q && !wr_fin_q;
      end

      K1_REJ_BOUNDED: begin
        sp_out_ready  = (rb_byte_cnt_q <= 5'd6) && (coeff_cnt_q < 9'd256);
      end

      K1_EXPAND_MASK: begin
        sp_out_ready  = (byte_cnt_q < mask_word_bytes_q) && !wr_fin_q;
      end

      K1_BALL_SQUEEZE: begin
        sp_out_ready = (!ball_got_signs_q || !ball_word_valid_q) && (ball_swap_phase_q == 2'd0);
      end

      default: begin
      end
    endcase
  end

  // ---------------------------------------------------------------------------
  // Sequential FSM (sync reset on control/valid/pointers; unreset datapath)
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state_q           <= K1_IDLE;
      done_valid_q      <= 1'b0;
      sp_start_q        <= 1'b0;
      rd_wr_ptr_q       <= 2'd0;
      rd_rd_ptr_q       <= 2'd0;
      rd_fifo_cnt_q     <= 3'd0;
      rd_inflight_q     <= 3'd0;
      rd_req_cnt_q      <= 9'd0;
      rd_sent_cnt_q     <= 9'd0;
      rd_more_req_q     <= 1'b0;
      w1_req_poly_q     <= 4'd0;
      w1_req_word_q     <= 5'd0;
      t1_hi_beat_q      <= 1'b0;
      byte_cnt_q        <= 5'd0;
      rb_byte_cnt_q     <= 5'd0;
      rb_has_ge2_q      <= 1'b0;
      rb_has_ge1_q      <= 1'b0;
      wbuf_cnt_q        <= 4'd0;
      coeff_cnt_q       <= 9'd0;
      rb_cap_ge_q       <= 4'b1111;
      wr_word_idx_q     <= 5'd0;
      req_vld_q         <= 1'b0;
      req_slice_vld_q   <= 4'd0;
      req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
      req_we_q          <= 1'b0;
      wr_fin_q          <= 1'b0;
      ball_got_signs_q  <= 1'b0;
      ball_byte_idx_q   <= 3'd0;
      ball_word_valid_q <= 1'b0;
      ball_i_q          <= 8'd0;
      ball_swap_phase_q <= 2'd0;
      ball_clr_idx_q    <= 5'd0;
    end else begin
      done_valid_q <= 1'b0;
      sp_start_q   <= 1'b0;

      if (req_vld_q && mem_req_ready) begin
        req_vld_q       <= 1'b0;
        req_slice_vld_q <= 4'd0;
        req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
      end

      case (state_q)
        K1_IDLE: begin
          rd_more_req_q <= 1'b0;
          if (cmd_valid) begin
            state_q <= K1_DISPATCH;
          end
        end

        K1_DISPATCH: begin
          sp_start_q      <= 1'b1;
          rd_wr_ptr_q     <= 2'd0;
          rd_rd_ptr_q     <= 2'd0;
          rd_fifo_cnt_q   <= 3'd0;
          rd_inflight_q   <= 3'd0;
          rd_req_cnt_q    <= 9'd0;
          rd_sent_cnt_q   <= 9'd0;
          w1_req_poly_q   <= 4'd0;
          w1_req_word_q   <= 5'd0;
          t1_hi_beat_q    <= 1'b0;
          byte_cnt_q      <= 5'd0;
          rb_byte_cnt_q   <= 5'd0;
          rb_has_ge2_q    <= 1'b0;
          rb_has_ge1_q    <= 1'b0;
          wbuf_cnt_q      <= 4'd0;
          coeff_cnt_q     <= 9'd0;
          rb_cap_ge_q     <= 4'b1111;
          wr_word_idx_q   <= 5'd0;
          req_vld_q       <= 1'b0;
          req_slice_vld_q <= 4'd0;
          req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
          wr_fin_q        <= 1'b0;

          if (op_q == K1_OP_SAMPLE_IN_BALL) begin
            ball_got_signs_q  <= 1'b0;
            ball_word_valid_q <= 1'b0;
            ball_swap_phase_q <= 2'd0;
            ball_clr_idx_q    <= 5'd0;
            rd_more_req_q     <= 1'b0;
            case (sec_lvl_q)
              LVL_44:  ball_i_q <= 8'd217;
              LVL_65:  ball_i_q <= 8'd207;
              default: ball_i_q <= 8'd196;
            endcase
            state_q <= K1_BALL_CLR;
          end else begin
            rd_more_req_q <= 1'b1;
            state_q       <= K1_ABS_A;
          end
        end

        K1_BALL_CLR: begin
          if (ball_clr_idx_q == 5'd31) begin
            rd_more_req_q <= 1'b1;
            state_q       <= K1_ABS_A;
          end else begin
            ball_clr_idx_q <= ball_clr_idx_q + 5'd1;
          end
        end

        K1_ABS_A: begin
          if (rd_req_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(src_a_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(src_a_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b0;
            rd_req_cnt_q    <= rd_req_cnt_q + 9'd1;
            if (rd_req_cnt_q == {5'd0, a_words_m1_q}) begin
              rd_more_req_q <= 1'b0;
            end
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 9'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);

          if (rd_pop && (rd_sent_cnt_q == {5'd0, a_words_m1_q})) begin
            if (op_q == K1_OP_C_TILDE) begin
              rd_wr_ptr_q   <= 2'd0;
              rd_rd_ptr_q   <= 2'd0;
              rd_fifo_cnt_q <= 3'd0;
              rd_inflight_q <= 3'd0;
              rd_req_cnt_q  <= 9'd0;
              rd_sent_cnt_q <= 9'd0;
              rd_more_req_q <= 1'b1;
              w1_req_poly_q <= 4'd0;
              w1_req_word_q <= 5'd0;
              state_q       <= K1_ABS_W1;
            end else if (op_q == K1_OP_HASH_TR) begin
              rd_wr_ptr_q   <= 2'd0;
              rd_rd_ptr_q   <= 2'd0;
              rd_fifo_cnt_q <= 3'd0;
              rd_inflight_q <= 3'd0;
              rd_req_cnt_q  <= 9'd0;
              rd_sent_cnt_q <= 9'd0;
              rd_more_req_q <= 1'b1;
              w1_req_poly_q <= 4'd0;
              w1_req_word_q <= 5'd0;
              t1_hi_beat_q  <= 1'b0;
              state_q       <= K1_ABS_T1;
            end else if (op_q == K1_OP_RHO_PP) begin
              rd_wr_ptr_q   <= 2'd0;
              rd_rd_ptr_q   <= 2'd0;
              rd_fifo_cnt_q <= 3'd0;
              rd_inflight_q <= 3'd0;
              rd_req_cnt_q  <= 9'd0;
              rd_sent_cnt_q <= 9'd0;
              rd_more_req_q <= 1'b1;
              state_q       <= K1_ABS_RND;
            end else if (op_q == K1_OP_SAMPLE_IN_BALL) begin
              state_q <= K1_BALL_SQUEEZE;
            end else begin
              state_q <= K1_ABS_NONCE;
            end
          end
        end

        K1_ABS_NONCE: begin
          if (sp_in_ready) begin
            if (op_q == K1_OP_REJ_BOUNDED) begin
              state_q <= K1_REJ_BOUNDED;
            end else if (op_q == K1_OP_SEED_EXPAND) begin
              wr_word_idx_q <= 5'd0;
              state_q       <= K1_C_TILDE_SQUEEZE;
            end else begin
              state_q <= K1_EXPAND_MASK;
            end
          end
        end

        K1_ABS_W1: begin
          if (rd_req_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(src_b_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(src_b_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b0;
            rd_req_cnt_q    <= rd_req_cnt_q + 9'd1;
            if (rd_req_cnt_q == w1_words_m1_q) begin
              rd_more_req_q <= 1'b0;
            end
            if (w1_req_word_q == 5'd31) begin
              w1_req_word_q <= 5'd0;
              if (w1_req_poly_q < k_target_q) begin
                w1_req_poly_q <= w1_req_poly_q + 4'd1;
              end
            end else begin
              w1_req_word_q <= w1_req_word_q + 5'd1;
            end
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 9'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);

          if (rd_pop && (rd_sent_cnt_q == w1_words_m1_q)) begin
            wr_word_idx_q <= 5'd0;
            state_q       <= K1_C_TILDE_SQUEEZE;
          end
        end

        K1_ABS_T1: begin
          if (rd_req_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(src_b_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(src_b_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b0;
            rd_req_cnt_q    <= rd_req_cnt_q + 9'd1;
            if (rd_req_cnt_q == w1_words_m1_q) begin
              rd_more_req_q <= 1'b0;
            end
            if (w1_req_word_q == 5'd31) begin
              w1_req_word_q <= 5'd0;
              if (w1_req_poly_q < k_target_q) begin
                w1_req_poly_q <= w1_req_poly_q + 4'd1;
              end
            end else begin
              w1_req_word_q <= w1_req_word_q + 5'd1;
            end
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if ((rd_fifo_cnt_q != 3'd0) && sp_in_ready) begin
            t1_hi_beat_q <= ~t1_hi_beat_q;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 9'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);

          if (rd_pop && (rd_sent_cnt_q == w1_words_m1_q)) begin
            wr_word_idx_q <= 5'd0;
            state_q       <= K1_C_TILDE_SQUEEZE;
          end
        end

        K1_ABS_RND: begin
          if (rd_req_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= 4'b1000;
            req_cslice_q <= slv_split(4'b1000, ctx_id_nxt);
            req_we_q        <= 1'b0;
            rd_req_cnt_q    <= rd_req_cnt_q + 9'd1;
            if (rd_req_cnt_q == 9'd3) begin
              rd_more_req_q <= 1'b0;
            end
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 9'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);

          if (rd_pop && (rd_sent_cnt_q == 9'd3)) begin
            rd_wr_ptr_q   <= 2'd0;
            rd_rd_ptr_q   <= 2'd0;
            rd_fifo_cnt_q <= 3'd0;
            rd_inflight_q <= 3'd0;
            rd_req_cnt_q  <= 9'd0;
            rd_sent_cnt_q <= 9'd0;
            rd_more_req_q <= 1'b1;
            state_q       <= K1_ABS_MU;
          end
        end

        K1_ABS_MU: begin
          if (rd_req_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(src_b_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(src_b_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b0;
            rd_req_cnt_q    <= rd_req_cnt_q + 9'd1;
            if (rd_req_cnt_q == 9'd7) begin
              rd_more_req_q <= 1'b0;
            end
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 9'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);

          if (rd_pop && (rd_sent_cnt_q == 9'd7)) begin
            wr_word_idx_q <= 5'd0;
            state_q       <= K1_C_TILDE_SQUEEZE;
          end
        end

        K1_C_TILDE_SQUEEZE: begin
          if (sp_out_valid && sp_out_ready) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(dst_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(dst_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b1;
            if (wr_word_idx_q == meta_squeeze_last_word) begin
              wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx_q <= wr_word_idx_q + 5'd1;
            end
          end

          if (wr_fin_q && !req_vld_q) begin
            wr_fin_q     <= 1'b0;
            done_valid_q <= 1'b1;
            state_q      <= K1_IDLE;
          end
        end

        K1_REJ_BOUNDED: begin
          byte_cnt_q    <= rb_cnt_next;
          rb_byte_cnt_q <= rb_cnt_next;
          rb_has_ge2_q  <= |rb_cnt_next[4:1];
          rb_has_ge1_q  <= |rb_cnt_next;

          wbuf_cnt_q  <= rb_cand_ge[4] ? wb_p4 :
                         rb_cand_ge[3] ? wb_p3 :
                         rb_cand_ge[2] ? wb_p2 :
                         rb_cand_ge[1] ? wb_p1 : rb_wbuf_cnt_post_pop;
          coeff_cnt_q <= rb_cand_ge[4] ? cc_p4 :
                         rb_cand_ge[3] ? cc_p3 :
                         rb_cand_ge[2] ? cc_p2 :
                         rb_cand_ge[1] ? cc_p1 : coeff_cnt_q;
          begin
            logic [2:0] rb_eff_raw;
            logic [3:0] rem_lo4;
            rb_eff_raw = rb_go_w ? rb_raw_cnt_w : 3'd0;
            rem_lo4    = {1'b0, coeff_cnt_q[2:0]} + {1'b0, rb_eff_raw};
            if (coeff_cnt_q[8]) begin
              rb_cap_ge_q[1] <= 1'b0;
              rb_cap_ge_q[2] <= 1'b0;
              rb_cap_ge_q[3] <= 1'b0;
              rb_cap_ge_q[4] <= 1'b0;
            end else if (&coeff_cnt_q[7:3]) begin
              rb_cap_ge_q[1] <= !rem_lo4[3];
              rb_cap_ge_q[2] <= (rem_lo4 <= 4'd6);
              rb_cap_ge_q[3] <= (rem_lo4 <= 4'd5);
              rb_cap_ge_q[4] <= (rem_lo4 <= 4'd4);
            end else begin
              rb_cap_ge_q[1] <= 1'b1;
              rb_cap_ge_q[2] <= 1'b1;
              rb_cap_ge_q[3] <= 1'b1;
              rb_cap_ge_q[4] <= 1'b1;
            end
          end

          if (rb_mem_wr_ack) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(dst_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(dst_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b1;
            if (wr_word_idx_q == 5'd31) begin
              wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx_q <= wr_word_idx_q + 5'd1;
            end
          end

          if (wr_fin_q && !req_vld_q) begin
            wr_fin_q     <= 1'b0;
            done_valid_q <= 1'b1;
            state_q      <= K1_IDLE;
          end
        end

        K1_EXPAND_MASK: begin
          if (sp_out_valid && sp_out_ready) begin
            byte_cnt_q <= byte_cnt_q + 5'd8;
          end else if ((byte_cnt_q >= mask_word_bytes_q) && !req_vld_q && !wr_fin_q) begin
            byte_cnt_q      <= byte_cnt_q - mask_word_bytes_q;
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(dst_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(dst_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b1;
            if (wr_word_idx_q == 5'd31) begin
              wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx_q <= wr_word_idx_q + 5'd1;
            end
          end

          if (wr_fin_q && !req_vld_q) begin
            wr_fin_q     <= 1'b0;
            done_valid_q <= 1'b1;
            state_q      <= K1_IDLE;
          end
        end

        K1_BALL_SQUEEZE: begin
          if (!ball_got_signs_q) begin
            if (sp_out_valid) begin
              ball_got_signs_q <= 1'b1;
            end
          end else if (!ball_word_valid_q) begin
            if (sp_out_valid) begin
              ball_byte_idx_q   <= 3'd0;
              ball_word_valid_q <= 1'b1;
            end
          end else if (ball_swap_phase_q == 2'd0) begin
            if (ball_j_comb < ball_i_q) begin
              ball_swap_phase_q <= 2'd1;
            end else if (ball_j_comb == ball_i_q) begin
              if (ball_i_q == 8'd255) begin
                ball_word_valid_q <= 1'b0;
                wr_word_idx_q     <= 5'd0;
                state_q           <= K1_BALL_WRITE;
              end else begin
                ball_i_q <= ball_i_q + 8'd1;
                if (ball_byte_idx_q == 3'd7) begin
                  ball_word_valid_q <= 1'b0;
                end else begin
                  ball_byte_idx_q <= ball_byte_idx_q + 3'd1;
                end
              end
            end else begin
              if (ball_byte_idx_q == 3'd7) begin
                ball_word_valid_q <= 1'b0;
              end else begin
                ball_byte_idx_q <= ball_byte_idx_q + 3'd1;
              end
            end
          end else if (ball_swap_phase_q == 2'd1) begin
            ball_swap_phase_q <= 2'd2;
          end else begin
            ball_swap_phase_q <= 2'd0;
            if (ball_i_q == 8'd255) begin
              ball_word_valid_q <= 1'b0;
              wr_word_idx_q     <= 5'd0;
              state_q           <= K1_BALL_WRITE;
            end else begin
              ball_i_q <= ball_i_q + 8'd1;
              if (ball_byte_idx_q == 3'd7) begin
                ball_word_valid_q <= 1'b0;
              end else begin
                ball_byte_idx_q <= ball_byte_idx_q + 3'd1;
              end
            end
          end
        end

        K1_BALL_WRITE: begin
          if (!req_vld_q && !wr_fin_q) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= k1_bank_slice4(dst_bank_q);
            req_cslice_q <= slv_split(k1_bank_slice4(dst_bank_q), ctx_id_nxt);
            req_we_q        <= 1'b1;
            if (wr_word_idx_q == 5'd31) begin
              wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx_q <= wr_word_idx_q + 5'd1;
            end
          end

          if (wr_fin_q && !req_vld_q) begin
            wr_fin_q     <= 1'b0;
            done_valid_q <= 1'b1;
            state_q      <= K1_IDLE;
          end
        end

        default: begin
          state_q <= K1_IDLE;
        end
      endcase
    end
  end

  // Datapath buffers, descriptors & BRAM/bus address/data registers (unreset)
  always_ff @(posedge clk_sys) begin
    case (state_q)
      K1_IDLE: begin
        ctx_id_q          <= cmd_ctx_id;
        op_q              <= cmd_engine_op;
        sec_lvl_q         <= cmd_sec_lvl;
        is_lvl44_q        <= (cmd_sec_lvl == LVL_44);
        is_eta4_q         <= (cmd_sec_lvl == LVL_65);
        mask_word_bytes_q <= (cmd_sec_lvl == LVL_44) ? 5'd18 : 5'd20;
        src_a_bank_q      <= cmd_src_a_bank;
        src_a_poly_q      <= cmd_src_a_poly;
        src_b_bank_q      <= cmd_src_b_bank;
        src_b_poly_q      <= cmd_src_b_poly;
        dst_bank_q        <= cmd_dst_bank;
        dst_poly_q        <= cmd_dst_poly;
        nonce_q           <= cmd_nonce;
        case (cmd_sec_lvl)
          LVL_44: begin
            k_target_q    <= 4'd4;
            l_target_q    <= 4'd4;
            w1_words_m1_q <= 9'd127;
          end
          LVL_65: begin
            k_target_q    <= 4'd6;
            l_target_q    <= 4'd5;
            w1_words_m1_q <= 9'd191;
          end
          default: begin
            k_target_q    <= 4'd8;
            l_target_q    <= 4'd7;
            w1_words_m1_q <= 9'd255;
          end
        endcase
        if (cmd_engine_op == K1_OP_SAMPLE_IN_BALL) begin
          case (cmd_sec_lvl)
            LVL_44:  a_words_m1_q <= 4'd3;
            LVL_65:  a_words_m1_q <= 4'd5;
            default: a_words_m1_q <= 4'd7;
          endcase
        end else if ((cmd_engine_op == K1_OP_SEED_EXPAND) ||
                     (cmd_engine_op == K1_OP_HASH_TR)     ||
                     (cmd_engine_op == K1_OP_RHO_PP)) begin
          a_words_m1_q <= 4'd3;
        end else begin
          a_words_m1_q <= 4'd7;
        end
      end

      K1_DISPATCH: begin
        bit_buf_q <= 192'd0;
        for (int i = 0; i < 12; i++) begin
          wbuf_q[i] <= 4'd0;
        end
      end

      K1_ABS_A: begin
        if (rd_req_ack) begin
          req_bank_q <= src_a_bank_q;
          req_poly_q <= src_a_poly_q;
          req_word_q <= rd_req_cnt_q[4:0];
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= {16'd0, mem_rdata[63:0]};
        end
        if (rd_pop && (rd_sent_cnt_q == {5'd0, a_words_m1_q}) &&
            ((op_q == K1_OP_C_TILDE) || (op_q == K1_OP_HASH_TR))) begin
          cur_w1_poly_q <= src_b_poly_q;
        end
      end

      K1_ABS_W1: begin
        if (rd_req_ack) begin
          req_bank_q <= src_b_bank_q;
          req_poly_q <= cur_w1_poly_q;
          req_word_q <= w1_req_word_q;
          if (w1_req_word_q == 5'd31) begin
            cur_w1_poly_q <= cur_w1_poly_q + 6'd1;
          end
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= {16'd0, w1_packed_rdata};
        end
      end

      K1_ABS_T1: begin
        if (rd_req_ack) begin
          req_bank_q <= src_b_bank_q;
          req_poly_q <= cur_w1_poly_q;
          req_word_q <= w1_req_word_q;
          if (w1_req_word_q == 5'd31) begin
            cur_w1_poly_q <= cur_w1_poly_q + 6'd1;
          end
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= t1_packed_rdata;
        end
      end

      K1_ABS_RND: begin
        if (rd_req_ack) begin
          req_bank_q <= BANK_META;
          req_poly_q <= 6'd7;
          req_word_q <= rd_req_cnt_q[4:0];
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= {16'd0, mem_rdata[63:0]};
        end
      end

      K1_ABS_MU: begin
        if (rd_req_ack) begin
          req_bank_q <= src_b_bank_q;
          req_poly_q <= src_b_poly_q;
          req_word_q <= rd_req_cnt_q[4:0];
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= {16'd0, mem_rdata[63:0]};
        end
      end

      K1_C_TILDE_SQUEEZE: begin
        if (sp_out_valid && sp_out_ready) begin
          req_bank_q    <= dst_bank_q;
          wr_buf_data_q <= {{(WORD_W-64){1'b0}}, sp_out_data};
          if (op_q == K1_OP_SEED_EXPAND) begin
            if (wr_word_idx_q < 5'd4) begin
              req_poly_q <= dst_poly_q;
              req_word_q <= wr_word_idx_q;
            end else if (wr_word_idx_q < 5'd12) begin
              req_poly_q <= 6'd1; // META_RHOP_POLY
              req_word_q <= wr_word_idx_q - 5'd4;
            end else begin
              req_poly_q <= 6'd4; // META_K_POLY
              req_word_q <= wr_word_idx_q - 5'd12;
            end
          end else begin
            req_poly_q <= dst_poly_q;
            req_word_q <= wr_word_idx_q;
          end
        end
        if (wr_fin_q && !req_vld_q) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      K1_REJ_BOUNDED: begin
        bit_buf_q <= {80'd0, rb_buf_next};
        for (int j = 0; j < 12; j++) begin
          logic       take_cand_j;
          logic [1:0] wr_sel_j;
          take_cand_j = (rb_wbuf_cnt_post_pop == j[3:0]) && rb_cand_ge[1];
          if (j >= 1) take_cand_j = take_cand_j || ((rb_wbuf_cnt_post_pop == (j[3:0] - 4'd1)) && rb_cand_ge[2]);
          if (j >= 2) take_cand_j = take_cand_j || ((rb_wbuf_cnt_post_pop == (j[3:0] - 4'd2)) && rb_cand_ge[3]);
          if (j >= 3) take_cand_j = take_cand_j || ((rb_wbuf_cnt_post_pop == (j[3:0] - 4'd3)) && rb_cand_ge[4]);
          wr_sel_j = j[1:0] - wbuf_cnt_q[1:0];
          if (take_cand_j) begin
            wbuf_q[j] <= rb_cand[wr_sel_j];
          end else begin
            wbuf_q[j] <= rb_wbuf_post_pop[j];
          end
        end

        if (rb_mem_wr_ack) begin
          for (int ln = 0; ln < 8; ln++) begin
            wr_buf_data_q[ln*23 +: 23] <= bounded_code_to_coeff(wbuf_q[ln]);
          end
          req_bank_q <= dst_bank_q;
          req_poly_q <= dst_poly_q;
          req_word_q <= wr_word_idx_q;
        end

        if (wr_fin_q && !req_vld_q) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      K1_EXPAND_MASK: begin
        if (sp_out_valid && sp_out_ready) begin
          for (int ch = 0; ch < 12; ch++) begin
            if ((ch[3:0] >= byte_cnt_q[4:1]) && (ch[3:0] < (byte_cnt_q[4:1] + 4'd4))) begin
              logic [1:0] sp_ch_sel;
              sp_ch_sel = ch[1:0] - byte_cnt_q[2:1];
              bit_buf_q[ch*16 +: 16] <= sp_out_data[sp_ch_sel*16 +: 16];
            end
          end
        end else if ((byte_cnt_q >= mask_word_bytes_q) && !req_vld_q && !wr_fin_q) begin
          bit_buf_q     <= is_lvl44_q ? {144'd0, bit_buf_q[191:144]}
                                      : {160'd0, bit_buf_q[191:160]};
          req_bank_q    <= dst_bank_q;
          wr_buf_data_q <= mask_wdata;
          req_poly_q    <= dst_poly_q;
          req_word_q    <= wr_word_idx_q;
        end

        if (wr_fin_q && !req_vld_q) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      K1_BALL_SQUEEZE: begin
        if (!ball_got_signs_q) begin
          if (sp_out_valid) begin
            ball_signs_q <= sp_out_data;
          end
        end else if (!ball_word_valid_q) begin
          if (sp_out_valid) begin
            ball_word_q <= sp_out_data;
          end
        end else if (ball_swap_phase_q == 2'd0) begin
          if (ball_j_comb < ball_i_q) begin
            ball_saved_val_q <= ball_j_rdata;
            ball_swap_j_q    <= ball_j_comb;
          end else if (ball_j_comb == ball_i_q) begin
            ball_signs_q <= {1'b0, ball_signs_q[63:1]};
            if ((ball_i_q != 8'd255) && (ball_byte_idx_q != 3'd7)) begin
              ball_word_q <= {8'd0, ball_word_q[63:8]};
            end
          end else begin
            if (ball_byte_idx_q != 3'd7) begin
              ball_word_q <= {8'd0, ball_word_q[63:8]};
            end
          end
        end else if (ball_swap_phase_q != 2'd1) begin
          ball_signs_q <= {1'b0, ball_signs_q[63:1]};
          if ((ball_i_q != 8'd255) && (ball_byte_idx_q != 3'd7)) begin
            ball_word_q <= {8'd0, ball_word_q[63:8]};
          end
        end
      end

      K1_BALL_WRITE: begin
        if (!req_vld_q && !wr_fin_q) begin
          req_bank_q    <= dst_bank_q;
          wr_buf_data_q <= ball_wdata;
          req_poly_q    <= dst_poly_q;
          req_word_q    <= wr_word_idx_q;
        end
        if (wr_fin_q && !req_vld_q) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      default: begin
      end
    endcase
  end

endmodule : hash_keccak1
