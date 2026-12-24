// =============================================================================
// File        : rtl/hash/rej_ntt_poly.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : FIPS 204 Algorithm 30 RejNTTPoly Engine (Keccak-0 Client).
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - Reads 32B rho from poly_mem_if (src_a_bank, src_a_poly, words 0..3),
//                 appends 2-byte nonce {row_i[7:0], col_j[7:0]} (little-endian
//                 cmd_nonce[15:0]: byte 0 = j, byte 1 = i), runs SHAKE128,
//                 performs 2-sample/cycle rejection sampling mod q = 8380417,
//                 and writes 256 coefficients (32 x 184-bit words) to
//                 (dst_bank, dst_poly).
//               - 0 DSP48E1, 0 BRAM36.
// =============================================================================

module rej_ntt_poly #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

  // Compute Command / Done Bus (exec_cmd_if-compatible + 16-bit nonce)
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
  input  logic [15:0]         cmd_nonce,      // {row_i[7:0], col_j[7:0]}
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
  output logic                nxt_mem_req_valid,
  output logic [3:0]          nxt_mem_slice_vld,
  output logic [CTX_W-1:0]    nxt_mem_ctx_id,   // ctx_id_q next-state (S2_12)

  // Shared Keccak-0 Sponge Interface
  output logic                sp_start,
  output logic                sp_mode_shake256,
  output logic                sp_in_valid,
  input  logic                sp_in_ready,
  output logic [63:0]         sp_in_data,
  output logic [7:0]          sp_in_keep,
  output logic                sp_in_last,
  input  logic                sp_out_valid,
  output logic                sp_out_ready,
  input  logic [63:0]         sp_out_data,

  // Status
  output logic                rej_busy
);

  import mcsa_pkg::*;

  /* verilator lint_off UNUSED */
  logic _unused_inputs;
  assign _unused_inputs = &{1'b0, cmd_engine_op, cmd_sec_lvl, cmd_src_b_bank,
                            cmd_src_b_poly, mem_rdata[WORD_W-1:64]};
  /* verilator lint_on UNUSED */

  typedef enum logic [1:0] {
    RN_IDLE      = 2'd0,
    RN_ABS_RHO   = 2'd1,
    RN_ABS_NONCE = 2'd2,
    RN_SAMPLE    = 2'd3
  } rn_state_e;

  rn_state_e state_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic      in_sample_state_q;

  // Latched job descriptors
  logic [CTX_W-1:0] ctx_id_q;
  logic [3:0]       src_bank_q;
  logic [5:0]       src_poly_q;
  logic [3:0]       dst_bank_q;
  logic [5:0]       dst_poly_q;
  logic [15:0]      nonce_q;

  // Completion pulse registers
  logic             done_valid_q;
  logic [CTX_W-1:0] done_ctx_id_q;
  logic             sp_start_q;

  // rho read FIFO (4 x 64-bit) to absorb 2-cycle BRAM read latency
  logic [63:0]      rd_fifo [0:3];
  logic [1:0]       rd_wr_ptr_q;
  logic [1:0]       rd_rd_ptr_q;
  logic [2:0]       rd_fifo_cnt_q;
  logic [2:0]       rd_inflight_q;
  logic [2:0]       rd_req_idx_q;
  logic [2:0]       rd_sent_cnt_q;

  // Squeeze byte buffer (13 bytes = 104 bits)
  logic [103:0]     sbuf_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [3:0]       sbuf_bytes_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic             rn_ge3_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic             rn_ge6_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic             rn_need_one_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic             rn_coeff_done_q;

  // Output coefficient staging buffer (10 x 23-bit; wbuf_cnt_post_pop <= 7 when pushing) & 1-word R/W holding reg
  logic [22:0]      wbuf_q [0:9];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [3:0]       wbuf_cnt_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [8:0]       coeff_cnt_q;
  logic [4:0]       wr_word_idx_q;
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

  // Control wires
  logic rd_issue_req;
  logic rd_req_ack;
  logic rd_push;
  logic rd_pop;

  assign rd_issue_req = (state_q == RN_ABS_RHO) &&
                        (rd_req_idx_q < 3'd4) &&
                        ((rd_fifo_cnt_q + rd_inflight_q) < 3'd4);
  assign rd_req_ack   = rd_issue_req && !req_vld_q;
  assign rd_push      = (state_q == RN_ABS_RHO) && mem_rvalid;
  assign rd_pop       = (state_q == RN_ABS_RHO) && (rd_fifo_cnt_q != 3'd0) &&
                        !sp_start_q && sp_in_ready;

  // Sample extraction & writeback wires
  logic        wbuf_can_consume;
  logic        mem_wr_ack;
  logic        need_one;
  logic [3:0]  consume_bytes;
  logic [22:0] cand0;
  logic [22:0] cand1;
  logic        accept0;
  logic        accept1;
  logic [1:0]  accept_n;
  logic        sp_word_accept;
  logic [3:0]  rem_bytes;
  logic [103:0] sbuf_shifted;
  logic [103:0] sbuf_next;
  logic [3:0]  sbuf_bytes_next;
  logic [22:0] wbuf_post_pop [0:9];
  logic [3:0]  wbuf_cnt_post_pop;

  assign done_valid       = done_valid_q;
  assign done_ctx_id      = done_ctx_id_q;
  assign poly_fail_flag   = 1'b0;
  assign sp_start         = sp_start_q;
  assign sp_mode_shake256 = 1'b0;
  assign rej_busy         = (state_q != RN_IDLE);

  function automatic logic [3:0] rn_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

  logic       nxt_req_vld;
  logic [3:0] nxt_req_slice_vld;

  always_comb begin
    nxt_req_vld       = 1'b0;
    nxt_req_slice_vld = 4'd0;
    if (!req_vld_q) begin
      if (in_sample_state_q) begin
        if ((wbuf_cnt_q >= 4'd8) && !wr_fin_q) begin
          nxt_req_vld       = 1'b1;
          nxt_req_slice_vld = rn_bank_slice4(dst_bank_q);
        end
      end else if (state_q == RN_ABS_RHO) begin
        if (rd_issue_req) begin
          nxt_req_vld       = 1'b1;
          nxt_req_slice_vld = rn_bank_slice4(src_bank_q);
        end
      end
    end
  end

  assign mem_req_valid     = req_vld_q;
  assign mem_slice_vld     = req_slice_vld_q;
  assign nxt_mem_req_valid = nxt_req_vld;
  assign nxt_mem_slice_vld = nxt_req_slice_vld;
  assign nxt_mem_ctx_id    = ((state_q == RN_IDLE) && cmd_valid) ? cmd_ctx_id : ctx_id_q;
  assign mem_we        = req_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = req_bank_q;
  assign mem_poly_idx  = req_poly_q;
  assign mem_word_idx  = req_word_q;
  assign mem_wdata     = wr_buf_data_q;

  always_comb begin
    cmd_ready     = (state_q == RN_IDLE);

    sp_in_valid   = 1'b0;
    sp_in_data    = 64'd0;
    sp_in_keep    = 8'h00;
    sp_in_last    = 1'b0;
    sp_out_ready  = 1'b0;

    if (state_q == RN_ABS_RHO) begin
      sp_in_valid   = !sp_start_q && (rd_fifo_cnt_q != 3'd0);
      sp_in_data    = rd_fifo[rd_rd_ptr_q];
      sp_in_keep    = 8'hFF;
      sp_in_last    = 1'b0;
    end else if (state_q == RN_ABS_NONCE) begin
      sp_in_valid   = 1'b1;
      sp_in_data    = {48'd0, nonce_q};
      sp_in_keep    = 8'h03;
      sp_in_last    = 1'b1;
    end else if (in_sample_state_q) begin
      sp_out_ready  = (sbuf_bytes_q <= 4'd5) && !rn_coeff_done_q;
    end
  end

  always_comb begin
    wbuf_can_consume = (wbuf_cnt_q < 4'd8) || (!req_vld_q && !wr_fin_q);
    mem_wr_ack       = in_sample_state_q && (wbuf_cnt_q >= 4'd8) &&
                       !req_vld_q && !wr_fin_q;
    sp_word_accept   = in_sample_state_q && sp_out_valid && sp_out_ready;
    need_one         = rn_need_one_q;

    consume_bytes = 4'd0;
    cand0         = 23'd0;
    cand1         = 23'd0;
    accept0       = 1'b0;
    accept1       = 1'b0;

    if (in_sample_state_q && wbuf_can_consume && !rn_coeff_done_q) begin
      if (rn_ge6_q && !need_one) begin
        consume_bytes = 4'd6;
        cand0         = sbuf_q[22:0];
        cand1         = sbuf_q[46:24];
        accept0       = (cand0 < Q_MOD);
        accept1       = (cand1 < Q_MOD);
      end else if (rn_ge3_q) begin
        consume_bytes = 4'd3;
        cand0         = sbuf_q[22:0];
        accept0       = (cand0 < Q_MOD);
      end
    end

    accept_n = (accept0 ? 2'd1 : 2'd0) + (accept1 ? 2'd1 : 2'd0);

    rem_bytes    = sbuf_bytes_q - consume_bytes;
    case (consume_bytes[2:1])
      2'd3:    sbuf_shifted = {48'd0, sbuf_q[103:48]};
      2'd1:    sbuf_shifted = {24'd0, sbuf_q[103:24]};
      default: sbuf_shifted = sbuf_q;
    endcase
    if (sp_word_accept) begin
      // sp_out_ready guarantees sbuf_bytes_q <= 5, so rem_bytes is always 0..5
      case (rem_bytes[2:0])
        3'd0:    sbuf_next = {40'd0, sp_out_data};
        3'd1:    sbuf_next = sbuf_shifted | {32'd0, sp_out_data,  8'd0};
        3'd2:    sbuf_next = sbuf_shifted | {24'd0, sp_out_data, 16'd0};
        3'd3:    sbuf_next = sbuf_shifted | {16'd0, sp_out_data, 24'd0};
        3'd4:    sbuf_next = sbuf_shifted | { 8'd0, sp_out_data, 32'd0};
        default: sbuf_next = sbuf_shifted | {       sp_out_data, 40'd0};
      endcase
      sbuf_bytes_next = rem_bytes + 4'd8;
    end else begin
      sbuf_next       = sbuf_shifted;
      sbuf_bytes_next = rem_bytes;
    end

    if (mem_wr_ack) begin
      for (int i = 0; i < 2; i++) begin
        wbuf_post_pop[i] = wbuf_q[i + 8];
      end
      for (int i = 2; i < 10; i++) begin
        wbuf_post_pop[i] = 23'd0;
      end
      wbuf_cnt_post_pop = wbuf_cnt_q - 4'd8;
    end else begin
      for (int i = 0; i < 10; i++) begin
        wbuf_post_pop[i] = wbuf_q[i];
      end
      wbuf_cnt_post_pop = wbuf_cnt_q;
    end
  end

  // Control FSM, valid flags & pointers (synchronous reset only)
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state_q           <= RN_IDLE;
      in_sample_state_q <= 1'b0;
      done_valid_q      <= 1'b0;
      sp_start_q        <= 1'b0;
      rd_wr_ptr_q       <= 2'd0;
      rd_rd_ptr_q       <= 2'd0;
      rd_fifo_cnt_q     <= 3'd0;
      rd_inflight_q     <= 3'd0;
      rd_req_idx_q      <= 3'd0;
      rd_sent_cnt_q     <= 3'd0;
      sbuf_bytes_q      <= 4'd0;
      rn_ge3_q          <= 1'b0;
      rn_ge6_q          <= 1'b0;
      rn_need_one_q     <= 1'b0;
      rn_coeff_done_q   <= 1'b0;
      wbuf_cnt_q        <= 4'd0;
      coeff_cnt_q       <= 9'd0;
      wr_word_idx_q     <= 5'd0;
      req_vld_q         <= 1'b0;
      req_slice_vld_q   <= 4'd0;
      req_we_q          <= 1'b0;
      wr_fin_q          <= 1'b0;
    end else begin
      done_valid_q    <= 1'b0;
      sp_start_q      <= 1'b0;
      if (!req_vld_q || mem_req_ready) begin
        req_vld_q       <= nxt_req_vld;
        req_slice_vld_q <= nxt_req_slice_vld;
      end

      case (state_q)
        RN_IDLE: begin
          if (cmd_valid) begin
            sp_start_q    <= 1'b1;
            rd_wr_ptr_q   <= 2'd0;
            rd_rd_ptr_q   <= 2'd0;
            rd_fifo_cnt_q <= 3'd0;
            rd_inflight_q <= 3'd0;
            rd_req_idx_q  <= 3'd0;
            rd_sent_cnt_q <= 3'd0;
            state_q       <= RN_ABS_RHO;
          end
        end

        RN_ABS_RHO: begin
          if (rd_req_ack) begin
            req_we_q     <= 1'b0;
            rd_req_idx_q <= rd_req_idx_q + 3'd1;
          end
          rd_inflight_q <= rd_inflight_q +
                           (rd_req_ack ? 3'd1 : 3'd0) -
                           (rd_push    ? 3'd1 : 3'd0);
          if (rd_push) begin
            rd_wr_ptr_q <= rd_wr_ptr_q + 2'd1;
          end
          if (rd_pop) begin
            rd_rd_ptr_q   <= rd_rd_ptr_q + 2'd1;
            rd_sent_cnt_q <= rd_sent_cnt_q + 3'd1;
          end
          rd_fifo_cnt_q <= rd_fifo_cnt_q +
                           (rd_push ? 3'd1 : 3'd0) -
                           (rd_pop  ? 3'd1 : 3'd0);
          if (rd_pop && (rd_sent_cnt_q == 3'd3)) begin
            state_q <= RN_ABS_NONCE;
          end
        end

        RN_ABS_NONCE: begin
          if (sp_in_ready) begin
            sbuf_bytes_q      <= 4'd0;
            rn_ge3_q          <= 1'b0;
            rn_ge6_q          <= 1'b0;
            rn_need_one_q     <= 1'b0;
            rn_coeff_done_q   <= 1'b0;
            wbuf_cnt_q        <= 4'd0;
            coeff_cnt_q       <= 9'd0;
            wr_word_idx_q     <= 5'd0;
            wr_fin_q          <= 1'b0;
            in_sample_state_q <= 1'b1;
            state_q           <= RN_SAMPLE;
          end
        end

        RN_SAMPLE: begin
          logic [8:0] nxt_coeff_cnt;
          nxt_coeff_cnt   = coeff_cnt_q + {7'd0, accept_n};
          sbuf_bytes_q    <= sbuf_bytes_next;
          rn_ge3_q        <= (sbuf_bytes_next >= 4'd3);
          rn_ge6_q        <= (sbuf_bytes_next >= 4'd6);
          rn_need_one_q   <= (nxt_coeff_cnt == 9'd255);
          rn_coeff_done_q <= nxt_coeff_cnt[8];
          wbuf_cnt_q      <= wbuf_cnt_post_pop + {2'd0, accept_n};
          coeff_cnt_q     <= nxt_coeff_cnt;

          if (mem_wr_ack) begin
            req_we_q <= 1'b1;
            if (wr_word_idx_q == 5'd31) begin
              wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx_q <= wr_word_idx_q + 5'd1;
            end
          end

          if (wr_fin_q && !req_vld_q) begin
            wr_fin_q          <= 1'b0;
            done_valid_q      <= 1'b1;
            in_sample_state_q <= 1'b0;
            state_q           <= RN_IDLE;
          end
        end

        default: begin
          in_sample_state_q <= 1'b0;
          state_q           <= RN_IDLE;
        end
      endcase
    end
  end

  // Datapath buffers, descriptors & BRAM/bus address/data registers (unreset)
  always_ff @(posedge clk_sys) begin
    case (state_q)
      RN_IDLE: begin
        if (cmd_valid) begin
          ctx_id_q   <= cmd_ctx_id;
          src_bank_q <= cmd_src_a_bank;
          src_poly_q <= cmd_src_a_poly;
          dst_bank_q <= cmd_dst_bank;
          dst_poly_q <= cmd_dst_poly;
          nonce_q    <= cmd_nonce;
        end
      end

      RN_ABS_RHO: begin
        if (rd_req_ack) begin
          req_bank_q <= src_bank_q;
          req_poly_q <= src_poly_q;
          req_word_q <= {3'b000, rd_req_idx_q[1:0]};
        end
        if (rd_push) begin
          rd_fifo[rd_wr_ptr_q] <= mem_rdata[63:0];
        end
      end

      RN_ABS_NONCE: begin
        if (sp_in_ready) begin
          sbuf_q <= 104'd0;
          for (int i = 0; i < 10; i++) begin
            wbuf_q[i] <= 23'd0;
          end
        end
      end

      RN_SAMPLE: begin
        sbuf_q <= sbuf_next;
        for (int i = 0; i < 10; i++) begin
          wbuf_q[i] <= wbuf_post_pop[i];
        end
        if (accept0 && accept1) begin
          wbuf_q[{1'b0, wbuf_cnt_post_pop[2:0]}]        <= cand0;
          wbuf_q[{1'b0, wbuf_cnt_post_pop[2:0]} + 4'd1] <= cand1;
        end else if (accept0) begin
          wbuf_q[{1'b0, wbuf_cnt_post_pop[2:0]}]        <= cand0;
        end else if (accept1) begin
          wbuf_q[{1'b0, wbuf_cnt_post_pop[2:0]}]        <= cand1;
        end

        if (mem_wr_ack) begin
          for (int ln = 0; ln < 8; ln++) begin
            wr_buf_data_q[ln*23 +: 23] <= wbuf_q[ln];
          end
          req_bank_q <= dst_bank_q;
          req_poly_q <= dst_poly_q;
          req_word_q <= wr_word_idx_q;
        end

        if (wr_fin_q && !req_vld_q) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      default: begin
      end
    endcase
  end

endmodule : rej_ntt_poly
