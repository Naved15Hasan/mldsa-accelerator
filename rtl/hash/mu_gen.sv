// =============================================================================
// File        : rtl/hash/mu_gen.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 64-bit AXI-Stream Mu-Gen Front-End (SSOT Sec 4.4).
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - Normal mode (ext_mu_mode = 0):
//                   Computes mu = SHAKE256(tr || 0x00 || ctx_len || ctx || M, 64)
//                   by reading 64B tr from BANK_META (poly META_TR_POLY, words 0..7),
//                   streaming 0x00 || ctx_len || ctx || M of arbitrary length (0B..inf)
//                   into shared Keccak-0 sponge, and writing 64B mu to BANK_META
//                   (poly META_MU_POLY, words 0..7).
//               - ExternalMu bypass mode (ext_mu_mode = 1):
//                   Bypasses Keccak hashing and writes 64B mu directly to BANK_META.
//               - BANK_META word packing: 64-bit little-endian per 184-bit word
//                 (data in [63:0], upper [183:64] zeroed).
// =============================================================================

module mu_gen #(
  parameter int         CTX_W        = mcsa_pkg::CTX_W,
  parameter int         WORD_W       = mcsa_pkg::WORD_W,
  parameter logic [5:0] META_TR_POLY = 6'd2,
  parameter logic [5:0] META_MU_POLY = 6'd3
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

  // 64-bit AXI-Stream Message Front-End (axi4s_msg_if-compatible)
  input  logic [63:0]         s_axis_tdata,
  input  logic [7:0]          s_axis_tkeep,
  input  logic                s_axis_tvalid,
  output logic                s_axis_tready,
  input  logic                s_axis_tlast,
  input  logic [CTX_W-1:0]    s_axis_ctx_id,
  input  logic                s_axis_ext_mu_mode,
  input  logic [7:0]          s_axis_ctx_len,
  output logic                mu_done,
  output logic [CTX_W-1:0]    done_ctx_id,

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
  output logic                nxt_mem_req_valid,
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
  output logic                mu_busy
);

  import mcsa_pkg::*;

  /* verilator lint_off UNUSED */
  logic _unused_mem_rdata_hi;
  assign _unused_mem_rdata_hi = &{1'b0, mem_rdata[WORD_W-1:64]};
  /* verilator lint_on UNUSED */

  typedef enum logic [2:0] {
    MG_IDLE        = 3'd0,
    MG_EXT_MU      = 3'd1,
    MG_EXT_DRAIN   = 3'd2,
    MG_READ_TR     = 3'd3,
    MG_SEND_PREFIX = 3'd4,
    MG_SEND_FIRST  = 3'd5,
    MG_STREAM_MSG  = 3'd6,
    MG_WAIT_MU     = 3'd7
  } mg_state_e;

  mg_state_e state_q;

  // Latched per-packet sidebands & beat-0 holding register
  logic [CTX_W-1:0] ctx_id_q;
  logic [7:0]       ctx_len_q;
  logic [63:0]      first_data_q;
  logic [7:0]       first_keep_q;
  logic             first_last_q;

  // Completion pulse registers
  logic             mu_done_q;
  logic [CTX_W-1:0] done_ctx_id_q;

  // ExternalMu bypass write buffer
  logic             ext_buf_valid_q;
  logic [63:0]      ext_buf_data_q;
  logic [2:0]       ext_wr_idx_q;
  logic             ext_last_seen_q;
  logic             ext_wr_done_q;

  // tr read FIFO (4 entries x 64-bit) to absorb 2-cycle BRAM read latency
  logic [63:0]      tr_fifo [0:3];
  logic [1:0]       tr_wr_ptr_q;
  logic [1:0]       tr_rd_ptr_q;
  logic [2:0]       tr_fifo_cnt_q;
  logic [2:0]       tr_inflight_q;
  logic [3:0]       tr_req_idx_q;
  logic [3:0]       tr_sent_cnt_q;

  // Sponge launch pulse & registered memory request stage (decouples all states)
  logic             sp_start_q;
  logic [2:0]       mu_wr_idx_q;
  logic             mu_buf_vld_q;
  logic             req_vld_q;
  logic             mu_buf_we_q;
  logic [4:0]       mu_buf_word_q;
  logic [63:0]      mu_buf_data_q;
  logic             mu_fin_q;
  // 1-stage stream input skid buffer (decouples host AXI-Stream <-> keccak_sponge)
  logic             strm_buf_vld_q;
  logic [63:0]      strm_buf_data_q;
  logic [7:0]       strm_buf_keep_q;
  logic             strm_buf_last_q;

  // Mask AXI-Stream tdata by tkeep for ExternalMu mode
  logic [63:0] masked_axis_data;
  always_comb begin
    for (int b = 0; b < 8; b++) begin
      masked_axis_data[b*8 +: 8] = s_axis_tkeep[b] ? s_axis_tdata[b*8 +: 8] : 8'h00;
    end
  end

  logic tr_issue_req;
  logic tr_req_ack;
  logic tr_push;
  logic tr_pop;

  assign tr_issue_req = (state_q == MG_READ_TR) &&
                        (tr_req_idx_q < 4'd8) &&
                        ((tr_fifo_cnt_q + tr_inflight_q) < 3'd4);
  assign tr_req_ack   = tr_issue_req && !mu_buf_vld_q;
  assign tr_push      = (state_q == MG_READ_TR) && mem_rvalid;
  assign tr_pop       = (state_q == MG_READ_TR) && (tr_fifo_cnt_q != 3'd0) && sp_in_ready;

  // ---------------------------------------------------------------------------
  // Combinational Output & Handshake Routing
  // ---------------------------------------------------------------------------
  assign mu_done          = mu_done_q;
  assign done_ctx_id      = done_ctx_id_q;
  assign mu_busy          = (state_q != MG_IDLE);
  assign sp_start         = sp_start_q;
  assign sp_mode_shake256 = 1'b1;

  logic nxt_req_vld;
  always_comb begin
    nxt_req_vld = 1'b0;
    if (!req_vld_q) begin
      case (state_q)
        MG_IDLE: begin
          if (s_axis_tvalid) begin
            nxt_req_vld = s_axis_ext_mu_mode;
          end
        end
        MG_EXT_MU: begin
          if (!ext_last_seen_q && !ext_wr_done_q && s_axis_tvalid) begin
            nxt_req_vld = 1'b1;
          end
        end
        MG_READ_TR: begin
          if (tr_req_ack) begin
            nxt_req_vld = 1'b1;
          end
        end
        MG_WAIT_MU: begin
          if (!mu_fin_q && sp_out_valid && sp_out_ready) begin
            nxt_req_vld = 1'b1;
          end
        end
        default: begin
        end
      endcase
    end
  end

  assign mem_req_valid     = req_vld_q;
  assign nxt_mem_req_valid = nxt_req_vld;
  assign nxt_mem_ctx_id    = ((state_q == MG_IDLE) && s_axis_tvalid) ? s_axis_ctx_id : ctx_id_q;
  assign mem_we            = ext_buf_valid_q | mu_buf_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = BANK_META;
  assign mem_poly_idx  = mem_we ? META_MU_POLY : META_TR_POLY;
  assign mem_word_idx  = ext_buf_valid_q ? {2'b00, ext_wr_idx_q} : mu_buf_word_q;
  assign mem_wdata     = {{(WORD_W-64){1'b0}}, (ext_buf_valid_q ? ext_buf_data_q : mu_buf_data_q)};

  always_comb begin
    s_axis_tready = 1'b0;

    sp_in_valid   = 1'b0;
    sp_in_data    = 64'd0;
    sp_in_keep    = 8'h00;
    sp_in_last    = 1'b0;
    sp_out_ready  = 1'b0;

    case (state_q)
      MG_IDLE: begin
        s_axis_tready = 1'b1;
      end

      MG_EXT_MU: begin
        s_axis_tready = !ext_buf_valid_q && !ext_last_seen_q && !ext_wr_done_q;
      end

      MG_EXT_DRAIN: begin
        s_axis_tready = 1'b1;
      end

      MG_READ_TR: begin
        sp_in_valid   = (tr_fifo_cnt_q != 3'd0);
        sp_in_data    = tr_fifo[tr_rd_ptr_q];
        sp_in_keep    = 8'hFF;
        sp_in_last    = 1'b0;
      end

      MG_SEND_PREFIX: begin
        // Wait 1 cycle if sp_start_q just pulsed (sp_in_ready is 0 during start)
        sp_in_valid = !sp_start_q;
        sp_in_data  = {48'd0, ctx_len_q, 8'h00};
        sp_in_keep  = 8'b0000_0011;
        sp_in_last  = 1'b0;
      end

      MG_SEND_FIRST: begin
        sp_in_valid = 1'b1;
        sp_in_data  = first_data_q;
        sp_in_keep  = first_keep_q;
        sp_in_last  = first_last_q;
      end

      MG_STREAM_MSG: begin
        s_axis_tready = !strm_buf_vld_q;
        sp_in_valid   = strm_buf_vld_q;
        sp_in_data    = strm_buf_data_q;
        sp_in_keep    = strm_buf_keep_q;
        sp_in_last    = strm_buf_last_q;
      end

      MG_WAIT_MU: begin
        sp_out_ready  = !mu_buf_vld_q && !mu_fin_q;
      end

      default: begin
      end
    endcase
  end

  // ---------------------------------------------------------------------------
  // Sequential FSM (sync reset on control/valid/pointers; unreset data/addrs)
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state_q         <= MG_IDLE;
      mu_done_q       <= 1'b0;
      ext_buf_valid_q <= 1'b0;
      ext_wr_idx_q    <= 3'd0;
      ext_last_seen_q <= 1'b0;
      ext_wr_done_q   <= 1'b0;
      tr_wr_ptr_q     <= 2'd0;
      tr_rd_ptr_q     <= 2'd0;
      tr_fifo_cnt_q   <= 3'd0;
      tr_inflight_q   <= 3'd0;
      tr_req_idx_q    <= 4'd0;
      tr_sent_cnt_q   <= 4'd0;
      sp_start_q      <= 1'b0;
      mu_wr_idx_q     <= 3'd0;
      req_vld_q       <= 1'b0;
      mu_buf_vld_q    <= 1'b0;
      mu_buf_we_q     <= 1'b0;
      mu_fin_q        <= 1'b0;
      strm_buf_vld_q  <= 1'b0;
      strm_buf_last_q <= 1'b0;
    end else begin
      mu_done_q  <= 1'b0;
      sp_start_q <= 1'b0;
      if (!req_vld_q || mem_req_ready) begin
        req_vld_q <= nxt_req_vld;
      end

      case (state_q)
        MG_IDLE: begin
          if (s_axis_tvalid) begin
            if (s_axis_ext_mu_mode) begin
              ext_buf_valid_q <= 1'b1;
              ext_wr_idx_q    <= 3'd0;
              ext_last_seen_q <= s_axis_tlast;
              ext_wr_done_q   <= 1'b0;
              state_q         <= MG_EXT_MU;
            end else begin
              sp_start_q      <= 1'b1;
              tr_wr_ptr_q     <= 2'd0;
              tr_rd_ptr_q     <= 2'd0;
              tr_fifo_cnt_q   <= 3'd0;
              tr_inflight_q   <= 3'd0;
              tr_req_idx_q    <= 4'd0;
              tr_sent_cnt_q   <= 4'd0;
              mu_wr_idx_q     <= 3'd0;
              mu_buf_vld_q    <= 1'b0;
              mu_buf_we_q     <= 1'b0;
              mu_fin_q        <= 1'b0;
              strm_buf_vld_q  <= 1'b0;
              strm_buf_last_q <= 1'b0;
              state_q         <= MG_READ_TR;
            end
          end
        end

        MG_EXT_MU: begin
          if (ext_buf_valid_q) begin
            if (mem_req_ready) begin
              ext_buf_valid_q <= 1'b0;
              ext_wr_idx_q    <= ext_wr_idx_q + 3'd1;
            end
          end else if (ext_last_seen_q) begin
            mu_done_q <= 1'b1;
            state_q   <= MG_IDLE;
          end else if (ext_wr_done_q) begin
            state_q <= MG_EXT_DRAIN;
          end else if (s_axis_tvalid) begin
            ext_buf_valid_q <= 1'b1;
            ext_last_seen_q <= s_axis_tlast;
            ext_wr_done_q   <= (ext_wr_idx_q == 3'd7);
          end
        end

        MG_EXT_DRAIN: begin
          if (s_axis_tvalid && s_axis_tlast) begin
            mu_done_q <= 1'b1;
            state_q   <= MG_IDLE;
          end
        end

        MG_READ_TR: begin
          if (mu_buf_vld_q && mem_req_ready) begin
            mu_buf_vld_q <= 1'b0;
          end else if (tr_req_ack) begin
            mu_buf_vld_q <= 1'b1;
            mu_buf_we_q  <= 1'b0;
            tr_req_idx_q <= tr_req_idx_q + 4'd1;
          end
          tr_inflight_q <= tr_inflight_q +
                           (tr_req_ack ? 3'd1 : 3'd0) -
                           (tr_push    ? 3'd1 : 3'd0);
          if (tr_push) begin
            tr_wr_ptr_q <= tr_wr_ptr_q + 2'd1;
          end
          if (tr_pop) begin
            tr_rd_ptr_q   <= tr_rd_ptr_q + 2'd1;
            tr_sent_cnt_q <= tr_sent_cnt_q + 4'd1;
          end
          tr_fifo_cnt_q <= tr_fifo_cnt_q +
                           (tr_push ? 3'd1 : 3'd0) -
                           (tr_pop  ? 3'd1 : 3'd0);

          if (tr_pop && (tr_sent_cnt_q == 4'd7)) begin
            mu_buf_vld_q <= 1'b0;
            state_q      <= MG_SEND_PREFIX;
          end
        end

        MG_SEND_PREFIX: begin
          if (!sp_start_q && sp_in_ready) begin
            state_q <= MG_SEND_FIRST;
          end
        end

        MG_SEND_FIRST: begin
          if (sp_in_ready) begin
            if (first_last_q) begin
              state_q <= MG_WAIT_MU;
            end else begin
              state_q <= MG_STREAM_MSG;
            end
          end
        end

        MG_STREAM_MSG: begin
          if (strm_buf_vld_q && sp_in_ready) begin
            strm_buf_vld_q <= 1'b0;
            if (strm_buf_last_q) begin
              state_q <= MG_WAIT_MU;
            end
          end else if (!strm_buf_vld_q && s_axis_tvalid) begin
            strm_buf_vld_q  <= 1'b1;
            strm_buf_last_q <= s_axis_tlast;
          end
        end

        MG_WAIT_MU: begin
          if (mu_buf_vld_q && mem_req_ready) begin
            mu_buf_vld_q <= 1'b0;
            if (!mu_fin_q) begin
              mu_wr_idx_q <= mu_wr_idx_q + 3'd1;
            end
          end else if (mu_fin_q && !mu_buf_vld_q) begin
            mu_done_q <= 1'b1;
            state_q   <= MG_IDLE;
          end else if (sp_out_valid && sp_out_ready) begin
            mu_buf_vld_q <= 1'b1;
            mu_buf_we_q  <= 1'b1;
            if (mu_wr_idx_q == 3'd7) begin
              mu_fin_q <= 1'b1;
            end
          end
        end

        default: begin
          state_q <= MG_IDLE;
        end
      endcase
    end
  end

  always_ff @(posedge clk_sys) begin
    case (state_q)
      MG_IDLE: begin
        if (s_axis_tvalid) begin
          ctx_id_q     <= s_axis_ctx_id;
          ctx_len_q    <= s_axis_ctx_len;
          first_data_q <= s_axis_tdata;
          first_keep_q <= s_axis_tkeep;
          first_last_q <= s_axis_tlast;
          if (s_axis_ext_mu_mode) begin
            ext_buf_data_q <= masked_axis_data;
          end
        end
      end

      MG_EXT_MU: begin
        if (!ext_buf_valid_q && ext_last_seen_q) begin
          done_ctx_id_q <= ctx_id_q;
        end else if (!ext_buf_valid_q && !ext_wr_done_q && s_axis_tvalid) begin
          ext_buf_data_q <= masked_axis_data;
        end
      end

      MG_EXT_DRAIN: begin
        if (s_axis_tvalid && s_axis_tlast) begin
          done_ctx_id_q <= ctx_id_q;
        end
      end

      MG_READ_TR: begin
        if (!(mu_buf_vld_q && mem_req_ready) && tr_req_ack) begin
          mu_buf_word_q <= {2'b00, tr_req_idx_q[2:0]};
        end
        if (tr_push) begin
          tr_fifo[tr_wr_ptr_q] <= mem_rdata[63:0];
        end
      end

      MG_STREAM_MSG: begin
        if (!strm_buf_vld_q && s_axis_tvalid) begin
          strm_buf_data_q <= s_axis_tdata;
          strm_buf_keep_q <= s_axis_tkeep;
        end
      end

      MG_WAIT_MU: begin
        if (!(mu_buf_vld_q && mem_req_ready) && (mu_fin_q && !mu_buf_vld_q)) begin
          done_ctx_id_q <= ctx_id_q;
        end else if (!(mu_buf_vld_q && mem_req_ready) && !(mu_fin_q && !mu_buf_vld_q) &&
                     sp_out_valid && sp_out_ready) begin
          mu_buf_word_q <= {2'b00, mu_wr_idx_q};
          mu_buf_data_q <= sp_out_data;
        end
      end

      default: begin
      end
    endcase
  end

endmodule : mu_gen
