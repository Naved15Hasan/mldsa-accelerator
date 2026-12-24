// =============================================================================
// File        : rtl/aux/packer_8mode.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Unified 8-Mode Shift-Accumulator Bit-Packer / Unpacker.
//               Supports all 8 FIPS 204 bit-widths: 3, 4, 6, 10, 13, 18, 20, 23.
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - 0 DSP48E1, 0 BRAM36.
//               - Deterministic 2-cycle BRAM read latency on poly_mem_if.
//               - 64-bit AXI-Stream compatible packed byte stream (exact
//                 integer multiple of 64-bit beats for all 8 widths).
//
//               Command Encoding:
//                 cmd_width_mode[2:0]:
//                   3'd0 :  3-bit (eta=2 s1/s2,   96 B = 12 beats)
//                   3'd1 :  4-bit (eta=4 s1/s2 or w1_65/87, 128 B = 16 beats)
//                   3'd2 :  6-bit (w1_44,        192 B = 24 beats)
//                   3'd3 : 10-bit (t1,           320 B = 40 beats)
//                   3'd4 : 13-bit (t0,           416 B = 52 beats)
//                   3'd5 : 18-bit (z_44,         576 B = 72 beats)
//                   3'd6 : 20-bit (z_65/87,      640 B = 80 beats)
//                   3'd7 : 23-bit (raw mod q,    736 B = 92 beats)
//                 cmd_engine_op[3:0]:
//                   [0]  : 0 = PACK (poly_mem -> out_stream)
//                          1 = UNPACK (in_stream -> poly_mem)
//                   [1]  : 0 = SimpleBitPack/Unpack
//                          1 = Centered BitPack/Unpack (b - x mod q)
//                   [2]  : 1 = Strict range check on UNPACK (sets poly_fail_flag)
//                   [3]  : Reserved (0)
// =============================================================================

module packer_8mode #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W,
  // S2_12: contexts in mem_slice_vld (NUM_CTX >= 2: registered per-context 4-bit
  // slice valid groups, mem_slice_vld[c*4 +: 4] = slice valid & (mem_ctx_id == c))
  parameter int SLV_CTX = 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

  // Compute Command / Done Bus (exec_cmd_if-compatible + 3-bit width mode)
  input  logic                cmd_valid,
  output logic                cmd_ready,
  input  logic [CTX_W-1:0]    cmd_ctx_id,
  input  logic [3:0]          cmd_engine_op,
  input  logic [2:0]          cmd_width_mode,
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

  // Packed 64-bit Output Stream (PACK mode)
  output logic                out_tvalid,
  input  logic                out_tready,
  output logic [63:0]         out_tdata,
  output logic                out_tlast,

  // Packed 64-bit Input Stream (UNPACK mode)
  input  logic                in_tvalid,
  output logic                in_tready,
  input  logic [63:0]         in_tdata,
  input  logic                in_tlast,

  // Status
  output logic                packer_busy
);

  import mcsa_pkg::*;

  // ---------------------------------------------------------------------------
  // Width Mode Constants
  // ---------------------------------------------------------------------------
  localparam logic [2:0] MODE_W3  = 3'd0;
  localparam logic [2:0] MODE_W4  = 3'd1;
  localparam logic [2:0] MODE_W6  = 3'd2;
  localparam logic [2:0] MODE_W10 = 3'd3;
  localparam logic [2:0] MODE_W13 = 3'd4;
  localparam logic [2:0] MODE_W18 = 3'd5;
  localparam logic [2:0] MODE_W20 = 3'd6;
  /* verilator lint_off UNUSED */ // mode encoding (decoded as default)
  localparam logic [2:0] MODE_W23 = 3'd7;
  /* verilator lint_on UNUSED */

  localparam logic [23:0] Q_MOD_24 = 24'd8380417;

  // Consume unused command/stream ports cleanly for strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_ports;
  assign _unused_ports = &{1'b0, cmd_engine_op[3], cmd_sec_lvl,
                           cmd_src_b_bank, cmd_src_b_poly, in_tlast,
                           pack_sub_q[23], unpack_sub_q[23]};
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // FSM State & Latched Command Registers
  // ---------------------------------------------------------------------------
  typedef enum logic [2:0] {
    ST_IDLE        = 3'd0,
    ST_PACK_INIT   = 3'd1,
    ST_PACK_RUN    = 3'd2,
    ST_PACK_DRAIN  = 3'd3,
    ST_UNPACK_RUN  = 3'd4,
    ST_UNPACK_WR   = 3'd5,
    ST_DONE        = 3'd6
  } state_e;

  state_e             state;
  logic [CTX_W-1:0]   ctx_id_q;
  logic [2:0]         width_mode_q;
  logic               centered_q;
  logic               strict_q;
  logic [3:0]         mem_bank_q;
  logic [5:0]         mem_poly_q;

  // Mode-derived parameters (combinational from width_mode_q / centered_q)
  logic [4:0]         cfg_width;
  logic [6:0]         cfg_total_beats;
  logic [22:0]        cfg_mask;
  logic [22:0]        cfg_b_const;
  logic [23:0]        cfg_b_plus_q;
  logic [22:0]        cfg_strict_limit;

  always_comb begin
    case (width_mode_q)
      MODE_W3: begin
        cfg_width        = 5'd3;
        cfg_total_beats  = 7'd12;
        cfg_mask         = 23'h000007;
        cfg_b_const      = 23'd2;
        cfg_b_plus_q     = Q_MOD_24 + 24'd2;
        cfg_strict_limit = 23'd4;
      end
      MODE_W4: begin
        cfg_width        = 5'd4;
        cfg_total_beats  = 7'd16;
        cfg_mask         = 23'h00000F;
        cfg_b_const      = 23'd4;
        cfg_b_plus_q     = Q_MOD_24 + 24'd4;
        cfg_strict_limit = centered_q ? 23'd8 : 23'd15;
      end
      MODE_W6: begin
        cfg_width        = 5'd6;
        cfg_total_beats  = 7'd24;
        cfg_mask         = 23'h00003F;
        cfg_b_const      = 23'd0;
        cfg_b_plus_q     = Q_MOD_24;
        cfg_strict_limit = 23'd43;
      end
      MODE_W10: begin
        cfg_width        = 5'd10;
        cfg_total_beats  = 7'd40;
        cfg_mask         = 23'h0003FF;
        cfg_b_const      = 23'd0;
        cfg_b_plus_q     = Q_MOD_24;
        cfg_strict_limit = 23'd1023;
      end
      MODE_W13: begin
        cfg_width        = 5'd13;
        cfg_total_beats  = 7'd52;
        cfg_mask         = 23'h001FFF;
        cfg_b_const      = 23'd4096;
        cfg_b_plus_q     = Q_MOD_24 + 24'd4096;
        cfg_strict_limit = 23'd8191;
      end
      MODE_W18: begin
        cfg_width        = 5'd18;
        cfg_total_beats  = 7'd72;
        cfg_mask         = 23'h03FFFF;
        cfg_b_const      = 23'd131072;
        cfg_b_plus_q     = Q_MOD_24 + 24'd131072;
        cfg_strict_limit = 23'd262143;
      end
      MODE_W20: begin
        cfg_width        = 5'd20;
        cfg_total_beats  = 7'd80;
        cfg_mask         = 23'h0FFFFF;
        cfg_b_const      = 23'd524288;
        cfg_b_plus_q     = Q_MOD_24 + 24'd524288;
        cfg_strict_limit = 23'd1048575;
      end
      default: begin // MODE_W23
        cfg_width        = 5'd23;
        cfg_total_beats  = 7'd92;
        cfg_mask         = 23'h7FFFFF;
        cfg_b_const      = 23'd0;
        cfg_b_plus_q     = Q_MOD_24;
        cfg_strict_limit = Q_MOD - 23'd1;
      end
    endcase
  end

  // ---------------------------------------------------------------------------
  // Shift-Accumulator & Counters
  // ---------------------------------------------------------------------------
  logic [87:0]        acc;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [6:0]         bit_cnt;
  logic [6:0]         beat_cnt;
  logic [8:0]         coeff_cnt;     // 0..256
  logic               fail_accum;
  logic               s1_vld_q;
  logic [22:0]        s1_coeff_q;
  logic               s1_last_q;

  // 184-bit Word Buffers & Memory Read/Write Tracking
  logic [WORD_W-1:0]  cur_word;
  logic               cur_word_valid;
  logic [WORD_W-1:0]  prefetch_word;
  logic               prefetch_valid;
  logic               rd_inflight;
  logic [5:0]         rd_word_idx;   // 0..32
  logic [4:0]         wr_word_idx;   // 0..31
  logic [WORD_W-1:0]  wdata_buf;

  // Output stream holding register
  logic               out_tvalid_q;
  logic [63:0]        out_tdata_q;
  logic               out_tlast_q;

  assign out_tvalid = out_tvalid_q;
  assign out_tdata  = out_tdata_q;
  assign out_tlast  = out_tlast_q;

  assign cmd_ready   = (state == ST_IDLE);
  assign packer_busy = (state != ST_IDLE);

  // ---------------------------------------------------------------------------
  // Combinational Datapath Helpers (Split S1 Encode/Mask -> S2 Shift-OR)
  // ---------------------------------------------------------------------------
  logic [2:0]  cur_lane;
  logic [22:0] pack_raw_coeff;
  /* verilator lint_off UNUSED */
  logic [23:0] pack_diff_b;
  /* verilator lint_on UNUSED */
  logic [23:0] pack_sub_q;
  logic [22:0] pack_encoded_coeff;
  logic [22:0] pack_masked_coeff;
  logic [87:0] pack_acc_or;
  logic [6:0]  pack_bit_sum;
  logic        pack_out_ready;
  logic        pack_s1_fire;
  logic        pack_s2_fire;

  assign cur_lane       = coeff_cnt[2:0];
  assign pack_raw_coeff = cur_word[22:0];

  // Centered encoding: (b - c) mod q = (b >= c) ? (b - c) : (b + q - c)
  assign pack_diff_b = {1'b0, cfg_b_const} - {1'b0, pack_raw_coeff};
  assign pack_sub_q  = cfg_b_plus_q - {1'b0, pack_raw_coeff};
  always_comb begin
    if (centered_q) begin
      pack_encoded_coeff = pack_diff_b[23] ? pack_sub_q[22:0] : pack_diff_b[22:0];
    end else begin
      pack_encoded_coeff = pack_raw_coeff;
    end
  end

  assign pack_masked_coeff = pack_encoded_coeff & cfg_mask;
  assign pack_out_ready    = (!out_tvalid_q || out_tready);
  assign pack_s1_fire      = (state == ST_PACK_RUN) && cur_word_valid &&
                             (coeff_cnt < 9'd256) && (!s1_vld_q || pack_out_ready);
  assign pack_s2_fire      = (state == ST_PACK_RUN) && s1_vld_q && pack_out_ready;
  assign pack_acc_or       = acc | ({65'd0, s1_coeff_q} << bit_cnt[5:0]);
  assign pack_bit_sum      = bit_cnt + {2'b0, cfg_width};

  // Unpack datapath helpers
  logic        unpack_has_bits;
  logic        unpack_need_beat;
  logic [22:0] unpack_z;
  logic [23:0] unpack_sub_q;
  logic [22:0] unpack_coeff;
  logic        unpack_fail_this;
  logic [87:0] unpack_acc_shr;

  assign unpack_has_bits  = (bit_cnt >= {2'b0, cfg_width});
  assign unpack_need_beat = (state == ST_UNPACK_RUN) && !unpack_has_bits &&
                            (beat_cnt < cfg_total_beats);
  assign in_tready        = unpack_need_beat;

  assign unpack_z         = acc[22:0] & cfg_mask;
  assign unpack_sub_q     = cfg_b_plus_q - {1'b0, unpack_z};
  assign unpack_fail_this = strict_q && (unpack_z > cfg_strict_limit);

  always_comb begin
    if (centered_q) begin
      if (unpack_z <= cfg_b_const) begin
        unpack_coeff = cfg_b_const - unpack_z;
      end else begin
        unpack_coeff = unpack_sub_q[22:0];
      end
    end else begin
      unpack_coeff = unpack_z;
    end
  end

  // 8-mode constant right-shift for unpack accumulator
  always_comb begin
    case (width_mode_q)
      MODE_W3:  unpack_acc_shr = { 3'd0, acc[87:3]};
      MODE_W4:  unpack_acc_shr = { 4'd0, acc[87:4]};
      MODE_W6:  unpack_acc_shr = { 6'd0, acc[87:6]};
      MODE_W10: unpack_acc_shr = {10'd0, acc[87:10]};
      MODE_W13: unpack_acc_shr = {13'd0, acc[87:13]};
      MODE_W18: unpack_acc_shr = {18'd0, acc[87:18]};
      MODE_W20: unpack_acc_shr = {20'd0, acc[87:20]};
      default:  unpack_acc_shr = {23'd0, acc[87:23]};
    endcase
  end

  // ---------------------------------------------------------------------------
  // Memory Bus 1-Word Registered Output Stage
  // ---------------------------------------------------------------------------
  logic              pack_issue_rd;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic              req_vld_q;
  logic [3:0]        mem_slice_hit_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0]        req_slice_vld_q;
  logic              req_we_q;
  logic [4:0]        req_word_q;
  logic [WORD_W-1:0] req_wdata_q;
  logic              unpack_wr_fin_q;

  function automatic logic [3:0] pack_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

  assign pack_issue_rd = ((state == ST_PACK_INIT) || (state == ST_PACK_RUN)) &&
                         !rd_inflight && !prefetch_valid && (rd_word_idx < 6'd32);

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
  assign ctx_id_nxt = (!soft_reset && (state == ST_IDLE) && cmd_valid) ? cmd_ctx_id : ctx_id_q;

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
              $fatal(1, "packer_8mode: per-context slice valid diverged (ctx %0d)", c);
            end
          end
        end
      end
`endif
    end
  endgenerate

  assign mem_we        = req_we_q;
  assign mem_ctx_id    = ctx_id_q;
  assign mem_bank_id   = mem_bank_q;
  assign mem_poly_idx  = mem_poly_q;
  assign mem_word_idx  = req_word_q;
  assign mem_wdata     = req_wdata_q;

  // ---------------------------------------------------------------------------
  // Sequential Control & Datapath
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      state          <= ST_IDLE;
      ctx_id_q       <= '0;
      width_mode_q   <= MODE_W3;
      centered_q     <= 1'b0;
      strict_q       <= 1'b0;
      mem_bank_q      <= 4'd0;
      mem_slice_hit_q <= 4'd0;
      mem_poly_q      <= 6'd0;
      acc            <= 88'd0;
      bit_cnt        <= 7'd0;
      beat_cnt       <= 7'd0;
      coeff_cnt      <= 9'd0;
      fail_accum     <= 1'b0;
      s1_vld_q       <= 1'b0;
      s1_coeff_q     <= 23'd0;
      s1_last_q      <= 1'b0;
      cur_word       <= '0;
      cur_word_valid <= 1'b0;
      prefetch_word  <= '0;
      prefetch_valid <= 1'b0;
      rd_inflight    <= 1'b0;
      rd_word_idx    <= 6'd0;
      wr_word_idx     <= 5'd0;
      wdata_buf       <= '0;
      req_vld_q       <= 1'b0;
      req_slice_vld_q <= 4'd0;
      req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
      req_we_q        <= 1'b0;
      req_word_q      <= 5'd0;
      req_wdata_q     <= '0;
      unpack_wr_fin_q <= 1'b0;
      out_tvalid_q   <= 1'b0;
      out_tdata_q    <= 64'd0;
      out_tlast_q    <= 1'b0;
      done_valid     <= 1'b0;
      done_ctx_id    <= '0;
      poly_fail_flag <= 1'b0;
    end else if (soft_reset) begin
      state           <= ST_IDLE;
      acc             <= 88'd0;
      bit_cnt         <= 7'd0;
      beat_cnt        <= 7'd0;
      coeff_cnt       <= 9'd0;
      fail_accum      <= 1'b0;
      s1_vld_q        <= 1'b0;
      s1_last_q       <= 1'b0;
      cur_word_valid  <= 1'b0;
      prefetch_valid  <= 1'b0;
      rd_inflight     <= 1'b0;
      rd_word_idx     <= 6'd0;
      wr_word_idx     <= 5'd0;
      req_vld_q       <= 1'b0;
      req_slice_vld_q <= 4'd0;
      req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
      req_we_q        <= 1'b0;
      unpack_wr_fin_q <= 1'b0;
      out_tvalid_q    <= 1'b0;
      out_tlast_q     <= 1'b0;
      done_valid      <= 1'b0;
      poly_fail_flag  <= 1'b0;
    end else begin
      done_valid <= 1'b0;

      // Clear output valid on handshake unless overwritten below
      if (out_tvalid_q && out_tready) begin
        out_tvalid_q <= 1'b0;
        out_tlast_q  <= 1'b0;
      end

      // Registered poly_mem_if output stage handshake & read capture
      if (req_vld_q && mem_req_ready) begin
        req_vld_q       <= 1'b0;
        req_slice_vld_q <= 4'd0;
        req_cslice_q <= slv_split(4'd0, ctx_id_nxt);
      end else if (!req_vld_q && pack_issue_rd) begin
        req_vld_q       <= 1'b1;
        req_slice_vld_q <= mem_slice_hit_q;
        req_cslice_q <= slv_split(mem_slice_hit_q, ctx_id_nxt);
        req_we_q        <= 1'b0;
        req_word_q  <= rd_word_idx[4:0];
        req_wdata_q <= '0;
        rd_inflight <= 1'b1;
        rd_word_idx <= rd_word_idx + 6'd1;
      end

      if (mem_rvalid && ((state == ST_PACK_INIT) || (state == ST_PACK_RUN))) begin
        rd_inflight <= 1'b0;
        if (!cur_word_valid || (pack_s1_fire && (cur_lane == 3'd7) && !prefetch_valid)) begin
          cur_word       <= mem_rdata;
          cur_word_valid <= 1'b1;
        end else begin
          prefetch_word  <= mem_rdata;
          prefetch_valid <= 1'b1;
        end
      end

      case (state)
        ST_IDLE: begin
          if (cmd_valid) begin
            ctx_id_q       <= cmd_ctx_id;
            width_mode_q   <= cmd_width_mode;
            centered_q     <= cmd_engine_op[1];
            strict_q       <= cmd_engine_op[2];
            acc            <= 88'd0;
            bit_cnt        <= 7'd0;
            beat_cnt       <= 7'd0;
            coeff_cnt      <= 9'd0;
            fail_accum     <= 1'b0;
            s1_vld_q       <= 1'b0;
            s1_last_q      <= 1'b0;
            cur_word_valid <= 1'b0;
            prefetch_valid <= 1'b0;
            rd_inflight    <= 1'b0;
            rd_word_idx    <= 6'd0;
            wr_word_idx     <= 5'd0;
            wdata_buf       <= '0;
            unpack_wr_fin_q <= 1'b0;
            poly_fail_flag  <= 1'b0;

            if (!cmd_engine_op[0]) begin
              mem_bank_q      <= cmd_src_a_bank;
              mem_slice_hit_q <= pack_bank_slice4(cmd_src_a_bank);
              mem_poly_q      <= cmd_src_a_poly;
              state           <= ST_PACK_INIT;
            end else begin
              mem_bank_q      <= cmd_dst_bank;
              mem_slice_hit_q <= pack_bank_slice4(cmd_dst_bank);
              mem_poly_q      <= cmd_dst_poly;
              state           <= ST_UNPACK_RUN;
            end
          end
        end

        ST_PACK_INIT: begin
          // Wait for word 0 to arrive into cur_word
          if (cur_word_valid || (mem_rvalid && !cur_word_valid)) begin
            state <= ST_PACK_RUN;
          end
        end

        ST_PACK_RUN: begin
          // Stage 1: Encode & mask next coefficient from cur_word[22:0] and shift word right
          if (pack_s1_fire) begin
            s1_vld_q   <= 1'b1;
            s1_coeff_q <= pack_masked_coeff;
            s1_last_q  <= (coeff_cnt == 9'd255);
            coeff_cnt  <= coeff_cnt + 9'd1;

            if (cur_lane != 3'd7) begin
              cur_word <= {23'd0, cur_word[183:23]};
            end else begin
              if (coeff_cnt == 9'd255) begin
                cur_word_valid <= 1'b0;
              end else if (prefetch_valid) begin
                cur_word       <= prefetch_word;
                cur_word_valid <= 1'b1;
                prefetch_valid <= 1'b0;
              end else if (mem_rvalid) begin
                cur_word       <= mem_rdata;
                cur_word_valid <= 1'b1;
                rd_inflight    <= 1'b0;
              end else begin
                cur_word_valid <= 1'b0;
              end
            end
          end else if (pack_s2_fire) begin
            s1_vld_q  <= 1'b0;
            s1_last_q <= 1'b0;
          end

          // Stage 2: Barrel-shift into accumulator & emit 64-bit beats
          if (pack_s2_fire) begin
            if (pack_bit_sum >= 7'd64) begin
              out_tvalid_q <= 1'b1;
              out_tdata_q  <= pack_acc_or[63:0];
              out_tlast_q  <= (beat_cnt == (cfg_total_beats - 7'd1));
              beat_cnt     <= beat_cnt + 7'd1;
              acc          <= {64'd0, pack_acc_or[87:64]};
              bit_cnt      <= pack_bit_sum - 7'd64;
            end else begin
              acc          <= pack_acc_or;
              bit_cnt      <= pack_bit_sum;
            end

            if (s1_last_q) begin
              state <= ST_PACK_DRAIN;
            end
          end
        end

        ST_PACK_DRAIN: begin
          // Wait for final output beat handshake
          if (!out_tvalid_q || out_tready) begin
            state <= ST_DONE;
          end
        end

        ST_UNPACK_RUN: begin
          if (unpack_has_bits) begin
            acc        <= unpack_acc_shr;
            bit_cnt    <= bit_cnt - {2'b0, cfg_width};
            fail_accum <= fail_accum | unpack_fail_this;
            wdata_buf  <= {unpack_coeff, wdata_buf[183:23]};
            coeff_cnt  <= coeff_cnt + 9'd1;

            if (cur_lane == 3'd7) begin
              state <= ST_UNPACK_WR;
            end
          end else if (unpack_need_beat && in_tvalid) begin
            acc      <= acc | ({24'd0, in_tdata} << bit_cnt[4:0]);
            bit_cnt  <= bit_cnt + 7'd64;
            beat_cnt <= beat_cnt + 7'd1;
          end
        end

        ST_UNPACK_WR: begin
          if (unpack_wr_fin_q) begin
            if (!req_vld_q) begin
              state <= ST_DONE;
            end
          end else if (!req_vld_q) begin
            req_vld_q       <= 1'b1;
            req_slice_vld_q <= mem_slice_hit_q;
            req_cslice_q <= slv_split(mem_slice_hit_q, ctx_id_nxt);
            req_we_q        <= 1'b1;
            req_word_q  <= wr_word_idx;
            req_wdata_q <= wdata_buf;
            if (wr_word_idx == 5'd31) begin
              unpack_wr_fin_q <= 1'b1;
            end else begin
              wr_word_idx <= wr_word_idx + 5'd1;
              state       <= ST_UNPACK_RUN;
            end
          end
        end

        ST_DONE: begin
          done_valid     <= 1'b1;
          done_ctx_id    <= ctx_id_q;
          poly_fail_flag <= fail_accum;
          state          <= ST_IDLE;
        end

        default: state <= ST_IDLE;
      endcase
    end
  end

endmodule : packer_8mode
