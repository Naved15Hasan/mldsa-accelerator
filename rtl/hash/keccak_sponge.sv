// =============================================================================
// File        : rtl/hash/keccak_sponge.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Streaming FIPS 202 SHAKE128 / SHAKE256 Sponge Wrapper around
//               keccak_f1600.
//               - Pure stateless engine (no per-context state).
//               - Supports arbitrary byte-length inputs (0B..inf) via 64-bit
//                 in_data + 8-bit in_keep (contiguous or sparse) + in_last.
//               - Automatic FIPS 202 SHAKE domain suffix (0x1F) + pad10*1
//                 (0x80 at rate_bytes-1), including exact rate-boundary blocks.
//               - Streaming 64-bit XOF output (out_valid/out_ready) with
//                 automatic multi-block Keccak-f[1600] permutation.
//               - SHIFT_MODE = 1 (fixed SHAKE256 rate only): keccak_f1600 runs
//                 as a rate-lane rotate ring. Absorb XORs every word into the
//                 ring tail, the final block is padded by rotating the
//                 remaining lanes (SP_PAD_TAIL), and squeeze pushes lane 0
//                 into a 2-entry output FIFO whose shift decision depends on
//                 registered state only (out_ready never reaches the 1088 CEs).
// =============================================================================

module keccak_sponge #(
  parameter bit CONTIGUOUS_KEEP = 1'b0,
  parameter int RATE_LANES      = 21,
  parameter bit SHIFT_MODE      = 1'b0
) (
  input  logic        clk_sys,
  input  logic        rst_n,
  input  logic        soft_reset,

  // Session control (start resets sponge and starts a new absorb phase)
  input  logic        start,
  input  logic        mode_shake256, // 0 = SHAKE128 (r=168B/21 lanes), 1 = SHAKE256 (r=136B/17 lanes)

  // Streaming absorb interface
  input  logic        in_valid,
  output logic        in_ready,
  input  logic [63:0] in_data,
  input  logic [7:0]  in_keep,
  input  logic        in_last,

  // Streaming squeeze interface (64-bit little-endian words)
  output logic        out_valid,
  input  logic        out_ready,
  output logic [63:0] out_data,

  output logic        busy
);

  typedef enum logic [2:0] {
    SP_IDLE         = 3'd0,
    SP_ABSORB       = 3'd1,
    SP_ABS_PERM     = 3'd2,
    SP_SQUEEZE_PERM = 3'd3,
    SP_SQUEEZE      = 3'd4,
    SP_PAD_TAIL     = 3'd5   // SHIFT_MODE only: rotate remaining zero lanes after final pad
  } sp_state_e;

  sp_state_e state_q;
  logic      mode_256_q;

  logic [4:0] rate_last_lane;
  generate
    if (SHIFT_MODE) begin : gen_rate_fixed
      // Ring length is fixed at RATE_LANES (mode_shake256 must match)
      assign rate_last_lane = 5'(RATE_LANES - 1);
    end else begin : gen_rate_mode
      assign rate_last_lane = mode_256_q ? 5'd16 : 5'd20;
    end
  endgenerate

  // 128-bit staging accumulator (keeps unused upper bytes zeroed)
  // + 1-stage compacted input pipeline to break comp_data -> barrel-shift critical path
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic [127:0] acc_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic [3:0]   acc_len_q;   // 0..15 valid bytes in acc_q
  logic [4:0]   lane_idx_q;  // 0..rate_last_lane
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic [39:0]  lane_idx_rd_q; // 8 replicated 5-bit copies of lookahead rd_lane for rd_data mux
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic [63:0]  out_data_q;    // Lookahead-registered squeeze word (decouples 25:1 mux from callers)
  logic         last_seen_q;
  logic         pend_vld_q;
  logic [63:0]  pend_data_q;
  logic [3:0]   pend_cnt_q;
  logic         pend_last_q;
  logic         acc_busy;
  assign acc_busy = (acc_len_q >= 4'd8);

  // Pre-decoded one-hot lane XOR / pad enables (eliminates fo=1193 combinational k_xor_en)
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic [24:0]  k_xor_lane_oh_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic         k_pad16_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic         k_pad20_q;

  // Core permutation wires
  logic        k_init;
  logic        k_start_perm;
  logic        k_perm_busy;
  logic        k_perm_done;
  logic [63:0] k_xor_data;
  logic [63:0] k_rd_data;
  logic        k_shift;

  // SHIFT_MODE registered controls
  logic        k_shift_abs_q;   // absorb / pad-tail ring rotate (pre-registered)
  logic        k_pad_top_q;     // XOR 0x80 into byte 7 of the lane entering the ring tail
  logic        sq_shift;        // squeeze ring rotate + FIFO push (registered inputs only)
  logic [63:0] ob0_q;           // squeeze FIFO head (= out_data)
  logic [63:0] ob1_q;
  logic [1:0]  ob_cnt_q;
  logic        ob_pop;

  /* verilator lint_off UNUSED */
  logic _unused_k_perm_busy;
  assign _unused_k_perm_busy = k_perm_busy;
  /* verilator lint_on UNUSED */

  keccak_f1600 #(
    .USE_PREDEC_XOR (1'b1),
    .RATE_LANES     (RATE_LANES),
    .SHIFT_MODE     (SHIFT_MODE)
  ) u_keccak_f1600 (
    .clk_sys      (clk_sys),
    .rst_n        (rst_n),
    .soft_reset   (soft_reset),
    .init         (k_init),
    .start_perm   (k_start_perm),
    .perm_busy    (k_perm_busy),
    .perm_done    (k_perm_done),
    .xor_en       (1'b0),
    .xor_lane     (5'd0),
    .xor_data     (k_xor_data),
    .pad_top_en   (1'b0),
    .pad_top_lane (5'd0),
    .xor_lane_oh  (k_xor_lane_oh_q),
    .pad_lane16   (k_pad16_q),
    .pad_lane20   (k_pad20_q),
    .shift_en     (k_shift),
    .rd_lane_8x   (lane_idx_rd_q),
    .rd_data      (k_rd_data)
  );

  // ---------------------------------------------------------------------------
  // Compact active bytes from in_data/in_keep (handles arbitrary in_keep[7:0])
  // ---------------------------------------------------------------------------
  logic [63:0] comp_data;
  logic [3:0]  comp_cnt;
  logic [63:0] pad_word;

  always_comb begin
    if (CONTIGUOUS_KEEP) begin
      comp_data = in_data;
      comp_cnt  = {3'd0, in_keep[0]} + {3'd0, in_keep[1]} +
                  {3'd0, in_keep[2]} + {3'd0, in_keep[3]} +
                  {3'd0, in_keep[4]} + {3'd0, in_keep[5]} +
                  {3'd0, in_keep[6]} + {3'd0, in_keep[7]};
    end else begin
      comp_data = 64'd0;
      comp_cnt  = 4'd0;
      for (int b = 0; b < 8; b++) begin
        if (in_keep[b]) begin
          case (comp_cnt[2:0])
            3'd0: comp_data[ 7: 0] = in_data[b*8 +: 8];
            3'd1: comp_data[15: 8] = in_data[b*8 +: 8];
            3'd2: comp_data[23:16] = in_data[b*8 +: 8];
            3'd3: comp_data[31:24] = in_data[b*8 +: 8];
            3'd4: comp_data[39:32] = in_data[b*8 +: 8];
            3'd5: comp_data[47:40] = in_data[b*8 +: 8];
            3'd6: comp_data[55:48] = in_data[b*8 +: 8];
            3'd7: comp_data[63:56] = in_data[b*8 +: 8];
          endcase
          comp_cnt = comp_cnt + 4'd1;
        end
      end
    end

    // Domain suffix 0x1F placed at byte offset acc_len_q[2:0] (when < 8)
    pad_word = 64'd0;
    pad_word[{acc_len_q[2:0], 3'b000} +: 8] = 8'h1F;
  end

  // ---------------------------------------------------------------------------
  // Combinational Handshake & Keccak Control
  // ---------------------------------------------------------------------------
  // Remove start from k_xor_en/k_start_perm (keccak_f1600 init has priority);
  // eliminates sp_start (fo=1799) -> state_q/CE path completely.
  assign sq_shift = SHIFT_MODE && (state_q == SP_SQUEEZE) && (ob_cnt_q != 2'd2);
  assign k_shift  = SHIFT_MODE && (k_shift_abs_q || sq_shift);
  assign ob_pop   = SHIFT_MODE && out_valid && out_ready;

  always_comb begin
    in_ready     = 1'b0;
    out_valid    = 1'b0;
    out_data     = SHIFT_MODE ? ob0_q : out_data_q;
    busy         = (state_q != SP_IDLE);

    k_init       = start;
    k_start_perm = 1'b0;
    k_xor_data   = acc_q[63:0];

    if (SHIFT_MODE) begin
      out_valid = !start && (ob_cnt_q != 2'd0);
    end

    case (state_q)
      SP_ABSORB: begin
        in_ready = !start && !last_seen_q && !pend_last_q && (!pend_vld_q || !acc_busy);
        if (acc_busy) begin
          if (lane_idx_q == rate_last_lane) begin
            k_start_perm = 1'b1;
          end
        end else if (!pend_vld_q && last_seen_q) begin
          // Apply SHAKE padding (0x1F at acc_len_q, 0x80 at rate_last_lane[63:56])
          k_xor_data   = acc_q[63:0] ^ pad_word;
          k_start_perm = !SHIFT_MODE || (lane_idx_q == rate_last_lane);
        end
      end

      SP_PAD_TAIL: begin
        if (lane_idx_q == rate_last_lane) begin
          k_start_perm = 1'b1;
        end
      end

      SP_SQUEEZE: begin
        if (!SHIFT_MODE) begin
          out_valid = !start;
          if (out_ready && (lane_idx_q == rate_last_lane)) begin
            k_start_perm = 1'b1;
          end
        end else if (sq_shift && (lane_idx_q == rate_last_lane)) begin
          k_start_perm = 1'b1;
        end
      end

      default: begin
      end
    endcase

    if (SHIFT_MODE) begin
      k_xor_data[63] = k_xor_data[63] ^ k_pad_top_q;
    end
  end

  // ---------------------------------------------------------------------------
  // Sequential Sponge FSM (sync reset on control/valid/pointers; unreset data)
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state_q         <= SP_IDLE;
      mode_256_q      <= 1'b0;
      acc_len_q       <= 4'd0;
      lane_idx_q      <= 5'd0;
      lane_idx_rd_q   <= 40'd0;
      last_seen_q     <= 1'b0;
      pend_vld_q      <= 1'b0;
      pend_last_q     <= 1'b0;
      k_xor_lane_oh_q <= 25'd0;
      k_pad16_q       <= 1'b0;
      k_pad20_q       <= 1'b0;
      k_shift_abs_q   <= 1'b0;
      k_pad_top_q     <= 1'b0;
      ob_cnt_q        <= 2'd0;
    end else if (start) begin
      state_q         <= SP_ABSORB;
      mode_256_q      <= mode_shake256;
      acc_len_q       <= 4'd0;
      lane_idx_q      <= 5'd0;
      lane_idx_rd_q   <= 40'd0;
      last_seen_q     <= 1'b0;
      pend_vld_q      <= 1'b0;
      pend_last_q     <= 1'b0;
      k_xor_lane_oh_q <= 25'd0;
      k_pad16_q       <= 1'b0;
      k_pad20_q       <= 1'b0;
      k_shift_abs_q   <= 1'b0;
      k_pad_top_q     <= 1'b0;
      ob_cnt_q        <= 2'd0;
    end else begin
      sp_state_e  nxt_state;
      logic       nxt_mode_256;
      logic [3:0] nxt_acc_len;
      logic [4:0] nxt_lane_idx;
      logic       nxt_last_seen;
      logic       nxt_pend_vld;
      logic       nxt_xor_absorb;
      logic       nxt_xor_pad;

      nxt_state     = state_q;
      nxt_mode_256  = mode_256_q;
      nxt_acc_len   = acc_len_q;
      nxt_lane_idx  = lane_idx_q;
      nxt_last_seen = last_seen_q;
      nxt_pend_vld  = pend_vld_q;

      case (state_q)
        SP_IDLE: begin
        end

        SP_ABSORB: begin
          if (acc_busy) begin
            nxt_acc_len = acc_len_q - 4'd8;
            acc_len_q   <= nxt_acc_len;
            if (lane_idx_q == rate_last_lane) begin
              nxt_lane_idx  = 5'd0;
              nxt_state     = SP_ABS_PERM;
              lane_idx_q    <= 5'd0;
              lane_idx_rd_q <= 40'd0;
              state_q       <= SP_ABS_PERM;
            end else begin
              nxt_lane_idx  = lane_idx_q + 5'd1;
              lane_idx_q    <= nxt_lane_idx;
              lane_idx_rd_q <= 40'd0;
            end
            if (in_valid && in_ready) begin
              nxt_pend_vld = 1'b1;
              pend_vld_q   <= 1'b1;
              pend_last_q  <= in_last;
            end
          end else if (!pend_vld_q && last_seen_q) begin
            nxt_acc_len   = 4'd0;
            acc_len_q     <= 4'd0;
            lane_idx_rd_q <= 40'd0;
            if (!SHIFT_MODE || (lane_idx_q == rate_last_lane)) begin
              nxt_lane_idx = 5'd0;
              nxt_state    = SP_SQUEEZE_PERM;
              lane_idx_q   <= 5'd0;
              state_q      <= SP_SQUEEZE_PERM;
            end else begin
              nxt_lane_idx = lane_idx_q + 5'd1;
              nxt_state    = SP_PAD_TAIL;
              lane_idx_q   <= nxt_lane_idx;
              state_q      <= SP_PAD_TAIL;
            end
          end else begin
            if (pend_vld_q) begin
              nxt_acc_len   = acc_len_q + pend_cnt_q;
              nxt_last_seen = pend_last_q;
              acc_len_q     <= nxt_acc_len;
              last_seen_q   <= nxt_last_seen;
            end
            if (in_valid && in_ready) begin
              nxt_pend_vld = 1'b1;
              pend_vld_q   <= 1'b1;
              pend_last_q  <= in_last;
            end else begin
              nxt_pend_vld = 1'b0;
              pend_vld_q   <= 1'b0;
              pend_last_q  <= 1'b0;
            end
          end
        end

        SP_ABS_PERM: begin
          if (k_perm_done) begin
            nxt_state = SP_ABSORB;
            state_q   <= SP_ABSORB;
          end
        end

        SP_SQUEEZE_PERM: begin
          if (k_perm_done) begin
            nxt_lane_idx  = 5'd0;
            nxt_state     = SP_SQUEEZE;
            lane_idx_q    <= 5'd0;
            lane_idx_rd_q <= {8{5'd1}};
            state_q       <= SP_SQUEEZE;
          end
        end

        SP_PAD_TAIL: begin
          if (lane_idx_q == rate_last_lane) begin
            nxt_lane_idx = 5'd0;
            nxt_state    = SP_SQUEEZE_PERM;
            lane_idx_q   <= 5'd0;
            state_q      <= SP_SQUEEZE_PERM;
          end else begin
            nxt_lane_idx = lane_idx_q + 5'd1;
            lane_idx_q   <= nxt_lane_idx;
          end
        end

        SP_SQUEEZE: begin
          if (SHIFT_MODE) begin
            if (sq_shift) begin
              if (lane_idx_q == rate_last_lane) begin
                nxt_lane_idx = 5'd0;
                nxt_state    = SP_SQUEEZE_PERM;
                lane_idx_q   <= 5'd0;
                state_q      <= SP_SQUEEZE_PERM;
              end else begin
                nxt_lane_idx = lane_idx_q + 5'd1;
                lane_idx_q   <= nxt_lane_idx;
              end
            end
          end else if (out_ready) begin
            if (lane_idx_q == rate_last_lane) begin
              nxt_lane_idx  = 5'd0;
              nxt_state     = SP_SQUEEZE_PERM;
              lane_idx_q    <= 5'd0;
              lane_idx_rd_q <= 40'd0;
              state_q       <= SP_SQUEEZE_PERM;
            end else begin
              nxt_lane_idx  = lane_idx_q + 5'd1;
              lane_idx_q    <= nxt_lane_idx;
              lane_idx_rd_q <= (lane_idx_q == (rate_last_lane - 5'd1))
                               ? 40'd0 : {8{lane_idx_q + 5'd2}};
            end
          end
        end

        default: begin
          nxt_state = SP_IDLE;
          state_q   <= SP_IDLE;
        end
      endcase

      nxt_xor_absorb = (nxt_state == SP_ABSORB) && nxt_acc_len[3];
      nxt_xor_pad    = (nxt_state == SP_ABSORB) && !nxt_acc_len[3] && !nxt_pend_vld && nxt_last_seen;
      for (int i = 0; i < 25; i++) begin
        if ((i < RATE_LANES) && !SHIFT_MODE) begin
          k_xor_lane_oh_q[i] <= (nxt_xor_absorb || nxt_xor_pad) && (nxt_lane_idx == i[4:0]);
        end else begin
          k_xor_lane_oh_q[i] <= 1'b0;
        end
      end
      k_pad16_q <= !SHIFT_MODE && nxt_xor_pad && nxt_mode_256;
      k_pad20_q <= !SHIFT_MODE && nxt_xor_pad && !nxt_mode_256;

      if (SHIFT_MODE) begin
        k_shift_abs_q <= nxt_xor_absorb || nxt_xor_pad || (nxt_state == SP_PAD_TAIL);
        k_pad_top_q   <= (nxt_xor_pad || (nxt_state == SP_PAD_TAIL)) &&
                         (nxt_lane_idx == rate_last_lane);
        case ({sq_shift, ob_pop})
          2'b10:   ob_cnt_q <= ob_cnt_q + 2'd1;
          2'b01:   ob_cnt_q <= ob_cnt_q - 2'd1;
          default: ob_cnt_q <= ob_cnt_q;
        endcase
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (start) begin
      acc_q <= 128'd0;
    end else begin
      case (state_q)
        SP_ABSORB: begin
          if (acc_busy) begin
            acc_q <= {64'd0, acc_q[127:64]};
            if (in_valid && in_ready) begin
              pend_data_q <= comp_data;
              pend_cnt_q  <= comp_cnt;
            end
          end else if (!pend_vld_q && last_seen_q) begin
            acc_q <= 128'd0;
          end else begin
            if (pend_vld_q) begin
              acc_q <= acc_q | ({64'd0, pend_data_q} << {acc_len_q[2:0], 3'b000});
            end
            if (in_valid && in_ready) begin
              pend_data_q <= comp_data;
              pend_cnt_q  <= comp_cnt;
            end
          end
        end

        SP_SQUEEZE_PERM: begin
          if (!SHIFT_MODE && k_perm_done) begin
            out_data_q <= k_rd_data;
          end
        end

        SP_SQUEEZE: begin
          if (!SHIFT_MODE && out_ready && (lane_idx_q != rate_last_lane)) begin
            out_data_q <= k_rd_data;
          end
        end

        default: begin
        end
      endcase
    end
  end

  // SHIFT_MODE squeeze FIFO data (unreset; ob_cnt_q qualifies validity)
  always_ff @(posedge clk_sys) begin
    if (SHIFT_MODE) begin
      if ((sq_shift && ((ob_cnt_q == 2'd0) || ((ob_cnt_q == 2'd1) && ob_pop)))) begin
        ob0_q <= k_rd_data;
      end else if (ob_pop) begin
        ob0_q <= ob1_q;
      end
      if (sq_shift && (ob_cnt_q == 2'd1) && !ob_pop) begin
        ob1_q <= k_rd_data;
      end
    end
  end

endmodule : keccak_sponge
