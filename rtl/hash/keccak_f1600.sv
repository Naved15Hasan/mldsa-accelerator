// =============================================================================
// File        : rtl/hash/keccak_f1600.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 1-Round/Cycle Keccak-f[1600] Permutation Core (24 cyc/perm).
//               - Pure stateless permutation engine (no per-context state).
//               - Supports 64-bit lane XOR absorb (plus optional simultaneous
//                 0x80<<56 rate-top padding XOR) and combinational lane read.
//               - Target: XC7A100T-1 @ 150 MHz (0 DSP48E1, 0 BRAM36).
// =============================================================================

module keccak_f1600 #(
  parameter bit USE_PREDEC_XOR = 1'b0,
  parameter int RATE_LANES     = 25
) (
  input  logic        clk_sys,
  input  logic        rst_n,
  input  logic        soft_reset,

  // Permutation control
  input  logic        init,         // Synchronous clear of 1600-bit state
  input  logic        start_perm,   // Launch 24-round permutation (round 0..23)
  output logic        perm_busy,    // High while executing rounds 0..23
  output logic        perm_done,    // 1-cycle pulse after round 23 commits

  // Lane XOR absorb (valid when !perm_busy)
  input  logic        xor_en,
  input  logic [4:0]  xor_lane,     // 0..24 (5*y + x)
  input  logic [63:0] xor_data,

  // Simultaneous top-of-rate padding XOR (lane[63] ^= 1, i.e. 0x80 at byte 7)
  input  logic        pad_top_en,
  input  logic [4:0]  pad_top_lane, // 0..24

  // Pre-decoded one-hot lane write/pad enables (used when USE_PREDEC_XOR == 1)
  input  logic [24:0] xor_lane_oh,
  input  logic        pad_lane16,
  input  logic        pad_lane20,

  // Lane read port (direct read from state registers; 8 byte-slice lane selectors)
  input  logic [39:0] rd_lane_8x,
  output logic [63:0] rd_data
);

  // ---------------------------------------------------------------------------
  // FIPS 202 Table 2 Rotation Offsets r[x, y], indexed by lane = 5*y + x
  // ---------------------------------------------------------------------------
  localparam int RHO_ROT [0:24] = '{
     0,  1, 62, 28, 27, // y = 0: x = 0..4
    36, 44,  6, 55, 20, // y = 1: x = 0..4
     3, 10, 43, 25, 39, // y = 2: x = 0..4
    41, 45, 15, 21,  8, // y = 3: x = 0..4
    18,  2, 61, 56, 14  // y = 4: x = 0..4
  };

  // ---------------------------------------------------------------------------
  // FIPS 202 Round Constants RC[0..23]
  // ---------------------------------------------------------------------------
  function automatic logic [63:0] get_rc(input logic [4:0] rnd);
    case (rnd)
      5'd0:    return 64'h0000000000000001;
      5'd1:    return 64'h0000000000008082;
      5'd2:    return 64'h800000000000808a;
      5'd3:    return 64'h8000000080008000;
      5'd4:    return 64'h000000000000808b;
      5'd5:    return 64'h0000000080000001;
      5'd6:    return 64'h8000000080008081;
      5'd7:    return 64'h8000000000008009;
      5'd8:    return 64'h000000000000008a;
      5'd9:    return 64'h0000000000000088;
      5'd10:   return 64'h0000000080008009;
      5'd11:   return 64'h000000008000000a;
      5'd12:   return 64'h000000008000808b;
      5'd13:   return 64'h800000000000008b;
      5'd14:   return 64'h8000000000008089;
      5'd15:   return 64'h8000000000008003;
      5'd16:   return 64'h8000000000008002;
      5'd17:   return 64'h8000000000000080;
      5'd18:   return 64'h000000000000800a;
      5'd19:   return 64'h800000008000000a;
      5'd20:   return 64'h8000000080008081;
      5'd21:   return 64'h8000000000008080;
      5'd22:   return 64'h0000000080000001;
      5'd23:   return 64'h8000000080008008;
      default: return 64'h0000000000000000;
    endcase
  endfunction

  // State Registers & Round Counter (replicated perm_busy_cell_q cuts fo=1600 -> 32/cell,
  // and 8x replicated rd_lane_8x cuts rd_lane fanout 8x across the 25:1 lane mux).
  logic [63:0] state_q [0:24];
  logic        perm_busy_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 32 *)
`endif
  logic [49:0] perm_busy_cell_q;
  logic [4:0]  round_q;
  logic        perm_done_q;

  /* verilator lint_off UNUSED */
  logic _unused_xor_ports;
  logic _unused_rate_oh;
  assign _unused_rate_oh = (RATE_LANES < 25) ? &{1'b0, xor_lane_oh[24:((RATE_LANES < 25) ? RATE_LANES : 24)]} : 1'b0;
  assign _unused_xor_ports = (USE_PREDEC_XOR
                             ? &{1'b0, xor_en, xor_lane, pad_top_en, pad_top_lane}
                             : &{1'b0, xor_lane_oh, pad_lane16, pad_lane20}) | _unused_rate_oh;
  /* verilator lint_on UNUSED */

  assign perm_busy = perm_busy_q;
  assign perm_done = perm_done_q;

  genvar g_rd;
  generate
    for (g_rd = 0; g_rd < 8; g_rd++) begin : gen_rd_mux
      always_comb begin
        logic [4:0] sel;
        sel = rd_lane_8x[g_rd*5 +: 5];
        rd_data[g_rd*8 +: 8] = 8'd0;
        for (int ln = 0; ln < RATE_LANES; ln++) begin
          if (sel == ln[4:0]) begin
            rd_data[g_rd*8 +: 8] = state_q[ln][g_rd*8 +: 8];
          end
        end
      end
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Combinational 1-Round Keccak-f[1600]: Theta -> Rho/Pi -> Chi -> Iota
  // ---------------------------------------------------------------------------
  logic [63:0] theta_c [0:4];
  logic [63:0] a_theta [0:24];
  logic [63:0] b_lane  [0:24];
  logic [63:0] a_chi   [0:24];
  logic [63:0] round_next [0:24];

  // Step 2: Rho & Pi via elaboration-time constant shifts and lane wiring
  genvar gx, gy;
  generate
    for (gy = 0; gy < 5; gy++) begin : gen_pi_y
      for (gx = 0; gx < 5; gx++) begin : gen_pi_x
        localparam int SRC_IDX = 5 * gy + gx;
        localparam int DST_X   = gy;
        localparam int DST_Y   = (2 * gx + 3 * gy) % 5;
        localparam int DST_IDX = 5 * DST_Y + DST_X;
        localparam int SH      = RHO_ROT[SRC_IDX];
        if (SH == 0) begin : gen_sh0
          assign b_lane[DST_IDX] = a_theta[SRC_IDX];
        end else begin : gen_shn
          assign b_lane[DST_IDX] = {a_theta[SRC_IDX][63-SH:0],
                                    a_theta[SRC_IDX][63:64-SH]};
        end
      end
    end
  endgenerate

  always_comb begin
    // Step 1: Theta (fold theta_d into a_theta LUT3 to eliminate 320 LUT2s + 1 LUT level)
    for (int x = 0; x < 5; x++) begin
      theta_c[x] = state_q[x] ^ state_q[5 + x] ^ state_q[10 + x] ^
                   state_q[15 + x] ^ state_q[20 + x];
    end
    for (int y = 0; y < 5; y++) begin
      for (int x = 0; x < 5; x++) begin
        a_theta[5 * y + x] = state_q[5 * y + x] ^
                             theta_c[(x + 4) % 5] ^
                             {theta_c[(x + 1) % 5][62:0], theta_c[(x + 1) % 5][63]};
      end
    end
  end

  always_comb begin
    // Step 3: Chi
    for (int y = 0; y < 5; y++) begin
      for (int x = 0; x < 5; x++) begin
        a_chi[5 * y + x] = b_lane[5 * y + x] ^
                           ((~b_lane[5 * y + ((x + 1) % 5)]) &
                             b_lane[5 * y + ((x + 2) % 5)]);
      end
    end

    // Step 4: Iota
    round_next[0] = a_chi[0] ^ get_rc(round_q);
    for (int i = 1; i < 25; i++) begin
      round_next[i] = a_chi[i];
    end
  end

  // ---------------------------------------------------------------------------
  // State Sequential Update (Split control vs 1600-bit FDRE state array)
  //   Using synchronous reset (!rst_n || init) on state_q lets Vivado pack init
  //   into the dedicated hardware SR pin of FDREs instead of ~2k extra LUTs.
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      perm_busy_q      <= 1'b0;
      perm_busy_cell_q <= 50'd0;
      round_q          <= 5'd0;
      perm_done_q      <= 1'b0;
    end else begin
      perm_done_q <= 1'b0;
      if (init) begin
        perm_busy_q      <= 1'b0;
        perm_busy_cell_q <= 50'd0;
        round_q          <= 5'd0;
      end else if (perm_busy_q) begin
        if (round_q == 5'd23) begin
          perm_busy_q      <= 1'b0;
          perm_busy_cell_q <= 50'd0;
          round_q          <= 5'd0;
          perm_done_q      <= 1'b1;
        end else begin
          round_q <= round_q + 5'd1;
        end
      end else if (start_perm) begin
        perm_busy_q      <= 1'b1;
        perm_busy_cell_q <= {50{1'b1}};
        round_q          <= 5'd0;
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (init) begin
      for (int i = 0; i < 25; i++) begin
        state_q[i] <= 64'd0;
      end
    end else if (USE_PREDEC_XOR) begin
      for (int idx = 0; idx < 25; idx++) begin
        if (idx < RATE_LANES) begin
          logic hit_xor_i;
          logic hit_pad_i;
          hit_xor_i = xor_lane_oh[idx];
          hit_pad_i = (idx == 16) ? pad_lane16 : ((idx == 20) ? pad_lane20 : 1'b0);

          if (perm_busy_cell_q[2*idx]) begin
            state_q[idx][31:0] <= round_next[idx][31:0];
          end else if (hit_xor_i) begin
            state_q[idx][31:0] <= state_q[idx][31:0] ^ xor_data[31:0];
          end

          if (perm_busy_cell_q[2*idx + 1]) begin
            state_q[idx][63:32] <= round_next[idx][63:32];
          end else begin
            if (hit_xor_i) begin
              state_q[idx][62:32] <= state_q[idx][62:32] ^ xor_data[62:32];
            end
            if (hit_xor_i || hit_pad_i) begin
              state_q[idx][63] <= state_q[idx][63] ^ (hit_xor_i ? xor_data[63] : 1'b0) ^ hit_pad_i;
            end
          end
        end else begin
          if (perm_busy_cell_q[2*idx]) begin
            state_q[idx][31:0] <= round_next[idx][31:0];
          end
          if (perm_busy_cell_q[2*idx + 1]) begin
            state_q[idx][63:32] <= round_next[idx][63:32];
          end
        end
      end
    end else begin
      for (int y = 0; y < 5; y++) begin
        for (int x = 0; x < 5; x++) begin
          int idx;
          logic hit_xor;
          logic hit_pad;
          idx     = 5 * y + x;
          hit_xor = xor_en && ({27'd0, xor_lane} == idx);
          hit_pad = pad_top_en && ({27'd0, pad_top_lane} == idx);

          if (perm_busy_cell_q[2*idx]) begin
            state_q[idx][31:0] <= round_next[idx][31:0];
          end else if (hit_xor || hit_pad) begin
            state_q[idx][31:0] <= state_q[idx][31:0] ^ (hit_xor ? xor_data[31:0] : 32'd0);
          end

          if (perm_busy_cell_q[2*idx + 1]) begin
            state_q[idx][63:32] <= round_next[idx][63:32];
          end else if (hit_xor || hit_pad) begin
            state_q[idx][63:32] <= state_q[idx][63:32] ^
                                   (hit_xor ? xor_data[63:32] : 32'd0) ^
                                   (hit_pad ? 32'h8000_0000 : 32'd0);
          end
        end
      end
    end
  end

endmodule : keccak_f1600
