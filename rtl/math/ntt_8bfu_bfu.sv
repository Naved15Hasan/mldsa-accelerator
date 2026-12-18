// =============================================================================
// File        : rtl/math/ntt_8bfu_bfu.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Single Butterfly Unit (BFU) using lazy redundant [0, 4q)
//               internal 25-bit datapath with [0, 2q) canonical 24-bit outputs.
//               Supports Forward NTT (Cooley-Tukey), Inverse NTT (Gentleman-Sande),
//               and 1/N scaling reuse mode.
//               Pipeline latency: 8 clock cycles from inputs to outputs.
// =============================================================================

module ntt_8bfu_bfu #(
  parameter bit INPUT_2Q = 1'b0
) (
  input  logic        clk_sys,
  input  logic        rst_n,
  input  logic        is_intt,     // 0 = CT (NTT), 1 = GS (INTT)
  input  logic        scale_mode,  // 1 = multiply u_in (mod 2q) by zeta_in
  input  logic [24:0] u_in,        // [0, 4q)
  input  logic [24:0] v_in,        // [0, 4q)
  input  logic [22:0] zeta_in,     // [0, q)
  output logic [23:0] u_out,       // [0, 2q)
  output logic [23:0] v_out,       // [0, 2q)
  output logic [23:0] mul_res_out  // [0, 2q)
);

  localparam logic [24:0] TWO_Q_25 = 25'd16760834;
  localparam logic [23:0] TWO_Q_24 = 24'd16760834;

  // ---------------------------------------------------------------------------
  // Stage 1: Input reduction [0, 4q) -> [0, 2q) (bypassed if INPUT_2Q=1) + reg
  // ---------------------------------------------------------------------------
  logic [23:0] u_2q, v_2q;
  logic [23:0] u_2q_r, v_2q_r;
  logic [22:0] zeta_r;
  logic        is_intt_r1, scale_r1;

  generate
    if (INPUT_2Q) begin : gen_in_2q
      /* verilator lint_off UNUSED */
      logic _unused_in_msb;
      assign _unused_in_msb = &{1'b0, u_in[24], v_in[24]};
      /* verilator lint_on UNUSED */
      assign u_2q = u_in[23:0];
      assign v_2q = v_in[23:0];
    end else begin : gen_in_4q
      /* verilator lint_off UNUSED */
      logic [25:0] u_sub_2q, v_sub_2q;
      /* verilator lint_on UNUSED */
      always_comb begin
        u_sub_2q = {1'b0, u_in} - {1'b0, TWO_Q_25};
        v_sub_2q = {1'b0, v_in} - {1'b0, TWO_Q_25};
        u_2q     = u_sub_2q[25] ? u_in[23:0] : u_sub_2q[23:0];
        v_2q     = v_sub_2q[25] ? v_in[23:0] : v_sub_2q[23:0];
      end
    end
  endgenerate

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      u_2q_r     <= 24'b0;
      v_2q_r     <= 24'b0;
      zeta_r     <= 23'b0;
      is_intt_r1 <= 1'b0;
      scale_r1   <= 1'b0;
    end else begin
      u_2q_r     <= u_2q;
      v_2q_r     <= v_2q;
      zeta_r     <= zeta_in;
      is_intt_r1 <= is_intt;
      scale_r1   <= scale_mode;
    end
  end

  // ---------------------------------------------------------------------------
  // Stage 2..7: GS (v_2q - u_2q) mod 2q + 6-cycle 2-DSP modular multiplier
  // ---------------------------------------------------------------------------
  logic [24:0] diff_vu;
  logic [23:0] gs_csa_s, diff_plus_2q;
  logic [22:0] gs_csa_c;
  logic [23:0] gs_diff;
  logic [23:0] mul_a;
  logic [24:0] u_pipe_in;

  always_comb begin
    diff_vu      = {1'b0, v_2q_r} - {1'b0, u_2q_r};
    // Parallel 3:2 CSA + CPA for (v_2q_r - u_2q_r + 2q) mod 2^24 cuts sequential CARRY4 chain
    gs_csa_s     = v_2q_r ^ (~u_2q_r) ^ TWO_Q_24;
    gs_csa_c     = (v_2q_r[22:0] & (~u_2q_r[22:0])) |
                   (v_2q_r[22:0] & TWO_Q_24[22:0]) |
                   ((~u_2q_r[22:0]) & TWO_Q_24[22:0]);
    diff_plus_2q = gs_csa_s + {gs_csa_c, 1'b1};
    gs_diff      = diff_vu[24] ? diff_plus_2q : diff_vu[23:0];
    mul_a        = scale_r1 ? u_2q_r : (is_intt_r1 ? gs_diff : v_2q_r);
    u_pipe_in    = is_intt_r1 ? ({1'b0, u_2q_r} + {1'b0, v_2q_r}) : {1'b0, u_2q_r};
  end

  logic [23:0] mul_res;
  logic [24:0] u_pipe0_r;
  logic [23:0] u_pipe2q [1:5];
  logic [24:0] u_plus_2q_r;
  logic [25:0] u_minus_2q_r;
  logic        is_intt_pipe [0:5];

  ntt_8bfu_mul_modq u_mul_modq (
    .clk_sys (clk_sys),
    .rst_n   (rst_n),
    .a_in    (mul_a),
    .b_in    (zeta_r),
    .res_out (mul_res)
  );

  // Reduce GS u_2q + v_2q from [0, 4q) -> [0, 2q) between Stage 2 and Stage 3
  // so Stage 8 needs only a single parallel CARRY4 depth for CT mod 2q reduction.
  /* verilator lint_off UNUSED */
  logic [25:0] u_pipe0_sub_2q;
  /* verilator lint_on UNUSED */
  logic [23:0] u_pipe0_2q;
  assign u_pipe0_sub_2q = {1'b0, u_pipe0_r} - {1'b0, TWO_Q_25};
  assign u_pipe0_2q     = (!is_intt_pipe[0] || u_pipe0_sub_2q[25])
                          ? u_pipe0_r[23:0]
                          : u_pipe0_sub_2q[23:0];

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      u_pipe0_r <= 25'b0;
      for (int i = 1; i < 6; i++) begin
        u_pipe2q[i] <= 24'b0;
      end
      for (int i = 0; i < 6; i++) begin
        is_intt_pipe[i] <= 1'b0;
      end
      u_plus_2q_r  <= 25'b0;
      u_minus_2q_r <= 26'b0;
    end else begin
      u_pipe0_r       <= u_pipe_in;
      u_pipe2q[1]     <= u_pipe0_2q;
      is_intt_pipe[0] <= is_intt_r1;
      is_intt_pipe[1] <= is_intt_pipe[0];
      for (int i = 2; i < 6; i++) begin
        u_pipe2q[i]     <= u_pipe2q[i-1];
        is_intt_pipe[i] <= is_intt_pipe[i-1];
      end
      // Pre-compute u +/- 2q during cycle 6 to keep cycle 7 -> 8 to one CARRY4 level
      u_plus_2q_r  <= {1'b0, u_pipe2q[4]} + {1'b0, TWO_Q_24};
      u_minus_2q_r <= {2'b0, u_pipe2q[4]} - {2'b0, TWO_Q_24};
    end
  end

  // ---------------------------------------------------------------------------
  // Stage 8: Parallel CT mod-2q / GS passthrough [0, 2q) + output register
  // ---------------------------------------------------------------------------
  /* verilator lint_off UNUSED */
  logic [24:0] ct_out0_raw, ct_out1_raw, ct_out1_add;
  logic [25:0] ct_out0_sub;
  /* verilator lint_on UNUSED */
  logic [23:0] ct_out0_2q, ct_out1_2q;
  logic [23:0] u_out_r, v_out_r;
  logic [23:0] mul_res_r;

  assign ct_out0_raw = {1'b0, u_pipe2q[5]} + {1'b0, mul_res};
  assign ct_out0_sub = u_minus_2q_r + {2'b0, mul_res};
  assign ct_out0_2q  = ct_out0_sub[25] ? ct_out0_raw[23:0] : ct_out0_sub[23:0];

  assign ct_out1_raw = {1'b0, u_pipe2q[5]} - {1'b0, mul_res};
  assign ct_out1_add = u_plus_2q_r - {1'b0, mul_res};
  assign ct_out1_2q  = ct_out1_raw[24] ? ct_out1_add[23:0] : ct_out1_raw[23:0];

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      u_out_r   <= 24'b0;
      v_out_r   <= 24'b0;
      mul_res_r <= 24'b0;
    end else begin
      u_out_r   <= is_intt_pipe[5] ? u_pipe2q[5] : ct_out0_2q;
      v_out_r   <= is_intt_pipe[5] ? mul_res     : ct_out1_2q;
      mul_res_r <= mul_res;
    end
  end

  assign u_out       = u_out_r;
  assign v_out       = v_out_r;
  assign mul_res_out = mul_res_r;

endmodule : ntt_8bfu_bfu
