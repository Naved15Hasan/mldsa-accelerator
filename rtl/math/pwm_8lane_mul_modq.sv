// =============================================================================
// File        : rtl/math/pwm_8lane_mul_modq.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 24x23 modular multiplier using 2 cascaded DSP48E1 slices
//               (splitting 23-bit operand into [22:17] and [16:0] via
//               PCOUT >> 17) followed by 2-stage shift-and-add reduction
//               modulo q = 2^23 - 2^13 + 1.
//               Total latency: 6 clock cycles; output in [0, 2q).
// =============================================================================

module pwm_8lane_mul_modq (
  input  logic        clk_sys,
  input  logic        rst_n,
  input  logic [23:0] a_in,     // Unsigned [0, 2q) < 2^24
  input  logic [22:0] b_in,     // Unsigned [0, q)  < 2^23
  output logic [23:0] res_out   // Unsigned [0, 2q)
);

  localparam logic [25:0] TWO_Q_26 = 26'd16760834;

  // ---------------------------------------------------------------------------
  // Stage 1-4: 2-DSP Cascade Multiplication (P = a_in * b_in, 47-bit unsigned)
  //   DSP0: P0 = a_in * b_in[16:0]                   (3 cyc: A1/B1 -> M -> P0)
  //   DSP1: P1 = (PCOUT >>> 17) + a_in * b_in[22:17] (4 cyc: A2/B2 -> M -> P1)
  //   p0_lo_d1 aligns P0[16:0] with P1 at cycle 4.
  // ---------------------------------------------------------------------------
  logic [46:0] prod;

`ifdef SYNTHESIS
  logic [47:0] dsp0_pcout;
  logic [47:0] dsp0_p;
  logic [47:0] dsp1_p;
  logic [16:0] p0_lo_d1;

  (* DONT_TOUCH = "TRUE" *)
  DSP48E1 #(
    .ACASCREG           (1),
    .ADREG              (0),
    .ALUMODEREG         (0),
    .AREG               (1),
    .AUTORESET_PATDET   ("NO_RESET"),
    .A_INPUT            ("DIRECT"),
    .BCASCREG           (1),
    .BREG               (1),
    .B_INPUT            ("DIRECT"),
    .CARRYINREG         (0),
    .CARRYINSELREG      (0),
    .CREG               (0),
    .DREG               (0),
    .INMODEREG          (0),
    .MREG               (1),
    .OPMODEREG          (0),
    .PREG               (1),
    .USE_DPORT          ("FALSE"),
    .USE_MULT           ("MULTIPLY"),
    .USE_PATTERN_DETECT ("NO_PATDET"),
    .USE_SIMD           ("ONE48")
  ) u_dsp0 (
    .ACOUT          (),
    .BCOUT          (),
    .CARRYCASCOUT   (),
    .CARRYOUT       (),
    .MULTSIGNOUT    (),
    .OVERFLOW       (),
    .P              (dsp0_p),
    .PATTERNBDETECT (),
    .PATTERNDETECT  (),
    .PCOUT          (dsp0_pcout),
    .UNDERFLOW      (),
    .A              ({6'b0, a_in}),
    .ACIN           (30'b0),
    .ALUMODE        (4'b0000),
    .B              ({1'b0, b_in[16:0]}),
    .BCIN           (18'b0),
    .C              (48'b0),
    .CARRYCASCIN    (1'b0),
    .CARRYIN        (1'b0),
    .CARRYINSEL     (3'b000),
    .CEA1           (1'b0),
    .CEA2           (1'b1),
    .CEAD           (1'b0),
    .CEALUMODE      (1'b1),
    .CEB1           (1'b0),
    .CEB2           (1'b1),
    .CEC            (1'b0),
    .CECARRYIN      (1'b0),
    .CECTRL         (1'b1),
    .CED            (1'b0),
    .CEINMODE       (1'b1),
    .CEM            (1'b1),
    .CEP            (1'b1),
    .CLK            (clk_sys),
    .D              (25'b0),
    .INMODE         (5'b00000),
    .MULTSIGNIN     (1'b0),
    .OPMODE         (7'b000_01_01),
    .PCIN           (48'b0),
    .RSTA           (1'b0),
    .RSTALLCARRYIN  (1'b0),
    .RSTALUMODE     (1'b0),
    .RSTB           (1'b0),
    .RSTC           (1'b0),
    .RSTCTRL        (1'b0),
    .RSTD           (1'b0),
    .RSTINMODE      (1'b0),
    .RSTM           (1'b0),
    .RSTP           (1'b0)
  );

  (* DONT_TOUCH = "TRUE" *)
  DSP48E1 #(
    .ACASCREG           (2),
    .ADREG              (0),
    .ALUMODEREG         (0),
    .AREG               (2),
    .AUTORESET_PATDET   ("NO_RESET"),
    .A_INPUT            ("DIRECT"),
    .BCASCREG           (2),
    .BREG               (2),
    .B_INPUT            ("DIRECT"),
    .CARRYINREG         (0),
    .CARRYINSELREG      (0),
    .CREG               (0),
    .DREG               (0),
    .INMODEREG          (0),
    .MREG               (1),
    .OPMODEREG          (0),
    .PREG               (1),
    .USE_DPORT          ("FALSE"),
    .USE_MULT           ("MULTIPLY"),
    .USE_PATTERN_DETECT ("NO_PATDET"),
    .USE_SIMD           ("ONE48")
  ) u_dsp1 (
    .ACOUT          (),
    .BCOUT          (),
    .CARRYCASCOUT   (),
    .CARRYOUT       (),
    .MULTSIGNOUT    (),
    .OVERFLOW       (),
    .P              (dsp1_p),
    .PATTERNBDETECT (),
    .PATTERNDETECT  (),
    .PCOUT          (),
    .UNDERFLOW      (),
    .A              ({6'b0, a_in}),
    .ACIN           (30'b0),
    .ALUMODE        (4'b0000),
    .B              ({12'b0, b_in[22:17]}),
    .BCIN           (18'b0),
    .C              (48'b0),
    .CARRYCASCIN    (1'b0),
    .CARRYIN        (1'b0),
    .CARRYINSEL     (3'b000),
    .CEA1           (1'b1),
    .CEA2           (1'b1),
    .CEAD           (1'b0),
    .CEALUMODE      (1'b1),
    .CEB1           (1'b1),
    .CEB2           (1'b1),
    .CEC            (1'b0),
    .CECARRYIN      (1'b0),
    .CECTRL         (1'b1),
    .CED            (1'b0),
    .CEINMODE       (1'b1),
    .CEM            (1'b1),
    .CEP            (1'b1),
    .CLK            (clk_sys),
    .D              (25'b0),
    .INMODE         (5'b00000),
    .MULTSIGNIN     (1'b0),
    .OPMODE         (7'b101_01_01),
    .PCIN           (dsp0_pcout),
    .RSTA           (1'b0),
    .RSTALLCARRYIN  (1'b0),
    .RSTALUMODE     (1'b0),
    .RSTB           (1'b0),
    .RSTC           (1'b0),
    .RSTCTRL        (1'b0),
    .RSTD           (1'b0),
    .RSTINMODE      (1'b0),
    .RSTM           (1'b0),
    .RSTP           (1'b0)
  );

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      p0_lo_d1 <= 17'b0;
    end else begin
      p0_lo_d1 <= dsp0_p[16:0];
    end
  end

  assign prod = {dsp1_p[29:0], p0_lo_d1};
`else
  // Cycle-exact 4-stage behavioral model of the 2-DSP cascade (PCOUT >> 17)
  logic [23:0] a0_r1;
  logic [16:0] b0_r1;
  logic [40:0] m0_r;
  logic [40:0] p0_r;
  logic [16:0] p0_lo_d1;

  logic [23:0] a1_r1, a1_r2;
  logic [5:0]  b1_r1, b1_r2;
  logic [29:0] m1_r;
  logic [29:0] p1_r;

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      a0_r1    <= 24'b0;
      b0_r1    <= 17'b0;
      m0_r     <= 41'b0;
      p0_r     <= 41'b0;
      p0_lo_d1 <= 17'b0;
      a1_r1    <= 24'b0;
      a1_r2    <= 24'b0;
      b1_r1    <= 6'b0;
      b1_r2    <= 6'b0;
      m1_r     <= 30'b0;
      p1_r     <= 30'b0;
    end else begin
      // DSP0: 3-stage pipeline
      a0_r1    <= a_in;
      b0_r1    <= b_in[16:0];
      m0_r     <= {17'b0, a0_r1} * {24'b0, b0_r1};
      p0_r     <= m0_r;
      p0_lo_d1 <= p0_r[16:0];

      // DSP1: 4-stage pipeline with PCIN >> 17 add
      a1_r1    <= a_in;
      b1_r1    <= b_in[22:17];
      a1_r2    <= a1_r1;
      b1_r2    <= b1_r1;
      m1_r     <= {6'b0, a1_r2} * {24'b0, b1_r2};
      p1_r     <= m1_r + {6'b0, p0_r[40:17]};
    end
  end

  assign prod = {p1_r, p0_lo_d1};
`endif

  // ---------------------------------------------------------------------------
  // Stage 5-6: 2-Stage Shift-and-Add Modulo q = 2^23 - 2^13 + 1
  //   Decompose prod[46:0] into c0[22:0], c1[9:0], c2[9:0], c3[3:0].
  //   T = c0 + ((c1+c2+c3) << 13) - ((c2+c3) << 10) - (c3 << 20) - (c1+c2+c3) + 2q
  //   Reduced via 3:2 CSA tree to a single 26-bit CPA for timing closure.
  //   U = T[22:0] + (T[25:23] << 13) - T[25:23]  in [0, 2q)
  // ---------------------------------------------------------------------------
  localparam logic [25:0] CSA_K_26 = 26'd16760821; // TWO_Q_26 + 2 - 15

  function automatic void csa3_2_26(
    input  logic [25:0] a,
    input  logic [25:0] b,
    input  logic [25:0] c,
    output logic [25:0] s,
    output logic [25:0] cry
  );
    logic [24:0] maj;
    begin
      s   = a ^ b ^ c;
      maj = (a[24:0] & b[24:0]) | (a[24:0] & c[24:0]) | (b[24:0] & c[24:0]);
      cry = {maj, 1'b0};
    end
  endfunction

  logic [22:0] c0;
  logic [9:0]  c1, c2;
  logic [3:0]  c3;
  logic [25:0] csa_v0, csa_v1, csa_v2, csa_v3, csa_v4, csa_v5, csa_v6;
  logic [25:0] csa_s1, csa_c1, csa_s2, csa_c2, csa_s3, csa_c3;
  logic [25:0] csa_s4, csa_c4, csa_s5, csa_c5, csa_s6, csa_c6;
  logic [25:0] csa_s7, csa_c7;
  logic [25:0] t_next;
  logic [25:0] t_reg;

  always_comb begin
    c0 = prod[22:0];
    c1 = prod[32:23];
    c2 = prod[42:33];
    c3 = prod[46:43];

    csa_v0 = {3'b0, c0};
    csa_v1 = {3'b0, c1, 13'b0};
    csa_v2 = {3'b0, c2, 13'b0};
    csa_v3 = {9'b0, c3, 13'b0};
    csa_v4 = ~{2'b0, c3, c2, c1};
    csa_v5 = ~{12'b0, c3, c2};
    csa_v6 = {22'b0, ~c3};

    csa3_2_26(csa_v0, csa_v1, csa_v2, csa_s1, csa_c1);
    csa3_2_26(csa_v3, csa_v4, csa_v5, csa_s2, csa_c2);
    csa_s3 = csa_v6 ^ CSA_K_26;
    csa_c3 = {(csa_v6[24:0] & CSA_K_26[24:0]), 1'b0};

    csa3_2_26(csa_s1, csa_c1, csa_s2, csa_s4, csa_c4);
    csa3_2_26(csa_c2, csa_s3, csa_c3, csa_s5, csa_c5);

    csa3_2_26(csa_s4, csa_c4, csa_s5, csa_s6, csa_c6);
    csa3_2_26(csa_s6, csa_c6, csa_c5, csa_s7, csa_c7);

    t_next = csa_s7 + csa_c7;
  end

  logic [23:0] u_next;
  logic [23:0] u_reg;

  assign u_next = ({1'b0, t_reg[22:0]} + {8'b0, t_reg[25:23], 13'b0}) - {21'b0, t_reg[25:23]};

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      t_reg <= 26'b0;
      u_reg <= 24'b0;
    end else begin
      t_reg <= t_next;
      u_reg <= u_next;
    end
  end

  assign res_out = u_reg;

endmodule : pwm_8lane_mul_modq
