// =============================================================================
// File        : tb/unit/tb_pwm_8lane_4p_wrap.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Cocotb VPI wrapper for pwm_8lane in slice-parallel mode
//               (NUM_MEM_PORTS=4, port s <-> ctx_mem_pool BRAM slice s), with
//               the same stream port masks mcsa_core uses. Splits the 4x184b
//               rdata/wdata buses into 184b ports to stay within the VPI
//               512-bit string buffer limit.
// =============================================================================

module tb_pwm_8lane_4p_wrap #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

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

  output logic [3:0]          mem_req_valid,
  input  logic [3:0]          mem_req_ready,
  output logic [3:0]          mem_we,
  output logic [4*CTX_W-1:0]  mem_ctx_id,
  output logic [15:0]         mem_bank_id,
  output logic [23:0]         mem_poly_idx,
  output logic [19:0]         mem_word_idx,
  output logic [WORD_W-1:0]   p0_wdata,
  output logic [WORD_W-1:0]   p1_wdata,
  output logic [WORD_W-1:0]   p2_wdata,
  output logic [WORD_W-1:0]   p3_wdata,
  input  logic [WORD_W-1:0]   p0_rdata,
  input  logic [WORD_W-1:0]   p1_rdata,
  input  logic [WORD_W-1:0]   p2_rdata,
  input  logic [WORD_W-1:0]   p3_rdata,
  input  logic [3:0]          mem_rvalid,
  output logic [3:0]          mem_slice_vld,

  output logic                pwm_busy
);

  logic [4*WORD_W-1:0] packed_wdata;
  logic [4*WORD_W-1:0] packed_rdata;

  assign p0_wdata     = packed_wdata[0*WORD_W +: WORD_W];
  assign p1_wdata     = packed_wdata[1*WORD_W +: WORD_W];
  assign p2_wdata     = packed_wdata[2*WORD_W +: WORD_W];
  assign p3_wdata     = packed_wdata[3*WORD_W +: WORD_W];
  assign packed_rdata = {p3_rdata, p2_rdata, p1_rdata, p0_rdata};

  pwm_8lane #(
    .CTX_W         (CTX_W),
    .WORD_W        (WORD_W),
    .NUM_MEM_PORTS (4),
    .A_PORT_MASK   (4'b1001),  // MAT_A, KEYS/SCRATCH/META
    .B_PORT_MASK   (4'b1110),  // Y, W, KEYS/SCRATCH/META
    .D_PORT_MASK   (4'b0100),  // W (MSUB_SH13 accumulator reads)
    .W_PORT_MASK   (4'b1100)   // W, KEYS/SCRATCH/META (PWM write slices)
  ) u_dut (
    .clk_sys        (clk_sys),
    .rst_n          (rst_n),
    .soft_reset     (soft_reset),
    .cmd_valid      (cmd_valid),
    .cmd_ready      (cmd_ready),
    .cmd_ctx_id     (cmd_ctx_id),
    .cmd_engine_op  (cmd_engine_op),
    .cmd_sec_lvl    (cmd_sec_lvl),
    .cmd_src_a_bank (cmd_src_a_bank),
    .cmd_src_a_poly (cmd_src_a_poly),
    .cmd_src_b_bank (cmd_src_b_bank),
    .cmd_src_b_poly (cmd_src_b_poly),
    .cmd_dst_bank   (cmd_dst_bank),
    .cmd_dst_poly   (cmd_dst_poly),
    .done_valid     (done_valid),
    .done_ctx_id    (done_ctx_id),
    .poly_fail_flag (poly_fail_flag),
    .mem_req_valid  (mem_req_valid),
    .mem_req_ready  (mem_req_ready),
    .mem_we         (mem_we),
    .mem_ctx_id     (mem_ctx_id),
    .mem_bank_id    (mem_bank_id),
    .mem_poly_idx   (mem_poly_idx),
    .mem_word_idx   (mem_word_idx),
    .mem_wdata      (packed_wdata),
    .mem_rdata      (packed_rdata),
    .mem_rvalid     (mem_rvalid),
    .mem_slice_vld  (mem_slice_vld),
    .pwm_busy       (pwm_busy)
  );

endmodule : tb_pwm_8lane_4p_wrap
