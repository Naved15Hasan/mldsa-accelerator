// =============================================================================
// File        : rtl/hash/mu_gen_standalone.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Standalone wrapper coupling mu_gen + keccak_sponge + keccak_f1600
//               for unit testing and dedicated Mu-Gen configurations.
// =============================================================================

module mu_gen_standalone #(
  parameter int         CTX_W        = mcsa_pkg::CTX_W,
  parameter int         WORD_W       = mcsa_pkg::WORD_W,
  parameter logic [5:0] META_TR_POLY = 6'd2,
  parameter logic [5:0] META_MU_POLY = 6'd3
) (
  input  logic                clk_sys,
  input  logic                rst_n,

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

  // Status
  output logic                mu_busy
);

  logic        sp_start;
  logic        sp_mode_shake256;
  logic        sp_in_valid;
  logic        sp_in_ready;
  logic [63:0] sp_in_data;
  logic [7:0]  sp_in_keep;
  logic        sp_in_last;
  logic        sp_out_valid;
  logic        sp_out_ready;
  logic [63:0] sp_out_data;
  logic        sp_busy;

  logic        _unused_nxt_req_vld;
  logic [CTX_W-1:0] _unused_nxt_ctx_id;
  /* verilator lint_off UNUSED */
  logic _unused_sp_busy;
  assign _unused_sp_busy = &{1'b0, sp_busy, _unused_nxt_req_vld, _unused_nxt_ctx_id};
  /* verilator lint_on UNUSED */

  keccak_sponge u_sponge (
    .clk_sys       (clk_sys),
    .rst_n         (rst_n),
    .soft_reset    (1'b0),
    .start         (sp_start),
    .mode_shake256 (sp_mode_shake256),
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

  mu_gen #(
    .CTX_W        (CTX_W),
    .WORD_W       (WORD_W),
    .META_TR_POLY (META_TR_POLY),
    .META_MU_POLY (META_MU_POLY)
  ) u_mu_gen (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         (1'b0),
    .s_axis_tdata       (s_axis_tdata),
    .s_axis_tkeep       (s_axis_tkeep),
    .s_axis_tvalid      (s_axis_tvalid),
    .s_axis_tready      (s_axis_tready),
    .s_axis_tlast       (s_axis_tlast),
    .s_axis_ctx_id      (s_axis_ctx_id),
    .s_axis_ext_mu_mode (s_axis_ext_mu_mode),
    .s_axis_ctx_len     (s_axis_ctx_len),
    .mu_done            (mu_done),
    .done_ctx_id        (done_ctx_id),
    .mem_req_valid      (mem_req_valid),
    .mem_req_ready      (mem_req_ready),
    .mem_we             (mem_we),
    .mem_ctx_id         (mem_ctx_id),
    .mem_bank_id        (mem_bank_id),
    .mem_poly_idx       (mem_poly_idx),
    .mem_word_idx       (mem_word_idx),
    .mem_wdata          (mem_wdata),
    .mem_rdata          (mem_rdata),
    .mem_rvalid         (mem_rvalid),
    .nxt_mem_req_valid  (_unused_nxt_req_vld),
    .nxt_mem_ctx_id     (_unused_nxt_ctx_id),
    .sp_start           (sp_start),
    .sp_mode_shake256   (sp_mode_shake256),
    .sp_in_valid        (sp_in_valid),
    .sp_in_ready        (sp_in_ready),
    .sp_in_data         (sp_in_data),
    .sp_in_keep         (sp_in_keep),
    .sp_in_last         (sp_in_last),
    .sp_out_valid       (sp_out_valid),
    .sp_out_ready       (sp_out_ready),
    .sp_out_data        (sp_out_data),
    .mu_busy            (mu_busy)
  );

endmodule : mu_gen_standalone
