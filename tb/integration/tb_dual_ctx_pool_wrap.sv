// =============================================================================
// File        : tb/integration/tb_dual_ctx_pool_wrap.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : S2_11 Cocotb VPI wrapper: ctx_mem_pool (NUM_CTX=2) with
//               - port 0: shared host-style port (any ctx_id)
//               - port 1: slice-local LOC_PORT (lanes l0 -> ctx 0, l1 -> ctx 1)
//               - per-context rho_tag directory lanes r0 / r1
//               Splits the packed per-context buses into <=256-bit ports
//               (VPI string buffer limit).
// =============================================================================

module tb_dual_ctx_pool_wrap #(
  parameter int NUM_CTX = 2,
  parameter int CTX_W   = 1,
  parameter int WORD_W  = mcsa_pkg::WORD_W
) (
  input  logic               clk_sys,
  input  logic               rst_n,
  input  logic [NUM_CTX-1:0] soft_reset,

  // Port 0: shared host-style port
  input  logic               h_req_valid,
  output logic               h_req_ready,
  input  logic               h_we,
  input  logic [CTX_W-1:0]   h_ctx_id,
  input  logic [3:0]         h_bank_id,
  input  logic [5:0]         h_poly_idx,
  input  logic [4:0]         h_word_idx,
  input  logic [WORD_W-1:0]  h_wdata,
  output logic [WORD_W-1:0]  h_rdata,
  output logic               h_rvalid,

  // Regular mem_* slot of the LOC_PORT (must stay inert)
  output logic               p1_req_ready,
  output logic               p1_rvalid,

  // Slice-local lanes
  input  logic               l0_req_valid,
  output logic               l0_req_ready,
  input  logic               l0_we,
  input  logic [CTX_W-1:0]   l0_ctx_id,
  input  logic [3:0]         l0_bank_id,
  input  logic [5:0]         l0_poly_idx,
  input  logic [4:0]         l0_word_idx,
  input  logic [WORD_W-1:0]  l0_wdata,
  output logic [WORD_W-1:0]  l0_rdata,
  output logic               l0_rvalid,

  input  logic               l1_req_valid,
  output logic               l1_req_ready,
  input  logic               l1_we,
  input  logic [CTX_W-1:0]   l1_ctx_id,
  input  logic [3:0]         l1_bank_id,
  input  logic [5:0]         l1_poly_idx,
  input  logic [4:0]         l1_word_idx,
  input  logic [WORD_W-1:0]  l1_wdata,
  output logic [WORD_W-1:0]  l1_rdata,
  output logic               l1_rvalid,

  // Per-context rho_tag directory lanes
  input  logic [CTX_W-1:0]   r0_chk_ctx_id,
  input  logic [255:0]       r0_chk_val,
  input  logic [1:0]         r0_chk_lvl,
  output logic               r0_hit,
  input  logic               r0_upd_valid,
  input  logic [CTX_W-1:0]   r0_upd_ctx_id,
  input  logic [255:0]       r0_upd_val,
  input  logic [1:0]         r0_upd_lvl,

  input  logic [CTX_W-1:0]   r1_chk_ctx_id,
  input  logic [255:0]       r1_chk_val,
  input  logic [1:0]         r1_chk_lvl,
  output logic               r1_hit,
  input  logic               r1_upd_valid,
  input  logic [CTX_W-1:0]   r1_upd_ctx_id,
  input  logic [255:0]       r1_upd_val,
  input  logic [1:0]         r1_upd_lvl,

  input  logic               rho_inv_valid,
  input  logic [CTX_W-1:0]   rho_inv_ctx_id,
  output logic [NUM_CTX-1:0] rho_tag_valid_vec
);

  localparam int NUM_PORTS = 2;

  logic [NUM_PORTS-1:0]        mem_req_ready;
  logic [NUM_PORTS*WORD_W-1:0] mem_rdata;
  logic [NUM_PORTS-1:0]        mem_rvalid;
  logic [NUM_CTX*WORD_W-1:0]   loc_rdata;
  logic [NUM_CTX-1:0]          loc_req_ready, loc_rvalid;
  logic [NUM_CTX-1:0]          rho_hit;

  assign h_req_ready  = mem_req_ready[0];
  assign h_rdata      = mem_rdata[0 +: WORD_W];
  assign h_rvalid     = mem_rvalid[0];
  assign p1_req_ready = mem_req_ready[1];
  assign p1_rvalid    = mem_rvalid[1];
  assign l0_req_ready = loc_req_ready[0];
  assign l1_req_ready = loc_req_ready[1];
  assign l0_rdata     = loc_rdata[0 +: WORD_W];
  assign l1_rdata     = loc_rdata[WORD_W +: WORD_W];
  assign l0_rvalid    = loc_rvalid[0];
  assign l1_rvalid    = loc_rvalid[1];
  assign r0_hit       = rho_hit[0];
  assign r1_hit       = rho_hit[1];

  /* verilator lint_off UNUSED */
  logic [WORD_W-1:0]   p1_rdata_nc;
  logic [3:0]          grp_req_ready_nc;
  logic [4*WORD_W-1:0] grp_rdata_nc;
  logic [3:0]          grp_rvalid_nc;
  assign p1_rdata_nc = mem_rdata[WORD_W +: WORD_W];
  /* verilator lint_on UNUSED */

  ctx_mem_pool #(
    .NUM_CTX     (NUM_CTX),
    .CTX_W       (CTX_W),
    .WORD_W      (WORD_W),
    .CACHE_MAT_A (1),
    .NUM_PORTS   (NUM_PORTS),
    .LOC_PORT    (1)
  ) u_dut (
    .clk_sys           (clk_sys),
    .rst_n             (rst_n),
    .soft_reset        (soft_reset),
    .mem_req_valid     ({1'b0, h_req_valid}),
    .mem_req_ready     (mem_req_ready),
    .mem_we            ({1'b0, h_we}),
    .mem_ctx_id        ({{CTX_W{1'b0}}, h_ctx_id}),
    .mem_bank_id       ({4'd0, h_bank_id}),
    .mem_poly_idx      ({6'd0, h_poly_idx}),
    .mem_word_idx      ({5'd0, h_word_idx}),
    .mem_wdata         ({{WORD_W{1'b0}}, h_wdata}),
    .mem_rdata         (mem_rdata),
    .mem_rvalid        (mem_rvalid),
    .port_slice_vld_i  ('0),
    .grp_req_valid     (4'h0),
    .grp_req_ready     (grp_req_ready_nc),
    .grp_we            (4'h0),
    .grp_ctx_id        ('0),
    .grp_bank_id       (16'd0),
    .grp_poly_idx      (24'd0),
    .grp_word_idx      (20'd0),
    .grp_wdata         ('0),
    .grp_rdata         (grp_rdata_nc),
    .grp_rvalid        (grp_rvalid_nc),
    .loc_req_valid     ({l1_req_valid, l0_req_valid}),
    .loc_req_ready     (loc_req_ready),
    .loc_we            ({l1_we, l0_we}),
    .loc_ctx_id        ({l1_ctx_id, l0_ctx_id}),
    .loc_bank_id       ({l1_bank_id, l0_bank_id}),
    .loc_poly_idx      ({l1_poly_idx, l0_poly_idx}),
    .loc_word_idx      ({l1_word_idx, l0_word_idx}),
    .loc_wdata         ({l1_wdata, l0_wdata}),
    .loc_rdata         (loc_rdata),
    .loc_rvalid        (loc_rvalid),
    .loc_slice_vld_i   ('0),
    .rho_chk_ctx_id    ({r1_chk_ctx_id, r0_chk_ctx_id}),
    .rho_chk_val       ({r1_chk_val, r0_chk_val}),
    .rho_chk_lvl       ({r1_chk_lvl, r0_chk_lvl}),
    .rho_cache_hit     (rho_hit),
    .rho_upd_valid     ({r1_upd_valid, r0_upd_valid}),
    .rho_upd_ctx_id    ({r1_upd_ctx_id, r0_upd_ctx_id}),
    .rho_upd_val       ({r1_upd_val, r0_upd_val}),
    .rho_upd_lvl       ({r1_upd_lvl, r0_upd_lvl}),
    .rho_inv_valid     (rho_inv_valid),
    .rho_inv_ctx_id    (rho_inv_ctx_id),
    .rho_tag_valid_vec (rho_tag_valid_vec)
  );

endmodule : tb_dual_ctx_pool_wrap
