// =============================================================================
// File        : tb/unit/tb_ctx_mem_pool_4p_wrap.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Cocotb VPI wrapper for 4-port ctx_mem_pool
//               (splits 4x184b=736b ports into four 184b ports to stay within
//               the VPI 512-bit string buffer limit).
// =============================================================================

module tb_ctx_mem_pool_4p_wrap #(
  parameter int NUM_CTX     = 2,
  parameter int CTX_W       = 1,
  parameter int WORD_W      = mcsa_pkg::WORD_W,
  parameter int CACHE_MAT_A = 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,

  input  logic [3:0]          mem_req_valid,
  output logic [3:0]          mem_req_ready,
  input  logic [3:0]          mem_we,
  input  logic [3:0]          mem_ctx_id,
  input  logic [15:0]         mem_bank_id,
  input  logic [23:0]         mem_poly_idx,
  input  logic [19:0]         mem_word_idx,
  input  logic [WORD_W-1:0]   p0_wdata,
  input  logic [WORD_W-1:0]   p1_wdata,
  input  logic [WORD_W-1:0]   p2_wdata,
  input  logic [WORD_W-1:0]   p3_wdata,
  output logic [WORD_W-1:0]   p0_rdata,
  output logic [WORD_W-1:0]   p1_rdata,
  output logic [WORD_W-1:0]   p2_rdata,
  output logic [WORD_W-1:0]   p3_rdata,
  output logic [3:0]          mem_rvalid,

  input  logic [CTX_W-1:0]    rho_chk_ctx_id,
  input  logic [255:0]        rho_chk_val,
  input  logic [1:0]          rho_chk_lvl,
  output logic                rho_cache_hit,

  input  logic                rho_upd_valid,
  input  logic [CTX_W-1:0]    rho_upd_ctx_id,
  input  logic [255:0]        rho_upd_val,
  input  logic [1:0]          rho_upd_lvl,

  input  logic                rho_inv_valid,
  input  logic [CTX_W-1:0]    rho_inv_ctx_id,

  output logic [NUM_CTX-1:0]  rho_tag_valid_vec
);

  logic [4*WORD_W-1:0] packed_wdata;
  logic [4*WORD_W-1:0] packed_rdata;

  assign packed_wdata = {p3_wdata, p2_wdata, p1_wdata, p0_wdata};
  assign p0_rdata = packed_rdata[0*WORD_W +: WORD_W];
  assign p1_rdata = packed_rdata[1*WORD_W +: WORD_W];
  assign p2_rdata = packed_rdata[2*WORD_W +: WORD_W];
  assign p3_rdata = packed_rdata[3*WORD_W +: WORD_W];

  // Slice-parallel group lanes are unused in this wrapper (GRP_PORT = -1)
  /* verilator lint_off UNUSED */
  logic [3:0]          grp_req_ready_nc;
  logic [4*WORD_W-1:0] grp_rdata_nc;
  logic [3:0]          grp_rvalid_nc;
  // Slice-local context lanes are unused in this wrapper (LOC_PORT = -1)
  logic [NUM_CTX-1:0]        loc_req_ready_nc;
  logic [NUM_CTX*WORD_W-1:0] loc_rdata_nc;
  logic [NUM_CTX-1:0]        loc_rvalid_nc;
  /* verilator lint_on UNUSED */

  // Scalar (muxed) test-side rho interface -> per-context directory lanes
  // (S2_11 Rank 4.1). Every lane sees the request; the pool's per-lane
  // sandbox guard (ctx_id == lane) selects the addressed context.
  logic [NUM_CTX-1:0] rho_hit_vec;
  assign rho_cache_hit = |rho_hit_vec;

  ctx_mem_pool #(
    .NUM_CTX     (NUM_CTX),
    .CTX_W       (CTX_W),
    .WORD_W      (WORD_W),
    .CACHE_MAT_A (CACHE_MAT_A),
    .NUM_PORTS   (4)
  ) u_dut (
    .clk_sys           (clk_sys),
    .rst_n             (rst_n),
    .soft_reset        ({NUM_CTX{1'b0}}),
    .mem_req_valid     (mem_req_valid),
    .mem_req_ready     (mem_req_ready),
    .mem_we            (mem_we),
    .mem_ctx_id        (mem_ctx_id),
    .mem_bank_id       (mem_bank_id),
    .mem_poly_idx      (mem_poly_idx),
    .mem_word_idx      (mem_word_idx),
    .mem_wdata         (packed_wdata),
    .mem_rdata         (packed_rdata),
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
    .loc_req_valid     ({NUM_CTX{1'b0}}),
    .loc_req_ready     (loc_req_ready_nc),
    .loc_we            ({NUM_CTX{1'b0}}),
    .loc_ctx_id        ('0),
    .loc_bank_id       ('0),
    .loc_poly_idx      ('0),
    .loc_word_idx      ('0),
    .loc_wdata         ('0),
    .loc_rdata         (loc_rdata_nc),
    .loc_rvalid        (loc_rvalid_nc),
    .loc_slice_vld_i   ('0),
    .rho_chk_ctx_id    ({NUM_CTX{rho_chk_ctx_id}}),
    .rho_chk_val       ({NUM_CTX{rho_chk_val}}),
    .rho_chk_lvl       ({NUM_CTX{rho_chk_lvl}}),
    .rho_cache_hit     (rho_hit_vec),
    .rho_upd_valid     ({NUM_CTX{rho_upd_valid}}),
    .rho_upd_ctx_id    ({NUM_CTX{rho_upd_ctx_id}}),
    .rho_upd_val       ({NUM_CTX{rho_upd_val}}),
    .rho_upd_lvl       ({NUM_CTX{rho_upd_lvl}}),
    .rho_inv_valid     (rho_inv_valid),
    .rho_inv_ctx_id    (rho_inv_ctx_id),
    .rho_tag_valid_vec (rho_tag_valid_vec)
  );

endmodule : tb_ctx_mem_pool_4p_wrap
