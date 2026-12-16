// =============================================================================
// File        : rtl/pkg/exec_cmd_if.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Compute Command / Done Bus exact to SSOT Sec 4.3.
// =============================================================================

interface exec_cmd_if #(
  parameter int CTX_W = mcsa_pkg::CTX_W
);

  // Command channel (valid/ready)
  logic                cmd_valid;
  logic                cmd_ready;
  logic [CTX_W-1:0]    ctx_id;
  logic [3:0]          engine_op;
  logic [1:0]          sec_lvl;    // mcsa_pkg::sec_lvl_e
  logic [3:0]          src_a_bank; // mcsa_pkg::mem_bank_e
  logic [5:0]          src_a_poly;
  logic [3:0]          src_b_bank; // mcsa_pkg::mem_bank_e
  logic [5:0]          src_b_poly;
  logic [3:0]          dst_bank;   // mcsa_pkg::mem_bank_e
  logic [5:0]          dst_poly;

  // Response channel (1-cycle pulse)
  logic                done_valid;
  logic [CTX_W-1:0]    done_ctx_id;
  logic                poly_fail_flag;

  modport master (
    output cmd_valid,
    input  cmd_ready,
    output ctx_id,
    output engine_op,
    output sec_lvl,
    output src_a_bank,
    output src_a_poly,
    output src_b_bank,
    output src_b_poly,
    output dst_bank,
    output dst_poly,
    input  done_valid,
    input  done_ctx_id,
    input  poly_fail_flag
  );

  modport slave (
    input  cmd_valid,
    output cmd_ready,
    input  ctx_id,
    input  engine_op,
    input  sec_lvl,
    input  src_a_bank,
    input  src_a_poly,
    input  src_b_bank,
    input  src_b_poly,
    input  dst_bank,
    input  dst_poly,
    output done_valid,
    output done_ctx_id,
    output poly_fail_flag
  );

  modport monitor (
    input cmd_valid,
    input cmd_ready,
    input ctx_id,
    input engine_op,
    input sec_lvl,
    input src_a_bank,
    input src_a_poly,
    input src_b_bank,
    input src_b_poly,
    input dst_bank,
    input dst_poly,
    input done_valid,
    input done_ctx_id,
    input poly_fail_flag
  );

endinterface : exec_cmd_if
