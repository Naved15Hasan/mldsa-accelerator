// =============================================================================
// File        : rtl/pkg/poly_mem_if.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Unified Polynomial Memory Bus (184-bit / 8 coeffs per cycle,
//               deterministic 2-cycle BRAM read latency) exact to SSOT Sec 4.2.
// =============================================================================

interface poly_mem_if #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
);

  // Request channel
  logic                req_valid;
  logic                req_ready;
  logic                we;        // 1 = write, 0 = read
  logic [CTX_W-1:0]    ctx_id;
  logic [3:0]          bank_id;   // mcsa_pkg::mem_bank_e
  logic [5:0]          poly_idx;
  logic [4:0]          word_idx;
  logic [WORD_W-1:0]   wdata;

  // Read response channel (deterministic 2-cycle BRAM read latency)
  logic [WORD_W-1:0]   rdata;
  logic                rvalid;

  modport master (
    output req_valid,
    input  req_ready,
    output we,
    output ctx_id,
    output bank_id,
    output poly_idx,
    output word_idx,
    output wdata,
    input  rdata,
    input  rvalid
  );

  modport slave (
    input  req_valid,
    output req_ready,
    input  we,
    input  ctx_id,
    input  bank_id,
    input  poly_idx,
    input  word_idx,
    input  wdata,
    output rdata,
    output rvalid
  );

  modport monitor (
    input req_valid,
    input req_ready,
    input we,
    input ctx_id,
    input bank_id,
    input poly_idx,
    input word_idx,
    input wdata,
    input rdata,
    input rvalid
  );

endinterface : poly_mem_if
