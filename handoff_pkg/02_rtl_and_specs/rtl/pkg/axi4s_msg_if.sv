// =============================================================================
// File        : rtl/pkg/axi4s_msg_if.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 64-bit AXI-Stream Streaming Message Front-End Interface
//               exact to SSOT Sec 4.4.
// =============================================================================

interface axi4s_msg_if #(
  parameter int CTX_W = mcsa_pkg::CTX_W
);

  // Standard 64-bit AXI-Stream
  logic [63:0]         tdata;
  logic [7:0]          tkeep;
  logic                tvalid;
  logic                tready;
  logic                tlast;

  // Sideband inputs latched on first beat
  logic [CTX_W-1:0]    ctx_id;
  logic                ext_mu_mode; // 1 = bypass hashing, load 64-byte mu directly
  logic [7:0]          ctx_len;

  // Completion pulse once 64-byte mu is committed to BANK_META
  logic                mu_done;
  logic [CTX_W-1:0]    done_ctx_id;

  modport master (
    output tdata,
    output tkeep,
    output tvalid,
    input  tready,
    output tlast,
    output ctx_id,
    output ext_mu_mode,
    output ctx_len,
    input  mu_done,
    input  done_ctx_id
  );

  modport slave (
    input  tdata,
    input  tkeep,
    input  tvalid,
    output tready,
    input  tlast,
    input  ctx_id,
    input  ext_mu_mode,
    input  ctx_len,
    output mu_done,
    output done_ctx_id
  );

  modport monitor (
    input tdata,
    input tkeep,
    input tvalid,
    input tready,
    input tlast,
    input ctx_id,
    input ext_mu_mode,
    input ctx_len,
    input mu_done,
    input done_ctx_id
  );

endinterface : axi4s_msg_if
