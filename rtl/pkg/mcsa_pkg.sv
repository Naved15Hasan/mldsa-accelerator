// =============================================================================
// File        : rtl/pkg/mcsa_pkg.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Global parameters, enums, and address-width definitions
//               exact to SSOT Section 4.1.
// =============================================================================

package mcsa_pkg;
  // ICD package: not every constant is referenced by every lint/sim subset of the design.
  /* verilator lint_off UNUSED */

  // ---------------------------------------------------------------------------
  // Architectural Scaling & Datapath Widths (SSOT Sec 4.1)
  // ---------------------------------------------------------------------------
  parameter int NUM_CTX   = 1;
  parameter int CTX_W     = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1;
  parameter int COEFF_W   = 23;
  parameter int LANES     = 8;
  parameter int WORD_W    = COEFF_W * LANES; // 184 bits = 8 coeffs/cycle

  // ---------------------------------------------------------------------------
  // FIPS 204 Field & Polynomial Geometry Constants
  // ---------------------------------------------------------------------------
  localparam logic [COEFF_W-1:0] Q_MOD = 23'd8380417; // 2^23 - 2^13 + 1
  localparam int          POLY_COEFF = 256;
  localparam int          POLY_WORDS = POLY_COEFF / LANES; // 32 words/poly

  // ---------------------------------------------------------------------------
  // ICD Bus Field Widths (SSOT Sec 4.2 - 4.4)
  // ---------------------------------------------------------------------------
  localparam int BANK_W      = 4;
  localparam int POLY_IDX_W  = 6;
  localparam int WORD_IDX_W  = 5;
  localparam int ENGINE_OP_W = 4;
  localparam int SEC_LVL_W   = 2;
  localparam int POLY_ADDR_W = CTX_W + BANK_W + POLY_IDX_W + WORD_IDX_W;

  // ---------------------------------------------------------------------------
  // Operation Type (SSOT Sec 4.1)
  // ---------------------------------------------------------------------------
  typedef enum logic [1:0] {
    OP_KEYGEN = 2'd0,
    OP_SIGN   = 2'd1,
    OP_VERIFY = 2'd2
  } op_type_e;

  // ---------------------------------------------------------------------------
  // Security Level (SSOT Sec 4.1)
  // ---------------------------------------------------------------------------
  typedef enum logic [1:0] {
    LVL_44 = 2'd0, // k=4, l=4, tau=39, eta=2
    LVL_65 = 2'd1, // k=6, l=5, tau=49, eta=4
    LVL_87 = 2'd2  // k=8, l=7, tau=60, eta=2
  } sec_lvl_e;

  // ---------------------------------------------------------------------------
  // Context BRAM Bank Identifiers (SSOT Sec 4.1)
  // ---------------------------------------------------------------------------
  typedef enum logic [3:0] {
    BANK_MAT_A   = 4'd0, // 56 polys max (12 BRAM36)
    BANK_Y_PING  = 4'd1, // 7 polys
    BANK_Y_PONG  = 4'd2, // 7 polys
    BANK_W_PING  = 4'd3, // 8 polys
    BANK_W_PONG  = 4'd4, // 8 polys
    BANK_KEYS    = 4'd5, // s1, s2, t0, t1
    BANK_SCRATCH = 4'd6, // z, r0, c, ct0, w1
    BANK_META    = 4'd7  // rho, K, tr, mu, rnd, c_tilde
  } mem_bank_e;

/* verilator lint_on UNUSED */
endpackage : mcsa_pkg
