// =============================================================================
// File        : rtl/core/ctx_mem_pool_slice.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Single-Context 28-BRAM36 Memory Slice (184-bit words,
//               8 packed 23-bit coefficients/cycle, 32 words/polynomial).
//               Organizes all 8 mcsa_pkg::mem_bank_e banks into 4 independent
//               parallel BRAM partitions for conflict-free multi-engine access:
//                 - Slice 0 (SLICE_MATA): BANK_MAT_A   (2048x184 -> 10.5 BRAM36, 64 polys max / 56 used)
//                 - Slice 1 (SLICE_Y)   : BANK_Y_PING + BANK_Y_PONG (512x184 -> 3 BRAM36, 16 polys)
//                 - Slice 2 (SLICE_W)   : BANK_W_PING + BANK_W_PONG (512x184 -> 3 BRAM36, 16 polys)
//                 - Slice 3 (SLICE_KSM) : BANK_KEYS (32p) + BANK_SCRATCH (24p) + BANK_META (8p)
//                                         (2048x184 -> 10.5 BRAM36, 64 polys)
//               Total per context: 26 RAMB36 + 2 RAMB18 = 27.0 BRAM36 (<= 28 ceiling).
//               Provides 1-cycle synchronous BRAM read dout (Stage 1); Stage 2
//               output registration in ctx_mem_pool completes deterministic
//               2-cycle BRAM read latency.
// =============================================================================

module ctx_mem_pool_slice #(
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic              clk_sys,

  // Slice 0: BANK_MAT_A (2048 x 184)
  input  logic              mata_en,
  input  logic              mata_we,
  input  logic [10:0]       mata_addr,
  input  logic [WORD_W-1:0] mata_wdata,
  output logic [WORD_W-1:0] mata_dout,

  // Slice 1: BANK_Y_PING / BANK_Y_PONG (512 x 184)
  input  logic              yw_en,
  input  logic              yw_we,
  input  logic [8:0]        yw_addr,
  input  logic [WORD_W-1:0] yw_wdata,
  output logic [WORD_W-1:0] yw_dout,

  // Slice 2: BANK_W_PING / BANK_W_PONG (512 x 184)
  input  logic              ww_en,
  input  logic              ww_we,
  input  logic [8:0]        ww_addr,
  input  logic [WORD_W-1:0] ww_wdata,
  output logic [WORD_W-1:0] ww_dout,

  // Slice 3: BANK_KEYS / BANK_SCRATCH / BANK_META (2048 x 184, split into 54b+54b+36b+40b)
  input  logic              ksm_en,
  input  logic              ksm_we,
  input  logic [10:0]       ksm_addr,
  input  logic              ksm_en_lo_b,
  input  logic              ksm_we_lo_b,
  input  logic [10:0]       ksm_addr_lo_b,
  input  logic              ksm_en_hi,
  input  logic              ksm_we_hi,
  input  logic [10:0]       ksm_addr_hi,
  input  logic              ksm_en_hi_b,
  input  logic              ksm_we_hi_b,
  input  logic [10:0]       ksm_addr_hi_b,
  input  logic [WORD_W-1:0] ksm_wdata,
  output logic [WORD_W-1:0] ksm_dout
);

  // ---------------------------------------------------------------------------
  // BRAM Arrays (No async reset on memory or Stage-1 dout for RAMB36 inference)
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* ram_style = "block" *)
`endif
  logic [WORD_W-1:0] ram_mata [0:2047];

`ifdef SYNTHESIS
  (* ram_style = "block" *)
`endif
  logic [WORD_W-1:0] ram_yw   [0:511];

`ifdef SYNTHESIS
  (* ram_style = "block" *)
`endif
  logic [WORD_W-1:0] ram_ww   [0:511];

  localparam int KSM_LO_W   = (WORD_W > 108) ? 108 : WORD_W;
  localparam int KSM_LO_A_W = (KSM_LO_W > 54) ? 54 : KSM_LO_W;
  localparam int KSM_LO_B_W = KSM_LO_W - KSM_LO_A_W;
  localparam int KSM_HI_W   = WORD_W - KSM_LO_W;
  localparam int KSM_HI_A_W = (KSM_HI_W > 36) ? 36 : KSM_HI_W;
  localparam int KSM_HI_B_W = KSM_HI_W - KSM_HI_A_W;

`ifdef SYNTHESIS
  (* ram_style = "block" *)
`endif
  logic [KSM_LO_A_W-1:0] ram_ksm_lo [0:2047];

  always_ff @(posedge clk_sys) begin
    if (mata_en) begin
      if (mata_we) begin
        ram_mata[mata_addr] <= mata_wdata;
      end else begin
        mata_dout <= ram_mata[mata_addr];
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (yw_en) begin
      if (yw_we) begin
        ram_yw[yw_addr] <= yw_wdata;
      end else begin
        yw_dout <= ram_yw[yw_addr];
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (ww_en) begin
      if (ww_we) begin
        ram_ww[ww_addr] <= ww_wdata;
      end else begin
        ww_dout <= ram_ww[ww_addr];
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (ksm_en) begin
      if (ksm_we) begin
        ram_ksm_lo[ksm_addr] <= ksm_wdata[KSM_LO_A_W-1:0];
      end else begin
        ksm_dout[KSM_LO_A_W-1:0] <= ram_ksm_lo[ksm_addr];
      end
    end
  end

  generate
    if (KSM_LO_B_W > 0) begin : gen_ksm_lo_b
`ifdef SYNTHESIS
      (* ram_style = "block" *)
`endif
      logic [KSM_LO_B_W-1:0] ram_ksm_lo_b [0:2047];

      always_ff @(posedge clk_sys) begin
        if (ksm_en_lo_b) begin
          if (ksm_we_lo_b) begin
            ram_ksm_lo_b[ksm_addr_lo_b] <= ksm_wdata[KSM_LO_W-1:KSM_LO_A_W];
          end else begin
            ksm_dout[KSM_LO_W-1:KSM_LO_A_W] <= ram_ksm_lo_b[ksm_addr_lo_b];
          end
        end
      end
    end else begin : gen_no_ksm_lo_b
      /* verilator lint_off UNUSED */
      logic _unused_ksm_lo_b;
      assign _unused_ksm_lo_b = &{1'b0, ksm_en_lo_b, ksm_we_lo_b, ksm_addr_lo_b};
      /* verilator lint_on UNUSED */
    end

    if (KSM_HI_A_W > 0) begin : gen_ksm_hi
`ifdef SYNTHESIS
      (* ram_style = "block" *)
`endif
      logic [KSM_HI_A_W-1:0] ram_ksm_hi [0:2047];

      always_ff @(posedge clk_sys) begin
        if (ksm_en_hi) begin
          if (ksm_we_hi) begin
            ram_ksm_hi[ksm_addr_hi] <= ksm_wdata[KSM_LO_W+KSM_HI_A_W-1:KSM_LO_W];
          end else begin
            ksm_dout[KSM_LO_W+KSM_HI_A_W-1:KSM_LO_W] <= ram_ksm_hi[ksm_addr_hi];
          end
        end
      end
    end else begin : gen_no_ksm_hi
      /* verilator lint_off UNUSED */
      logic _unused_ksm_hi;
      assign _unused_ksm_hi = &{1'b0, ksm_en_hi, ksm_we_hi, ksm_addr_hi};
      /* verilator lint_on UNUSED */
    end

    if (KSM_HI_B_W > 0) begin : gen_ksm_hi_b
`ifdef SYNTHESIS
      (* ram_style = "block" *)
`endif
      logic [KSM_HI_B_W-1:0] ram_ksm_hi_b [0:2047];

      always_ff @(posedge clk_sys) begin
        if (ksm_en_hi_b) begin
          if (ksm_we_hi_b) begin
            ram_ksm_hi_b[ksm_addr_hi_b] <= ksm_wdata[WORD_W-1:KSM_LO_W+KSM_HI_A_W];
          end else begin
            ksm_dout[WORD_W-1:KSM_LO_W+KSM_HI_A_W] <= ram_ksm_hi_b[ksm_addr_hi_b];
          end
        end
      end
    end else begin : gen_no_ksm_hi_b
      /* verilator lint_off UNUSED */
      logic _unused_ksm_hi_b;
      assign _unused_ksm_hi_b = &{1'b0, ksm_en_hi_b, ksm_we_hi_b, ksm_addr_hi_b};
      /* verilator lint_on UNUSED */
    end
  endgenerate

endmodule : ctx_mem_pool_slice
