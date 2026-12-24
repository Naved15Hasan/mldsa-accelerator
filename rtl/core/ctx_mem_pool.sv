// =============================================================================
// File        : rtl/core/ctx_mem_pool.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Parameterized Multi-Context Polynomial Memory Pool & Matrix-A
//               rho_tag Cache Directory (T09).
//               - Instantiates NUM_CTX isolated 28-BRAM36 context slices
//                 sandboxed by {ctx_id, bank_id, poly_idx, word_idx}.
//               - Supports NUM_PORTS parallel poly_mem_if-compatible slave
//                 ports with per-(ctx, slice) round-robin arbitration.
//               - Guarantees deterministic 2-cycle BRAM read latency on every
//                 accepted read request.
//               - Maintains per-context 256-bit rho_tag + sec_lvl cache tag
//                 with automatic invalidation on BANK_MAT_A writes.
//               - Optional slice-parallel group port (GRP_PORT >= 0, S2_06
//                 Rank 3.2): arbitration index GRP_PORT is driven by 4 grp_*
//                 lanes, lane s bound to BRAM slice s (0: MAT_A, 1: Y, 2: W,
//                 3: KEYS/SCRATCH/META), so one engine (pwm_8lane) can access
//                 up to 4 slices per cycle without adding arbitration ports.
//                 Each lane keeps the deterministic 2-cycle read latency.
//                 Requires NUM_PORTS > 1; the GRP_PORT mem_* port is unused.
//               - Optional slice-local context port (LOC_PORT >= 0, S2_11
//                 Rank 4.2): arbitration index LOC_PORT is driven by NUM_CTX
//                 loc_* lanes, lane c bound to context c's slice arbiters
//                 only (ctx_sequencer[c] -> slice c). Every per-(ctx, slice)
//                 arbiter therefore stays at NUM_PORTS (8 in mcsa_core) ports
//                 for any NUM_CTX; the LOC_PORT mem_* port is unused. Lane c
//                 must carry loc_ctx_id == c (otherwise it is safe-sunk).
//               - Multi-port arbitration is the timing-closed <=8-port
//                 gen_fast8_arb only (generic wide arbiter removed, S2_11).
//               - Per-context parallel rho_tag directory ports (S2_11 Rank
//                 4.1): rho_chk_* / rho_upd_* are NUM_CTX-wide vectors, entry
//                 c compared against / written into tag c only, so every
//                 context checks and updates concurrently (no shared mux).
// =============================================================================

module ctx_mem_pool #(
  parameter int NUM_CTX     = mcsa_pkg::NUM_CTX,
  parameter int CTX_W       = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1,
  parameter int WORD_W      = mcsa_pkg::WORD_W,
  parameter int CACHE_MAT_A                        = 1,
  parameter int NUM_PORTS                          = 1,
  parameter logic [NUM_PORTS*4-1:0] PORT_SLICE_MASK       = {NUM_PORTS{4'hF}},
  parameter logic [NUM_PORTS*4-1:0] PORT_RD_SLICE_MASK    = PORT_SLICE_MASK,
  parameter logic [NUM_PORTS*4-1:0] PORT_WR_SLICE_MASK    = {NUM_PORTS{4'hF}},
  parameter logic [NUM_PORTS*4-1:0] PORT_WR_HI_SLICE_MASK = PORT_WR_SLICE_MASK,
  parameter logic [NUM_PORTS-1:0]   TRUSTED_PORT_MASK     = {NUM_PORTS{1'b0}},
  parameter logic [NUM_PORTS-1:0]   PRE_SLICE_PORT_MASK   = {NUM_PORTS{1'b0}},
  // S2_12: NUM_CTX >= 2 pre-sliced ports (and a pre-sliced group port) deliver one
  // registered request valid per (context, slice) on port_slice_vld_i, so the
  // per-context arbiters need no ctx_id compare on the request -> BRAM path.
  parameter bit                     PRE_CTX_SLICE         = 1'b0,
  parameter int GRP_PORT                           = -1,
  parameter int LOC_PORT                           = -1
) (
  input  logic                          clk_sys,
  input  logic                          rst_n,
  input  logic [NUM_CTX-1:0]            soft_reset,

  // Unified Polynomial Memory Bus Ports (NUM_PORTS x poly_mem_if-compatible)
  input  logic [NUM_PORTS-1:0]          mem_req_valid,
  output logic [NUM_PORTS-1:0]          mem_req_ready,
  input  logic [NUM_PORTS-1:0]          mem_we,
  input  logic [NUM_PORTS*CTX_W-1:0]    mem_ctx_id,
  input  logic [NUM_PORTS*4-1:0]        mem_bank_id,
  input  logic [NUM_PORTS*6-1:0]        mem_poly_idx,
  input  logic [NUM_PORTS*5-1:0]        mem_word_idx,
  input  logic [NUM_PORTS*WORD_W-1:0]   mem_wdata,
  output logic [NUM_PORTS*WORD_W-1:0]   mem_rdata,
  output logic [NUM_PORTS-1:0]          mem_rvalid,
  // Pre-sliced request valids: port p, slice s at [p*4 + s]; with PRE_CTX_SLICE
  // (NUM_CTX >= 2) port p, context c, slice s at [(p*NUM_CTX + c)*4 + s]
  // (for the group port: lane s of context c).
  /* verilator lint_off UNUSED */
  input  logic [NUM_PORTS*((PRE_CTX_SLICE && (NUM_CTX > 1)) ? NUM_CTX : 1)*4-1:0] port_slice_vld_i,
  /* verilator lint_on UNUSED */

  // Slice-Parallel Group Port lanes (lane s -> slice s; GRP_PORT >= 0 only).
  // grp_wdata is shared by all lanes (a single writing stream per engine).
  input  logic [3:0]                    grp_req_valid,
  output logic [3:0]                    grp_req_ready,
  input  logic [3:0]                    grp_we,
  input  logic [4*CTX_W-1:0]            grp_ctx_id,
  input  logic [15:0]                   grp_bank_id,
  input  logic [23:0]                   grp_poly_idx,
  input  logic [19:0]                   grp_word_idx,
  input  logic [WORD_W-1:0]             grp_wdata,
  output logic [4*WORD_W-1:0]           grp_rdata,
  output logic [3:0]                    grp_rvalid,

  // Slice-Local Context Port lanes (lane c -> context c slices; LOC_PORT >= 0 only)
  input  logic [NUM_CTX-1:0]            loc_req_valid,
  output logic [NUM_CTX-1:0]            loc_req_ready,
  input  logic [NUM_CTX-1:0]            loc_we,
  input  logic [NUM_CTX*CTX_W-1:0]      loc_ctx_id,
  input  logic [NUM_CTX*4-1:0]          loc_bank_id,
  input  logic [NUM_CTX*6-1:0]          loc_poly_idx,
  input  logic [NUM_CTX*5-1:0]          loc_word_idx,
  input  logic [NUM_CTX*WORD_W-1:0]     loc_wdata,
  output logic [NUM_CTX*WORD_W-1:0]     loc_rdata,
  output logic [NUM_CTX-1:0]            loc_rvalid,
  /* verilator lint_off UNUSED */
  input  logic [NUM_CTX*4-1:0]          loc_slice_vld_i,
  /* verilator lint_on UNUSED */

  // 256-bit Matrix-A rho_tag Cache Directory Interface (parallel per-context
  // vectors: entry c checks / updates context c's tag only)
  input  logic [NUM_CTX*CTX_W-1:0]      rho_chk_ctx_id,
  input  logic [NUM_CTX*256-1:0]        rho_chk_val,
  input  logic [NUM_CTX*2-1:0]          rho_chk_lvl,
  output logic [NUM_CTX-1:0]            rho_cache_hit,

  input  logic [NUM_CTX-1:0]            rho_upd_valid,
  input  logic [NUM_CTX*CTX_W-1:0]      rho_upd_ctx_id,
  input  logic [NUM_CTX*256-1:0]        rho_upd_val,
  input  logic [NUM_CTX*2-1:0]          rho_upd_lvl,

  input  logic                          rho_inv_valid,
  input  logic [CTX_W-1:0]              rho_inv_ctx_id,

  output logic [NUM_CTX-1:0]            rho_tag_valid_vec
);

  import mcsa_pkg::*;

  localparam int PORT_IDX_W = (NUM_PORTS > 1) ? $clog2(NUM_PORTS) : 1;
  localparam int PSV_C      = (PRE_CTX_SLICE && (NUM_CTX > 1)) ? NUM_CTX : 1;

  // ---------------------------------------------------------------------------
  // Per-Port Unpacked Request Decode
  // ---------------------------------------------------------------------------
  logic [CTX_W-1:0]  p_ctx_id     [0:NUM_PORTS-1];
  logic [3:0]        p_bank_id    [0:NUM_PORTS-1];
  logic [5:0]        p_poly_idx   [0:NUM_PORTS-1];
  logic [4:0]        p_word_idx   [0:NUM_PORTS-1];
  logic [WORD_W-1:0] p_wdata      [0:NUM_PORTS-1];
  logic [1:0]        p_slice_id   [0:NUM_PORTS-1];
  logic [3:0]        p_slice_hit  [0:NUM_PORTS-1];
  logic [10:0]       p_local_addr [0:NUM_PORTS-1];
  logic              p_ctx_ok     [0:NUM_PORTS-1];
  logic              p_addr_ok    [0:NUM_PORTS-1];
  logic [CTX_W-1:0]  p_eff_ctx    [0:NUM_PORTS-1];

  always_comb begin
    for (int p = 0; p < NUM_PORTS; p++) begin
      p_ctx_id[p]   = mem_ctx_id  [p*CTX_W  +: CTX_W];
      p_bank_id[p]  = mem_bank_id [p*4      +: 4];
      p_poly_idx[p] = mem_poly_idx[p*6      +: 6];
      p_word_idx[p] = mem_word_idx[p*5      +: 5];
      p_wdata[p]    = (p == GRP_PORT) ? grp_wdata : mem_wdata[p*WORD_W +: WORD_W];

      if (NUM_CTX == 1) begin
        p_eff_ctx[p] = '0;
        p_ctx_ok[p]  = (p_ctx_id[p] == '0);
      end else begin
        p_eff_ctx[p] = p_ctx_id[p];
        p_ctx_ok[p]  = ({1'b0, p_ctx_id[p]} < NUM_CTX[CTX_W:0]);
      end

      // Parallel 1-hot per-slice bounds decode (internal trusted ports omit p_poly_idx checks)
      if (TRUSTED_PORT_MASK[p]) begin
        p_slice_hit[p][0] = p_ctx_ok[p] && (p_bank_id[p] == BANK_MAT_A);
        p_slice_hit[p][1] = p_ctx_ok[p] &&
                            ((p_bank_id[p] == BANK_Y_PING) || (p_bank_id[p] == BANK_Y_PONG));
        p_slice_hit[p][2] = p_ctx_ok[p] &&
                            ((p_bank_id[p] == BANK_W_PING) || (p_bank_id[p] == BANK_W_PONG));
        p_slice_hit[p][3] = p_ctx_ok[p] &&
                            ((p_bank_id[p] == BANK_KEYS) ||
                             (p_bank_id[p] == BANK_SCRATCH) ||
                             (p_bank_id[p] == BANK_META));
      end else begin
        p_slice_hit[p][0] = p_ctx_ok[p] && (p_bank_id[p] == BANK_MAT_A);
        p_slice_hit[p][1] = p_ctx_ok[p] &&
                            ((p_bank_id[p] == BANK_Y_PING) || (p_bank_id[p] == BANK_Y_PONG)) &&
                            (p_poly_idx[p][5:3] == 3'd0);
        p_slice_hit[p][2] = p_ctx_ok[p] &&
                            ((p_bank_id[p] == BANK_W_PING) || (p_bank_id[p] == BANK_W_PONG)) &&
                            (p_poly_idx[p][5:3] == 3'd0);
        p_slice_hit[p][3] = p_ctx_ok[p] &&
                            (((p_bank_id[p] == BANK_KEYS) && !p_poly_idx[p][5]) ||
                             ((p_bank_id[p] == BANK_SCRATCH) && !p_poly_idx[p][5] &&
                              (p_poly_idx[p][4:3] != 2'b11)) ||
                             ((p_bank_id[p] == BANK_META) && (p_poly_idx[p][5:3] == 3'd0)));
      end

      p_addr_ok[p] = |p_slice_hit[p];

      p_slice_id[p]   = 2'd0;
      p_local_addr[p] = 11'd0;
      case (p_bank_id[p])
        BANK_MAT_A: begin
          p_slice_id[p]   = 2'd0;
          p_local_addr[p] = {p_poly_idx[p], p_word_idx[p]};
        end
        BANK_Y_PING: begin
          p_slice_id[p]   = 2'd1;
          p_local_addr[p] = {2'b00, 1'b0, p_poly_idx[p][2:0], p_word_idx[p]};
        end
        BANK_Y_PONG: begin
          p_slice_id[p]   = 2'd1;
          p_local_addr[p] = {2'b00, 1'b1, p_poly_idx[p][2:0], p_word_idx[p]};
        end
        BANK_W_PING: begin
          p_slice_id[p]   = 2'd2;
          p_local_addr[p] = {2'b00, 1'b0, p_poly_idx[p][2:0], p_word_idx[p]};
        end
        BANK_W_PONG: begin
          p_slice_id[p]   = 2'd2;
          p_local_addr[p] = {2'b00, 1'b1, p_poly_idx[p][2:0], p_word_idx[p]};
        end
        BANK_KEYS: begin
          p_slice_id[p]   = 2'd3;
          p_local_addr[p] = {1'b0, p_poly_idx[p][4:0], p_word_idx[p]};
        end
        BANK_SCRATCH: begin
          p_slice_id[p]   = 2'd3;
          p_local_addr[p] = {1'b1, p_poly_idx[p][4:0], p_word_idx[p]};
        end
        BANK_META: begin
          p_slice_id[p]   = 2'd3;
          p_local_addr[p] = {3'b111, p_poly_idx[p][2:0], p_word_idx[p]};
        end
        default: begin
          p_slice_id[p]   = 2'd0;
          p_local_addr[p] = 11'd0;
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Slice-Parallel Group Lane Decode & Per-Slice Port Views
  //   sv_*[s][p] is what slice s's arbiter sees from arbitration port p: the
  //   port's own request for ordinary ports, lane s for p == GRP_PORT.
  // ---------------------------------------------------------------------------
  function automatic bit grp_pre_slice();
    for (int p = 0; p < NUM_PORTS; p++) begin
      if (p == GRP_PORT) return PRE_SLICE_PORT_MASK[p];
    end
    return 1'b0;
  endfunction
  localparam bit GRP_EN  = (GRP_PORT >= 0) && (GRP_PORT < NUM_PORTS) && (NUM_PORTS > 1);
  localparam bit GRP_PRE = GRP_EN && grp_pre_slice();

  logic [CTX_W-1:0]  g_eff_ctx  [0:3];
  logic              g_ctx_ok   [0:3];
  logic              g_hit      [0:3];
  logic              g_lane_req [0:3];
  logic [10:0]       g_laddr    [0:3];

  always_comb begin
    for (int g = 0; g < 4; g++) begin
      logic [CTX_W-1:0] g_ctx;
      logic [3:0]       g_bank;
      logic [5:0]       g_poly;
      logic [4:0]       g_word;
      g_ctx  = grp_ctx_id  [g*CTX_W +: CTX_W];
      g_bank = grp_bank_id [g*4     +: 4];
      g_poly = grp_poly_idx[g*6     +: 6];
      g_word = grp_word_idx[g*5     +: 5];

      if (NUM_CTX == 1) begin
        g_eff_ctx[g] = '0;
        g_ctx_ok[g]  = (g_ctx == '0);
      end else begin
        g_eff_ctx[g] = g_ctx;
        g_ctx_ok[g]  = ({1'b0, g_ctx} < NUM_CTX[CTX_W:0]);
      end

      case (g)
        0:       g_hit[g] = g_ctx_ok[g] && (g_bank == BANK_MAT_A);
        1:       g_hit[g] = g_ctx_ok[g] && ((g_bank == BANK_Y_PING) || (g_bank == BANK_Y_PONG));
        2:       g_hit[g] = g_ctx_ok[g] && ((g_bank == BANK_W_PING) || (g_bank == BANK_W_PONG));
        default: g_hit[g] = g_ctx_ok[g] && ((g_bank == BANK_KEYS) || (g_bank == BANK_SCRATCH) ||
                                            (g_bank == BANK_META));
      endcase

      // Pre-sliced group lanes are trusted to target their own slice
      if (GRP_PRE) begin
        g_lane_req[g] = grp_req_valid[g];
      end else begin
        g_lane_req[g] = grp_req_valid[g] && g_hit[g];
      end

      case (g_bank)
        BANK_MAT_A:   g_laddr[g] = {g_poly, g_word};
        BANK_Y_PING:  g_laddr[g] = {2'b00, 1'b0, g_poly[2:0], g_word};
        BANK_Y_PONG:  g_laddr[g] = {2'b00, 1'b1, g_poly[2:0], g_word};
        BANK_W_PING:  g_laddr[g] = {2'b00, 1'b0, g_poly[2:0], g_word};
        BANK_W_PONG:  g_laddr[g] = {2'b00, 1'b1, g_poly[2:0], g_word};
        BANK_KEYS:    g_laddr[g] = {1'b0, g_poly[4:0], g_word};
        BANK_SCRATCH: g_laddr[g] = {1'b1, g_poly[4:0], g_word};
        BANK_META:    g_laddr[g] = {3'b111, g_poly[2:0], g_word};
        default:      g_laddr[g] = 11'd0;
      endcase
    end
  end

  logic              sv_req   [0:3][0:NUM_PORTS-1];
  logic [CTX_W-1:0]  sv_ctx   [0:3][0:NUM_PORTS-1];
  logic              sv_we    [0:3][0:NUM_PORTS-1];
  logic [4:0]        sv_word  [0:3][0:NUM_PORTS-1];
  logic [10:0]       sv_laddr [0:3][0:NUM_PORTS-1];
  logic [2:0]        sv_plo3  [0:3][0:NUM_PORTS-1];

  always_comb begin
    for (int sl = 0; sl < 4; sl++) begin
      for (int p = 0; p < NUM_PORTS; p++) begin
        if (p == GRP_PORT) begin
          sv_req[sl][p]   = g_lane_req[sl];
          sv_ctx[sl][p]   = g_eff_ctx[sl];
          sv_we[sl][p]    = grp_we[sl];
          sv_word[sl][p]  = g_laddr[sl][4:0];
          sv_laddr[sl][p] = g_laddr[sl];
          sv_plo3[sl][p]  = g_laddr[sl][7:5];
        end else begin
          sv_req[sl][p]   = PRE_SLICE_PORT_MASK[p] ? port_slice_vld_i[p*PSV_C*4 + sl]
                                                   : (mem_req_valid[p] && p_slice_hit[p][sl]);
          sv_ctx[sl][p]   = p_eff_ctx[p];
          sv_we[sl][p]    = mem_we[p];
          sv_word[sl][p]  = p_word_idx[p];
          sv_laddr[sl][p] = p_local_addr[p];
          sv_plo3[sl][p]  = p_poly_idx[p][2:0];
        end
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Slice-Local Context Port Decode (S2_11 Rank 4.2)
  //   Lane c (ctx_sequencer[c]) is only ever arbitrated on context c's slices,
  //   at arbitration index LOC_PORT, so no per-context sequencer port widens
  //   the shared per-(ctx, slice) arbiters.
  // ---------------------------------------------------------------------------
  function automatic bit port_mask_bit(input logic [NUM_PORTS-1:0] m, input int idx);
    for (int p = 0; p < NUM_PORTS; p++) begin
      if (p == idx) return m[p];
    end
    return 1'b0;
  endfunction
  function automatic logic [3:0] port_mask4(input logic [NUM_PORTS*4-1:0] m, input int idx);
    for (int p = 0; p < NUM_PORTS; p++) begin
      if (p == idx) return m[p*4 +: 4];
    end
    return 4'd0;
  endfunction
  localparam bit LOC_EN = (LOC_PORT >= 0) && (LOC_PORT < NUM_PORTS) && (NUM_PORTS > 1) &&
                          (LOC_PORT != GRP_PORT);
  localparam bit         LOC_PRE   = LOC_EN && port_mask_bit(PRE_SLICE_PORT_MASK, LOC_PORT);
  localparam bit         LOC_TRUST = LOC_EN && port_mask_bit(TRUSTED_PORT_MASK, LOC_PORT);
  localparam logic [3:0] LOC_RD_M  = port_mask4(PORT_RD_SLICE_MASK, LOC_PORT);

  logic              l_ctx_ok    [0:NUM_CTX-1];
  logic              l_ok        [0:NUM_CTX-1];
  logic [3:0]        l_slice_hit [0:NUM_CTX-1];
  logic              l_req       [0:NUM_CTX-1][0:3];
  logic [1:0]        l_slice_id  [0:NUM_CTX-1];
  logic [10:0]       l_laddr     [0:NUM_CTX-1];
  logic [4:0]        l_word      [0:NUM_CTX-1];
  logic [2:0]        l_plo3      [0:NUM_CTX-1];

  always_comb begin
    for (int c = 0; c < NUM_CTX; c++) begin
      logic [CTX_W-1:0] l_ctx;
      logic [3:0]       l_bank;
      logic [5:0]       l_poly;
      l_ctx      = loc_ctx_id  [c*CTX_W +: CTX_W];
      l_bank     = loc_bank_id [c*4     +: 4];
      l_poly     = loc_poly_idx[c*6     +: 6];
      l_word[c]  = loc_word_idx[c*5     +: 5];
      l_plo3[c]  = l_poly[2:0];

      // Sandbox: lane c may only address context c
      l_ctx_ok[c] = (int'(l_ctx) == c);

      if (LOC_TRUST) begin
        l_slice_hit[c][0] = (l_bank == BANK_MAT_A);
        l_slice_hit[c][1] = (l_bank == BANK_Y_PING) || (l_bank == BANK_Y_PONG);
        l_slice_hit[c][2] = (l_bank == BANK_W_PING) || (l_bank == BANK_W_PONG);
        l_slice_hit[c][3] = (l_bank == BANK_KEYS) || (l_bank == BANK_SCRATCH) ||
                            (l_bank == BANK_META);
      end else begin
        l_slice_hit[c][0] = (l_bank == BANK_MAT_A);
        l_slice_hit[c][1] = ((l_bank == BANK_Y_PING) || (l_bank == BANK_Y_PONG)) &&
                            (l_poly[5:3] == 3'd0);
        l_slice_hit[c][2] = ((l_bank == BANK_W_PING) || (l_bank == BANK_W_PONG)) &&
                            (l_poly[5:3] == 3'd0);
        l_slice_hit[c][3] = ((l_bank == BANK_KEYS) && !l_poly[5]) ||
                            ((l_bank == BANK_SCRATCH) && !l_poly[5] && (l_poly[4:3] != 2'b11)) ||
                            ((l_bank == BANK_META) && (l_poly[5:3] == 3'd0));
      end

      l_ok[c] = l_ctx_ok[c] && (LOC_PRE || (|l_slice_hit[c]));

      for (int s = 0; s < 4; s++) begin
        if (LOC_PRE) begin
          l_req[c][s] = loc_slice_vld_i[c*4 + s] && l_ctx_ok[c];
        end else begin
          l_req[c][s] = loc_req_valid[c] && l_ctx_ok[c] && l_slice_hit[c][s];
        end
      end

      case (l_bank)
        BANK_MAT_A: begin
          l_slice_id[c] = 2'd0;
          l_laddr[c]    = {l_poly, l_word[c]};
        end
        BANK_Y_PING: begin
          l_slice_id[c] = 2'd1;
          l_laddr[c]    = {2'b00, 1'b0, l_poly[2:0], l_word[c]};
        end
        BANK_Y_PONG: begin
          l_slice_id[c] = 2'd1;
          l_laddr[c]    = {2'b00, 1'b1, l_poly[2:0], l_word[c]};
        end
        BANK_W_PING: begin
          l_slice_id[c] = 2'd2;
          l_laddr[c]    = {2'b00, 1'b0, l_poly[2:0], l_word[c]};
        end
        BANK_W_PONG: begin
          l_slice_id[c] = 2'd2;
          l_laddr[c]    = {2'b00, 1'b1, l_poly[2:0], l_word[c]};
        end
        BANK_KEYS: begin
          l_slice_id[c] = 2'd3;
          l_laddr[c]    = {1'b0, l_poly[4:0], l_word[c]};
        end
        BANK_SCRATCH: begin
          l_slice_id[c] = 2'd3;
          l_laddr[c]    = {1'b1, l_poly[4:0], l_word[c]};
        end
        BANK_META: begin
          l_slice_id[c] = 2'd3;
          l_laddr[c]    = {3'b111, l_poly[2:0], l_word[c]};
        end
        default: begin
          l_slice_id[c] = 2'd0;
          l_laddr[c]    = 11'd0;
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Per-(ctx, slice) Arbitration Port Views
  //   cv_*[c][s][p] is what context c's slice-s arbiter sees on arbitration
  //   index p: the shared port view sv_*[s][p] filtered by its ctx_id, or
  //   slice-local lane c for p == LOC_PORT.
  // ---------------------------------------------------------------------------
  logic              cv_req   [0:NUM_CTX-1][0:3][0:NUM_PORTS-1];
  logic              cv_we    [0:NUM_CTX-1][0:3][0:NUM_PORTS-1];
  logic [4:0]        cv_word  [0:NUM_CTX-1][0:3][0:NUM_PORTS-1];
  logic [10:0]       cv_laddr [0:NUM_CTX-1][0:3][0:NUM_PORTS-1];
  logic [2:0]        cv_plo3  [0:NUM_CTX-1][0:3][0:NUM_PORTS-1];
  logic [WORD_W-1:0] cv_wdata [0:NUM_CTX-1][0:NUM_PORTS-1];

  always_comb begin
    for (int c = 0; c < NUM_CTX; c++) begin
      for (int p = 0; p < NUM_PORTS; p++) begin
        if (LOC_EN && (p == LOC_PORT)) begin
          cv_wdata[c][p] = loc_wdata[c*WORD_W +: WORD_W];
        end else begin
          cv_wdata[c][p] = p_wdata[p];
        end
        for (int sl = 0; sl < 4; sl++) begin
          if (LOC_EN && (p == LOC_PORT)) begin
            cv_req[c][sl][p]   = l_req[c][sl];
            cv_we[c][sl][p]    = loc_we[c];
            cv_word[c][sl][p]  = l_word[c];
            cv_laddr[c][sl][p] = l_laddr[c];
            cv_plo3[c][sl][p]  = l_plo3[c];
          end else if ((PSV_C > 1) && ((p == GRP_PORT) ? GRP_PRE : PRE_SLICE_PORT_MASK[p])) begin
            // Registered per-(ctx, slice) valid from the requester (S2_12)
            cv_req[c][sl][p]   = port_slice_vld_i[(p*PSV_C + c)*4 + sl];
            cv_we[c][sl][p]    = sv_we[sl][p];
            cv_word[c][sl][p]  = sv_word[sl][p];
            cv_laddr[c][sl][p] = sv_laddr[sl][p];
            cv_plo3[c][sl][p]  = sv_plo3[sl][p];
          end else begin
            cv_req[c][sl][p]   = sv_req[sl][p] &&
                                 ((NUM_CTX == 1) || (int'(sv_ctx[sl][p]) == c));
            cv_we[c][sl][p]    = sv_we[sl][p];
            cv_word[c][sl][p]  = sv_word[sl][p];
            cv_laddr[c][sl][p] = sv_laddr[sl][p];
            cv_plo3[c][sl][p]  = sv_plo3[sl][p];
          end
        end
      end
    end
  end

  function automatic int popcount8(input logic [7:0] m);
    int c;
    c = 0;
    for (int i = 0; i < 8; i++) begin
      if (m[i]) c = c + 1;
    end
    return c;
  endfunction

  function automatic int nth_bit8(input logic [7:0] m, input int target_n);
    int c;
    c = 0;
    for (int i = 0; i < 8; i++) begin
      if (m[i]) begin
        if (c == target_n) return i;
        c = c + 1;
      end
    end
    return 0;
  endfunction

  function automatic logic [2:0] map_ptr8_to_w(
    input logic [2:0] ptr8,
    input logic [7:0] wmask
  );
    logic found;
    int   target_port;
    int   w_idx;
    found       = 1'b0;
    target_port = 0;
    for (int off = 0; off < 8; off++) begin
      int p;
      p = (int'(ptr8) + off) & 7;
      if (!found && wmask[p]) begin
        target_port = p;
        found       = 1'b1;
      end
    end
    w_idx = 0;
    for (int i = 0; i < 8; i++) begin
      if ((i < target_port) && wmask[i]) w_idx = w_idx + 1;
    end
    return w_idx[2:0];
  endfunction

  // ---------------------------------------------------------------------------
  // Context Slice Instances & Per-(ctx, slice) Arbitration
  // ---------------------------------------------------------------------------
  logic              cs_en             [0:NUM_CTX-1][0:3];
  logic              cs_we             [0:NUM_CTX-1][0:3];
  logic [10:0]       cs_addr           [0:NUM_CTX-1][0:3];
  logic              cs_en_ksm_lo_b    [0:NUM_CTX-1];
  logic              cs_we_ksm_lo_b    [0:NUM_CTX-1];
  logic [10:0]       cs_addr_ksm_lo_b  [0:NUM_CTX-1];
  logic              cs_en_ksm_hi      [0:NUM_CTX-1];
  logic              cs_we_ksm_hi      [0:NUM_CTX-1];
  logic [10:0]       cs_addr_ksm_hi    [0:NUM_CTX-1];
  logic              cs_en_ksm_hi_b    [0:NUM_CTX-1];
  logic              cs_we_ksm_hi_b    [0:NUM_CTX-1];
  logic [10:0]       cs_addr_ksm_hi_b  [0:NUM_CTX-1];
  logic [WORD_W-1:0] cs_wdata          [0:NUM_CTX-1][0:3];
  logic [WORD_W-1:0] cs_dout           [0:NUM_CTX-1][0:3];

  logic [NUM_PORTS-1:0]  grant_oh  [0:NUM_CTX-1][0:3];
  logic                  cs_hit    [0:NUM_CTX-1][0:3];
  logic                  p_granted [0:NUM_PORTS-1];

  genvar gc;
  generate
    for (gc = 0; gc < NUM_CTX; gc++) begin : gen_ctx_slice
      ctx_mem_pool_slice #(
        .WORD_W (WORD_W)
      ) u_slice (
        .clk_sys     (clk_sys),
        .mata_en     (cs_en[gc][0]),
        .mata_we     (cs_we[gc][0]),
        .mata_addr   (cs_addr[gc][0]),
        .mata_wdata  (cs_wdata[gc][0]),
        .mata_dout   (cs_dout[gc][0]),
        .yw_en       (cs_en[gc][1]),
        .yw_we       (cs_we[gc][1]),
        .yw_addr     (cs_addr[gc][1][8:0]),
        .yw_wdata    (cs_wdata[gc][1]),
        .yw_dout     (cs_dout[gc][1]),
        .ww_en       (cs_en[gc][2]),
        .ww_we       (cs_we[gc][2]),
        .ww_addr     (cs_addr[gc][2][8:0]),
        .ww_wdata    (cs_wdata[gc][2]),
        .ww_dout     (cs_dout[gc][2]),
        .ksm_en      (cs_en[gc][3]),
        .ksm_we      (cs_we[gc][3]),
        .ksm_addr    (cs_addr[gc][3]),
        .ksm_en_lo_b (cs_en_ksm_lo_b[gc]),
        .ksm_we_lo_b (cs_we_ksm_lo_b[gc]),
        .ksm_addr_lo_b(cs_addr_ksm_lo_b[gc]),
        .ksm_en_hi   (cs_en_ksm_hi[gc]),
        .ksm_we_hi   (cs_we_ksm_hi[gc]),
        .ksm_addr_hi (cs_addr_ksm_hi[gc]),
        .ksm_en_hi_b (cs_en_ksm_hi_b[gc]),
        .ksm_we_hi_b (cs_we_ksm_hi_b[gc]),
        .ksm_addr_hi_b(cs_addr_ksm_hi_b[gc]),
        .ksm_wdata   (cs_wdata[gc][3]),
        .ksm_dout    (cs_dout[gc][3])
      );
    end
  endgenerate

  // Consume unused upper address bits on 512-word slices cleanly
  /* verilator lint_off UNUSED */
  logic _unused_slice_addr_hi;
  always_comb begin
    _unused_slice_addr_hi = 1'b0;
    for (int c = 0; c < NUM_CTX; c++) begin
      _unused_slice_addr_hi ^= (^{cs_addr[c][1][10:9], cs_addr[c][2][10:9]});
    end
  end
  /* verilator lint_on UNUSED */

  // Round-robin arbitration per (ctx, slice)
  generate
    if (NUM_PORTS == 1) begin : gen_single_port_arb
      /* verilator lint_off UNUSED */
      logic _unused_sp_arb;
      always_comb begin
        _unused_sp_arb = 1'b0;
        for (int c = 0; c < NUM_CTX; c++) begin
          for (int s = 0; s < 4; s++) begin
            _unused_sp_arb ^= (^{grant_oh[c][s], cs_hit[c][s]});
          end
        end
        // Slice-parallel group / slice-local port views are only used by multi-port arbiters
        for (int c = 0; c < NUM_CTX; c++) begin
          for (int p = 0; p < NUM_PORTS; p++) begin
            _unused_sp_arb ^= (^cv_wdata[c][p]);
            for (int s = 0; s < 4; s++) begin
              _unused_sp_arb ^= (^{cv_req[c][s][p], cv_we[c][s][p], cv_word[c][s][p],
                                   cv_laddr[c][s][p], cv_plo3[c][s][p]});
            end
          end
        end
      end
      /* verilator lint_on UNUSED */

      always_comb begin
        p_granted[0] = 1'b0;
        for (int c = 0; c < NUM_CTX; c++) begin
          for (int s = 0; s < 4; s++) begin
            cs_en[c][s]    = 1'b0;
            cs_we[c][s]    = 1'b0;
            cs_addr[c][s]  = 11'd0;
            cs_wdata[c][s] = {WORD_W{1'b0}};
            cs_hit[c][s]   = 1'b0;
            grant_oh[c][s] = {NUM_PORTS{1'b0}};
            if (mem_req_valid[0] && p_addr_ok[0] &&
                (int'(p_eff_ctx[0]) == c) && (int'(p_slice_id[0]) == s)) begin
              cs_hit[c][s]      = 1'b1;
              grant_oh[c][s][0] = 1'b1;
              cs_en[c][s]    = 1'b1;
              cs_we[c][s]    = mem_we[0];
              cs_addr[c][s]  = p_local_addr[0];
              cs_wdata[c][s] = p_wdata[0];
              p_granted[0]   = 1'b1;
            end
          end
          cs_en_ksm_lo_b[c]   = cs_en[c][3];
          cs_we_ksm_lo_b[c]   = cs_we[c][3];
          cs_addr_ksm_lo_b[c] = cs_addr[c][3];
          cs_en_ksm_hi[c]     = cs_en[c][3];
          cs_we_ksm_hi[c]     = cs_we[c][3];
          cs_addr_ksm_hi[c]   = cs_addr[c][3];
          cs_en_ksm_hi_b[c]   = cs_en[c][3];
          cs_we_ksm_hi_b[c]   = cs_we[c][3];
          cs_addr_ksm_hi_b[c] = cs_addr[c][3];
        end
      end
    end else begin : gen_multi_port_arb
      if (NUM_PORTS <= 8) begin : gen_fast8_arb
        // Fast pre-masked 8-port RR arbiter:
        //   - Slices with <=5 active ports use 1-slice LUT6+MUXF7+MUXF8 ctx_mem_rr5.
        //   - Slices with >5 active ports use strict 2-LUT6-level ctx_mem_rr8.
        //   - Explicit keep_hierarchy prevents opt_design/phys_opt LUT merging (fo=92).
        for (genvar g_c = 0; g_c < NUM_CTX; g_c++) begin : gen_c
          for (genvar g_s = 0; g_s < 4; g_s++) begin : gen_s
            localparam logic [7:0] SLICE_REQ_MASK = {
              (NUM_PORTS > 7) ? PORT_SLICE_MASK[7*4 + g_s] : 1'b0,
              (NUM_PORTS > 6) ? PORT_SLICE_MASK[6*4 + g_s] : 1'b0,
              (NUM_PORTS > 5) ? PORT_SLICE_MASK[5*4 + g_s] : 1'b0,
              (NUM_PORTS > 4) ? PORT_SLICE_MASK[4*4 + g_s] : 1'b0,
              (NUM_PORTS > 3) ? PORT_SLICE_MASK[3*4 + g_s] : 1'b0,
              (NUM_PORTS > 2) ? PORT_SLICE_MASK[2*4 + g_s] : 1'b0,
              (NUM_PORTS > 1) ? PORT_SLICE_MASK[1*4 + g_s] : 1'b0,
              PORT_SLICE_MASK[0*4 + g_s]
            };
            localparam logic [7:0] WR_MASK_S = {
              (NUM_PORTS > 7) ? PORT_WR_SLICE_MASK[7*4 + g_s] : 1'b0,
              (NUM_PORTS > 6) ? PORT_WR_SLICE_MASK[6*4 + g_s] : 1'b0,
              (NUM_PORTS > 5) ? PORT_WR_SLICE_MASK[5*4 + g_s] : 1'b0,
              (NUM_PORTS > 4) ? PORT_WR_SLICE_MASK[4*4 + g_s] : 1'b0,
              (NUM_PORTS > 3) ? PORT_WR_SLICE_MASK[3*4 + g_s] : 1'b0,
              (NUM_PORTS > 2) ? PORT_WR_SLICE_MASK[2*4 + g_s] : 1'b0,
              (NUM_PORTS > 1) ? PORT_WR_SLICE_MASK[1*4 + g_s] : 1'b0,
              PORT_WR_SLICE_MASK[0*4 + g_s]
            };
            localparam logic [7:0] WR_MASK_HI_S = {
              (NUM_PORTS > 7) ? PORT_WR_HI_SLICE_MASK[7*4 + g_s] : 1'b0,
              (NUM_PORTS > 6) ? PORT_WR_HI_SLICE_MASK[6*4 + g_s] : 1'b0,
              (NUM_PORTS > 5) ? PORT_WR_HI_SLICE_MASK[5*4 + g_s] : 1'b0,
              (NUM_PORTS > 4) ? PORT_WR_HI_SLICE_MASK[4*4 + g_s] : 1'b0,
              (NUM_PORTS > 3) ? PORT_WR_HI_SLICE_MASK[3*4 + g_s] : 1'b0,
              (NUM_PORTS > 2) ? PORT_WR_HI_SLICE_MASK[2*4 + g_s] : 1'b0,
              (NUM_PORTS > 1) ? PORT_WR_HI_SLICE_MASK[1*4 + g_s] : 1'b0,
              PORT_WR_HI_SLICE_MASK[0*4 + g_s]
            };
            localparam int N_ACT    = popcount8(SLICE_REQ_MASK);
            localparam int N_WR_LO  = popcount8(WR_MASK_S);
            localparam int N_WR_HI  = popcount8(WR_MASK_HI_S);
            localparam int ACT_P0   = (N_ACT > 0) ? nth_bit8(SLICE_REQ_MASK, 0) : 0;
            localparam int ACT_P1   = (N_ACT > 1) ? nth_bit8(SLICE_REQ_MASK, 1) : 0;
            localparam int ACT_P2   = (N_ACT > 2) ? nth_bit8(SLICE_REQ_MASK, 2) : 0;
            localparam int ACT_P3   = (N_ACT > 3) ? nth_bit8(SLICE_REQ_MASK, 3) : 0;
            localparam int ACT_P4   = (N_ACT > 4) ? nth_bit8(SLICE_REQ_MASK, 4) : 0;
            localparam int WLO_P0   = (N_WR_LO > 0) ? nth_bit8(WR_MASK_S, 0) : 0;
            localparam int WLO_P1   = (N_WR_LO > 1) ? nth_bit8(WR_MASK_S, 1) : 0;
            localparam int WLO_P2   = (N_WR_LO > 2) ? nth_bit8(WR_MASK_S, 2) : 0;
            localparam int WLO_P3   = (N_WR_LO > 3) ? nth_bit8(WR_MASK_S, 3) : 0;
            localparam int WLO_P4   = (N_WR_LO > 4) ? nth_bit8(WR_MASK_S, 4) : 0;
            localparam int WLO_P5   = (N_WR_LO > 5) ? nth_bit8(WR_MASK_S, 5) : 0;
            localparam int WLO_P6   = (N_WR_LO > 6) ? nth_bit8(WR_MASK_S, 6) : 0;
            localparam int WLO_P7   = (N_WR_LO > 7) ? nth_bit8(WR_MASK_S, 7) : 0;
            localparam int WHI_P0   = (N_WR_HI > 0) ? nth_bit8(WR_MASK_HI_S, 0) : 0;
            localparam int WHI_P1   = (N_WR_HI > 1) ? nth_bit8(WR_MASK_HI_S, 1) : 0;
            localparam int WHI_P2   = (N_WR_HI > 2) ? nth_bit8(WR_MASK_HI_S, 2) : 0;
            localparam int WHI_P3   = (N_WR_HI > 3) ? nth_bit8(WR_MASK_HI_S, 3) : 0;
            localparam int WHI_P4   = (N_WR_HI > 4) ? nth_bit8(WR_MASK_HI_S, 4) : 0;
            localparam int WHI_P5   = (N_WR_HI > 5) ? nth_bit8(WR_MASK_HI_S, 5) : 0;
            localparam int WHI_P6   = (N_WR_HI > 6) ? nth_bit8(WR_MASK_HI_S, 6) : 0;
            localparam int WHI_P7   = (N_WR_HI > 7) ? nth_bit8(WR_MASK_HI_S, 7) : 0;

            logic [7:0] r8_c;
            logic [4:0] r5_act;
            always_comb begin
              r8_c = 8'd0;
              for (int p = 0; p < NUM_PORTS; p++) begin
                r8_c[p] = PORT_SLICE_MASK[p*4 + g_s] &&
                          cv_req[g_c][g_s][p];
              end
              r5_act = 5'd0;
              if (N_ACT > 0) r5_act[0] = r8_c[ACT_P0];
              if (N_ACT > 1) r5_act[1] = r8_c[ACT_P1];
              if (N_ACT > 2) r5_act[2] = r8_c[ACT_P2];
              if (N_ACT > 3) r5_act[3] = r8_c[ACT_P3];
              if (N_ACT > 4) r5_act[4] = r8_c[ACT_P4];
            end

            /* verilator lint_off UNUSED */
            logic _unused_r5_act;
            assign _unused_r5_act = ^r5_act;
            /* verilator lint_on UNUSED */

            // Control copy: drives p_granted / cs_we / rr_ptr next state
`ifdef SYNTHESIS
            (* equivalent_register_removal = "no" *)
`endif
            logic [2:0] rr_ptr_ctrl_q;

            /* verilator lint_off UNUSED */
            logic [7:0]           g8_ctrl;
            logic [1:0]           win_id_lo_addr, win_id_hi_addr;
            logic                 win_sel_hi_addr;
            logic [7:0]           g8_addr_lo;
            logic [7:0]           g8_ahi_lo3;
            logic [7:0]           g8_ahi_hi3;
            /* verilator lint_on UNUSED */
            logic [NUM_PORTS-1:0] g_vec;
            logic [2:0]           nxt_rr_ptr;

            if (N_ACT <= 5) begin : gen_rr5_main
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [4:0] g5_ctrl, g5_alo, g5_ahil, g5_ahih;
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_addr_lo_q;
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_ahi_lo3_q;
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_ahi_hi3_q;

              ctx_mem_rr5 #(.N_ACT(N_ACT)) u_rr5_ctrl (
                .r5(r5_act), .ptr3(rr_ptr_ctrl_q), .g5(g5_ctrl)
              );
              ctx_mem_rr5 #(.N_ACT(N_ACT)) u_rr5_alo (
                .r5(r5_act), .ptr3(rr_ptr_addr_lo_q), .g5(g5_alo)
              );
              ctx_mem_rr5 #(.N_ACT(N_ACT)) u_rr5_ahil (
                .r5(r5_act), .ptr3(rr_ptr_ahi_lo3_q), .g5(g5_ahil)
              );
              ctx_mem_rr5 #(.N_ACT(N_ACT)) u_rr5_ahih (
                .r5(r5_act), .ptr3(rr_ptr_ahi_hi3_q), .g5(g5_ahih)
              );

              always_ff @(posedge clk_sys) begin
                if (!rst_n) begin
                  rr_ptr_ctrl_q    <= 3'd0;
                  rr_ptr_addr_lo_q <= 3'd0;
                  rr_ptr_ahi_lo3_q <= 3'd0;
                  rr_ptr_ahi_hi3_q <= 3'd0;
                end else if (cs_hit[g_c][g_s]) begin
                  rr_ptr_ctrl_q    <= nxt_rr_ptr;
                  rr_ptr_addr_lo_q <= nxt_rr_ptr;
                  rr_ptr_ahi_lo3_q <= nxt_rr_ptr;
                  rr_ptr_ahi_hi3_q <= nxt_rr_ptr;
                end
              end

              assign win_id_lo_addr  = 2'd0;
              assign win_id_hi_addr  = 2'd0;
              assign win_sel_hi_addr = 1'b0;

              always_comb begin
                g8_ctrl    = 8'd0;
                g8_addr_lo = 8'd0;
                g8_ahi_lo3 = 8'd0;
                g8_ahi_hi3 = 8'd0;
                if (N_ACT > 0) begin
                  g8_ctrl[ACT_P0]    = g5_ctrl[0];
                  g8_addr_lo[ACT_P0] = g5_alo[0];
                  g8_ahi_lo3[ACT_P0] = g5_ahil[0];
                  g8_ahi_hi3[ACT_P0] = g5_ahih[0];
                end
                if (N_ACT > 1) begin
                  g8_ctrl[ACT_P1]    = g5_ctrl[1];
                  g8_addr_lo[ACT_P1] = g5_alo[1];
                  g8_ahi_lo3[ACT_P1] = g5_ahil[1];
                  g8_ahi_hi3[ACT_P1] = g5_ahih[1];
                end
                if (N_ACT > 2) begin
                  g8_ctrl[ACT_P2]    = g5_ctrl[2];
                  g8_addr_lo[ACT_P2] = g5_alo[2];
                  g8_ahi_lo3[ACT_P2] = g5_ahil[2];
                  g8_ahi_hi3[ACT_P2] = g5_ahih[2];
                end
                if (N_ACT > 3) begin
                  g8_ctrl[ACT_P3]    = g5_ctrl[3];
                  g8_addr_lo[ACT_P3] = g5_alo[3];
                  g8_ahi_lo3[ACT_P3] = g5_ahil[3];
                  g8_ahi_hi3[ACT_P3] = g5_ahih[3];
                end
                if (N_ACT > 4) begin
                  g8_ctrl[ACT_P4]    = g5_ctrl[4];
                  g8_addr_lo[ACT_P4] = g5_alo[4];
                  g8_ahi_lo3[ACT_P4] = g5_ahil[4];
                  g8_ahi_hi3[ACT_P4] = g5_ahih[4];
                end

                nxt_rr_ptr = 3'd0;
                for (int k = 0; k < (N_ACT - 1); k++) begin
                  logic [2:0] k_inc;
                  k_inc = k[2:0] + 3'd1;
                  if (g5_ctrl[k]) nxt_rr_ptr = k_inc;
                end
              end
            end else begin : gen_rr8_main
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_addr_id_q;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [1:0] win_id_lo_addr_w, win_id_hi_addr_w;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic       win_sel_hi_addr_w;

              ctx_mem_rr8 #(.ACTIVE_MASK(SLICE_REQ_MASK)) u_rr8_ctrl (
                .req8(r8_c), .ptr3(rr_ptr_ctrl_q), .g8(g8_ctrl)
              );
              ctx_mem_rr8_split #(.ACTIVE_MASK(SLICE_REQ_MASK)) u_rr8_addr_id (
                .req8       (r8_c),
                .ptr3       (rr_ptr_addr_id_q),
                .win_id_lo  (win_id_lo_addr_w),
                .win_id_hi  (win_id_hi_addr_w),
                .win_sel_hi (win_sel_hi_addr_w)
              );
              assign win_id_lo_addr  = win_id_lo_addr_w;
              assign win_id_hi_addr  = win_id_hi_addr_w;
              assign win_sel_hi_addr = win_sel_hi_addr_w;

              always_ff @(posedge clk_sys) begin
                if (!rst_n) begin
                  rr_ptr_ctrl_q    <= 3'd0;
                  rr_ptr_addr_id_q <= 3'd0;
                end else if (cs_hit[g_c][g_s]) begin
                  rr_ptr_ctrl_q    <= nxt_rr_ptr;
                  rr_ptr_addr_id_q <= nxt_rr_ptr;
                end
              end

              assign g8_addr_lo = 8'd0;
              assign g8_ahi_lo3 = 8'd0;
              assign g8_ahi_hi3 = 8'd0;

              always_comb begin
                nxt_rr_ptr = 3'd0;
                for (int p = 0; p < (NUM_PORTS - 1); p++) begin
                  logic [2:0] p_inc;
                  p_inc = p[2:0] + 3'd1;
                  if (g8_ctrl[p]) nxt_rr_ptr = p_inc;
                end
              end
            end

            always_comb begin
              for (int p = 0; p < NUM_PORTS; p++) begin
                g_vec[p] = g8_ctrl[p];
              end
              grant_oh[g_c][g_s] = g_vec;
              cs_hit[g_c][g_s]   = |r8_c;
              cs_en[g_c][g_s]    = |r8_c;
            end

            // Isolate SLICE_KSM [10:8] bank-bit decode (and port-4 K0 [7:5] mux) from the 8-way
            // address OR tree so opt_design keeps ahi_012/345/67 as a balanced 2-LUT tree.
            logic [5:0] ahi8_ksm [0:7];
            if (g_s == 3) begin : gen_ksm_hi3
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [2:0] ksm_hi3_w [0:NUM_PORTS-1];
              always_comb begin
                for (int i = 0; i < NUM_PORTS; i++) begin
                  ksm_hi3_w[i] = cv_laddr[g_c][3][i][10:8];
                end
              end
              if (NUM_PORTS > 4) begin : gen_p4_lo3
`ifdef SYNTHESIS
                (* dont_touch = "true" *)
`endif
                logic [2:0] ksm_lo3_p4_w;
                always_comb begin
                  ksm_lo3_p4_w = cv_plo3[g_c][3][4];
                  for (int i = 0; i < 8; i++) begin
                    if (i < NUM_PORTS) begin
                      ahi8_ksm[i] = {ksm_hi3_w[i], (i == 4) ? ksm_lo3_p4_w : cv_plo3[g_c][3][i]};
                    end else begin
                      ahi8_ksm[i] = 6'd0;
                    end
                  end
                end
              end else begin : gen_no_p4_lo3
                always_comb begin
                  for (int i = 0; i < 8; i++) begin
                    ahi8_ksm[i] = (i < NUM_PORTS) ? {ksm_hi3_w[i], cv_plo3[g_c][3][i]} : 6'd0;
                  end
                end
              end
            end else begin : gen_noksm_hi3
              always_comb begin
                for (int i = 0; i < 8; i++) begin
                  ahi8_ksm[i] = (i < NUM_PORTS) ? cv_laddr[g_c][g_s][i][10:5] : 6'd0;
                end
              end
            end

            if (N_ACT <= 5) begin : gen_addr_we_rr5
              /* verilator lint_off UNUSED */
              logic _unused_win_id_addr;
              assign _unused_win_id_addr = &{1'b0, win_id_lo_addr, win_id_hi_addr, win_sel_hi_addr};
              /* verilator lint_on UNUSED */
              always_comb begin
                logic [4:0]  alo8 [0:7];
                logic [5:0]  ahi8 [0:7];
                logic [7:0]  we8;
                logic [4:0]  alo_g0;
                logic [2:0]  ahi_lo_g0;
                logic [2:0]  ahi_hi_g0;
                we8 = 8'd0;
                for (int i = 0; i < 8; i++) begin
                  if (i < NUM_PORTS) begin
                    alo8[i] = cv_word[g_c][g_s][i];
                    ahi8[i] = ahi8_ksm[i];
                    we8[i]  = g8_ctrl[i] & PORT_WR_SLICE_MASK[i*4 + g_s] & cv_we[g_c][g_s][i];
                  end else begin
                    alo8[i] = 5'd0;
                    ahi8[i] = 6'd0;
                  end
                end
                if (N_ACT <= 3) begin
                  cs_addr[g_c][g_s][4:0]  = ({5{g8_addr_lo[ACT_P0]}} & alo8[ACT_P0])
                                          | ((N_ACT > 1) ? ({5{g8_addr_lo[ACT_P1]}} & alo8[ACT_P1]) : 5'd0)
                                          | ((N_ACT > 2) ? ({5{g8_addr_lo[ACT_P2]}} & alo8[ACT_P2]) : 5'd0);
                  cs_addr[g_c][g_s][7:5]  = ({3{g8_ahi_lo3[ACT_P0]}} & ahi8[ACT_P0][2:0])
                                          | ((N_ACT > 1) ? ({3{g8_ahi_lo3[ACT_P1]}} & ahi8[ACT_P1][2:0]) : 3'd0)
                                          | ((N_ACT > 2) ? ({3{g8_ahi_lo3[ACT_P2]}} & ahi8[ACT_P2][2:0]) : 3'd0);
                  cs_addr[g_c][g_s][10:8] = ({3{g8_ahi_hi3[ACT_P0]}} & ahi8[ACT_P0][5:3])
                                          | ((N_ACT > 1) ? ({3{g8_ahi_hi3[ACT_P1]}} & ahi8[ACT_P1][5:3]) : 3'd0)
                                          | ((N_ACT > 2) ? ({3{g8_ahi_hi3[ACT_P2]}} & ahi8[ACT_P2][5:3]) : 3'd0);
                end else begin
                  alo_g0    = ({5{g8_addr_lo[ACT_P0]}} & alo8[ACT_P0]) | ({5{g8_addr_lo[ACT_P1]}} & alo8[ACT_P1]) | ({5{g8_addr_lo[ACT_P2]}} & alo8[ACT_P2]);
                  ahi_lo_g0 = ({3{g8_ahi_lo3[ACT_P0]}} & ahi8[ACT_P0][2:0]) | ({3{g8_ahi_lo3[ACT_P1]}} & ahi8[ACT_P1][2:0]) | ({3{g8_ahi_lo3[ACT_P2]}} & ahi8[ACT_P2][2:0]);
                  ahi_hi_g0 = ({3{g8_ahi_hi3[ACT_P0]}} & ahi8[ACT_P0][5:3]) | ({3{g8_ahi_hi3[ACT_P1]}} & ahi8[ACT_P1][5:3]) | ({3{g8_ahi_hi3[ACT_P2]}} & ahi8[ACT_P2][5:3]);
                  cs_addr[g_c][g_s][4:0]  = alo_g0    | ({5{g8_addr_lo[ACT_P3]}} & alo8[ACT_P3])      | ((N_ACT > 4) ? ({5{g8_addr_lo[ACT_P4]}} & alo8[ACT_P4])      : 5'd0);
                  cs_addr[g_c][g_s][7:5]  = ahi_lo_g0 | ({3{g8_ahi_lo3[ACT_P3]}} & ahi8[ACT_P3][2:0]) | ((N_ACT > 4) ? ({3{g8_ahi_lo3[ACT_P4]}} & ahi8[ACT_P4][2:0]) : 3'd0);
                  cs_addr[g_c][g_s][10:8] = ahi_hi_g0 | ({3{g8_ahi_hi3[ACT_P3]}} & ahi8[ACT_P3][5:3]) | ((N_ACT > 4) ? ({3{g8_ahi_hi3[ACT_P4]}} & ahi8[ACT_P4][5:3]) : 3'd0);
                end

                if (N_WR_LO <= 3) begin
                  cs_we[g_c][g_s] = we8[WLO_P0]
                                  | ((N_WR_LO > 1) ? we8[WLO_P1] : 1'b0)
                                  | ((N_WR_LO > 2) ? we8[WLO_P2] : 1'b0);
                end else begin
                  cs_we[g_c][g_s] = (we8[WLO_P0] | we8[WLO_P1] | we8[WLO_P2])
                                  | we8[WLO_P3]
                                  | ((N_WR_LO > 4) ? we8[WLO_P4] : 1'b0);
                end
              end
            end else begin : gen_addr_we_rr8
              /* verilator lint_off UNUSED */
              logic _unused_g8_addr;
              assign _unused_g8_addr = ^({g8_addr_lo, g8_ahi_lo3, g8_ahi_hi3});
              /* verilator lint_on UNUSED */
              logic [10:0] addr8_mux [0:7];
              logic [7:0]  we_eff_s;
              always_comb begin
                for (int i = 0; i < 8; i++) begin
                  if ((i < NUM_PORTS) && SLICE_REQ_MASK[i]) begin
                    addr8_mux[i] = {ahi8_ksm[i], cv_word[g_c][g_s][i]};
                    // ENARDEN = |r8_c gates writes when idle; win_id only selects a requesting port
                    we_eff_s[i]  = PORT_WR_SLICE_MASK[i*4 + g_s] & cv_we[g_c][g_s][i];
                  end else begin
                    addr8_mux[i] = 11'd0;
                    we_eff_s[i]  = 1'b0;
                  end
                end
                begin
                  logic we_lo_w, we_hi_w;
                  case (win_id_lo_addr)
                    2'd0:    we_lo_w = we_eff_s[0];
                    2'd1:    we_lo_w = we_eff_s[1];
                    2'd2:    we_lo_w = we_eff_s[2];
                    default: we_lo_w = we_eff_s[3];
                  endcase
                  case (win_id_hi_addr)
                    2'd0:    we_hi_w = we_eff_s[4];
                    2'd1:    we_hi_w = we_eff_s[5];
                    2'd2:    we_hi_w = we_eff_s[6];
                    default: we_hi_w = we_eff_s[7];
                  endcase
                  cs_we[g_c][g_s] = win_sel_hi_addr ? we_hi_w : we_lo_w;
                end
              end
              for (genvar ab = 0; ab < 11; ab++) begin : gen_addr_mux_bit
                logic a_lo_w, a_hi_w;
                always_comb begin
                  case (win_id_lo_addr)
                    2'd0:    a_lo_w = addr8_mux[0][ab];
                    2'd1:    a_lo_w = addr8_mux[1][ab];
                    2'd2:    a_lo_w = addr8_mux[2][ab];
                    default: a_lo_w = addr8_mux[3][ab];
                  endcase
                  case (win_id_hi_addr)
                    2'd0:    a_hi_w = addr8_mux[4][ab];
                    2'd1:    a_hi_w = addr8_mux[5][ab];
                    2'd2:    a_hi_w = addr8_mux[6][ab];
                    default: a_hi_w = addr8_mux[7][ab];
                  endcase
                  cs_addr[g_c][g_s][ab] = win_sel_hi_addr ? a_hi_w : a_lo_w;
                end
              end
            end

            // Dedicated low-fanout control/address drivers for SLICE_KSM (1 ctx_mem_rr8_split per partition)
            if (g_s == 3) begin : gen_ksm_hi_arb
              logic [10:0] addr8_ksm [0:7];
              logic [7:0]  we_eff_lo_b, we_eff_hi;
              always_comb begin
                for (int i = 0; i < 8; i++) begin
                  if ((i < NUM_PORTS) && SLICE_REQ_MASK[i]) begin
                    addr8_ksm[i]   = {ahi8_ksm[i], cv_word[g_c][3][i]};
                    we_eff_lo_b[i] = PORT_WR_SLICE_MASK[i*4 + 3]    & cv_we[g_c][3][i];
                    we_eff_hi[i]   = PORT_WR_HI_SLICE_MASK[i*4 + 3] & cv_we[g_c][3][i];
                  end else begin
                    addr8_ksm[i]   = 11'd0;
                    we_eff_lo_b[i] = 1'b0;
                    we_eff_hi[i]   = 1'b0;
                  end
                end
              end

              // 1) ksm_lo_b (54b -> 3 RAMB36)
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_ksmlob_q;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [1:0] win_id_lo_ksmlob, win_id_hi_ksmlob;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic       win_sel_hi_ksmlob;

              ctx_mem_rr8_split #(.ACTIVE_MASK(SLICE_REQ_MASK)) u_rr8_ksmlob_id (
                .req8       (r8_c),
                .ptr3       (rr_ptr_ksmlob_q),
                .win_id_lo  (win_id_lo_ksmlob),
                .win_id_hi  (win_id_hi_ksmlob),
                .win_sel_hi (win_sel_hi_ksmlob)
              );

              always_ff @(posedge clk_sys) begin
                if (!rst_n) begin
                  rr_ptr_ksmlob_q <= 3'd0;
                end else if (cs_hit[g_c][g_s]) begin
                  rr_ptr_ksmlob_q <= nxt_rr_ptr;
                end
              end

              assign cs_en_ksm_lo_b[g_c] = |r8_c;
              begin : blk_ksmlob_mux
                logic we_lb_lo, we_lb_hi;
                always_comb begin
                  case (win_id_lo_ksmlob)
                    2'd0:    we_lb_lo = we_eff_lo_b[0];
                    2'd1:    we_lb_lo = we_eff_lo_b[1];
                    2'd2:    we_lb_lo = we_eff_lo_b[2];
                    default: we_lb_lo = we_eff_lo_b[3];
                  endcase
                  case (win_id_hi_ksmlob)
                    2'd0:    we_lb_hi = we_eff_lo_b[4];
                    2'd1:    we_lb_hi = we_eff_lo_b[5];
                    2'd2:    we_lb_hi = we_eff_lo_b[6];
                    default: we_lb_hi = we_eff_lo_b[7];
                  endcase
                  cs_we_ksm_lo_b[g_c] = win_sel_hi_ksmlob ? we_lb_hi : we_lb_lo;
                end
                for (genvar ab = 0; ab < 11; ab++) begin : gen_ksmlob_addr
                  logic a_lb_lo, a_lb_hi;
                  always_comb begin
                    case (win_id_lo_ksmlob)
                      2'd0:    a_lb_lo = addr8_ksm[0][ab];
                      2'd1:    a_lb_lo = addr8_ksm[1][ab];
                      2'd2:    a_lb_lo = addr8_ksm[2][ab];
                      default: a_lb_lo = addr8_ksm[3][ab];
                    endcase
                    case (win_id_hi_ksmlob)
                      2'd0:    a_lb_hi = addr8_ksm[4][ab];
                      2'd1:    a_lb_hi = addr8_ksm[5][ab];
                      2'd2:    a_lb_hi = addr8_ksm[6][ab];
                      default: a_lb_hi = addr8_ksm[7][ab];
                    endcase
                    cs_addr_ksm_lo_b[g_c][ab] = win_sel_hi_ksmlob ? a_lb_hi : a_lb_lo;
                  end
                end
              end

              // 2) ksm_hi_a (36b -> 2 RAMB36)
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_ksmhi_q;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [1:0] win_id_lo_ksmhi, win_id_hi_ksmhi;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic       win_sel_hi_ksmhi;

              ctx_mem_rr8_split #(.ACTIVE_MASK(SLICE_REQ_MASK)) u_rr8_ksmhi_id (
                .req8       (r8_c),
                .ptr3       (rr_ptr_ksmhi_q),
                .win_id_lo  (win_id_lo_ksmhi),
                .win_id_hi  (win_id_hi_ksmhi),
                .win_sel_hi (win_sel_hi_ksmhi)
              );

              always_ff @(posedge clk_sys) begin
                if (!rst_n) begin
                  rr_ptr_ksmhi_q <= 3'd0;
                end else if (cs_hit[g_c][g_s]) begin
                  rr_ptr_ksmhi_q <= nxt_rr_ptr;
                end
              end

              assign cs_en_ksm_hi[g_c] = |r8_c;
              begin : blk_ksmhi_mux
                logic we_kh_lo, we_kh_hi;
                always_comb begin
                  case (win_id_lo_ksmhi)
                    2'd0:    we_kh_lo = we_eff_hi[0];
                    2'd1:    we_kh_lo = we_eff_hi[1];
                    2'd2:    we_kh_lo = we_eff_hi[2];
                    default: we_kh_lo = we_eff_hi[3];
                  endcase
                  case (win_id_hi_ksmhi)
                    2'd0:    we_kh_hi = we_eff_hi[4];
                    2'd1:    we_kh_hi = we_eff_hi[5];
                    2'd2:    we_kh_hi = we_eff_hi[6];
                    default: we_kh_hi = we_eff_hi[7];
                  endcase
                  cs_we_ksm_hi[g_c] = win_sel_hi_ksmhi ? we_kh_hi : we_kh_lo;
                end
                for (genvar ab = 0; ab < 11; ab++) begin : gen_ksmhi_addr
                  logic a_kh_lo, a_kh_hi;
                  always_comb begin
                    case (win_id_lo_ksmhi)
                      2'd0:    a_kh_lo = addr8_ksm[0][ab];
                      2'd1:    a_kh_lo = addr8_ksm[1][ab];
                      2'd2:    a_kh_lo = addr8_ksm[2][ab];
                      default: a_kh_lo = addr8_ksm[3][ab];
                    endcase
                    case (win_id_hi_ksmhi)
                      2'd0:    a_kh_hi = addr8_ksm[4][ab];
                      2'd1:    a_kh_hi = addr8_ksm[5][ab];
                      2'd2:    a_kh_hi = addr8_ksm[6][ab];
                      default: a_kh_hi = addr8_ksm[7][ab];
                    endcase
                    cs_addr_ksm_hi[g_c][ab] = win_sel_hi_ksmhi ? a_kh_hi : a_kh_lo;
                  end
                end
              end

              // 3) ksm_hi_b (40b -> 2 RAMB36 + 1 RAMB18)
`ifdef SYNTHESIS
              (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
              logic [2:0] rr_ptr_ksmhib_q;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic [1:0] win_id_lo_ksmhib, win_id_hi_ksmhib;
`ifdef SYNTHESIS
              (* dont_touch = "true" *)
`endif
              logic       win_sel_hi_ksmhib;

              ctx_mem_rr8_split #(.ACTIVE_MASK(SLICE_REQ_MASK)) u_rr8_ksmhib_id (
                .req8       (r8_c),
                .ptr3       (rr_ptr_ksmhib_q),
                .win_id_lo  (win_id_lo_ksmhib),
                .win_id_hi  (win_id_hi_ksmhib),
                .win_sel_hi (win_sel_hi_ksmhib)
              );

              always_ff @(posedge clk_sys) begin
                if (!rst_n) begin
                  rr_ptr_ksmhib_q <= 3'd0;
                end else if (cs_hit[g_c][g_s]) begin
                  rr_ptr_ksmhib_q <= nxt_rr_ptr;
                end
              end

              assign cs_en_ksm_hi_b[g_c] = |r8_c;
              begin : blk_ksmhib_mux
                logic we_hb_lo, we_hb_hi;
                always_comb begin
                  case (win_id_lo_ksmhib)
                    2'd0:    we_hb_lo = we_eff_hi[0];
                    2'd1:    we_hb_lo = we_eff_hi[1];
                    2'd2:    we_hb_lo = we_eff_hi[2];
                    default: we_hb_lo = we_eff_hi[3];
                  endcase
                  case (win_id_hi_ksmhib)
                    2'd0:    we_hb_hi = we_eff_hi[4];
                    2'd1:    we_hb_hi = we_eff_hi[5];
                    2'd2:    we_hb_hi = we_eff_hi[6];
                    default: we_hb_hi = we_eff_hi[7];
                  endcase
                  cs_we_ksm_hi_b[g_c] = win_sel_hi_ksmhib ? we_hb_hi : we_hb_lo;
                end
                for (genvar ab = 0; ab < 11; ab++) begin : gen_ksmhib_addr
                  logic a_hb_lo, a_hb_hi;
                  always_comb begin
                    case (win_id_lo_ksmhib)
                      2'd0:    a_hb_lo = addr8_ksm[0][ab];
                      2'd1:    a_hb_lo = addr8_ksm[1][ab];
                      2'd2:    a_hb_lo = addr8_ksm[2][ab];
                      default: a_hb_lo = addr8_ksm[3][ab];
                    endcase
                    case (win_id_hi_ksmhib)
                      2'd0:    a_hb_hi = addr8_ksm[4][ab];
                      2'd1:    a_hb_hi = addr8_ksm[5][ab];
                      2'd2:    a_hb_hi = addr8_ksm[6][ab];
                      default: a_hb_hi = addr8_ksm[7][ab];
                    endcase
                    cs_addr_ksm_hi_b[g_c][ab] = win_sel_hi_ksmhib ? a_hb_hi : a_hb_lo;
                  end
                end
              end
            end

            // Replicate wdata select pointers into <=22-bit chunks (specialize 2-writer Slice 0)
            if ((WR_MASK_S == 8'b0001_0001) && (WR_MASK_HI_S == 8'b0001_0001)) begin : gen_wq_2p
              // Slice 0 only has writers on ports 0 and 4: track cyclic priority with 1 bit/chunk
              for (genvar g_q = 0; g_q < 4; g_q++) begin : gen_wq2
                localparam int W_LO = g_q * 46;
                localparam int W_W  = ((W_LO + 46) <= WORD_W) ? 46 : ((WORD_W > W_LO) ? (WORD_W - W_LO) : 0);
                if (W_W > 0) begin : gen_wq2_active
`ifdef SYNTHESIS
                  (* equivalent_register_removal = "no" *)
`endif
                  logic pref4_wq_q;
                  logic sel_p4;

                  always_ff @(posedge clk_sys) begin
                    if (!rst_n) begin
                      pref4_wq_q <= 1'b0;
                    end else if (cs_hit[g_c][g_s]) begin
                      pref4_wq_q <= (nxt_rr_ptr >= 3'd1) && (nxt_rr_ptr <= 3'd4);
                    end
                  end

                  assign sel_p4 = r8_c[4] && (!r8_c[0] || pref4_wq_q);

                  always_comb begin
                    cs_wdata[g_c][g_s][W_LO +: W_W] = sel_p4
                      ? cv_wdata[g_c][4][W_LO +: W_W]
                      : cv_wdata[g_c][0][W_LO +: W_W];
                  end
                end
              end
            end else begin : gen_wq_np
              localparam int NUM_WQ = (WORD_W == 184) ? 9 : 8;
              for (genvar g_q = 0; g_q < NUM_WQ; g_q++) begin : gen_wq
                localparam int W_LO = (WORD_W == 184)
                  ? ((g_q == 0) ? 0 : ((g_q == 1) ? 21 : ((g_q == 2) ? 43 : ((g_q < 5) ? (64 + (g_q - 3) * 22) : (108 + (g_q - 5) * 19)))))
                  : (g_q * ((WORD_W + NUM_WQ - 1) / NUM_WQ));
                localparam int W_HI_END = (WORD_W == 184)
                  ? ((g_q == 0) ? 21 : ((g_q == 1) ? 43 : ((g_q == 2) ? 64 : ((g_q < 5) ? (64 + (g_q - 2) * 22) : (108 + (g_q - 4) * 19)))))
                  : (((g_q + 1) * ((WORD_W + NUM_WQ - 1) / NUM_WQ) <= WORD_W) ? ((g_q + 1) * ((WORD_W + NUM_WQ - 1) / NUM_WQ)) : WORD_W);
                localparam int W_W = (W_HI_END > W_LO) ? (W_HI_END - W_LO) : 0;
                if (W_W > 0) begin : gen_wq_active
                  localparam int LO_W  = ((W_LO + W_W) <= 64) ? W_W : ((W_LO < 64) ? (64 - W_LO) : 0);
                  localparam int HI_LO = W_LO + LO_W;
                  localparam int HI_W  = W_W - LO_W;
                  // Mask out non-writing ports where safe (SLICE_Y omits PWM; SLICE_KSM [183:108] omits SEQ/K0)
                  localparam logic [7:0] WQ_REQ_MASK =
                      ((g_s == 3) && (LO_W == 0) && (W_LO >= 108)) ? (SLICE_REQ_MASK & WR_MASK_HI_S)
                    : ((g_s != 3) && (LO_W == 0))                  ? (SLICE_REQ_MASK & WR_MASK_HI_S)
                    : ((g_s != 3) && (HI_W == 0))                  ? (SLICE_REQ_MASK & WR_MASK_S)
                    :                                                SLICE_REQ_MASK;
                  localparam int N_WQ_ACT = popcount8(WQ_REQ_MASK);

                  localparam bit USE_WR_RR5 = (N_ACT > 5) && (N_WR_LO <= 5) && (N_WR_LO > 0) &&
                                              (WR_MASK_S == WR_MASK_HI_S);
                  localparam logic [7:0] WQ_EFF_MASK = USE_WR_RR5 ? (SLICE_REQ_MASK & WR_MASK_S) : WQ_REQ_MASK;
                  localparam int N_WQ_EFF = popcount8(WQ_EFF_MASK);

`ifdef SYNTHESIS
                  (* equivalent_register_removal = "no", dont_touch = "true" *)
`endif
                  logic [2:0] rr_ptr_wq;
                  /* verilator lint_off UNUSED */
                  logic [7:0] g8_wq;
                  /* verilator lint_on UNUSED */

                  always_ff @(posedge clk_sys) begin
                    if (!rst_n) begin
                      rr_ptr_wq <= 3'd0;
                    end else if (cs_hit[g_c][g_s]) begin
                      rr_ptr_wq <= USE_WR_RR5 ? map_ptr8_to_w(nxt_rr_ptr, WQ_EFF_MASK) : nxt_rr_ptr;
                    end
                  end

                  if ((N_ACT <= 5) || USE_WR_RR5) begin : gen_wq_rr5
                    localparam int WQ_P0 = (N_WQ_EFF > 0) ? nth_bit8(WQ_EFF_MASK, 0) : 0;
                    localparam int WQ_P1 = (N_WQ_EFF > 1) ? nth_bit8(WQ_EFF_MASK, 1) : 0;
                    localparam int WQ_P2 = (N_WQ_EFF > 2) ? nth_bit8(WQ_EFF_MASK, 2) : 0;
                    localparam int WQ_P3 = (N_WQ_EFF > 3) ? nth_bit8(WQ_EFF_MASK, 3) : 0;
                    localparam int WQ_P4 = (N_WQ_EFF > 4) ? nth_bit8(WQ_EFF_MASK, 4) : 0;
                    logic [4:0] r5_wq;
`ifdef SYNTHESIS
                    (* dont_touch = "true" *)
`endif
                    logic [4:0] g5_wq;
                    always_comb begin
                      r5_wq = 5'd0;
                      if (N_WQ_EFF > 0) r5_wq[0] = r8_c[WQ_P0];
                      if (N_WQ_EFF > 1) r5_wq[1] = r8_c[WQ_P1];
                      if (N_WQ_EFF > 2) r5_wq[2] = r8_c[WQ_P2];
                      if (N_WQ_EFF > 3) r5_wq[3] = r8_c[WQ_P3];
                      if (N_WQ_EFF > 4) r5_wq[4] = r8_c[WQ_P4];
                    end
                    ctx_mem_rr5 #(.N_ACT(N_WQ_EFF)) u_rr5_wq (
                      .r5(r5_wq), .ptr3(rr_ptr_wq), .g5(g5_wq)
                    );
                    always_comb begin
                      g8_wq = 8'd0;
                      if (N_WQ_EFF > 0) g8_wq[WQ_P0] = g5_wq[0];
                      if (N_WQ_EFF > 1) g8_wq[WQ_P1] = g5_wq[1];
                      if (N_WQ_EFF > 2) g8_wq[WQ_P2] = g5_wq[2];
                      if (N_WQ_EFF > 3) g8_wq[WQ_P3] = g5_wq[3];
                      if (N_WQ_EFF > 4) g8_wq[WQ_P4] = g5_wq[4];
                    end

                    if (LO_W > 0) begin : gen_wq_lo
                      always_comb begin
                        if (N_WR_LO <= 3) begin
                          cs_wdata[g_c][g_s][W_LO +: LO_W] =
                              ({LO_W{g8_wq[WLO_P0]}} & cv_wdata[g_c][WLO_P0][W_LO +: LO_W])
                            | ((N_WR_LO > 1) ? ({LO_W{g8_wq[WLO_P1]}} & cv_wdata[g_c][WLO_P1][W_LO +: LO_W]) : {LO_W{1'b0}})
                            | ((N_WR_LO > 2) ? ({LO_W{g8_wq[WLO_P2]}} & cv_wdata[g_c][WLO_P2][W_LO +: LO_W]) : {LO_W{1'b0}});
                        end else begin
                          logic [LO_W-1:0] wd_a;
                          wd_a = ({LO_W{g8_wq[WLO_P0]}} & cv_wdata[g_c][WLO_P0][W_LO +: LO_W])
                               | ({LO_W{g8_wq[WLO_P1]}} & cv_wdata[g_c][WLO_P1][W_LO +: LO_W])
                               | ({LO_W{g8_wq[WLO_P2]}} & cv_wdata[g_c][WLO_P2][W_LO +: LO_W]);
                          cs_wdata[g_c][g_s][W_LO +: LO_W] = wd_a
                            | ({LO_W{g8_wq[WLO_P3]}} & cv_wdata[g_c][WLO_P3][W_LO +: LO_W])
                            | ((N_WR_LO > 4) ? ({LO_W{g8_wq[WLO_P4]}} & cv_wdata[g_c][WLO_P4][W_LO +: LO_W]) : {LO_W{1'b0}});
                        end
                      end
                    end
                    if (HI_W > 0) begin : gen_wq_hi
                      always_comb begin
                        if (N_WR_HI <= 3) begin
                          cs_wdata[g_c][g_s][HI_LO +: HI_W] =
                              ({HI_W{g8_wq[WHI_P0]}} & cv_wdata[g_c][WHI_P0][HI_LO +: HI_W])
                            | ((N_WR_HI > 1) ? ({HI_W{g8_wq[WHI_P1]}} & cv_wdata[g_c][WHI_P1][HI_LO +: HI_W]) : {HI_W{1'b0}})
                            | ((N_WR_HI > 2) ? ({HI_W{g8_wq[WHI_P2]}} & cv_wdata[g_c][WHI_P2][HI_LO +: HI_W]) : {HI_W{1'b0}});
                        end else begin
                          logic [HI_W-1:0] wd_a;
                          wd_a = ({HI_W{g8_wq[WHI_P0]}} & cv_wdata[g_c][WHI_P0][HI_LO +: HI_W])
                               | ({HI_W{g8_wq[WHI_P1]}} & cv_wdata[g_c][WHI_P1][HI_LO +: HI_W])
                               | ({HI_W{g8_wq[WHI_P2]}} & cv_wdata[g_c][WHI_P2][HI_LO +: HI_W]);
                          cs_wdata[g_c][g_s][HI_LO +: HI_W] = wd_a
                            | ({HI_W{g8_wq[WHI_P3]}} & cv_wdata[g_c][WHI_P3][HI_LO +: HI_W])
                            | ((N_WR_HI > 4) ? ({HI_W{g8_wq[WHI_P4]}} & cv_wdata[g_c][WHI_P4][HI_LO +: HI_W]) : {HI_W{1'b0}});
                        end
                      end
                    end
                  end else begin : gen_wq_rr8
                    /* verilator lint_off UNUSED */
                    logic _unused_g8_wq;
                    logic [2:0] _unused_n_wq_act;
                    assign _unused_g8_wq    = ^g8_wq;
                    assign _unused_n_wq_act = N_WQ_ACT[2:0];
                    /* verilator lint_on UNUSED */
`ifdef SYNTHESIS
                    (* dont_touch = "true" *)
`endif
                    logic [1:0] win_id_lo_wq, win_id_hi_wq;
`ifdef SYNTHESIS
                    (* dont_touch = "true" *)
`endif
                    logic       win_sel_hi_wq;
                    assign g8_wq = 8'd0;
                    ctx_mem_rr8_split #(.ACTIVE_MASK(WQ_REQ_MASK)) u_rr8_wq_id (
                      .req8       (r8_c),
                      .ptr3       (rr_ptr_wq),
                      .win_id_lo  (win_id_lo_wq),
                      .win_id_hi  (win_id_hi_wq),
                      .win_sel_hi (win_sel_hi_wq)
                    );

                    if (LO_W > 0) begin : gen_wq_lo
                      for (genvar wb = 0; wb < LO_W; wb++) begin : gen_wb_lo
                        logic [7:0] wd_src;
                        logic wd_lo_m, wd_hi_m;
                        always_comb begin
                          for (int i = 0; i < 8; i++) begin
                            wd_src[i] = ((i < NUM_PORTS) && PORT_WR_SLICE_MASK[i*4 + g_s])
                                      ? cv_wdata[g_c][i][W_LO + wb] : 1'b0;
                          end
                          case (win_id_lo_wq)
                            2'd0:    wd_lo_m = wd_src[0];
                            2'd1:    wd_lo_m = wd_src[1];
                            2'd2:    wd_lo_m = wd_src[2];
                            default: wd_lo_m = wd_src[3];
                          endcase
                          case (win_id_hi_wq)
                            2'd0:    wd_hi_m = wd_src[4];
                            2'd1:    wd_hi_m = wd_src[5];
                            2'd2:    wd_hi_m = wd_src[6];
                            default: wd_hi_m = wd_src[7];
                          endcase
                          cs_wdata[g_c][g_s][W_LO + wb] = win_sel_hi_wq ? wd_hi_m : wd_lo_m;
                        end
                      end
                    end
                    if (HI_W > 0) begin : gen_wq_hi
                      for (genvar wb = 0; wb < HI_W; wb++) begin : gen_wb_hi
                        logic [7:0] wd_src;
                        logic wd_lo_m, wd_hi_m;
                        always_comb begin
                          for (int i = 0; i < 8; i++) begin
                            wd_src[i] = ((i < NUM_PORTS) && PORT_WR_HI_SLICE_MASK[i*4 + g_s])
                                      ? cv_wdata[g_c][i][HI_LO + wb] : 1'b0;
                          end
                          case (win_id_lo_wq)
                            2'd0:    wd_lo_m = wd_src[0];
                            2'd1:    wd_lo_m = wd_src[1];
                            2'd2:    wd_lo_m = wd_src[2];
                            default: wd_lo_m = wd_src[3];
                          endcase
                          case (win_id_hi_wq)
                            2'd0:    wd_hi_m = wd_src[4];
                            2'd1:    wd_hi_m = wd_src[5];
                            2'd2:    wd_hi_m = wd_src[6];
                            default: wd_hi_m = wd_src[7];
                          endcase
                          cs_wdata[g_c][g_s][HI_LO + wb] = win_sel_hi_wq ? wd_hi_m : wd_lo_m;
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end

        always_comb begin
          for (int p = 0; p < NUM_PORTS; p++) begin
            p_granted[p] = 1'b0;
            for (int c = 0; c < NUM_CTX; c++) begin
              for (int s = 0; s < 4; s++) begin
                p_granted[p] |= grant_oh[c][s][p];
              end
            end
          end
        end
      end else begin : gen_ports_gt8_unsupported
        // The generic wide (>8-port) arbiter was removed in S2_11 (Rank 4.2):
        // mcsa_core keeps every slice at 8 ports for all NUM_CTX by wiring
        // ctx_sequencer[c] through the slice-local LOC_PORT lanes.
        $error("ctx_mem_pool: NUM_PORTS=%0d > 8 is unsupported (use LOC_PORT / GRP_PORT lanes)",
               NUM_PORTS);
      end
    end
  endgenerate

  // Ready generation: 1 when idle or invalid-addr (safe sink) or granted on slice
  always_comb begin
    for (int p = 0; p < NUM_PORTS; p++) begin
      if (p == GRP_PORT) begin
        mem_req_ready[p] = 1'b1; // group port is driven through grp_* lanes only
      end else if (LOC_EN && (p == LOC_PORT)) begin
        mem_req_ready[p] = 1'b1; // slice-local port is driven through loc_* lanes only
      end else if (TRUSTED_PORT_MASK[p] && PRE_SLICE_PORT_MASK[p]) begin
        mem_req_ready[p] = !mem_req_valid[p] || p_granted[p];
      end else if (!mem_req_valid[p] || !p_addr_ok[p]) begin
        mem_req_ready[p] = 1'b1;
      end else begin
        mem_req_ready[p] = p_granted[p];
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Stage-1 / Stage-2 Read Response Pipeline (Deterministic 2-Cycle Latency)
  // ---------------------------------------------------------------------------
  // Replicated 4x46-bit slice/ctx read mux selectors cut fo=368 -> ~46;
  // Stage-2 output register s2_rdata_q isolates BRAM DOADO + slice mux from consumers.
  logic              s1_valid_q       [0:NUM_PORTS-1];
  logic              s1_inv_rd_q      [0:NUM_PORTS-1];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic [CTX_W-1:0]  s1_ctx_q         [0:NUM_PORTS-1][0:3];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic [1:0]        s1_slice_q       [0:NUM_PORTS-1][0:3];
  logic [WORD_W-1:0] s1_dout_mux      [0:NUM_PORTS-1];

  logic              s2_rvalid_q      [0:NUM_PORTS-1];
  logic [WORD_W-1:0] s2_rdata_q       [0:NUM_PORTS-1];

  always_comb begin
    for (int p = 0; p < NUM_PORTS; p++) begin
      logic [3:0] rd_m;
      rd_m = PORT_RD_SLICE_MASK[p*4 +: 4];
      s1_dout_mux[p] = {WORD_W{1'b0}};
      for (int q = 0; q < 4; q++) begin
        logic [CTX_W-1:0] eff_s1_c;
        eff_s1_c = (NUM_CTX == 1) ? {CTX_W{1'b0}} : s1_ctx_q[p][q];
        if (rd_m == 4'b0001) begin
          s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][0][q*46 +: 46];
        end else if (rd_m == 4'b0010) begin
          s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][1][q*46 +: 46];
        end else if (rd_m == 4'b0100) begin
          s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][2][q*46 +: 46];
        end else if (rd_m == 4'b1000) begin
          s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][3][q*46 +: 46];
        end else begin
          case (s1_slice_q[p][q])
            2'd0: if (rd_m[0]) s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][0][q*46 +: 46];
            2'd1: if (rd_m[1]) s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][1][q*46 +: 46];
            2'd2: if (rd_m[2]) s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][2][q*46 +: 46];
            2'd3: if (rd_m[3]) s1_dout_mux[p][q*46 +: 46] = cs_dout[eff_s1_c][3][q*46 +: 46];
          endcase
        end
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      for (int p = 0; p < NUM_PORTS; p++) begin
        s1_valid_q[p]  <= 1'b0;
        s1_inv_rd_q[p] <= 1'b0;
        s2_rvalid_q[p] <= 1'b0;
      end
    end else begin
      for (int p = 0; p < NUM_PORTS; p++) begin
        logic s1_soft_clr, s2_soft_clr;
        if (NUM_CTX == 1) begin
          s1_soft_clr = soft_reset[0];
          s2_soft_clr = soft_reset[0];
        end else begin
          s1_soft_clr = p_ctx_ok[p] ? soft_reset[p_eff_ctx[p]] : (|soft_reset);
          s2_soft_clr = s1_valid_q[p] ? soft_reset[s1_ctx_q[p][0]] : (s1_inv_rd_q[p] && (|soft_reset));
        end

        // Stage 1 capture (aligned with BRAM synchronous read)
        if (s1_soft_clr || (p == GRP_PORT) || (LOC_EN && (p == LOC_PORT))) begin
          s1_valid_q[p]  <= 1'b0;
          s1_inv_rd_q[p] <= 1'b0;
        end else if (p_granted[p] && !mem_we[p]) begin
          s1_valid_q[p]  <= 1'b1;
          s1_inv_rd_q[p] <= 1'b0;
        end else if (mem_req_valid[p] && !p_addr_ok[p] && !mem_we[p]) begin
          s1_valid_q[p]  <= 1'b0;
          s1_inv_rd_q[p] <= 1'b1;
        end else begin
          s1_valid_q[p]  <= 1'b0;
          s1_inv_rd_q[p] <= 1'b0;
        end

        // Stage 2 valid
        s2_rvalid_q[p] <= s2_soft_clr ? 1'b0 : (s1_valid_q[p] || s1_inv_rd_q[p]);
      end
    end
  end

  always_ff @(posedge clk_sys) begin
    for (int p = 0; p < NUM_PORTS; p++) begin
      if (p_granted[p] && !mem_we[p]) begin
        for (int q = 0; q < 4; q++) begin
          s1_ctx_q[p][q]   <= p_eff_ctx[p];
          s1_slice_q[p][q] <= p_slice_id[p];
        end
      end
      if (!TRUSTED_PORT_MASK[p] && s1_inv_rd_q[p]) begin
        s2_rdata_q[p] <= {WORD_W{1'b0}};
      end else begin
        s2_rdata_q[p] <= s1_dout_mux[p];
      end
    end
  end

  always_comb begin
    for (int p = 0; p < NUM_PORTS; p++) begin
      mem_rvalid[p]                 = s2_rvalid_q[p];
      mem_rdata[p*WORD_W +: WORD_W] = s2_rdata_q[p];
    end
  end

  /* verilator lint_off UNUSED */
  logic _unused_pool_bits;
  always_comb begin
    _unused_pool_bits = &{1'b0, mem_wdata};
    for (int p = 0; p < NUM_PORTS; p++) begin
      _unused_pool_bits ^= s1_valid_q[p] ^ (^p_wdata[p]);
      for (int q = 0; q < 4; q++) begin
        _unused_pool_bits ^= (^s1_ctx_q[p][q]) ^ (^s1_slice_q[p][q]);
      end
    end
  end
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // Slice-Local Context Lanes: Ready & Deterministic 2-Cycle Read Pipeline
  //   Lane c only ever reads context c, so no ctx mux sits before s2 (only a
  //   slice mux when the LOC_PORT read mask spans several slices).
  // ---------------------------------------------------------------------------
  function automatic int popcount4(input logic [3:0] m);
    int n;
    n = 0;
    for (int i = 0; i < 4; i++) begin
      if (m[i]) n = n + 1;
    end
    return n;
  endfunction
  localparam bit LOC_RD_ONEHOT = (popcount4(LOC_RD_M) == 1);

  generate
    if (LOC_EN) begin : gen_loc_lanes
      logic              l_granted    [0:NUM_CTX-1];
      logic              l_s1_vld_q   [0:NUM_CTX-1];
      logic              l_s1_inv_q   [0:NUM_CTX-1];
      logic [1:0]        l_s1_slice_q [0:NUM_CTX-1];
      logic              l_s2_vld_q   [0:NUM_CTX-1];
      logic [WORD_W-1:0] l_s2_rdata_q [0:NUM_CTX-1];

      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          l_granted[c] = 1'b0;
          for (int s = 0; s < 4; s++) begin
            l_granted[c] = l_granted[c] | grant_oh[c][s][LOC_PORT];
          end
          // Safe sink for out-of-sandbox / undecodable lane requests
          loc_req_ready[c] = !loc_req_valid[c] || !l_ok[c] || l_granted[c];
        end
      end

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          for (int c = 0; c < NUM_CTX; c++) begin
            l_s1_vld_q[c] <= 1'b0;
            l_s1_inv_q[c] <= 1'b0;
            l_s2_vld_q[c] <= 1'b0;
          end
        end else begin
          for (int c = 0; c < NUM_CTX; c++) begin
            if (soft_reset[c]) begin
              l_s1_vld_q[c] <= 1'b0;
              l_s1_inv_q[c] <= 1'b0;
            end else begin
              l_s1_vld_q[c] <= l_granted[c] && !loc_we[c];
              l_s1_inv_q[c] <= loc_req_valid[c] && !l_ok[c] && !loc_we[c];
            end
            l_s2_vld_q[c] <= soft_reset[c] ? 1'b0 : (l_s1_vld_q[c] || l_s1_inv_q[c]);
          end
        end
      end

      always_ff @(posedge clk_sys) begin
        for (int c = 0; c < NUM_CTX; c++) begin
          logic [WORD_W-1:0] dmux;
          if (l_granted[c] && !loc_we[c]) begin
            l_s1_slice_q[c] <= l_slice_id[c];
          end
          dmux = {WORD_W{1'b0}};
          for (int s = 0; s < 4; s++) begin
            if (LOC_RD_M[s] && (LOC_RD_ONEHOT || (int'(l_s1_slice_q[c]) == s))) begin
              dmux = cs_dout[c][s];
            end
          end
          if (!LOC_TRUST && l_s1_inv_q[c]) begin
            l_s2_rdata_q[c] <= {WORD_W{1'b0}};
          end else begin
            l_s2_rdata_q[c] <= dmux;
          end
        end
      end

      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          loc_rvalid[c]                 = l_s2_vld_q[c];
          loc_rdata[c*WORD_W +: WORD_W] = l_s2_rdata_q[c];
        end
      end
    end else begin : gen_no_loc_lanes
      /* verilator lint_off UNUSED */
      logic _unused_loc;
      always_comb begin
        _unused_loc = ^{loc_req_valid, loc_we, loc_wdata, LOC_PRE, LOC_TRUST, LOC_RD_ONEHOT};
        for (int c = 0; c < NUM_CTX; c++) begin
          _unused_loc ^= l_ok[c] ^ (^l_slice_id[c]);
          for (int s = 0; s < 4; s++) begin
            _unused_loc ^= l_req[c][s];
          end
        end
      end
      /* verilator lint_on UNUSED */
      assign loc_req_ready = {NUM_CTX{1'b1}};
      assign loc_rvalid    = {NUM_CTX{1'b0}};
      assign loc_rdata     = {(NUM_CTX*WORD_W){1'b0}};
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Slice-Parallel Group Lanes: Ready & Deterministic 2-Cycle Read Pipeline
  //   Lane s only ever reads slice s, so no slice mux sits before s2 (only the
  //   ctx mux when NUM_CTX > 1).
  // ---------------------------------------------------------------------------
  generate
    if (GRP_EN) begin : gen_grp_lanes
      logic             g_granted  [0:3];
      logic             g_s1_vld_q [0:3];
      logic             g_s1_inv_q [0:3];
      logic [CTX_W-1:0] g_s1_ctx_q [0:3];
      logic             g_s2_vld_q [0:3];
      logic [WORD_W-1:0] g_s2_rdata_q [0:3];

      always_comb begin
        for (int g = 0; g < 4; g++) begin
          g_granted[g] = 1'b0;
          for (int c = 0; c < NUM_CTX; c++) begin
            g_granted[g] = g_granted[g] | grant_oh[c][g][GRP_PORT];
          end
          if (GRP_PRE) begin
            grp_req_ready[g] = !grp_req_valid[g] || g_granted[g];
          end else begin
            grp_req_ready[g] = !grp_req_valid[g] || !g_hit[g] || g_granted[g];
          end
        end
      end

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          for (int g = 0; g < 4; g++) begin
            g_s1_vld_q[g] <= 1'b0;
            g_s1_inv_q[g] <= 1'b0;
            g_s2_vld_q[g] <= 1'b0;
          end
        end else begin
          for (int g = 0; g < 4; g++) begin
            logic s1_clr, s2_clr;
            if (NUM_CTX == 1) begin
              s1_clr = soft_reset[0];
              s2_clr = soft_reset[0];
            end else begin
              s1_clr = g_ctx_ok[g] ? soft_reset[g_eff_ctx[g]] : (|soft_reset);
              s2_clr = g_s1_vld_q[g] ? soft_reset[g_s1_ctx_q[g]] : (g_s1_inv_q[g] && (|soft_reset));
            end
            if (s1_clr) begin
              g_s1_vld_q[g] <= 1'b0;
              g_s1_inv_q[g] <= 1'b0;
            end else begin
              g_s1_vld_q[g] <= g_granted[g] && !grp_we[g];
              g_s1_inv_q[g] <= !GRP_PRE && grp_req_valid[g] && !g_hit[g] && !grp_we[g];
            end
            g_s2_vld_q[g] <= s2_clr ? 1'b0 : (g_s1_vld_q[g] || g_s1_inv_q[g]);
          end
        end
      end

      always_ff @(posedge clk_sys) begin
        for (int g = 0; g < 4; g++) begin
          logic [CTX_W-1:0] eff_c;
          if (g_granted[g] && !grp_we[g]) begin
            g_s1_ctx_q[g] <= g_eff_ctx[g];
          end
          eff_c = (NUM_CTX == 1) ? {CTX_W{1'b0}} : g_s1_ctx_q[g];
          g_s2_rdata_q[g] <= g_s1_inv_q[g] ? {WORD_W{1'b0}} : cs_dout[eff_c][g];
        end
      end

      always_comb begin
        for (int g = 0; g < 4; g++) begin
          grp_rvalid[g]                 = g_s2_vld_q[g];
          grp_rdata[g*WORD_W +: WORD_W] = g_s2_rdata_q[g];
        end
      end
    end else begin : gen_no_grp_lanes
      /* verilator lint_off UNUSED */
      logic _unused_grp;
      always_comb begin
        _unused_grp = ^{grp_req_valid, grp_we, grp_ctx_id, grp_bank_id, grp_poly_idx,
                        grp_word_idx, grp_wdata};
        for (int g = 0; g < 4; g++) begin
          _unused_grp ^= g_lane_req[g] ^ g_hit[g] ^ (^g_eff_ctx[g]) ^ (^g_laddr[g]);
        end
      end
      /* verilator lint_on UNUSED */
      assign grp_req_ready = 4'hF;
      assign grp_rvalid    = 4'h0;
      assign grp_rdata     = {(4*WORD_W){1'b0}};
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // 256-bit Matrix-A rho_tag Cache Directory (Per-Context, Zero-Cycle Hit)
  //   S2_11 Rank 4.1: NUM_CTX parallel check / update lanes. Lane c compares
  //   rho_chk_val[c] against tag c only and writes tag c only, so concurrent
  //   contexts never mask each other's hits or drop simultaneous updates.
  //   rho_chk_ctx_id[c] / rho_upd_ctx_id[c] must equal c (sandbox guard).
  // ---------------------------------------------------------------------------
  logic [NUM_CTX-1:0] mata_wr_hit_ctx;
  always_comb begin
    for (int c = 0; c < NUM_CTX; c++) begin
      mata_wr_hit_ctx[c] = cs_en[c][0] && cs_we[c][0];
    end
  end

  generate
    if (CACHE_MAT_A != 0) begin : gen_rho_cache
      logic         rho_tag_valid_q [0:NUM_CTX-1];
      logic [255:0] rho_tag_val_q   [0:NUM_CTX-1];
      logic [1:0]   rho_tag_lvl_q   [0:NUM_CTX-1];
      logic         rho_upd_ok      [0:NUM_CTX-1];
      logic         rho_chk_ok      [0:NUM_CTX-1];

      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          rho_upd_ok[c] = rho_upd_valid[c] &&
                          (int'(rho_upd_ctx_id[c*CTX_W +: CTX_W]) == c);
          rho_chk_ok[c] = (int'(rho_chk_ctx_id[c*CTX_W +: CTX_W]) == c);
        end
      end

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          for (int c = 0; c < NUM_CTX; c++) begin
            rho_tag_valid_q[c] <= 1'b0;
          end
        end else begin
          for (int c = 0; c < NUM_CTX; c++) begin
            if (rho_inv_valid && (int'(rho_inv_ctx_id) == c)) begin
              rho_tag_valid_q[c] <= 1'b0;
            end else if (rho_upd_ok[c]) begin
              rho_tag_valid_q[c] <= 1'b1;
            end else if (mata_wr_hit_ctx[c]) begin
              // Invalidate tag automatically if BANK_MAT_A is overwritten
              rho_tag_valid_q[c] <= 1'b0;
            end
          end
        end
      end

      always_ff @(posedge clk_sys) begin
        for (int c = 0; c < NUM_CTX; c++) begin
          if (rho_upd_ok[c]) begin
            rho_tag_val_q[c] <= rho_upd_val[c*256 +: 256];
            rho_tag_lvl_q[c] <= rho_upd_lvl[c*2 +: 2];
          end
        end
      end

      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          logic [7:0] rho_eq_chunks;
          rho_tag_valid_vec[c] = rho_tag_valid_q[c];
          // Parallel 8 x 32-bit equality chunks avoid 22-stage CARRY4 chain
          for (int ch = 0; ch < 8; ch++) begin
            rho_eq_chunks[ch] = (rho_tag_val_q[c][ch*32 +: 32] ==
                                 rho_chk_val[c*256 + ch*32 +: 32]);
          end
          rho_cache_hit[c] = rho_tag_valid_q[c] && rho_chk_ok[c] && (&rho_eq_chunks) &&
                             (rho_tag_lvl_q[c] == rho_chk_lvl[c*2 +: 2]);
        end
      end
    end else begin : gen_no_rho_cache
      /* verilator lint_off UNUSED */
      logic _unused_rho_ports;
      assign _unused_rho_ports = &{1'b0, rho_chk_ctx_id, rho_chk_val, rho_chk_lvl,
                                   rho_upd_valid, rho_upd_ctx_id, rho_upd_val,
                                   rho_upd_lvl, rho_inv_valid, rho_inv_ctx_id,
                                   mata_wr_hit_ctx};
      /* verilator lint_on UNUSED */

      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          rho_tag_valid_vec[c] = 1'b0;
        end
        rho_cache_hit = {NUM_CTX{1'b0}};
      end
    end
  endgenerate

endmodule : ctx_mem_pool

// -----------------------------------------------------------------------------
// Compact <=5-Port Round-Robin Grant (1 Slice: LUT6 + MUXF7 + MUXF8)
// -----------------------------------------------------------------------------
module ctx_mem_rr5 #(
  parameter int N_ACT = 5
) (
  input  logic [4:0] r5,
  input  logic [2:0] ptr3,
  output logic [4:0] g5
);
  function automatic logic rr5_single(
    input logic [4:0] req,
    input int         p_start,
    input int         p_idx
  );
    logic block;
    block = 1'b0;
    for (int off = 0; off < 5; off++) begin
      int q;
      q = (p_start + off) % 5;
      if (q == p_idx) begin
        return req[p_idx] && !block;
      end
      block = block | req[q];
    end
    return 1'b0;
  endfunction

  genvar gk;
  generate
    if (N_ACT <= 3) begin : gen_le3
      /* verilator lint_off UNUSED */
      logic _unused_r5_hi;
      assign _unused_r5_hi = &{1'b0, r5[4:3], ptr3[2]};
      /* verilator lint_on UNUSED */
      for (gk = 0; gk < 5; gk++) begin : gen_k
        if (gk < N_ACT) begin : gen_active
          always_comb begin
            case (ptr3[1:0])
              2'd0:    g5[gk] = rr5_single({2'b00, r5[2:0]}, 0, gk);
              2'd1:    g5[gk] = rr5_single({2'b00, r5[2:0]}, 1, gk);
              default: g5[gk] = rr5_single({2'b00, r5[2:0]}, 2, gk);
            endcase
          end
        end else begin : gen_zero
          assign g5[gk] = 1'b0;
        end
      end
    end else if (N_ACT == 4) begin : gen_eq4
      /* verilator lint_off UNUSED */
      logic _unused_r5_4;
      assign _unused_r5_4 = &{1'b0, r5[4], ptr3[2]};
      /* verilator lint_on UNUSED */
      for (gk = 0; gk < 5; gk++) begin : gen_k
        if (gk < 4) begin : gen_active
`ifdef SYNTHESIS
          (* keep = "true" *)
`endif
          logic g_01, g_23;
          assign g_01   = ptr3[0] ? rr5_single({1'b0, r5[3:0]}, 1, gk) : rr5_single({1'b0, r5[3:0]}, 0, gk);
          assign g_23   = ptr3[0] ? rr5_single({1'b0, r5[3:0]}, 3, gk) : rr5_single({1'b0, r5[3:0]}, 2, gk);
          assign g5[gk] = ptr3[1] ? g_23 : g_01;
        end else begin : gen_zero
          assign g5[gk] = 1'b0;
        end
      end
    end else begin : gen_eq5
      for (gk = 0; gk < 5; gk++) begin : gen_k
`ifdef SYNTHESIS
        (* keep = "true" *)
`endif
        logic g_01, g_23, g_4;
        assign g_01   = ptr3[0] ? rr5_single(r5, 1, gk) : rr5_single(r5, 0, gk);
        assign g_23   = ptr3[0] ? rr5_single(r5, 3, gk) : rr5_single(r5, 2, gk);
        assign g_4    = rr5_single(r5, 4, gk);
        assign g5[gk] = ptr3[2] ? g_4 : (ptr3[1] ? g_23 : g_01);
      end
    end
  endgenerate
endmodule : ctx_mem_rr5

// -----------------------------------------------------------------------------
// Strict 2-LUT6-Level 8-Port Round-Robin Grant (prevents intermediate factoring)
// -----------------------------------------------------------------------------
module ctx_mem_rr8 #(
  parameter logic [7:0] ACTIVE_MASK = 8'hFF
) (
  input  logic [7:0] req8,
  input  logic [2:0] ptr3,
  output logic [7:0] g8
);
  logic [7:0] r_m;
  assign r_m = req8 & ACTIVE_MASK;

`ifdef SYNTHESIS
  (* keep = "true" *)
`endif
  logic       any_u_lo, any_u_hi, any_m_lo_p0, any_m_hi_p1;
`ifdef SYNTHESIS
  (* keep = "true" *)
`endif
  logic [3:0] gu_lo, gu_hi, gm_lo_p0, gm_hi_p1;

  always_comb begin
    any_u_lo = |r_m[3:0];
    any_u_hi = |r_m[7:4];

    gu_lo[0] = r_m[0];
    gu_lo[1] = r_m[1] && !r_m[0];
    gu_lo[2] = r_m[2] && !(|r_m[1:0]);
    gu_lo[3] = r_m[3] && !(|r_m[2:0]);

    gu_hi[0] = r_m[4];
    gu_hi[1] = r_m[5] && !r_m[4];
    gu_hi[2] = r_m[6] && !(|r_m[5:4]);
    gu_hi[3] = r_m[7] && !(|r_m[6:4]);

    case (ptr3[1:0])
      2'd0: begin
        any_m_lo_p0 = |r_m[3:0];
        gm_lo_p0[0] = r_m[0];
        gm_lo_p0[1] = r_m[1] && !r_m[0];
        gm_lo_p0[2] = r_m[2] && !(|r_m[1:0]);
        gm_lo_p0[3] = r_m[3] && !(|r_m[2:0]);
        any_m_hi_p1 = |r_m[7:4];
        gm_hi_p1[0] = r_m[4];
        gm_hi_p1[1] = r_m[5] && !r_m[4];
        gm_hi_p1[2] = r_m[6] && !(|r_m[5:4]);
        gm_hi_p1[3] = r_m[7] && !(|r_m[6:4]);
      end
      2'd1: begin
        any_m_lo_p0 = |r_m[3:1];
        gm_lo_p0[0] = 1'b0;
        gm_lo_p0[1] = r_m[1];
        gm_lo_p0[2] = r_m[2] && !r_m[1];
        gm_lo_p0[3] = r_m[3] && !(|r_m[2:1]);
        any_m_hi_p1 = |r_m[7:5];
        gm_hi_p1[0] = 1'b0;
        gm_hi_p1[1] = r_m[5];
        gm_hi_p1[2] = r_m[6] && !r_m[5];
        gm_hi_p1[3] = r_m[7] && !(|r_m[6:5]);
      end
      2'd2: begin
        any_m_lo_p0 = |r_m[3:2];
        gm_lo_p0[0] = 1'b0;
        gm_lo_p0[1] = 1'b0;
        gm_lo_p0[2] = r_m[2];
        gm_lo_p0[3] = r_m[3] && !r_m[2];
        any_m_hi_p1 = |r_m[7:6];
        gm_hi_p1[0] = 1'b0;
        gm_hi_p1[1] = 1'b0;
        gm_hi_p1[2] = r_m[6];
        gm_hi_p1[3] = r_m[7] && !r_m[6];
      end
      default: begin
        any_m_lo_p0 = r_m[3];
        gm_lo_p0[0] = 1'b0;
        gm_lo_p0[1] = 1'b0;
        gm_lo_p0[2] = 1'b0;
        gm_lo_p0[3] = r_m[3];
        any_m_hi_p1 = r_m[7];
        gm_hi_p1[0] = 1'b0;
        gm_hi_p1[1] = 1'b0;
        gm_hi_p1[2] = 1'b0;
        gm_hi_p1[3] = r_m[7];
      end
    endcase
  end

  genvar k;
  generate
    for (k = 0; k < 4; k++) begin : gen_g
      if (ACTIVE_MASK[k]) begin : gen_lo_on
        assign g8[k] = !ptr3[2] ? (any_m_lo_p0 ? gm_lo_p0[k] : (!any_u_hi && gu_lo[k]))
                                : (!any_m_hi_p1 && gu_lo[k]);
      end else begin : gen_lo_off
        /* verilator lint_off UNUSED */
        logic _unused_lo_k;
        assign _unused_lo_k = &{1'b0, gm_lo_p0[k], gu_lo[k]};
        /* verilator lint_on UNUSED */
        assign g8[k] = 1'b0;
      end
      if (ACTIVE_MASK[4+k]) begin : gen_hi_on
        assign g8[4+k] = !ptr3[2] ? (!any_m_lo_p0 && gu_hi[k])
                                  : (any_m_hi_p1 ? gm_hi_p1[k] : (!any_u_lo && gu_hi[k]));
      end else begin : gen_hi_off
        /* verilator lint_off UNUSED */
        logic _unused_hi_k;
        assign _unused_hi_k = &{1'b0, gm_hi_p1[k], gu_hi[k]};
        /* verilator lint_on UNUSED */
        assign g8[4+k] = 1'b0;
      end
    end
  endgenerate
endmodule : ctx_mem_rr8

// -----------------------------------------------------------------------------
// Split 8-Port Round-Robin Winner Index (parallel win_id_lo, win_id_hi, win_sel_hi)
//   - win_id_lo depends ONLY on req8[3:0] & ptr3[2:0] (1 LUT6 if <=3 active lo ports)
//   - win_id_hi depends ONLY on req8[7:4] & ptr3[2:0] (1 LUT6 if <=3 active hi ports)
// -----------------------------------------------------------------------------
module ctx_mem_rr8_split #(
  parameter logic [7:0] ACTIVE_MASK = 8'hFF
) (
  input  logic [7:0] req8,
  input  logic [2:0] ptr3,
  output logic [1:0] win_id_lo,
  output logic [1:0] win_id_hi,
  output logic       win_sel_hi
);
  logic [3:0] r_lo, r_hi;
  assign r_lo = req8[3:0] & ACTIVE_MASK[3:0];
  assign r_hi = req8[7:4] & ACTIVE_MASK[7:4];

`ifdef SYNTHESIS
  (* keep = "true" *)
`endif
  logic any_u_lo, any_u_hi, any_m_lo, any_m_hi;

  logic [1:0] id_u_lo, id_u_hi, id_m_lo, id_m_hi;
  logic       any_m_lo_id, any_m_hi_id;

  always_comb begin
    logic [3:0] m_lo, m_hi;

    any_u_lo   = |r_lo;
    any_u_hi   = |r_hi;
    id_u_lo[0] = (!r_lo[0] && r_lo[1]) || (!r_lo[0] && !r_lo[2] && r_lo[3]);
    id_u_lo[1] = !r_lo[0] && !r_lo[1];
    id_u_hi[0] = (!r_hi[0] && r_hi[1]) || (!r_hi[0] && !r_hi[2] && r_hi[3]);
    id_u_hi[1] = !r_hi[0] && !r_hi[1];

    case (ptr3[1:0])
      2'd0: begin
        m_lo = r_lo;
        m_hi = r_hi;
      end
      2'd1: begin
        m_lo = {r_lo[3:1], 1'b0};
        m_hi = {r_hi[3:1], 1'b0};
      end
      2'd2: begin
        m_lo = {r_lo[3:2], 2'b00};
        m_hi = {r_hi[3:2], 2'b00};
      end
      default: begin
        m_lo = {r_lo[3], 3'b000};
        m_hi = {r_hi[3], 3'b000};
      end
    endcase

    any_m_lo    = |m_lo;
    any_m_hi    = |m_hi;
    any_m_lo_id = |m_lo;
    any_m_hi_id = |m_hi;
    id_m_lo[0]  = (!m_lo[0] && m_lo[1]) || (!m_lo[0] && !m_lo[2] && m_lo[3]);
    id_m_lo[1]  = !m_lo[0] && !m_lo[1];
    id_m_hi[0]  = (!m_hi[0] && m_hi[1]) || (!m_hi[0] && !m_hi[2] && m_hi[3]);
    id_m_hi[1]  = !m_hi[0] && !m_hi[1];
  end

  assign win_sel_hi = !ptr3[2] ? (!any_m_lo && any_u_hi) : (any_m_hi || !any_u_lo);

  genvar b;
  generate
    for (b = 0; b < 2; b++) begin : gen_id_bit
      logic id_lo_p0, id_hi_p1;
      assign id_lo_p0     = any_m_lo_id ? id_m_lo[b] : id_u_lo[b];
      assign id_hi_p1     = any_m_hi_id ? id_m_hi[b] : id_u_hi[b];
      assign win_id_lo[b] = ptr3[2] ? id_u_lo[b] : id_lo_p0;
      assign win_id_hi[b] = ptr3[2] ? id_hi_p1   : id_u_hi[b];
    end
  endgenerate
endmodule : ctx_mem_rr8_split
