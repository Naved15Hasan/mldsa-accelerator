// =============================================================================
// File        : rtl/math/pwm_8lane.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 8-Lane Pointwise Multiply / MAC / Verify Engine.
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4); every
//                 command is self-contained (no state survives done_valid).
//               - Four logical memory streams per command: A (read src_a),
//                 B (read src_b), D (read dst for MAC/MSUB) and W (write dst).
//               - NUM_MEM_PORTS=1: all streams share one poly_mem_if port
//                 (legacy single-port mode, ~96 cyc MUL / ~128 cyc MAC).
//               - NUM_MEM_PORTS=4 (S2_06 Rank 3.2): one poly_mem_if port per
//                 ctx_mem_pool BRAM slice (0: MAT_A, 1: Y, 2: W, 3: KEYS/SCRATCH/
//                 META). Each stream is routed to the port of the slice its bank
//                 lives in, so A (MAT_A), B (Y) and W (W bank) run fully in
//                 parallel at 1 word/cycle each (~42 cyc/poly).
//               - PWM_OP_ROW_MAC (S2_06 Rank 3.2): one command computes a whole
//                 matrix-vector row  dst = sum_{j<l} A[src_a+j] o B[src_b+j]
//                 (l from cmd_sec_lvl). A/B stream word-major (word w outer,
//                 poly j inner) and w[i] word w is accumulated locally in the
//                 stage-8 operand register (feedback from the final adder), so
//                 W is written exactly once per row (32*l + ~18 cycles per row)
//                 and buf_dst is only used for MAC/MSUB dst reads.
//               - 16 DSP48E1 (8 x 2-DSP48E1 cascaded modular multipliers).
//               - 0 BRAM36: uses distributed LUTRAM buffers (buf_a/buf_b share one
//                 ram_style declaration; buf_b's registered read address would
//                 otherwise let synthesis map it to 3 BRAM tiles).
// =============================================================================

module pwm_8lane #(
  parameter int CTX_W         = mcsa_pkg::CTX_W,
  parameter int WORD_W        = mcsa_pkg::WORD_W,
  // 1 (single shared port) or 4 (one port per ctx_mem_pool slice)
  parameter int NUM_MEM_PORTS = 1,
  // Slice ports each stream may use when NUM_MEM_PORTS=4 (bit s = slice s).
  // Narrow masks prune the read-return muxes and request-slot source muxes:
  // A/B/D are read streams (src_a, src_b, dst for MAC/MSUB), W writes dst.
  parameter logic [3:0] A_PORT_MASK = 4'b1111,
  parameter logic [3:0] B_PORT_MASK = 4'b1111,
  parameter logic [3:0] D_PORT_MASK = 4'b1111,
  parameter logic [3:0] W_PORT_MASK = 4'b1111,
  // S2_12: contexts in mem_slice_vld (NUM_CTX >= 2: registered per-context 4-bit
  // slice valid groups, mem_slice_vld[c*4 +: 4] = slice valid & (ctx_id_q == c))
  parameter int SLV_CTX = 1
) (
  input  logic                               clk_sys,
  input  logic                               rst_n,
  input  logic                               soft_reset,

  // Compute Command / Done Bus (exec_cmd_if-compatible)
  input  logic                               cmd_valid,
  output logic                               cmd_ready,
  input  logic [CTX_W-1:0]                   cmd_ctx_id,
  input  logic [3:0]                         cmd_engine_op,
  input  logic [1:0]                         cmd_sec_lvl,
  input  logic [3:0]                         cmd_src_a_bank,
  input  logic [5:0]                         cmd_src_a_poly,
  input  logic [3:0]                         cmd_src_b_bank,
  input  logic [5:0]                         cmd_src_b_poly,
  input  logic [3:0]                         cmd_dst_bank,
  input  logic [5:0]                         cmd_dst_poly,
  output logic                               done_valid,
  output logic [CTX_W-1:0]                   done_ctx_id,
  output logic                               poly_fail_flag,

  // Unified Polynomial Memory Bus (NUM_MEM_PORTS x poly_mem_if-compatible)
  output logic [NUM_MEM_PORTS-1:0]           mem_req_valid,
  input  logic [NUM_MEM_PORTS-1:0]           mem_req_ready,
  output logic [NUM_MEM_PORTS-1:0]           mem_we,
  output logic [NUM_MEM_PORTS*CTX_W-1:0]     mem_ctx_id,
  output logic [NUM_MEM_PORTS*4-1:0]         mem_bank_id,
  output logic [NUM_MEM_PORTS*6-1:0]         mem_poly_idx,
  output logic [NUM_MEM_PORTS*5-1:0]         mem_word_idx,
  output logic [NUM_MEM_PORTS*WORD_W-1:0]    mem_wdata,
  input  logic [NUM_MEM_PORTS*WORD_W-1:0]    mem_rdata,
  input  logic [NUM_MEM_PORTS-1:0]           mem_rvalid,
  output logic [SLV_CTX*4-1:0]               mem_slice_vld,

  // HPM Telemetry
  output logic                               pwm_busy
);

  import mcsa_pkg::*;

  localparam int  NP         = NUM_MEM_PORTS;
  localparam bit  SLICE_MODE = (NUM_MEM_PORTS >= 4);

  // ---------------------------------------------------------------------------
  // Supported Engine Opcodes
  // ---------------------------------------------------------------------------
  /* verilator lint_off UNUSED */ // opcode encoding (decoded as default)
  localparam logic [2:0] PWM_OP_MUL       = 3'd0;
  /* verilator lint_on UNUSED */
  localparam logic [2:0] PWM_OP_MAC       = 3'd1;
  localparam logic [2:0] PWM_OP_MSUB      = 3'd2;
  localparam logic [2:0] PWM_OP_MSUB_SH13 = 3'd3;
  localparam logic [2:0] PWM_OP_MUL_SH13  = 3'd4;
  localparam logic [2:0] PWM_OP_ROW_MAC   = 3'd5;

  localparam logic [23:0] Q_MOD_24 = 24'd8380417;

  // Stream tags carried with every request (routes the 2-cycle read response)
  localparam logic [1:0] TAG_A = 2'd0;
  localparam logic [1:0] TAG_B = 2'd1;
  localparam logic [1:0] TAG_D = 2'd2;
  localparam logic [1:0] TAG_W = 2'd3;

  // Unused command fields consumed explicitly to satisfy strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_cmd_fields;
  assign _unused_cmd_fields = &{1'b0, cmd_engine_op[3]};
  /* verilator lint_on UNUSED */

  function automatic logic [3:0] pwm_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

  // One-hot memory port of a bank (always port 0 in single-port mode)
  function automatic logic [NP-1:0] pwm_bank_port(input logic [3:0] b);
    logic [3:0]    s4;
    logic [NP-1:0] r;
    s4 = pwm_bank_slice4(b);
    r  = '0;
    if (SLICE_MODE) begin
      for (int s = 0; s < NP; s++) begin
        if (s < 4) r[s] = s4[s];
      end
    end else begin
      r[0] = 1'b1;
    end
    return r;
  endfunction

  function automatic logic [NP-1:0] port_mask(input logic [3:0] m);
    logic [NP-1:0] r;
    r = '0;
    for (int s = 0; s < NP; s++) begin
      r[s] = SLICE_MODE ? ((s < 4) ? m[s] : 1'b0) : 1'b1;
    end
    return r;
  endfunction

  localparam logic [NP-1:0] A_PMASK = port_mask(A_PORT_MASK);
  localparam logic [NP-1:0] B_PMASK = port_mask(B_PORT_MASK);
  localparam logic [NP-1:0] D_PMASK = port_mask(D_PORT_MASK);
  localparam logic [NP-1:0] W_PMASK = port_mask(W_PORT_MASK);

  // l (matrix columns) for PWM_OP_ROW_MAC
  function automatic logic [2:0] row_len(input logic [1:0] lvl);
    case (lvl)
      2'd0:    return 3'd4; // ML-DSA-44
      2'd1:    return 3'd5; // ML-DSA-65
      2'd2:    return 3'd7; // ML-DSA-87
      default: return 3'd1;
    endcase
  endfunction

  // Polys streamed per operand: l for PWM_OP_ROW_MAC, else 1
  function automatic logic [2:0] cmd_npoly(input logic [2:0] op3, input logic [1:0] lvl);
    return (op3 == PWM_OP_ROW_MAC) ? row_len(lvl) : 3'd1;
  endfunction

  // ---------------------------------------------------------------------------
  // Helper: Canonical Reduction [0, 2q) -> [0, q)
  // ---------------------------------------------------------------------------
  function automatic logic [22:0] canon_2q_to_q(input logic [23:0] y);
    logic [23:0] y_sub;
    begin
      y_sub = y - Q_MOD_24;
      return y_sub[23] ? y[22:0] : y_sub[22:0];
    end
  endfunction

  // ---------------------------------------------------------------------------
  // Control FSM & Latched Job Descriptors
  // ---------------------------------------------------------------------------
  typedef enum logic {
    ST_IDLE   = 1'b0,
    ST_ACTIVE = 1'b1
  } state_e;

  state_e state;

  logic [CTX_W-1:0] ctx_id_q;
  logic             row_q;     // PWM_OP_ROW_MAC
  logic             accm_q;    // D stream read from memory (MAC / MSUB / MSUB_SH13)
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic             sub_en_q;
  logic             sh13_en_q;
  logic [3:0]       src_a_bank_q;
  logic [5:0]       src_a_poly_q;
  logic [3:0]       src_b_bank_q;
  logic [5:0]       src_b_poly_q;
  logic [3:0]       dst_bank_q;
  logic [5:0]       dst_poly_q;
  logic [2:0]       lastj_q;   // polys per stream - 1 (l-1 for ROW_MAC, else 0)
  logic [NP-1:0]    a_on_q, b_on_q, d_on_q;    // one-hot port per stream
  logic [3:0]       a_sl4_q, b_sl4_q, d_sl4_q; // one-hot slice (single-port pre-slice)

  // Stream issue (loaded into a port request slot), receive & compute counters.
  // Each read stream returns in order, so "word c is buffered" is simply
  // (*_buf != 0): no per-slot valid bitmaps are needed. A/B/compute
  // sequence numbers map to (poly j, word w) word-major: j = 0..lastj inner.
  logic [7:0]       a_iss, b_iss, comp_cnt;
  // a_lead/b_lead == a_iss/b_iss - comp_cnt, kept as registered counters so the
  // one-poly-ahead window check is a 3-input NOR instead of a subtract+compare
  // in front of the A > D > B > W port priority (timing; identical behaviour)
  logic [7:0]       a_lead, b_lead;
  // a_more/b_more/c_more == (a_iss/b_iss/comp_cnt != 32*(lastj_q+1)) in
  // ST_ACTIVE, registered (set at accept, cleared on the last word's issue)
  logic             a_more, b_more, c_more;
  logic [7:0]       a_lead_inc, a_lead_dec, b_lead_inc, b_lead_dec;
  logic [7:0]       last_seq;  // sequence number of the last word of a stream
  assign last_seq   = {lastj_q, 5'h1f};
  assign a_lead_inc = a_lead + 8'd1;
  assign a_lead_dec = a_lead - 8'd1;
  assign b_lead_inc = b_lead + 8'd1;
  assign b_lead_dec = b_lead - 8'd1;
  logic [5:0]       d_iss, w_iss, w_acc, push_cnt;
  logic [4:0]       a_rcv, b_rcv, d_rcv;       // buffer write pointers
  // Words received but not yet consumed by compute (a_rcv - comp_cnt etc.)
  logic [5:0]       a_buf, b_buf, d_buf;
  logic [5:0]       a_buf_inc, a_buf_dec, b_buf_inc, b_buf_dec, d_buf_inc, d_buf_dec;
  assign a_buf_inc = a_buf + 6'd1;
  assign a_buf_dec = a_buf - 6'd1;
  assign b_buf_inc = b_buf + 6'd1;
  assign b_buf_dec = b_buf - 6'd1;
  assign d_buf_inc = d_buf + 6'd1;
  assign d_buf_dec = d_buf - 6'd1;
  logic [2:0]       a_j, b_j, c_j;
  logic [4:0]       a_w, b_w;

  // Per-port registered request slots (0 LUT levels to ctx_mem_pool)
  logic             slot_vld  [0:NP-1];
  // S2_12: per-context twin of slot_vld (slot_cvld_q[s][c] == slot_vld[s] & (ctx_id_q == c)),
  // assigned next to every slot_vld assignment with ctx_id_q's next-state value
  /* verilator lint_off UNUSED */
`ifdef SYNTHESIS
  (* max_fanout = 16 *)
`endif
  logic [SLV_CTX-1:0] slot_cvld_q [0:NP-1];
  /* verilator lint_on UNUSED */
  logic [CTX_W-1:0] ctx_id_nxt;
  logic             slot_we   [0:NP-1];
  logic [1:0]       slot_tag  [0:NP-1];
  logic [3:0]       slot_bank [0:NP-1];
  logic [5:0]       slot_poly [0:NP-1];
  logic [4:0]       slot_word [0:NP-1];
  logic [3:0]       slot_sl4_q;            // pre-sliced valid (single-port mode)

  // Per-port in-order read tag queue: push on read accept, pop on mem_rvalid
  // (latency-agnostic; ctx_mem_pool keeps <= 2 reads in flight per port).
  logic [1:0]       tq        [0:NP-1][0:3];
  logic [1:0]       tq_wp     [0:NP-1];
  logic [1:0]       tq_rp     [0:NP-1];
  logic [1:0]       tq_head   [0:NP-1];

  // ---------------------------------------------------------------------------
  // Distributed LUTRAM Buffers (0 BRAM36)
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] buf_a [0:31], buf_b [0:31];

`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] buf_dst [0:31];

`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] out_fifo [0:31];

  logic [WORD_W-1:0] buf_a_rdata;
  logic [WORD_W-1:0] buf_b_rdata;
  logic [WORD_W-1:0] buf_dst_rdata;

  // Compute pipeline tracking (stages 0..9)
  logic [9:0] pipe_v;
  logic [4:0] pipe_w   [0:5];
  logic [7:0] pipe_use;  // stage-8 operand = buf_dst word (MAC / MSUB / MSUB_SH13)
  logic [7:0] pipe_fb;   // stage-8 operand = previous result (ROW_MAC, j > 0)
  logic [9:0] pipe_last; // final result of its word -> out_fifo (ROW_MAC: j == l-1)

  // ---------------------------------------------------------------------------
  // Stream Scheduling: per port, priority A > D > B > W
  //   (single-port mode reproduces the legacy A -> D -> B -> WRITE phases)
  // ---------------------------------------------------------------------------
  logic          a_ahead_ok, b_ahead_ok;
  logic          a_pend, b_pend, d_pend, w_pend;
  logic [NP-1:0] load_en, sel_a, sel_d, sel_b, sel_w;
  logic          a_ld, b_ld, d_ld, w_ld;
  logic [5:0]    a_poly_cur, b_poly_cur;

  // A/B may run at most one polynomial (32 buffer slots) ahead of compute
  assign a_ahead_ok = (a_lead < 8'd32);
  assign b_ahead_ok = (b_lead < 8'd32);

  always_comb begin
    a_pend = (state == ST_ACTIVE) && a_more && a_ahead_ok;
    b_pend = (state == ST_ACTIVE) && b_more && b_ahead_ok;
    d_pend = (state == ST_ACTIVE) && accm_q && !d_iss[5];
    w_pend = (state == ST_ACTIVE) && (w_iss != push_cnt);

    for (int s = 0; s < NP; s++) begin
      load_en[s] = !slot_vld[s] || mem_req_ready[s];
      sel_a[s]   = a_pend && a_on_q[s] && A_PMASK[s];
      sel_d[s]   = d_pend && d_on_q[s] && D_PMASK[s] && !sel_a[s];
      sel_b[s]   = b_pend && b_on_q[s] && B_PMASK[s] && !sel_a[s] && !sel_d[s];
      sel_w[s]   = w_pend && d_on_q[s] && W_PMASK[s] && !sel_a[s] && !sel_d[s] && !sel_b[s];
    end

    a_ld = |(sel_a & load_en);
    b_ld = |(sel_b & load_en);
    d_ld = |(sel_d & load_en);
    w_ld = |(sel_w & load_en);

    a_poly_cur = src_a_poly_q + {3'd0, a_j};
    b_poly_cur = src_b_poly_q + {3'd0, b_j};
  end

  // ---------------------------------------------------------------------------
  // Read Response Routing (static per-command port select)
  // ---------------------------------------------------------------------------
  logic              rsp_a, rsp_b, rsp_d;
  logic [WORD_W-1:0] rd_a, rd_b, rd_d;

  always_comb begin
    for (int s = 0; s < NP; s++) begin
      tq_head[s] = tq[s][tq_rp[s]];
    end
  end

  // The lowest allowed port is the mux default, so a 2-port mask is a plain
  // 2:1 mux (one select bit) and a 3-port mask a 3:1 mux.
  always_comb begin
    logic first_a, first_b, first_d;
    first_a = 1'b1;
    first_b = 1'b1;
    first_d = 1'b1;
    rsp_a = 1'b0;
    rsp_b = 1'b0;
    rsp_d = 1'b0;
    rd_a  = {WORD_W{1'b0}};
    rd_b  = {WORD_W{1'b0}};
    rd_d  = {WORD_W{1'b0}};
    for (int s = 0; s < NP; s++) begin
      if (A_PMASK[s]) begin
        rsp_a = rsp_a | (a_on_q[s] && mem_rvalid[s] && (tq_head[s] == TAG_A));
        if (first_a || a_on_q[s]) rd_a = mem_rdata[s*WORD_W +: WORD_W];
        first_a = 1'b0;
      end
      if (B_PMASK[s]) begin
        rsp_b = rsp_b | (b_on_q[s] && mem_rvalid[s] && (tq_head[s] == TAG_B));
        if (first_b || b_on_q[s]) rd_b = mem_rdata[s*WORD_W +: WORD_W];
        first_b = 1'b0;
      end
      if (D_PMASK[s]) begin
        rsp_d = rsp_d | (d_on_q[s] && mem_rvalid[s] && (tq_head[s] == TAG_D));
        if (first_d || d_on_q[s]) rd_d = mem_rdata[s*WORD_W +: WORD_W];
        first_d = 1'b0;
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Compute Issue (one word per cycle once A, B (and D) words are buffered)
  // ---------------------------------------------------------------------------
  logic [4:0] c_slot;
  logic       comp_fire;
  logic       comp_first, comp_last;

  assign c_slot     = comp_cnt[4:0];
  assign comp_first = (c_j == 3'd0);
  assign comp_last  = (c_j == lastj_q);
  assign comp_fire  = (state == ST_ACTIVE) && c_more &&
                      (a_buf != 6'd0) && (b_buf != 6'd0) &&
                      (!accm_q || (d_buf != 6'd0));

  // ---------------------------------------------------------------------------
  // LUTRAM Buffers: A/B/D read data (sequence-indexed FIFOs)
  // ---------------------------------------------------------------------------
  logic              do_fifo_push;
  logic [WORD_W-1:0] final_pack_word;
`ifdef SYNTHESIS
  (* dont_touch = "true" *)
`endif
  logic [WORD_W-1:0] final_pack_q;

  assign do_fifo_push = (state == ST_ACTIVE) && pipe_v[9] && pipe_last[9];

  assign buf_b_rdata = buf_b[pipe_w[0]];

  always_ff @(posedge clk_sys) begin
    if ((state == ST_ACTIVE) && rsp_a) begin
      buf_a[a_rcv[4:0]] <= rd_a;
    end
    buf_a_rdata <= buf_a[c_slot];

    if ((state == ST_ACTIVE) && rsp_b) begin
      buf_b[b_rcv[4:0]] <= rd_b;
    end

    if ((state == ST_ACTIVE) && rsp_d) begin
      buf_dst[d_rcv[4:0]] <= rd_d;
    end
    buf_dst_rdata <= buf_dst[pipe_w[5]];
  end

  // ---------------------------------------------------------------------------
  // 8-Lane 2-DSP48E1 Modular Multiplier Array (16 DSP48E1 Total)
  // ---------------------------------------------------------------------------
  logic [23:0] mul_res [0:7];

  genvar gl;
  generate
    for (gl = 0; gl < 8; gl++) begin : gen_lane_mul
      pwm_8lane_mul_modq u_mul (
        .clk_sys (clk_sys),
        .rst_n   (rst_n),
        .a_in    ({1'b0, buf_a_rdata[23*gl +: 23]}),
        .b_in    (buf_b_rdata[23*gl +: 23]),
        .res_out (mul_res[gl])
      );
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Post-Multiplier Pipeline Stages 7, 8, and Final Add/Sub Mod q
  //   Stage 7 splits canon_2q_to_q + calc_sh13_modq partial sum_hl/pos/neg
  //   so Stage 8 only executes (sh_pos - sh_neg) -> canon_2q_to_q.
  //   Stage-8 operand (one LUT6/bit): ROW_MAC j > 0 takes the previous result of
  //   the same word, i.e. final_pack_word if that op is in stage 8 right now,
  //   else final_pack_q (held by its pipe_v[8] enable across compute bubbles);
  //   MAC/MSUB take the buf_dst word; everything else adds 0.
  // ---------------------------------------------------------------------------
  logic [22:0] prod_q_r    [0:7];
  logic [10:0] sh_pos_s7_r [0:7];
  logic [13:0] sh_neg_s7_r [0:7];
  logic [22:0] prod_s8_r   [0:7];
  logic [22:0] dst_s7_r    [0:7];
  logic [22:0] dst_s8_r    [0:7];

  always_ff @(posedge clk_sys) begin
    for (int lane = 0; lane < 8; lane++) begin
      logic [22:0] prod_q_d;
      logic [14:0] sum_hl;
      logic [23:0] sh_term_d;
      logic [23:0] mul_u;

      mul_u          = mul_res[lane];
      prod_q_d       = canon_2q_to_q(mul_u);
      prod_q_r[lane] <= prod_q_d;
      dst_s7_r[lane] <= buf_dst_rdata[23*lane +: 23];

      if (sh13_en_q) begin
        // Compute (mul_u * 2^13) mod q directly from u in [0, 2q) in parallel with canon_2q_to_q
        sum_hl            = {5'b0, mul_u[9:0]} + {1'b0, mul_u[23:10]};
        sh_pos_s7_r[lane] <= {1'b0, sum_hl[9:0]} + {6'b0, sum_hl[14:10]};
        sh_neg_s7_r[lane] <= {9'b0, sum_hl[14:10]} + mul_u[23:10];
      end

      sh_term_d       = {sh_pos_s7_r[lane], 13'b0} - {10'b0, sh_neg_s7_r[lane]};
      prod_s8_r[lane] <= sh13_en_q ? canon_2q_to_q(sh_term_d) : prod_q_r[lane];
      if (pipe_fb[7]) begin
        dst_s8_r[lane] <= pipe_v[8] ? final_pack_word[23*lane +: 23] : final_pack_q[23*lane +: 23];
      end else begin
        dst_s8_r[lane] <= pipe_use[7] ? dst_s7_r[lane] : 23'd0;
      end
    end
  end

  localparam logic [23:0] NEG_Q_24 = 24'h801FFF; // 2^24 - Q_MOD
  localparam logic [22:0] Q_MOD_23 = Q_MOD[22:0];

  always_comb begin
    for (int lane = 0; lane < 8; lane++) begin
      logic [23:0] eff_b24, raw_ab, k_24, csa_s, adj_sum;
      logic [22:0] csa_c;
      logic        use_adj;

      // Unified 3:2 CSA + CPA for (dst + prod) mod q and (dst - prod) mod q
      eff_b24 = sub_en_q ? {1'b1, ~prod_s8_r[lane]} : {1'b0, prod_s8_r[lane]};
      raw_ab  = {1'b0, dst_s8_r[lane]} + eff_b24 + {23'd0, sub_en_q};
      k_24    = sub_en_q ? {1'b0, Q_MOD_23} : NEG_Q_24;
      csa_s   = {1'b0, dst_s8_r[lane]} ^ {1'b0, eff_b24[22:0]} ^ k_24;
      csa_c   = (dst_s8_r[lane] & eff_b24[22:0]) |
                (dst_s8_r[lane] & k_24[22:0]) |
                (eff_b24[22:0]  & k_24[22:0]);
      adj_sum = csa_s + {csa_c, sub_en_q};
      use_adj = sub_en_q ? raw_ab[23] : !adj_sum[23];

      final_pack_word[23*lane +: 23] = use_adj ? adj_sum[22:0] : raw_ab[22:0];
    end
  end

  // Distributed RAM write port without async reset so Vivado infers LUTRAM (not FFs)
  always_ff @(posedge clk_sys) begin
    if (pipe_v[8]) begin
      final_pack_q <= final_pack_word;
    end
    if (do_fifo_push) begin
      out_fifo[push_cnt[4:0]] <= final_pack_q;
    end
  end

  // ---------------------------------------------------------------------------
  // W Stream Accept / Done
  // ---------------------------------------------------------------------------
  logic w_fire;
  always_comb begin
    w_fire = 1'b0;
    for (int s = 0; s < NP; s++) begin
      if (W_PMASK[s]) begin
        w_fire = w_fire | (slot_vld[s] && slot_we[s] && mem_req_ready[s]);
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Control FSM, valid flags, counters & pointers (synchronous reset only)
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      state          <= ST_IDLE;
      a_iss          <= 8'd0;
      b_iss          <= 8'd0;
      a_lead         <= 8'd0;
      b_lead         <= 8'd0;
      a_more         <= 1'b0;
      b_more         <= 1'b0;
      c_more         <= 1'b0;
      d_iss          <= 6'd0;
      w_iss          <= 6'd0;
      w_acc          <= 6'd0;
      push_cnt       <= 6'd0;
      a_rcv          <= 5'd0;
      b_rcv          <= 5'd0;
      d_rcv          <= 5'd0;
      a_buf          <= 6'd0;
      b_buf          <= 6'd0;
      d_buf          <= 6'd0;
      a_j            <= 3'd0;
      b_j            <= 3'd0;
      c_j            <= 3'd0;
      a_w            <= 5'd0;
      b_w            <= 5'd0;
      comp_cnt       <= 8'd0;
      pipe_v         <= 10'd0;
      slot_sl4_q     <= 4'd0;
      for (int s = 0; s < NP; s++) begin
        slot_vld[s] <= 1'b0;
        for (int c = 0; c < SLV_CTX; c++) slot_cvld_q[s][c] <= ((SLV_CTX == 1) || (int'(ctx_id_nxt) == c)) ? (1'b0) : 1'b0;
        slot_we[s]  <= 1'b0;
        slot_tag[s] <= TAG_A;
        tq_wp[s]    <= 2'd0;
        tq_rp[s]    <= 2'd0;
      end
      done_valid     <= 1'b0;
      poly_fail_flag <= 1'b0;
    end else begin
      done_valid     <= 1'b0;
      poly_fail_flag <= 1'b0;

      // Response tag queue pointers
      for (int s = 0; s < NP; s++) begin
        if (slot_vld[s] && mem_req_ready[s] && !slot_we[s]) begin
          tq_wp[s] <= tq_wp[s] + 2'd1;
        end
        if (mem_rvalid[s]) begin
          tq_rp[s] <= tq_rp[s] + 2'd1;
        end
      end

      // Compute valid pipeline
      pipe_v[0] <= comp_fire;
      for (int i = 1; i < 10; i++) begin
        pipe_v[i] <= pipe_v[i-1];
      end

      case (state)
        ST_IDLE: begin
          a_iss      <= 8'd0;
          b_iss      <= 8'd0;
          a_lead     <= 8'd0;
          b_lead     <= 8'd0;
          a_more     <= 1'b0;
          b_more     <= 1'b0;
          c_more     <= 1'b0;
          d_iss      <= 6'd0;
          w_iss      <= 6'd0;
          w_acc      <= 6'd0;
          push_cnt   <= 6'd0;
          a_rcv      <= 5'd0;
          b_rcv      <= 5'd0;
          d_rcv      <= 5'd0;
          a_buf      <= 6'd0;
          b_buf      <= 6'd0;
          d_buf      <= 6'd0;
          a_j        <= 3'd0;
          b_j        <= 3'd0;
          c_j        <= 3'd0;
          a_w        <= 5'd0;
          b_w        <= 5'd0;
          comp_cnt   <= 8'd0;
          pipe_v     <= 10'd0;
          slot_sl4_q <= 4'd0;
          for (int s = 0; s < NP; s++) begin
            slot_vld[s] <= 1'b0;
            for (int c = 0; c < SLV_CTX; c++) slot_cvld_q[s][c] <= ((SLV_CTX == 1) || (int'(ctx_id_nxt) == c)) ? (1'b0) : 1'b0;
            slot_we[s]  <= 1'b0;
            slot_tag[s] <= TAG_A;
          end
          if (cmd_valid) begin
            // Preload A word 0 so the first request is presented right after accept
            logic [NP-1:0] cmd_a_port;
            cmd_a_port = pwm_bank_port(cmd_src_a_bank) & A_PMASK;
            state      <= ST_ACTIVE;
            a_iss      <= {7'd0, |cmd_a_port};
            a_lead     <= {7'd0, |cmd_a_port};
            // every command streams >= 1 poly (32 words): all streams have work
            a_more     <= 1'b1;
            b_more     <= 1'b1;
            c_more     <= 1'b1;
            // A word (j=0, w=0) is preloaded: advance to (j=1, w=0) when the
            // command streams l > 1 polys (ROW_MAC), else to (j=0, w=1)
            if (|cmd_a_port) begin
              if (cmd_npoly(cmd_engine_op[2:0], cmd_sec_lvl) != 3'd1) a_j <= 3'd1;
              else                                                a_w <= 5'd1;
            end
            slot_sl4_q <= pwm_bank_slice4(cmd_src_a_bank);
            for (int s = 0; s < NP; s++) begin
              slot_vld[s] <= cmd_a_port[s];
              for (int c = 0; c < SLV_CTX; c++) slot_cvld_q[s][c] <= ((SLV_CTX == 1) || (int'(ctx_id_nxt) == c)) ? (cmd_a_port[s]) : 1'b0;
            end
          end
        end

        ST_ACTIVE: begin
          // Port request slots: reload when empty or accepted this cycle
          for (int s = 0; s < NP; s++) begin
            if (load_en[s]) begin
              slot_vld[s] <= sel_a[s] | sel_d[s] | sel_b[s] | sel_w[s];
              for (int c = 0; c < SLV_CTX; c++) slot_cvld_q[s][c] <= ((SLV_CTX == 1) || (int'(ctx_id_nxt) == c)) ? (sel_a[s] | sel_d[s] | sel_b[s] | sel_w[s]) : 1'b0;
              slot_we[s]  <= sel_w[s];
              slot_tag[s] <= sel_a[s] ? TAG_A : (sel_d[s] ? TAG_D : (sel_b[s] ? TAG_B : TAG_W));
            end
          end
          if (load_en[0]) begin
            slot_sl4_q <= sel_a[0] ? a_sl4_q :
                          ((sel_d[0] || sel_w[0]) ? d_sl4_q :
                           (sel_b[0] ? b_sl4_q : 4'd0));
          end

          if (a_ld) begin
            a_iss <= a_iss + 8'd1;
            a_j   <= (a_j == lastj_q) ? 3'd0 : (a_j + 3'd1);
            if (a_j == lastj_q) a_w <= a_w + 5'd1;
          end
          if (b_ld) begin
            b_iss <= b_iss + 8'd1;
            b_j   <= (b_j == lastj_q) ? 3'd0 : (b_j + 3'd1);
            if (b_j == lastj_q) b_w <= b_w + 5'd1;
          end
          if (a_ld && !comp_fire)      a_lead <= a_lead_inc;
          else if (!a_ld && comp_fire) a_lead <= a_lead_dec;
          if (b_ld && !comp_fire)      b_lead <= b_lead_inc;
          else if (!b_ld && comp_fire) b_lead <= b_lead_dec;
          if (a_ld      && (a_iss    == last_seq)) a_more <= 1'b0;
          if (b_ld      && (b_iss    == last_seq)) b_more <= 1'b0;
          if (comp_fire && (comp_cnt == last_seq)) c_more <= 1'b0;
          if (d_ld) d_iss <= d_iss + 6'd1;
          if (w_ld) w_iss <= w_iss + 6'd1;

          // Compute issue consumes buffered words; in-order responses refill them
          if (comp_fire) begin
            comp_cnt <= comp_cnt + 8'd1;
            c_j      <= comp_last ? 3'd0 : (c_j + 3'd1);
          end
          if (rsp_a)     a_rcv    <= a_rcv + 5'd1;
          if (rsp_b)     b_rcv    <= b_rcv + 5'd1;
          if (rsp_d)     d_rcv    <= d_rcv + 5'd1;
          if (rsp_a && !comp_fire)                 a_buf <= a_buf_inc;
          else if (!rsp_a && comp_fire)            a_buf <= a_buf_dec;
          if (rsp_b && !comp_fire)                 b_buf <= b_buf_inc;
          else if (!rsp_b && comp_fire)            b_buf <= b_buf_dec;
          if (rsp_d && !(comp_fire && accm_q))     d_buf <= d_buf_inc;
          else if (!rsp_d && comp_fire && accm_q)  d_buf <= d_buf_dec;

          if (do_fifo_push) begin
            push_cnt <= push_cnt + 6'd1;
          end

          if (w_fire) begin
            w_acc <= w_acc + 6'd1;
            if (w_acc == 6'd31) begin
              done_valid <= 1'b1;
              state      <= ST_IDLE;
            end
          end
        end

        default: begin
          state <= ST_IDLE;
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // Descriptors, request addresses & pipeline tags (unreset datapath registers)
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    pipe_w[0]    <= c_slot;
    pipe_use[0]  <= accm_q;
    pipe_fb[0]   <= row_q && !comp_first;
    pipe_last[0] <= comp_last;
    for (int i = 1; i < 6; i++) begin
      pipe_w[i] <= pipe_w[i-1];
    end
    for (int i = 1; i < 8; i++) begin
      pipe_use[i] <= pipe_use[i-1];
      pipe_fb[i]  <= pipe_fb[i-1];
    end
    for (int i = 1; i < 10; i++) begin
      pipe_last[i] <= pipe_last[i-1];
    end

    for (int s = 0; s < NP; s++) begin
      if (slot_vld[s] && mem_req_ready[s] && !slot_we[s]) begin
        tq[s][tq_wp[s]] <= slot_tag[s];
      end
    end

    for (int s = 0; s < NP; s++) begin
      if (state == ST_IDLE) begin
        slot_bank[s] <= cmd_src_a_bank;
        slot_poly[s] <= cmd_src_a_poly;
        slot_word[s] <= 5'd0;
      end else if (load_en[s]) begin
        if (sel_a[s]) begin
          slot_bank[s] <= src_a_bank_q;
          slot_poly[s] <= a_poly_cur;
          slot_word[s] <= a_w;
        end else if (sel_d[s]) begin
          slot_bank[s] <= dst_bank_q;
          slot_poly[s] <= dst_poly_q;
          slot_word[s] <= d_iss[4:0];
        end else if (sel_b[s]) begin
          slot_bank[s] <= src_b_bank_q;
          slot_poly[s] <= b_poly_cur;
          slot_word[s] <= b_w;
        end else begin
          slot_bank[s] <= dst_bank_q;
          slot_poly[s] <= dst_poly_q;
          slot_word[s] <= w_iss[4:0];
        end
      end
    end

    if (state == ST_IDLE) begin
      logic [2:0] op3;
      logic       cmd_row;
      logic [2:0] cmd_np;
      op3     = cmd_engine_op[2:0];
      cmd_row = (op3 == PWM_OP_ROW_MAC);
      cmd_np  = cmd_npoly(cmd_engine_op[2:0], cmd_sec_lvl);

      ctx_id_q     <= cmd_ctx_id;
      row_q        <= cmd_row;
      accm_q       <= (op3 == PWM_OP_MAC) || (op3 == PWM_OP_MSUB) || (op3 == PWM_OP_MSUB_SH13);
      sub_en_q     <= (op3 == PWM_OP_MSUB) || (op3 == PWM_OP_MSUB_SH13);
      sh13_en_q    <= (op3 == PWM_OP_MSUB_SH13) || (op3 == PWM_OP_MUL_SH13);
      src_a_bank_q <= cmd_src_a_bank;
      src_a_poly_q <= cmd_src_a_poly;
      src_b_bank_q <= cmd_src_b_bank;
      src_b_poly_q <= cmd_src_b_poly;
      dst_bank_q   <= cmd_dst_bank;
      dst_poly_q   <= cmd_dst_poly;
      lastj_q      <= cmd_np - 3'd1;
      a_on_q       <= pwm_bank_port(cmd_src_a_bank);
      b_on_q       <= pwm_bank_port(cmd_src_b_bank);
      d_on_q       <= pwm_bank_port(cmd_dst_bank);
      a_sl4_q      <= pwm_bank_slice4(cmd_src_a_bank);
      b_sl4_q      <= pwm_bank_slice4(cmd_src_b_bank);
      d_sl4_q      <= pwm_bank_slice4(cmd_dst_bank);
    end

    if (w_fire && (w_acc == 6'd31)) begin
      done_ctx_id <= ctx_id_q;
    end
  end

`ifndef SYNTHESIS
  // A stream routed to a slice port outside its *_PORT_MASK would never issue.
  always_ff @(posedge clk_sys) begin
    if (rst_n && !soft_reset && (state == ST_IDLE) && cmd_valid && SLICE_MODE) begin
      logic cmd_rd_d;
      cmd_rd_d = (cmd_engine_op[2:0] == PWM_OP_MAC) || (cmd_engine_op[2:0] == PWM_OP_MSUB) ||
                 (cmd_engine_op[2:0] == PWM_OP_MSUB_SH13);
      if (((pwm_bank_port(cmd_src_a_bank) & A_PMASK) == '0) ||
          ((pwm_bank_port(cmd_src_b_bank) & B_PMASK) == '0) ||
          ((pwm_bank_port(cmd_dst_bank)   & W_PMASK) == '0) ||
          (cmd_rd_d && ((pwm_bank_port(cmd_dst_bank) & D_PMASK) == '0))) begin
        $fatal(1, "pwm_8lane: command bank outside *_PORT_MASK (op=%0d a=%0d b=%0d d=%0d)",
               cmd_engine_op, cmd_src_a_bank, cmd_src_b_bank, cmd_dst_bank);
      end
    end
  end
`endif

  // ---------------------------------------------------------------------------
  // External Interface Outputs
  // ---------------------------------------------------------------------------
  logic [WORD_W-1:0] w_data;
  assign w_data    = out_fifo[w_acc[4:0]];
  assign cmd_ready = (state == ST_IDLE);
  assign pwm_busy  = (state != ST_IDLE);

  always_comb begin
    for (int s = 0; s < NP; s++) begin
      mem_req_valid[s]                 = slot_vld[s];
      mem_we[s]                        = slot_we[s];
      mem_ctx_id[s*CTX_W +: CTX_W]     = ctx_id_q;
      mem_bank_id[s*4 +: 4]            = slot_bank[s];
      mem_poly_idx[s*6 +: 6]           = slot_poly[s];
      mem_word_idx[s*5 +: 5]           = slot_word[s];
      mem_wdata[s*WORD_W +: WORD_W]    = w_data;
    end
  end

  // ctx_id_q reloads from cmd_ctx_id in every ST_IDLE cycle
  assign ctx_id_nxt = (state == ST_IDLE) ? cmd_ctx_id : ctx_id_q;

  generate
    if (SLICE_MODE && (SLV_CTX > 1)) begin : gen_cslice_vld
      /* verilator lint_off UNUSED */
      logic _unused_sl4;
      assign _unused_sl4 = &{1'b0, slot_sl4_q, a_sl4_q, b_sl4_q, d_sl4_q};
      /* verilator lint_on UNUSED */
      // Port s only ever targets slice s; one registered valid per (context, port)
      always_comb begin
        for (int c = 0; c < SLV_CTX; c++) begin
          for (int s = 0; s < 4; s++) begin
            mem_slice_vld[c*4 + s] = slot_cvld_q[s][c];
          end
        end
      end
`ifndef SYNTHESIS
      always_ff @(posedge clk_sys) begin
        if (rst_n) begin
          for (int s = 0; s < 4; s++) begin
            for (int c = 0; c < SLV_CTX; c++) begin
              if (slot_cvld_q[s][c] != (slot_vld[s] && (int'(ctx_id_q) == c))) begin
                $fatal(1, "pwm_8lane: per-context slot valid diverged (port %0d ctx %0d)", s, c);
              end
            end
          end
        end
      end
`endif
    end else if (SLICE_MODE) begin : gen_slice_vld
      /* verilator lint_off UNUSED */
      logic _unused_sl4;
      assign _unused_sl4 = &{1'b0, slot_sl4_q, a_sl4_q, b_sl4_q, d_sl4_q};
      /* verilator lint_on UNUSED */
      // Port s only ever targets slice s
      always_comb begin
        for (int s = 0; s < 4; s++) begin
          mem_slice_vld[s] = slot_vld[s];
        end
      end
    end else begin : gen_sp_slice_vld
      // Single-port mode: per-context split is combinational (not timing-optimized)
      always_comb begin
        for (int c = 0; c < SLV_CTX; c++) begin
          mem_slice_vld[c*4 +: 4] = ((SLV_CTX == 1) || (int'(ctx_id_q) == c)) ? slot_sl4_q : 4'd0;
        end
      end
    end
  endgenerate

endmodule : pwm_8lane
