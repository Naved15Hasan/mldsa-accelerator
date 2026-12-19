// =============================================================================
// File        : rtl/math/ntt_8bfu.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 8-BFU Lazy Redundant-Range [0, 4q) NTT / INTT Engine.
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - 2-slot double-buffered LOAD / EXEC / STORE pipeline:
//                 * Overlaps next-poly LOAD & prev-poly STORE with current EXEC.
//                 * Zero-DSP shift-and-add 1/256 mod q scaling in ST_STORE
//                   (129 cycles/poly back-to-back throughput for both NTT & INTT).
//               - 16 conflict-free banks (bank = i[3:0]^i[7:4], addr = i[7:4]).
// =============================================================================

module ntt_8bfu #(
  parameter int CTX_W  = mcsa_pkg::CTX_W,
  parameter int WORD_W = mcsa_pkg::WORD_W
) (
  input  logic                clk_sys,
  input  logic                rst_n,

  // Compute Command / Done Bus (exec_cmd_if-compatible)
  input  logic                cmd_valid,
  output logic                cmd_ready,
  input  logic [CTX_W-1:0]    cmd_ctx_id,
  input  logic [3:0]          cmd_engine_op,   // 4'd0 = Forward NTT, 4'd1 = Inverse NTT
  input  logic [1:0]          cmd_sec_lvl,
  input  logic [3:0]          cmd_src_a_bank,
  input  logic [5:0]          cmd_src_a_poly,
  input  logic [3:0]          cmd_src_b_bank,
  input  logic [5:0]          cmd_src_b_poly,
  input  logic [3:0]          cmd_dst_bank,
  input  logic [5:0]          cmd_dst_poly,
  output logic                done_valid,
  output logic [CTX_W-1:0]    done_ctx_id,
  output logic                poly_fail_flag,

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
  output logic [3:0]          mem_slice_vld,

  // HPM Telemetry
  output logic                ntt_busy
);

  import mcsa_pkg::*;

  localparam logic [23:0] TWO_Q_24 = 24'd16760834;
  localparam logic [23:0] Q_MOD_24 = 24'd8380417;

  // Unused command fields consumed explicitly to satisfy strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_cmd_fields;
  assign _unused_cmd_fields = &{1'b0, cmd_engine_op[3:1], cmd_sec_lvl,
                                cmd_src_b_bank, cmd_src_b_poly};
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // Helper Functions: 1/256 Pre-Mod, [0, 2q)->[0, q) & Bank Map
  // ---------------------------------------------------------------------------
  function automatic logic [22:0] canon_2q_to_q(input logic [23:0] y);
    logic [23:0] y_sub;
    y_sub = y - Q_MOD_24;
    return y_sub[23] ? y[22:0] : y_sub[22:0];
  endfunction

  // Exact (y * 256^-1) mod q for y in [0, 2q) returning (0, 2q):
  //   Since (q - 1)/256 = 2^15 - 2^5,
  //   y * 2^-8 == y[23:8] + q + (y[7:0] << 5) - (y[7:0] << 15) (mod q)
  //   Note Q_MOD[12:1] == 0 so Q_MOD | (y_lo << 5) has 0 carries; single 3:2 CSA + CPA.
  function automatic logic [23:0] scale_inv256_to_2q(input logic [23:0] y);
    logic [23:0] a, b, c, csa_s;
    logic [22:0] csa_c;
    begin
      a     = {8'd0, y[23:8]};
      b     = Q_MOD_24 | {11'd0, y[7:0], 5'd0};
      c     = ~{1'b0, y[7:0], 15'd0};
      csa_s = a ^ b ^ c;
      csa_c = (a[22:0] & b[22:0]) | (a[22:0] & c[22:0]) | (b[22:0] & c[22:0]);
      return csa_s + {csa_c, 1'b1};
    end
  endfunction

  function automatic logic [7:0] calc_idx0(
    input logic       is_intt,
    input logic [2:0] s,
    input logic [3:0] c,
    input logic [2:0] r
  );
    logic [2:0] b;
    b = is_intt ? s : (3'd7 - s);
    case (b)
      3'd0:    return {c[3:0], r[2:0], 1'b0};
      3'd1:    return {c[3:0], r[2:1], 1'b0, r[0]};
      3'd2:    return {c[3:0], r[2],   1'b0, r[1:0]};
      3'd3:    return {c[3:0], 1'b0,   r[2:0]};
      3'd4:    return {c[3:1], 1'b0,   r[2:0], c[0]};
      3'd5:    return {c[3:2], 1'b0,   c[1],   r[2:1], c[0], r[0]};
      3'd6:    return is_intt ? {c[3], 1'b0, c[1], c[2], r[2], c[0], r[1:0]}
                              : {c[2], 1'b0, c[1], c[3], r[2], c[0], r[1:0]};
      default: return {1'b0,   c[1],   c[2],   c[3],   c[0], r[2:0]}; // 3'd7
    endcase
  endfunction

  // ---------------------------------------------------------------------------
  // 2-Slot Double-Buffered Control State
  // ---------------------------------------------------------------------------
  typedef enum logic [2:0] {
    SLOT_EMPTY = 3'd0,
    SLOT_LOAD  = 3'd1,
    SLOT_READY = 3'd2,
    SLOT_EXEC  = 3'd3,
    SLOT_DRAIN = 3'd4,
    SLOT_STORE = 3'd5
  } slot_state_e;

`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  slot_state_e slot_state [0:1];

  logic [CTX_W-1:0] slot_ctx_id   [0:1];
  logic             slot_is_intt  [0:1];
  logic [3:0]       slot_src_bank  [0:1];
  logic [3:0]       slot_src_slice [0:1];
  logic [5:0]       slot_src_poly  [0:1];
  logic [3:0]       slot_dst_bank  [0:1];
  logic [3:0]       slot_dst_slice [0:1];
  logic [5:0]       slot_dst_poly  [0:1];

  logic             cmd_ptr;
  logic             load_ptr;
  logic             exec_ptr;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic             store_ptr;

  // LOAD state (for load_ptr)
  logic [5:0]       load_req_cnt;
  logic [5:0]       load_rsp_cnt;

  // EXEC schedule & 9-stage BFU pipeline (Edge 1..9 -> RAM write at Edge 10)
  logic             exec_issuing;
  logic             exec_is_intt_q;
  logic [1:0]       exec_gap_cnt;
  logic             exec_gap;
  assign exec_gap = (exec_gap_cnt != 2'd0);
  logic [2:0]       exec_stage;
  logic [3:0]       exec_cyc;

  logic             pipe_v       [0:8];
  logic             pipe_slot    [0:8];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 24 *)
`endif
  logic             pipe_slot0_bk_q [0:15];
  logic             pipe_is_intt [0:8];
  logic [2:0]       pipe_s       [0:8];
  logic [3:0]       pipe_c       [0:8];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [3:0]       pipe_bk0_0   [0:7];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [3:0]       pipe_bk1_0   [0:7];
  logic [4:0]       wb_waddr_q   [0:15];
  logic [2:0]       wb_r_q       [0:15];
  logic             wb_half_q    [0:15];

  // STORE credit-controlled pipeline & 16-entry x 184-bit output FIFO
  logic [4:0]        st_rd_idx;
  logic              st_rd_done_q;
  logic [5:0]        st_wr_idx;
  logic [4:0]        st_credits;
  logic              st_rd_v_d1;
  logic              st_rd_v_d2;
  logic              st_rd_v_d3;
  logic              st_rd_v_d4;
  logic [4:0]        st_rd_w_d1;
  logic [23:0]       st_raw_d2    [0:7];
  logic [23:0]       st_pre2q_d3  [0:7];
  logic [WORD_W-1:0] st_pack_d4;

`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] out_fifo [0:15];
  logic [3:0]        fifo_wptr;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [3:0]        fifo_rptr;
  logic [4:0]        fifo_cnt;

  // ---------------------------------------------------------------------------
  // 2 Slots x 16 Conflict-Free Internal Banks (32 x 24-bit SDP Distributed RAM)
  //   Pre-registered bank read addresses + canonical [0, 2q) BFU outputs
  //   eliminate post-RAM 4q->2q reductions in both EXEC and STORE paths.
  // ---------------------------------------------------------------------------
  logic        s0_bank_we      [0:15], s1_bank_we      [0:15];
  logic [4:0]  s0_bank_waddr   [0:15], s1_bank_waddr   [0:15];
  logic [23:0] s0_bank_wdata   [0:15], s1_bank_wdata   [0:15];
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [4:0]  s0_bank_raddr_q [0:15], s1_bank_raddr_q [0:15];
  logic [23:0] s0_bank_rdata   [0:15], s1_bank_rdata   [0:15];

  genvar gb;
  generate
    for (gb = 0; gb < 16; gb++) begin : gen_bank
`ifdef SYNTHESIS
      (* ram_style = "distributed" *)
`endif
      logic [23:0] ram0 [0:31];
`ifdef SYNTHESIS
      (* ram_style = "distributed" *)
`endif
      logic [23:0] ram1 [0:31];

      always_ff @(posedge clk_sys) begin
        if (s0_bank_we[gb]) begin
          ram0[s0_bank_waddr[gb]] <= s0_bank_wdata[gb];
        end
        s0_bank_rdata[gb] <= ram0[s0_bank_raddr_q[gb]];

        if (s1_bank_we[gb]) begin
          ram1[s1_bank_waddr[gb]] <= s1_bank_wdata[gb];
        end
        s1_bank_rdata[gb] <= ram1[s1_bank_raddr_q[gb]];
      end
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Pre-packed Twiddle Factor ROM (1-cycle sync read aligned with bank_rdata)
  // ---------------------------------------------------------------------------
  logic [7:0]   tw_addr;
  logic [183:0] tw_rdata;

  assign tw_addr = {exec_is_intt_q, exec_stage, exec_cyc};

  ntt_8bfu_tw_rom u_tw_rom (
    .clk_sys (clk_sys),
    .addr    (tw_addr),
    .rdata   (tw_rdata)
  );

  // ---------------------------------------------------------------------------
  // 8 Parallel Butterfly Units (BFUs)
  // ---------------------------------------------------------------------------
  logic [24:0] bfu_u_in    [0:7];
  logic [24:0] bfu_v_in    [0:7];
  logic [22:0] bfu_zeta_in [0:7];
  logic [23:0] bfu_u_out   [0:7];
  logic [23:0] bfu_v_out   [0:7];
  logic [23:0] bfu_mul_res [0:7];

  /* verilator lint_off UNUSED */
  logic _unused_bfu_mul_res;
  always_comb begin
    _unused_bfu_mul_res = 1'b0;
    for (int r = 0; r < 8; r++) begin
      _unused_bfu_mul_res ^= (^bfu_mul_res[r]);
    end
  end
  /* verilator lint_on UNUSED */

  genvar gr;
  generate
    for (gr = 0; gr < 8; gr++) begin : gen_bfu
      ntt_8bfu_bfu #(
        .INPUT_2Q (1'b1)
      ) u_bfu (
        .clk_sys     (clk_sys),
        .rst_n       (rst_n),
        .is_intt     (pipe_is_intt[0]),
        .scale_mode  (1'b0),
        .u_in        (bfu_u_in[gr]),
        .v_in        (bfu_v_in[gr]),
        .zeta_in     (bfu_zeta_in[gr]),
        .u_out       (bfu_u_out[gr]),
        .v_out       (bfu_v_out[gr]),
        .mul_res_out (bfu_mul_res[gr])
      );
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // BFU Input Muxing (Aligned with pipe_*[0] = 1 cycle after EXEC issue)
  //   Pre-mux slot once across the 16 banks, reduce [0, 4q)->[0, 2q), and index via bk0/bk1.
  // ---------------------------------------------------------------------------
  logic [23:0] slot_bank_rdata [0:15];

  always_comb begin
    for (int bk = 0; bk < 16; bk++) begin
      slot_bank_rdata[bk] = pipe_slot0_bk_q[bk] ? s1_bank_rdata[bk] : s0_bank_rdata[bk];
    end
    for (int r = 0; r < 8; r++) begin
      bfu_u_in[r]    = {1'b0, slot_bank_rdata[pipe_bk0_0[r]]};
      bfu_v_in[r]    = {1'b0, slot_bank_rdata[pipe_bk1_0[r]]};
      bfu_zeta_in[r] = tw_rdata[23*r +: 23];
    end
  end

  // ---------------------------------------------------------------------------
  // Bank Write Crossbar (LOAD / EXEC Per Slot; Reads Driven by raddr_q FFs)
  // ---------------------------------------------------------------------------
  logic store_active;
  logic load_active;
  logic do_st_rd;
  logic do_mem_pop;
  logic do_fifo_push;
  logic req_st_q;
  logic req_ld_q;
  logic st_wr_last_q;
  logic ld_req_last_q;
  logic fifo_nonempty_q;
  function automatic logic [3:0] ntt_bank_slice4(input logic [3:0] b);
    case (b)
      BANK_MAT_A:                         return 4'b0001;
      BANK_Y_PING, BANK_Y_PONG:           return 4'b0010;
      BANK_W_PING, BANK_W_PONG:           return 4'b0100;
      BANK_KEYS, BANK_SCRATCH, BANK_META: return 4'b1000;
      default:                            return 4'b0000;
    endcase
  endfunction

`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic       mem_req_vld_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0] mem_slice_vld_q;
  logic [CTX_W-1:0] mem_ctx_id_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0]       mem_bank_id_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [5:0]       mem_poly_idx_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [4:0]        mem_word_idx_q;
  logic [WORD_W-1:0] mem_wdata_q;

  assign store_active = (slot_state[store_ptr] == SLOT_STORE);
  assign load_active  = (slot_state[load_ptr]  == SLOT_LOAD);

  assign do_mem_pop   = req_st_q && mem_req_ready;
  assign do_st_rd     = store_active && !st_rd_done_q && (st_credits != 5'd0);
  assign do_fifo_push = store_active && st_rd_v_d4;

  /* verilator lint_off UNUSED */
  logic _unused_pipe8_idx;
  assign _unused_pipe8_idx = &{1'b0, pipe_is_intt[8], pipe_s[8][2:0], pipe_c[8][3:0]};
  /* verilator lint_on UNUSED */

  always_comb begin
    logic [4:0]  lw;
    logic [22:0] ld_lane_word [0:7];

    // Precompute the 8 rotated LOAD lane words once for banks bk and bk+8
    lw = load_rsp_cnt[4:0];
    for (int lb = 0; lb < 8; lb++) begin
      logic [2:0] lw_lane;
      lw_lane          = lb[2:0] ^ lw[3:1];
      ld_lane_word[lb] = mem_rdata[23*int'(lw_lane) +: 23];
    end

    for (int bk = 0; bk < 16; bk++) begin
      logic [3:0]  bk_u;
      logic        ex_wr_active;
      logic [4:0]  ex_waddr;
      logic [23:0] ex_wdata;
      logic        ld_wr_active;
      logic [4:0]  ld_waddr;
      logic [23:0] ld_wdata;

      bk_u = bk[3:0];

      // 1. EXEC write values (pre-decoded 1 cycle earlier from pipe_*[7])
      ex_wr_active = pipe_v[8];
      ex_waddr     = wb_waddr_q[bk];
      ex_wdata     = wb_half_q[bk] ? bfu_v_out[wb_r_q[bk]] : bfu_u_out[wb_r_q[bk]];

      // 2. LOAD write values
      ld_wr_active = load_active && mem_rvalid && (bk_u[3] == (lw[4] ^ lw[0]));
      ld_waddr     = {1'b0, lw[4:1]};
      ld_wdata     = {1'b0, ld_lane_word[bk_u[2:0]]};

      // 3. Route to Slot 0 and Slot 1 write ports (we already gates RAM write)
      if (load_active && (load_ptr == 1'b0)) begin
        s0_bank_we[bk]    = ld_wr_active;
        s0_bank_waddr[bk] = ld_waddr;
        s0_bank_wdata[bk] = ld_wdata;
      end else begin
        s0_bank_we[bk]    = ex_wr_active && (pipe_slot[8] == 1'b0);
        s0_bank_waddr[bk] = ex_waddr;
        s0_bank_wdata[bk] = ex_wdata;
      end

      if (load_active && (load_ptr == 1'b1)) begin
        s1_bank_we[bk]    = ld_wr_active;
        s1_bank_waddr[bk] = ld_waddr;
        s1_bank_wdata[bk] = ld_wdata;
      end else begin
        s1_bank_we[bk]    = ex_wr_active && (pipe_slot[8] == 1'b1);
        s1_bank_waddr[bk] = ex_waddr;
        s1_bank_wdata[bk] = ex_wdata;
      end
    end
  end

  // ---------------------------------------------------------------------------
  // STORE Canonical Output Word Packing (3-Stage Pipelined d1 -> d2 -> d3 -> d4)
  // ---------------------------------------------------------------------------
  logic [23:0]       st_slot_rdata   [0:7];
  logic [23:0]       st_raw_comb     [0:7];
  logic [23:0]       st_pre2q_comb   [0:7];
  logic [WORD_W-1:0] store_pack_comb;

  always_comb begin
    logic st_intt;
    logic st_odd_hi;
    st_intt   = slot_is_intt[store_ptr];
    st_odd_hi = st_rd_w_d1[4] ^ st_rd_w_d1[0];

    for (int lb = 0; lb < 8; lb++) begin
      logic [3:0] bk_sel;
      bk_sel = {st_odd_hi, lb[2:0]};
      st_slot_rdata[lb] = store_ptr ? s1_bank_rdata[bk_sel] : s0_bank_rdata[bk_sel];
    end

    for (int lane = 0; lane < 8; lane++) begin
      logic [2:0] lane_u;
      lane_u                        = lane[2:0];
      st_raw_comb[lane]             = st_slot_rdata[st_rd_w_d1[3:1] ^ lane_u];
      st_pre2q_comb[lane]           = st_intt ? scale_inv256_to_2q(st_raw_d2[lane])
                                              : st_raw_d2[lane];
      store_pack_comb[23*lane +: 23] = canon_2q_to_q(st_pre2q_d3[lane]);
    end
  end

  // ---------------------------------------------------------------------------
  // Sequential Double-Buffered Control & Pipelines
  // ---------------------------------------------------------------------------
  logic exec_start_next;
  logic exec_next_slot;

  always_comb begin
    exec_start_next = 1'b0;
    exec_next_slot  = exec_ptr;
    if (!exec_issuing && (slot_state[exec_ptr] == SLOT_READY)) begin
      exec_start_next = 1'b1;
      exec_next_slot  = exec_ptr;
    end
  end

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      for (int s = 0; s < 2; s++) begin
        slot_state[s]    <= SLOT_EMPTY;
        slot_ctx_id[s]   <= '0;
        slot_is_intt[s]  <= 1'b0;
        slot_src_bank[s]  <= 4'd0;
        slot_src_slice[s] <= 4'd0;
        slot_src_poly[s]  <= 6'd0;
        slot_dst_bank[s]  <= 4'd0;
        slot_dst_slice[s] <= 4'd0;
        slot_dst_poly[s]  <= 6'd0;
      end
      cmd_ptr        <= 1'b0;
      load_ptr       <= 1'b0;
      exec_ptr       <= 1'b0;
      store_ptr      <= 1'b0;

      load_req_cnt   <= 6'd0;
      load_rsp_cnt   <= 6'd0;

      exec_issuing   <= 1'b0;
      exec_is_intt_q <= 1'b0;
      exec_gap_cnt   <= 2'd0;
      exec_stage     <= 3'd0;
      exec_cyc       <= 4'd0;
      for (int i = 0; i < 9; i++) begin
        pipe_v[i]       <= 1'b0;
        pipe_slot[i]    <= 1'b0;
        pipe_is_intt[i] <= 1'b0;
        pipe_s[i]       <= 3'd0;
        pipe_c[i]       <= 4'd0;
      end
      for (int r = 0; r < 8; r++) begin
        pipe_bk0_0[r] <= 4'd0;
        pipe_bk1_0[r] <= 4'd0;
      end
      for (int bk = 0; bk < 16; bk++) begin
        pipe_slot0_bk_q[bk] <= 1'b0;
        wb_waddr_q[bk]      <= 5'd0;
        wb_r_q[bk]          <= 3'd0;
        wb_half_q[bk]       <= 1'b0;
        s0_bank_raddr_q[bk] <= 5'd0;
        s1_bank_raddr_q[bk] <= 5'd0;
      end

      st_rd_idx      <= 5'd0;
      st_rd_done_q   <= 1'b0;
      st_wr_idx      <= 6'd0;
      st_credits     <= 5'd16;
      st_rd_v_d1     <= 1'b0;
      st_rd_v_d2     <= 1'b0;
      st_rd_v_d3     <= 1'b0;
      st_rd_v_d4     <= 1'b0;
      st_rd_w_d1     <= 5'd0;
      for (int lane = 0; lane < 8; lane++) begin
        st_raw_d2[lane]   <= 24'd0;
        st_pre2q_d3[lane] <= 24'd0;
      end
      st_pack_d4     <= {WORD_W{1'b0}};
      fifo_wptr      <= 4'd0;
      fifo_rptr      <= 4'd0;
      fifo_cnt       <= 5'd0;
      req_st_q       <= 1'b0;
      req_ld_q       <= 1'b0;
      st_wr_last_q   <= 1'b0;
      ld_req_last_q  <= 1'b0;
      fifo_nonempty_q <= 1'b0;
      mem_req_vld_q   <= 1'b0;
      mem_slice_vld_q <= 4'd0;
      mem_ctx_id_q    <= '0;
      mem_bank_id_q  <= 4'd0;
      mem_poly_idx_q <= 6'd0;
      mem_word_idx_q <= 5'd0;
      mem_wdata_q    <= {WORD_W{1'b0}};

      done_valid     <= 1'b0;
      done_ctx_id    <= '0;
      poly_fail_flag <= 1'b0;
    end else begin
      slot_state_e      post_slot0, post_slot1;
      logic [CTX_W-1:0] post_ctx0, post_ctx1;
      logic [3:0]       post_sb0,  post_sb1;
      logic [3:0]       post_ss0,  post_ss1;
      logic [3:0]       cmd_sb_slice;
      logic [5:0]       post_sp0,  post_sp1;
      logic [3:0]       post_db0,  post_db1;
      logic [5:0]       post_dp0,  post_dp1;
      logic             post_store_ptr, post_load_ptr;
      logic [5:0]       nxt_load_req_cnt;
      logic [5:0]       nxt_st_wr_idx;
      logic [4:0]       nxt_fifo_cnt;
      logic [4:0]       post_ld_req_cnt5, post_st_wr_idx5;
      logic             ld_req_fire;
      logic             fin_store_slot;
      logic             nxt_fifo_nonempty;
      logic             post_fifo_nonempty;
      logic             post_load_done;
      logic             assume_pop, assume_ld, post_fin_store;
      logic             post_req_st;
      logic             post_req_ld;

      post_slot0       = slot_state[0];
      post_slot1       = slot_state[1];
      post_ctx0        = slot_ctx_id[0];
      post_ctx1        = slot_ctx_id[1];
      cmd_sb_slice     = ntt_bank_slice4(cmd_src_a_bank);
      post_sb0         = slot_src_bank[0];
      post_sb1         = slot_src_bank[1];
      post_ss0         = slot_src_slice[0];
      post_ss1         = slot_src_slice[1];
      post_sp0         = slot_src_poly[0];
      post_sp1         = slot_src_poly[1];
      post_db0         = slot_dst_bank[0];
      post_db1         = slot_dst_bank[1];
      post_dp0         = slot_dst_poly[0];
      post_dp1         = slot_dst_poly[1];
      post_store_ptr   = store_ptr;
      post_load_ptr    = load_ptr;
      nxt_load_req_cnt = load_req_cnt;
      nxt_st_wr_idx    = st_wr_idx;
      nxt_fifo_cnt     = fifo_cnt;
      ld_req_fire      = !req_st_q && req_ld_q && mem_req_ready;
      fin_store_slot   = store_active && do_mem_pop && st_wr_last_q;
      assume_pop       = req_st_q;
      assume_ld        = !req_st_q && req_ld_q;
      post_fin_store   = store_active && assume_pop && st_wr_last_q;
      post_st_wr_idx5  = (store_active && assume_pop)
                         ? (post_fin_store ? 5'd0 : (st_wr_idx[4:0] + 5'd1))
                         : st_wr_idx[4:0];
      post_ld_req_cnt5 = ((slot_state[load_ptr] == SLOT_LOAD) && assume_ld)
                         ? (load_req_cnt[4:0] + 5'd1)
                         : load_req_cnt[4:0];
      post_load_done   = load_req_cnt[5] ||
                         ((slot_state[load_ptr] == SLOT_LOAD) && assume_ld && ld_req_last_q);

      done_valid     <= 1'b0;
      poly_fail_flag <= 1'b0;

      // -----------------------------------------------------------------------
      // 1. Command Accept Worker (cmd_ptr)
      //    Do NOT forward cmd_valid into post_slot0/1 so ctx_sequencer FSM never
      //    drives mem_*_q combinational paths.
      // -----------------------------------------------------------------------
      if (cmd_ready) begin
        slot_ctx_id[cmd_ptr]    <= cmd_ctx_id;
        slot_is_intt[cmd_ptr]   <= cmd_engine_op[0];
        slot_src_bank[cmd_ptr]  <= cmd_src_a_bank;
        slot_src_slice[cmd_ptr] <= cmd_sb_slice;
        slot_src_poly[cmd_ptr]  <= cmd_src_a_poly;
        slot_dst_bank[cmd_ptr]  <= cmd_dst_bank;
        slot_dst_slice[cmd_ptr] <= ntt_bank_slice4(cmd_dst_bank);
        slot_dst_poly[cmd_ptr]  <= cmd_dst_poly;
      end
      if (cmd_valid && cmd_ready) begin
        slot_state[cmd_ptr]     <= SLOT_LOAD;
        cmd_ptr                 <= ~cmd_ptr;
      end

      // -----------------------------------------------------------------------
      // 2. LOAD Worker (load_ptr)
      // -----------------------------------------------------------------------
      if (slot_state[load_ptr] == SLOT_LOAD) begin
        if (ld_req_fire) begin
          nxt_load_req_cnt = load_req_cnt + 6'd1;
          load_req_cnt <= nxt_load_req_cnt;
        end
        if (mem_rvalid) begin
          if (load_rsp_cnt == 6'd31) begin
            if (load_ptr == 1'b0) post_slot0 = SLOT_READY;
            else                  post_slot1 = SLOT_READY;
            post_load_ptr    = ~load_ptr;
            post_ld_req_cnt5 = 5'd0;
            post_load_done   = 1'b0;
            nxt_load_req_cnt = 6'd0;
            slot_state[load_ptr] <= SLOT_READY;
            load_ptr             <= ~load_ptr;
            load_req_cnt         <= 6'd0;
            load_rsp_cnt         <= 6'd0;
          end else begin
            load_rsp_cnt <= load_rsp_cnt + 6'd1;
          end
        end
      end

      // -----------------------------------------------------------------------
      // 3. EXEC Worker (exec_ptr + 9-stage BFU pipeline)
      // -----------------------------------------------------------------------
      pipe_v[0]       <= exec_issuing && !exec_gap;
      pipe_slot[0]    <= exec_ptr;
      for (int bk = 0; bk < 16; bk++) begin
        pipe_slot0_bk_q[bk] <= exec_ptr;
      end
      pipe_is_intt[0] <= slot_is_intt[exec_ptr];
      pipe_s[0]       <= exec_stage;
      pipe_c[0]       <= exec_cyc;
      begin
        logic       iss_intt;
        logic [2:0] iss_b;
        iss_intt = slot_is_intt[exec_ptr];
        iss_b    = iss_intt ? exec_stage : (3'd7 - exec_stage);
        for (int r = 0; r < 8; r++) begin
          logic [7:0] idx0_0, idx1_0;
          idx0_0        = calc_idx0(iss_intt, exec_stage, exec_cyc, r[2:0]);
          idx1_0        = idx0_0 | (8'd1 << iss_b);
          pipe_bk0_0[r] <= idx0_0[3:0] ^ idx0_0[7:4];
          pipe_bk1_0[r] <= idx1_0[3:0] ^ idx1_0[7:4];
        end
      end
      for (int i = 1; i < 9; i++) begin
        pipe_v[i]       <= pipe_v[i-1];
        pipe_slot[i]    <= pipe_slot[i-1];
        pipe_is_intt[i] <= pipe_is_intt[i-1];
        pipe_s[i]       <= pipe_s[i-1];
        pipe_c[i]       <= pipe_c[i-1];
      end

      // Pre-decode pipe_*[8] write addresses & BFU mux selects 1 cycle early
      begin
        logic       n_wb_intt;
        logic [2:0] n_wb_b;
        logic [1:0] n_wb_k;
        n_wb_intt = pipe_is_intt[7];
        n_wb_b    = n_wb_intt ? pipe_s[7] : (3'd7 - pipe_s[7]);
        n_wb_k    = n_wb_b[1:0];
        for (int bk = 0; bk < 16; bk++) begin
          logic [3:0] bk_u, n_hi, n_lo;
          logic       n_half;
          logic [2:0] n_r;
          bk_u = bk[3:0];
          if (!n_wb_b[2]) begin
            n_hi   = pipe_c[7];
            n_lo   = bk_u ^ n_hi;
            n_half = n_lo[n_wb_k];
          end else begin
            n_half = bk_u[n_wb_k] ^ pipe_c[7][0];
            case (n_wb_b)
              3'd4:    n_hi = {pipe_c[7][3:1], n_half};
              3'd5:    n_hi = {pipe_c[7][3:2], n_half, pipe_c[7][1]};
              3'd6:    n_hi = n_wb_intt ? {pipe_c[7][3], n_half, pipe_c[7][1], pipe_c[7][2]}
                                        : {pipe_c[7][2], n_half, pipe_c[7][1], pipe_c[7][3]};
              default: n_hi = {n_half, pipe_c[7][1], pipe_c[7][2], pipe_c[7][3]};
            endcase
            n_lo = bk_u ^ n_hi;
          end
          case (n_wb_k)
            2'd0: n_r = n_lo[3:1];
            2'd1: n_r = {n_lo[3:2], n_lo[0]};
            2'd2: n_r = {n_lo[3], n_lo[1:0]};
            2'd3: n_r = n_lo[2:0];
          endcase
          wb_waddr_q[bk] <= {~pipe_s[7][0], n_hi};
          wb_r_q[bk]     <= n_r;
          wb_half_q[bk]  <= n_half;
        end
      end

      // When Stage 7's final butterfly writes back at pipe_v[8], move that slot to STORE
      if (pipe_v[8] && (pipe_s[8] == 3'd7) && (pipe_c[8] == 4'd15)) begin
        if (pipe_slot[8] == 1'b0) post_slot0 = SLOT_STORE;
        else                      post_slot1 = SLOT_STORE;
        slot_state[pipe_slot[8]] <= SLOT_STORE;
      end

      begin
        logic       nxt_ex_slot, nxt_ex_intt;
        logic [2:0] nxt_ex_stage;
        logic [3:0] nxt_ex_cyc;
        logic [2:0] nxt_rd_b;
        logic [1:0] nxt_rd_k;
        logic       nxt_slot0_store, nxt_slot1_store, nxt_real_sptr;
        logic       nxt_s0_st_rd, nxt_s1_st_rd;
        /* verilator lint_off UNUSED */
        logic [4:0] nxt_real_st_rd_idx;
        /* verilator lint_on UNUSED */
        logic [4:0] nxt_st_raddr;

        nxt_ex_slot  = exec_ptr;
        nxt_ex_stage = exec_stage;
        nxt_ex_cyc   = exec_cyc;

        if (exec_issuing) begin
          if (exec_gap) begin
            exec_gap_cnt <= exec_gap_cnt - 2'd1;
          end else if (exec_cyc == 4'd15) begin
            if (exec_stage == 3'd7) begin
              // Done issuing Stage 7: advance exec_ptr immediately if next slot is READY!
              if (exec_ptr == 1'b0) post_slot0 = SLOT_DRAIN;
              else                  post_slot1 = SLOT_DRAIN;
              slot_state[exec_ptr] <= SLOT_DRAIN;
              exec_ptr             <= ~exec_ptr;
              nxt_ex_slot           = ~exec_ptr;
              if (slot_state[~exec_ptr] == SLOT_READY) begin
                if (~exec_ptr == 1'b0) post_slot0 = SLOT_EXEC;
                else                   post_slot1 = SLOT_EXEC;
                slot_state[~exec_ptr] <= SLOT_EXEC;
                exec_issuing          <= 1'b1;
                exec_gap_cnt          <= 2'd0;
                exec_stage            <= 3'd0;
                exec_cyc              <= 4'd0;
                nxt_ex_stage           = 3'd0;
                nxt_ex_cyc             = 4'd0;
              end else begin
                exec_issuing          <= 1'b0;
              end
            end else begin
              exec_stage   <= exec_stage + 3'd1;
              exec_cyc     <= 4'd0;
              nxt_ex_stage  = exec_stage + 3'd1;
              nxt_ex_cyc    = 4'd0;
              if ((!slot_is_intt[exec_ptr] && (exec_stage == 3'd1)) ||
                  ( slot_is_intt[exec_ptr] && (exec_stage == 3'd6))) begin
                exec_gap_cnt <= 2'd3;
              end
            end
          end else begin
            exec_cyc   <= exec_cyc + 4'd1;
            nxt_ex_cyc  = exec_cyc + 4'd1;
          end
        end else if (exec_start_next) begin
          if (exec_next_slot == 1'b0) post_slot0 = SLOT_EXEC;
          else                        post_slot1 = SLOT_EXEC;
          slot_state[exec_next_slot] <= SLOT_EXEC;
          exec_issuing               <= 1'b1;
          exec_gap_cnt               <= 2'd0;
          exec_stage                 <= 3'd0;
          exec_cyc                   <= 4'd0;
          nxt_ex_slot                 = exec_next_slot;
          nxt_ex_stage                = 3'd0;
          nxt_ex_cyc                  = 4'd0;
        end

        nxt_ex_intt     = slot_is_intt[nxt_ex_slot];
        exec_is_intt_q <= nxt_ex_intt;

        nxt_slot0_store    = ((slot_state[0] == SLOT_STORE) && !(post_fin_store && (store_ptr == 1'b0))) ||
                             (pipe_v[8] && (pipe_s[8] == 3'd7) && (pipe_c[8] == 4'd15) && (pipe_slot[8] == 1'b0));
        nxt_slot1_store    = ((slot_state[1] == SLOT_STORE) && !(post_fin_store && (store_ptr == 1'b1))) ||
                             (pipe_v[8] && (pipe_s[8] == 3'd7) && (pipe_c[8] == 4'd15) && (pipe_slot[8] == 1'b1));
        nxt_real_sptr      = post_fin_store ? ~store_ptr : store_ptr;
        nxt_s0_st_rd       = nxt_real_sptr ? 1'b0 : nxt_slot0_store;
        nxt_s1_st_rd       = nxt_real_sptr ? nxt_slot1_store : 1'b0;
        nxt_real_st_rd_idx = post_fin_store ? 5'd0 : ((store_active && do_st_rd) ? (st_rd_idx + 5'd1) : st_rd_idx);
        nxt_st_raddr       = {1'b0, nxt_real_st_rd_idx[4:1]};

        nxt_rd_b = nxt_ex_intt ? nxt_ex_stage : (3'd7 - nxt_ex_stage);
        nxt_rd_k = nxt_rd_b[1:0];
        for (int bk = 0; bk < 16; bk++) begin
          logic [3:0] bk_u, nxt_rd_hi;
          logic       nxt_rd_half;
          logic [4:0] nxt_ex_raddr;
          bk_u = bk[3:0];
          if (!nxt_rd_b[2]) begin
            nxt_rd_hi = nxt_ex_cyc;
          end else begin
            nxt_rd_half = bk_u[nxt_rd_k] ^ nxt_ex_cyc[0];
            case (nxt_rd_b)
              3'd4:    nxt_rd_hi = {nxt_ex_cyc[3:1], nxt_rd_half};
              3'd5:    nxt_rd_hi = {nxt_ex_cyc[3:2], nxt_rd_half, nxt_ex_cyc[1]};
              3'd6:    nxt_rd_hi = nxt_ex_intt ? {nxt_ex_cyc[3], nxt_rd_half, nxt_ex_cyc[1], nxt_ex_cyc[2]}
                                               : {nxt_ex_cyc[2], nxt_rd_half, nxt_ex_cyc[1], nxt_ex_cyc[3]};
              default: nxt_rd_hi = {nxt_rd_half, nxt_ex_cyc[1], nxt_ex_cyc[2], nxt_ex_cyc[3]};
            endcase
          end
          nxt_ex_raddr        = {nxt_ex_stage[0], nxt_rd_hi};
          s0_bank_raddr_q[bk] <= nxt_s0_st_rd ? nxt_st_raddr : nxt_ex_raddr;
          s1_bank_raddr_q[bk] <= nxt_s1_st_rd ? nxt_st_raddr : nxt_ex_raddr;
        end
      end

      // -----------------------------------------------------------------------
      // 4. STORE Worker (store_ptr)
      // -----------------------------------------------------------------------
      if (store_active) begin
        st_rd_v_d1 <= do_st_rd;
        if (do_st_rd) begin
          st_rd_w_d1 <= st_rd_idx;
          st_rd_idx  <= st_rd_idx + 5'd1;
          if (st_rd_idx == 5'd31) begin
            st_rd_done_q <= 1'b1;
          end
        end

        st_rd_v_d2 <= st_rd_v_d1;
        if (st_rd_v_d1) begin
          for (int lane = 0; lane < 8; lane++) begin
            st_raw_d2[lane] <= st_raw_comb[lane];
          end
        end

        st_rd_v_d3 <= st_rd_v_d2;
        if (st_rd_v_d2) begin
          for (int lane = 0; lane < 8; lane++) begin
            st_pre2q_d3[lane] <= st_pre2q_comb[lane];
          end
        end

        st_rd_v_d4 <= st_rd_v_d3;
        if (st_rd_v_d3) begin
          st_pack_d4 <= store_pack_comb;
        end

        case ({do_st_rd, do_mem_pop})
          2'b10:   st_credits <= st_credits - 5'd1;
          2'b01:   st_credits <= st_credits + 5'd1;
          default: st_credits <= st_credits;
        endcase

        if (do_fifo_push) begin
          fifo_wptr <= fifo_wptr + 4'd1;
        end
        if (post_fin_store) begin
          if (store_ptr == 1'b0) post_slot0 = SLOT_EMPTY;
          else                   post_slot1 = SLOT_EMPTY;
          post_store_ptr = ~store_ptr;
        end
        if (do_mem_pop) begin
          fifo_rptr <= fifo_rptr + 4'd1;
          nxt_st_wr_idx = st_wr_idx + 6'd1;
          st_wr_idx <= nxt_st_wr_idx;
          if (fin_store_slot) begin
            nxt_st_wr_idx         = 6'd0;
            nxt_fifo_cnt          = 5'd0;
            done_valid            <= 1'b1;
            done_ctx_id           <= slot_ctx_id[store_ptr];
            slot_state[store_ptr] <= SLOT_EMPTY;
            store_ptr             <= ~store_ptr;
            st_rd_done_q          <= 1'b0;
            st_wr_idx             <= 6'd0;
            st_credits            <= 5'd16;
            st_rd_v_d1            <= 1'b0;
            st_rd_v_d2            <= 1'b0;
            st_rd_v_d3            <= 1'b0;
            st_rd_v_d4            <= 1'b0;
            fifo_cnt              <= 5'd0;
          end else begin
            case ({do_fifo_push, 1'b1})
              2'b01:   nxt_fifo_cnt = fifo_cnt - 5'd1;
              default: nxt_fifo_cnt = fifo_cnt;
            endcase
            fifo_cnt <= nxt_fifo_cnt;
          end
        end else begin
          if (do_fifo_push) begin
            nxt_fifo_cnt = fifo_cnt + 5'd1;
          end
          fifo_cnt <= nxt_fifo_cnt;
        end
      end else begin
        st_rd_v_d1 <= 1'b0;
        st_rd_v_d2 <= 1'b0;
        st_rd_v_d3 <= 1'b0;
        st_rd_v_d4 <= 1'b0;
      end

      // Decouple mem_req_ready to 1-LUT CE pin only (!mem_req_vld_q || mem_req_ready);
      // post_* lookahead assumes active request handshakes, cutting 5 LUT levels in u_ntt.
      nxt_fifo_nonempty  = (!fin_store_slot) &&
                           (do_fifo_push || (do_mem_pop ? (|fifo_cnt[4:1]) : fifo_nonempty_q));
      post_fifo_nonempty = (!post_fin_store) &&
                           (do_fifo_push || (assume_pop ? (|fifo_cnt[4:1]) : fifo_nonempty_q));
      post_req_st        = ((post_store_ptr ? post_slot1 : post_slot0) == SLOT_STORE) &&
                           post_fifo_nonempty;
      post_req_ld        = ((post_load_ptr  ? post_slot1 : post_slot0) == SLOT_LOAD) &&
                           !post_load_done;
      st_wr_last_q    <= (nxt_st_wr_idx == 6'd31);
      ld_req_last_q   <= (nxt_load_req_cnt == 6'd31);
      fifo_nonempty_q <= nxt_fifo_nonempty;
      if (!mem_req_vld_q || mem_req_ready) begin
        logic [3:0] nxt_bank_c;
        logic [3:0] post_fifo_rptr;
        nxt_bank_c      = post_req_st ? (post_store_ptr ? post_db1  : post_db0)  : (post_load_ptr ? post_sb1  : post_sb0);
        post_fifo_rptr  = assume_pop ? (fifo_rptr + 4'd1) : fifo_rptr;
        req_st_q        <= post_req_st;
        req_ld_q        <= post_req_ld;
        mem_req_vld_q   <= post_req_st || post_req_ld;
        mem_slice_vld_q <= post_req_st ? (post_store_ptr ? slot_dst_slice[1] : slot_dst_slice[0])
                         : (post_req_ld ? (post_load_ptr  ? post_ss1          : post_ss0)          : 4'd0);
        mem_ctx_id_q    <= post_req_st ? (post_store_ptr ? post_ctx1 : post_ctx0) : (post_load_ptr ? post_ctx1 : post_ctx0);
        mem_bank_id_q   <= nxt_bank_c;
        mem_poly_idx_q <= post_req_st ? (post_store_ptr ? post_dp1  : post_dp0)  : (post_load_ptr ? post_sp1  : post_sp0);
        mem_word_idx_q <= post_req_st ? post_st_wr_idx5                          : post_ld_req_cnt5;
        mem_wdata_q    <= (do_fifo_push && (post_fifo_rptr == fifo_wptr))
                          ? st_pack_d4 : out_fifo[post_fifo_rptr];
      end
    end
  end

  // Distributed RAM write port without async reset so Vivado infers LUTRAM (not FFs)
  always_ff @(posedge clk_sys) begin
    if (do_fifo_push) begin
      out_fifo[fifo_wptr] <= st_pack_d4;
    end
  end

  // ---------------------------------------------------------------------------
  // External Interface Outputs (Fully Registered Request Side + Unconditional LUTRAM Read)
  // ---------------------------------------------------------------------------
  assign cmd_ready = (slot_state[cmd_ptr] == SLOT_EMPTY);
  assign ntt_busy  = (slot_state[0] != SLOT_EMPTY) || (slot_state[1] != SLOT_EMPTY);

  assign mem_req_valid = mem_req_vld_q;
  assign mem_slice_vld = mem_slice_vld_q;
  assign mem_we        = req_st_q;
  assign mem_ctx_id    = mem_ctx_id_q;
  assign mem_bank_id   = mem_bank_id_q;
  assign mem_poly_idx  = mem_poly_idx_q;
  assign mem_word_idx  = mem_word_idx_q;
  assign mem_wdata     = mem_wdata_q;

endmodule : ntt_8bfu
