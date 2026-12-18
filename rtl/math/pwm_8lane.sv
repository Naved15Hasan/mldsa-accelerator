// =============================================================================
// File        : rtl/math/pwm_8lane.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 8-Lane Pointwise Multiply / MAC / Verify Engine.
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - Supports NUM_MEM_PORTS=1 (single-port backward-compatible)
//                 or NUM_MEM_PORTS=4 (parallel Port A, Port B, Port D_rd,
//                 Port D_wr -> 43 cycles/poly for MUL, MAC, MSUB, MSUB_SH13).
//               - 16 DSP48E1 (8 x 2-DSP48E1 cascaded modular multipliers).
//               - 0 BRAM36: uses distributed LUTRAM buffers.
// =============================================================================

module pwm_8lane #(
  parameter int CTX_W         = mcsa_pkg::CTX_W,
  parameter int WORD_W        = mcsa_pkg::WORD_W,
  parameter int NUM_MEM_PORTS = 1
) (
  input  logic                               clk_sys,
  input  logic                               rst_n,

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
  output logic [3:0]                         mem_slice_vld,

  // HPM Telemetry
  output logic                               pwm_busy
);

  import mcsa_pkg::*;

  // ---------------------------------------------------------------------------
  // Supported Engine Opcodes
  // ---------------------------------------------------------------------------
  localparam logic [2:0] PWM_OP_MUL       = 3'd0;
  localparam logic [2:0] PWM_OP_MAC       = 3'd1;
  localparam logic [2:0] PWM_OP_MSUB      = 3'd2;
  localparam logic [2:0] PWM_OP_MSUB_SH13 = 3'd3;
  localparam logic [2:0] PWM_OP_MUL_SH13  = 3'd4;

  localparam logic [23:0] Q_MOD_24 = 24'd8380417;

  // Unused command fields consumed explicitly to satisfy strict -Wall lint
  /* verilator lint_off UNUSED */
  logic _unused_cmd_fields;
  assign _unused_cmd_fields = &{1'b0, cmd_engine_op[3], cmd_sec_lvl};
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

  // ---------------------------------------------------------------------------
  // Helper: Canonical Reduction [0, 2q) -> [0, q) & * 2^13 mod q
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

  typedef enum logic [1:0] {
    REQ_A     = 2'd0,
    REQ_D     = 2'd1,
    REQ_B     = 2'd2,
    REQ_WRITE = 2'd3
  } req_phase_e;

  typedef enum logic [1:0] {
    RSP_A    = 2'd0,
    RSP_D    = 2'd1,
    RSP_B    = 2'd2,
    RSP_DONE = 2'd3
  } rsp_phase_e;

  state_e     state;
  req_phase_e req_phase;
  rsp_phase_e rsp_phase;

  logic [CTX_W-1:0] ctx_id_q;
  logic             acc_en_q;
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

  logic [4:0]       req_cnt;
  logic [4:0]       rsp_cnt;

  // Pre-registered single-port request controls (0 LUT levels to mem_pool)
  logic             sp_req_rd_q;
  logic             sp_req_wr_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic             sp_mem_vld_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0]       sp_slice_vld_q;
  logic [3:0]       sp_src_b_slice_q;
  logic [3:0]       sp_dst_slice_q;
  logic             sp_mem_we_q;
  logic [4:0]       sp_mem_word_q;
  logic             fifo_nempty_q;
  logic [3:0]       sp_req_bank_q;
  logic [5:0]       sp_req_poly_q;

  // Multi-port counters (when NUM_MEM_PORTS >= 4)
  logic [5:0]       mp_a_req, mp_b_req, mp_d_req, mp_w_req;
  logic [4:0]       mp_a_rsp, mp_b_rsp, mp_d_rsp;
  logic [31:0]      mp_have_a, mp_have_b, mp_have_d;
  logic [5:0]       mp_comp_idx;
  logic             mp_comp_fire;

  // ---------------------------------------------------------------------------
  // Distributed LUTRAM Buffers (0 BRAM36)
  // ---------------------------------------------------------------------------
`ifdef SYNTHESIS
  (* ram_style = "distributed" *)
`endif
  logic [WORD_W-1:0] buf_a [0:31];

  logic [WORD_W-1:0] buf_b [0:31];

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
  logic [WORD_W-1:0] b_in_reg;

  logic              buf_a_we;
  logic              buf_b_we;
  logic              buf_dst_we;
  logic [4:0]        buf_a_waddr, buf_a_raddr;
  logic [4:0]        buf_b_waddr, buf_b_raddr;
  logic [4:0]        buf_d_waddr;
  logic [WORD_W-1:0] buf_a_wdata, buf_b_wdata, buf_d_wdata;

  // Compute pipeline tracking (stages 0..9)
  logic [9:0] pipe_v;
  logic [4:0] pipe_w [0:5];

  localparam int P1 = (NUM_MEM_PORTS >= 4) ? 1 : 0;
  localparam int P2 = (NUM_MEM_PORTS >= 4) ? 2 : 0;
  localparam int P3 = (NUM_MEM_PORTS >= 4) ? 3 : 0;

  generate
    if (NUM_MEM_PORTS == 1) begin : gen_sp_buf
      assign buf_a_we    = (state == ST_ACTIVE) && mem_rvalid[0] && (rsp_phase == RSP_A);
      assign buf_a_waddr = rsp_cnt;
      assign buf_a_wdata = mem_rdata[0*WORD_W +: WORD_W];
      assign buf_a_raddr = rsp_cnt;

      assign buf_b_we    = 1'b0;
      assign buf_b_waddr = 5'd0;
      assign buf_b_wdata = {WORD_W{1'b0}};
      assign buf_b_raddr = 5'd0;

      assign buf_dst_we  = (state == ST_ACTIVE) && mem_rvalid[0] && (rsp_phase == RSP_D);
      assign buf_d_waddr = rsp_cnt;
      assign buf_d_wdata = mem_rdata[0*WORD_W +: WORD_W];
    end else begin : gen_mp_buf
      assign buf_a_we    = (state == ST_ACTIVE) && mem_rvalid[0];
      assign buf_a_waddr = mp_a_rsp;
      assign buf_a_wdata = mem_rdata[0*WORD_W +: WORD_W];
      assign buf_a_raddr = mp_comp_idx[4:0];

      assign buf_b_we    = (state == ST_ACTIVE) && mem_rvalid[P1];
      assign buf_b_waddr = mp_b_rsp;
      assign buf_b_wdata = mem_rdata[P1*WORD_W +: WORD_W];
      assign buf_b_raddr = pipe_w[0];

      assign buf_dst_we  = (state == ST_ACTIVE) && mem_rvalid[P2];
      assign buf_d_waddr = mp_d_rsp;
      assign buf_d_wdata = mem_rdata[P2*WORD_W +: WORD_W];
    end
  endgenerate

  assign buf_b_rdata = buf_b[buf_b_raddr];

  always_ff @(posedge clk_sys) begin
    if (buf_a_we) begin
      buf_a[buf_a_waddr] <= buf_a_wdata;
    end
    buf_a_rdata <= buf_a[buf_a_raddr];

    if (buf_b_we) begin
      buf_b[buf_b_waddr] <= buf_b_wdata;
    end

    if (buf_dst_we) begin
      buf_dst[buf_d_waddr] <= buf_d_wdata;
    end
    buf_dst_rdata <= buf_dst[pipe_w[5]];
  end

  // ---------------------------------------------------------------------------
  // 8-Lane 2-DSP48E1 Modular Multiplier Array (16 DSP48E1 Total)
  // ---------------------------------------------------------------------------
  logic [23:0] mul_res [0:7];
  logic [WORD_W-1:0] mul_b_word;
  assign mul_b_word = (NUM_MEM_PORTS == 1) ? b_in_reg : buf_b_rdata;

  genvar gl;
  generate
    for (gl = 0; gl < 8; gl++) begin : gen_lane_mul
      pwm_8lane_mul_modq u_mul (
        .clk_sys (clk_sys),
        .rst_n   (rst_n),
        .a_in    ({1'b0, buf_a_rdata[23*gl +: 23]}),
        .b_in    (mul_b_word[23*gl +: 23]),
        .res_out (mul_res[gl])
      );
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Post-Multiplier Pipeline Stages 7, 8, and Final Add/Sub Mod q
  //   Stage 7 splits canon_2q_to_q + calc_sh13_modq partial sum_hl/pos/neg
  //   so Stage 8 only executes (sh_pos - sh_neg) -> canon_2q_to_q.
  // ---------------------------------------------------------------------------
  logic [22:0] prod_q_r    [0:7];
  logic [10:0] sh_pos_s7_r [0:7];
  logic [13:0] sh_neg_s7_r [0:7];
  logic [22:0] prod_s8_r   [0:7];
  logic [22:0] dst_s7_r    [0:7];
  logic [22:0] dst_s8_r    [0:7];
  logic [WORD_W-1:0] final_pack_word;
`ifdef SYNTHESIS
  (* dont_touch = "true" *)
`endif
  logic [WORD_W-1:0] final_pack_q;

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      for (int lane = 0; lane < 8; lane++) begin
        prod_q_r[lane]    <= 23'd0;
        sh_pos_s7_r[lane] <= 11'd0;
        sh_neg_s7_r[lane] <= 14'd0;
        prod_s8_r[lane]   <= 23'd0;
        dst_s7_r[lane]    <= 23'd0;
        dst_s8_r[lane]    <= 23'd0;
      end
    end else begin
      for (int lane = 0; lane < 8; lane++) begin
        logic [22:0] prod_q_d;
        logic [14:0] sum_hl;
        logic [23:0] sh_term_d;
        logic [23:0] mul_u;

        mul_u          = mul_res[lane];
        prod_q_d       = canon_2q_to_q(mul_u);
        prod_q_r[lane] <= prod_q_d;
        dst_s7_r[lane] <= acc_en_q ? buf_dst_rdata[23*lane +: 23] : 23'd0;

        if (sh13_en_q) begin
          // Compute (mul_u * 2^13) mod q directly from u in [0, 2q) in parallel with canon_2q_to_q
          sum_hl            = {5'b0, mul_u[9:0]} + {1'b0, mul_u[23:10]};
          sh_pos_s7_r[lane] <= {1'b0, sum_hl[9:0]} + {6'b0, sum_hl[14:10]};
          sh_neg_s7_r[lane] <= {9'b0, sum_hl[14:10]} + mul_u[23:10];
        end

        sh_term_d       = {sh_pos_s7_r[lane], 13'b0} - {10'b0, sh_neg_s7_r[lane]};
        prod_s8_r[lane] <= sh13_en_q ? canon_2q_to_q(sh_term_d) : prod_q_r[lane];
        dst_s8_r[lane]  <= dst_s7_r[lane];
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

  // ---------------------------------------------------------------------------
  // Output FIFO Control & Sequential FSM
  // ---------------------------------------------------------------------------
  logic [4:0] fifo_wptr;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 12 *)
`endif
  logic [4:0] fifo_rptr;
  logic [5:0] fifo_cnt;

  logic       do_fifo_push;
  logic       do_fifo_pop;
  logic       req_accepted;

  assign do_fifo_push = (state == ST_ACTIVE) && pipe_v[9];
  assign mp_comp_fire = (state == ST_ACTIVE) && (NUM_MEM_PORTS >= 4) &&
                        (mp_comp_idx < 6'd32) &&
                        mp_have_a[mp_comp_idx[4:0]] &&
                        mp_have_b[mp_comp_idx[4:0]] &&
                        (!acc_en_q || mp_have_d[mp_comp_idx[4:0]]);

  generate
    if (NUM_MEM_PORTS == 1) begin : gen_sp_pop
      assign req_accepted = (state == ST_ACTIVE) && mem_req_valid[0] && mem_req_ready[0];
      assign do_fifo_pop  = req_accepted && (req_phase == REQ_WRITE);
    end else begin : gen_mp_pop
      assign req_accepted = 1'b0;
      assign do_fifo_pop  = (state == ST_ACTIVE) && mem_req_valid[P3] && mem_req_ready[P3];
    end
  endgenerate

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      state          <= ST_IDLE;
      req_phase      <= REQ_A;
      rsp_phase      <= RSP_A;
      ctx_id_q       <= '0;
      acc_en_q       <= 1'b0;
      sub_en_q       <= 1'b0;
      sh13_en_q      <= 1'b0;
      src_a_bank_q   <= 4'd0;
      src_a_poly_q   <= 6'd0;
      src_b_bank_q   <= 4'd0;
      src_b_poly_q   <= 6'd0;
      dst_bank_q     <= 4'd0;
      dst_poly_q     <= 6'd0;
      req_cnt        <= 5'd0;
      rsp_cnt        <= 5'd0;
      b_in_reg       <= {WORD_W{1'b0}};
      mp_a_req       <= 6'd0;
      mp_b_req       <= 6'd0;
      mp_d_req       <= 6'd0;
      mp_w_req       <= 6'd0;
      mp_a_rsp       <= 5'd0;
      mp_b_rsp       <= 5'd0;
      mp_d_rsp       <= 5'd0;
      mp_have_a      <= 32'd0;
      mp_have_b      <= 32'd0;
      mp_have_d      <= 32'd0;
      mp_comp_idx    <= 6'd0;
      pipe_v         <= 10'd0;
      for (int i = 0; i < 6; i++) begin
        pipe_w[i] <= 5'd0;
      end
      fifo_wptr      <= 5'd0;
      fifo_rptr      <= 5'd0;
      fifo_cnt       <= 6'd0;
      sp_req_rd_q    <= 1'b0;
      sp_req_wr_q    <= 1'b0;
      sp_mem_vld_q     <= 1'b0;
      sp_slice_vld_q   <= 4'd0;
      sp_src_b_slice_q <= 4'd0;
      sp_dst_slice_q   <= 4'd0;
      sp_mem_we_q    <= 1'b0;
      sp_mem_word_q  <= 5'd0;
      fifo_nempty_q  <= 1'b0;
      sp_req_bank_q  <= 4'd0;
      sp_req_poly_q  <= 6'd0;
      done_valid     <= 1'b0;
      done_ctx_id    <= '0;
      poly_fail_flag <= 1'b0;
    end else begin
      done_valid     <= 1'b0;
      poly_fail_flag <= 1'b0;

      // Advance compute valid & word-index pipeline
      if (NUM_MEM_PORTS == 1) begin
        pipe_v[0] <= (state == ST_ACTIVE) && mem_rvalid[0] && (rsp_phase == RSP_B);
        pipe_w[0] <= rsp_cnt;
      end else begin
        pipe_v[0] <= mp_comp_fire;
        pipe_w[0] <= mp_comp_idx[4:0];
      end
      for (int i = 1; i < 10; i++) begin
        pipe_v[i] <= pipe_v[i-1];
      end
      for (int i = 1; i < 6; i++) begin
        pipe_w[i] <= pipe_w[i-1];
      end

      if ((NUM_MEM_PORTS == 1) && (state == ST_ACTIVE) && mem_rvalid[0] && (rsp_phase == RSP_B)) begin
        b_in_reg <= mem_rdata[0*WORD_W +: WORD_W];
      end

      case (state)
        ST_IDLE: begin
          // Unconditional idle capture keeps cmd_valid off descriptor/counter CE pins
          logic cmd_acc_en;
          logic cmd_sub_en;
          logic cmd_sh13_en;
          cmd_acc_en  = (cmd_engine_op[2:0] == PWM_OP_MAC)       ||
                        (cmd_engine_op[2:0] == PWM_OP_MSUB)      ||
                        (cmd_engine_op[2:0] == PWM_OP_MSUB_SH13);
          cmd_sub_en  = (cmd_engine_op[2:0] == PWM_OP_MSUB)      ||
                        (cmd_engine_op[2:0] == PWM_OP_MSUB_SH13);
          cmd_sh13_en = (cmd_engine_op[2:0] == PWM_OP_MSUB_SH13) ||
                        (cmd_engine_op[2:0] == PWM_OP_MUL_SH13);

          ctx_id_q      <= cmd_ctx_id;
          acc_en_q      <= cmd_acc_en;
          sub_en_q      <= cmd_sub_en;
          sh13_en_q     <= cmd_sh13_en;
          src_a_bank_q  <= cmd_src_a_bank;
          src_a_poly_q  <= cmd_src_a_poly;
          src_b_bank_q  <= cmd_src_b_bank;
          src_b_poly_q  <= cmd_src_b_poly;
          dst_bank_q    <= cmd_dst_bank;
          dst_poly_q    <= cmd_dst_poly;
          req_phase     <= REQ_A;
          rsp_phase     <= RSP_A;
          req_cnt       <= 5'd0;
          sp_req_rd_q      <= (NUM_MEM_PORTS == 1) && cmd_valid;
          sp_req_wr_q      <= 1'b0;
          sp_mem_vld_q     <= (NUM_MEM_PORTS == 1) && cmd_valid;
          sp_slice_vld_q   <= ((NUM_MEM_PORTS == 1) && cmd_valid) ? pwm_bank_slice4(cmd_src_a_bank) : 4'd0;
          sp_src_b_slice_q <= pwm_bank_slice4(cmd_src_b_bank);
          sp_dst_slice_q   <= pwm_bank_slice4(cmd_dst_bank);
          sp_mem_we_q      <= 1'b0;
          sp_mem_word_q    <= 5'd0;
          fifo_nempty_q <= 1'b0;
          sp_req_bank_q <= cmd_src_a_bank;
          sp_req_poly_q <= cmd_src_a_poly;
          rsp_cnt       <= 5'd0;
          mp_a_req      <= 6'd0;
          mp_b_req      <= 6'd0;
          mp_d_req      <= 6'd0;
          mp_w_req      <= 6'd0;
          mp_a_rsp      <= 5'd0;
          mp_b_rsp      <= 5'd0;
          mp_d_rsp      <= 5'd0;
          mp_have_a     <= 32'd0;
          mp_have_b     <= 32'd0;
          mp_have_d     <= 32'd0;
          mp_comp_idx   <= 6'd0;
          pipe_v        <= 10'd0;
          fifo_wptr     <= 5'd0;
          fifo_rptr     <= 5'd0;
          fifo_cnt      <= 6'd0;
          if (cmd_valid) begin
            state <= ST_ACTIVE;
          end
        end

        ST_ACTIVE: begin
          if (NUM_MEM_PORTS == 1) begin : blk_sp_active
            // 1. Single-port sequential Request Channel Progression
            // Decouple mem_req_ready[0] cleanly into (!sp_mem_vld_q || mem_req_ready[0])
            if (do_fifo_push) begin
              fifo_nempty_q <= 1'b1;
            end
            if (!sp_mem_vld_q) begin
              if (sp_req_wr_q && (fifo_nempty_q || do_fifo_push)) begin
                sp_mem_vld_q   <= 1'b1;
                sp_slice_vld_q <= sp_dst_slice_q;
              end
            end else if (mem_req_ready[0]) begin
              logic       nxt_sp_rd, nxt_sp_wr, nxt_sp_done, nxt_fnempty, nxt_vld;
              logic [4:0] nxt_req_cnt;
              logic [3:0] nxt_bank, nxt_slice;
              logic [5:0] nxt_poly;

              nxt_sp_rd   = sp_req_rd_q;
              nxt_sp_wr   = sp_req_wr_q;
              nxt_sp_done = 1'b0;
              nxt_req_cnt = req_cnt;
              nxt_bank    = sp_req_bank_q;
              nxt_poly    = sp_req_poly_q;
              nxt_slice   = sp_slice_vld_q;

              if (req_cnt == 5'd31) begin
                nxt_req_cnt = 5'd0;
                req_cnt <= 5'd0;
                case (req_phase)
                  REQ_A: begin
                    req_phase <= acc_en_q ? REQ_D : REQ_B;
                    nxt_bank   = acc_en_q ? dst_bank_q     : src_b_bank_q;
                    nxt_poly   = acc_en_q ? dst_poly_q     : src_b_poly_q;
                    nxt_slice  = acc_en_q ? sp_dst_slice_q : sp_src_b_slice_q;
                    sp_req_bank_q <= nxt_bank;
                    sp_req_poly_q <= nxt_poly;
                  end
                  REQ_D: begin
                    req_phase <= REQ_B;
                    nxt_bank   = src_b_bank_q;
                    nxt_poly   = src_b_poly_q;
                    nxt_slice  = sp_src_b_slice_q;
                    sp_req_bank_q <= nxt_bank;
                    sp_req_poly_q <= nxt_poly;
                  end
                  REQ_B: begin
                    req_phase <= REQ_WRITE;
                    nxt_sp_rd  = 1'b0;
                    nxt_sp_wr  = 1'b1;
                    nxt_bank   = dst_bank_q;
                    nxt_poly   = dst_poly_q;
                    nxt_slice  = sp_dst_slice_q;
                    sp_req_rd_q   <= 1'b0;
                    sp_req_wr_q   <= 1'b1;
                    sp_req_bank_q <= nxt_bank;
                    sp_req_poly_q <= nxt_poly;
                  end
                  REQ_WRITE: begin
                    done_valid    <= 1'b1;
                    done_ctx_id   <= ctx_id_q;
                    nxt_sp_rd      = 1'b0;
                    nxt_sp_wr      = 1'b0;
                    nxt_sp_done    = 1'b1;
                    nxt_slice      = 4'd0;
                    sp_req_rd_q   <= 1'b0;
                    sp_req_wr_q   <= 1'b0;
                    fifo_nempty_q <= 1'b0;
                    state         <= ST_IDLE;
                  end
                endcase
              end else begin
                nxt_req_cnt = req_cnt + 5'd1;
                req_cnt <= nxt_req_cnt;
              end

              if (!nxt_sp_done) begin
                case ({do_fifo_push, sp_req_wr_q})
                  2'b10:   nxt_fnempty = 1'b1;
                  2'b01:   nxt_fnempty = (fifo_cnt != 6'd1);
                  default: nxt_fnempty = fifo_nempty_q;
                endcase
                fifo_nempty_q <= nxt_fnempty;
              end else begin
                nxt_fnempty = 1'b0;
              end
              nxt_vld        = (!nxt_sp_done) && (nxt_sp_rd || (nxt_sp_wr && nxt_fnempty));
              sp_mem_vld_q   <= nxt_vld;
              sp_slice_vld_q <= nxt_vld ? nxt_slice : 4'd0;
              sp_mem_we_q    <= nxt_sp_wr;
              sp_mem_word_q  <= nxt_req_cnt;
            end

            // 2. Single-port Read Response Channel Progression
            if (mem_rvalid[0] && (rsp_phase != RSP_DONE)) begin
              if (rsp_cnt == 5'd31) begin
                rsp_cnt <= 5'd0;
                case (rsp_phase)
                  RSP_A:   rsp_phase <= acc_en_q ? RSP_D : RSP_B;
                  RSP_D:   rsp_phase <= RSP_B;
                  RSP_B:   rsp_phase <= RSP_DONE;
                  default: rsp_phase <= RSP_DONE;
                endcase
              end else begin
                rsp_cnt <= rsp_cnt + 5'd1;
              end
            end
          end else begin
            // Parallel 4-port Request / Response / Compute Progression
            if (mem_req_valid[0] && mem_req_ready[0]) mp_a_req <= mp_a_req + 6'd1;
            if (mem_req_valid[P1] && mem_req_ready[P1]) mp_b_req <= mp_b_req + 6'd1;
            if (mem_req_valid[P2] && mem_req_ready[P2]) mp_d_req <= mp_d_req + 6'd1;

            if (mem_rvalid[0]) begin
              mp_have_a[mp_a_rsp] <= 1'b1;
              mp_a_rsp            <= mp_a_rsp + 5'd1;
            end
            if (mem_rvalid[P1]) begin
              mp_have_b[mp_b_rsp] <= 1'b1;
              mp_b_rsp            <= mp_b_rsp + 5'd1;
            end
            if (mem_rvalid[P2]) begin
              mp_have_d[mp_d_rsp] <= 1'b1;
              mp_d_rsp            <= mp_d_rsp + 5'd1;
            end

            if (mp_comp_fire) begin
              mp_comp_idx <= mp_comp_idx + 6'd1;
            end

            if (do_fifo_pop) begin
              mp_w_req <= mp_w_req + 6'd1;
              if (mp_w_req == 6'd31) begin
                done_valid  <= 1'b1;
                done_ctx_id <= ctx_id_q;
                state       <= ST_IDLE;
              end
            end
          end

          // 3. Output FIFO Push & Pop
          if (do_fifo_push) begin
            fifo_wptr <= fifo_wptr + 5'd1;
          end
          if (do_fifo_pop) begin
            fifo_rptr <= fifo_rptr + 5'd1;
          end
          case ({do_fifo_push, do_fifo_pop})
            2'b10: begin
              fifo_cnt      <= fifo_cnt + 6'd1;
              fifo_nempty_q <= 1'b1;
            end
            2'b01: begin
              fifo_cnt      <= fifo_cnt - 6'd1;
              fifo_nempty_q <= (fifo_cnt != 6'd1);
            end
            default: fifo_cnt <= fifo_cnt;
          endcase
        end
      endcase
    end
  end

  // Distributed RAM write port without async reset so Vivado infers LUTRAM (not FFs)
  always_ff @(posedge clk_sys) begin
    final_pack_q <= final_pack_word;
    if (do_fifo_push) begin
      out_fifo[fifo_wptr] <= final_pack_q;
    end
  end

  // ---------------------------------------------------------------------------
  // External Interface Outputs
  // ---------------------------------------------------------------------------
  assign cmd_ready = (state == ST_IDLE);
  assign pwm_busy  = (state != ST_IDLE);

  generate
    if (NUM_MEM_PORTS == 1) begin : gen_sp_out
      /* verilator lint_off UNUSED */
      logic _unused_sp_extra;
      assign _unused_sp_extra = &{1'b0, src_a_bank_q, src_a_poly_q};
      /* verilator lint_on UNUSED */
      assign mem_req_valid = sp_mem_vld_q;
      assign mem_slice_vld = sp_slice_vld_q;
      assign mem_we        = sp_mem_we_q;
      assign mem_ctx_id    = ctx_id_q;
      assign mem_bank_id   = sp_req_bank_q;
      assign mem_poly_idx  = sp_req_poly_q;
      assign mem_word_idx  = sp_mem_word_q;
      assign mem_wdata     = out_fifo[fifo_rptr];
    end else begin : gen_mp_out
      /* verilator lint_off UNUSED */
      logic _unused_sp_sigs;
      assign _unused_sp_sigs = &{1'b0, req_phase, rsp_phase, req_cnt, rsp_cnt, b_in_reg,
                                 req_accepted, sp_req_rd_q, sp_req_wr_q, fifo_nempty_q,
                                 sp_mem_vld_q, sp_slice_vld_q, sp_src_b_slice_q, sp_dst_slice_q,
                                 sp_mem_we_q, sp_mem_word_q,
                                 sp_req_bank_q, sp_req_poly_q,
                                 mem_rvalid[P3], mem_rdata[P3*WORD_W +: WORD_W]};
      /* verilator lint_on UNUSED */

      assign mem_slice_vld = 4'd0;

      always_comb begin
        mem_req_valid = {NUM_MEM_PORTS{1'b0}};
        mem_we        = {NUM_MEM_PORTS{1'b0}};
        mem_ctx_id    = {NUM_MEM_PORTS{ctx_id_q}};
        mem_bank_id   = {NUM_MEM_PORTS{4'd0}};
        mem_poly_idx  = {NUM_MEM_PORTS{6'd0}};
        mem_word_idx  = {NUM_MEM_PORTS{5'd0}};
        mem_wdata     = {NUM_MEM_PORTS{{WORD_W{1'b0}}}};

        if (state == ST_ACTIVE) begin
          // Port 0: Read src_a
          mem_req_valid[0]               = (mp_a_req < 6'd32);
          mem_we[0]                      = 1'b0;
          mem_bank_id[0*4 +: 4]          = src_a_bank_q;
          mem_poly_idx[0*6 +: 6]         = src_a_poly_q;
          mem_word_idx[0*5 +: 5]         = mp_a_req[4:0];

          // Port 1: Read src_b
          mem_req_valid[1]               = (mp_b_req < 6'd32);
          mem_we[1]                      = 1'b0;
          mem_bank_id[1*4 +: 4]          = src_b_bank_q;
          mem_poly_idx[1*6 +: 6]         = src_b_poly_q;
          mem_word_idx[1*5 +: 5]         = mp_b_req[4:0];

          // Port 2: Read dst (only for MAC/MSUB/MSUB_SH13)
          mem_req_valid[2]               = acc_en_q && (mp_d_req < 6'd32);
          mem_we[2]                      = 1'b0;
          mem_bank_id[2*4 +: 4]          = dst_bank_q;
          mem_poly_idx[2*6 +: 6]         = dst_poly_q;
          mem_word_idx[2*5 +: 5]         = mp_d_req[4:0];

          // Port 3: Write dst
          mem_req_valid[3]               = (fifo_cnt != 6'd0);
          mem_we[3]                      = 1'b1;
          mem_bank_id[3*4 +: 4]          = dst_bank_q;
          mem_poly_idx[3*6 +: 6]         = dst_poly_q;
          mem_word_idx[3*5 +: 5]         = mp_w_req[4:0];
          mem_wdata[3*WORD_W +: WORD_W]  = out_fifo[fifo_rptr];
        end
      end
    end
  endgenerate

endmodule : pwm_8lane
