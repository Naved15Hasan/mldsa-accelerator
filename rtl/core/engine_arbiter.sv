// =============================================================================
// File        : rtl/core/engine_arbiter.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Parameterized Engine Arbiter Wrapper (T09).
//               - NUM_CTX == 1 && NUM_ENG == 1: Pure combinational wire
//                 pass-through on command and done channels (zero latency,
//                 zero extra LUT overhead).
//               - NUM_CTX > 1 || NUM_ENG > 1: Non-blocking Out-of-Order (OOO)
//                 round-robin scheduler across NUM_CTX context sequencers and
//                 NUM_ENG stateless engine instances, with per-context
//                 in-flight tracking and lossless done/poly_fail_flag routing.
// =============================================================================

module engine_arbiter #(
  parameter int NUM_CTX                    = mcsa_pkg::NUM_CTX,
  parameter int CTX_W                      = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1,
  parameter int NUM_ENG                    = 1,
  parameter int SIDEBAND_W                 = 16,
  parameter int ALLOW_MULTI_INFLIGHT_CTX   = 1
) (
  input  logic                          clk_sys,
  input  logic                          rst_n,
  input  logic [NUM_CTX-1:0]            soft_reset,

  // Upstream Context Sequencer Command/Done Ports (NUM_CTX contexts)
  input  logic [NUM_CTX-1:0]            ctx_cmd_valid,
  output logic [NUM_CTX-1:0]            ctx_cmd_ready,
  input  logic [NUM_CTX*4-1:0]          ctx_cmd_engine_op,
  input  logic [NUM_CTX*2-1:0]          ctx_cmd_sec_lvl,
  input  logic [NUM_CTX*4-1:0]          ctx_cmd_src_a_bank,
  input  logic [NUM_CTX*6-1:0]          ctx_cmd_src_a_poly,
  input  logic [NUM_CTX*4-1:0]          ctx_cmd_src_b_bank,
  input  logic [NUM_CTX*6-1:0]          ctx_cmd_src_b_poly,
  input  logic [NUM_CTX*4-1:0]          ctx_cmd_dst_bank,
  input  logic [NUM_CTX*6-1:0]          ctx_cmd_dst_poly,
  input  logic [NUM_CTX*SIDEBAND_W-1:0] ctx_cmd_sideband,
  output logic [NUM_CTX-1:0]            ctx_done_valid,
  output logic [NUM_CTX-1:0]            ctx_done_poly_fail,

  // Downstream Stateless Engine Ports (NUM_ENG instances)
  output logic [NUM_ENG-1:0]            eng_cmd_valid,
  input  logic [NUM_ENG-1:0]            eng_cmd_ready,
  output logic [NUM_ENG*CTX_W-1:0]      eng_cmd_ctx_id,
  output logic [NUM_ENG*4-1:0]          eng_cmd_engine_op,
  output logic [NUM_ENG*2-1:0]          eng_cmd_sec_lvl,
  output logic [NUM_ENG*4-1:0]          eng_cmd_src_a_bank,
  output logic [NUM_ENG*6-1:0]          eng_cmd_src_a_poly,
  output logic [NUM_ENG*4-1:0]          eng_cmd_src_b_bank,
  output logic [NUM_ENG*6-1:0]          eng_cmd_src_b_poly,
  output logic [NUM_ENG*4-1:0]          eng_cmd_dst_bank,
  output logic [NUM_ENG*6-1:0]          eng_cmd_dst_poly,
  output logic [NUM_ENG*SIDEBAND_W-1:0] eng_cmd_sideband,
  input  logic [NUM_ENG-1:0]            eng_done_valid,
  input  logic [NUM_ENG*CTX_W-1:0]      eng_done_ctx_id,
  input  logic [NUM_ENG-1:0]            eng_done_poly_fail,

  // Per-Context In-Flight Scoreboard Status
  output logic [NUM_CTX-1:0]            ctx_inflight
);

  generate
    if ((NUM_CTX == 1) && (NUM_ENG == 1)) begin : gen_passthrough
      // -----------------------------------------------------------------------
      // Sprint 1 Wire Pass-Through Mode (NUM_CTX=1, NUM_ENG=1)
      // -----------------------------------------------------------------------
      /* verilator lint_off UNUSED */
      logic _unused_pt;
      assign _unused_pt = &{1'b0, eng_done_ctx_id};
      /* verilator lint_on UNUSED */

      assign eng_cmd_valid[0]      = ctx_cmd_valid[0];
      assign ctx_cmd_ready[0]      = eng_cmd_ready[0];
      assign eng_cmd_ctx_id        = {CTX_W{1'b0}};
      assign eng_cmd_engine_op     = ctx_cmd_engine_op;
      assign eng_cmd_sec_lvl       = ctx_cmd_sec_lvl;
      assign eng_cmd_src_a_bank    = ctx_cmd_src_a_bank;
      assign eng_cmd_src_a_poly    = ctx_cmd_src_a_poly;
      assign eng_cmd_src_b_bank    = ctx_cmd_src_b_bank;
      assign eng_cmd_src_b_poly    = ctx_cmd_src_b_poly;
      assign eng_cmd_dst_bank      = ctx_cmd_dst_bank;
      assign eng_cmd_dst_poly      = ctx_cmd_dst_poly;
      assign eng_cmd_sideband      = ctx_cmd_sideband;
      assign ctx_done_valid[0]     = eng_done_valid[0];
      assign ctx_done_poly_fail[0] = eng_done_poly_fail[0];

      logic pt_inflight_q;
      always_ff @(posedge clk_sys or negedge rst_n) begin
        if (!rst_n) begin
          pt_inflight_q <= 1'b0;
        end else if (soft_reset[0]) begin
          pt_inflight_q <= 1'b0;
        end else begin
          if (ctx_cmd_valid[0] && ctx_cmd_ready[0] && !eng_done_valid[0]) begin
            pt_inflight_q <= 1'b1;
          end else if (eng_done_valid[0] && !(ctx_cmd_valid[0] && ctx_cmd_ready[0])) begin
            pt_inflight_q <= 1'b0;
          end
        end
      end
      assign ctx_inflight[0] = pt_inflight_q;

    end else begin : gen_ooo_scheduler
      // -----------------------------------------------------------------------
      // Multi-Context / Multi-Engine Out-of-Order Round-Robin Scheduler
      // -----------------------------------------------------------------------
      localparam int ENG_W       = (NUM_ENG > 1) ? $clog2(NUM_ENG) : 1;
      localparam int DONE_Q_DEP  = (NUM_ENG > 1) ? (2 * NUM_ENG) : 1;
      localparam int CNT_W       = $clog2(DONE_Q_DEP + 1);

      logic [CTX_W-1:0]  rr_ctx_ptr_q;
      logic [ENG_W-1:0]  rr_eng_ptr_q;

      logic [CNT_W-1:0]  inflight_cnt_q [0:NUM_CTX-1];
      logic [NUM_CTX-1:0] ctx_eligible;

      logic              win_ctx_found;
      logic [CTX_W-1:0]  win_ctx_idx;
      logic              win_eng_found;
      logic [ENG_W-1:0]  win_eng_idx;
      logic              cmd_fire;

      // Per-context eligibility (prevents overflowing done queue / optionally 1-per-ctx)
      always_comb begin
        for (int c = 0; c < NUM_CTX; c++) begin
          ctx_inflight[c] = (inflight_cnt_q[c] != {CNT_W{1'b0}});
          if (ALLOW_MULTI_INFLIGHT_CTX != 0) begin
            ctx_eligible[c] = ctx_cmd_valid[c] &&
                              (int'(inflight_cnt_q[c]) < DONE_Q_DEP);
          end else begin
            ctx_eligible[c] = ctx_cmd_valid[c] && !ctx_inflight[c];
          end
        end
      end

      // Round-robin context & engine selection
      always_comb begin
        win_ctx_found = 1'b0;
        win_ctx_idx   = {CTX_W{1'b0}};
        for (int off = 0; off < NUM_CTX; off++) begin
          logic [CTX_W:0]   sum_c;
          logic [CTX_W-1:0] c_idx;
          sum_c = {1'b0, rr_ctx_ptr_q} + off[CTX_W:0];
          if (sum_c >= NUM_CTX[CTX_W:0]) begin
            /* verilator lint_off WIDTH */
            c_idx = sum_c - NUM_CTX[CTX_W:0];
            /* verilator lint_on WIDTH */
          end else begin
            c_idx = sum_c[CTX_W-1:0];
          end
          if (!win_ctx_found && ctx_eligible[c_idx]) begin
            win_ctx_found = 1'b1;
            win_ctx_idx   = c_idx;
          end
        end

        win_eng_found = 1'b0;
        win_eng_idx   = {ENG_W{1'b0}};
        for (int off = 0; off < NUM_ENG; off++) begin
          logic [ENG_W:0]   sum_e;
          logic [ENG_W-1:0] e_idx;
          sum_e = {1'b0, rr_eng_ptr_q} + off[ENG_W:0];
          if (sum_e >= NUM_ENG[ENG_W:0]) begin
            /* verilator lint_off WIDTH */
            e_idx = sum_e - NUM_ENG[ENG_W:0];
            /* verilator lint_on WIDTH */
          end else begin
            e_idx = sum_e[ENG_W-1:0];
          end
          if (!win_eng_found && eng_cmd_ready[e_idx]) begin
            win_eng_found = 1'b1;
            win_eng_idx   = e_idx;
          end
        end

        cmd_fire = win_ctx_found && win_eng_found;

        for (int c = 0; c < NUM_CTX; c++) begin
          ctx_cmd_ready[c] = cmd_fire && (int'(win_ctx_idx) == c);
        end

        for (int e = 0; e < NUM_ENG; e++) begin
          eng_cmd_valid[e]                            = cmd_fire && (int'(win_eng_idx) == e);
          eng_cmd_ctx_id[e*CTX_W +: CTX_W]            = win_ctx_idx;
          eng_cmd_engine_op[e*4 +: 4]                 = ctx_cmd_engine_op [win_ctx_idx*4 +: 4];
          eng_cmd_sec_lvl[e*2 +: 2]                   = ctx_cmd_sec_lvl   [win_ctx_idx*2 +: 2];
          eng_cmd_src_a_bank[e*4 +: 4]                = ctx_cmd_src_a_bank[win_ctx_idx*4 +: 4];
          eng_cmd_src_a_poly[e*6 +: 6]                = ctx_cmd_src_a_poly[win_ctx_idx*6 +: 6];
          eng_cmd_src_b_bank[e*4 +: 4]                = ctx_cmd_src_b_bank[win_ctx_idx*4 +: 4];
          eng_cmd_src_b_poly[e*6 +: 6]                = ctx_cmd_src_b_poly[win_ctx_idx*6 +: 6];
          eng_cmd_dst_bank[e*4 +: 4]                  = ctx_cmd_dst_bank  [win_ctx_idx*4 +: 4];
          eng_cmd_dst_poly[e*6 +: 6]                  = ctx_cmd_dst_poly  [win_ctx_idx*6 +: 6];
          eng_cmd_sideband[e*SIDEBAND_W +: SIDEBAND_W]= ctx_cmd_sideband  [win_ctx_idx*SIDEBAND_W +: SIDEBAND_W];
        end
      end

      // Done routing: zero-latency for NUM_ENG==1 or single hit; lossless queue for multi-hit
      if (NUM_ENG == 1) begin : gen_done_single_eng
        always_comb begin
          for (int c = 0; c < NUM_CTX; c++) begin
            ctx_done_valid[c]     = eng_done_valid[0] && (int'(eng_done_ctx_id[CTX_W-1:0]) == c);
            ctx_done_poly_fail[c] = ctx_done_valid[c] && eng_done_poly_fail[0];
          end
        end

        always_ff @(posedge clk_sys or negedge rst_n) begin
          if (!rst_n) begin
            rr_ctx_ptr_q <= {CTX_W{1'b0}};
            rr_eng_ptr_q <= {ENG_W{1'b0}};
            for (int c = 0; c < NUM_CTX; c++) begin
              inflight_cnt_q[c] <= {CNT_W{1'b0}};
            end
          end else begin
            if (cmd_fire) begin
              if (int'(win_ctx_idx) == (NUM_CTX - 1)) begin
                rr_ctx_ptr_q <= {CTX_W{1'b0}};
              end else begin
                rr_ctx_ptr_q <= win_ctx_idx + {{(CTX_W-1){1'b0}}, 1'b1};
              end
            end

            for (int c = 0; c < NUM_CTX; c++) begin
              logic inc_c, dec_c;
              inc_c = cmd_fire && (int'(win_ctx_idx) == c);
              dec_c = ctx_done_valid[c];
              if (soft_reset[c]) begin
                inflight_cnt_q[c] <= {CNT_W{1'b0}};
              end else if (inc_c && !dec_c) begin
                inflight_cnt_q[c] <= inflight_cnt_q[c] + {{(CNT_W-1){1'b0}}, 1'b1};
              end else if (!inc_c && dec_c) begin
                inflight_cnt_q[c] <= inflight_cnt_q[c] - {{(CNT_W-1){1'b0}}, 1'b1};
              end
            end
          end
        end

      end else begin : gen_done_multi_eng
        logic [DONE_Q_DEP-1:0] done_q_fail_q [0:NUM_CTX-1];
        logic [CNT_W-1:0]      done_q_cnt_q  [0:NUM_CTX-1];

        logic [ENG_W:0]        c_hit_cnt     [0:NUM_CTX-1];
        logic [NUM_ENG-1:0]    c_hit_fails   [0:NUM_CTX-1];

        always_comb begin
          for (int c = 0; c < NUM_CTX; c++) begin
            int hc;
            hc = 0;
            c_hit_fails[c] = {NUM_ENG{1'b0}};
            for (int e = 0; e < NUM_ENG; e++) begin
              if (eng_done_valid[e] && (int'(eng_done_ctx_id[e*CTX_W +: CTX_W]) == c)) begin
                c_hit_fails[c][hc]  = eng_done_poly_fail[e];
                hc                  = hc + 1;
              end
            end
            c_hit_cnt[c] = hc[ENG_W:0];

            if (done_q_cnt_q[c] != {CNT_W{1'b0}}) begin
              ctx_done_valid[c]     = 1'b1;
              ctx_done_poly_fail[c] = done_q_fail_q[c][0];
            end else if (c_hit_cnt[c] != {(ENG_W+1){1'b0}}) begin
              ctx_done_valid[c]     = 1'b1;
              ctx_done_poly_fail[c] = c_hit_fails[c][0];
            end else begin
              ctx_done_valid[c]     = 1'b0;
              ctx_done_poly_fail[c] = 1'b0;
            end
          end
        end

        always_ff @(posedge clk_sys or negedge rst_n) begin
          if (!rst_n) begin
            rr_ctx_ptr_q <= {CTX_W{1'b0}};
            rr_eng_ptr_q <= {ENG_W{1'b0}};
            for (int c = 0; c < NUM_CTX; c++) begin
              inflight_cnt_q[c] <= {CNT_W{1'b0}};
              done_q_cnt_q[c]   <= {CNT_W{1'b0}};
              done_q_fail_q[c]  <= {DONE_Q_DEP{1'b0}};
            end
          end else begin
            if (cmd_fire) begin
              if (int'(win_ctx_idx) == (NUM_CTX - 1)) begin
                rr_ctx_ptr_q <= {CTX_W{1'b0}};
              end else begin
                rr_ctx_ptr_q <= win_ctx_idx + {{(CTX_W-1){1'b0}}, 1'b1};
              end
              if (int'(win_eng_idx) == (NUM_ENG - 1)) begin
                rr_eng_ptr_q <= {ENG_W{1'b0}};
              end else begin
                rr_eng_ptr_q <= win_eng_idx + {{(ENG_W-1){1'b0}}, 1'b1};
              end
            end

            for (int c = 0; c < NUM_CTX; c++) begin
              logic inc_c, dec_c;
              int   q_base;
              int   push_start;
              int   new_cnt;
              logic [DONE_Q_DEP-1:0] next_fail_q;

              if (soft_reset[c]) begin
                inflight_cnt_q[c] <= {CNT_W{1'b0}};
                done_q_cnt_q[c]   <= {CNT_W{1'b0}};
                done_q_fail_q[c]  <= {DONE_Q_DEP{1'b0}};
              end else begin
                inc_c = cmd_fire && (int'(win_ctx_idx) == c);
                dec_c = ctx_done_valid[c];
                if (inc_c && !dec_c) begin
                  inflight_cnt_q[c] <= inflight_cnt_q[c] + {{(CNT_W-1){1'b0}}, 1'b1};
                end else if (!inc_c && dec_c) begin
                  inflight_cnt_q[c] <= inflight_cnt_q[c] - {{(CNT_W-1){1'b0}}, 1'b1};
                end

                next_fail_q = {DONE_Q_DEP{1'b0}};
                if (done_q_cnt_q[c] != {CNT_W{1'b0}}) begin
                  // Pop index 0 (delivered this cycle) and shift remaining entries down
                  for (int q = 0; q < DONE_Q_DEP - 1; q++) begin
                    if (q < (int'(done_q_cnt_q[c]) - 1)) begin
                      next_fail_q[q] = done_q_fail_q[c][q + 1];
                    end
                  end
                  q_base     = int'(done_q_cnt_q[c]) - 1;
                  push_start = 0;
                end else begin
                  // Index 0 of c_hit_fails was delivered via bypass if hit_cnt >= 1
                  q_base     = 0;
                  push_start = 1;
                end

                new_cnt = q_base;
                for (int k = 0; k < NUM_ENG; k++) begin
                  if ((k >= push_start) && (k < int'(c_hit_cnt[c]))) begin
                    if (new_cnt < DONE_Q_DEP) begin
                      next_fail_q[new_cnt] = c_hit_fails[c][k];
                      new_cnt              = new_cnt + 1;
                    end
                  end
                end

                done_q_fail_q[c] <= next_fail_q;
                done_q_cnt_q[c]  <= new_cnt[CNT_W-1:0];
              end
            end
          end
        end
      end
    end
  endgenerate

endmodule : engine_arbiter
