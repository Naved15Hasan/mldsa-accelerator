// =============================================================================
// File        : rtl/hash/hash_keccak0.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Keccak-0 Subsystem integrating 1x keccak_f1600 + keccak_sponge
//               shared non-preemptively between:
//                 1. mu_gen (64-bit AXI-Stream Mu-Gen + ExternalMu bypass)
//                 2. rej_ntt_poly (FIPS 204 Algorithm 30 RejNTTPoly)
//               - Pure stateless datapath (carries ctx_id per SSOT Sec 4).
//               - 0 DSP48E1, 0 BRAM36.
// =============================================================================

module hash_keccak0 #(
  parameter int         CTX_W        = mcsa_pkg::CTX_W,
  parameter int         WORD_W       = mcsa_pkg::WORD_W,
  parameter logic [5:0] META_TR_POLY = 6'd2,
  parameter logic [5:0] META_MU_POLY = 6'd3,
  // S2_12: contexts in mem_slice_vld (NUM_CTX >= 2: registered per-context 4-bit
  // slice valid groups, mem_slice_vld[c*4 +: 4] = slice valid & (mem_ctx_id == c))
  parameter int         SLV_CTX      = 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,
  input  logic                soft_reset,

  // 64-bit AXI-Stream Message Front-End for Mu-Gen (axi4s_msg_if-compatible)
  input  logic [63:0]         s_axis_tdata,
  input  logic [7:0]          s_axis_tkeep,
  input  logic                s_axis_tvalid,
  output logic                s_axis_tready,
  input  logic                s_axis_tlast,
  input  logic [CTX_W-1:0]    s_axis_ctx_id,
  input  logic                s_axis_ext_mu_mode,
  input  logic [7:0]          s_axis_ctx_len,
  output logic                mu_done,
  output logic [CTX_W-1:0]    mu_done_ctx_id,

  // Compute Command / Done Bus for RejNTTPoly (exec_cmd_if-compatible + nonce)
  input  logic                cmd_valid,
  output logic                cmd_ready,
  input  logic [CTX_W-1:0]    cmd_ctx_id,
  input  logic [3:0]          cmd_engine_op,
  input  logic [1:0]          cmd_sec_lvl,
  input  logic [3:0]          cmd_src_a_bank,
  input  logic [5:0]          cmd_src_a_poly,
  input  logic [3:0]          cmd_src_b_bank,
  input  logic [5:0]          cmd_src_b_poly,
  input  logic [3:0]          cmd_dst_bank,
  input  logic [5:0]          cmd_dst_poly,
  input  logic [15:0]         cmd_nonce,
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
  output logic [SLV_CTX*4-1:0] mem_slice_vld,

  // Status
  output logic                mu_busy,
  output logic                rej_busy,
  output logic                k0_busy
);

  // Sponge wires
  logic        sp_start;
  logic        sp_mode_shake256;
  logic        sp_in_valid;
  logic        sp_in_ready;
  logic [63:0] sp_in_data;
  logic [7:0]  sp_in_keep;
  logic        sp_in_last;
  logic        sp_out_valid;
  logic        sp_out_ready;
  logic [63:0] sp_out_data;
  logic        sp_busy;

  /* verilator lint_off UNUSED */
  logic _unused_mu_wdata_hi;
  assign _unused_mu_wdata_hi = &{1'b0, sp_busy, mu_mem_wdata[WORD_W-1:64],
                                 mu_mem_req_valid, rej_mem_req_valid, rej_mem_slice_vld};
  /* verilator lint_on UNUSED */

  // Mu-Gen internal wires
  logic                mu_axis_tvalid;
  logic                mu_axis_tready;
  logic                mu_mem_req_valid;
  logic                mu_nxt_mem_req_valid;
  logic [CTX_W-1:0]    mu_nxt_mem_ctx_id;
  logic                mu_mem_we;
  logic [CTX_W-1:0]    mu_mem_ctx_id;
  logic [3:0]          mu_mem_bank_id;
  logic [5:0]          mu_mem_poly_idx;
  logic [4:0]          mu_mem_word_idx;
  logic [WORD_W-1:0]   mu_mem_wdata;
  logic                mu_sp_start;
  /* verilator lint_off UNUSED */
  logic                mu_sp_mode_shake256;
  /* verilator lint_on UNUSED */
  logic                mu_sp_in_valid;
  logic [63:0]         mu_sp_in_data;
  logic [7:0]          mu_sp_in_keep;
  logic                mu_sp_in_last;
  logic                mu_sp_out_ready;

  // RejNTTPoly internal wires
  logic                rej_cmd_valid;
  logic                rej_cmd_ready;
  logic                rej_mem_req_valid;
  logic                rej_mem_we;
  logic [CTX_W-1:0]    rej_mem_ctx_id;
  logic [3:0]          rej_mem_bank_id;
  logic [5:0]          rej_mem_poly_idx;
  logic [4:0]          rej_mem_word_idx;
  logic [WORD_W-1:0]   rej_mem_wdata;
  logic                rej_sp_start;
  /* verilator lint_off UNUSED */
  logic                rej_sp_mode_shake256;
  /* verilator lint_on UNUSED */
  logic                rej_sp_in_valid;
  logic [63:0]         rej_sp_in_data;
  logic [7:0]          rej_sp_in_keep;
  logic                rej_sp_in_last;
  logic                rej_sp_out_ready;
  logic [3:0]          rej_mem_slice_vld;
  logic                rej_nxt_mem_req_valid;
  logic [3:0]          rej_nxt_mem_slice_vld;
  logic [CTX_W-1:0]    rej_nxt_mem_ctx_id;

  // Non-preemptive arbitration (Mu-Gen prioritized on simultaneous idle arrival)
  assign mu_axis_tvalid = (!rej_busy) ? s_axis_tvalid : 1'b0;
  assign s_axis_tready  = (!rej_busy) ? mu_axis_tready : 1'b0;

  assign rej_cmd_valid  = (!mu_busy && !s_axis_tvalid) ? cmd_valid : 1'b0;
  assign cmd_ready      = (!mu_busy && !s_axis_tvalid) ? rej_cmd_ready : 1'b0;

  assign k0_busy        = mu_busy | rej_busy;

  // Sponge mux (sp_start needs zero busy qualification because *_sp_start are registered 1-cycle pulses)
  assign sp_start         = mu_sp_start | rej_sp_start;
  assign sp_mode_shake256 = mu_busy;
  assign sp_in_valid      = mu_busy ? mu_sp_in_valid      : (rej_busy ? rej_sp_in_valid      : 1'b0);
  assign sp_in_data       = mu_busy ? mu_sp_in_data       : (rej_busy ? rej_sp_in_data       : 64'd0);
  assign sp_in_keep       = mu_busy ? mu_sp_in_keep       : (rej_busy ? rej_sp_in_keep       : 8'h00);
  assign sp_in_last       = mu_busy ? mu_sp_in_last       : (rej_busy ? rej_sp_in_last       : 1'b0);
  assign sp_out_ready     = mu_busy ? mu_sp_out_ready     : (rej_busy ? rej_sp_out_ready     : 1'b0);

  // Dedicated replicated active-source selector FFs so mem_req_valid (mu_buf_vld_q)
  // keeps fanout ~1 instead of driving 184-bit muxes into mem_pool.
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic mu_sel_ctrl_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic mu_sel_bank_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic mu_sel_wlo_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no" *)
`endif
  logic mu_sel_whi_q;

`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic       mem_req_vld_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0] mem_slice_vld_q;

  always_ff @(posedge clk_sys) begin
    if (!rst_n || soft_reset) begin
      mu_sel_ctrl_q   <= 1'b0;
      mu_sel_bank_q   <= 1'b0;
      mu_sel_wlo_q    <= 1'b0;
      mu_sel_whi_q    <= 1'b0;
      mem_req_vld_q   <= 1'b0;
      mem_slice_vld_q <= 4'd0;
    end else begin
      if (!mem_req_vld_q || mem_req_ready) begin
        mem_req_vld_q        <= mu_nxt_mem_req_valid | rej_nxt_mem_req_valid;
        mem_slice_vld_q[2:0] <= rej_nxt_mem_slice_vld[2:0];
        mem_slice_vld_q[3]   <= mu_nxt_mem_req_valid | rej_nxt_mem_slice_vld[3];
      end
      if (mu_axis_tvalid && !mu_busy) begin
        mu_sel_ctrl_q <= 1'b1;
        mu_sel_bank_q <= 1'b1;
        mu_sel_wlo_q  <= 1'b1;
        mu_sel_whi_q  <= 1'b1;
      end else if (mu_done) begin
        mu_sel_ctrl_q <= 1'b0;
        mu_sel_bank_q <= 1'b0;
        mu_sel_wlo_q  <= 1'b0;
        mu_sel_whi_q  <= 1'b0;
      end
    end
  end

  // Memory mux (req_valid & slice_vld use direct output FFs; metadata/wdata use balanced active-source FFs)
  assign mem_req_valid            = mem_req_vld_q;

  // S2_12: per-(context, slice) registered request valids (SLV_CTX >= 2): an exact
  // product register of mem_slice_vld_q's and mem_ctx_id's next-state values
  // (mem_ctx_id = mu_sel_ctrl_q ? mu ctx_id_q : rej ctx_id_q), so
  // mem_slice_vld[c*4 +: 4] == mem_slice_vld_q & (mem_ctx_id == c) every cycle.
  generate
    if (SLV_CTX == 1) begin : gen_slv_1ctx
      assign mem_slice_vld = mem_slice_vld_q;
      /* verilator lint_off UNUSED */
      logic _unused_nxt_ctx;
      assign _unused_nxt_ctx = ^{mu_nxt_mem_ctx_id, rej_nxt_mem_ctx_id};
      /* verilator lint_on UNUSED */
    end else begin : gen_slv_nctx
`ifdef SYNTHESIS
      (* max_fanout = 8 *)
`endif
      logic [SLV_CTX*4-1:0] mem_cslice_q;
      logic                 mu_sel_nxt;
      logic [CTX_W-1:0]     ctx_nxt;
      logic [3:0]           slv_nxt;
      always_comb begin
        if (mu_axis_tvalid && !mu_busy) begin
          mu_sel_nxt = 1'b1;
        end else if (mu_done) begin
          mu_sel_nxt = 1'b0;
        end else begin
          mu_sel_nxt = mu_sel_ctrl_q;
        end
        ctx_nxt = mu_sel_nxt ? mu_nxt_mem_ctx_id : rej_nxt_mem_ctx_id;
        if (!mem_req_vld_q || mem_req_ready) begin
          slv_nxt = {mu_nxt_mem_req_valid | rej_nxt_mem_slice_vld[3], rej_nxt_mem_slice_vld[2:0]};
        end else begin
          slv_nxt = mem_slice_vld_q;
        end
      end
      always_ff @(posedge clk_sys) begin
        if (!rst_n || soft_reset) begin
          mem_cslice_q <= '0;
        end else begin
          for (int c = 0; c < SLV_CTX; c++) begin
            mem_cslice_q[c*4 +: 4] <= (int'(ctx_nxt) == c) ? slv_nxt : 4'd0;
          end
        end
      end
      assign mem_slice_vld = mem_cslice_q;
`ifndef SYNTHESIS
      always_ff @(posedge clk_sys) begin
        if (rst_n) begin
          for (int c = 0; c < SLV_CTX; c++) begin
            if (mem_cslice_q[c*4 +: 4] != ((int'(mem_ctx_id) == c) ? mem_slice_vld_q : 4'd0)) begin
              $fatal(1, "hash_keccak0: per-context slice valid diverged (ctx %0d)", c);
            end
          end
        end
      end
`endif
    end
  endgenerate
  assign mem_we                   = mu_sel_ctrl_q ? mu_mem_we       : rej_mem_we;
  assign mem_ctx_id               = mu_sel_ctrl_q ? mu_mem_ctx_id   : rej_mem_ctx_id;
  assign mem_bank_id              = mu_sel_bank_q ? mu_mem_bank_id  : rej_mem_bank_id;
  assign mem_poly_idx             = mu_sel_ctrl_q ? mu_mem_poly_idx : rej_mem_poly_idx;
  assign mem_word_idx             = mu_sel_ctrl_q ? mu_mem_word_idx : rej_mem_word_idx;
  assign mem_wdata[63:0]          = mu_sel_wlo_q  ? mu_mem_wdata[63:0]      : rej_mem_wdata[63:0];
  assign mem_wdata[WORD_W-1:64]   = mu_sel_whi_q  ? {(WORD_W-64){1'b0}}     : rej_mem_wdata[WORD_W-1:64];

  keccak_sponge #(
    .CONTIGUOUS_KEEP (1'b0),
    .RATE_LANES      (21)
  ) u_k0_sponge (
    .clk_sys       (clk_sys),
    .rst_n         (rst_n),
    .soft_reset    (soft_reset),
    .start         (sp_start),
    .mode_shake256 (sp_mode_shake256),
    .in_valid      (sp_in_valid),
    .in_ready      (sp_in_ready),
    .in_data       (sp_in_data),
    .in_keep       (sp_in_keep),
    .in_last       (sp_in_last),
    .out_valid     (sp_out_valid),
    .out_ready     (sp_out_ready),
    .out_data      (sp_out_data),
    .busy          (sp_busy)
  );

  mu_gen #(
    .CTX_W        (CTX_W),
    .WORD_W       (WORD_W),
    .META_TR_POLY (META_TR_POLY),
    .META_MU_POLY (META_MU_POLY)
  ) u_mu_gen (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         (soft_reset),
    .s_axis_tdata       (s_axis_tdata),
    .s_axis_tkeep       (s_axis_tkeep),
    .s_axis_tvalid      (mu_axis_tvalid),
    .s_axis_tready      (mu_axis_tready),
    .s_axis_tlast       (s_axis_tlast),
    .s_axis_ctx_id      (s_axis_ctx_id),
    .s_axis_ext_mu_mode (s_axis_ext_mu_mode),
    .s_axis_ctx_len     (s_axis_ctx_len),
    .mu_done            (mu_done),
    .done_ctx_id        (mu_done_ctx_id),
    .mem_req_valid      (mu_mem_req_valid),
    .mem_req_ready      (mu_busy && mem_req_ready),
    .mem_we             (mu_mem_we),
    .mem_ctx_id         (mu_mem_ctx_id),
    .mem_bank_id        (mu_mem_bank_id),
    .mem_poly_idx       (mu_mem_poly_idx),
    .mem_word_idx       (mu_mem_word_idx),
    .mem_wdata          (mu_mem_wdata),
    .mem_rdata          (mem_rdata),
    .mem_rvalid         (mu_busy && mem_rvalid),
    .nxt_mem_req_valid  (mu_nxt_mem_req_valid),
    .nxt_mem_ctx_id     (mu_nxt_mem_ctx_id),
    .sp_start           (mu_sp_start),
    .sp_mode_shake256   (mu_sp_mode_shake256),
    .sp_in_valid        (mu_sp_in_valid),
    .sp_in_ready        (mu_busy && sp_in_ready),
    .sp_in_data         (mu_sp_in_data),
    .sp_in_keep         (mu_sp_in_keep),
    .sp_in_last         (mu_sp_in_last),
    .sp_out_valid       (mu_busy && sp_out_valid),
    .sp_out_ready       (mu_sp_out_ready),
    .sp_out_data        (sp_out_data),
    .mu_busy            (mu_busy)
  );

  rej_ntt_poly #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W)
  ) u_rej_ntt_poly (
    .clk_sys          (clk_sys),
    .rst_n            (rst_n),
    .soft_reset       (soft_reset),
    .cmd_valid        (rej_cmd_valid),
    .cmd_ready        (rej_cmd_ready),
    .cmd_ctx_id       (cmd_ctx_id),
    .cmd_engine_op    (cmd_engine_op),
    .cmd_sec_lvl      (cmd_sec_lvl),
    .cmd_src_a_bank   (cmd_src_a_bank),
    .cmd_src_a_poly   (cmd_src_a_poly),
    .cmd_src_b_bank   (cmd_src_b_bank),
    .cmd_src_b_poly   (cmd_src_b_poly),
    .cmd_dst_bank     (cmd_dst_bank),
    .cmd_dst_poly     (cmd_dst_poly),
    .cmd_nonce        (cmd_nonce),
    .done_valid       (done_valid),
    .done_ctx_id      (done_ctx_id),
    .poly_fail_flag   (poly_fail_flag),
    .mem_req_valid    (rej_mem_req_valid),
    .mem_req_ready    (rej_busy && mem_req_ready),
    .mem_we           (rej_mem_we),
    .mem_ctx_id       (rej_mem_ctx_id),
    .mem_bank_id      (rej_mem_bank_id),
    .mem_poly_idx     (rej_mem_poly_idx),
    .mem_word_idx     (rej_mem_word_idx),
    .mem_wdata        (rej_mem_wdata),
    .mem_rdata        (mem_rdata),
    .mem_rvalid       (rej_busy && mem_rvalid),
    .mem_slice_vld    (rej_mem_slice_vld),
    .nxt_mem_req_valid(rej_nxt_mem_req_valid),
    .nxt_mem_slice_vld(rej_nxt_mem_slice_vld),
    .nxt_mem_ctx_id   (rej_nxt_mem_ctx_id),
    .sp_start         (rej_sp_start),
    .sp_mode_shake256 (rej_sp_mode_shake256),
    .sp_in_valid      (rej_sp_in_valid),
    .sp_in_ready      (rej_busy && sp_in_ready),
    .sp_in_data       (rej_sp_in_data),
    .sp_in_keep       (rej_sp_in_keep),
    .sp_in_last       (rej_sp_in_last),
    .sp_out_valid     (rej_busy && sp_out_valid),
    .sp_out_ready     (rej_sp_out_ready),
    .sp_out_data      (sp_out_data),
    .rej_busy         (rej_busy)
  );

endmodule : hash_keccak0
