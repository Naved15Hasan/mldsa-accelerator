// =============================================================================
// File        : rtl/top/mcsa_nexys_top.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Digilent Nexys A7-100T Top-Level (100 MHz -> 150 MHz clk_sys,
//               3 Mbps UART-AXI, CSR/HPM, Burst Gen, Host MMIO, and full
//               integrated mcsa_core).
//               S2_12 (Action Plan Rank 4.3) NUM_CTX >= 2 bring-up:
//                 - One mcsa_csr_hpm + burst_gen bank per context: context c's
//                   CSR/HPM map sits at 0x0000 + 0x100*c (bank 0 also absorbs
//                   every other non-MMIO address, so unmapped CSR accesses
//                   still SLVERR exactly as with NUM_CTX=1).
//                 - Host MMIO context window at 0x1000 + 0x100*c selects the
//                   ctx_id of every host memory / Mu-Gen / packer / aux / K1
//                   command (see mcsa_host_mmio.sv).
//                 - CTRL[1] soft_reset in any bank resets every context (the
//                   datapath engines are shared, so a per-context engine
//                   squash would strand the other context's in-flight ops).
//               vivado/build_bitstream.tcl builds NUM_CTX=2 (MCSA_NUM_CTX env).
// =============================================================================

module mcsa_nexys_top #(
  parameter int CLK_FREQ_HZ = 150_000_000,
  parameter int BAUD_RATE   = 3_000_000,
  parameter int NUM_CTX     = 1
) (
  input  logic       clk_100m,
  input  logic       rst_n,
  input  logic       uart_rx,
  output logic       uart_tx,
  output logic [3:0] led
);

  import mcsa_pkg::*;

  localparam int TOP_CTX_W = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1;

  logic clk_sys;
  logic sys_rst_n;
  // Per-block registered synchronous reset copies (one extra pipeline stage after
  // the 2-FF synchronizer) keep every reset net local to its consumer block so the
  // placer never replicates a design-wide reset net across control sets.
  logic rst_uart_n, rst_csr_n, rst_burst_n, rst_mmio_n, rst_core_n;

`ifdef SYNTHESIS
  logic clk_150m_unbuf;
  logic clk_fb;
  logic mmcm_locked;
  logic rst_sync1, rst_sync2;

  MMCME2_BASE #(
    .BANDWIDTH          ("OPTIMIZED"),
    .CLKFBOUT_MULT_F    (12.0),
    .CLKFBOUT_PHASE     (0.0),
    .CLKIN1_PERIOD      (10.0),
    .CLKOUT0_DIVIDE_F   (8.0),
    .CLKOUT0_DUTY_CYCLE (0.5),
    .CLKOUT0_PHASE      (0.0),
    .DIVCLK_DIVIDE      (1),
    .REF_JITTER1        (0.010),
    .STARTUP_WAIT       ("FALSE")
  ) u_mmcm (
    .CLKOUT0  (clk_150m_unbuf),
    .CLKFBOUT (clk_fb),
    .LOCKED   (mmcm_locked),
    .CLKIN1   (clk_100m),
    .PWRDWN   (1'b0),
    .RST      (~rst_n),
    .CLKFBIN  (clk_fb)
  );

  BUFG u_bufg_sys (
    .I (clk_150m_unbuf),
    .O (clk_sys)
  );

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      rst_sync1 <= 1'b0;
      rst_sync2 <= 1'b0;
    end else if (!mmcm_locked) begin
      rst_sync1 <= 1'b0;
      rst_sync2 <= 1'b0;
    end else begin
      rst_sync1 <= 1'b1;
      rst_sync2 <= rst_sync1;
    end
  end
  assign sys_rst_n = rst_sync2;

  (* equivalent_register_removal = "no" *) logic rst_uart_n_q;
  (* equivalent_register_removal = "no" *) logic rst_csr_n_q;
  (* equivalent_register_removal = "no" *) logic rst_burst_n_q;
  (* equivalent_register_removal = "no" *) logic rst_mmio_n_q;
  (* equivalent_register_removal = "no" *) logic rst_core_n_q;
  always_ff @(posedge clk_sys) begin
    rst_uart_n_q  <= sys_rst_n;
    rst_csr_n_q   <= sys_rst_n;
    rst_burst_n_q <= sys_rst_n;
    rst_mmio_n_q  <= sys_rst_n;
    rst_core_n_q  <= sys_rst_n;
  end
  assign rst_uart_n  = rst_uart_n_q;
  assign rst_csr_n   = rst_csr_n_q;
  assign rst_burst_n = rst_burst_n_q;
  assign rst_mmio_n  = rst_mmio_n_q;
  assign rst_core_n  = rst_core_n_q;
`else
  assign clk_sys     = clk_100m;
  assign sys_rst_n   = rst_n;
  assign rst_uart_n  = sys_rst_n;
  assign rst_csr_n   = sys_rst_n;
  assign rst_burst_n = sys_rst_n;
  assign rst_mmio_n  = sys_rst_n;
  assign rst_core_n  = sys_rst_n;
`endif

  // ---------------------------------------------------------------------------
  // UART-AXI4-Lite Master & 1-to-2 Slave Decode (0x0xxx: CSR, 0x1xxx: MMIO)
  // ---------------------------------------------------------------------------
  logic [15:0] axi_awaddr;
  logic        axi_awvalid, axi_awready;
  logic [31:0] axi_wdata;
  logic [3:0]  axi_wstrb;
  logic        axi_wvalid, axi_wready;
  logic [1:0]  axi_bresp;
  logic        axi_bvalid, axi_bready;
  logic [15:0] axi_araddr;
  logic        axi_arvalid, axi_arready;
  logic [31:0] axi_rdata;
  logic [1:0]  axi_rresp;
  logic        axi_rvalid, axi_rready;

  // Per-context CSR/HPM bank AXI4-Lite slave ports
  logic [NUM_CTX-1:0]    csr_awvalid, csr_awready, csr_wvalid, csr_wready;
  logic [NUM_CTX*2-1:0]  csr_bresp;
  logic [NUM_CTX-1:0]    csr_bvalid;
  logic [NUM_CTX-1:0]    csr_arvalid, csr_arready;
  logic [NUM_CTX*32-1:0] csr_rdata;
  logic [NUM_CTX*2-1:0]  csr_rresp;
  logic [NUM_CTX-1:0]    csr_rvalid;
  logic [NUM_CTX*16-1:0] csr_awaddr, csr_araddr;

  logic        mmio_awvalid, mmio_awready, mmio_wvalid, mmio_wready;
  logic [1:0]  mmio_bresp;
  logic        mmio_bvalid;
  logic        mmio_arvalid, mmio_arready;
  logic [31:0] mmio_rdata;
  logic [1:0]  mmio_rresp;
  logic        mmio_rvalid;

  wire wr_sel_mmio = (axi_awaddr[15:12] == 4'h1);
  wire rd_sel_mmio = (axi_araddr[15:12] == 4'h1);

  // CSR bank of a non-MMIO address: 0x0c00..0x0cFF -> context c (c < NUM_CTX);
  // everything else -> bank 0 (full-address decode there -> SLVERR as before).
  function automatic int csr_bank(input logic [7:0] a_hi);
    if (NUM_CTX <= 1) return 0;
    if ((a_hi[7:4] == 4'h0) && (int'(a_hi[3:0]) < NUM_CTX)) return int'(a_hi[3:0]);
    return 0;
  endfunction
  wire [3:0] wr_csr_bank = 4'(csr_bank(axi_awaddr[15:8]));
  wire [3:0] rd_csr_bank = 4'(csr_bank(axi_araddr[15:8]));

  always_comb begin
    axi_awready = mmio_awready;
    axi_wready  = mmio_wready;
    axi_arready = mmio_arready;
    for (int c = 0; c < NUM_CTX; c++) begin
      csr_awvalid[c] = axi_awvalid && !wr_sel_mmio && (int'(wr_csr_bank) == c);
      csr_wvalid[c]  = axi_wvalid  && !wr_sel_mmio && (int'(wr_csr_bank) == c);
      csr_arvalid[c] = axi_arvalid && !rd_sel_mmio && (int'(rd_csr_bank) == c);
      // Bank c >= 1 sees its window rebased to 0x00xx; bank 0 keeps the full address
      csr_awaddr[c*16 +: 16] = (c == 0) ? axi_awaddr : {axi_awaddr[15:12], 4'h0, axi_awaddr[7:0]};
      csr_araddr[c*16 +: 16] = (c == 0) ? axi_araddr : {axi_araddr[15:12], 4'h0, axi_araddr[7:0]};
      if (!wr_sel_mmio && (int'(wr_csr_bank) == c)) begin
        axi_awready = csr_awready[c];
        axi_wready  = csr_wready[c];
      end
      if (!rd_sel_mmio && (int'(rd_csr_bank) == c)) begin
        axi_arready = csr_arready[c];
      end
    end
  end

  assign mmio_awvalid = axi_awvalid &&  wr_sel_mmio;
  assign mmio_wvalid  = axi_wvalid  &&  wr_sel_mmio;
  assign mmio_arvalid = axi_arvalid &&  rd_sel_mmio;

  // Responses: the UART bridge has one transaction in flight, so at most one
  // slave answers at a time.
  always_comb begin
    axi_bvalid = mmio_bvalid || (|csr_bvalid);
    axi_bresp  = csr_bresp[1:0];
    axi_rvalid = mmio_rvalid || (|csr_rvalid);
    axi_rdata  = csr_rdata[31:0];
    axi_rresp  = csr_rresp[1:0];
    for (int c = NUM_CTX - 1; c >= 1; c--) begin
      if (csr_bvalid[c]) axi_bresp = csr_bresp[c*2 +: 2];
      if (csr_rvalid[c]) begin
        axi_rdata = csr_rdata[c*32 +: 32];
        axi_rresp = csr_rresp[c*2 +: 2];
      end
    end
    if (mmio_bvalid) axi_bresp = mmio_bresp;
    if (mmio_rvalid) begin
      axi_rdata = mmio_rdata;
      axi_rresp = mmio_rresp;
    end
  end

  uart_axi_bridge #(
    .CLK_FREQ_HZ (CLK_FREQ_HZ),
    .BAUD_RATE   (BAUD_RATE)
  ) u_uart_axi_bridge (
    .clk_sys       (clk_sys),
    .rst_n         (rst_uart_n),
    .uart_rx       (uart_rx),
    .uart_tx       (uart_tx),
    .m_axi_awaddr  (axi_awaddr),
    .m_axi_awvalid (axi_awvalid),
    .m_axi_awready (axi_awready),
    .m_axi_wdata   (axi_wdata),
    .m_axi_wstrb   (axi_wstrb),
    .m_axi_wvalid  (axi_wvalid),
    .m_axi_wready  (axi_wready),
    .m_axi_bresp   (axi_bresp),
    .m_axi_bvalid  (axi_bvalid),
    .m_axi_bready  (axi_bready),
    .m_axi_araddr  (axi_araddr),
    .m_axi_arvalid (axi_arvalid),
    .m_axi_arready (axi_arready),
    .m_axi_rdata   (axi_rdata),
    .m_axi_rresp   (axi_rresp),
    .m_axi_rvalid  (axi_rvalid),
    .m_axi_rready  (axi_rready)
  );

  // ---------------------------------------------------------------------------
  // Per-Context CSR/HPM + Mode 2 Burst Generator Banks
  // ---------------------------------------------------------------------------
  logic [NUM_CTX-1:0]    sys_busy;
  logic [NUM_CTX-1:0]    burst_mode_en;
  logic [NUM_CTX-1:0]    start_job_pulse;
  logic [NUM_CTX-1:0]    soft_reset_pulse;
  logic [NUM_CTX*32-1:0] burst_cnt;
  logic [NUM_CTX-1:0]    sys_done_pulse;
  logic [NUM_CTX*32-1:0] burst_done_cnt;
  logic [NUM_CTX*32-1:0] burst_valid_cnt;

  logic [NUM_CTX-1:0]    core_job_valid;
  logic [NUM_CTX-1:0]    core_job_ready;
  logic [NUM_CTX*2-1:0]  core_job_op;
  logic [NUM_CTX*2-1:0]  core_job_lvl;
  logic [NUM_CTX-1:0]    core_job_hedged;
  logic [NUM_CTX-1:0]    core_job_ext_mu;
  logic [NUM_CTX-1:0]    core_job_done;
  logic [NUM_CTX-1:0]    core_verify_valid;
  logic [NUM_CTX-1:0]    core_cache_hit;
  logic [NUM_CTX*16-1:0] core_final_kappa;
  logic [NUM_CTX-1:0]    core_spec_hit_pulse;
  logic [NUM_CTX-1:0]    core_rho_tag_valid;
  logic        core_ntt_busy;
  logic        core_pwm_busy;
  logic        core_k0_busy;
  logic        core_k1_busy;
  logic        core_aux_busy;
  logic        core_packer_busy;

  // CTRL[1] from any bank resets every context (shared engines)
  wire soft_reset_any = |soft_reset_pulse;

  genvar gb;
  generate
    for (gb = 0; gb < NUM_CTX; gb++) begin : gen_ctx_bank
      mcsa_csr_hpm u_csr_hpm (
        .clk_sys          (clk_sys),
        .rst_n            (rst_csr_n),
        .s_axi_awaddr     (csr_awaddr[gb*16 +: 16]),
        .s_axi_awvalid    (csr_awvalid[gb]),
        .s_axi_awready    (csr_awready[gb]),
        .s_axi_wdata      (axi_wdata),
        .s_axi_wstrb      (axi_wstrb),
        .s_axi_wvalid     (csr_wvalid[gb]),
        .s_axi_wready     (csr_wready[gb]),
        .s_axi_bresp      (csr_bresp[gb*2 +: 2]),
        .s_axi_bvalid     (csr_bvalid[gb]),
        .s_axi_bready     (axi_bready),
        .s_axi_araddr     (csr_araddr[gb*16 +: 16]),
        .s_axi_arvalid    (csr_arvalid[gb]),
        .s_axi_arready    (csr_arready[gb]),
        .s_axi_rdata      (csr_rdata[gb*32 +: 32]),
        .s_axi_rresp      (csr_rresp[gb*2 +: 2]),
        .s_axi_rvalid     (csr_rvalid[gb]),
        .s_axi_rready     (axi_rready),
        .start_job_pulse  (start_job_pulse[gb]),
        .soft_reset_pulse (soft_reset_pulse[gb]),
        .burst_mode_en    (burst_mode_en[gb]),
        .job_op           (core_job_op[gb*2 +: 2]),
        .job_lvl          (core_job_lvl[gb*2 +: 2]),
        .job_hedged       (core_job_hedged[gb]),
        .job_ext_mu       (core_job_ext_mu[gb]),
        .burst_cnt        (burst_cnt[gb*32 +: 32]),
        .sys_busy         (sys_busy[gb]),
        .sys_done_pulse   (sys_done_pulse[gb]),
        .verify_valid     (core_verify_valid[gb]),
        .cache_hit        (core_cache_hit[gb]),
        .final_kappa      (core_final_kappa[gb*16 +: 16]),
        .burst_done_cnt   (burst_done_cnt[gb*32 +: 32]),
        .burst_valid_cnt  (burst_valid_cnt[gb*32 +: 32]),
        .hpm_active       (sys_busy[gb]),
        .ntt_busy         (core_ntt_busy),
        .pwm_busy         (core_pwm_busy),
        .spec_hit_pulse   (core_spec_hit_pulse[gb])
      );

      burst_gen u_burst_gen (
        .clk_sys          (clk_sys),
        .rst_n            (rst_burst_n),
        .start_job_pulse  (start_job_pulse[gb]),
        .soft_reset_pulse (soft_reset_any),
        .burst_mode_en    (burst_mode_en[gb]),
        .burst_cnt        (burst_cnt[gb*32 +: 32]),
        .sys_busy         (sys_busy[gb]),
        .sys_done_pulse   (sys_done_pulse[gb]),
        .burst_done_cnt   (burst_done_cnt[gb*32 +: 32]),
        .burst_valid_cnt  (burst_valid_cnt[gb*32 +: 32]),
        .core_job_valid   (core_job_valid[gb]),
        .core_job_ready   (core_job_ready[gb]),
        .core_job_done    (core_job_done[gb]),
        .core_verify_valid(core_verify_valid[gb])
      );
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // Host MMIO Bridge (0x1000..0x10AF) <-> mcsa_core Host Ports
  // ---------------------------------------------------------------------------
  logic              host_mem_req_valid, host_mem_req_ready, host_mem_we;
  logic [TOP_CTX_W-1:0] host_mem_ctx_id;
  logic [3:0]        host_mem_bank_id;
  logic [5:0]        host_mem_poly_idx;
  logic [4:0]        host_mem_word_idx;
  logic [WORD_W-1:0] host_mem_wdata, host_mem_rdata;
  logic              host_mem_rvalid;
  logic [((NUM_CTX > 1) ? NUM_CTX : 1)*4-1:0] host_mem_slice_vld;

  logic [63:0]       s_axis_tdata;
  logic [7:0]        s_axis_tkeep;
  logic              s_axis_tvalid, s_axis_tready, s_axis_tlast;
  logic [TOP_CTX_W-1:0] s_axis_ctx_id;
  logic              s_axis_ext_mu_mode;
  logic [7:0]        s_axis_ctx_len;
  logic              mu_done;
  logic [TOP_CTX_W-1:0] mu_done_ctx_id;

  logic              pack_cmd_valid, pack_cmd_ready;
  logic [TOP_CTX_W-1:0] pack_cmd_ctx_id;
  logic [3:0]        pack_cmd_engine_op;
  logic [2:0]        pack_cmd_width_mode;
  logic [1:0]        pack_cmd_sec_lvl;
  logic [3:0]        pack_cmd_src_a_bank, pack_cmd_dst_bank;
  logic [5:0]        pack_cmd_src_a_poly, pack_cmd_dst_poly;
  logic              pack_done_valid, pack_poly_fail_flag;
  logic [TOP_CTX_W-1:0] pack_done_ctx_id;
  logic              pack_out_tvalid, pack_out_tready, pack_out_tlast;
  logic [63:0]       pack_out_tdata;
  logic              pack_in_tvalid, pack_in_tready, pack_in_tlast;
  logic [63:0]       pack_in_tdata;

  logic              aux_out_tvalid, aux_out_tready, aux_out_tlast;
  logic [63:0]       aux_out_tdata;
  logic [TOP_CTX_W-1:0] aux_out_ctx_id; // HINT_PACK stream context -> per-ctx MMIO hint FIFO
  logic              aux_in_tvalid, aux_in_tready, aux_in_tlast;
  logic [63:0]       aux_in_tdata;
  logic [8:0]        aux_hint_weight;

  logic              host_aux_cmd_valid, host_aux_cmd_ready;
  logic [TOP_CTX_W-1:0] host_aux_cmd_ctx_id;
  logic [3:0]        host_aux_cmd_op;
  logic [1:0]        host_aux_cmd_lvl;
  logic [3:0]        host_aux_src_a_bank, host_aux_src_b_bank, host_aux_dst_bank;
  logic [5:0]        host_aux_src_a_poly, host_aux_src_b_poly, host_aux_dst_poly;
  logic              host_aux_done_valid, host_aux_done_poly_fail;
  logic [TOP_CTX_W-1:0] host_aux_done_ctx_id;

  logic              host_k1_cmd_valid, host_k1_cmd_ready;
  logic [TOP_CTX_W-1:0] host_k1_cmd_ctx_id;
  logic [3:0]        host_k1_cmd_op;
  logic [1:0]        host_k1_cmd_lvl;
  logic [3:0]        host_k1_src_a_bank, host_k1_src_b_bank, host_k1_dst_bank;
  logic [5:0]        host_k1_src_a_poly, host_k1_src_b_poly, host_k1_dst_poly;
  logic [15:0]       host_k1_cmd_nonce;
  logic              host_k1_done_valid;
  logic [TOP_CTX_W-1:0] host_k1_done_ctx_id;

  /* verilator lint_off UNUSED */
  logic _unused_top_ids;
  assign _unused_top_ids = &{1'b0, pack_done_ctx_id, host_aux_done_ctx_id, host_k1_done_ctx_id};
  /* verilator lint_on UNUSED */

  mcsa_host_mmio #(
    .NUM_CTX (NUM_CTX),
    .CTX_W   (TOP_CTX_W),
    .WORD_W  (WORD_W)
  ) u_host_mmio (
    .clk_sys                 (clk_sys),
    .rst_n                   (rst_mmio_n),
    .s_axi_awaddr            (axi_awaddr),
    .s_axi_awvalid           (mmio_awvalid),
    .s_axi_awready           (mmio_awready),
    .s_axi_wdata             (axi_wdata),
    .s_axi_wstrb             (axi_wstrb),
    .s_axi_wvalid            (mmio_wvalid),
    .s_axi_wready            (mmio_wready),
    .s_axi_bresp             (mmio_bresp),
    .s_axi_bvalid            (mmio_bvalid),
    .s_axi_bready            (axi_bready),
    .s_axi_araddr            (axi_araddr),
    .s_axi_arvalid           (mmio_arvalid),
    .s_axi_arready           (mmio_arready),
    .s_axi_rdata             (mmio_rdata),
    .s_axi_rresp             (mmio_rresp),
    .s_axi_rvalid            (mmio_rvalid),
    .s_axi_rready            (axi_rready),
    .core_job_ready          (core_job_ready),
    .core_rho_tag_valid      (core_rho_tag_valid),
    .core_k0_busy            (core_k0_busy),
    .core_k1_busy            (core_k1_busy),
    .core_aux_busy           (core_aux_busy),
    .core_packer_busy        (core_packer_busy),
    .host_mem_req_valid      (host_mem_req_valid),
    .host_mem_req_ready      (host_mem_req_ready),
    .host_mem_we             (host_mem_we),
    .host_mem_ctx_id         (host_mem_ctx_id),
    .host_mem_bank_id        (host_mem_bank_id),
    .host_mem_poly_idx       (host_mem_poly_idx),
    .host_mem_word_idx       (host_mem_word_idx),
    .host_mem_wdata          (host_mem_wdata),
    .host_mem_rdata          (host_mem_rdata),
    .host_mem_rvalid         (host_mem_rvalid),
    .host_mem_slice_vld      (host_mem_slice_vld),
    .s_axis_tdata            (s_axis_tdata),
    .s_axis_tkeep            (s_axis_tkeep),
    .s_axis_tvalid           (s_axis_tvalid),
    .s_axis_tready           (s_axis_tready),
    .s_axis_tlast            (s_axis_tlast),
    .s_axis_ctx_id           (s_axis_ctx_id),
    .s_axis_ext_mu_mode      (s_axis_ext_mu_mode),
    .s_axis_ctx_len          (s_axis_ctx_len),
    .mu_done                 (mu_done),
    .mu_done_ctx_id          (mu_done_ctx_id),
    .pack_cmd_valid          (pack_cmd_valid),
    .pack_cmd_ready          (pack_cmd_ready),
    .pack_cmd_ctx_id         (pack_cmd_ctx_id),
    .pack_cmd_engine_op      (pack_cmd_engine_op),
    .pack_cmd_width_mode     (pack_cmd_width_mode),
    .pack_cmd_sec_lvl        (pack_cmd_sec_lvl),
    .pack_cmd_src_a_bank     (pack_cmd_src_a_bank),
    .pack_cmd_src_a_poly     (pack_cmd_src_a_poly),
    .pack_cmd_dst_bank       (pack_cmd_dst_bank),
    .pack_cmd_dst_poly       (pack_cmd_dst_poly),
    .pack_done_valid         (pack_done_valid),
    .pack_poly_fail_flag     (pack_poly_fail_flag),
    .pack_out_tvalid         (pack_out_tvalid),
    .pack_out_tready         (pack_out_tready),
    .pack_out_tdata          (pack_out_tdata),
    .pack_out_tlast          (pack_out_tlast),
    .pack_in_tvalid          (pack_in_tvalid),
    .pack_in_tready          (pack_in_tready),
    .pack_in_tdata           (pack_in_tdata),
    .pack_in_tlast           (pack_in_tlast),
    .aux_out_tvalid          (aux_out_tvalid),
    .aux_out_tready          (aux_out_tready),
    .aux_out_tdata           (aux_out_tdata),
    .aux_out_tlast           (aux_out_tlast),
    .aux_out_ctx_id          (aux_out_ctx_id),
    .aux_in_tvalid           (aux_in_tvalid),
    .aux_in_tready           (aux_in_tready),
    .aux_in_tdata            (aux_in_tdata),
    .aux_in_tlast            (aux_in_tlast),
    .aux_hint_weight         (aux_hint_weight),
    .host_aux_cmd_valid      (host_aux_cmd_valid),
    .host_aux_cmd_ready      (host_aux_cmd_ready),
    .host_aux_cmd_ctx_id     (host_aux_cmd_ctx_id),
    .host_aux_cmd_op         (host_aux_cmd_op),
    .host_aux_cmd_lvl        (host_aux_cmd_lvl),
    .host_aux_src_a_bank     (host_aux_src_a_bank),
    .host_aux_src_a_poly     (host_aux_src_a_poly),
    .host_aux_src_b_bank     (host_aux_src_b_bank),
    .host_aux_src_b_poly     (host_aux_src_b_poly),
    .host_aux_dst_bank       (host_aux_dst_bank),
    .host_aux_dst_poly       (host_aux_dst_poly),
    .host_aux_done_valid     (host_aux_done_valid),
    .host_aux_done_poly_fail (host_aux_done_poly_fail),
    .host_k1_cmd_valid       (host_k1_cmd_valid),
    .host_k1_cmd_ready       (host_k1_cmd_ready),
    .host_k1_cmd_ctx_id      (host_k1_cmd_ctx_id),
    .host_k1_cmd_op          (host_k1_cmd_op),
    .host_k1_cmd_lvl         (host_k1_cmd_lvl),
    .host_k1_src_a_bank      (host_k1_src_a_bank),
    .host_k1_src_a_poly      (host_k1_src_a_poly),
    .host_k1_src_b_bank      (host_k1_src_b_bank),
    .host_k1_src_b_poly      (host_k1_src_b_poly),
    .host_k1_dst_bank        (host_k1_dst_bank),
    .host_k1_dst_poly        (host_k1_dst_poly),
    .host_k1_cmd_nonce       (host_k1_cmd_nonce),
    .host_k1_done_valid      (host_k1_done_valid)
  );

  // ---------------------------------------------------------------------------
  // Full Integrated ML-DSA Core (NUM_CTX contexts, CACHE_MAT_A = 1)
  // ---------------------------------------------------------------------------
  mcsa_core #(
    .NUM_CTX            (NUM_CTX),
    .CTX_W              (TOP_CTX_W),
    .WORD_W             (WORD_W),
    .CACHE_MAT_A        (1),
    .HOST_USE_PRE_SLICE (1'b1),
    .PIPE_RST_FANOUT    (1'b1)
  ) u_core (
    .clk_sys                 (clk_sys),
    .rst_n                   (rst_core_n),
    .soft_reset              ({NUM_CTX{soft_reset_any}}),
    .job_valid               (core_job_valid),
    .job_ready               (core_job_ready),
    .job_op                  (core_job_op),
    .job_lvl                 (core_job_lvl),
    .job_hedged              (core_job_hedged),
    .job_ext_mu              (core_job_ext_mu),
    .job_done                (core_job_done),
    .verify_valid            (core_verify_valid),
    .cache_hit               (core_cache_hit),
    .final_kappa             (core_final_kappa),
    .spec_hit_pulse          (core_spec_hit_pulse),
    .rho_tag_valid_vec       (core_rho_tag_valid),
    .ntt_busy                (core_ntt_busy),
    .pwm_busy                (core_pwm_busy),
    .k0_busy                 (core_k0_busy),
    .k1_busy                 (core_k1_busy),
    .aux_busy                (core_aux_busy),
    .packer_busy             (core_packer_busy),
    .host_mem_req_valid      (host_mem_req_valid),
    .host_mem_req_ready      (host_mem_req_ready),
    .host_mem_we             (host_mem_we),
    .host_mem_ctx_id         (host_mem_ctx_id),
    .host_mem_bank_id        (host_mem_bank_id),
    .host_mem_poly_idx       (host_mem_poly_idx),
    .host_mem_word_idx       (host_mem_word_idx),
    .host_mem_wdata          (host_mem_wdata),
    .host_mem_rdata          (host_mem_rdata),
    .host_mem_rvalid         (host_mem_rvalid),
    .host_mem_slice_vld      (host_mem_slice_vld),
    .s_axis_tdata            (s_axis_tdata),
    .s_axis_tkeep            (s_axis_tkeep),
    .s_axis_tvalid           (s_axis_tvalid),
    .s_axis_tready           (s_axis_tready),
    .s_axis_tlast            (s_axis_tlast),
    .s_axis_ctx_id           (s_axis_ctx_id),
    .s_axis_ext_mu_mode      (s_axis_ext_mu_mode),
    .s_axis_ctx_len          (s_axis_ctx_len),
    .mu_done                 (mu_done),
    .mu_done_ctx_id          (mu_done_ctx_id),
    .pack_cmd_valid          (pack_cmd_valid),
    .pack_cmd_ready          (pack_cmd_ready),
    .pack_cmd_ctx_id         (pack_cmd_ctx_id),
    .pack_cmd_engine_op      (pack_cmd_engine_op),
    .pack_cmd_width_mode     (pack_cmd_width_mode),
    .pack_cmd_sec_lvl        (pack_cmd_sec_lvl),
    .pack_cmd_src_a_bank     (pack_cmd_src_a_bank),
    .pack_cmd_src_a_poly     (pack_cmd_src_a_poly),
    .pack_cmd_dst_bank       (pack_cmd_dst_bank),
    .pack_cmd_dst_poly       (pack_cmd_dst_poly),
    .pack_done_valid         (pack_done_valid),
    .pack_done_ctx_id        (pack_done_ctx_id),
    .pack_poly_fail_flag     (pack_poly_fail_flag),
    .pack_out_tvalid         (pack_out_tvalid),
    .pack_out_tready         (pack_out_tready),
    .pack_out_tdata          (pack_out_tdata),
    .pack_out_tlast          (pack_out_tlast),
    .pack_in_tvalid          (pack_in_tvalid),
    .pack_in_tready          (pack_in_tready),
    .pack_in_tdata           (pack_in_tdata),
    .pack_in_tlast           (pack_in_tlast),
    .aux_out_tvalid          (aux_out_tvalid),
    .aux_out_tready          (aux_out_tready),
    .aux_out_tdata           (aux_out_tdata),
    .aux_out_tlast           (aux_out_tlast),
    .aux_out_ctx_id          (aux_out_ctx_id),
    .aux_in_tvalid           (aux_in_tvalid),
    .aux_in_tready           (aux_in_tready),
    .aux_in_tdata            (aux_in_tdata),
    .aux_in_tlast            (aux_in_tlast),
    .aux_hint_weight         (aux_hint_weight),
    .host_aux_cmd_valid      (host_aux_cmd_valid),
    .host_aux_cmd_ready      (host_aux_cmd_ready),
    .host_aux_cmd_ctx_id     (host_aux_cmd_ctx_id),
    .host_aux_cmd_op         (host_aux_cmd_op),
    .host_aux_cmd_lvl        (host_aux_cmd_lvl),
    .host_aux_src_a_bank     (host_aux_src_a_bank),
    .host_aux_src_a_poly     (host_aux_src_a_poly),
    .host_aux_src_b_bank     (host_aux_src_b_bank),
    .host_aux_src_b_poly     (host_aux_src_b_poly),
    .host_aux_dst_bank       (host_aux_dst_bank),
    .host_aux_dst_poly       (host_aux_dst_poly),
    .host_aux_done_valid     (host_aux_done_valid),
    .host_aux_done_ctx_id    (host_aux_done_ctx_id),
    .host_aux_done_poly_fail (host_aux_done_poly_fail),
    .host_k1_cmd_valid       (host_k1_cmd_valid),
    .host_k1_cmd_ready       (host_k1_cmd_ready),
    .host_k1_cmd_ctx_id      (host_k1_cmd_ctx_id),
    .host_k1_cmd_op          (host_k1_cmd_op),
    .host_k1_cmd_lvl         (host_k1_cmd_lvl),
    .host_k1_src_a_bank      (host_k1_src_a_bank),
    .host_k1_src_a_poly      (host_k1_src_a_poly),
    .host_k1_src_b_bank      (host_k1_src_b_bank),
    .host_k1_src_b_poly      (host_k1_src_b_poly),
    .host_k1_dst_bank        (host_k1_dst_bank),
    .host_k1_dst_poly        (host_k1_dst_poly),
    .host_k1_cmd_nonce       (host_k1_cmd_nonce),
    .host_k1_done_valid      (host_k1_done_valid),
    .host_k1_done_ctx_id     (host_k1_done_ctx_id)
  );

  assign led[0] = sys_busy[0];
  assign led[1] = (NUM_CTX > 1) ? sys_busy[NUM_CTX-1] : burst_mode_en[0];
  assign led[2] = ~uart_rx;
  assign led[3] = ~uart_tx;

endmodule : mcsa_nexys_top
