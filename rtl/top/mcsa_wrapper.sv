// =============================================================================
// File        : rtl/top/mcsa_wrapper.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Top-level Board/Host Wrapper integrating 3 Mbps UART-AXI
//               bridge, CSR map (0x000-0x038), 64-bit HPM counters, and
//               Mode 2 10k-job Burst Generator.
// =============================================================================

module mcsa_wrapper #(
  parameter int CLK_FREQ_HZ = 150_000_000,
  parameter int BAUD_RATE   = 3_000_000
) (
  input  logic        clk_sys,
  input  logic        rst_n,

  // UART Physical Pins
  input  logic        uart_rx,
  output logic        uart_tx,

  // Status Outputs
  output logic        sys_busy,
  output logic        burst_mode_en,

  // Core Job & Reset Interface
  output logic        core_soft_reset,
  output logic        core_job_valid,
  input  logic        core_job_ready,
  output logic [1:0]  core_job_op,      // mcsa_pkg::op_type_e
  output logic [1:0]  core_job_lvl,     // mcsa_pkg::sec_lvl_e
  output logic        core_job_hedged,
  output logic        core_job_ext_mu,

  // Core Telemetry & HPM Inputs
  input  logic        core_job_done,
  input  logic        core_verify_valid,
  input  logic        core_cache_hit,
  input  logic [15:0] core_final_kappa,
  input  logic        core_ntt_busy,
  input  logic        core_pwm_busy,
  input  logic        core_spec_hit_pulse
);

  // AXI4-Lite interconnect wires (Bridge -> CSR/HPM)
  logic [15:0] axi_awaddr;
  logic        axi_awvalid;
  logic        axi_awready;
  logic [31:0] axi_wdata;
  logic [3:0]  axi_wstrb;
  logic        axi_wvalid;
  logic        axi_wready;
  logic [1:0]  axi_bresp;
  logic        axi_bvalid;
  logic        axi_bready;
  logic [15:0] axi_araddr;
  logic        axi_arvalid;
  logic        axi_arready;
  logic [31:0] axi_rdata;
  logic [1:0]  axi_rresp;
  logic        axi_rvalid;
  logic        axi_rready;

  // CSR <-> Burst Gen signals
  logic        start_job_pulse;
  logic        soft_reset_pulse;
  logic [31:0] burst_cnt;
  logic        sys_done_pulse;
  logic [31:0] burst_done_cnt;
  logic [31:0] burst_valid_cnt;

  assign core_soft_reset = soft_reset_pulse;

  uart_axi_bridge #(
    .CLK_FREQ_HZ (CLK_FREQ_HZ),
    .BAUD_RATE   (BAUD_RATE)
  ) u_uart_axi_bridge (
    .clk_sys       (clk_sys),
    .rst_n         (rst_n),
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

  mcsa_csr_hpm u_csr_hpm (
    .clk_sys          (clk_sys),
    .rst_n            (rst_n),
    .s_axi_awaddr     (axi_awaddr),
    .s_axi_awvalid    (axi_awvalid),
    .s_axi_awready    (axi_awready),
    .s_axi_wdata      (axi_wdata),
    .s_axi_wstrb      (axi_wstrb),
    .s_axi_wvalid     (axi_wvalid),
    .s_axi_wready     (axi_wready),
    .s_axi_bresp      (axi_bresp),
    .s_axi_bvalid     (axi_bvalid),
    .s_axi_bready     (axi_bready),
    .s_axi_araddr     (axi_araddr),
    .s_axi_arvalid    (axi_arvalid),
    .s_axi_arready    (axi_arready),
    .s_axi_rdata      (axi_rdata),
    .s_axi_rresp      (axi_rresp),
    .s_axi_rvalid     (axi_rvalid),
    .s_axi_rready     (axi_rready),
    .start_job_pulse  (start_job_pulse),
    .soft_reset_pulse (soft_reset_pulse),
    .burst_mode_en    (burst_mode_en),
    .job_op           (core_job_op),
    .job_lvl          (core_job_lvl),
    .job_hedged       (core_job_hedged),
    .job_ext_mu       (core_job_ext_mu),
    .burst_cnt        (burst_cnt),
    .sys_busy         (sys_busy),
    .sys_done_pulse   (sys_done_pulse),
    .verify_valid     (core_verify_valid),
    .cache_hit        (core_cache_hit),
    .final_kappa      (core_final_kappa),
    .burst_done_cnt   (burst_done_cnt),
    .burst_valid_cnt  (burst_valid_cnt),
    .hpm_active       (sys_busy),
    .ntt_busy         (core_ntt_busy),
    .pwm_busy         (core_pwm_busy),
    .spec_hit_pulse   (core_spec_hit_pulse)
  );

  burst_gen u_burst_gen (
    .clk_sys          (clk_sys),
    .rst_n            (rst_n),
    .start_job_pulse  (start_job_pulse),
    .soft_reset_pulse (soft_reset_pulse),
    .burst_mode_en    (burst_mode_en),
    .burst_cnt        (burst_cnt),
    .sys_busy         (sys_busy),
    .sys_done_pulse   (sys_done_pulse),
    .burst_done_cnt   (burst_done_cnt),
    .burst_valid_cnt  (burst_valid_cnt),
    .core_job_valid   (core_job_valid),
    .core_job_ready   (core_job_ready),
    .core_job_done    (core_job_done),
    .core_verify_valid(core_verify_valid)
  );

endmodule : mcsa_wrapper
