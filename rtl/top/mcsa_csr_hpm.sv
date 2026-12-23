// =============================================================================
// File        : rtl/top/mcsa_csr_hpm.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : AXI4-Lite CSR Bank (0x000-0x038) and 64-bit Hardware
//               Performance Monitor (HPM) counters exact to SSOT Sec 6.
// =============================================================================

module mcsa_csr_hpm (
  input  logic        clk_sys,
  input  logic        rst_n,

  // AXI4-Lite Slave Interface
  input  logic [15:0] s_axi_awaddr,
  input  logic        s_axi_awvalid,
  output logic        s_axi_awready,

  input  logic [31:0] s_axi_wdata,
  input  logic [3:0]  s_axi_wstrb,
  input  logic        s_axi_wvalid,
  output logic        s_axi_wready,

  output logic [1:0]  s_axi_bresp,
  output logic        s_axi_bvalid,
  input  logic        s_axi_bready,

  input  logic [15:0] s_axi_araddr,
  input  logic        s_axi_arvalid,
  output logic        s_axi_arready,

  output logic [31:0] s_axi_rdata,
  output logic [1:0]  s_axi_rresp,
  output logic        s_axi_rvalid,
  input  logic        s_axi_rready,

  // Control & Config Outputs
  output logic        start_job_pulse,
  output logic        soft_reset_pulse,
  output logic        burst_mode_en,
  output logic [1:0]  job_op,
  output logic [1:0]  job_lvl,
  output logic        job_hedged,
  output logic        job_ext_mu,
  output logic [31:0] burst_cnt,

  // Status & Telemetry Inputs
  input  logic        sys_busy,
  input  logic        sys_done_pulse,
  input  logic        verify_valid,
  input  logic        cache_hit,
  input  logic [15:0] final_kappa,
  input  logic [31:0] burst_done_cnt,
  input  logic [31:0] burst_valid_cnt,

  // HPM Event Inputs
  input  logic        hpm_active,
  input  logic        ntt_busy,
  input  logic        pwm_busy,
  input  logic        spec_hit_pulse
);

  // CSR Offsets (SSOT Sec 6)
  localparam logic [15:0] ADDR_CTRL           = 16'h0000;
  localparam logic [15:0] ADDR_JOB_CFG        = 16'h0004;
  localparam logic [15:0] ADDR_STATUS         = 16'h0008;
  localparam logic [15:0] ADDR_BURST_CNT      = 16'h0010;
  localparam logic [15:0] ADDR_BURST_DONE_CNT = 16'h0014;
  localparam logic [15:0] ADDR_BURST_VALID_CNT = 16'h0018; // RO: Mode-2 jobs with verify_valid=1
  localparam logic [15:0] ADDR_HPM_TOTAL_LO   = 16'h0020;
  localparam logic [15:0] ADDR_HPM_TOTAL_HI   = 16'h0024;
  localparam logic [15:0] ADDR_HPM_NTT_LO     = 16'h0028;
  localparam logic [15:0] ADDR_HPM_NTT_HI     = 16'h002C;
  localparam logic [15:0] ADDR_HPM_PWM_LO     = 16'h0030;
  localparam logic [15:0] ADDR_HPM_PWM_HI     = 16'h0034;
  localparam logic [15:0] ADDR_HPM_SPEC_LO    = 16'h0038;
  localparam logic [15:0] ADDR_HPM_SPEC_HI    = 16'h003C;

  // Internal CSR storage
  logic        hpm_clear_pulse;
  logic [5:0]  job_cfg_reg;
  logic [31:0] burst_cnt_reg;

  // Latched status fields (cleared on start_job_pulse or soft_reset_pulse)
  logic        done_latched;
  logic        verify_valid_latched;
  logic        cache_hit_latched;
  logic [15:0] kappa_latched;

  // 64-bit HPM counters & high-word atomic read shadow registers
  logic [63:0] hpm_total_cyc;
  logic [63:0] hpm_ntt_busy;
  logic [63:0] hpm_pwm_busy;
  logic [63:0] hpm_spec_hits;

  logic [31:0] hpm_total_hi_shadow;
  logic [31:0] hpm_ntt_hi_shadow;
  logic [31:0] hpm_pwm_hi_shadow;
  logic [31:0] hpm_spec_hi_shadow;

  assign job_op     = job_cfg_reg[1:0];
  assign job_lvl    = job_cfg_reg[3:2];
  assign job_hedged = job_cfg_reg[4];
  assign job_ext_mu = job_cfg_reg[5];
  assign burst_cnt  = burst_cnt_reg;

  // ---------------------------------------------------------------------------
  // AXI4-Lite Write Channel
  // ---------------------------------------------------------------------------
  logic        aw_latched;
  logic [15:0] aw_addr_latched;
  logic        w_latched;
  logic [31:0] w_data_latched;
  logic [3:0]  w_strb_latched;

  assign s_axi_awready = !aw_latched && !s_axi_bvalid;
  assign s_axi_wready  = !w_latched  && !s_axi_bvalid;

  wire wr_fire = (aw_latched || (s_axi_awvalid && s_axi_awready)) &&
                 (w_latched  || (s_axi_wvalid  && s_axi_wready))  &&
                 !s_axi_bvalid;

  wire [15:0] wr_addr = aw_latched ? aw_addr_latched : s_axi_awaddr;
  wire [31:0] wr_data = w_latched  ? w_data_latched  : s_axi_wdata;
  wire [3:0]  wr_strb = w_latched  ? w_strb_latched  : s_axi_wstrb;

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      aw_latched       <= 1'b0;
      aw_addr_latched  <= 16'h0000;
      w_latched        <= 1'b0;
      w_data_latched   <= 32'h0000_0000;
      w_strb_latched   <= 4'h0;
      s_axi_bvalid     <= 1'b0;
      s_axi_bresp      <= 2'b00;
      start_job_pulse  <= 1'b0;
      soft_reset_pulse <= 1'b0;
      hpm_clear_pulse  <= 1'b0;
      burst_mode_en    <= 1'b0;
      job_cfg_reg      <= 6'd0;
      burst_cnt_reg    <= 32'd10000;
    end else begin
      start_job_pulse  <= 1'b0;
      soft_reset_pulse <= 1'b0;
      hpm_clear_pulse  <= 1'b0;

      if (s_axi_awvalid && s_axi_awready) begin
        aw_latched      <= 1'b1;
        aw_addr_latched <= s_axi_awaddr;
      end
      if (s_axi_wvalid && s_axi_wready) begin
        w_latched      <= 1'b1;
        w_data_latched <= s_axi_wdata;
        w_strb_latched <= s_axi_wstrb;
      end

      if (wr_fire) begin
        aw_latched   <= 1'b0;
        w_latched    <= 1'b0;
        s_axi_bvalid <= 1'b1;
        s_axi_bresp  <= 2'b00;

        case (wr_addr)
          ADDR_CTRL: begin
            if (wr_strb[0]) begin
              start_job_pulse  <= wr_data[0];
              soft_reset_pulse <= wr_data[1];
              burst_mode_en    <= wr_data[2];
              hpm_clear_pulse  <= wr_data[3];
            end
          end
          ADDR_JOB_CFG: begin
            if (wr_strb[0]) begin
              job_cfg_reg <= wr_data[5:0];
            end
          end
          ADDR_BURST_CNT: begin
            if (wr_strb[0]) burst_cnt_reg[7:0]   <= wr_data[7:0];
            if (wr_strb[1]) burst_cnt_reg[15:8]  <= wr_data[15:8];
            if (wr_strb[2]) burst_cnt_reg[23:16] <= wr_data[23:16];
            if (wr_strb[3]) burst_cnt_reg[31:24] <= wr_data[31:24];
          end
          default: begin
            s_axi_bresp <= 2'b10; // SLVERR on RO or unmapped CSR
          end
        endcase
      end else if (s_axi_bvalid && s_axi_bready) begin
        s_axi_bvalid <= 1'b0;
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Status Latching
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      done_latched         <= 1'b0;
      verify_valid_latched <= 1'b0;
      cache_hit_latched    <= 1'b0;
      kappa_latched        <= 16'd0;
    end else if (soft_reset_pulse || start_job_pulse) begin
      done_latched         <= 1'b0;
      verify_valid_latched <= 1'b0;
      cache_hit_latched    <= 1'b0;
      kappa_latched        <= 16'd0;
    end else if (sys_done_pulse) begin
      done_latched         <= 1'b1;
      verify_valid_latched <= verify_valid;
      cache_hit_latched    <= cache_hit;
      kappa_latched        <= final_kappa;
    end
  end

  // ---------------------------------------------------------------------------
  // 64-bit Hardware Performance Monitor (HPM) Counters
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      hpm_total_cyc <= 64'd0;
      hpm_ntt_busy  <= 64'd0;
      hpm_pwm_busy  <= 64'd0;
      hpm_spec_hits <= 64'd0;
    end else if (hpm_clear_pulse || soft_reset_pulse) begin
      hpm_total_cyc <= 64'd0;
      hpm_ntt_busy  <= 64'd0;
      hpm_pwm_busy  <= 64'd0;
      hpm_spec_hits <= 64'd0;
    end else begin
      if (hpm_active)     hpm_total_cyc <= hpm_total_cyc + 64'd1;
      if (ntt_busy)       hpm_ntt_busy  <= hpm_ntt_busy  + 64'd1;
      if (pwm_busy)       hpm_pwm_busy  <= hpm_pwm_busy  + 64'd1;
      if (spec_hit_pulse) hpm_spec_hits <= hpm_spec_hits + 64'd1;
    end
  end

  // ---------------------------------------------------------------------------
  // AXI4-Lite Read Channel (with atomic 64-bit high-word shadow latch)
  // ---------------------------------------------------------------------------
  assign s_axi_arready = !s_axi_rvalid;

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      s_axi_rvalid        <= 1'b0;
      s_axi_rresp         <= 2'b00;
      s_axi_rdata         <= 32'h0000_0000;
      hpm_total_hi_shadow <= 32'h0000_0000;
      hpm_ntt_hi_shadow   <= 32'h0000_0000;
      hpm_pwm_hi_shadow   <= 32'h0000_0000;
      hpm_spec_hi_shadow  <= 32'h0000_0000;
    end else begin
      if (s_axi_arvalid && s_axi_arready) begin
        s_axi_rvalid <= 1'b1;
        s_axi_rresp  <= 2'b00;

        case (s_axi_araddr)
          ADDR_CTRL: begin
            s_axi_rdata <= {29'd0, burst_mode_en, 2'b00};
          end
          ADDR_JOB_CFG: begin
            s_axi_rdata <= {26'd0, job_cfg_reg};
          end
          ADDR_STATUS: begin
            s_axi_rdata <= {12'd0, kappa_latched, cache_hit_latched,
                            verify_valid_latched, done_latched, sys_busy};
          end
          ADDR_BURST_CNT: begin
            s_axi_rdata <= burst_cnt_reg;
          end
          ADDR_BURST_DONE_CNT: begin
            s_axi_rdata <= burst_done_cnt;
          end
          ADDR_BURST_VALID_CNT: begin
            s_axi_rdata <= burst_valid_cnt;
          end
          ADDR_HPM_TOTAL_LO: begin
            s_axi_rdata         <= hpm_total_cyc[31:0];
            hpm_total_hi_shadow <= hpm_total_cyc[63:32];
          end
          ADDR_HPM_TOTAL_HI: begin
            s_axi_rdata <= hpm_total_hi_shadow;
          end
          ADDR_HPM_NTT_LO: begin
            s_axi_rdata       <= hpm_ntt_busy[31:0];
            hpm_ntt_hi_shadow <= hpm_ntt_busy[63:32];
          end
          ADDR_HPM_NTT_HI: begin
            s_axi_rdata <= hpm_ntt_hi_shadow;
          end
          ADDR_HPM_PWM_LO: begin
            s_axi_rdata       <= hpm_pwm_busy[31:0];
            hpm_pwm_hi_shadow <= hpm_pwm_busy[63:32];
          end
          ADDR_HPM_PWM_HI: begin
            s_axi_rdata <= hpm_pwm_hi_shadow;
          end
          ADDR_HPM_SPEC_LO: begin
            s_axi_rdata        <= hpm_spec_hits[31:0];
            hpm_spec_hi_shadow <= hpm_spec_hits[63:32];
          end
          ADDR_HPM_SPEC_HI: begin
            s_axi_rdata <= hpm_spec_hi_shadow;
          end
          default: begin
            s_axi_rdata <= 32'hDEAD_BEEF;
            s_axi_rresp <= 2'b10; // SLVERR
          end
        endcase
      end else if (s_axi_rvalid && s_axi_rready) begin
        s_axi_rvalid <= 1'b0;
      end
    end
  end

endmodule : mcsa_csr_hpm
