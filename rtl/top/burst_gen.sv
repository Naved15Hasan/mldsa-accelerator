// =============================================================================
// File        : rtl/top/burst_gen.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Mode 1 (single job) & Mode 2 (10k+ back-to-back job Burst
//               Generator) dispatcher at full clk_sys (150 MHz) line rate.
//               burst_valid_cnt counts jobs whose core_verify_valid was set
//               at core_job_done, so the host can prove every one of the
//               10,000 Mode-2 Verify jobs accepted (Action Plan Rank 2.1).
// =============================================================================

module burst_gen (
  input  logic        clk_sys,
  input  logic        rst_n,

  // CSR Control
  input  logic        start_job_pulse,
  input  logic        soft_reset_pulse,
  input  logic        burst_mode_en,
  input  logic [31:0] burst_cnt,

  // Status / Telemetry to CSR & HPM
  output logic        sys_busy,
  output logic        sys_done_pulse,
  output logic [31:0] burst_done_cnt,
  output logic [31:0] burst_valid_cnt,

  // Core Job Handshake
  output logic        core_job_valid,
  input  logic        core_job_ready,
  input  logic        core_job_done,
  input  logic        core_verify_valid
);

  typedef enum logic [1:0] {
    BG_IDLE      = 2'd0,
    BG_DISPATCH  = 2'd1,
    BG_WAIT_DONE = 2'd2
  } bg_state_e;

  bg_state_e   state;
  logic [31:0] remaining_cnt;

  assign sys_busy       = (state != BG_IDLE);
  assign core_job_valid = (state == BG_DISPATCH);

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      state          <= BG_IDLE;
      remaining_cnt  <= 32'd0;
      burst_done_cnt <= 32'd0;
      burst_valid_cnt <= 32'd0;
      sys_done_pulse <= 1'b0;
    end else if (soft_reset_pulse) begin
      state          <= BG_IDLE;
      remaining_cnt  <= 32'd0;
      burst_done_cnt <= 32'd0;
      burst_valid_cnt <= 32'd0;
      sys_done_pulse <= 1'b0;
    end else begin
      sys_done_pulse <= 1'b0;

      case (state)
        BG_IDLE: begin
          if (start_job_pulse) begin
            burst_done_cnt  <= 32'd0;
            burst_valid_cnt <= 32'd0;
            if (burst_mode_en) begin
              if (burst_cnt == 32'd0) begin
                sys_done_pulse <= 1'b1;
              end else begin
                remaining_cnt <= burst_cnt;
                state         <= BG_DISPATCH;
              end
            end else begin
              remaining_cnt <= 32'd1;
              state         <= BG_DISPATCH;
            end
          end
        end

        BG_DISPATCH: begin
          if (core_job_ready) begin
            state <= BG_WAIT_DONE;
          end
        end

        BG_WAIT_DONE: begin
          if (core_job_done) begin
            burst_done_cnt <= burst_done_cnt + 32'd1;
            if (core_verify_valid) begin
              burst_valid_cnt <= burst_valid_cnt + 32'd1;
            end
            if (remaining_cnt <= 32'd1) begin
              remaining_cnt  <= 32'd0;
              sys_done_pulse <= 1'b1;
              state          <= BG_IDLE;
            end else begin
              remaining_cnt <= remaining_cnt - 32'd1;
              state         <= BG_DISPATCH;
            end
          end
        end

        default: state <= BG_IDLE;
      endcase
    end
  end

endmodule : burst_gen
