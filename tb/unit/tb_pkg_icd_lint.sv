// =============================================================================
// File        : tb/unit/tb_pkg_icd_lint.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Elaboration & strict lint harness for Day-1 ICD interfaces
//               (mcsa_pkg, poly_mem_if, exec_cmd_if, axi4s_msg_if).
//               Exercises master, slave, and monitor modports across all buses.
// =============================================================================

module tb_pkg_icd_master (
  input  logic            clk_sys,
  input  logic            rst_n,
  poly_mem_if.master      mem_m,
  exec_cmd_if.master      cmd_m,
  axi4s_msg_if.master     msg_m,
  output logic            master_obs_o
);
  import mcsa_pkg::*;

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      mem_m.req_valid     <= 1'b0;
      mem_m.we            <= 1'b0;
      mem_m.ctx_id        <= '0;
      mem_m.bank_id       <= BANK_MAT_A;
      mem_m.poly_idx      <= '0;
      mem_m.word_idx      <= '0;
      mem_m.wdata         <= '0;

      cmd_m.cmd_valid     <= 1'b0;
      cmd_m.ctx_id        <= '0;
      cmd_m.engine_op     <= '0;
      cmd_m.sec_lvl       <= LVL_65;
      cmd_m.src_a_bank    <= BANK_Y_PING;
      cmd_m.src_a_poly    <= '0;
      cmd_m.src_b_bank    <= BANK_MAT_A;
      cmd_m.src_b_poly    <= '0;
      cmd_m.dst_bank      <= BANK_W_PING;
      cmd_m.dst_poly      <= '0;

      msg_m.tdata         <= '0;
      msg_m.tkeep         <= '0;
      msg_m.tvalid        <= 1'b0;
      msg_m.tlast         <= 1'b0;
      msg_m.ctx_id        <= '0;
      msg_m.ext_mu_mode   <= 1'b0;
      msg_m.ctx_len       <= '0;
    end else begin
      mem_m.req_valid     <= mem_m.req_ready;
      mem_m.we            <= 1'b1;
      mem_m.bank_id       <= BANK_KEYS;
      mem_m.wdata         <= {{(WORD_W-COEFF_W){1'b0}}, Q_MOD};

      cmd_m.cmd_valid     <= cmd_m.cmd_ready;
      cmd_m.sec_lvl       <= LVL_87;

      msg_m.tvalid        <= msg_m.tready;
      msg_m.tkeep         <= 8'hFF;
      msg_m.tlast         <= 1'b1;
    end
  end

  assign master_obs_o = mem_m.rvalid
                      ^ (^mem_m.rdata)
                      ^ cmd_m.done_valid
                      ^ (^cmd_m.done_ctx_id)
                      ^ cmd_m.poly_fail_flag
                      ^ msg_m.mu_done
                      ^ (^msg_m.done_ctx_id);
endmodule : tb_pkg_icd_master


module tb_pkg_icd_slave (
  input  logic            clk_sys,
  input  logic            rst_n,
  poly_mem_if.slave       mem_s,
  exec_cmd_if.slave       cmd_s,
  axi4s_msg_if.slave      msg_s,
  output logic            slave_obs_o
);
  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      mem_s.req_ready       <= 1'b0;
      mem_s.rdata           <= '0;
      mem_s.rvalid          <= 1'b0;

      cmd_s.cmd_ready       <= 1'b0;
      cmd_s.done_valid      <= 1'b0;
      cmd_s.done_ctx_id     <= '0;
      cmd_s.poly_fail_flag  <= 1'b0;

      msg_s.tready          <= 1'b0;
      msg_s.mu_done         <= 1'b0;
      msg_s.done_ctx_id     <= '0;
    end else begin
      mem_s.req_ready       <= 1'b1;
      mem_s.rvalid          <= mem_s.req_valid & ~mem_s.we;
      mem_s.rdata           <= mem_s.wdata;

      cmd_s.cmd_ready       <= 1'b1;
      cmd_s.done_valid      <= cmd_s.cmd_valid;
      cmd_s.done_ctx_id     <= cmd_s.ctx_id;
      cmd_s.poly_fail_flag  <= ^cmd_s.engine_op;

      msg_s.tready          <= 1'b1;
      msg_s.mu_done         <= msg_s.tvalid & msg_s.tlast;
      msg_s.done_ctx_id     <= msg_s.ctx_id;
    end
  end

  assign slave_obs_o = (^mem_s.ctx_id)
                     ^ (^mem_s.bank_id)
                     ^ (^mem_s.poly_idx)
                     ^ (^mem_s.word_idx)
                     ^ (^cmd_s.sec_lvl)
                     ^ (^cmd_s.src_a_bank)
                     ^ (^cmd_s.src_a_poly)
                     ^ (^cmd_s.src_b_bank)
                     ^ (^cmd_s.src_b_poly)
                     ^ (^cmd_s.dst_bank)
                     ^ (^cmd_s.dst_poly)
                     ^ (^msg_s.tdata)
                     ^ (^msg_s.tkeep)
                     ^ msg_s.ext_mu_mode
                     ^ (^msg_s.ctx_len);
endmodule : tb_pkg_icd_slave


module tb_pkg_icd_monitor (
  poly_mem_if.monitor     mem_mon,
  exec_cmd_if.monitor     cmd_mon,
  axi4s_msg_if.monitor    msg_mon,
  output logic            mon_obs_o
);
  assign mon_obs_o = mem_mon.req_valid
                   ^ mem_mon.req_ready
                   ^ mem_mon.we
                   ^ (^mem_mon.ctx_id)
                   ^ (^mem_mon.bank_id)
                   ^ (^mem_mon.poly_idx)
                   ^ (^mem_mon.word_idx)
                   ^ (^mem_mon.wdata)
                   ^ (^mem_mon.rdata)
                   ^ mem_mon.rvalid
                   ^ cmd_mon.cmd_valid
                   ^ cmd_mon.cmd_ready
                   ^ (^cmd_mon.ctx_id)
                   ^ (^cmd_mon.engine_op)
                   ^ (^cmd_mon.sec_lvl)
                   ^ (^cmd_mon.src_a_bank)
                   ^ (^cmd_mon.src_a_poly)
                   ^ (^cmd_mon.src_b_bank)
                   ^ (^cmd_mon.src_b_poly)
                   ^ (^cmd_mon.dst_bank)
                   ^ (^cmd_mon.dst_poly)
                   ^ cmd_mon.done_valid
                   ^ (^cmd_mon.done_ctx_id)
                   ^ cmd_mon.poly_fail_flag
                   ^ (^msg_mon.tdata)
                   ^ (^msg_mon.tkeep)
                   ^ msg_mon.tvalid
                   ^ msg_mon.tready
                   ^ msg_mon.tlast
                   ^ (^msg_mon.ctx_id)
                   ^ msg_mon.ext_mu_mode
                   ^ (^msg_mon.ctx_len)
                   ^ msg_mon.mu_done
                   ^ (^msg_mon.done_ctx_id);
endmodule : tb_pkg_icd_monitor


module tb_pkg_icd_lint (
  input  logic clk_sys,
  input  logic rst_n,
  output logic obs_o
);
  import mcsa_pkg::*;

  poly_mem_if  #(.CTX_W(CTX_W), .WORD_W(WORD_W)) u_poly_mem_if  ();
  exec_cmd_if  #(.CTX_W(CTX_W))                  u_exec_cmd_if  ();
  axi4s_msg_if #(.CTX_W(CTX_W))                  u_axi4s_msg_if ();

  logic master_obs, slave_obs, mon_obs;

  tb_pkg_icd_master u_master (
    .clk_sys      (clk_sys),
    .rst_n        (rst_n),
    .mem_m        (u_poly_mem_if.master),
    .cmd_m        (u_exec_cmd_if.master),
    .msg_m        (u_axi4s_msg_if.master),
    .master_obs_o (master_obs)
  );

  tb_pkg_icd_slave u_slave (
    .clk_sys     (clk_sys),
    .rst_n       (rst_n),
    .mem_s       (u_poly_mem_if.slave),
    .cmd_s       (u_exec_cmd_if.slave),
    .msg_s       (u_axi4s_msg_if.slave),
    .slave_obs_o (slave_obs)
  );

  tb_pkg_icd_monitor u_monitor (
    .mem_mon   (u_poly_mem_if.monitor),
    .cmd_mon   (u_exec_cmd_if.monitor),
    .msg_mon   (u_axi4s_msg_if.monitor),
    .mon_obs_o (mon_obs)
  );

  assign obs_o = master_obs ^ slave_obs ^ mon_obs;

endmodule : tb_pkg_icd_lint
