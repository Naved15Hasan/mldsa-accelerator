// =============================================================================
// File        : tb/unit/tb_fsm_kv_wrap.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Cocotb VPI Testbench Wrapper for T10_FSM_KEYGEN_VERIFY.
//               Integrates:
//                 - 1x ctx_sequencer (DUT)
//                 - 1x ctx_mem_pool (NUM_CTX=1, NUM_PORTS=7, CACHE_MAT_A=1)
//                 - 5x engine_arbiter (NUM_CTX=1, NUM_ENG=1 pass-through)
//               Exposes Port 0 (TB host memory preload/readback) and Ports 2-6
//               (behavioral stub poly_mem_if ports) plus the 5 engine exec_cmd_if
//               ports as individual <=184-bit ports (within VPI 512b limit).
// =============================================================================

module tb_fsm_kv_wrap #(
  parameter int NUM_CTX     = 1,
  parameter int CTX_W       = 1,
  parameter int WORD_W      = mcsa_pkg::WORD_W,
  parameter int CACHE_MAT_A = 1
) (
  input  logic                clk_sys,
  /* verilator lint_off SYNCASYNCNET */
  input  logic                rst_n,
  /* verilator lint_on SYNCASYNCNET */
  input  logic                soft_reset,

  // Job Control & Telemetry
  input  logic                job_valid,
  output logic                job_ready,
  input  logic [1:0]          job_op,
  input  logic [1:0]          job_lvl,
  input  logic                job_hedged,
  input  logic                job_ext_mu,
  output logic                job_done,
  output logic                verify_valid,
  output logic                cache_hit,
  output logic [15:0]         final_kappa,
  output logic                spec_hit_pulse,
  output logic [NUM_CTX-1:0]  rho_tag_valid_vec,

  // Port 0: TB Host Memory Preload / Readback
  input  logic                p0_req_valid,
  output logic                p0_req_ready,
  input  logic                p0_we,
  input  logic [3:0]          p0_bank_id,
  input  logic [5:0]          p0_poly_idx,
  input  logic [4:0]          p0_word_idx,
  input  logic [WORD_W-1:0]   p0_wdata,
  output logic [WORD_W-1:0]   p0_rdata,
  output logic                p0_rvalid,

  // Port 2: NTT Stub Memory Port
  input  logic                p2_req_valid,
  output logic                p2_req_ready,
  input  logic                p2_we,
  input  logic [3:0]          p2_bank_id,
  input  logic [5:0]          p2_poly_idx,
  input  logic [4:0]          p2_word_idx,
  input  logic [WORD_W-1:0]   p2_wdata,
  output logic [WORD_W-1:0]   p2_rdata,
  output logic                p2_rvalid,

  // Port 3: PWM Stub Memory Port
  input  logic                p3_req_valid,
  output logic                p3_req_ready,
  input  logic                p3_we,
  input  logic [3:0]          p3_bank_id,
  input  logic [5:0]          p3_poly_idx,
  input  logic [4:0]          p3_word_idx,
  input  logic [WORD_W-1:0]   p3_wdata,
  output logic [WORD_W-1:0]   p3_rdata,
  output logic                p3_rvalid,

  // Port 4: Keccak-0 Stub Memory Port
  input  logic                p4_req_valid,
  output logic                p4_req_ready,
  input  logic                p4_we,
  input  logic [3:0]          p4_bank_id,
  input  logic [5:0]          p4_poly_idx,
  input  logic [4:0]          p4_word_idx,
  input  logic [WORD_W-1:0]   p4_wdata,
  output logic [WORD_W-1:0]   p4_rdata,
  output logic                p4_rvalid,

  // Port 5: Keccak-1 Stub Memory Port
  input  logic                p5_req_valid,
  output logic                p5_req_ready,
  input  logic                p5_we,
  input  logic [3:0]          p5_bank_id,
  input  logic [5:0]          p5_poly_idx,
  input  logic [4:0]          p5_word_idx,
  input  logic [WORD_W-1:0]   p5_wdata,
  output logic [WORD_W-1:0]   p5_rdata,
  output logic                p5_rvalid,

  // Port 6: Aux Stub Memory Port
  input  logic                p6_req_valid,
  output logic                p6_req_ready,
  input  logic                p6_we,
  input  logic [3:0]          p6_bank_id,
  input  logic [5:0]          p6_poly_idx,
  input  logic [4:0]          p6_word_idx,
  input  logic [WORD_W-1:0]   p6_wdata,
  output logic [WORD_W-1:0]   p6_rdata,
  output logic                p6_rvalid,

  // Engine 0: NTT Stub Exec Port (Downstream of engine_arbiter)
  output logic                ntt_eng_cmd_valid,
  input  logic                ntt_eng_cmd_ready,
  output logic [CTX_W-1:0]    ntt_eng_cmd_ctx_id,
  output logic [3:0]          ntt_eng_cmd_op,
  output logic [1:0]          ntt_eng_cmd_lvl,
  output logic [3:0]          ntt_eng_src_a_bank,
  output logic [5:0]          ntt_eng_src_a_poly,
  output logic [3:0]          ntt_eng_src_b_bank,
  output logic [5:0]          ntt_eng_src_b_poly,
  output logic [3:0]          ntt_eng_dst_bank,
  output logic [5:0]          ntt_eng_dst_poly,
  input  logic                ntt_eng_done_valid,
  input  logic [CTX_W-1:0]    ntt_eng_done_ctx_id,
  input  logic                ntt_eng_done_poly_fail,

  // Engine 1: PWM Stub Exec Port (Downstream of engine_arbiter)
  output logic                pwm_eng_cmd_valid,
  input  logic                pwm_eng_cmd_ready,
  output logic [CTX_W-1:0]    pwm_eng_cmd_ctx_id,
  output logic [3:0]          pwm_eng_cmd_op,
  output logic [1:0]          pwm_eng_cmd_lvl,
  output logic [3:0]          pwm_eng_src_a_bank,
  output logic [5:0]          pwm_eng_src_a_poly,
  output logic [3:0]          pwm_eng_src_b_bank,
  output logic [5:0]          pwm_eng_src_b_poly,
  output logic [3:0]          pwm_eng_dst_bank,
  output logic [5:0]          pwm_eng_dst_poly,
  input  logic                pwm_eng_done_valid,
  input  logic [CTX_W-1:0]    pwm_eng_done_ctx_id,
  input  logic                pwm_eng_done_poly_fail,

  // Engine 2: Keccak-0 Stub Exec Port (Downstream of engine_arbiter)
  output logic                k0_eng_cmd_valid,
  input  logic                k0_eng_cmd_ready,
  output logic [CTX_W-1:0]    k0_eng_cmd_ctx_id,
  output logic [3:0]          k0_eng_cmd_op,
  output logic [1:0]          k0_eng_cmd_lvl,
  output logic [3:0]          k0_eng_src_a_bank,
  output logic [5:0]          k0_eng_src_a_poly,
  output logic [3:0]          k0_eng_src_b_bank,
  output logic [5:0]          k0_eng_src_b_poly,
  output logic [3:0]          k0_eng_dst_bank,
  output logic [5:0]          k0_eng_dst_poly,
  output logic [15:0]         k0_eng_cmd_nonce,
  input  logic                k0_eng_done_valid,
  input  logic [CTX_W-1:0]    k0_eng_done_ctx_id,
  input  logic                k0_eng_done_poly_fail,

  // Engine 3: Keccak-1 Stub Exec Port (Downstream of engine_arbiter)
  output logic                k1_eng_cmd_valid,
  input  logic                k1_eng_cmd_ready,
  output logic [CTX_W-1:0]    k1_eng_cmd_ctx_id,
  output logic [3:0]          k1_eng_cmd_op,
  output logic [1:0]          k1_eng_cmd_lvl,
  output logic [3:0]          k1_eng_src_a_bank,
  output logic [5:0]          k1_eng_src_a_poly,
  output logic [3:0]          k1_eng_src_b_bank,
  output logic [5:0]          k1_eng_src_b_poly,
  output logic [3:0]          k1_eng_dst_bank,
  output logic [5:0]          k1_eng_dst_poly,
  output logic [15:0]         k1_eng_cmd_nonce,
  input  logic                k1_eng_done_valid,
  input  logic [CTX_W-1:0]    k1_eng_done_ctx_id,
  input  logic                k1_eng_done_poly_fail,

  // Engine 4: Aux Stub Exec Port (Downstream of engine_arbiter)
  output logic                aux_eng_cmd_valid,
  input  logic                aux_eng_cmd_ready,
  output logic [CTX_W-1:0]    aux_eng_cmd_ctx_id,
  output logic [3:0]          aux_eng_cmd_op,
  output logic [1:0]          aux_eng_cmd_lvl,
  output logic [3:0]          aux_eng_src_a_bank,
  output logic [5:0]          aux_eng_src_a_poly,
  output logic [3:0]          aux_eng_src_b_bank,
  output logic [5:0]          aux_eng_src_b_poly,
  output logic [3:0]          aux_eng_dst_bank,
  output logic [5:0]          aux_eng_dst_poly,
  input  logic                aux_eng_done_valid,
  input  logic [CTX_W-1:0]    aux_eng_done_ctx_id,
  input  logic                aux_eng_done_poly_fail
);

  localparam int NUM_PORTS = 7;

  // Sequencer Port 1 memory wires
  logic              p1_req_valid;
  logic              p1_req_ready;
  logic              p1_we;
  logic [CTX_W-1:0]  p1_ctx_id;
  logic [3:0]        p1_bank_id;
  logic [5:0]        p1_poly_idx;
  logic [4:0]        p1_word_idx;
  logic [WORD_W-1:0] p1_wdata;
  logic [WORD_W-1:0] p1_rdata;
  logic              p1_rvalid;

  // Packed 7-port memory buses
  logic [NUM_PORTS-1:0]        mem_req_valid;
  logic [NUM_PORTS-1:0]        mem_req_ready;
  logic [NUM_PORTS-1:0]        mem_we;
  logic [NUM_PORTS*CTX_W-1:0]  mem_ctx_id;
  logic [NUM_PORTS*4-1:0]      mem_bank_id;
  logic [NUM_PORTS*6-1:0]      mem_poly_idx;
  logic [NUM_PORTS*5-1:0]      mem_word_idx;
  logic [NUM_PORTS*WORD_W-1:0] mem_wdata;
  logic [NUM_PORTS*WORD_W-1:0] mem_rdata;
  logic [NUM_PORTS-1:0]        mem_rvalid;

  assign mem_req_valid = {p6_req_valid, p5_req_valid, p4_req_valid, p3_req_valid, p2_req_valid, p1_req_valid, p0_req_valid};
  assign {p6_req_ready, p5_req_ready, p4_req_ready, p3_req_ready, p2_req_ready, p1_req_ready, p0_req_ready} = mem_req_ready;
  assign mem_we        = {p6_we, p5_we, p4_we, p3_we, p2_we, p1_we, p0_we};
  assign mem_ctx_id    = {{CTX_W{1'b0}}, {CTX_W{1'b0}}, {CTX_W{1'b0}}, {CTX_W{1'b0}}, {CTX_W{1'b0}}, p1_ctx_id, {CTX_W{1'b0}}};
  assign mem_bank_id   = {p6_bank_id, p5_bank_id, p4_bank_id, p3_bank_id, p2_bank_id, p1_bank_id, p0_bank_id};
  assign mem_poly_idx  = {p6_poly_idx, p5_poly_idx, p4_poly_idx, p3_poly_idx, p2_poly_idx, p1_poly_idx, p0_poly_idx};
  assign mem_word_idx  = {p6_word_idx, p5_word_idx, p4_word_idx, p3_word_idx, p2_word_idx, p1_word_idx, p0_word_idx};
  assign mem_wdata     = {p6_wdata, p5_wdata, p4_wdata, p3_wdata, p2_wdata, p1_wdata, p0_wdata};

  assign p0_rdata = mem_rdata[0*WORD_W +: WORD_W];
  assign p1_rdata = mem_rdata[1*WORD_W +: WORD_W];
  assign p2_rdata = mem_rdata[2*WORD_W +: WORD_W];
  assign p3_rdata = mem_rdata[3*WORD_W +: WORD_W];
  assign p4_rdata = mem_rdata[4*WORD_W +: WORD_W];
  assign p5_rdata = mem_rdata[5*WORD_W +: WORD_W];
  assign p6_rdata = mem_rdata[6*WORD_W +: WORD_W];

  assign {p6_rvalid, p5_rvalid, p4_rvalid, p3_rvalid, p2_rvalid, p1_rvalid, p0_rvalid} = mem_rvalid;

  /* verilator lint_off UNUSED */
  logic _unused_p1;
  assign _unused_p1 = &{1'b0, p1_req_ready};
  /* verilator lint_on UNUSED */

  // rho_tag cache directory wires
  logic [CTX_W-1:0] rho_chk_ctx_id;
  logic [255:0]     rho_chk_val;
  logic [1:0]       rho_chk_lvl;
  logic             rho_cache_hit;
  logic             rho_upd_valid;
  logic [CTX_W-1:0] rho_upd_ctx_id;
  logic [255:0]     rho_upd_val;
  logic [1:0]       rho_upd_lvl;

  // Sequencer <-> Arbiter command wires
  logic        seq_ntt_cmd_valid, seq_ntt_cmd_ready;
  logic [3:0]  seq_ntt_cmd_op;
  logic [1:0]  seq_ntt_cmd_lvl;
  logic [3:0]  seq_ntt_src_a_bank, seq_ntt_src_b_bank, seq_ntt_dst_bank;
  logic [5:0]  seq_ntt_src_a_poly, seq_ntt_src_b_poly, seq_ntt_dst_poly;
  logic        seq_ntt_done_valid, seq_ntt_done_fail;

  logic        seq_pwm_cmd_valid, seq_pwm_cmd_ready;
  logic [3:0]  seq_pwm_cmd_op;
  logic [1:0]  seq_pwm_cmd_lvl;
  logic [3:0]  seq_pwm_src_a_bank, seq_pwm_src_b_bank, seq_pwm_dst_bank;
  logic [5:0]  seq_pwm_src_a_poly, seq_pwm_src_b_poly, seq_pwm_dst_poly;
  logic        seq_pwm_done_valid, seq_pwm_done_fail;

  logic        seq_k0_cmd_valid, seq_k0_cmd_ready;
  logic [3:0]  seq_k0_cmd_op;
  logic [1:0]  seq_k0_cmd_lvl;
  logic [3:0]  seq_k0_src_a_bank, seq_k0_src_b_bank, seq_k0_dst_bank;
  logic [5:0]  seq_k0_src_a_poly, seq_k0_src_b_poly, seq_k0_dst_poly;
  logic [15:0] seq_k0_cmd_nonce;
  logic        seq_k0_done_valid, seq_k0_done_fail;

  logic        seq_k1_cmd_valid, seq_k1_cmd_ready;
  logic [3:0]  seq_k1_cmd_op;
  logic [1:0]  seq_k1_cmd_lvl;
  logic [3:0]  seq_k1_src_a_bank, seq_k1_src_b_bank, seq_k1_dst_bank;
  logic [5:0]  seq_k1_src_a_poly, seq_k1_src_b_poly, seq_k1_dst_poly;
  logic [15:0] seq_k1_cmd_nonce;
  logic        seq_k1_done_valid, seq_k1_done_fail;

  logic        seq_aux_cmd_valid, seq_aux_cmd_ready;
  logic [3:0]  seq_aux_cmd_op;
  logic [1:0]  seq_aux_cmd_lvl;
  logic [3:0]  seq_aux_src_a_bank, seq_aux_src_b_bank, seq_aux_dst_bank;
  logic [5:0]  seq_aux_src_a_poly, seq_aux_src_b_poly, seq_aux_dst_poly;
  logic        seq_aux_done_valid, seq_aux_done_fail;

  // Slice-parallel group lanes are unused in this wrapper (GRP_PORT = -1)
  /* verilator lint_off UNUSED */
  logic [3:0]          grp_req_ready_nc;
  logic [4*WORD_W-1:0] grp_rdata_nc;
  logic [3:0]          grp_rvalid_nc;
  // Slice-local context lanes are unused in this wrapper (LOC_PORT = -1)
  logic [NUM_CTX-1:0]        loc_req_ready_nc;
  logic [NUM_CTX*WORD_W-1:0] loc_rdata_nc;
  logic [NUM_CTX-1:0]        loc_rvalid_nc;
  /* verilator lint_on UNUSED */

  ctx_mem_pool #(
    .NUM_CTX     (NUM_CTX),
    .CTX_W       (CTX_W),
    .WORD_W      (WORD_W),
    .CACHE_MAT_A (CACHE_MAT_A),
    .NUM_PORTS   (NUM_PORTS)
  ) u_mem_pool (
    .clk_sys           (clk_sys),
    .rst_n             (rst_n),
    .soft_reset        ({NUM_CTX{1'b0}}),
    .mem_req_valid     (mem_req_valid),
    .mem_req_ready     (mem_req_ready),
    .mem_we            (mem_we),
    .mem_ctx_id        (mem_ctx_id),
    .mem_bank_id       (mem_bank_id),
    .mem_poly_idx      (mem_poly_idx),
    .mem_word_idx      (mem_word_idx),
    .mem_wdata         (mem_wdata),
    .mem_rdata         (mem_rdata),
    .mem_rvalid        (mem_rvalid),
    .port_slice_vld_i  ('0),
    .grp_req_valid     (4'h0),
    .grp_req_ready     (grp_req_ready_nc),
    .grp_we            (4'h0),
    .grp_ctx_id        ('0),
    .grp_bank_id       (16'd0),
    .grp_poly_idx      (24'd0),
    .grp_word_idx      (20'd0),
    .grp_wdata         ('0),
    .grp_rdata         (grp_rdata_nc),
    .grp_rvalid        (grp_rvalid_nc),
    .loc_req_valid     ({NUM_CTX{1'b0}}),
    .loc_req_ready     (loc_req_ready_nc),
    .loc_we            ({NUM_CTX{1'b0}}),
    .loc_ctx_id        ('0),
    .loc_bank_id       ('0),
    .loc_poly_idx      ('0),
    .loc_word_idx      ('0),
    .loc_wdata         ('0),
    .loc_rdata         (loc_rdata_nc),
    .loc_rvalid        (loc_rvalid_nc),
    .loc_slice_vld_i   ('0),
    .rho_chk_ctx_id    (rho_chk_ctx_id),
    .rho_chk_val       (rho_chk_val),
    .rho_chk_lvl       (rho_chk_lvl),
    .rho_cache_hit     (rho_cache_hit),
    .rho_upd_valid     (rho_upd_valid),
    .rho_upd_ctx_id    (rho_upd_ctx_id),
    .rho_upd_val       (rho_upd_val),
    .rho_upd_lvl       (rho_upd_lvl),
    .rho_inv_valid     (1'b0),
    .rho_inv_ctx_id    ({CTX_W{1'b0}}),
    .rho_tag_valid_vec (rho_tag_valid_vec)
  );

  ctx_sequencer #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W)
  ) u_seq (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         (soft_reset),
    .my_ctx_id          ({CTX_W{1'b0}}),
    .job_valid          (job_valid),
    .job_ready          (job_ready),
    .job_op             (job_op),
    .job_lvl            (job_lvl),
    .job_hedged         (job_hedged),
    .job_ext_mu         (job_ext_mu),
    .job_done           (job_done),
    .verify_valid       (verify_valid),
    .cache_hit          (cache_hit),
    .final_kappa        (final_kappa),
    .spec_hit_pulse     (spec_hit_pulse),
    .rho_chk_ctx_id     (rho_chk_ctx_id),
    .rho_chk_val        (rho_chk_val),
    .rho_chk_lvl        (rho_chk_lvl),
    .rho_cache_hit      (rho_cache_hit),
    .rho_upd_valid      (rho_upd_valid),
    .rho_upd_ctx_id     (rho_upd_ctx_id),
    .rho_upd_val        (rho_upd_val),
    .rho_upd_lvl        (rho_upd_lvl),
    .mem_req_valid      (p1_req_valid),
    .mem_req_ready      (p1_req_ready),
    .mem_we             (p1_we),
    .mem_ctx_id         (p1_ctx_id),
    .mem_bank_id        (p1_bank_id),
    .mem_poly_idx       (p1_poly_idx),
    .mem_word_idx       (p1_word_idx),
    .mem_wdata          (p1_wdata),
    .mem_rdata          (p1_rdata),
    .mem_rvalid         (p1_rvalid),
    .ntt_cmd_valid      (seq_ntt_cmd_valid),
    .ntt_cmd_ready      (seq_ntt_cmd_ready),
    .ntt_cmd_engine_op  (seq_ntt_cmd_op),
    .ntt_cmd_sec_lvl    (seq_ntt_cmd_lvl),
    .ntt_cmd_src_a_bank (seq_ntt_src_a_bank),
    .ntt_cmd_src_a_poly (seq_ntt_src_a_poly),
    .ntt_cmd_src_b_bank (seq_ntt_src_b_bank),
    .ntt_cmd_src_b_poly (seq_ntt_src_b_poly),
    .ntt_cmd_dst_bank   (seq_ntt_dst_bank),
    .ntt_cmd_dst_poly   (seq_ntt_dst_poly),
    .ntt_done_valid     (seq_ntt_done_valid),
    .ntt_done_poly_fail (seq_ntt_done_fail),
    .pwm_cmd_valid      (seq_pwm_cmd_valid),
    .pwm_cmd_ready      (seq_pwm_cmd_ready),
    .pwm_cmd_engine_op  (seq_pwm_cmd_op),
    .pwm_cmd_sec_lvl    (seq_pwm_cmd_lvl),
    .pwm_cmd_src_a_bank (seq_pwm_src_a_bank),
    .pwm_cmd_src_a_poly (seq_pwm_src_a_poly),
    .pwm_cmd_src_b_bank (seq_pwm_src_b_bank),
    .pwm_cmd_src_b_poly (seq_pwm_src_b_poly),
    .pwm_cmd_dst_bank   (seq_pwm_dst_bank),
    .pwm_cmd_dst_poly   (seq_pwm_dst_poly),
    .pwm_done_valid     (seq_pwm_done_valid),
    .pwm_done_poly_fail (seq_pwm_done_fail),
    .k0_cmd_valid       (seq_k0_cmd_valid),
    .k0_cmd_ready       (seq_k0_cmd_ready),
    .k0_cmd_engine_op   (seq_k0_cmd_op),
    .k0_cmd_sec_lvl     (seq_k0_cmd_lvl),
    .k0_cmd_src_a_bank  (seq_k0_src_a_bank),
    .k0_cmd_src_a_poly  (seq_k0_src_a_poly),
    .k0_cmd_src_b_bank  (seq_k0_src_b_bank),
    .k0_cmd_src_b_poly  (seq_k0_src_b_poly),
    .k0_cmd_dst_bank    (seq_k0_dst_bank),
    .k0_cmd_dst_poly    (seq_k0_dst_poly),
    .k0_cmd_nonce       (seq_k0_cmd_nonce),
    .k0_done_valid      (seq_k0_done_valid),
    .k0_done_poly_fail  (seq_k0_done_fail),
    .k1_cmd_valid       (seq_k1_cmd_valid),
    .k1_cmd_ready       (seq_k1_cmd_ready),
    .k1_cmd_engine_op   (seq_k1_cmd_op),
    .k1_cmd_sec_lvl     (seq_k1_cmd_lvl),
    .k1_cmd_src_a_bank  (seq_k1_src_a_bank),
    .k1_cmd_src_a_poly  (seq_k1_src_a_poly),
    .k1_cmd_src_b_bank  (seq_k1_src_b_bank),
    .k1_cmd_src_b_poly  (seq_k1_src_b_poly),
    .k1_cmd_dst_bank    (seq_k1_dst_bank),
    .k1_cmd_dst_poly    (seq_k1_dst_poly),
    .k1_cmd_nonce       (seq_k1_cmd_nonce),
    .k1_done_valid      (seq_k1_done_valid),
    .k1_done_poly_fail  (seq_k1_done_fail),
    .aux_cmd_valid      (seq_aux_cmd_valid),
    .aux_cmd_ready      (seq_aux_cmd_ready),
    .aux_cmd_engine_op  (seq_aux_cmd_op),
    .aux_cmd_sec_lvl    (seq_aux_cmd_lvl),
    .aux_cmd_src_a_bank (seq_aux_src_a_bank),
    .aux_cmd_src_a_poly (seq_aux_src_a_poly),
    .aux_cmd_src_b_bank (seq_aux_src_b_bank),
    .aux_cmd_src_b_poly (seq_aux_src_b_poly),
    .aux_cmd_dst_bank   (seq_aux_dst_bank),
    .aux_cmd_dst_poly   (seq_aux_dst_poly),
    .aux_done_valid     (seq_aux_done_valid),
    .aux_done_poly_fail (seq_aux_done_fail)
  );

  // 5x engine_arbiter instances (NUM_CTX=1, NUM_ENG=1 wire pass-through)
  /* verilator lint_off UNUSED */
  logic [15:0] _unused_sb_ntt, _unused_sb_pwm, _unused_sb_aux;
  logic [4:0]  _unused_inflight;
  /* verilator lint_on UNUSED */

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16)) u_arb_ntt (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         ({NUM_CTX{1'b0}}),
    .ctx_cmd_valid      (seq_ntt_cmd_valid),
    .ctx_cmd_ready      (seq_ntt_cmd_ready),
    .ctx_cmd_engine_op  (seq_ntt_cmd_op),
    .ctx_cmd_sec_lvl    (seq_ntt_cmd_lvl),
    .ctx_cmd_src_a_bank (seq_ntt_src_a_bank),
    .ctx_cmd_src_a_poly (seq_ntt_src_a_poly),
    .ctx_cmd_src_b_bank (seq_ntt_src_b_bank),
    .ctx_cmd_src_b_poly (seq_ntt_src_b_poly),
    .ctx_cmd_dst_bank   (seq_ntt_dst_bank),
    .ctx_cmd_dst_poly   (seq_ntt_dst_poly),
    .ctx_cmd_sideband   (16'd0),
    .ctx_done_valid     (seq_ntt_done_valid),
    .ctx_done_poly_fail (seq_ntt_done_fail),
    .eng_cmd_valid      (ntt_eng_cmd_valid),
    .eng_cmd_ready      (ntt_eng_cmd_ready),
    .eng_cmd_ctx_id     (ntt_eng_cmd_ctx_id),
    .eng_cmd_engine_op  (ntt_eng_cmd_op),
    .eng_cmd_sec_lvl    (ntt_eng_cmd_lvl),
    .eng_cmd_src_a_bank (ntt_eng_src_a_bank),
    .eng_cmd_src_a_poly (ntt_eng_src_a_poly),
    .eng_cmd_src_b_bank (ntt_eng_src_b_bank),
    .eng_cmd_src_b_poly (ntt_eng_src_b_poly),
    .eng_cmd_dst_bank   (ntt_eng_dst_bank),
    .eng_cmd_dst_poly   (ntt_eng_dst_poly),
    .eng_cmd_sideband   (_unused_sb_ntt),
    .eng_done_valid     (ntt_eng_done_valid),
    .eng_done_ctx_id    (ntt_eng_done_ctx_id),
    .eng_done_poly_fail (ntt_eng_done_poly_fail),
    .ctx_inflight       (_unused_inflight[0])
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16)) u_arb_pwm (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         ({NUM_CTX{1'b0}}),
    .ctx_cmd_valid      (seq_pwm_cmd_valid),
    .ctx_cmd_ready      (seq_pwm_cmd_ready),
    .ctx_cmd_engine_op  (seq_pwm_cmd_op),
    .ctx_cmd_sec_lvl    (seq_pwm_cmd_lvl),
    .ctx_cmd_src_a_bank (seq_pwm_src_a_bank),
    .ctx_cmd_src_a_poly (seq_pwm_src_a_poly),
    .ctx_cmd_src_b_bank (seq_pwm_src_b_bank),
    .ctx_cmd_src_b_poly (seq_pwm_src_b_poly),
    .ctx_cmd_dst_bank   (seq_pwm_dst_bank),
    .ctx_cmd_dst_poly   (seq_pwm_dst_poly),
    .ctx_cmd_sideband   (16'd0),
    .ctx_done_valid     (seq_pwm_done_valid),
    .ctx_done_poly_fail (seq_pwm_done_fail),
    .eng_cmd_valid      (pwm_eng_cmd_valid),
    .eng_cmd_ready      (pwm_eng_cmd_ready),
    .eng_cmd_ctx_id     (pwm_eng_cmd_ctx_id),
    .eng_cmd_engine_op  (pwm_eng_cmd_op),
    .eng_cmd_sec_lvl    (pwm_eng_cmd_lvl),
    .eng_cmd_src_a_bank (pwm_eng_src_a_bank),
    .eng_cmd_src_a_poly (pwm_eng_src_a_poly),
    .eng_cmd_src_b_bank (pwm_eng_src_b_bank),
    .eng_cmd_src_b_poly (pwm_eng_src_b_poly),
    .eng_cmd_dst_bank   (pwm_eng_dst_bank),
    .eng_cmd_dst_poly   (pwm_eng_dst_poly),
    .eng_cmd_sideband   (_unused_sb_pwm),
    .eng_done_valid     (pwm_eng_done_valid),
    .eng_done_ctx_id    (pwm_eng_done_ctx_id),
    .eng_done_poly_fail (pwm_eng_done_poly_fail),
    .ctx_inflight       (_unused_inflight[1])
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16)) u_arb_k0 (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         ({NUM_CTX{1'b0}}),
    .ctx_cmd_valid      (seq_k0_cmd_valid),
    .ctx_cmd_ready      (seq_k0_cmd_ready),
    .ctx_cmd_engine_op  (seq_k0_cmd_op),
    .ctx_cmd_sec_lvl    (seq_k0_cmd_lvl),
    .ctx_cmd_src_a_bank (seq_k0_src_a_bank),
    .ctx_cmd_src_a_poly (seq_k0_src_a_poly),
    .ctx_cmd_src_b_bank (seq_k0_src_b_bank),
    .ctx_cmd_src_b_poly (seq_k0_src_b_poly),
    .ctx_cmd_dst_bank   (seq_k0_dst_bank),
    .ctx_cmd_dst_poly   (seq_k0_dst_poly),
    .ctx_cmd_sideband   (seq_k0_cmd_nonce),
    .ctx_done_valid     (seq_k0_done_valid),
    .ctx_done_poly_fail (seq_k0_done_fail),
    .eng_cmd_valid      (k0_eng_cmd_valid),
    .eng_cmd_ready      (k0_eng_cmd_ready),
    .eng_cmd_ctx_id     (k0_eng_cmd_ctx_id),
    .eng_cmd_engine_op  (k0_eng_cmd_op),
    .eng_cmd_sec_lvl    (k0_eng_cmd_lvl),
    .eng_cmd_src_a_bank (k0_eng_src_a_bank),
    .eng_cmd_src_a_poly (k0_eng_src_a_poly),
    .eng_cmd_src_b_bank (k0_eng_src_b_bank),
    .eng_cmd_src_b_poly (k0_eng_src_b_poly),
    .eng_cmd_dst_bank   (k0_eng_dst_bank),
    .eng_cmd_dst_poly   (k0_eng_dst_poly),
    .eng_cmd_sideband   (k0_eng_cmd_nonce),
    .eng_done_valid     (k0_eng_done_valid),
    .eng_done_ctx_id    (k0_eng_done_ctx_id),
    .eng_done_poly_fail (k0_eng_done_poly_fail),
    .ctx_inflight       (_unused_inflight[2])
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16)) u_arb_k1 (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         ({NUM_CTX{1'b0}}),
    .ctx_cmd_valid      (seq_k1_cmd_valid),
    .ctx_cmd_ready      (seq_k1_cmd_ready),
    .ctx_cmd_engine_op  (seq_k1_cmd_op),
    .ctx_cmd_sec_lvl    (seq_k1_cmd_lvl),
    .ctx_cmd_src_a_bank (seq_k1_src_a_bank),
    .ctx_cmd_src_a_poly (seq_k1_src_a_poly),
    .ctx_cmd_src_b_bank (seq_k1_src_b_bank),
    .ctx_cmd_src_b_poly (seq_k1_src_b_poly),
    .ctx_cmd_dst_bank   (seq_k1_dst_bank),
    .ctx_cmd_dst_poly   (seq_k1_dst_poly),
    .ctx_cmd_sideband   (seq_k1_cmd_nonce),
    .ctx_done_valid     (seq_k1_done_valid),
    .ctx_done_poly_fail (seq_k1_done_fail),
    .eng_cmd_valid      (k1_eng_cmd_valid),
    .eng_cmd_ready      (k1_eng_cmd_ready),
    .eng_cmd_ctx_id     (k1_eng_cmd_ctx_id),
    .eng_cmd_engine_op  (k1_eng_cmd_op),
    .eng_cmd_sec_lvl    (k1_eng_cmd_lvl),
    .eng_cmd_src_a_bank (k1_eng_src_a_bank),
    .eng_cmd_src_a_poly (k1_eng_src_a_poly),
    .eng_cmd_src_b_bank (k1_eng_src_b_bank),
    .eng_cmd_src_b_poly (k1_eng_src_b_poly),
    .eng_cmd_dst_bank   (k1_eng_dst_bank),
    .eng_cmd_dst_poly   (k1_eng_dst_poly),
    .eng_cmd_sideband   (k1_eng_cmd_nonce),
    .eng_done_valid     (k1_eng_done_valid),
    .eng_done_ctx_id    (k1_eng_done_ctx_id),
    .eng_done_poly_fail (k1_eng_done_poly_fail),
    .ctx_inflight       (_unused_inflight[3])
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16)) u_arb_aux (
    .clk_sys            (clk_sys),
    .rst_n              (rst_n),
    .soft_reset         ({NUM_CTX{1'b0}}),
    .ctx_cmd_valid      (seq_aux_cmd_valid),
    .ctx_cmd_ready      (seq_aux_cmd_ready),
    .ctx_cmd_engine_op  (seq_aux_cmd_op),
    .ctx_cmd_sec_lvl    (seq_aux_cmd_lvl),
    .ctx_cmd_src_a_bank (seq_aux_src_a_bank),
    .ctx_cmd_src_a_poly (seq_aux_src_a_poly),
    .ctx_cmd_src_b_bank (seq_aux_src_b_bank),
    .ctx_cmd_src_b_poly (seq_aux_src_b_poly),
    .ctx_cmd_dst_bank   (seq_aux_dst_bank),
    .ctx_cmd_dst_poly   (seq_aux_dst_poly),
    .ctx_cmd_sideband   (16'd0),
    .ctx_done_valid     (seq_aux_done_valid),
    .ctx_done_poly_fail (seq_aux_done_fail),
    .eng_cmd_valid      (aux_eng_cmd_valid),
    .eng_cmd_ready      (aux_eng_cmd_ready),
    .eng_cmd_ctx_id     (aux_eng_cmd_ctx_id),
    .eng_cmd_engine_op  (aux_eng_cmd_op),
    .eng_cmd_sec_lvl    (aux_eng_cmd_lvl),
    .eng_cmd_src_a_bank (aux_eng_src_a_bank),
    .eng_cmd_src_a_poly (aux_eng_src_a_poly),
    .eng_cmd_src_b_bank (aux_eng_src_b_bank),
    .eng_cmd_src_b_poly (aux_eng_src_b_poly),
    .eng_cmd_dst_bank   (aux_eng_dst_bank),
    .eng_cmd_dst_poly   (aux_eng_dst_poly),
    .eng_cmd_sideband   (_unused_sb_aux),
    .eng_done_valid     (aux_eng_done_valid),
    .eng_done_ctx_id    (aux_eng_done_ctx_id),
    .eng_done_poly_fail (aux_eng_done_poly_fail),
    .ctx_inflight       (_unused_inflight[4])
  );

endmodule : tb_fsm_kv_wrap
