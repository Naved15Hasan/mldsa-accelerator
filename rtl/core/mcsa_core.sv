// =============================================================================
// File        : rtl/core/mcsa_core.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : Full Integrated ML-DSA Core (T12_FULL_CORE_INTEGRATION).
//               Integrates Team 4 memory/arbiters/sequencer with all Teams 1-3
//               RTL datapath engines (zero behavioral stubs):
//                 - ctx_mem_pool (28 BRAM36/ctx, 184-bit bus, 2-cycle read,
//                   Matrix-A 256-bit rho_tag cache directory)
//                 - NUM_CTX x ctx_sequencer (KeyGen, Verify, 2-stage Spec Sign)
//                 - 5 x engine_arbiter (pass-through when NUM_CTX=1)
//               S2_11 (Action Plan Ranks 4.1 / 4.2) clean NUM_CTX >= 2:
//                 - ctx_sequencer[c] is a slice-local port (ctx_mem_pool
//                   LOC_PORT lane c, bound to context c's slices only), so the
//                   pool stays at 8 arbitration ports for every NUM_CTX and
//                   keeps the timing-closed gen_fast8_arb (wide arb removed).
//                 - rho_tag directory: parallel per-context rho_chk / rho_upd
//                   vectors (no shared check mux, no dropped updates).
//                 - NUM_CTX >= 2: host Keccak-1 commands (HASH_TR) interleave
//                   with busy contexts (host priority on a pending command)
//                   instead of waiting for every context to be idle.
//                 - aux_out_ctx_id tags the HINT_PACK stream with its context.
//                 - Team 1: ntt_8bfu, pwm_8lane
//                 - Team 2: hash_keccak0 (mu_gen + rej_ntt_poly), hash_keccak1
//                 - Team 3: aux_poly_units, packer_8mode
// =============================================================================

module mcsa_core #(
  parameter int NUM_CTX     = mcsa_pkg::NUM_CTX,
  parameter int CTX_W       = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1,
  parameter int WORD_W             = mcsa_pkg::WORD_W,
  parameter int CACHE_MAT_A        = 1,
  parameter bit HOST_USE_PRE_SLICE = 1'b0,
  parameter bit PIPE_RST_FANOUT    = 1'b0
) (
  input  logic                       clk_sys,
  /* verilator lint_off SYNCASYNCNET */
  input  logic                       rst_n,
  /* verilator lint_on SYNCASYNCNET */
  input  logic [NUM_CTX-1:0]         soft_reset,

  // Job Control & Telemetry (per-context)
  input  logic [NUM_CTX-1:0]         job_valid,
  output logic [NUM_CTX-1:0]         job_ready,
  input  logic [NUM_CTX*2-1:0]       job_op,
  input  logic [NUM_CTX*2-1:0]       job_lvl,
  input  logic [NUM_CTX-1:0]         job_hedged,
  input  logic [NUM_CTX-1:0]         job_ext_mu,
  output logic [NUM_CTX-1:0]         job_done,
  output logic [NUM_CTX-1:0]         verify_valid,
  output logic [NUM_CTX-1:0]         cache_hit,
  output logic [NUM_CTX*16-1:0]      final_kappa,
  output logic [NUM_CTX-1:0]         spec_hit_pulse,
  output logic [NUM_CTX-1:0]         rho_tag_valid_vec,

  // HPM Engine Activity Telemetry
  output logic                       ntt_busy,
  output logic                       pwm_busy,
  output logic                       k0_busy,
  output logic                       k1_busy,
  output logic                       aux_busy,
  output logic                       packer_busy,

  // Host / DMA Unified Polynomial Memory Port (Port 0 of ctx_mem_pool)
  input  logic                       host_mem_req_valid,
  output logic                       host_mem_req_ready,
  input  logic                       host_mem_we,
  input  logic [CTX_W-1:0]           host_mem_ctx_id,
  input  logic [3:0]                 host_mem_bank_id,
  input  logic [5:0]                 host_mem_poly_idx,
  input  logic [4:0]                 host_mem_word_idx,
  input  logic [WORD_W-1:0]          host_mem_wdata,
  output logic [WORD_W-1:0]          host_mem_rdata,
  output logic                       host_mem_rvalid,
  // S2_12: NUM_CTX >= 2 carries one registered 4-bit slice group per context
  /* verilator lint_off UNUSED */
  input  logic [((NUM_CTX > 1) ? NUM_CTX : 1)*4-1:0] host_mem_slice_vld,
  /* verilator lint_on UNUSED */

  // 64-bit AXI-Stream Message Front-End -> hash_keccak0 (mu_gen)
  input  logic [63:0]                s_axis_tdata,
  input  logic [7:0]                 s_axis_tkeep,
  input  logic                       s_axis_tvalid,
  output logic                       s_axis_tready,
  input  logic                       s_axis_tlast,
  input  logic [CTX_W-1:0]           s_axis_ctx_id,
  input  logic                       s_axis_ext_mu_mode,
  input  logic [7:0]                 s_axis_ctx_len,
  output logic                       mu_done,
  output logic [CTX_W-1:0]           mu_done_ctx_id,

  // 8-Mode Bit-Packer/Unpacker Host Port -> packer_8mode
  input  logic                       pack_cmd_valid,
  output logic                       pack_cmd_ready,
  input  logic [CTX_W-1:0]           pack_cmd_ctx_id,
  input  logic [3:0]                 pack_cmd_engine_op,
  input  logic [2:0]                 pack_cmd_width_mode,
  input  logic [1:0]                 pack_cmd_sec_lvl,
  input  logic [3:0]                 pack_cmd_src_a_bank,
  input  logic [5:0]                 pack_cmd_src_a_poly,
  input  logic [3:0]                 pack_cmd_dst_bank,
  input  logic [5:0]                 pack_cmd_dst_poly,
  output logic                       pack_done_valid,
  output logic [CTX_W-1:0]           pack_done_ctx_id,
  output logic                       pack_poly_fail_flag,
  output logic                       pack_out_tvalid,
  input  logic                       pack_out_tready,
  output logic [63:0]                pack_out_tdata,
  output logic                       pack_out_tlast,
  input  logic                       pack_in_tvalid,
  output logic                       pack_in_tready,
  input  logic [63:0]                pack_in_tdata,
  input  logic                       pack_in_tlast,

  // Aux Poly Units Hint Streams & Idle-Time Host Aux / Keccak-1 Command Ports
  output logic                       aux_out_tvalid,
  input  logic                       aux_out_tready,
  output logic [63:0]                aux_out_tdata,
  output logic                       aux_out_tlast,
  output logic [CTX_W-1:0]           aux_out_ctx_id,
  input  logic                       aux_in_tvalid,
  output logic                       aux_in_tready,
  input  logic [63:0]                aux_in_tdata,
  input  logic                       aux_in_tlast,
  output logic [8:0]                 aux_hint_weight,

  input  logic                       host_aux_cmd_valid,
  output logic                       host_aux_cmd_ready,
  input  logic [CTX_W-1:0]           host_aux_cmd_ctx_id,
  input  logic [3:0]                 host_aux_cmd_op,
  input  logic [1:0]                 host_aux_cmd_lvl,
  input  logic [3:0]                 host_aux_src_a_bank,
  input  logic [5:0]                 host_aux_src_a_poly,
  input  logic [3:0]                 host_aux_src_b_bank,
  input  logic [5:0]                 host_aux_src_b_poly,
  input  logic [3:0]                 host_aux_dst_bank,
  input  logic [5:0]                 host_aux_dst_poly,
  output logic                       host_aux_done_valid,
  output logic [CTX_W-1:0]           host_aux_done_ctx_id,
  output logic                       host_aux_done_poly_fail,

  input  logic                       host_k1_cmd_valid,
  output logic                       host_k1_cmd_ready,
  input  logic [CTX_W-1:0]           host_k1_cmd_ctx_id,
  input  logic [3:0]                 host_k1_cmd_op,
  input  logic [1:0]                 host_k1_cmd_lvl,
  input  logic [3:0]                 host_k1_src_a_bank,
  input  logic [5:0]                 host_k1_src_a_poly,
  input  logic [3:0]                 host_k1_src_b_bank,
  input  logic [5:0]                 host_k1_src_b_poly,
  input  logic [3:0]                 host_k1_dst_bank,
  input  logic [5:0]                 host_k1_dst_poly,
  input  logic [15:0]                host_k1_cmd_nonce,
  output logic                       host_k1_done_valid,
  output logic [CTX_W-1:0]           host_k1_done_ctx_id
);

  import mcsa_pkg::*;

  // Port layout on ctx_mem_pool (fixed 8 arbitration ports for every NUM_CTX):
  //   0 : Host / DMA
  //   1 : ctx_sequencer[0 .. NUM_CTX-1] (slice-local LOC_PORT: lane c is bound
  //       to context c's slices only; the regular mem_* port slot is unused)
  //   2 : ntt_8bfu
  //   3 : pwm_8lane (slice-parallel group port: 4 grp_* lanes, one per BRAM
  //       slice; the regular mem_* port slot is unused)
  //   4 : hash_keccak0
  //   5 : hash_keccak1
  //   6 : aux_poly_units
  //   7 : packer_8mode
  localparam int NUM_MEM_PORTS = 8;
  localparam int P_SEQ         = 1;
  localparam int P_NTT         = 2;
  localparam int P_PWM         = 3;
  localparam int P_K0          = 4;
  localparam int P_K1          = 5;
  localparam int P_AUX         = 6;
  localparam int P_PACK        = 7;

  // ---------------------------------------------------------------------------
  // Unified Multi-Port Memory Bus Wires
  // ---------------------------------------------------------------------------
  logic [NUM_MEM_PORTS-1:0]        mem_req_valid;
  logic [NUM_MEM_PORTS-1:0]        mem_req_ready;
  logic [NUM_MEM_PORTS-1:0]        mem_we;
  logic [NUM_MEM_PORTS*CTX_W-1:0]  mem_ctx_id;
  logic [NUM_MEM_PORTS*4-1:0]      mem_bank_id;
  logic [NUM_MEM_PORTS*6-1:0]      mem_poly_idx;
  logic [NUM_MEM_PORTS*5-1:0]      mem_word_idx;
  logic [NUM_MEM_PORTS*WORD_W-1:0] mem_wdata;
  logic [NUM_MEM_PORTS*WORD_W-1:0] mem_rdata;
  logic [NUM_MEM_PORTS-1:0]        mem_rvalid;
  // S2_12: per-(context, slice) registered request valids (SVC groups per port)
  localparam int SVC = (NUM_CTX > 1) ? NUM_CTX : 1;
  logic [NUM_MEM_PORTS*SVC*4-1:0]  mem_slice_vld;

  // Port 0: Host / DMA
  assign mem_req_valid[0]                  = host_mem_req_valid;
  assign mem_slice_vld[0*SVC*4 +: SVC*4]   = HOST_USE_PRE_SLICE ? host_mem_slice_vld : '0;
  assign host_mem_req_ready                = mem_req_ready[0];
  assign mem_we[0]                         = host_mem_we;
  assign mem_ctx_id[0*CTX_W +: CTX_W]      = host_mem_ctx_id;
  assign mem_bank_id[0*4 +: 4]             = host_mem_bank_id;
  assign mem_poly_idx[0*6 +: 6]            = host_mem_poly_idx;
  assign mem_word_idx[0*5 +: 5]            = host_mem_word_idx;
  assign mem_wdata[0*WORD_W +: WORD_W]     = host_mem_wdata;
  assign host_mem_rdata                    = mem_rdata[0*WORD_W +: WORD_W];
  assign host_mem_rvalid                   = mem_rvalid[0];

  // ---------------------------------------------------------------------------
  // pwm_8lane Slice-Parallel Lanes (S2_06 Rank 3.2): lane s <-> BRAM slice s
  //   A reads MAT_A (A*y/A*s1/A*z rows) or KSM (c_hat); B reads Y, W (Verify
  //   t1) or KSM; D (MSUB_SH13 accumulator) reads the W slice only; W writes
  //   the W slice (MATMUL rows, Verify) or KSM (c*s1, c*s2, c*t0).
  // ---------------------------------------------------------------------------
  localparam int         PWM_LANES   = 4;
  localparam int         PWM_WR_LANE = 2; // all lanes drive the same W-stream wdata
  localparam logic [3:0] PWM_A_LANES = 4'b1001;
  localparam logic [3:0] PWM_B_LANES = 4'b1110;
  localparam logic [3:0] PWM_D_LANES = 4'b0100;
  localparam logic [3:0] PWM_W_LANES = 4'b1100;

  logic [PWM_LANES-1:0]        pwm_mem_req_valid;
  logic [PWM_LANES-1:0]        pwm_mem_req_ready;
  logic [PWM_LANES-1:0]        pwm_mem_we;
  logic [PWM_LANES*CTX_W-1:0]  pwm_mem_ctx_id;
  logic [PWM_LANES*4-1:0]      pwm_mem_bank_id;
  logic [PWM_LANES*6-1:0]      pwm_mem_poly_idx;
  logic [PWM_LANES*5-1:0]      pwm_mem_word_idx;
  logic [PWM_LANES*WORD_W-1:0] pwm_mem_wdata;
  logic [PWM_LANES*WORD_W-1:0] pwm_mem_rdata;
  logic [PWM_LANES-1:0]        pwm_mem_rvalid;

  // Regular P_PWM pool port slot is unused (requests arrive via grp_* lanes)
  assign mem_req_valid[P_PWM]                = 1'b0;
  assign mem_we[P_PWM]                       = 1'b0;
  assign mem_ctx_id[P_PWM*CTX_W +: CTX_W]    = {CTX_W{1'b0}};
  assign mem_bank_id[P_PWM*4 +: 4]           = 4'd0;
  assign mem_poly_idx[P_PWM*6 +: 6]          = 6'd0;
  assign mem_word_idx[P_PWM*5 +: 5]          = 5'd0;
  assign mem_wdata[P_PWM*WORD_W +: WORD_W]   = {WORD_W{1'b0}};
  // NUM_CTX >= 2: pre-decoded per-context group-lane valids from u_pwm (S2_12)
  logic [SVC*4-1:0] pwm_mem_slice_vld;
  assign mem_slice_vld[P_PWM*SVC*4 +: SVC*4] = (SVC > 1) ? pwm_mem_slice_vld : '0;

  /* verilator lint_off UNUSED */
  logic _unused_pwm_port;
  assign _unused_pwm_port = ^{mem_req_ready[P_PWM], mem_rvalid[P_PWM],
                              mem_rdata[P_PWM*WORD_W +: WORD_W]};
  logic [WORD_W-1:0] _unused_pwm_wdata;
  always_comb begin
    _unused_pwm_wdata = {WORD_W{1'b0}};
    for (int l = 0; l < PWM_LANES; l++) begin
      if (l != PWM_WR_LANE) _unused_pwm_wdata ^= pwm_mem_wdata[l*WORD_W +: WORD_W];
    end
  end
  logic _unused_pwm_slice_vld;
  assign _unused_pwm_slice_vld = (SVC > 1) ? 1'b0 : ^pwm_mem_slice_vld;
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // ctx_sequencer Slice-Local Lanes (S2_11 Rank 4.2): lane c <-> context c
  //   The sequencers reach ctx_mem_pool through the LOC_PORT lanes, so the
  //   regular P_SEQ pool port slot is unused for every NUM_CTX.
  // ---------------------------------------------------------------------------
  logic [NUM_CTX-1:0]        seq_mem_req_valid;
  logic [NUM_CTX-1:0]        seq_mem_req_ready;
  logic [NUM_CTX-1:0]        seq_mem_we;
  logic [NUM_CTX*CTX_W-1:0]  seq_mem_ctx_id;
  logic [NUM_CTX*4-1:0]      seq_mem_bank_id;
  logic [NUM_CTX*6-1:0]      seq_mem_poly_idx;
  logic [NUM_CTX*5-1:0]      seq_mem_word_idx;
  logic [NUM_CTX*WORD_W-1:0] seq_mem_wdata;
  logic [NUM_CTX*WORD_W-1:0] seq_mem_rdata;
  logic [NUM_CTX-1:0]        seq_mem_rvalid;
  logic [NUM_CTX*4-1:0]      seq_mem_slice_vld;

  assign mem_req_valid[P_SEQ]                = 1'b0;
  assign mem_we[P_SEQ]                       = 1'b0;
  assign mem_ctx_id[P_SEQ*CTX_W +: CTX_W]    = {CTX_W{1'b0}};
  assign mem_bank_id[P_SEQ*4 +: 4]           = 4'd0;
  assign mem_poly_idx[P_SEQ*6 +: 6]          = 6'd0;
  assign mem_word_idx[P_SEQ*5 +: 5]          = 5'd0;
  assign mem_wdata[P_SEQ*WORD_W +: WORD_W]   = {WORD_W{1'b0}};
  assign mem_slice_vld[P_SEQ*SVC*4 +: SVC*4] = '0;

  /* verilator lint_off UNUSED */
  logic _unused_seq_port;
  assign _unused_seq_port = ^{mem_req_ready[P_SEQ], mem_rvalid[P_SEQ],
                              mem_rdata[P_SEQ*WORD_W +: WORD_W]};
  /* verilator lint_on UNUSED */

  // ---------------------------------------------------------------------------
  // rho_tag Cache Directory Wires (S2_11 Rank 4.1: parallel per-context
  // check / update vectors straight into ctx_mem_pool, no shared mux)
  // ---------------------------------------------------------------------------
  logic [NUM_CTX*CTX_W-1:0] seq_rho_chk_ctx_id;
  logic [NUM_CTX*256-1:0]   seq_rho_chk_val;
  logic [NUM_CTX*2-1:0]     seq_rho_chk_lvl;
  logic [NUM_CTX-1:0]       seq_rho_cache_hit;
  logic [NUM_CTX-1:0]       seq_rho_upd_valid;
  logic [NUM_CTX*CTX_W-1:0] seq_rho_upd_ctx_id;
  logic [NUM_CTX*256-1:0]   seq_rho_upd_val;
  logic [NUM_CTX*2-1:0]     seq_rho_upd_lvl;

  // ---------------------------------------------------------------------------
  // Context Memory Pool (28 BRAM36/ctx + Matrix-A rho_tag Cache Directory)
  // ---------------------------------------------------------------------------
  function automatic logic [NUM_MEM_PORTS*4-1:0] calc_port_slice_mask(input int mode);
    logic [NUM_MEM_PORTS*4-1:0] m;
    m = '0;
    m[0*4 +: 4] = 4'b1111; // P_HOST: all 4 slices
    m[P_SEQ*4  +: 4] = (mode == 3) ? 4'b0000 : 4'b1000; // P_SEQ: BANK_META (slice 3) R/W[63:0]
    m[P_NTT*4  +: 4] = 4'b1110; // P_NTT: never MAT_A
    m[P_PWM*4  +: 4] = ((mode == 1) || (mode == 3)) ? 4'b1100 : 4'b1111; // P_PWM: reads all, writes WW/KSM
    m[P_K0*4   +: 4] = (mode == 2) ? 4'b1000 :
                       ((mode == 3) ? 4'b0001 : 4'b1001); // P_K0: reads META; writes MAT_A(full) & META[63:0]
    m[P_K1*4   +: 4] = (mode == 2) ? 4'b1000 : 4'b1010; // P_K1: reads KSM only; writes Y/KSM only
    m[P_AUX*4  +: 4] = 4'b1110; // P_AUX: never MAT_A
    m[P_PACK*4 +: 4] = 4'b1110; // P_PACK: never MAT_A
    return m;
  endfunction

  localparam logic [NUM_MEM_PORTS*4-1:0] CORE_PORT_SLICE_MASK       = calc_port_slice_mask(0);
  localparam logic [NUM_MEM_PORTS*4-1:0] CORE_PORT_WR_SLICE_MASK    = calc_port_slice_mask(1);
  localparam logic [NUM_MEM_PORTS*4-1:0] CORE_PORT_RD_SLICE_MASK    = calc_port_slice_mask(2);
  localparam logic [NUM_MEM_PORTS*4-1:0] CORE_PORT_WR_HI_SLICE_MASK = calc_port_slice_mask(3);

  function automatic logic [NUM_MEM_PORTS-1:0] calc_pre_slice_port_mask();
    logic [NUM_MEM_PORTS-1:0] m;
    m = '0;
    m[0]      = HOST_USE_PRE_SLICE;
    m[P_SEQ]  = 1'b1; // P_SEQ: BANK_META (slice 3) only
    m[P_NTT]  = 1'b1;
    m[P_PWM]  = 1'b1;
    m[P_K0]   = 1'b1;
    m[P_K1]   = 1'b1;
    m[P_AUX]  = 1'b1;
    m[P_PACK] = 1'b1;
    return m;
  endfunction
  localparam logic [NUM_MEM_PORTS-1:0] CORE_PRE_SLICE_PORT_MASK = calc_pre_slice_port_mask();

  // Optional per-submodule local reset distributor FFs (breaks ~16k CLR fanout at 150 MHz)
  logic               rst_mem_n, rst_arb_n, rst_ntt_n, rst_pwm_n;
  logic               rst_k0_n, rst_k1_n, rst_aux_n, rst_pack_n;
  logic [NUM_CTX-1:0] rst_seq_n;

  generate
    if (PIPE_RST_FANOUT) begin : gen_pipe_rst
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_mem_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_arb_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_ntt_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_pwm_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_k0_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_k1_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_aux_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic rst_pack_n_q;
`ifdef SYNTHESIS
      (* equivalent_register_removal = "no", max_fanout = 128 *)
`endif
      logic [NUM_CTX-1:0] rst_seq_n_q;

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          rst_mem_n_q  <= 1'b0;
          rst_arb_n_q  <= 1'b0;
          rst_ntt_n_q  <= 1'b0;
          rst_pwm_n_q  <= 1'b0;
          rst_k0_n_q   <= 1'b0;
          rst_k1_n_q   <= 1'b0;
          rst_aux_n_q  <= 1'b0;
          rst_pack_n_q <= 1'b0;
          rst_seq_n_q  <= {NUM_CTX{1'b0}};
        end else begin
          rst_mem_n_q  <= 1'b1;
          rst_arb_n_q  <= 1'b1;
          rst_ntt_n_q  <= 1'b1;
          rst_pwm_n_q  <= 1'b1;
          rst_k0_n_q   <= 1'b1;
          rst_k1_n_q   <= 1'b1;
          rst_aux_n_q  <= 1'b1;
          rst_pack_n_q <= 1'b1;
          rst_seq_n_q  <= {NUM_CTX{1'b1}};
        end
      end
      assign rst_mem_n  = rst_mem_n_q;
      assign rst_arb_n  = rst_arb_n_q;
      assign rst_ntt_n  = rst_ntt_n_q;
      assign rst_pwm_n  = rst_pwm_n_q;
      assign rst_k0_n   = rst_k0_n_q;
      assign rst_k1_n   = rst_k1_n_q;
      assign rst_aux_n  = rst_aux_n_q;
      assign rst_pack_n = rst_pack_n_q;
      assign rst_seq_n  = rst_seq_n_q;
    end else begin : gen_direct_rst
      assign rst_mem_n  = rst_n;
      assign rst_arb_n  = rst_n;
      assign rst_ntt_n  = rst_n;
      assign rst_pwm_n  = rst_n;
      assign rst_k0_n   = rst_n;
      assign rst_k1_n   = rst_n;
      assign rst_aux_n  = rst_n;
      assign rst_pack_n = rst_n;
      assign rst_seq_n  = {NUM_CTX{rst_n}};
    end
  endgenerate

  ctx_mem_pool #(
    .NUM_CTX             (NUM_CTX),
    .CTX_W               (CTX_W),
    .WORD_W              (WORD_W),
    .CACHE_MAT_A         (CACHE_MAT_A),
    .NUM_PORTS           (NUM_MEM_PORTS),
    .PORT_SLICE_MASK       (CORE_PORT_SLICE_MASK),
    .PORT_RD_SLICE_MASK    (CORE_PORT_RD_SLICE_MASK),
    .PORT_WR_SLICE_MASK    (CORE_PORT_WR_SLICE_MASK),
    .PORT_WR_HI_SLICE_MASK (CORE_PORT_WR_HI_SLICE_MASK),
    // Port 0 (host_mmio) pre-validates addresses at capture; all core ports are trusted
    .TRUSTED_PORT_MASK     ({NUM_MEM_PORTS{1'b1}}),
    .PRE_SLICE_PORT_MASK   (CORE_PRE_SLICE_PORT_MASK),
    .GRP_PORT              (P_PWM),
    .LOC_PORT              (P_SEQ),
    .PRE_CTX_SLICE         (NUM_CTX > 1)
  ) u_mem_pool (
    .clk_sys           (clk_sys),
    .rst_n             (rst_mem_n),
    .soft_reset        (soft_reset),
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
    .port_slice_vld_i  (mem_slice_vld),
    .grp_req_valid     (pwm_mem_req_valid),
    .grp_req_ready     (pwm_mem_req_ready),
    .grp_we            (pwm_mem_we),
    .grp_ctx_id        (pwm_mem_ctx_id),
    .grp_bank_id       (pwm_mem_bank_id),
    .grp_poly_idx      (pwm_mem_poly_idx),
    .grp_word_idx      (pwm_mem_word_idx),
    .grp_wdata         (pwm_mem_wdata[PWM_WR_LANE*WORD_W +: WORD_W]),
    .grp_rdata         (pwm_mem_rdata),
    .grp_rvalid        (pwm_mem_rvalid),
    .loc_req_valid     (seq_mem_req_valid),
    .loc_req_ready     (seq_mem_req_ready),
    .loc_we            (seq_mem_we),
    .loc_ctx_id        (seq_mem_ctx_id),
    .loc_bank_id       (seq_mem_bank_id),
    .loc_poly_idx      (seq_mem_poly_idx),
    .loc_word_idx      (seq_mem_word_idx),
    .loc_wdata         (seq_mem_wdata),
    .loc_rdata         (seq_mem_rdata),
    .loc_rvalid        (seq_mem_rvalid),
    .loc_slice_vld_i   (seq_mem_slice_vld),
    .rho_chk_ctx_id    (seq_rho_chk_ctx_id),
    .rho_chk_val       (seq_rho_chk_val),
    .rho_chk_lvl       (seq_rho_chk_lvl),
    .rho_cache_hit     (seq_rho_cache_hit),
    .rho_upd_valid     (seq_rho_upd_valid),
    .rho_upd_ctx_id    (seq_rho_upd_ctx_id),
    .rho_upd_val       (seq_rho_upd_val),
    .rho_upd_lvl       (seq_rho_upd_lvl),
    .rho_inv_valid     (1'b0),
    .rho_inv_ctx_id    ({CTX_W{1'b0}}),
    .rho_tag_valid_vec (rho_tag_valid_vec)
  );

  // ---------------------------------------------------------------------------
  // Per-Context Sequencer Instances & Engine Arbiter Buses
  // ---------------------------------------------------------------------------
  logic [NUM_CTX-1:0]      seq_ntt_cmd_valid, seq_ntt_cmd_ready;
  logic [NUM_CTX*4-1:0]    seq_ntt_cmd_op;
  logic [NUM_CTX*2-1:0]    seq_ntt_cmd_lvl;
  logic [NUM_CTX*4-1:0]    seq_ntt_src_a_bank, seq_ntt_src_b_bank, seq_ntt_dst_bank;
  logic [NUM_CTX*6-1:0]    seq_ntt_src_a_poly, seq_ntt_src_b_poly, seq_ntt_dst_poly;
  logic [NUM_CTX-1:0]      seq_ntt_done_valid, seq_ntt_done_fail;

  logic [NUM_CTX-1:0]      seq_pwm_cmd_valid, seq_pwm_cmd_ready;
  logic [NUM_CTX*4-1:0]    seq_pwm_cmd_op;
  logic [NUM_CTX*2-1:0]    seq_pwm_cmd_lvl;
  logic [NUM_CTX*4-1:0]    seq_pwm_src_a_bank, seq_pwm_src_b_bank, seq_pwm_dst_bank;
  logic [NUM_CTX*6-1:0]    seq_pwm_src_a_poly, seq_pwm_src_b_poly, seq_pwm_dst_poly;
  logic [NUM_CTX-1:0]      seq_pwm_done_valid, seq_pwm_done_fail;

  logic [NUM_CTX-1:0]      seq_k0_cmd_valid, seq_k0_cmd_ready;
  logic [NUM_CTX*4-1:0]    seq_k0_cmd_op;
  logic [NUM_CTX*2-1:0]    seq_k0_cmd_lvl;
  logic [NUM_CTX*4-1:0]    seq_k0_src_a_bank, seq_k0_src_b_bank, seq_k0_dst_bank;
  logic [NUM_CTX*6-1:0]    seq_k0_src_a_poly, seq_k0_src_b_poly, seq_k0_dst_poly;
  logic [NUM_CTX*16-1:0]   seq_k0_cmd_nonce;
  logic [NUM_CTX-1:0]      seq_k0_done_valid, seq_k0_done_fail;

  logic [NUM_CTX-1:0]      seq_k1_cmd_valid, seq_k1_cmd_ready;
  logic [NUM_CTX*4-1:0]    seq_k1_cmd_op;
  logic [NUM_CTX*2-1:0]    seq_k1_cmd_lvl;
  logic [NUM_CTX*4-1:0]    seq_k1_src_a_bank, seq_k1_src_b_bank, seq_k1_dst_bank;
  logic [NUM_CTX*6-1:0]    seq_k1_src_a_poly, seq_k1_src_b_poly, seq_k1_dst_poly;
  logic [NUM_CTX*16-1:0]   seq_k1_cmd_nonce;
  logic [NUM_CTX-1:0]      seq_k1_done_valid, seq_k1_done_fail;

  logic [NUM_CTX-1:0]      seq_aux_cmd_valid, seq_aux_cmd_ready;
  logic [NUM_CTX*4-1:0]    seq_aux_cmd_op;
  logic [NUM_CTX*2-1:0]    seq_aux_cmd_lvl;
  logic [NUM_CTX*4-1:0]    seq_aux_src_a_bank, seq_aux_src_b_bank, seq_aux_dst_bank;
  logic [NUM_CTX*6-1:0]    seq_aux_src_a_poly, seq_aux_src_b_poly, seq_aux_dst_poly;
  logic [NUM_CTX-1:0]      seq_aux_done_valid, seq_aux_done_fail;

  genvar gc;
  generate
    for (gc = 0; gc < NUM_CTX; gc++) begin : gen_seq
      // Slice-local lane gc: pre-sliced to BANK_META (slice 3) of context gc
      assign seq_mem_slice_vld[gc*4 +: 4] = {seq_mem_req_valid[gc], 3'b000};
      ctx_sequencer #(
        .CTX_W  (CTX_W),
        .WORD_W (WORD_W)
      ) u_seq (
        .clk_sys            (clk_sys),
        .rst_n              (rst_seq_n[gc]),
        .soft_reset         (soft_reset[gc]),
        .my_ctx_id          (gc[CTX_W-1:0]),
        .job_valid          (job_valid[gc]),
        .job_ready          (job_ready[gc]),
        .job_op             (job_op[gc*2 +: 2]),
        .job_lvl            (job_lvl[gc*2 +: 2]),
        .job_hedged         (job_hedged[gc]),
        .job_ext_mu         (job_ext_mu[gc]),
        .job_done           (job_done[gc]),
        .verify_valid       (verify_valid[gc]),
        .cache_hit          (cache_hit[gc]),
        .final_kappa        (final_kappa[gc*16 +: 16]),
        .spec_hit_pulse     (spec_hit_pulse[gc]),
        .rho_chk_ctx_id     (seq_rho_chk_ctx_id[gc*CTX_W +: CTX_W]),
        .rho_chk_val        (seq_rho_chk_val[gc*256 +: 256]),
        .rho_chk_lvl        (seq_rho_chk_lvl[gc*2 +: 2]),
        .rho_cache_hit      (seq_rho_cache_hit[gc]),
        .rho_upd_valid      (seq_rho_upd_valid[gc]),
        .rho_upd_ctx_id     (seq_rho_upd_ctx_id[gc*CTX_W +: CTX_W]),
        .rho_upd_val        (seq_rho_upd_val[gc*256 +: 256]),
        .rho_upd_lvl        (seq_rho_upd_lvl[gc*2 +: 2]),
        .mem_req_valid      (seq_mem_req_valid[gc]),
        .mem_req_ready      (seq_mem_req_ready[gc]),
        .mem_we             (seq_mem_we[gc]),
        .mem_ctx_id         (seq_mem_ctx_id[gc*CTX_W +: CTX_W]),
        .mem_bank_id        (seq_mem_bank_id[gc*4 +: 4]),
        .mem_poly_idx       (seq_mem_poly_idx[gc*6 +: 6]),
        .mem_word_idx       (seq_mem_word_idx[gc*5 +: 5]),
        .mem_wdata          (seq_mem_wdata[gc*WORD_W +: WORD_W]),
        .mem_rdata          (seq_mem_rdata[gc*WORD_W +: WORD_W]),
        .mem_rvalid         (seq_mem_rvalid[gc]),
        .ntt_cmd_valid      (seq_ntt_cmd_valid[gc]),
        .ntt_cmd_ready      (seq_ntt_cmd_ready[gc]),
        .ntt_cmd_engine_op  (seq_ntt_cmd_op[gc*4 +: 4]),
        .ntt_cmd_sec_lvl    (seq_ntt_cmd_lvl[gc*2 +: 2]),
        .ntt_cmd_src_a_bank (seq_ntt_src_a_bank[gc*4 +: 4]),
        .ntt_cmd_src_a_poly (seq_ntt_src_a_poly[gc*6 +: 6]),
        .ntt_cmd_src_b_bank (seq_ntt_src_b_bank[gc*4 +: 4]),
        .ntt_cmd_src_b_poly (seq_ntt_src_b_poly[gc*6 +: 6]),
        .ntt_cmd_dst_bank   (seq_ntt_dst_bank[gc*4 +: 4]),
        .ntt_cmd_dst_poly   (seq_ntt_dst_poly[gc*6 +: 6]),
        .ntt_done_valid     (seq_ntt_done_valid[gc]),
        .ntt_done_poly_fail (seq_ntt_done_fail[gc]),
        .pwm_cmd_valid      (seq_pwm_cmd_valid[gc]),
        .pwm_cmd_ready      (seq_pwm_cmd_ready[gc]),
        .pwm_cmd_engine_op  (seq_pwm_cmd_op[gc*4 +: 4]),
        .pwm_cmd_sec_lvl    (seq_pwm_cmd_lvl[gc*2 +: 2]),
        .pwm_cmd_src_a_bank (seq_pwm_src_a_bank[gc*4 +: 4]),
        .pwm_cmd_src_a_poly (seq_pwm_src_a_poly[gc*6 +: 6]),
        .pwm_cmd_src_b_bank (seq_pwm_src_b_bank[gc*4 +: 4]),
        .pwm_cmd_src_b_poly (seq_pwm_src_b_poly[gc*6 +: 6]),
        .pwm_cmd_dst_bank   (seq_pwm_dst_bank[gc*4 +: 4]),
        .pwm_cmd_dst_poly   (seq_pwm_dst_poly[gc*6 +: 6]),
        .pwm_done_valid     (seq_pwm_done_valid[gc]),
        .pwm_done_poly_fail (seq_pwm_done_fail[gc]),
        .k0_cmd_valid       (seq_k0_cmd_valid[gc]),
        .k0_cmd_ready       (seq_k0_cmd_ready[gc]),
        .k0_cmd_engine_op   (seq_k0_cmd_op[gc*4 +: 4]),
        .k0_cmd_sec_lvl     (seq_k0_cmd_lvl[gc*2 +: 2]),
        .k0_cmd_src_a_bank  (seq_k0_src_a_bank[gc*4 +: 4]),
        .k0_cmd_src_a_poly  (seq_k0_src_a_poly[gc*6 +: 6]),
        .k0_cmd_src_b_bank  (seq_k0_src_b_bank[gc*4 +: 4]),
        .k0_cmd_src_b_poly  (seq_k0_src_b_poly[gc*6 +: 6]),
        .k0_cmd_dst_bank    (seq_k0_dst_bank[gc*4 +: 4]),
        .k0_cmd_dst_poly    (seq_k0_dst_poly[gc*6 +: 6]),
        .k0_cmd_nonce       (seq_k0_cmd_nonce[gc*16 +: 16]),
        .k0_done_valid      (seq_k0_done_valid[gc]),
        .k0_done_poly_fail  (seq_k0_done_fail[gc]),
        .k1_cmd_valid       (seq_k1_cmd_valid[gc]),
        .k1_cmd_ready       (seq_k1_cmd_ready[gc]),
        .k1_cmd_engine_op   (seq_k1_cmd_op[gc*4 +: 4]),
        .k1_cmd_sec_lvl     (seq_k1_cmd_lvl[gc*2 +: 2]),
        .k1_cmd_src_a_bank  (seq_k1_src_a_bank[gc*4 +: 4]),
        .k1_cmd_src_a_poly  (seq_k1_src_a_poly[gc*6 +: 6]),
        .k1_cmd_src_b_bank  (seq_k1_src_b_bank[gc*4 +: 4]),
        .k1_cmd_src_b_poly  (seq_k1_src_b_poly[gc*6 +: 6]),
        .k1_cmd_dst_bank    (seq_k1_dst_bank[gc*4 +: 4]),
        .k1_cmd_dst_poly    (seq_k1_dst_poly[gc*6 +: 6]),
        .k1_cmd_nonce       (seq_k1_cmd_nonce[gc*16 +: 16]),
        .k1_done_valid      (seq_k1_done_valid[gc]),
        .k1_done_poly_fail  (seq_k1_done_fail[gc]),
        .aux_cmd_valid      (seq_aux_cmd_valid[gc]),
        .aux_cmd_ready      (seq_aux_cmd_ready[gc]),
        .aux_cmd_engine_op  (seq_aux_cmd_op[gc*4 +: 4]),
        .aux_cmd_sec_lvl    (seq_aux_cmd_lvl[gc*2 +: 2]),
        .aux_cmd_src_a_bank (seq_aux_src_a_bank[gc*4 +: 4]),
        .aux_cmd_src_a_poly (seq_aux_src_a_poly[gc*6 +: 6]),
        .aux_cmd_src_b_bank (seq_aux_src_b_bank[gc*4 +: 4]),
        .aux_cmd_src_b_poly (seq_aux_src_b_poly[gc*6 +: 6]),
        .aux_cmd_dst_bank   (seq_aux_dst_bank[gc*4 +: 4]),
        .aux_cmd_dst_poly   (seq_aux_dst_poly[gc*6 +: 6]),
        .aux_done_valid     (seq_aux_done_valid[gc]),
        .aux_done_poly_fail (seq_aux_done_fail[gc])
      );
    end
  endgenerate

  // ---------------------------------------------------------------------------
  // 5 x Engine Arbiters (Pass-Through when NUM_CTX=1)
  // ---------------------------------------------------------------------------
  logic             ntt_eng_cmd_valid, ntt_eng_cmd_ready;
  logic [CTX_W-1:0] ntt_eng_cmd_ctx_id;
  logic [3:0]       ntt_eng_cmd_op;
  logic [1:0]       ntt_eng_cmd_lvl;
  logic [3:0]       ntt_eng_src_a_bank, ntt_eng_src_b_bank, ntt_eng_dst_bank;
  logic [5:0]       ntt_eng_src_a_poly, ntt_eng_src_b_poly, ntt_eng_dst_poly;
  logic             ntt_eng_done_valid;
  logic [CTX_W-1:0] ntt_eng_done_ctx_id;
  logic             ntt_eng_done_fail;

  logic             pwm_eng_cmd_valid, pwm_eng_cmd_ready;
  logic [CTX_W-1:0] pwm_eng_cmd_ctx_id;
  logic [3:0]       pwm_eng_cmd_op;
  logic [1:0]       pwm_eng_cmd_lvl;
  logic [3:0]       pwm_eng_src_a_bank, pwm_eng_src_b_bank, pwm_eng_dst_bank;
  logic [5:0]       pwm_eng_src_a_poly, pwm_eng_src_b_poly, pwm_eng_dst_poly;
  logic             pwm_eng_done_valid;
  logic [CTX_W-1:0] pwm_eng_done_ctx_id;
  logic             pwm_eng_done_fail;

  logic             k0_eng_cmd_valid, k0_eng_cmd_ready;
  logic [CTX_W-1:0] k0_eng_cmd_ctx_id;
  logic [3:0]       k0_eng_cmd_op;
  logic [1:0]       k0_eng_cmd_lvl;
  logic [3:0]       k0_eng_src_a_bank, k0_eng_src_b_bank, k0_eng_dst_bank;
  logic [5:0]       k0_eng_src_a_poly, k0_eng_src_b_poly, k0_eng_dst_poly;
  logic [15:0]      k0_eng_cmd_nonce;
  logic             k0_eng_done_valid;
  logic [CTX_W-1:0] k0_eng_done_ctx_id;
  logic             k0_eng_done_fail;

  logic             arb_k1_cmd_valid, arb_k1_cmd_ready;
  logic [CTX_W-1:0] arb_k1_cmd_ctx_id;
  logic [3:0]       arb_k1_cmd_op;
  logic [1:0]       arb_k1_cmd_lvl;
  logic [3:0]       arb_k1_src_a_bank, arb_k1_src_b_bank, arb_k1_dst_bank;
  logic [5:0]       arb_k1_src_a_poly, arb_k1_src_b_poly, arb_k1_dst_poly;
  logic [15:0]      arb_k1_cmd_nonce;
  logic             arb_k1_done_valid;
  logic [CTX_W-1:0] arb_k1_done_ctx_id;
  logic             arb_k1_done_fail;

  logic             arb_aux_cmd_valid, arb_aux_cmd_ready;
  logic [CTX_W-1:0] arb_aux_cmd_ctx_id;
  logic [3:0]       arb_aux_cmd_op;
  logic [1:0]       arb_aux_cmd_lvl;
  logic [3:0]       arb_aux_src_a_bank, arb_aux_src_b_bank, arb_aux_dst_bank;
  logic [5:0]       arb_aux_src_a_poly, arb_aux_src_b_poly, arb_aux_dst_poly;
  logic             arb_aux_done_valid;
  logic [CTX_W-1:0] arb_aux_done_ctx_id;
  logic             arb_aux_done_fail;

  /* verilator lint_off UNUSED */
  logic [15:0]       _unused_sb_ntt, _unused_sb_pwm, _unused_sb_aux;
  logic [NUM_CTX-1:0] _unused_inflight_ntt, _unused_inflight_pwm,
                      _unused_inflight_k0,  _unused_inflight_k1,
                      _unused_inflight_aux;
  /* verilator lint_on UNUSED */

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16), .REG_CTX_SEL(1), .REG_CMD_SLOT(1)) u_arb_ntt (
    .clk_sys            (clk_sys),
    .rst_n              (rst_arb_n),
    .soft_reset         (soft_reset),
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
    .ctx_cmd_sideband   ({(NUM_CTX*16){1'b0}}),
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
    .eng_done_poly_fail (ntt_eng_done_fail),
    .ctx_inflight       (_unused_inflight_ntt)
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16), .REG_CTX_SEL(1), .REG_CMD_SLOT(1)) u_arb_pwm (
    .clk_sys            (clk_sys),
    .rst_n              (rst_arb_n),
    .soft_reset         (soft_reset),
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
    .ctx_cmd_sideband   ({(NUM_CTX*16){1'b0}}),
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
    .eng_done_poly_fail (pwm_eng_done_fail),
    .ctx_inflight       (_unused_inflight_pwm)
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16), .REG_CTX_SEL(1), .REG_CMD_SLOT(1)) u_arb_k0 (
    .clk_sys            (clk_sys),
    .rst_n              (rst_arb_n),
    .soft_reset         (soft_reset),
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
    .eng_done_poly_fail (k0_eng_done_fail),
    .ctx_inflight       (_unused_inflight_k0)
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16), .REG_CTX_SEL(1), .REG_CMD_SLOT(1)) u_arb_k1 (
    .clk_sys            (clk_sys),
    .rst_n              (rst_arb_n),
    .soft_reset         (soft_reset),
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
    .eng_cmd_valid      (arb_k1_cmd_valid),
    .eng_cmd_ready      (arb_k1_cmd_ready),
    .eng_cmd_ctx_id     (arb_k1_cmd_ctx_id),
    .eng_cmd_engine_op  (arb_k1_cmd_op),
    .eng_cmd_sec_lvl    (arb_k1_cmd_lvl),
    .eng_cmd_src_a_bank (arb_k1_src_a_bank),
    .eng_cmd_src_a_poly (arb_k1_src_a_poly),
    .eng_cmd_src_b_bank (arb_k1_src_b_bank),
    .eng_cmd_src_b_poly (arb_k1_src_b_poly),
    .eng_cmd_dst_bank   (arb_k1_dst_bank),
    .eng_cmd_dst_poly   (arb_k1_dst_poly),
    .eng_cmd_sideband   (arb_k1_cmd_nonce),
    .eng_done_valid     (arb_k1_done_valid),
    .eng_done_ctx_id    (arb_k1_done_ctx_id),
    .eng_done_poly_fail (arb_k1_done_fail),
    .ctx_inflight       (_unused_inflight_k1)
  );

  engine_arbiter #(.NUM_CTX(NUM_CTX), .CTX_W(CTX_W), .NUM_ENG(1), .SIDEBAND_W(16), .REG_CTX_SEL(1), .REG_CMD_SLOT(1)) u_arb_aux (
    .clk_sys            (clk_sys),
    .rst_n              (rst_arb_n),
    .soft_reset         (soft_reset),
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
    .ctx_cmd_sideband   ({(NUM_CTX*16){1'b0}}),
    .ctx_done_valid     (seq_aux_done_valid),
    .ctx_done_poly_fail (seq_aux_done_fail),
    .eng_cmd_valid      (arb_aux_cmd_valid),
    .eng_cmd_ready      (arb_aux_cmd_ready),
    .eng_cmd_ctx_id     (arb_aux_cmd_ctx_id),
    .eng_cmd_engine_op  (arb_aux_cmd_op),
    .eng_cmd_sec_lvl    (arb_aux_cmd_lvl),
    .eng_cmd_src_a_bank (arb_aux_src_a_bank),
    .eng_cmd_src_a_poly (arb_aux_src_a_poly),
    .eng_cmd_src_b_bank (arb_aux_src_b_bank),
    .eng_cmd_src_b_poly (arb_aux_src_b_poly),
    .eng_cmd_dst_bank   (arb_aux_dst_bank),
    .eng_cmd_dst_poly   (arb_aux_dst_poly),
    .eng_cmd_sideband   (_unused_sb_aux),
    .eng_done_valid     (arb_aux_done_valid),
    .eng_done_ctx_id    (arb_aux_done_ctx_id),
    .eng_done_poly_fail (arb_aux_done_fail),
    .ctx_inflight       (_unused_inflight_aux)
  );

  // ---------------------------------------------------------------------------
  // Idle-Time Host Mux for Keccak-1 (e.g. K1_OP_HASH_TR) and Aux (HINT_UNPACK)
  // ---------------------------------------------------------------------------
  logic             k1_eng_cmd_valid, k1_eng_cmd_ready;
  logic [CTX_W-1:0] k1_eng_cmd_ctx_id;
  logic [3:0]       k1_eng_cmd_op;
  logic [1:0]       k1_eng_cmd_lvl;
  logic [3:0]       k1_eng_src_a_bank, k1_eng_src_b_bank, k1_eng_dst_bank;
  logic [5:0]       k1_eng_src_a_poly, k1_eng_src_b_poly, k1_eng_dst_poly;
  logic [15:0]      k1_eng_cmd_nonce;
  logic             k1_eng_done_valid;
  logic [CTX_W-1:0] k1_eng_done_ctx_id;
  logic             k1_eng_done_fail;

  logic             host_k1_owner_q;
  logic             arb_k1_owner_q;
  logic             core_idle_q;
  logic             k1_sel_host;

  generate
    if (NUM_CTX == 1) begin : gen_k1_host_idle
      // Host Keccak-1 commands only while the (single) context is idle
      assign k1_sel_host       = !arb_k1_owner_q && core_idle_q && host_k1_cmd_valid;
      assign arb_k1_cmd_ready  = !host_k1_owner_q && k1_eng_cmd_ready;
      assign host_k1_cmd_ready = !arb_k1_owner_q && core_idle_q && k1_eng_cmd_ready;
    end else begin : gen_k1_host_interleave
      // NUM_CTX >= 2: a pending host command (e.g. HASH_TR while preparing an
      // idle context) takes Keccak-1 at its next free slot ahead of the
      // arbiter instead of waiting for every other context to become idle.
      // The select uses only registered owner flags + the host valid, so no
      // arbiter cone feeds it; the arbiter is held off while a host command
      // is pending. Handshake ownership: engine_arbiter (OOO mode for
      // NUM_CTX >= 2) raises eng_cmd_valid only as cmd_fire, i.e. together
      // with arb_k1_cmd_ready, so every Keccak-1 accept belongs to exactly one
      // source even in the engine's done cycle (owner flags still set);
      // test_dual_ctx_interleave checks this every cycle under host storms.
      /* verilator lint_off UNUSED */
      logic _unused_core_idle;
      assign _unused_core_idle = core_idle_q;
      /* verilator lint_on UNUSED */
      assign k1_sel_host       = !arb_k1_owner_q && host_k1_cmd_valid;
      assign arb_k1_cmd_ready  = !host_k1_owner_q && !host_k1_cmd_valid && k1_eng_cmd_ready;
      assign host_k1_cmd_ready = !arb_k1_owner_q && k1_eng_cmd_ready;
    end
  endgenerate

  assign k1_eng_cmd_valid   = arb_k1_cmd_valid || k1_sel_host;
  assign k1_eng_cmd_ctx_id  = k1_sel_host ? host_k1_cmd_ctx_id  : arb_k1_cmd_ctx_id;
  assign k1_eng_cmd_op      = k1_sel_host ? host_k1_cmd_op      : arb_k1_cmd_op;
  assign k1_eng_cmd_lvl     = k1_sel_host ? host_k1_cmd_lvl     : arb_k1_cmd_lvl;
  assign k1_eng_src_a_bank  = k1_sel_host ? host_k1_src_a_bank  : arb_k1_src_a_bank;
  assign k1_eng_src_a_poly  = k1_sel_host ? host_k1_src_a_poly  : arb_k1_src_a_poly;
  assign k1_eng_src_b_bank  = k1_sel_host ? host_k1_src_b_bank  : arb_k1_src_b_bank;
  assign k1_eng_src_b_poly  = k1_sel_host ? host_k1_src_b_poly  : arb_k1_src_b_poly;
  assign k1_eng_dst_bank    = k1_sel_host ? host_k1_dst_bank    : arb_k1_dst_bank;
  assign k1_eng_dst_poly    = k1_sel_host ? host_k1_dst_poly    : arb_k1_dst_poly;
  assign k1_eng_cmd_nonce   = k1_sel_host ? host_k1_cmd_nonce   : arb_k1_cmd_nonce;

  assign arb_k1_done_valid  = !host_k1_owner_q && k1_eng_done_valid;
  assign arb_k1_done_ctx_id = k1_eng_done_ctx_id;
  assign arb_k1_done_fail   = !host_k1_owner_q && k1_eng_done_fail;
  assign host_k1_done_valid = host_k1_owner_q && k1_eng_done_valid;
  assign host_k1_done_ctx_id= k1_eng_done_ctx_id;

  logic             aux_eng_cmd_valid, aux_eng_cmd_ready;
  logic [CTX_W-1:0] aux_eng_cmd_ctx_id;
  logic [3:0]       aux_eng_cmd_op;
  logic [1:0]       aux_eng_cmd_lvl;
  logic [3:0]       aux_eng_src_a_bank, aux_eng_src_b_bank, aux_eng_dst_bank;
  logic [5:0]       aux_eng_src_a_poly, aux_eng_src_b_poly, aux_eng_dst_poly;
  logic             aux_eng_done_valid;
  logic [CTX_W-1:0] aux_eng_done_ctx_id;
  logic             aux_eng_done_fail;

  logic             host_aux_owner_q;
  logic             arb_aux_owner_q;
  logic             aux_sel_host;

  assign aux_sel_host            = !arb_aux_owner_q && !arb_aux_cmd_valid && host_aux_cmd_valid;
  assign arb_aux_cmd_ready       = !host_aux_owner_q && aux_eng_cmd_ready;
  assign host_aux_cmd_ready      = !arb_aux_owner_q && !arb_aux_cmd_valid && aux_eng_cmd_ready;

  assign aux_eng_cmd_valid       = arb_aux_cmd_valid || aux_sel_host;
  assign aux_eng_cmd_ctx_id      = aux_sel_host ? host_aux_cmd_ctx_id : arb_aux_cmd_ctx_id;
  assign aux_eng_cmd_op          = aux_sel_host ? host_aux_cmd_op     : arb_aux_cmd_op;
  assign aux_eng_cmd_lvl         = aux_sel_host ? host_aux_cmd_lvl    : arb_aux_cmd_lvl;
  assign aux_eng_src_a_bank      = aux_sel_host ? host_aux_src_a_bank : arb_aux_src_a_bank;
  assign aux_eng_src_a_poly      = aux_sel_host ? host_aux_src_a_poly : arb_aux_src_a_poly;
  assign aux_eng_src_b_bank      = aux_sel_host ? host_aux_src_b_bank : arb_aux_src_b_bank;
  assign aux_eng_src_b_poly      = aux_sel_host ? host_aux_src_b_poly : arb_aux_src_b_poly;
  assign aux_eng_dst_bank        = aux_sel_host ? host_aux_dst_bank   : arb_aux_dst_bank;
  assign aux_eng_dst_poly        = aux_sel_host ? host_aux_dst_poly   : arb_aux_dst_poly;

  assign arb_aux_done_valid      = !host_aux_owner_q && aux_eng_done_valid;
  assign arb_aux_done_ctx_id     = aux_eng_done_ctx_id;
  assign arb_aux_done_fail       = !host_aux_owner_q && aux_eng_done_fail;
  assign host_aux_done_valid     = host_aux_owner_q && aux_eng_done_valid;
  assign host_aux_done_ctx_id    = aux_eng_done_ctx_id;
  assign host_aux_done_poly_fail = host_aux_owner_q && aux_eng_done_fail;

  logic eng_soft_reset;
  assign eng_soft_reset = |soft_reset;

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      core_idle_q      <= 1'b0;
      host_k1_owner_q  <= 1'b0;
      arb_k1_owner_q   <= 1'b0;
      host_aux_owner_q <= 1'b0;
      arb_aux_owner_q  <= 1'b0;
    end else if (eng_soft_reset) begin
      core_idle_q      <= 1'b0;
      host_k1_owner_q  <= 1'b0;
      arb_k1_owner_q   <= 1'b0;
      host_aux_owner_q <= 1'b0;
      arb_aux_owner_q  <= 1'b0;
    end else begin
      core_idle_q <= (&job_ready) && !(|(job_valid & job_ready));

      if (k1_eng_cmd_valid && k1_eng_cmd_ready) begin
        host_k1_owner_q <= k1_sel_host;
        arb_k1_owner_q  <= !k1_sel_host;
      end else if (k1_eng_done_valid) begin
        host_k1_owner_q <= 1'b0;
        arb_k1_owner_q  <= 1'b0;
      end

      if (aux_eng_cmd_valid && aux_eng_cmd_ready) begin
        host_aux_owner_q <= aux_sel_host;
        arb_aux_owner_q  <= !aux_sel_host;
      end else if (aux_eng_done_valid) begin
        host_aux_owner_q <= 1'b0;
        arb_aux_owner_q  <= 1'b0;
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Team 1 Engine 0: 8-BFU Lazy Redundant NTT / INTT (Port P_NTT)
  // ---------------------------------------------------------------------------
  ntt_8bfu #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W),
    .SLV_CTX       (SVC)
  ) u_ntt (
    .clk_sys        (clk_sys),
    .rst_n          (rst_ntt_n),
    .soft_reset     (eng_soft_reset),
    .cmd_valid      (ntt_eng_cmd_valid),
    .cmd_ready      (ntt_eng_cmd_ready),
    .cmd_ctx_id     (ntt_eng_cmd_ctx_id),
    .cmd_engine_op  (ntt_eng_cmd_op),
    .cmd_sec_lvl    (ntt_eng_cmd_lvl),
    .cmd_src_a_bank (ntt_eng_src_a_bank),
    .cmd_src_a_poly (ntt_eng_src_a_poly),
    .cmd_src_b_bank (ntt_eng_src_b_bank),
    .cmd_src_b_poly (ntt_eng_src_b_poly),
    .cmd_dst_bank   (ntt_eng_dst_bank),
    .cmd_dst_poly   (ntt_eng_dst_poly),
    .done_valid     (ntt_eng_done_valid),
    .done_ctx_id    (ntt_eng_done_ctx_id),
    .poly_fail_flag (ntt_eng_done_fail),
    .mem_req_valid  (mem_req_valid[P_NTT]),
    .mem_req_ready  (mem_req_ready[P_NTT]),
    .mem_we         (mem_we[P_NTT]),
    .mem_ctx_id     (mem_ctx_id[P_NTT*CTX_W +: CTX_W]),
    .mem_bank_id    (mem_bank_id[P_NTT*4 +: 4]),
    .mem_poly_idx   (mem_poly_idx[P_NTT*6 +: 6]),
    .mem_word_idx   (mem_word_idx[P_NTT*5 +: 5]),
    .mem_wdata      (mem_wdata[P_NTT*WORD_W +: WORD_W]),
    .mem_rdata      (mem_rdata[P_NTT*WORD_W +: WORD_W]),
    .mem_rvalid     (mem_rvalid[P_NTT]),
    .mem_slice_vld  (mem_slice_vld[P_NTT*SVC*4 +: SVC*4]),
    .ntt_busy       (ntt_busy)
  );

  // ---------------------------------------------------------------------------
  // Team 1 Engine 1: 8-Lane PWM / MAC / Verify (4 slice lanes on group port P_PWM)
  // ---------------------------------------------------------------------------
  pwm_8lane #(
    .CTX_W         (CTX_W),
    .WORD_W        (WORD_W),
    .NUM_MEM_PORTS (PWM_LANES),
    .A_PORT_MASK   (PWM_A_LANES),
    .B_PORT_MASK   (PWM_B_LANES),
    .D_PORT_MASK   (PWM_D_LANES),
    .W_PORT_MASK   (PWM_W_LANES),
    .SLV_CTX       (SVC)
  ) u_pwm (
    .clk_sys        (clk_sys),
    .rst_n          (rst_pwm_n),
    .soft_reset     (eng_soft_reset),
    .cmd_valid      (pwm_eng_cmd_valid),
    .cmd_ready      (pwm_eng_cmd_ready),
    .cmd_ctx_id     (pwm_eng_cmd_ctx_id),
    .cmd_engine_op  (pwm_eng_cmd_op),
    .cmd_sec_lvl    (pwm_eng_cmd_lvl),
    .cmd_src_a_bank (pwm_eng_src_a_bank),
    .cmd_src_a_poly (pwm_eng_src_a_poly),
    .cmd_src_b_bank (pwm_eng_src_b_bank),
    .cmd_src_b_poly (pwm_eng_src_b_poly),
    .cmd_dst_bank   (pwm_eng_dst_bank),
    .cmd_dst_poly   (pwm_eng_dst_poly),
    .done_valid     (pwm_eng_done_valid),
    .done_ctx_id    (pwm_eng_done_ctx_id),
    .poly_fail_flag (pwm_eng_done_fail),
    .mem_req_valid  (pwm_mem_req_valid),
    .mem_req_ready  (pwm_mem_req_ready),
    .mem_we         (pwm_mem_we),
    .mem_ctx_id     (pwm_mem_ctx_id),
    .mem_bank_id    (pwm_mem_bank_id),
    .mem_poly_idx   (pwm_mem_poly_idx),
    .mem_word_idx   (pwm_mem_word_idx),
    .mem_wdata      (pwm_mem_wdata),
    .mem_rdata      (pwm_mem_rdata),
    .mem_rvalid     (pwm_mem_rvalid),
    .mem_slice_vld  (pwm_mem_slice_vld),
    .pwm_busy       (pwm_busy)
  );

  // ---------------------------------------------------------------------------
  // Team 2 Engine 2: Keccak-0 (Mu-Gen AXI-Stream + RejNTTPoly, Port P_K0)
  // ---------------------------------------------------------------------------
  /* verilator lint_off UNUSED */
  logic _unused_k0_mu_busy, _unused_k0_rej_busy;
  /* verilator lint_on UNUSED */

  hash_keccak0 #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W),
    .SLV_CTX       (SVC)
  ) u_k0 (
    .clk_sys            (clk_sys),
    .rst_n              (rst_k0_n),
    .soft_reset         (eng_soft_reset),
    .s_axis_tdata       (s_axis_tdata),
    .s_axis_tkeep       (s_axis_tkeep),
    .s_axis_tvalid      (s_axis_tvalid),
    .s_axis_tready      (s_axis_tready),
    .s_axis_tlast       (s_axis_tlast),
    .s_axis_ctx_id      (s_axis_ctx_id),
    .s_axis_ext_mu_mode (s_axis_ext_mu_mode),
    .s_axis_ctx_len     (s_axis_ctx_len),
    .mu_done            (mu_done),
    .mu_done_ctx_id     (mu_done_ctx_id),
    .cmd_valid          (k0_eng_cmd_valid),
    .cmd_ready          (k0_eng_cmd_ready),
    .cmd_ctx_id         (k0_eng_cmd_ctx_id),
    .cmd_engine_op      (k0_eng_cmd_op),
    .cmd_sec_lvl        (k0_eng_cmd_lvl),
    .cmd_src_a_bank     (k0_eng_src_a_bank),
    .cmd_src_a_poly     (k0_eng_src_a_poly),
    .cmd_src_b_bank     (k0_eng_src_b_bank),
    .cmd_src_b_poly     (k0_eng_src_b_poly),
    .cmd_dst_bank       (k0_eng_dst_bank),
    .cmd_dst_poly       (k0_eng_dst_poly),
    .cmd_nonce          (k0_eng_cmd_nonce),
    .done_valid         (k0_eng_done_valid),
    .done_ctx_id        (k0_eng_done_ctx_id),
    .poly_fail_flag     (k0_eng_done_fail),
    .mem_req_valid      (mem_req_valid[P_K0]),
    .mem_req_ready      (mem_req_ready[P_K0]),
    .mem_we             (mem_we[P_K0]),
    .mem_ctx_id         (mem_ctx_id[P_K0*CTX_W +: CTX_W]),
    .mem_bank_id        (mem_bank_id[P_K0*4 +: 4]),
    .mem_poly_idx       (mem_poly_idx[P_K0*6 +: 6]),
    .mem_word_idx       (mem_word_idx[P_K0*5 +: 5]),
    .mem_wdata          (mem_wdata[P_K0*WORD_W +: WORD_W]),
    .mem_rdata          (mem_rdata[P_K0*WORD_W +: WORD_W]),
    .mem_rvalid         (mem_rvalid[P_K0]),
    .mem_slice_vld      (mem_slice_vld[P_K0*SVC*4 +: SVC*4]),
    .mu_busy            (_unused_k0_mu_busy),
    .rej_busy           (_unused_k0_rej_busy),
    .k0_busy            (k0_busy)
  );

  // ---------------------------------------------------------------------------
  // Team 2 Engine 3: Keccak-1 (Samplers, Hash_tr, SeedExpand, rho_pp, Port P_K1)
  // ---------------------------------------------------------------------------
  hash_keccak1 #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W),
    .SLV_CTX       (SVC)
  ) u_k1 (
    .clk_sys        (clk_sys),
    .rst_n          (rst_k1_n),
    .soft_reset     (eng_soft_reset),
    .cmd_valid      (k1_eng_cmd_valid),
    .cmd_ready      (k1_eng_cmd_ready),
    .cmd_ctx_id     (k1_eng_cmd_ctx_id),
    .cmd_engine_op  (k1_eng_cmd_op),
    .cmd_sec_lvl    (k1_eng_cmd_lvl),
    .cmd_src_a_bank (k1_eng_src_a_bank),
    .cmd_src_a_poly (k1_eng_src_a_poly),
    .cmd_src_b_bank (k1_eng_src_b_bank),
    .cmd_src_b_poly (k1_eng_src_b_poly),
    .cmd_dst_bank   (k1_eng_dst_bank),
    .cmd_dst_poly   (k1_eng_dst_poly),
    .cmd_nonce      (k1_eng_cmd_nonce),
    .done_valid     (k1_eng_done_valid),
    .done_ctx_id    (k1_eng_done_ctx_id),
    .poly_fail_flag (k1_eng_done_fail),
    .mem_req_valid  (mem_req_valid[P_K1]),
    .mem_req_ready  (mem_req_ready[P_K1]),
    .mem_we         (mem_we[P_K1]),
    .mem_ctx_id     (mem_ctx_id[P_K1*CTX_W +: CTX_W]),
    .mem_bank_id    (mem_bank_id[P_K1*4 +: 4]),
    .mem_poly_idx   (mem_poly_idx[P_K1*6 +: 6]),
    .mem_word_idx   (mem_word_idx[P_K1*5 +: 5]),
    .mem_wdata      (mem_wdata[P_K1*WORD_W +: WORD_W]),
    .mem_rdata      (mem_rdata[P_K1*WORD_W +: WORD_W]),
    .mem_rvalid     (mem_rvalid[P_K1]),
    .mem_slice_vld  (mem_slice_vld[P_K1*SVC*4 +: SVC*4]),
    .k1_busy        (k1_busy)
  );

  // ---------------------------------------------------------------------------
  // Team 3 Engine 4: Aux Poly Units (Port P_AUX)
  //   aux_out_ctx_id: context of the HINT_PACK stream (aux latches the command
  //   ctx_id for its whole operation and drives it on its memory port).
  // ---------------------------------------------------------------------------
  assign aux_out_ctx_id = mem_ctx_id[P_AUX*CTX_W +: CTX_W];

  aux_poly_units #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W),
    .SLV_CTX       (SVC)
  ) u_aux (
    .clk_sys        (clk_sys),
    .rst_n          (rst_aux_n),
    .soft_reset     (eng_soft_reset),
    .cmd_valid      (aux_eng_cmd_valid),
    .cmd_ready      (aux_eng_cmd_ready),
    .cmd_ctx_id     (aux_eng_cmd_ctx_id),
    .cmd_engine_op  (aux_eng_cmd_op),
    .cmd_sec_lvl    (aux_eng_cmd_lvl),
    .cmd_src_a_bank (aux_eng_src_a_bank),
    .cmd_src_a_poly (aux_eng_src_a_poly),
    .cmd_src_b_bank (aux_eng_src_b_bank),
    .cmd_src_b_poly (aux_eng_src_b_poly),
    .cmd_dst_bank   (aux_eng_dst_bank),
    .cmd_dst_poly   (aux_eng_dst_poly),
    .done_valid     (aux_eng_done_valid),
    .done_ctx_id    (aux_eng_done_ctx_id),
    .poly_fail_flag (aux_eng_done_fail),
    .mem_req_valid  (mem_req_valid[P_AUX]),
    .mem_req_ready  (mem_req_ready[P_AUX]),
    .mem_we         (mem_we[P_AUX]),
    .mem_ctx_id     (mem_ctx_id[P_AUX*CTX_W +: CTX_W]),
    .mem_bank_id    (mem_bank_id[P_AUX*4 +: 4]),
    .mem_poly_idx   (mem_poly_idx[P_AUX*6 +: 6]),
    .mem_word_idx   (mem_word_idx[P_AUX*5 +: 5]),
    .mem_wdata      (mem_wdata[P_AUX*WORD_W +: WORD_W]),
    .mem_rdata      (mem_rdata[P_AUX*WORD_W +: WORD_W]),
    .mem_rvalid     (mem_rvalid[P_AUX]),
    .mem_slice_vld  (mem_slice_vld[P_AUX*SVC*4 +: SVC*4]),
    .out_tvalid     (aux_out_tvalid),
    .out_tready     (aux_out_tready),
    .out_tdata      (aux_out_tdata),
    .out_tlast      (aux_out_tlast),
    .in_tvalid      (aux_in_tvalid),
    .in_tready      (aux_in_tready),
    .in_tdata       (aux_in_tdata),
    .in_tlast       (aux_in_tlast),
    .hint_weight    (aux_hint_weight),
    .aux_busy       (aux_busy)
  );

  // ---------------------------------------------------------------------------
  // Team 3 Engine 5: 8-Mode Bit-Packer / Unpacker (Port P_PACK)
  // ---------------------------------------------------------------------------
  packer_8mode #(
    .CTX_W  (CTX_W),
    .WORD_W (WORD_W),
    .SLV_CTX       (SVC)
  ) u_packer (
    .clk_sys        (clk_sys),
    .rst_n          (rst_pack_n),
    .soft_reset     (eng_soft_reset),
    .cmd_valid      (pack_cmd_valid),
    .cmd_ready      (pack_cmd_ready),
    .cmd_ctx_id     (pack_cmd_ctx_id),
    .cmd_engine_op  (pack_cmd_engine_op),
    .cmd_width_mode (pack_cmd_width_mode),
    .cmd_sec_lvl    (pack_cmd_sec_lvl),
    .cmd_src_a_bank (pack_cmd_src_a_bank),
    .cmd_src_a_poly (pack_cmd_src_a_poly),
    .cmd_src_b_bank (4'd0),
    .cmd_src_b_poly (6'd0),
    .cmd_dst_bank   (pack_cmd_dst_bank),
    .cmd_dst_poly   (pack_cmd_dst_poly),
    .done_valid     (pack_done_valid),
    .done_ctx_id    (pack_done_ctx_id),
    .poly_fail_flag (pack_poly_fail_flag),
    .mem_req_valid  (mem_req_valid[P_PACK]),
    .mem_req_ready  (mem_req_ready[P_PACK]),
    .mem_we         (mem_we[P_PACK]),
    .mem_ctx_id     (mem_ctx_id[P_PACK*CTX_W +: CTX_W]),
    .mem_bank_id    (mem_bank_id[P_PACK*4 +: 4]),
    .mem_poly_idx   (mem_poly_idx[P_PACK*6 +: 6]),
    .mem_word_idx   (mem_word_idx[P_PACK*5 +: 5]),
    .mem_wdata      (mem_wdata[P_PACK*WORD_W +: WORD_W]),
    .mem_rdata      (mem_rdata[P_PACK*WORD_W +: WORD_W]),
    .mem_rvalid     (mem_rvalid[P_PACK]),
    .mem_slice_vld  (mem_slice_vld[P_PACK*SVC*4 +: SVC*4]),
    .out_tvalid     (pack_out_tvalid),
    .out_tready     (pack_out_tready),
    .out_tdata      (pack_out_tdata),
    .out_tlast      (pack_out_tlast),
    .in_tvalid      (pack_in_tvalid),
    .in_tready      (pack_in_tready),
    .in_tdata       (pack_in_tdata),
    .in_tlast       (pack_in_tlast),
    .packer_busy    (packer_busy)
  );

endmodule : mcsa_core
