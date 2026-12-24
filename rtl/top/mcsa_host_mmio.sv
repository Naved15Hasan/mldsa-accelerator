// =============================================================================
// File        : rtl/top/mcsa_host_mmio.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : AXI4-Lite MMIO Bridge (0x1000-0x10AF) connecting uart_axi_bridge
//               to mcsa_core host memory, Mu-Gen AXI-Stream, 8-mode Packer,
//               Aux Poly Units, and Keccak-1 host ports.
//               S2_12 (Action Plan Rank 4.3) ctx_id selection for NUM_CTX >= 2:
//                 - Context-banked window: context c's MMIO registers sit at
//                   0x1000 + 0x100*c (address bits [8 +: CTX_W]); the bank of
//                   the issuing write is latched as the ctx_id of every host
//                   memory / Mu-Gen / packer / host-aux / host-Keccak-1
//                   command (0x10xx keeps context 0, NUM_CTX=1 unchanged).
//                 - Per-context mu_done flags (mu_done_ctx_id) and per-context
//                   16-entry HINT_PACK FIFOs (aux_out_ctx_id), read/popped
//                   through the same context bank.
//                 - 0x10AC HW_CFG (RO): {16'h4D43, 8'h02, NUM_CTX[7:0]}.
// =============================================================================

module mcsa_host_mmio #(
  parameter int NUM_CTX = 1,
  parameter int CTX_W   = (NUM_CTX > 1) ? $clog2(NUM_CTX) : 1,
  parameter int WORD_W  = mcsa_pkg::WORD_W,
  // Context groups in host_mem_slice_vld (NUM_CTX >= 2: one registered 4-bit
  // slice-valid group per context, [c*4 +: 4] = slice valid & (ctx_id == c))
  parameter int SLV_CTX = (NUM_CTX > 1) ? NUM_CTX : 1
) (
  input  logic                clk_sys,
  input  logic                rst_n,

  // AXI4-Lite Slave Interface (mapped at 0x1000..0x1FFF)
  input  logic [15:0]         s_axi_awaddr,
  input  logic                s_axi_awvalid,
  output logic                s_axi_awready,
  input  logic [31:0]         s_axi_wdata,
  input  logic [3:0]          s_axi_wstrb,
  input  logic                s_axi_wvalid,
  output logic                s_axi_wready,
  output logic [1:0]          s_axi_bresp,
  output logic                s_axi_bvalid,
  input  logic                s_axi_bready,
  input  logic [15:0]         s_axi_araddr,
  input  logic                s_axi_arvalid,
  output logic                s_axi_arready,
  output logic [31:0]         s_axi_rdata,
  output logic [1:0]          s_axi_rresp,
  output logic                s_axi_rvalid,
  input  logic                s_axi_rready,

  // Core Status Inputs (per context)
  input  logic [NUM_CTX-1:0]  core_job_ready,
  input  logic [NUM_CTX-1:0]  core_rho_tag_valid,
  input  logic                core_k0_busy,
  input  logic                core_k1_busy,
  input  logic                core_aux_busy,
  input  logic                core_packer_busy,

  // Host Memory Port (mcsa_core Port 0)
  output logic                host_mem_req_valid,
  input  logic                host_mem_req_ready,
  output logic                host_mem_we,
  output logic [CTX_W-1:0]    host_mem_ctx_id,
  output logic [3:0]          host_mem_bank_id,
  output logic [5:0]          host_mem_poly_idx,
  output logic [4:0]          host_mem_word_idx,
  output logic [WORD_W-1:0]   host_mem_wdata,
  input  logic [WORD_W-1:0]   host_mem_rdata,
  input  logic                host_mem_rvalid,
  output logic [SLV_CTX*4-1:0] host_mem_slice_vld,

  // 64-bit AXI-Stream Mu-Gen Front-End
  output logic [63:0]         s_axis_tdata,
  output logic [7:0]          s_axis_tkeep,
  output logic                s_axis_tvalid,
  input  logic                s_axis_tready,
  output logic                s_axis_tlast,
  output logic [CTX_W-1:0]    s_axis_ctx_id,
  output logic                s_axis_ext_mu_mode,
  output logic [7:0]          s_axis_ctx_len,
  input  logic                mu_done,
  input  logic [CTX_W-1:0]    mu_done_ctx_id,

  // 8-Mode Bit-Packer / Unpacker
  output logic                pack_cmd_valid,
  input  logic                pack_cmd_ready,
  output logic [CTX_W-1:0]    pack_cmd_ctx_id,
  output logic [3:0]          pack_cmd_engine_op,
  output logic [2:0]          pack_cmd_width_mode,
  output logic [1:0]          pack_cmd_sec_lvl,
  output logic [3:0]          pack_cmd_src_a_bank,
  output logic [5:0]          pack_cmd_src_a_poly,
  output logic [3:0]          pack_cmd_dst_bank,
  output logic [5:0]          pack_cmd_dst_poly,
  input  logic                pack_done_valid,
  input  logic                pack_poly_fail_flag,
  input  logic                pack_out_tvalid,
  output logic                pack_out_tready,
  input  logic [63:0]         pack_out_tdata,
  input  logic                pack_out_tlast,
  output logic                pack_in_tvalid,
  input  logic                pack_in_tready,
  output logic [63:0]         pack_in_tdata,
  output logic                pack_in_tlast,

  // Aux Poly Units Host & Hint Streams
  input  logic                aux_out_tvalid,
  output logic                aux_out_tready,
  input  logic [63:0]         aux_out_tdata,
  input  logic                aux_out_tlast,
  input  logic [CTX_W-1:0]    aux_out_ctx_id,
  output logic                aux_in_tvalid,
  input  logic                aux_in_tready,
  output logic [63:0]         aux_in_tdata,
  output logic                aux_in_tlast,
  input  logic [8:0]          aux_hint_weight,

  output logic                host_aux_cmd_valid,
  input  logic                host_aux_cmd_ready,
  output logic [CTX_W-1:0]    host_aux_cmd_ctx_id,
  output logic [3:0]          host_aux_cmd_op,
  output logic [1:0]          host_aux_cmd_lvl,
  output logic [3:0]          host_aux_src_a_bank,
  output logic [5:0]          host_aux_src_a_poly,
  output logic [3:0]          host_aux_src_b_bank,
  output logic [5:0]          host_aux_src_b_poly,
  output logic [3:0]          host_aux_dst_bank,
  output logic [5:0]          host_aux_dst_poly,
  input  logic                host_aux_done_valid,
  input  logic                host_aux_done_poly_fail,

  // Host Keccak-1
  output logic                host_k1_cmd_valid,
  input  logic                host_k1_cmd_ready,
  output logic [CTX_W-1:0]    host_k1_cmd_ctx_id,
  output logic [3:0]          host_k1_cmd_op,
  output logic [1:0]          host_k1_cmd_lvl,
  output logic [3:0]          host_k1_src_a_bank,
  output logic [5:0]          host_k1_src_a_poly,
  output logic [3:0]          host_k1_src_b_bank,
  output logic [5:0]          host_k1_src_b_poly,
  output logic [3:0]          host_k1_dst_bank,
  output logic [5:0]          host_k1_dst_poly,
  output logic [15:0]         host_k1_cmd_nonce,
  input  logic                host_k1_done_valid
);

  localparam logic [31:0] HW_CFG_WORD = {16'h4D43, 8'h02, 8'(NUM_CTX)};

  // Context bank of an MMIO address (bits [8 +: CTX_W]); banks >= NUM_CTX alias
  // context 0. NUM_CTX=1: always context 0 (0x11xx..0x1Fxx alias 0x10xx as before).
  function automatic logic [CTX_W-1:0] clip_ctx(input logic [CTX_W-1:0] c);
    if (NUM_CTX <= 1) return '0;
    if (int'(c) >= NUM_CTX) return '0;
    return c;
  endfunction

  // ---------------------------------------------------------------------------
  // Register Storage
  // ---------------------------------------------------------------------------
  logic [191:0] mem_wdata_q;
  logic [191:0] mem_rdata_q;
  logic         mem_rvalid_q;
  logic         inv_rd_s1_q;
  logic         inv_rd_s2_q;

  logic [NUM_CTX-1:0] mu_done_q;
  logic         pack_done_q;
  logic         pack_fail_q;
  logic         pack_out_valid_q;
  logic [63:0]  pack_out_data_q;
  logic         pack_out_last_q;

  logic [25:0]  aux_cmd_lo_q;
  logic         aux_done_q;
  logic         aux_fail_q;
  logic [8:0]   aux_hint_weight_q;

  logic [25:0]  k1_cmd_lo_q;
  logic         k1_done_q;

  // Per-context 16-entry Hint Output FIFOs (never stall Sign): the HINT_PACK
  // stream is routed by aux_out_ctx_id (see gen_hint_fifo below).
  logic [NUM_CTX-1:0] aux_fifo_empty;
  logic [64:0]        aux_fifo_head [0:NUM_CTX-1];
  logic [4:0]         aux_fifo_cnt  [0:NUM_CTX-1];

  assign aux_out_tready  = 1'b1;
  assign pack_out_tready = !pack_out_valid_q;

  // Port 0 Stage 0 (AXI Capture) -> Stage 1 (Pipeline Register Slice to u_core)
  logic              mem_cmd_vld_q;
  logic [3:0]        mem_cmd_slice_vld_q;
  logic              mem_cmd_we_q;
  logic [3:0]        mem_cmd_bank_q;
  logic [5:0]        mem_cmd_poly_q;
  logic [4:0]        mem_cmd_word_q;
  logic [CTX_W-1:0]  mem_cmd_ctx_q;
  logic [WORD_W-1:0] host_mem_wdata_q;
  assign host_mem_wdata = host_mem_wdata_q;

  // Command ctx_id registers (latched from the context bank of the issuing write)
  logic [CTX_W-1:0]  host_mem_ctx_q;
  logic [CTX_W-1:0]  axis_ctx_q;
  logic [CTX_W-1:0]  pack_ctx_q;
  logic [CTX_W-1:0]  aux_ctx_q;
  logic [CTX_W-1:0]  k1_ctx_q;
  assign host_mem_ctx_id     = host_mem_ctx_q;
  assign s_axis_ctx_id       = axis_ctx_q;
  assign pack_cmd_ctx_id     = pack_ctx_q;
  assign host_aux_cmd_ctx_id = aux_ctx_q;
  assign host_k1_cmd_ctx_id  = k1_ctx_q;

  // ---------------------------------------------------------------------------
  // AXI4-Lite Write Latching
  // ---------------------------------------------------------------------------
  logic        aw_latched;
  logic [15:0] aw_addr_latched;
  logic        w_latched;
  logic [31:0] w_data_latched;
  logic [3:0]  w_strb_latched;

  assign s_axi_awready = !aw_latched && !s_axi_bvalid;
  assign s_axi_wready  = !w_latched  && !s_axi_bvalid;

  // Register-to-register write decode: AW/W beats are always latched first and the
  // register write fires from the local latches one cycle later (cuts the
  // uart_axi_bridge -> 16-bit address decode -> CSR CE fabric path).
  wire wr_fire = aw_latched && w_latched && !s_axi_bvalid;

  wire [15:0] wr_addr = aw_addr_latched;
  wire [31:0] wr_data = w_data_latched;
  wire [3:0]  wr_strb = w_strb_latched;
  wire [CTX_W-1:0] wr_ctx = clip_ctx(wr_addr[8 +: CTX_W]);

  /* verilator lint_off UNUSED */
  logic _unused_wstrb;
  assign _unused_wstrb = &{1'b0, wr_strb, wr_addr[15:8], s_axi_araddr[15:8]};
  /* verilator lint_on UNUSED */

  function automatic logic [3:0] host_bank_slice4(input logic [3:0] b);
    case (b)
      mcsa_pkg::BANK_MAT_A:                                               return 4'b0001;
      mcsa_pkg::BANK_Y_PING, mcsa_pkg::BANK_Y_PONG:                       return 4'b0010;
      mcsa_pkg::BANK_W_PING, mcsa_pkg::BANK_W_PONG:                       return 4'b0100;
      mcsa_pkg::BANK_KEYS, mcsa_pkg::BANK_SCRATCH, mcsa_pkg::BANK_META:   return 4'b1000;
      default:                                                            return 4'b0000;
    endcase
  endfunction

`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0] host_mem_slice_vld_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [3:0] host_mem_bank_id_q;
`ifdef SYNTHESIS
  (* equivalent_register_removal = "no", max_fanout = 8 *)
`endif
  logic [SLV_CTX*4-1:0] host_mem_cslice_q;
  assign host_mem_slice_vld = (SLV_CTX == 1) ? {{(SLV_CTX*4-4){1'b0}}, host_mem_slice_vld_q} : host_mem_cslice_q;
  assign host_mem_bank_id   = host_mem_bank_id_q;

  // ---------------------------------------------------------------------------
  // Main Sequential State
  // ---------------------------------------------------------------------------
  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      aw_latched          <= 1'b0;
      aw_addr_latched     <= 16'd0;
      w_latched           <= 1'b0;
      w_data_latched      <= 32'd0;
      w_strb_latched      <= 4'd0;
      s_axi_bvalid        <= 1'b0;
      s_axi_bresp         <= 2'b00;

      mem_cmd_vld_q       <= 1'b0;
      mem_cmd_slice_vld_q <= 4'd0;
      mem_cmd_we_q        <= 1'b0;
      mem_cmd_bank_q      <= 4'd0;
      mem_cmd_poly_q      <= 6'd0;
      mem_cmd_word_q      <= 5'd0;
      mem_cmd_ctx_q       <= '0;
      axis_ctx_q          <= '0;
      pack_ctx_q          <= '0;
      aux_ctx_q           <= '0;
      k1_ctx_q            <= '0;
      mem_wdata_q         <= 192'd0;
      mem_rdata_q         <= 192'd0;
      mem_rvalid_q        <= 1'b0;
      inv_rd_s1_q         <= 1'b0;
      inv_rd_s2_q         <= 1'b0;

      s_axis_tdata        <= 64'd0;
      s_axis_tkeep        <= 8'hFF;
      s_axis_tvalid       <= 1'b0;
      s_axis_tlast        <= 1'b0;
      s_axis_ext_mu_mode  <= 1'b0;
      s_axis_ctx_len      <= 8'd0;
      mu_done_q           <= '0;

      pack_cmd_valid      <= 1'b0;
      pack_cmd_engine_op  <= 4'd0;
      pack_cmd_width_mode <= 3'd0;
      pack_cmd_sec_lvl    <= 2'd0;
      pack_cmd_src_a_bank <= 4'd0;
      pack_cmd_src_a_poly <= 6'd0;
      pack_cmd_dst_bank   <= 4'd0;
      pack_cmd_dst_poly   <= 6'd0;
      pack_done_q         <= 1'b0;
      pack_fail_q         <= 1'b0;
      pack_in_tvalid      <= 1'b0;
      pack_in_tdata       <= 64'd0;
      pack_in_tlast       <= 1'b0;
      pack_out_valid_q    <= 1'b0;
      pack_out_data_q     <= 64'd0;
      pack_out_last_q     <= 1'b0;

      aux_cmd_lo_q        <= 26'd0;
      host_aux_cmd_valid  <= 1'b0;
      host_aux_cmd_op     <= 4'd0;
      host_aux_cmd_lvl    <= 2'd0;
      host_aux_src_a_bank <= 4'd0;
      host_aux_src_a_poly <= 6'd0;
      host_aux_src_b_bank <= 4'd0;
      host_aux_src_b_poly <= 6'd0;
      host_aux_dst_bank   <= 4'd0;
      host_aux_dst_poly   <= 6'd0;
      aux_done_q          <= 1'b0;
      aux_fail_q          <= 1'b0;
      aux_hint_weight_q   <= 9'd0;
      aux_in_tvalid       <= 1'b0;
      aux_in_tdata        <= 64'd0;
      aux_in_tlast        <= 1'b0;

      k1_cmd_lo_q         <= 26'd0;
      host_k1_cmd_valid   <= 1'b0;
      host_k1_cmd_op      <= 4'd0;
      host_k1_cmd_lvl     <= 2'd0;
      host_k1_src_a_bank  <= 4'd0;
      host_k1_src_a_poly  <= 6'd0;
      host_k1_src_b_bank  <= 4'd0;
      host_k1_src_b_poly  <= 6'd0;
      host_k1_dst_bank    <= 4'd0;
      host_k1_dst_poly    <= 6'd0;
      host_k1_cmd_nonce   <= 16'd0;
      k1_done_q           <= 1'b0;
    end else begin
      // Handshake clears (the port slice below loads only while empty)
      if (mem_cmd_vld_q && !host_mem_req_valid) begin
        mem_cmd_vld_q       <= 1'b0;
        mem_cmd_slice_vld_q <= 4'd0;
      end
      inv_rd_s1_q <= 1'b0;
      inv_rd_s2_q <= inv_rd_s1_q;
      if (host_mem_rvalid || inv_rd_s2_q) begin
        mem_rdata_q  <= host_mem_rvalid ? {8'd0, host_mem_rdata} : 192'd0;
        mem_rvalid_q <= 1'b1;
      end

      if (s_axis_tvalid && s_axis_tready) begin
        s_axis_tvalid <= 1'b0;
      end
      if (mu_done) begin
        mu_done_q[clip_ctx(mu_done_ctx_id)] <= 1'b1;
      end

      if (pack_cmd_valid && pack_cmd_ready) begin
        pack_cmd_valid <= 1'b0;
      end
      if (pack_done_valid) begin
        pack_done_q <= 1'b1;
        pack_fail_q <= pack_poly_fail_flag;
      end
      if (pack_in_tvalid && pack_in_tready) begin
        pack_in_tvalid <= 1'b0;
      end
      if (pack_out_tvalid && pack_out_tready) begin
        pack_out_valid_q <= 1'b1;
        pack_out_data_q  <= pack_out_tdata;
        pack_out_last_q  <= pack_out_tlast;
      end

      if (host_aux_cmd_valid && host_aux_cmd_ready) begin
        host_aux_cmd_valid <= 1'b0;
      end
      if (host_aux_done_valid) begin
        aux_done_q        <= 1'b1;
        aux_fail_q        <= host_aux_done_poly_fail;
        aux_hint_weight_q <= aux_hint_weight;
      end
      if (aux_in_tvalid && aux_in_tready) begin
        aux_in_tvalid <= 1'b0;
      end

      if (host_k1_cmd_valid && host_k1_cmd_ready) begin
        host_k1_cmd_valid <= 1'b0;
      end
      if (host_k1_done_valid) begin
        k1_done_q <= 1'b1;
      end

      // AXI write latching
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

        case (wr_addr[7:0])
          8'h00: begin
            if (wr_data[0]) mu_done_q[wr_ctx] <= 1'b0;
          end
          8'h04: begin : blk_host_mem_cmd
            logic       h_addr_ok;
            logic [3:0] h_bank;
            logic [5:0] h_poly;
            h_bank = wr_data[14:11];
            h_poly = wr_data[10:5];
            h_addr_ok = (h_bank == mcsa_pkg::BANK_MAT_A) ||
                        (((h_bank == mcsa_pkg::BANK_Y_PING) || (h_bank == mcsa_pkg::BANK_Y_PONG) ||
                          (h_bank == mcsa_pkg::BANK_W_PING) || (h_bank == mcsa_pkg::BANK_W_PONG) ||
                          (h_bank == mcsa_pkg::BANK_META)) && (h_poly[5:3] == 3'd0)) ||
                        ((h_bank == mcsa_pkg::BANK_KEYS) && !h_poly[5]) ||
                        ((h_bank == mcsa_pkg::BANK_SCRATCH) && !h_poly[5] && (h_poly[4:3] != 2'b11));
            mem_cmd_word_q      <= wr_data[4:0];
            mem_cmd_ctx_q       <= wr_ctx;
            mem_cmd_poly_q      <= h_poly;
            mem_cmd_bank_q      <= h_bank;
            mem_cmd_we_q        <= wr_data[15];
            mem_cmd_vld_q       <= h_addr_ok;
            mem_cmd_slice_vld_q <= h_addr_ok ? host_bank_slice4(h_bank) : 4'd0;
            inv_rd_s1_q        <= !wr_data[15] && !h_addr_ok;
            inv_rd_s2_q        <= 1'b0;
            mem_rvalid_q       <= 1'b0;
          end
          8'h10: mem_wdata_q[31:0]    <= wr_data;
          8'h14: mem_wdata_q[63:32]   <= wr_data;
          8'h18: mem_wdata_q[95:64]   <= wr_data;
          8'h1C: mem_wdata_q[127:96]  <= wr_data;
          8'h20: mem_wdata_q[159:128] <= wr_data;
          8'h24: mem_wdata_q[191:160] <= wr_data;

          8'h50: s_axis_tdata[31:0]   <= wr_data;
          8'h54: s_axis_tdata[63:32]  <= wr_data;
          8'h58: begin
            s_axis_tkeep       <= wr_data[7:0];
            s_axis_ctx_len     <= wr_data[15:8];
            s_axis_ext_mu_mode <= wr_data[16];
            s_axis_tlast       <= wr_data[17];
            if (wr_data[18]) begin
              mu_done_q[wr_ctx] <= 1'b0;
            end else begin
              s_axis_tvalid <= 1'b1;
              axis_ctx_q    <= wr_ctx;
            end
          end

          8'h60: begin
            pack_cmd_engine_op  <= wr_data[3:0];
            pack_cmd_width_mode <= wr_data[6:4];
            pack_cmd_sec_lvl    <= wr_data[8:7];
            pack_cmd_src_a_bank <= wr_data[12:9];
            pack_cmd_src_a_poly <= wr_data[18:13];
            pack_cmd_dst_bank   <= wr_data[22:19];
            pack_cmd_dst_poly   <= wr_data[28:23];
            pack_ctx_q          <= wr_ctx;
            pack_cmd_valid      <= 1'b1;
            pack_done_q         <= 1'b0;
            pack_fail_q         <= 1'b0;
          end
          8'h64: pack_in_tdata[31:0]  <= wr_data;
          8'h68: pack_in_tdata[63:32] <= wr_data;
          8'h6C: begin
            pack_in_tlast  <= wr_data[0];
            pack_in_tvalid <= 1'b1;
          end
          8'h78: begin
            if (wr_data[0]) pack_out_valid_q <= 1'b0;
          end

          8'h80: aux_cmd_lo_q <= wr_data[25:0];
          8'h84: begin
            host_aux_cmd_op     <= aux_cmd_lo_q[3:0];
            host_aux_cmd_lvl    <= aux_cmd_lo_q[5:4];
            host_aux_src_a_bank <= aux_cmd_lo_q[9:6];
            host_aux_src_a_poly <= aux_cmd_lo_q[15:10];
            host_aux_src_b_bank <= aux_cmd_lo_q[19:16];
            host_aux_src_b_poly <= aux_cmd_lo_q[25:20];
            host_aux_dst_bank   <= wr_data[3:0];
            host_aux_dst_poly   <= wr_data[9:4];
            aux_ctx_q           <= wr_ctx;
            host_aux_cmd_valid  <= 1'b1;
            aux_done_q          <= 1'b0;
            aux_fail_q          <= 1'b0;
          end
          8'h88: aux_in_tdata[31:0]  <= wr_data;
          8'h8C: aux_in_tdata[63:32] <= wr_data;
          8'h90: begin
            aux_in_tlast  <= wr_data[0];
            aux_in_tvalid <= 1'b1;
          end
          8'h9C: begin
            // Handled above in FIFO block
          end

          8'hA0: k1_cmd_lo_q <= wr_data[25:0];
          8'hA4: begin
            host_k1_cmd_op     <= k1_cmd_lo_q[3:0];
            host_k1_cmd_lvl    <= k1_cmd_lo_q[5:4];
            host_k1_src_a_bank <= k1_cmd_lo_q[9:6];
            host_k1_src_a_poly <= k1_cmd_lo_q[15:10];
            host_k1_src_b_bank <= k1_cmd_lo_q[19:16];
            host_k1_src_b_poly <= k1_cmd_lo_q[25:20];
            host_k1_dst_bank   <= wr_data[3:0];
            host_k1_dst_poly   <= wr_data[9:4];
            host_k1_cmd_nonce  <= wr_data[25:10];
            k1_ctx_q           <= wr_ctx;
            host_k1_cmd_valid  <= 1'b1;
            k1_done_q          <= 1'b0;
          end

          default: s_axi_bresp <= 2'b10;
        endcase
      end else if (s_axi_bvalid && s_axi_bready) begin
        s_axi_bvalid <= 1'b0;
      end
    end
  end

  // ---------------------------------------------------------------------------
  // Per-Context Hint Output FIFOs (HINT_PACK stream routed by aux_out_ctx_id)
  // ---------------------------------------------------------------------------
  wire fifo_wr_9c = wr_fire && (wr_addr[7:0] == 8'h9C);

  genvar gf;
  generate
    for (gf = 0; gf < NUM_CTX; gf++) begin : gen_hint_fifo
`ifdef SYNTHESIS
      (* ram_style = "distributed" *)
`endif
      logic [64:0] mem [0:15];
      logic [3:0]  wr_ptr;
      logic [3:0]  rd_ptr;
      logic [4:0]  cnt;
      logic        push, pop, clr;
      // Packet-restart: Sign can stream a HINT_PACK packet for an attempt that is then
      // rejected (hint weight > omega) before the accepted attempt's packet. Keeping both
      // overflowed this 16-entry FIFO and corrupted h. A push that follows a tlast beat
      // starts a new packet and restarts the FIFO, so it always holds only the latest
      // (accepted) packet: <= 11 beats for ML-DSA-44/65/87.
      logic        pkt_done_q;
      logic        restart;

      assign aux_fifo_empty[gf] = (cnt == 5'd0);
      assign aux_fifo_head[gf]  = mem[rd_ptr];
      assign aux_fifo_cnt[gf]   = cnt;

      always_comb begin
        push = aux_out_tvalid && ((cnt != 5'd16) || pkt_done_q) &&
               ((NUM_CTX == 1) || (int'(aux_out_ctx_id) == gf));
        pop  = fifo_wr_9c && (int'(wr_ctx) == gf) && wr_data[0] && (cnt != 5'd0);
        clr  = fifo_wr_9c && (int'(wr_ctx) == gf) && wr_data[1];
        restart = push && pkt_done_q;
      end

      always_ff @(posedge clk_sys) begin
        if (!clr && push) begin
          mem[restart ? 4'd0 : wr_ptr] <= {aux_out_tlast, aux_out_tdata};
        end
      end

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          pkt_done_q <= 1'b0;
        end else if (clr) begin
          pkt_done_q <= 1'b0;
        end else if (push) begin
          pkt_done_q <= aux_out_tlast;
        end
      end

      always_ff @(posedge clk_sys) begin
        if (!rst_n) begin
          wr_ptr <= 4'd0;
          rd_ptr <= 4'd0;
          cnt    <= 5'd0;
        end else if (clr) begin
          wr_ptr <= 4'd0;
          rd_ptr <= 4'd0;
          cnt    <= 5'd0;
        end else if (restart) begin
          wr_ptr <= 4'd1;
          rd_ptr <= 4'd0;
          cnt    <= 5'd1;
        end else begin
          if (push) wr_ptr <= wr_ptr + 4'd1;
          if (pop)  rd_ptr <= rd_ptr + 4'd1;
          if (push && !pop) begin
            cnt <= cnt + 5'd1;
          end else if (!push && pop) begin
            cnt <= cnt - 5'd1;
          end
        end
      end
    end
  endgenerate

  // Dedicated Port 0 Output Pipeline Register Slice (breaks AXI -> u_mem_pool routing)
  //   Loads only while empty and drops valid on the grant, so the command/data
  //   register clock enable never depends on the pool arbitration (host_mem_req_ready):
  //   one idle cycle per host request, which the UART-paced host never notices.
  //   host_mem_cslice_q: per-context pre-decoded slice valids (SLV_CTX >= 2).
  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      host_mem_req_valid   <= 1'b0;
      host_mem_slice_vld_q <= 4'd0;
      host_mem_cslice_q    <= '0;
      host_mem_ctx_q       <= '0;
      host_mem_we          <= 1'b0;
      host_mem_bank_id_q   <= 4'd0;
      host_mem_poly_idx    <= 6'd0;
      host_mem_word_idx    <= 5'd0;
      host_mem_wdata_q     <= {WORD_W{1'b0}};
    end else if (!host_mem_req_valid) begin
      host_mem_req_valid   <= mem_cmd_vld_q;
      host_mem_slice_vld_q <= mem_cmd_vld_q ? mem_cmd_slice_vld_q : 4'd0;
      for (int c = 0; c < SLV_CTX; c++) begin
        host_mem_cslice_q[c*4 +: 4] <= (mem_cmd_vld_q && ((SLV_CTX == 1) || (int'(mem_cmd_ctx_q) == c)))
                                       ? mem_cmd_slice_vld_q : 4'd0;
      end
      host_mem_ctx_q       <= mem_cmd_ctx_q;
      host_mem_we          <= mem_cmd_we_q;
      host_mem_bank_id_q   <= mem_cmd_bank_q;
      host_mem_poly_idx    <= mem_cmd_poly_q;
      host_mem_word_idx    <= mem_cmd_word_q;
      host_mem_wdata_q     <= mem_wdata_q[WORD_W-1:0];
    end else if (host_mem_req_ready) begin
      host_mem_req_valid   <= 1'b0;
      host_mem_slice_vld_q <= 4'd0;
      host_mem_cslice_q    <= '0;
    end
  end

  // ---------------------------------------------------------------------------
  // AXI4-Lite Read Channel
  // ---------------------------------------------------------------------------
  assign s_axi_arready = !s_axi_rvalid;
  wire [CTX_W-1:0] rd_ctx = clip_ctx(s_axi_araddr[8 +: CTX_W]);

  always_ff @(posedge clk_sys) begin
    if (!rst_n) begin
      s_axi_rvalid <= 1'b0;
      s_axi_rresp  <= 2'b00;
      s_axi_rdata  <= 32'd0;
    end else begin
      if (s_axi_arvalid && s_axi_arready) begin
        s_axi_rvalid <= 1'b1;
        s_axi_rresp  <= 2'b00;
        case (s_axi_araddr[7:0])
          8'h00: s_axi_rdata <= {25'd0, core_rho_tag_valid[rd_ctx], mu_done_q[rd_ctx], core_packer_busy,
                                 core_aux_busy, core_k1_busy, core_k0_busy, core_job_ready[rd_ctx]};
          8'h04: s_axi_rdata <= {30'd0, mem_rvalid_q, mem_cmd_vld_q || host_mem_req_valid};
          8'h10: s_axi_rdata <= mem_wdata_q[31:0];
          8'h14: s_axi_rdata <= mem_wdata_q[63:32];
          8'h18: s_axi_rdata <= mem_wdata_q[95:64];
          8'h1C: s_axi_rdata <= mem_wdata_q[127:96];
          8'h20: s_axi_rdata <= mem_wdata_q[159:128];
          8'h24: s_axi_rdata <= mem_wdata_q[191:160];
          8'h30: s_axi_rdata <= mem_rdata_q[31:0];
          8'h34: s_axi_rdata <= mem_rdata_q[63:32];
          8'h38: s_axi_rdata <= mem_rdata_q[95:64];
          8'h3C: s_axi_rdata <= mem_rdata_q[127:96];
          8'h40: s_axi_rdata <= mem_rdata_q[159:128];
          8'h44: s_axi_rdata <= mem_rdata_q[191:160];
          8'h50: s_axi_rdata <= s_axis_tdata[31:0];
          8'h54: s_axi_rdata <= s_axis_tdata[63:32];
          8'h58: s_axi_rdata <= {30'd0, mu_done_q[rd_ctx], s_axis_tvalid};
          8'h60: s_axi_rdata <= {29'd0, pack_fail_q, pack_done_q, pack_cmd_valid || core_packer_busy};
          8'h6C: s_axi_rdata <= {31'd0, pack_in_tvalid};
          8'h70: s_axi_rdata <= pack_out_data_q[31:0];
          8'h74: s_axi_rdata <= pack_out_data_q[63:32];
          8'h78: s_axi_rdata <= {30'd0, pack_out_last_q, pack_out_valid_q};
          8'h84: s_axi_rdata <= {20'd0, aux_hint_weight_q, aux_fail_q, aux_done_q,
                                 host_aux_cmd_valid || core_aux_busy};
          8'h90: s_axi_rdata <= {31'd0, aux_in_tvalid};
          8'h94: s_axi_rdata <= aux_fifo_head[rd_ctx][31:0];
          8'h98: s_axi_rdata <= aux_fifo_head[rd_ctx][63:32];
          8'h9C: s_axi_rdata <= {24'd0, aux_fifo_cnt[rd_ctx], 1'b0, aux_fifo_head[rd_ctx][64],
                                 !aux_fifo_empty[rd_ctx]};
          8'hA4: s_axi_rdata <= {30'd0, k1_done_q, host_k1_cmd_valid || core_k1_busy};
          8'hAC: s_axi_rdata <= HW_CFG_WORD;
          default: begin
            s_axi_rdata <= 32'hDEAD_BEEF;
            s_axi_rresp <= 2'b10;
          end
        endcase
      end else if (s_axi_rvalid && s_axi_rready) begin
        s_axi_rvalid <= 1'b0;
      end
    end
  end

endmodule : mcsa_host_mmio
