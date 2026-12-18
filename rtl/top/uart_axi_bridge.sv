// =============================================================================
// File        : rtl/top/uart_axi_bridge.sv
// Project     : MCSA-Lite v2.0 (FIPS 204 ML-DSA Accelerator)
// Description : 3 Mbps UART (8N1) to AXI4-Lite Master Bridge.
//               Protocol (Little-Endian):
//                 Write: 'W' (0x57) + ADDR[15:0] + WDATA[31:0] -> ACK (0x06/0x15)
//                 Read : 'R' (0x52) + ADDR[15:0]               -> ACK + RDATA[31:0]
// =============================================================================

module uart_axi_bridge #(
  parameter int CLK_FREQ_HZ = 150_000_000,
  parameter int BAUD_RATE   = 3_000_000
) (
  input  logic        clk_sys,
  input  logic        rst_n,

  // UART Physical Pins
  input  logic        uart_rx,
  output logic        uart_tx,

  // AXI4-Lite Master Interface
  output logic [15:0] m_axi_awaddr,
  output logic        m_axi_awvalid,
  input  logic        m_axi_awready,

  output logic [31:0] m_axi_wdata,
  output logic [3:0]  m_axi_wstrb,
  output logic        m_axi_wvalid,
  input  logic        m_axi_wready,

  input  logic [1:0]  m_axi_bresp,
  input  logic        m_axi_bvalid,
  output logic        m_axi_bready,

  output logic [15:0] m_axi_araddr,
  output logic        m_axi_arvalid,
  input  logic        m_axi_arready,

  input  logic [31:0] m_axi_rdata,
  input  logic [1:0]  m_axi_rresp,
  input  logic        m_axi_rvalid,
  output logic        m_axi_rready
);

  localparam int CLKS_PER_BIT = CLK_FREQ_HZ / BAUD_RATE;
  localparam int CNT_W        = (CLKS_PER_BIT > 1) ? $clog2(CLKS_PER_BIT) : 1;
  localparam logic [CNT_W-1:0] BIT_MAX  = CNT_W'(CLKS_PER_BIT - 1);
  localparam logic [CNT_W-1:0] HALF_BIT = CNT_W'((CLKS_PER_BIT / 2) - 1);

  localparam logic [7:0] CMD_WRITE = 8'h57; // 'W'
  localparam logic [7:0] CMD_READ  = 8'h52; // 'R'
  localparam logic [7:0] RESP_ACK  = 8'h06;
  localparam logic [7:0] RESP_NAK  = 8'h15;

  // ---------------------------------------------------------------------------
  // UART RX (2-FF synchronizer + 8N1 receiver)
  // ---------------------------------------------------------------------------
  typedef enum logic [1:0] {
    RX_IDLE  = 2'd0,
    RX_START = 2'd1,
    RX_DATA  = 2'd2,
    RX_STOP  = 2'd3
  } rx_state_e;

  rx_state_e          rx_state;
  logic               rx_sync1, rx_sync2;
  logic [CNT_W-1:0]   rx_clk_cnt;
  logic [2:0]         rx_bit_idx;
  logic [7:0]         rx_shift;
  logic [7:0]         rx_data;
  logic               rx_valid;

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      rx_sync1 <= 1'b1;
      rx_sync2 <= 1'b1;
    end else begin
      rx_sync1 <= uart_rx;
      rx_sync2 <= rx_sync1;
    end
  end

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      rx_state   <= RX_IDLE;
      rx_clk_cnt <= '0;
      rx_bit_idx <= '0;
      rx_shift   <= '0;
      rx_data    <= '0;
      rx_valid   <= 1'b0;
    end else begin
      rx_valid <= 1'b0;
      case (rx_state)
        RX_IDLE: begin
          rx_clk_cnt <= '0;
          rx_bit_idx <= '0;
          if (rx_sync2 == 1'b0) begin
            rx_state <= RX_START;
          end
        end

        RX_START: begin
          if (rx_clk_cnt == HALF_BIT) begin
            rx_clk_cnt <= '0;
            if (rx_sync2 == 1'b0) begin
              rx_state <= RX_DATA;
            end else begin
              rx_state <= RX_IDLE;
            end
          end else begin
            rx_clk_cnt <= rx_clk_cnt + 1'b1;
          end
        end

        RX_DATA: begin
          if (rx_clk_cnt == BIT_MAX) begin
            rx_clk_cnt           <= '0;
            rx_shift[rx_bit_idx] <= rx_sync2;
            if (rx_bit_idx == 3'd7) begin
              rx_bit_idx <= 3'd0;
              rx_state   <= RX_STOP;
            end else begin
              rx_bit_idx <= rx_bit_idx + 1'b1;
            end
          end else begin
            rx_clk_cnt <= rx_clk_cnt + 1'b1;
          end
        end

        RX_STOP: begin
          if (rx_clk_cnt == BIT_MAX) begin
            rx_clk_cnt <= '0;
            rx_state   <= RX_IDLE;
            if (rx_sync2 == 1'b1) begin
              rx_data  <= rx_shift;
              rx_valid <= 1'b1;
            end
          end else begin
            rx_clk_cnt <= rx_clk_cnt + 1'b1;
          end
        end

        default: rx_state <= RX_IDLE;
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // UART TX (8N1 transmitter)
  // ---------------------------------------------------------------------------
  typedef enum logic [1:0] {
    TX_IDLE  = 2'd0,
    TX_START = 2'd1,
    TX_DATA  = 2'd2,
    TX_STOP  = 2'd3
  } tx_state_e;

  tx_state_e          tx_state;
  logic [CNT_W-1:0]   tx_clk_cnt;
  logic [2:0]         tx_bit_idx;
  logic [7:0]         tx_shift;
  logic               tx_valid;
  logic [7:0]         tx_data;
  logic               tx_ready;

  assign tx_ready = (tx_state == TX_IDLE);

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      tx_state   <= TX_IDLE;
      tx_clk_cnt <= '0;
      tx_bit_idx <= '0;
      tx_shift   <= '0;
      uart_tx    <= 1'b1;
    end else begin
      case (tx_state)
        TX_IDLE: begin
          uart_tx    <= 1'b1;
          tx_clk_cnt <= '0;
          tx_bit_idx <= '0;
          if (tx_valid) begin
            tx_shift <= tx_data;
            uart_tx  <= 1'b0;
            tx_state <= TX_START;
          end
        end

        TX_START: begin
          uart_tx <= 1'b0;
          if (tx_clk_cnt == BIT_MAX) begin
            tx_clk_cnt <= '0;
            tx_state   <= TX_DATA;
          end else begin
            tx_clk_cnt <= tx_clk_cnt + 1'b1;
          end
        end

        TX_DATA: begin
          uart_tx <= tx_shift[0];
          if (tx_clk_cnt == BIT_MAX) begin
            tx_clk_cnt <= '0;
            tx_shift   <= {1'b0, tx_shift[7:1]};
            if (tx_bit_idx == 3'd7) begin
              tx_bit_idx <= 3'd0;
              tx_state   <= TX_STOP;
            end else begin
              tx_bit_idx <= tx_bit_idx + 1'b1;
            end
          end else begin
            tx_clk_cnt <= tx_clk_cnt + 1'b1;
          end
        end

        TX_STOP: begin
          uart_tx <= 1'b1;
          if (tx_clk_cnt == BIT_MAX) begin
            tx_clk_cnt <= '0;
            tx_state   <= TX_IDLE;
          end else begin
            tx_clk_cnt <= tx_clk_cnt + 1'b1;
          end
        end

        default: begin
          uart_tx  <= 1'b1;
          tx_state <= TX_IDLE;
        end
      endcase
    end
  end

  // ---------------------------------------------------------------------------
  // UART-to-AXI4-Lite Bridge FSM
  // ---------------------------------------------------------------------------
  typedef enum logic [3:0] {
    ST_CMD        = 4'd0,
    ST_ADDR       = 4'd1,
    ST_WDATA      = 4'd2,
    ST_AXI_W_HS   = 4'd3,
    ST_AXI_W_RESP = 4'd4,
    ST_AXI_R_ADDR = 4'd5,
    ST_AXI_R_DATA = 4'd6,
    ST_TX_ACK     = 4'd7,
    ST_TX_RDATA   = 4'd8
  } bridge_state_e;

  bridge_state_e state;
  logic          cmd_is_write;
  logic [1:0]    byte_cnt;
  logic [15:0]   addr_reg;
  logic [23:0]   wdata_reg;
  logic [31:0]   rdata_reg;
  logic          resp_err;
  logic          aw_done;
  logic          w_done;

  always_comb begin
    tx_valid = 1'b0;
    tx_data  = 8'h00;
    if (state == ST_TX_ACK) begin
      tx_valid = 1'b1;
      tx_data  = resp_err ? RESP_NAK : RESP_ACK;
    end else if (state == ST_TX_RDATA) begin
      tx_valid = 1'b1;
      tx_data  = rdata_reg[7:0];
    end
  end

  always_ff @(posedge clk_sys or negedge rst_n) begin
    if (!rst_n) begin
      state         <= ST_CMD;
      cmd_is_write  <= 1'b0;
      byte_cnt      <= 2'd0;
      addr_reg      <= 16'h0000;
      wdata_reg     <= 24'h00_0000;
      rdata_reg     <= 32'h0000_0000;
      resp_err      <= 1'b0;
      aw_done       <= 1'b0;
      w_done        <= 1'b0;
      m_axi_awaddr  <= 16'h0000;
      m_axi_awvalid <= 1'b0;
      m_axi_wdata   <= 32'h0000_0000;
      m_axi_wstrb   <= 4'hF;
      m_axi_wvalid  <= 1'b0;
      m_axi_bready  <= 1'b0;
      m_axi_araddr  <= 16'h0000;
      m_axi_arvalid <= 1'b0;
      m_axi_rready  <= 1'b0;
    end else begin
      case (state)
        ST_CMD: begin
          m_axi_awvalid <= 1'b0;
          m_axi_wvalid  <= 1'b0;
          m_axi_bready  <= 1'b0;
          m_axi_arvalid <= 1'b0;
          m_axi_rready  <= 1'b0;
          aw_done       <= 1'b0;
          w_done        <= 1'b0;
          if (rx_valid) begin
            if (rx_data == CMD_WRITE) begin
              cmd_is_write <= 1'b1;
              byte_cnt     <= 2'd0;
              state        <= ST_ADDR;
            end else if (rx_data == CMD_READ) begin
              cmd_is_write <= 1'b0;
              byte_cnt     <= 2'd0;
              state        <= ST_ADDR;
            end
          end
        end

        ST_ADDR: begin
          if (rx_valid) begin
            if (byte_cnt == 2'd0) begin
              addr_reg[7:0] <= rx_data;
              byte_cnt      <= 2'd1;
            end else begin
              addr_reg[15:8] <= rx_data;
              byte_cnt       <= 2'd0;
              if (cmd_is_write) begin
                state <= ST_WDATA;
              end else begin
                m_axi_araddr  <= {rx_data, addr_reg[7:0]};
                m_axi_arvalid <= 1'b1;
                state         <= ST_AXI_R_ADDR;
              end
            end
          end
        end

        ST_WDATA: begin
          if (rx_valid) begin
            case (byte_cnt)
              2'd0: begin
                wdata_reg[7:0] <= rx_data;
                byte_cnt       <= 2'd1;
              end
              2'd1: begin
                wdata_reg[15:8] <= rx_data;
                byte_cnt        <= 2'd2;
              end
              2'd2: begin
                wdata_reg[23:16] <= rx_data;
                byte_cnt         <= 2'd3;
              end
              2'd3: begin
                byte_cnt      <= 2'd0;
                m_axi_awaddr  <= addr_reg;
                m_axi_awvalid <= 1'b1;
                m_axi_wdata   <= {rx_data, wdata_reg[23:0]};
                m_axi_wstrb      <= 4'hF;
                m_axi_wvalid     <= 1'b1;
                aw_done          <= 1'b0;
                w_done           <= 1'b0;
                state            <= ST_AXI_W_HS;
              end
              default: byte_cnt <= 2'd0;
            endcase
          end
        end

        ST_AXI_W_HS: begin
          if (m_axi_awvalid && m_axi_awready) begin
            m_axi_awvalid <= 1'b0;
            aw_done       <= 1'b1;
          end
          if (m_axi_wvalid && m_axi_wready) begin
            m_axi_wvalid <= 1'b0;
            w_done       <= 1'b1;
          end
          if ((aw_done || (m_axi_awvalid && m_axi_awready)) &&
              (w_done  || (m_axi_wvalid  && m_axi_wready))) begin
            m_axi_bready <= 1'b1;
            state        <= ST_AXI_W_RESP;
          end
        end

        ST_AXI_W_RESP: begin
          if (m_axi_bvalid && m_axi_bready) begin
            m_axi_bready <= 1'b0;
            resp_err     <= (m_axi_bresp != 2'b00);
            state        <= ST_TX_ACK;
          end
        end

        ST_AXI_R_ADDR: begin
          if (m_axi_arvalid && m_axi_arready) begin
            m_axi_arvalid <= 1'b0;
            m_axi_rready  <= 1'b1;
            state         <= ST_AXI_R_DATA;
          end
        end

        ST_AXI_R_DATA: begin
          if (m_axi_rvalid && m_axi_rready) begin
            m_axi_rready <= 1'b0;
            rdata_reg    <= m_axi_rdata;
            resp_err     <= (m_axi_rresp != 2'b00);
            state        <= ST_TX_ACK;
          end
        end

        ST_TX_ACK: begin
          if (tx_ready) begin
            if (cmd_is_write) begin
              state <= ST_CMD;
            end else begin
              byte_cnt <= 2'd0;
              state    <= ST_TX_RDATA;
            end
          end
        end

        ST_TX_RDATA: begin
          if (tx_ready) begin
            rdata_reg <= {8'h00, rdata_reg[31:8]};
            if (byte_cnt == 2'd3) begin
              byte_cnt <= 2'd0;
              state    <= ST_CMD;
            end else begin
              byte_cnt <= byte_cnt + 1'b1;
            end
          end
        end

        default: state <= ST_CMD;
      endcase
    end
  end

endmodule : uart_axi_bridge
