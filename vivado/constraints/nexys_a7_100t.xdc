## Digilent Nexys A7-100T (XC7A100T-1CSG324C) Constraints for MCSA-Lite v2.0
## Target internal system clock: clk_sys = 150 MHz (6.667 ns) via MMCM from 100 MHz board osc

set_property CONFIG_VOLTAGE 3.3 [current_design]
set_property CFGBVS VCCO [current_design]

## 100 MHz On-Board Oscillator (Pin E3)
set_property -dict { PACKAGE_PIN E3    IOSTANDARD LVCMOS33 } [get_ports { clk_100m }]
create_clock -add -name sys_clk_pin -period 10.000 -waveform {0.000 5.000} [get_ports { clk_100m }]

## Active-Low CPU Reset Button (Pin C12)
set_property -dict { PACKAGE_PIN C12   IOSTANDARD LVCMOS33 } [get_ports { rst_n }]
set_false_path -from [get_ports { rst_n }]

## USB-UART Interface (FTDI FT2232HQ, 3 Mbps)
## UART_TXD_IN (PC -> FPGA RX) = C4, UART_RXD_OUT (FPGA TX -> PC) = D4
set_property -dict { PACKAGE_PIN C4    IOSTANDARD LVCMOS33 } [get_ports { uart_rx }]
set_property -dict { PACKAGE_PIN D4    IOSTANDARD LVCMOS33 } [get_ports { uart_tx }]
set_false_path -from [get_ports { uart_rx }]
set_false_path -to   [get_ports { uart_tx }]

## Optional Status LEDs (LD0..LD3)
set_property -dict { PACKAGE_PIN H17   IOSTANDARD LVCMOS33 } [get_ports { led[0] }]
set_property -dict { PACKAGE_PIN K15   IOSTANDARD LVCMOS33 } [get_ports { led[1] }]
set_property -dict { PACKAGE_PIN J13   IOSTANDARD LVCMOS33 } [get_ports { led[2] }]
set_property -dict { PACKAGE_PIN N14   IOSTANDARD LVCMOS33 } [get_ports { led[3] }]
set_false_path -to [get_ports { led[*] }]
