set bitfile "/mnt/FPGA_DISK/naved/mcsa-lite-v2/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit"
if {![file exists $bitfile]} {
    puts "ERROR: Bitstream not found at $bitfile"
    exit 1
}

open_hw_manager
connect_hw_server -allow_non_jtag
open_hw_target

set dev [lindex [get_hw_devices xc7a100t*] 0]
if {$dev eq ""} {
    puts "ERROR: No xc7a100t device found via hw_server"
    close_hw_target
    disconnect_hw_server
    close_hw_manager
    exit 1
}

current_hw_device $dev
refresh_hw_device -update_hw_probes false $dev
set_property PROBES.FILE {} $dev
set_property FULL_PROBES.FILE {} $dev
set_property PROGRAM.FILE $bitfile $dev
program_hw_devices $dev
refresh_hw_device $dev
puts "SUCCESS: Programmed $dev with $bitfile"

close_hw_target
disconnect_hw_server
close_hw_manager
exit 0
