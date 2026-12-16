# Non-project batch Vivado build script for MCSA-Lite v2.0 (Nexys A7-100T @ 150 MHz)
set part "xc7a100tcsg324-1"
set top_module "mcsa_nexys_top"

file mkdir vivado/build
file mkdir vivado/output
file mkdir logs

# Read SystemVerilog packages first, then RTL modules
set sv_files [list]
foreach dir {rtl/pkg rtl/math rtl/hash rtl/aux rtl/core rtl/top} {
    foreach f [lsort [glob -nocomplain "${dir}/*.sv"]] {
        lappend sv_files $f
    }
}

if {[llength $sv_files] == 0} {
    puts "ERROR: No SystemVerilog files found under rtl/"
    exit 1
}

read_verilog -sv $sv_files
read_xdc vivado/constraints/nexys_a7_100t.xdc

# Synthesis
synth_design -top $top_module -part $part -flatten_hierarchy rebuilt
write_checkpoint -force vivado/build/post_synth.dcp

# Implementation
opt_design
place_design
phys_opt_design
route_design
phys_opt_design
write_checkpoint -force vivado/build/post_route.dcp

# Signoff Reports
report_timing_summary -delay_type min_max -report_unconstrained -check_timing_verbose -max_paths 10 -file logs/post_route_timing.rpt
report_utilization -file logs/post_route_util.rpt

# Bitstream
write_bitstream -force vivado/output/mcsa_lite_v2_nexys_a7_100t.bit
puts "Vivado batch build complete."
