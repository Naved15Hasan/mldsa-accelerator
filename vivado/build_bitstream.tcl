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

# Bottom-up area-mapped OOC netlist for the Keccak-1 SHAKE256 rotate-ring sponge
# (u_core/u_k1/u_k1_sponge, kept hierarchy). The 1-round Keccak-f[1600] has ample
# slack, so it is synthesized for area without timing constraints and linked into
# the top-level netlist below; all other logic keeps timing-driven synthesis.
synth_design -top keccak_sponge -part $part -mode out_of_context -flatten_hierarchy rebuilt \
    -generic CONTIGUOUS_KEEP=1 -generic RATE_LANES=17 -generic SHIFT_MODE=1
write_checkpoint -force vivado/build/k1_sponge_ooc.dcp
close_design

read_xdc vivado/constraints/nexys_a7_100t.xdc

# Synthesis
synth_design -top $top_module -part $part -flatten_hierarchy rebuilt -global_retiming on
update_design -cells [get_cells u_core/u_k1/u_k1_sponge] -black_box
read_checkpoint -cell [get_cells u_core/u_k1/u_k1_sponge] vivado/build/k1_sponge_ooc.dcp
write_checkpoint -force vivado/build/post_synth.dcp

# Implementation
opt_design -directive Explore
set clk_sys_obj [get_clocks -of_objects [get_pins u_mmcm/CLKOUT0]]
set_clock_uncertainty -hold 0.090 $clk_sys_obj
set_clock_uncertainty -setup 0.400 $clk_sys_obj
place_design -directive Explore
phys_opt_design -directive AggressiveExplore
route_design -directive Explore
set post_route_wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set post_route_whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
if {$post_route_wns < 0.450 || $post_route_whs < 0.000} {
    puts "INFO: Post-route WNS=$post_route_wns WHS=$post_route_whs below target, running post-route phys_opt_design + route_design..."
    phys_opt_design -directive ExploreWithHoldFix
    route_design -directive Explore
} else {
    puts "INFO: Post-route WNS=$post_route_wns >= 0.450 and padded WHS=$post_route_whs >= 0.000, skipping post-route phys_opt_design."
}
set_clock_uncertainty -hold 0.000 $clk_sys_obj
set_clock_uncertainty -setup 0.000 $clk_sys_obj
write_checkpoint -force vivado/build/post_route.dcp

# Signoff Reports
report_timing_summary -delay_type min_max -report_unconstrained -check_timing_verbose -max_paths 10 -file logs/post_route_timing.rpt
report_utilization -file logs/post_route_util.rpt
report_control_sets -verbose -file logs/post_route_control_sets.rpt
if {[file exists logs/post_route_control_sets.rpt]} {
    set fp_cs [open logs/post_route_control_sets.rpt r]
    set cs_text [read $fp_cs]
    close $fp_cs
    if {[regexp {\|\s*Total control sets\s*\|\s*(\d+)\s*\|} $cs_text -> cs_total]} {
        set fp_cs [open logs/post_route_control_sets.rpt a]
        puts $fp_cs ""
        puts $fp_cs "Number of unique control sets : $cs_total"
        close $fp_cs
    }
}
report_drc -file logs/post_route_drc.rpt
report_utilization -hierarchical -file logs/post_route_util_hier.rpt
report_timing_summary -delay_type min_max -max_paths 10 -file logs/post_route_async_timing.rpt

# Bitstream
write_bitstream -force vivado/output/mcsa_lite_v2_nexys_a7_100t.bit
puts "Vivado batch build complete."
