# Non-project batch Vivado build script for MCSA-Lite v2.0 (Nexys A7-100T @ 150 MHz)
set part "xc7a100tcsg324-1"
set top_module "mcsa_nexys_top"
# Contexts in the shipped bitstream: S2_12 (Action Plan Rank 4.3) brings up
# NUM_CTX=2 on the Nexys A7-100T. MCSA_NUM_CTX=1 rebuilds the S2_10 single-
# context configuration (mcsa_nexys_top's RTL default, used by the Verilator gates).
set num_ctx 2
if {[info exists ::env(MCSA_NUM_CTX)]} {
    set num_ctx $::env(MCSA_NUM_CTX)
}
puts "INFO: Building $top_module with NUM_CTX=$num_ctx"

file mkdir vivado/build
file mkdir vivado/output
file mkdir logs

# A net with two drivers (e.g. one register assigned from two always_ff blocks)
# simulates "correctly" in Verilator but Vivado resolves it by keeping one driver
# (often a constant): a silent silicon-only functional bug. Make it fatal.
set_msg_config -id {Synth 8-6859} -new_severity {ERROR}
set_msg_config -id {Synth 8-6858} -new_severity {ERROR}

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
synth_design -top $top_module -part $part -flatten_hierarchy rebuilt -global_retiming on \
    -generic NUM_CTX=$num_ctx
update_design -cells [get_cells u_core/u_k1/u_k1_sponge] -black_box
read_checkpoint -cell [get_cells u_core/u_k1/u_k1_sponge] vivado/build/k1_sponge_ooc.dcp
write_checkpoint -force vivado/build/post_synth.dcp

# Implementation
opt_design -directive Explore
# Merge logically-equivalent control-set (CE/SR) drivers before placement: the
# P3 netlist sits at 408 minimum control sets + ~70-100 added by physical-synth
# replication, i.e. 490-511 total without this (cap 499).
opt_design -control_set_merge
set clk_sys_obj [get_clocks -of_objects [get_pins u_mmcm/CLKOUT0]]
set_clock_uncertainty -hold 0.090 $clk_sys_obj
# Setup over-constraint for place/phys_opt/route only (reset to 0 before signoff).
# S2_10 sweep on the P3 netlist, final real WNS / control sets:
#   without control_set_merge: 0.40 +0.213/505, 0.45 +0.202/490, 0.50 +0.313/505
#   with    control_set_merge: 0.50 +0.114/480, 0.55 +0.178/449, 0.60 +0.329/474,
#                              0.65 +0.050/475, 0.70 <0/472
set_clock_uncertainty -setup 0.600 $clk_sys_obj
# Placement directive: ExtraTimingOpt for both builds. NUM_CTX=1 used S2_10's Explore
# until the 2026-12-24 hint-FIFO fix + lint cleanup, after which Explore landed at
# -0.566 ns (NTT load_ptr -> mem_slice_vld fanout, 75% route) and ExtraTimingOpt
# closed at +0.148 ns from the same RTL. NUM_CTX=2 roughly doubles
# the pool slice / write-mux fabric around the BRAM columns, and Explore leaves
# level-4 E/W routing congestion there. S2_12 sweep from one post_synth.dcp
# (0.6 over-constraint, final real WNS): Explore -0.095, ExtraNetDelay_high <0,
# AltSpreadLogic_high +0.133, ExtraTimingOpt +0.160.
set place_dir "ExtraTimingOpt"
if {[info exists ::env(MCSA_PLACE_DIRECTIVE)]} {
    set place_dir $::env(MCSA_PLACE_DIRECTIVE)
}
puts "INFO: place_design -directive $place_dir"
place_design -directive $place_dir
phys_opt_design -directive AggressiveExplore
route_design -directive Explore
set post_route_wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set post_route_whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
set need_pass2 [expr {$post_route_wns < 0.450 || $post_route_whs < 0.000}]
# NUM_CTX>1: pass 2 is optional polish, and Vivado 2024.2 segfaults
# (HAPSPinSwap -> HARTReEntrantRoute) inside the post-route
# phys_opt_design on this netlist (S2_12: 2 of 6 NUM_CTX=2 runs). When the
# pass-1 signoff (unpadded) WNS already has margin and hold is clean, ship
# pass 1 instead of risking the crash.
if {$num_ctx > 1} {
    set_clock_uncertainty -setup 0.000 $clk_sys_obj
    set pass1_signoff_wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
    set_clock_uncertainty -setup 0.600 $clk_sys_obj
    if {$need_pass2 && ($pass1_signoff_wns >= 0.100) && ($post_route_whs >= 0.000)} {
        puts "INFO: NUM_CTX=$num_ctx pass-1 signoff WNS=$pass1_signoff_wns >= 0.100 (padded WNS=$post_route_wns WHS=$post_route_whs), skipping post-route phys_opt_design."
        set need_pass2 0
    }
}
if {$need_pass2} {
    puts "INFO: Post-route WNS=$post_route_wns WHS=$post_route_whs below target, running post-route phys_opt_design + route_design..."
    # Keep pass 1 so a post-route phys_opt + re-route that lands worse (it can:
    # S2_10 baseline padded WNS -0.171 -> -0.237) is discarded, not shipped.
    write_checkpoint -force vivado/build/post_route_pass1.dcp
    phys_opt_design -directive ExploreWithHoldFix
    route_design -directive Explore
    set pass2_wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
    set pass2_whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
    set pass1_ok [expr {$post_route_whs >= 0.000}]
    set pass2_ok [expr {$pass2_whs >= 0.000}]
    if {($pass1_ok && !$pass2_ok) || (($pass1_ok == $pass2_ok) && ($pass2_wns < $post_route_wns))} {
        puts "INFO: Pass-2 WNS=$pass2_wns WHS=$pass2_whs is worse than pass-1 WNS=$post_route_wns WHS=$post_route_whs, keeping pass 1."
        close_design
        open_checkpoint vivado/build/post_route_pass1.dcp
        set clk_sys_obj [get_clocks -of_objects [get_pins u_mmcm/CLKOUT0]]
    } else {
        puts "INFO: Pass-2 WNS=$pass2_wns WHS=$pass2_whs kept (pass-1 WNS=$post_route_wns WHS=$post_route_whs)."
    }
} else {
    puts "INFO: Post-route WNS=$post_route_wns WHS=$post_route_whs: keeping pass 1, skipping post-route phys_opt_design."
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
