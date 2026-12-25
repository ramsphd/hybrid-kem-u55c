# Out-of-context place and route of one engine for the Alveo U55C (no card, no booking needed).
# usage: vivado -mode batch -source build_u55c.tcl -tclargs 3.333
set period [expr {$argc > 0 ? [lindex $argv 0] : 3.333}]
set part xcu55c-fsvh2892-2L-e
if {[llength [get_parts -quiet $part]] == 0} { puts "ERROR: part $part is not installed in this Vivado"; exit 1 }
set dir [file dirname [file normalize [info script]]]
set out $dir/out_$period
file mkdir $out
read_verilog $dir/mlkem768_encaps_chk.v
synth_design -top mlkem768_encaps_chk -part $part -mode out_of_context -flatten_hierarchy rebuilt
create_clock -name clk -period $period [get_ports clk]
opt_design
place_design -directive Explore
phys_opt_design -directive AggressiveExplore
route_design -directive Explore
report_utilization        -file $out/utilization.txt
report_utilization -hierarchical -hierarchical_depth 1 -file $out/hier.txt
report_timing_summary     -file $out/timing.txt
report_power              -file $out/power.txt
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
write_checkpoint -force $out/routed.dcp
puts "RESULT version=[version -short] period=$period WNS=$wns WHS=$whs Fmax_MHz=[expr {1000.0/($period-$wns)}]"
