# Package the RTL as a free-running Vitis kernel (AXI4-Stream only, no control interface).
# usage: vivado -mode batch -source package_kernel.tcl -tclargs <pairs>
set P [expr {$argc > 0 ? [lindex $argv 0] : 4}]
set here [file dirname [file normalize [info script]]]
file delete -force $here/pkg $here/ip $here/hybrid_kem.xo
create_project -force pkg $here/pkg -part xcu55c-fsvh2892-2L-e
add_files [glob $here/rtl/*.v]
set_property top hybrid_kem_top [current_fileset]
update_compile_order -fileset sources_1
ipx::package_project -root_dir $here/ip -vendor user.org -library kernel -taxonomy /KernelIP -import_files -set_current false
ipx::unload_core $here/ip/component.xml
ipx::edit_ip_in_project -upgrade true -name tmp_edit -directory $here/ip $here/ip/component.xml
set core [ipx::current_core]
set_property sdx_kernel true $core
set_property sdx_kernel_type rtl $core
set_property value $P [ipx::get_user_parameters P -of_objects $core]
set_property value $P [ipx::get_hdl_parameters P -of_objects $core]
ipx::associate_bus_interfaces -busif s_axis -clock ap_clk $core
ipx::associate_bus_interfaces -busif m_axis -clock ap_clk $core
ipx::create_xgui_files $core
ipx::update_checksums $core
ipx::check_integrity -kernel $core
ipx::save_core $core
close_project -delete
package_xo -force -xo_path $here/hybrid_kem.xo -kernel_name hybrid_kem_top -ip_directory $here/ip -ctrl_protocol ap_ctrl_none
puts "PACKAGED hybrid_kem.xo with P=$P pairs"
