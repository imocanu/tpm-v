create_clock -name jtag_tck -period 30.000 [get_pins u_bscan_cmd/TCK]
set_clock_groups -asynchronous -group [get_clocks jtag_tck]
# Address out, flash access and data in have 16 clocks together
set_false_path -to   [get_ports {flash_*_o[*] flash_*_no}]
set_false_path -from [get_ports {flash_dq[*]}]
