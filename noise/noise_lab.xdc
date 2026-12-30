create_clock -name jtag_tck -period 30.000 [get_pins u_bscan_cmd/TCK]
set_clock_groups -asynchronous -group [get_clocks jtag_tck]
