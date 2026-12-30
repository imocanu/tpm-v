# JTAG clock, not related to any other clock
create_clock -name jtag_tck -period 30.000 [get_pins u_status/u_bscan/TCK]
set_clock_groups -asynchronous -group [get_clocks jtag_tck]
