# OpenTitan Earl Grey on XC7K480T: keep the gated crypto clocks apart.
#
# AES, HMAC and OTBN are each clocked through a BUFHCE, which reaches a single
# clock region. Left alone, Vivado 2026.1 put all three in region X0Y0 and the
# design failed to route (congestion). One region each makes it route.
# There are 12 BUFHCE sites per region: BUFHCE_X<c>Y<12*r> is in region X<c>Y<r>.
#
# Only for the Earl Grey build; board.tcl does not load it for the bring-up design.

# AES: region X0Y2
set_property LOC BUFHCE_X0Y24 [get_cells -hierarchical -filter {NAME =~ *u_clk_main_aes_trans*u_bufhce}]
# HMAC: region X1Y5
set_property LOC BUFHCE_X1Y60 [get_cells -hierarchical -filter {NAME =~ *u_clk_main_hmac_trans*u_bufhce}]
# OTBN: region X1Y2
set_property LOC BUFHCE_X1Y24 [get_cells -hierarchical -filter {NAME =~ *u_clk_main_otbn_trans*u_bufhce}]
