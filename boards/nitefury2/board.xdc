# Pins of the NiteFury II, from the maker's sample project.

# 200 MHz oscillator
set_property -dict {PACKAGE_PIN J19 IOSTANDARD LVDS_25} [get_ports sys_clk_p_i]
set_property -dict {PACKAGE_PIN H19 IOSTANDARD LVDS_25} [get_ports sys_clk_n_i]
create_clock -name sys_clk -period 5.000 [get_ports sys_clk_p_i]

# LEDs A1 to A4
set_property -dict {PACKAGE_PIN G3 IOSTANDARD LVCMOS33} [get_ports {led_o[0]}]
set_property -dict {PACKAGE_PIN H3 IOSTANDARD LVCMOS33} [get_ports {led_o[1]}]
set_property -dict {PACKAGE_PIN G4 IOSTANDARD LVCMOS33} [get_ports {led_o[2]}]
set_property -dict {PACKAGE_PIN H4 IOSTANDARD LVCMOS33} [get_ports {led_o[3]}]
set_false_path -to [get_ports {led_o[*]}]

set_property CFGBVS VCCO [current_design]
set_property CONFIG_VOLTAGE 3.3 [current_design]
set_property CONFIG_MODE SPIx4 [current_design]
set_property BITSTREAM.CONFIG.SPI_BUSWIDTH 4 [current_design]
set_property BITSTREAM.GENERAL.COMPRESS TRUE [current_design]
