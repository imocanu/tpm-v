# PCIe pins and timing of the K7-480T card. Pins from LiteX's board file.

set_property -dict {PACKAGE_PIN Y26 IOSTANDARD LVCMOS18 PULLTYPE PULLUP} [get_ports pcie_perst_ni]
set_property PACKAGE_PIN J8 [get_ports pcie_refclk_p_i]
set_property PACKAGE_PIN J7 [get_ports pcie_refclk_n_i]
create_clock -name pcie_refclk -period 10.000 [get_ports pcie_refclk_p_i]
set_false_path -from [get_ports pcie_perst_ni]

# Lane 0 is at pins F2/F1 and H6/H5. Vivado's default for this FPGA is another one.
set_property LOC GTXE2_CHANNEL_X0Y23 [get_cells -hierarchical -filter {REF_NAME == GTXE2_CHANNEL}]

# The transceiver clock is 125 or 250 MHz, never both
set_false_path -to [get_pins {u_pcie/u_pclk/S0 u_pcie/u_pclk/S1}]
create_generated_clock -name pclk_125 -source [get_pins u_pcie/u_pclk/I0] -divide_by 1 [get_pins u_pcie/u_pclk/O]
create_generated_clock -name pclk_250 -source [get_pins u_pcie/u_pclk/I1] -divide_by 1 \
    -add -master_clock [get_clocks -of_objects [get_pins u_pcie/u_pclk/I1]] [get_pins u_pcie/u_pclk/O]
set_clock_groups -physically_exclusive -group pclk_125 -group pclk_250

# Mailbox accesses cross with a handshake (tpmv_host_cdc): the data is stable for
# two cycles before it is used, so it only has to arrive within one PCIe cycle
set core_clk [get_clocks -of_objects [get_pins u_clkgen/u_bufg/O]]
set host_clk [get_clocks -of_objects [get_pins u_pcie/u_clk_user/O]]
set_max_delay -datapath_only -from $host_clk -to $core_clk 16.000
set_max_delay -datapath_only -from $core_clk -to $host_clk 16.000
