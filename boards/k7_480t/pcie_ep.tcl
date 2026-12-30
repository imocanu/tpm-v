# Creates the PCIe endpoint of the K7-480T card: Gen2 x1, one 4 KB window.
# The caller sets ip_dir, the folder for the generated files.
create_ip -name pcie_7x -vendor xilinx.com -library ip -module_name pcie_ep -dir $ip_dir -force
foreach {name value} {
    mode_selection Advanced
    Maximum_Link_Width X1          Link_Speed 5.0_GT/s
    Bar0_Scale Kilobytes           Bar0_Size 4
    Use_Class_Code_Lookup_Assistant false
    Class_Code_Base 10             Class_Code_Sub 80
    Subsystem_ID 7470              Extended_Tag_Field true
    IntX_Generation false          Legacy_Interrupt NONE
    MSI_Enabled false              DSN_Enabled false
    PCIe_Debug_Ports false         pl_interface false
    cfg_ctl_if false               cfg_mgmt_if false
    cfg_fc_if false                rcv_msg_if false
    err_reporting_if false
} {
    set_property CONFIG.$name $value [get_ips pcie_ep]
}
if {[get_property CONFIG.User_Clk_Freq [get_ips pcie_ep]] != 62.5} { error "unexpected PCIe user clock" }

# Pin of lane 0's transmitter; the build stops if the transceiver ends up elsewhere
set pcie_tx_pin F2
