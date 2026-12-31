# The flash controller leaves at least a whole 24 MHz cycle around every edge that
# matters, so its pins need no exact timing (rtl/tpmv_flash_bpi.sv)
set_false_path -to   [get_ports {flash_addr_o[*] flash_dq[*] flash_we_no flash_oe_no flash_ce_no flash_adv_no}]
set_false_path -from [get_ports {flash_dq[*]}]
