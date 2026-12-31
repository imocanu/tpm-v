// Shared core on the NiteFury II. LEDs A1-A4: running, self test passed,
// self test failed, alert.
module core_top #(
  parameter RomInitFile = ""
) (
  input  logic       sys_clk_p_i,
  input  logic       sys_clk_n_i,
  output logic [3:0] led_o
);

  logic        clk_200, clk, rst_n, alert;
  logic [31:0] gpio;

  IBUFDS u_ibufds (.I (sys_clk_p_i), .IB (sys_clk_n_i), .O (clk_200));

  tpmv_clkgen #(.ClkInPeriodNs(5.0), .Divide(5), .Multiply(30.0)) u_clkgen (
    .clk_i (clk_200), .clk_o (clk), .rst_no (rst_n)
  );

  tpmv_core #(.RomInitFile(RomInitFile)) u_core (
    .clk_i (clk), .rst_ni (rst_n),
    .uart_rx_i (1'b1), .uart_tx_o (),
    .gpio_i ('0), .gpio_o (gpio),
    .host_link_i (1'b0), .host_req_i (1'b0), .host_we_i (1'b0), .host_addr_i ('0),
    .host_be_i ('0), .host_wdata_i ('0), .host_done_o (), .host_rdata_o (),
    .flash_present_i (1'b0), .flash_start_o (), .flash_op_o (), .flash_addr_o (),
    .flash_wdata_o (), .flash_busy_i (1'b0), .flash_rdata_i ('0),
    .alert_o (alert)
  );

  tpmv_jtag_status u_status (.clk_i (clk), .gpio_i (gpio), .alert_i (alert), .link_i ('0));

  assign led_o = {alert, gpio[1], gpio[0], gpio[2]};

endmodule
