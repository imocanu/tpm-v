// Shared core on the K7-480T card. LEDs: red alert, green self test passed,
// yellow running. The card has no UART pins, so the UART goes nowhere.
module core_top #(
  parameter RomInitFile = ""
) (
  input  logic       clk_50mhz_i,
  output logic       board_rst_no,
  output logic [2:0] led_o
);

  // Never low: see board.xdc
  assign board_rst_no = 1'b1;

  logic        clk, rst_n, alert;
  logic [31:0] gpio;

  tpmv_clkgen #(.ClkInPeriodNs(20.0), .Divide(1), .Multiply(24.0)) u_clkgen (
    .clk_i (clk_50mhz_i), .clk_o (clk), .rst_no (rst_n)
  );

  tpmv_core #(.RomInitFile(RomInitFile)) u_core (
    .clk_i (clk), .rst_ni (rst_n),
    .uart_rx_i (1'b1), .uart_tx_o (),
    .gpio_i ('0), .gpio_o (gpio),
    .alert_o (alert)
  );

  tpmv_jtag_status u_status (.clk_i (clk), .gpio_i (gpio), .alert_i (alert));

  assign led_o = {gpio[2], gpio[0], alert | gpio[1]};

endmodule
