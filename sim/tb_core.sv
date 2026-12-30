// Runs the self test program on the shared core and checks its verdict: the
// GPIO result, the text sent over the UART, and that no alert was raised.
`timescale 1ns/1ps
module tb_core #(
  parameter bit AesMasked  = 1'b1,
  parameter bit SecureIbex = 1'b0,
  parameter bit OtbnFpgaRf = 1'b1
);

  logic        clk = 1'b0, rst_n = 1'b0, tx, alert;
  logic [31:0] gpio;
  logic        ask_alert = 1'b0;
  string       text = "";

  always #20.833 clk = ~clk; // 24 MHz

  tpmv_core #(
    .AesMasked(AesMasked), .SecureIbex(SecureIbex), .OtbnFpgaRf(OtbnFpgaRf),
    .RomInitFile("selftest.vmem")
  ) dut (
    .clk_i (clk), .rst_ni (rst_n),
    .uart_rx_i (1'b1), .uart_tx_o (tx),
    .gpio_i ({15'h0, ask_alert}), .gpio_o (gpio), .alert_o (alert),
    .host_link_i (1'b0), .host_req_i (1'b0), .host_we_i (1'b0), .host_addr_i ('0),
    .host_be_i ('0), .host_wdata_i ('0), .host_done_o (), .host_rdata_o ()
  );

  initial begin
    repeat (20) @(posedge clk);
    rst_n = 1'b1;
  end

  // UART receiver: 115200 baud
  localparam real BitNs = 1.0e9 / 115200.0;
  initial begin
    logic [7:0] b;
    @(posedge rst_n);
    forever begin
      @(negedge tx);
      #(1.5 * BitNs);
      for (int i = 0; i < 8; i++) begin
        b[i] = tx;
        #(BitNs);
      end
      if (b >= 32) text = {text, string'(b)};
    end
  end

  always @(gpio[15:8]) $display("[%0t] test %0d", $time, gpio[15:8]);
  always @(posedge alert) $display("[%0t] ALERT", $time);

  initial begin
    fork
      wait (gpio[0] || gpio[1]);
      #60ms;
    join_any
    if (!(gpio[0] || gpio[1])) $display("RESULT FAIL: timeout in test %0d", gpio[15:8]);
    else if (gpio[1])          $display("RESULT FAIL: test %0d, detail %0d", gpio[15:8], gpio[31:16]);
    else if (alert)            $display("RESULT FAIL: alert raised");
    else if (text != "PASS")   $display("RESULT FAIL: UART sent \"%s\"", text);
    else begin
      // A block's alert must reach the pin
      ask_alert = 1'b1;
      #100us;
      if (alert) $display("RESULT PASS");
      else       $display("RESULT FAIL: test alert did not reach the pin");
    end
    $finish;
  end

endmodule
