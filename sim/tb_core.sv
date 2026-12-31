// Runs the self test program on the shared core and checks its verdict: the
// GPIO result, the text sent over the UART, and that no alert was raised.
`timescale 1ns/1ps
module tb_core #(
  parameter bit AesMasked  = 1'b1,
  parameter bit SecureIbex = 1'b0,
  parameter bit OtbnFpgaRf = 1'b1,
  // 1: five rings of a line stand still   2: the rings of a line cancel in pairs
  // 3: four rings of every line stand still, which must do no harm
  parameter int NoiseFault = 0
);

  logic        clk = 1'b0, rst_n = 1'b0, tx, alert;
  logic [31:0] gpio;
  logic        ask_alert = 1'b0;
  string       text = "";

  always #20.833 clk = ~clk; // 24 MHz

  tpmv_core #(
    .AesMasked(AesMasked), .SecureIbex(SecureIbex), .OtbnFpgaRf(OtbnFpgaRf),
    .NoisePeriod(16), .RomInitFile("selftest.vmem")
  ) dut (
    .clk_i (clk), .rst_ni (rst_n),
    .uart_rx_i (1'b1), .uart_tx_o (tx),
    .gpio_i ({15'h0, ask_alert}), .gpio_o (gpio), .alert_o (alert),
    .host_link_i (1'b0), .host_req_i (1'b0), .host_we_i (1'b0), .host_addr_i ('0),
    .host_be_i ('0), .host_wdata_i ('0), .host_done_o (), .host_rdata_o (),
    .flash_present_i (1'b0), .flash_start_o (), .flash_op_o (), .flash_addr_o (),
    .flash_wdata_o (), .flash_busy_i (1'b0), .flash_rdata_i ('0)
  );

  int seeds = 0;
  always @(posedge clk) if (rst_n && dut.es_rsp.es_ack) seeds++;

  // Either fault must stop the random numbers before any come out
  initial begin
    if (NoiseFault == 1) dut.u_noise.u_rings.sim_still[2] = 16'h8421 | 16'h0100;
    if (NoiseFault == 2) dut.u_noise.u_rings.sim_follow[1] = 16'hAAAA;
    if (NoiseFault == 3) dut.u_noise.u_rings.sim_still = {4{16'h1248}};
    if (NoiseFault inside {1, 2}) begin
      #6ms;
      $display("[%0t] rings stopped %0d, alert %0d, seeds %0d", $time, dut.u_noise.fault_q, alert, seeds);
      if (gpio[15:8] == 3 && !gpio[0] && seeds == 0 && (NoiseFault == 1 ? dut.u_noise.fault_q : alert))
        $display("RESULT PASS");
      else $display("RESULT FAIL: noise fault %0d not caught", NoiseFault);
      $finish;
    end
  end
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
      #150ms;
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
