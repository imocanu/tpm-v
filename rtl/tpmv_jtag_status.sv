// Lets a JTAG cable read the self test status (USER1 register, 96 bits).
// Read only: nothing goes from JTAG to the core.
//   95:80 PCIe link status, 64 PCIe link up
//   63:48 0x7470, 47:33 counter on the core clock, 32 alert, 31:0 GPIO
module tpmv_jtag_status (
  input logic        clk_i,
  input logic [31:0] gpio_i,
  input logic        alert_i,
  input logic [31:0] link_i
);

  logic tck_raw, tck, sel, capture, shift;
  logic [23:0] count_q = '0;
  logic [79:0] meta_q, sync_q;
  logic [95:0] data_q;

  always_ff @(posedge clk_i) count_q <= count_q + 1'b1;

  BSCANE2 #(.JTAG_CHAIN(1)) u_bscan (
    .TCK (tck_raw), .SEL (sel), .CAPTURE (capture), .SHIFT (shift), .TDO (data_q[0]),
    .TDI (), .UPDATE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BUFG u_buf (.I (tck_raw), .O (tck));

  // The status changes slowly; a read during a change can mix old and new bits
  always_ff @(posedge tck) begin
    meta_q <= {link_i, count_q[23:9], alert_i, gpio_i};
    sync_q <= meta_q;
    if (sel && capture)    data_q <= {sync_q[79:48], 16'h7470, sync_q[47:0]};
    else if (sel && shift) data_q <= {1'b0, data_q[95:1]};
  end

endmodule
