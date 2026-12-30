// Lets a JTAG cable read the self test status (USER1 register, 64 bits).
// Read only: nothing goes from JTAG to the core.
//   63:48 0x7470, 47:33 counter on the core clock, 32 alert, 31:0 GPIO
module tpmv_jtag_status (
  input logic        clk_i,
  input logic [31:0] gpio_i,
  input logic        alert_i
);

  logic tck_raw, tck, sel, capture, shift;
  logic [23:0] count_q = '0;
  logic [47:0] meta_q, sync_q;
  logic [63:0] data_q;

  always_ff @(posedge clk_i) count_q <= count_q + 1'b1;

  BSCANE2 #(.JTAG_CHAIN(1)) u_bscan (
    .TCK (tck_raw), .SEL (sel), .CAPTURE (capture), .SHIFT (shift), .TDO (data_q[0]),
    .TDI (), .UPDATE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BUFG u_buf (.I (tck_raw), .O (tck));

  // The status changes slowly; a read during a change can mix old and new bits
  always_ff @(posedge tck) begin
    meta_q <= {count_q[23:9], alert_i, gpio_i};
    sync_q <= meta_q;
    if (sel && capture)    data_q <= {16'h7470, sync_q};
    else if (sel && shift) data_q <= {1'b0, data_q[63:1]};
  end

endmodule
