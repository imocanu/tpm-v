// 24 MHz core clock and its reset, for the 7-series boards.
module tpmv_clkgen #(
  parameter real ClkInPeriodNs = 20.0,
  parameter int  Divide        = 1,
  parameter real Multiply      = 24.0 // input / Divide * Multiply = 1200 MHz
) (
  input  logic clk_i,
  output logic clk_o,
  output logic rst_no
);

  logic fb, clk_pll, locked;

  MMCME2_BASE #(
    .CLKIN1_PERIOD    (ClkInPeriodNs),
    .DIVCLK_DIVIDE    (Divide),
    .CLKFBOUT_MULT_F  (Multiply),
    .CLKOUT0_DIVIDE_F (50.0)
  ) u_mmcm (
    .CLKIN1 (clk_i), .CLKFBIN (fb), .CLKFBOUT (fb), .CLKFBOUTB (),
    .CLKOUT0 (clk_pll), .CLKOUT0B (),
    .CLKOUT1 (), .CLKOUT1B (), .CLKOUT2 (), .CLKOUT2B (),
    .CLKOUT3 (), .CLKOUT3B (), .CLKOUT4 (), .CLKOUT5 (), .CLKOUT6 (),
    .LOCKED (locked), .PWRDWN (1'b0), .RST (1'b0)
  );

  BUFG u_bufg (.I (clk_pll), .O (clk_o));

  // Assert at once, release in step with the clock
  (* ASYNC_REG = "TRUE" *) logic [3:0] rst_q = '0;
  always_ff @(posedge clk_o or negedge locked) begin
    if (!locked) rst_q <= '0;
    else         rst_q <= {rst_q[2:0], 1'b1};
  end
  assign rst_no = rst_q[3];

endmodule
