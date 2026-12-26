// First design to load on a new card: shows that configuration finishes, the
// 50 MHz clock runs and the LEDs work. It blinks the LEDs at three rates.

module bringup_top (
  input  logic       clk_50mhz_i,
  output logic       board_rst_no,
  output logic [2:0] led_o
);

  // Never low: see boards/k7_480t/board.xdc
  assign board_rst_no = 1'b1;

  logic [25:0] count_q = '0;
  always_ff @(posedge clk_50mhz_i) count_q <= count_q + 1'b1;

  // red 0.75 Hz, green 1.5 Hz, yellow 3 Hz
  assign led_o = {count_q[23], count_q[24], count_q[25]};

endmodule
