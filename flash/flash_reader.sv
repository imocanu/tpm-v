// Reads the configuration flash over JTAG, for a backup. It cannot change the
// flash: write enable is tied high and the data pins are inputs only.
//
// USER2 (32 bits, written): first word address
// USER3 (read): 16-bit words, one after the other. The first one after a USER2
//   write is 0x7466, to show that this design answers.
//
// Everything runs from the JTAG clock. An address is stable for 16 clocks before
// its word is taken: 0.5 us at 30 MHz, and the flash needs about 0.1 us.
module flash_reader (
  input  logic        clk_50mhz_i,
  output logic        board_rst_no,
  output logic [2:0]  led_o,

  output logic [24:0] flash_addr_o,
  input  logic [15:0] flash_dq,
  output logic        flash_we_no,
  output logic        flash_oe_no,
  output logic        flash_ce_no,
  output logic        flash_adv_no
);

  assign board_rst_no = 1'b1; // never low: see board.xdc
  assign flash_we_no  = 1'b1; // never write
  assign flash_oe_no  = 1'b0;
  assign flash_ce_no  = 1'b0;
  assign flash_adv_no = 1'b0; // addresses pass straight through

  logic tck_raw, tck, tdi, sel_cmd, shift_cmd, update_cmd, sel_rd, capture_rd, shift_rd;
  logic [31:0] cmd_shift = '0;
  logic [15:0] rd_shift = '0;
  logic [24:0] addr_q = '0;
  logic [3:0]  nbit_q = '0;
  logic        header_q = 1'b0;
  logic        fresh_q = 1'b0; // loaded at the end of the last scan, not read yet
  logic        next;

  BSCANE2 #(.JTAG_CHAIN(2)) u_bscan_cmd (
    .TCK (tck_raw), .SEL (sel_cmd), .SHIFT (shift_cmd), .UPDATE (update_cmd), .TDI (tdi),
    .TDO (cmd_shift[0]), .CAPTURE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BSCANE2 #(.JTAG_CHAIN(3)) u_bscan_rd (
    .TCK (), .SEL (sel_rd), .CAPTURE (capture_rd), .SHIFT (shift_rd), .TDO (rd_shift[0]),
    .TDI (), .UPDATE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BUFG u_tck (.I (tck_raw), .O (tck));

  assign next = sel_rd && ((capture_rd && !fresh_q) || (shift_rd && nbit_q == 4'd15));
  assign flash_addr_o = addr_q;

  always_ff @(posedge tck) begin
    if (sel_cmd && shift_cmd) cmd_shift <= {tdi, cmd_shift[31:1]};
    if (sel_cmd && update_cmd) begin
      addr_q   <= cmd_shift[24:0];
      header_q <= 1'b1;
      fresh_q  <= 1'b0;
    end else if (next) begin
      rd_shift <= header_q ? 16'h7466 : flash_dq;
      if (!header_q) addr_q <= addr_q + 1'b1;
      header_q <= 1'b0;
      fresh_q  <= shift_rd;
      nbit_q   <= '0;
    end else if (sel_rd && shift_rd) begin
      rd_shift <= {1'b0, rd_shift[15:1]};
      nbit_q   <= nbit_q + 1'b1;
      fresh_q  <= 1'b0;
    end
  end

  logic [25:0] blink_q = '0;
  always_ff @(posedge clk_50mhz_i) blink_q <= blink_q + 1'b1;
  assign led_o = {blink_q[25], 2'b00};

endmodule
