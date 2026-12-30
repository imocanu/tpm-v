// Measures the ring oscillators of the noise source: samples all 64 rings at
// once into block RAM, to be read over JTAG. Not part of the product: it shows
// raw noise to anyone with a JTAG cable.
//
// USER2 (64 bits, written): 63 start, 62 restart mode, 47:32 settle cycles,
//   23:0 cycles between samples
//   Free mode: the rings run all the time.
//   Restart mode: before each sample the rings stop for the settle cycles, so
//   each sample starts from the same state.
// USER3 (read): 64 bits per sample, one sample after the other. The first word
//   after a USER2 write is {0x6E6F6973, 31'b0, done}.
module noise_lab #(
  parameter int unsigned SamplesLog2 = 16
) (
  input  logic       clk_50mhz_i,
  output logic       board_rst_no,
  output logic [2:0] led_o
);

  assign board_rst_no = 1'b1; // never low: see board.xdc

  logic clk, rst_n;
  tpmv_clkgen #(.ClkInPeriodNs(20.0), .Divide(1), .Multiply(24.0)) u_clkgen (
    .clk_i (clk_50mhz_i), .clk_o (clk), .rst_no (rst_n)
  );

  // ---- JTAG
  logic tck_raw, tck, sel_cmd, shift_cmd, update_cmd, tdi_cmd;
  logic sel_rd, capture_rd, shift_rd;
  logic [63:0] cmd_shift, cmd_q = '0, rd_shift, rd_word;
  logic        cmd_toggle = 1'b0;

  BSCANE2 #(.JTAG_CHAIN(2)) u_bscan_cmd (
    .TCK (tck_raw), .SEL (sel_cmd), .SHIFT (shift_cmd), .UPDATE (update_cmd), .TDI (tdi_cmd),
    .TDO (cmd_shift[0]), .CAPTURE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BSCANE2 #(.JTAG_CHAIN(3)) u_bscan_rd (
    .TCK (), .SEL (sel_rd), .CAPTURE (capture_rd), .SHIFT (shift_rd), .TDO (rd_shift[0]),
    .TDI (), .UPDATE (), .DRCK (), .RESET (), .RUNTEST (), .TMS ()
  );
  BUFG u_tck (.I (tck_raw), .O (tck));

  // ---- sampling, in the core clock
  (* ASYNC_REG = "TRUE" *) logic [2:0] start_sync = '0;
  logic                   running_q, done_q, enable_q, restart_q;
  logic [23:0]            wait_q, period_q;
  logic [15:0]            settle_q;
  logic [SamplesLog2-1:0] waddr_q;
  logic                   write_q;
  logic                   settling_q;
  logic [63:0]            bits;

  tpmv_rings #(.Lines(4), .PerLine(16)) u_rings (.clk_i (clk), .enable_i (enable_q), .bits_o (bits));

  always_ff @(posedge clk) begin
    start_sync <= {start_sync[1:0], cmd_toggle};
    write_q    <= 1'b0;
    if (write_q) begin
      waddr_q <= waddr_q + 1'b1;
      if (&waddr_q) begin
        running_q <= 1'b0;
        done_q    <= 1'b1;
      end
    end
    if (!rst_n) begin
      running_q <= 1'b0;
      done_q    <= 1'b0;
      enable_q  <= 1'b0;
    end else if (start_sync[2] != start_sync[1]) begin
      // cmd_q has been stable for two cycles
      running_q  <= cmd_q[63];
      done_q     <= 1'b0;
      restart_q  <= cmd_q[62];
      settle_q   <= cmd_q[47:32];
      period_q   <= cmd_q[23:0];
      settling_q <= 1'b1;
      enable_q   <= 1'b0;
      wait_q     <= 24'(cmd_q[47:32]);
      waddr_q    <= '0;
    end else if (running_q) begin
      if (wait_q != 0) begin
        wait_q <= wait_q - 1'b1;
      end else if (settling_q) begin
        settling_q <= 1'b0;
        enable_q   <= 1'b1;
        wait_q     <= period_q;
      end else begin
        write_q <= 1'b1;
        if (restart_q) begin
          settling_q <= 1'b1;
          enable_q   <= 1'b0;
          wait_q     <= 24'(settle_q);
        end else begin
          wait_q <= period_q;
        end
      end
    end else begin
      enable_q <= 1'b0;
    end
  end

  logic [63:0] bits_q;
  always_ff @(posedge clk) bits_q <= bits;

  (* RAM_STYLE = "BLOCK" *) logic [63:0] mem [2**SamplesLog2];
  always_ff @(posedge clk) if (write_q) mem[waddr_q] <= bits_q;

  // ---- readout, in the JTAG clock
  (* ASYNC_REG = "TRUE" *) logic [1:0] done_sync = '0;
  logic [SamplesLog2-1:0] raddr_q = '0;
  logic                   header_q = 1'b0;
  logic [5:0]             nbit_q = '0;
  logic                   fresh_q = 1'b0; // loaded at the end of the last scan, not read yet
  logic                   next;

  assign next = sel_rd && ((capture_rd && !fresh_q) || (shift_rd && nbit_q == 6'd63));
  always_ff @(posedge tck) begin
    done_sync <= {done_sync[0], done_q};
    rd_word   <= mem[raddr_q];
    if (sel_cmd && shift_cmd) cmd_shift <= {tdi_cmd, cmd_shift[63:1]};
    if (sel_cmd && update_cmd) begin
      cmd_q      <= cmd_shift;
      cmd_toggle <= cmd_shift[63] ? ~cmd_toggle : cmd_toggle;
      header_q   <= 1'b1;
      raddr_q    <= '0;
      fresh_q    <= 1'b0;
    end
    if (next) begin
      rd_shift <= header_q ? {32'h6E6F_6973, 31'b0, done_sync[1]} : rd_word;
      header_q <= 1'b0;
      if (!header_q) raddr_q <= raddr_q + 1'b1;
      nbit_q   <= '0;
      fresh_q  <= shift_rd;
    end else if (sel_rd && shift_rd) begin
      rd_shift <= {1'b0, rd_shift[63:1]};
      nbit_q   <= nbit_q + 1'b1;
      fresh_q  <= 1'b0;
    end
  end

  assign led_o = {running_q, done_q, 1'b0};

endmodule
