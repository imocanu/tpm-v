// Host side of the PCIe link simulation, run inside Xilinx's host model
if (testname == "tpmv") begin : tpmv
  reg [31:0] base;
  integer    i, wrong;
  wrong = 0;
  TSK_SIMULATION_TIMEOUT(20000);
  TSK_SYSTEM_INITIALIZATION;

  `define CFG_READ(a) \
    P_READ_DATA = 32'hffff_ffff; \
    fork TSK_TX_TYPE0_CONFIGURATION_READ(DEFAULT_TAG, a, 4'hF); TSK_WAIT_FOR_READ_DATA; join \
    DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(20);
  `define MEM_READ(a) \
    P_READ_DATA = 32'hdead_dead; \
    fork TSK_TX_MEMORY_READ_32(DEFAULT_TAG, DEFAULT_TC, 10'd1, base + a, 4'h0, 4'hF); TSK_WAIT_FOR_READ_DATA; join \
    DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(20);
  `define MEM_WRITE(a, d) \
    {DATA_STORE[3], DATA_STORE[2], DATA_STORE[1], DATA_STORE[0]} = d; \
    TSK_TX_MEMORY_WRITE_32(DEFAULT_TAG, DEFAULT_TC, 10'd1, base + a, 4'h0, 4'hF, 1'b0); \
    DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(20);
  `define WANT(v, what) \
    if (P_READ_DATA !== v) begin wrong = wrong + 1; $display("WRONG: %s: %h", what, P_READ_DATA); end \
    else $display("[%0t] host: %s", $time, what);

  `CFG_READ(12'h000) `WANT(32'h7021_10EE, "device found")
  `CFG_READ(12'h008) `WANT(32'h1080_0000, "class: encryption controller")
  `CFG_READ(12'h02C) `WANT(32'h7470_10EE, "subsystem ID")

  TSK_TX_TYPE0_CONFIGURATION_WRITE(DEFAULT_TAG, 12'h010, 32'hFFFF_FFFF, 4'hF);
  DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(50);
  `CFG_READ(12'h010) `WANT(32'hFFFF_F000, "one 4 KB window")
  base = 32'hF7A0_0000;
  TSK_TX_TYPE0_CONFIGURATION_WRITE(DEFAULT_TAG, 12'h010, base, 4'hF);
  DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(50);
  TSK_TX_TYPE0_CONFIGURATION_WRITE(DEFAULT_TAG, 12'h004, 32'h0000_0002, 4'h1); // memory on, bus master off
  DEFAULT_TAG = DEFAULT_TAG + 1; TSK_TX_CLK_EAT(50);

  `MEM_READ(32'h030) `WANT(32'h0002_5811, "interface ID")
  `MEM_WRITE(32'h008, 32'h1)
  `MEM_READ(32'h00C) `WANT(32'h1, "locality granted")
  `MEM_WRITE(32'h040, 32'h1)
  for (i = 0; i < 4; i = i + 1) begin
    `MEM_WRITE(32'h080 + 4 * i, 32'h0102_0304 * (i + 1))
  end
  `MEM_READ(32'h08C) `WANT(32'h0408_0C10, "command written")
  `MEM_WRITE(32'h04C, 32'h1)
  P_READ_DATA = 32'h1;
  for (i = 0; i < 100 && P_READ_DATA != 0; i = i + 1) begin
    `MEM_READ(32'h04C)
  end
  `MEM_READ(32'h080) `WANT(~32'h0102_0304, "answer, first word")
  `MEM_READ(32'h08C) `WANT(~32'h0408_0C10, "answer, last word")

  if (board.EP.status[3:0] != 2 || board.EP.status[9:4] != 1) begin
    wrong = wrong + 1;
    $display("WRONG: link is Gen%0d x%0d", board.EP.status[3:0], board.EP.status[9:4]);
  end
  if (wrong == 0) $display("RESULT PASS");
  else            $display("RESULT FAIL: %0d wrong", wrong);
  $finish;
end
