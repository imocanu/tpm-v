// Plays the host: sends PCIe packets to the packet handler and checks every
// answer, with the whole core and its firmware behind it.
`timescale 1ns/1ps
module tb_host #(
  parameter bit AesMasked  = 1'b1,
  parameter bit SecureIbex = 1'b0,
  parameter bit OtbnFpgaRf = 1'b1
);

  logic clk = 1'b0, rst_n = 1'b0, pclk = 1'b0, prst = 1'b1;
  always #20.833 clk = ~clk; // core, 24 MHz
  always #8 pclk = ~pclk;    // PCIe, 62.5 MHz

  logic        rx_valid = 1'b0, rx_ready, rx_last = 1'b0, rx_poison = 1'b0;
  logic [63:0] rx_data = '0, tx_data;
  logic        tx_valid, tx_ready = 1'b0, tx_last;
  logic [7:0]  tx_keep;
  logic        h_req, h_we, h_done, link, c_req, c_we, c_done, alert;
  logic [11:2] h_addr, c_addr;
  logic [3:0]  h_be, c_be;
  logic [31:0] h_wdata, h_rdata, c_wdata, c_rdata, gpio;

  localparam logic [15:0] CardId = 16'h0500, HostId = 16'h0012;

  tpmv_pcie_tlp u_tlp (
    .clk_i (pclk), .rst_i (prst), .id_i (CardId),
    .rx_valid_i (rx_valid), .rx_ready_o (rx_ready), .rx_data_i (rx_data), .rx_last_i (rx_last),
    .rx_poisoned_i (rx_poison),
    .tx_valid_o (tx_valid), .tx_ready_i (tx_ready), .tx_data_o (tx_data), .tx_keep_o (tx_keep),
    .tx_last_o (tx_last),
    .req_o (h_req), .we_o (h_we), .addr_o (h_addr), .be_o (h_be), .wdata_o (h_wdata),
    .done_i (h_done), .rdata_i (h_rdata)
  );
  tpmv_host_cdc u_cdc (
    .h_clk_i (pclk), .h_rst_i (prst), .h_req_i (h_req), .h_we_i (h_we), .h_addr_i (h_addr),
    .h_be_i (h_be), .h_wdata_i (h_wdata), .h_done_o (h_done), .h_rdata_o (h_rdata),
    .c_clk_i (clk), .c_rst_ni (rst_n), .c_link_o (link), .c_req_o (c_req), .c_we_o (c_we),
    .c_addr_o (c_addr), .c_be_o (c_be), .c_wdata_o (c_wdata), .c_done_i (c_done), .c_rdata_i (c_rdata)
  );
  tpmv_core #(
    .AesMasked(AesMasked), .SecureIbex(SecureIbex), .OtbnFpgaRf(OtbnFpgaRf),
    .NoisePeriod(16), .RomInitFile("selftest.vmem")
  ) dut (
    .clk_i (clk), .rst_ni (rst_n), .uart_rx_i (1'b1), .uart_tx_o (), .gpio_i ('0), .gpio_o (gpio),
    .host_link_i (link), .host_req_i (c_req), .host_we_i (c_we), .host_addr_i (c_addr),
    .host_be_i (c_be), .host_wdata_i (c_wdata), .host_done_o (c_done), .host_rdata_o (c_rdata),
    .alert_o (alert)
  );

  int errors = 0;
  task automatic check(bit ok, string what);
    if (!ok) begin
      errors++;
      $display("[%0t] WRONG: %s", $time, what);
    end
  endtask

  // ---------------------------------------------------------------- packets

  logic [31:0] pkt [$]; // words of the packet to send
  task automatic send(bit poison = 0, int beats = 1000);
    while (pkt.size() > 0 && beats > 0) begin
      beats--;
      while ($urandom_range(3) == 0) @(posedge pclk);
      rx_valid  <= 1'b1;
      rx_poison <= poison;
      rx_data[31:0]  <= pkt.pop_front();
      rx_data[63:32] <= pkt.size() > 0 ? pkt.pop_front() : 32'hDEAD_BEEF;
      rx_last   <= pkt.size() == 0;
      do @(posedge pclk); while (!rx_ready);
      rx_valid <= 1'b0;
      rx_last  <= 1'b0;
    end
  endtask

  // Packets from the card
  logic [31:0] got [$];
  bit          got_all = 0;
  logic [31:0] c0 = '0, c1 = '0, c2 = '0; // header of the last completion
  int          got_size = 0;
  always @(posedge pclk) begin
    tx_ready <= $urandom_range(3) != 0;
    if (tx_valid && tx_ready) begin
      got.push_back(tx_data[31:0]);
      if (tx_keep == 8'hFF) got.push_back(tx_data[63:32]);
      else check(tx_keep == 8'h0F && tx_last, "tkeep");
      if (tx_last) begin
        {c0, c1, c2} = {got[0], got[1], got[2]};
        got_size = got.size();
        got_all  = 1;
      end
    end
  end

  function automatic logic [31:0] swap(logic [31:0] d);
    return {d[7:0], d[15:8], d[23:16], d[31:24]};
  endfunction

  logic [7:0] tag = 0;
  task automatic answer(output bit ok, output logic [31:0] words [$]);
    int n = 0;
    words = {};
    while (!got_all && n < 5000) begin @(posedge pclk); n++; end
    if (!got_all) begin
      check(0, "no completion");
      ok = 0;
    end else begin
      check(c0[28:24] == 5'b01010, "completion type");
      check(c1[31:16] == CardId, "completer ID");
      check(c2[31:8] == {HostId, tag}, "requester ID and tag");
      ok = c1[15:13] == 0;
      check(ok == c0[30], "data only with success");
      check(got_size == 3 + (ok ? int'(c0[9:0]) : 0), "completion length");
      for (int i = 3; i < got.size(); i++) words.push_back(swap(got[i]));
    end
  endtask

  function automatic void head(logic [2:0] fmt, logic [4:0] kind, logic [9:0] len,
                               logic [3:0] fbe, logic [3:0] lbe, logic [11:0] addr);
    tag++;
    got = {};
    got_all = 0;
    pkt = {};
    pkt.push_back({fmt, kind, 14'h0, len});
    pkt.push_back({HostId, tag, lbe, fbe});
    if (fmt[0]) pkt.push_back(32'h0000_0012);
    pkt.push_back({20'hF7A00, addr});
  endfunction

  task automatic write(logic [11:0] addr, logic [31:0] words [$], logic [3:0] fbe = 4'hF,
                       logic [3:0] lbe = 4'hF, bit wide = 0, bit poison = 0);
    head({2'b01, wide}, 5'h0, 10'(words.size()), fbe, words.size() == 1 ? 4'h0 : lbe, addr);
    foreach (words[i]) pkt.push_back(swap(words[i]));
    send(poison);
  endtask

  task automatic read(logic [11:0] addr, int len, output logic [31:0] words [$], input bit wide = 0);
    bit ok;
    head({2'b00, wide}, 5'h0, 10'(len), 4'hF, len == 1 ? 4'h0 : 4'hF, addr);
    send();
    answer(ok, words);
    check(ok && words.size() == len, "read");
    if (words.size() == len) begin
      check(c1[11:0] == 12'(4 * len), "byte count");
      check(c2[6:0] == addr[6:0], "lower address");
    end else words = {32'hBAD0_BAD0};
  endtask

  task automatic expect_reg(logic [11:0] addr, logic [31:0] want, string what);
    logic [31:0] w [$];
    read(addr, 1, w);
    check(w[0] == want, $sformatf("%s: %h, not %h", what, w[0], want));
  endtask

  task automatic expect_refused(string what);
    bit ok;
    logic [31:0] w [$];
    send();
    answer(ok, w);
    check(!ok && got_all && c1[15:13] == 3'b001, what);
  endtask

  // ---------------------------------------------------------------- TPM commands

  localparam logic [11:0] LocCtrl = 12'h008, CtrlReq = 12'h040, CtrlSts = 12'h044,
                          Start = 12'h04C, Buf = 12'h080;

  typedef logic [7:0] bytes_t [$];

  function automatic bytes_t hex(string s);
    bytes_t b;
    for (int i = 0; i < s.len(); i += 2) b.push_back(8'(s.substr(i, i + 1).atohex()));
    return b;
  endfunction

  task automatic load(bytes_t c);
    logic [31:0] w [$], part [$];
    int at = 0;
    while (c.size() % 4 != 0) c.push_back(0);
    for (int i = 0; i < c.size(); i += 4) w.push_back({c[i+3], c[i+2], c[i+1], c[i]});
    while (w.size() > 0) begin // in packets of random size
      int n = $urandom_range(1, w.size() < 16 ? w.size() : 16);
      part = {};
      repeat (n) part.push_back(w.pop_front());
      write(12'(Buf + at), part, 4'hF, 4'hF, bit'($urandom_range(1)));
      at += 4 * n;
    end
  endtask

  task automatic finish_command(output bytes_t r);
    logic [31:0] w [$];
    int n = 0, size;
    do begin read(Start, 1, w); n++; end while (w[0][0] && n < 20000);
    check(!w[0][0], "command did not finish");
    r = {};
    for (int at = 0; at < 64; at += 16) begin
      read(12'(Buf + at), 4, w);
      foreach (w[i]) for (int b = 0; b < 4; b++) r.push_back(w[i][8*b +: 8]);
    end
    size = 0;
    for (int i = 2; i < 6; i++) size = size * 256 + int'(r[i]);
    check(size >= 10 && size <= 64, "answer size");
    while (r.size() > size) void'(r.pop_back());
  endtask

  task automatic command(string c, string want, string what);
    bytes_t r, e = hex(want);
    write(CtrlReq, {32'h1});
    load(hex(c));
    write(Start, {32'h1});
    finish_command(r);
    check(r == e, $sformatf("%s: %p", what, r));
    $display("[%0t] %s", $time, what);
  endtask

  // The host resets, or the link drops
  task automatic host_reset();
    prst = 1'b1;
    repeat (50) @(posedge pclk);
    @(negedge pclk) prst = 1'b0;
    repeat (50) @(posedge pclk);
  endtask

  localparam string Refused = "80010000000a"; // answer header without parameters

  initial begin
    logic [31:0] w [$];
    bytes_t r;
    bit ok;
    repeat (20) @(posedge clk);
    rst_n = 1'b1;
    repeat (20) @(posedge pclk);
    @(negedge pclk) prst = 1'b0;
    repeat (50) @(posedge pclk);

    // Registers, while the self test still runs
    expect_reg(12'h030, 32'h0002_5811, "interface ID");
    expect_reg(12'h000, 32'h0000_0080, "locality state");
    expect_reg(CtrlSts, 32'h2, "idle");
    expect_reg(Buf, 32'hFFFF_FFFF, "buffer closed before access is granted");
    write(CtrlReq, {32'h1});
    expect_reg(CtrlSts, 32'h2, "cmdReady ignored without the locality");
    write(LocCtrl, {32'h1});
    expect_reg(12'h00C, 32'h1, "locality granted");
    write(Start, {32'h1});
    expect_reg(Start, 32'h0, "Start ignored when idle");
    write(CtrlReq, {32'h1});
    expect_reg(CtrlSts, 32'h0, "ready");

    // Buffer: every length up to 16 words, both address formats, byte enables
    for (int n = 1; n <= 16; n++) begin
      logic [31:0] data [$];
      automatic logic [11:0] at = 12'(Buf + 4 * $urandom_range(976));
      data = {};
      repeat (n) data.push_back($urandom);
      write(at, data, 4'hF, 4'hF, n[0]);
      read(at, n, w, !n[0]);
      check(w == data, $sformatf("buffer, %0d words", n));
    end
    write(12'hFFC, {32'h1122_3344});
    expect_reg(12'hFFC, 32'h1122_3344, "last word");
    write(Buf, {32'h0, 32'h0, 32'h0});
    write(Buf, {32'h1111_1111, 32'h2222_2222, 32'h3333_3333}, 4'b1000, 4'b0011);
    read(Buf, 3, w);
    check(w[0] == 32'h1100_0000 && w[1] == 32'h2222_2222 && w[2] == 32'h0000_3333, "byte enables");
    write(Buf, {32'h5555_5555, 32'h5555_5555}, 4'hF, 4'hF, 0, 1);
    expect_reg(12'h084, 32'h2222_2222, "poisoned write dropped");

    // One-byte read: byte count and address follow the byte enables
    head(3'b000, 5'h0, 10'd1, 4'b0100, 4'h0, 12'h080);
    send();
    answer(ok, w);
    check(ok && c1[11:0] == 12'd1 && c2[6:0] == 7'h02, "one-byte read");

    // Requests it must refuse, and packets it must ignore
    head(3'b000, 5'h0, 10'd17, 4'hF, 4'hF, 12'h080);
    expect_refused("read of 17 words refused");
    head(3'b000, 5'b00010, 10'd1, 4'hF, 4'h0, 12'h080);
    expect_refused("I/O read refused");
    head(3'b010, 5'b01100, 10'd1, 4'hF, 4'h0, 12'h080);
    pkt.push_back(32'h1);
    expect_refused("atomic refused");
    head(3'b011, 5'b10100, 10'd2, 4'h0, 4'h0, 12'h080);
    pkt.push_back(32'h1);
    pkt.push_back(32'h2);
    send();
    head(3'b001, 5'b10000, 10'd0, 4'h0, 4'h0, 12'h080);
    send();
    repeat (100) @(posedge pclk);
    check(!got_all, "messages get no answer");
    expect_reg(12'h030, 32'h0002_5811, "still alive");
    $display("[%0t] registers and packets checked", $time);

    wait (gpio[0] || gpio[1]);
    check(!gpio[1], "self test failed");

    // Commands
    command("8001ffffffff00000143", {Refused, "00000142"}, "size field larger than the buffer");
    command("80010000000b0000014300", {Refused, "00000100"}, "SelfTest before Startup refused");
    command("80010000000c000001440001", {Refused, "000001c4"}, "Startup(STATE) refused");
    command("80010000000c000001440000", {Refused, "00000000"}, "Startup");
    command("80010000000c000001440000", {Refused, "00000100"}, "second Startup refused");
    command("80010000000b0000014301", {Refused, "00000000"}, "SelfTest");
    command({"8001000000150000017d0003616263", "000b", "40000007"},
            {"80010000003400000000", "0020",
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
             "8024", "40000007", "0000"}, "Hash of abc");
    command({"8001000000120000017d0000", "000b", "40000007"},
            {"80010000003400000000", "0020",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
             "8024", "40000007", "0000"}, "Hash of nothing");
    command({"8001000000150000017d0003616263", "0004", "40000007"}, {Refused, "000002c3"}, "SHA-1 refused");
    command("80010000000c0000017dffff", {Refused, "000001d5"}, "Hash input too long");
    command("80010000000c0000017d0010", {Refused, "000001da"}, "Hash input missing");
    begin
      bytes_t first;
      for (int n = 0; n < 2; n++) begin
        write(CtrlReq, {32'h1});
        load(hex("80010000000c0000017b0040")); // 64 bytes asked, 32 given
        write(Start, {32'h1});
        finish_command(r);
        check(r.size() == 44 && r[5] == 44 && r[9] == 0 && r[11] == 32, "GetRandom: header");
        if (n == 0) first = r;
      end
      ok = 1'b1;
      for (int i = 12; i < 44; i += 4) begin
        logic [31:0] x, y;
        x = {r[i], r[i+1], r[i+2], r[i+3]};
        y = {first[i], first[i+1], first[i+2], first[i+3]};
        if (x == y || x == 0) ok = 1'b0;
      end
      check(ok, "GetRandom: two answers differ in every word");
    end
    command("80010000000c0000017b0000", {"80010000000c00000000", "0000"}, "GetRandom of nothing");
    command("80010000000b0000017b00", {Refused, "000001da"}, "GetRandom too short");
    command("80020000000c0000017b0010", "00c40000000a0000001e", "wrong tag");
    command("800100000009", {Refused, "00000142"}, "size too small");

    // While a command runs the host can neither read nor change the buffer
    begin
      string c = "8001000004120000017d0400";
      repeat (1024) c = {c, "61"};
      c = {c, "000b40000007"};
      write(CtrlReq, {32'h1});
      load(hex(c));
      write(Start, {32'h1});
      expect_reg(Start, 32'h1, "running");
      expect_reg(Buf, 32'hFFFF_FFFF, "buffer hidden while running");
      for (int at = 0; at < 1024; at += 64) begin
        write(12'(Buf + at), {32'hEEEE_EEEE});
        write(CtrlReq, {32'h1});
        write(CtrlReq, {32'h2});
      end
      expect_reg(Start, 32'h1, "still running");
      finish_command(r);
      check(r.size() == 52, "Hash of 1024 a: size");
      check(r[12] == 8'h2e && r[13] == 8'hdc && r[14] == 8'h98 && r[15] == 8'h68, "Hash of 1024 a");
      $display("[%0t] buffer locked while running", $time);

      // The host resets during a command: its answer must not reach the next user
      write(CtrlReq, {32'h1});
      load(hex(c));
      write(Start, {32'h1});
      expect_reg(Start, 32'h1, "running before the reset");
      host_reset();
      expect_reg(12'h00C, 32'h0, "locality released by the reset");
      write(LocCtrl, {32'h1});
      expect_reg(Start, 32'h1, "old command still running");
      write(LocCtrl, {32'h2});
      host_reset();
    end
    do begin read(Start, 1, w); end while (w[0][0]);
    write(LocCtrl, {32'h1});
    write(CtrlReq, {32'h1});
    command("80010000000b0000014301", {Refused, "00000000"}, "works again after a host reset");

    // Reset in the middle of packets
    repeat (20) begin
      head(3'b010, 5'h0, 10'd8, 4'hF, 4'hF, 12'h200);
      repeat (8) pkt.push_back(0);
      send(0, $urandom_range(1, 5)); // stop part way
      repeat ($urandom_range(20)) @(posedge pclk);
      pkt = {};
      host_reset();
    end
    expect_reg(12'h030, 32'h0002_5811, "alive after resets in packets");
    write(LocCtrl, {32'h1});
    command("80010000000b0000014301", {Refused, "00000000"}, "works after resets in packets");

    write(CtrlReq, {32'h2});
    expect_reg(CtrlSts, 32'h2, "idle again");
    expect_reg(Buf, 32'hFFFF_FFFF, "buffer closed when idle");
    check(!alert, "alert raised");
    if (errors == 0) $display("RESULT PASS");
    else             $display("RESULT FAIL: %0d wrong", errors);
    $finish;
  end

  initial begin
    #60ms;
    $display("RESULT FAIL: timeout");
    $finish;
  end

endmodule
