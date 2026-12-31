// Micron MT28GU512 as tpmv_flash_bpi uses it, following the datasheet. It is strict:
// anything outside the key area, an unknown command, a one-time-programmable
// command or a bus timing violation counts as an error.
`timescale 1ns/1ps
module flash_model #(
  parameter realtime EraseTime   = 50us, // 0.9 s in the real one
  parameter realtime ProgramTime = 1us
) (
  input logic [24:0] a,
  inout wire  [15:0] dq,
  input logic        we_n, oe_n, ce_n, adv_n
);

  logic [15:0] mem [logic [24:0]]; // erased where empty
  int          errors = 0, erases = 0, programs = 0;
  logic [7:0]  setup = 8'h00;
  logic [15:0] sr = 16'h0080;
  bit          unlocked [2] = '{0, 0};
  enum {Array, Stat, Ident} mode = Array;

  function automatic void bad(string what);
    errors++;
    $display("[%0t] FLASH: %s, address %h, data %h", $time, what, a, dq);
  endfunction

  function automatic logic [15:0] peek(logic [24:0] at);
    return mem.exists(at) ? mem[at] : 16'hFFFF;
  endfunction

  // ---- reads: valid 106 ns after address, CE and OE, unknown before
  logic [15:0] out = 'x;
  always @(a, ce_n, oe_n, mode) begin
    out = 'x;
    if (!ce_n && !oe_n) out <= #106 mode == Stat ? sr : mode == Array ? peek(a) :
                               a[21:0] == 0 ? 16'h0089 : a[21:0] == 1 ? 16'h887E : 16'hxxxx;
  end
  assign dq = (!ce_n && !oe_n && we_n) ? out : 'z;

  // ---- writes
  realtime we_fall = 0, we_rise = 0, a_change = 0, dq_change = 0, oe_rise = 0, ce_fall = 0;
  always @(a) begin
    a_change = $realtime;
    if (!we_n) bad("address moves during a write");
  end
  always @(dq) begin
    dq_change = $realtime;
    if (!we_n && $realtime != we_fall) bad("data moves during a write");
  end
  always @(posedge oe_n) oe_rise = $realtime;
  always @(negedge ce_n) ce_fall = $realtime;
  always @(posedge ce_n) if (!we_n) bad("CE ends a write");
  always @(negedge we_n) begin
    we_fall = $realtime;
    if (ce_n || !oe_n) bad("write without CE, or with OE");
    if ($realtime - we_rise < 20 && we_rise > 0) bad("write pulses too close");
    if ($realtime - oe_rise < 7) bad("write right after a read");
  end

  wire block = a[17];
  always @(posedge we_n) if ($realtime > 0) begin
    we_rise = $realtime;
    if ($realtime - we_fall < 40) bad("write pulse too short");
    if ($realtime - a_change < 40 || $realtime - dq_change < 40) bad("setup time");
    if ($realtime - ce_fall < 40) bad("CE setup time");
    if (^{a, dq} === 1'bx) bad("unknown address or data");
    if (a[24:18] != 7'h60) bad("outside the key area");
    command();
  end

  task automatic command();
    logic [7:0] s = setup;
    setup = 8'h00;
    if (!sr[7] && dq != 16'h0070) bad("command while busy");
    else case (s)
      8'h00: case (dq)
        16'h0070: mode = Stat;
        16'h0050: begin sr = 16'h0080; mode = Stat; end
        16'h00FF: mode = Array;
        16'h0090: mode = Ident;
        16'h0060, 16'h0020, 16'h0041, 16'h00BC: begin setup = dq[7:0]; mode = Stat; end
        default: bad("unknown command");
      endcase
      8'h60: case (dq)
        16'h00D0: unlocked[block] = 1;
        16'h0001: unlocked[block] = 0;
        16'h0070: sr |= 16'h0030;
        default:  bad("unknown lock command");
      endcase
      8'h20: if (dq == 16'h00D0) erase(); else sr |= 16'h0030;
      8'hBC: if (dq == 16'h00D0) begin
        foreach (mem[i]) if (i[17] == block && i[24:18] == 7'h60 && mem[i] != 16'hFFFF) sr |= 16'h0020;
      end else sr |= 16'h0030;
      8'h41: program_word();
      default: ;
    endcase
  endtask

  task automatic erase();
    automatic logic [24:0] base = {a[24:17], 17'h0};
    if (!unlocked[block]) begin sr |= 16'h0022; return; end
    erases++;
    sr = 16'h0000;
    fork begin
      #(EraseTime);
      foreach (mem[i]) if (i[24:17] == base[24:17]) mem[i] = 16'hFFFF;
      sr = 16'h0080;
    end join_none
  endtask

  task automatic program_word();
    automatic logic [24:0] at = a;
    automatic logic [15:0] d = dq;
    if (a[3]) begin sr |= 16'h0310; return; end // only half takes single words
    if (!unlocked[block]) begin sr |= 16'h0012; return; end
    programs++;
    sr = 16'h0000;
    fork begin
      #(ProgramTime);
      mem[at] = peek(at) & d;
      sr = 16'h0080;
    end join_none
  endtask

endmodule
