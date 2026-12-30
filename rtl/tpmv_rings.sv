// Lines x PerLine ring oscillators and the flip-flops that sample them.
//
// Shared by the noise source and by the design that measures it, so both have
// the same rings in the same place (see the board's noise.xdc).
module tpmv_rings #(
  parameter int unsigned Lines   = 4,
  parameter int unsigned PerLine = 16
) (
  input  logic                          clk_i,
  input  logic                          enable_i,
  output logic [Lines-1:0][PerLine-1:0] bits_o // two cycles behind the rings
);

  logic [Lines-1:0][PerLine-1:0] osc;
  (* ASYNC_REG = "TRUE", DONT_TOUCH = "TRUE" *) logic [Lines-1:0][PerLine-1:0] meta_q, bits_q;

`ifdef XILINX_SIMULATOR
  // A simulator has no thermal noise: the bits come from its random generator.
  // A testbench can make faults: rings that stand still, and rings that follow
  // the next lower one, so that they cancel in the XOR.
  logic [Lines-1:0][PerLine-1:0] sim_still = '0, sim_follow = '0;
  always @(posedge clk_i) begin
    logic [Lines-1:0][PerLine-1:0] r;
    r   = {$urandom(), $urandom()};
    r   = (r & ~sim_follow) | ({r[Lines-1:0]} << 1 & sim_follow);
    osc <= enable_i ? r & ~sim_still : '1;
  end
`else
  for (genvar l = 0; l < Lines; l++) begin : gen_line
    for (genvar r = 0; r < PerLine; r++) begin : gen_ring
      // Different lengths, so that rings do not fall into step with each other
      tpmv_ring #(.Stages (3 + r % 3)) u_ring (
        .enable_i (enable_i), .out_o (osc[l][r])
      );
    end
  end
`endif

  always_ff @(posedge clk_i) begin
    meta_q <= osc;
    bits_q <= meta_q;
  end
  assign bits_o = bits_q;

endmodule
