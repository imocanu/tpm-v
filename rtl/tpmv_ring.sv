// One ring oscillator: a loop of LUTs whose edges wander with thermal noise.
// Disabled, it always settles in the same state.
//
// The attributes keep the loop: to the tools it computes nothing.
module tpmv_ring #(
  parameter int unsigned Stages = 3
) (
  input  logic enable_i,
  output logic out_o
);

  (* DONT_TOUCH = "TRUE", ALLOW_COMBINATORIAL_LOOPS = "TRUE" *) wire [Stages-1:0] n;

  (* DONT_TOUCH = "TRUE" *) LUT2 #(.INIT (4'h7)) u_gate (.I0 (enable_i), .I1 (n[Stages-1]), .O (n[0]));
  for (genvar i = 1; i < Stages; i++) begin : gen_stage
    (* DONT_TOUCH = "TRUE" *) LUT1 #(.INIT (2'b10)) u_buf (.I0 (n[i-1]), .O (n[i]));
  end
  assign out_o = n[Stages-1];

endmodule
