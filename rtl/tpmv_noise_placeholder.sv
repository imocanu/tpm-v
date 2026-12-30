// PLACEHOLDER, NOT RANDOM: a fixed-seed LFSR in the place of a noise source.
//
// Every key made from this is predictable. It only lets the random number
// blocks run until a real noise source replaces it.
module tpmv_noise_placeholder #(
  parameter int unsigned Period = 16 // clock cycles per sample, at least 5
) (
  input  logic                                   clk_i,
  input  logic                                   rst_ni,
  input  entropy_src_pkg::entropy_src_rng_req_t  rng_i,
  output entropy_src_pkg::entropy_src_rng_rsp_t  rng_o
);

  logic [$clog2(Period)-1:0] count_q;
  logic                      sample;

  assign sample = rng_i.rng_enable && count_q == Period - 1;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni)                               count_q <= '0;
    else if (!rng_i.rng_enable || sample)      count_q <= '0;
    else                                       count_q <= count_q + 1'b1;
  end

  prim_lfsr #(
    .LfsrDw      (64),
    .EntropyDw   (1),
    .StateOutDw  (entropy_src_pkg::RNG_BUS_WIDTH),
    .DefaultSeed (64'h1d03_3d20_eed3_b14f)
  ) u_lfsr (
    .clk_i, .rst_ni,
    .seed_en_i (1'b0),
    .seed_i    ('0),
    .lfsr_en_i (rng_i.rng_enable),
    .entropy_i (1'b0),
    .state_o   (rng_o.rng_b)
  );

  assign rng_o.rng_valid = sample;

endmodule
