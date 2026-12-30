// Noise source for entropy_src: 64 ring oscillators, 16 per noise line.
//
// Every Period cycles the rings are sampled and the 16 of a line are XORed.
// Period gives the rings time to drift apart by their own thermal noise; the
// measurements behind it are in docs/noise.md.
//
// XOR hides a dead ring from the health tests of entropy_src, so this module
// looks at every ring itself: when more than MaxStill rings of a line have not
// changed during StillWindow samples, it stops delivering until it is restarted.
module tpmv_noise #(
  parameter int unsigned Period      = 240, // clock cycles per sample, 10 us
  parameter int unsigned MaxStill    = 4,
  parameter int unsigned StillWindow = 128
) (
  input  logic                                   clk_i,
  input  logic                                   rst_ni,
  input  entropy_src_pkg::entropy_src_rng_req_t  rng_i,
  output entropy_src_pkg::entropy_src_rng_rsp_t  rng_o
);

  localparam int unsigned Lines   = entropy_src_pkg::RNG_BUS_WIDTH;
  localparam int unsigned PerLine = 16;

  logic                          enable_q;
  logic [Lines-1:0][PerLine-1:0] bits, last_q, still_q;
  logic [$clog2(Period)-1:0]     count_q;
  logic [$clog2(StillWindow)-1:0] window_q;
  logic                          sample, fault_q;
  logic [Lines-1:0]              too_many;

  // enable_q comes from a flip-flop: a glitch would disturb the rings
  tpmv_rings #(.Lines(Lines), .PerLine(PerLine)) u_rings (
    .clk_i, .enable_i (enable_q), .bits_o (bits)
  );

  assign sample = count_q == Period - 1;

  always_comb begin
    for (int l = 0; l < Lines; l++) begin
      too_many[l] = $countones(still_q[l] & ~(bits[l] ^ last_q[l])) > MaxStill;
    end
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      enable_q <= 1'b0;
      count_q  <= '0;
      window_q <= '0;
      last_q   <= '0;
      still_q  <= '1;
      fault_q  <= 1'b0;
      rng_o    <= '0;
    end else begin
      enable_q        <= rng_i.rng_enable;
      rng_o.rng_valid <= 1'b0;
      if (!enable_q) begin
        count_q  <= '0;
        window_q <= '0;
        still_q  <= '1;
        fault_q  <= 1'b0;
        rng_o    <= '0;
      end else begin
        count_q <= sample ? '0 : count_q + 1'b1;
        if (sample) begin
          last_q   <= bits;
          still_q  <= still_q & ~(bits ^ last_q);
          window_q <= window_q + 1'b1;
          if (window_q == StillWindow - 1) begin
            window_q <= '0;
            still_q  <= '1;
            if (|too_many) fault_q <= 1'b1;
          end
          if (!fault_q) begin
            rng_o.rng_valid <= 1'b1;
            for (int l = 0; l < Lines; l++) rng_o.rng_b[l] <= ^bits[l];
          end
        end
      end
    end
  end

endmodule
