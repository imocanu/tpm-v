// Carries one register access at a time from the host link's clock to the core
// clock, and its answer back.
//
// Only req, ack and link are synchronised. The other signals hold still from
// before req rises until ack has come back, and are not reset, so a host reset in
// the middle of an access is harmless.
module tpmv_host_cdc (
  // Host link clock
  input  logic        h_clk_i,
  input  logic        h_rst_i,
  input  logic        h_req_i,  // hold, with the access, until done
  input  logic        h_we_i,
  input  logic [11:2] h_addr_i,
  input  logic [3:0]  h_be_i,
  input  logic [31:0] h_wdata_i,
  output logic        h_done_o, // one cycle, with rdata
  output logic [31:0] h_rdata_o,

  // Core clock
  input  logic        c_clk_i,
  input  logic        c_rst_ni,
  output logic        c_link_o,
  output logic        c_req_o,
  output logic        c_we_o,
  output logic [11:2] c_addr_o,
  output logic [3:0]  c_be_o,
  output logic [31:0] c_wdata_o,
  input  logic        c_done_i,
  input  logic [31:0] c_rdata_i
);

  logic        req_q = 1'b0;
  logic [46:0] cmd_q;
  logic        ack_q;
  logic [31:0] rdata_q;

  (* ASYNC_REG = "TRUE" *) logic [1:0] ack_sync = '0, req_sync = '0, link_sync = '0;
  logic link_q = 1'b0;

  // ---- host side: req up, ack up, req down, ack down
  always_ff @(posedge h_clk_i) begin
    ack_sync <= {ack_sync[0], ack_q};
    if (!req_q && !ack_sync[1] && h_req_i && !h_done_o) begin
      cmd_q <= {h_we_i, h_addr_i, h_be_i, h_wdata_i};
    end
  end
  always_ff @(posedge h_clk_i or posedge h_rst_i) begin
    if (h_rst_i) begin
      req_q    <= 1'b0;
      h_done_o <= 1'b0;
      link_q   <= 1'b0;
    end else begin
      link_q   <= 1'b1;
      h_done_o <= req_q && ack_sync[1];
      if (req_q)                                        req_q <= !ack_sync[1];
      else if (!ack_sync[1] && h_req_i && !h_done_o)    req_q <= 1'b1;
    end
  end
  always_ff @(posedge h_clk_i) if (ack_sync[1]) h_rdata_o <= rdata_q;

  // ---- core side
  logic busy_q;
  always_ff @(posedge c_clk_i) begin
    req_sync  <= {req_sync[0], req_q};
    link_sync <= {link_sync[0], link_q};
    if (c_done_i) rdata_q <= c_rdata_i;
  end
  always_ff @(posedge c_clk_i or negedge c_rst_ni) begin
    if (!c_rst_ni) begin
      busy_q  <= 1'b0;
      ack_q   <= 1'b0;
      c_req_o <= 1'b0;
    end else begin
      c_req_o <= req_sync[1] && !busy_q && !ack_q;
      if (req_sync[1] && !busy_q && !ack_q) busy_q <= 1'b1;
      if (c_done_i) begin
        busy_q <= 1'b0;
        ack_q  <= 1'b1;
      end else if (!req_sync[1]) begin
        ack_q <= 1'b0;
      end
    end
  end
  always_ff @(posedge c_clk_i) begin
    if (req_sync[1] && !busy_q && !ack_q) {c_we_o, c_addr_o, c_be_o, c_wdata_o} <= cmd_q;
  end
  assign c_link_o = link_sync[1];

endmodule
