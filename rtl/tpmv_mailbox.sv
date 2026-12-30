// The only way in for a host: a 4 KB window with the register layout of the TPM
// command response buffer (CRB) interface, locality 0.
//
// One side at a time owns the buffer. From Start until the firmware is done the
// host can neither change nor read it, so a command cannot change after the
// firmware has checked it.
//
// Host side, one access at a time:  0x00 locality, 0x30 interface ID,
//   0x40 control, 0x80 to 0xFFF command and response buffer
// Firmware side:  0x00 status {link, cancel, command waiting},
//   0x04 write 1: done, write 2: fatal error, 0x80 to 0xFFF buffer
module tpmv_mailbox (
  input  logic        clk_i,
  input  logic        rst_ni,

  input  logic        host_link_i, // low while the host is in reset
  input  logic        host_req_i,  // one cycle
  input  logic        host_we_i,
  input  logic [11:2] host_addr_i,
  input  logic [3:0]  host_be_i,
  input  logic [31:0] host_wdata_i,
  output logic        host_done_o, // the cycle after the request, with rdata
  output logic [31:0] host_rdata_o,

  input  logic        fw_req_i,
  input  logic        fw_we_i,
  input  logic [11:2] fw_addr_i,
  input  logic [3:0]  fw_be_i,
  input  logic [31:0] fw_wdata_i,
  output logic        fw_rvalid_o,
  output logic [31:0] fw_rdata_o
);

  typedef enum logic [1:0] {Idle, Ready, Execute, Complete} state_e;

  localparam logic [31:0] IntfId     = 32'h0002_5811; // CRB, version 1, 64-byte transfers
  localparam logic [31:0] VendorId   = 32'h0000_10EE;
  localparam logic [31:0] BufferSize = 32'd3968;

  state_e state_q;
  logic   granted_q, cancel_q, fatal_q;

  logic host_buf, host_buf_ok, fw_buf, fw_buf_ok, host_wr;
  assign host_buf    = host_addr_i >= 10'h020;
  assign fw_buf      = fw_addr_i >= 10'h020;
  assign fw_buf_ok   = fw_buf && state_q == Execute;
  assign host_buf_ok = host_buf && granted_q && (state_q == Ready || (state_q == Complete && !host_we_i));
  // Control bits are all in the lowest byte
  assign host_wr     = host_req_i && host_we_i && host_be_i[0];

  // ---- buffer: one port, given to the side that owns it
  logic        mem_we;
  logic [3:0]  mem_be;
  logic [9:0]  mem_addr;
  logic [31:0] mem_wdata, mem_rdata;
  logic [31:0] mem [1024];

  always_comb begin
    if (state_q == Execute) begin
      mem_we = fw_req_i && fw_we_i && fw_buf_ok;
      {mem_be, mem_addr, mem_wdata} = {fw_be_i, fw_addr_i, fw_wdata_i};
    end else begin
      mem_we = host_req_i && host_we_i && host_buf_ok;
      {mem_be, mem_addr, mem_wdata} = {host_be_i, host_addr_i, host_wdata_i};
    end
  end

  always_ff @(posedge clk_i) begin
    for (int i = 0; i < 4; i++) begin
      if (mem_we && mem_be[i]) mem[mem_addr][8*i +: 8] <= mem_wdata[8*i +: 8];
    end
    mem_rdata <= mem[mem_addr];
  end

  // ---- state
  logic fw_ctrl;
  assign fw_ctrl = fw_req_i && fw_we_i && fw_be_i[0] && fw_addr_i == 10'h001;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      state_q   <= Idle;
      granted_q <= 1'b0;
      cancel_q  <= 1'b0;
      fatal_q   <= 1'b0;
    end else begin
      if (host_wr) begin
        unique case (host_addr_i)
          10'h002: begin // LOC_CTRL: requestAccess, relinquish
            if (host_wdata_i[1])      granted_q <= 1'b0;
            else if (host_wdata_i[0]) granted_q <= 1'b1;
          end
          10'h010: if (granted_q && state_q != Execute) begin // CTRL_REQ
            if (host_wdata_i[1])      state_q <= Idle;  // goIdle
            else if (host_wdata_i[0]) state_q <= Ready; // cmdReady
          end
          10'h012: if (granted_q) cancel_q <= host_wdata_i[0]; // CTRL_CANCEL
          10'h013: if (granted_q && state_q == Ready && host_wdata_i[0] && !fatal_q) begin
            state_q  <= Execute; // CTRL_START
            cancel_q <= 1'b0;
          end
          default: ;
        endcase
      end
      if (fw_ctrl && fw_wdata_i[0] && state_q == Execute) state_q <= Complete;
      if (fw_ctrl && fw_wdata_i[1])                       fatal_q <= 1'b1;
      if (!host_link_i) begin
        // The host went away: a running command is cancelled, its answer dropped
        granted_q <= 1'b0;
        cancel_q  <= 1'b1;
        if (state_q != Execute || (fw_ctrl && fw_wdata_i[0])) state_q <= Idle;
      end
    end
  end

  // ---- reads
  logic [31:0] host_reg, host_reg_q, fw_reg_q;
  logic        host_mem_q, fw_mem_q;

  always_comb begin
    unique case (host_addr_i)
      10'h000: host_reg = {24'h0, 1'b1, 5'h0, granted_q, 1'b0};         // LOC_STATE
      10'h003: host_reg = {31'h0, granted_q};                           // LOC_STS
      10'h00C: host_reg = IntfId;
      10'h00D: host_reg = VendorId;
      10'h011: host_reg = {30'h0, state_q == Idle, fatal_q};            // CTRL_STS
      10'h012: host_reg = {31'h0, cancel_q};
      10'h013: host_reg = {31'h0, state_q == Execute};
      10'h016: host_reg = BufferSize;                                   // command size
      10'h017: host_reg = 32'h80;                                       // and offset
      10'h019: host_reg = BufferSize;                                   // response size
      10'h01A: host_reg = 32'h80;                                       // and offset
      default: host_reg = host_buf ? 32'hFFFF_FFFF : 32'h0;             // buffer not available
    endcase
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      host_done_o <= 1'b0;
      fw_rvalid_o <= 1'b0;
      host_mem_q  <= 1'b0;
      fw_mem_q    <= 1'b0;
      host_reg_q  <= '0;
      fw_reg_q    <= '0;
    end else begin
      host_done_o <= host_req_i;
      host_mem_q  <= host_buf_ok;
      host_reg_q  <= host_reg;
      fw_rvalid_o <= fw_req_i && !fw_we_i;
      fw_mem_q    <= fw_buf_ok;
      fw_reg_q    <= fw_addr_i == 10'h000 ?
                     {29'h0, host_link_i, cancel_q, state_q == Execute} : 32'h0;
    end
  end
  assign host_rdata_o = host_mem_q ? mem_rdata : host_reg_q;
  assign fw_rdata_o   = fw_mem_q ? mem_rdata : fw_reg_q;

endmodule
