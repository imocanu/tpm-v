// The PCIe side of the design on Xilinx's simulated host: takes the place of the
// device in Xilinx's testbench (module `board`). The mailbox is the real one; a
// few lines stand in for the core's firmware and return the command inverted.
`timescale 1ns/1ps
module xilinx_pcie_2_1_ep_7x (
  output logic [0:0] pci_exp_txp,
  output logic [0:0] pci_exp_txn,
  input  logic [0:0] pci_exp_rxp,
  input  logic [0:0] pci_exp_rxn,
  input  logic       sys_clk_p,
  input  logic       sys_clk_n,
  input  logic       sys_rst_n
);

  logic clk = 1'b0, rst_n = 1'b0;
  always #20.833 clk = ~clk;
  initial #1us rst_n = 1'b1;

  logic        link, req, we, done, up;
  logic [11:2] addr;
  logic [3:0]  be;
  logic [31:0] wdata, rdata;
  logic [15:0] status;

  tpmv_pcie u_pcie (
    .refclk_p_i (sys_clk_p), .refclk_n_i (sys_clk_n), .perst_ni (sys_rst_n),
    .rx_p_i (pci_exp_rxp[0]), .rx_n_i (pci_exp_rxn[0]),
    .tx_p_o (pci_exp_txp[0]), .tx_n_o (pci_exp_txn[0]),
    .link_up_o (up), .link_status_o (status), .clk_i (clk), .rst_ni (rst_n),
    .host_link_o (link), .host_req_o (req), .host_we_o (we), .host_addr_o (addr), .host_be_o (be),
    .host_wdata_o (wdata), .host_done_i (done), .host_rdata_i (rdata)
  );

  logic        fw_req = 1'b0, fw_we = 1'b0, fw_rvalid;
  logic [11:2] fw_addr = '0;
  logic [31:0] fw_wdata = '0, fw_rdata, word;

  tpmv_mailbox u_mailbox (
    .clk_i (clk), .rst_ni (rst_n), .host_link_i (link), .host_req_i (req), .host_we_i (we),
    .host_addr_i (addr), .host_be_i (be), .host_wdata_i (wdata), .host_done_o (done),
    .host_rdata_o (rdata),
    .fw_req_i (fw_req), .fw_we_i (fw_we), .fw_addr_i (fw_addr), .fw_be_i (4'hF),
    .fw_wdata_i (fw_wdata), .fw_rvalid_o (fw_rvalid), .fw_rdata_o (fw_rdata)
  );

  task automatic access(logic w, logic [11:0] a, logic [31:0] d);
    @(negedge clk);
    {fw_req, fw_we, fw_addr, fw_wdata} = {1'b1, w, a[11:2], d};
    @(negedge clk);
    fw_req = 1'b0;
    word   = fw_rdata;
  endtask

  initial begin
    wait (rst_n);
    forever begin
      access(0, 12'h000, 0);
      if (word[0]) begin
        for (int i = 0; i < 4; i++) begin
          access(0, 12'(12'h080 + 4 * i), 0);
          access(1, 12'(12'h080 + 4 * i), ~word);
        end
        access(1, 12'h004, 1);
      end
      #1us;
    end
  end

  always @(up) $display("[%0t] card: link %s, Gen%0d x%0d", $time, up ? "up" : "down", status[3:0], status[9:4]);

endmodule
