// Shared core on the K7-480T card, with its PCIe link. LEDs: red alert or
// failure, green self test passed, yellow running. The card has no UART pins, so
// the UART goes nowhere.
module core_top #(
  parameter RomInitFile = ""
) (
  input  logic       clk_50mhz_i,
  output logic       board_rst_no,
  output logic [2:0] led_o,

  input  logic       pcie_perst_ni,
  input  logic       pcie_refclk_p_i,
  input  logic       pcie_refclk_n_i,
  input  logic       pcie_rx_p_i,
  input  logic       pcie_rx_n_i,
  output logic       pcie_tx_p_o,
  output logic       pcie_tx_n_o,

  output logic [24:0] flash_addr_o,
  inout  wire  [15:0] flash_dq,
  output logic        flash_we_no,
  output logic        flash_oe_no,
  output logic        flash_ce_no,
  output logic        flash_adv_no
);

  // Never low: see board.xdc
  assign board_rst_no = 1'b1;

  logic        clk, rst_n, alert;
  logic [31:0] gpio;
  logic        host_link, host_req, host_we, host_done;
  logic [11:2] host_addr;
  logic [3:0]  host_be;
  logic [31:0] host_wdata, host_rdata;
  logic        pcie_up;
  logic [15:0] pcie_status;
  logic        flash_start, flash_busy, flash_dq_oe;
  logic [2:0]  flash_op;
  logic [17:0] flash_addr;
  logic [15:0] flash_wdata, flash_rdata, flash_dq_out;

  tpmv_clkgen #(.ClkInPeriodNs(20.0), .Divide(1), .Multiply(24.0)) u_clkgen (
    .clk_i (clk_50mhz_i), .clk_o (clk), .rst_no (rst_n)
  );

  tpmv_core #(.RomInitFile(RomInitFile)) u_core (
    .clk_i (clk), .rst_ni (rst_n),
    .uart_rx_i (1'b1), .uart_tx_o (),
    .gpio_i ('0), .gpio_o (gpio),
    .host_link_i (host_link), .host_req_i (host_req), .host_we_i (host_we),
    .host_addr_i (host_addr), .host_be_i (host_be), .host_wdata_i (host_wdata),
    .host_done_o (host_done), .host_rdata_o (host_rdata),
    .flash_present_i (1'b1), .flash_start_o (flash_start), .flash_op_o (flash_op),
    .flash_addr_o (flash_addr), .flash_wdata_o (flash_wdata), .flash_busy_i (flash_busy),
    .flash_rdata_i (flash_rdata),
    .alert_o (alert)
  );

  // Keys are kept in the configuration flash, far from the FPGA design in it
  tpmv_flash_bpi u_flash (
    .clk_i (clk), .rst_ni (rst_n),
    .start_i (flash_start), .op_i (flash_op), .addr_i (flash_addr), .wdata_i (flash_wdata),
    .busy_o (flash_busy), .rdata_o (flash_rdata),
    .flash_addr_o, .flash_dq_o (flash_dq_out), .flash_dq_oe_o (flash_dq_oe), .flash_dq_i (flash_dq),
    .flash_we_no, .flash_oe_no, .flash_ce_no, .flash_adv_no
  );
  assign flash_dq = flash_dq_oe ? flash_dq_out : 'z;

  tpmv_pcie u_pcie (
    .refclk_p_i (pcie_refclk_p_i), .refclk_n_i (pcie_refclk_n_i), .perst_ni (pcie_perst_ni),
    .rx_p_i (pcie_rx_p_i), .rx_n_i (pcie_rx_n_i), .tx_p_o (pcie_tx_p_o), .tx_n_o (pcie_tx_n_o),
    .link_up_o (pcie_up), .link_status_o (pcie_status),
    .clk_i (clk), .rst_ni (rst_n),
    .host_link_o (host_link), .host_req_o (host_req), .host_we_o (host_we),
    .host_addr_o (host_addr), .host_be_o (host_be), .host_wdata_o (host_wdata),
    .host_done_i (host_done), .host_rdata_i (host_rdata)
  );

  tpmv_jtag_status u_status (
    .clk_i (clk), .gpio_i (gpio), .alert_i (alert), .link_i ({pcie_status, 15'h0, pcie_up})
  );

  assign led_o = {gpio[2], gpio[0], alert | gpio[1]};

endmodule
