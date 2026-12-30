// PCIe endpoint, Gen2 x1, for 7-series FPGAs: connects the host to the mailbox.
//
// Uses the FPGA's own PCIe block through Xilinx's pcie_7x core, created by the
// board's pcie_ep.tcl. The host sees one 4 KB memory window (BAR 0). There is no
// DMA and no interrupt: the card only answers.
module tpmv_pcie (
  input  logic        refclk_p_i, // 100 MHz from the slot
  input  logic        refclk_n_i,
  input  logic        perst_ni,
  input  logic        rx_p_i,
  input  logic        rx_n_i,
  output logic        tx_p_o,
  output logic        tx_n_o,

  output logic        link_up_o,     // PCIe clock
  output logic [15:0] link_status_o, // PCIe link status register

  // To tpmv_core
  input  logic        clk_i,
  input  logic        rst_ni,
  output logic        host_link_o,
  output logic        host_req_o,
  output logic        host_we_o,
  output logic [11:2] host_addr_o,
  output logic [3:0]  host_be_o,
  output logic [31:0] host_wdata_o,
  input  logic        host_done_i,
  input  logic [31:0] host_rdata_i
);

  logic refclk, user_clk, user_rst_core, link_up;
  logic txoutclk, pclk, pclk_sel, clk_125, clk_user, mmcm_locked;

  IBUFDS_GTE2 u_refclk (.I (refclk_p_i), .IB (refclk_n_i), .CEB (1'b0), .O (refclk), .ODIV2 ());

  // ---- clocks: the transceiver runs at 125 MHz in Gen1 and 250 MHz in Gen2,
  // registers at 62.5 MHz
  logic txoutclk_buf, fb, clk_125_raw, clk_250_raw, clk_user_raw;
  BUFG u_txout (.I (txoutclk), .O (txoutclk_buf));
  MMCME2_BASE #(
    .CLKIN1_PERIOD (10.0), .CLKFBOUT_MULT_F (10.0),
    .CLKOUT0_DIVIDE_F (8.0), .CLKOUT1_DIVIDE (4), .CLKOUT2_DIVIDE (16)
  ) u_mmcm (
    .CLKIN1 (txoutclk_buf), .CLKFBIN (fb), .CLKFBOUT (fb), .RST (1'b0), .PWRDWN (1'b0),
    .CLKOUT0 (clk_125_raw), .CLKOUT1 (clk_250_raw), .CLKOUT2 (clk_user_raw), .LOCKED (mmcm_locked),
    .CLKFBOUTB (), .CLKOUT0B (), .CLKOUT1B (), .CLKOUT2B (), .CLKOUT3 (), .CLKOUT3B (),
    .CLKOUT4 (), .CLKOUT5 (), .CLKOUT6 ()
  );
  BUFG u_clk_125  (.I (clk_125_raw), .O (clk_125));
  BUFG u_clk_user (.I (clk_user_raw), .O (clk_user));

  (* ASYNC_REG = "TRUE" *) logic [1:0] sel_sync = '0;
  logic sel_q = 1'b0;
  always_ff @(posedge pclk) begin
    sel_sync <= {sel_sync[0], pclk_sel};
    sel_q    <= sel_sync[1];
  end
  BUFGCTRL u_pclk (
    .I0 (clk_125_raw), .I1 (clk_250_raw), .S0 (~sel_q), .S1 (sel_q),
    .CE0 (1'b1), .CE1 (1'b1), .IGNORE0 (1'b0), .IGNORE1 (1'b0), .O (pclk)
  );

  // ---- PCIe block
  logic        rx_valid, rx_ready, rx_last;
  logic [63:0] rx_data;
  logic [21:0] rx_user;
  logic        tx_valid, tx_ready, tx_last;
  logic [63:0] tx_data;
  logic [7:0]  tx_keep;
  logic [7:0]  bus;
  logic [4:0]  device;
  logic [2:0]  func;

  pcie_ep u_ep (
    .pci_exp_txp (tx_p_o), .pci_exp_txn (tx_n_o), .pci_exp_rxp (rx_p_i), .pci_exp_rxn (rx_n_i),
    .sys_clk (refclk), .sys_rst_n (perst_ni), .pipe_mmcm_rst_n (1'b1),

    .pipe_pclk_in (pclk), .pipe_rxusrclk_in (pclk), .pipe_oobclk_in (pclk),
    .pipe_rxoutclk_in (1'b0), .pipe_dclk_in (clk_125),
    .pipe_userclk1_in (clk_user), .pipe_userclk2_in (clk_user),
    .pipe_mmcm_lock_in (mmcm_locked),
    .pipe_txoutclk_out (txoutclk), .pipe_rxoutclk_out (),
    .pipe_pclk_sel_out (pclk_sel), .pipe_gen3_out (),

    .user_clk_out (user_clk), .user_reset_out (user_rst_core), .user_lnk_up (link_up),
    .user_app_rdy (),

    .m_axis_rx_tdata (rx_data), .m_axis_rx_tkeep (), .m_axis_rx_tlast (rx_last),
    .m_axis_rx_tvalid (rx_valid), .m_axis_rx_tready (rx_ready), .m_axis_rx_tuser (rx_user),
    .s_axis_tx_tdata (tx_data), .s_axis_tx_tkeep (tx_keep), .s_axis_tx_tlast (tx_last),
    .s_axis_tx_tvalid (tx_valid), .s_axis_tx_tready (tx_ready), .s_axis_tx_tuser (4'b0000),
    .tx_buf_av (), .tx_cfg_req (), .tx_err_drop (),

    .cfg_bus_number (bus), .cfg_device_number (device), .cfg_function_number (func),
    .cfg_lstatus (link_status_o),
    .cfg_status (), .cfg_command (), .cfg_dstatus (), .cfg_dcommand (), .cfg_lcommand (),
    .cfg_dcommand2 (), .cfg_pcie_link_state (), .cfg_pmcsr_pme_en (), .cfg_pmcsr_powerstate (),
    .cfg_pmcsr_pme_status (), .cfg_received_func_lvl_rst (), .cfg_to_turnoff (),
    .cfg_bridge_serr_en (), .cfg_slot_control_electromech_il_ctl_pulse (),
    .cfg_root_control_syserr_corr_err_en (), .cfg_root_control_syserr_non_fatal_err_en (),
    .cfg_root_control_syserr_fatal_err_en (), .cfg_root_control_pme_int_en (),
    .cfg_aer_rooterr_corr_err_reporting_en (), .cfg_aer_rooterr_non_fatal_err_reporting_en (),
    .cfg_aer_rooterr_fatal_err_reporting_en (), .cfg_aer_rooterr_corr_err_received (),
    .cfg_aer_rooterr_non_fatal_err_received (), .cfg_aer_rooterr_fatal_err_received (),
    .cfg_vc_tcvc_map (),

    .cfg_interrupt (1'b0), .cfg_interrupt_assert (1'b0), .cfg_interrupt_di (8'h0),
    .cfg_interrupt_stat (1'b0), .cfg_pciecap_interrupt_msgnum (5'h0),
    .cfg_interrupt_rdy (), .cfg_interrupt_do (), .cfg_interrupt_mmenable (),
    .cfg_interrupt_msienable (), .cfg_interrupt_msixenable (), .cfg_interrupt_msixfm ()
  );
  assign link_up_o = link_up;

  logic user_rst_q = 1'b1;
  always_ff @(posedge user_clk) user_rst_q <= user_rst_core | ~link_up;

  // ---- requests to register accesses, then over to the core clock
  logic        h_req, h_we, h_done;
  logic [11:2] h_addr;
  logic [3:0]  h_be;
  logic [31:0] h_wdata, h_rdata;

  tpmv_pcie_tlp u_tlp (
    .clk_i (user_clk), .rst_i (user_rst_q), .id_i ({bus, device, func}),
    .rx_valid_i (rx_valid), .rx_ready_o (rx_ready), .rx_data_i (rx_data), .rx_last_i (rx_last),
    .rx_poisoned_i (rx_user[1]),
    .tx_valid_o (tx_valid), .tx_ready_i (tx_ready), .tx_data_o (tx_data), .tx_keep_o (tx_keep),
    .tx_last_o (tx_last),
    .req_o (h_req), .we_o (h_we), .addr_o (h_addr), .be_o (h_be), .wdata_o (h_wdata),
    .done_i (h_done), .rdata_i (h_rdata)
  );

  tpmv_host_cdc u_cdc (
    .h_clk_i (user_clk), .h_rst_i (user_rst_q),
    .h_req_i (h_req), .h_we_i (h_we), .h_addr_i (h_addr), .h_be_i (h_be), .h_wdata_i (h_wdata),
    .h_done_o (h_done), .h_rdata_o (h_rdata),
    .c_clk_i (clk_i), .c_rst_ni (rst_ni), .c_link_o (host_link_o),
    .c_req_o (host_req_o), .c_we_o (host_we_o), .c_addr_o (host_addr_o), .c_be_o (host_be_o),
    .c_wdata_o (host_wdata_o), .c_done_i (host_done_i), .c_rdata_i (host_rdata_i)
  );

endmodule
