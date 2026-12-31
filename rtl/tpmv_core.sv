// Shared security core for every tpm-v board, built from OpenTitan blocks.
//
// Nothing outside can reach the bus: a host sees only the command mailbox, never
// the memory that holds keys.
module tpmv_core
  import tpmv_pkg::*;
  import tlul_pkg::*;
#(
  parameter bit AesMasked   = 1'b1, // protect AES against power analysis
  parameter bit SecureIbex  = 1'b0, // lockstep CPU and other fault protections
  parameter bit OtbnFpgaRf  = 1'b1, // OTBN registers in FPGA memory, not flip-flops
  parameter int unsigned NoisePeriod = 240, // cycles per noise sample; see tpmv_noise
  parameter     RomInitFile = ""
) (
  input  logic        clk_i,
  input  logic        rst_ni,

  input  logic        uart_rx_i,
  output logic        uart_tx_o,
  input  logic [15:0] gpio_i,
  output logic [31:0] gpio_o,

  // Host access to the mailbox (tpmv_mailbox); tie to 0 without a host
  input  logic        host_link_i,
  input  logic        host_req_i,
  input  logic        host_we_i,
  input  logic [11:2] host_addr_i,
  input  logic [3:0]  host_be_i,
  input  logic [31:0] host_wdata_i,
  output logic        host_done_o,
  output logic [31:0] host_rdata_o,

  // Storage for keys: a controller that keeps to its own part of a flash, such as
  // tpmv_flash_bpi. Tie the inputs to 0 without one.
  input  logic        flash_present_i,
  output logic        flash_start_o,
  output logic [2:0]  flash_op_o,
  output logic [17:0] flash_addr_o,
  output logic [15:0] flash_wdata_o,
  input  logic        flash_busy_i,
  input  logic [15:0] flash_rdata_i,

  output logic        alert_o // a block has reported an attack or a fault
);

  import prim_mubi_pkg::*;

  // ---------------------------------------------------------------- CPU

  tl_h2d_t instr_h2d, data_h2d;
  tl_d2h_t instr_d2h, data_d2h;

  logic        instr_req, instr_gnt, instr_rvalid, instr_err;
  logic [31:0] instr_addr, instr_rdata;
  logic [6:0]  instr_rdata_intg;
  logic        data_req, data_gnt, data_rvalid, data_we, data_err;
  logic [3:0]  data_be;
  logic [31:0] data_addr, data_wdata, data_rdata;
  logic [6:0]  data_wdata_intg, data_rdata_intg;
  logic        instr_intg_err, data_intg_err;
  logic        cpu_alert_minor, cpu_alert_int, cpu_alert_bus;

  logic        irq_timer, irq_gpio;
  logic [14:0] irq_fast;

  ibex_top #(
    .PMPEnable       (1'b1),
    .PMPNumRegions   (16),
    .MHPMCounterNum  (2),
    .MHPMCounterWidth(32),
    .RV32M           (ibex_pkg::RV32MSingleCycle),
    .RV32B           (ibex_pkg::RV32BOTEarlGrey),
    .RegFile         (ibex_pkg::RegFileFPGA),
    .BranchTargetALU (1'b1),
    .WritebackStage  (1'b1),
    .ICache          (1'b1),
    .ICacheECC       (1'b1),
    .SecureIbex      (SecureIbex)
  ) u_ibex (
    .clk_i, .rst_ni,
    .test_en_i              (1'b0),
    .ram_cfg_i              ('0),
    .hart_id_i              ('0),
    .boot_addr_i            (RomBase),

    .instr_req_o            (instr_req),
    .instr_gnt_i            (instr_gnt),
    .instr_rvalid_i         (instr_rvalid),
    .instr_addr_o           (instr_addr),
    .instr_rdata_i          (instr_rdata),
    .instr_rdata_intg_i     (instr_rdata_intg),
    .instr_err_i            (instr_err),

    .data_req_o             (data_req),
    .data_gnt_i             (data_gnt),
    .data_rvalid_i          (data_rvalid),
    .data_we_o              (data_we),
    .data_be_o              (data_be),
    .data_addr_o            (data_addr),
    .data_wdata_o           (data_wdata),
    .data_wdata_intg_o      (data_wdata_intg),
    .data_rdata_i           (data_rdata),
    .data_rdata_intg_i      (data_rdata_intg),
    .data_err_i             (data_err),

    .irq_software_i         (1'b0),
    .irq_timer_i            (irq_timer),
    .irq_external_i         (irq_gpio),
    .irq_fast_i             (irq_fast),
    .irq_nm_i               (1'b0),

    .scramble_key_valid_i   (1'b0),
    .scramble_key_i         ('0),
    .scramble_nonce_i       ('0),
    .scramble_req_o         (),

    .debug_req_i            (1'b0),
    .crash_dump_o           (),
    .double_fault_seen_o    (),
    .fetch_enable_i         (ibex_pkg::IbexMuBiOn),
    .alert_minor_o          (cpu_alert_minor),
    .alert_major_internal_o (cpu_alert_int),
    .alert_major_bus_o      (cpu_alert_bus),
    .core_sleep_o           (),
    .scan_rst_ni            (1'b1)
  );

  tlul_adapter_host #(
    .MAX_REQS               (8), // the instruction cache reads ahead
    .EnableDataIntgGen      (1'b1),
    .EnableRspDataIntgCheck (1'b1)
  ) u_instr_host (
    .clk_i, .rst_ni,
    .req_i        (instr_req),
    .gnt_o        (instr_gnt),
    .addr_i       (instr_addr),
    .we_i         (1'b0),
    .wdata_i      ('0),
    .wdata_intg_i ('0),
    .be_i         (4'hF),
    .instr_type_i (MuBi4True),
    .valid_o      (instr_rvalid),
    .rdata_o      (instr_rdata),
    .rdata_intg_o (instr_rdata_intg),
    .err_o        (instr_err),
    .intg_err_o   (instr_intg_err),
    .tl_o         (instr_h2d),
    .tl_i         (instr_d2h)
  );

  tlul_adapter_host #(
    .MAX_REQS               (2),
    .EnableDataIntgGen      (!SecureIbex),
    .EnableRspDataIntgCheck (1'b1)
  ) u_data_host (
    .clk_i, .rst_ni,
    .req_i        (data_req),
    .gnt_o        (data_gnt),
    .addr_i       (data_addr),
    .we_i         (data_we),
    .wdata_i      (data_wdata),
    .wdata_intg_i (data_wdata_intg),
    .be_i         (data_be),
    .instr_type_i (MuBi4False),
    .valid_o      (data_rvalid),
    .rdata_o      (data_rdata),
    .rdata_intg_o (data_rdata_intg),
    .err_o        (data_err),
    .intg_err_o   (data_intg_err),
    .tl_o         (data_h2d),
    .tl_i         (data_d2h)
  );

  // ---------------------------------------------------------------- bus
  //
  // Instructions and data have their own paths and meet only at the memories.

  tl_h2d_t instr_dev_h2d [2];
  tl_d2h_t instr_dev_d2h [2];
  tl_h2d_t data_dev_h2d  [3];
  tl_d2h_t data_dev_d2h  [3];
  tl_h2d_t peri_h2d      [NumPeri];
  tl_d2h_t peri_d2h      [NumPeri];

  logic [1:0] instr_sel;
  data_sel_e  data_sel;

  assign instr_sel = in_rom(instr_h2d.a_address) ? 2'd0 :
                     in_ram(instr_h2d.a_address) ? 2'd1 : 2'd2;

  assign data_sel = in_rom(data_h2d.a_address) ? DataRom :
                    in_ram(data_h2d.a_address) ? DataRam :
                    peri_sel(data_h2d.a_address) != PeriNone ? DataPeri : DataNone;

  tlul_socket_1n #(.N(2)) u_instr_split (
    .clk_i, .rst_ni,
    .tl_h_i       (instr_h2d),
    .tl_h_o       (instr_d2h),
    .tl_d_o       (instr_dev_h2d),
    .tl_d_i       (instr_dev_d2h),
    .dev_select_i (instr_sel)
  );

  // The register stage keeps the CPU and the peripherals apart in timing.
  tlul_socket_1n #(
    .N(3), .DReqPass(3'b011), .DRspPass(3'b011)
  ) u_data_split (
    .clk_i, .rst_ni,
    .tl_h_i       (data_h2d),
    .tl_h_o       (data_d2h),
    .tl_d_o       (data_dev_h2d),
    .tl_d_i       (data_dev_d2h),
    .dev_select_i (data_sel)
  );

  tlul_socket_1n #(.N(NumPeri)) u_peri_split (
    .clk_i, .rst_ni,
    .tl_h_i       (data_dev_h2d[2]),
    .tl_h_o       (data_dev_d2h[2]),
    .tl_d_o       (peri_h2d),
    .tl_d_i       (peri_d2h),
    .dev_select_i (peri_sel(data_dev_h2d[2].a_address))
  );

  // ---------------------------------------------------------------- memories

  localparam int unsigned RomAw = $clog2(RomBytes / 4);
  localparam int unsigned RamAw = $clog2(RamBytes / 4);

  tl_h2d_t mem_h2d [2];
  tl_d2h_t mem_d2h [2];

  for (genvar i = 0; i < 2; i++) begin : gen_mem_arb
    tl_h2d_t host_h2d [2];
    tl_d2h_t host_d2h [2];
    assign host_h2d[0]      = instr_dev_h2d[i];
    assign host_h2d[1]      = data_dev_h2d[i];
    assign instr_dev_d2h[i] = host_d2h[0];
    assign data_dev_d2h[i]  = host_d2h[1];
    tlul_socket_m1 #(.M(2)) u_arb (
      .clk_i, .rst_ni,
      .tl_h_i (host_h2d),
      .tl_h_o (host_d2h),
      .tl_d_o (mem_h2d[i]),
      .tl_d_i (mem_d2h[i])
    );
  end

  logic             rom_req, rom_rvalid;
  logic [RomAw-1:0] rom_addr;
  logic [31:0]      rom_rdata;
  logic             ram_req, ram_we, ram_rvalid;
  logic [RamAw-1:0] ram_addr;
  logic [31:0]      ram_wdata, ram_wmask, ram_rdata;
  logic [1:0]       ram_rerror;
  logic             rom_intg_err, ram_intg_err, ram_alert;

  tlul_adapter_sram #(
    .SramAw            (RomAw),
    .Outstanding       (2),
    .ErrOnWrite        (1'b1),
    .CmdIntgCheck      (1'b1),
    .EnableRspIntgGen  (1'b1),
    .EnableDataIntgGen (1'b1)
  ) u_rom_adapter (
    .clk_i, .rst_ni,
    .tl_i            (mem_h2d[0]),
    .tl_o            (mem_d2h[0]),
    .en_ifetch_i     (MuBi4True),
    .req_o           (rom_req),
    .req_type_o      (),
    .gnt_i           (1'b1),
    .we_o            (),
    .addr_o          (rom_addr),
    .wdata_o         (),
    .wmask_o         (),
    .intg_error_o    (rom_intg_err),
    .rdata_i         (rom_rdata),
    .rvalid_i        (rom_rvalid),
    .rerror_i        (2'b00),
    .compound_txn_in_progress_o (),
    .readback_en_i   (MuBi4False),
    .readback_error_o(),
    .wr_collision_i  (1'b0),
    .write_pending_i (1'b0)
  );

  prim_rom_adv #(
    .Width(32), .Depth(RomBytes / 4), .MemInitFile(RomInitFile)
  ) u_rom (
    .clk_i, .rst_ni,
    .req_i    (rom_req),
    .addr_i   (rom_addr),
    .rvalid_o (rom_rvalid),
    .rdata_o  (rom_rdata),
    .cfg_i    ('0)
  );

  tlul_adapter_sram #(
    .SramAw            (RamAw),
    .Outstanding       (2),
    .CmdIntgCheck      (1'b1),
    .EnableRspIntgGen  (1'b1),
    .EnableDataIntgGen (1'b1)
  ) u_ram_adapter (
    .clk_i, .rst_ni,
    .tl_i            (mem_h2d[1]),
    .tl_o            (mem_d2h[1]),
    .en_ifetch_i     (MuBi4True), // firmware runs from RAM; PMP restricts it
    .req_o           (ram_req),
    .req_type_o      (),
    .gnt_i           (1'b1),
    .we_o            (ram_we),
    .addr_o          (ram_addr),
    .wdata_o         (ram_wdata),
    .wmask_o         (ram_wmask),
    .intg_error_o    (ram_intg_err),
    .rdata_i         (ram_rdata),
    .rvalid_i        (ram_rvalid),
    .rerror_i        (ram_rerror),
    .compound_txn_in_progress_o (),
    .readback_en_i   (MuBi4False),
    .readback_error_o(),
    .wr_collision_i  (1'b0),
    .write_pending_i (1'b0)
  );

  prim_ram_1p_adv #(
    .Depth(RamBytes / 4), .Width(32), .DataBitsPerMask(8)
  ) u_ram (
    .clk_i, .rst_ni,
    .req_i    (ram_req),
    .write_i  (ram_we),
    .addr_i   (ram_addr),
    .wdata_i  (ram_wdata),
    .wmask_i  (ram_wmask),
    .rdata_o  (ram_rdata),
    .rvalid_o (ram_rvalid),
    .rerror_o (ram_rerror),
    .cfg_i    ('0),
    .alert_o  (ram_alert)
  );

  // ---------------------------------------------------------------- alerts
  //
  // There is no alert handler yet. Any alert is latched until reset, shown on a
  // pin and readable as GPIO input 31.

  import prim_alert_pkg::*;

  alert_tx_t       uart_alert, gpio_alert, timer_alert, hmac_alert;
  alert_tx_t [1:0] aes_alert, otbn_alert, csrng_alert, es_alert, edn_alert;
  alert_tx_t [13:0] alerts;
  logic            alert_d, alert_q;
  logic            mbox_intg_err, flash_intg_err;

  assign alerts = {uart_alert, gpio_alert, timer_alert, hmac_alert,
                   aes_alert, otbn_alert, csrng_alert, es_alert, edn_alert};

  always_comb begin
    // Without SecureIbex nothing can raise the internal alert, and Ibex leaves
    // part of it undriven.
    alert_d = cpu_alert_minor | (SecureIbex & cpu_alert_int) | cpu_alert_bus | instr_intg_err |
              data_intg_err | rom_intg_err | ram_intg_err | ram_alert | mbox_intg_err |
              flash_intg_err;
    for (int i = 0; i < $bits(alerts) / $bits(alert_tx_t); i++) begin
      alert_d |= alerts[i].alert_p;
    end
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni)      alert_q <= 1'b0;
    else if (alert_d) alert_q <= 1'b1;
  end
  assign alert_o = alert_q;

  // ---------------------------------------------------------------- simple I/O

  logic [8:0]  uart_irq;
  logic [31:0] gpio_irq;

  uart #(.AlertAsyncOn(1'b0)) u_uart (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriUart]), .tl_o (peri_d2h[PeriUart]),
    .alert_rx_i (ALERT_RX_DEFAULT), .alert_tx_o (uart_alert),
    .cio_rx_i  (uart_rx_i),
    .cio_tx_o  (uart_tx_o),
    .cio_tx_en_o (),
    .intr_tx_watermark_o  (uart_irq[0]),
    .intr_tx_empty_o      (uart_irq[1]),
    .intr_rx_watermark_o  (uart_irq[2]),
    .intr_tx_done_o       (uart_irq[3]),
    .intr_rx_overflow_o   (uart_irq[4]),
    .intr_rx_frame_err_o  (uart_irq[5]),
    .intr_rx_break_err_o  (uart_irq[6]),
    .intr_rx_timeout_o    (uart_irq[7]),
    .intr_rx_parity_err_o (uart_irq[8])
  );

  gpio #(.AlertAsyncOn(1'b0), .GpioAsyncOn(1'b1)) u_gpio (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriGpio]), .tl_o (peri_d2h[PeriGpio]),
    .intr_gpio_o (gpio_irq),
    .alert_rx_i (ALERT_RX_DEFAULT), .alert_tx_o (gpio_alert),
    .cio_gpio_i    ({alert_q, 15'b0, gpio_i}),
    .cio_gpio_o    (gpio_o),
    .cio_gpio_en_o ()
  );
  assign irq_gpio = |gpio_irq;

  rv_timer #(.AlertAsyncOn(1'b0)) u_timer (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriTimer]), .tl_o (peri_d2h[PeriTimer]),
    .alert_rx_i (ALERT_RX_DEFAULT), .alert_tx_o (timer_alert),
    .intr_timer_expired_hart0_timer0_o (irq_timer)
  );

  // ---------------------------------------------------------------- host mailbox

  logic        mbox_req, mbox_we, mbox_rvalid;
  logic [9:0]  mbox_addr;
  logic [31:0] mbox_wdata, mbox_wmask, mbox_rdata;

  tlul_adapter_sram #(
    .SramAw            (10),
    .CmdIntgCheck      (1'b1),
    .EnableRspIntgGen  (1'b1),
    .EnableDataIntgGen (1'b1)
  ) u_mailbox_adapter (
    .clk_i, .rst_ni,
    .tl_i            (peri_h2d[PeriMailbox]),
    .tl_o            (peri_d2h[PeriMailbox]),
    .en_ifetch_i     (MuBi4False), // never run code from here
    .req_o           (mbox_req),
    .req_type_o      (),
    .gnt_i           (1'b1),
    .we_o            (mbox_we),
    .addr_o          (mbox_addr),
    .wdata_o         (mbox_wdata),
    .wmask_o         (mbox_wmask),
    .intg_error_o    (mbox_intg_err),
    .rdata_i         (mbox_rdata),
    .rvalid_i        (mbox_rvalid),
    .rerror_i        (2'b00),
    .compound_txn_in_progress_o (),
    .readback_en_i   (MuBi4False),
    .readback_error_o(),
    .wr_collision_i  (1'b0),
    .write_pending_i (1'b0)
  );

  tpmv_mailbox u_mailbox (
    .clk_i, .rst_ni,
    .host_link_i, .host_req_i, .host_we_i, .host_addr_i, .host_be_i, .host_wdata_i,
    .host_done_o, .host_rdata_o,
    .fw_req_i    (mbox_req),
    .fw_we_i     (mbox_we),
    .fw_addr_i   (mbox_addr),
    .fw_be_i     ({mbox_wmask[24], mbox_wmask[16], mbox_wmask[8], mbox_wmask[0]}),
    .fw_wdata_i  (mbox_wdata),
    .fw_rvalid_o (mbox_rvalid),
    .fw_rdata_o  (mbox_rdata)
  );

  // ---------------------------------------------------------------- key storage
  //
  // 0x0 write: start operation [2:0]; programming and erasing also need 5450h in
  //     the upper half, so that a stray write does nothing
  //     read: {present, busy}
  // 0x4 address   0x8 write: data, read: result

  logic        flash_req, flash_we, flash_rvalid_q;
  logic [1:0]  flash_reg;
  logic [31:0] flash_wdata, flash_rdata_q;

  tlul_adapter_sram #(
    .SramAw            (2),
    .ByteAccess        (1'b0),
    .CmdIntgCheck      (1'b1),
    .EnableRspIntgGen  (1'b1),
    .EnableDataIntgGen (1'b1)
  ) u_flash_adapter (
    .clk_i, .rst_ni,
    .tl_i            (peri_h2d[PeriFlash]),
    .tl_o            (peri_d2h[PeriFlash]),
    .en_ifetch_i     (MuBi4False), // never run code from here
    .req_o           (flash_req),
    .req_type_o      (),
    .gnt_i           (1'b1),
    .we_o            (flash_we),
    .addr_o          (flash_reg),
    .wdata_o         (flash_wdata),
    .wmask_o         (),
    .intg_error_o    (flash_intg_err),
    .rdata_i         (flash_rdata_q),
    .rvalid_i        (flash_rvalid_q),
    .rerror_i        (2'b00),
    .compound_txn_in_progress_o (),
    .readback_en_i   (MuBi4False),
    .readback_error_o(),
    .wr_collision_i  (1'b0),
    .write_pending_i (1'b0)
  );

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      flash_start_o  <= 1'b0;
      flash_op_o     <= '0;
      flash_addr_o   <= '0;
      flash_wdata_o  <= '0;
      flash_rvalid_q <= 1'b0;
      flash_rdata_q  <= '0;
    end else begin
      flash_start_o  <= 1'b0;
      flash_rvalid_q <= flash_req && !flash_we;
      flash_rdata_q  <= flash_reg == 2'd0 ? {30'h0, flash_present_i, flash_busy_i || flash_start_o} :
                        flash_reg == 2'd2 ? {16'h0, flash_rdata_i} : 32'h0;
      if (flash_req && flash_we && flash_present_i && !flash_busy_i && !flash_start_o) begin
        unique case (flash_reg)
          2'd0: if (!(flash_wdata[2:0] inside {3'd2, 3'd3}) || flash_wdata[31:16] == 16'h5450) begin
            flash_op_o    <= flash_wdata[2:0];
            flash_start_o <= 1'b1;
          end
          2'd1:    flash_addr_o  <= flash_wdata[17:0];
          2'd2:    flash_wdata_o <= flash_wdata[15:0];
          default: ;
        endcase
      end
    end
  end

  // ---------------------------------------------------------------- random numbers

  entropy_src_pkg::entropy_src_hw_if_req_t es_req;
  entropy_src_pkg::entropy_src_hw_if_rsp_t es_rsp;
  entropy_src_pkg::entropy_src_rng_req_t   rng_req;
  entropy_src_pkg::entropy_src_rng_rsp_t   rng_rsp;
  entropy_src_pkg::cs_aes_halt_req_t       halt_req;
  entropy_src_pkg::cs_aes_halt_rsp_t       halt_rsp;
  csrng_pkg::csrng_req_t [1:0]             csrng_req;
  csrng_pkg::csrng_rsp_t [1:0]             csrng_rsp;
  logic [3:0] es_irq, csrng_irq;
  logic [1:0] edn_irq;

  tpmv_noise #(.Period(NoisePeriod)) u_noise (
    .clk_i, .rst_ni, .rng_i (rng_req), .rng_o (rng_rsp)
  );

  entropy_src #(.AlertAsyncOn('0)) u_entropy_src (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriEntropySrc]), .tl_o (peri_d2h[PeriEntropySrc]),
    .otp_en_entropy_src_fw_read_i (MuBi8False),
    .otp_en_entropy_src_fw_over_i (MuBi8False),
    .rng_fips_o           (),
    .entropy_src_hw_if_i  (es_req),
    .entropy_src_hw_if_o  (es_rsp),
    .entropy_src_rng_o    (rng_req),
    .entropy_src_rng_i    (rng_rsp),
    .cs_aes_halt_o        (halt_req),
    .cs_aes_halt_i        (halt_rsp),
    .entropy_src_xht_o    (),
    .entropy_src_xht_i    (entropy_src_pkg::ENTROPY_SRC_XHT_RSP_DEFAULT),
    .alert_rx_i ({2{ALERT_RX_DEFAULT}}), .alert_tx_o (es_alert),
    .intr_es_entropy_valid_o      (es_irq[0]),
    .intr_es_health_test_failed_o (es_irq[1]),
    .intr_es_observe_fifo_ready_o (es_irq[2]),
    .intr_es_fatal_err_o          (es_irq[3])
  );

  csrng #(.AlertAsyncOn('0)) u_csrng (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriCsrng]), .tl_o (peri_d2h[PeriCsrng]),
    .otp_en_csrng_sw_app_read_i (MuBi8True), // firmware may read random numbers
    .lc_hw_debug_en_i     (lc_ctrl_pkg::Off),
    .entropy_src_hw_if_o  (es_req),
    .entropy_src_hw_if_i  (es_rsp),
    .cs_aes_halt_i        (halt_req),
    .cs_aes_halt_o        (halt_rsp),
    .csrng_cmd_i          (csrng_req),
    .csrng_cmd_o          (csrng_rsp),
    .alert_rx_i ({2{ALERT_RX_DEFAULT}}), .alert_tx_o (csrng_alert),
    .intr_cs_cmd_req_done_o (csrng_irq[0]),
    .intr_cs_entropy_req_o  (csrng_irq[1]),
    .intr_cs_hw_inst_exc_o  (csrng_irq[2]),
    .intr_cs_fatal_err_o    (csrng_irq[3])
  );
  assign csrng_req[1] = csrng_pkg::CSRNG_REQ_DEFAULT;

  edn_pkg::edn_req_t [3:0] edn_req; // AES, OTBN RND, OTBN URND, OTBN memory key
  edn_pkg::edn_rsp_t [3:0] edn_rsp;

  edn #(.NumEndPoints(4), .AlertAsyncOn('0)) u_edn (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriEdn]), .tl_o (peri_d2h[PeriEdn]),
    .edn_i (edn_req), .edn_o (edn_rsp),
    .csrng_cmd_o (csrng_req[0]), .csrng_cmd_i (csrng_rsp[0]),
    .alert_rx_i ({2{ALERT_RX_DEFAULT}}), .alert_tx_o (edn_alert),
    .intr_edn_cmd_req_done_o (edn_irq[0]),
    .intr_edn_fatal_err_o    (edn_irq[1])
  );

  // ---------------------------------------------------------------- cryptography

  logic [2:0] hmac_irq;
  logic       otbn_irq;

  aes #(
    .SecMasking   (AesMasked),
    .SecSBoxImpl  (AesMasked ? aes_pkg::SBoxImplDom : aes_pkg::SBoxImplLut),
    .AlertAsyncOn ('0)
  ) u_aes (
    .clk_i, .rst_ni, .rst_shadowed_ni (rst_ni),
    .idle_o           (),
    .lc_escalate_en_i (lc_ctrl_pkg::Off),
    .clk_edn_i (clk_i), .rst_edn_ni (rst_ni),
    .edn_o (edn_req[0]), .edn_i (edn_rsp[0]),
    .keymgr_key_i (keymgr_pkg::HW_KEY_REQ_DEFAULT),
    .tl_i (peri_h2d[PeriAes]), .tl_o (peri_d2h[PeriAes]),
    .alert_rx_i ({2{ALERT_RX_DEFAULT}}), .alert_tx_o (aes_alert)
  );

  hmac #(.AlertAsyncOn(1'b0)) u_hmac (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriHmac]), .tl_o (peri_d2h[PeriHmac]),
    .alert_rx_i (ALERT_RX_DEFAULT), .alert_tx_o (hmac_alert),
    .intr_hmac_done_o  (hmac_irq[0]),
    .intr_fifo_empty_o (hmac_irq[1]),
    .intr_hmac_err_o   (hmac_irq[2]),
    .idle_o ()
  );

  // OTBN scrambles its memories. A secure wipe replaces the key, so nothing written
  // before can be read again. OpenTitan's OTP controller, which this core leaves out,
  // would supply the new key; here it is a random number. Until the first wipe after a
  // reset the key is a constant.
  otp_ctrl_pkg::otbn_otp_key_req_t otbn_key_req;
  otp_ctrl_pkg::otbn_otp_key_rsp_t otbn_key_rsp;
  assign otbn_key_rsp.seed_valid = 1'b0;

  prim_edn_req #(
    .OutWidth (otp_ctrl_pkg::OtbnKeyWidth + otp_ctrl_pkg::OtbnNonceWidth)
  ) u_otbn_key (
    .clk_i, .rst_ni, .req_chk_i (1'b1),
    .req_i (otbn_key_req.req), .ack_o (otbn_key_rsp.ack),
    .data_o ({otbn_key_rsp.key, otbn_key_rsp.nonce}), .fips_o (), .err_o (),
    .clk_edn_i (clk_i), .rst_edn_ni (rst_ni), .edn_o (edn_req[3]), .edn_i (edn_rsp[3])
  );

  otbn #(
    .RegFile      (OtbnFpgaRf ? otbn_pkg::RegFileFPGA : otbn_pkg::RegFileFF),
    .AlertAsyncOn ('0)
  ) u_otbn (
    .clk_i, .rst_ni,
    .tl_i (peri_h2d[PeriOtbn]), .tl_o (peri_d2h[PeriOtbn]),
    .idle_o      (),
    .intr_done_o (otbn_irq),
    .alert_rx_i ({2{ALERT_RX_DEFAULT}}), .alert_tx_o (otbn_alert),
    .lc_escalate_en_i (lc_ctrl_pkg::Off),
    .lc_rma_req_i     (lc_ctrl_pkg::Off),
    .lc_rma_ack_o     (),
    .ram_cfg_i ('0),
    .clk_edn_i (clk_i), .rst_edn_ni (rst_ni),
    .edn_rnd_o  (edn_req[1]), .edn_rnd_i  (edn_rsp[1]),
    .edn_urnd_o (edn_req[2]), .edn_urnd_i (edn_rsp[2]),
    .clk_otp_i (clk_i), .rst_otp_ni (rst_ni),
    .otbn_otp_key_o (otbn_key_req), .otbn_otp_key_i (otbn_key_rsp),
    .keymgr_key_i (keymgr_pkg::OTBN_KEY_REQ_DEFAULT)
  );

  assign irq_fast = {9'b0, |edn_irq, |csrng_irq, |es_irq, otbn_irq, |hmac_irq, |uart_irq};

endmodule
