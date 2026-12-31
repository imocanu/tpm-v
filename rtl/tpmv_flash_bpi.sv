// Key area in a Micron MT28GU512 configuration flash (16 bits wide, 1.8 V).
//
// The core can only ask for the operations below, inside the key area: two erase
// blocks of 256 KB, 48 MB into the flash. The upper address bits are fixed here,
// so firmware cannot reach the FPGA design at the start of the flash or anything
// else. It cannot send commands of its own either, such as those that burn the
// flash's one-time bits. A block is unlocked only while it is being changed.
//
// addr_i is a word address in the area; bit 17 selects the block. Results in
// rdata_o when busy_o falls: the word read, or the flash's status register, which
// is 0080h after success.
//
// The bus is slow on purpose. At 24 MHz a write pulse is 83 ns (40 needed) and
// data is taken 250 ns after the address (106 needed).
module tpmv_flash_bpi #(
  parameter logic [6:0] Area = 7'h60 // bits 24:18 of the word address
) (
  input  logic        clk_i,
  input  logic        rst_ni,

  input  logic        start_i, // one cycle; ignored while busy
  input  logic [2:0]  op_i,    // 1 read, 2 program a word, 3 erase, 4 blank check, 5 chip ID
  input  logic [17:0] addr_i,
  input  logic [15:0] wdata_i,
  output logic        busy_o,
  output logic [15:0] rdata_o,

  output logic [24:0] flash_addr_o,
  output logic [15:0] flash_dq_o,
  output logic        flash_dq_oe_o,
  input  logic [15:0] flash_dq_i,
  output logic        flash_we_no,
  output logic        flash_oe_no,
  output logic        flash_ce_no,
  output logic        flash_adv_no
);

  typedef enum logic [2:0] {
    OpNone = 3'd0, OpRead = 3'd1, OpProgram = 3'd2, OpErase = 3'd3, OpBlank = 3'd4, OpId = 3'd5
  } op_e;

  typedef enum logic [3:0] {
    Idle, Clear, Unlock, Unlock2, Setup, Confirm, AskStatus, Status, Lock, Lock2, ClearEnd,
    ArrayMode, AskId, Id, Read
  } state_e;

  state_e      state_q, state_d;
  op_e         op_q;
  logic [17:0] addr_q;
  logic [15:0] data_q;
  logic [3:0]  tick_q; // position in the bus cycle
  logic        change, last;

  assign change = op_q == OpProgram || op_q == OpErase;
  assign busy_o = state_q != Idle;

  // ---- what each state does on the bus
  logic        is_read;
  logic [15:0] word;
  always_comb begin
    is_read = state_q inside {Status, Id, Read};
    word    = 16'h00FF;
    unique case (state_q)
      Clear, ClearEnd: word = 16'h0050;
      Unlock, Lock:    word = 16'h0060;
      Unlock2:         word = 16'h00D0;
      Setup:           word = op_q == OpProgram ? 16'h0041 : op_q == OpErase ? 16'h0020 : 16'h00BC;
      Confirm:         word = op_q == OpProgram ? data_q : 16'h00D0;
      AskStatus:       word = 16'h0070;
      Lock2:           word = 16'h0001;
      AskId:           word = 16'h0090;
      default:         word = 16'h00FF; // read array
    endcase
  end

  // ---- order of the states
  always_comb begin
    state_d = state_q;
    unique case (state_q)
      Clear:     state_d = change ? Unlock : Setup;
      Unlock:    state_d = Unlock2;
      Unlock2:   state_d = Setup;
      Setup:     state_d = Confirm;
      Confirm:   state_d = AskStatus;
      AskStatus: state_d = Status;
      Status:    state_d = !rdata_o[7] ? AskStatus : change ? Lock : ClearEnd;
      Lock:      state_d = Lock2;
      Lock2:     state_d = ClearEnd;
      ClearEnd:  state_d = ArrayMode;
      ArrayMode: state_d = Idle;
      AskId:     state_d = Id;
      Id:        state_d = ArrayMode;
      Read:      state_d = Idle;
      default:   state_d = Idle;
    endcase
  end

  // A new operation. Single words can be programmed only in half of the flash,
  // where bit 3 of the address is 0; elsewhere nothing happens.
  state_e first;
  always_comb begin
    unique case (op_i)
      OpRead:           first = Read;
      OpProgram:        first = addr_i[3] ? Idle : Clear;
      OpErase, OpBlank: first = Clear;
      OpId:             first = AskId;
      default:          first = Idle;
    endcase
  end

  // ---- bus cycles. The pins come straight from registers, so they never glitch.
  //
  //   write: 0 address, data, CE   1-2 WE   3 hold   4-6 off
  //   read:  0-5 address, CE, OE   taken at the end of 5   6-8 off
  (* IOB = "TRUE" *) logic we_nq, ce_nq, oe_nq;
  logic dq_oe_q;

  assign last = tick_q == (is_read ? 4'd8 : 4'd6);

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      // The flash may still be erasing from before the reset: ask it first. If the
      // reset came just before a data word, it takes this question as that word;
      // the address is one where it refuses to program.
      state_q       <= AskStatus;
      op_q          <= OpNone;
      addr_q        <= 18'h8;
      data_q        <= '0;
      tick_q        <= '0;
      rdata_o       <= '0;
      we_nq         <= 1'b1;
      ce_nq         <= 1'b1;
      oe_nq         <= 1'b1;
      dq_oe_q       <= 1'b0;
      flash_dq_o    <= '0;
    end else if (state_q == Idle) begin
      tick_q <= '0;
      if (start_i) begin
        state_q <= first;
        op_q    <= op_e'(op_i);
        addr_q  <= addr_i;
        data_q  <= wdata_i;
        rdata_o <= '0;
      end
    end else begin
      tick_q <= last ? '0 : tick_q + 1'b1;
      if (is_read) begin
        ce_nq <= !(tick_q <= 4'd5);
        oe_nq <= !(tick_q <= 4'd5);
      end else begin
        ce_nq      <= !(tick_q <= 4'd3);
        we_nq      <= !(tick_q inside {4'd1, 4'd2});
        dq_oe_q    <= tick_q <= 4'd3;
        flash_dq_o <= word;
      end
      // The pins lag one cycle: this edge ends the sixth cycle of CE and OE
      if (is_read && tick_q == 4'd6) rdata_o <= flash_dq_i;
      if (last) state_q <= state_d;
    end
  end

  assign flash_addr_o  = {Area, addr_q};
  assign flash_dq_oe_o = dq_oe_q;
  assign flash_we_no   = we_nq;
  assign flash_oe_no   = oe_nq;
  assign flash_ce_no   = ce_nq;
  assign flash_adv_no  = 1'b0; // addresses pass straight through

endmodule
