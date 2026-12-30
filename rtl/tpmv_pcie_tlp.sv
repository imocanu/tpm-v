// Turns PCIe memory reads and writes into register accesses, one 32-bit word at
// a time. For the 64-bit stream of Xilinx's 7-series PCIe block.
//
// It only ever answers: the card never starts a request, so it cannot read or
// write host memory. Reads longer than 64 bytes and all other requests that need
// an answer get "unsupported request".
module tpmv_pcie_tlp (
  input  logic        clk_i,
  input  logic        rst_i,
  input  logic [15:0] id_i, // bus, device, function

  input  logic        rx_valid_i,
  output logic        rx_ready_o,
  input  logic [63:0] rx_data_i,
  input  logic        rx_last_i,
  input  logic        rx_poisoned_i,

  output logic        tx_valid_o,
  input  logic        tx_ready_i,
  output logic [63:0] tx_data_o,
  output logic [7:0]  tx_keep_o,
  output logic        tx_last_o,

  output logic        req_o, // held until done
  output logic        we_o,
  output logic [11:2] addr_o,
  output logic [3:0]  be_o,
  output logic [31:0] wdata_o,
  input  logic        done_i,
  input  logic [31:0] rdata_i
);

  typedef enum logic [2:0] {
    Head0, Head1, WriteData, WriteWord, ReadWord, Drain, Answer
  } state_e;

  state_e      state_q;
  logic [31:0] h0_q, h1_q, hold_q;
  logic        hold_valid_q; // hold_q has the next data word
  logic        last_q;       // the packet's last beat has arrived
  logic        poison_q;
  logic        answer_q;     // send a completion after draining
  logic        ok_q;         // successful completion, with data
  logic [9:0]  left_q;       // words still to do after this one
  logic        first_q;
  logic [11:2] addr_q;
  logic [6:2]  low_q;        // address of the first word, for the completion
  logic [31:0] word_q;
  logic [31:0] data_q [16];
  logic [3:0]  index_q;
  logic [4:0]  sent_q;
  logic [1:0]  beat_q;

  // ---- request header
  logic [4:0] kind;
  logic [9:0] length;
  logic [3:0] first_be, last_be;
  logic       four, has_data, is_mem, is_write, is_read, needs_answer;
  assign kind         = h0_q[28:24];
  assign four         = h0_q[29];
  assign has_data     = h0_q[30];
  assign length       = h0_q[9:0];
  assign first_be     = h1_q[3:0];
  assign last_be      = h1_q[7:4];
  assign is_mem       = !h0_q[31] && kind == 5'b00000;
  assign is_write     = is_mem && has_data;
  assign is_read      = is_mem && !has_data;
  // Messages (1xxxx), completions (0101x) and memory writes expect no answer
  assign needs_answer = !h0_q[31] && !is_write && !kind[4] && kind[4:1] != 5'b0101;

  function automatic logic [31:0] swap(logic [31:0] d);
    return {d[7:0], d[15:8], d[23:16], d[31:24]};
  endfunction

  // ---- completion header fields
  logic [1:0]  skip, trail;
  logic [11:0] byte_count;
  logic [3:0]  end_be;
  assign end_be = length == 10'd1 ? first_be : last_be;
  always_comb begin
    casez (first_be)
      4'b???1: skip = 2'd0;
      4'b??10: skip = 2'd1;
      4'b?100: skip = 2'd2;
      4'b1000: skip = 2'd3;
      default: skip = 2'd0;
    endcase
    casez (end_be)
      4'b1???: trail = 2'd0;
      4'b01??: trail = 2'd1;
      4'b001?: trail = 2'd2;
      4'b0001: trail = 2'd3;
      default: trail = 2'd3; // a read of nothing counts as one byte
    endcase
    byte_count = is_read ? {length, 2'b00} - 12'(skip) - 12'(trail) : 12'd4;
  end

  logic [31:0] c0, c1, c2;
  assign c0 = {1'b0, ok_q, 1'b0, 5'b01010, 1'b0, h0_q[22:20], 6'b0, h0_q[13:12], 2'b0,
               ok_q ? length : 10'd0};
  assign c1 = {id_i, ok_q ? 3'b000 : 3'b001, 1'b0, byte_count};
  assign c2 = {h1_q[31:8], 1'b0, is_read ? {low_q, skip} : 7'h0};

  // ---- register access
  assign req_o   = state_q == WriteWord || state_q == ReadWord;
  assign we_o    = state_q == WriteWord;
  assign addr_o  = addr_q;
  assign be_o    = first_q ? first_be : left_q == 0 ? last_be : 4'hF;
  assign wdata_o = word_q;

  assign rx_ready_o = state_q == Head0 || state_q == Head1 || state_q == Drain ||
                      (state_q == WriteData && !hold_valid_q);

  always_comb begin
    tx_valid_o = state_q == Answer;
    tx_keep_o  = 8'hFF;
    tx_last_o  = 1'b0;
    unique case (beat_q)
      2'd0: tx_data_o = {c1, c0};
      2'd1: begin
        tx_data_o = {swap(data_q[0]), c2};
        tx_keep_o = ok_q ? 8'hFF : 8'h0F;
        tx_last_o = !ok_q || length == 10'd1;
      end
      default: begin
        tx_data_o = {swap(data_q[4'(sent_q + 5'd1)]), swap(data_q[sent_q[3:0]])};
        tx_last_o = 10'(sent_q) + 10'd2 >= length;
        tx_keep_o = 10'(sent_q) + 10'd1 == length ? 8'h0F : 8'hFF;
      end
    endcase
  end

  always_ff @(posedge clk_i) begin
    unique case (state_q)
      Head0: if (rx_valid_i) begin
        {h1_q, h0_q} <= rx_data_i;
        poison_q     <= rx_poisoned_i;
        beat_q       <= 2'd0;
        sent_q       <= 5'd1;
        index_q      <= '0;
        first_q      <= 1'b1;
        hold_valid_q <= 1'b0;
        if (!rx_last_i) state_q <= Head1;
      end

      Head1: if (rx_valid_i) begin
        addr_q   <= four ? rx_data_i[43:34] : rx_data_i[11:2];
        low_q    <= four ? rx_data_i[38:34] : rx_data_i[6:2];
        last_q   <= rx_last_i;
        left_q   <= length - 10'd1;
        answer_q <= needs_answer;
        ok_q     <= is_read && length != 0 && length <= 10'd16;
        if (is_write && !(poison_q || rx_poisoned_i)) begin
          hold_q       <= rx_data_i[63:32];
          hold_valid_q <= !four;
          state_q      <= four && rx_last_i ? Head0 : WriteData;
        end else if (!rx_last_i) begin
          state_q <= Drain;
        end else if (is_read && length != 0 && length <= 10'd16) begin
          state_q <= ReadWord;
        end else begin
          state_q <= needs_answer ? Answer : Head0;
        end
      end

      // Next data word: the held one, or a new beat
      WriteData: begin
        if (hold_valid_q) begin
          word_q       <= swap(hold_q);
          hold_valid_q <= 1'b0;
          state_q      <= WriteWord;
        end else if (rx_valid_i) begin
          word_q       <= swap(rx_data_i[31:0]);
          hold_q       <= rx_data_i[63:32];
          hold_valid_q <= 1'b1;
          last_q       <= rx_last_i;
          state_q      <= WriteWord;
        end
      end

      WriteWord: if (done_i) begin
        addr_q  <= addr_q + 10'd1;
        left_q  <= left_q - 10'd1;
        first_q <= 1'b0;
        if (left_q == 0)                  state_q <= last_q ? Head0 : Drain;
        else if (!hold_valid_q && last_q) state_q <= Head0; // shorter than it said
        else                              state_q <= WriteData;
      end

      ReadWord: if (done_i) begin
        data_q[index_q] <= rdata_i;
        index_q <= index_q + 4'd1;
        addr_q  <= addr_q + 10'd1;
        left_q  <= left_q - 10'd1;
        first_q <= 1'b0;
        if (left_q == 0) state_q <= Answer;
      end

      // A digest or an unwanted payload follows
      Drain: if (rx_valid_i && rx_last_i) begin
        if (ok_q)          state_q <= ReadWord;
        else if (answer_q) state_q <= Answer;
        else               state_q <= Head0;
      end

      Answer: if (tx_ready_i) begin
        if (beat_q != 2'd2) beat_q <= beat_q + 2'd1;
        if (beat_q == 2'd2) sent_q <= sent_q + 5'd2;
        if (tx_last_o) state_q <= Head0;
      end

      default: state_q <= Head0;
    endcase
    if (rst_i) state_q <= Head0;
  end

endmodule
