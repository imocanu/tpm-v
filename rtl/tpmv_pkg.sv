// Address map and constants of the shared core.
//
// Peripheral addresses match OpenTitan Earl Grey, so its drivers work unchanged.
package tpmv_pkg;

  localparam logic [31:0] RomBase = 32'h0000_8000;
  localparam logic [31:0] RamBase = 32'h1000_0000;
  localparam int unsigned RomBytes = 32 * 1024;
  localparam int unsigned RamBytes = 128 * 1024;

  // Memory and peripheral bus: slaves seen by the data port
  typedef enum logic [1:0] {
    DataRom, DataRam, DataPeri, DataNone
  } data_sel_e;

  // Peripherals, in bus order
  typedef enum logic [3:0] {
    PeriUart, PeriGpio, PeriTimer, PeriAes, PeriHmac, PeriOtbn,
    PeriCsrng, PeriEntropySrc, PeriEdn, PeriMailbox, PeriFlash, PeriNone
  } peri_e;
  localparam int unsigned NumPeri = 11;

  function automatic logic in_rom(logic [31:0] a);
    return (a & ~(RomBytes - 1)) == RomBase;
  endfunction

  function automatic logic in_ram(logic [31:0] a);
    return (a & ~(RamBytes - 1)) == RamBase;
  endfunction

  function automatic peri_e peri_sel(logic [31:0] a);
    unique case (a[31:16])
      16'h4000: peri_sel = a[15:6] == 10'h000 ? PeriUart : PeriNone;
      16'h4004: peri_sel = a[15:7] == 9'h000 ? PeriGpio : PeriNone;
      16'h4010: peri_sel = a[15:9] == 7'h00 ? PeriTimer : PeriNone;
      16'h4110: peri_sel = a[15:8] == 8'h00 ? PeriAes : PeriNone;
      16'h4111: peri_sel = a[15:13] == 3'h0 ? PeriHmac : PeriNone;
      16'h4113: peri_sel = PeriOtbn;
      16'h4115: peri_sel = a[15:7] == 9'h000 ? PeriCsrng : PeriNone;
      16'h4116: peri_sel = a[15:8] == 8'h00 ? PeriEntropySrc : PeriNone;
      16'h4117: peri_sel = a[15:7] == 9'h000 ? PeriEdn : PeriNone;
      16'h4200: peri_sel = a[15:12] == 4'h0 ? PeriMailbox : PeriNone; // not in Earl Grey
      16'h4201: peri_sel = a[15:12] == 4'h0 ? PeriFlash : PeriNone;   // not in Earl Grey
      default:  peri_sel = PeriNone;
    endcase
  endfunction

endpackage
