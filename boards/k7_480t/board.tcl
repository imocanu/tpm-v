# K7-480T card: YPCB-00338-1P1 (Inspur) / YZCA-00338-104 (Celestica).
# Kintex-7 XC7K480T, PCIe Gen2 x8, 2 x 72-bit DDR3. No vendor schematic exists;
# the pins come from community reverse engineering (see README.md).
#
# Sets:
#   board_name   name for messages
#   part         FPGA part
#   constraints  constraint files, in the order they are read

set board_name  "K7-480T (YPCB-00338 / YZCA-00338)"
set part        xc7k480tffg1156-2
set constraints [list $board_dir/board.xdc]
