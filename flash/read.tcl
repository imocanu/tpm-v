# Read the whole configuration flash into a file, over JTAG:
#   vivado -mode batch -source flash/read.tcl -tclargs <board> <file> [<JTAG Hz>] [loaded]
# It loads the reading design first, or with "loaded" uses the one in the FPGA. The
# flash cannot be changed. The file has the 16-bit words in order, low byte first.

set root [file dirname [file dirname [file normalize [info script]]]]
lassign $argv board file hz loaded
set board_dir $root/boards/$board
source $board_dir/board.tcl
set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
if {$file eq "" || [file exists $file]} { error "need the name of a new file" }

open_hw_manager -quiet
connect_hw_server -quiet
set cable [get_hw_targets -quiet]
if {[llength $cable] != 1} { error "need exactly one JTAG cable, found [llength $cable]" }
current_hw_target $cable
if {$hz ne ""} { set_property PARAM.FREQUENCY $hz $cable }
if {$loaded ne "loaded"} {
    open_hw_target -quiet
    set dev [get_hw_devices]
    set want [regexp -inline {^xc7[a-z]\d+t} $part]
    if {[llength $dev] != 1 || ![string match "${want}*" [get_property PART $dev]]} {
        error "the cable shows '$dev', not one $want: not loading"
    }
    current_hw_device $dev
    set_property PROGRAM.FILE $work/${board}_flash/flash_reader.bit $dev
    program_hw_devices $dev
    close_hw_target -quiet
}
open_hw_target -quiet -jtag_mode on
puts "JTAG clock [get_property PARAM.FREQUENCY $cable] Hz"
run_state_hw_jtag IDLE
scan_ir_hw_jtag 6 -tdi 03 ;# USER2
scan_dr_hw_jtag 32 -tdi 00000000
run_state_hw_jtag IDLE
scan_ir_hw_jtag 6 -tdi 22 ;# USER3
set head [scan_dr_hw_jtag 16 -tdi 0000]
if {$head ne "7466"} { error "the reading design does not answer: $head" }

set f [open $file.part wb]
set bytes 16384
set zeros [string repeat 00 $bytes]
set start [clock seconds]
for {set at 0} {$at < 64 * 1024 * 1024} {incr at $bytes} {
    # The first bits of a scan come last in its hex string
    puts -nonewline $f [binary format h* [string reverse \
        [scan_dr_hw_jtag [expr {8 * $bytes}] -tdi $zeros]]]
}
close $f
file rename $file.part $file
puts "READ $file in [expr {[clock seconds] - $start}] s"
close_hw_target -quiet
disconnect_hw_server -quiet
