# Capture raw noise from the measuring design, over JTAG:
#   vivado -mode batch -source noise/capture.tcl -tclargs <board> <folder> <run> ...
# Runs:
#   load                              load the design first (never the flash)
#   <name>:free:<cycles>              rings always running
#   <name>:restart:<cycles>:<settle>  rings restarted before every sample
#   <name>:again:<words>              the last run once more, in blocks of <words>
# <cycles> of the 24 MHz clock pass before each sample. A run writes
# <folder>/<name>.hex: 65,536 samples of 64 rings, one per line, ring 0 lowest.

set root [file dirname [file dirname [file normalize [info script]]]]
set runs [lassign $argv board folder]
set board_dir $root/boards/$board
source $board_dir/board.tcl
set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
file mkdir $folder

open_hw_manager -quiet
connect_hw_server -quiet
set cable [get_hw_targets -quiet]
if {[llength $cable] != 1} { error "need exactly one JTAG cable, found [llength $cable]" }
current_hw_target $cable
if {[lindex $runs 0] eq "load"} {
    set runs [lrange $runs 1 end]
    open_hw_target -quiet
    set dev [get_hw_devices]
    set want [regexp -inline {^xc7[a-z]\d+t} $part]
    if {[llength $dev] != 1 || ![string match "${want}*" [get_property PART $dev]]} {
        error "the cable shows '$dev', not one $want: not loading"
    }
    current_hw_device $dev
    set_property PROGRAM.FILE $work/${board}_noise/noise.bit $dev
    program_hw_devices $dev
    refresh_hw_device -quiet $dev
    set sm [lindex [get_hw_sysmons -quiet -of_objects $dev] 0]
    refresh_hw_sysmon $sm
    puts "LOADED [get_property TEMPERATURE $sm] C, core [get_property VCCINT $sm] V"
    close_hw_target -quiet
}
open_hw_target -quiet -jtag_mode on
run_state_hw_jtag IDLE

proc command {value} {
    scan_ir_hw_jtag 6 -tdi 03 ;# USER2
    scan_dr_hw_jtag 64 -tdi $value
    run_state_hw_jtag IDLE
    scan_ir_hw_jtag 6 -tdi 22 ;# USER3
}
proc zeros {bits} { return [string repeat 0 [expr {$bits / 4}]] }

set words 65536
foreach run $runs {
    lassign [split $run :] name mode cycles settle
    set chunk [expr {$mode eq "again" ? $cycles : 512}]
    if {$settle eq ""} { set settle 0 }
    if {$mode ne "again"} {
    command [format %08x%08x [expr {0x80000000 | ($mode eq "restart" ? 0x40000000 : 0) | $settle}] $cycles]
    set ms [expr {$words * ($cycles + $settle + 3) / 24000}]
    after [expr {$ms + 50}]
    }
    for {set try 0} {1} {incr try} {
        command 0000000000000000 ;# reading starts at the first sample again
        set head [scan_dr_hw_jtag 64 -tdi [zeros 64]]
        if {[string match -nocase 6e6f697300000001 $head]} { break }
        if {$try > 20} { error "$name: not finished: $head" }
        after 200
    }
    set f [open $folder/$name.hex w]
    # The last bits of a scan come first in its hex string
    for {set i 0} {$i < $words} {incr i $chunk} {
        set data [scan_dr_hw_jtag [expr {64 * $chunk}] -tdi [zeros [expr {64 * $chunk}]]]
        for {set w [expr {$chunk - 1}]} {$w >= 0} {incr w -1} {
            puts $f [string range $data [expr {16 * $w}] [expr {16 * $w + 15}]]
        }
    }
    close $f
    puts "RUN $name: $ms ms"
}
close_hw_target -quiet
disconnect_hw_server -quiet
