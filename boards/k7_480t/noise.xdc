# Keeps the ring oscillators in one place, by themselves: the measurements of
# docs/noise.md hold for this placement.
create_pblock noise
add_cells_to_pblock noise [get_cells -hierarchical -filter {NAME =~ *u_rings}]
resize_pblock noise -add {SLICE_X0Y0:SLICE_X23Y24}
set_property EXCLUDE_PLACEMENT true [get_pblocks noise]

# The rings are asynchronous by nature
set_false_path -to [get_pins -hierarchical -filter {NAME =~ *u_rings/meta_q_reg*/D}]
