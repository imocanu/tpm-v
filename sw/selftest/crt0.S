/* Boot ROM entry. Ibex starts at the ROM base + 0x80; the vector table is
   below it and sends every trap to the failure handler. */
  .section .vectors, "ax"
  .option push
  .option norvc
  .rept 32
  j trap
  .endr
  .option pop

  .section .init, "ax"
  .globl _start
_start:
  la   sp, _stack_top
  la   t0, _vectors
  ori  t0, t0, 1
  csrw mtvec, t0
  csrsi 0x7c0, 1          /* instruction cache on */
  la   a0, _data_start
  la   a1, _data_end
  la   a2, _data_load
1: bgeu a0, a1, 2f
  lw   t0, 0(a2)
  sw   t0, 0(a0)
  addi a0, a0, 4
  addi a2, a2, 4
  j    1b
2: la  a0, _bss_start
  la   a1, _bss_end
3: bgeu a0, a1, 4f
  sw   zero, 0(a0)
  addi a0, a0, 4
  j    3b
4: call main
5: wfi
  j    5b

trap:
  csrr a0, mcause
  call fail
  j    5b
