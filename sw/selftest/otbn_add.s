/* OTBN test: dmem[64] = dmem[0] + dmem[32]; dmem[96] = random number.
   256-bit numbers. */
.section .text.start
.globl main
main:
  li       x2, 0
  li       x3, 1
  bn.lid   x2, 0(x0)
  bn.lid   x3, 32(x0)
  bn.add   w2, w0, w1
  li       x4, 2
  bn.sid   x4, 64(x0)
  bn.wsrr  w3, RND
  li       x5, 3
  bn.sid   x5, 96(x0)
  ecall
