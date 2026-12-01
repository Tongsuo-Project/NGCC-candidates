/*
 * BiT-512 packed-domain AVX2 incomplete NTT, q=25601 and N=1024.
 * Modifications Copyright (c) 2026 Hang Zhang.
 *
 * The 32-bit Montgomery butterfly and the 64-coefficient in-register
 * shuffle schedule are adapted from HAETAE v2, Copyright (c) 2023 Team
 * HAETAE, under the MIT license.  BiT adds the N=1024 outer layers and uses
 * independently generated primitive-1024 roots.
 */

#define Q %ymm0

#include "ntt_roots.inc"

.section .rodata
.p2align 5
normal_inverse_scale:
    .long 8388280,-8520
tomont_inverse_scale:
    .long 1429362969,7449

.text

.macro shuffle8 r0,r1,r2,r3
    vperm2i128 $0x20, %ymm\r1, %ymm\r0, %ymm\r2
    vperm2i128 $0x31, %ymm\r1, %ymm\r0, %ymm\r3
.endm

.macro shuffle4 r0,r1,r2,r3
    vpunpcklqdq %ymm\r1, %ymm\r0, %ymm\r2
    vpunpckhqdq %ymm\r1, %ymm\r0, %ymm\r3
.endm

.macro shuffle2 r0,r1,r2,r3
    vmovsldup %ymm\r1, %ymm\r2
    vpblendd $0xAA, %ymm\r2, %ymm\r0, %ymm\r2
    vpsrlq $32, %ymm\r0, %ymm\r0
    vpblendd $0xAA, %ymm\r1, %ymm\r0, %ymm\r3
.endm

/* Montgomery multiplication of h by the root in zl/zh, followed by CT. */
.macro CT l,h,zl0=1,zl1=1,zh0=2,zh1=2
    vpmuldq %ymm\zl0, %ymm\h, %ymm13
    vmovshdup %ymm\h, %ymm12
    vpmuldq %ymm\zl1, %ymm12, %ymm14

    vpmuldq %ymm\zh0, %ymm\h, %ymm\h
    vpmuldq %ymm\zh1, %ymm12, %ymm12
    vpmuldq Q, %ymm13, %ymm13
    vpmuldq Q, %ymm14, %ymm14

    vmovshdup %ymm\h, %ymm\h
    vpblendd $0xAA, %ymm12, %ymm\h, %ymm\h
    vpsubd %ymm\h, %ymm\l, %ymm12
    vpaddd %ymm\h, %ymm\l, %ymm\l

    vmovshdup %ymm13, %ymm13
    vpblendd $0xAA, %ymm14, %ymm13, %ymm13
    vpaddd %ymm13, %ymm12, %ymm\h
    vpsubd %ymm13, %ymm\l, %ymm\l
.endm

/* GS with diff=l-h; inverse roots are negated because the butterfly forms
 * h-l internally before Montgomery multiplication. */
.macro GS l,h,zl0=1,zl1=1,zh0=2,zh1=2
    vpsubd %ymm\l, %ymm\h, %ymm12
    vpaddd %ymm\h, %ymm\l, %ymm\l

    vpmuldq %ymm\zl0, %ymm12, %ymm13
    vmovshdup %ymm12, %ymm\h
    vpmuldq %ymm\zl1, %ymm\h, %ymm14
    vpmuldq %ymm\zh0, %ymm12, %ymm12
    vpmuldq %ymm\zh1, %ymm\h, %ymm\h
    vpmuldq Q, %ymm13, %ymm13
    vpmuldq Q, %ymm14, %ymm14
    vpsubd %ymm13, %ymm12, %ymm12
    vpsubd %ymm14, %ymm\h, %ymm\h
    vmovshdup %ymm12, %ymm12
    vpblendd $0xAA, %ymm\h, %ymm12, %ymm\h
.endm

.macro LOAD_ROOT_PTR off
    vmovdqa \off(%r8), %ymm1
    vmovdqa \off+32(%r8), %ymm2
.endm

.macro ROOT_ODD
    vpsrlq $32, %ymm1, %ymm10
    vmovshdup %ymm2, %ymm15
.endm

.macro ROOT_ODD_INV
    vpsrlq $32, %ymm1, %ymm3
    vmovshdup %ymm2, %ymm15
.endm

/* Fused t=256 and t=128 layers inside one 512-coefficient half. */
.macro FWD_TOP2 off,root256,root128a,root128b
    vpbroadcastd fwd_global_roots+\root256(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\root256+4(%rip), %ymm2

    vmovdqa    0+32*\off(%rdi), %ymm4
    vmovdqa  256+32*\off(%rdi), %ymm5
    vmovdqa  512+32*\off(%rdi), %ymm6
    vmovdqa  768+32*\off(%rdi), %ymm7
    vmovdqa 1024+32*\off(%rdi), %ymm8
    vmovdqa 1280+32*\off(%rdi), %ymm9
    vmovdqa 1536+32*\off(%rdi), %ymm10
    vmovdqa 1792+32*\off(%rdi), %ymm11

    CT 4,8
    CT 5,9
    CT 6,10
    CT 7,11

    vpbroadcastd fwd_global_roots+\root128a(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\root128a+4(%rip), %ymm2
    CT 4,6
    CT 5,7
    vpbroadcastd fwd_global_roots+\root128b(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\root128b+4(%rip), %ymm2
    CT 8,10
    CT 9,11

    vmovdqa %ymm4,    0+32*\off(%rdi)
    vmovdqa %ymm5,  256+32*\off(%rdi)
    vmovdqa %ymm6,  512+32*\off(%rdi)
    vmovdqa %ymm7,  768+32*\off(%rdi)
    vmovdqa %ymm8, 1024+32*\off(%rdi)
    vmovdqa %ymm9, 1280+32*\off(%rdi)
    vmovdqa %ymm10,1536+32*\off(%rdi)
    vmovdqa %ymm11,1792+32*\off(%rdi)
.endm

/* t=64, processing the four independent 128-coefficient regions together. */
.macro FWD_T64 off,rootbase
    vmovdqa    0+32*\off(%rdi), %ymm4
    vmovdqa  256+32*\off(%rdi), %ymm8
    vmovdqa  512+32*\off(%rdi), %ymm5
    vmovdqa  768+32*\off(%rdi), %ymm9
    vmovdqa 1024+32*\off(%rdi), %ymm6
    vmovdqa 1280+32*\off(%rdi), %ymm10
    vmovdqa 1536+32*\off(%rdi), %ymm7
    vmovdqa 1792+32*\off(%rdi), %ymm11

    vpbroadcastd fwd_global_roots+\rootbase(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\rootbase+4(%rip), %ymm2
    CT 4,8
    vpbroadcastd fwd_global_roots+\rootbase+8(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\rootbase+12(%rip), %ymm2
    CT 5,9
    vpbroadcastd fwd_global_roots+\rootbase+16(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\rootbase+20(%rip), %ymm2
    CT 6,10
    vpbroadcastd fwd_global_roots+\rootbase+24(%rip), %ymm1
    vpbroadcastd fwd_global_roots+\rootbase+28(%rip), %ymm2
    CT 7,11

    vmovdqa %ymm4,    0+32*\off(%rdi)
    vmovdqa %ymm8,  256+32*\off(%rdi)
    vmovdqa %ymm5,  512+32*\off(%rdi)
    vmovdqa %ymm9,  768+32*\off(%rdi)
    vmovdqa %ymm6, 1024+32*\off(%rdi)
    vmovdqa %ymm10,1280+32*\off(%rdi)
    vmovdqa %ymm7, 1536+32*\off(%rdi)
    vmovdqa %ymm11,1792+32*\off(%rdi)
.endm

/* BiT-512 outer layer, t=512. */
.macro FWD_T512 off
    vpbroadcastd fwd_global_roots+0(%rip), %ymm1
    vpbroadcastd fwd_global_roots+4(%rip), %ymm2
    vmovdqa 0+32*\off(%rdi), %ymm4
    vmovdqa 2048+32*\off(%rdi), %ymm5
    CT 4,5
    vmovdqa %ymm4, 0+32*\off(%rdi)
    vmovdqa %ymm5, 2048+32*\off(%rdi)
.endm

.macro FWD_BLOCK
    vmovdqa   0(%rdi), %ymm4
    vmovdqa  32(%rdi), %ymm5
    vmovdqa  64(%rdi), %ymm6
    vmovdqa  96(%rdi), %ymm7
    vmovdqa 128(%rdi), %ymm8
    vmovdqa 160(%rdi), %ymm9
    vmovdqa 192(%rdi), %ymm10
    vmovdqa 224(%rdi), %ymm11

    LOAD_ROOT_PTR 0
    CT 4,8
    CT 5,9
    CT 6,10
    CT 7,11
    shuffle8 4,8,3,8
    shuffle8 5,9,4,9
    shuffle8 6,10,5,10
    shuffle8 7,11,6,11

    LOAD_ROOT_PTR 64
    CT 3,5
    CT 8,10
    CT 4,6
    CT 9,11
    shuffle4 3,5,7,5
    shuffle4 8,10,3,10
    shuffle4 4,6,8,6
    shuffle4 9,11,4,11

    LOAD_ROOT_PTR 128
    CT 7,8
    CT 5,6
    CT 3,4
    CT 10,11
    shuffle2 7,8,9,8
    shuffle2 5,6,7,6
    shuffle2 3,4,5,4
    shuffle2 10,11,3,11

    LOAD_ROOT_PTR 192
    ROOT_ODD
    CT 9,5,1,10,2,15
    CT 8,4,1,10,2,15
    CT 7,3,1,10,2,15
    CT 6,11,1,10,2,15

    LOAD_ROOT_PTR 256
    ROOT_ODD
    CT 9,7,1,10,2,15
    CT 8,6,1,10,2,15
    LOAD_ROOT_PTR 320
    ROOT_ODD
    CT 5,3,1,10,2,15
    CT 4,11,1,10,2,15

    vmovdqa %ymm9,   0(%rdi)
    vmovdqa %ymm8,  32(%rdi)
    vmovdqa %ymm7,  64(%rdi)
    vmovdqa %ymm6,  96(%rdi)
    vmovdqa %ymm5, 128(%rdi)
    vmovdqa %ymm4, 160(%rdi)
    vmovdqa %ymm3, 192(%rdi)
    vmovdqa %ymm11,224(%rdi)
.endm

.p2align 5
.global ntt_fwd_asm
.type ntt_fwd_asm,@function
ntt_fwd_asm:
    leaq qdata(%rip), %rax
    vmovdqa 0(%rax), Q
    movl $64, %ecx
.Lfwd_t512_loop:
    FWD_T512 0
    addq $32, %rdi
    decl %ecx
    jne .Lfwd_t512_loop
    subq $2048, %rdi
    movl $8, %ecx
.Lfwd_top2_loop:
    FWD_TOP2 0,8,24,32
    addq $32, %rdi
    decl %ecx
    jne .Lfwd_top2_loop
    subq $256, %rdi
    addq $2048, %rdi
    movl $8, %ecx
.Lfwd_top2_hi_loop:
    FWD_TOP2 0,16,40,48
    addq $32, %rdi
    decl %ecx
    jne .Lfwd_top2_hi_loop
    subq $2304, %rdi
    movl $8, %ecx
.Lfwd_t64_loop:
    FWD_T64 0,56
    addq $32, %rdi
    decl %ecx
    jne .Lfwd_t64_loop
    subq $256, %rdi
    addq $2048, %rdi
    movl $8, %ecx
.Lfwd_t64_hi_loop:
    FWD_T64 0,88
    addq $32, %rdi
    decl %ecx
    jne .Lfwd_t64_hi_loop
    subq $2304, %rdi
    leaq fwd_block_roots(%rip), %r8
    movl $16, %ecx
.Lfwd_block_loop:
    FWD_BLOCK
    addq $256, %rdi
    addq $384, %r8
    decl %ecx
    jne .Lfwd_block_loop
    vzeroupper
    ret
.size ntt_fwd_asm,.-ntt_fwd_asm

.macro INV_BLOCK
    vmovdqa   0(%rdi), %ymm4
    vmovdqa  32(%rdi), %ymm5
    vmovdqa  64(%rdi), %ymm6
    vmovdqa  96(%rdi), %ymm7
    vmovdqa 128(%rdi), %ymm8
    vmovdqa 160(%rdi), %ymm9
    vmovdqa 192(%rdi), %ymm10
    vmovdqa 224(%rdi), %ymm11

    LOAD_ROOT_PTR 256
    ROOT_ODD_INV
    GS 4,6,1,3,2,15
    GS 5,7,1,3,2,15
    LOAD_ROOT_PTR 320
    ROOT_ODD_INV
    GS 8,10,1,3,2,15
    GS 9,11,1,3,2,15

    LOAD_ROOT_PTR 192
    ROOT_ODD_INV
    GS 4,8,1,3,2,15
    GS 5,9,1,3,2,15
    GS 6,10,1,3,2,15
    GS 7,11,1,3,2,15

    shuffle2 4,5,3,5
    shuffle2 6,7,4,7
    shuffle2 8,9,6,9
    shuffle2 10,11,8,11
    LOAD_ROOT_PTR 128
    GS 3,5
    GS 4,7
    GS 6,9
    GS 8,11

    shuffle4 3,4,10,4
    shuffle4 6,8,3,8
    shuffle4 5,7,6,7
    shuffle4 9,11,5,11
    LOAD_ROOT_PTR 64
    GS 10,4
    GS 3,8
    GS 6,7
    GS 5,11

    shuffle8 10,3,9,3
    shuffle8 6,5,10,5
    shuffle8 4,8,6,8
    shuffle8 7,11,4,11
    LOAD_ROOT_PTR 0
    GS 9,3
    GS 10,5
    GS 6,8
    GS 4,11

    vmovdqa %ymm9,   0(%rdi)
    vmovdqa %ymm10, 32(%rdi)
    vmovdqa %ymm6,  64(%rdi)
    vmovdqa %ymm4,  96(%rdi)
    vmovdqa %ymm3, 128(%rdi)
    vmovdqa %ymm5, 160(%rdi)
    vmovdqa %ymm8, 192(%rdi)
    vmovdqa %ymm11,224(%rdi)
.endm

.macro INV_T64 off,rootbase
    vmovdqa    0+32*\off(%rdi), %ymm4
    vmovdqa  256+32*\off(%rdi), %ymm8
    vmovdqa  512+32*\off(%rdi), %ymm5
    vmovdqa  768+32*\off(%rdi), %ymm9
    vmovdqa 1024+32*\off(%rdi), %ymm6
    vmovdqa 1280+32*\off(%rdi), %ymm10
    vmovdqa 1536+32*\off(%rdi), %ymm7
    vmovdqa 1792+32*\off(%rdi), %ymm11

    vpbroadcastd inv_global_roots+\rootbase(%rip), %ymm1
    vpbroadcastd inv_global_roots+\rootbase+4(%rip), %ymm2
    GS 4,8
    vpbroadcastd inv_global_roots+\rootbase+8(%rip), %ymm1
    vpbroadcastd inv_global_roots+\rootbase+12(%rip), %ymm2
    GS 5,9
    vpbroadcastd inv_global_roots+\rootbase+16(%rip), %ymm1
    vpbroadcastd inv_global_roots+\rootbase+20(%rip), %ymm2
    GS 6,10
    vpbroadcastd inv_global_roots+\rootbase+24(%rip), %ymm1
    vpbroadcastd inv_global_roots+\rootbase+28(%rip), %ymm2
    GS 7,11

    vmovdqa %ymm4,    0+32*\off(%rdi)
    vmovdqa %ymm8,  256+32*\off(%rdi)
    vmovdqa %ymm5,  512+32*\off(%rdi)
    vmovdqa %ymm9,  768+32*\off(%rdi)
    vmovdqa %ymm6, 1024+32*\off(%rdi)
    vmovdqa %ymm10,1280+32*\off(%rdi)
    vmovdqa %ymm7, 1536+32*\off(%rdi)
    vmovdqa %ymm11,1792+32*\off(%rdi)
.endm

/* One-vector Montgomery multiply using only ymm12..ymm15 as temporaries.
 * This lets the inverse scale all eight live vectors before any store. */
.macro SCALE1 a
    vpmuldq %ymm1, %ymm\a, %ymm12
    vmovshdup %ymm\a, %ymm13
    vpmuldq %ymm1, %ymm13, %ymm14
    vpmuldq %ymm2, %ymm\a, %ymm15
    vpmuldq %ymm2, %ymm13, %ymm13
    vpmuldq Q, %ymm12, %ymm12
    vpmuldq Q, %ymm14, %ymm14
    vpsubd %ymm12, %ymm15, %ymm15
    vpsubd %ymm14, %ymm13, %ymm13
    vmovshdup %ymm15, %ymm\a
    vpblendd $0xAA, %ymm13, %ymm\a, %ymm\a
.endm

/* The final two inverse layers are kept separate from scaling so all eight
 * live vectors survive; scaling then streams over the completed array. */
.macro INV_TOP2 off,root256,root128a,root128b
    vmovdqa    0+32*\off(%rdi), %ymm4
    vmovdqa  256+32*\off(%rdi), %ymm5
    vmovdqa  512+32*\off(%rdi), %ymm6
    vmovdqa  768+32*\off(%rdi), %ymm7
    vmovdqa 1024+32*\off(%rdi), %ymm8
    vmovdqa 1280+32*\off(%rdi), %ymm9
    vmovdqa 1536+32*\off(%rdi), %ymm10
    vmovdqa 1792+32*\off(%rdi), %ymm11
    vpbroadcastd inv_global_roots+\root128a(%rip), %ymm1
    vpbroadcastd inv_global_roots+\root128a+4(%rip), %ymm2
    GS 4,6
    GS 5,7
    vpbroadcastd inv_global_roots+\root128b(%rip), %ymm1
    vpbroadcastd inv_global_roots+\root128b+4(%rip), %ymm2
    GS 8,10
    GS 9,11
    vpbroadcastd inv_global_roots+\root256(%rip), %ymm1
    vpbroadcastd inv_global_roots+\root256+4(%rip), %ymm2
    GS 4,8
    GS 5,9
    GS 6,10
    GS 7,11
    vmovdqa %ymm4,    0+32*\off(%rdi)
    vmovdqa %ymm5,  256+32*\off(%rdi)
    vmovdqa %ymm6,  512+32*\off(%rdi)
    vmovdqa %ymm7,  768+32*\off(%rdi)
    vmovdqa %ymm8, 1024+32*\off(%rdi)
    vmovdqa %ymm9, 1280+32*\off(%rdi)
    vmovdqa %ymm10,1536+32*\off(%rdi)
    vmovdqa %ymm11,1792+32*\off(%rdi)
.endm

/* Final inverse t=512 layer followed immediately by normalization. */
.macro INV_T512_SCALE off
    vmovdqa 0+32*\off(%rdi), %ymm4
    vmovdqa 2048+32*\off(%rdi), %ymm5
    vpbroadcastd inv_global_roots+0(%rip), %ymm1
    vpbroadcastd inv_global_roots+4(%rip), %ymm2
    GS 4,5
    vpbroadcastd 0(%rdx), %ymm1
    vpbroadcastd 4(%rdx), %ymm2
    SCALE1 4
    SCALE1 5
    vmovdqa %ymm4, 0+32*\off(%rdi)
    vmovdqa %ymm5, 2048+32*\off(%rdi)
.endm

.p2align 5
.global ntt_inv_asm
.type ntt_inv_asm,@function
ntt_inv_asm:
    leaq normal_inverse_scale(%rip), %rdx
    jmp .Linv_common
.size ntt_inv_asm,.-ntt_inv_asm

.p2align 5
.global ntt_inv_tomont_asm
.type ntt_inv_tomont_asm,@function
ntt_inv_tomont_asm:
    leaq tomont_inverse_scale(%rip), %rdx
.Linv_common:
    leaq qdata(%rip), %rax
    vmovdqa 0(%rax), Q
    leaq inv_block_roots(%rip), %r8
    movl $16, %ecx
.Linv_block_loop:
    INV_BLOCK
    addq $256, %rdi
    addq $384, %r8
    decl %ecx
    jne .Linv_block_loop
    subq $4096, %rdi
    movl $8, %ecx
.Linv_t64_loop:
    INV_T64 0,56
    addq $32, %rdi
    decl %ecx
    jne .Linv_t64_loop
    subq $256, %rdi
    addq $2048, %rdi
    movl $8, %ecx
.Linv_t64_hi_loop:
    INV_T64 0,88
    addq $32, %rdi
    decl %ecx
    jne .Linv_t64_hi_loop
    subq $2304, %rdi
    movl $8, %ecx
.Linv_top2_loop:
    INV_TOP2 0,8,24,32
    addq $32, %rdi
    decl %ecx
    jne .Linv_top2_loop
    subq $256, %rdi
    addq $2048, %rdi
    movl $8, %ecx
.Linv_top2_hi_loop:
    INV_TOP2 0,16,40,48
    addq $32, %rdi
    decl %ecx
    jne .Linv_top2_hi_loop
    subq $2304, %rdi
    movl $64, %ecx
.Linv_t512_scale_loop:
    INV_T512_SCALE 0
    addq $32, %rdi
    decl %ecx
    jne .Linv_t512_scale_loop
    vzeroupper
    ret
.size ntt_inv_tomont_asm,.-ntt_inv_tomont_asm

/* Natural NTT order to the sixteen independent packed 64-coefficient blocks. */
.macro PACK_BLOCK base
    vmovdqa \base+  0(%rdi), %ymm4
    vmovdqa \base+ 32(%rdi), %ymm5
    vmovdqa \base+ 64(%rdi), %ymm6
    vmovdqa \base+ 96(%rdi), %ymm7
    vmovdqa \base+128(%rdi), %ymm8
    vmovdqa \base+160(%rdi), %ymm9
    vmovdqa \base+192(%rdi), %ymm10
    vmovdqa \base+224(%rdi), %ymm11
    shuffle8 4,8,3,8
    shuffle8 5,9,4,9
    shuffle8 6,10,5,10
    shuffle8 7,11,6,11
    shuffle4 3,5,7,5
    shuffle4 8,10,3,10
    shuffle4 4,6,8,6
    shuffle4 9,11,4,11
    shuffle2 7,8,9,8
    shuffle2 5,6,7,6
    shuffle2 3,4,5,4
    shuffle2 10,11,3,11
    vmovdqa %ymm9, \base+  0(%rdi)
    vmovdqa %ymm8, \base+ 32(%rdi)
    vmovdqa %ymm7, \base+ 64(%rdi)
    vmovdqa %ymm6, \base+ 96(%rdi)
    vmovdqa %ymm5, \base+128(%rdi)
    vmovdqa %ymm4, \base+160(%rdi)
    vmovdqa %ymm3, \base+192(%rdi)
    vmovdqa %ymm11,\base+224(%rdi)
.endm

.p2align 5
.global ntt_pack_asm
.type ntt_pack_asm,@function
ntt_pack_asm:
    PACK_BLOCK    0
    PACK_BLOCK  256
    PACK_BLOCK  512
    PACK_BLOCK  768
    PACK_BLOCK 1024
    PACK_BLOCK 1280
    PACK_BLOCK 1536
    PACK_BLOCK 1792
    PACK_BLOCK 2048
    PACK_BLOCK 2304
    PACK_BLOCK 2560
    PACK_BLOCK 2816
    PACK_BLOCK 3072
    PACK_BLOCK 3328
    PACK_BLOCK 3584
    PACK_BLOCK 3840
    vzeroupper
    ret
.size ntt_pack_asm,.-ntt_pack_asm

.section .note.GNU-stack,"",@progbits
