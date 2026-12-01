/* Copyright (c) 2026 Hang Zhang. */

/*
 * BiT-512 AVX2 quadratic pointwise arithmetic, q=25601 and N=1024.
 *
 * Each adjacent packed vector pair represents eight polynomials a0+a1*X.
 * The generated root vector supplies X^2=zeta independently in every lane.
 */

#define Q     %ymm0
#define QINV  %ymm1

.extern packed_basemul_roots

.text

/* Montgomery-multiply eight int32 lanes in x by the generated root.  ymm2
 * holds root*q^-1 and ymm3 holds root.  The output may be centered. */
.macro MONTMUL_ROOT x,out
    vpmuldq %ymm2, %ymm\x, %ymm8
    vpsrlq $32, %ymm\x, %ymm9
    vpsrlq $32, %ymm2, %ymm10
    vpmuldq %ymm10, %ymm9, %ymm10
    vpmuldq %ymm3, %ymm\x, %ymm11
    vpsrlq $32, %ymm3, %ymm12
    vpmuldq %ymm12, %ymm9, %ymm12
    vpmuldq Q, %ymm8, %ymm8
    vpmuldq Q, %ymm10, %ymm10
    vpsubq %ymm8, %ymm11, %ymm11
    vpsubq %ymm10, %ymm12, %ymm12
    vpsrlq $32, %ymm11, %ymm11
    vpblendd $0xAA, %ymm12, %ymm11, %ymm\out
.endm

/* Reduce even- and odd-lane 64-bit products to one eight-lane int32 vector. */
.macro MONT_REDUCE_PAIR even,odd,out,tmp0,tmp1
    vpmuldq QINV, %ymm\even, %ymm\tmp0
    vpmuldq QINV, %ymm\odd, %ymm\tmp1
    vpmuldq Q, %ymm\tmp0, %ymm\tmp0
    vpmuldq Q, %ymm\tmp1, %ymm\tmp1
    vpsubq %ymm\tmp0, %ymm\even, %ymm\even
    vpsubq %ymm\tmp1, %ymm\odd, %ymm\odd
    vpsrlq $32, %ymm\even, %ymm\even
    vpblendd $0xAA, %ymm\odd, %ymm\even, %ymm\out
.endm

/*
 * Compute eight products modulo X^2-zeta:
 *
 *   c0 = a0*b0 + zeta*a1*b1
 *   c1 = a0*b1 + a1*b0
 *
 * Inputs occupy two packed vectors at aoff/boff.  Results are returned in
 * ymm12 (c0) and ymm13 (c1).  The two summands are accumulated before their
 * common Montgomery reduction.
 */
.macro QUADRATIC_PRODUCT aoff,boff
    vmovdqa \aoff(%rsi), %ymm4
    vmovdqa \aoff+32(%rsi), %ymm5
    vmovdqa \boff(%rdx), %ymm6
    vmovdqa \boff+32(%rdx), %ymm7

    MONTMUL_ROOT 7,13

    vpmuldq %ymm6, %ymm4, %ymm8
    vpmuldq %ymm13, %ymm5, %ymm9
    vpaddq %ymm9, %ymm8, %ymm8
    vpsrlq $32, %ymm4, %ymm14
    vpsrlq $32, %ymm6, %ymm15
    vpmuldq %ymm15, %ymm14, %ymm9
    vpsrlq $32, %ymm5, %ymm14
    vpsrlq $32, %ymm13, %ymm15
    vpmuldq %ymm15, %ymm14, %ymm12
    vpaddq %ymm12, %ymm9, %ymm9

    vpmuldq %ymm7, %ymm4, %ymm10
    vpmuldq %ymm6, %ymm5, %ymm12
    vpaddq %ymm12, %ymm10, %ymm10
    vpsrlq $32, %ymm4, %ymm14
    vpsrlq $32, %ymm7, %ymm15
    vpmuldq %ymm15, %ymm14, %ymm11
    vpsrlq $32, %ymm5, %ymm14
    vpsrlq $32, %ymm6, %ymm15
    vpmuldq %ymm15, %ymm14, %ymm12
    vpaddq %ymm12, %ymm11, %ymm11

    MONT_REDUCE_PAIR 8,9,12,14,15
    MONT_REDUCE_PAIR 10,11,13,14,15
.endm

.p2align 5
.global ntt_basemul_asm
.type ntt_basemul_asm,@function
ntt_basemul_asm:
    leaq qdata(%rip), %rax
    vmovdqa 0(%rax), Q
    vmovdqa 32(%rax), QINV
    leaq packed_basemul_roots(%rip), %r10
    movl $64, %r8d
.p2align 4
.Lbasemul_loop:
    vmovdqa 0(%r10), %ymm2
    vmovdqa 32(%r10), %ymm3
    QUADRATIC_PRODUCT 0,0
    vmovdqa %ymm12, 0(%rdi)
    vmovdqa %ymm13, 32(%rdi)
    addq $64, %rdi
    addq $64, %rsi
    addq $64, %rdx
    addq $64, %r10
    decl %r8d
    jne .Lbasemul_loop
    vzeroupper
    ret
.size ntt_basemul_asm,.-ntt_basemul_asm

/* Three quadratic products share the same generated root.  Each product is
 * reduced once; the three raw-domain representatives are then accumulated in
 * int32 lanes, whose proven magnitude is below 3q. */
.p2align 5
.global ntt_dot3_asm
.type ntt_dot3_asm,@function
ntt_dot3_asm:
    leaq qdata(%rip), %rax
    vmovdqa 0(%rax), Q
    vmovdqa 32(%rax), QINV
    leaq packed_basemul_roots(%rip), %r10
    movl $64, %r8d
.p2align 4
.Ldot3_loop:
    vmovdqa 0(%r10), %ymm2
    vmovdqa 32(%r10), %ymm3
    QUADRATIC_PRODUCT 0,0
    vmovdqa %ymm12, 0(%rdi)
    vmovdqa %ymm13, 32(%rdi)

    QUADRATIC_PRODUCT 4096,4096
    vpaddd 0(%rdi), %ymm12, %ymm12
    vpaddd 32(%rdi), %ymm13, %ymm13
    vmovdqa %ymm12, 0(%rdi)
    vmovdqa %ymm13, 32(%rdi)

    QUADRATIC_PRODUCT 8192,8192
    vpaddd 0(%rdi), %ymm12, %ymm12
    vpaddd 32(%rdi), %ymm13, %ymm13
    vmovdqa %ymm12, 0(%rdi)
    vmovdqa %ymm13, 32(%rdi)

    addq $64, %rdi
    addq $64, %rsi
    addq $64, %rdx
    addq $64, %r10
    decl %r8d
    jne .Ldot3_loop
    vzeroupper
    ret
.size ntt_dot3_asm,.-ntt_dot3_asm

/* Montgomery multiplication by centered R^2=-661 converts x/R back to x. */
.macro LIFT2 a,b
    vpmuldq %ymm1, %ymm\a, %ymm12
    vpmuldq %ymm1, %ymm\b, %ymm13
    vmovshdup %ymm\a, %ymm8
    vmovshdup %ymm\b, %ymm9
    vpmuldq %ymm1, %ymm8, %ymm14
    vpmuldq %ymm1, %ymm9, %ymm15
    vpmuldq %ymm2, %ymm\a, %ymm\a
    vpmuldq %ymm2, %ymm\b, %ymm\b
    vpmuldq %ymm2, %ymm8, %ymm8
    vpmuldq %ymm2, %ymm9, %ymm9
    vpmuldq Q, %ymm12, %ymm12
    vpmuldq Q, %ymm13, %ymm13
    vpmuldq Q, %ymm14, %ymm14
    vpmuldq Q, %ymm15, %ymm15
    vpsubd %ymm12, %ymm\a, %ymm\a
    vpsubd %ymm13, %ymm\b, %ymm\b
    vpsubd %ymm14, %ymm8, %ymm8
    vpsubd %ymm15, %ymm9, %ymm9
    vmovshdup %ymm\a, %ymm\a
    vmovshdup %ymm\b, %ymm\b
    vpblendd $0xAA, %ymm8, %ymm\a, %ymm\a
    vpblendd $0xAA, %ymm9, %ymm\b, %ymm\b
.endm

.p2align 5
.global ntt_montgomery_lift_asm
.type ntt_montgomery_lift_asm,@function
ntt_montgomery_lift_asm:
    leaq qdata(%rip), %rax
    vmovdqa 0(%rax), Q
    vmovdqa 64(%rax), %ymm1
    vmovdqa 96(%rax), %ymm2
    movl $64, %r8d
.p2align 4
.Llift_loop:
    vmovdqa 0(%rdi), %ymm4
    vmovdqa 32(%rdi), %ymm5
    LIFT2 4,5
    vmovdqa %ymm4, 0(%rdi)
    vmovdqa %ymm5, 32(%rdi)
    addq $64, %rdi
    decl %r8d
    jne .Llift_loop
    vzeroupper
    ret
.size ntt_montgomery_lift_asm,.-ntt_montgomery_lift_asm

.section .note.GNU-stack,"",@progbits
