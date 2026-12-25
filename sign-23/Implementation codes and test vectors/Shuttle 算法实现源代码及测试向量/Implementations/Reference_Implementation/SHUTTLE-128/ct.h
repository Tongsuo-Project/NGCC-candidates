#ifndef SHUTTLE_CT_H
#define SHUTTLE_CT_H

/*
 * Value barriers for constant-time selects.
 *
 * A select written as mask arithmetic, m = 0 - bit; r = (m & a) | (~m & b),
 * is branch-free only as long as the compiler cannot prove that m is either
 * 0 or all-ones.  Once it knows that, it may turn the expression back into
 * `bit ? a : b` and then lower it to a conditional jump (gcc does this at
 * -O2/-O3/-Os for some selects, clang for some masked table scans).  The
 * barrier returns its argument unchanged but hides its value from the
 * optimizer, so the masked arithmetic is emitted as written.
 *
 * With GCC-compatible compilers the barrier is an empty asm statement that
 * claims to modify its register operand: zero instructions, and accepted
 * under -std=c99 -Wpedantic because `__asm__` is a reserved identifier.
 * Other compilers get a volatile round trip, which is ISO C.
 */

#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t ct_barrier_u32(uint32_t x)
{
    __asm__("" : "+r"(x));
    return x;
}
static inline uint64_t ct_barrier_u64(uint64_t x)
{
    __asm__("" : "+r"(x));
    return x;
}
#else
static inline uint32_t ct_barrier_u32(uint32_t x)
{
    volatile uint32_t v = x;
    return v;
}
static inline uint64_t ct_barrier_u64(uint64_t x)
{
    volatile uint64_t v = x;
    return v;
}
#endif

/* All-ones iff bit (0 or 1) is set, hidden from the optimizer. */
static inline uint32_t ct_mask_u32(uint32_t bit)
{
    return ct_barrier_u32((uint32_t)0u - (bit & 1u));
}

/* bit ? a : b without a branch (bit must be 0 or 1). */
static inline int32_t ct_select_i32(uint32_t bit, int32_t a, int32_t b)
{
    uint32_t m = ct_mask_u32(bit);
    return (int32_t)((m & (uint32_t)a) | (~m & (uint32_t)b));
}

/* x - q if x >= q, else x, for 0 <= x < 2^31 and 0 < q < 2^31. */
static inline uint32_t ct_csub_u32(uint32_t x, uint32_t q)
{
    uint32_t d = x - q;
    uint32_t m = ct_barrier_u32((uint32_t)0u - (d >> 31)); /* x < q */
    return d + (m & q);
}

#endif /* SHUTTLE_CT_H */
