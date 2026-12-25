/*
 * ntt_ref.c -- portable SCALAR reference implementation of the complete
 * n=256 negacyclic NTT / INTT over Z_q[x]/(x^256+1), q=15361, 16-bit
 * Montgomery.
 *
 * COMPLETE NTT: q-1 = 2^10*3*5, so 2n=512 | q-1; x^256+1 splits into 256
 * linear factors, hence 8 butterfly levels and POINTWISE
 * (coefficient-wise) pointmul. This is the correctness oracle for ntt.S
 * and the scalar baseline in the speed benchmark; it mirrors gen_ntt.py
 * exactly.
 *
 * The oracle keeps coefficients in unsigned [0,q) for simplicity; the AVX
 * assembly uses a SIGNED centered representation, but the two agree mod q
 * (the harness reduces both before comparing).  The scalar transform
 * leaves outputs in standard bit-reversed order, NOT the AVX2 storage
 * permutation; they agree on the end-to-end results the harness checks
 * (round-trip + convolution + nttunpack).
 */
#include "ntt_ref.h"

#include "ct.h"

#define NTT_LOGN 8 /* log2(NTT_N): one butterfly level per bit */
#if (1 << NTT_LOGN) != NTT_N
#    error "NTT_LOGN does not match NTT_N"
#endif

/* SHUTTLE namespacing: the bare `R` macro is renamed per config so two
 * configs' ntt_ref.c never collide if ever pulled into one TU.  The public
 * functions/externs are aliased to s256_* by ntt_ref.h. */
#define S256_R 65536u
#define R S256_R

/* @@AUTOGEN:ntt_ref_consts@@ BEGIN */
/* Precomputed scalar NTT constants (tools/gen_ntt_ref_consts.py):
 * smallest primitive (2*256)-th root w = 98 mod 15361. */
static const uint32_t RINV = 3600u;
static const uint16_t NINVTOMONT = 3004u;
const uint16_t ntt_ref_R2 = 974u;
static const uint16_t ZMONT[NTT_N] = {
    4092u,  479u,   5637u,  2000u,  10501u, 8936u,  10558u, 4697u,  15217u,
    12326u, 9757u,  6056u,  4946u,  9731u,  10710u, 8754u,  8423u,  12289u,
    3934u,  3336u,  2339u,  3108u,  12941u, 13426u, 3938u,  3847u,  2204u,
    5063u,  13657u, 12729u, 10491u, 15339u, 9168u,  3776u,  3485u,  3580u,
    12806u, 20u,    9375u,  11019u, 2200u,  4552u,  13932u, 13298u, 9775u,
    675u,   5346u,  14748u, 177u,   11091u, 3048u,  5357u,  961u,   3720u,
    7957u,  6521u,  9814u,  1817u,  10704u, 307u,   5552u,  2662u,  11252u,
    8870u,  6130u,  7377u,  5584u,  6750u,  6639u,  14798u, 1071u,  10092u,
    14875u, 7038u,  4128u,  5078u,  5172u,  200u,   1584u,  2663u,  3466u,
    4993u,  9437u,  11259u, 5974u,  2809u,  14874u, 3070u,  1770u,  3383u,
    15119u, 7487u,  9610u,  6478u,  2765u,  3766u,  220u,   12744u, 13682u,
    4402u,  8658u,  7748u,  6679u,  4547u,  7425u,  2u,     8618u,  2638u,
    8029u,  358u,   6522u,  11372u, 10198u, 4790u,  10287u, 4639u,  12844u,
    12555u, 13414u, 887u,   13921u, 372u,   5404u,  14477u, 3377u,  5144u,
    14934u, 10735u, 1630u,  859u,   14791u, 11668u, 15272u, 151u,   5497u,
    14837u, 1249u,  9790u,  3804u,  9770u,  8517u,  1256u,  5032u,  13037u,
    11321u, 6164u,  1507u,  4347u,  14168u, 12725u, 8616u,  10063u, 1899u,
    8342u,  938u,   4622u,  1979u,  3201u,  14292u, 13205u, 7526u,  1384u,
    3588u,  12898u, 10747u, 1960u,  12451u, 4592u,  546u,   627u,   13568u,
    12880u, 5568u,  4706u,  1634u,  1370u,  1985u,  11648u, 6845u,  2712u,
    2012u,  11257u, 11736u, 9257u,  9390u,  9095u,  4444u,  14725u, 6461u,
    15100u, 12065u, 9044u,  1661u,  979u,   9597u,  977u,   5460u,  6270u,
    12792u, 5912u,  13816u, 13840u, 5158u,  6092u,  15304u, 4239u,  1622u,
    15198u, 1726u,  13123u, 3166u,  12751u, 1734u,  14145u, 13718u, 9001u,
    4489u,  8953u,  7006u,  11759u, 4759u,  5043u,  9833u,  404u,   6199u,
    4671u,  4429u,  1288u,  3629u,  6615u,  9380u,  137u,   5683u,  196u,
    15070u, 12748u, 3431u,  4362u,  9355u,  8464u,  939u,   8590u,  9661u,
    9153u,  14471u, 1510u,  8887u,  10121u, 12490u, 5734u,  7318u,  5534u,
    8365u,  12560u, 4237u,  7482u,
};
/* @@AUTOGEN:ntt_ref_consts@@ END */

/* x mod q for any 32-bit x, with neither a division nor a branch (the
 * transform runs on secret data).  With m = floor(2^32/q) the Barrett
 * quotient floor(x*m/2^32) is floor(x/q) or one less, so x - t*q lies in
 * [0, 2q) and a single masked subtraction finishes the reduction. */
#define NTT_BARRETT_M ((uint32_t)(((uint64_t)1 << 32) / NTT_Q))
static uint32_t modq32(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * NTT_BARRETT_M) >> 32);
    return ct_csub_u32(x - t * NTT_Q, NTT_Q); /* ct: no branch */
}

uint16_t ntt_ref_fqmul(uint16_t a, uint16_t b)
{
    return (uint16_t)modq32(modq32((uint32_t)a * b) * RINV);
}
/* Modular add/sub with masked corrections under a value barrier (ct.h):
 * written as ternaries, gcc -O3/-Os compiles them to secret-dependent
 * jumps. */
static uint16_t addm(uint16_t a, uint16_t b)
{
    uint32_t s = (uint32_t)a + b;
    return (uint16_t)ct_csub_u32(s, NTT_Q); /* ct: no branch */
}
static uint16_t subm(uint16_t a, uint16_t b)
{
    uint32_t d = (uint32_t)a - b;          /* negative iff a < b */
    uint32_t m = (uint32_t)0u - (d >> 31); /* ct: no branch */
    return (uint16_t)(d + (ct_barrier_u32(m) & NTT_Q)); /* ct: no branch */
}

void ntt_ref_init(void)
{
}

void ntt_ref(uint16_t r[NTT_N])
{
    int k = 1;
    /* len = 2^lg: a power-of-two stride lets the compiler count the
     * butterfly groups with a shift instead of a division. */
    for (int lg = NTT_LOGN - 1; lg >= 0; lg--) {
        const int len = 1 << lg;
        for (int s = 0; s < NTT_N; s += 2 * len) {
            uint16_t z = ZMONT[k++];
            for (int j = s; j < s + len; j++) {
                uint16_t t = ntt_ref_fqmul(z, r[j + len]);
                r[j + len] = subm(r[j], t);
                r[j] = addm(r[j], t);
            }
        }
    }
}
void invntt_tomont_ref(uint16_t r[NTT_N])
{
    int k = NTT_N - 1;
    for (int lg = 0; lg < NTT_LOGN; lg++) {
        const int len = 1 << lg;
        for (int s = 0; s < NTT_N; s += 2 * len) {
            uint16_t z = ZMONT[k--];
            for (int j = s; j < s + len; j++) {
                uint16_t t = r[j];
                r[j] = addm(t, r[j + len]);
                r[j + len] = ntt_ref_fqmul(z, subm(r[j + len], t));
            }
        }
    }
    for (int j = 0; j < NTT_N; j++)
        r[j] = ntt_ref_fqmul(r[j], NINVTOMONT);
}
void pointwise_ref(const uint16_t a[NTT_N], const uint16_t b[NTT_N],
                   uint16_t c[NTT_N])
{
    for (int i = 0; i < NTT_N; i++)
        c[i] = ntt_ref_fqmul(a[i], b[i]);
}
void polymul_schoolbook(const uint16_t a[NTT_N], const uint16_t b[NTT_N],
                        uint16_t c[NTT_N])
{
    for (int i = 0; i < NTT_N; i++)
        c[i] = 0;
    for (int i = 0; i < NTT_N; i++)
        for (int j = 0; j < NTT_N; j++) {
            uint16_t p = (uint16_t)modq32((uint32_t)a[i] * b[j]);
            int k = i + j;
            if (k < NTT_N)
                c[k] = addm(c[k], p);
            else
                c[k - NTT_N] = subm(c[k - NTT_N], p);
        }
}
