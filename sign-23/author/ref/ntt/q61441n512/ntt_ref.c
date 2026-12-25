/*
 * ntt_ref.c -- portable SCALAR reference implementation of the complete
 * n=512 negacyclic NTT / INTT over Z_q[x]/(x^512+1), q=61441, 16-bit
 * Montgomery.
 *
 * COMPLETE NTT: q-1 = 2^12*3*5, so 2n=1024 | q-1; x^512+1 splits into 512
 * linear factors, hence 9 butterfly levels and POINTWISE
 * (coefficient-wise) pointmul (no basemul).  This is the correctness
 * oracle for ntt.S and the scalar baseline in the speed benchmark; it
 * mirrors gen_ntt.py exactly.
 *
 * q > 2^15 ("valley"): coefficients live in [0,q) and are handled
 * UNSIGNED.
 *
 * The scalar transform leaves outputs in standard bit-reversed order,
 * which is NOT the AVX2 storage permutation; the two agree on the
 * end-to-end results the test harness checks (round-trip + convolution).
 */
#include "ntt_ref.h"

#include "ct.h"

#define NTT_LOGN 9 /* log2(NTT_N): one butterfly level per bit */
#if (1 << NTT_LOGN) != NTT_N
#    error "NTT_LOGN does not match NTT_N"
#endif

/* SHUTTLE namespacing: the bare `R` macro is renamed per config so two
 * configs' ntt_ref.c never collide if ever pulled into one TU.  The public
 * functions/externs are aliased to s512_* by ntt_ref.h. */
#define S512_R 65536u
#define R S512_R

/* @@AUTOGEN:ntt_ref_consts@@ BEGIN */
/* Precomputed scalar NTT constants (tools/gen_ntt_ref_consts.py):
 * smallest primitive (2*512)-th root w = 21 mod 61441. */
static const uint32_t RINV = 57600u;
static const uint16_t NINVTOMONT = 32632u;
const uint16_t ntt_ref_R2 = 57073u;
static const uint16_t ZMONT[NTT_N] = {
    4095u,  14181u, 25886u, 23161u, 8883u,  58174u, 45755u, 2034u,  33888u,
    16483u, 51006u, 53887u, 47044u, 18741u, 57710u, 15752u, 39445u, 16867u,
    32990u, 12518u, 38303u, 15793u, 52658u, 10140u, 44427u, 23812u, 29719u,
    10733u, 14136u, 45037u, 32329u, 48804u, 13734u, 21094u, 3636u,  60664u,
    21285u, 46703u, 25847u, 205u,   24802u, 42048u, 54801u, 47449u, 56637u,
    45840u, 61216u, 61337u, 61399u, 13088u, 20845u, 28750u, 34883u, 1924u,
    12134u, 34008u, 44079u, 26928u, 26889u, 55847u, 39848u, 8315u,  45095u,
    5825u,  1453u,  32894u, 43949u, 11849u, 38126u, 53395u, 39566u, 17196u,
    41822u, 7589u,  48436u, 6277u,  46295u, 26860u, 9599u,  16452u, 25549u,
    37478u, 13206u, 36415u, 37462u, 2843u,  56059u, 27004u, 5321u,  50520u,
    25969u, 29480u, 5871u,  57601u, 57278u, 45044u, 38902u, 28085u, 8447u,
    33123u, 2151u,  23113u, 16433u, 54837u, 30616u, 47193u, 13098u, 43738u,
    46563u, 42822u, 49208u, 49506u, 3451u,  51021u, 17824u, 13427u, 11267u,
    5754u,  6526u,  31962u, 33915u, 60733u, 33217u, 9073u,  2676u,  43836u,
    32355u, 2667u,  24106u, 48280u, 49141u, 14795u, 46620u, 33837u, 25307u,
    36820u, 14445u, 18965u, 6240u,  47941u, 40787u, 31687u, 13536u, 3799u,
    7442u,  3986u,  48514u, 52189u, 56789u, 21880u, 58921u, 47988u, 54069u,
    56122u, 19146u, 2296u,  28435u, 15874u, 2777u,  18214u, 35476u, 24863u,
    6010u,  25989u, 47653u, 13288u, 31942u, 28964u, 1184u,  49427u, 20928u,
    35069u, 31871u, 1351u,  23657u, 15577u, 42919u, 57795u, 37936u, 21904u,
    23153u, 49751u, 5727u,  5924u,  23483u, 17135u, 61377u, 52127u, 842u,
    41896u, 41452u, 49744u, 26363u, 6178u,  27594u, 2924u,  40173u, 15292u,
    60803u, 26193u, 11202u, 28935u, 40249u, 3312u,  17683u, 48588u, 55171u,
    5294u,  23406u, 169u,   48392u, 22914u, 54554u, 24943u, 22737u, 50651u,
    11803u, 37678u, 24303u, 36629u, 8589u,  26908u, 7347u,  18961u, 13743u,
    35844u, 38667u, 45726u, 26976u, 55068u, 58356u, 36804u, 46077u, 45055u,
    764u,   57425u, 12989u, 22115u, 12055u, 20591u, 47307u, 12855u, 57377u,
    22971u, 53467u, 18433u, 51680u, 25253u, 26352u, 56418u, 25739u, 7528u,
    12737u, 39202u, 14243u, 8768u,  24554u, 52037u, 52078u, 56294u, 2220u,
    54275u, 39240u, 42714u, 35797u, 38938u, 26629u, 25689u, 4868u,  24915u,
    44531u, 23587u, 29612u, 47002u, 16939u, 17114u, 5630u,  24448u, 61321u,
    28617u, 11352u, 8524u,  9689u,  41070u, 51092u, 24162u, 3058u,  41828u,
    42650u, 12887u, 14915u, 45124u, 16898u, 59148u, 51259u, 4305u,  29314u,
    22834u, 44883u, 13373u, 21998u, 41025u, 56716u, 59257u, 60559u, 29084u,
    7658u,  50781u, 56692u, 40404u, 9050u,  38317u, 4044u,  12519u, 11700u,
    5408u,  38075u, 51733u, 25380u, 60884u, 30513u, 14923u, 1314u,  3065u,
    1913u,  15357u, 32153u, 53911u, 18088u, 36487u, 34100u, 8935u,  50580u,
    11091u, 17256u, 38287u, 45001u, 49746u, 31562u, 27423u, 49410u, 59703u,
    9860u,  14115u, 50300u, 16423u, 53821u, 4670u,  409u,   42242u, 35459u,
    24309u, 18209u, 36816u, 54505u, 19732u, 45171u, 55286u, 37888u, 45639u,
    28526u, 7997u,  29294u, 58324u, 56208u, 39088u, 50312u, 56570u, 11030u,
    26944u, 5658u,  36203u, 52284u, 59393u, 14164u, 56792u, 36364u, 46573u,
    21706u, 6210u,  56196u, 60382u, 3604u,  56007u, 14698u, 30824u, 48905u,
    3490u,  57405u, 34726u, 39919u, 35928u, 57581u, 29619u, 8158u,  23705u,
    57794u, 51017u, 38492u, 18338u, 33400u, 22265u, 35738u, 51472u, 25190u,
    29393u, 8521u,  24692u, 29511u, 11183u, 33420u, 48216u, 44166u, 26149u,
    58317u, 13848u, 7704u,  30595u, 3328u,  54241u, 17657u, 33284u, 56372u,
    55275u, 24864u, 54911u, 9401u,  60598u, 54881u, 28371u, 5269u,  19912u,
    41125u, 46316u, 59364u, 29897u, 56126u, 274u,   58826u, 1522u,  1615u,
    52630u, 60097u, 50170u, 17682u, 19642u, 10318u, 127u,   654u,   6856u,
    26505u, 61404u, 44900u, 13927u, 48043u, 58525u, 50919u, 54666u, 46496u,
    8111u,  2697u,  37292u, 52653u, 49733u, 61439u, 3549u,  33176u, 51107u,
    39696u, 32275u, 47390u, 19174u, 2099u,  53946u, 18835u, 31917u, 57487u,
    12099u, 31405u, 29535u, 42839u, 15432u, 13274u, 38631u, 13527u, 50490u,
    58097u, 35592u, 46002u, 24540u, 16044u, 38546u, 27005u, 34328u, 7391u,
    2324u,  10391u, 24191u, 37538u, 52304u, 16869u, 18447u, 40783u, 38785u,
    423u,   17399u, 48991u, 35206u, 21713u, 24509u, 53339u, 61246u,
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
