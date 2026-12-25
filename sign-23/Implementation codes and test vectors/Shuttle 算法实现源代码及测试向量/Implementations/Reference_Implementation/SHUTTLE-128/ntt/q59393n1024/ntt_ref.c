/*
 * ntt_ref.c -- portable SCALAR reference implementation of the complete
 * n=1024 negacyclic NTT / INTT over Z_q[x]/(x^1024+1), q=59393, 16-bit
 * Montgomery.
 *
 * COMPLETE NTT: q-1 = 2^11*29, so 2n=2048 | q-1; x^1024+1 splits into 1024
 * linear factors, hence 10 butterfly levels and POINTWISE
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

#define NTT_LOGN 10 /* log2(NTT_N): one butterfly level per bit */
#if (1 << NTT_LOGN) != NTT_N
#    error "NTT_LOGN does not match NTT_N"
#endif

/* SHUTTLE namespacing: the bare `R` macro is renamed per config so two
 * configs' ntt_ref.c never collide if ever pulled into one TU.  The public
 * functions/externs are aliased to s1024_* by ntt_ref.h. */
#define S1024_R 65536u
#define R S1024_R

/* @@AUTOGEN:ntt_ref_consts@@ BEGIN */
/* Precomputed scalar NTT constants (tools/gen_ntt_ref_consts.py):
 * smallest primitive (2*1024)-th root w = 3 mod 59393. */
static const uint32_t RINV = 53824u;
static const uint16_t NINVTOMONT = 36794u;
const uint16_t ntt_ref_R2 = 21894u;
static const uint16_t ZMONT[NTT_N] = {
    6143u,  21740u, 48181u, 44552u, 5143u,  5139u,  43509u, 32562u, 57932u,
    15955u, 25484u, 55536u, 55395u, 57523u, 16482u, 19772u, 15086u, 54327u,
    38172u, 3890u,  56080u, 6829u,  5428u,  54712u, 51696u, 22427u, 4902u,
    9275u,  40119u, 49338u, 22561u, 55179u, 18666u, 50802u, 35892u, 23057u,
    37420u, 30843u, 15653u, 56672u, 47712u, 56544u, 30002u, 28027u, 48608u,
    43385u, 47017u, 22140u, 8578u,  14946u, 45303u, 11385u, 31604u, 47851u,
    16039u, 39204u, 9765u,  7390u,  12362u, 1266u,  54284u, 22865u, 19844u,
    49808u, 35769u, 33547u, 25995u, 32719u, 7999u,  41148u, 19791u, 2661u,
    36045u, 30289u, 9229u,  55034u, 20828u, 25281u, 43142u, 9780u,  30508u,
    22054u, 45604u, 42693u, 1245u,  22747u, 36701u, 53533u, 43426u, 27086u,
    30409u, 34843u, 50376u, 14768u, 15365u, 29084u, 58653u, 57799u, 53560u,
    3006u,  41351u, 8972u,  8836u,  24812u, 37322u, 16506u, 14720u, 4419u,
    36071u, 37729u, 50688u, 44655u, 35087u, 2863u,  30411u, 39984u, 12881u,
    58406u, 46876u, 45754u, 42511u, 21102u, 35637u, 50599u, 36896u, 49940u,
    7028u,  10002u, 22439u, 38543u, 42116u, 45132u, 832u,   508u,   20042u,
    24230u, 445u,   45102u, 44842u, 43941u, 32520u, 26709u, 28396u, 57314u,
    34106u, 5405u,  3496u,  18125u, 28612u, 18612u, 23917u, 36590u, 29866u,
    34797u, 40704u, 38559u, 42417u, 17047u, 45651u, 15024u, 27121u, 16845u,
    56388u, 26434u, 1977u,  3777u,  20640u, 17171u, 4127u,  6803u,  54442u,
    13253u, 17310u, 9998u,  7225u,  11550u, 41495u, 22766u, 46570u, 31290u,
    6025u,  15386u, 51906u, 27695u, 18856u, 4660u,  51034u, 43153u, 1922u,
    10882u, 3753u,  55117u, 46425u, 44622u, 26840u, 36947u, 53989u, 6980u,
    58853u, 37362u, 9388u,  18296u, 34833u, 3279u,  24064u, 28399u, 49708u,
    20071u, 36035u, 4584u,  11558u, 13339u, 41452u, 1324u,  3131u,  484u,
    13319u, 55818u, 28016u, 30812u, 41732u, 8348u,  56705u, 39477u, 58846u,
    49065u, 2671u,  5914u,  23423u, 14016u, 3000u,  49803u, 53432u, 30340u,
    4460u,  1581u,  11494u, 27006u, 7611u,  53475u, 50576u, 53724u, 28178u,
    31482u, 33680u, 38839u, 55197u, 23708u, 57990u, 46258u, 35733u, 402u,
    18926u, 6416u,  34731u, 38053u, 55287u, 17481u, 17878u, 44610u, 46287u,
    46251u, 35223u, 55486u, 46244u, 24809u, 51177u, 24680u, 23411u, 42563u,
    29552u, 59162u, 16988u, 13799u, 46583u, 35010u, 29576u, 2068u,  48852u,
    17264u, 49513u, 23664u, 44118u, 24082u, 4713u,  28291u, 24870u, 21467u,
    49208u, 41467u, 26063u, 29334u, 39815u, 40015u, 22091u, 34904u, 13657u,
    33752u, 32446u, 14671u, 21721u, 34107u, 7402u,  21081u, 17809u, 15728u,
    51369u, 43072u, 46864u, 14908u, 25565u, 55871u, 28492u, 7117u,  51865u,
    11394u, 13412u, 27606u, 417u,   32521u, 24956u, 4958u,  55776u, 56899u,
    12598u, 13974u, 59333u, 23949u, 27440u, 35029u, 23668u, 20162u, 9273u,
    49350u, 31920u, 28627u, 37000u, 20307u, 54078u, 27879u, 11205u, 26544u,
    33344u, 6653u,  34476u, 6202u,  36109u, 16622u, 37633u, 14126u, 19499u,
    24184u, 52733u, 45047u, 6896u,  27054u, 15801u, 21355u, 20131u, 45129u,
    38933u, 29768u, 13694u, 39771u, 27674u, 42596u, 40441u, 45537u, 18818u,
    25767u, 36127u, 3498u,  56536u, 50510u, 6133u,  55428u, 26241u, 11739u,
    23768u, 39640u, 35099u, 33709u, 3859u,  30625u, 23772u, 49922u, 22686u,
    49830u, 7488u,  4572u,  2199u,  39891u, 4005u,  49560u, 47220u, 39111u,
    55108u, 2809u,  17992u, 40682u, 9989u,  48645u, 31464u, 44339u, 19936u,
    48722u, 37074u, 32345u, 31222u, 16208u, 9978u,  50066u, 25395u, 34637u,
    54501u, 16430u, 6517u,  32819u, 32348u, 334u,   17793u, 33993u, 7581u,
    35753u, 37143u, 1834u,  14834u, 491u,   37004u, 30589u, 5632u,  44557u,
    17097u, 26715u, 3379u,  44038u, 54225u, 19688u, 51403u, 11683u, 50918u,
    41940u, 43555u, 32019u, 17298u, 38545u, 33777u, 20909u, 2074u,  45240u,
    3988u,  35558u, 10757u, 3427u,  54533u, 39293u, 25099u, 45878u, 16532u,
    29511u, 38397u, 18019u, 31621u, 2460u,  27350u, 41256u, 44629u, 1265u,
    16710u, 11916u, 28179u, 4356u,  1085u,  27218u, 14572u, 39736u, 19230u,
    15739u, 35201u, 58328u, 54470u, 25834u, 24039u, 53226u, 32628u, 7358u,
    27000u, 32476u, 5744u,  35488u, 40140u, 14229u, 44053u, 5482u,  9106u,
    6131u,  39433u, 8372u,  16030u, 45766u, 6155u,  52586u, 21629u, 35193u,
    46766u, 571u,   24632u, 3618u,  51548u, 57744u, 15614u, 45512u, 18429u,
    5827u,  25757u, 14870u, 15429u, 15417u, 11741u, 38293u, 55010u, 47865u,
    17059u, 47822u, 47399u, 53783u, 49446u, 59316u, 45258u, 44195u, 55123u,
    11670u, 49454u, 20487u, 16284u, 45350u, 36302u, 7888u,  14706u, 27825u,
    1571u,  29228u, 8290u,  46751u, 55998u, 33620u, 48283u, 9778u,  52867u,
    33136u, 46959u, 51230u, 24350u, 50846u, 30613u, 24688u, 27038u, 11369u,
    22265u, 7027u,  25734u, 44838u, 17123u, 34155u, 35419u, 24767u, 48117u,
    58219u, 29295u, 22170u, 37086u, 3798u,  44066u, 9202u,  139u,   30638u,
    47914u, 41248u, 18592u, 38764u, 23997u, 4658u,  59373u, 7983u,  48742u,
    31474u, 27687u, 46316u, 3091u,  16450u, 10640u, 29340u, 32131u, 6769u,
    18026u, 9293u,  3735u,  8848u,  50710u, 41813u, 11492u, 21865u, 31834u,
    45136u, 32342u, 44304u, 46095u, 27859u, 57173u, 54611u, 41894u, 9018u,
    5267u,  26916u, 26508u, 15043u, 52573u, 49518u, 44160u, 13257u, 48820u,
    53794u, 33278u, 15179u, 45868u, 8589u,  31840u, 1166u,  38643u, 56432u,
    21842u, 18476u, 8747u,  3913u,  47518u, 33011u, 51295u, 31034u, 21084u,
    30006u, 7924u,  56236u, 7562u,  16610u, 2496u,  1524u,  733u,   13297u,
    1335u,  16520u, 15740u, 13037u, 38167u, 20734u, 25795u, 53156u, 42925u,
    16215u, 10488u, 54375u, 26443u, 55836u, 12358u, 50377u, 30205u, 44998u,
    3326u,  56284u, 8465u,  51141u, 18167u, 45072u, 21970u, 50535u, 50378u,
    19909u, 5931u,  11331u, 2527u,  51513u, 12381u, 20409u, 44540u, 39759u,
    51930u, 29994u, 21675u, 34650u, 5699u,  8905u,  20924u, 34477u, 18075u,
    46158u, 36932u, 23692u, 56568u, 13980u, 34316u, 10673u, 5766u,  32646u,
    11259u, 46565u, 20489u, 15080u, 21127u, 51448u, 43181u, 20940u, 57773u,
    52693u, 28164u, 54888u, 45106u, 9837u,  12799u, 25804u, 30338u, 820u,
    48712u, 13752u, 34674u, 40017u, 5570u,  3972u,  9393u,  1452u,  39957u,
    48668u, 24655u, 33043u, 6410u,  25044u, 51329u, 59038u, 57752u, 28409u,
    8013u,  17742u, 10876u, 42048u, 9000u,  30623u, 41510u, 31627u, 13380u,
    4743u,  34482u, 21625u, 22833u, 41639u, 32942u, 42386u, 25141u, 35053u,
    41647u, 57124u, 46805u, 11731u, 55184u, 19988u, 47806u, 1206u,  56778u,
    19248u, 44800u, 54766u, 47075u, 52443u, 53634u, 15044u, 20075u, 19967u,
    46276u, 47672u, 19946u, 15034u, 34745u, 14647u, 10840u, 8903u,  29263u,
    58700u, 50964u, 41397u, 20963u, 45637u, 29335u, 6204u,  27770u, 51792u,
    29753u, 11599u, 13568u, 12853u, 14139u, 25480u, 15217u, 5008u,  28838u,
    5615u,  18796u, 28609u, 659u,   1259u,  6880u,  45319u, 40971u, 41863u,
    37945u, 44013u, 5770u,  42928u, 22206u, 3850u,  53427u, 47184u, 35321u,
    10430u, 21806u, 44724u, 17302u, 48827u, 26083u, 21351u, 36809u, 34182u,
    40236u, 23425u, 1251u,  38170u, 15475u, 14874u, 48542u, 51911u, 37794u,
    41922u, 59213u, 12454u, 22927u, 45694u, 11611u, 1093u,  27819u, 29264u,
    36367u, 26488u, 51607u, 1528u,  43448u, 24244u, 33615u, 20239u, 40639u,
    19959u, 44035u, 18606u, 48934u, 49866u, 53506u, 42378u, 58497u, 13159u,
    39413u, 16355u, 20688u, 21769u, 47403u, 4672u,  1000u,  16601u, 57406u,
    29911u, 41082u, 527u,   23629u, 9002u,  2537u,  17825u, 56454u, 17908u,
    48988u, 10494u, 50822u, 32744u, 18399u, 47498u, 19330u, 35217u, 11911u,
    134u,   45904u, 41734u, 11577u, 32482u, 11923u, 30980u, 8665u,  30704u,
    22464u, 13716u, 6597u,  887u,   12015u, 29894u, 22874u, 57940u, 46538u,
    8427u,  53976u, 3260u,  29967u, 27149u, 34999u, 14231u, 415u,   27380u,
    51829u, 37642u, 34273u, 48624u, 29934u, 31412u, 16792u, 44518u, 44717u,
    49290u, 19551u, 39064u, 37651u, 1002u,  53379u, 42586u, 22743u, 47866u,
    52036u, 5502u,  44502u, 1473u,  51619u, 32374u, 16896u, 14885u, 51291u,
    20752u, 10137u, 13328u, 43889u, 59064u, 35423u, 35049u, 33968u, 7034u,
    11879u, 36664u, 51894u, 56242u, 41938u, 3334u,  6222u,  16934u, 11964u,
    47281u, 32271u, 10281u, 44813u, 58486u, 15904u, 18848u, 49596u, 29140u,
    55798u, 54057u, 35470u, 7380u,  22657u, 4982u,  15101u, 3795u,  50130u,
    35748u, 25144u, 13068u, 3255u,  22261u, 43716u, 422u,   57690u, 47217u,
    46210u, 56198u, 44624u, 18109u, 12724u, 40892u, 38491u, 22074u, 21607u,
    38035u, 17232u, 47071u, 1634u,  42687u, 13373u, 16446u, 27318u, 18393u,
    58906u, 25116u, 48090u, 18512u, 18465u, 38972u, 5494u,  46186u, 21512u,
    1713u,  14503u, 10854u, 35858u, 54446u, 46842u, 17750u,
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
