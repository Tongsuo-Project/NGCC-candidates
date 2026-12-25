/*
 * test_sm3xof.c -- differential test comparing sm3xof against drng.c.
 *
 * Verifies that sm3xof_init / sm3xof_squeeze produces identical output
 * bytes and identical internal (V, C, ctr) state to drng.c's
 * init_random_number / get_random_number(..., out_len * 8) across:
 *   - every seed length in 0..140 bytes (covering all SM3 55/56/64-byte
 *     padding boundaries in Hash_df) plus 256, 512, and 600 bytes;
 *   - multi-call chunk schedules with zero, sub-block, exact-block, and
 *     multi-block squeeze lengths, plus randomized schedules.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "sm3xof.h"

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;

static uint32_t next_u32(void)
{
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return (uint32_t)(x >> 32);
}

static void fill_rand(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        buf[i] = (uint8_t)(next_u32() & 0xFFu);
    }
}

static int states_equal(const sm3xof_ctx *sx, const DRNG_ctx *dr)
{
    return memcmp(sx->V, dr->V, SM3XOF_SEEDLEN) == 0 &&
           memcmp(sx->C, dr->C, SM3XOF_SEEDLEN) == 0 &&
           memcmp(sx->ctr, dr->reseed_counter, SM3XOF_SEEDLEN) == 0;
}

static int run_schedule(size_t seed_len, const size_t *chunks,
                        size_t nchunks)
{
    uint8_t seed[640];
    uint8_t out_sx[2048];
    uint8_t out_dr[2048];
    sm3xof_ctx sx;
    DRNG_ctx dr;
    size_t i;

    fill_rand(seed, seed_len);
    sm3xof_init(&sx, seed_len ? seed : NULL, seed_len);
    if (init_random_number(&dr, seed, (unsigned long long)seed_len) != 0) {
        printf("  [FAIL] drng init failed at seed_len=%zu\n", seed_len);
        return 0;
    }
    if (!states_equal(&sx, &dr)) {
        printf("  [FAIL] init state mismatch at seed_len=%zu\n", seed_len);
        return 0;
    }

    for (i = 0; i < nchunks; i++) {
        size_t len = chunks[i];
        memset(out_sx, 0xA5, len ? len : 1u);
        memset(out_dr, 0x5A, len ? len : 1u);

        sm3xof_squeeze(&sx, out_sx, len);
        if (get_random_number(&dr, out_dr, (unsigned long long)len * 8u) !=
            0) {
            printf("  [FAIL] drng generate failed at len=%zu\n", len);
            return 0;
        }
        if (len > 0 && memcmp(out_sx, out_dr, len) != 0) {
            printf(
                "  [FAIL] output mismatch seed_len=%zu step=%zu len=%zu\n",
                seed_len, i, len);
            return 0;
        }
        if (!states_equal(&sx, &dr)) {
            printf(
                "  [FAIL] state mismatch seed_len=%zu step=%zu len=%zu\n",
                seed_len, i, len);
            return 0;
        }
    }
    return 1;
}

int main(void)
{
    static const size_t fixed_sched[] = {0,   1,   2,   7,   16,  31, 32,
                                         33,  55,  56,  63,  64,  65, 128,
                                         200, 392, 676, 756, 1044};
    static const size_t extra_seeds[] = {256, 512, 600};
    size_t slen;
    size_t r;
    int fails = 0;
    int cases = 0;

    printf("=== test_sm3xof (sm3xof vs drng.c) ===\n");

    for (slen = 0; slen <= 140u; slen++) {
        cases++;
        if (!run_schedule(slen, fixed_sched,
                          sizeof(fixed_sched) / sizeof(fixed_sched[0]))) {
            fails++;
        }
    }
    for (r = 0; r < sizeof(extra_seeds) / sizeof(extra_seeds[0]); r++) {
        cases++;
        if (!run_schedule(extra_seeds[r], fixed_sched,
                          sizeof(fixed_sched) / sizeof(fixed_sched[0]))) {
            fails++;
        }
    }

    /* Randomized seed lengths and chunk schedules. */
    for (r = 0; r < 64u; r++) {
        size_t chunks[12];
        size_t c;
        size_t s = (size_t)(next_u32() % 601u);
        for (c = 0; c < 12u; c++) {
            chunks[c] = (size_t)(next_u32() % 1025u);
        }
        cases++;
        if (!run_schedule(s, chunks, 12u)) {
            fails++;
        }
    }

    if (fails != 0) {
        printf("test_sm3xof: FAIL (%d/%d failed)\n", fails, cases);
        return 1;
    }
    printf("  [PASS] %d seed/chunk schedules match drng.c byte-for-byte\n",
           cases);
    printf("test_sm3xof: PASS\n");
    return 0;
}
