/*
 * test_api_bounds.c -- negative length and NULL-pointer boundary tests for
 * SIG_AlgorithmInstance.c (sig_keygen / sig_sign / sig_verify).
 *
 * Uses exact-sized malloc buffers for short keys and short signatures so
 * AddressSanitizer catches any out-of-bounds read immediately.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"

DRNG_ctx drng_algorithm;

static int g_fails = 0;

static void check_eq(const char *label, int got, int want)
{
    if (got != want) {
        printf("  [FAIL] %s: got %d, want %d\n", label, got, want);
        g_fails++;
    }
}

int main(void)
{
    uint8_t seed[64];
    unsigned long long pk_cap = sig_get_pk_len_bytes();
    unsigned long long sk_cap = sig_get_sk_len_bytes();
    unsigned long long sn_cap = sig_get_sn_len_bytes();
    unsigned long long pk_len = 0, sk_len = 0, sn_len = 0;
    unsigned char *pk = (unsigned char *)malloc((size_t)pk_cap);
    unsigned char *sk = (unsigned char *)malloc((size_t)sk_cap);
    unsigned char *sn = (unsigned char *)malloc((size_t)sn_cap);
    unsigned char msg[32];
    size_t i;

    static const size_t pk_bad_lens[] = {0,
                                         1,
                                         SEEDBYTES - 1,
                                         SEEDBYTES,
                                         CRYPTO_PUBLICKEYBYTES - 1,
                                         CRYPTO_PUBLICKEYBYTES + 1};
    static const size_t sk_bad_lens[] = {0, 1, SEEDBYTES,
                                         CRYPTO_SECRETKEYBYTES - 1,
                                         CRYPTO_SECRETKEYBYTES + 1};
    static const size_t sn_bad_lens[] = {0, 1, 31};

    if (!pk || !sk || !sn) {
        printf("test_api_bounds: OOM\n");
        return 2;
    }

    for (i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x42u + i);
    }
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(0xA0u + i);
    }
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    printf("=== SHUTTLE-%d test_api_bounds ===\n", (int)LAMBDA);

    /* KeyGen NULL pointer checks (must reject with -2 before touching
     * DRBG). */
    {
        DRNG_ctx snap = drng_algorithm;
        check_eq("sig_keygen(pk=NULL)",
                 sig_keygen(NULL, &pk_len, sk, &sk_len), -2);
        check_eq("sig_keygen(pk_len=NULL)",
                 sig_keygen(pk, NULL, sk, &sk_len), -2);
        check_eq("sig_keygen(sk=NULL)",
                 sig_keygen(pk, &pk_len, NULL, &sk_len), -2);
        check_eq("sig_keygen(sk_len=NULL)",
                 sig_keygen(pk, &pk_len, sk, NULL), -2);
        check_eq("sig_keygen NULL left DRBG untouched",
                 memcmp(&snap, &drng_algorithm, sizeof(snap)), 0);
    }

    /* Valid baseline keypair and signature. */
    check_eq("sig_keygen valid", sig_keygen(pk, &pk_len, sk, &sk_len), 0);
    check_eq("sig_sign valid",
             sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len), 0);
    check_eq("sig_verify valid",
             sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg)), 0);

    /* Empty message with NULL pointer must succeed. */
    {
        unsigned long long sn0_len = 0;
        check_eq("sig_sign(m=NULL, m_len=0)",
                 sig_sign(sk, sk_len, NULL, 0, sn, &sn0_len), 0);
        check_eq("sig_verify(m=NULL, m_len=0)",
                 sig_verify(pk, pk_len, sn, sn0_len, NULL, 0), 0);
        /* Restore signature over msg. */
        check_eq("sig_sign restore",
                 sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len), 0);
    }

    /* Short and oversized pk buffers in exact-size heap allocations. */
    for (i = 0; i < sizeof(pk_bad_lens) / sizeof(pk_bad_lens[0]); i++) {
        size_t len = pk_bad_lens[i];
        unsigned char *short_pk = len ? (unsigned char *)malloc(len)
                                      : (unsigned char *)malloc(1u);
        size_t copy_len = (len < (size_t)pk_len) ? len : (size_t)pk_len;
        if (!short_pk) {
            return 2;
        }
        memset(short_pk, 0, len ? len : 1u);
        if (copy_len > 0) {
            memcpy(short_pk, pk, copy_len);
        }
        check_eq("sig_verify bad pk_len",
                 sig_verify(short_pk, (unsigned long long)len, sn, sn_len,
                            msg, sizeof(msg)),
                 -1);
        free(short_pk);
    }

    /* Verify NULL pointer checks -> -1. */
    check_eq("sig_verify(pk=NULL)",
             sig_verify(NULL, pk_len, sn, sn_len, msg, sizeof(msg)), -1);
    check_eq("sig_verify(sn=NULL)",
             sig_verify(pk, pk_len, NULL, sn_len, msg, sizeof(msg)), -1);
    check_eq("sig_verify(m=NULL, m_len>0)",
             sig_verify(pk, pk_len, sn, sn_len, NULL, sizeof(msg)), -1);

    /* Verify bad signature lengths -> -2 (exact-size heap allocations). */
    for (i = 0; i < sizeof(sn_bad_lens) / sizeof(sn_bad_lens[0]); i++) {
        size_t len = sn_bad_lens[i];
        unsigned char *short_sn = len ? (unsigned char *)malloc(len)
                                      : (unsigned char *)malloc(1u);
        if (!short_sn) {
            return 2;
        }
        if (len > 0) {
            memcpy(short_sn, sn, len);
        }
        check_eq("sig_verify short sn_len",
                 sig_verify(pk, pk_len, short_sn, (unsigned long long)len,
                            msg, sizeof(msg)),
                 -2);
        free(short_sn);
    }
    {
        size_t len_m1 = (size_t)sn_len - 1u;
        size_t len_p1 = (size_t)sn_len + 1u;
        unsigned char *sn_m1 = (unsigned char *)malloc(len_m1);
        unsigned char *sn_p1 = (unsigned char *)malloc(len_p1);
        if (!sn_m1 || !sn_p1) {
            return 2;
        }
        memcpy(sn_m1, sn, len_m1);
        memset(sn_p1, 0, len_p1);
        memcpy(sn_p1, sn, (size_t)sn_len);
        check_eq("sig_verify sn_len - 1",
                 sig_verify(pk, pk_len, sn_m1, (unsigned long long)len_m1,
                            msg, sizeof(msg)),
                 -2);
        check_eq("sig_verify sn_len + 1",
                 sig_verify(pk, pk_len, sn_p1, (unsigned long long)len_p1,
                            msg, sizeof(msg)),
                 -2);
        free(sn_m1);
        free(sn_p1);
    }

    /* Short and oversized sk buffers + NULL pointers in sig_sign -> -2. */
    {
        DRNG_ctx snap = drng_algorithm;
        for (i = 0; i < sizeof(sk_bad_lens) / sizeof(sk_bad_lens[0]);
             i++) {
            size_t len = sk_bad_lens[i];
            unsigned char *short_sk = len ? (unsigned char *)malloc(len)
                                          : (unsigned char *)malloc(1u);
            size_t copy_len =
                (len < (size_t)sk_len) ? len : (size_t)sk_len;
            unsigned long long out_len = 0;
            if (!short_sk) {
                return 2;
            }
            memset(short_sk, 0, len ? len : 1u);
            if (copy_len > 0) {
                memcpy(short_sk, sk, copy_len);
            }
            check_eq("sig_sign bad sk_len",
                     sig_sign(short_sk, (unsigned long long)len, msg,
                              sizeof(msg), sn, &out_len),
                     -2);
            free(short_sk);
        }
        check_eq("sig_sign(sk=NULL)",
                 sig_sign(NULL, sk_len, msg, sizeof(msg), sn, &sn_len),
                 -2);
        check_eq("sig_sign(sn=NULL)",
                 sig_sign(sk, sk_len, msg, sizeof(msg), NULL, &sn_len),
                 -2);
        check_eq("sig_sign(sn_len=NULL)",
                 sig_sign(sk, sk_len, msg, sizeof(msg), sn, NULL), -2);
        check_eq("sig_sign(m=NULL, m_len>0)",
                 sig_sign(sk, sk_len, NULL, sizeof(msg), sn, &sn_len), -2);
        check_eq("sig_sign bad inputs left DRBG untouched",
                 memcmp(&snap, &drng_algorithm, sizeof(snap)), 0);
    }

    free(pk);
    free(sk);
    free(sn);

    if (g_fails != 0) {
        printf("test_api_bounds: FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("test_api_bounds: PASS\n");
    return 0;
}
