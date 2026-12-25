/*
 * test_msg_len.c -- arbitrary message-length sign/verify and segmented
 * XOF tests for SHUTTLE.
 *
 * Verifies:
 *   1. xof256_init_parts matches one-shot xof256_init byte-for-byte
 *      across SM3 (64 B) and SHAKE256 (136 B) block boundaries up to
 *      8192 bytes, including empty/NULL segments.
 *   2. Sign and Verify succeed on message lengths 0 (both non-NULL and
 *      NULL pointer), 1, 8191, 8192, 8193, 65536, and 1000000 bytes.
 *   3. A 1-bit flip in the message (start, middle, end) is rejected (-1).
 *   4. A malformed public key failing unpack_pk is rejected with -1.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "params.h"
#include "xof.h"
#include "zeroize.h"

int crypto_sign_keypair_xi(uint8_t *pk, uint8_t *sk,
                           const uint8_t xi[SECRETSEEDBYTES]);
int crypto_sign_signature_rnd(uint8_t *sig, size_t *siglen,
                              const uint8_t *m, size_t mlen,
                              const uint8_t *sk,
                              const uint8_t rnd[SEEDBYTES]);

static uint64_t g_rng = 0x243f6a8885a308d3ULL;

static uint8_t next_byte(void)
{
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return (uint8_t)(x >> 56);
}

static void fill_bytes(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i) {
        buf[i] = next_byte();
    }
}

static int test_xof_parts_equiv(void)
{
    static const size_t lens_to_test[] = {
        0,  1,  25, 26,  27,  30,  31,  32,  55,  56,   58,  59,
        63, 64, 65, 102, 103, 104, 135, 136, 137, 8191, 8192};
    const size_t max_mlen = 8192;
    const size_t prefix_len = 1 + CHALLENGESEEDBYTES;
    uint8_t *flat = (uint8_t *)malloc(prefix_len + max_mlen);
    uint8_t tr[CHALLENGESEEDBYTES];
    size_t idx;
    int fails = 0;

    if (!flat) {
        printf("  [FAIL] test_xof_parts_equiv: OOM\n");
        return 1;
    }

    fill_bytes(tr, sizeof(tr));
    flat[0] = DS_HASH_MSG;
    memcpy(flat + 1, tr, CHALLENGESEEDBYTES);
    fill_bytes(flat + prefix_len, max_mlen);

    for (idx = 0; idx < sizeof(lens_to_test) / sizeof(lens_to_test[0]);
         ++idx) {
        size_t mlen = lens_to_test[idx];
        uint8_t ds = DS_HASH_MSG;
        const uint8_t *parts[3];
        size_t plens[3];
        uint8_t out_flat[64];
        uint8_t out_parts[64];
        xof_ctx c_flat;
        xof_ctx c_parts;

        xof256_init(&c_flat, flat, prefix_len + mlen);
        xof256_squeeze(&c_flat, out_flat, sizeof(out_flat));

        parts[0] = &ds;
        plens[0] = 1;
        parts[1] = tr;
        plens[1] = CHALLENGESEEDBYTES;
        parts[2] = (mlen == 0) ? NULL : (flat + prefix_len);
        plens[2] = mlen;

        xof256_init_parts(&c_parts, parts, plens, 3);
        xof256_squeeze(&c_parts, out_parts, sizeof(out_parts));

        if (memcmp(out_flat, out_parts, sizeof(out_flat)) != 0) {
            printf("  [FAIL] xof256_init_parts mismatch at mlen=%zu\n",
                   mlen);
            fails++;
        }
    }

    free(flat);
    if (fails == 0) {
        printf(
            "  [PASS] xof256_init_parts == xof256_init (%zu boundary "
            "lengths)\n",
            sizeof(lens_to_test) / sizeof(lens_to_test[0]));
    }
    return fails;
}

int main(void)
{
    static const size_t msg_lens[] = {0,    1,     8191,   8192,
                                      8193, 65536, 1000000};
    const size_t max_len = 1000000;
    uint8_t *pk = (uint8_t *)malloc(CRYPTO_PUBLICKEYBYTES);
    uint8_t *bad_pk = (uint8_t *)malloc(CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = (uint8_t *)malloc(CRYPTO_SECRETKEYBYTES);
    uint8_t *sig = (uint8_t *)malloc(CRYPTO_BYTES);
    uint8_t *msg = (uint8_t *)malloc(max_len);
    uint8_t xi[SECRETSEEDBYTES];
    uint8_t rnd[SEEDBYTES];
    size_t idx;
    int fails = 0;

    if (!pk || !bad_pk || !sk || !sig || !msg) {
        printf("test_msg_len: OOM\n");
        free(pk);
        free(bad_pk);
        free(sk);
        free(sig);
        free(msg);
        return 2;
    }

    printf("== SHUTTLE-%d test_msg_len ==\n", (int)LAMBDA);

    fails += test_xof_parts_equiv();

    fill_bytes(xi, sizeof(xi));
    fill_bytes(msg, max_len);
    if (crypto_sign_keypair_xi(pk, sk, xi) != 0) {
        printf("  [FAIL] keygen failed\n");
        fails++;
        goto done;
    }

    for (idx = 0; idx < sizeof(msg_lens) / sizeof(msg_lens[0]); ++idx) {
        size_t mlen = msg_lens[idx];
        size_t siglen = 0;
        int rc;

        fill_bytes(rnd, sizeof(rnd));
        rc = crypto_sign_signature_rnd(sig, &siglen, msg, mlen, sk, rnd);
        if (rc != 0 || siglen != (size_t)CRYPTO_BYTES) {
            printf("  [FAIL] sign(mlen=%zu): rc=%d siglen=%zu\n", mlen, rc,
                   siglen);
            fails++;
            continue;
        }

        rc = crypto_sign_verify(sig, siglen, msg, mlen, pk);
        if (rc != 0) {
            printf("  [FAIL] verify(mlen=%zu): rc=%d (expected 0)\n", mlen,
                   rc);
            fails++;
            continue;
        }

        if (mlen == 0) {
            /* Also verify NULL message pointer with zero length. */
            uint8_t one = 0x01;
            if (crypto_sign_verify(sig, siglen, NULL, 0, pk) != 0) {
                printf("  [FAIL] verify(m=NULL, mlen=0) rejected\n");
                fails++;
            }
            if (crypto_sign_verify(sig, siglen, &one, 1, pk) != -1) {
                printf(
                    "  [FAIL] verify(1-byte msg against empty-msg sig) "
                    "not -1\n");
                fails++;
            }
        } else {
            size_t flip_pos[3];
            uint8_t flip_mask[3] = {0x01u, 0x10u, 0x80u};
            size_t nflips = (mlen == 1) ? 1u : 3u;
            size_t f;

            flip_pos[0] = 0;
            flip_pos[1] = mlen / 2;
            flip_pos[2] = mlen - 1;

            for (f = 0; f < nflips; ++f) {
                msg[flip_pos[f]] ^= flip_mask[f];
                rc = crypto_sign_verify(sig, siglen, msg, mlen, pk);
                msg[flip_pos[f]] ^= flip_mask[f];
                if (rc != -1) {
                    printf(
                        "  [FAIL] 1-bit flip at pos=%zu (mlen=%zu) "
                        "returned %d (expected -1)\n",
                        flip_pos[f], mlen, rc);
                    fails++;
                }
            }
        }

        printf("  [PASS] mlen=%zu: sign + verify + 1-bit flip reject\n",
               mlen);
    }

    /* Check that unpack_pk failure returns -1 (not -2). */
    {
        size_t siglen = 0;
        int rc;

        fill_bytes(rnd, sizeof(rnd));
        rc = crypto_sign_signature_rnd(sig, &siglen, msg, 64, sk, rnd);
        if (rc != 0) {
            printf("  [FAIL] sign for malformed-pk check failed: %d\n",
                   rc);
            fails++;
        } else {
            memcpy(bad_pk, pk, CRYPTO_PUBLICKEYBYTES);
            memset(bad_pk + SEEDBYTES, 0xFF,
                   CRYPTO_PUBLICKEYBYTES - SEEDBYTES);
            rc = crypto_sign_verify(sig, siglen, msg, 64, bad_pk);
            if (rc != -1) {
                printf(
                    "  [FAIL] malformed pk (unpack_pk fail) returned %d "
                    "(expected -1)\n",
                    rc);
                fails++;
            } else {
                printf(
                    "  [PASS] malformed pk (unpack_pk fail) returns -1\n");
            }
        }
    }

done:
    shuttle_zeroize(sk, CRYPTO_SECRETKEYBYTES);
    free(pk);
    free(bad_pk);
    free(sk);
    free(sig);
    free(msg);

    printf("== SHUTTLE-%d test_msg_len: %s ==\n", (int)LAMBDA,
           fails == 0 ? "PASS" : "FAIL");
    return fails == 0 ? 0 : 1;
}
