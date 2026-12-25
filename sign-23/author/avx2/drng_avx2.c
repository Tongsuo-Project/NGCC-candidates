/*
 * drng_avx2.c -- 8-way AVX2 SM3 Hash_DRBG XOF for SHUTTLE (NGCC mode).
 *
 * Lane-parallel companion to ref/sm3xof.c built on sm3hash_avx2(). Uses
 * fixed-size stack buffers for all scheme seed lengths and falls back per
 * lane to sm3xof_init() on longer inputs, avoiding all heap allocation.
 */
#include "drng_avx2.h"

#include <stdint.h>
#include <string.h>

#include "auxfunc_avx2.h"
#include "zeroize.h"

#define NW SM3XOF_WAY_AVX2
#define SM3XOF_AVX_MAX_SEED 512u

static void store_be32(uint8_t u8[4], uint32_t u32)
{
    u8[0] = (uint8_t)(u32 >> 24);
    u8[1] = (uint8_t)(u32 >> 16);
    u8[2] = (uint8_t)(u32 >> 8);
    u8[3] = (uint8_t)u32;
}

static void inc_bn(uint8_t *bn, size_t len)
{
    /* The carry runs over every byte: an early exit would make the run
     * time depend on the secret counter value. */
    unsigned int carry = 1u;
    for (; len != 0; len--) {
        unsigned int sum = (unsigned int)bn[len - 1] + carry;
        bn[len - 1] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8;
    }
}

static void plus_bn(uint8_t *bn1, const uint8_t *bn2, const uint8_t *bn3,
                    const uint8_t *bn4, size_t len)
{
    unsigned int carry = 0;
    for (; len != 0; len--) {
        unsigned int sum = (unsigned int)bn1[len - 1] + bn2[len - 1] +
                           bn3[len - 1] + bn4[len - 1] + carry;
        bn1[len - 1] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8;
    }
}

/* 8-way SM3 Hash_df for in_len <= SM3XOF_AVX_MAX_SEED. */
static void df_8way_bounded(uint8_t out[NW][SM3XOF_SEEDLEN],
                            const uint8_t *const in[NW], size_t in_len)
{
    const size_t mlen = 1u + 4u + in_len;
    uint8_t len4[4];
    uint8_t buf[NW][5u + SM3XOF_AVX_MAX_SEED];
    uint8_t temp[NW][2u * SM3XOF_OUTLEN];
    const unsigned char *mp[NW];
    unsigned char *dg[NW];
    unsigned int c;
    int k;

    store_be32(len4, (uint32_t)(8u * SM3XOF_SEEDLEN));
    for (c = 1u; c <= 2u; c++) {
        for (k = 0; k < NW; k++) {
            buf[k][0] = (uint8_t)c;
            memcpy(buf[k] + 1, len4, 4u);
            if (in_len > 0) {
                memcpy(buf[k] + 5, in[k], in_len);
            }
            mp[k] = buf[k];
            dg[k] = temp[k] + (size_t)(c - 1u) * SM3XOF_OUTLEN;
        }
        sm3hash_avx2(mp, (unsigned long long)mlen * 8u, dg);
    }
    for (k = 0; k < NW; k++) {
        memcpy(out[k], temp[k], SM3XOF_SEEDLEN);
    }
    shuttle_zeroize(buf, sizeof(buf));
    shuttle_zeroize(temp, sizeof(temp));
}

void sm3xof_avx2_init(sm3xof_ctx_avx2 *ctx, const uint8_t *const seed[NW],
                      size_t seed_len)
{
    uint8_t padded_v[NW][1 + SM3XOF_SEEDLEN];
    const uint8_t *pp[NW];
    int k;

    if (seed_len > SM3XOF_AVX_MAX_SEED) {
        for (k = 0; k < NW; k++) {
            sm3xof_ctx lane;
            sm3xof_init(&lane, seed[k], seed_len);
            memcpy(ctx->V[k], lane.V, SM3XOF_SEEDLEN);
            memcpy(ctx->C[k], lane.C, SM3XOF_SEEDLEN);
            memcpy(ctx->ctr[k], lane.ctr, SM3XOF_SEEDLEN);
            shuttle_zeroize(&lane, sizeof(lane));
        }
        return;
    }

    memset(ctx, 0, sizeof(*ctx));
    df_8way_bounded(ctx->V, seed, seed_len);

    for (k = 0; k < NW; k++) {
        padded_v[k][0] = 0x00u;
        memcpy(padded_v[k] + 1, ctx->V[k], SM3XOF_SEEDLEN);
        pp[k] = padded_v[k];
    }
    df_8way_bounded(ctx->C, pp, 1u + SM3XOF_SEEDLEN);
    shuttle_zeroize(padded_v, sizeof(padded_v));

    for (k = 0; k < NW; k++) {
        ctx->ctr[k][SM3XOF_SEEDLEN - 1] = 0x01u;
    }
}

void sm3xof_avx2_squeeze(sm3xof_ctx_avx2 *ctx, uint8_t *const out[NW],
                         size_t out_len)
{
    uint8_t data[NW][SM3XOF_SEEDLEN];
    uint8_t w[NW][SM3XOF_OUTLEN];
    uint8_t padded_v[NW][1 + SM3XOF_SEEDLEN];
    const unsigned char *mp[NW];
    unsigned char *dg[NW];
    size_t rem = out_len;
    size_t off = 0;
    int k;

    for (k = 0; k < NW; k++) {
        memcpy(data[k], ctx->V[k], SM3XOF_SEEDLEN);
    }

    while (rem > 0) {
        size_t take = (rem >= SM3XOF_OUTLEN) ? SM3XOF_OUTLEN : rem;
        for (k = 0; k < NW; k++) {
            mp[k] = data[k];
            dg[k] = w[k];
        }
        sm3hash_avx2(mp, (unsigned long long)SM3XOF_SEEDLEN * 8u, dg);
        for (k = 0; k < NW; k++) {
            memcpy(out[k] + off, w[k], take);
            inc_bn(data[k], SM3XOF_SEEDLEN);
        }
        off += take;
        rem -= take;
    }

    for (k = 0; k < NW; k++) {
        padded_v[k][0] = 0x03u;
        memcpy(padded_v[k] + 1, ctx->V[k], SM3XOF_SEEDLEN);
        mp[k] = padded_v[k];
        dg[k] = w[k];
    }
    sm3hash_avx2(mp, (unsigned long long)(1u + SM3XOF_SEEDLEN) * 8u, dg);

    for (k = 0; k < NW; k++) {
        uint8_t h[SM3XOF_SEEDLEN];
        memset(h, 0, sizeof(h));
        memcpy(h + (SM3XOF_SEEDLEN - SM3XOF_OUTLEN), w[k], SM3XOF_OUTLEN);
        plus_bn(ctx->V[k], h, ctx->C[k], ctx->ctr[k], SM3XOF_SEEDLEN);
        inc_bn(ctx->ctr[k], SM3XOF_SEEDLEN);
        shuttle_zeroize(h, sizeof(h));
    }
    shuttle_zeroize(data, sizeof(data));
    shuttle_zeroize(w, sizeof(w));
    shuttle_zeroize(padded_v, sizeof(padded_v));
}
