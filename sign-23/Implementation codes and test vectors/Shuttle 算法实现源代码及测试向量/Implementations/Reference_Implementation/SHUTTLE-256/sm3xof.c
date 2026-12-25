/*
 * sm3xof.c -- self-contained SM3 Hash_DRBG XOF for SHUTTLE (NGCC mode).
 *
 * Incremental SM3 hashing in Hash_df handles arbitrary seed lengths
 * without heap allocation. All multi-precision updates on the 440-bit
 * state run in fixed iteration counts without data-dependent branches or
 * divisions.
 */
#include "sm3xof.h"

#include <string.h>

#include "zeroize.h"

typedef struct {
    uint32_t dgst[8];
    uint64_t nbytes;
    uint8_t buf[64];
} sm3_state;

static inline uint32_t sm3_rotl32(uint32_t x, unsigned int n)
{
    n &= 31u;
    return (x << n) | (x >> ((32u - n) & 31u));
}

static inline uint32_t sm3_p0(uint32_t x)
{
    return x ^ sm3_rotl32(x, 9u) ^ sm3_rotl32(x, 17u);
}

static inline uint32_t sm3_p1(uint32_t x)
{
    return x ^ sm3_rotl32(x, 15u) ^ sm3_rotl32(x, 23u);
}

static inline uint32_t sm3_load_be32(const uint8_t p[4])
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void sm3_store_be32(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void sm3_compress(uint32_t dgst[8], const uint8_t *msg,
                         size_t blocks)
{
    uint32_t w[68];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t ss1, ss2, tt1, tt2, tj;
    unsigned int i;

    while (blocks-- > 0) {
        for (i = 0; i < 16u; i++) {
            w[i] = sm3_load_be32(msg + 4u * i);
        }
        for (; i < 68u; i++) {
            w[i] = sm3_p1(w[i - 16u] ^ w[i - 9u] ^
                          sm3_rotl32(w[i - 3u], 15u)) ^
                   sm3_rotl32(w[i - 13u], 7u) ^ w[i - 6u];
        }

        a = dgst[0];
        b = dgst[1];
        c = dgst[2];
        d = dgst[3];
        e = dgst[4];
        f = dgst[5];
        g = dgst[6];
        h = dgst[7];

        for (i = 0; i < 64u; i++) {
            tj = sm3_rotl32((i < 16u) ? 0x79CC4519U : 0x7A879D8AU, i);
            ss1 = sm3_rotl32(sm3_rotl32(a, 12u) + e + tj, 7u);
            ss2 = ss1 ^ sm3_rotl32(a, 12u);
            if (i < 16u) {
                tt1 = (a ^ b ^ c) + d + ss2 + (w[i] ^ w[i + 4u]);
                tt2 = (e ^ f ^ g) + h + ss1 + w[i];
            } else {
                tt1 = ((a & b) | (a & c) | (b & c)) + d + ss2 +
                      (w[i] ^ w[i + 4u]);
                tt2 = (((f ^ g) & e) ^ g) + h + ss1 + w[i];
            }
            d = c;
            c = sm3_rotl32(b, 9u);
            b = a;
            a = tt1;
            h = g;
            g = sm3_rotl32(f, 19u);
            f = e;
            e = sm3_p0(tt2);
        }

        dgst[0] ^= a;
        dgst[1] ^= b;
        dgst[2] ^= c;
        dgst[3] ^= d;
        dgst[4] ^= e;
        dgst[5] ^= f;
        dgst[6] ^= g;
        dgst[7] ^= h;
        msg += 64;
    }
}

static void sm3_init(sm3_state *st)
{
    st->dgst[0] = 0x7380166FU;
    st->dgst[1] = 0x4914B2B9U;
    st->dgst[2] = 0x172442D7U;
    st->dgst[3] = 0xDA8A0600U;
    st->dgst[4] = 0xA96F30BCU;
    st->dgst[5] = 0x163138AAU;
    st->dgst[6] = 0xE38DEE4DU;
    st->dgst[7] = 0xB0FB0E4EU;
    st->nbytes = 0;
}

static void sm3_update(sm3_state *st, const uint8_t *in, size_t len)
{
    size_t pos = (size_t)(st->nbytes & 63u);
    st->nbytes += (uint64_t)len;

    if (pos > 0 && len >= 64u - pos) {
        size_t take = 64u - pos;
        memcpy(st->buf + pos, in, take);
        sm3_compress(st->dgst, st->buf, 1u);
        in += take;
        len -= take;
        pos = 0;
    }
    if (len >= 64u) {
        size_t nblk = len >> 6;
        sm3_compress(st->dgst, in, nblk);
        in += nblk << 6;
        len &= 63u;
    }
    if (len > 0) {
        memcpy(st->buf + pos, in, len);
    }
}

static void sm3_final(sm3_state *st, uint8_t out[SM3XOF_OUTLEN])
{
    size_t pos = (size_t)(st->nbytes & 63u);
    uint64_t bitlen = st->nbytes << 3;
    unsigned int i;

    st->buf[pos++] = 0x80u;
    if (pos > 56u) {
        memset(st->buf + pos, 0, 64u - pos);
        sm3_compress(st->dgst, st->buf, 1u);
        pos = 0;
    }
    memset(st->buf + pos, 0, 56u - pos);
    sm3_store_be32(st->buf + 56, (uint32_t)(bitlen >> 32));
    sm3_store_be32(st->buf + 60, (uint32_t)bitlen);
    sm3_compress(st->dgst, st->buf, 1u);

    for (i = 0; i < 8u; i++) {
        sm3_store_be32(out + 4u * i, st->dgst[i]);
    }
}

static void sm3_oneshot(uint8_t out[SM3XOF_OUTLEN], const uint8_t *in,
                        size_t len)
{
    sm3_state st;
    sm3_init(&st);
    if (len > 0) {
        sm3_update(&st, in, len);
    }
    sm3_final(&st, out);
    shuttle_zeroize(&st, sizeof(st));
}

/* Constant-time big-endian increment modulo 2^(8*len). */
static void sm3xof_inc_bn(uint8_t *bn, size_t len)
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

/* Constant-time four-operand big-endian addition modulo 2^(8*len). */
static void sm3xof_plus_bn(uint8_t *bn1, const uint8_t *bn2,
                           const uint8_t *bn3, const uint8_t *bn4,
                           size_t len)
{
    unsigned int carry = 0;
    for (; len != 0; len--) {
        unsigned int sum = (unsigned int)bn1[len - 1] + bn2[len - 1] +
                           bn3[len - 1] + bn4[len - 1] + carry;
        bn1[len - 1] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8;
    }
}

/* Hash_df deriving SM3XOF_SEEDLEN (55) bytes = first 55 bytes of two SM3
 * blocks over (counter || u32_be(440) || parts[0] || ... || parts[n-1])
 * for counter = 1, 2. */
static void sm3xof_df_parts(uint8_t out[SM3XOF_SEEDLEN],
                            const uint8_t *const parts[],
                            const size_t lens[], size_t nparts)
{
    uint8_t temp[2 * SM3XOF_OUTLEN];
    uint8_t hdr[5];
    sm3_state st;
    unsigned int ctr;
    size_t i;

    sm3_store_be32(hdr + 1, (uint32_t)(8u * SM3XOF_SEEDLEN));
    for (ctr = 1u; ctr <= 2u; ctr++) {
        hdr[0] = (uint8_t)ctr;
        sm3_init(&st);
        sm3_update(&st, hdr, sizeof(hdr));
        for (i = 0; i < nparts; i++) {
            if (lens[i] > 0) {
                sm3_update(&st, parts[i], lens[i]);
            }
        }
        sm3_final(&st, temp + (size_t)(ctr - 1u) * SM3XOF_OUTLEN);
    }
    memcpy(out, temp, SM3XOF_SEEDLEN);
    shuttle_zeroize(temp, sizeof(temp));
    shuttle_zeroize(&st, sizeof(st));
}

void sm3xof_init_parts(sm3xof_ctx *ctx, const uint8_t *const parts[],
                       const size_t lens[], size_t nparts)
{
    uint8_t padded_v[1 + SM3XOF_SEEDLEN];
    const uint8_t *c_parts[1];
    size_t c_lens[1];

    memset(ctx, 0, sizeof(*ctx));
    sm3xof_df_parts(ctx->V, parts, lens, nparts);

    padded_v[0] = 0x00u;
    memcpy(padded_v + 1, ctx->V, SM3XOF_SEEDLEN);
    c_parts[0] = padded_v;
    c_lens[0] = sizeof(padded_v);
    sm3xof_df_parts(ctx->C, c_parts, c_lens, 1u);
    shuttle_zeroize(padded_v, sizeof(padded_v));

    ctx->ctr[SM3XOF_SEEDLEN - 1] = 0x01u;
}

void sm3xof_init(sm3xof_ctx *ctx, const uint8_t *seed, size_t seed_len)
{
    const uint8_t *parts[1];
    size_t lens[1];

    parts[0] = seed;
    lens[0] = seed_len;
    sm3xof_init_parts(ctx, parts, lens, 1u);
}

void sm3xof_squeeze(sm3xof_ctx *ctx, uint8_t *out, size_t out_len)
{
    uint8_t data[SM3XOF_SEEDLEN];
    uint8_t w[SM3XOF_OUTLEN];
    uint8_t padded_v[1 + SM3XOF_SEEDLEN];
    uint8_t h[SM3XOF_SEEDLEN];
    size_t rem = out_len;
    size_t off = 0;

    memcpy(data, ctx->V, SM3XOF_SEEDLEN);
    while (rem > 0) {
        size_t take = (rem >= SM3XOF_OUTLEN) ? SM3XOF_OUTLEN : rem;
        sm3_oneshot(w, data, SM3XOF_SEEDLEN);
        memcpy(out + off, w, take);
        off += take;
        rem -= take;
        sm3xof_inc_bn(data, SM3XOF_SEEDLEN);
    }

    memset(h, 0, sizeof(h));
    padded_v[0] = 0x03u;
    memcpy(padded_v + 1, ctx->V, SM3XOF_SEEDLEN);
    sm3_oneshot(h + (SM3XOF_SEEDLEN - SM3XOF_OUTLEN), padded_v,
                sizeof(padded_v));
    sm3xof_plus_bn(ctx->V, h, ctx->C, ctx->ctr, SM3XOF_SEEDLEN);
    sm3xof_inc_bn(ctx->ctr, SM3XOF_SEEDLEN);
    shuttle_zeroize(data, sizeof(data));
    shuttle_zeroize(w, sizeof(w));
    shuttle_zeroize(padded_v, sizeof(padded_v));
    shuttle_zeroize(h, sizeof(h));
}
