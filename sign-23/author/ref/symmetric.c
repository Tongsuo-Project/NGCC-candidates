/*
 * symmetric.c -- the four scalar XOF primitive bodies.
 *
 * External linkage (matches the non-static prototypes in xof.h).  The MODE
 * switch lives in xof.h; this TU just provides the bodies.
 *
 *   NGCC_MODE (default): scheme-owned SM3 Hash_DRBG XOF, sm3xof.{c,h}.
 *   SHA3_MODE: SHAKE128 (xof128) / SHAKE256 (xof256), fips202.{c,h}.
 *
 * Compiled in BOTH modes (the body set is selected by the preprocessor);
 * under SHA3_MODE the fips202.c TU must also be linked, under NGCC_MODE
 * sm3xof.c.
 */

#include <stddef.h>
#include <stdint.h>

#include "test/prof.h" /* PROF_SQ -- ((void)0) unless PROF_RAND defined */
#include "xof.h"

#if defined(SHA3_MODE)

/* ===== SHA3_MODE: SHAKE128 (public) / SHAKE256 (secret) =================
 *
 * Each xofK_init does shake*_init + shake*_absorb_once over the whole
 * pre-concatenated (tag||seed||nonce) buffer; each xofK_squeeze is the
 * incremental, rate-buffered shake*_squeeze.
 *
 * NOTE on the binding (Impl-Design vs Dilithium API): the Impl-Design
 * binds xof128_init = shake128_absorb_once directly, but Dilithium's
 * shake128_absorb_once requires a prior shake128_init to zero state->pos
 * cleanly.  Our wrapper does init THEN absorb_once -- equivalent and
 * KAT-stable.  This is the only place the binding is a 2-call wrapper
 * rather than a literal alias. */

void xof128_init(xof_ctx *ctx, const uint8_t *seed, size_t seed_len)
{
    shake128_init(ctx);
    shake128_absorb_once(ctx, seed, seed_len);
}

void xof128_squeeze(xof_ctx *ctx, uint8_t *out, size_t out_len)
{
    PROF_SQ(out_len); /* randomness accounting (PROF_RAND only) */
    shake128_squeeze(out, out_len, ctx); /* incremental, rate-buffered */
}

void xof256_init(xof_ctx *ctx, const uint8_t *seed, size_t seed_len)
{
    shake256_init(ctx);
    shake256_absorb_once(ctx, seed, seed_len);
}

void xof256_init_parts(xof_ctx *ctx, const uint8_t *const parts[],
                       const size_t lens[], size_t nparts)
{
    size_t i;

    shake256_init(ctx);
    for (i = 0; i < nparts; i++) {
        if (lens[i] > 0) {
            shake256_absorb(ctx, parts[i], lens[i]);
        }
    }
    shake256_finalize(ctx);
}

void xof256_squeeze(xof_ctx *ctx, uint8_t *out, size_t out_len)
{
    PROF_SQ(out_len); /* randomness accounting (PROF_RAND only) */
    shake256_squeeze(out, out_len, ctx);
}

#else
/* NGCC_MODE (default): scheme-owned SM3 Hash_DRBG XOF (sm3xof.{c,h}).
 * xof128_* are byte-exact aliases of xof256_* implemented as separate
 * function bodies so all four namespaced symbols exist for the linker. */

void xof256_init(xof_ctx *ctx, const uint8_t *seed, size_t seed_len)
{
    sm3xof_init(ctx, seed, seed_len);
}

void xof256_init_parts(xof_ctx *ctx, const uint8_t *const parts[],
                       const size_t lens[], size_t nparts)
{
    sm3xof_init_parts(ctx, parts, lens, nparts);
}

void xof256_squeeze(xof_ctx *ctx, uint8_t *out, size_t out_len)
{
    PROF_SQ(out_len);
    sm3xof_squeeze(ctx, out, out_len);
}

void xof128_init(xof_ctx *ctx, const uint8_t *seed, size_t seed_len)
{
    xof256_init(ctx, seed, seed_len);
}

void xof128_squeeze(xof_ctx *ctx, uint8_t *out, size_t out_len)
{
    xof256_squeeze(ctx, out, out_len);
}

#endif /* SHA3_MODE / NGCC_MODE */
