/*
 * sm3xof.h -- self-contained SM3 Hash_DRBG XOF for SHUTTLE (NGCC mode).
 *
 * Implements the deterministic SM3 Hash_DRBG construction used as
 * SHUTTLE's internal extendable-output function in the default NGCC
 * symmetric mode:
 *   - sm3xof_init / sm3xof_init_parts : instantiate (V, C, ctr) from an
 *     arbitrary-length seed (single buffer or segmented stream) via
 *     Hash_df with SM3 (no nonce or personalization).
 *   - sm3xof_squeeze : generate out_len whole bytes from V, V+1, ... with
 * SM3 and advance V <- (V + H + C + ctr) mod 2^440, ctr++.
 *
 * Uses fixed-size stack buffers only (no dynamic allocation, no reseed
 * limit, and no failure path). Public symbols are namespaced via config.h
 * -> namespace.h so all parameter sets and backends co-link cleanly.
 */
#ifndef SHUTTLE_SM3XOF_H
#define SHUTTLE_SM3XOF_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

#define SM3XOF_SEEDLEN 55
#define SM3XOF_OUTLEN 32

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t V[SM3XOF_SEEDLEN];
    uint8_t C[SM3XOF_SEEDLEN];
    uint8_t ctr[SM3XOF_SEEDLEN];
} sm3xof_ctx;

void sm3xof_init(sm3xof_ctx *ctx, const uint8_t *seed, size_t seed_len);
void sm3xof_init_parts(sm3xof_ctx *ctx, const uint8_t *const parts[],
                       const size_t lens[], size_t nparts);
void sm3xof_squeeze(sm3xof_ctx *ctx, uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* SHUTTLE_SM3XOF_H */
