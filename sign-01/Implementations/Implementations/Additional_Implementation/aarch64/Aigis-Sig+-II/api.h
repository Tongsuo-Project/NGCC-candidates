#ifndef API_H
#define API_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"


#if SEEDBYTES == 16
#define Hash hash128
#define Hash2 hash256
#define KDF kdf128
#define KDF_INC_INIT shake128_inc_init
#define KDF_INC_ABSORB shake128_inc_absorb
#define KDF_INC_FINALIZE shake128_inc_finalize
#define KDF_INC_SQUEEZE shake128_inc_squeeze
#define KDF_ABSORB kdf128_absorb
#define KDF_SQUEEZEBLOCK kdf128_squeezeblocks
#define KDF_RATE KDF128RATE
#elif SEEDBYTES == 32
#define Hash hash256
#define Hash2 hash512
#define KDF kdf256
#define KDF_INC_INIT shake256_inc_init
#define KDF_INC_ABSORB shake256_inc_absorb
#define KDF_INC_FINALIZE shake256_inc_finalize
#define KDF_INC_SQUEEZE shake256_inc_squeeze
#define KDF_ABSORB kdf256_absorb
#define KDF_SQUEEZEBLOCK kdf256_squeezeblocks
#define KDF_RATE KDF256RATE
#elif SEEDBYTES == 64
#define Hash hash512
#define Hash2 hash1024
#define KDF kdf512
#define KDF_INC_INIT shake512_inc_init
#define KDF_INC_ABSORB shake512_inc_absorb
#define KDF_INC_FINALIZE shake512_inc_finalize
#define KDF_INC_SQUEEZE shake512_inc_squeeze
#define KDF_ABSORB kdf512_absorb
#define KDF_SQUEEZEBLOCK kdf512_squeezeblocks
#define KDF_RATE KDF512RATE
#endif




#define SIG_SECRETKEYBYTES SK_SIZE_PACKED
#define SIG_PUBLICKEYBYTES PK_SIZE_PACKED
#define SIG_BYTES SIG_MAX_SIZE_PACKED

#if defined(USE_SHA3)
#define SIG_MAX_MESSAGE_BYTES (UINT64_MAX / UINT64_C(8) - CRHBYTES)
#elif defined(USE_ICCS)
/*
 * The USE_ICCS backend limits message length to work around a padding
 * bug in the ICCS-provided SM3 implementation. The high 32 bits of the
 * 64-bit length field are computed incorrectly (line 152 in auxfunc.c),
 * discarding bits 32–40 (first affecting inputs of 512 MiB).
 *
 * Since pseudoXOF hashes CRH(pk) || M || counter (4 bytes), the total
 * SM3 input must remain below 512 MiB. Therefore, the maximum message
 * length is (2^29 - 1) - CRHBYTES - 4 bytes.
 */
#define SIG_MAX_MESSAGE_BYTES (UINT32_MAX / UINT64_C(8) - UINT64_C(4) - CRHBYTES)
#endif

#define SIG_ALGNAME "Aigis-sig"
 
int msig_keygen(unsigned char *pk, unsigned char *sk);
                   
int msig_sign(unsigned char *sk, unsigned char *m, size_t mlen, unsigned char *sm, size_t *smlen);

int msig_verf(unsigned char *pk, unsigned char *sm, size_t smlen, unsigned char *m, size_t mlen);
#endif
