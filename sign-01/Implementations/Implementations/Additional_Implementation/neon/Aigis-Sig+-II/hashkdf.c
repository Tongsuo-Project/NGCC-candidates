#include "hashkdf.h"
#include "fips202x4.h"
#include "auxfunc.h"
#include "drng.h"
#include <stdlib.h>



void kdf128(uint8_t *out, int outlen, uint8_t *in, unsigned long long inlen)
{
#ifdef USE_ICCS
	if (pseudoXOF((unsigned long long)outlen * 8, in, inlen * 8, out) != 0)
		abort();
#elif defined(USE_SHA3)
	shake128(out, outlen, in, inlen);
#endif
}

void kdf256(uint8_t *out, int outlen, uint8_t *in, unsigned long long inlen)
{
#ifdef USE_ICCS
	if (pseudoXOF((unsigned long long)outlen * 8, in, inlen * 8, out) != 0)
		abort();
#elif defined(USE_SHA3)
	shake256(out, outlen, in, inlen);
#else
	//uint8_t nounce[12] = { 0 };
	//nounce[0] = in[32];
	aes256ctr_prf(out, outlen, in, in[32]);
#endif
}

void kdf512(uint8_t *out, int outlen, uint8_t *in, unsigned long long inlen)
{
#ifdef USE_ICCS
	if (pseudoXOF((unsigned long long)outlen * 8, in, inlen * 8, out) != 0)
		abort();
#elif defined(USE_SHA3)
	shake512(out, outlen, in, inlen);
#else
	aes256ctr_prf(out, outlen, in, in[32]);
#endif
}

void hash256(uint8_t *out, uint8_t *in, int inlen)
{
#ifdef USE_ICCS
	if (sm3hash(256, in, inlen * 8, out) != 0)
		abort();
#else
	sha3_256(out, in, inlen);
#endif
}

void hash512(uint8_t *out, uint8_t *in, int inlen)
{
#ifdef USE_ICCS
	if (pseudohash(512, in, inlen * 8, out) != 0)
		abort();
#else
	sha3_512(out, in, inlen);
#endif
}

void hash1024(uint8_t* out, uint8_t* in, int inlen)
{
#ifdef USE_ICCS
	if (pseudohash(1024, in, inlen * 8, out) != 0)
		abort();
#else
	sha3_1024(out, in, inlen);
#endif
}

#ifdef USE_ICCS

void kdf_init(kdfstate* state, const uint8_t* input, int inlen) {
	if (init_random_number(state, input, inlen) != 0)
		abort();
}

void kdf_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
	if (get_random_number(state, output, nblocks * 256) != 0)
		abort();
}
#endif

void kdf128_absorb(kdfstate* state, const uint8_t* input, int inlen)
{
#ifdef USE_SHA3
	shake128_absorb(*state, input, inlen);
#endif
}

void kdf128_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
#ifdef USE_SHA3
	shake128_squeezeblocks(output, nblocks, *state); 
#endif
}

void kdf256_absorb(kdfstate * state, const uint8_t *input, int inlen)
{
#ifdef USE_SHA3
	shake256_absorb(*state, input, inlen);
#endif
}
void kdf256_squeezeblocks(uint8_t *output, int nblocks, kdfstate * state)
{
#ifdef USE_SHA3
	shake256_squeezeblocks(output, nblocks, *state);
#endif
}

void kdf512_absorb(kdfstate* state, const uint8_t* input, int inlen)
{
#ifdef USE_SHA3
	shake512_absorb(*state, input, inlen);
#endif
}
void kdf512_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
#ifdef USE_SHA3
	shake512_squeezeblocks(output, nblocks, *state);
#endif
}

#ifdef USE_SHA3

void kdf128x4(uint8_t *out0,
	uint8_t *out1,
	uint8_t *out2,
	uint8_t *out3, int outlen,
	const uint8_t *in0,
	const uint8_t *in1,
	const uint8_t *in2,
	const uint8_t *in3, int inlen)
{
	shake128x4(out0, out1, out2, out3, outlen, in0, in1, in2, in3, inlen);
}

void kdf256x4(uint8_t *out0,
	uint8_t *out1,
	uint8_t *out2,
	uint8_t *out3, int outlen,
	const uint8_t *in0,
	const uint8_t *in1,
	const uint8_t *in2,
	const uint8_t *in3, int inlen)
{
	shake256x4(out0, out1, out2, out3, outlen, in0, in1, in2, in3, inlen);
}

void kdf512x4(uint8_t* out0,
	uint8_t* out1,
	uint8_t* out2,
	uint8_t* out3, int outlen,
	const uint8_t* in0,
	const uint8_t* in1,
	const uint8_t* in2,
	const uint8_t* in3, int inlen)
{
	shake512x4(out0, out1, out2, out3, outlen, in0, in1, in2, in3, inlen);
}

#endif
