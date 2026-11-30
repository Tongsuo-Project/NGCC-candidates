#include <stdint.h>
#include <stdio.h>
#include "api.h"
#include "params.h"
#include "randombytes.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "stdlib.h"
#include "hashkdf.h"
#include "api.h"
#include "hashkdf.h"
#include "pspm.h"
#include <string.h>
#include <stdbool.h>

#ifdef USE_ICCS
static int iccs_hash_mu(uint8_t *out, const uint8_t *tr, const uint8_t *m, size_t mlen)
{
  uint8_t *input;

  if (mlen > SIZE_MAX - CRHBYTES)
    return -1;
  input = malloc(CRHBYTES + mlen);
  if (input == NULL)
    return -1;
  memcpy(input, tr, CRHBYTES);
  if (mlen != 0)
    memcpy(input + CRHBYTES, m, mlen);
  KDF(out, CRHBYTES, input, CRHBYTES + mlen);
  free(input);
  return 0;
}
#endif

/*************************************************
 * generate a pair of public key pk and secret key sk,
 * where pk = rho|t1
 *       sk = rho|key|hash(pk)|s1|s2|t0
 **************************************************/
int msig_keygen(unsigned char *pk, unsigned char *sk)
{
  int i;
  uint8_t buf[3 * SEEDBYTES + CRHBYTES]; // buf = r|rho|key|hash(pk)
  uint8_t *rnd, *rho, *key, *hashpk;
  unsigned char nonce = 0;
  polyvecl mat[PARAM_K];
  polyvecl s1, s1hat;
  polyveck s2, t, t1, t0;
  rnd = buf;
  rho = &buf[SEEDBYTES];
  key = &buf[2 * SEEDBYTES];
  hashpk = &buf[3 * SEEDBYTES];

  randombytes(buf, SEEDBYTES);

  KDF(buf, 3 * SEEDBYTES, buf, SEEDBYTES);

  expand_mat(mat, rho);

  polyvecl_uniform_eta1(&s1, rnd, nonce);
  nonce += PARAM_L;
  polyveck_uniform_eta2(&s2, rnd, nonce);
  s1hat = s1;

  polyvecl_ntt(&s1hat);

  for (i = 0; i < PARAM_K; ++i)
  {
    polyvecl_pointwise_acc_invmontgomery(&t.vec[i], mat + i, &s1hat); // output coefficient < PARAM_L * Q in absolute value
    poly_invntt_montgomery(t.vec + i);                                // output coefficient < 0.6 * Q in absolute value
  }
  polyveck_add(&t, &t, &s2); // output coefficient < Q in absoulte value

  polyveck_amodq(&t);
  polyveck_power2round(&t1, &t0, &t);
  pack_pk(pk, rho, &t1);

  KDF(hashpk, CRHBYTES, pk, SIG_PUBLICKEYBYTES);

  pack_sk(sk, rho, key, hashpk, &s1, &s2, &t0);

  return 0;
}

/*************************************************
 * create a signature sm on message m, where
 * sm = z|h|c
 **************************************************/
int msig_sign(unsigned char *sk, unsigned char *m, size_t mlen, unsigned char *sm, size_t *smlen)
{
  int i, n;
  uint8_t rho[SEEDBYTES], cseed[SEEDBYTES];
  uint8_t buf[SEEDBYTES + CRHBYTES], *key, *hashpk;
  uint16_t nonce = 0;
  poly c;
  polyvecl mat[PARAM_K], y, yhat, z, cs1;
  polyveck t0, w, w1;
  polyveck h,  ct0, tmp, w0, cs2;
  uint8_t s1_table[PARAM_L][PARAM_N * 3];
  s2Word s2_table[PARAM_K][PARAM_N * 3];

  if (smlen == NULL)
    return -1;
  *smlen = 0;
  if (sk == NULL || sm == NULL || mlen > SIG_MAX_MESSAGE_BYTES ||
      (m == NULL && mlen != 0))
    return -1;

  key = buf;
  hashpk = &buf[SEEDBYTES];

  unpack_sk(rho, key, hashpk, s1_table, s2_table, &t0, sk);

#ifdef USE_SHA3
  keccak_state state;
  KDF_INC_INIT(&state);
  KDF_INC_ABSORB(&state, hashpk, CRHBYTES);
  KDF_INC_ABSORB(&state, m, mlen);
  KDF_INC_FINALIZE(&state);
  KDF_INC_SQUEEZE(hashpk, CRHBYTES, &state);
#elif defined(USE_ICCS)
  if (iccs_hash_mu(hashpk, hashpk, m, mlen) != 0)
    return -1;
#endif

  expand_mat(mat, rho);

rej:
  polyvecl_uniform_gamma1(&y, key, nonce);

  nonce += PARAM_L;

  yhat = y;
  polyvecl_ntt(&yhat);
  for (i = 0; i < PARAM_K; ++i)
  {
    polyvecl_pointwise_acc_invmontgomery(w.vec + i, mat + i, &yhat);
    poly_invntt_montgomery(w.vec + i);                              
  }
  polyveck_amodq(&w);
  polyveck_decompose(&w1, &w0, &w);

  challenge(cseed, hashpk, &w1);
  unpack_c(&c, cseed);

  emulate_cs1(&cs1, &c, s1_table);
  polyvecl_add(&z, &y, &cs1);
  if (polyvecl_chknorm(&z, GAMMA1 - BETA1))
    goto rej;

  emulate_cs2(&cs2, &c, s2_table);
  polyveck_sub(&tmp, &w0, &cs2);
  if (polyveck_chknorm(&tmp, GAMMA2 - BETA2 -ETA1))
    goto rej;

  emulate_ct0(&ct0, &c, &t0);
  polyveck_add(&tmp, &tmp, &ct0);
  if (polyveck_chknorm(&tmp, GAMMA3))
    goto rej;

  polyveck_amodq(&tmp);

  n = polyveck_make_hint(&h, &tmp, &w1);
  if (n > OMEGA || n == -1)
    goto rej;

  if (pack_sig(sm, &z, cseed, &h) < 0) {
    *smlen = 0;
    return -1;
  } 
  *smlen = SIG_MAX_SIZE_PACKED;
  return 0;
}

int msig_verf(unsigned char *pk, unsigned char *sm, size_t smlen, unsigned char *m, size_t mlen)
{
  int i;
  unsigned char rho[SEEDBYTES], cseed[SEEDBYTES], tcseed[SEEDBYTES];
  uint8_t buf[CRHBYTES];
  poly c;
  polyvecl mat[PARAM_K], z;
  polyveck t1, w1, h, tmp1, tmp2, tmp3;

  if (pk == NULL || sm == NULL || smlen != SIG_MAX_SIZE_PACKED || mlen > SIG_MAX_MESSAGE_BYTES ||
      (m == NULL && mlen != 0))
    return 1;

  unpack_pk(rho, &t1, pk);
  if (unpack_sig(&z, &h, cseed, sm) != 0)
    return 1;
  if (polyvecl_chknorm(&z, GAMMA1 - BETA1))
    return 1;

  KDF(buf, CRHBYTES, pk, SIG_PUBLICKEYBYTES);
#ifdef USE_SHA3
  keccak_state state;
  KDF_INC_INIT(&state);
  KDF_INC_ABSORB(&state, buf, CRHBYTES);
  KDF_INC_ABSORB(&state, m, mlen);
  KDF_INC_FINALIZE(&state);
  KDF_INC_SQUEEZE(buf, CRHBYTES, &state);
#elif defined(USE_ICCS)
  if (iccs_hash_mu(buf, buf, m, mlen) != 0)
    return 1;
#endif

  expand_mat(mat, rho);

  polyvecl_ntt(&z);
  for (i = 0; i < PARAM_K; ++i)
    polyvecl_pointwise_acc_invmontgomery(tmp1.vec + i, mat + i, &z); // output coefficient  <= PARAM_L*Q in absolute value

  polyveck_invntt_montgomery(&tmp1);

  unpack_c(&c, cseed);
  emulate_ct1(&tmp3, &c, &t1);
  polyveck_shiftl(&tmp3, PARAM_D);
  polyveck_sub(&tmp1, &tmp1, &tmp3);
  polyveck_g_reduce(&tmp1);
  polyveck_use_hint(&w1, &tmp1, &h);
  challenge(tcseed, buf, &w1);

  for (i = 0; i < SEEDBYTES; ++i)
    if (cseed[i] != tcseed[i])
      return 1;

  // checking ||Az - ct_1*2^d - w1*ALPHA||= |c*t0 + w0 - cs_2| <= GAMMA3 + GAMMA2 - BETA2

  polyveck_subw(&tmp2, &tmp1, &w1);
  polyveck_cmodq(&tmp2);
  if (polyveck_chknorm(&tmp2, GAMMA3))
    return 1;

  return 0;
}
