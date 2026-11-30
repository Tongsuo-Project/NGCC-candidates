#ifndef SIGN_H
#define SIGN_H

#include <stddef.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"

int msig_keygen(unsigned char *pk, unsigned char *sk);

int msig_sign(unsigned char *sk, unsigned char *m, size_t mlen, unsigned char *sm, size_t *smlen);

int msig_verf(unsigned char *pk, unsigned char *sm, size_t smlen, unsigned char *m, size_t mlen);

#endif
