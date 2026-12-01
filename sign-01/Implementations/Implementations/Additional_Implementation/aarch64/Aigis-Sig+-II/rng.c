#include "drng.h"
#include <stdlib.h>


extern DRNG_ctx drng_algorithm;


void randombytes(unsigned char *x, unsigned long long xlen) {
    if (get_random_number(&drng_algorithm, x, xlen * 8) != 0)
        abort();

}
