#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include "speed.h"

#define CPU_CLOCK 3400000

static int cmp_llu(const void *a, const void*b)
{
	if (*(const uint64_t *)a < *(const uint64_t *)b) return -1;
	if (*(const uint64_t *)a > *(const uint64_t *)b) return 1;
	return 0;
}

static uint64_t median(uint64_t *l, size_t llen)
{
	qsort(l, llen, sizeof(uint64_t), cmp_llu);

	if (llen % 2) return l[llen / 2];
	else return (l[llen / 2 - 1] + l[llen / 2]) / 2;
}

static uint64_t average(uint64_t *t, size_t tlen)
{
	uint64_t acc = 0;
	size_t i;
	for (i = 0; i<tlen; i++)
		acc += t[i];
	return acc / (tlen);
}
static double mtime(uint64_t *t, size_t tlen)
{
  double acc=0;
  size_t i;
  for(i=0;i<tlen;i++)
    acc += t[i];
  acc = acc/tlen;
  return acc/CPU_CLOCK;//acc/CPU_CLOCK;
}
void print_results(const char *s, uint64_t *t, size_t tlen)
{
	printf("%s\n", s);
	printf("median: %" PRIu64 "\n", median(t, tlen));
	printf("average: %" PRIu64 "\n", average(t, tlen - 1));
printf("ms: %3f\n", mtime(t, tlen - 1));
  printf("times: %3f\n", 1000/mtime(t, tlen - 1));
	printf("\n");
}
