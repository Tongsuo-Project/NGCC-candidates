/*
 * zeroize.h -- compiler-barrier memory zeroization helper.
 *
 * Wipes secret stack and heap buffers before return or deallocation so
 * dead-store elimination cannot elide the overwrite.  Uses explicit_bzero
 * or memset_s when exposed by the active C library feature set, and
 * otherwise invokes libc memset through a volatile automatic function
 * pointer (zero writable global/static symbols, full SIMD memset speed).
 */
#ifndef SHUTTLE_ZEROIZE_H
#define SHUTTLE_ZEROIZE_H

#include <stddef.h>
#include <string.h>

static inline void shuttle_zeroize(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0)
        return;
#if defined(__STDC_LIB_EXT1__)
    (void)memset_s(ptr, len, 0, len);
#elif (defined(__GLIBC__) &&                                            \
       (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) && \
    (defined(_DEFAULT_SOURCE) || defined(_BSD_SOURCE) ||                \
     defined(_GNU_SOURCE))
    explicit_bzero(ptr, len);
#elif (defined(__OpenBSD__) || defined(__FreeBSD__) || \
       defined(__NetBSD__)) &&                         \
    !defined(__STRICT_ANSI__)
    explicit_bzero(ptr, len);
#else
    {
        void *(*volatile memset_vp)(void *, int, size_t) = memset;
        (void)memset_vp(ptr, 0, len);
    }
#endif
}

#endif /* SHUTTLE_ZEROIZE_H */
