/* Small helpers shared by the picolibc harnesses. */
#ifndef FUZZ_UTIL_H
#define FUZZ_UTIL_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* NUL-terminated heap copy of data[0..n). */
static char *fuzz_strndup(const uint8_t *data, size_t n)
{
    char *s = malloc(n + 1);
    if (n)
        memcpy(s, data, n);
    s[n] = 0;
    return s;
}

/* Split data at its first NUL: *a = before, *b = after (both copied, NUL-terminated). */
static void fuzz_split(const uint8_t *data, size_t size, char **a, char **b)
{
    const uint8_t *nul = memchr(data, 0, size);
    size_t alen = nul ? (size_t)(nul - data) : size;
    *a = fuzz_strndup(data, alen);
    *b = nul ? fuzz_strndup(nul + 1, size - alen - 1) : fuzz_strndup(data, 0);
}
#endif
