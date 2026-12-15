/* fnmatch (libc/posix/fnmatch.c). byte0 = FNM_* flags; rest = <pattern> NUL <string>. */
#define _GNU_SOURCE
#include <fnmatch.h>
#include <stdint.h>
#include <stdlib.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    int flags = 0;
    if (data[0] & 1) flags |= FNM_NOESCAPE;
    if (data[0] & 2) flags |= FNM_PATHNAME;
    if (data[0] & 4) flags |= FNM_PERIOD;
#ifdef FNM_LEADING_DIR
    if (data[0] & 8) flags |= FNM_LEADING_DIR;
#endif
#ifdef FNM_CASEFOLD
    if (data[0] & 16) flags |= FNM_CASEFOLD;
#endif
    char *pat, *str;
    fuzz_split(data + 1, size - 1, &pat, &str);
    (void)fnmatch(pat, str, flags);
    free(pat);
    free(str);
    return 0;
}
