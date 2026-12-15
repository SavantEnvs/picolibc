/* strfmon (libc/posix/vstrfmon.c): fuzzed format, first 8 bytes a double. strfmon's contract is
 * one double per conversion; four are passed, so a format with more than four '%' (not "%%")
 * is rejected. */
#include <monetary.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;
    double d;
    memcpy(&d, data, 8);
    char *fmt = fuzz_strndup(data + 8, size - 8);
    int conv = 0;
    for (char *p = fmt; *p; p++)
        if (*p == '%') {
            if (p[1] == '%')
                p++;
            else
                conv++;
        }
    if (conv <= 4) {
        char s[16], b[256];
        strfmon(s, sizeof s, fmt, d, -d, d * 1e10, 0.5);
        strfmon(b, sizeof b, fmt, d, -d, d * 1e10, 0.5);
    }
    free(fmt);
    return 0;
}
