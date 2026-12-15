/* Number parsing (libc/stdio/strtod.c, atod_ryu.c, strtoi.h) and the round trip through
 * strfromd/strfromf. byte0 picks the integer base. */
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <stdint.h>
#include <string.h>
#include "fuzz_util.h"

static void check_end(const char *s, size_t n, const char *end)
{
    if (end < s || end > s + n)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    int base = data[0] % 38;
    if (base == 1)
        base = 0;
    size_t n = size - 1;
    char *s = fuzz_strndup(data + 1, n);
    char *end;
    char buf[128];

    double d = strtod(s, &end);
    check_end(s, n, end);
    float f = strtof(s, &end);
    check_end(s, n, end);
    long double ld = strtold(s, &end);
    check_end(s, n, end);
    (void)atof(s);
    (void)strtol(s, &end, base);
    check_end(s, n, end);
    (void)strtoul(s, &end, base);
    check_end(s, n, end);
    (void)strtoll(s, &end, base);
    check_end(s, n, end);
    (void)strtoull(s, &end, base);
    check_end(s, n, end);
    (void)strtoimax(s, &end, base);
    check_end(s, n, end);
    (void)strtoumax(s, &end, base);
    check_end(s, n, end);

    /* %.17g / %.9g round-trip every finite double / float exactly. */
    strfromd(buf, sizeof buf, "%.17g", d);
    if (d == d && strtod(buf, NULL) != d)
        abort();
    strfromf(buf, sizeof buf, "%.9g", f);
    if (f == f && strtof(buf, NULL) != f)
        abort();
    snprintf(buf, sizeof buf, "%La %Le", ld, ld);
    free(s);
    return 0;
}
