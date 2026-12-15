/* tinystdio printf engine (libc/stdio/vfprintf.c, dtoa_ryu.c, dtoa_engine.c) and ecvt/fcvt/gcvt:
 * one conversion built from fuzzed flags/width/precision/length, with fuzzed values. The spec is
 * built here so the conversion always gets an argument of the type it expects. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 20)
        return 0;
    uint8_t sel = data[0], flags = data[1];
    int width = (int8_t)data[2] * 4, prec = (int8_t)data[3] * 4;
    double d;
    long double ld = 0;
    long long ll;
    memcpy(&d, data + 4, 8);
    memcpy(&ll, data + 12, 8);
    if (size >= 30)
        memcpy(&ld, data + 20, 10);

    char fmt[32], *p = fmt;
    *p++ = '%';
    if (flags & 1) *p++ = '-';
    if (flags & 2) *p++ = '+';
    if (flags & 4) *p++ = ' ';
    if (flags & 8) *p++ = '#';
    if (flags & 16) *p++ = '0';
    *p++ = '*';
    *p++ = '.';
    *p++ = '*';
    static const char fconv[] = "fFeEgGaA";
    static const char iconv_[] = "diouxXc";
    unsigned kind = sel % 4;
    char conv = kind >= 2 ? iconv_[(sel / 4) % 7] : fconv[(sel / 4) % 8];
    if (kind == 1)
        *p++ = 'L';
    if (kind == 3 && conv != 'c') {
        *p++ = 'l';
        *p++ = 'l';
    }
    *p++ = conv;
    *p = 0;

    char small[16], big[4096], *heap = NULL;
#define RUN(v) do {                                     \
        snprintf(small, sizeof small, fmt, width, prec, v); \
        snprintf(big, sizeof big, fmt, width, prec, v);     \
        if (asprintf(&heap, fmt, width, prec, v) >= 0)      \
            free(heap);                                     \
    } while (0)
    if (kind == 0)
        RUN(d);
    else if (kind == 1)
        RUN(ld);
    else if (kind == 3 && conv != 'c')
        RUN(ll);
    else
        RUN((int)ll);

    int dec, sign;
    char gbuf[64];
    int nd = data[3] % 40;
    (void)ecvt(d, nd, &dec, &sign);
    (void)fcvt(d, nd, &dec, &sign);
    (void)gcvt(d, nd % 17 + 1, gbuf);
    return 0;
}
