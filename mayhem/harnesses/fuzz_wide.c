/* Wide-character stdio and number parsing (libc/stdio vfwscanf/vfwprintf instantiations,
 * wcstod, wcstol): every 2 input bytes after byte0 form one wchar_t; byte0 picks the swscanf
 * format. Results go back out through swprintf. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    size_t n = (size - 1) / 2;
    wchar_t *ws = calloc(n + 1, sizeof(wchar_t));
    for (size_t i = 0; i < n; i++)
        ws[i] = data[1 + 2 * i] | (data[2 + 2 * i] << 8);

    int i1 = 0, cnt = 0;
    double d = 0;
    long double ld = 0;
    long long ll = 0;
    wchar_t w1[32], w2[32];
    char c1[32];
    switch (data[0] % 6) {
    case 0: swscanf(ws, L"%d %lf %31ls%n", &i1, &d, w1, &cnt); break;
    case 1: swscanf(ws, L"%31l[^,],%lli", w1, &ll); break;
    case 2: swscanf(ws, L"%Lg %31s", &ld, c1); break;
    case 3: swscanf(ws, L"%a %x %31lc", &d, (unsigned *)&i1, w2); break;
    case 4: swscanf(ws, L"%31l[a-z0-9] %Le", w1, &ld); break;
    default: swscanf(ws, L"%5d%%%o %31ls", &i1, (unsigned *)&cnt, w2); break;
    }
    wchar_t *end;
    d = wcstod(ws, &end);
    if (end < ws || end > ws + n)
        abort();
    (void)wcstof(ws, &end);
    ld = wcstold(ws, &end);
    ll = wcstoll(ws, &end, data[0] % 37 == 1 ? 0 : data[0] % 37);
    (void)wcstoull(ws, &end, 16);
    (void)wcstol(ws, &end, 0);

    wchar_t out[256];
    swprintf(out, 256, L"%g %Le %lld %.20ls", d, ld, ll, ws);
    free(ws);
    return 0;
}
