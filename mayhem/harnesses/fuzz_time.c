/* struct tm / time_t formatters: asctime_r (libc/time/asctime_r.c), strftime, wcsftime, gmtime_r,
 * localtime_r, ctime_r. Input: 9 ints (the struct tm fields, raw), an 8-byte time_t, then a
 * strftime format. mktime/timegm on a raw struct tm are fuzzed by fuzz_mktime.c: their
 * normalisation loop can take ~70M iterations per call on huge tm_mday and would starve these. */
#include <time.h>
#include <wchar.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 9 * 4 + 8)
        return 0;
    int f[9];
    memcpy(f, data, sizeof f);
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_sec = f[0]; tm.tm_min = f[1]; tm.tm_hour = f[2]; tm.tm_mday = f[3]; tm.tm_mon = f[4];
    tm.tm_year = f[5]; tm.tm_wday = f[6]; tm.tm_yday = f[7]; tm.tm_isdst = f[8];
    time_t t;
    memcpy(&t, data + 36, 8);
    char *fmt = fuzz_strndup(data + 44, size - 44);

    /* POSIX sizes asctime_r's buffer for 4-digit years; picolibc bounds its output, but a larger
     * buffer keeps wide years from being reported as overflows of the caller's array. */
    char ab[128];
    asctime_r(&tm, ab);
    char out[512];
    strftime(out, sizeof out, fmt, &tm);
    wchar_t wout[256], wfmt[64];
    size_t i;
    for (i = 0; i < 63 && fmt[i]; i++)
        wfmt[i] = (unsigned char)fmt[i];
    wfmt[i] = 0;
    wcsftime(wout, 256, wfmt, &tm);

    struct tm r;
    if (gmtime_r(&t, &r))
        asctime_r(&r, ab);
    if (localtime_r(&t, &r))
        strftime(out, sizeof out, "%c %Z %z", &r);
    ctime_r(&t, ab);
    free(fmt);
    return 0;
}
