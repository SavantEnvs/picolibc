/* mktime/timegm normalisation of a raw struct tm (libc/time/mktime.c validate_structure,
 * timegm.c), then the normalised result through gmtime_r/localtime_r/asctime_r. Input: 9 ints (the
 * struct tm fields, raw). TZ is a fixed DST zone, set again on every input so mktime's isdst
 * handling is reached; the TZ parser itself is the tz target's. */
#include <time.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 9 * 4)
        return 0;
    int f[9];
    memcpy(f, data, sizeof f);
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_sec = f[0]; tm.tm_min = f[1]; tm.tm_hour = f[2]; tm.tm_mday = f[3]; tm.tm_mon = f[4];
    tm.tm_year = f[5]; tm.tm_wday = f[6]; tm.tm_yday = f[7]; tm.tm_isdst = f[8];
    setenv("TZ", "EST5EDT,M3.2.0,M11.1.0", 1);
    tzset();

    char ab[128];
    struct tm t2 = tm, r;
    time_t t = mktime(&t2);
    if (t != (time_t)-1 && gmtime_r(&t, &r))
        asctime_r(&r, ab);
    t2 = tm;
    t = timegm(&t2);
    if (t != (time_t)-1 && localtime_r(&t, &r))
        asctime_r(&r, ab);
    return 0;
}
