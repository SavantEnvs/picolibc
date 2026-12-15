/* POSIX TZ string parser (libc/time/tzset.c, tzcalc_limits.c): the first 8 bytes are a time_t,
 * the rest is TZ. TZ is set and re-parsed on every input, so no state carries across inputs. */
#include <time.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;
    time_t t;
    memcpy(&t, data, 8);
    char *tz = fuzz_strndup(data + 8, size - 8);
    setenv("TZ", tz, 1);
    tzset();
    struct tm r;
    char out[256];
    if (localtime_r(&t, &r)) {
        strftime(out, sizeof out, "%Z %z %c", &r);
        (void)mktime(&r);
    }
    free(tz);
    return 0;
}
