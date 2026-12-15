/* strptime (libc/time/strptime_l.c), then strftime/mktime/timegm/asctime_r on the result.
 * Input: <format> NUL <string>. */
#define _GNU_SOURCE
#include <time.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *fmt, *str;
    fuzz_split(data, size, &fmt, &str);
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    char *end = strptime(str, fmt, &tm);
    if (end) {
        /* Contract check: on success strptime must return a pointer inside str
         * (at most its terminating NUL). It fires on a real picolibc bug: the
         * `default:` case in strptime_l.c:448 runs `*++buf == c` and can step
         * past the NUL; when str's allocation holds a second NUL, ASan stays
         * silent and only this check catches the bad return value. */
        if (end < str || end > str + strlen(str))
            abort();
        char out[256], ab[128];
        strftime(out, sizeof out, fmt, &tm);
        strftime(out, sizeof out, "%c %x %X %G %V %U %z %Z %j %s", &tm);
        asctime_r(&tm, ab);
        struct tm t2 = tm;
        (void)mktime(&t2);
        t2 = tm;
        (void)timegm(&t2);
    }
    free(fmt);
    free(str);
    return 0;
}
