/* getdate_r with a DATEMSK template file (libc/time/getdate_r.c): input is
 * <templates> NUL <date string>; the templates are written to <TMPDIR>/<unique>.msk and DATEMSK is
 * pointed at it on every input. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *tmpl, *str;
    fuzz_split(data, size, &tmpl, &str);
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    char path[512];
    snprintf(path, sizeof path, "%s/pldatemsk-%ld.msk", tmp, (long)getpid());
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(tmpl, f);
        fclose(f);
        setenv("DATEMSK", path, 1);
        struct tm tm;
        memset(&tm, 0, sizeof tm);
        if (getdate_r(str, &tm) == 0) {
            char out[128];
            strftime(out, sizeof out, "%c", &tm);
        }
        unlink(path);
    }
    free(tmpl);
    free(str);
    return 0;
}
