/* passwd and group line parsers (fgetpwent_r / fgetgrent_r) over fmemopen.
 * byte0 sizes the caller buffer (16..271 bytes) so the ERANGE paths are reached. */
#define _GNU_SOURCE
#include <stdio.h>
#include <pwd.h>
#include <grp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile size_t sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;
    size_t blen = 16 + data[0];
    char *buf = malloc(blen);
    FILE *fp = fmemopen((void *)(data + 1), size - 1, "r");
    if (fp) {
        struct passwd pw, *pr;
        for (int i = 0; i < 64 && fgetpwent_r(fp, &pw, buf, blen, &pr) == 0 && pr; i++)
            sink += strlen(pr->pw_name) +
                    strlen(pr->pw_dir) + strlen(pr->pw_shell) + pr->pw_uid + pr->pw_gid;
        fclose(fp);
    }
    fp = fmemopen((void *)(data + 1), size - 1, "r");
    if (fp) {
        struct group gr, *gp;
        for (int i = 0; i < 64 && fgetgrent_r(fp, &gr, buf, blen, &gp) == 0 && gp; i++) {
            sink += strlen(gp->gr_name) + gp->gr_gid;
            for (char **m = gp->gr_mem; m && *m; m++)
                sink += strlen(*m);
        }
        fclose(fp);
    }
    free(buf);
    return 0;
}
