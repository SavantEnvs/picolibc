/* regcomp/regexec/regerror/regfree (libc/posix/regcomp.c, engine.c).
 * byte0: cflags bits; rest split at the first NUL into pattern and subject. */
#include <regex.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    int cflags = 0;
    if (data[0] & 1) cflags |= REG_EXTENDED;
    if (data[0] & 2) cflags |= REG_ICASE;
    if (data[0] & 4) cflags |= REG_NOSUB;
    if (data[0] & 8) cflags |= REG_NEWLINE;
    int eflags = 0;
    if (data[0] & 0x10) eflags |= REG_NOTBOL;
    if (data[0] & 0x20) eflags |= REG_NOTEOL;
    data++, size--;

    const uint8_t *nul = memchr(data, 0, size);
    size_t plen = nul ? (size_t)(nul - data) : size;
    char *pat = malloc(plen + 1);
    memcpy(pat, data, plen);
    pat[plen] = 0;
    size_t slen = nul ? size - plen - 1 : 0;
    char *subj = malloc(slen + 1);
    if (slen)
        memcpy(subj, nul + 1, slen);
    subj[slen] = 0;

    regex_t re;
    char err[128];
    int r = regcomp(&re, pat, cflags);
    regerror(r, &re, err, sizeof err);
    if (r == 0) {
        regmatch_t m[8];
        regexec(&re, subj, 8, m, eflags);
        regfree(&re);
    }
    free(pat);
    free(subj);
    return 0;
}
