/* tinystdio scanf engine (libc/stdio/vfscanf.c, conv_flt.c): sscanf with one of a set of fixed
 * formats, then the same bytes through fmemopen + fscanf/getline/fgetc/ungetc. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    unsigned sel = data[0];
    char *s = fuzz_strndup(data + 1, size - 1);
    int i1 = 0, i2 = 0, n = 0;
    unsigned u = 0;
    long long ll = 0;
    double d = 0;
    long double ld = 0;
    float f = 0;
    char b1[64], b2[64], c5[5];
    short h = 0;
    unsigned char hh = 0;
    void *p = 0;

    switch (sel % 12) {
    case 0: sscanf(s, "%d %lf %63s%n", &i1, &d, b1, &n); break;
    case 1: sscanf(s, "%63[^,],%x", b1, &u); break;
    case 2: sscanf(s, "%5c%lld%Lf", c5, &ll, &ld); break;
    case 3: sscanf(s, "%a %i %o", &f, &i1, &u); break;
    case 4: sscanf(s, "%63[a-zA-Z0-9_-]%*[ \t]%63[^]]", b1, b2); break;
    case 5: sscanf(s, "%le%n%Le", &d, &n, &ld); break;
    case 6: sscanf(s, "%hd %hhx %p %u", &h, &hh, &p, &u); break;
    case 7: sscanf(s, "%2$d %1$63s", b1, &i2); break;
    case 8: sscanf(s, "%Lg %g %lg", &ld, &f, &d); break;
    case 9: sscanf(s, "%10lli%%%5d %c", &ll, &i1, b1); break;
    case 10: sscanf(s, " %63[^\n]%n %lf", b1, &n, &d); break;
    default: sscanf(s, "%x.%x.%x.%x:%d", &u, &u, &u, &u, &i1); break;
    }

    FILE *fp = fmemopen((void *)(data + 1), size - 1, "r");
    if (fp) {
        while (fscanf(fp, "%lf%63s", &d, b1) > 0)
            ;
        clearerr(fp);
        rewind(fp);
        int c = fgetc(fp);
        if (c != EOF)
            ungetc(c, fp);
        char *line = NULL;
        size_t cap = 0;
        while (getline(&line, &cap, fp) > 0)
            ;
        free(line);
        fclose(fp);
    }
    free(s);
    return 0;
}
