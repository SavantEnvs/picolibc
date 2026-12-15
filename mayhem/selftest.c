/* Known-answer checks for the picolibc APIs the fuzz harnesses reach. Each line is
 * "<name> <result>"; mayhem/test.sh compares every line with its expected value. */
#define _GNU_SOURCE
#include <fnmatch.h>
#include <iconv.h>
#include <locale.h>
#include <math.h>
#include <monetary.h>
#include <regex.h>
#include <rpc/types.h>
#include <rpc/xdr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

int main(void)
{
    char buf[256];

    /* regex */
    regex_t re;
    regmatch_t m[3];
    int r = regcomp(&re, "([a-z]+)@([a-z]+)\\.com", REG_EXTENDED);
    if (r == 0 && regexec(&re, "mail bob@example.com now", 3, m, 0) == 0)
        printf("regex %d-%d %d-%d\n", (int)m[1].rm_so, (int)m[1].rm_eo, (int)m[2].rm_so, (int)m[2].rm_eo);
    else
        printf("regex fail\n");
    if (r == 0)
        regfree(&re);

    /* scanf */
    int i = 0;
    double d = 0;
    char w[16] = "";
    int n = sscanf("42 3.5 hello", "%d %lf %15s", &i, &d, w);
    printf("sscanf %d %d %g %s\n", n, i, d, w);

    /* strtod / strtol */
    char *end;
    d = strtod("0x1.8p3xyz", &end);
    printf("strtod %g %s\n", d, end);
    printf("strtol %ld %lu\n", strtol("-zz", NULL, 36), strtoul("777", NULL, 8));

    /* printf */
    snprintf(buf, sizeof buf, "%+08.3f|%-6x|%.2e|%La", 3.14159, 255u, 12345.678, 1.0L);
    printf("printf %s\n", buf);

    /* strptime / strftime / asctime_r */
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    strptime("2024-02-29 13:45:07", "%Y-%m-%d %H:%M:%S", &tm);
    time_t t = timegm(&tm);
    strftime(buf, sizeof buf, "%A %j %U", &tm);
    printf("strptime %lld %s\n", (long long)t, buf);
    asctime_r(&tm, buf);
    printf("asctime %s", buf);
    tm.tm_mon = 13;
    asctime_r(&tm, buf);
    printf("asctime_badmon %s", buf);

    /* TZ */
    setenv("TZ", "EST5EDT,M3.2.0,M11.1.0", 1);
    tzset();
    t = 1720000000;
    struct tm lt;
    localtime_r(&t, &lt);
    strftime(buf, sizeof buf, "%H:%M %Z %z", &lt);
    printf("tz %s\n", buf);

    /* fnmatch */
    printf("fnmatch %d %d %d\n", fnmatch("*.[ch]", "main.c", 0), fnmatch("a/*", "a/b/c", FNM_PATHNAME),
           fnmatch("[!x]?z", "abz", 0));

    /* libm */
    printf("lgammaf %.4f %.4f\n", (double)lgammaf(-0x1p-67f), (double)lgammaf(10.0f));
    printf("libm %.6f %.6f %.6f\n", sin(1.0), pow(2.0, 0.5), log(10.0));

    /* iconv */
    iconv_t cd = iconv_open("UTF-8", "ISO-8859-1");
    if (cd != (iconv_t)-1) {
        char in[] = "caf\xe9", *ip = in, *op = buf;
        size_t il = 4, ol = sizeof buf;
        iconv(cd, &ip, &il, &op, &ol);
        *op = 0;
        printf("iconv");
        for (char *p = buf; *p; p++)
            printf(" %02x", (unsigned char)*p);
        printf("\n");
        iconv_close(cd);
    } else {
        printf("iconv fail\n");
    }

    /* mbrtowc in a UTF-8 locale */
    if (setlocale(LC_ALL, "C.UTF-8")) {
        wchar_t wc = 0;
        mbstate_t st;
        memset(&st, 0, sizeof st);
        size_t l = mbrtowc(&wc, "\xe2\x82\xac", 3, &st);
        printf("mbrtowc %d %x\n", (int)l, (unsigned)wc);
        setlocale(LC_ALL, "C");
    } else {
        printf("mbrtowc fail\n");
    }

    /* XDR */
    char xb[] = {0, 0, 0, 7, 0, 0, 0, 3, 'a', 'b', 'c', 0};
    XDR x;
    int xi = 0;
    char *xs = NULL;
    xdrmem_create(&x, xb, sizeof xb, XDR_DECODE);
    if (xdr_int(&x, &xi) && xdr_string(&x, &xs, 16))
        printf("xdr %d %s\n", xi, xs);
    else
        printf("xdr fail\n");
    xdr_free((xdrproc_t)xdr_wrapstring, (char *)&xs);

    /* strfmon */
    strfmon(buf, sizeof buf, "[%n] [%10.2n]", 1234.5, -7.25);
    printf("strfmon %s\n", buf);
    return 0;
}
