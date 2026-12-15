/* Charset conversion (libc/iconv) and the multibyte decoders behind mbrtowc/mbsrtowcs/mbrtoc16/
 * mbrtoc32 (libc/stdlib/mbtowc_r.c, libc/uchar). bytes 0-1 pick the from/to charsets, byte 2 the
 * conversion mode and chunk size; the rest is the text. The locale is set on every input. */
#include <iconv.h>
#include <limits.h>
#include <locale.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <uchar.h>

static const char *const charsets[] = {
    "UTF-8", "UCS-2", "UCS-2LE", "UCS-2BE", "UCS-4", "UCS-4LE", "UCS-4BE", "ISO-8859-1",
    "ISO-8859-2", "ISO-8859-5", "ISO-8859-7", "ISO-8859-8", "ISO-8859-11", "ISO-8859-16",
    "CP437", "CP720", "CP850", "CP866", "CP874", "CP1251", "CP1252", "CP1255", "CP1258",
    "KOI8-R", "KOI8-U", "GEORGIAN-PS", "PT154", "KOI8-T", "JIS", "EUC-JP", "SHIFT-JIS", "ASCII",
};
#define NCS (sizeof charsets / sizeof charsets[0])
static const char *const modes[] = {"", "//IGNORE", "//TRANSLIT", "//NON_IDENTICAL_DISCARD"};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;
    const char *from = charsets[data[0] % NCS], *to = charsets[data[1] % NCS];
    char tobuf[64];
    strcpy(tobuf, to);
    strcat(tobuf, modes[data[2] & 3]);
    size_t chunk = 1 + (data[2] >> 2);
    const uint8_t *text = data + 3;
    size_t tlen = size - 3;

    iconv_t cd = iconv_open(tobuf, from);
    if (cd != (iconv_t)-1) {
        char *in = malloc(tlen + 1);
        memcpy(in, text, tlen);
        char *ip = in;
        size_t left = tlen;
        char out[256];
        while (left) {
            size_t ilen = left < chunk ? left : chunk;
            size_t before = ilen;
            char *op = out;
            size_t olen = sizeof out;
            size_t r = iconv(cd, &ip, &ilen, &op, &olen);
            left -= before - ilen;
            if (r == (size_t)-1 && before == ilen && olen == sizeof out) {
                /* no progress: skip one byte, as a caller recovering from EILSEQ would */
                ip++;
                left--;
            }
        }
        char *op = out;
        size_t olen = sizeof out;
        iconv(cd, NULL, NULL, &op, &olen);
        iconv_close(cd);
        free(in);
    }

    char loc[64] = "C.";
    strcat(loc, from);
    if (setlocale(LC_ALL, loc)) {
        mbstate_t st;
        memset(&st, 0, sizeof st);
        const char *p = (const char *)text;
        size_t left = tlen;
        wchar_t wc;
        while (left) {
            size_t r = mbrtowc(&wc, p, left, &st);
            if (r == (size_t)-1) {
                memset(&st, 0, sizeof st);
                r = 1;
            } else if (r == (size_t)-2) {
                break;
            } else if (r == 0) {
                r = 1;
            } else {
                char mb[MB_LEN_MAX];
                mbstate_t ost;
                memset(&ost, 0, sizeof ost);
                wcrtomb(mb, wc, &ost);
            }
            p += r;
            left -= r;
        }
        /* mbsrtowcs needs a NUL *character*, which is 2 bytes in UCS-2 and 4 in UCS-4:
         * pad with 8 zero bytes so every encoding sees one at any alignment. */
        char *nt = calloc(tlen + 8, 1);
        memcpy(nt, text, tlen);
        const char *src = nt;
        wchar_t wbuf[128];
        memset(&st, 0, sizeof st);
        size_t n = mbsrtowcs(wbuf, &src, 127, &st);
        if (n != (size_t)-1) {
            wbuf[n] = 0;
            const wchar_t *ws = wbuf;
            char back[128 * MB_LEN_MAX];
            memset(&st, 0, sizeof st);
            wcsrtombs(back, &ws, sizeof back, &st);
        }
        char16_t c16;
        char32_t c32;
        p = nt;
        left = tlen;
        memset(&st, 0, sizeof st);
        while (left) {
            size_t r = mbrtoc16(&c16, p, left, &st);
            if (r == (size_t)-3)
                continue;
            if (r == (size_t)-1 || r == (size_t)-2 || r == 0)
                break;
            p += r;
            left -= r;
        }
        memset(&st, 0, sizeof st);
        if (tlen && mbrtoc32(&c32, nt, tlen, &st) < (size_t)-3) {
            char mb[MB_LEN_MAX];
            memset(&st, 0, sizeof st);
            c32rtomb(mb, c32, &st);
        }
        free(nt);
        setlocale(LC_ALL, "C");
    }
    return 0;
}
