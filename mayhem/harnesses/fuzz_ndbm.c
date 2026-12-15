/* ndbm on an attacker-supplied database file (libc/search/ndbm.c, hash.c, hash_page.c,
 * hash_bigkey.c, hash_buf.c): the input is written to <TMPDIR>/<unique>.db, opened read-write with
 * dbm_open, every key is fetched (bounded), then the first record is re-stored from harness-owned copies, a new key derived from the
 * input is stored and deleted (the write path: hash_page.c splits, hash_bigkey.c, hash_buf.c
 * flushes), and the file is removed. */
#include <fcntl.h>
#include <ndbm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile size_t sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    char base[512], path[520];
    snprintf(base, sizeof base, "%s/pldbm-%ld", tmp, (long)getpid());
    snprintf(path, sizeof path, "%s.db", base);
    FILE *f = fopen(path, "wb");
    if (!f)
        return 0;
    fwrite(data, 1, size, f);
    fclose(f);

    DBM *db = dbm_open(base, O_RDWR, 0600);
    if (db) {
        int n = 0;
        for (datum k = dbm_firstkey(db); k.dptr && n < 4096; k = dbm_nextkey(db), n++) {
            datum v = dbm_fetch(db, k);
            sink += k.dsize + (v.dptr ? (size_t)v.dsize : 0);
        }
        /* dbm_firstkey/dbm_fetch return datums that point into the library's page buffer, which
         * the store path (__delpair, then __addel) rewrites; pass dbm_store copies the harness owns.
         * No real record is larger than the file holding it: an oversized (e.g. wrapped negative) dsize from a
         * corrupt page is left to the fetch loop above and the REPLACE step is skipped. */
        datum k = dbm_firstkey(db);
        if (k.dptr && k.dsize <= size) {
            datum kc = { malloc(k.dsize ? (size_t)k.dsize : 1), k.dsize };
            if (kc.dptr) {
                memcpy(kc.dptr, k.dptr, (size_t)k.dsize);
                datum v = dbm_fetch(db, kc);
                if (v.dptr && v.dsize <= size) {
                    datum vc = { malloc(v.dsize ? (size_t)v.dsize : 1), v.dsize };
                    if (vc.dptr) {
                        memcpy(vc.dptr, v.dptr, (size_t)v.dsize);
                        (void)dbm_store(db, kc, vc, DBM_REPLACE);
                        free(vc.dptr);
                    }
                }
                free(kc.dptr);
            }
        }
        /* A key and value cut from the input itself, so the fuzzer controls sizes (big keys/pages). */
        size_t half = size / 2;
        datum nk = { (void *)data, half ? half : size };
        datum nv = { (void *)(data + half), size - half };
        if (nk.dsize > 0) {
            (void)dbm_store(db, nk, nv, DBM_INSERT);
            (void)dbm_delete(db, nk);
        }
        (void)dbm_error(db);
        dbm_close(db);
    }
    unlink(path);
    return 0;
}
