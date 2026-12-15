/* XDR decoding (libc/xdr): a composite record decoded from memory (xdrmem_create), then the same
 * bytes as a record-marked stream (xdrrec_create with a read callback); every decoded object is
 * released with xdr_free. */
#include <rpc/types.h>
#include <rpc/xdr.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct inner {
    int a;
    double d;
};

static bool_t xdr_inner(XDR *x, struct inner *p)
{
    return xdr_int(x, &p->a) && xdr_double(x, &p->d);
}

struct rec {
    int i;
    u_quad_t uh;
    char *s;
    char *b;
    u_int blen;
    int *arr;
    u_int alen;
    struct inner *opt;
    enum_t disc;
    union {
        int i;
        float f;
        char *s;
    } u;
    float f;
    bool_t flag;
    char op[8];
};

static bool_t xdr_u_str(XDR *x, char **s) { return xdr_string(x, s, 64); }

static const struct xdr_discrim arms[] = {
    {1, (xdrproc_t)xdr_int},
    {2, (xdrproc_t)xdr_float},
    {3, (xdrproc_t)xdr_u_str},
    {__dontcare__, NULL},
};

static bool_t xdr_rec(XDR *x, struct rec *r)
{
    return xdr_int(x, &r->i) && xdr_u_hyper(x, &r->uh) && xdr_string(x, &r->s, 256) &&
           xdr_bytes(x, &r->b, &r->blen, 256) &&
           xdr_array(x, (char **)&r->arr, &r->alen, 64, sizeof(int), (xdrproc_t)xdr_int) &&
           xdr_pointer(x, (char **)&r->opt, sizeof(struct inner), (xdrproc_t)xdr_inner) &&
           xdr_union(x, &r->disc, (char *)&r->u, arms, (xdrproc_t)xdr_void) &&
           xdr_float(x, &r->f) && xdr_bool(x, &r->flag) && xdr_opaque(x, r->op, sizeof r->op);
}

struct src {
    const uint8_t *p;
    size_t left;
};

static int readit(void *h, void *buf, int len)
{
    struct src *s = h;
    if (s->left == 0)
        return -1;
    size_t n = (size_t)len < s->left ? (size_t)len : s->left;
    memcpy(buf, s->p, n);
    s->p += n;
    s->left -= n;
    return (int)n;
}

static int writeit(void *h, void *buf, int len)
{
    (void)h;
    (void)buf;
    return len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    XDR x;
    struct rec r;

    memset(&r, 0, sizeof r);
    xdrmem_create(&x, (char *)data, (u_int)size, XDR_DECODE);
    xdr_rec(&x, &r);
    (void)xdr_getpos(&x);
    xdr_free((xdrproc_t)xdr_rec, (char *)&r);
    xdr_destroy(&x);

    struct src s = {data, size};
    memset(&r, 0, sizeof r);
    xdrrec_create(&x, 0, 0, &s, readit, writeit);
    x.x_op = XDR_DECODE;
    if (xdrrec_skiprecord(&x)) {
        xdr_rec(&x, &r);
        (void)xdrrec_eof(&x);
    }
    xdr_free((xdrproc_t)xdr_rec, (char *)&r);
    xdr_destroy(&x);
    return 0;
}
