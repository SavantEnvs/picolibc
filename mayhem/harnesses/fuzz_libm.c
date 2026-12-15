/* libm (libm/): byte0 picks a function group, then raw float/double arguments. Besides
 * UBSan/ASan, checks contracts every libm must hold, so wrong-value bugs surface as aborts:
 * lgamma of a finite non-pole argument below 2^100 is finite (26eecd95fe returned inf for
 * -0x1p-70..-0x1p-64), sin/cos of a finite argument lie in [-1,1], exp is never negative. */
#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int pole_f(float x) { return x <= 0 && floorf(x) == x; }
static int pole(double x) { return x <= 0 && floor(x) == x; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 17)
        return 0;
    float xf, yf;
    double x, y;
    memcpy(&xf, data + 1, 4);
    memcpy(&yf, data + 5, 4);
    memcpy(&x, data + 1, 8);
    memcpy(&y, data + 9, 8);
    int sg, q;
    switch (data[0] % 8) {
    case 0: {
        int ok = isfinite(xf) && fabsf(xf) < 0x1p100f && !pole_f(xf);
        if (ok && !isfinite(lgammaf(xf)))
            abort();
        if (ok && !isfinite(lgammaf_r(xf, &sg)))
            abort();
        (void)tgammaf(xf);
        break;
    }
    case 1: {
        int ok = isfinite(x) && fabs(x) < 0x1p100 && !pole(x);
        if (ok && !isfinite(lgamma(x)))
            abort();
        if (ok && !isfinite(lgamma_r(x, &sg)))
            abort();
        (void)tgamma(x);
        break;
    }
    case 2: {
        if (isfinite(xf) && (fabsf(sinf(xf)) > 1 || fabsf(cosf(xf)) > 1))
            abort();
        if (isfinite(x) && (fabs(sin(x)) > 1 || fabs(cos(x)) > 1))
            abort();
        float sv, cv;
        sincosf(xf, &sv, &cv);
        (void)tanf(xf);
        (void)tan(x);
        break;
    }
    case 3:
        (void)powf(xf, yf); (void)pow(x, y); (void)hypot(x, y); (void)atan2(x, y);
        break;
    case 4:
        if (expf(xf) < 0 || exp(x) < 0)
            abort();
        (void)logf(xf); (void)log(x); (void)log1p(x); (void)expm1(x); (void)cbrt(x);
        break;
    case 5:
        (void)remquof(xf, yf, &q); (void)remquo(x, y, &q); (void)fmod(x, y); (void)remainder(x, y);
        break;
    case 6:
        (void)fma(x, y, x); (void)fmaf(xf, yf, xf); (void)nextafter(x, y);
        (void)nexttowardf(xf, (long double)y); (void)scalbn(x, (int)(int8_t)data[16] * 16);
        break;
    default:
        (void)erff(xf); (void)erfc(x); (void)j0(x); (void)y1(x); (void)jn(data[16] % 64, x);
        (void)asinh(x); (void)acosh(x); (void)atanh(x);
        break;
    }
    return 0;
}
