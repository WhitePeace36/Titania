/* src/util/muldiv64.h, the arithmetic of the clock on the time stamp counter: on i386 in parts, with the same results to the last
 * bit. The expected values were calculated with Python's integers. */
#include "../src/util/muldiv64.h"
#include <stdio.h>

static const struct { uint64_t a, mul; uint32_t frac; uint64_t want; uint32_t left; } mul[] = {   /* factors of 0.1 to 5.7 GHz, and borders */
    { 0x0ull, 0x100000000ull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x100000000ull, 0xffffffffu, 0x1ull, 0xffffffffu },
    { 0x249effull, 0x100000000ull, 0xffffffffu, 0x249effull, 0xffffffffu },
    { 0xffffffffull, 0x100000000ull, 0xffffffffu, 0xffffffffull, 0xffffffffu },
    { 0x0ull, 0x6aaaaaaaull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x6aaaaaaaull, 0xffffffffu, 0x1ull, 0x6aaaaaa9u },
    { 0x249effull, 0x6aaaaaaaull, 0xffffffffu, 0xf4240ull, 0x953ceb55u },
    { 0xffffffffull, 0x6aaaaaaaull, 0xffffffffu, 0x6aaaaaaaull, 0x95555555u },
    { 0x0ull, 0x555c9e17ull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x555c9e17ull, 0xffffffffu, 0x1ull, 0x555c9e16u },
    { 0x249effull, 0x555c9e17ull, 0xffffffffu, 0xc360bull, 0x6c0faae8u },
    { 0xffffffffull, 0x555c9e17ull, 0xffffffffu, 0x555c9e17ull, 0xaaa361e8u },
    { 0x0ull, 0x45306eb3ull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x45306eb3ull, 0xffffffffu, 0x1ull, 0x45306eb2u },
    { 0x249effull, 0x45306eb3ull, 0xffffffffu, 0x9e5c9ull, 0x60bcbe4cu },
    { 0xffffffffull, 0x45306eb3ull, 0xffffffffu, 0x45306eb3ull, 0xbacf914cu },
    { 0x0ull, 0x2ce98b3aull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x2ce98b3aull, 0xffffffffu, 0x1ull, 0x2ce98b39u },
    { 0x249effull, 0x2ce98b3aull, 0xffffffffu, 0x66cbdull, 0x74b77ac5u },
    { 0xffffffffull, 0x2ce98b3aull, 0xffffffffu, 0x2ce98b3aull, 0xd31674c5u },
    { 0x0ull, 0x6ab851eaull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x6ab851eaull, 0xffffffffu, 0x1ull, 0x6ab851e9u },
    { 0x249effull, 0x6ab851eaull, 0xffffffffu, 0xf4434ull, 0x95100415u },
    { 0xffffffffull, 0x6ab851eaull, 0xffffffffu, 0x6ab851eaull, 0x9547ae15u },
    { 0x0ull, 0x6a9d036aull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x6a9d036aull, 0xffffffffu, 0x1ull, 0x6a9d0369u },
    { 0x249effull, 0x6a9d036aull, 0xffffffffu, 0xf404cull, 0x9569d295u },
    { 0xffffffffull, 0x6a9d036aull, 0xffffffffu, 0x6a9d036aull, 0x9562fc95u },
    { 0x0ull, 0x35555555ull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0x35555555ull, 0xffffffffu, 0x1ull, 0x35555554u },
    { 0x249effull, 0x35555555ull, 0xffffffffu, 0x7a120ull, 0xca9e75aau },
    { 0xffffffffull, 0x35555555ull, 0xffffffffu, 0x35555555ull, 0xcaaaaaaau },
    { 0x0ull, 0xa00000000ull, 0x0u, 0x0ull, 0x0u },
    { 0x1ull, 0xa00000000ull, 0xffffffffu, 0xaull, 0xffffffffu },
    { 0x249effull, 0xa00000000ull, 0xffffffffu, 0x16e35f6ull, 0xffffffffu },
    { 0xffffffffull, 0xa00000000ull, 0xffffffffu, 0x9fffffff6ull, 0xffffffffu },
    { 0x100000000ull, 0x6aaaaaaaull, 0xffffffffu, 0x6aaaaaaaull, 0xffffffffu },
    { 0xffffffffull, 0xffffffffull, 0xffffffffu, 0xffffffffull, 0x0u },
    { 0xffffffffull, 0x100000000ull, 0xffffffffu, 0xffffffffull, 0xffffffffu },
    { 0xffffffffull, 0x1ffffffffull, 0xffffffffu, 0x1fffffffeull, 0x0u },
    { 0x123456789abcdefull, 0x3ull, 0x7u, 0x369d036ull, 0x9d0369d4u },
    { 0xffffffffffffffull, 0xffffffffull, 0xffffffffu, 0xffffffff000000ull, 0x0u },
    { 0x123456789ull, 0x5a0000003ull, 0xffffffffu, 0x666666667ull, 0x9d0369au },   /* both at or above 2^32 */
};
static const struct { uint64_t n; uint32_t d; uint64_t want; uint32_t rem; } quot[] = {
    { 0x0ull, 100u, 0x0ull, 0u },
    { 0x0ull, 10000u, 0x0ull, 0u },
    { 0x0ull, 86400000u, 0x0ull, 0u },
    { 0x0ull, 600000000u, 0x0ull, 0u },
    { 0x63ull, 100u, 0x0ull, 99u },
    { 0x63ull, 10000u, 0x0ull, 99u },
    { 0x63ull, 86400000u, 0x0ull, 99u },
    { 0x63ull, 600000000u, 0x0ull, 99u },
    { 0x64ull, 100u, 0x1ull, 0u },
    { 0x64ull, 10000u, 0x0ull, 100u },
    { 0x64ull, 86400000u, 0x0ull, 100u },
    { 0x64ull, 600000000u, 0x0ull, 100u },
    { 0x2540be3ffull, 100u, 0x5f5e0ffull, 99u },
    { 0x2540be3ffull, 10000u, 0xf423full, 9999u },
    { 0x2540be3ffull, 86400000u, 0x73ull, 63999999u },
    { 0x2540be3ffull, 600000000u, 0x10ull, 399999999u },
    { 0xffffffffull, 100u, 0x28f5c28ull, 95u },
    { 0xffffffffull, 10000u, 0x68db8ull, 7295u },
    { 0xffffffffull, 86400000u, 0x31ull, 61367295u },
    { 0xffffffffull, 600000000u, 0x7ull, 94967295u },
    { 0x100000000ull, 100u, 0x28f5c28ull, 96u },
    { 0x100000000ull, 10000u, 0x68db8ull, 7296u },
    { 0x100000000ull, 86400000u, 0x31ull, 61367296u },
    { 0x100000000ull, 600000000u, 0x7ull, 94967296u },
    { 0x63ffffffffull, 100u, 0xffffffffull, 99u },
    { 0x63ffffffffull, 10000u, 0x28f5c28ull, 9599u },
    { 0x63ffffffffull, 86400000u, 0x136bull, 2329599u },
    { 0x63ffffffffull, 600000000u, 0x2cbull, 496729599u },
    { 0x6400000000ull, 100u, 0x100000000ull, 0u },
    { 0x6400000000ull, 10000u, 0x28f5c28ull, 9600u },
    { 0x6400000000ull, 86400000u, 0x136bull, 2329600u },
    { 0x6400000000ull, 600000000u, 0x2cbull, 496729600u },
    { 0xffffffffffffffffull, 100u, 0x28f5c28f5c28f5cull, 15u },
    { 0xffffffffffffffffull, 10000u, 0x68db8bac710cbull, 1615u },
    { 0xffffffffffffffffull, 86400000u, 0x31b5d43afeull, 51951615u },
    { 0xffffffffffffffffull, 600000000u, 0x72884f610ull, 109551615u },
    { 0xfffffffffffffff0ull, 100u, 0x28f5c28f5c28f5cull, 0u },
    { 0xfffffffffffffff0ull, 10000u, 0x68db8bac710cbull, 1600u },
    { 0xfffffffffffffff0ull, 86400000u, 0x31b5d43afeull, 51951600u },
    { 0xfffffffffffffff0ull, 600000000u, 0x72884f610ull, 109551600u },
    { 0x1db5be019ba4000ull, 100u, 0x4c0eb33751000ull, 0u },
    { 0x1db5be019ba4000ull, 10000u, 0xc2b4fdfe400ull, 0u },
    { 0x1db5be019ba4000ull, 86400000u, 0x5c4e37f0ull, 0u },
    { 0x1db5be019ba4000ull, 600000000u, 0xd4ac060ull, 0u },
};
template <uint32_t d> static bool same(uint64_t n, uint64_t want, uint32_t rem)   /* d is a constant wherever it is used */
{
    uint32_t r = 0;
    return tt_div64_32(n, d, &r) == want && r == rem;
}
int main()
{
    int bad = 0;
    for (auto &t : mul) {
        uint32_t f = t.frac;
        uint64_t got = tt_mul_q32(t.a, t.mul, &f);
        if (got != t.want || f != t.left) { bad++; printf("FAIL %#llx * %#llx: %#llx %#x\n", (unsigned long long)t.a, (unsigned long long)t.mul, (unsigned long long)got, f); }
    }
    for (auto &t : quot) {
        bool ok = t.d == 100 ? same<100>(t.n, t.want, t.rem) : t.d == 10000 ? same<10000>(t.n, t.want, t.rem) :
            t.d == 86400000 ? same<86400000>(t.n, t.want, t.rem) : same<600000000>(t.n, t.want, t.rem);
        if (!ok) { bad++; printf("FAIL %#llx / %u\n", (unsigned long long)t.n, t.d); }
    }
    if (!bad) printf("MULDIV64 OK\n");
    return bad != 0;
}
