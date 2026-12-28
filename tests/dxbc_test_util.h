#ifndef TITANIA_DXBC_TEST_UTIL_H
#define TITANIA_DXBC_TEST_UTIL_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void dxbc_test_wr32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static uint32_t dxbc_test_rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void dxbc_test_md5_block(uint32_t s[4], const unsigned char *p)
{
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };
    static const unsigned R[16] = { 7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21 };
    uint32_t x[16], a = s[0], b = s[1], c = s[2], d = s[3];
    for (int i = 0; i < 16; i++) x[i] = dxbc_test_rd32(p + 4 * i);
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16)      { f = (b & c) | (~b & d); g = (uint32_t)i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (uint32_t)((5 * i + 1) & 15); }
        else if (i < 48) { f = b ^ c ^ d;          g = (uint32_t)((3 * i + 5) & 15); }
        else             { f = c ^ (b | ~d);       g = (uint32_t)((7 * i) & 15); }
        f += a + K[i] + x[g];
        unsigned r = R[(i >> 4) * 4 + (i & 3)];
        a = d; d = c; c = b; b += (f << r) | (f >> (32 - r));
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

/* Stamp the DXBC 16-byte MD5 checksum at bytes 4..19. */
static void dxbc_test_stamp_md5(unsigned char *d, size_t n)
{
    uint32_t s[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const unsigned char *p = d + 20;
    size_t len = n - 20, full = len & ~(size_t)63, left = len - full;
    for (size_t i = 0; i < full; i += 64) dxbc_test_md5_block(s, p + i);
    uint32_t bits = (uint32_t)(len * 8);
    unsigned char b[64];
    memset(b, 0, sizeof(b));
    if (left >= 56) {
        memcpy(b, p + full, left);
        b[left] = 0x80;
        dxbc_test_md5_block(s, b);
        memset(b, 0, sizeof(b));
        dxbc_test_wr32(b, bits);
    } else {
        dxbc_test_wr32(b, bits);
        memcpy(b + 4, p + full, left);
        b[4 + left] = 0x80;
    }
    dxbc_test_wr32(b + 60, (bits >> 2) | 1u);
    dxbc_test_md5_block(s, b);
    for (int i = 0; i < 4; i++) dxbc_test_wr32(d + 4 + 4 * i, s[i]);
}

/* Wrap a compiled DXBC shader blob into a valid-MD5 LIBH+LIBF library container exposing fn_name. */
static unsigned char *dxbc_test_wrap_lib(const void *sh_ptr, size_t sh_len, const char *fn_name, size_t *out_len)
{
    const unsigned char *sd = (const unsigned char *)sh_ptr;
    if (!sd || sh_len < 32 || memcmp(sd, "DXBC", 4) != 0) return NULL;
    uint32_t n = dxbc_test_rd32(sd + 28);
    if (n > 64) return NULL;

    size_t nlen = strlen(fn_name) + 1;
    size_t lfs0_sz = (16 + nlen + 3) & ~(size_t)3;
    unsigned char *lfs0 = (unsigned char *)calloc(1, lfs0_sz);
    if (!lfs0) return NULL;
    dxbc_test_wr32(lfs0 + 0, 16);
    dxbc_test_wr32(lfs0 + 4, 0);
    dxbc_test_wr32(lfs0 + 8, 0);
    dxbc_test_wr32(lfs0 + 12, 16);
    memcpy(lfs0 + 16, fn_name, nlen);

    size_t in_total = 32 + 4 * (n + 1);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t off = dxbc_test_rd32(sd + 32 + 4 * i);
        uint32_t csz = dxbc_test_rd32(sd + off + 4);
        in_total = ((in_total + 3) & ~(size_t)3) + 8 + csz;
    }
    in_total = ((in_total + 3) & ~(size_t)3) + 8 + lfs0_sz;
    unsigned char *inner = (unsigned char *)calloc(1, in_total);
    if (!inner) { free(lfs0); return NULL; }
    memcpy(inner, "DXBC", 4);
    dxbc_test_wr32(inner + 20, 1);
    dxbc_test_wr32(inner + 28, n + 1);
    size_t cur = 32 + 4 * (n + 1);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t off = dxbc_test_rd32(sd + 32 + 4 * i);
        uint32_t tag = dxbc_test_rd32(sd + off);
        uint32_t csz = dxbc_test_rd32(sd + off + 4);
        cur = (cur + 3) & ~(size_t)3;
        dxbc_test_wr32(inner + 32 + 4 * i, (uint32_t)cur);
        dxbc_test_wr32(inner + cur, tag);
        dxbc_test_wr32(inner + cur + 4, csz);
        memcpy(inner + cur + 8, sd + off + 8, csz);
        cur += 8 + csz;
    }
    cur = (cur + 3) & ~(size_t)3;
    dxbc_test_wr32(inner + 32 + 4 * n, (uint32_t)cur);
    dxbc_test_wr32(inner + cur, 0x3053464Cu /* LFS0 */);
    dxbc_test_wr32(inner + cur + 4, (uint32_t)lfs0_sz);
    memcpy(inner + cur + 8, lfs0, lfs0_sz);
    cur += 8 + lfs0_sz;
    dxbc_test_wr32(inner + 24, (uint32_t)cur);
    dxbc_test_stamp_md5(inner, cur);
    free(lfs0);

    unsigned char libh[32];
    memset(libh, 0, sizeof(libh));
    dxbc_test_wr32(libh + 0, 8);
    strcpy((char *)libh + 8, "TestLib");

    size_t lib_total = 32 + 8 + 8 + sizeof(libh) + 8 + cur;
    unsigned char *lib = (unsigned char *)calloc(1, lib_total);
    if (!lib) { free(inner); return NULL; }
    memcpy(lib, "DXBC", 4);
    dxbc_test_wr32(lib + 20, 1);
    dxbc_test_wr32(lib + 28, 2);
    size_t o0 = 40;
    dxbc_test_wr32(lib + 32, (uint32_t)o0);
    dxbc_test_wr32(lib + o0, 0x4842494Cu /* LIBH */);
    dxbc_test_wr32(lib + o0 + 4, (uint32_t)sizeof(libh));
    memcpy(lib + o0 + 8, libh, sizeof(libh));
    size_t o1 = o0 + 8 + sizeof(libh);
    dxbc_test_wr32(lib + 36, (uint32_t)o1);
    dxbc_test_wr32(lib + o1, 0x4642494Cu /* LIBF */);
    dxbc_test_wr32(lib + o1 + 4, (uint32_t)cur);
    memcpy(lib + o1 + 8, inner, cur);
    size_t end = o1 + 8 + cur;
    dxbc_test_wr32(lib + 24, (uint32_t)end);
    dxbc_test_stamp_md5(lib, end);
    free(inner);
    *out_len = end;
    return lib;
}

#endif /* TITANIA_DXBC_TEST_UTIL_H */
