/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 COM32 (H84-AV-12 Part 32 + H87-PRF-06):
 * Fault-safe COM & export out-pointer handling, multi-out non-clobber, zero refcount/blob leaks,
 * SysvScopedLock sweep, and x64 XMM6-15 preservation across:
 *   src/d3d10.cpp, src/d3dcompiler.cpp, src/d3dcompiler_link.cpp, src/d3d_native.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <unknwn.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static __attribute__((noinline)) void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

#define CANARY_PTR ((void *)(uintptr_t)0x5a5a5a5a)
#define D3DERR_INVALIDCALL_H ((HRESULT)0x8876086c)
#define D3DXERR_INVALIDDATA_H ((HRESULT)0x88760b59)

#define VTBL_CALL(obj, idx, fn_t, ...) (((fn_t)(*(void ***)(obj))[(idx)])((obj), ##__VA_ARGS__))
#define VTBL_CALL0(obj, idx, fn_t)     (((fn_t)(*(void ***)(obj))[(idx)])((obj)))

static ULONG peek_refcount(void *u)
{
    typedef ULONG (WINAPI *ar_t)(void *);
    VTBL_CALL0(u, 1, ar_t);
    return VTBL_CALL0(u, 2, ar_t);
}
static ULONG com_release(void *u)
{
    typedef ULONG (WINAPI *rel_t)(void *);
    return VTBL_CALL0(u, 2, rel_t);
}
static HRESULT com_qi(void *u, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    return VTBL_CALL(u, 0, qi_t, iid, out);
}
static void *blob_ptr(void *b)
{
    typedef void *(WINAPI *gp_t)(void *);
    return VTBL_CALL0(b, 3, gp_t);
}
static SIZE_T blob_size(void *b)
{
    typedef SIZE_T (WINAPI *gs_t)(void *);
    return VTBL_CALL0(b, 4, gs_t);
}

static void wr32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static const GUID kIID_IUnknown_      = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ID3D10Blob_    = { 0x8ba5fb08, 0x5195, 0x40e2, { 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02 } };
static const GUID kIID_ID3D10StateBlock_ = { 0x0803425a, 0x57f5, 0x4dd6, { 0x94, 0x65, 0xa8, 0x75, 0x70, 0x83, 0x4a, 0x08 } };
static const GUID kIID_ID3D10EffectPool_ = { 0x9537ab04, 0x3250, 0x412e, { 0x82, 0x13, 0xfc, 0xd2, 0xf8, 0x67, 0x79, 0x33 } };
static const GUID kIID_ID3D11LibraryReflection_ = { 0x54384f1b, 0x5b3e, 0x4bb7, { 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6 } };
static const GUID kIID_ID3D11Linker_  = { 0x59a6cd0e, 0xe10d, 0x4c1f, { 0x88, 0xc0, 0x63, 0xab, 0xa1, 0xda, 0xf3, 0x0e } };
static const GUID kIID_ID3D11FLG_     = { 0x54133220, 0x1ce8, 0x43d3, { 0x82, 0x36, 0x98, 0x55, 0xc5, 0xce, 0xec, 0xff } };
static const GUID kIID_ID3D11Module_  = { 0xcac701ee, 0x80fc, 0x4122, { 0x82, 0x42, 0x10, 0xb3, 0x9c, 0x8c, 0xec, 0x34 } };
static const GUID kIID_ID3D11ModInst_ = { 0x469e07f7, 0x045a, 0x48d5, { 0xaa, 0x12, 0x68, 0xa4, 0x78, 0xcd, 0xf7, 0x5d } };
static const GUID kIID_ID3D11Node_    = { 0xd80dd70c, 0x8d2f, 0x4751, { 0x94, 0xa1, 0x03, 0xc7, 0x9b, 0x35, 0x56, 0xdb } };
static const GUID kIID_Fake_          = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

/* Minimal fake ID3D10Device IUnknown so D3D10CreateStateBlock / D3D10CreateEffectFromMemory
 * can be exercised deterministically with exact refcount tracking and zero GPU dependency. */
typedef struct FakeDevice {
    void **vtbl;
    LONG refs;
} FakeDevice;

static HRESULT WINAPI fake_dev_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_dev_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((FakeDevice *)self)->refs);
}
static ULONG WINAPI fake_dev_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((FakeDevice *)self)->refs);
}
static void *g_fake_dev_vtbl[3] = {
    (void *)fake_dev_qi, (void *)fake_dev_addref, (void *)fake_dev_release
};

/* Build a minimal 1-chunk DXBC container (checksum zeroed; use D3DSetBlobPart to stamp valid MD5). */
static size_t make_single_chunk_dxbc(unsigned char *dst, const char tag[4], const void *payload, uint32_t psz)
{
    uint32_t total = 36u + 8u + psz;
    memset(dst, 0, total);
    memcpy(dst, "DXBC", 4);
    wr32(dst + 20, 1u);
    wr32(dst + 24, total);
    wr32(dst + 28, 1u);
    wr32(dst + 32, 36u);
    memcpy(dst + 36, tag, 4);
    wr32(dst + 40, psz);
    if (psz) memcpy(dst + 44, payload, psz);
    return total;
}

/* Minimal SM4 PS SHDR chunk: dcl_output o0.xyzw; mov o0, l(1,0,0,1); ret */
static size_t make_minimal_shdr_chunk(unsigned char *dst)
{
    /* dcl_temps 1 (2 dw), mov r0.xyzw, r0.xyzw (5 dw), ret (1 dw) -> total 10 dwords */
    uint32_t w[10];
    w[0] = 0x00000040u; /* ps_4_0 */
    w[1] = 10u;
    w[2] = 104u | (2u << 24); /* dcl_temps */
    w[3] = 1u;
    w[4] = 0x36u | (5u << 24); /* mov */
    w[5] = 0x001000F2u; /* r0.xyzw */
    w[6] = 0u;
    w[7] = 0x00100E46u; /* r0.xyzw */
    w[8] = 0u;
    w[9] = 0x3Eu | (1u << 24); /* ret */
    for (int i = 0; i < 10; i++) wr32(dst + i * 4, w[i]);
    return sizeof(w);
}

/* Build a minimal valid shader library DXBC (LIBH + LIBF containing RDEF + LFS0 + SHDR). */
static size_t make_minimal_library_dxbc(unsigned char *dst)
{
    /* Inner RDEF chunk: 1 cbuffer "CB0" with 1 float var "v0", 1 resource binding "CB0" */
    unsigned char rdef[256];
    memset(rdef, 0, sizeof(rdef));
    /* Header (28 bytes): cb_count=1, cb_off=28, res_count=1, res_off=52, target=0xFFFE0400, flags=0, creator_off=140 */
    /* cb[0] at 28 (24 bytes): name_off=144("CB0"), var_cnt=1, var_off=84, size=16, flags=0, type=0 */
    /* res[0] at 52 (32 bytes): name_off=144("CB0"), type=0, ret=0, dim=0, samples=0, bpt=0, bcnt=1, flags=0 */
    /* var[0] at 84 (24 bytes): name_off=148("v0"), start_off=0, size=4, flags=0, type_off=108, def_off=0 */
    /* type at 108 (16 bytes): class=0(scalar), type=3(float), rows=1, cols=1, elems=0, mems=0, mem_off=0 */
    /* strings at 140: "tt\0"(140), "CB0\0"(144), "v0\0"(148) */
    wr32(rdef + 0, 1u);
    wr32(rdef + 4, 28u);
    wr32(rdef + 8, 1u);
    wr32(rdef + 12, 52u);
    wr32(rdef + 16, 0x00000400u);
    wr32(rdef + 20, 0u);
    wr32(rdef + 24, 140u);
    /* cb[0] */
    wr32(rdef + 28, 144u);
    wr32(rdef + 32, 1u);
    wr32(rdef + 36, 84u);
    wr32(rdef + 40, 16u);
    /* res[0] */
    wr32(rdef + 52, 144u);
    wr32(rdef + 56, 0u);
    wr32(rdef + 72, 0u);
    wr32(rdef + 76, 1u);
    /* var[0] */
    wr32(rdef + 84, 148u);
    wr32(rdef + 88, 0u);
    wr32(rdef + 92, 4u);
    wr32(rdef + 96, 0u);
    wr32(rdef + 100, 108u);
    /* type */
    wr32(rdef + 108, 0u | (3u << 16));
    wr32(rdef + 112, 1u | (1u << 16));
    wr32(rdef + 116, 0u);
    wr32(rdef + 120, 0u);
    memcpy(rdef + 140, "tt\0\0CB0\0v0\0", 11);
    uint32_t rdef_sz = 152u;

    /* Inner LFS0 chunk: name="fn0", flags=1(has_return), pcount=2 (ret + 1 param), poff=16 */
    unsigned char lfs0[160];
    memset(lfs0, 0, sizeof(lfs0));
    /* strings at 112: "fn0\0"(112), "ret\0"(116), "x\0"(120), "TEXCOORD\0"(122) */
    wr32(lfs0 + 0, 112u);
    wr32(lfs0 + 4, 1u); /* has_return */
    wr32(lfs0 + 8, 2u);
    wr32(lfs0 + 12, 16u);
    /* param 0 (return) at 16 (48 bytes) */
    wr32(lfs0 + 16 + 0, 116u);
    wr32(lfs0 + 16 + 4, 122u);
    wr32(lfs0 + 16 + 8, 3u);  /* float */
    wr32(lfs0 + 16 + 12, 1u); /* vector */
    wr32(lfs0 + 16 + 16, 1u);
    wr32(lfs0 + 16 + 20, 4u);
    /* param 1 at 64 (48 bytes) */
    wr32(lfs0 + 64 + 0, 120u);
    wr32(lfs0 + 64 + 4, 122u);
    wr32(lfs0 + 64 + 8, 3u);
    wr32(lfs0 + 64 + 12, 1u);
    wr32(lfs0 + 64 + 16, 1u);
    wr32(lfs0 + 64 + 20, 4u);
    memcpy(lfs0 + 112, "fn0\0ret\0x\0TEXCOORD\0", 19);
    uint32_t lfs0_sz = 132u;

    /* Inner SHDR chunk */
    unsigned char shdr[40];
    uint32_t shdr_sz = (uint32_t)make_minimal_shdr_chunk(shdr);

    /* Pack inner DXBC with 3 chunks: RDEF, LFS0, SHDR */
    unsigned char inner[512];
    memset(inner, 0, sizeof(inner));
    uint32_t i_off0 = 44u;
    uint32_t i_off1 = i_off0 + 8u + rdef_sz;
    uint32_t i_off2 = i_off1 + 8u + lfs0_sz;
    uint32_t i_tot  = i_off2 + 8u + shdr_sz;
    memcpy(inner, "DXBC", 4);
    wr32(inner + 20, 1u); wr32(inner + 24, i_tot); wr32(inner + 28, 3u);
    wr32(inner + 32, i_off0); wr32(inner + 36, i_off1); wr32(inner + 40, i_off2);
    memcpy(inner + i_off0, "RDEF", 4); wr32(inner + i_off0 + 4, rdef_sz); memcpy(inner + i_off0 + 8, rdef, rdef_sz);
    memcpy(inner + i_off1, "LFS0", 4); wr32(inner + i_off1 + 4, lfs0_sz); memcpy(inner + i_off1 + 8, lfs0, lfs0_sz);
    memcpy(inner + i_off2, "SHDR", 4); wr32(inner + i_off2 + 4, shdr_sz); memcpy(inner + i_off2 + 8, shdr, shdr_sz);

    /* Outer LIBH chunk (16 bytes): creator_off=8 ("lib\0"), flags=0 */
    unsigned char libh[16];
    memset(libh, 0, sizeof(libh));
    wr32(libh + 0, 8u);
    wr32(libh + 4, 0u);
    memcpy(libh + 8, "lib\0", 4);

    /* Outer DXBC with 2 chunks: LIBH, LIBF */
    uint32_t o_off0 = 40u;
    uint32_t o_off1 = o_off0 + 8u + 16u;
    uint32_t o_tot  = o_off1 + 8u + i_tot;
    memset(dst, 0, o_tot);
    memcpy(dst, "DXBC", 4);
    wr32(dst + 20, 1u); wr32(dst + 24, o_tot); wr32(dst + 28, 2u);
    wr32(dst + 32, o_off0); wr32(dst + 36, o_off1);
    memcpy(dst + o_off0, "LIBH", 4); wr32(dst + o_off0 + 4, 16u); memcpy(dst + o_off0 + 8, libh, 16u);
    memcpy(dst + o_off1, "LIBF", 4); wr32(dst + o_off1 + 4, i_tot); memcpy(dst + o_off1 + 8, inner, i_tot);
    return o_tot;
}

/* Minimal valid FX10 DXBC container with:
 *   1 cbuffer "CB" (80 bytes: float f0 @ 0, float4x4 m0 @ 16)
 *   1 global string variable "S0" ("hello")
 *   1 technique "Tech0" with 2 passes "P0", "P1"
 */
static size_t make_minimal_fx10_dxbc(unsigned char *dst)
{
    unsigned char u[512];
    uint32_t up = 4; /* offset 0 reserved for empty string */
    memset(u, 0, sizeof(u));
    auto_str:; (void)0;
    #define ADD_STR(var, lit) uint32_t var = up; do { size_t _l = strlen(lit) + 1; memcpy(u + up, lit, _l); up = (uint32_t)((up + _l + 3u) & ~3u); } while (0)
    ADD_STR(s_cb, "CB");
    ADD_STR(s_f0, "f0");
    ADD_STR(s_m0, "m0");
    ADD_STR(s_float, "float");
    ADD_STR(s_f4x4, "float4x4");
    ADD_STR(s_str_ty, "string");
    ADD_STR(s_s0, "S0");
    ADD_STR(s_hello, "hello");
    ADD_STR(s_tech, "Tech0");
    ADD_STR(s_p0, "P0");
    ADD_STR(s_p1, "P1");
    #undef ADD_STR

    /* Type 0: float (scalar numeric: base_ty=1, extra: nc=1 | nt=1<<3 | rows=1<<8 | cols=1<<11) */
    uint32_t ty_float = up;
    wr32(u + up + 0, s_float); wr32(u + up + 4, 1u); wr32(u + up + 8, 0u);
    wr32(u + up + 12, 4u); wr32(u + up + 16, 4u); wr32(u + up + 20, 4u);
    wr32(u + up + 24, 1u | (1u << 3) | (1u << 8) | (1u << 11));
    up += 28u;

    /* Type 1: float4x4 (row-major matrix: base_ty=1, extra: nc=3 | nt=1<<3 | rows=4<<8 | cols=4<<11) */
    uint32_t ty_mat = up;
    wr32(u + up + 0, s_f4x4); wr32(u + up + 4, 1u); wr32(u + up + 8, 0u);
    wr32(u + up + 12, 64u); wr32(u + up + 16, 64u); wr32(u + up + 20, 64u);
    wr32(u + up + 24, 3u | (1u << 3) | (4u << 8) | (4u << 11));
    up += 28u;

    /* Type 2: string (object: base_ty=2, extra=1 STRING) */
    uint32_t ty_str = up;
    wr32(u + up + 0, s_str_ty); wr32(u + up + 4, 2u); wr32(u + up + 8, 0u);
    wr32(u + up + 12, 0u); wr32(u + up + 16, 0u); wr32(u + up + 20, 0u);
    wr32(u + up + 24, 1u);
    up += 28u;

    /* Default float value 3.5f */
    uint32_t def_f0 = up;
    float f35 = 3.5f;
    memcpy(u + up, &f35, 4);
    up += 4u;

    /* Structured section */
    uint32_t s[64];
    uint32_t sp = 0;
    /* 1 cbuffer: name, size=80, flags=0, var_cnt=2, bind_pt=0xffffffff, ann_cnt=0 */
    s[sp++] = s_cb; s[sp++] = 80u; s[sp++] = 0u; s[sp++] = 2u; s[sp++] = 0xffffffffu; s[sp++] = 0u;
    /* var 0: f0 @ offset 0, def_f0 */
    s[sp++] = s_f0; s[sp++] = ty_float; s[sp++] = 0u; s[sp++] = 0u; s[sp++] = def_f0; s[sp++] = 0u; s[sp++] = 0u;
    /* var 1: m0 @ offset 16 */
    s[sp++] = s_m0; s[sp++] = ty_mat; s[sp++] = 0u; s[sp++] = 16u; s[sp++] = 0u; s[sp++] = 0u; s[sp++] = 0u;
    /* 1 global object: string S0 */
    s[sp++] = s_s0; s[sp++] = ty_str; s[sp++] = 0u; s[sp++] = 0xffffffffu;
    s[sp++] = s_hello; /* string value offset */
    s[sp++] = 0u;      /* oac=0 */
    /* 1 technique: Tech0, 2 passes, 0 annotations */
    s[sp++] = s_tech; s[sp++] = 2u; s[sp++] = 0u;
    /* Pass 0: P0, 1 assignment (prop=6 VS, aty=1 constant NULL shader), 0 annotations */
    s[sp++] = s_p0; s[sp++] = 1u; s[sp++] = 0u;
    s[sp++] = 6u; s[sp++] = 0u; s[sp++] = 1u; s[sp++] = 0u;
    /* Pass 1: P1, 1 assignment (prop=7 PS, aty=1 constant NULL shader), 0 annotations */
    s[sp++] = s_p1; s[sp++] = 1u; s[sp++] = 0u;
    s[sp++] = 7u; s[sp++] = 0u; s[sp++] = 1u; s[sp++] = 0u;

    unsigned char fx[1024];
    memset(fx, 0, sizeof(fx));
    uint32_t hdr[19];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0xfeff1001u; /* fx_4_0 */
    hdr[1] = 1u;          /* buf_count */
    hdr[3] = 1u;          /* obj_count */
    hdr[7] = 1u;          /* tech_count */
    hdr[8] = up;          /* unstruct_sz */
    for (int i = 0; i < 19; i++) wr32(fx + i * 4, hdr[i]);
    memcpy(fx + 76u, u, up);
    for (uint32_t i = 0; i < sp; i++) wr32(fx + 76u + up + i * 4u, s[i]);
    uint32_t fx_sz = 76u + up + sp * 4u;
    return make_single_chunk_dxbc(dst, "FX10", fx, fx_sz);
}

/* ================================================================ 1. d3dcompiler.cpp */
static __attribute__((noinline)) void test_d3dcompiler(void)
{
    HMODULE m47 = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE m46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(m47 != NULL, "LoadLibraryA(d3dcompiler_47.dll)");
    CHECK(m46 != NULL, "LoadLibraryA(d3dcompiler_46.dll)");
    if (!m47) return;

    typedef HRESULT (WINAPI *create_blob_t)(SIZE_T, void **);
    typedef HRESULT (WINAPI *set_part_t)(const void *, SIZE_T, int, UINT, const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *get_part_t)(const void *, SIZE_T, int, UINT, void **);
    typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, void **);
    typedef HRESULT (WINAPI *compile_t)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *compile_file_t)(const WCHAR *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *preprocess_t)(const void *, SIZE_T, const char *, const void *, void *, void **, void **);
    typedef HRESULT (WINAPI *disasm_t)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *reflect_t)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *blob1_t)(const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *read_file_t)(const WCHAR *, void **);
    typedef struct { const void *pBytecode; SIZE_T BytecodeLength; } SHADER_DATA_T;
    typedef HRESULT (WINAPI *compress_t)(UINT, const SHADER_DATA_T *, UINT, void **);
    typedef HRESULT (WINAPI *decompress_t)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, void **, UINT *);
    typedef HRESULT (WINAPI *trace_offs_t)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
    typedef HRESULT (WINAPI *disasm_reg_t)(const void *, SIZE_T, UINT, const char *, SIZE_T, SIZE_T, SIZE_T *, void **);
    typedef HRESULT (WINAPI *disasm_fx_t)(void *, UINT, void **);
    typedef HRESULT (WINAPI *disasm_tr_t)(const void *, SIZE_T, void *, UINT, UINT, UINT, void **);

    create_blob_t pCreateBlob = (create_blob_t)GetProcAddress(m47, "D3DCreateBlob");
    set_part_t pSetPart = (set_part_t)GetProcAddress(m47, "D3DSetBlobPart");
    get_part_t pGetPart = (get_part_t)GetProcAddress(m47, "D3DGetBlobPart");
    strip_t pStrip = (strip_t)GetProcAddress(m47, "D3DStripShader");
    compile_t pCompile = (compile_t)GetProcAddress(m47, "D3DCompile");
    compile_file_t pCompileFile = (compile_file_t)GetProcAddress(m47, "D3DCompileFromFile");
    preprocess_t pPreprocess = (preprocess_t)GetProcAddress(m47, "D3DPreprocess");
    disasm_t pDisasm = (disasm_t)GetProcAddress(m47, "D3DDisassemble");
    reflect_t pReflect47 = (reflect_t)GetProcAddress(m47, "D3DReflect");
    reflect_t pReflect46 = m46 ? (reflect_t)GetProcAddress(m46, "D3DReflect") : NULL;
    blob1_t pGetDbg = (blob1_t)GetProcAddress(m47, "D3DGetDebugInfo");
    blob1_t pGetInSig = (blob1_t)GetProcAddress(m47, "D3DGetInputSignatureBlob");
    read_file_t pReadFile = (read_file_t)GetProcAddress(m47, "D3DReadFileToBlob");
    compress_t pCompress = (compress_t)GetProcAddress(m47, "D3DCompressShaders");
    decompress_t pDecompress = (decompress_t)GetProcAddress(m47, "D3DDecompressShaders");
    trace_offs_t pTraceOffs = (trace_offs_t)GetProcAddress(m47, "D3DGetTraceInstructionOffsets");
    disasm_reg_t pDisasmReg = (disasm_reg_t)GetProcAddress(m47, "D3DDisassembleRegion");
    disasm_fx_t pDisasmFx = (disasm_fx_t)GetProcAddress(m47, "D3DDisassemble10Effect");
    disasm_tr_t pDisasmTr = (disasm_tr_t)GetProcAddress(m47, "D3DDisassemble11Trace");

    /* D3DCreateBlob & ID3DBlob::QueryInterface */
    CHECK(pCreateBlob(16, NULL) == D3DERR_INVALIDCALL_H, "D3DCreateBlob(NULL)");
    CHECK(pCreateBlob(16, (void **)g_ro_page) == D3DERR_INVALIDCALL_H, "D3DCreateBlob(RO)");
    CHECK(pCreateBlob(16, (void **)g_na_page) == D3DERR_INVALIDCALL_H, "D3DCreateBlob(NA)");
    void *b = NULL;
    CHECK(pCreateBlob(32, &b) == S_OK && b != NULL, "D3DCreateBlob ok");
    if (b) {
        CHECK(blob_size(b) == 32 && blob_ptr(b) != NULL, "blob size/ptr");
        ULONG rc0 = peek_refcount(b);
        CHECK(com_qi(b, &kIID_ID3D10Blob_, NULL) == E_POINTER, "blob QI NULL out");
        CHECK(com_qi(b, &kIID_ID3D10Blob_, (void **)g_ro_page) == E_POINTER, "blob QI RO out");
        CHECK(com_qi(b, &kIID_ID3D10Blob_, (void **)g_na_page) == E_POINTER, "blob QI NA out");
        void *q = CANARY_PTR;
        CHECK(com_qi(b, NULL, &q) == E_POINTER && q == NULL, "blob QI NULL iid");
        q = CANARY_PTR;
        CHECK(com_qi(b, &kIID_Fake_, &q) == E_NOINTERFACE && q == NULL, "blob QI fake clears *out");
        CHECK(peek_refcount(b) == rc0, "blob refcount zero-leak after bad QI");
        CHECK(com_qi(b, &kIID_IUnknown_, &q) == S_OK && q == b, "blob QI IUnknown");
        if (q) com_release(q);
        CHECK(com_release(b) == 0, "blob final release");
    }

    /* Build valid DXBC container with SHDR chunk via D3DSetBlobPart */
    unsigned char shdr[40], raw_dxbc[128];
    size_t shdr_sz = make_minimal_shdr_chunk(shdr);
    size_t raw_sz = make_single_chunk_dxbc(raw_dxbc, "SHDR", shdr, (uint32_t)shdr_sz);

    CHECK(pSetPart(raw_dxbc, raw_sz, 10, 0, "priv", 4, NULL) == E_INVALIDARG, "D3DSetBlobPart NULL");
    CHECK(pSetPart(raw_dxbc, raw_sz, 10, 0, "priv", 4, (void **)g_ro_page) == E_INVALIDARG, "D3DSetBlobPart RO");
    CHECK(pSetPart(raw_dxbc, raw_sz, 10, 0, "priv", 4, (void **)g_na_page) == E_INVALIDARG, "D3DSetBlobPart NA");

    void *dxbc_priv = NULL;
    CHECK(pSetPart(raw_dxbc, raw_sz, 10, 0, "PRIVDATA", 8, &dxbc_priv) == S_OK && dxbc_priv, "D3DSetBlobPart ok");
    if (dxbc_priv) {
        void *dp = blob_ptr(dxbc_priv);
        SIZE_T dn = blob_size(dxbc_priv);
        /* D3DGetBlobPart */
        CHECK(pGetPart(dp, dn, 10, 0, NULL) == D3DERR_INVALIDCALL_H, "D3DGetBlobPart NULL");
        CHECK(pGetPart(dp, dn, 10, 0, (void **)g_ro_page) == D3DERR_INVALIDCALL_H, "D3DGetBlobPart RO");
        CHECK(pGetPart(dp, dn, 10, 0, (void **)g_na_page) == D3DERR_INVALIDCALL_H, "D3DGetBlobPart NA");
        void *untouched = CANARY_PTR;
        CHECK(pGetPart(dp, dn, 999, 0, &untouched) == D3DERR_INVALIDCALL_H && untouched == CANARY_PTR,
              "D3DGetBlobPart preserves *out on failure");
        void *got_priv = NULL;
        CHECK(pGetPart(dp, dn, 10, 0, &got_priv) == S_OK && got_priv &&
              blob_size(got_priv) == 8 && !memcmp(blob_ptr(got_priv), "PRIVDATA", 8), "D3DGetBlobPart round-trip");
        if (got_priv) com_release(got_priv);

        /* D3DStripShader */
        CHECK(pStrip(dp, dn, 8, NULL) == E_FAIL, "D3DStripShader NULL");
        CHECK(pStrip(dp, dn, 8, (void **)g_ro_page) == E_FAIL, "D3DStripShader RO");
        CHECK(pStrip(dp, dn, 8, (void **)g_na_page) == E_FAIL, "D3DStripShader NA");
        void *stripped = NULL;
        CHECK(pStrip(dp, dn, 8, &stripped) == S_OK && stripped, "D3DStripShader(PRIV) ok");
        if (stripped) {
            void *p2 = NULL;
            CHECK(pGetPart(blob_ptr(stripped), blob_size(stripped), 10, 0, &p2) == E_FAIL && !p2, "PRIV stripped");
            com_release(stripped);
        }

        /* D3DReflect bad pointers & version parity */
        CHECK(pReflect47(dp, dn, &kIID_Fake_, NULL) == E_FAIL, "D3DReflect NULL out");
        CHECK(pReflect47(dp, dn, &kIID_Fake_, (void **)g_ro_page) == E_INVALIDARG, "D3DReflect RO out");
        CHECK(pReflect47(dp, dn, &kIID_Fake_, (void **)g_na_page) == E_INVALIDARG, "D3DReflect NA out");
        void *ro = CANARY_PTR;
        CHECK(pReflect47(dp, dn, NULL, &ro) == E_INVALIDARG && ro == NULL, "D3DReflect NULL iid");
        ro = CANARY_PTR;
        CHECK(pReflect47(dp, dn, (const GUID *)g_na_page, &ro) == E_INVALIDARG && ro == NULL, "D3DReflect NA iid");
        ro = CANARY_PTR;
        CHECK(pReflect47(dp, dn, &kIID_Fake_, &ro) == E_INVALIDARG && ro == NULL, "D3DReflect47 unsupported IID");
        if (pReflect46) {
            ro = CANARY_PTR;
            CHECK(pReflect46(dp, dn, &kIID_Fake_, &ro) == E_NOINTERFACE && ro == NULL, "D3DReflect46 unsupported IID");
        }

        /* D3DGetTraceInstructionOffsets multi-out non-clobber & round-trip */
        SIZE_T total_c = (SIZE_T)0x12345678u;
        CHECK(pTraceOffs(dp, dn, 0, 0, 4, (SIZE_T *)g_ro_page, &total_c) == E_INVALIDARG && total_c == (SIZE_T)0x12345678u,
              "D3DGetTraceInstructionOffsets RO offsets must not clobber total");
        CHECK(pTraceOffs(dp, dn, 0, 0, 4, (SIZE_T *)g_na_page, &total_c) == E_INVALIDARG && total_c == (SIZE_T)0x12345678u,
              "D3DGetTraceInstructionOffsets NA offsets must not clobber total");
        SIZE_T offs[4] = { 0xdeadu, 0xbeefu, 0, 0 };
        CHECK(pTraceOffs(dp, dn, 0, 0, 4, offs, (SIZE_T *)g_ro_page) == E_INVALIDARG && offs[0] == 0xdeadu,
              "D3DGetTraceInstructionOffsets RO total must not clobber offsets");
        CHECK(pTraceOffs(dp, dn, 0, 0, 4, offs, &total_c) == S_OK && total_c == 2 && offs[0] == 8 && offs[1] == 28,
              "D3DGetTraceInstructionOffsets round-trip");

        /* D3DDisassembleRegion multi-out non-clobber & round-trip */
        void *reg_c = CANARY_PTR;
        CHECK(pDisasmReg(dp, dn, 0, NULL, 0, 1, (SIZE_T *)g_ro_page, &reg_c) == E_INVALIDARG && reg_c == CANARY_PTR,
              "D3DDisassembleRegion RO finish must not clobber out");
        CHECK(pDisasmReg(dp, dn, 0, NULL, 0, 1, (SIZE_T *)g_na_page, &reg_c) == E_INVALIDARG && reg_c == CANARY_PTR,
              "D3DDisassembleRegion NA finish must not clobber out");
        SIZE_T fin_c = (SIZE_T)0x7777u;
        CHECK(pDisasmReg(dp, dn, 0, NULL, 0, 1, &fin_c, NULL) == E_INVALIDARG && fin_c == (SIZE_T)0x7777u,
              "D3DDisassembleRegion NULL out must not clobber finish");
        CHECK(pDisasmReg(dp, dn, 0, NULL, 0, 1, &fin_c, (void **)g_ro_page) == E_INVALIDARG && fin_c == (SIZE_T)0x7777u,
              "D3DDisassembleRegion RO out must not clobber finish");
        void *reg_b = NULL;
        CHECK(pDisasmReg(dp, dn, 0, "hdr", 0, 2, &fin_c, &reg_b) == S_OK && reg_b && fin_c == 28,
              "D3DDisassembleRegion round-trip");
        if (reg_b) com_release(reg_b);

        /* D3DCompressShaders & D3DDecompressShaders multi-out non-clobber & round-trip */
        SHADER_DATA_T sd = { dp, dn };
        CHECK(pCompress(1, &sd, 0, NULL) == E_INVALIDARG, "D3DCompressShaders NULL");
        CHECK(pCompress(1, &sd, 0, (void **)g_ro_page) == E_INVALIDARG, "D3DCompressShaders RO");
        CHECK(pCompress(1, &sd, 0, (void **)g_na_page) == E_INVALIDARG, "D3DCompressShaders NA");
        void *comp = NULL;
        CHECK(pCompress(1, &sd, 0, &comp) == S_OK && comp, "D3DCompressShaders ok");
        if (comp) {
            UINT tot_u = 0x55aa55aau;
            CHECK(pDecompress(blob_ptr(comp), blob_size(comp), 1, 0, NULL, 0, NULL, &tot_u) == E_INVALIDARG && tot_u == 0x55aa55aau,
                  "D3DDecompressShaders NULL shaders must not clobber total");
            CHECK(pDecompress(blob_ptr(comp), blob_size(comp), 1, 0, NULL, 0, (void **)g_ro_page, &tot_u) == E_INVALIDARG && tot_u == 0x55aa55aau,
                  "D3DDecompressShaders RO shaders must not clobber total");
            CHECK(pDecompress(blob_ptr(comp), blob_size(comp), 1, 0, NULL, 0, (void **)g_na_page, &tot_u) == E_INVALIDARG && tot_u == 0x55aa55aau,
                  "D3DDecompressShaders NA shaders must not clobber total");
            void *sh_c = CANARY_PTR;
            CHECK(pDecompress(blob_ptr(comp), blob_size(comp), 1, 0, NULL, 0, &sh_c, (UINT *)g_ro_page) == E_INVALIDARG && sh_c == CANARY_PTR,
                  "D3DDecompressShaders RO total must not clobber shaders");
            void *dec = NULL;
            CHECK(pDecompress(blob_ptr(comp), blob_size(comp), 1, 0, NULL, 0, &dec, &tot_u) == S_OK &&
                  tot_u == 1 && dec && blob_size(dec) == dn && !memcmp(blob_ptr(dec), dp, dn),
                  "D3DDecompressShaders round-trip");
            if (dec) com_release(dec);
            com_release(comp);
        }

        com_release(dxbc_priv);
    }

    /* Multi-out non-clobber on D3DCompile / D3DPreprocess / D3DCompileFromFile */
    const char *hlsl = "float4 main() : SV_Position { return 0; }";
    void *c1 = CANARY_PTR, *c2 = CANARY_PTR;
    CHECK(pCompile(hlsl, strlen(hlsl), NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3DCompile RO errors must not clobber shader");
    CHECK(pCompile(hlsl, strlen(hlsl), NULL, NULL, NULL, "main", "vs_4_0", 0, 0, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3DCompile NA shader must not clobber errors");
    CHECK(pPreprocess(hlsl, strlen(hlsl), NULL, NULL, NULL, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3DPreprocess RO err must not clobber out");
    CHECK(pPreprocess(hlsl, strlen(hlsl), NULL, NULL, NULL, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3DPreprocess NA out must not clobber err");
    CHECK(pCompileFile(L"nonexistent.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3DCompileFromFile RO err must not clobber shader");
    CHECK(pCompileFile(L"nonexistent.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3DCompileFromFile NA shader must not clobber err");
    CHECK(pDisasm(raw_dxbc, raw_sz, 0, NULL, NULL) == E_INVALIDARG, "D3DDisassemble NULL");
    CHECK(pDisasm(raw_dxbc, raw_sz, 0, NULL, (void **)g_ro_page) == E_INVALIDARG, "D3DDisassemble RO");
    CHECK(pGetDbg(raw_dxbc, raw_sz, (void **)g_ro_page) == E_INVALIDARG, "D3DGetDebugInfo RO");
    CHECK(pGetInSig(raw_dxbc, raw_sz, (void **)g_na_page) == E_INVALIDARG, "D3DGetInputSignatureBlob NA");
    CHECK(pReadFile(L"nonexistent.cso", (void **)g_ro_page) == E_INVALIDARG, "D3DReadFileToBlob RO");
    CHECK(pDisasmFx(NULL, 0, (void **)g_ro_page) == E_INVALIDARG, "D3DDisassemble10Effect RO");
    CHECK(pDisasmTr(raw_dxbc, raw_sz, NULL, 0, 0, 0, NULL) == E_POINTER, "D3DDisassemble11Trace NULL");
    CHECK(pDisasmTr(raw_dxbc, raw_sz, NULL, 0, 0, 0, (void **)g_ro_page) == E_POINTER, "D3DDisassemble11Trace RO");
}

/* ================================================================ 2. d3dcompiler_link.cpp */
static __attribute__((noinline)) void test_d3dcompiler_link(void)
{
    HMODULE m47 = LoadLibraryA("d3dcompiler_47.dll");
    if (!m47) return;

    typedef HRESULT (WINAPI *assemble_t)(const void *, SIZE_T, const char *, const void *, void *, UINT, void **, void **);
    typedef HRESULT (WINAPI *create_linker_t)(void **);
    typedef HRESULT (WINAPI *create_flg_t)(UINT, void **);
    typedef HRESULT (WINAPI *load_mod_t)(const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *reflect_lib_t)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *set_part_t)(const void *, SIZE_T, int, UINT, const void *, SIZE_T, void **);

    assemble_t pAssemble = (assemble_t)GetProcAddress(m47, "D3DAssemble");
    create_linker_t pCreateLinker = (create_linker_t)GetProcAddress(m47, "D3DCreateLinker");
    create_flg_t pCreateFLG = (create_flg_t)GetProcAddress(m47, "D3DCreateFunctionLinkingGraph");
    load_mod_t pLoadMod = (load_mod_t)GetProcAddress(m47, "D3DLoadModule");
    reflect_lib_t pReflectLib = (reflect_lib_t)GetProcAddress(m47, "D3DReflectLibrary");
    set_part_t pSetPart = (set_part_t)GetProcAddress(m47, "D3DSetBlobPart");

    /* D3DAssemble multi-out non-clobber + round-trip */
    const char *vs20 = "vs_2_0\ndcl_position v0\nmov oPos, v0\n";
    void *c1 = CANARY_PTR, *c2 = CANARY_PTR;
    CHECK(pAssemble(vs20, strlen(vs20), "t.asm", NULL, NULL, 0, &c1, (void **)g_ro_page) == D3DXERR_INVALIDDATA_H && c1 == CANARY_PTR,
          "D3DAssemble RO errors must not clobber shader");
    CHECK(pAssemble(vs20, strlen(vs20), "t.asm", NULL, NULL, 0, (void **)g_na_page, &c2) == D3DXERR_INVALIDDATA_H && c2 == CANARY_PTR,
          "D3DAssemble NA shader must not clobber errors");
    void *sh_b = NULL, *err_b = NULL;
    CHECK(pAssemble(vs20, strlen(vs20), "t.asm", NULL, NULL, 0, &sh_b, &err_b) == S_OK && sh_b && !err_b && blob_size(sh_b) >= 16,
          "D3DAssemble round-trip");
    if (sh_b) com_release(sh_b);

    /* D3DCreateLinker & ID3D11Linker::Link multi-out non-clobber */
    CHECK(pCreateLinker(NULL) == E_INVALIDARG, "D3DCreateLinker NULL");
    CHECK(pCreateLinker((void **)g_ro_page) == E_INVALIDARG, "D3DCreateLinker RO");
    CHECK(pCreateLinker((void **)g_na_page) == E_INVALIDARG, "D3DCreateLinker NA");
    void *linker = NULL;
    CHECK(pCreateLinker(&linker) == S_OK && linker, "D3DCreateLinker ok");
    if (linker) {
        ULONG rc0 = peek_refcount(linker);
        CHECK(com_qi(linker, &kIID_ID3D11Linker_, (void **)g_ro_page) == E_POINTER, "Linker QI RO");
        void *q = CANARY_PTR;
        CHECK(com_qi(linker, &kIID_Fake_, &q) == E_NOINTERFACE && q == NULL, "Linker QI fake");
        CHECK(peek_refcount(linker) == rc0, "Linker refcount zero-leak");

        typedef HRESULT (WINAPI *link_t)(void *, void *, const char *, const char *, UINT, void **, void **);
        c1 = CANARY_PTR; c2 = CANARY_PTR;
        CHECK(VTBL_CALL(linker, 3, link_t, NULL, "main", "ps_5_0", 0, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
              "Linker::Link RO messages must not clobber shader");
        CHECK(VTBL_CALL(linker, 3, link_t, NULL, "main", "ps_5_0", 0, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
              "Linker::Link NA shader must not clobber messages");
        CHECK(com_release(linker) == 0, "Linker final release");
    }

    /* D3DCreateFunctionLinkingGraph & all out-pointer methods */
    CHECK(pCreateFLG(0, NULL) == E_INVALIDARG, "D3DCreateFLG NULL");
    CHECK(pCreateFLG(0, (void **)g_ro_page) == E_INVALIDARG, "D3DCreateFLG RO");
    CHECK(pCreateFLG(0, (void **)g_na_page) == E_INVALIDARG, "D3DCreateFLG NA");
    void *flg = NULL;
    CHECK(pCreateFLG(0, &flg) == S_OK && flg, "D3DCreateFLG ok");
    if (flg) {
        typedef struct {
            const char *Name, *SemanticName;
            UINT Type, Class, Rows, Columns, Interp, Flags, InR, InC, OutR, OutC;
        } PARAM_DESC_T;
        typedef HRESULT (WINAPI *cmi_t)(void *, void **, void **);
        typedef HRESULT (WINAPI *setsig_t)(void *, const PARAM_DESC_T *, UINT, void **);
        typedef HRESULT (WINAPI *pass_t)(void *, void *, INT, void *, INT);
        typedef HRESULT (WINAPI *gle_t)(void *, void **);
        typedef HRESULT (WINAPI *gen_t)(void *, UINT, void **);

        PARAM_DESC_T in_p = { "pos", "POSITION", 3, 1, 1, 4, 0, 1, 0, 0, 0, 0 };
        PARAM_DESC_T out_p = { "svpos", "SV_Position", 3, 1, 1, 4, 0, 2, 0, 0, 0, 0 };

        /* CreateModuleInstance multi-out non-clobber */
        c1 = CANARY_PTR; c2 = CANARY_PTR;
        CHECK(VTBL_CALL(flg, 3, cmi_t, NULL, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
              "FLG::CreateModuleInstance NULL instance must not clobber messages");
        CHECK(VTBL_CALL(flg, 3, cmi_t, (void **)g_ro_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
              "FLG::CreateModuleInstance RO instance must not clobber messages");
        CHECK(VTBL_CALL(flg, 3, cmi_t, &c1, (void **)g_na_page) == E_INVALIDARG && c1 == CANARY_PTR,
              "FLG::CreateModuleInstance NA messages must not clobber instance");

        /* SetInputSignature / SetOutputSignature fault-safety + happy path */
        CHECK(VTBL_CALL(flg, 4, setsig_t, &in_p, 1, NULL) == E_INVALIDARG, "SetInputSignature NULL");
        CHECK(VTBL_CALL(flg, 4, setsig_t, &in_p, 1, (void **)g_ro_page) == E_INVALIDARG, "SetInputSignature RO");
        CHECK(VTBL_CALL(flg, 5, setsig_t, &out_p, 1, (void **)g_na_page) == E_INVALIDARG, "SetOutputSignature NA");

        /* GetLastError after failed calls */
        CHECK(VTBL_CALL(flg, 9, gle_t, NULL) == E_INVALIDARG, "FLG::GetLastError NULL");
        CHECK(VTBL_CALL(flg, 9, gle_t, (void **)g_ro_page) == E_INVALIDARG, "FLG::GetLastError RO");
        void *err = NULL;
        CHECK(VTBL_CALL(flg, 9, gle_t, &err) == S_OK && err && blob_size(err) > 1, "FLG::GetLastError ok");
        if (err) com_release(err);

        void *in_node = NULL, *out_node = NULL;
        CHECK(VTBL_CALL(flg, 4, setsig_t, &in_p, 1, &in_node) == S_OK && in_node, "SetInputSignature ok");
        CHECK(VTBL_CALL(flg, 5, setsig_t, &out_p, 1, &out_node) == S_OK && out_node, "SetOutputSignature ok");
        if (in_node && out_node) {
            CHECK(com_qi(in_node, &kIID_ID3D11Node_, (void **)g_ro_page) == E_POINTER, "LinkingNode QI RO");
            CHECK(VTBL_CALL(flg, 7, pass_t, in_node, 0, out_node, 0) == S_OK, "PassValue ok");

            /* GenerateHlsl */
            CHECK(VTBL_CALL(flg, 10, gen_t, 0, NULL) == E_INVALIDARG, "GenerateHlsl NULL");
            CHECK(VTBL_CALL(flg, 10, gen_t, 0, (void **)g_ro_page) == E_INVALIDARG, "GenerateHlsl RO");
            void *hlsl_b = NULL;
            CHECK(VTBL_CALL(flg, 10, gen_t, 0, &hlsl_b) == S_OK && hlsl_b &&
                  strstr((const char *)blob_ptr(hlsl_b), "SV_Position") != NULL, "GenerateHlsl ok");
            if (hlsl_b) com_release(hlsl_b);

            /* CreateModuleInstance happy path */
            void *mi = NULL, *mi_msg = NULL;
            CHECK(VTBL_CALL(flg, 3, cmi_t, &mi, &mi_msg) == S_OK && mi && !mi_msg, "CreateModuleInstance ok");
            if (mi) {
                CHECK(com_qi(mi, &kIID_ID3D11ModInst_, (void **)g_na_page) == E_POINTER, "ModInst QI NA");
                CHECK(com_release(mi) == 0, "ModInst release");
            }
        }
        if (in_node) com_release(in_node);
        if (out_node) com_release(out_node);
        CHECK(com_release(flg) == 0, "FLG final release");
    }

    /* D3DLoadModule & D3DReflectLibrary & all reflection GetDesc fault-safety */
    unsigned char raw_lib[1024];
    size_t raw_lib_sz = make_minimal_library_dxbc(raw_lib);
    void *valid_lib = NULL;
    CHECK(pSetPart(raw_lib, raw_lib_sz, 10, 0, "x", 1, &valid_lib) == S_OK && valid_lib, "stamp library DXBC MD5");
    if (valid_lib) {
        void *lp = blob_ptr(valid_lib);
        SIZE_T ln = blob_size(valid_lib);

        CHECK(pLoadMod(lp, ln, NULL) == E_INVALIDARG, "D3DLoadModule NULL");
        CHECK(pLoadMod(lp, ln, (void **)g_ro_page) == E_INVALIDARG, "D3DLoadModule RO");
        CHECK(pLoadMod(lp, ln, (void **)g_na_page) == E_INVALIDARG, "D3DLoadModule NA");
        void *mod = NULL;
        CHECK(pLoadMod(lp, ln, &mod) == S_OK && mod, "D3DLoadModule ok");
        if (mod) {
            typedef HRESULT (WINAPI *ci_t)(void *, const char *, void **);
            CHECK(com_qi(mod, &kIID_ID3D11Module_, (void **)g_ro_page) == E_POINTER, "Module QI RO");
            CHECK(VTBL_CALL(mod, 3, ci_t, "ns", NULL) == E_INVALIDARG, "Module::CreateInstance NULL");
            CHECK(VTBL_CALL(mod, 3, ci_t, "ns", (void **)g_ro_page) == E_INVALIDARG, "Module::CreateInstance RO");
            CHECK(VTBL_CALL(mod, 3, ci_t, "ns", (void **)g_na_page) == E_INVALIDARG, "Module::CreateInstance NA");
            void *mi = NULL;
            CHECK(VTBL_CALL(mod, 3, ci_t, "ns", &mi) == S_OK && mi, "Module::CreateInstance ok");
            if (mi) CHECK(com_release(mi) == 0, "ModuleInstance release");
            CHECK(com_release(mod) == 0, "Module release");
        }

        CHECK(pReflectLib(lp, ln, &kIID_ID3D11LibraryReflection_, NULL) == E_INVALIDARG, "D3DReflectLibrary NULL");
        CHECK(pReflectLib(lp, ln, &kIID_ID3D11LibraryReflection_, (void **)g_ro_page) == E_INVALIDARG, "D3DReflectLibrary RO");
        CHECK(pReflectLib(lp, ln, &kIID_ID3D11LibraryReflection_, (void **)g_na_page) == E_INVALIDARG, "D3DReflectLibrary NA");
        void *rl = CANARY_PTR;
        CHECK(pReflectLib(lp, ln, (const GUID *)g_na_page, &rl) == E_INVALIDARG && rl == NULL, "D3DReflectLibrary NA iid");
        rl = CANARY_PTR;
        CHECK(pReflectLib(lp, ln, &kIID_Fake_, &rl) == E_NOINTERFACE && rl == NULL, "D3DReflectLibrary fake iid");

        void *lref = NULL;
        CHECK(pReflectLib(lp, ln, &kIID_ID3D11LibraryReflection_, &lref) == S_OK && lref, "D3DReflectLibrary ok");
        if (lref) {
            typedef HRESULT (WINAPI *get_desc_t)(void *, void *);
            typedef void *(WINAPI *get_by_int_t)(void *, INT);
            typedef void *(WINAPI *get_by_uint_t)(void *, UINT);
            typedef HRESULT (WINAPI *get_rb_t)(void *, UINT, void *);
            typedef void *(WINAPI *get0_t)(void *);

            /* LibraryReflection::GetDesc */
            unsigned char dbuf[256];
            CHECK(VTBL_CALL(lref, 3, get_desc_t, NULL) == E_INVALIDARG, "LibRefl::GetDesc NULL");
            CHECK(VTBL_CALL(lref, 3, get_desc_t, g_ro_page) == E_INVALIDARG, "LibRefl::GetDesc RO");
            CHECK(VTBL_CALL(lref, 3, get_desc_t, g_na_page) == E_INVALIDARG, "LibRefl::GetDesc NA");
            CHECK(VTBL_CALL(lref, 3, get_desc_t, dbuf) == S_OK, "LibRefl::GetDesc ok");

            /* LibFuncRefl::GetDesc & GetResourceBindingDesc */
            void *fn = VTBL_CALL(lref, 4, get_by_int_t, 0);
            CHECK(fn != NULL, "LibRefl::GetFunctionByIndex(0)");
            if (fn) {
                CHECK(VTBL_CALL(fn, 0, get_desc_t, NULL) == E_INVALIDARG, "FuncRefl::GetDesc NULL");
                CHECK(VTBL_CALL(fn, 0, get_desc_t, g_ro_page) == E_INVALIDARG, "FuncRefl::GetDesc RO");
                CHECK(VTBL_CALL(fn, 0, get_desc_t, g_na_page) == E_INVALIDARG, "FuncRefl::GetDesc NA");
                CHECK(VTBL_CALL(fn, 0, get_desc_t, dbuf) == S_OK, "FuncRefl::GetDesc ok");

                CHECK(VTBL_CALL(fn, 3, get_rb_t, 0, NULL) == E_INVALIDARG, "FuncRefl::GetResourceBindingDesc NULL");
                CHECK(VTBL_CALL(fn, 3, get_rb_t, 0, g_ro_page) == E_INVALIDARG, "FuncRefl::GetResourceBindingDesc RO");
                CHECK(VTBL_CALL(fn, 3, get_rb_t, 0, dbuf) == S_OK, "FuncRefl::GetResourceBindingDesc ok");

                /* LibParamRefl::GetDesc */
                void *prm = VTBL_CALL(fn, 6, get_by_int_t, 0);
                CHECK(prm != NULL, "FuncRefl::GetFunctionParameter(0)");
                if (prm) {
                    CHECK(VTBL_CALL(prm, 0, get_desc_t, g_ro_page) == E_INVALIDARG, "ParamRefl::GetDesc RO");
                    CHECK(VTBL_CALL(prm, 0, get_desc_t, dbuf) == S_OK, "ParamRefl::GetDesc ok");
                }

                /* LibReflCB -> LibReflVar -> LibReflType::GetDesc */
                void *cb = VTBL_CALL(fn, 1, get_by_uint_t, 0);
                CHECK(cb != NULL, "FuncRefl::GetConstantBufferByIndex(0)");
                if (cb) {
                    CHECK(VTBL_CALL(cb, 0, get_desc_t, g_ro_page) == E_INVALIDARG, "CBRefl::GetDesc RO");
                    CHECK(VTBL_CALL(cb, 0, get_desc_t, dbuf) == S_OK, "CBRefl::GetDesc ok");
                    void *vr = VTBL_CALL(cb, 1, get_by_uint_t, 0);
                    CHECK(vr != NULL, "CBRefl::GetVariableByIndex(0)");
                    if (vr) {
                        CHECK(VTBL_CALL(vr, 0, get_desc_t, g_ro_page) == E_INVALIDARG, "VarRefl::GetDesc RO");
                        CHECK(VTBL_CALL(vr, 0, get_desc_t, dbuf) == S_OK, "VarRefl::GetDesc ok");
                        void *ty = VTBL_CALL0(vr, 1, get0_t);
                        CHECK(ty != NULL, "VarRefl::GetType");
                        if (ty) {
                            CHECK(VTBL_CALL(ty, 0, get_desc_t, g_ro_page) == E_INVALIDARG, "TypeRefl::GetDesc RO");
                            CHECK(VTBL_CALL(ty, 0, get_desc_t, g_na_page) == E_INVALIDARG, "TypeRefl::GetDesc NA");
                            CHECK(VTBL_CALL(ty, 0, get_desc_t, dbuf) == S_OK, "TypeRefl::GetDesc ok");
                        }
                    }
                }
            }
            CHECK(com_release(lref) == 0, "LibRefl final release");
        }
        com_release(valid_lib);
    }
}

/* ================================================================ 3. d3d10.cpp */
static __attribute__((noinline)) void test_d3d10(void)
{
    HMODULE m10 = LoadLibraryA("d3d10.dll");
    HMODULE m10_1 = LoadLibraryA("d3d10_1.dll");
    CHECK(m10 != NULL, "LoadLibraryA(d3d10.dll)");
    CHECK(m10_1 != NULL, "LoadLibraryA(d3d10_1.dll)");
    if (!m10) return;

    typedef HRESULT (WINAPI *create_blob_t)(SIZE_T, void **);
    typedef HRESULT (WINAPI *create_dev_sc_t)(void *, UINT, HMODULE, UINT, UINT, void *, void **, void **);
    typedef HRESULT (WINAPI *create_sb_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *mask1_t)(void *);
    typedef HRESULT (WINAPI *mask_cap_t)(void *, UINT, UINT, UINT);
    typedef BOOL    (WINAPI *mask_get_t)(void *, UINT, UINT);
    typedef HRESULT (WINAPI *mask3_t)(void *, void *, void *);
    typedef HRESULT (WINAPI *create_fx_t)(void *, SIZE_T, UINT, void *, void *, void **);
    typedef HRESULT (WINAPI *create_pool_t)(void *, SIZE_T, UINT, void *, void **);
    typedef HRESULT (WINAPI *compile_sh_t)(const char *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, void **, void **);
    typedef HRESULT (WINAPI *compile_fx_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *reflect_sh_t)(const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *sig_blob_t)(const void *, SIZE_T, void **);

    create_blob_t pCreateBlob = (create_blob_t)GetProcAddress(m10, "D3D10CreateBlob");
    create_dev_sc_t pCreateDevSC = (create_dev_sc_t)GetProcAddress(m10, "D3D10CreateDeviceAndSwapChain");
    create_sb_t pCreateSB = (create_sb_t)GetProcAddress(m10, "D3D10CreateStateBlock");
    mask1_t pMaskDisableAll = (mask1_t)GetProcAddress(m10, "D3D10StateBlockMaskDisableAll");
    mask1_t pMaskEnableAll = (mask1_t)GetProcAddress(m10, "D3D10StateBlockMaskEnableAll");
    mask_cap_t pMaskEnableCap = (mask_cap_t)GetProcAddress(m10, "D3D10StateBlockMaskEnableCapture");
    mask_get_t pMaskGet = (mask_get_t)GetProcAddress(m10, "D3D10StateBlockMaskGetSetting");
    mask3_t pMaskUnion = (mask3_t)GetProcAddress(m10, "D3D10StateBlockMaskUnion");
    create_fx_t pCreateFx = (create_fx_t)GetProcAddress(m10, "D3D10CreateEffectFromMemory");
    create_pool_t pCreatePool = (create_pool_t)GetProcAddress(m10, "D3D10CreateEffectPoolFromMemory");
    compile_sh_t pCompileSh = (compile_sh_t)GetProcAddress(m10, "D3D10CompileShader");
    compile_fx_t pCompileFx = (compile_fx_t)GetProcAddress(m10, "D3D10CompileEffectFromMemory");
    reflect_sh_t pReflectSh = (reflect_sh_t)GetProcAddress(m10, "D3D10ReflectShader");
    sig_blob_t pInSig = (sig_blob_t)GetProcAddress(m10, "D3D10GetInputSignatureBlob");

    /* D3D10CreateBlob */
    CHECK(pCreateBlob(16, NULL) == D3DERR_INVALIDCALL_H, "D3D10CreateBlob NULL");
    CHECK(pCreateBlob(16, (void **)g_ro_page) == D3DERR_INVALIDCALL_H, "D3D10CreateBlob RO");
    CHECK(pCreateBlob(16, (void **)g_na_page) == D3DERR_INVALIDCALL_H, "D3D10CreateBlob NA");
    void *b10 = NULL;
    CHECK(pCreateBlob(64, &b10) == S_OK && b10 && blob_size(b10) == 64, "D3D10CreateBlob ok");
    if (b10) {
        CHECK(com_qi(b10, &kIID_ID3D10Blob_, (void **)g_ro_page) == E_POINTER, "D3D10Blob QI RO");
        CHECK(com_release(b10) == 0, "D3D10Blob release");
    }

    /* D3D10CreateDeviceAndSwapChain multi-out non-clobber */
    void *c1 = CANARY_PTR, *c2 = CANARY_PTR;
    CHECK(pCreateDevSC(NULL, 0, NULL, 0, 29, NULL, (void **)g_ro_page, &c1) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3D10CreateDeviceAndSwapChain RO sc must not clobber out");
    CHECK(pCreateDevSC(NULL, 0, NULL, 0, 29, NULL, &c2, (void **)g_na_page) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3D10CreateDeviceAndSwapChain NA out must not clobber sc");

    /* D3D10CompileShader & D3D10CompileEffectFromMemory multi-out non-clobber */
    const char *src = "float4 main() : SV_Position { return 0; }";
    c1 = CANARY_PTR; c2 = CANARY_PTR;
    CHECK(pCompileSh(src, strlen(src), NULL, NULL, NULL, "main", "vs_4_0", 0, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3D10CompileShader RO errors must not clobber shader");
    CHECK(pCompileSh(src, strlen(src), NULL, NULL, NULL, "main", "vs_4_0", 0, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3D10CompileShader NA shader must not clobber errors");
    CHECK(pCompileFx((void *)src, strlen(src), NULL, NULL, NULL, 0, 0, &c1, (void **)g_ro_page) == E_INVALIDARG && c1 == CANARY_PTR,
          "D3D10CompileEffectFromMemory RO errors must not clobber effect");
    CHECK(pCompileFx((void *)src, strlen(src), NULL, NULL, NULL, 0, 0, (void **)g_na_page, &c2) == E_INVALIDARG && c2 == CANARY_PTR,
          "D3D10CompileEffectFromMemory NA effect must not clobber errors");

    CHECK(pReflectSh(src, strlen(src), NULL) == E_INVALIDARG, "D3D10ReflectShader NULL");
    CHECK(pReflectSh(src, strlen(src), (void **)g_ro_page) == E_INVALIDARG, "D3D10ReflectShader RO");
    CHECK(pInSig(src, strlen(src), NULL) == E_INVALIDARG, "D3D10GetInputSignatureBlob NULL");
    CHECK(pInSig(src, strlen(src), (void **)g_ro_page) == E_FAIL, "D3D10GetInputSignatureBlob RO");

    /* D3D10StateBlockMask* + D3D10CreateStateBlock + StateBlock::GetDevice */
    unsigned char mask1[76], mask2[76], mask3[76];
    CHECK(pMaskDisableAll(NULL) == E_INVALIDARG, "MaskDisableAll NULL");
    CHECK(pMaskDisableAll(g_ro_page) == E_INVALIDARG, "MaskDisableAll RO");
    CHECK(pMaskEnableAll(g_na_page) == E_INVALIDARG, "MaskEnableAll NA");
    CHECK(pMaskDisableAll(mask1) == S_OK, "MaskDisableAll ok");
    CHECK(pMaskDisableAll(mask2) == S_OK, "MaskDisableAll 2 ok");
    CHECK(pMaskEnableCap(mask1, 5 /* VS */, 0, 1) == S_OK && pMaskGet(mask1, 5, 0) == 1, "MaskEnableCapture/GetSetting");
    CHECK(pMaskUnion(mask1, mask2, g_ro_page) == E_INVALIDARG, "MaskUnion RO");
    CHECK(pMaskUnion(mask1, mask2, mask3) == S_OK && pMaskGet(mask3, 5, 0) == 1, "MaskUnion ok");

    FakeDevice dev = { g_fake_dev_vtbl, 1 };
    CHECK(pCreateSB(&dev, mask1, NULL) == E_POINTER, "D3D10CreateStateBlock NULL");
    CHECK(pCreateSB(&dev, mask1, (void **)g_ro_page) == E_POINTER, "D3D10CreateStateBlock RO");
    CHECK(pCreateSB(&dev, mask1, (void **)g_na_page) == E_POINTER, "D3D10CreateStateBlock NA");
    CHECK(dev.refs == 1, "dev refs unchanged after bad CreateStateBlock");
    void *sb = NULL;
    CHECK(pCreateSB(&dev, g_na_page, &sb) == E_INVALIDARG && !sb, "D3D10CreateStateBlock NA mask");
    CHECK(pCreateSB(&dev, mask1, &sb) == S_OK && sb && dev.refs == 2, "D3D10CreateStateBlock ok");
    if (sb) {
        typedef HRESULT (WINAPI *get_dev_t)(void *, void **);
        ULONG rc0 = peek_refcount(sb);
        CHECK(com_qi(sb, &kIID_ID3D10StateBlock_, (void **)g_ro_page) == E_POINTER, "StateBlock QI RO");
        CHECK(peek_refcount(sb) == rc0, "StateBlock refcount zero-leak");
        CHECK(VTBL_CALL(sb, 6, get_dev_t, NULL) == E_POINTER, "StateBlock::GetDevice NULL");
        CHECK(VTBL_CALL(sb, 6, get_dev_t, (void **)g_ro_page) == E_POINTER, "StateBlock::GetDevice RO");
        CHECK(VTBL_CALL(sb, 6, get_dev_t, (void **)g_na_page) == E_POINTER, "StateBlock::GetDevice NA");
        CHECK(dev.refs == 2, "dev refs zero-leak after bad StateBlock::GetDevice");
        void *gd = NULL;
        CHECK(VTBL_CALL(sb, 6, get_dev_t, &gd) == S_OK && gd == &dev && dev.refs == 3, "StateBlock::GetDevice ok");
        if (gd) com_release(gd);
        CHECK(com_release(sb) == 0 && dev.refs == 1, "StateBlock final release restores dev refs");
    }

    /* FX10 Effect & EffectPool fault-safety & round-trip */
    unsigned char fx_dxbc[1024];
    size_t fx_sz = make_minimal_fx10_dxbc(fx_dxbc);
    CHECK(pCreateFx(fx_dxbc, fx_sz, 0, &dev, NULL, NULL) == D3DERR_INVALIDCALL_H, "CreateEffect NULL");
    CHECK(pCreateFx(fx_dxbc, fx_sz, 0, &dev, NULL, (void **)g_ro_page) == E_POINTER, "CreateEffect RO");
    CHECK(pCreateFx(fx_dxbc, fx_sz, 0, &dev, NULL, (void **)g_na_page) == E_POINTER, "CreateEffect NA");
    CHECK(pCreatePool(fx_dxbc, fx_sz, 0, &dev, (void **)g_ro_page) == E_POINTER, "CreateEffectPool RO");
    CHECK(dev.refs == 1, "dev refs unchanged after bad CreateEffect/Pool");

    void *fx = NULL;
    CHECK(pCreateFx(fx_dxbc, fx_sz, 0, &dev, NULL, &fx) == S_OK && fx && dev.refs == 2, "CreateEffect ok");
    if (fx) {
        typedef HRESULT (WINAPI *get_dev_t)(void *, void **);
        typedef HRESULT (WINAPI *get_desc_t)(void *, void *);
        typedef void *(WINAPI *get_by_name_t)(void *, const char *);
        typedef void *(WINAPI *get_by_idx_t)(void *, UINT);
        typedef void *(WINAPI *as_t)(void *);
        typedef HRESULT (WINAPI *get_f_t)(void *, float *);
        typedef HRESULT (WINAPI *set_f_t)(void *, float);
        typedef HRESULT (WINAPI *get_str_t)(void *, const char **);
        typedef HRESULT (WINAPI *get_cb_t)(void *, void **);
        typedef HRESULT (WINAPI *csm_t)(void *, void *);

        /* EffectImpl::QueryInterface & GetDevice */
        ULONG rc0 = peek_refcount(fx);
        CHECK(com_qi(fx, &kIID_ID3D10EffectPool_, NULL) == E_POINTER, "Effect QI NULL");
        CHECK(com_qi(fx, &kIID_ID3D10EffectPool_, (void **)g_ro_page) == E_POINTER, "Effect QI RO");
        CHECK(com_qi(fx, &kIID_ID3D10EffectPool_, (void **)g_na_page) == E_POINTER, "Effect QI NA");
        void *q = CANARY_PTR;
        CHECK(com_qi(fx, NULL, &q) == E_INVALIDARG && q == NULL, "Effect QI NULL iid");
        q = CANARY_PTR;
        CHECK(com_qi(fx, (const GUID *)g_na_page, &q) == E_INVALIDARG && q == NULL, "Effect QI NA iid");
        q = CANARY_PTR;
        CHECK(com_qi(fx, &kIID_IUnknown_, &q) == E_NOINTERFACE && q == NULL, "Effect QI IUnknown Win11 parity");
        CHECK(peek_refcount(fx) == rc0, "Effect refcount zero-leak");
        CHECK(com_qi(fx, &kIID_ID3D10EffectPool_, &q) == S_OK && q == fx, "Effect QI EffectPool ok");
        if (q) com_release(q);

        CHECK(VTBL_CALL(fx, 5, get_dev_t, NULL) == E_INVALIDARG, "Effect::GetDevice NULL");
        CHECK(VTBL_CALL(fx, 5, get_dev_t, (void **)g_ro_page) == E_INVALIDARG, "Effect::GetDevice RO");
        CHECK(VTBL_CALL(fx, 5, get_dev_t, (void **)g_na_page) == E_INVALIDARG, "Effect::GetDevice NA");
        CHECK(dev.refs == 2, "dev refs zero-leak after bad Effect::GetDevice");
        void *gd = NULL;
        CHECK(VTBL_CALL(fx, 5, get_dev_t, &gd) == S_OK && gd == &dev && dev.refs == 3, "Effect::GetDevice ok");
        if (gd) com_release(gd);

        /* EffectImpl::GetDesc */
        unsigned char dbuf[128];
        CHECK(VTBL_CALL(fx, 6, get_desc_t, NULL) == E_INVALIDARG, "Effect::GetDesc NULL");
        CHECK(VTBL_CALL(fx, 6, get_desc_t, g_ro_page) == E_INVALIDARG, "Effect::GetDesc RO");
        CHECK(VTBL_CALL(fx, 6, get_desc_t, dbuf) == S_OK, "Effect::GetDesc ok");

        /* Scalar variable f0: GetFloat / SetFloat fault-safety & round-trip */
        void *vf0 = VTBL_CALL(fx, 10, get_by_name_t, "f0");
        CHECK(vf0 != NULL, "GetVariableByName(f0)");
        if (vf0) {
            void *sc = VTBL_CALL0(vf0, 10, as_t); /* AsScalar */
            CHECK(VTBL_CALL(sc, 26, get_f_t, NULL) == E_INVALIDARG, "Scalar::GetFloat NULL");
            CHECK(VTBL_CALL(sc, 26, get_f_t, (float *)g_ro_page) == E_INVALIDARG, "Scalar::GetFloat RO");
            CHECK(VTBL_CALL(sc, 26, get_f_t, (float *)g_na_page) == E_INVALIDARG, "Scalar::GetFloat NA");
            float fv = 0.0f;
            CHECK(VTBL_CALL(sc, 26, get_f_t, &fv) == S_OK && fv == 3.5f, "Scalar::GetFloat default 3.5f");
            CHECK(VTBL_CALL(sc, 25, set_f_t, 7.25f) == S_OK, "Scalar::SetFloat 7.25f");
            CHECK(VTBL_CALL(sc, 26, get_f_t, &fv) == S_OK && fv == 7.25f, "Scalar::GetFloat round-trip 7.25f");
        }

        /* Matrix variable m0: GetMatrix RO/NA & SetMatrix/GetMatrix round-trip */
        void *vm0 = VTBL_CALL(fx, 10, get_by_name_t, "m0");
        if (vm0) {
            void *mv = VTBL_CALL0(vm0, 12, as_t); /* AsMatrix */
            float m_in[16], m_out[16];
            for (int i = 0; i < 16; i++) { m_in[i] = (float)(i + 1); m_out[i] = 0.0f; }
            typedef HRESULT (WINAPI *mat_t)(void *, float *);
            CHECK(VTBL_CALL(mv, 25, mat_t, m_in) == S_OK, "Matrix::SetMatrix ok");
            CHECK(VTBL_CALL(mv, 26, mat_t, (float *)g_ro_page) == E_INVALIDARG, "Matrix::GetMatrix RO");
            CHECK(VTBL_CALL(mv, 26, mat_t, (float *)g_na_page) == E_INVALIDARG, "Matrix::GetMatrix NA");
            CHECK(VTBL_CALL(mv, 26, mat_t, m_out) == S_OK && m_out[0] == 1.0f && m_out[15] == 16.0f, "Matrix::GetMatrix ok");
        }

        /* String variable S0: GetString RO/NA & round-trip */
        void *vs0 = VTBL_CALL(fx, 10, get_by_name_t, "S0");
        if (vs0) {
            void *sv = VTBL_CALL0(vs0, 13, as_t); /* AsString */
            CHECK(VTBL_CALL(sv, 25, get_str_t, NULL) == E_INVALIDARG, "String::GetString NULL");
            CHECK(VTBL_CALL(sv, 25, get_str_t, (const char **)g_ro_page) == E_INVALIDARG, "String::GetString RO");
            const char *sval = NULL;
            CHECK(VTBL_CALL(sv, 25, get_str_t, &sval) == S_OK && sval && !strcmp(sval, "hello"), "String::GetString ok");
        }

        /* ConstantBuffer CB: GetConstantBuffer / GetTextureBuffer bad ptrs */
        void *cb = VTBL_CALL(fx, 7, get_by_idx_t, 0);
        if (cb) {
            CHECK(VTBL_CALL(cb, 26, get_cb_t, NULL) == E_INVALIDARG, "CB::GetConstantBuffer NULL");
            CHECK(VTBL_CALL(cb, 26, get_cb_t, (void **)g_ro_page) == E_INVALIDARG, "CB::GetConstantBuffer RO");
            CHECK(VTBL_CALL(cb, 28, get_cb_t, (void **)g_na_page) == E_INVALIDARG, "CB::GetTextureBuffer NA");
        }

        /* Technique ComputeStateBlockMask (2 passes, atomic!) */
        void *tech = VTBL_CALL(fx, 12, get_by_idx_t, 0);
        if (tech) {
            CHECK(VTBL_CALL(tech, 6, csm_t, NULL) == E_INVALIDARG, "Tech::ComputeStateBlockMask NULL");
            CHECK(VTBL_CALL(tech, 6, csm_t, g_ro_page) == E_INVALIDARG, "Tech::ComputeStateBlockMask RO");
            CHECK(VTBL_CALL(tech, 6, csm_t, g_na_page) == E_INVALIDARG, "Tech::ComputeStateBlockMask NA");
            unsigned char tmask[76];
            memset(tmask, 0, sizeof(tmask));
            CHECK(VTBL_CALL(tech, 6, csm_t, tmask) == S_OK &&
                  pMaskGet(tmask, 5 /* VS */, 0) == 1 && pMaskGet(tmask, 13 /* PS */, 0) == 1,
                  "Tech::ComputeStateBlockMask merges both passes");
        }

        CHECK(com_release(fx) == 0 && dev.refs == 1, "Effect final release restores dev refs");
    }

    /* EffectPool round-trip */
    void *pool = NULL;
    CHECK(pCreatePool(fx_dxbc, fx_sz, 0, &dev, &pool) == S_OK && pool && dev.refs == 2, "CreateEffectPool ok");
    if (pool) {
        CHECK(com_qi(pool, &kIID_ID3D10EffectPool_, (void **)g_ro_page) == E_POINTER, "EffectPool QI RO");
        CHECK(com_release(pool) == 0 && dev.refs == 1, "EffectPool final release");
    }
}

/* ================================================================ 4. d3d_native.cpp */
static __attribute__((noinline)) void test_d3d_native_probe(void)
{
    /* Exercise d3d_native loader/builtin hooks cleanly (fallback path with default toggles) */
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "d3d10.dll loadable with d3d_native hooks");
    if (h10) FreeLibrary(h10);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    run_with_xmm_guard(test_d3dcompiler, "d3dcompiler");
    run_with_xmm_guard(test_d3dcompiler_link, "d3dcompiler_link");
    run_with_xmm_guard(test_d3d10, "d3d10");
    run_with_xmm_guard(test_d3d_native_probe, "d3d_native");

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H88_P3_COM32_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H88_P3_COM32_1440 OK (%d checks)\n", g_checks);
    return 0;
}
