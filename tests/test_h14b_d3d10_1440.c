/*
 * Regression test for Hunt-14 Priority #1B (d3d10 / d3dcompiler / d3dcompiler_link):
 *   H14B-5  (d3d10):            Non-LAA i386 clamped user_readable/user_writable rejects host-stack & host-heap pointers.
 *   H14B-11 (d3d10):            32-bit UINT offset wrap-around in parse_fx10 rd32_u callers.
 *   H14B-12 (d3dcompiler):      compile2_impl/preprocess_impl raw guest ID3DInclude without AppCall proxy & missing probes.
 *   H14B-13 (d3dcompiler_link): Unprobed guest pointers/strings in FunctionLinkingGraph.
 *   H14B-31 (d3d10):            restore_empty_fx10_cbuffers stale DXBC MD5 checksum & trailing chunk truncation.
 *   H14B-32 (d3d10/d3dc/link):  DXBC/FX10 TOCTOU & unprobed reflection desc/name in Refl10/LibRefl* + D3D10ReflectShader out.
 *   H14B-33 (d3d10):            get_res_arr partial-failure ref leak & set_res_arr partial mutation.
 *   H14B-34 (d3dc/link):        Unbounded D3DDisassemble11Trace loop, Linker/FLG races, preprocess_asm_impl UnwindUndo.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <d3d10shader.h>
#include <d3d11shader.h>
#include <d3dcompiler.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef D3DERR_INVALIDCALL
#define D3DERR_INVALIDCALL ((HRESULT)0x8876086CL)
#endif
#ifndef D3DXERR_INVALIDDATA
#define D3DXERR_INVALIDDATA ((HRESULT)0x88760B59L)
#endif
#ifndef D3D_RETURN_PARAMETER_INDEX
#define D3D_RETURN_PARAMETER_INDEX (-1)
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static uint32_t rd32_le(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

/* ---- DXBC MD5 checksum verifier (same algorithm as fxc/vkd3d/d3dcompiler) ---- */
static void dxbc_md5(const unsigned char *d, size_t n, uint32_t out[4])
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
    static const unsigned char R[16] = { 7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21 };
    uint32_t s[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const unsigned char *p = d + 20;
    size_t len = n - 20, full = len & ~(size_t)63, left = len - full;
    for (size_t off = 0; off < full; off += 64) {
        uint32_t x[16], a = s[0], b = s[1], c = s[2], e = s[3];
        for (int i = 0; i < 16; i++) x[i] = rd32_le(p + off + 4 * i);
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | (~b & e); g = (uint32_t)i; }
            else if (i < 32) { f = (e & b) | (~e & c); g = (5u * (uint32_t)i + 1u) & 15u; }
            else if (i < 48) { f = b ^ c ^ e; g = (3u * (uint32_t)i + 5u) & 15u; }
            else { f = c ^ (b | ~e); g = (7u * (uint32_t)i) & 15u; }
            f += a + K[i] + x[g];
            unsigned r = R[(i >> 4) * 4 + (i & 3)];
            a = e; e = c; c = b; b += (f << r) | (f >> (32 - r));
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += e;
    }
    uint32_t bits = (uint32_t)(len * 8u);
    unsigned char blk[64];
    memset(blk, 0, sizeof blk);
    int passes = 1;
    if (left >= 56) {
        memcpy(blk, p + full, left);
        blk[left] = 0x80;
        passes = 2;
    } else {
        wr32_le(blk, bits);
        memcpy(blk + 4, p + full, left);
        blk[4 + left] = 0x80;
        wr32_le(blk + 60, (bits >> 2) | 1u);
    }
    for (int pass = 0; pass < passes; pass++) {
        if (pass == 1) {
            memset(blk, 0, sizeof blk);
            wr32_le(blk, bits);
            wr32_le(blk + 60, (bits >> 2) | 1u);
        }
        uint32_t x[16], a = s[0], b = s[1], c = s[2], e = s[3];
        for (int i = 0; i < 16; i++) x[i] = rd32_le(blk + 4 * i);
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | (~b & e); g = (uint32_t)i; }
            else if (i < 32) { f = (e & b) | (~e & c); g = (5u * (uint32_t)i + 1u) & 15u; }
            else if (i < 48) { f = b ^ c ^ e; g = (3u * (uint32_t)i + 5u) & 15u; }
            else { f = c ^ (b | ~e); g = (7u * (uint32_t)i) & 15u; }
            f += a + K[i] + x[g];
            unsigned r = R[(i >> 4) * 4 + (i & 3)];
            a = e; e = c; c = b; b += (f << r) | (f >> (32 - r));
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += e;
    }
    for (int i = 0; i < 4; i++) out[i] = s[i];
}

/* ---- Minimal DXBC & FX10 builder helpers ---- */
typedef struct { unsigned char buf[8192]; UINT len; } Buf;
static void b_bytes(Buf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void b_u32(Buf *b, UINT v) { unsigned char t[4]; wr32_le(t, v); b_bytes(b, t, 4); }
static UINT b_str(Buf *b, const char *s)
{
    UINT off = b->len;
    UINT n = (UINT)strlen(s) + 1;
    b_bytes(b, s, n);
    while (b->len & 3u) b->buf[b->len++] = 0;
    return off;
}
static size_t build_dxbc_raw(unsigned char *out, UINT nchunks, const DWORD *tags, const unsigned char *const *datas, const DWORD *sizes)
{
    size_t off = 32u + 4u * nchunks;
    for (UINT i = 0; i < nchunks; i++) {
        off = (off + 3u) & ~(size_t)3u;
        wr32_le(out + 32 + 4 * i, (uint32_t)off);
        wr32_le(out + off, tags[i]);
        wr32_le(out + off + 4, sizes[i]);
        if (sizes[i]) memcpy(out + off + 8, datas[i], sizes[i]);
        off += 8u + sizes[i];
    }
    memcpy(out, "DXBC", 4);
    memset(out + 4, 0, 16);
    wr32_le(out + 20, 1);
    wr32_le(out + 24, (uint32_t)off);
    wr32_le(out + 28, nchunks);
    uint32_t md[4];
    dxbc_md5(out, off, md);
    for (int i = 0; i < 4; i++) wr32_le(out + 4 + 4 * i, md[i]);
    return off;
}

/* Valid ps_4_0 DXBC shader (with ISGN, OSGN, SHDR) */
static const unsigned char g_ps_dxbc[] = {
    0x44,0x58,0x42,0x43,0x4b,0xd0,0xdb,0x3a,0xd1,0x43,0x89,0xa3,0x82,0xe0,0x06,0x97,
    0xb8,0xbb,0xd8,0x2b,0x01,0x00,0x00,0x00,0xe4,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
    0x2c,0x00,0x00,0x00,0x5c,0x00,0x00,0x00,0x90,0x00,0x00,0x00,0x49,0x53,0x47,0x4e,
    0x28,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0f,0x0f,0x00,0x00,0x43,0x4f,0x4c,0x4f,0x52,0x00,0xab,0xab,0x4f,0x53,0x47,0x4e,
    0x2c,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0f,0x00,0x00,0x00,0x53,0x56,0x5f,0x54,0x61,0x72,0x67,0x65,0x74,0x00,0xab,0xab,
    0x53,0x48,0x44,0x52,0x4c,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x13,0x00,0x00,0x00,
    0x65,0x00,0x00,0x03,0xf2,0x20,0x10,0x00,0x00,0x00,0x00,0x00,0x62,0x10,0x00,0x03,
    0xf2,0x10,0x10,0x00,0x00,0x00,0x00,0x00,0x38,0x00,0x00,0x0a,0xf2,0x20,0x10,0x00,
    0x00,0x00,0x00,0x00,0x46,0x1e,0x10,0x00,0x00,0x00,0x00,0x00,0x02,0x40,0x00,0x00,
    0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,
    0x3e,0x00,0x00,0x01
};

/* =========================================================================
 * Mock ID3D10Device & SRVs for H14B-5, H14B-11, H14B-33
 * ========================================================================= */
typedef struct MockObj {
    void **vtbl;
    LONG refs;
    D3D10_BLEND_DESC bd;
    struct MockObj *sabotage_target;
    void **saved_vtbl;
} MockObj;

static void *g_obj_vtbl[4];
static HRESULT WINAPI obj_qi(MockObj *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI obj_addref(MockObj *o)
{
    if (o->sabotage_target) {
        o->sabotage_target->saved_vtbl = o->sabotage_target->vtbl;
        o->sabotage_target->vtbl = NULL;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI obj_release(MockObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }

typedef struct MockDev {
    void **vtbl;
    LONG refs;
    int bs_calls;
    D3D10_BLEND_DESC last_bd;
    void *bound_bs;
    int om_set_bs_calls;
    MockObj bs_pool[4];
    int bs_next;
} MockDev;

static void *g_dev_vtbl[102];
static HRESULT WINAPI dev_qi(MockDev *d, REFIID r, void **p) { (void)d; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dev_addref(MockDev *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI dev_release(MockDev *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static void WINAPI dev_noop(void *d) { (void)d; }
static void WINAPI dev_om_set_bs(MockDev *d, void *bs, const float bf[4], UINT mask)
{
    (void)bf; (void)mask;
    d->om_set_bs_calls++;
    d->bound_bs = bs;
}
static HRESULT WINAPI dev_create_bs(MockDev *d, const D3D10_BLEND_DESC *desc, void **out)
{
    d->bs_calls++;
    d->last_bd = *desc;
    MockObj *o = &d->bs_pool[d->bs_next++ & 3];
    o->vtbl = g_obj_vtbl;
    o->refs = 1;
    o->bd = *desc;
    o->sabotage_target = NULL;
    *out = o;
    return S_OK;
}
static void init_mock_dev(MockDev *d)
{
    memset(d, 0, sizeof *d);
    g_obj_vtbl[0] = (void *)obj_qi;
    g_obj_vtbl[1] = (void *)obj_addref;
    g_obj_vtbl[2] = (void *)obj_release;
    for (int i = 0; i < 102; i++) g_dev_vtbl[i] = (void *)dev_noop;
    g_dev_vtbl[0] = (void *)dev_qi;
    g_dev_vtbl[1] = (void *)dev_addref;
    g_dev_vtbl[2] = (void *)dev_release;
    g_dev_vtbl[25] = (void *)dev_om_set_bs;
    g_dev_vtbl[83] = (void *)dev_create_bs;
    d->vtbl = g_dev_vtbl;
    d->refs = 1;
}

typedef HRESULT (WINAPI *pfn_D3D10CreateBlob)(SIZE_T, ID3D10Blob **);
typedef HRESULT (WINAPI *pfn_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, void *, void *, void **);
typedef HRESULT (WINAPI *pfn_D3D10CompileEffectFromMemory)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, void **, void **);
typedef HRESULT (WINAPI *pfn_D3D10ReflectShader)(const void *, SIZE_T, void **);
typedef HRESULT (WINAPI *pfn_D3D10DisassembleEffect)(void *, BOOL, void **);

/* Build synthetic FX10 with: cbuffer $Globals { float f1; int i1; bool b1; },
 * Texture2D tex_arr[2], BlendState bs0 { SrcBlend = D3D10_BLEND_SRC_COLOR (3); }, technique t0 { pass p0 { SetBlendState(bs0, ...); } } */
static size_t build_test_fx10(unsigned char *out_dxbc, UINT bad_rhs_blend)
{
    Buf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    b_u32(&u, 0); /* offset 0 reserved */
    UINT n_glob = b_str(&u, "$Globals");
    UINT n_float = b_str(&u, "float");
    UINT n_int = b_str(&u, "int");
    UINT n_bool = b_str(&u, "bool");
    UINT n_f1 = b_str(&u, "f1");
    UINT n_i1 = b_str(&u, "i1");
    UINT n_b1 = b_str(&u, "b1");
    UINT n_t2d = b_str(&u, "Texture2D");
    UINT n_tex = b_str(&u, "tex_arr");
    UINT n_bs = b_str(&u, "BlendState");
    UINT n_bs0 = b_str(&u, "bs0");
    UINT n_t0 = b_str(&u, "t0");
    UINT n_p0 = b_str(&u, "p0");

    /* Types */
    UINT ty_f = u.len;
    b_u32(&u, n_float); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 4); b_u32(&u, 16); b_u32(&u, 4);
    b_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11)); /* scalar float */
    UINT ty_i = u.len;
    b_u32(&u, n_int); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 4); b_u32(&u, 16); b_u32(&u, 4);
    b_u32(&u, 1u | (2u << 3) | (1u << 8) | (1u << 11)); /* scalar int */
    UINT ty_b = u.len;
    b_u32(&u, n_bool); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 4); b_u32(&u, 16); b_u32(&u, 4);
    b_u32(&u, 1u | (4u << 3) | (1u << 8) | (1u << 11)); /* scalar bool */
    UINT ty_tex2 = u.len;
    b_u32(&u, n_t2d); b_u32(&u, 2); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 12); /* Texture2D[2] */
    UINT ty_bs = u.len;
    b_u32(&u, n_bs); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 2); /* BlendState */

    /* Constant for SrcBlend = 3 (D3D10_BLEND_SRC_COLOR): { ccnt=1, cty=2 (int), cval=3 } */
    UINT off_c3 = u.len;
    b_u32(&u, 1); b_u32(&u, 2); b_u32(&u, 3);

    /* Structured section */
    /* 1. cbuffer $Globals (3 vars) */
    b_u32(&s, n_glob); b_u32(&s, 16); b_u32(&s, 0); b_u32(&s, 3); b_u32(&s, 0xffffffffu); b_u32(&s, 0);
    b_u32(&s, n_f1); b_u32(&s, ty_f); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);
    b_u32(&s, n_i1); b_u32(&s, ty_i); b_u32(&s, 0); b_u32(&s, 4); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);
    b_u32(&s, n_b1); b_u32(&s, ty_b); b_u32(&s, 0); b_u32(&s, 8); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);

    /* 2. Global object vars: tex_arr, bs0 */
    b_u32(&s, n_tex); b_u32(&s, ty_tex2); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 0); /* 0 annotations */

    b_u32(&s, n_bs0); b_u32(&s, ty_bs); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 1); /* 1 assignment: prop=0x26 (SrcBlend), aidx=0, aty=1 (const), rhs */
    b_u32(&s, 0x26); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, bad_rhs_blend ? bad_rhs_blend : off_c3);
    b_u32(&s, 0); /* 0 annotations */

    /* 3. Technique t0 -> pass p0 -> SetBlendState(bs0) */
    b_u32(&s, n_t0); b_u32(&s, 1); b_u32(&s, 0);
    b_u32(&s, n_p0); b_u32(&s, 1); b_u32(&s, 0);
    b_u32(&s, 2); b_u32(&s, 0); b_u32(&s, 2); b_u32(&s, n_bs0); /* prop=2 (BlendState), aty=2 (var) */

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[1] = 1; /* buf_count */
    hdr[2] = 3; /* var_count */
    hdr[3] = 2; /* obj_count */
    hdr[7] = 1; /* tech_count */
    hdr[8] = u.len;
    b_bytes(&fx10, hdr, sizeof hdr);
    b_bytes(&fx10, u.buf, u.len);
    b_bytes(&fx10, s.buf, s.len);

    DWORD tag = 0x30315846u; /* FX10 */
    const unsigned char *datas[1] = { fx10.buf };
    DWORD sizes[1] = { fx10.len };
    return build_dxbc_raw(out_dxbc, 1, &tag, datas, sizes);
}

/* ---- H14B-5 + H14B-11 + H14B-33: D3D10 effects ---- */
static void test_d3d10_effects(HMODULE h10)
{
    pfn_D3D10CreateBlob pCreateBlob = (pfn_D3D10CreateBlob)(void *)GetProcAddress(h10, "D3D10CreateBlob");
    pfn_D3D10CreateEffectFromMemory pCreateFx = (pfn_D3D10CreateEffectFromMemory)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(pCreateBlob && pCreateFx, "H14B-5: d3d10 exports");
    if (!pCreateBlob || !pCreateFx) return;

    unsigned char fx_buf[4096];
    size_t fx_len = build_test_fx10(fx_buf, 0);

    /* Put FX10 bytes inside a host-heap ID3D10Blob (on non-LAA i386, > 0x7FFEFFFF!) */
    ID3D10Blob *hblob = NULL;
    CHECK(pCreateBlob(fx_len, &hblob) == S_OK && hblob != NULL, "H14B-5: D3D10CreateBlob");
    if (!hblob) return;
    memcpy(hblob->lpVtbl->GetBufferPointer(hblob), fx_buf, fx_len);

    MockDev dev;
    init_mock_dev(&dev);
    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(hblob->lpVtbl->GetBufferPointer(hblob), fx_len, 0, &dev, NULL, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "H14B-5: CreateEffectFromMemory from host-heap blob hr=%#lx", (unsigned long)hr);
    hblob->lpVtbl->Release(hblob);

    if (fx) {
        /* H14B-5: ScalarView::SetFloat/SetInt/SetBool pass host-stack &val to user_readable */
        ID3D10EffectVariable *vf = fx->lpVtbl->GetVariableByName(fx, "f1");
        ID3D10EffectVariable *vi = fx->lpVtbl->GetVariableByName(fx, "i1");
        ID3D10EffectVariable *vb = fx->lpVtbl->GetVariableByName(fx, "b1");
        ID3D10EffectScalarVariable *sf = vf->lpVtbl->AsScalar(vf);
        ID3D10EffectScalarVariable *si = vi->lpVtbl->AsScalar(vi);
        ID3D10EffectScalarVariable *sb = vb->lpVtbl->AsScalar(vb);
        float fg = 0.0f; int ig = 0; BOOL bg = FALSE;
        CHECK(sf->lpVtbl->SetFloat(sf, 3.25f) == S_OK && sf->lpVtbl->GetFloat(sf, &fg) == S_OK && fg == 3.25f,
              "H14B-5: Scalar::SetFloat/GetFloat got=%.2f", fg);
        CHECK(si->lpVtbl->SetInt(si, 42) == S_OK && si->lpVtbl->GetInt(si, &ig) == S_OK && ig == 42,
              "H14B-5: Scalar::SetInt/GetInt got=%d", ig);
        CHECK(sb->lpVtbl->SetBool(sb, TRUE) == S_OK && sb->lpVtbl->GetBool(sb, &bg) == S_OK && bg == TRUE,
              "H14B-5: Scalar::SetBool/GetBool got=%d", (int)bg);

        /* H14B-5: SrvView::SetResource passes host-stack &r to user_readable */
        ID3D10EffectVariable *vt = fx->lpVtbl->GetVariableByName(fx, "tex_arr");
        ID3D10EffectShaderResourceVariable *srvv = vt->lpVtbl->AsShaderResource(vt);
        MockObj srv0 = { g_obj_vtbl, 1, {0}, NULL, NULL };
        MockObj srv1 = { g_obj_vtbl, 1, {0}, NULL, NULL };
        hr = srvv->lpVtbl->SetResource(srvv, (ID3D10ShaderResourceView *)&srv0);
        CHECK(hr == S_OK && srv0.refs == 2, "H14B-5: SrvView::SetResource hr=%#lx refs=%ld", (unsigned long)hr, (long)srv0.refs);

        /* H14B-5: BlendView::GetBlendState passes host-stack &d0 to GetBackingStore -> user_writable */
        ID3D10EffectVariable *vbs_var = fx->lpVtbl->GetVariableByName(fx, "bs0");
        ID3D10EffectBlendVariable *vbs = vbs_var->lpVtbl->AsBlend(vbs_var);
        ID3D10BlendState *bs = NULL;
        hr = vbs->lpVtbl->GetBlendState(vbs, 0, &bs);
        CHECK(hr == S_OK && bs != NULL && dev.last_bd.SrcBlend == D3D10_BLEND_SRC_COLOR,
              "H14B-5: GetBlendState hr=%#lx bs=%p SrcBlend=%u", (unsigned long)hr, (void *)bs, (unsigned)dev.last_bd.SrcBlend);
        if (bs) bs->lpVtbl->Release(bs);

        /* H14B-5: EffectPassImpl::Apply passes host-stack &bs to GetBlendState -> user_writable */
        ID3D10EffectTechnique *t0 = fx->lpVtbl->GetTechniqueByName(fx, "t0");
        ID3D10EffectPass *p0 = t0->lpVtbl->GetPassByName(t0, "p0");
        hr = p0->lpVtbl->Apply(p0, 0);
        CHECK(hr == S_OK && dev.om_set_bs_calls == 1 && dev.bound_bs != NULL,
              "H14B-5: Pass::Apply hr=%#lx calls=%d bound_bs=%p", (unsigned long)hr, dev.om_set_bs_calls, dev.bound_bs);

        /* H14B-5: D3D10DisassembleEffect runs on host stack (>0x7FFEFFFF on non-LAA i386) and calls fx->GetDesc(&ed) */
        pfn_D3D10DisassembleEffect pDisFx = (pfn_D3D10DisassembleEffect)(void *)GetProcAddress(h10, "D3D10DisassembleEffect");
        if (pDisFx) {
            ID3D10Blob *dis = NULL;
            hr = pDisFx(fx, FALSE, (void **)&dis);
            CHECK(hr == S_OK && dis != NULL, "H14B-5: D3D10DisassembleEffect(host-stack &ed) hr=%#lx dis=%p", (unsigned long)hr, (void *)dis);
            if (dis) dis->lpVtbl->Release(dis);
        }

        /* H14B-33: set_res_arr partial-mutation rollback & get_res_arr partial-failure ref leak */
        ID3D10ShaderResourceView *init_arr[2] = { (ID3D10ShaderResourceView *)&srv0, (ID3D10ShaderResourceView *)&srv1 };
        hr = srvv->lpVtbl->SetResourceArray(srvv, init_arr, 0, 2);
        CHECK(hr == S_OK && srv0.refs == 2 && srv1.refs == 2, "H14B-33: initial SetResourceArray hr=%#lx r0=%ld r1=%ld",
              (unsigned long)hr, (long)srv0.refs, (long)srv1.refs);

        /* Case A: SetResourceArray where new0->AddRef() invalidates new1's vtable before i==1 AddRef */
        MockObj new0 = { g_obj_vtbl, 1, {0}, NULL, NULL };
        MockObj new1 = { g_obj_vtbl, 1, {0}, NULL, NULL };
        new0.sabotage_target = &new1;
        ID3D10ShaderResourceView *bad_in[2] = { (ID3D10ShaderResourceView *)&new0, (ID3D10ShaderResourceView *)&new1 };
        hr = srvv->lpVtbl->SetResourceArray(srvv, bad_in, 0, 2);
        new1.vtbl = g_obj_vtbl;
        new0.sabotage_target = NULL;
        CHECK(hr == E_INVALIDARG, "H14B-33: failing SetResourceArray hr=%#lx", (unsigned long)hr);
        CHECK(new0.refs == 1 && srv0.refs == 2 && srv1.refs == 2,
              "H14B-33: SetResourceArray rollback refs new0=%ld srv0=%ld srv1=%ld",
              (long)new0.refs, (long)srv0.refs, (long)srv1.refs);
        ID3D10ShaderResourceView *got_arr[2] = { NULL, NULL };
        CHECK(srvv->lpVtbl->GetResourceArray(srvv, got_arr, 0, 2) == S_OK &&
              got_arr[0] == (ID3D10ShaderResourceView *)&srv0 && got_arr[1] == (ID3D10ShaderResourceView *)&srv1,
              "H14B-33: SetResourceArray must not partially mutate v->resources");
        if (got_arr[0]) got_arr[0]->lpVtbl->Release(got_arr[0]);
        if (got_arr[1]) got_arr[1]->lpVtbl->Release(got_arr[1]);

        /* Case B: GetResourceArray where srv0->AddRef() invalidates srv1's vtable before i==1 AddRef */
        LONG refs0_before = srv0.refs;
        srv0.sabotage_target = &srv1;
        got_arr[0] = got_arr[1] = NULL;
        hr = srvv->lpVtbl->GetResourceArray(srvv, got_arr, 0, 2);
        srv1.vtbl = g_obj_vtbl;
        srv0.sabotage_target = NULL;
        CHECK(hr == E_FAIL && srv0.refs == refs0_before,
              "H14B-33: failing GetResourceArray must release out[0] hr=%#lx refs=%ld (expected %ld)",
              (unsigned long)hr, (long)srv0.refs, (long)refs0_before);

        fx->lpVtbl->Release(fx);
        CHECK(srv0.refs == 1 && srv1.refs == 1, "H14B-33: final srv refs %ld %ld", (long)srv0.refs, (long)srv1.refs);
    }

    /* H14B-11: Crafted FX10 with rhs = 0xFFFFFFFCu / 0xFFFFFFF8u (no 32-bit wrap to offset 0) */
    unsigned char bad_fx[4096];
    size_t bad_len = build_test_fx10(bad_fx, 0xFFFFFFF8u);
    fx = NULL;
    hr = pCreateFx(bad_fx, bad_len, 0, &dev, NULL, (void **)&fx);
    if (SUCCEEDED(hr) && fx) {
        ID3D10EffectVariable *vbs_var = fx->lpVtbl->GetVariableByName(fx, "bs0");
        ID3D10EffectBlendVariable *vbs = vbs_var->lpVtbl->AsBlend(vbs_var);
        D3D10_BLEND_DESC bd;
        CHECK(vbs->lpVtbl->GetBackingStore(vbs, 0, &bd) == S_OK && bd.SrcBlend == D3D10_BLEND_SRC_ALPHA,
              "H14B-11: wrapped rhs=0xFFFFFFF8 must keep default SrcBlend=5 (got %u)", (unsigned)bd.SrcBlend);
        fx->lpVtbl->Release(fx);
    }
}

/* ---- H14B-31: restore_empty_fx10_cbuffers DXBC MD5 checksum ---- */
static void test_h14b31_fx10_md5(HMODULE h10)
{
    pfn_D3D10CompileEffectFromMemory pCompileFx =
        (pfn_D3D10CompileEffectFromMemory)(void *)GetProcAddress(h10, "D3D10CompileEffectFromMemory");
    CHECK(pCompileFx != NULL, "H14B-31: D3D10CompileEffectFromMemory export");
    if (!pCompileFx) return;

    static const char fx_src[] =
        "cbuffer cb_empty {}\n"
        "cbuffer cb_used { float4 c; };\n"
        "float4 vs_main(float4 p : POSITION) : SV_POSITION { return p + c; }\n"
        "technique10 t0 { pass p0 { SetVertexShader(CompileShader(vs_4_0, vs_main())); } }\n";
    ID3D10Blob *blob = NULL, *err = NULL;
    HRESULT hr = pCompileFx((void *)fx_src, sizeof(fx_src) - 1, "md5.fx", NULL, NULL, 0, 0, (void **)&blob, (void **)&err);
    if (err) err->lpVtbl->Release(err);
    if (hr == (HRESULT)0x8007007EL) return; /* no vkd3d */
    CHECK(hr == S_OK && blob != NULL, "H14B-31: D3D10CompileEffectFromMemory hr=%#lx", (unsigned long)hr);
    if (!blob) return;

    const unsigned char *d = (const unsigned char *)blob->lpVtbl->GetBufferPointer(blob);
    SIZE_T n = blob->lpVtbl->GetBufferSize(blob);
    CHECK(n >= 44 && memcmp(d, "DXBC", 4) == 0 && rd32_le(d + 24) == (uint32_t)n,
          "H14B-31: valid DXBC header n=%zu hdr_total=%u", (size_t)n, (unsigned)rd32_le(d + 24));
    uint32_t expect[4], stored[4];
    dxbc_md5(d, n, expect);
    for (int i = 0; i < 4; i++) stored[i] = rd32_le(d + 4 + 4 * i);
    CHECK(memcmp(expect, stored, sizeof expect) == 0,
          "H14B-31: DXBC MD5 mismatch after restore_empty_fx10_cbuffers (got %08x want %08x)", stored[0], expect[0]);
    blob->lpVtbl->Release(blob);
}

/* ---- H14B-12: d3dcompiler ID3DInclude AppCall proxy + input probes ---- */
typedef struct IncObj IncObj;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *Open)(IncObj *, D3D_INCLUDE_TYPE, LPCSTR, LPCVOID, LPCVOID *, UINT *);
    HRESULT (STDMETHODCALLTYPE *Close)(IncObj *, LPCVOID);
} IncVtbl;
struct IncObj {
    const IncVtbl *lpVtbl;
    int open_cnt;
    int close_cnt;
    int nested_win32_ok;
    int throw_on_b;
    const void *outer_ptr;
    const void *seen_parent;
};

static const char g_inc_a[] = "#include \"b.h\"\n#define VAL_A 2.0\n";
static const char g_inc_b[] = "#define VAL_B 3.0\n";

static HRESULT STDMETHODCALLTYPE inc_open(IncObj *self, D3D_INCLUDE_TYPE ty, LPCSTR name, LPCVOID parent, LPCVOID *data, UINT *bytes)
{
    (void)ty;
    self->open_cnt++;
    /* Exercise heavy Win32/NT APIs inside guest ID3DInclude::Open (clobbers x64 tt_sys_stack without AppCall!) */
    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
    DWORD tid = GetCurrentThreadId();
    void *va = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (va) { memset(va, 0x5A, 4096); VirtualFree(va, 0, MEM_RELEASE); }
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(fpath, MAX_PATH, L"%sh14b_inc_%lu_%u.tmp", tmp_dir, (unsigned long)GetCurrentProcessId(), (unsigned)self->open_cnt);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | GENERIC_READ, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0, rd = 0; char buf[8] = "ok"; char rbuf[8] = {0};
            if (WriteFile(hf, buf, 2, &wr, NULL) && SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0 &&
                ReadFile(hf, rbuf, 2, &rd, NULL) && rd == 2 && rbuf[0] == 'o' && tid != 0)
                self->nested_win32_ok++;
            CloseHandle(hf);
        }
    }
    if (name && strcmp(name, "a.h") == 0) {
        self->outer_ptr = g_inc_a;
        *data = g_inc_a;
        *bytes = (UINT)(sizeof(g_inc_a) - 1);
        return S_OK;
    }
    if (name && strcmp(name, "b.h") == 0) {
        self->seen_parent = parent;
        if (self->throw_on_b) RaiseException(0xE0004321u, 0, 0, NULL);
        *data = g_inc_b;
        *bytes = (UINT)(sizeof(g_inc_b) - 1);
        return S_OK;
    }
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE inc_close(IncObj *self, LPCVOID data)
{
    (void)data;
    self->close_cnt++;
    void *hp = HeapAlloc(GetProcessHeap(), 0, 128);
    if (hp) HeapFree(GetProcessHeap(), 0, hp);
    return S_OK;
}
static const IncVtbl g_inc_vtbl = { inc_open, inc_close };

typedef HRESULT (WINAPI *pfn_D3DCompile2)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *,
                                          LPCSTR, LPCSTR, UINT, UINT, UINT, const void *, SIZE_T, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *pfn_D3DPreprocess)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *pfn_D3DAssemble)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *, UINT, ID3DBlob **, ID3DBlob **);

struct comp_probe_args {
    pfn_D3DCompile2 c2;
    pfn_D3DPreprocess pre;
    const void *src; SIZE_T sz;
    const D3D_SHADER_MACRO *defs;
    ID3DInclude *inc;
    LPCSTR entry;
    const void *sdata; SIZE_T ssize;
    int is_pre;
    HRESULT hr;
};
static void call_comp_probe(void *p)
{
    struct comp_probe_args *a = (struct comp_probe_args *)p;
    ID3DBlob *out = NULL, *err = NULL;
    if (a->is_pre) a->hr = a->pre(a->src, a->sz, "t.hlsl", a->defs, a->inc, &out, &err);
    else a->hr = a->c2(a->src, a->sz, "t.hlsl", a->defs, a->inc, a->entry, "ps_4_0", 0, 0, 0, a->sdata, a->ssize, &out, &err);
    if (out) out->lpVtbl->Release(out);
    if (err) err->lpVtbl->Release(err);
}

static void test_h14b12_include_and_probes(HMODULE d47)
{
    pfn_D3DCompile2 pC2 = (pfn_D3DCompile2)(void *)GetProcAddress(d47, "D3DCompile2");
    pfn_D3DPreprocess pPre = (pfn_D3DPreprocess)(void *)GetProcAddress(d47, "D3DPreprocess");
    CHECK(pC2 && pPre, "H14B-12: D3DCompile2/D3DPreprocess exports");
    if (!pC2 || !pPre) return;

    static const char hlsl[] = "#include \"a.h\"\nfloat4 main(float4 c : COLOR) : SV_Target { return c * (VAL_A + VAL_B); }\n";

    /* 1. Custom ID3DInclude doing Win32 file/VM/heap I/O inside Open/Close via D3DCompile2 & D3DPreprocess */
    IncObj inc = { &g_inc_vtbl, 0, 0, 0, 0, NULL, NULL };
    ID3DBlob *sh = NULL, *err = NULL;
    HRESULT hr = pC2(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, (ID3DInclude *)&inc, "main", "ps_4_0", 0, 0, 0, NULL, 0, &sh, &err);
    if (err) err->lpVtbl->Release(err);
    if (hr != (HRESULT)0x8007007EL) {
        CHECK(hr == S_OK && sh != NULL && inc.open_cnt == 2 && inc.close_cnt == 2 &&
              inc.nested_win32_ok == 2 && inc.seen_parent == inc.outer_ptr,
              "H14B-12: D3DCompile2 ID3DInclude AppCall hr=%#lx open=%d close=%d w32=%d parent_ok=%d",
              (unsigned long)hr, inc.open_cnt, inc.close_cnt, inc.nested_win32_ok, (int)(inc.seen_parent == inc.outer_ptr));
        if (sh) sh->lpVtbl->Release(sh);

        IncObj inc2 = { &g_inc_vtbl, 0, 0, 0, 0, NULL, NULL };
        ID3DBlob *pp = NULL; err = NULL;
        hr = pPre(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, (ID3DInclude *)&inc2, &pp, &err);
        if (err) err->lpVtbl->Release(err);
        CHECK(hr == S_OK && pp != NULL && inc2.open_cnt == 2 && inc2.close_cnt == 2 && inc2.nested_win32_ok == 2,
              "H14B-12: D3DPreprocess ID3DInclude AppCall hr=%#lx open=%d close=%d w32=%d",
              (unsigned long)hr, inc2.open_cnt, inc2.close_cnt, inc2.nested_win32_ok);
        if (pp) pp->lpVtbl->Release(pp);

        /* SEH unwind out of nested ID3DInclude::Open in D3DCompile2 & D3DPreprocess must close outer include */
        IncObj inc_u1 = { &g_inc_vtbl, 0, 0, 0, 1 /* throw_on_b */, NULL, NULL };
        struct seh_node sn_u = {0, 0};
        struct comp_probe_args au = { pC2, pPre, hlsl, sizeof(hlsl) - 1, NULL, (ID3DInclude *)&inc_u1, "main", NULL, 0, 0, S_OK };
        int cu = seh_call(call_comp_probe, &au, &sn_u);
        CHECK(cu == 1 && sn_u.code == 0xE0004321u && inc_u1.open_cnt == 2 && inc_u1.close_cnt == 1,
              "H14B-12: D3DCompile2 SEH unwind must close outer include (caught=%d code=%#lx open=%d close=%d)",
              cu, (unsigned long)sn_u.code, inc_u1.open_cnt, inc_u1.close_cnt);

        IncObj inc_u2 = { &g_inc_vtbl, 0, 0, 0, 1 /* throw_on_b */, NULL, NULL };
        memset(&sn_u, 0, sizeof sn_u);
        au.inc = (ID3DInclude *)&inc_u2;
        au.is_pre = 1;
        cu = seh_call(call_comp_probe, &au, &sn_u);
        CHECK(cu == 1 && sn_u.code == 0xE0004321u && inc_u2.open_cnt == 2 && inc_u2.close_cnt == 1,
              "H14B-12: D3DPreprocess SEH unwind must close outer include (caught=%d code=%#lx open=%d close=%d)",
              cu, (unsigned long)sn_u.code, inc_u2.open_cnt, inc_u2.close_cnt);
    }

    /* 2. Bad defs, entry, sdata, and inc pointers must return E_INVALIDARG without faulting */
    static const char simple[] = "float4 main(float4 c : COLOR) : SV_Target { return c; }\n";
    struct seh_node sn;
    struct comp_probe_args a;
    int caught;

    /* Bad defs in D3DCompile2 */
    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, (const D3D_SHADER_MACRO *)(uintptr_t)0x1000, NULL, "main", NULL, 0, 0, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DCompile2 bad defs caught=%d hr=%#lx", caught, (unsigned long)a.hr);

    /* Bad entry in D3DCompile2 */
    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, NULL, NULL, (LPCSTR)(uintptr_t)0x1000, NULL, 0, 0, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DCompile2 bad entry caught=%d hr=%#lx", caught, (unsigned long)a.hr);

    /* Bad sdata with nonzero ssize in D3DCompile2 */
    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, NULL, NULL, "main", (const void *)(uintptr_t)0x1000, 16, 0, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DCompile2 bad sdata caught=%d hr=%#lx", caught, (unsigned long)a.hr);

    /* Bad inc pointer in D3DCompile2 & D3DPreprocess */
    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, NULL, (ID3DInclude *)(uintptr_t)0x1000, "main", NULL, 0, 0, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DCompile2 bad inc caught=%d hr=%#lx", caught, (unsigned long)a.hr);

    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, (const D3D_SHADER_MACRO *)(uintptr_t)0x1000, NULL, NULL, NULL, 0, 1, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DPreprocess bad defs caught=%d hr=%#lx", caught, (unsigned long)a.hr);

    memset(&sn, 0, sizeof sn);
    a = (struct comp_probe_args){ pC2, pPre, simple, sizeof(simple) - 1, NULL, (ID3DInclude *)(uintptr_t)0x1000, NULL, NULL, 0, 1, S_OK };
    caught = seh_call(call_comp_probe, &a, &sn);
    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-12: D3DPreprocess bad inc caught=%d hr=%#lx", caught, (unsigned long)a.hr);
}

/* ---- H14B-13: FunctionLinkingGraph unprobed guest pointers/strings ---- */
typedef HRESULT (WINAPI *pfn_D3DCreateFLG)(UINT, ID3D11FunctionLinkingGraph **);
typedef HRESULT (WINAPI *pfn_D3DCreateLinker)(ID3D11Linker **);

struct flg_probe_args {
    ID3D11FunctionLinkingGraph *flg;
    ID3D11LinkingNode *in_node, *out_node;
    int which;
    HRESULT hr;
};
static void call_flg_probe(void *p)
{
    struct flg_probe_args *a = (struct flg_probe_args *)p;
    D3D11_PARAMETER_DESC bad_name = { (LPCSTR)(uintptr_t)0x1000, "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_IN, 0, 0, 0, 0 };
    D3D11_PARAMETER_DESC bad_sem  = { "c", (LPCSTR)(uintptr_t)0x1000, D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_IN, 0, 0, 0, 0 };
    ID3D11LinkingNode *n = NULL;
    ID3D11ModuleInstance *mi = NULL;
    switch (a->which) {
    case 0: a->hr = a->flg->lpVtbl->SetInputSignature(a->flg, &bad_name, 1, (ID3D11LinkingNode **)(uintptr_t)0x1000); break;
    case 1: a->hr = a->flg->lpVtbl->SetInputSignature(a->flg, (const D3D11_PARAMETER_DESC *)(uintptr_t)0x1000, 1, &n); break;
    case 2: a->hr = a->flg->lpVtbl->SetInputSignature(a->flg, &bad_name, 1, &n); break;
    case 3: a->hr = a->flg->lpVtbl->SetInputSignature(a->flg, &bad_sem, 1, &n); break;
    case 4: a->hr = a->flg->lpVtbl->PassValueWithSwizzle(a->flg, a->in_node, 0, (LPCSTR)(uintptr_t)0x1000, a->out_node, 0, NULL); break;
    case 5: a->hr = a->flg->lpVtbl->PassValueWithSwizzle(a->flg, a->in_node, 0, "xyzw", a->out_node, 0, (LPCSTR)(uintptr_t)0x1000); break;
    case 6: a->hr = a->flg->lpVtbl->GetLastError(a->flg, (ID3DBlob **)(uintptr_t)0x1000); break;
    case 7: a->hr = a->flg->lpVtbl->GenerateHlsl(a->flg, 0, (ID3DBlob **)(uintptr_t)0x1000); break;
    case 8: a->hr = a->flg->lpVtbl->CreateModuleInstance(a->flg, (ID3D11ModuleInstance **)(uintptr_t)0x1000, NULL); break;
    case 9: a->hr = a->flg->lpVtbl->CreateModuleInstance(a->flg, &mi, (ID3DBlob **)(uintptr_t)0x1000); break;
    }
    if (n) n->lpVtbl->Release(n);
    if (mi) mi->lpVtbl->Release(mi);
}

static void test_h14b13_flg_probes(HMODULE d47)
{
    pfn_D3DCreateFLG pCreateFLG = (pfn_D3DCreateFLG)(void *)GetProcAddress(d47, "D3DCreateFunctionLinkingGraph");
    CHECK(pCreateFLG != NULL, "H14B-13: D3DCreateFunctionLinkingGraph export");
    if (!pCreateFLG) return;

    ID3D11FunctionLinkingGraph *flg = NULL;
    CHECK(pCreateFLG(0, &flg) == S_OK && flg != NULL, "H14B-13: create FLG");
    if (!flg) return;

    for (int w = 0; w <= 3; w++) {
        struct seh_node sn = {0, 0};
        struct flg_probe_args a = { flg, NULL, NULL, w, S_OK };
        int caught = seh_call(call_flg_probe, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG, "H14B-13: FLG set_sig probe %d caught=%d hr=%#lx", w, caught, (unsigned long)a.hr);
    }

    D3D11_PARAMETER_DESC pin  = { "in_c", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_IN, 0, 0, 0, 0 };
    D3D11_PARAMETER_DESC pout = { "out_c", "SV_Target", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_OUT, 0, 0, 0, 0 };
    ID3D11LinkingNode *in_node = NULL, *out_node = NULL;
    CHECK(flg->lpVtbl->SetInputSignature(flg, &pin, 1, &in_node) == S_OK && in_node != NULL, "H14B-13: valid SetInputSignature after bad probes");
    CHECK(flg->lpVtbl->SetOutputSignature(flg, &pout, 1, &out_node) == S_OK && out_node != NULL, "H14B-13: valid SetOutputSignature");

    for (int w = 4; w <= 9; w++) {
        struct seh_node sn = {0, 0};
        struct flg_probe_args a = { flg, in_node, out_node, w, S_OK };
        int caught = seh_call(call_flg_probe, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG, "H14B-13: FLG probe %d caught=%d hr=%#lx", w, caught, (unsigned long)a.hr);
    }

    if (in_node) in_node->lpVtbl->Release(in_node);
    if (out_node) out_node->lpVtbl->Release(out_node);
    flg->lpVtbl->Release(flg);
}

/* ---- H14B-32: Reflection desc/name probes (D3D10ReflectShader/Refl10 + D3DReflectLibrary/LibRefl*) ---- */
static const GUID IID_LibRefl_ = { 0x54384f1b, 0x5b3e, 0x4bb7, { 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6 } };
typedef HRESULT (WINAPI *pfn_D3DReflectLibrary)(const void *, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *,
                                         LPCSTR, LPCSTR, UINT, UINT, ID3DBlob **, ID3DBlob **);

typedef struct TestParamRefl TestParamRefl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *GetDesc)(TestParamRefl *, D3D11_PARAMETER_DESC *);
} TestParamReflVtbl;
struct TestParamRefl { const TestParamReflVtbl *lpVtbl; };

typedef struct TestFuncRefl TestFuncRefl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *GetDesc)(TestFuncRefl *, void *);
    ID3D11ShaderReflectionConstantBuffer *(STDMETHODCALLTYPE *GetConstantBufferByIndex)(TestFuncRefl *, UINT);
    ID3D11ShaderReflectionConstantBuffer *(STDMETHODCALLTYPE *GetConstantBufferByName)(TestFuncRefl *, LPCSTR);
    HRESULT (STDMETHODCALLTYPE *GetResourceBindingDesc)(TestFuncRefl *, UINT, D3D11_SHADER_INPUT_BIND_DESC *);
    ID3D11ShaderReflectionVariable *(STDMETHODCALLTYPE *GetVariableByName)(TestFuncRefl *, LPCSTR);
    HRESULT (STDMETHODCALLTYPE *GetResourceBindingDescByName)(TestFuncRefl *, LPCSTR, D3D11_SHADER_INPUT_BIND_DESC *);
    TestParamRefl *(STDMETHODCALLTYPE *GetFunctionParameter)(TestFuncRefl *, INT);
} TestFuncReflVtbl;
struct TestFuncRefl { const TestFuncReflVtbl *lpVtbl; };

typedef struct TestLibRefl TestLibRefl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TestLibRefl *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(TestLibRefl *);
    ULONG (STDMETHODCALLTYPE *Release)(TestLibRefl *);
    HRESULT (STDMETHODCALLTYPE *GetDesc)(TestLibRefl *, void *);
    TestFuncRefl *(STDMETHODCALLTYPE *GetFunctionByIndex)(TestLibRefl *, INT);
} TestLibReflVtbl;
struct TestLibRefl { const TestLibReflVtbl *lpVtbl; };

struct refl_probe_args {
    pfn_D3D10ReflectShader r10_fn;
    const void *code; SIZE_T sz;
    ID3D10ShaderReflection *r10;
    ID3D10ShaderReflectionConstantBuffer *cb10;
    ID3D10ShaderReflectionVariable *v10;
    ID3D10ShaderReflectionType *t10;
    TestLibRefl *lr;
    TestFuncRefl *fn;
    TestParamRefl *pr;
    ID3D11ShaderReflectionConstantBuffer *lcb;
    ID3D11ShaderReflectionVariable *lv;
    ID3D11ShaderReflectionType *lt;
    int which;
    HRESULT hr;
    void *ptr;
};
static void call_refl_probe(void *p)
{
    struct refl_probe_args *a = (struct refl_probe_args *)p;
    D3D11_SHADER_INPUT_BIND_DESC bd;
    switch (a->which) {
    case 0: a->hr = a->r10_fn(a->code, a->sz, (void **)(uintptr_t)0x1000); break;
    case 1: a->hr = a->r10->lpVtbl->GetDesc(a->r10, (D3D10_SHADER_DESC *)(uintptr_t)0x1000); break;
    case 2: a->hr = a->r10->lpVtbl->GetInputParameterDesc(a->r10, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)(uintptr_t)0x1000); break;
    case 3: a->hr = a->r10->lpVtbl->GetOutputParameterDesc(a->r10, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)(uintptr_t)0x1000); break;
    case 4: a->hr = a->r10->lpVtbl->GetResourceBindingDesc(a->r10, 0, (D3D10_SHADER_INPUT_BIND_DESC *)(uintptr_t)0x1000); break;
    case 5: a->ptr = a->r10->lpVtbl->GetConstantBufferByName(a->r10, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 6: a->hr = a->cb10->lpVtbl->GetDesc(a->cb10, (D3D10_SHADER_BUFFER_DESC *)(uintptr_t)0x1000); break;
    case 7: a->ptr = a->cb10->lpVtbl->GetVariableByName(a->cb10, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 8: a->hr = a->v10->lpVtbl->GetDesc(a->v10, (D3D10_SHADER_VARIABLE_DESC *)(uintptr_t)0x1000); break;
    case 9: a->hr = a->t10->lpVtbl->GetDesc(a->t10, (D3D10_SHADER_TYPE_DESC *)(uintptr_t)0x1000); break;
    case 10: a->ptr = a->t10->lpVtbl->GetMemberTypeByName(a->t10, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 11: a->hr = a->lr->lpVtbl->GetDesc(a->lr, (void *)(uintptr_t)0x1000); break;
    case 12: a->hr = a->fn->lpVtbl->GetDesc(a->fn, (void *)(uintptr_t)0x1000); break;
    case 13: a->hr = a->fn->lpVtbl->GetResourceBindingDesc(a->fn, 0, (D3D11_SHADER_INPUT_BIND_DESC *)(uintptr_t)0x1000); break;
    case 14: a->hr = a->fn->lpVtbl->GetResourceBindingDescByName(a->fn, (LPCSTR)(uintptr_t)0x1000, &bd); break;
    case 15: a->ptr = a->fn->lpVtbl->GetConstantBufferByName(a->fn, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 16: a->ptr = a->fn->lpVtbl->GetVariableByName(a->fn, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 17: a->hr = a->pr->lpVtbl->GetDesc(a->pr, (D3D11_PARAMETER_DESC *)(uintptr_t)0x1000); break;
    case 18: a->hr = a->lcb->lpVtbl->GetDesc(a->lcb, (D3D11_SHADER_BUFFER_DESC *)(uintptr_t)0x1000); break;
    case 19: a->ptr = a->lcb->lpVtbl->GetVariableByName(a->lcb, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    case 20: a->hr = a->lv->lpVtbl->GetDesc(a->lv, (D3D11_SHADER_VARIABLE_DESC *)(uintptr_t)0x1000); break;
    case 21: a->hr = a->lt->lpVtbl->GetDesc(a->lt, (D3D11_SHADER_TYPE_DESC *)(uintptr_t)0x1000); break;
    case 22: a->ptr = a->lt->lpVtbl->GetMemberTypeByName(a->lt, (LPCSTR)(uintptr_t)0x1000); a->hr = S_OK; break;
    }
}

static void test_h14b32_reflection_probes(HMODULE h10, HMODULE d47)
{
    pfn_D3D10ReflectShader pR10 = (pfn_D3D10ReflectShader)(void *)GetProcAddress(h10, "D3D10ReflectShader");
    pfn_D3DCompile pComp = (pfn_D3DCompile)(void *)GetProcAddress(d47, "D3DCompile");
    pfn_D3DReflectLibrary pRLib = (pfn_D3DReflectLibrary)(void *)GetProcAddress(d47, "D3DReflectLibrary");
    CHECK(pR10 && pComp && pRLib, "H14B-32: reflection exports");
    if (!pR10 || !pComp || !pRLib) return;

    /* Part A: D3D10ReflectShader & Refl10/CB10/Var10/Type10 */
    static const char csrc[] =
        "struct S { float2 a; int b; };\n"
        "cbuffer Params : register(b0) { S s; };\n"
        "float4 main(float4 c : COLOR) : SV_Target { return c + s.a.x; }\n";
    ID3DBlob *code = NULL, *err = NULL;
    HRESULT hr = pComp(csrc, sizeof(csrc) - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err);
    if (err) err->lpVtbl->Release(err);
    if (hr == S_OK && code) {
        struct seh_node sn = {0, 0};
        struct refl_probe_args a;
        memset(&a, 0, sizeof a);
        a.r10_fn = pR10;
        a.code = code->lpVtbl->GetBufferPointer(code);
        a.sz = code->lpVtbl->GetBufferSize(code);
        a.which = 0;
        int caught = seh_call(call_refl_probe, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG, "H14B-32: D3D10ReflectShader bad out caught=%d hr=%#lx", caught, (unsigned long)a.hr);

        ID3D10ShaderReflection *r10 = NULL;
        hr = pR10(a.code, a.sz, (void **)&r10);
        CHECK(hr == S_OK && r10 != NULL, "H14B-32: D3D10ReflectShader hr=%#lx", (unsigned long)hr);
        if (r10) {
            a.r10 = r10;
            a.cb10 = r10->lpVtbl->GetConstantBufferByIndex(r10, 0);
            a.v10 = a.cb10 ? a.cb10->lpVtbl->GetVariableByIndex(a.cb10, 0) : NULL;
            a.t10 = a.v10 ? a.v10->lpVtbl->GetType(a.v10) : NULL;
            CHECK(a.cb10 && a.v10 && a.t10, "H14B-32: Refl10 sub-objects");
            if (a.cb10 && a.v10 && a.t10) {
                for (int w = 1; w <= 10; w++) {
                    memset(&sn, 0, sizeof sn);
                    a.which = w; a.hr = S_OK; a.ptr = NULL;
                    caught = seh_call(call_refl_probe, &a, &sn);
                    if (w == 5 || w == 7 || w == 10)
                        CHECK(!caught, "H14B-32: Refl10 name probe %d caught=%d", w, caught);
                    else
                        CHECK(!caught && FAILED(a.hr), "H14B-32: Refl10 desc probe %d caught=%d hr=%#lx", w, caught, (unsigned long)a.hr);
                }
            }
            r10->lpVtbl->Release(r10);
        }
        code->lpVtbl->Release(code);
    }

    /* Part B: D3DReflectLibrary & LibRefl* with synthetic LIBH + LIBF (LFS0 + RDEF with 1 cb, 1 var, 1 binding) */
    unsigned char lfs0[16 + 2 * 48 + 32];
    memset(lfs0, 0, sizeof lfs0);
    DWORD s_off = 16 + 2 * 48;
    strcpy((char *)lfs0 + s_off, "Fn0");
    strcpy((char *)lfs0 + s_off + 4, "x");
    strcpy((char *)lfs0 + s_off + 6, "COLOR");
    wr32_le(lfs0 + 0, s_off); wr32_le(lfs0 + 4, 1); wr32_le(lfs0 + 8, 2); wr32_le(lfs0 + 12, 16);
    wr32_le(lfs0 + 16 + 8, D3D_SVT_FLOAT); wr32_le(lfs0 + 16 + 12, D3D_SVC_VECTOR); wr32_le(lfs0 + 16 + 16, 1); wr32_le(lfs0 + 16 + 20, 4);
    wr32_le(lfs0 + 16 + 48 + 0, s_off + 4); wr32_le(lfs0 + 16 + 48 + 4, s_off + 6);
    wr32_le(lfs0 + 16 + 48 + 8, D3D_SVT_FLOAT); wr32_le(lfs0 + 16 + 48 + 12, D3D_SVC_VECTOR);
    wr32_le(lfs0 + 16 + 48 + 16, 1); wr32_le(lfs0 + 16 + 48 + 20, 4); wr32_le(lfs0 + 16 + 48 + 28, D3D_PF_IN);

    /* Minimal RDEF chunk: 28B header + 24B cb + 32B bind + 24B var + 16B type + strings */
    unsigned char rdef[256];
    memset(rdef, 0, sizeof rdef);
    DWORD off_cb = 28, off_bind = 52, off_var = 84, off_type = 108, off_str = 128;
    strcpy((char *)rdef + off_str, "Creator");
    strcpy((char *)rdef + off_str + 8, "CB0");
    strcpy((char *)rdef + off_str + 12, "v0");
    strcpy((char *)rdef + off_str + 16, "float4");
    wr32_le(rdef + 0, 1); wr32_le(rdef + 4, off_cb);
    wr32_le(rdef + 8, 1); wr32_le(rdef + 12, off_bind);
    wr32_le(rdef + 16, 0x00000400u); wr32_le(rdef + 20, 0); wr32_le(rdef + 24, off_str);
    /* cb (24B) */
    wr32_le(rdef + off_cb + 0, off_str + 8); wr32_le(rdef + off_cb + 4, 1); wr32_le(rdef + off_cb + 8, off_var);
    wr32_le(rdef + off_cb + 12, 16); wr32_le(rdef + off_cb + 16, 0); wr32_le(rdef + off_cb + 20, 0);
    /* bind (32B) */
    wr32_le(rdef + off_bind + 0, off_str + 8); wr32_le(rdef + off_bind + 4, 0); wr32_le(rdef + off_bind + 8, 0);
    wr32_le(rdef + off_bind + 12, 0); wr32_le(rdef + off_bind + 16, 0); wr32_le(rdef + off_bind + 20, 0);
    wr32_le(rdef + off_bind + 24, 1); wr32_le(rdef + off_bind + 28, 0);
    /* var (24B) */
    wr32_le(rdef + off_var + 0, off_str + 12); wr32_le(rdef + off_var + 4, 0); wr32_le(rdef + off_var + 8, 16);
    wr32_le(rdef + off_var + 12, 0); wr32_le(rdef + off_var + 16, off_type); wr32_le(rdef + off_var + 20, 0);
    /* type (16B): class=1 (vector), type=3 (float), rows=1, cols=4 */
    rdef[off_type + 0] = 1; rdef[off_type + 2] = 3; rdef[off_type + 4] = 1; rdef[off_type + 6] = 4;

    unsigned char inner_dxbc[1024];
    DWORD itags[2] = { 0x3053464Cu /* LFS0 */, 0x46454452u /* RDEF */ };
    const unsigned char *idatas[2] = { lfs0, rdef };
    DWORD isizes[2] = { sizeof lfs0, sizeof rdef };
    size_t inner_len = build_dxbc_raw(inner_dxbc, 2, itags, idatas, isizes);

    unsigned char libh[32];
    memset(libh, 0, sizeof libh);
    wr32_le(libh + 0, 8); wr32_le(libh + 4, 0); strcpy((char *)libh + 8, "Lib");
    unsigned char lib_dxbc[2048];
    DWORD otags[2] = { 0x4842494Cu /* LIBH */, 0x4642494Cu /* LIBF */ };
    const unsigned char *odatas[2] = { libh, inner_dxbc };
    DWORD osizes[2] = { sizeof libh, (DWORD)inner_len };
    size_t lib_len = build_dxbc_raw(lib_dxbc, 2, otags, odatas, osizes);

    TestLibRefl *lr = NULL;
    hr = pRLib(lib_dxbc, lib_len, &IID_LibRefl_, (void **)&lr);
    CHECK(hr == S_OK && lr != NULL, "H14B-32: D3DReflectLibrary hr=%#lx", (unsigned long)hr);
    if (lr) {
        struct refl_probe_args a;
        memset(&a, 0, sizeof a);
        a.lr = lr;
        a.fn = lr->lpVtbl->GetFunctionByIndex(lr, 0);
        a.pr = a.fn ? a.fn->lpVtbl->GetFunctionParameter(a.fn, 0) : NULL;
        a.lcb = a.fn ? a.fn->lpVtbl->GetConstantBufferByIndex(a.fn, 0) : NULL;
        a.lv = a.lcb ? a.lcb->lpVtbl->GetVariableByIndex(a.lcb, 0) : NULL;
        a.lt = a.lv ? a.lv->lpVtbl->GetType(a.lv) : NULL;
        CHECK(a.fn && a.pr && a.lcb && a.lv && a.lt, "H14B-32: LibRefl sub-objects");
        if (a.fn && a.pr && a.lcb && a.lv && a.lt) {
            for (int w = 11; w <= 22; w++) {
                struct seh_node sn = {0, 0};
                a.which = w; a.hr = S_OK; a.ptr = NULL;
                int caught = seh_call(call_refl_probe, &a, &sn);
                if (w == 15 || w == 16 || w == 19 || w == 22)
                    CHECK(!caught && a.ptr != NULL, "H14B-32: LibRefl name probe %d caught=%d", w, caught);
                else
                    CHECK(!caught && a.hr == E_INVALIDARG, "H14B-32: LibRefl desc probe %d caught=%d hr=%#lx", w, caught, (unsigned long)a.hr);
            }
        }
        lr->lpVtbl->Release(lr);
    }
}

/* ---- H14B-34: D3DDisassemble11Trace cap + preprocess_asm UnwindUndo + Linker/FLG concurrency ---- */
typedef struct {
    UINT ID; BOOL InstructionActive; uint8_t NumWritten; uint8_t NumRead;
    uint16_t Misc; UINT Opcode; uint64_t Cycle;
} TraceStep_;
typedef struct { UINT RegType; uint16_t Idx[2]; uint8_t OpIdx; uint8_t Flags; } TraceReg_;
typedef struct { UINT Bits[4]; uint8_t Mask; } TraceVal_;

typedef struct {
    void **vtbl;
    uint8_t nread;
    uint8_t nwrite;
    UINT step_calls;
} InfTrace;
static void *g_inf_vtbl[11];
static HRESULT STDMETHODCALLTYPE it_qi(void *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE it_ar(void *o) { (void)o; return 2; }
static ULONG STDMETHODCALLTYPE it_rl(void *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE it_ready(void *o, uint64_t *c) { (void)o; if (c) *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE it_step(InfTrace *t, UINT idx, TraceStep_ *s)
{
    (void)idx;
    t->step_calls++;
    memset(s, 0, sizeof *s);
    s->ID = 0;
    s->InstructionActive = TRUE;
    s->NumRead = t->nread;
    s->NumWritten = t->nwrite;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE it_reg(void *o, UINT s, UINT r, TraceReg_ *reg, TraceVal_ *val)
{
    (void)o; (void)s; (void)r;
    memset(reg, 0, sizeof *reg);
    reg->RegType = 4;
    memset(val, 0, sizeof *val);
    val->Mask = 0xf;
    return S_OK;
}

typedef HRESULT (WINAPI *pfn_D3DDisassemble11Trace)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3DBlob **);

struct asm_unwind_args { pfn_D3DAssemble fn; IncObj *inc; HRESULT hr; };
static void call_asm_unwind(void *p)
{
    struct asm_unwind_args *a = (struct asm_unwind_args *)p;
    static const char src[] = "#include \"a.h\"\nps_2_0\nmov oC0, v0\n";
    ID3DBlob *sh = NULL, *err = NULL;
    a->hr = a->fn(src, sizeof(src) - 1, "u.asm", NULL, (ID3DInclude *)a->inc, 0, &sh, &err);
    if (sh) sh->lpVtbl->Release(sh);
    if (err) err->lpVtbl->Release(err);
}

struct race_ctx {
    ID3D11Linker *linker;
    ID3D11FunctionLinkingGraph *flg;
    ID3D11LinkingNode *in_node;
    ID3D11LinkingNode *out_node;
    ID3D11ModuleInstance *inst;
    volatile LONG stop;
    volatile LONG ok;
};
static DWORD WINAPI race_worker(LPVOID arg)
{
    struct race_ctx *rc = (struct race_ctx *)arg;
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&rc->stop, 0, 0); i++) {
        if ((i & 3) == 0) {
            rc->linker->lpVtbl->AddClipPlaneFromCBuffer(rc->linker, 0, (UINT)(i & 3));
        } else if ((i & 3) == 1) {
            rc->linker->lpVtbl->UseLibrary(rc->linker, rc->inst);
        } else if ((i & 3) == 2) {
            ID3DBlob *b = NULL, *m = NULL;
            rc->linker->lpVtbl->Link(rc->linker, rc->inst, "main", "ps_4_0", 0, &b, &m);
            if (b) b->lpVtbl->Release(b);
            if (m) m->lpVtbl->Release(m);
        } else {
            rc->flg->lpVtbl->PassValue(rc->flg, rc->in_node, 0, rc->out_node, 0);
            ID3DBlob *hb = NULL, *eb = NULL;
            rc->flg->lpVtbl->GenerateHlsl(rc->flg, 0, &hb);
            rc->flg->lpVtbl->GetLastError(rc->flg, &eb);
            if (hb) hb->lpVtbl->Release(hb);
            if (eb) eb->lpVtbl->Release(eb);
            ID3D11ModuleInstance *mi = NULL;
            rc->flg->lpVtbl->CreateModuleInstance(rc->flg, &mi, NULL);
            if (mi) mi->lpVtbl->Release(mi);
        }
    }
    InterlockedIncrement(&rc->ok);
    return 0;
}

static void test_h14b34_trace_unwind_races(HMODULE d47)
{
    /* 1. D3DDisassemble11Trace caps unbounded step/text growth */
    pfn_D3DDisassemble11Trace pTrace = (pfn_D3DDisassemble11Trace)(void *)GetProcAddress(d47, "D3DDisassemble11Trace");
    CHECK(pTrace != NULL, "H14B-34: D3DDisassemble11Trace export");
    if (pTrace) {
        g_inf_vtbl[0] = (void *)it_qi; g_inf_vtbl[1] = (void *)it_ar; g_inf_vtbl[2] = (void *)it_rl;
        g_inf_vtbl[3] = (void *)it_ready; g_inf_vtbl[8] = (void *)it_step;
        g_inf_vtbl[9] = (void *)it_reg; g_inf_vtbl[10] = (void *)it_reg;

        /* H20-S2-38 (per #5562): D3DDisassemble11Trace has no artificial step/text caps;
         * both dense register traces and >262144 steps succeed cleanly via fallible TryBuf. */
        InfTrace tr = { g_inf_vtbl, 255, 255, 0 };
        ID3DBlob *out = (ID3DBlob *)(uintptr_t)0xdead;
        HRESULT hr = pTrace(g_ps_dxbc, sizeof g_ps_dxbc, &tr, 0, 50, 0, &out);
        CHECK(hr == S_OK && out != NULL && tr.step_calls == 50,
              "H14B-34/H20-S2-38: uncapped dense trace hr=%#lx out=%p steps=%u", (unsigned long)hr, (void *)out, tr.step_calls);
        if (out) out->lpVtbl->Release(out);

        InfTrace tr2 = { g_inf_vtbl, 0, 0, 0 };
        out = (ID3DBlob *)(uintptr_t)0xdead;
        hr = pTrace(g_ps_dxbc, sizeof g_ps_dxbc, &tr2, 0, 262200, 0, &out);
        CHECK((hr == S_OK && out != NULL && tr2.step_calls == 262200) || (hr == E_OUTOFMEMORY && out == NULL),
              "H14B-34/H20-S2-38: uncapped >262144-step trace hr=%#lx out=%p steps=%u", (unsigned long)hr, (void *)out, tr2.step_calls);
        if (out) out->lpVtbl->Release(out);
    }

    /* 2. preprocess_asm_impl UnwindUndo calls outer inc->Close on SEH unwind */
    pfn_D3DAssemble pAsm = (pfn_D3DAssemble)(void *)GetProcAddress(d47, "D3DAssemble");
    CHECK(pAsm != NULL, "H14B-34: D3DAssemble export");
    if (pAsm) {
        IncObj inc = { &g_inc_vtbl, 0, 0, 0, 1 /* throw_on_b */, NULL, NULL };
        struct seh_node sn = {0, 0};
        struct asm_unwind_args ua = { pAsm, &inc, S_OK };
        int caught = seh_call(call_asm_unwind, &ua, &sn);
        CHECK(caught == 1 && sn.code == 0xE0004321u && inc.open_cnt == 2 && inc.close_cnt == 1,
              "H14B-34: D3DAssemble SEH unwind must close outer include (caught=%d code=%#lx open=%d close=%d)",
              caught, (unsigned long)sn.code, inc.open_cnt, inc.close_cnt);
    }

    /* 3. Linker & FunctionLinkingGraph concurrent stress */
    pfn_D3DCreateLinker pLinker = (pfn_D3DCreateLinker)(void *)GetProcAddress(d47, "D3DCreateLinker");
    pfn_D3DCreateFLG pFLG = (pfn_D3DCreateFLG)(void *)GetProcAddress(d47, "D3DCreateFunctionLinkingGraph");
    if (pLinker && pFLG) {
        ID3D11Linker *linker = NULL;
        ID3D11FunctionLinkingGraph *flg = NULL;
        CHECK(pLinker(&linker) == S_OK && pFLG(0, &flg) == S_OK, "H14B-34: create Linker/FLG");
        if (linker && flg) {
            D3D11_PARAMETER_DESC pin  = { "c", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_IN, 0, 0, 0, 0 };
            D3D11_PARAMETER_DESC pout = { "o", "SV_Target", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_OUT, 0, 0, 0, 0 };
            ID3D11LinkingNode *in_n = NULL, *out_n = NULL;
            ID3D11ModuleInstance *inst = NULL;
            flg->lpVtbl->SetInputSignature(flg, &pin, 1, &in_n);
            flg->lpVtbl->SetOutputSignature(flg, &pout, 1, &out_n);
            flg->lpVtbl->PassValue(flg, in_n, 0, out_n, 0);
            flg->lpVtbl->CreateModuleInstance(flg, &inst, NULL);
            if (in_n && out_n && inst) {
                struct race_ctx rc = { linker, flg, in_n, out_n, inst, 0, 0 };
                HANDLE th[4];
                for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, race_worker, &rc, 0, NULL);
                WaitForMultipleObjects(4, th, TRUE, 5000);
                for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
                CHECK(rc.ok == 4, "H14B-34: Linker/FLG concurrent stress ok=%ld", (long)rc.ok);
            }
            if (inst) inst->lpVtbl->Release(inst);
            if (in_n) in_n->lpVtbl->Release(in_n);
            if (out_n) out_n->lpVtbl->Release(out_n);
            flg->lpVtbl->Release(flg);
            linker->lpVtbl->Release(linker);
        }
    }
}

int main(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    HMODULE d47 = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h10 && d47, "LoadLibrary d3d10.dll / d3dcompiler_47.dll");
    if (!h10 || !d47) return 1;

    test_d3d10_effects(h10);
    test_h14b31_fx10_md5(h10);
    test_h14b12_include_and_probes(d47);
    test_h14b13_flg_probes(d47);
    test_h14b32_reflection_probes(h10, d47);
    test_h14b34_trace_unwind_races(d47);

    if (g_fails == 0) {
        printf("TEST_H14B_D3D10_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14B_D3D10_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
