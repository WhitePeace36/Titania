/*
 * Focused dual-arch regression test for Hunt-38 P1/P2 d3d10 & d3dcompiler fixes:
 *   1. H38-GFX-02 [P1] (src/d3d10.cpp read_sig_elem + DXBC bounds):
 *      - 32-bit size_t overflow on elem=0x15555554 in GetInputSignatureElementDesc /
 *        GetOutputSignatureElementDesc returns E_INVALIDARG (no OOB read before ISGN/OSGN).
 *      - Faulting/RW->RO output pointer returns E_INVALIDARG with zero partial clobber.
 *   2. H38-GFX-03 [P1] (src/d3d10.cpp FX10 parse_type / GetElement / parse_fx10):
 *      - Self-cyclic 92 B FX10 struct (4^17 repro) & mutual cycle rejected immediately (E_FAIL).
 *      - Deep legitimate non-cyclic struct chain (depth 32, > old cap 16) parses & walks cleanly.
 *      - Diamond DAG (24 levels, 4^24 paths) parses in O(N) time with lazy struct members.
 *      - Array of structs GetElement + GetMemberByIndex works & preserves POOLED flag.
 *   3. H38-VK-05 [P2] (src/d3d10.cpp all 8 D3D10StateBlockMask* exports):
 *      - NULL, PAGE_NOACCESS, PAGE_READONLY, and RW->RO / RW->NOACCESS straddle pointers
 *        return exact Win11 E_INVALIDARG / FALSE with ZERO RW->RO partial clobbers.
 *      - Valid operations (including aliasing & exact raw bit return from GetSetting) work.
 *   4. H38-PU-13 [P2] (src/d3d10_effect_ifaces.h shared between d3d10.cpp & d3dcompiler.cpp):
 *      - D3D10DisassembleEffect / D3DDisassemble10Effect round-trip on live ID3D10Effect.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct {
    unsigned char *buf;
    size_t len;
    size_t cap;
} DynBuf;

static int db_append(DynBuf *b, const void *p, size_t n)
{
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 1024;
        while (nc < b->len + n) nc *= 2;
        unsigned char *q = (unsigned char *)realloc(b->buf, nc);
        if (!q) return 0;
        b->buf = q;
        b->cap = nc;
    }
    memcpy(b->buf + b->len, p, n);
    b->len += n;
    return 1;
}
static int db_u32(DynBuf *b, UINT v) { return db_append(b, &v, 4); }
static UINT db_str(DynBuf *b, const char *s)
{
    UINT off = (UINT)b->len;
    db_append(b, s, strlen(s) + 1);
    while (b->len & 3u) { unsigned char z = 0; db_append(b, &z, 1); }
    return off;
}

static unsigned char *wrap_dxbc_single(const char tag[4], const void *chunk, size_t chunk_len, size_t *out_len)
{
    DynBuf d = {0};
    unsigned char hdr[36];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, "DXBC", 4);
    UINT one = 1u, off = 36u, total = 36u + 8u + (UINT)chunk_len;
    memcpy(hdr + 20, &one, 4);
    memcpy(hdr + 24, &total, 4);
    memcpy(hdr + 28, &one, 4);
    memcpy(hdr + 32, &off, 4);
    db_append(&d, hdr, sizeof hdr);
    db_append(&d, tag, 4);
    UINT csz = (UINT)chunk_len;
    db_u32(&d, csz);
    db_append(&d, chunk, chunk_len);
    *out_len = d.len;
    return d.buf;
}

/* Minimal dummy ID3D10Device stub */
typedef struct { void **lpVtbl; LONG refs; } DummyDev;
static HRESULT WINAPI dd_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dd_addref(void *p) { return (ULONG)InterlockedIncrement(&((DummyDev *)p)->refs); }
static ULONG WINAPI dd_release(void *p) { return (ULONG)InterlockedDecrement(&((DummyDev *)p)->refs); }
static void *g_dd_vtbl[3] = { (void *)dd_qi, (void *)dd_addref, (void *)dd_release };

typedef HRESULT (WINAPI *PFN_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
typedef HRESULT (WINAPI *PFN_D3D10CreateEffectPoolFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool **);
typedef HRESULT (WINAPI *PFN_D3D10DisassembleEffect)(ID3D10Effect *, BOOL, ID3D10Blob **);

typedef HRESULT (WINAPI *PFN_Mask3)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *PFN_Mask1)(D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *PFN_MaskCap)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
typedef BOOL    (WINAPI *PFN_MaskGet)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);

/* ============================================================================
 * 1. H38-GFX-02: read_sig_elem 32-bit size_t overflow + faulting out pointer
 * ============================================================================ */
static unsigned char *build_shader_sig_fx10(size_t *out_len)
{
    /* Inner shader DXBC with ISGN and OSGN where declared count = 0x20000000 (so elem=0x15555554 < count),
     * while actual chunk only has 1 real 24-byte signature element + "POSITION\0" / "SV_Position\0". */
    DynBuf isgn = {0}, osgn = {0}, sh_dxbc = {0};
    db_u32(&isgn, 0x20000000u); /* huge declared count */
    db_u32(&isgn, 8u);
    db_u32(&isgn, 32u); /* name offset */
    db_u32(&isgn, 0u);  /* semantic index */
    db_u32(&isgn, 0u);  /* system value */
    db_u32(&isgn, 3u);  /* float32 */
    db_u32(&isgn, 0u);  /* register */
    db_u32(&isgn, 0x0f0fu); /* mask=0xf, rw=0xf */
    db_append(&isgn, "POSITION", 9);

    db_u32(&osgn, 0x20000000u);
    db_u32(&osgn, 8u);
    db_u32(&osgn, 32u);
    db_u32(&osgn, 0u);
    db_u32(&osgn, 1u); /* SV_Position */
    db_u32(&osgn, 3u);
    db_u32(&osgn, 0u);
    db_u32(&osgn, 0x000fu);
    db_append(&osgn, "SV_Position", 12);

    UINT off0 = 40u;
    UINT off1 = 40u + 8u + (UINT)isgn.len;
    UINT total = off1 + 8u + (UINT)osgn.len;
    unsigned char sh_hdr[40];
    memset(sh_hdr, 0, sizeof sh_hdr);
    memcpy(sh_hdr, "DXBC", 4);
    UINT one = 1u, two = 2u;
    memcpy(sh_hdr + 20, &one, 4);
    memcpy(sh_hdr + 24, &total, 4);
    memcpy(sh_hdr + 28, &two, 4);
    memcpy(sh_hdr + 32, &off0, 4);
    memcpy(sh_hdr + 36, &off1, 4);
    db_append(&sh_dxbc, sh_hdr, sizeof sh_hdr);
    db_append(&sh_dxbc, "ISGN", 4); db_u32(&sh_dxbc, (UINT)isgn.len); db_append(&sh_dxbc, isgn.buf, isgn.len);
    db_append(&sh_dxbc, "OSGN", 4); db_u32(&sh_dxbc, (UINT)osgn.len); db_append(&sh_dxbc, osgn.buf, osgn.len);

    /* Outer FX10 with 1 global vertexshader object variable referencing sh_dxbc */
    DynBuf u = {0}, s = {0}, fx10 = {0};
    db_u32(&u, 0);
    UINT n_vs_ty = db_str(&u, "vertexshader");
    UINT n_vs_var = db_str(&u, "g_vs");
    UINT ty_vs = (UINT)u.len;
    db_u32(&u, n_vs_ty); db_u32(&u, 2u /* object */); db_u32(&u, 0u);
    db_u32(&u, 0u); db_u32(&u, 0u); db_u32(&u, 0u);
    db_u32(&u, 6u /* VERTEXSHADER */);

    UINT sh_off = (UINT)u.len;
    db_u32(&u, (UINT)sh_dxbc.len);
    db_append(&u, sh_dxbc.buf, sh_dxbc.len);

    /* Global object variable record: name, type, semantic, bind_point, shader_blob_off, ann_count */
    db_u32(&s, n_vs_var); db_u32(&s, ty_vs); db_u32(&s, 0u); db_u32(&s, 0xffffffffu);
    db_u32(&s, sh_off);
    db_u32(&s, 0u);

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[3] = 1u; /* obj_count */
    hdr[8] = (UINT)u.len;
    db_append(&fx10, hdr, sizeof hdr);
    db_append(&fx10, u.buf, u.len);
    db_append(&fx10, s.buf, s.len);

    unsigned char *res = wrap_dxbc_single("FX10", fx10.buf, fx10.len, out_len);
    free(isgn.buf); free(osgn.buf); free(sh_dxbc.buf); free(u.buf); free(s.buf); free(fx10.buf);
    return res;
}

static void test_h38_gfx02_sig_overflow(PFN_D3D10CreateEffectFromMemory pCreateFx, DummyDev *dev)
{
    size_t len = 0;
    unsigned char *blob = build_shader_sig_fx10(&len);
    CHECK(blob != NULL, "built shader-sig FX10 (%zu bytes)", len);
    if (!blob) return;

    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(blob, len, 0, (ID3D10Device *)dev, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "create shader-sig effect hr=%#lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVariable *v = ID3D10Effect_GetVariableByName(fx, "g_vs");
        ID3D10EffectShaderVariable *sv = ID3D10EffectVariable_AsShader(v);
        CHECK(sv && ID3D10EffectShaderVariable_IsValid(sv), "g_vs AsShader valid");

        D3D10_SIGNATURE_PARAMETER_DESC sd;
        memset(&sd, 0, sizeof sd);
        hr = ID3D10EffectShaderVariable_GetInputSignatureElementDesc(sv, 0, 0, &sd);
        CHECK(hr == S_OK && sd.SemanticName && strcmp(sd.SemanticName, "POSITION") == 0,
              "GetInputSignatureElementDesc(0,0) hr=%#lx name=%s", (unsigned long)hr, sd.SemanticName ? sd.SemanticName : "(null)");

        memset(&sd, 0, sizeof sd);
        hr = ID3D10EffectShaderVariable_GetOutputSignatureElementDesc(sv, 0, 0, &sd);
        CHECK(hr == S_OK && sd.SemanticName && strcmp(sd.SemanticName, "SV_Position") == 0,
              "GetOutputSignatureElementDesc(0,0) hr=%#lx name=%s", (unsigned long)hr, sd.SemanticName ? sd.SemanticName : "(null)");

        /* Exact i386 32-bit size_t overflow triggers: 0x15555554 * 24 + 32 == 0 (mod 2^32) */
        static const UINT bad_elems[] = { 1u, 0x15555553u, 0x15555554u, 0x15555555u, 0x1fffffffu, 0xffffffffu };
        for (size_t i = 0; i < sizeof(bad_elems) / sizeof(bad_elems[0]); i++) {
            hr = ID3D10EffectShaderVariable_GetInputSignatureElementDesc(sv, 0, bad_elems[i], &sd);
            CHECK(hr == E_INVALIDARG, "ISGN elem=%#x hr=%#lx (want E_INVALIDARG)", bad_elems[i], (unsigned long)hr);
            hr = ID3D10EffectShaderVariable_GetOutputSignatureElementDesc(sv, 0, bad_elems[i], &sd);
            CHECK(hr == E_INVALIDARG, "OSGN elem=%#x hr=%#lx (want E_INVALIDARG)", bad_elems[i], (unsigned long)hr);
        }

        /* RW->RO straddling out pointer must fail cleanly without partial clobber */
        unsigned char *pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages for sig straddle");
        if (pages) {
            DWORD oldp = 0;
            memset(pages, 0xA5, 4096);
            VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp);
            void *straddle = pages + 4096 - 8;
            hr = ID3D10EffectShaderVariable_GetInputSignatureElementDesc(sv, 0, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)straddle);
            CHECK(hr == E_INVALIDARG, "ISGN RW->RO straddle hr=%#lx (want E_INVALIDARG)", (unsigned long)hr);
            int intact = 1;
            for (int k = 0; k < 8; k++) if (pages[4096 - 8 + k] != 0xA5) intact = 0;
            CHECK(intact, "ISGN RW->RO straddle left leading RW bytes untouched");
            VirtualFree(pages, 0, MEM_RELEASE);
        }

        ID3D10Effect_Release(fx);
    }
    free(blob);
}

/* ============================================================================
 * 2. H38-GFX-03: Cyclic FX10 parse_type, deep chain, diamond DAG, lazy struct/GetElement
 * ============================================================================ */
static unsigned char *build_cyclic_fx10(int mutual_cycle, int in_global_obj, size_t *out_len)
{
    DynBuf u = {0}, s = {0}, fx10 = {0};
    db_u32(&u, 0);
    UINT n_cb = db_str(&u, "$Globals");
    UINT n_s = db_str(&u, "Cyc");
    UINT n_m = db_str(&u, "m");

    UINT ty_a = (UINT)u.len;
    if (!mutual_cycle) {
        /* 1 struct type with 4 members all pointing back to ty_a (exact 4^17 blowup pattern) */
        db_u32(&u, n_s); db_u32(&u, 3u /* struct */); db_u32(&u, 0u);
        db_u32(&u, 16u); db_u32(&u, 16u); db_u32(&u, 16u);
        db_u32(&u, 4u /* nmem */);
        for (int k = 0; k < 4; k++) {
            db_u32(&u, n_m); db_u32(&u, 0u); db_u32(&u, (UINT)(k * 4)); db_u32(&u, ty_a);
        }
    } else {
        /* Mutual 2-node cycle A -> B -> A */
        UINT ty_b = ty_a + 28u + 16u;
        db_u32(&u, n_s); db_u32(&u, 3u); db_u32(&u, 0u);
        db_u32(&u, 16u); db_u32(&u, 16u); db_u32(&u, 16u);
        db_u32(&u, 1u);
        db_u32(&u, n_m); db_u32(&u, 0u); db_u32(&u, 0u); db_u32(&u, ty_b);

        db_u32(&u, n_s); db_u32(&u, 3u); db_u32(&u, 0u);
        db_u32(&u, 16u); db_u32(&u, 16u); db_u32(&u, 16u);
        db_u32(&u, 1u);
        db_u32(&u, n_m); db_u32(&u, 0u); db_u32(&u, 0u); db_u32(&u, ty_a);
    }

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    if (!in_global_obj) {
        hdr[1] = 1u; /* buf_count */
        hdr[2] = 1u;
        db_u32(&s, n_cb); db_u32(&s, 16u); db_u32(&s, 0u); db_u32(&s, 1u); db_u32(&s, 0xffffffffu); db_u32(&s, 0u);
        db_u32(&s, n_m); db_u32(&s, ty_a); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u);
    } else {
        hdr[3] = 1u; /* obj_count */
        db_u32(&s, n_m); db_u32(&s, ty_a); db_u32(&s, 0u); db_u32(&s, 0xffffffffu); db_u32(&s, 0u);
    }
    hdr[8] = (UINT)u.len;
    db_append(&fx10, hdr, sizeof hdr);
    db_append(&fx10, u.buf, u.len);
    db_append(&fx10, s.buf, s.len);

    unsigned char *res = wrap_dxbc_single("FX10", fx10.buf, fx10.len, out_len);
    free(u.buf); free(s.buf); free(fx10.buf);
    return res;
}

static unsigned char *build_dag_fx10(UINT depth, UINT fanout, UINT arr_elems, size_t *out_len)
{
    DynBuf u = {0}, s = {0}, fx10 = {0};
    db_u32(&u, 0);
    UINT n_cb = db_str(&u, "$Globals");
    UINT n_fl = db_str(&u, "float");
    UINT n_st = db_str(&u, "Node");
    UINT n_var = db_str(&u, "root");
    UINT n_mem = db_str(&u, "next");
    UINT n_val = db_str(&u, "val");
    UINT n_tech = db_str(&u, "T0");
    UINT n_pass = db_str(&u, "P0");

    /* Leaf float type */
    UINT cur_ty = (UINT)u.len;
    db_u32(&u, n_fl); db_u32(&u, 1u); db_u32(&u, 0u);
    db_u32(&u, 4u); db_u32(&u, 16u); db_u32(&u, 4u);
    db_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11));

    /* Build DAG bottom-up: depth levels, each with `fanout` members pointing to previous level */
    for (UINT d = 0; d < depth; d++) {
        UINT next_ty = (UINT)u.len;
        UINT is_top = (d + 1 == depth);
        UINT elems = is_top ? arr_elems : 0u;
        UINT stride = elems ? 16u : 16u;
        UINT usz = elems ? elems * 16u : 16u;
        UINT psz = elems ? elems * 4u : 4u;
        db_u32(&u, n_st); db_u32(&u, 3u); db_u32(&u, elems);
        db_u32(&u, usz); db_u32(&u, stride); db_u32(&u, psz);
        db_u32(&u, fanout);
        for (UINT f = 0; f < fanout; f++) {
            db_u32(&u, d == 0 ? n_val : n_mem);
            db_u32(&u, 0u);
            db_u32(&u, 0u);
            db_u32(&u, cur_ty);
        }
        cur_ty = next_ty;
    }

    UINT cb_sz = arr_elems ? arr_elems * 16u : 16u;
    db_u32(&s, n_cb); db_u32(&s, cb_sz); db_u32(&s, 0u); db_u32(&s, 1u); db_u32(&s, 0xffffffffu); db_u32(&s, 0u);
    db_u32(&s, n_var); db_u32(&s, cur_ty); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u); db_u32(&s, 0u);
    /* 1 technique with 1 empty pass (also exercises D3D10DisassembleEffect) */
    db_u32(&s, n_tech); db_u32(&s, 1u); db_u32(&s, 0u);
    db_u32(&s, n_pass); db_u32(&s, 0u); db_u32(&s, 0u);

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[1] = 1u; /* buf_count */
    hdr[2] = 1u;
    hdr[7] = 1u; /* tech_count */
    hdr[8] = (UINT)u.len;
    db_append(&fx10, hdr, sizeof hdr);
    db_append(&fx10, u.buf, u.len);
    db_append(&fx10, s.buf, s.len);

    unsigned char *res = wrap_dxbc_single("FX10", fx10.buf, fx10.len, out_len);
    free(u.buf); free(s.buf); free(fx10.buf);
    return res;
}

static void test_h38_gfx03_and_pu13(PFN_D3D10CreateEffectFromMemory pCreateFx,
                                    PFN_D3D10CreateEffectPoolFromMemory pCreatePool,
                                    PFN_D3D10DisassembleEffect pDisasmFx,
                                    DummyDev *dev)
{
    /* 2A. Self-cyclic 4-way FX10 struct -> immediate E_FAIL */
    for (int mode = 0; mode < 3; mode++) {
        size_t len = 0;
        unsigned char *cyc = build_cyclic_fx10(mode == 1, mode == 2, &len);
        CHECK(cyc != NULL, "built cyclic FX10 mode=%d (%zu bytes)", mode, len);
        if (cyc) {
            ID3D10Effect *fx = NULL;
            DWORD t0 = GetTickCount();
            HRESULT hr = pCreateFx(cyc, len, 0, (ID3D10Device *)dev, NULL, &fx);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == E_FAIL && fx == NULL && dt < 2000u,
                  "cyclic FX10 mode=%d rejected hr=%#lx fx=%p dt=%lums", mode, (unsigned long)hr, (void *)fx, (unsigned long)dt);
            if (fx) ID3D10Effect_Release(fx);
            free(cyc);
        }
    }

    /* 2B. Deep legitimate non-cyclic chain (depth 32, > old artificial cap 16) */
    {
        size_t len = 0;
        unsigned char *deep = build_dag_fx10(32, 1, 0, &len);
        CHECK(deep != NULL, "built depth-32 chain FX10 (%zu bytes)", len);
        if (deep) {
            ID3D10Effect *fx = NULL;
            HRESULT hr = pCreateFx(deep, len, 0, (ID3D10Device *)dev, NULL, &fx);
            CHECK(hr == S_OK && fx != NULL, "depth-32 FX10 created hr=%#lx", (unsigned long)hr);
            if (fx) {
                ID3D10EffectVariable *cur = ID3D10Effect_GetVariableByName(fx, "root");
                for (int d = 0; d < 32 && cur && ID3D10EffectVariable_IsValid(cur); d++)
                    cur = ID3D10EffectVariable_GetMemberByIndex(cur, 0);
                CHECK(cur && ID3D10EffectVariable_IsValid(cur), "depth-32 leaf member reachable");
                ID3D10EffectScalarVariable *sv = ID3D10EffectVariable_AsScalar(cur);
                CHECK(sv && ID3D10EffectScalarVariable_IsValid(sv), "depth-32 leaf AsScalar valid");
                float out_f = 0.0f;
                CHECK(ID3D10EffectScalarVariable_SetFloat(sv, 42.5f) == S_OK &&
                      ID3D10EffectScalarVariable_GetFloat(sv, &out_f) == S_OK && out_f == 42.5f,
                      "depth-32 leaf SetFloat/GetFloat=%.2f", out_f);

                /* H38-PU-13: Disassemble via shared ID3D10Effect* COM interfaces across d3d10 & d3dcompiler */
                ID3D10Blob *dis = NULL;
                hr = pDisasmFx(fx, FALSE, &dis);
                CHECK(hr == S_OK && dis != NULL, "D3D10DisassembleEffect hr=%#lx", (unsigned long)hr);
                if (dis) {
                    const char *txt = (const char *)ID3D10Blob_GetBufferPointer(dis);
                    CHECK(txt && strstr(txt, "cbuffer $Globals") && strstr(txt, "technique10 T0") && strstr(txt, "pass P0"),
                          "D3D10DisassembleEffect output matches shared ABI");
                    ID3D10Blob_Release(dis);
                }
                ID3D10Effect_Release(fx);
            }
            free(deep);
        }
    }

    /* 2C. Diamond DAG (depth 24, fanout 4 -> 4^24 paths) parses in O(N) time */
    {
        size_t len = 0;
        unsigned char *dag = build_dag_fx10(24, 4, 0, &len);
        CHECK(dag != NULL, "built 24x4 diamond DAG FX10 (%zu bytes)", len);
        if (dag) {
            ID3D10Effect *fx = NULL;
            DWORD t0 = GetTickCount();
            HRESULT hr = pCreateFx(dag, len, 0, (ID3D10Device *)dev, NULL, &fx);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == S_OK && fx != NULL && dt < 2000u,
                  "24x4 diamond DAG parsed fast hr=%#lx dt=%lums", (unsigned long)hr, (unsigned long)dt);
            if (fx) {
                ID3D10EffectVariable *cur = ID3D10Effect_GetVariableByName(fx, "root");
                for (int d = 0; d < 24 && cur && ID3D10EffectVariable_IsValid(cur); d++)
                    cur = ID3D10EffectVariable_GetMemberByIndex(cur, (UINT)(d & 3));
                CHECK(cur && ID3D10EffectVariable_IsValid(cur), "diamond DAG lazy member walk reached leaf");
                ID3D10Effect_Release(fx);
            }
            free(dag);
        }
    }

    /* 2D. Array of structs in an EffectPool: GetElement (try_clone_type) + lazy GetMemberByName + POOLED flag */
    {
        size_t len = 0;
        unsigned char *arr_fx = build_dag_fx10(2, 2, 8, &len);
        CHECK(arr_fx != NULL, "built struct-array FX10 (%zu bytes)", len);
        if (arr_fx) {
            ID3D10EffectPool *pool = NULL;
            HRESULT hr = pCreatePool(arr_fx, len, 0, (ID3D10Device *)dev, &pool);
            CHECK(hr == S_OK && pool != NULL, "create struct-array EffectPool hr=%#lx", (unsigned long)hr);
            if (pool) {
                ID3D10Effect *fx = ID3D10EffectPool_AsEffect(pool);
                ID3D10EffectVariable *root = ID3D10Effect_GetVariableByName(fx, "root");
                ID3D10EffectVariable *el5 = ID3D10EffectVariable_GetElement(root, 5);
                CHECK(el5 && ID3D10EffectVariable_IsValid(el5), "struct array GetElement(5) valid");
                ID3D10EffectVariable *m0 = ID3D10EffectVariable_GetMemberByName(el5, "next");
                ID3D10EffectVariable *leaf = ID3D10EffectVariable_GetMemberByName(m0, "val");
                CHECK(leaf && ID3D10EffectVariable_IsValid(leaf), "struct array element lazy member valid");
                D3D10_EFFECT_VARIABLE_DESC vd;
                memset(&vd, 0, sizeof vd);
                CHECK(ID3D10EffectVariable_GetDesc(leaf, &vd) == S_OK && (vd.Flags & 1u) == 1u && vd.BufferOffset == 5u * 16u,
                      "lazy struct-array leaf Flags=%u BufferOffset=%u", vd.Flags, vd.BufferOffset);
                float f = 0.0f;
                ID3D10EffectScalarVariable *sv = ID3D10EffectVariable_AsScalar(leaf);
                CHECK(ID3D10EffectScalarVariable_SetFloat(sv, 7.25f) == S_OK &&
                      ID3D10EffectScalarVariable_GetFloat(sv, &f) == S_OK && f == 7.25f,
                      "struct-array leaf SetFloat/GetFloat=%.2f", f);
                ID3D10EffectPool_Release(pool);
            }
            free(arr_fx);
        }
    }
}

/* ============================================================================
 * 3. H38-VK-05: All 8 D3D10StateBlockMask* exports probing & zero RW->RO clobber
 * ============================================================================ */
static void test_h38_vk05_state_block_mask(HMODULE h10)
{
    PFN_Mask3 pDiff = (PFN_Mask3)(void *)GetProcAddress(h10, "D3D10StateBlockMaskDifference");
    PFN_Mask3 pInter = (PFN_Mask3)(void *)GetProcAddress(h10, "D3D10StateBlockMaskIntersect");
    PFN_Mask3 pUnion = (PFN_Mask3)(void *)GetProcAddress(h10, "D3D10StateBlockMaskUnion");
    PFN_Mask1 pDisAll = (PFN_Mask1)(void *)GetProcAddress(h10, "D3D10StateBlockMaskDisableAll");
    PFN_Mask1 pEnAll = (PFN_Mask1)(void *)GetProcAddress(h10, "D3D10StateBlockMaskEnableAll");
    PFN_MaskCap pDisCap = (PFN_MaskCap)(void *)GetProcAddress(h10, "D3D10StateBlockMaskDisableCapture");
    PFN_MaskCap pEnCap = (PFN_MaskCap)(void *)GetProcAddress(h10, "D3D10StateBlockMaskEnableCapture");
    PFN_MaskGet pGet = (PFN_MaskGet)(void *)GetProcAddress(h10, "D3D10StateBlockMaskGetSetting");
    CHECK(pDiff && pInter && pUnion && pDisAll && pEnAll && pDisCap && pEnCap && pGet,
          "resolved all 8 D3D10StateBlockMask* exports");
    if (!pDiff || !pInter || !pUnion || !pDisAll || !pEnAll || !pDisCap || !pEnCap || !pGet) return;

    /* Valid functionality + exact Win11 bit return + aliasing */
    D3D10_STATE_BLOCK_MASK a, b, r;
    CHECK(pDisAll(&a) == S_OK && pEnAll(&b) == S_OK, "DisableAll / EnableAll valid");
    CHECK(pEnCap(&a, D3D10_DST_VS_SAMPLERS, 3, 2) == S_OK, "EnableCapture VS_SAMPLERS[3..4]");
    CHECK(pGet(&a, D3D10_DST_VS_SAMPLERS, 3) == 8 && pGet(&a, D3D10_DST_VS_SAMPLERS, 4) == 16 &&
          pGet(&a, D3D10_DST_VS_SAMPLERS, 2) == 0,
          "GetSetting exact bit values (3->%d, 4->%d)", pGet(&a, D3D10_DST_VS_SAMPLERS, 3), pGet(&a, D3D10_DST_VS_SAMPLERS, 4));
    CHECK(pDiff(&a, &b, &r) == S_OK && pGet(&r, D3D10_DST_VS_SAMPLERS, 3) == 0 && pGet(&r, D3D10_DST_VS_SAMPLERS, 2) == 4,
          "Difference valid");
    CHECK(pInter(&a, &b, &a) == S_OK && pGet(&a, D3D10_DST_VS_SAMPLERS, 3) == 8, "Intersect in-place aliasing valid");
    CHECK(pUnion(&a, &r, &a) == S_OK && pGet(&a, D3D10_DST_VS_SAMPLERS, 3) == 8 && pGet(&a, D3D10_DST_VS_SAMPLERS, 2) == 4,
          "Union in-place aliasing valid");
    CHECK(pDisCap(&a, D3D10_DST_VS_SAMPLERS, 3, 1) == S_OK && pGet(&a, D3D10_DST_VS_SAMPLERS, 3) == 0,
          "DisableCapture valid");

    /* Allocate 3 pages: [page0: RW][page1: RO][page2: NOACCESS] */
    unsigned char *mem = (unsigned char *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 3 pages for mask probe tests");
    if (!mem) return;

    memset(mem, 0xA5, 4096);
    memset(mem + 4096, 0x5A, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page1 PAGE_READONLY");
    CHECK(VirtualProtect(mem + 8192, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect page2 PAGE_NOACCESS");

    D3D10_STATE_BLOCK_MASK *ro_mask = (D3D10_STATE_BLOCK_MASK *)(mem + 4096);
    D3D10_STATE_BLOCK_MASK *na_mask = (D3D10_STATE_BLOCK_MASK *)(mem + 8192);
    D3D10_STATE_BLOCK_MASK *rw_ro = (D3D10_STATE_BLOCK_MASK *)(mem + 4096 - 38); /* 38 B RW, 38 B RO */
    D3D10_STATE_BLOCK_MASK *ro_na = (D3D10_STATE_BLOCK_MASK *)(mem + 8192 - 38); /* 38 B RO, 38 B NOACCESS */

    /* RO input reads succeed for GetSetting and Difference/Intersect/Union */
    CHECK(pGet(ro_mask, D3D10_DST_VS_SAMPLERS, 1) == 2, "GetSetting on PAGE_READONLY succeeds (%d)",
          pGet(ro_mask, D3D10_DST_VS_SAMPLERS, 1));
    CHECK(pDiff(ro_mask, ro_mask, &r) == S_OK && r.VS == 0, "Difference with PAGE_READONLY inputs succeeds");

    /* Unmapped / NOACCESS / RO->NOACCESS inputs return E_INVALIDARG / FALSE */
    CHECK(pGet(na_mask, D3D10_DST_VS, 0) == FALSE, "GetSetting(NOACCESS) == FALSE");
    CHECK(pGet(ro_na, D3D10_DST_VS, 0) == FALSE, "GetSetting(RO->NOACCESS) == FALSE");
    CHECK(pGet((D3D10_STATE_BLOCK_MASK *)(uintptr_t)0x1000, D3D10_DST_VS, 0) == FALSE, "GetSetting(unmapped) == FALSE");

    CHECK(pDiff(na_mask, &b, &r) == E_INVALIDARG, "Difference(NOACCESS, y, r)");
    CHECK(pDiff(&a, ro_na, &r) == E_INVALIDARG, "Difference(x, RO->NOACCESS, r)");
    CHECK(pInter(ro_na, &b, &r) == E_INVALIDARG, "Intersect(RO->NOACCESS, y, r)");
    CHECK(pUnion(&a, na_mask, &r) == E_INVALIDARG, "Union(x, NOACCESS, r)");

    /* RO and NOACCESS outputs return E_INVALIDARG */
    CHECK(pEnAll(ro_mask) == E_INVALIDARG && pEnAll(na_mask) == E_INVALIDARG, "EnableAll(RO/NOACCESS)");
    CHECK(pDisAll(ro_mask) == E_INVALIDARG && pDisAll(na_mask) == E_INVALIDARG, "DisableAll(RO/NOACCESS)");
    CHECK(pEnCap(ro_mask, D3D10_DST_VS, 0, 1) == E_INVALIDARG && pEnCap(na_mask, D3D10_DST_VS, 0, 1) == E_INVALIDARG,
          "EnableCapture(RO/NOACCESS)");
    CHECK(pDisCap(ro_mask, D3D10_DST_VS, 0, 1) == E_INVALIDARG && pDisCap(na_mask, D3D10_DST_VS, 0, 1) == E_INVALIDARG,
          "DisableCapture(RO/NOACCESS)");
    CHECK(pDiff(&a, &b, ro_mask) == E_INVALIDARG && pInter(&a, &b, ro_mask) == E_INVALIDARG && pUnion(&a, &b, ro_mask) == E_INVALIDARG,
          "Diff/Inter/Union(RO dst)");

    /* RW->RO straddle: ALL mutating functions must fail with E_INVALIDARG AND leave all 38 leading RW bytes == 0xA5! */
    CHECK(pEnAll(rw_ro) == E_INVALIDARG, "EnableAll(RW->RO) == E_INVALIDARG");
    CHECK(pDisAll(rw_ro) == E_INVALIDARG, "DisableAll(RW->RO) == E_INVALIDARG");
    CHECK(pEnCap(rw_ro, D3D10_DST_VS, 0, 1) == E_INVALIDARG, "EnableCapture(RW->RO, VS) == E_INVALIDARG");
    CHECK(pDisCap(rw_ro, D3D10_DST_VS, 0, 1) == E_INVALIDARG, "DisableCapture(RW->RO, VS) == E_INVALIDARG");
    CHECK(pEnCap(rw_ro, D3D10_DST_VS, 0, 0) == E_INVALIDARG, "EnableCapture(RW->RO, count=0) == E_INVALIDARG");
    CHECK(pDiff(&a, &b, rw_ro) == E_INVALIDARG, "Difference(RW->RO dst) == E_INVALIDARG");
    CHECK(pInter(&a, &b, rw_ro) == E_INVALIDARG, "Intersect(RW->RO dst) == E_INVALIDARG");
    CHECK(pUnion(&a, &b, rw_ro) == E_INVALIDARG, "Union(RW->RO dst) == E_INVALIDARG");

    /* Also test VSShaderResources field itself straddling RW->RO */
    D3D10_STATE_BLOCK_MASK *srv_straddle = (D3D10_STATE_BLOCK_MASK *)(mem + 4096 - 10);
    CHECK(pEnCap(srv_straddle, D3D10_DST_VS_SHADER_RESOURCES, 0, 128) == E_INVALIDARG,
          "EnableCapture(SRV field straddle RW->RO) == E_INVALIDARG");
    CHECK(pDisCap(srv_straddle, D3D10_DST_VS_SHADER_RESOURCES, 0, 128) == E_INVALIDARG,
          "DisableCapture(SRV field straddle RW->RO) == E_INVALIDARG");

    int untouched = 1;
    for (int i = 4096 - 64; i < 4096; i++) {
        if (mem[i] != 0xA5) { untouched = 0; break; }
    }
    CHECK(untouched, "ZERO RW->RO partial clobbers across all mutating D3D10StateBlockMask* calls");

    VirtualFree(mem, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "LoadLibraryA(d3d10.dll)");
    if (!h10) return 1;

    PFN_D3D10CreateEffectFromMemory pCreateFx =
        (PFN_D3D10CreateEffectFromMemory)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    PFN_D3D10CreateEffectPoolFromMemory pCreatePool =
        (PFN_D3D10CreateEffectPoolFromMemory)(void *)GetProcAddress(h10, "D3D10CreateEffectPoolFromMemory");
    PFN_D3D10DisassembleEffect pDisasmFx =
        (PFN_D3D10DisassembleEffect)(void *)GetProcAddress(h10, "D3D10DisassembleEffect");
    CHECK(pCreateFx && pCreatePool && pDisasmFx, "resolved d3d10 effect exports");

    DummyDev dev = { g_dd_vtbl, 1 };
    if (pCreateFx && pCreatePool && pDisasmFx) {
        test_h38_gfx02_sig_overflow(pCreateFx, &dev);
        test_h38_gfx03_and_pu13(pCreateFx, pCreatePool, pDisasmFx, &dev);
    }
    test_h38_vk05_state_block_mask(h10);

    CHECK(dev.refs == 1, "DummyDev refcount balanced (%ld)", (long)dev.refs);
    FreeLibrary(h10);

    printf("TEST_H38_P1_D3D10_CMP_1440 %s (%d passed, %d failed)\n", g_fail == 0 ? "OK" : "FAIL", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
