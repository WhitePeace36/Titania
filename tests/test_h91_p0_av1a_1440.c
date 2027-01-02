/* Regression test for Bug Hunt 91 P0 H91-AV-01 Batch A (8 TUs, 12 sites):
 * Multi-page partial poke failure leaves page 0 zeroed (0 dangling released pointers!),
 * wipes BEFORE Release/SysFreeString/CoTaskMemFree, resets *fetched/*pcNames/*cnt to 0,
 * rolls back enumerator cursors, and preserves x64 XMM6-15 across all 8 TUs:
 *   1. src/d3d10.cpp:                   get_res_arr (ID3D10EffectShaderResourceVariable::GetResourceArray)
 *   2. src/d3drm.cpp:                   IDirect3DRMFrame3::GetVisuals
 *   3. src/dshow_classes.cpp:           DeviceEnumMoniker::Next, IEnumRegFilters::Next, WmpEnumOleVerb::Next
 *   4. src/dshow_render.cpp:            AllocNotify::AllocateSurfaceHelper
 *   5. src/oleaut32_ext.cpp:            FontConnEnum::Next, DispTypeInfo::GetNames, CreateTypeInfoView::GetNames
 *   6. src/oleaut32_record.cpp:         RecordInfo::GetFieldNames
 *   7. src/p2_web_mshtml_classes.cpp:   EnumConnectionsObj::Next
 *   8. src/p2_web_script_classes.cpp:   ScriptProcEnum::Next
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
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
    xmm128_t got[10];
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
        : : "r"(got), "r"(saved) : "memory");
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

static const GUID kIID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch              = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ITypeInfo              = { 0x00020401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_CPC                    = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IPropertyNotifySink    = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IFont                  = { 0xBEF6E002, 0xA874, 0x101A, { 0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID kIID_IDirect3DRM3           = { 0x4516EC83, 0x8F20, 0x11D0, { 0x9B,0x6D,0x00,0x00,0xC0,0x78,0x1B,0xC3 } };
static const GUID kCLSID_VideoMixingRenderer9 = { 0x51B4ABF3, 0x748F, 0x4E3B, { 0xA2,0x76,0xC8,0x28,0x33,0x0E,0x92,0x6A } };
static const GUID kIID_IVMRFilterConfig9      = { 0x5A804648, 0x4F66, 0x4867, { 0x9C,0x43,0x4F,0x5C,0x82,0x2C,0xF1,0xB8 } };
static const GUID kIID_IVMRSurfAllocNotify9   = { 0xDCA3F5DF, 0xBB3A, 0x4D03, { 0xBD,0x81,0x84,0x61,0x4B,0xFB,0xFA,0x0C } };
static const GUID kCLSID_HTMLDocument         = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kDIID_HTMLDocumentEvents2   = { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_SystemDeviceEnum     = { 0x62BE5D10, 0x60EB, 0x11D0, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID kIID_ICreateDevEnum         = { 0x29840822, 0x5B84, 0x11D0, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID kCLSID_LegacyAmFilterCat    = { 0x083863F1, 0x70DE, 0x11D0, { 0xBD,0x40,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID kCLSID_FilterMapper         = { 0xE436EBB2, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IFilterMapper          = { 0x56A868A3, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kCLSID_WindowsMediaPlayer   = { 0x6BF52A52, 0x394A, 0x11D3, { 0xB1,0x53,0x00,0xC0,0x4F,0x79,0xFA,0xA6 } };
static const GUID kIID_IOleObject             = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_ScriptControl        = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IScriptControl         = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IEnumVARIANT           = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* ============================================================================
 * Shared TrapObj COM helper: flips page 1 to PAGE_READONLY during AddRef, and
 * verifies watched output bytes + watched count are zeroed BEFORE Release().
 * ============================================================================ */
typedef struct TrapObj {
    void **vtbl;
    LONG refs;
    int protect_on_addref;
    void *protect_page;
    int check_on_release;
    const volatile unsigned char *watch_bytes;
    size_t watch_len;
    const volatile ULONG *watch_cnt;
    int saw_release;
    int saw_wiped_before_release;
} TrapObj;

static int all_zero_volatile(const volatile unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static HRESULT WINAPI trap_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kIID_IDispatch, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kIID_IPropertyNotifySink, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kDIID_HTMLDocumentEvents2, sizeof(GUID)) == 0)) {
        InterlockedIncrement(&((TrapObj *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI trap_addref(void *s)
{
    TrapObj *t = (TrapObj *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->protect_on_addref) {
        t->protect_on_addref = 0;
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}

static ULONG WINAPI trap_release(void *s)
{
    TrapObj *t = (TrapObj *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        int ok = 1;
        if (t->watch_bytes && !all_zero_volatile(t->watch_bytes, t->watch_len)) ok = 0;
        if (t->watch_cnt && *t->watch_cnt != 0) ok = 0;
        t->saw_wiped_before_release = ok;
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}

static HRESULT WINAPI trap_stub(void *s) { (void)s; return S_OK; }

static void *g_trap_vtbl[40];
static void init_trap_vtbl(void)
{
    g_trap_vtbl[0] = (void *)trap_qi;
    g_trap_vtbl[1] = (void *)trap_addref;
    g_trap_vtbl[2] = (void *)trap_release;
    for (int i = 3; i < 40; i++) g_trap_vtbl[i] = (void *)trap_stub;
}

static void init_trap(TrapObj *t)
{
    memset(t, 0, sizeof(*t));
    t->vtbl = g_trap_vtbl;
    t->refs = 1;
}

static void prep_two_pages(unsigned char *two_pages, unsigned char p0_fill, unsigned char p1_fill, DWORD p1_prot)
{
    DWORD oldp = 0;
    VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
    memset(two_pages, p0_fill, 4096);
    memset(two_pages + 4096, p1_fill, 4096);
    if (p1_prot != PAGE_READWRITE) VirtualProtect(two_pages + 4096, 4096, p1_prot, &oldp);
}

/* ============================================================================
 * 1. src/d3d10.cpp: get_res_arr (ID3D10EffectShaderResourceVariable::GetResourceArray)
 * ============================================================================ */
typedef struct { unsigned char buf[2048]; UINT len; } FxBuf;
static void fb_bytes(FxBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void fb_u32(FxBuf *b, UINT v)
{
    unsigned char t[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) };
    fb_bytes(b, t, 4);
}
static UINT fb_str(FxBuf *b, const char *s)
{
    UINT off = b->len, n = (UINT)strlen(s) + 1;
    fb_bytes(b, s, n);
    while (b->len & 3u) b->buf[b->len++] = 0;
    return off;
}
static size_t build_tex2_fx10(unsigned char *out)
{
    FxBuf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    fb_u32(&u, 0);
    UINT n_t2d = fb_str(&u, "Texture2D");
    UINT n_tex = fb_str(&u, "tex_arr");
    UINT ty_tex2 = u.len;
    fb_u32(&u, n_t2d); fb_u32(&u, 2); fb_u32(&u, 2); fb_u32(&u, 0); fb_u32(&u, 0); fb_u32(&u, 0); fb_u32(&u, 12);
    fb_u32(&s, n_tex); fb_u32(&s, ty_tex2); fb_u32(&s, 0); fb_u32(&s, 0xffffffffu);
    fb_u32(&s, 0); /* 0 annotations */

    UINT hdr[19];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0xfeff1001u;
    hdr[3] = 1; /* obj_count */
    hdr[8] = u.len;
    fb_bytes(&fx10, hdr, sizeof(hdr));
    fb_bytes(&fx10, u.buf, u.len);
    fb_bytes(&fx10, s.buf, s.len);

    /* Minimal DXBC container with 1 FX10 chunk */
    UINT off = 36;
    UINT total = off + 8 + fx10.len;
    memset(out, 0, total);
    memcpy(out, "DXBC", 4);
    UINT hdr_dxbc[4] = { 1, total, 1, off };
    memcpy(out + 20, hdr_dxbc, sizeof(hdr_dxbc));
    memcpy(out + off, "FX10", 4);
    memcpy(out + off + 4, &fx10.len, 4);
    memcpy(out + off + 8, fx10.buf, fx10.len);
    return total;
}

static void test_d3d10_get_res_arr(unsigned char *two_pages)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!h10) return;
    typedef HRESULT (WINAPI *fn_create_fx)(void *, SIZE_T, UINT, void *, void *, void **);
    fn_create_fx pCreateFx = (fn_create_fx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(pCreateFx != NULL, "GetProcAddress(D3D10CreateEffectFromMemory)");
    if (!pCreateFx) return;

    unsigned char fx_buf[2048];
    size_t fx_len = build_tex2_fx10(fx_buf);
    TrapObj dev;
    init_trap(&dev);
    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(fx_buf, fx_len, 0, &dev, NULL, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    ID3D10EffectVariable *vt = fx->lpVtbl->GetVariableByName(fx, "tex_arr");
    ID3D10EffectShaderResourceVariable *srvv = vt ? vt->lpVtbl->AsShaderResource(vt) : NULL;
    CHECK(srvv != NULL, "AsShaderResource(tex_arr)");
    if (srvv) {
        TrapObj srv0, srv1;
        init_trap(&srv0);
        init_trap(&srv1);
        ID3D10ShaderResourceView *in_arr[2] = { (ID3D10ShaderResourceView *)&srv0, (ID3D10ShaderResourceView *)&srv1 };
        CHECK(srvv->lpVtbl->SetResourceArray(srvv, in_arr, 0, 2) == S_OK, "SetResourceArray");
        LONG base_r0 = srv0.refs, base_r1 = srv1.refs;

        /* Split-page: out[0] on page 0 (sentinel), out[1] on page 1; srv1::AddRef flips page 1 RO */
        prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READWRITE);
        ID3D10ShaderResourceView **out = (ID3D10ShaderResourceView **)(two_pages + 4096 - sizeof(void *));
        out[0] = (ID3D10ShaderResourceView *)(uintptr_t)0xDEADBEEFu;
        srv1.protect_on_addref = 1;
        srv1.protect_page = two_pages + 4096;
        srv0.check_on_release = 1;
        srv0.watch_bytes = (const volatile unsigned char *)&out[0];
        srv0.watch_len = sizeof(out[0]);
        srv0.watch_cnt = NULL;

        XMM_CALL("d3d10 get_res_arr(split-page)", hr = srvv->lpVtbl->GetResourceArray(srvv, out, 0, 2));
        CHECK(hr == E_INVALIDARG, "d3d10 GetResourceArray split-page hr=0x%08lx", (unsigned long)hr);
        CHECK(out[0] == NULL, "d3d10 GetResourceArray page 0 not wiped: %p", (void *)out[0]);
        CHECK(srv0.saw_release == 1 && srv0.saw_wiped_before_release == 1,
              "d3d10 wipe did not happen before Release (rel=%d wiped=%d)",
              srv0.saw_release, srv0.saw_wiped_before_release);
        CHECK(two_pages[4096] == 0xA5, "d3d10 RO page 1 modified");
        CHECK(srv0.refs == base_r0 && srv1.refs == base_r1,
              "d3d10 refcount leak r0=%ld/%ld r1=%ld/%ld",
              (long)srv0.refs, (long)base_r0, (long)srv1.refs, (long)base_r1);

        /* Recovery */
        prep_two_pages(two_pages, 0x00, 0x00, PAGE_READWRITE);
        XMM_CALL("d3d10 get_res_arr(recovery)", hr = srvv->lpVtbl->GetResourceArray(srvv, out, 0, 2));
        CHECK(hr == S_OK && out[0] == (ID3D10ShaderResourceView *)&srv0 && out[1] == (ID3D10ShaderResourceView *)&srv1,
              "d3d10 recovery hr=0x%08lx", (unsigned long)hr);
        if (out[0]) out[0]->lpVtbl->Release(out[0]);
        if (out[1]) out[1]->lpVtbl->Release(out[1]);
        CHECK(srv0.refs == base_r0 && srv1.refs == base_r1, "d3d10 post-recovery refs");

        ID3D10ShaderResourceView *nulls[2] = { NULL, NULL };
        srvv->lpVtbl->SetResourceArray(srvv, nulls, 0, 2);
        CHECK(srv0.refs == 1 && srv1.refs == 1, "d3d10 cleanup refs");
    }
    fx->lpVtbl->Release(fx);
}

/* ============================================================================
 * 2. src/d3drm.cpp: IDirect3DRMFrame3::GetVisuals
 * ============================================================================ */
static void test_d3drm_get_visuals(unsigned char *two_pages)
{
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hrm != NULL, "LoadLibrary(d3drm.dll)");
    if (!hrm) return;
    typedef HRESULT (WINAPI *fn_create_rm)(void **);
    fn_create_rm pCreate = (fn_create_rm)(void *)GetProcAddress(hrm, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress(Direct3DRMCreate)");
    if (!pCreate) return;

    IUnknown *rm1 = NULL;
    CHECK(pCreate((void **)&rm1) == S_OK && rm1 != NULL, "Direct3DRMCreate");
    if (!rm1) return;
    void *rm3 = NULL;
    CHECK(rm1->lpVtbl->QueryInterface(rm1, &kIID_IDirect3DRM3, &rm3) == S_OK && rm3 != NULL, "QI IDirect3DRM3");
    if (rm3) {
        typedef HRESULT (WINAPI *fn_create_frame)(void *, IUnknown *, void **);
        typedef HRESULT (WINAPI *fn_add_vis)(void *, IUnknown *);
        typedef HRESULT (WINAPI *fn_get_vis)(void *, DWORD *, IUnknown **);
        typedef HRESULT (WINAPI *fn_del_vis)(void *, IUnknown *);
        void *frame = NULL;
        CHECK(((fn_create_frame)(*(void ***)rm3)[4])(rm3, NULL, &frame) == S_OK && frame != NULL, "CreateFrame");
        if (frame) {
            void **fv = *(void ***)frame;
            TrapObj v0, v1;
            init_trap(&v0);
            init_trap(&v1);
            CHECK(((fn_add_vis)fv[18])(frame, (IUnknown *)&v0) == S_OK, "AddVisual v0");
            CHECK(((fn_add_vis)fv[18])(frame, (IUnknown *)&v1) == S_OK, "AddVisual v1");
            LONG base_r0 = v0.refs, base_r1 = v1.refs;

            prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READWRITE);
            IUnknown **vis = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
            vis[0] = (IUnknown *)(uintptr_t)0xDEADBEEFu;
            DWORD cnt = 2;

            v1.protect_on_addref = 1;
            v1.protect_page = two_pages + 4096;
            v0.check_on_release = 1;
            v0.watch_bytes = (const volatile unsigned char *)&vis[0];
            v0.watch_len = sizeof(vis[0]);
            v0.watch_cnt = (const volatile ULONG *)&cnt;

            HRESULT hr = S_OK;
            XMM_CALL("d3drm GetVisuals(split-page)", hr = ((fn_get_vis)fv[32])(frame, &cnt, vis));
            CHECK(hr == E_INVALIDARG, "d3drm GetVisuals split-page hr=0x%08lx", (unsigned long)hr);
            CHECK(cnt == 0, "d3drm GetVisuals split-page cnt=%lu (want 0)", (unsigned long)cnt);
            CHECK(vis[0] == NULL, "d3drm GetVisuals page 0 not wiped: %p", (void *)vis[0]);
            CHECK(v0.saw_release == 1 && v0.saw_wiped_before_release == 1,
                  "d3drm wipe+cnt=0 did not happen before Release (rel=%d wiped=%d)",
                  v0.saw_release, v0.saw_wiped_before_release);
            CHECK(two_pages[4096] == 0x00 && two_pages[4096 + sizeof(IUnknown *)] == 0xA5,
                  "d3drm RO page 1 modified");
            CHECK(v0.refs == base_r0 && v1.refs == base_r1,
                  "d3drm refcount leak r0=%ld/%ld r1=%ld/%ld",
                  (long)v0.refs, (long)base_r0, (long)v1.refs, (long)base_r1);

            /* Recovery */
            prep_two_pages(two_pages, 0x00, 0x00, PAGE_READWRITE);
            cnt = 2;
            XMM_CALL("d3drm GetVisuals(recovery)", hr = ((fn_get_vis)fv[32])(frame, &cnt, vis));
            CHECK(hr == S_OK && cnt == 2 && vis[0] != NULL && vis[1] != NULL,
                  "d3drm recovery hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
            if (vis[0]) vis[0]->lpVtbl->Release(vis[0]);
            if (vis[1]) vis[1]->lpVtbl->Release(vis[1]);
            ((fn_del_vis)fv[40])(frame, (IUnknown *)&v0);
            ((fn_del_vis)fv[40])(frame, (IUnknown *)&v1);
            CHECK(v0.refs == 1 && v1.refs == 1, "d3drm cleanup refs");
            ((IUnknown *)frame)->lpVtbl->Release((IUnknown *)frame);
        }
        ((IUnknown *)rm3)->lpVtbl->Release((IUnknown *)rm3);
    }
    rm1->lpVtbl->Release(rm1);
}

/* ============================================================================
 * 3. src/dshow_render.cpp: AllocNotify::AllocateSurfaceHelper
 * ============================================================================ */
typedef struct { DWORD dwFlags, dwWidth, dwHeight; UINT Format, Pool; DWORD MinBuffers; SIZE szAspectRatio, szNativeSize; } VMR9AllocInfo_;
typedef struct MockD3D9Dev {
    void **vtbl;
    LONG refs;
    int call_idx;
    TrapObj *surf0;
    TrapObj *surf1;
    void *protect_page;
} MockD3D9Dev;

static ULONG WINAPI md9_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D9Dev *)s)->refs); }
static ULONG WINAPI md9_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D9Dev *)s)->refs); }
static HRESULT WINAPI md9_get_cp(void *s, void *p)
{
    (void)s;
    struct { UINT adapter, type; HWND focus; DWORD behavior; } *cp = p;
    memset(cp, 0, sizeof(*cp));
    cp->behavior = 4; /* D3DCREATE_MULTITHREADED */
    return S_OK;
}
static HRESULT WINAPI md9_create_offscreen(void *s, UINT w, UINT h, UINT fmt, UINT pool, void **out, HANDLE *sh)
{
    (void)w; (void)h; (void)fmt; (void)pool; (void)sh;
    MockD3D9Dev *d = (MockD3D9Dev *)s;
    TrapObj *sf = (d->call_idx++ == 0) ? d->surf0 : d->surf1;
    if (d->call_idx == 2 && d->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(d->protect_page, 4096, PAGE_READONLY, &oldp);
        d->protect_page = NULL;
    }
    InterlockedIncrement(&sf->refs);
    *out = sf;
    return S_OK;
}
static void *g_md9_vtbl[40];
static void init_md9_vtbl(void)
{
    g_md9_vtbl[0] = (void *)trap_qi;
    g_md9_vtbl[1] = (void *)md9_addref;
    g_md9_vtbl[2] = (void *)md9_release;
    for (int i = 3; i < 40; i++) g_md9_vtbl[i] = (void *)trap_stub;
    g_md9_vtbl[9]  = (void *)md9_get_cp;
    g_md9_vtbl[36] = (void *)md9_create_offscreen;
}

static void test_dshow_render_alloc_helper(unsigned char *two_pages)
{
    void *cfg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &kIID_IVMRFilterConfig9, &cfg);
    CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance(VMR9) hr=0x%08lx", (unsigned long)hr);
    if (!cfg) return;

    typedef HRESULT (WINAPI *fn_set_mode)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_set_dev)(void *, void *, HMONITOR);
    typedef HRESULT (WINAPI *fn_alloc_helper)(void *, VMR9AllocInfo_ *, DWORD *, void **);
    CHECK(((fn_set_mode)(*(void ***)cfg)[8])(cfg, 4 /* VMRMode_Renderless */) == S_OK, "SetRenderingMode(Renderless)");

    void *notify = NULL;
    CHECK(((IUnknown *)cfg)->lpVtbl->QueryInterface((IUnknown *)cfg, &kIID_IVMRSurfAllocNotify9, &notify) == S_OK && notify != NULL,
          "QI IVMRSurfaceAllocatorNotify9");
    if (notify) {
        TrapObj surf0, surf1;
        init_trap(&surf0);
        init_trap(&surf1);
        MockD3D9Dev dev;
        memset(&dev, 0, sizeof(dev));
        dev.vtbl = g_md9_vtbl;
        dev.refs = 1;
        dev.surf0 = &surf0;
        dev.surf1 = &surf1;

        void **nv = *(void ***)notify;
        CHECK(((fn_set_dev)nv[4])(notify, &dev, NULL) == S_OK, "SetD3DDevice");

        VMR9AllocInfo_ info;
        memset(&info, 0, sizeof(info));
        info.dwFlags = 8; /* VMR9AllocFlag_OffscreenSurface */
        info.dwWidth = 64;
        info.dwHeight = 64;
        info.Format = 22; /* D3DFMT_X8R8G8B8 */
        info.Pool = 2;    /* D3DPOOL_SYSTEMMEM */
        info.MinBuffers = 1;

        prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READWRITE);
        void **surfs = (void **)(two_pages + 4096 - sizeof(void *));
        surfs[0] = (void *)(uintptr_t)0xDEADBEEFu;
        DWORD n = 2;

        dev.call_idx = 0;
        dev.protect_page = two_pages + 4096;
        surf0.check_on_release = 1;
        surf0.watch_bytes = (const volatile unsigned char *)&surfs[0];
        surf0.watch_len = sizeof(surfs[0]);
        surf0.watch_cnt = (const volatile ULONG *)&n;

        XMM_CALL("VMR9 AllocateSurfaceHelper(split-page)", hr = ((fn_alloc_helper)nv[6])(notify, &info, &n, surfs));
        CHECK(hr == E_POINTER, "VMR9 AllocateSurfaceHelper split-page hr=0x%08lx", (unsigned long)hr);
        CHECK(n == 0, "VMR9 AllocateSurfaceHelper split-page n=%lu (want 0)", (unsigned long)n);
        CHECK(surfs[0] == NULL, "VMR9 page 0 not wiped: %p", surfs[0]);
        CHECK(surf0.saw_release == 1 && surf0.saw_wiped_before_release == 1,
              "VMR9 wipe+n=0 did not happen before Release (rel=%d wiped=%d)",
              surf0.saw_release, surf0.saw_wiped_before_release);
        CHECK(two_pages[4096] == 0xA5, "VMR9 RO page 1 modified");
        CHECK(surf0.refs == 1 && surf1.refs == 1, "VMR9 refcount leak r0=%ld r1=%ld", (long)surf0.refs, (long)surf1.refs);

        /* Recovery */
        prep_two_pages(two_pages, 0x00, 0x00, PAGE_READWRITE);
        dev.call_idx = 0;
        dev.protect_page = NULL;
        n = 2;
        XMM_CALL("VMR9 AllocateSurfaceHelper(recovery)", hr = ((fn_alloc_helper)nv[6])(notify, &info, &n, surfs));
        CHECK(hr == S_OK && n == 2 && surfs[0] == &surf0 && surfs[1] == &surf1,
              "VMR9 recovery hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);
        if (surfs[0]) ((IUnknown *)surfs[0])->lpVtbl->Release((IUnknown *)surfs[0]);
        if (surfs[1]) ((IUnknown *)surfs[1])->lpVtbl->Release((IUnknown *)surfs[1]);
        CHECK(surf0.refs == 1 && surf1.refs == 1, "VMR9 post-recovery refs");
        ((IUnknown *)notify)->lpVtbl->Release((IUnknown *)notify);
    }
    ((IUnknown *)cfg)->lpVtbl->Release((IUnknown *)cfg);
}

/* ============================================================================
 * 4. src/oleaut32_ext.cpp: FontConnEnum::Next, DispTypeInfo::GetNames, CreateTypeInfoView::GetNames
 * 5. src/oleaut32_record.cpp: RecordInfo::GetFieldNames
 * ============================================================================ */
typedef struct { IUnknown *pUnk; DWORD dwCookie; } CDATA_;

static void test_oleaut32_ext_and_record(unsigned char *two_pages, unsigned char *ro_page)
{
    /* 4a. FontConnEnum::Next: split-page rollback wipe + *got=0 BEFORE Release() */
    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = L"Arial";
    fd.cySize.int64 = 120000;
    void *font = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &kIID_IFont, &font);
    CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (font) {
        void *cpc = NULL;
        CHECK(((IUnknown *)font)->lpVtbl->QueryInterface((IUnknown *)font, &kIID_CPC, &cpc) == S_OK && cpc != NULL, "Font QI CPC");
        if (cpc) {
            typedef HRESULT (WINAPI *fn_find_cp)(void *, const GUID *, void **);
            typedef HRESULT (WINAPI *fn_advise)(void *, IUnknown *, DWORD *);
            typedef HRESULT (WINAPI *fn_unadvise)(void *, DWORD);
            typedef HRESULT (WINAPI *fn_enum_conn)(void *, void **);
            typedef HRESULT (WINAPI *fn_next)(void *, ULONG, CDATA_ *, ULONG *);
            void *cp = NULL;
            CHECK(((fn_find_cp)(*(void ***)cpc)[4])(cpc, &kIID_IPropertyNotifySink, &cp) == S_OK && cp != NULL, "Font FindCP");
            if (cp) {
                void **cpv = *(void ***)cp;
                TrapObj s0, s1;
                init_trap(&s0);
                init_trap(&s1);
                DWORD c0 = 0, c1 = 0;
                CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s0, &c0) == S_OK && c0 != 0, "Font Advise s0");
                CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s1, &c1) == S_OK && c1 != 0, "Font Advise s1");
                void *ec = NULL;
                CHECK(((fn_enum_conn)cpv[7])(cp, &ec) == S_OK && ec != NULL, "Font EnumConnections");
                if (ec) {
                    void **ecv = *(void ***)ec;
                    LONG base_r0 = s0.refs, base_r1 = s1.refs;

                    prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READWRITE);
                    CDATA_ *out = (CDATA_ *)(two_pages + 4096 - sizeof(CDATA_));
                    out[0].pUnk = (IUnknown *)(uintptr_t)0xDEADBEEFu;
                    out[0].dwCookie = 0xCAFEBABEu;
                    ULONG got = 99;

                    s1.protect_on_addref = 1;
                    s1.protect_page = two_pages + 4096;
                    s0.check_on_release = 1;
                    s0.watch_bytes = (const volatile unsigned char *)&out[0];
                    s0.watch_len = sizeof(out[0]);
                    s0.watch_cnt = &got;

                    XMM_CALL("FontConnEnum::Next(split-page)", hr = ((fn_next)ecv[3])(ec, 2, out, &got));
                    CHECK(hr == E_POINTER, "FontConnEnum split-page hr=0x%08lx", (unsigned long)hr);
                    CHECK(got == 0, "FontConnEnum split-page got=%lu", (unsigned long)got);
                    CHECK(out[0].pUnk == NULL && out[0].dwCookie == 0, "FontConnEnum page 0 not wiped");
                    CHECK(s0.saw_release == 1 && s0.saw_wiped_before_release == 1,
                          "FontConnEnum wipe before Release failed (rel=%d wiped=%d)",
                          s0.saw_release, s0.saw_wiped_before_release);
                    CHECK(two_pages[4096] == 0xA5, "FontConnEnum RO page 1 modified");
                    CHECK(s0.refs == base_r0 && s1.refs == base_r1, "FontConnEnum refcount leak");

                    prep_two_pages(two_pages, 0x00, 0x00, PAGE_READWRITE);
                    got = 0;
                    XMM_CALL("FontConnEnum::Next(recovery)", hr = ((fn_next)ecv[3])(ec, 2, out, &got));
                    CHECK(hr == S_OK && got == 2, "FontConnEnum recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    for (ULONG i = 0; i < got; i++) if (out[i].pUnk) out[i].pUnk->lpVtbl->Release(out[i].pUnk);
                    ((IUnknown *)ec)->lpVtbl->Release((IUnknown *)ec);
                }
                if (c0) ((fn_unadvise)cpv[6])(cp, c0);
                if (c1) ((fn_unadvise)cpv[6])(cp, c1);
                CHECK(s0.refs == 1 && s1.refs == 1, "Font Unadvise refs");
                ((IUnknown *)cp)->lpVtbl->Release((IUnknown *)cp);
            }
            ((IUnknown *)cpc)->lpVtbl->Release((IUnknown *)cpc);
        }
        ((IUnknown *)font)->lpVtbl->Release((IUnknown *)font);
    }

    /* 4b. DispTypeInfo::GetNames (CreateDispTypeInfo): split-page rollback wipe + *pcNames=0 */
    {
        PARAMDATA params[2] = { { L"p1", VT_I4 }, { L"p2", VT_BSTR } };
        METHODDATA meth = { L"DoWork", params, 101, 0, CC_STDCALL, 2, DISPATCH_METHOD, VT_I4 };
        INTERFACEDATA idata = { &meth, 1 };
        ITypeInfo *dti = NULL;
        hr = CreateDispTypeInfo(&idata, LOCALE_USER_DEFAULT, &dti);
        CHECK(hr == S_OK && dti != NULL, "CreateDispTypeInfo hr=0x%08lx", (unsigned long)hr);
        if (dti) {
            /* RO pcNames leaves rgbstrNames untouched */
            BSTR sentinel[3] = { (BSTR)(uintptr_t)0x1234u, NULL, NULL };
            CHECK(dti->lpVtbl->GetNames(dti, 101, sentinel, 3, (UINT *)ro_page) == E_POINTER &&
                  sentinel[0] == (BSTR)(uintptr_t)0x1234u, "DispTypeInfo::GetNames(RO pcNames)");

            /* Split-page rgbstrNames: page 0 RW prefilled with sentinel, page 1 RO */
            prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
            BSTR *split = (BSTR *)(two_pages + 4096 - sizeof(BSTR));
            split[0] = (BSTR)(uintptr_t)0xDEADBEEFu;
            UINT got = 77;
            XMM_CALL("DispTypeInfo::GetNames(split-page)", hr = dti->lpVtbl->GetNames(dti, 101, split, 3, &got));
            CHECK(hr == E_POINTER && got == 0 && split[0] == NULL && two_pages[4096] == 0xA5,
                  "DispTypeInfo::GetNames split-page hr=0x%08lx got=%u split0=%p",
                  (unsigned long)hr, got, (void *)split[0]);

            /* Normal fetch */
            BSTR names[3] = { NULL, NULL, NULL };
            got = 0;
            XMM_CALL("DispTypeInfo::GetNames(normal)", hr = dti->lpVtbl->GetNames(dti, 101, names, 3, &got));
            CHECK(hr == S_OK && got == 3 && names[0] && names[1] && names[2],
                  "DispTypeInfo::GetNames normal hr=0x%08lx got=%u", (unsigned long)hr, got);
            for (UINT i = 0; i < got; i++) SysFreeString(names[i]);
            dti->lpVtbl->Release(dti);
        }
    }

    /* 4c + 5. CreateTypeInfoView::GetNames + RecordInfo::GetFieldNames */
    {
        ICreateTypeLib2 *ctl = NULL;
        hr = CreateTypeLib2(SYS_WIN32, L"test_h91_av1a.tlb", &ctl);
        CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
        if (ctl) {
            /* 4c. CreateTypeInfoView::GetNames */
            ICreateTypeInfo *cti = NULL;
            CHECK(ctl->lpVtbl->CreateTypeInfo(ctl, L"ITestAv1a", TKIND_INTERFACE, &cti) == S_OK && cti != NULL, "CreateTypeInfo IFACE");
            if (cti) {
                ELEMDESC parms[2];
                memset(parms, 0, sizeof(parms));
                parms[0].tdesc.vt = VT_I4;
                parms[1].tdesc.vt = VT_I4;
                FUNCDESC fdesc;
                memset(&fdesc, 0, sizeof(fdesc));
                fdesc.memid = 201;
                fdesc.funckind = FUNC_PUREVIRTUAL;
                fdesc.invkind = INVOKE_FUNC;
                fdesc.callconv = CC_STDCALL;
                fdesc.cParams = 2;
                fdesc.lprgelemdescParam = parms;
                fdesc.elemdescFunc.tdesc.vt = VT_HRESULT;
                LPOLESTR pnames[3] = { L"Run", L"a", L"b" };
                CHECK(cti->lpVtbl->AddFuncDesc(cti, 0, &fdesc) == S_OK, "AddFuncDesc");
                CHECK(cti->lpVtbl->SetFuncAndParamNames(cti, 0, pnames, 3) == S_OK, "SetFuncAndParamNames");

                ITypeInfo *ti = NULL;
                CHECK(cti->lpVtbl->QueryInterface(cti, &kIID_ITypeInfo, (void **)&ti) == S_OK && ti != NULL, "CTI QI ITypeInfo");
                if (ti) {
                    BSTR sentinel[3] = { (BSTR)(uintptr_t)0x5678u, NULL, NULL };
                    CHECK(ti->lpVtbl->GetNames(ti, 201, sentinel, 3, (UINT *)ro_page) == E_POINTER &&
                          sentinel[0] == (BSTR)(uintptr_t)0x5678u, "CreateTypeInfoView::GetNames(RO pcNames)");

                    prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                    BSTR *split = (BSTR *)(two_pages + 4096 - sizeof(BSTR));
                    UINT got = 77;
                    XMM_CALL("CreateTypeInfoView::GetNames(split RO)", hr = ti->lpVtbl->GetNames(ti, 201, split, 3, &got));
                    CHECK(hr == E_POINTER && got == 0 && two_pages[4096] == 0xA5,
                          "CreateTypeInfoView::GetNames split RO hr=0x%08lx got=%u", (unsigned long)hr, got);

                    BSTR names[3] = { NULL, NULL, NULL };
                    got = 0;
                    XMM_CALL("CreateTypeInfoView::GetNames(normal)", hr = ti->lpVtbl->GetNames(ti, 201, names, 3, &got));
                    CHECK(hr == S_OK && got == 3 && names[0] && names[1] && names[2],
                          "CreateTypeInfoView::GetNames normal hr=0x%08lx got=%u", (unsigned long)hr, got);
                    for (UINT i = 0; i < got; i++) SysFreeString(names[i]);
                    ti->lpVtbl->Release(ti);
                }
                cti->lpVtbl->Release(cti);
            }

            /* 5. RecordInfo::GetFieldNames */
            ICreateTypeInfo *rcti = NULL;
            CHECK(ctl->lpVtbl->CreateTypeInfo(ctl, L"TestRecAv1a", TKIND_RECORD, &rcti) == S_OK && rcti != NULL, "CreateTypeInfo RECORD");
            if (rcti) {
                GUID rguid = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };
                rcti->lpVtbl->SetGuid(rcti, &rguid);
                static const OLECHAR *fnames[3] = { L"fx", L"fy", L"fz" };
                for (UINT i = 0; i < 3; i++) {
                    VARDESC vd;
                    memset(&vd, 0, sizeof(vd));
                    vd.memid = 0x40000000 + (LONG)i;
                    vd.varkind = VAR_PERINSTANCE;
                    vd.elemdescVar.tdesc.vt = VT_I4;
                    CHECK(rcti->lpVtbl->AddVarDesc(rcti, i, &vd) == S_OK, "AddVarDesc %u", i);
                    CHECK(rcti->lpVtbl->SetVarName(rcti, i, (LPOLESTR)fnames[i]) == S_OK, "SetVarName %u", i);
                }
                ITypeInfo *rti = NULL;
                CHECK(rcti->lpVtbl->QueryInterface(rcti, &kIID_ITypeInfo, (void **)&rti) == S_OK && rti != NULL, "RCTI QI ITypeInfo");
                if (rti) {
                    IRecordInfo *ri = NULL;
                    hr = GetRecordInfoFromTypeInfo(rti, &ri);
                    CHECK(hr == S_OK && ri != NULL, "GetRecordInfoFromTypeInfo hr=0x%08lx", (unsigned long)hr);
                    if (ri) {
                        BSTR sentinel[3] = { (BSTR)(uintptr_t)0x9ABCu, NULL, NULL };
                        CHECK(ri->lpVtbl->GetFieldNames(ri, (ULONG *)ro_page, sentinel) == E_POINTER &&
                              sentinel[0] == (BSTR)(uintptr_t)0x9ABCu, "RecordInfo::GetFieldNames(RO count)");

                        prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                        BSTR *split = (BSTR *)(two_pages + 4096 - sizeof(BSTR));
                        ULONG cnt = 3;
                        XMM_CALL("RecordInfo::GetFieldNames(split RO)", hr = ri->lpVtbl->GetFieldNames(ri, &cnt, split));
                        CHECK(hr == E_POINTER && two_pages[4096] == 0xA5,
                              "RecordInfo::GetFieldNames split RO hr=0x%08lx", (unsigned long)hr);

                        BSTR out_names[3] = { NULL, NULL, NULL };
                        cnt = 3;
                        XMM_CALL("RecordInfo::GetFieldNames(normal)", hr = ri->lpVtbl->GetFieldNames(ri, &cnt, out_names));
                        CHECK(hr == S_OK && cnt == 3 && out_names[0] && out_names[1] && out_names[2],
                              "RecordInfo::GetFieldNames normal hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                        for (ULONG i = 0; i < cnt; i++) SysFreeString(out_names[i]);
                        ri->lpVtbl->Release(ri);
                    }
                    rti->lpVtbl->Release(rti);
                }
                rcti->lpVtbl->Release(rcti);
            }
            ctl->lpVtbl->Release(ctl);
        }
    }
}

/* ============================================================================
 * 6. src/p2_web_mshtml_classes.cpp: EnumConnectionsObj::Next
 * ============================================================================ */
static void test_mshtml_enum_connections(unsigned char *two_pages, unsigned char *ro_page)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_CPC, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument CPC) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    typedef HRESULT (WINAPI *fn_find_cp)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_advise)(void *, IUnknown *, DWORD *);
    typedef HRESULT (WINAPI *fn_unadvise)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_enum_conn)(void *, void **);
    typedef HRESULT (WINAPI *fn_next)(void *, ULONG, CDATA_ *, ULONG *);

    void *cp = NULL;
    CHECK(((fn_find_cp)(*(void ***)doc)[4])(doc, &kDIID_HTMLDocumentEvents2, &cp) == S_OK && cp != NULL, "HTMLDoc FindCP");
    if (cp) {
        void **cpv = *(void ***)cp;
        TrapObj s0, s1;
        init_trap(&s0);
        init_trap(&s1);
        DWORD c0 = 0, c1 = 0;
        CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s0, &c0) == S_OK && c0 != 0, "HTMLDoc Advise s0");
        CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s1, &c1) == S_OK && c1 != 0, "HTMLDoc Advise s1");

        void *ec = NULL;
        CHECK(((fn_enum_conn)cpv[7])(cp, &ec) == S_OK && ec != NULL, "HTMLDoc EnumConnections");
        if (ec) {
            void **ecv = *(void ***)ec;
            LONG base_r0 = s0.refs, base_r1 = s1.refs;

            /* RO pcFetched leaves rgcd untouched */
            CDATA_ guard[2];
            guard[0].pUnk = (IUnknown *)(uintptr_t)0x3333u;
            guard[0].dwCookie = 0x4444u;
            CHECK(((fn_next)ecv[3])(ec, 2, guard, (ULONG *)ro_page) == E_POINTER &&
                  guard[0].pUnk == (IUnknown *)(uintptr_t)0x3333u, "HTMLDoc EnumConn(RO pcFetched)");

            /* Split-page: s1::AddRef flips page 1 RO; s0::Release checks wipe + fetched==0 */
            prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READWRITE);
            CDATA_ *rgcd = (CDATA_ *)(two_pages + 4096 - sizeof(CDATA_));
            rgcd[0].pUnk = (IUnknown *)(uintptr_t)0xDEADBEEFu;
            rgcd[0].dwCookie = 0xCAFEBABEu;
            ULONG fetched = 88;

            s1.protect_on_addref = 1;
            s1.protect_page = two_pages + 4096;
            s0.check_on_release = 1;
            s0.watch_bytes = (const volatile unsigned char *)&rgcd[0];
            s0.watch_len = sizeof(rgcd[0]);
            s0.watch_cnt = &fetched;

            XMM_CALL("mshtml EnumConnections::Next(split-page)", hr = ((fn_next)ecv[3])(ec, 2, rgcd, &fetched));
            CHECK(hr == E_POINTER, "mshtml EnumConn split-page hr=0x%08lx", (unsigned long)hr);
            CHECK(fetched == 0, "mshtml EnumConn split-page fetched=%lu", (unsigned long)fetched);
            CHECK(rgcd[0].pUnk == NULL && rgcd[0].dwCookie == 0, "mshtml EnumConn page 0 not wiped");
            CHECK(s0.saw_release == 1 && s0.saw_wiped_before_release == 1,
                  "mshtml wipe+fetched=0 before Release failed (rel=%d wiped=%d)",
                  s0.saw_release, s0.saw_wiped_before_release);
            CHECK(two_pages[4096] == 0xA5, "mshtml RO page 1 modified");
            CHECK(s0.refs == base_r0 && s1.refs == base_r1, "mshtml refcount leak");

            /* Recovery: cursor not advanced */
            prep_two_pages(two_pages, 0x00, 0x00, PAGE_READWRITE);
            fetched = 0;
            XMM_CALL("mshtml EnumConnections::Next(recovery)", hr = ((fn_next)ecv[3])(ec, 2, rgcd, &fetched));
            CHECK(hr == S_OK && fetched == 2, "mshtml recovery hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            for (ULONG i = 0; i < fetched; i++) if (rgcd[i].pUnk) rgcd[i].pUnk->lpVtbl->Release(rgcd[i].pUnk);
            ((IUnknown *)ec)->lpVtbl->Release((IUnknown *)ec);
        }
        if (c0) ((fn_unadvise)cpv[6])(cp, c0);
        if (c1) ((fn_unadvise)cpv[6])(cp, c1);
        CHECK(s0.refs == 1 && s1.refs == 1, "HTMLDoc Unadvise refs");
        ((IUnknown *)cp)->lpVtbl->Release((IUnknown *)cp);
    }
    ((IUnknown *)doc)->lpVtbl->Release((IUnknown *)doc);
}

/* ============================================================================
 * 7. src/dshow_classes.cpp: DeviceEnumMoniker::Next, IEnumRegFilters::Next, WmpEnumOleVerb::Next
 * ============================================================================ */
typedef struct { LONG lVerb; WCHAR *lpszVerbName; DWORD fuFlags; DWORD grfAttribs; } OLEVERB_;

static void test_dshow_classes(unsigned char *two_pages, unsigned char *ro_page)
{
    /* 7a. DeviceEnumMoniker::Next */
    {
        void *sde = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &kIID_ICreateDevEnum, &sde);
        CHECK(hr == S_OK && sde != NULL, "CoCreateInstance(SystemDeviceEnum) hr=0x%08lx", (unsigned long)hr);
        if (sde) {
            typedef HRESULT (WINAPI *fn_create_enum)(void *, const GUID *, void **, DWORD);
            typedef HRESULT (WINAPI *fn_next)(void *, ULONG, IUnknown **, ULONG *);
            void *en = NULL;
            hr = ((fn_create_enum)(*(void ***)sde)[3])(sde, &kCLSID_LegacyAmFilterCat, &en, 0);
            CHECK(hr == S_OK && en != NULL, "CreateClassEnumerator hr=0x%08lx", (unsigned long)hr);
            if (en) {
                void **ev = *(void ***)en;
                IUnknown *guard[2] = { (IUnknown *)(uintptr_t)0x1111u, NULL };
                CHECK(((fn_next)ev[3])(en, 2, guard, (ULONG *)ro_page) == E_POINTER &&
                      guard[0] == (IUnknown *)(uintptr_t)0x1111u, "DeviceEnumMoniker(RO fetched)");

                prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                IUnknown **split = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
                ULONG got = 55;
                XMM_CALL("DeviceEnumMoniker::Next(split RO)", hr = ((fn_next)ev[3])(en, 2, split, &got));
                CHECK(hr == E_POINTER && two_pages[4096] == 0xA5, "DeviceEnumMoniker split RO hr=0x%08lx", (unsigned long)hr);

                IUnknown *out[2] = { NULL, NULL };
                got = 0;
                XMM_CALL("DeviceEnumMoniker::Next(normal)", hr = ((fn_next)ev[3])(en, 2, out, &got));
                CHECK((hr == S_OK || hr == S_FALSE) && got >= 1, "DeviceEnumMoniker normal hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (out[i]) out[i]->lpVtbl->Release(out[i]);
                ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
            }
            ((IUnknown *)sde)->lpVtbl->Release((IUnknown *)sde);
        }
    }

    /* 7b. IEnumRegFilters::Next */
    {
        void *fm = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FilterMapper, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterMapper, &fm);
        CHECK(hr == S_OK && fm != NULL, "CoCreateInstance(FilterMapper) hr=0x%08lx", (unsigned long)hr);
        if (fm) {
            typedef HRESULT (WINAPI *fn_enum_rf)(void *, void **, DWORD, BOOL, GUID, GUID, BOOL, BOOL, GUID, GUID);
            typedef HRESULT (WINAPI *fn_next)(void *, ULONG, void **, ULONG *);
            GUID gnull = {0};
            void *en = NULL;
            hr = ((fn_enum_rf)(*(void ***)fm)[10])(fm, &en, 0, FALSE, gnull, gnull, FALSE, FALSE, gnull, gnull);
            CHECK(hr == S_OK && en != NULL, "EnumMatchingFilters hr=0x%08lx", (unsigned long)hr);
            if (en) {
                void **ev = *(void ***)en;
                void *guard[2] = { (void *)(uintptr_t)0x2222u, NULL };
                CHECK(((fn_next)ev[3])(en, 2, guard, (ULONG *)ro_page) == E_POINTER &&
                      guard[0] == (void *)(uintptr_t)0x2222u, "IEnumRegFilters(RO pcFetched)");

                prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                void **split = (void **)(two_pages + 4096 - sizeof(void *));
                ULONG got = 55;
                XMM_CALL("IEnumRegFilters::Next(split RO)", hr = ((fn_next)ev[3])(en, 2, split, &got));
                CHECK(hr == E_POINTER && two_pages[4096] == 0xA5, "IEnumRegFilters split RO hr=0x%08lx", (unsigned long)hr);

                void *out[2] = { NULL, NULL };
                got = 0;
                XMM_CALL("IEnumRegFilters::Next(normal)", hr = ((fn_next)ev[3])(en, 2, out, &got));
                CHECK((hr == S_OK || hr == S_FALSE) && got >= 1, "IEnumRegFilters normal hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (out[i]) CoTaskMemFree(out[i]);
                ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
            }
            ((IUnknown *)fm)->lpVtbl->Release((IUnknown *)fm);
        }
    }

    /* 7c. WmpEnumOleVerb::Next */
    {
        void *wmp = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, &wmp);
        CHECK(hr == S_OK && wmp != NULL, "CoCreateInstance(WMP IOleObject) hr=0x%08lx", (unsigned long)hr);
        if (wmp) {
            typedef HRESULT (WINAPI *fn_enum_verbs)(void *, void **);
            typedef HRESULT (WINAPI *fn_next)(void *, ULONG, OLEVERB_ *, ULONG *);
            void *en = NULL;
            /* IOleObject: 0..2 IUnk, 3 SetClientSite, 4 GetClientSite, 5 SetHostNames, 6 Close,
             * 7 SetMoniker, 8 GetMoniker, 9 InitFromData, 10 GetClipboardData, 11 DoVerb, 12 EnumVerbs */
            hr = ((fn_enum_verbs)(*(void ***)wmp)[12])(wmp, &en);
            CHECK(hr == S_OK && en != NULL, "WMP EnumVerbs hr=0x%08lx", (unsigned long)hr);
            if (en) {
                void **ev = *(void ***)en;
                OLEVERB_ guard[2];
                memset(guard, 0, sizeof(guard));
                guard[0].lVerb = 777;
                CHECK(((fn_next)ev[3])(en, 2, guard, (ULONG *)ro_page) == E_POINTER && guard[0].lVerb == 777,
                      "WmpEnumOleVerb(RO pceltFetched)");

                prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                OLEVERB_ *split = (OLEVERB_ *)(two_pages + 4096 - sizeof(OLEVERB_));
                ULONG got = 55;
                XMM_CALL("WmpEnumOleVerb::Next(split RO)", hr = ((fn_next)ev[3])(en, 2, split, &got));
                CHECK(hr == E_POINTER && two_pages[4096] == 0xA5, "WmpEnumOleVerb split RO hr=0x%08lx", (unsigned long)hr);

                OLEVERB_ out[2];
                memset(out, 0, sizeof(out));
                got = 0;
                XMM_CALL("WmpEnumOleVerb::Next(normal)", hr = ((fn_next)ev[3])(en, 2, out, &got));
                CHECK(hr == S_OK && got == 2 && out[0].lpszVerbName && out[1].lpszVerbName,
                      "WmpEnumOleVerb normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (out[i].lpszVerbName) CoTaskMemFree(out[i].lpszVerbName);
                ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
            }
            ((IUnknown *)wmp)->lpVtbl->Release((IUnknown *)wmp);
        }
    }
}

/* ============================================================================
 * 8. src/p2_web_script_classes.cpp: ScriptProcEnum::Next
 * ============================================================================ */
static void test_script_proc_enum(unsigned char *two_pages, unsigned char *ro_page)
{
    void *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, &sc);
#ifdef __x86_64__
    /* msscript.ocx is 32-bit WOW64-only on Win11 26100 */
    CHECK(hr == REGDB_E_CLASSNOTREG && sc == NULL, "x64 ScriptControl hr=0x%08lx", (unsigned long)hr);
    (void)two_pages; (void)ro_page;
    return;
#else
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(ScriptControl) hr=0x%08lx", (unsigned long)hr);
    if (!sc) return;

    void **sv = *(void ***)sc;
    /* IScriptControl (IDispatch 0..6): 7 get_Language, 8 put_Language, ..., 22 get_Procedures, ..., 26 AddCode */
    typedef HRESULT (WINAPI *fn_put_bstr)(void *, BSTR);
    typedef HRESULT (WINAPI *fn_get_procs)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_enum)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_ev_next)(void *, ULONG, VARIANT *, ULONG *);

    BSTR lang = SysAllocString(L"VBScript");
    BSTR code = SysAllocString(L"Sub Alpha()\nEnd Sub\nSub Beta()\nEnd Sub\n");
    CHECK(((fn_put_bstr)sv[8])(sc, lang) == S_OK, "ScriptControl put_Language");
    CHECK(((fn_put_bstr)sv[26])(sc, code) == S_OK, "ScriptControl AddCode");
    SysFreeString(lang);
    SysFreeString(code);

    void *procs = NULL;
    CHECK(((fn_get_procs)sv[22])(sc, &procs) == S_OK && procs != NULL, "ScriptControl get_Procedures");
    if (procs) {
        IUnknown *enu = NULL;
        /* IScriptProcedureCollection (IDispatch 0..6): 7 get__NewEnum */
        CHECK(((fn_get_enum)(*(void ***)procs)[7])(procs, &enu) == S_OK && enu != NULL, "Procedures get__NewEnum");
        if (enu) {
            void *ev_obj = NULL;
            CHECK(enu->lpVtbl->QueryInterface(enu, &kIID_IEnumVARIANT, &ev_obj) == S_OK && ev_obj != NULL, "QI IEnumVARIANT");
            if (ev_obj) {
                void **ev = *(void ***)ev_obj;
                VARIANT guard[2];
                VariantInit(&guard[0]);
                VariantInit(&guard[1]);
                guard[0].vt = VT_I4;
                guard[0].lVal = 0x12345;
                CHECK(((fn_ev_next)ev[3])(ev_obj, 2, guard, (ULONG *)ro_page) == E_POINTER &&
                      guard[0].vt == VT_I4 && guard[0].lVal == 0x12345, "ScriptProcEnum(RO pCeltFetched)");

                prep_two_pages(two_pages, 0x00, 0xA5, PAGE_READONLY);
                VARIANT *split = (VARIANT *)(two_pages + 4096 - sizeof(VARIANT));
                ULONG got = 55;
                XMM_CALL("ScriptProcEnum::Next(split RO)", hr = ((fn_ev_next)ev[3])(ev_obj, 2, split, &got));
                CHECK(hr == E_POINTER && two_pages[4096] == 0xA5, "ScriptProcEnum split RO hr=0x%08lx", (unsigned long)hr);

                VARIANT out[2];
                VariantInit(&out[0]);
                VariantInit(&out[1]);
                got = 0;
                XMM_CALL("ScriptProcEnum::Next(normal)", hr = ((fn_ev_next)ev[3])(ev_obj, 2, out, &got));
                CHECK(hr == S_OK && got == 2 && out[0].vt == VT_DISPATCH && out[1].vt == VT_DISPATCH,
                      "ScriptProcEnum normal hr=0x%08lx got=%lu vt0=%u vt1=%u",
                      (unsigned long)hr, (unsigned long)got, out[0].vt, out[1].vt);
                VariantClear(&out[0]);
                VariantClear(&out[1]);
                ((IUnknown *)ev_obj)->lpVtbl->Release((IUnknown *)ev_obj);
            }
            enu->lpVtbl->Release(enu);
        }
        ((IUnknown *)procs)->lpVtbl->Release((IUnknown *)procs);
    }
    ((IUnknown *)sc)->lpVtbl->Release((IUnknown *)sc);
#endif
}

int main(void)
{
    init_trap_vtbl();
    init_md9_vtbl();
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");

    unsigned char *two_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages != NULL && ro_page != NULL, "VirtualAlloc");
    if (!two_pages || !ro_page) return 1;
    memset(ro_page, 0xCC, 4096);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_d3d10_get_res_arr(two_pages);
    test_d3drm_get_visuals(two_pages);
    test_dshow_render_alloc_helper(two_pages);
    test_oleaut32_ext_and_record(two_pages, ro_page);
    test_mshtml_enum_connections(two_pages, ro_page);
    test_dshow_classes(two_pages, ro_page);
    test_script_proc_enum(two_pages, ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(two_pages, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H91_P0_AV1A_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H91_P0_AV1A_1440 OK\n");
    return 0;
}
