/*
 * Hunt 61 P1/P2/P3 performance & XMM6-15 spill-elimination regression test:
 *   1. H61-PRF-01: DComp dcomp_live_init CAS race + dcomp_live_ref;
 *                  D2D1 live_shards_init CAS race + live_pin_raw/live_contains + WINAPI try_ref;
 *                  P3 #2: StateBlock::{GetDescription,SetDescription,GetDescription1,SetDescription1}.
 *   2. H61-PRF-02: GetPropW/GetPropA fast/slow paths (atom, short <128, len==127, len==128, len==240,
 *                  >8 indexed props, unknown miss LastError, NULL name, invalid HWND).
 *   3. H61-PRF-04: Media Foundation ASF AsfLock contended unlock_wake(1) under concurrent threads.
 *   4. H61-PRF-05: comctl32 7 *Wrap exports (#415..#421) cold init + cached tail-call fast path.
 *   5. P3 #1:      rpcrt4 *_array_from_ndr (small + >4096B multi-chunk + non-zero lo + alignment).
 *   All hot calls also verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. H61-PRF-01: DComp + D2D1 live maps & StateBlock ---------------- */
static const GUID IID_IDCompositionDevice2_ = { 0x75f6468d, 0x1b8e, 0x447c, { 0x9b, 0xc6, 0x75, 0xfe, 0xa8, 0x0b, 0x5b, 0x25 } };
static const GUID IID_ID2D1Factory1_        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };

typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);

typedef struct D2D1_RECT_F_ { float left, top, right, bottom; } D2D1_RECT_F_;
typedef struct D2D1_MATRIX_3X2_F_ { float _11, _12, _21, _22, _31, _32; } D2D1_MATRIX_3X2_F_;
typedef struct D2D1_DRAWING_STATE_DESCRIPTION_ {
    UINT32 antialiasMode, textAntialiasMode;
    uint64_t tag1, tag2;
    D2D1_MATRIX_3X2_F_ transform;
} D2D1_DRAWING_STATE_DESCRIPTION_;
typedef struct D2D1_DRAWING_STATE_DESCRIPTION1_ {
    UINT32 antialiasMode, textAntialiasMode;
    uint64_t tag1, tag2;
    D2D1_MATRIX_3X2_F_ transform;
    UINT32 primitiveBlend, unitMode;
} D2D1_DRAWING_STATE_DESCRIPTION1_;

typedef struct DCompThrCtx {
    pfn_DCompositionCreateDevice create_dev;
    HANDLE go;
    int ok;
} DCompThrCtx;

static DWORD WINAPI dcomp_race_thread(LPVOID p)
{
    DCompThrCtx *c = (DCompThrCtx *)p;
    WaitForSingleObject(c->go, 5000);
    void *dev = NULL;
    HRESULT hr = c->create_dev(NULL, &IID_IDCompositionDevice2_, &dev);
    if (hr != S_OK || !dev) return 0;
    HRESULT (WINAPI *create_vis)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))vt_slot(dev, 6);
    void *v1 = NULL, *v2 = NULL;
    if (create_vis(dev, &v1) == S_OK && create_vis(dev, &v2) == S_OK) {
        HRESULT (WINAPI *add_vis)(void *, void *, BOOL, void *) = (HRESULT (WINAPI *)(void *, void *, BOOL, void *))vt_slot(v1, 16);
        HRESULT (WINAPI *rem_vis)(void *, void *) = (HRESULT (WINAPI *)(void *, void *))vt_slot(v1, 17);
        if (add_vis(v1, v2, TRUE, NULL) == S_OK && rem_vis(v1, v2) == S_OK)
            c->ok = 1;
    }
    com_rel(v2);
    com_rel(v1);
    com_rel(dev);
    return 0;
}

typedef struct D2DThrCtx {
    pfn_D2D1CreateFactory create_fac;
    HANDLE go;
    int ok;
} D2DThrCtx;

static DWORD WINAPI d2d_race_thread(LPVOID p)
{
    D2DThrCtx *c = (D2DThrCtx *)p;
    WaitForSingleObject(c->go, 5000);
    void *fac = NULL;
    HRESULT hr = c->create_fac(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac);
    if (hr != S_OK || !fac) return 0;
    HRESULT (WINAPI *create_rect)(void *, const D2D1_RECT_F_ *, void **) =
        (HRESULT (WINAPI *)(void *, const D2D1_RECT_F_ *, void **))vt_slot(fac, 5);
    HRESULT (WINAPI *create_sb1)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *, void *, void **) =
        (HRESULT (WINAPI *)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *, void *, void **))vt_slot(fac, 20);
    D2D1_RECT_F_ r1 = { 0.f, 0.f, 10.f, 10.f }, r2 = { 2.f, 2.f, 8.f, 8.f };
    void *g1 = NULL, *g2 = NULL, *sb = NULL;
    if (create_rect(fac, &r1, &g1) == S_OK && create_rect(fac, &r2, &g2) == S_OK &&
        create_sb1(fac, NULL, NULL, &sb) == S_OK) {
        HRESULT (WINAPI *cmp_geom)(void *, void *, const D2D1_MATRIX_3X2_F_ *, float, UINT32 *) =
            (HRESULT (WINAPI *)(void *, void *, const D2D1_MATRIX_3X2_F_ *, float, UINT32 *))vt_slot(g1, 8);
        UINT32 rel = 0;
        if (cmp_geom(g1, g2, NULL, 0.25f, &rel) == S_OK && rel == 3 /* CONTAINS */)
            c->ok = 1;
    }
    com_rel(sb);
    com_rel(g2);
    com_rel(g1);
    com_rel(fac);
    return 0;
}

typedef struct D2DXmmCtx {
    void *g1, *g2, *sb;
    UINT32 rel;
    D2D1_DRAWING_STATE_DESCRIPTION_ d0;
    D2D1_DRAWING_STATE_DESCRIPTION1_ d1;
} D2DXmmCtx;

static void d2d_xmm_call(void *p)
{
    D2DXmmCtx *c = (D2DXmmCtx *)p;
    HRESULT (WINAPI *cmp_geom)(void *, void *, const D2D1_MATRIX_3X2_F_ *, float, UINT32 *) =
        (HRESULT (WINAPI *)(void *, void *, const D2D1_MATRIX_3X2_F_ *, float, UINT32 *))vt_slot(c->g1, 8);
    void (WINAPI *get_d)(void *, D2D1_DRAWING_STATE_DESCRIPTION_ *) =
        (void (WINAPI *)(void *, D2D1_DRAWING_STATE_DESCRIPTION_ *))vt_slot(c->sb, 4);
    void (WINAPI *set_d)(void *, const D2D1_DRAWING_STATE_DESCRIPTION_ *) =
        (void (WINAPI *)(void *, const D2D1_DRAWING_STATE_DESCRIPTION_ *))vt_slot(c->sb, 5);
    void (WINAPI *get_d1)(void *, D2D1_DRAWING_STATE_DESCRIPTION1_ *) =
        (void (WINAPI *)(void *, D2D1_DRAWING_STATE_DESCRIPTION1_ *))vt_slot(c->sb, 8);
    void (WINAPI *set_d1)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *) =
        (void (WINAPI *)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *))vt_slot(c->sb, 9);
    cmp_geom(c->g1, c->g2, NULL, 0.25f, &c->rel);
    set_d1(c->sb, &c->d1);
    memset(&c->d0, 0, sizeof c->d0);
    get_d(c->sb, &c->d0);
    set_d(c->sb, &c->d0);
    memset(&c->d1, 0, sizeof c->d1);
    get_d1(c->sb, &c->d1);
    get_d(c->sb, NULL);
    set_d(c->sb, NULL);
    set_d1(c->sb, NULL);
}

static void test_dcomp_d2d_live_and_stateblock(void)
{
    HMODULE dcomp = LoadLibraryA("dcomp.dll");
    CHECK(dcomp != NULL, "LoadLibrary(dcomp.dll)");
    if (dcomp) {
        pfn_DCompositionCreateDevice fn = (pfn_DCompositionCreateDevice)GetProcAddress(dcomp, "DCompositionCreateDevice");
        CHECK(fn != NULL, "GetProcAddress(DCompositionCreateDevice)");
        if (fn) {
            HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
            DCompThrCtx ctx[4];
            HANDLE th[4];
            for (int i = 0; i < 4; i++) {
                ctx[i].create_dev = fn;
                ctx[i].go = go;
                ctx[i].ok = 0;
                th[i] = CreateThread(NULL, 0, dcomp_race_thread, &ctx[i], 0, NULL);
            }
            SetEvent(go);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) {
                CHECK(ctx[i].ok == 1, "dcomp race thread %d", i);
                CloseHandle(th[i]);
            }
            CloseHandle(go);
        }
    }

    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll)");
    if (d2d) {
        pfn_D2D1CreateFactory fn = (pfn_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
        CHECK(fn != NULL, "GetProcAddress(D2D1CreateFactory)");
        if (fn) {
            HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
            D2DThrCtx ctx[4];
            HANDLE th[4];
            for (int i = 0; i < 4; i++) {
                ctx[i].create_fac = fn;
                ctx[i].go = go;
                ctx[i].ok = 0;
                th[i] = CreateThread(NULL, 0, d2d_race_thread, &ctx[i], 0, NULL);
            }
            SetEvent(go);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) {
                CHECK(ctx[i].ok == 1, "d2d race thread %d", i);
                CloseHandle(th[i]);
            }
            CloseHandle(go);

            void *fac = NULL;
            HRESULT hr = fn(1, &IID_ID2D1Factory1_, NULL, &fac);
            CHECK(hr == S_OK && fac, "D2D1CreateFactory: %#lx", (unsigned long)hr);
            if (fac) {
                HRESULT (WINAPI *create_rect)(void *, const D2D1_RECT_F_ *, void **) =
                    (HRESULT (WINAPI *)(void *, const D2D1_RECT_F_ *, void **))vt_slot(fac, 5);
                HRESULT (WINAPI *create_sb1)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *, void *, void **) =
                    (HRESULT (WINAPI *)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1_ *, void *, void **))vt_slot(fac, 20);
                D2D1_RECT_F_ r1 = { 0.f, 0.f, 20.f, 20.f }, r2 = { 4.f, 4.f, 12.f, 12.f };
                D2DXmmCtx xc;
                memset(&xc, 0, sizeof xc);
                CHECK(create_rect(fac, &r1, &xc.g1) == S_OK, "CreateRectangleGeometry 1");
                CHECK(create_rect(fac, &r2, &xc.g2) == S_OK, "CreateRectangleGeometry 2");
                CHECK(create_sb1(fac, NULL, NULL, &xc.sb) == S_OK, "CreateDrawingStateBlock1");
                if (xc.g1 && xc.g2 && xc.sb) {
                    xc.d1.antialiasMode = 1;
                    xc.d1.textAntialiasMode = 2;
                    xc.d1.tag1 = 0x1122334455667788ULL;
                    xc.d1.tag2 = 0x8877665544332211ULL;
                    xc.d1.transform._11 = 2.0f; xc.d1.transform._22 = 3.0f;
                    xc.d1.transform._31 = 4.5f; xc.d1.transform._32 = -1.5f;
                    xc.d1.primitiveBlend = 1;
                    xc.d1.unitMode = 1;
                    CHECK(run_check_xmm(d2d_xmm_call, &xc, 0x6101D2D1ULL), "D2D1 live_pin_raw + StateBlock XMM6-15 preserved");
                    CHECK(xc.rel == 3, "CompareWithGeometry rel=%u", xc.rel);
                    CHECK(xc.d0.antialiasMode == 1 && xc.d0.textAntialiasMode == 2 &&
                          xc.d0.tag1 == 0x1122334455667788ULL && xc.d0.tag2 == 0x8877665544332211ULL &&
                          xc.d0.transform._11 == 2.0f && xc.d0.transform._32 == -1.5f,
                          "StateBlock GetDescription round-trip");
                    CHECK(xc.d1.primitiveBlend == 1 && xc.d1.unitMode == 1 &&
                          xc.d1.tag1 == 0x1122334455667788ULL,
                          "StateBlock GetDescription1 round-trip");
                }
                com_rel(xc.sb);
                com_rel(xc.g2);
                com_rel(xc.g1);
                com_rel(fac);
            }
        }
    }
}

/* ---------------- 2. H61-PRF-02: GetPropW / GetPropA fast & slow paths ---------------- */
typedef struct PropXmmCtx {
    HWND hwnd;
    LPCWSTR wname;
    LPCSTR aname;
    HANDLE out_w;
    HANDLE out_a;
} PropXmmCtx;

static void prop_xmm_call(void *p)
{
    PropXmmCtx *c = (PropXmmCtx *)p;
    c->out_w = GetPropW(c->hwnd, c->wname);
    if (c->aname) c->out_a = GetPropA(c->hwnd, c->aname);
}

static void test_user32_props(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"h61prop", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for props");
    if (!hw) return;

    /* Atom prop */
    LPCWSTR atom_name = (LPCWSTR)(uintptr_t)0x1234;
    HANDLE v_atom = (HANDLE)(uintptr_t)0xABCD1234u;
    CHECK(SetPropW(hw, atom_name, v_atom), "SetPropW atom");
    PropXmmCtx xc = { hw, atom_name, (LPCSTR)(uintptr_t)0x1234, NULL, NULL };
    SetLastError(0x777);
    CHECK(run_check_xmm(prop_xmm_call, &xc, 0x6102A70FULL), "GetPropW/A atom XMM6-15");
    CHECK(xc.out_w == v_atom && xc.out_a == v_atom, "GetPropW/A atom values");
    CHECK(GetLastError() == 0x777, "GetPropW/A atom hit preserves LastError");

    /* Short string prop (< 128) */
    HANDLE v_short = (HANDLE)(uintptr_t)0x11223344u;
    CHECK(SetPropW(hw, L"H61ShortProp", v_short), "SetPropW short");
    xc.wname = L"H61ShortProp"; xc.aname = "H61ShortProp"; xc.out_w = xc.out_a = NULL;
    SetLastError(0x888);
    CHECK(run_check_xmm(prop_xmm_call, &xc, 0x61025407ULL), "GetPropW/A short XMM6-15");
    CHECK(xc.out_w == v_short && xc.out_a == v_short, "GetPropW/A short values");
    CHECK(GetLastError() == 0x888, "GetPropW/A short hit preserves LastError");

    /* Exact boundary len == 127 (stack max), len == 128 (heap min), len == 240 (long heap) */
    int lens[3] = { 127, 128, 240 };
    for (int k = 0; k < 3; k++) {
        WCHAR wbuf[256];
        char abuf[256];
        int n = lens[k];
        for (int i = 0; i < n; i++) {
            char ch = (char)('A' + ((i + k * 7) % 26));
            wbuf[i] = (WCHAR)ch;
            abuf[i] = ch;
        }
        wbuf[n] = 0; abuf[n] = 0;
        HANDLE val = (HANDLE)(uintptr_t)(0x20000 + k * 0x111);
        CHECK(SetPropW(hw, wbuf, val), "SetPropW len=%d", n);
        xc.wname = wbuf; xc.aname = abuf; xc.out_w = xc.out_a = NULL;
        CHECK(run_check_xmm(prop_xmm_call, &xc, 0x61020000ULL + (uint64_t)n), "GetPropW/A len=%d XMM6-15", n);
        CHECK(xc.out_w == val && xc.out_a == val, "GetPropW/A len=%d match", n);
        CHECK(RemovePropW(hw, wbuf) == val, "RemovePropW len=%d", n);
        CHECK(GetPropW(hw, wbuf) == NULL, "GetPropW len=%d after remove", n);
    }

    /* > 8 props to trigger st.indices hash table inside prop_find_locked */
    for (int i = 0; i < 16; i++) {
        WCHAR nm[32];
        wsprintfW(nm, L"H61IdxProp_%d", i);
        CHECK(SetPropW(hw, nm, (HANDLE)(uintptr_t)(0x5000 + i)), "SetPropW idx %d", i);
    }
    for (int i = 0; i < 16; i++) {
        WCHAR nm[32];
        wsprintfW(nm, L"H61IdxProp_%d", i);
        CHECK(GetPropW(hw, nm) == (HANDLE)(uintptr_t)(0x5000 + i), "GetPropW idx %d", i);
    }

    /* Unknown miss, NULL name, invalid HWND */
    SetLastError(0);
    xc.wname = L"H61DefinitelyMissingPropName_XYZ"; xc.aname = NULL; xc.out_w = (HANDLE)1;
    CHECK(run_check_xmm(prop_xmm_call, &xc, 0x61029999ULL), "GetPropW miss XMM6-15");
    CHECK(xc.out_w == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "GetPropW unknown miss le=%lu", GetLastError());

    CHECK(GetPropW(hw, NULL) == NULL, "GetPropW NULL name");

    SetLastError(0);
    xc.hwnd = (HWND)(uintptr_t)0xdeadbeefu; xc.wname = L"X"; xc.aname = NULL; xc.out_w = (HANDLE)1;
    CHECK(run_check_xmm(prop_xmm_call, &xc, 0x6102BAD0ULL), "GetPropW bad hwnd XMM6-15");
    CHECK(xc.out_w == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetPropW bad hwnd le=%lu", GetLastError());

    DestroyWindow(hw);
}

/* ---------------- 3. H61-PRF-04: AsfLock contended wake(1) ---------------- */
typedef struct AsfThrCtx {
    void *ci;
    void *prof;
    HANDLE go;
    int ok;
} AsfThrCtx;

static DWORD WINAPI asf_lock_thread(LPVOID p)
{
    AsfThrCtx *c = (AsfThrCtx *)p;
    WaitForSingleObject(c->go, 5000);
    HRESULT (WINAPI *get_prof)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))vt_slot(c->ci, 6);
    HRESULT (WINAPI *set_prof)(void *, void *) = (HRESULT (WINAPI *)(void *, void *))vt_slot(c->ci, 7);
    for (int i = 0; i < 64; i++) {
        if (set_prof(c->ci, c->prof) != S_OK) return 0;
        void *got = NULL;
        if (get_prof(c->ci, &got) != S_OK || !got) return 0;
        com_rel(got);
    }
    c->ok = 1;
    return 0;
}

static void test_mf_asf_lock(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mf != NULL, "LoadLibrary(mf.dll)");
    if (!mf) return;
    HRESULT (WINAPI *mk_ci)(void **) = (HRESULT (WINAPI *)(void **))GetProcAddress(mf, "MFCreateASFContentInfo");
    HRESULT (WINAPI *mk_prof)(void **) = (HRESULT (WINAPI *)(void **))GetProcAddress(mf, "MFCreateASFProfile");
    CHECK(mk_ci && mk_prof, "GetProcAddress ASF exports");
    if (!mk_ci || !mk_prof) return;

    void *ci = NULL, *prof = NULL;
    CHECK(mk_ci(&ci) == S_OK && ci, "MFCreateASFContentInfo");
    CHECK(mk_prof(&prof) == S_OK && prof, "MFCreateASFProfile");
    if (ci && prof) {
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        AsfThrCtx ctx[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].ci = ci; ctx[i].prof = prof; ctx[i].go = go; ctx[i].ok = 0;
            th[i] = CreateThread(NULL, 0, asf_lock_thread, &ctx[i], 0, NULL);
        }
        SetEvent(go);
        DWORD wr = WaitForMultipleObjects(4, th, TRUE, 10000);
        CHECK(wr == WAIT_OBJECT_0, "ASF contended lock wait wr=%lu", wr);
        for (int i = 0; i < 4; i++) {
            CHECK(ctx[i].ok == 1, "ASF lock thread %d", i);
            CloseHandle(th[i]);
        }
        CloseHandle(go);
    }
    com_rel(prof);
    com_rel(ci);
}

/* ---------------- 4. H61-PRF-05: comctl32 7 *Wrap exports ---------------- */
typedef struct WrapCtx {
    int (WINAPI *pDrawTextWrap)(HDC, LPCWSTR, int, RECT *, UINT);
    int (WINAPI *pDrawTextExPrivWrap)(HDC, LPWSTR, int, RECT *, UINT, void *);
    BOOL (WINAPI *pExtTextOutWrap)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
    BOOL (WINAPI *pGetCharWidthWrap)(HDC, UINT, UINT, INT *);
    BOOL (WINAPI *pGetTextExtentPointWrap)(HDC, LPCWSTR, int, SIZE *);
    BOOL (WINAPI *pGetTextExtentPoint32Wrap)(HDC, LPCWSTR, int, SIZE *);
    BOOL (WINAPI *pTextOutWrap)(HDC, int, int, LPCWSTR, int);
    HDC hdc;
    int dt_h, dte_h;
    BOOL eto_ok, gcw_ok, gte_ok, gte32_ok, to_ok;
    SIZE sz1, sz2;
    INT widths[4];
} WrapCtx;

static void wrap_xmm_call(void *p)
{
    WrapCtx *c = (WrapCtx *)p;
    RECT rc1 = { 0, 0, 64, 64 }, rc2 = { 0, 0, 64, 64 };
    WCHAR txt[] = L"Hi";
    c->dt_h = c->pDrawTextWrap(c->hdc, txt, 2, &rc1, DT_CALCRECT);
    c->dte_h = c->pDrawTextExPrivWrap(c->hdc, txt, 2, &rc2, DT_CALCRECT, NULL);
    c->eto_ok = c->pExtTextOutWrap(c->hdc, 0, 0, 0, NULL, txt, 2, NULL);
    c->gcw_ok = c->pGetCharWidthWrap(c->hdc, 'A', 'D', c->widths);
    c->gte_ok = c->pGetTextExtentPointWrap(c->hdc, txt, 2, &c->sz1);
    c->gte32_ok = c->pGetTextExtentPoint32Wrap(c->hdc, txt, 2, &c->sz2);
    c->to_ok = c->pTextOutWrap(c->hdc, 0, 0, txt, 2);
}

static void test_comctl32_wraps(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll)");
    if (!cc) return;

    WrapCtx c;
    memset(&c, 0, sizeof c);
    c.pDrawTextWrap = (int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT))GetProcAddress(cc, "DrawTextWrap");
    c.pDrawTextExPrivWrap = (int (WINAPI *)(HDC, LPWSTR, int, RECT *, UINT, void *))GetProcAddress(cc, "DrawTextExPrivWrap");
    c.pExtTextOutWrap = (BOOL (WINAPI *)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *))GetProcAddress(cc, "ExtTextOutWrap");
    c.pGetCharWidthWrap = (BOOL (WINAPI *)(HDC, UINT, UINT, INT *))GetProcAddress(cc, "GetCharWidthWrap");
    c.pGetTextExtentPointWrap = (BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *))GetProcAddress(cc, "GetTextExtentPointWrap");
    c.pGetTextExtentPoint32Wrap = (BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *))GetProcAddress(cc, "GetTextExtentPoint32Wrap");
    c.pTextOutWrap = (BOOL (WINAPI *)(HDC, int, int, LPCWSTR, int))GetProcAddress(cc, "TextOutWrap");

    /* Check ordinal aliases #415..#421 match named exports */
    CHECK((void *)c.pDrawTextWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(415)), "ord #415 DrawTextWrap");
    CHECK((void *)c.pDrawTextExPrivWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(416)), "ord #416 DrawTextExPrivWrap");
    CHECK((void *)c.pExtTextOutWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(417)), "ord #417 ExtTextOutWrap");
    CHECK((void *)c.pGetCharWidthWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(418)), "ord #418 GetCharWidthWrap");
    CHECK((void *)c.pGetTextExtentPointWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(419)), "ord #419 GetTextExtentPointWrap");
    CHECK((void *)c.pGetTextExtentPoint32Wrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(420)), "ord #420 GetTextExtentPoint32Wrap");
    CHECK((void *)c.pTextOutWrap == (void *)GetProcAddress(cc, MAKEINTRESOURCEA(421)), "ord #421 TextOutWrap");
    if (!c.pDrawTextWrap || !c.pDrawTextExPrivWrap || !c.pExtTextOutWrap || !c.pGetCharWidthWrap ||
        !c.pGetTextExtentPointWrap || !c.pGetTextExtentPoint32Wrap || !c.pTextOutWrap) return;

    c.hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(c.hdc, 64, 64);
    HGDIOBJ old = SelectObject(c.hdc, bmp);

    /* Run twice: pass 0 hits cold wrap_resolve, pass 1 hits cached 0-spill tail-call */
    for (int pass = 0; pass < 2; pass++) {
        c.dt_h = c.dte_h = 0;
        c.eto_ok = c.gcw_ok = c.gte_ok = c.gte32_ok = c.to_ok = FALSE;
        memset(&c.sz1, 0, sizeof c.sz1);
        memset(&c.sz2, 0, sizeof c.sz2);
        CHECK(run_check_xmm(wrap_xmm_call, &c, 0x61050000ULL + (uint64_t)pass), "comctl32 *Wrap pass %d XMM6-15", pass);
        CHECK(c.dt_h > 0 && c.dte_h > 0, "DrawTextWrap=%d DrawTextExPrivWrap=%d pass=%d", c.dt_h, c.dte_h, pass);
        CHECK(c.eto_ok && c.gcw_ok && c.gte_ok && c.gte32_ok && c.to_ok,
              "Wrap bools pass=%d: eto=%d gcw=%d gte=%d gte32=%d to=%d",
              pass, c.eto_ok, c.gcw_ok, c.gte_ok, c.gte32_ok, c.to_ok);
        CHECK(c.sz1.cx > 0 && c.sz1.cy > 0 && c.sz1.cx == c.sz2.cx && c.sz1.cy == c.sz2.cy,
              "TextExtentWrap sizes pass=%d", pass);
    }

    SelectObject(c.hdc, old);
    DeleteObject(bmp);
    DeleteDC(c.hdc);
}

/* ---------------- 5. P3 #1: rpcrt4 array_from_ndr_impl ---------------- */
typedef struct RPC_MESSAGE_T {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    UINT BufferLength;
    UINT ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    ULONG RpcFlags;
} RPC_MESSAGE_T;

typedef struct NdrCtx {
    void (WINAPI *char_arr)(RPC_MESSAGE_T *, ULONG, ULONG, unsigned char *);
    void (WINAPI *short_arr)(RPC_MESSAGE_T *, ULONG, ULONG, unsigned short *);
    void (WINAPI *long_arr)(RPC_MESSAGE_T *, ULONG, ULONG, ULONG *);
    void (WINAPI *float_arr)(RPC_MESSAGE_T *, ULONG, ULONG, float *);
    void (WINAPI *double_arr)(RPC_MESSAGE_T *, ULONG, ULONG, double *);
    unsigned char *wire;
    ULONG *out_long;
    double *out_dbl;
    void *end_long;
    void *end_dbl;
} NdrCtx;

static void ndr_xmm_call(void *p)
{
    NdrCtx *c = (NdrCtx *)p;
    RPC_MESSAGE_T msg;
    memset(&msg, 0, sizeof msg);
    /* Start unaligned (+1) to verify 4-byte alignment + multi-chunk (>4096B) + non-zero lo=3 */
    msg.Buffer = c->wire + 1;
    msg.BufferLength = 6000;
    c->long_arr(&msg, 3, 1203, c->out_long);
    c->end_long = msg.Buffer;

    msg.Buffer = c->wire + 3;
    msg.BufferLength = 64;
    c->double_arr(&msg, 1, 5, c->out_dbl);
    c->end_dbl = msg.Buffer;
}

static void test_rpcrt4_array_from_ndr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!rpc) return;

    NdrCtx c;
    memset(&c, 0, sizeof c);
    c.char_arr   = (void (WINAPI *)(RPC_MESSAGE_T *, ULONG, ULONG, unsigned char *))GetProcAddress(rpc, "char_array_from_ndr");
    c.short_arr  = (void (WINAPI *)(RPC_MESSAGE_T *, ULONG, ULONG, unsigned short *))GetProcAddress(rpc, "short_array_from_ndr");
    c.long_arr   = (void (WINAPI *)(RPC_MESSAGE_T *, ULONG, ULONG, ULONG *))GetProcAddress(rpc, "long_array_from_ndr");
    c.float_arr  = (void (WINAPI *)(RPC_MESSAGE_T *, ULONG, ULONG, float *))GetProcAddress(rpc, "float_array_from_ndr");
    c.double_arr = (void (WINAPI *)(RPC_MESSAGE_T *, ULONG, ULONG, double *))GetProcAddress(rpc, "double_array_from_ndr");
    CHECK(c.char_arr && c.short_arr && c.long_arr && c.float_arr && c.double_arr, "GetProcAddress *_array_from_ndr");
    if (!c.long_arr || !c.double_arr) return;

    unsigned char *raw = (unsigned char *)calloc(1, 6144);
    unsigned char *aligned = (unsigned char *)(((uintptr_t)raw + 15u) & ~(uintptr_t)15u);
    ULONG *in_l = (ULONG *)(aligned + 4);
    for (ULONG i = 0; i < 1200; i++) in_l[i] = 0x90000000u + i * 13u;

    ULONG *out_l = (ULONG *)calloc(1208, sizeof(ULONG));
    double out_d[8];
    memset(out_d, 0, sizeof out_d);
    c.wire = aligned;
    c.out_long = out_l;
    c.out_dbl = out_d;

    CHECK(run_check_xmm(ndr_xmm_call, &c, 0x61031D00ULL), "rpcrt4 array_from_ndr_impl XMM6-15");
    CHECK(c.end_long == (void *)(aligned + 4 + 1200 * sizeof(ULONG)), "long_array_from_ndr Buffer advance");
    CHECK(out_l[0] == 0 && out_l[2] == 0 && out_l[3] == 0x90000000u && out_l[1202] == 0x90000000u + 1199u * 13u,
          "long_array_from_ndr values lo=3 hi=1203");
    CHECK(c.end_dbl == (void *)(aligned + 8 + 4 * sizeof(double)), "double_array_from_ndr Buffer advance");

    /* Verify char/short/float variants too */
    RPC_MESSAGE_T msg;
    memset(&msg, 0, sizeof msg);
    unsigned char cb_in[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, cb_out[8] = { 0 };
    msg.Buffer = cb_in;
    c.char_arr(&msg, 2, 6, cb_out);
    CHECK(cb_out[2] == 1 && cb_out[5] == 4 && msg.Buffer == cb_in + 4, "char_array_from_ndr");

    unsigned short sb_in[4] = { 0x1111, 0x2222, 0x3333, 0x4444 }, sb_out[4] = { 0 };
    msg.Buffer = sb_in;
    c.short_arr(&msg, 1, 3, sb_out);
    CHECK(sb_out[1] == 0x1111 && sb_out[2] == 0x2222 && msg.Buffer == sb_in + 2, "short_array_from_ndr");

    float fb_in[2] = { 1.5f, -2.25f }, fb_out[2] = { 0.f, 0.f };
    msg.Buffer = fb_in;
    c.float_arr(&msg, 0, 2, fb_out);
    CHECK(fb_out[0] == 1.5f && fb_out[1] == -2.25f && msg.Buffer == fb_in + 2, "float_array_from_ndr");

    free(out_l);
    free(raw);
}

int main(void)
{
    test_dcomp_d2d_live_and_stateblock();
    test_user32_props();
    test_mf_asf_lock();
    test_comctl32_wraps();
    test_rpcrt4_array_from_ndr();

    if (g_fails) {
        printf("TEST_H61_P1_PERF_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H61_P1_PERF_1440 OK\n");
    return 0;
}
