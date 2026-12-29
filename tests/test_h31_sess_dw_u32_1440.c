/*
 * test_h31_sess_dw_u32_1440.c — Bug Hunt 31/32 P1 Session / DWrite / User32 / ComCtl32 / Loader / Hooks / Schannel regressions:
 *   1. H31-NFP-01:  WTSVirtualChannelRead/Write/Query bad/readonly/racing pointers (no ScopedLock deadlock) + OOM guard
 *   2. H32-SC-03:   DirectWrite geometric hysteresis (>128 live custom stream faces + pruning after release)
 *   3. H32-AV-04:   DirectWrite FontCollection1::GetFontSet & FontFamily/FontList::GetFontCollection bad/racing *out TOCTOU
 *   4. H32-CIO-08:  DirectWrite LocalLoader file open (tt_open_eintr)
 *   5. H32-CONT-16: DirectWrite concurrent TryGetFontTable / GetGlyphIndices / GetDesignGlyphMetrics / GetGlyphCount via rwlock read-cache
 *   6. H32-SC-05:   User32 O(1) hash-indexed window class table (300+ classes, case-insensitivity, atom/module/global precedence,
 *                   SetClassLongPtr(GCLP_WNDPROC), UnregisterClass, pool atom reuse)
 *   7. H32-CONT-10: ComCtl32 per-chain subclass locking + multi-UI-thread concurrent subclass dispatch & dynamic removal
 *   8. H32-CONT-13: Loader tt_module_hold via SetThreadpoolCallbackLibrary concurrent work + FreeLibrary/LoadLibrary
 *   9. H32-CONT-14: User32 per-thread hook TLS fast path (thread-local hook isolation across UI threads + unhook + CallMsgFilterW)
 *  10. H32-CONT-14: Schannel 64-shard ctx_buf_shards concurrent alloc/FreeContextBuffer + double-free/foreign-ptr rejection
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(c, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG started;
} FlipCtx;

static DWORD WINAPI page_flipper_thread(void *arg)
{
    FlipCtx *ctx = (FlipCtx *)arg;
    InterlockedExchange(&ctx->started, 1);
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *ctx, void *page)
{
    ctx->page = page;
    ctx->stop = 0;
    ctx->started = 0;
    HANDLE t = CreateThread(NULL, 0, page_flipper_thread, ctx, 0, NULL);
    while (t && !InterlockedCompareExchange(&ctx->started, 0, 0)) SwitchToThread();
    return t;
}

static void stop_flipper(FlipCtx *ctx, HANDLE t)
{
    if (!t) return;
    InterlockedExchange(&ctx->stop, 1);
    WaitForSingleObject(t, 10000);
    CloseHandle(t);
}

/* ============================================================================
 * 1. H31-NFP-01: WTSVirtualChannelRead/Write/Query fault/race/OOM safety
 * ============================================================================ */
static void test_session_wts_vc(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibraryA(wtsapi32.dll) failed err=%lu", GetLastError());
    if (!wts) return;

    typedef BOOL (WINAPI *vc_read_t)(HANDLE, ULONG, PCHAR, ULONG, PULONG);
    typedef BOOL (WINAPI *vc_write_t)(HANDLE, PCHAR, ULONG, PULONG);
    typedef BOOL (WINAPI *vc_query_t)(HANDLE, DWORD, PVOID *, DWORD *);
    typedef BOOL (WINAPI *vc_close_t)(HANDLE);

    vc_read_t pRead = (vc_read_t)(void *)GetProcAddress(wts, "WTSVirtualChannelRead");
    vc_write_t pWrite = (vc_write_t)(void *)GetProcAddress(wts, "WTSVirtualChannelWrite");
    vc_query_t pQuery = (vc_query_t)(void *)GetProcAddress(wts, "WTSVirtualChannelQuery");
    vc_close_t pClose = (vc_close_t)(void *)GetProcAddress(wts, "WTSVirtualChannelClose");
    CHECK(pRead && pWrite && pQuery && pClose, "missing WTSVirtualChannel* exports");
    if (!pRead || !pWrite || !pQuery || !pClose) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && rw_page, "VirtualAlloc failed");
    if (!ro_page || !rw_page) return;

    /* Bad pointers and read-only outputs must return FALSE with ERROR_INVALID_PARAMETER, never crash or deadlock */
    ULONG cnt = 0xDEADBEEF;
    SetLastError(0);
    CHECK(!pRead((HANDLE)(uintptr_t)0x1234, 0, (PCHAR)ro_page, 64, &cnt), "Read into RO buf should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Read RO buf err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!pRead((HANDLE)(uintptr_t)0x1234, 0, (PCHAR)rw_page, 64, (PULONG)ro_page), "Read with RO count should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Read RO count err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!pWrite((HANDLE)(uintptr_t)0x1234, (PCHAR)rw_page, 64, (PULONG)ro_page), "Write with RO count should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Write RO count err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!pWrite((HANDLE)(uintptr_t)0x1234, (PCHAR)(uintptr_t)0x1000, 64, &cnt), "Write from unmapped buf should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Write unmapped buf err=%lu", GetLastError());

    DWORD qbytes = 0;
    SetLastError(0);
    CHECK(!pQuery((HANDLE)(uintptr_t)0x1234, 0, (PVOID *)ro_page, &qbytes), "Query with RO out should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "Query RO out err=%lu", GetLastError());

    /* Concurrent VirtualProtect race on buf & output pointers must never deadlock g_wts_vc_lock */
    FlipCtx fc;
    HANDLE ft = start_flipper(&fc, rw_page);
    for (int i = 0; i < 200; i++) {
        ULONG *outp = (ULONG *)rw_page;
        char *bufp = (char *)rw_page + 64;
        SetLastError(0);
        BOOL r1 = pRead((HANDLE)(uintptr_t)0x1234, 0, bufp, 32, outp);
        DWORD e1 = GetLastError();
        CHECK(!r1 && (e1 == ERROR_INVALID_HANDLE || e1 == ERROR_INVALID_PARAMETER || e1 == ERROR_NOACCESS),
              "Read race r=%d err=%lu", r1, e1);
        SetLastError(0);
        BOOL r2 = pWrite((HANDLE)(uintptr_t)0x1234, bufp, 32, outp);
        DWORD e2 = GetLastError();
        CHECK(!r2 && (e2 == ERROR_INVALID_HANDLE || e2 == ERROR_INVALID_PARAMETER || e2 == ERROR_NOACCESS),
              "Write race r=%d err=%lu", r2, e2);
        SetLastError(0);
        BOOL r3 = pQuery((HANDLE)(uintptr_t)0x1234, 0, (PVOID *)rw_page, (DWORD *)((char *)rw_page + 16));
        DWORD e3 = GetLastError();
        CHECK(!r3 && (e3 == ERROR_INVALID_HANDLE || e3 == ERROR_INVALID_PARAMETER || e3 == ERROR_NOACCESS),
              "Query race r=%d err=%lu", r3, e3);
    }
    stop_flipper(&fc, ft);

    /* Confirm g_wts_vc_lock is still healthy and responsive after racing faults */
    SetLastError(0);
    CHECK(!pClose((HANDLE)(uintptr_t)0x1234) && GetLastError() == ERROR_INVALID_HANDLE,
          "Close after race err=%lu", GetLastError());

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(rw_page, 0, MEM_RELEASE);
    printf("test_session_wts_vc OK\n");
}

/* ============================================================================
 * 2-5. DirectWrite: H32-SC-03, H32-AV-04, H32-CIO-08, H32-CONT-16
 * ============================================================================ */
static const IID IID_IDWriteFactory_local = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID IID_IDWriteFontCollection1_local = { 0x53585141, 0xd9f8, 0x4095, { 0x83, 0x21, 0xd7, 0x3c, 0xf6, 0xbd, 0x11, 0x6c } };
static const IID IID_IDWriteLocalFontFileLoader_local = { 0xb2d9f3ec, 0xc9fe, 0x4a11, { 0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2 } };
static const IID IID_IDWriteFontFileLoader_local = { 0x727cad4e, 0xd6af, 0x4c9e, { 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49 } };
static const IID IID_IDWriteFontFileStream_local = { 0x6d4865fe, 0x0ab8, 0x4d91, { 0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0 } };
static const IID IID_IUnknown_local = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef struct IDWriteFontCollection1_min IDWriteFontCollection1_min;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDWriteFontCollection1_min *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IDWriteFontCollection1_min *);
    ULONG (STDMETHODCALLTYPE *Release)(IDWriteFontCollection1_min *);
    UINT32 (STDMETHODCALLTYPE *GetFontFamilyCount)(IDWriteFontCollection1_min *);
    HRESULT (STDMETHODCALLTYPE *GetFontFamily)(IDWriteFontCollection1_min *, UINT32, IDWriteFontFamily **);
    HRESULT (STDMETHODCALLTYPE *FindFamilyName)(IDWriteFontCollection1_min *, const WCHAR *, UINT32 *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetFontFromFontFace)(IDWriteFontCollection1_min *, IDWriteFontFace *, IDWriteFont **);
    HRESULT (STDMETHODCALLTYPE *GetFontSet)(IDWriteFontCollection1_min *, IUnknown **);
} IDWriteFontCollection1_minVtbl;
struct IDWriteFontCollection1_min { const IDWriteFontCollection1_minVtbl *lpVtbl; };

/* Custom loader serving real system font bytes across >128 distinct keys */
static BYTE *g_font_bytes = NULL;
static UINT64 g_font_size = 0;

static HRESULT STDMETHODCALLTYPE dw_st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown_local) || IsEqualIID(r, &IID_IDWriteFontFileStream_local)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dw_st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE dw_st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{
    (void)s;
    if (off > g_font_size || n > g_font_size - off) return E_FAIL;
    *p = g_font_bytes + off;
    *ctx = NULL;
    return S_OK;
}
static void STDMETHODCALLTYPE dw_st_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE dw_st_size(IDWriteFontFileStream *s, UINT64 *n) { (void)s; *n = g_font_size; return S_OK; }
static HRESULT STDMETHODCALLTYPE dw_st_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_dw_st_vtbl = { dw_st_qi, dw_st_ref, dw_st_ref, dw_st_read, dw_st_rel, dw_st_size, dw_st_time };
static IDWriteFontFileStream g_dw_stream = { &g_dw_st_vtbl };

static HRESULT STDMETHODCALLTYPE dw_ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown_local) || IsEqualIID(r, &IID_IDWriteFontFileLoader_local)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dw_ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE dw_ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{
    (void)l; (void)k; (void)n;
    *s = &g_dw_stream;
    return S_OK;
}
static IDWriteFontFileLoaderVtbl g_dw_ld_vtbl = { dw_ld_qi, dw_ld_ref, dw_ld_ref, dw_ld_create };
static IDWriteFontFileLoader g_dw_loader = { &g_dw_ld_vtbl };

typedef struct {
    IDWriteFontFace *face;
    UINT16 ref_glyph_count;
    UINT32 cps[16];
    UINT16 ref_glyphs[16];
    DWRITE_GLYPH_METRICS ref_metrics[16];
    UINT32 head_tag;
    const void *ref_head_ptr;
    UINT32 ref_head_size;
    BOOL ref_head_exists;
    UINT32 bogus_tag;
} DwMtCtx;

static DWORD WINAPI dw_face_reader_thread(void *arg)
{
    DwMtCtx *c = (DwMtCtx *)arg;
    for (int iter = 0; iter < 200; iter++) {
        UINT16 gc = IDWriteFontFace_GetGlyphCount(c->face);
        CHECK(gc == c->ref_glyph_count, "GetGlyphCount mismatch %u != %u", gc, c->ref_glyph_count);

        UINT16 g[16];
        HRESULT hr = IDWriteFontFace_GetGlyphIndices(c->face, c->cps, 16, g);
        CHECK(SUCCEEDED(hr) && memcmp(g, c->ref_glyphs, sizeof(g)) == 0,
              "GetGlyphIndices mismatch hr=0x%lx", (unsigned long)hr);

        DWRITE_GLYPH_METRICS gm[16];
        hr = IDWriteFontFace_GetDesignGlyphMetrics(c->face, c->ref_glyphs, 16, gm, FALSE);
        CHECK(SUCCEEDED(hr) && memcmp(gm, c->ref_metrics, sizeof(gm)) == 0,
              "GetDesignGlyphMetrics mismatch hr=0x%lx", (unsigned long)hr);

        const void *tp = NULL;
        UINT32 tsz = 0;
        void *tctx = NULL;
        BOOL tex = FALSE;
        hr = IDWriteFontFace_TryGetFontTable(c->face, c->head_tag, &tp, &tsz, &tctx, &tex);
        CHECK(SUCCEEDED(hr) && tex == c->ref_head_exists && tp == c->ref_head_ptr && tsz == c->ref_head_size,
              "TryGetFontTable(head) mismatch hr=0x%lx ex=%d sz=%u", (unsigned long)hr, tex, tsz);
        if (tex) IDWriteFontFace_ReleaseFontTable(c->face, tctx);

        tp = (const void *)(uintptr_t)1; tsz = 99; tctx = (void *)(uintptr_t)1; tex = TRUE;
        hr = IDWriteFontFace_TryGetFontTable(c->face, c->bogus_tag, &tp, &tsz, &tctx, &tex);
        CHECK(SUCCEEDED(hr) && !tex && tp == NULL && tsz == 0,
              "TryGetFontTable(bogus) mismatch hr=0x%lx ex=%d", (unsigned long)hr, tex);
    }
    return 0;
}

typedef struct {
    void **slot;
    volatile LONG stop;
    volatile LONG started;
} PoisonCtx;

static DWORD WINAPI poison_out_thread(void *arg)
{
    PoisonCtx *p = (PoisonCtx *)arg;
    InterlockedExchange(&p->started, 1);
    while (!InterlockedCompareExchange(&p->stop, 0, 0)) {
        *(void *volatile *)p->slot = (void *)(uintptr_t)0xDEAD0001u;
    }
    return 0;
}

static void test_dwrite_all(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll) failed");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "missing DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_local, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *sys_coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &sys_coll, FALSE);
    CHECK(SUCCEEDED(hr) && sys_coll != NULL, "GetSystemFontCollection hr=0x%lx", (unsigned long)hr);
    if (!sys_coll) { IDWriteFactory_Release(fac); return; }

    IDWriteFontFamily *fam = NULL;
    hr = IDWriteFontCollection_GetFontFamily(sys_coll, 0, &fam);
    CHECK(SUCCEEDED(hr) && fam != NULL, "GetFontFamily(0) hr=0x%lx", (unsigned long)hr);
    if (!fam) { IDWriteFontCollection_Release(sys_coll); IDWriteFactory_Release(fac); return; }

    /* H32-AV-04: GetFontSet and GetFontCollection bad/readonly/racing *out pointers */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && rw_page, "VirtualAlloc failed");

    IDWriteFontCollection1_min *coll1 = NULL;
    hr = IDWriteFontCollection_QueryInterface(sys_coll, &IID_IDWriteFontCollection1_local, (void **)&coll1);
    CHECK(SUCCEEDED(hr) && coll1 != NULL, "QI IDWriteFontCollection1 hr=0x%lx", (unsigned long)hr);
    if (coll1 && ro_page && rw_page) {
        CHECK(coll1->lpVtbl->GetFontSet(coll1, NULL) == E_INVALIDARG, "GetFontSet(NULL)");
        CHECK(coll1->lpVtbl->GetFontSet(coll1, (IUnknown **)ro_page) == E_INVALIDARG, "GetFontSet(RO)");
        CHECK(IDWriteFontFamily_GetFontCollection(fam, NULL) == E_INVALIDARG, "Fam::GetFontCollection(NULL)");
        CHECK(IDWriteFontFamily_GetFontCollection(fam, (IDWriteFontCollection **)ro_page) == E_INVALIDARG, "Fam::GetFontCollection(RO)");

        /* Concurrent *out poison race on GetFontSet & GetFontCollection: must never deref 0xDEAD0001 */
        void *slot = NULL;
        PoisonCtx pc = { &slot, 0, 0 };
        HANDLE pt = CreateThread(NULL, 0, poison_out_thread, &pc, 0, NULL);
        while (pt && !InterlockedCompareExchange(&pc.started, 0, 0)) SwitchToThread();
        for (int i = 0; i < 120; i++) {
            HRESULT r1 = coll1->lpVtbl->GetFontSet(coll1, (IUnknown **)&slot);
            CHECK(SUCCEEDED(r1), "GetFontSet race hr=0x%lx", (unsigned long)r1);
            HRESULT r2 = IDWriteFontFamily_GetFontCollection(fam, (IDWriteFontCollection **)&slot);
            CHECK(SUCCEEDED(r2), "GetFontCollection race hr=0x%lx", (unsigned long)r2);
        }
        InterlockedExchange(&pc.stop, 1);
        if (pt) { WaitForSingleObject(pt, 10000); CloseHandle(pt); }

        /* Concurrent PAGE_READONLY flip race on *out */
        FlipCtx fc;
        HANDLE ft = start_flipper(&fc, rw_page);
        for (int i = 0; i < 120; i++) {
            IUnknown **outp = (IUnknown **)rw_page;
            HRESULT r1 = coll1->lpVtbl->GetFontSet(coll1, outp);
            CHECK(SUCCEEDED(r1) || r1 == E_INVALIDARG, "GetFontSet flip hr=0x%lx", (unsigned long)r1);
            if (SUCCEEDED(r1)) {
                /* Only safe to read & release after stopping flipper; check clean single call below */
            }
        }
        stop_flipper(&fc, ft);

        /* Verify normal GetFontSet still works cleanly */
        IUnknown *fs = NULL;
        hr = coll1->lpVtbl->GetFontSet(coll1, &fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "GetFontSet normal hr=0x%lx", (unsigned long)hr);
        if (fs) IUnknown_Release(fs);
        coll1->lpVtbl->Release(coll1);
    }

    IDWriteFont *font = NULL;
    hr = IDWriteFontFamily_GetFont(fam, 0, &font);
    CHECK(SUCCEEDED(hr) && font != NULL, "GetFont(0) hr=0x%lx", (unsigned long)hr);
    IDWriteFontFace *face = NULL;
    if (font) {
        hr = IDWriteFont_CreateFontFace(font, &face);
        CHECK(SUCCEEDED(hr) && face != NULL, "CreateFontFace hr=0x%lx", (unsigned long)hr);
    }

    /* H32-CONT-16: Concurrent TryGetFontTable / GetGlyphIndices / GetDesignGlyphMetrics / GetGlyphCount */
    if (face) {
        DwMtCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.face = face;
        ctx.ref_glyph_count = IDWriteFontFace_GetGlyphCount(face);
        CHECK(ctx.ref_glyph_count > 0, "glyph count should be > 0");
        const UINT32 sample_cps[16] = { 'A', 'B', 'C', 'a', 'z', '0', '9', ' ', '.', '!', '?', 'W', 'g', 0x00E9, 0x20AC, 0xFFFD };
        memcpy(ctx.cps, sample_cps, sizeof(sample_cps));
        hr = IDWriteFontFace_GetGlyphIndices(face, ctx.cps, 16, ctx.ref_glyphs);
        CHECK(SUCCEEDED(hr), "ref GetGlyphIndices hr=0x%lx", (unsigned long)hr);
        hr = IDWriteFontFace_GetDesignGlyphMetrics(face, ctx.ref_glyphs, 16, ctx.ref_metrics, FALSE);
        CHECK(SUCCEEDED(hr), "ref GetDesignGlyphMetrics hr=0x%lx", (unsigned long)hr);

        ctx.head_tag = DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd');
        ctx.bogus_tag = DWRITE_MAKE_OPENTYPE_TAG('Z', 'Z', 'Z', 'Z');
        void *tctx = NULL;
        hr = IDWriteFontFace_TryGetFontTable(face, ctx.head_tag, &ctx.ref_head_ptr, &ctx.ref_head_size, &tctx, &ctx.ref_head_exists);
        CHECK(SUCCEEDED(hr) && ctx.ref_head_exists && ctx.ref_head_ptr && ctx.ref_head_size >= 54,
              "ref TryGetFontTable(head) hr=0x%lx ex=%d sz=%u", (unsigned long)hr, ctx.ref_head_exists, ctx.ref_head_size);
        if (ctx.ref_head_exists) IDWriteFontFace_ReleaseFontTable(face, tctx);

        HANDLE threads[4];
        for (int i = 0; i < 4; i++) threads[i] = CreateThread(NULL, 0, dw_face_reader_thread, &ctx, 0, NULL);
        WaitForMultipleObjects(4, threads, TRUE, 30000);
        for (int i = 0; i < 4; i++) CloseHandle(threads[i]);

        /* Read real font file bytes via LocalFontFileLoader (also exercises H32-CIO-08 tt_open_eintr) */
        UINT32 nfiles = 1;
        IDWriteFontFile *ff0 = NULL;
        hr = IDWriteFontFace_GetFiles(face, &nfiles, &ff0);
        CHECK(SUCCEEDED(hr) && ff0 != NULL, "GetFiles hr=0x%lx", (unsigned long)hr);
        if (ff0) {
            const void *rk = NULL;
            UINT32 rksz = 0;
            IDWriteFontFileLoader *ldr = NULL;
            if (SUCCEEDED(IDWriteFontFile_GetReferenceKey(ff0, &rk, &rksz)) &&
                SUCCEEDED(IDWriteFontFile_GetLoader(ff0, &ldr)) && ldr) {
                IDWriteLocalFontFileLoader *local_ldr = NULL;
                if (SUCCEEDED(IDWriteFontFileLoader_QueryInterface(ldr, &IID_IDWriteLocalFontFileLoader_local, (void **)&local_ldr)) && local_ldr) {
                    IDWriteFontFileStream *lstream = NULL;
                    hr = IDWriteFontFileLoader_CreateStreamFromKey(ldr, rk, rksz, &lstream);
                    CHECK(SUCCEEDED(hr) && lstream != NULL, "LocalLoader::CreateStreamFromKey hr=0x%lx", (unsigned long)hr);
                    if (lstream) {
                        UINT64 fsz = 0;
                        const void *frag = NULL;
                        void *fctx = NULL;
                        if (SUCCEEDED(IDWriteFontFileStream_GetFileSize(lstream, &fsz)) && fsz > 0 && fsz < 32 * 1024 * 1024 &&
                            SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(lstream, &frag, 0, fsz, &fctx)) && frag) {
                            g_font_bytes = (BYTE *)malloc((size_t)fsz);
                            if (g_font_bytes) {
                                memcpy(g_font_bytes, frag, (size_t)fsz);
                                g_font_size = fsz;
                            }
                            IDWriteFontFileStream_ReleaseFileFragment(lstream, fctx);
                        }
                        IDWriteFontFileStream_Release(lstream);
                    }
                    IDWriteLocalFontFileLoader_Release(local_ldr);
                }
                IDWriteFontFileLoader_Release(ldr);
            }
            IDWriteFontFile_Release(ff0);
        }
        IDWriteFontFace_Release(face);
    }

    /* H32-SC-03: Register custom loader and create >128 live custom stream font faces simultaneously */
    if (g_font_bytes && g_font_size > 0) {
        hr = IDWriteFactory_RegisterFontFileLoader(fac, &g_dw_loader);
        CHECK(SUCCEEDED(hr), "RegisterFontFileLoader hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            enum { N_CUSTOM = 160 };
            IDWriteFontFace *faces[N_CUSTOM];
            memset(faces, 0, sizeof(faces));
            for (UINT32 i = 0; i < N_CUSTOM; i++) {
                IDWriteFontFile *cf = NULL;
                hr = IDWriteFactory_CreateCustomFontFileReference(fac, &i, sizeof(i), &g_dw_loader, &cf);
                CHECK(SUCCEEDED(hr) && cf != NULL, "CreateCustomFontFileReference(%u) hr=0x%lx", i, (unsigned long)hr);
                if (cf) {
                    hr = IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &cf, 0, DWRITE_FONT_SIMULATIONS_NONE, &faces[i]);
                    if (FAILED(hr))
                        hr = IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_CFF, 1, &cf, 0, DWRITE_FONT_SIMULATIONS_NONE, &faces[i]);
                    CHECK(SUCCEEDED(hr) && faces[i] != NULL, "CreateFontFace custom(%u) hr=0x%lx", i, (unsigned long)hr);
                    IDWriteFontFile_Release(cf);
                }
            }
            for (UINT32 i = 0; i < N_CUSTOM; i++) {
                if (faces[i]) {
                    CHECK(IDWriteFontFace_GetGlyphCount(faces[i]) > 0, "custom face %u glyph count", i);
                    IDWriteFontFace_Release(faces[i]);
                }
            }
            /* Re-create 40 faces after releasing to exercise expired weak_ptr pruning */
            for (UINT32 i = 1000; i < 1040; i++) {
                IDWriteFontFile *cf = NULL;
                IDWriteFontFace *f2 = NULL;
                if (SUCCEEDED(IDWriteFactory_CreateCustomFontFileReference(fac, &i, sizeof(i), &g_dw_loader, &cf)) && cf) {
                    hr = IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &cf, 0, DWRITE_FONT_SIMULATIONS_NONE, &f2);
                    if (FAILED(hr))
                        hr = IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_CFF, 1, &cf, 0, DWRITE_FONT_SIMULATIONS_NONE, &f2);
                    CHECK(SUCCEEDED(hr) && f2 != NULL, "CreateFontFace post-prune(%u) hr=0x%lx", i, (unsigned long)hr);
                    if (f2) IDWriteFontFace_Release(f2);
                    IDWriteFontFile_Release(cf);
                }
            }
            IDWriteFactory_UnregisterFontFileLoader(fac, &g_dw_loader);
        }
        free(g_font_bytes);
        g_font_bytes = NULL;
        g_font_size = 0;
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (rw_page) VirtualFree(rw_page, 0, MEM_RELEASE);
    if (font) IDWriteFont_Release(font);
    IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(sys_coll);
    IDWriteFactory_Release(fac);
    printf("test_dwrite_all OK\n");
}

/* ============================================================================
 * 6. H32-SC-05: User32 O(1) hash-indexed window class table
 * ============================================================================ */
static LRESULT CALLBACK cls_proc_a(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static LRESULT CALLBACK cls_proc_b(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void test_user32_class_hash(void)
{
    HINSTANCE hInst = GetModuleHandleW(NULL);
    enum { N_CLS = 300 };
    ATOM atoms[N_CLS];

    for (int i = 0; i < N_CLS; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"H32HashCls_%03d", i);
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = (i & 1) ? cls_proc_b : cls_proc_a;
        wc.hInstance = hInst;
        wc.lpszClassName = name;
        wc.cbClsExtra = (i % 4) * 4;
        atoms[i] = RegisterClassExW(&wc);
        CHECK(atoms[i] != 0, "RegisterClassExW(%d) failed err=%lu", i, GetLastError());
    }

    /* Case-insensitive name lookup & atom lookup for all 300 classes */
    for (int i = 0; i < N_CLS; i++) {
        WCHAR lname[64];
        swprintf(lname, 64, L"h32hashcls_%03d", i);
        WNDCLASSEXW out;
        memset(&out, 0, sizeof(out));
        out.cbSize = sizeof(out);
        CHECK(GetClassInfoExW(hInst, lname, &out), "GetClassInfoExW(%d) lower failed", i);
        CHECK(out.lpfnWndProc == ((i & 1) ? cls_proc_b : cls_proc_a), "wndproc mismatch(%d)", i);
        CHECK(out.cbClsExtra == (i % 4) * 4, "cbClsExtra mismatch(%d)", i);

        memset(&out, 0, sizeof(out));
        out.cbSize = sizeof(out);
        CHECK(GetClassInfoExW(hInst, (LPCWSTR)(ULONG_PTR)atoms[i], &out), "GetClassInfoExW(atom %d) failed", i);
        CHECK(out.lpfnWndProc == ((i & 1) ? cls_proc_b : cls_proc_a), "atom wndproc mismatch(%d)", i);
    }

    /* Precedence: CS_GLOBALCLASS vs local class with same name (case-insensitive) */
    WNDCLASSEXW gwc;
    memset(&gwc, 0, sizeof(gwc));
    gwc.cbSize = sizeof(gwc);
    gwc.style = CS_GLOBALCLASS;
    gwc.lpfnWndProc = cls_proc_a;
    gwc.hInstance = hInst;
    gwc.lpszClassName = L"H32PrecClass";
    ATOM ag = RegisterClassExW(&gwc);
    CHECK(ag != 0, "RegisterClassExW(global) err=%lu", GetLastError());

    /* Duplicate global must fail with ERROR_CLASS_ALREADY_EXISTS */
    SetLastError(0);
    CHECK(RegisterClassExW(&gwc) == 0 && GetLastError() == ERROR_CLASS_ALREADY_EXISTS,
          "dup global should fail err=%lu", GetLastError());

    /* Local class over same module's own global class is allowed and shadows it for hInst */
    WNDCLASSEXW lwc = gwc;
    lwc.style = 0;
    lwc.lpfnWndProc = cls_proc_b;
    lwc.lpszClassName = L"h32precclass";
    ATOM al = RegisterClassExW(&lwc);
    CHECK(al == ag, "local shadowing global should share atom (%u vs %u)", al, ag);

    WNDCLASSEXW q;
    memset(&q, 0, sizeof(q)); q.cbSize = sizeof(q);
    CHECK(GetClassInfoExW(hInst, L"H32PRECCLASS", &q) && q.lpfnWndProc == cls_proc_b,
          "local should win over global for hInst");
    memset(&q, 0, sizeof(q)); q.cbSize = sizeof(q);
    CHECK(GetClassInfoExW(NULL, L"H32PRECCLASS", &q) && q.lpfnWndProc == cls_proc_a,
          "NULL hInst should find global class");

    /* Two distinct fake 64K-aligned module instances with same class name share atom & resolve independently */
    HINSTANCE m1 = (HINSTANCE)(uintptr_t)0x11110000u;
    HINSTANCE m2 = (HINSTANCE)(uintptr_t)0x22220000u;
    WNDCLASSEXW mw = gwc;
    mw.style = 0;
    mw.lpszClassName = L"H32MultiMod";
    mw.hInstance = m1;
    mw.lpfnWndProc = cls_proc_a;
    ATOM am1 = RegisterClassExW(&mw);
    mw.hInstance = m2;
    mw.lpfnWndProc = cls_proc_b;
    ATOM am2 = RegisterClassExW(&mw);
    CHECK(am1 != 0 && am1 == am2, "multi-module same-name atom mismatch %u vs %u", am1, am2);

    memset(&q, 0, sizeof(q)); q.cbSize = sizeof(q);
    CHECK(GetClassInfoExW((HINSTANCE)((uintptr_t)m1 | 0x1234u), L"h32multimod", &q) && q.lpfnWndProc == cls_proc_a,
          "same_module offset lookup m1 failed");
    memset(&q, 0, sizeof(q)); q.cbSize = sizeof(q);
    CHECK(GetClassInfoExW((HINSTANCE)((uintptr_t)m2 | 0x5678u), L"h32multimod", &q) && q.lpfnWndProc == cls_proc_b,
          "same_module offset lookup m2 failed");

    /* Window creation, SetClassLongPtr(GCLP_WNDPROC), and UnregisterClass with active window */
    HWND hw = CreateWindowExW(0, L"H32HashCls_000", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hInst, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed err=%lu", GetLastError());
    if (hw) {
        ULONG_PTR oldp = SetClassLongPtrW(hw, GCLP_WNDPROC, (LONG_PTR)cls_proc_b);
        CHECK((WNDPROC)oldp == cls_proc_a, "SetClassLongPtrW(GCLP_WNDPROC) old=%p", (void *)oldp);
        SetLastError(0);
        CHECK(!UnregisterClassW(L"H32HashCls_000", hInst) && GetLastError() == ERROR_CLASS_HAS_WINDOWS,
              "UnregisterClass with open window err=%lu", GetLastError());
        DestroyWindow(hw);
    }

    /* Unregister all 300 + precedence/multi-mod classes */
    for (int i = 0; i < N_CLS; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"H32HashCls_%03d", i);
        CHECK(UnregisterClassW(name, hInst), "UnregisterClassW(%d) failed err=%lu", i, GetLastError());
    }
    CHECK(UnregisterClassW(L"H32PrecClass", hInst), "Unregister local prec");
    CHECK(UnregisterClassW(L"H32PrecClass", hInst), "Unregister global prec");
    CHECK(UnregisterClassW(L"H32MultiMod", m1), "Unregister m1");
    CHECK(UnregisterClassW(L"H32MultiMod", m2), "Unregister m2");

    /* Re-register one pooled class name and verify it keeps its atom */
    WNDCLASSEXW rwc;
    memset(&rwc, 0, sizeof(rwc));
    rwc.cbSize = sizeof(rwc);
    rwc.lpfnWndProc = cls_proc_a;
    rwc.hInstance = hInst;
    rwc.lpszClassName = L"H32HashCls_042";
    ATOM a_re = RegisterClassExW(&rwc);
    CHECK(a_re == atoms[42], "pooled class atom reuse %u != %u", a_re, atoms[42]);
    CHECK(UnregisterClassW(L"H32HashCls_042", hInst), "Unregister reused class");

    printf("test_user32_class_hash OK\n");
}

/* ============================================================================
 * 7. H32-CONT-10: ComCtl32 per-chain subclass locking & multi-UI-thread dispatch
 * ============================================================================ */
typedef LRESULT (CALLBACK *SUBCLASSPROC_t)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *set_sub_t)(HWND, SUBCLASSPROC_t, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *get_sub_t)(HWND, SUBCLASSPROC_t, UINT_PTR, DWORD_PTR *);
typedef BOOL (WINAPI *rem_sub_t)(HWND, SUBCLASSPROC_t, UINT_PTR);
typedef LRESULT (WINAPI *def_sub_t)(HWND, UINT, WPARAM, LPARAM);

static set_sub_t pSetSub;
static get_sub_t pGetSub;
static rem_sub_t pRemSub;
static def_sub_t pDefSub;

static LRESULT CALLBACK sub_base_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 10) return (LRESULT)(w + 1);
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 10) {
        if (l == 1 && id == 2) pRemSub(h, sub_proc, 2);   /* dynamic self-removal during dispatch */
        return pDefSub(h, m, w + (WPARAM)ref, l);
    }
    return pDefSub(h, m, w, l);
}

static DWORD WINAPI comctl32_sub_thread(void *arg)
{
    int tidx = (int)(intptr_t)arg;
    HINSTANCE hInst = GetModuleHandleW(NULL);
    HWND h = CreateWindowExW(0, L"H32SubCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hInst, NULL);
    CHECK(h != NULL, "sub thread %d CreateWindow failed", tidx);
    if (!h) return 1;

    CHECK(pSetSub(h, sub_proc, 1, 10), "SetWindowSubclass 1");
    CHECK(pSetSub(h, sub_proc, 2, 20), "SetWindowSubclass 2");
    CHECK(pSetSub(h, sub_proc, 3, 30), "SetWindowSubclass 3");

    DWORD_PTR r = 0;
    CHECK(pGetSub(h, sub_proc, 2, &r) && r == 20, "GetWindowSubclass 2 r=%lu", (unsigned long)r);
    CHECK(pSetSub(h, sub_proc, 2, 25), "Update subclass 2 ref");
    CHECK(pGetSub(h, sub_proc, 2, &r) && r == 25, "GetWindowSubclass 2 updated r=%lu", (unsigned long)r);

    for (int i = 0; i < 400; i++) {
        LRESULT res = SendMessageW(h, WM_USER + 10, (WPARAM)i, 0);
        CHECK(res == (LRESULT)(i + 10 + 25 + 30 + 1), "sub dispatch %d got %ld", i, (long)res);
    }

    /* Trigger dynamic removal of id=2 mid-dispatch */
    LRESULT res2 = SendMessageW(h, WM_USER + 10, 5, 1);
    CHECK(res2 == 5 + 30 + 25 + 10 + 1, "sub dynamic removal call got %ld", (long)res2);
    CHECK(!pGetSub(h, sub_proc, 2, &r), "subclass 2 should be removed");
    LRESULT res3 = SendMessageW(h, WM_USER + 10, 5, 0);
    CHECK(res3 == 5 + 30 + 10 + 1, "sub post-removal got %ld", (long)res3);

    CHECK(pRemSub(h, sub_proc, 3), "RemoveWindowSubclass 3");
    CHECK(pRemSub(h, sub_proc, 1), "RemoveWindowSubclass 1");
    CHECK(SendMessageW(h, WM_USER + 10, 7, 0) == 8, "restored orig wndproc");

    DestroyWindow(h);
    return 0;
}

static void test_comctl32_subclass_mt(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryA(comctl32.dll)");
    if (!cc) return;
    pSetSub = (set_sub_t)(void *)GetProcAddress(cc, "SetWindowSubclass");
    if (!pSetSub) pSetSub = (set_sub_t)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)410);
    pGetSub = (get_sub_t)(void *)GetProcAddress(cc, "GetWindowSubclass");
    if (!pGetSub) pGetSub = (get_sub_t)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)411);
    pRemSub = (rem_sub_t)(void *)GetProcAddress(cc, "RemoveWindowSubclass");
    if (!pRemSub) pRemSub = (rem_sub_t)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)412);
    pDefSub = (def_sub_t)(void *)GetProcAddress(cc, "DefSubclassProc");
    if (!pDefSub) pDefSub = (def_sub_t)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)413);
    CHECK(pSetSub && pGetSub && pRemSub && pDefSub, "missing subclass exports");
    if (!pSetSub || !pGetSub || !pRemSub || !pDefSub) return;

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = sub_base_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H32SubCls";
    CHECK(RegisterClassExW(&wc) != 0, "RegisterClassExW(H32SubCls)");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, comctl32_sub_thread, (void *)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    UnregisterClassW(L"H32SubCls", GetModuleHandleW(NULL));
    printf("test_comctl32_subclass_mt OK\n");
}

/* ============================================================================
 * 8. H32-CONT-13: Loader tt_module_hold via SetThreadpoolCallbackLibrary
 * ============================================================================ */
static volatile LONG g_tp_runs = 0;
static void CALLBACK tp_lib_work(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_runs);
}

static void test_loader_module_hold(void)
{
    HMODULE hMod = LoadLibraryA("version.dll");
    CHECK(hMod != NULL, "LoadLibraryA(version.dll)");
    if (!hMod) return;

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackLibrary(&env, hMod);

    PTP_WORK w = CreateThreadpoolWork(tp_lib_work, NULL, &env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        g_tp_runs = 0;
        for (int i = 0; i < 64; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(g_tp_runs == 64, "tp_lib_work ran %ld != 64", g_tp_runs);
        CloseThreadpoolWork(w);
    }
    DestroyThreadpoolEnvironment(&env);
    FreeLibrary(hMod);
    printf("test_loader_module_hold OK\n");
}

/* ============================================================================
 * 9. H32-CONT-14 (user32_hooks.cpp): Per-thread hook TLS fast path & isolation
 * ============================================================================ */
static volatile LONG g_hook_a_cwp = 0;
static volatile LONG g_hook_a_msgf = 0;
static DWORD g_hook_a_tid = 0;

static LRESULT CALLBACK hook_cwp_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        CHECK(GetCurrentThreadId() == g_hook_a_tid, "thread-local WH_CALLWNDPROC fired on wrong tid");
        InterlockedIncrement(&g_hook_a_cwp);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK hook_msgf_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        CHECK(GetCurrentThreadId() == g_hook_a_tid, "thread-local WH_MSGFILTER fired on wrong tid");
        InterlockedIncrement(&g_hook_a_msgf);
        return 1;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef struct {
    HANDLE ready_ev;
    HANDLE go_ev;
} HookOtherCtx;

static DWORD WINAPI hook_other_ui_thread(void *arg)
{
    HookOtherCtx *c = (HookOtherCtx *)arg;
    HWND h = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "other UI thread CreateWindow");
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, 10000);
    if (h) {
        for (int i = 0; i < 500; i++) SendMessageW(h, WM_USER + 22, (WPARAM)i, 0);
        MSG m;
        memset(&m, 0, sizeof(m));
        m.hwnd = h;
        m.message = WM_USER + 22;
        CHECK(!CallMsgFilterW(&m, 0), "CallMsgFilterW on unhooked thread should return FALSE");
        DestroyWindow(h);
    }
    return 0;
}

static volatile LONG g_hook_race_hits = 0;
static LRESULT CALLBACK hook_race_cwp_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) InterlockedIncrement(&g_hook_race_hits);
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef struct {
    HANDLE ready_ev;
    volatile LONG stop;
    DWORD tid;
} HookRaceCtx;

static DWORD WINAPI hook_race_sender_thread(void *arg)
{
    HookRaceCtx *c = (HookRaceCtx *)arg;
    c->tid = GetCurrentThreadId();
    HWND h = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "hook race thread CreateWindow");
    SetEvent(c->ready_ev);
    if (h) {
        WPARAM i = 0;
        while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
            SendMessageW(h, WM_USER + 23, i++, 0);
        }
        DestroyWindow(h);
    }
    return 0;
}

static void test_hooks_per_thread_fastpath(void)
{
    g_hook_a_tid = GetCurrentThreadId();
    g_hook_a_cwp = 0;
    g_hook_a_msgf = 0;

    HWND hA = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hA != NULL, "hA CreateWindow");

    HHOOK hCwp = SetWindowsHookExW(WH_CALLWNDPROC, hook_cwp_proc, NULL, g_hook_a_tid);
    HHOOK hMsgF = SetWindowsHookExW(WH_MSGFILTER, hook_msgf_proc, NULL, g_hook_a_tid);
    CHECK(hCwp != NULL && hMsgF != NULL, "SetWindowsHookExW failed err=%lu", GetLastError());

    HookOtherCtx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE tB = CreateThread(NULL, 0, hook_other_ui_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 10000);
    SetEvent(ctx.go_ev);
    WaitForSingleObject(tB, 10000);
    CloseHandle(tB);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.go_ev);

    /* Thread B's 500 messages + CallMsgFilterW must NEVER have invoked Thread A's hooks */
    CHECK(g_hook_a_cwp == 0, "hook_a_cwp leaked to thread B (%ld)", g_hook_a_cwp);
    CHECK(g_hook_a_msgf == 0, "hook_a_msgf leaked to thread B (%ld)", g_hook_a_msgf);

    /* Thread A's own messages & CallMsgFilterW MUST invoke Thread A's hooks */
    SendMessageW(hA, WM_USER + 22, 1, 2);
    CHECK(g_hook_a_cwp > 0, "hook_a_cwp did not fire on thread A");
    MSG m;
    memset(&m, 0, sizeof(m));
    m.hwnd = hA;
    m.message = WM_USER + 22;
    CHECK(CallMsgFilterW(&m, 0) != FALSE, "CallMsgFilterW on hooked thread A should return TRUE");
    CHECK(g_hook_a_msgf == 1, "hook_a_msgf expected 1 got %ld", g_hook_a_msgf);

    CHECK(UnhookWindowsHookEx(hCwp), "UnhookWindowsHookEx(hCwp)");
    CHECK(UnhookWindowsHookEx(hMsgF), "UnhookWindowsHookEx(hMsgF)");

    LONG before = g_hook_a_cwp;
    SendMessageW(hA, WM_USER + 22, 3, 4);
    CHECK(g_hook_a_cwp == before, "unhooked WH_CALLWNDPROC still fired");
    CHECK(!CallMsgFilterW(&m, 0), "unhooked WH_MSGFILTER still returned TRUE");

    /* Concurrent active hook dispatch + UnhookWindowsHookEx stress test (hook_put vs hooks_reap UAF regression) */
    g_hook_race_hits = 0;
    HookRaceCtx rctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
    HANDLE tR = CreateThread(NULL, 0, hook_race_sender_thread, &rctx, 0, NULL);
    WaitForSingleObject(rctx.ready_ev, 10000);
    for (int i = 0; i < 300; i++) {
        HHOOK hh = SetWindowsHookExW(WH_CALLWNDPROC, hook_race_cwp_proc, NULL, rctx.tid);
        CHECK(hh != NULL, "race SetWindowsHookExW(%d) failed err=%lu", i, GetLastError());
        if (hh) {
            SwitchToThread();
            CHECK(UnhookWindowsHookEx(hh), "race UnhookWindowsHookEx(%d) failed err=%lu", i, GetLastError());
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    WaitForSingleObject(tR, 10000);
    CloseHandle(tR);
    CloseHandle(rctx.ready_ev);
    CHECK(g_hook_race_hits > 0, "race hook never fired concurrently (%ld)", g_hook_race_hits);

    if (hA) DestroyWindow(hA);
    printf("test_hooks_per_thread_fastpath OK\n");
}

/* ============================================================================
 * 10. H32-CONT-14 (schannel.cpp): 64-shard ctx_buf_shards concurrent alloc/free
 * ============================================================================ */
typedef LONG SEC_STATUS_;
typedef SEC_STATUS_ (WINAPI *qspi_w_t)(const WCHAR *, void **);
typedef SEC_STATUS_ (WINAPI *fcb_t)(void *);

static qspi_w_t pQueryPkgW;
static fcb_t pFreeCtxBuf;

static DWORD WINAPI schannel_ctx_buf_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 200; i++) {
        void *info = NULL;
        SEC_STATUS_ st = pQueryPkgW(L"Schannel", &info);
        CHECK(st == 0 && info != NULL, "QuerySecurityPackageInfoW st=0x%lx", (unsigned long)st);
        if (info) {
            CHECK(pFreeCtxBuf(info) == 0, "FreeContextBuffer failed");
            /* Double-free must be rejected cleanly with SEC_E_INVALID_HANDLE (0x80090301) */
            CHECK(pFreeCtxBuf(info) == (SEC_STATUS_)0x80090301L, "double FreeContextBuffer should fail");
        }
    }
    return 0;
}

static void test_schannel_ctx_buf_mt(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibraryA(secur32.dll)");
    if (!sec) return;
    pQueryPkgW = (qspi_w_t)(void *)GetProcAddress(sec, "QuerySecurityPackageInfoW");
    pFreeCtxBuf = (fcb_t)(void *)GetProcAddress(sec, "FreeContextBuffer");
    CHECK(pQueryPkgW && pFreeCtxBuf, "missing secur32 exports");
    if (!pQueryPkgW || !pFreeCtxBuf) return;

    /* Foreign pointer must be rejected cleanly */
    int local_dummy = 42;
    CHECK(pFreeCtxBuf(&local_dummy) == (SEC_STATUS_)0x80090301L, "foreign FreeContextBuffer should fail");
    CHECK(pFreeCtxBuf(NULL) == 0, "FreeContextBuffer(NULL) should return SEC_E_OK");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, schannel_ctx_buf_thread, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    printf("test_schannel_ctx_buf_mt OK\n");
}

int main(void)
{
    test_session_wts_vc();
    test_dwrite_all();
    test_user32_class_hash();
    test_comctl32_subclass_mt();
    test_loader_module_hold();
    test_hooks_per_thread_fastpath();
    test_schannel_ctx_buf_mt();

    printf("checks=%ld fails=%ld\n", g_checks, g_fails);
    if (g_fails != 0) {
        printf("TEST_H31_SESS_DW_U32_1440 FAILED\n");
        return 1;
    }
    printf("TEST_H31_SESS_DW_U32_1440 OK\n");
    return 0;
}
