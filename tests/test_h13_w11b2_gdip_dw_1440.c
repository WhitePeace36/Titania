/*
 * Hunt-13 Wave 11B-2 regression tests (H13V-5, H13V-6, H13V-12, H13V-15, H13V-21, H13V-24, H13V-27):
 *   - H13V-5:  GdipDeletePrivateFontCollection concurrent/duplicate/bogus UAF, GdipPrivateAddMemoryFont &
 *              GdipGetFontCollectionFamilyList unprobed buffers
 *   - H13V-6:  GdipSaveImageToStream multi-frame IStream AddRef/Write SEH unwind refcount & leak, unprobed clsid
 *   - H13V-12: DirectWrite FontSet read_props cap/probe, Builder CreateFontSet/AddFontFile/COM unwind,
 *              dwrite_run_advances designUnitsPerEm==0 & COM unwind, FontFallback MapCharacters probes & unwind
 *   - H13V-15: SetColorAdjustment off-lock snapshot, EnumObjects & EnumICMProfilesW/A callable + AppCall
 *   - H13V-21: ID2D1Geometry xf/out pointer probes, ID2D1StrokeStyle::GetDashes probe
 *   - H13V-24: GdipCreateBitmapFromDirectDrawSurface Lock/Unlock SEH unwind & bad lpSurface
 *   - H13V-27: GdipCreatePathGradient(FromPath) sanity (nothrow OOM path)
 */
#define COBJMACROS
#define CINTERFACE
#include <initguid.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <d2d1_1.h>
#include <dwrite_3.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

#define EXC_TEST 0xE0001440u

static jmp_buf g_jmp;
static volatile LONG g_veh_armed;
static volatile LONG g_veh_hits;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *e)
{
    if (g_veh_armed && e->ExceptionRecord->ExceptionCode == EXC_TEST) {
        InterlockedIncrement(&g_veh_hits);
        g_veh_armed = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess;
static void *g_readonly;
static void *g_rwdata;

/* ================================================================== H13V-5: gdiplus_text */

typedef int GpStatus;
typedef struct GdiplusStartupInput_ {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;

typedef GpStatus (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void     (WINAPI *pGdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *pGdipNewInstalledFontCollection)(void **);
typedef GpStatus (WINAPI *pGdipNewPrivateFontCollection)(void **);
typedef GpStatus (WINAPI *pGdipDeletePrivateFontCollection)(void **);
typedef GpStatus (WINAPI *pGdipPrivateAddMemoryFont)(void *, const void *, INT);
typedef GpStatus (WINAPI *pGdipGetFontCollectionFamilyList)(void *, INT, void **, INT *);

typedef struct {
    pGdipDeletePrivateFontCollection del;
    HANDLE go;
    void *col;
    volatile GpStatus st;
} PfcRaceArg;

static DWORD WINAPI pfc_race_thread(LPVOID param)
{
    PfcRaceArg *a = (PfcRaceArg *)param;
    void *local = a->col;
    WaitForSingleObject(a->go, INFINITE);
    a->st = a->del(&local);
    return 0;
}

static void test_h13v5_gdiplus_text(HMODULE gp)
{
    pGdipNewInstalledFontCollection pNewInst = (pGdipNewInstalledFontCollection)(void *)GetProcAddress(gp, "GdipNewInstalledFontCollection");
    pGdipNewPrivateFontCollection pNewPriv = (pGdipNewPrivateFontCollection)(void *)GetProcAddress(gp, "GdipNewPrivateFontCollection");
    pGdipDeletePrivateFontCollection pDelPriv = (pGdipDeletePrivateFontCollection)(void *)GetProcAddress(gp, "GdipDeletePrivateFontCollection");
    pGdipPrivateAddMemoryFont pAddMem = (pGdipPrivateAddMemoryFont)(void *)GetProcAddress(gp, "GdipPrivateAddMemoryFont");
    pGdipGetFontCollectionFamilyList pGetList = (pGdipGetFontCollectionFamilyList)(void *)GetProcAddress(gp, "GdipGetFontCollectionFamilyList");
    CHECK(pNewInst && pNewPriv && pDelPriv && pAddMem && pGetList, "h13v5 exports");
    if (!pNewInst || !pNewPriv || !pDelPriv || !pAddMem || !pGetList) return;

    void *inst = NULL;
    CHECK(pNewInst(&inst) == 0 && inst != NULL, "NewInstalledFontCollection");
    CHECK(pNewInst((void **)g_readonly) == 2, "NewInstalledFontCollection readonly");

    /* Duplicate delete with saved pointer copy + bogus pointer + installed pointer */
    void *pfc = NULL;
    CHECK(pNewPriv(&pfc) == 0 && pfc != NULL, "NewPrivateFontCollection");
    void *saved = pfc;
    CHECK(pDelPriv(&pfc) == 0 && pfc == NULL, "DeletePrivateFontCollection first");
    CHECK(pDelPriv(&saved) == 2, "DeletePrivateFontCollection duplicate must fail safely");

    void *bogus = g_noaccess;
    CHECK(pDelPriv(&bogus) == 2, "DeletePrivateFontCollection bogus ptr");
    void *inst_copy = inst;
    CHECK(pDelPriv(&inst_copy) == 2, "DeletePrivateFontCollection installed ptr");

    /* Concurrent delete race: exactly one wins */
    for (int iter = 0; iter < 24; iter++) {
        void *c = NULL;
        CHECK(pNewPriv(&c) == 0 && c != NULL, "race NewPrivateFontCollection %d", iter);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        PfcRaceArg a1 = { pDelPriv, ev, c, -1 }, a2 = { pDelPriv, ev, c, -1 };
        HANDLE t1 = CreateThread(NULL, 0, pfc_race_thread, &a1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, pfc_race_thread, &a2, 0, NULL);
        SetEvent(ev);
        WaitForSingleObject(t1, INFINITE);
        WaitForSingleObject(t2, INFINITE);
        CloseHandle(t1);
        CloseHandle(t2);
        CloseHandle(ev);
        int ok_cnt = (a1.st == 0) + (a2.st == 0);
        int inv_cnt = (a1.st == 2) + (a2.st == 2);
        CHECK(ok_cnt == 1 && inv_cnt == 1, "race iter %d: st=(%d,%d)", iter, a1.st, a2.st);
    }

    /* Unprobed mem in GdipPrivateAddMemoryFont & unwritable list/found in GdipGetFontCollectionFamilyList */
    void *pfc2 = NULL;
    CHECK(pNewPriv(&pfc2) == 0 && pfc2 != NULL, "NewPrivateFontCollection2");
    CHECK(pAddMem(pfc2, g_noaccess, 64) == 2, "AddMemoryFont noaccess");
    INT found = -1;
    void *fams[4] = { 0 };
    CHECK(pGetList(inst, 4, (void **)g_readonly, &found) == 2, "GetFamilyList inst readonly list");
    CHECK(pGetList(inst, 4, fams, (INT *)g_readonly) == 2, "GetFamilyList inst readonly found");
    CHECK(pGetList(pfc2, 1, (void **)g_readonly, &found) == 2, "GetFamilyList priv readonly list");
    CHECK(pGetList(pfc2, 1, fams, (INT *)g_readonly) == 2, "GetFamilyList priv readonly found");
    CHECK(pDelPriv(&pfc2) == 0, "DelPriv2");
}

/* ================================================================== H13V-6: gdiplus encode */

typedef struct {
    IStream iface;
    LONG refs;
    int addref_calls;
    int fail_on_addref;
    int fail_on_write;
    BYTE buf[65536];
    ULONG pos, size;
} TestStream;

static HRESULT STDMETHODCALLTYPE ts_qi(IStream *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ts_addref(IStream *iface)
{
    TestStream *s = (TestStream *)iface;
    s->addref_calls++;
    if (s->fail_on_addref && s->addref_calls == s->fail_on_addref) {
        RaiseException(EXC_TEST, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE ts_release(IStream *iface)
{
    TestStream *s = (TestStream *)iface;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE ts_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestStream *s = (TestStream *)iface;
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) { memcpy(pv, s->buf + s->pos, n); s->pos += n; }
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TestStream *s = (TestStream *)iface;
    if (s->fail_on_write) RaiseException(EXC_TEST, 0, 0, NULL);
    if (s->pos + cb > sizeof(s->buf)) return STG_E_MEDIUMFULL;
    memcpy(s->buf + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->size) s->size = s->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_seek(IStream *iface, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    TestStream *s = (TestStream *)iface;
    LONGLONG np = 0;
    if (dwOrigin == STREAM_SEEK_SET) np = dlibMove.QuadPart;
    else if (dwOrigin == STREAM_SEEK_CUR) np = (LONGLONG)s->pos + dlibMove.QuadPart;
    else if (dwOrigin == STREAM_SEEK_END) np = (LONGLONG)s->size + dlibMove.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(s->buf)) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (plibNewPosition) plibNewPosition->QuadPart = s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_setsize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_copyto(IStream *i, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_stat(IStream *i, STATSTG *st, DWORD f)
{
    TestStream *s = (TestStream *)i;
    (void)f;
    if (st) { memset(st, 0, sizeof(*st)); st->type = STGTY_STREAM; st->cbSize.QuadPart = s->size; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_clone(IStream *i, IStream **pp) { (void)i; *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

typedef GpStatus (WINAPI *pGdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
typedef GpStatus (WINAPI *pGdipDisposeImage)(void *);
typedef GpStatus (WINAPI *pGdipSaveImageToStream)(void *, IStream *, const GUID *, const void *);
typedef GpStatus (WINAPI *pGdipSaveImageToFile)(void *, const WCHAR *, const GUID *, const void *);

typedef struct {
    GUID Guid;
    ULONG NumberOfValues;
    ULONG Type;
    void *Value;
} EncParam_;
typedef struct {
    UINT Count;
    EncParam_ Parameter[1];
} EncParams_;

static const GUID CLSID_TIFF_ENC = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID CLSID_PNG_ENC  = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID GUID_SaveFlag  = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };

static void test_h13v6_gdiplus_encode(HMODULE gp)
{
    pGdipCreateBitmapFromScan0 pCreateBmp = (pGdipCreateBitmapFromScan0)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pGdipDisposeImage pDispose = (pGdipDisposeImage)(void *)GetProcAddress(gp, "GdipDisposeImage");
    pGdipSaveImageToStream pSaveStream = (pGdipSaveImageToStream)(void *)GetProcAddress(gp, "GdipSaveImageToStream");
    pGdipSaveImageToFile pSaveFile = (pGdipSaveImageToFile)(void *)GetProcAddress(gp, "GdipSaveImageToFile");
    CHECK(pCreateBmp && pDispose && pSaveStream && pSaveFile, "h13v6 exports");
    if (!pCreateBmp || !pDispose || !pSaveStream || !pSaveFile) return;

    DWORD pixels[4] = { 0xff112233, 0xff445566, 0xff778899, 0xffaabbcc };
    void *bmp = NULL;
    CHECK(pCreateBmp(2, 2, 8, 0x26200A /* 32bppARGB */, (BYTE *)pixels, &bmp) == 0 && bmp, "CreateBitmapFromScan0");

    /* 1. Unprobed clsid */
    TestStream s0 = { { &g_ts_vtbl }, 1, 0, 0, 0, { 0 }, 0, 0 };
    CHECK(pSaveStream(bmp, &s0.iface, (const GUID *)g_noaccess, NULL) == 2, "SaveImageToStream bad clsid");
    CHECK(pSaveFile(bmp, L"h13v6_bad_clsid.png", (const GUID *)g_noaccess, NULL) == 2, "SaveImageToFile bad clsid");

    /* 2. Multi-frame TIFF: first see how many AddRef calls happen on normal save */
    ULONG flag_val = 18; /* EncoderValueMultiFrame */
    EncParams_ ep = { 1, { { GUID_SaveFlag, 1, 4, &flag_val } } };
    TestStream s_probe = { { &g_ts_vtbl }, 1, 0, 0, 0, { 0 }, 0, 0 };
    CHECK(pSaveStream(bmp, &s_probe.iface, &CLSID_TIFF_ENC, &ep) == 0, "multiframe probe save");
    int target_addref = s_probe.addref_calls;
    CHECK(target_addref >= 2, "multiframe addref count %d", target_addref);
    pDispose(bmp);
    CHECK(s_probe.refs == 1, "multiframe probe dispose refs=%ld", s_probe.refs);

    /* Now raise SEH on that exact final AddRef (the b->enc_stream AddRef in encode()) */
    bmp = NULL;
    CHECK(pCreateBmp(2, 2, 8, 0x26200A, (BYTE *)pixels, &bmp) == 0 && bmp, "CreateBitmapFromScan0 2");
    TestStream s1 = { { &g_ts_vtbl }, 1, 0, target_addref, 0, { 0 }, 0, 0 };
    LONG before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        pSaveStream(bmp, &s1.iface, &CLSID_TIFF_ENC, &ep);
        g_veh_armed = 0;
        CHECK(0, "multiframe AddRef SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "multiframe AddRef SEH hit");
    CHECK(s1.refs == 1, "multiframe AddRef SEH unwind refs=%ld (must be 1, e released)", s1.refs);
    pDispose(bmp);
    CHECK(s1.refs == 1, "multiframe AddRef SEH post-dispose refs=%ld (no underflow!)", s1.refs);

    /* 3. Single-frame PNG: Write() raises SEH -> encoder/frame/bag must release stream */
    bmp = NULL;
    CHECK(pCreateBmp(2, 2, 8, 0x26200A, (BYTE *)pixels, &bmp) == 0 && bmp, "CreateBitmapFromScan0 3");
    TestStream s2 = { { &g_ts_vtbl }, 1, 0, 0, 1, { 0 }, 0, 0 };
    before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        pSaveStream(bmp, &s2.iface, &CLSID_PNG_ENC, NULL);
        g_veh_armed = 0;
        CHECK(0, "PNG Write SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "PNG Write SEH hit");
    CHECK(s2.refs == 1, "PNG Write SEH unwind refs=%ld (encoder/frame/bag must not leak)", s2.refs);
    pDispose(bmp);
}

/* ================================================================== H13V-12: DirectWrite */

typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

/* Custom IDWriteFontFace1 returning designUnitsPerEm = 0, optionally raising SEH, or returning bogus QI ptr */
typedef struct {
    IDWriteFontFace1 iface;
    LONG refs;
    int raise_adv;
    int bogus_qi;
} MockFontFace1;

static HRESULT STDMETHODCALLTYPE mff1_qi(IDWriteFontFace1 *i, REFIID riid, void **out)
{
    MockFontFace1 *self = (MockFontFace1 *)i;
    if (self->bogus_qi && IsEqualIID(riid, &IID_IDWriteFontFace1)) {
        *out = g_noaccess;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontFace) || IsEqualIID(riid, &IID_IDWriteFontFace1)) {
        IDWriteFontFace1_AddRef(i);
        *out = i;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mff1_addref(IDWriteFontFace1 *i) { return (ULONG)InterlockedIncrement(&((MockFontFace1 *)i)->refs); }
static ULONG STDMETHODCALLTYPE mff1_release(IDWriteFontFace1 *i) { return (ULONG)InterlockedDecrement(&((MockFontFace1 *)i)->refs); }
static DWRITE_FONT_FACE_TYPE STDMETHODCALLTYPE mff1_gettype(IDWriteFontFace1 *i) { (void)i; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static HRESULT STDMETHODCALLTYPE mff1_getfiles(IDWriteFontFace1 *i, UINT32 *n, IDWriteFontFile **f) { (void)i; (void)n; (void)f; return E_NOTIMPL; }
static UINT32 STDMETHODCALLTYPE mff1_getidx(IDWriteFontFace1 *i) { (void)i; return 0; }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE mff1_getsims(IDWriteFontFace1 *i) { (void)i; return DWRITE_FONT_SIMULATIONS_NONE; }
static WINBOOL STDMETHODCALLTYPE mff1_issym(IDWriteFontFace1 *i) { (void)i; return FALSE; }
static void STDMETHODCALLTYPE mff1_getmetrics0(IDWriteFontFace1 *i, DWRITE_FONT_METRICS *m) { (void)i; if (m) memset(m, 0, sizeof(*m)); }
static UINT16 STDMETHODCALLTYPE mff1_getgcnt(IDWriteFontFace1 *i) { (void)i; return 10; }
static HRESULT STDMETHODCALLTYPE mff1_getdgm(IDWriteFontFace1 *i, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, WINBOOL s) { (void)i; (void)g; (void)n; (void)m; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_getgi(IDWriteFontFace1 *i, const UINT32 *cp, UINT32 n, UINT16 *g) { (void)i; (void)cp; for (UINT32 k = 0; k < n; k++) g[k] = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mff1_trytbl(IDWriteFontFace1 *i, UINT32 t, const void **d, UINT32 *s, void **c, WINBOOL *e) { (void)i; (void)t; (void)d; (void)s; (void)c; if (e) *e = FALSE; return S_OK; }
static void STDMETHODCALLTYPE mff1_reltbl(IDWriteFontFace1 *i, void *c) { (void)i; (void)c; }
static HRESULT STDMETHODCALLTYPE mff1_outline(IDWriteFontFace1 *i, FLOAT em, const UINT16 *g, const FLOAT *a, const DWRITE_GLYPH_OFFSET *o, UINT32 n, WINBOOL s, WINBOOL r, IDWriteGeometrySink *k) { (void)i; (void)em; (void)g; (void)a; (void)o; (void)n; (void)s; (void)r; (void)k; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_recmode0(IDWriteFontFace1 *i, FLOAT em, FLOAT ppd, DWRITE_MEASURING_MODE m, IDWriteRenderingParams *p, DWRITE_RENDERING_MODE *r) { (void)i; (void)em; (void)ppd; (void)m; (void)p; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_gdim0(IDWriteFontFace1 *i, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, DWRITE_FONT_METRICS *m) { (void)i; (void)em; (void)ppd; (void)t; (void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_gdigm(IDWriteFontFace1 *i, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, WINBOOL n, const UINT16 *g, UINT32 c, DWRITE_GLYPH_METRICS *m, WINBOOL s) { (void)i; (void)em; (void)ppd; (void)t; (void)n; (void)g; (void)c; (void)m; (void)s; return E_NOTIMPL; }
static void STDMETHODCALLTYPE mff1_getmetrics1(IDWriteFontFace1 *i, DWRITE_FONT_METRICS1 *m)
{
    (void)i;
    /* Intentionally leave designUnitsPerEm == 0 */
    if (m) memset(m, 0, sizeof(*m));
}
static HRESULT STDMETHODCALLTYPE mff1_gdim1(IDWriteFontFace1 *i, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, DWRITE_FONT_METRICS1 *m) { (void)i; (void)em; (void)ppd; (void)t; (void)m; return E_NOTIMPL; }
static void STDMETHODCALLTYPE mff1_caret(IDWriteFontFace1 *i, DWRITE_CARET_METRICS *m) { (void)i; (void)m; }
static HRESULT STDMETHODCALLTYPE mff1_urange(IDWriteFontFace1 *i, UINT32 m, DWRITE_UNICODE_RANGE *r, UINT32 *c) { (void)i; (void)m; (void)r; (void)c; return E_NOTIMPL; }
static WINBOOL STDMETHODCALLTYPE mff1_mono(IDWriteFontFace1 *i) { (void)i; return FALSE; }
static HRESULT STDMETHODCALLTYPE mff1_getdga(IDWriteFontFace1 *i, UINT32 n, const UINT16 *g, INT32 *adv, WINBOOL s)
{
    MockFontFace1 *self = (MockFontFace1 *)i;
    (void)g; (void)s;
    if (self->raise_adv) RaiseException(EXC_TEST, 0, 0, NULL);
    for (UINT32 k = 0; k < n; k++) adv[k] = 500;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mff1_getgdiga(IDWriteFontFace1 *i, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, WINBOOL nat, WINBOOL s, UINT32 n, const UINT16 *g, INT32 *adv) { (void)i; (void)em; (void)ppd; (void)t; (void)nat; (void)s; (void)n; (void)g; (void)adv; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_kern(IDWriteFontFace1 *i, UINT32 n, const UINT16 *g, INT32 *a) { (void)i; (void)n; (void)g; (void)a; return E_NOTIMPL; }
static WINBOOL STDMETHODCALLTYPE mff1_haskern(IDWriteFontFace1 *i) { (void)i; return FALSE; }
static HRESULT STDMETHODCALLTYPE mff1_recmode1(IDWriteFontFace1 *i, FLOAT em, FLOAT dx, FLOAT dy, const DWRITE_MATRIX *t, WINBOOL s, DWRITE_OUTLINE_THRESHOLD th, DWRITE_MEASURING_MODE m, DWRITE_RENDERING_MODE *r) { (void)i; (void)em; (void)dx; (void)dy; (void)t; (void)s; (void)th; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mff1_vert(IDWriteFontFace1 *i, UINT32 n, const UINT16 *a, UINT16 *b) { (void)i; (void)n; (void)a; (void)b; return E_NOTIMPL; }
static WINBOOL STDMETHODCALLTYPE mff1_hasvert(IDWriteFontFace1 *i) { (void)i; return FALSE; }

static IDWriteFontFace1Vtbl g_mff1_vtbl = {
    mff1_qi, mff1_addref, mff1_release,
    mff1_gettype, mff1_getfiles, mff1_getidx, mff1_getsims, mff1_issym, mff1_getmetrics0,
    mff1_getgcnt, mff1_getdgm, mff1_getgi, mff1_trytbl, mff1_reltbl, mff1_outline,
    mff1_recmode0, mff1_gdim0, mff1_gdigm,
    mff1_getmetrics1, mff1_gdim1, mff1_caret, mff1_urange, mff1_mono, mff1_getdga,
    mff1_getgdiga, mff1_kern, mff1_haskern, mff1_recmode1, mff1_vert, mff1_hasvert
};

/* Custom IDWriteFontFileLoader / IDWriteFontFile / IDWriteFontFaceReference / IDWriteFontSet for H13V-12 review regression tests */
typedef struct {
    IDWriteFontFileLoader iface;
    LONG refs;
    int raise_create;
} MockLoader;

static HRESULT STDMETHODCALLTYPE mldr_qi(IDWriteFontFileLoader *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mldr_ar(IDWriteFontFileLoader *i) { return (ULONG)InterlockedIncrement(&((MockLoader *)i)->refs); }
static ULONG STDMETHODCALLTYPE mldr_rl(IDWriteFontFileLoader *i) { return (ULONG)InterlockedDecrement(&((MockLoader *)i)->refs); }
static HRESULT STDMETHODCALLTYPE mldr_cs(IDWriteFontFileLoader *i, const void *k, UINT32 s, IDWriteFontFileStream **out)
{
    MockLoader *self = (MockLoader *)i;
    (void)k; (void)s; *out = NULL;
    if (self->raise_create) RaiseException(EXC_TEST, 0, 0, NULL);
    return E_FAIL;
}
static IDWriteFontFileLoaderVtbl g_mldr_vtbl = { mldr_qi, mldr_ar, mldr_rl, mldr_cs };

typedef struct {
    IDWriteFontFile iface;
    LONG refs;
    MockLoader *loader;
    int bad_key;
} MockFontFile;

static HRESULT STDMETHODCALLTYPE mfile_qi(IDWriteFontFile *i, REFIID riid, void **out) { (void)i; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mfile_addref(IDWriteFontFile *i) { return (ULONG)InterlockedIncrement(&((MockFontFile *)i)->refs); }
static ULONG STDMETHODCALLTYPE mfile_release(IDWriteFontFile *i) { return (ULONG)InterlockedDecrement(&((MockFontFile *)i)->refs); }
static HRESULT STDMETHODCALLTYPE mfile_getkey(IDWriteFontFile *i, const void **k, UINT32 *s)
{
    MockFontFile *self = (MockFontFile *)i;
    if (self->bad_key) { *k = g_noaccess; *s = 32; return S_OK; }
    static const char key[] = "k";
    *k = key; *s = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfile_getldr(IDWriteFontFile *i, IDWriteFontFileLoader **l)
{
    MockFontFile *self = (MockFontFile *)i;
    if (!self->loader) { *l = NULL; return E_FAIL; }
    IDWriteFontFileLoader_AddRef(&self->loader->iface);
    *l = &self->loader->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfile_analyze(IDWriteFontFile *i, WINBOOL *sup, DWRITE_FONT_FILE_TYPE *ft, DWRITE_FONT_FACE_TYPE *fct, UINT32 *nf)
{
    (void)i;
    *sup = TRUE;
    *ft = DWRITE_FONT_FILE_TYPE_TRUETYPE_COLLECTION;
    *fct = DWRITE_FONT_FACE_TYPE_TRUETYPE;
    *nf = 0xFFFFFFFFu;
    return S_OK;
}
static IDWriteFontFileVtbl g_mfile_vtbl = { mfile_qi, mfile_addref, mfile_release, mfile_getkey, mfile_getldr, mfile_analyze };

typedef struct {
    IDWriteFontFaceReference iface;
    LONG refs;
    MockFontFile *file;
    int raise_idx;
} MockFaceRef;

static HRESULT STDMETHODCALLTYPE mref_qi(IDWriteFontFaceReference *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mref_ar(IDWriteFontFaceReference *i) { return (ULONG)InterlockedIncrement(&((MockFaceRef *)i)->refs); }
static ULONG STDMETHODCALLTYPE mref_rl(IDWriteFontFaceReference *i) { return (ULONG)InterlockedDecrement(&((MockFaceRef *)i)->refs); }
static HRESULT STDMETHODCALLTYPE mref_cff(IDWriteFontFaceReference *i, IDWriteFontFace3 **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mref_cffs(IDWriteFontFaceReference *i, DWRITE_FONT_SIMULATIONS s, IDWriteFontFace3 **o) { (void)i; (void)s; *o = NULL; return E_NOTIMPL; }
static WINBOOL STDMETHODCALLTYPE mref_eq(IDWriteFontFaceReference *i, IDWriteFontFaceReference *o) { (void)i; (void)o; return FALSE; }
static UINT32 STDMETHODCALLTYPE mref_idx(IDWriteFontFaceReference *i)
{
    MockFaceRef *self = (MockFaceRef *)i;
    if (self->raise_idx) RaiseException(EXC_TEST, 0, 0, NULL);
    return 0;
}
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE mref_sims(IDWriteFontFaceReference *i) { (void)i; return DWRITE_FONT_SIMULATIONS_NONE; }
static HRESULT STDMETHODCALLTYPE mref_gfile(IDWriteFontFaceReference *i, IDWriteFontFile **o)
{
    MockFaceRef *self = (MockFaceRef *)i;
    if (!self->file) { *o = NULL; return E_FAIL; }
    IDWriteFontFile_AddRef(&self->file->iface);
    *o = &self->file->iface;
    return S_OK;
}
static UINT64 STDMETHODCALLTYPE mref_lfs(IDWriteFontFaceReference *i) { (void)i; return 0; }
static UINT64 STDMETHODCALLTYPE mref_fs(IDWriteFontFaceReference *i) { (void)i; return 0; }
static HRESULT STDMETHODCALLTYPE mref_ft(IDWriteFontFaceReference *i, FILETIME *t) { (void)i; (void)t; return E_NOTIMPL; }
static DWRITE_LOCALITY STDMETHODCALLTYPE mref_loc(IDWriteFontFaceReference *i) { (void)i; return DWRITE_LOCALITY_LOCAL; }
static HRESULT STDMETHODCALLTYPE mref_e1(IDWriteFontFaceReference *i) { (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE mref_e2(IDWriteFontFaceReference *i, const WCHAR *c, UINT32 n) { (void)i; (void)c; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE mref_e3(IDWriteFontFaceReference *i, const UINT16 *g, UINT32 n) { (void)i; (void)g; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE mref_e4(IDWriteFontFaceReference *i, UINT64 o, UINT64 s) { (void)i; (void)o; (void)s; return S_OK; }
static IDWriteFontFaceReferenceVtbl g_mref_vtbl = {
    mref_qi, mref_ar, mref_rl, mref_cff, mref_cffs, mref_eq, mref_idx, mref_sims,
    mref_gfile, mref_lfs, mref_fs, mref_ft, mref_loc, mref_e1, mref_e2, mref_e3, mref_e4
};

typedef struct {
    IDWriteFontSet iface;
    LONG refs;
    MockFaceRef *ref0;
    MockFaceRef *ref1;
} MockFontSet;

static HRESULT STDMETHODCALLTYPE mfs_qi(IDWriteFontSet *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mfs_ar(IDWriteFontSet *i) { return (ULONG)InterlockedIncrement(&((MockFontSet *)i)->refs); }
static ULONG STDMETHODCALLTYPE mfs_rl(IDWriteFontSet *i) { return (ULONG)InterlockedDecrement(&((MockFontSet *)i)->refs); }
static UINT32 STDMETHODCALLTYPE mfs_cnt(IDWriteFontSet *i) { (void)i; return 2; }
static HRESULT STDMETHODCALLTYPE mfs_getref(IDWriteFontSet *i, UINT32 idx, IDWriteFontFaceReference **o)
{
    MockFontSet *self = (MockFontSet *)i;
    MockFaceRef *r = idx == 0 ? self->ref0 : self->ref1;
    IDWriteFontFaceReference_AddRef(&r->iface);
    *o = &r->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfs_findref(IDWriteFontSet *i, IDWriteFontFaceReference *r, UINT32 *idx, WINBOOL *e) { (void)i; (void)r; (void)idx; (void)e; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_findface(IDWriteFontSet *i, IDWriteFontFace *f, UINT32 *idx, WINBOOL *e) { (void)i; (void)f; (void)idx; (void)e; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_gpv0(IDWriteFontSet *i, DWRITE_FONT_PROPERTY_ID id, IDWriteStringList **v) { (void)i; (void)id; *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_gpv1(IDWriteFontSet *i, DWRITE_FONT_PROPERTY_ID id, const WCHAR *l, IDWriteStringList **v) { (void)i; (void)id; (void)l; *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_gpv2(IDWriteFontSet *i, UINT32 idx, DWRITE_FONT_PROPERTY_ID id, WINBOOL *e, IDWriteLocalizedStrings **v) { (void)i; (void)idx; (void)id; *e = FALSE; *v = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mfs_goc(IDWriteFontSet *i, const DWRITE_FONT_PROPERTY *p, UINT32 *c) { (void)i; (void)p; *c = 0; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_gmf0(IDWriteFontSet *i, const WCHAR *f, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH s, DWRITE_FONT_STYLE sl, IDWriteFontSet **o) { (void)i; (void)f; (void)w; (void)s; (void)sl; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfs_gmf1(IDWriteFontSet *i, const DWRITE_FONT_PROPERTY *p, UINT32 n, IDWriteFontSet **o) { (void)i; (void)p; (void)n; *o = NULL; return E_NOTIMPL; }
static IDWriteFontSetVtbl g_mfs_vtbl = {
    mfs_qi, mfs_ar, mfs_rl, mfs_cnt, mfs_getref, mfs_findref, mfs_findface,
    mfs_gpv0, mfs_gpv1, mfs_gpv2, mfs_goc, mfs_gmf0, mfs_gmf1
};

/* Custom IDWriteTextAnalysisSource for FontFallback tests */
typedef struct {
    IDWriteTextAnalysisSource iface;
    LONG refs;
    int bad_locale;
    int raise_text;
} MockTextSrc;

static HRESULT STDMETHODCALLTYPE msrc_qi(IDWriteTextAnalysisSource *i, REFIID riid, void **out) { (void)i; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE msrc_addref(IDWriteTextAnalysisSource *i) { return (ULONG)InterlockedIncrement(&((MockTextSrc *)i)->refs); }
static ULONG STDMETHODCALLTYPE msrc_release(IDWriteTextAnalysisSource *i) { return (ULONG)InterlockedDecrement(&((MockTextSrc *)i)->refs); }
static HRESULT STDMETHODCALLTYPE msrc_text(IDWriteTextAnalysisSource *i, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    MockTextSrc *s = (MockTextSrc *)i;
    if (s->raise_text) RaiseException(EXC_TEST, 0, 0, NULL);
    static const WCHAR sample[] = L"ABC";
    if (pos >= 3) { *txt = NULL; *len = 0; return S_OK; }
    *txt = sample + pos;
    *len = 3 - pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_before(IDWriteTextAnalysisSource *i, UINT32 pos, const WCHAR **txt, UINT32 *len) { (void)i; (void)pos; *txt = NULL; *len = 0; return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE msrc_dir(IDWriteTextAnalysisSource *i) { (void)i; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE msrc_locale(IDWriteTextAnalysisSource *i, UINT32 pos, UINT32 *len, const WCHAR **loc)
{
    MockTextSrc *s = (MockTextSrc *)i;
    (void)pos;
    *len = 5;
    *loc = s->bad_locale ? (const WCHAR *)g_noaccess : L"en-us";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_num(IDWriteTextAnalysisSource *i, UINT32 pos, UINT32 *len, IDWriteNumberSubstitution **sub) { (void)i; (void)pos; *len = 0; *sub = NULL; return S_OK; }
static IDWriteTextAnalysisSourceVtbl g_msrc_vtbl = { msrc_qi, msrc_addref, msrc_release, msrc_text, msrc_before, msrc_dir, msrc_locale, msrc_num };

/* Custom IDWriteFontCollection / IDWriteFontFamily / IDWriteFont to verify MapCharacters SEH unwind releases COM refs */
typedef struct { IDWriteFont iface; LONG refs; MockFontFace1 *face; } MockFont;
typedef struct { IDWriteFontFamily iface; LONG refs; MockFont *font; } MockFamily;
typedef struct { IDWriteFontCollection iface; LONG refs; MockFamily *fam; } MockColl;

static HRESULT STDMETHODCALLTYPE mfont_qi(IDWriteFont *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mfont_ar(IDWriteFont *i) { return (ULONG)InterlockedIncrement(&((MockFont *)i)->refs); }
static ULONG STDMETHODCALLTYPE mfont_rl(IDWriteFont *i) { return (ULONG)InterlockedDecrement(&((MockFont *)i)->refs); }
static HRESULT STDMETHODCALLTYPE mfont_gff(IDWriteFont *i, IDWriteFontFamily **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static DWRITE_FONT_WEIGHT STDMETHODCALLTYPE mfont_gw(IDWriteFont *i) { (void)i; return DWRITE_FONT_WEIGHT_NORMAL; }
static DWRITE_FONT_STRETCH STDMETHODCALLTYPE mfont_gst(IDWriteFont *i) { (void)i; return DWRITE_FONT_STRETCH_NORMAL; }
static DWRITE_FONT_STYLE STDMETHODCALLTYPE mfont_gsl(IDWriteFont *i) { (void)i; return DWRITE_FONT_STYLE_NORMAL; }
static WINBOOL STDMETHODCALLTYPE mfont_sym(IDWriteFont *i) { (void)i; return FALSE; }
static HRESULT STDMETHODCALLTYPE mfont_fn(IDWriteFont *i, IDWriteLocalizedStrings **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfont_is(IDWriteFont *i, DWRITE_INFORMATIONAL_STRING_ID id, IDWriteLocalizedStrings **o, WINBOOL *e) { (void)i; (void)id; *o = NULL; *e = FALSE; return E_NOTIMPL; }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE mfont_sim(IDWriteFont *i) { (void)i; return DWRITE_FONT_SIMULATIONS_NONE; }
static void STDMETHODCALLTYPE mfont_met(IDWriteFont *i, DWRITE_FONT_METRICS *m) { (void)i; (void)m; }
static HRESULT STDMETHODCALLTYPE mfont_hc(IDWriteFont *i, UINT32 cp, WINBOOL *e) { (void)i; (void)cp; *e = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mfont_cff(IDWriteFont *i, IDWriteFontFace **o)
{
    MockFont *self = (MockFont *)i;
    IDWriteFontFace1_AddRef(&self->face->iface);
    *o = (IDWriteFontFace *)&self->face->iface;
    return S_OK;
}
static IDWriteFontVtbl g_mfont_vtbl = {
    mfont_qi, mfont_ar, mfont_rl, mfont_gff, mfont_gw, mfont_gst, mfont_gsl,
    mfont_sym, mfont_fn, mfont_is, mfont_sim, mfont_met, mfont_hc, mfont_cff
};

static HRESULT STDMETHODCALLTYPE mfam_qi(IDWriteFontFamily *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mfam_ar(IDWriteFontFamily *i) { return (ULONG)InterlockedIncrement(&((MockFamily *)i)->refs); }
static ULONG STDMETHODCALLTYPE mfam_rl(IDWriteFontFamily *i) { return (ULONG)InterlockedDecrement(&((MockFamily *)i)->refs); }
static HRESULT STDMETHODCALLTYPE mfam_gc(IDWriteFontFamily *i, IDWriteFontCollection **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static UINT32 STDMETHODCALLTYPE mfam_gfc(IDWriteFontFamily *i) { (void)i; return 1; }
static HRESULT STDMETHODCALLTYPE mfam_gf(IDWriteFontFamily *i, UINT32 idx, IDWriteFont **o) { (void)i; (void)idx; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfam_gfn(IDWriteFontFamily *i, IDWriteLocalizedStrings **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mfam_gfmf(IDWriteFontFamily *i, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH st, DWRITE_FONT_STYLE sl, IDWriteFont **o)
{
    MockFamily *self = (MockFamily *)i;
    (void)w; (void)st; (void)sl;
    IDWriteFont_AddRef(&self->font->iface);
    *o = &self->font->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfam_gmf(IDWriteFontFamily *i, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH st, DWRITE_FONT_STYLE sl, IDWriteFontList **o) { (void)i; (void)w; (void)st; (void)sl; *o = NULL; return E_NOTIMPL; }
static IDWriteFontFamilyVtbl g_mfam_vtbl = {
    mfam_qi, mfam_ar, mfam_rl, mfam_gc, mfam_gfc, mfam_gf, mfam_gfn, mfam_gfmf, mfam_gmf
};

static HRESULT STDMETHODCALLTYPE mcoll_qi(IDWriteFontCollection *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mcoll_ar(IDWriteFontCollection *i) { return (ULONG)InterlockedIncrement(&((MockColl *)i)->refs); }
static ULONG STDMETHODCALLTYPE mcoll_rl(IDWriteFontCollection *i) { return (ULONG)InterlockedDecrement(&((MockColl *)i)->refs); }
static UINT32 STDMETHODCALLTYPE mcoll_gffc(IDWriteFontCollection *i) { (void)i; return 1; }
static HRESULT STDMETHODCALLTYPE mcoll_gff(IDWriteFontCollection *i, UINT32 idx, IDWriteFontFamily **o)
{
    MockColl *self = (MockColl *)i;
    (void)idx;
    IDWriteFontFamily_AddRef(&self->fam->iface);
    *o = &self->fam->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mcoll_ffn(IDWriteFontCollection *i, const WCHAR *n, UINT32 *idx, WINBOOL *ex)
{
    (void)i; (void)n;
    *idx = 0; *ex = TRUE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mcoll_gfff(IDWriteFontCollection *i, IDWriteFontFace *f, IDWriteFont **o) { (void)i; (void)f; *o = NULL; return E_NOTIMPL; }
static IDWriteFontCollectionVtbl g_mcoll_vtbl = {
    mcoll_qi, mcoll_ar, mcoll_rl, mcoll_gffc, mcoll_gff, mcoll_ffn, mcoll_gfff
};

/* Minimal COM calls for IDWriteFontSet1 / IDWriteFontSetBuilder2 / IDWriteFactory4 / IDWriteFontFallback1 via raw vtable slots */
static void test_h13v12_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "load dwrite");
    if (!dw) return;
    pDWriteCreateFactory pCreate = (pDWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(SUCCEEDED(hr) && f3, "CreateFactory3 hr=%#lx", hr);
    if (FAILED(hr) || !f3) return;

    /* 1. FontSet read_props caps & probes */
    IDWriteFontSet *fs = NULL;
    CHECK(SUCCEEDED(IDWriteFactory3_GetSystemFontSet(f3, &fs)) && fs, "GetSystemFontSet");
    if (fs) {
        IDWriteFontSet *out_fs = NULL;
        UINT32 cnt = 0;
        CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(fs, (const DWRITE_FONT_PROPERTY *)g_noaccess, &cnt) == E_INVALIDARG, "GetPropertyOccurrenceCount bad prop");
        CHECK(IDWriteFontSet_GetMatchingFonts(fs, (const DWRITE_FONT_PROPERTY *)g_noaccess, 0xFFFFFFFFu, &out_fs) == E_INVALIDARG, "GetMatchingFonts huge count");

        DWRITE_FONT_PROPERTY bad_val_prop = { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, (const WCHAR *)g_noaccess, NULL };
        CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(fs, &bad_val_prop, &cnt) == E_INVALIDARG, "GetPropertyOccurrenceCount bad propertyValue");

        /* IDWriteFontSet1::GetFilteredFonts(props, num_properties, ...) = slot 17 */
        static const GUID IID_FS1 = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };
        void *fs1 = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)fs, &IID_FS1, &fs1)) && fs1, "QI FontSet1");
        if (fs1) {
            typedef HRESULT (WINAPI *fn_get_filtered_props)(void *, const DWRITE_FONT_PROPERTY *, UINT32, BOOL, void **);
            void **vt = *(void ***)fs1;
            void *sub = NULL;
            hr = ((fn_get_filtered_props)vt[17])(fs1, (const DWRITE_FONT_PROPERTY *)g_noaccess, 0xFFFFFFFFu, FALSE, &sub);
            CHECK(hr == E_INVALIDARG, "FontSet1::GetFilteredFonts huge count hr=%#lx", hr);
            hr = ((fn_get_filtered_props)vt[17])(fs1, &bad_val_prop, 1, FALSE, &sub);
            CHECK(hr == E_INVALIDARG, "FontSet1::GetFilteredFonts bad propertyValue hr=%#lx", hr);
            IUnknown_Release((IUnknown *)fs1);
        }

        /* Bogus external IDWriteFontFaceReference to FontFaceReference::Equals */
        if (IDWriteFontSet_GetFontCount(fs) > 0) {
            IDWriteFontFaceReference *ref = NULL;
            if (SUCCEEDED(IDWriteFontSet_GetFontFaceReference(fs, 0, &ref)) && ref) {
                CHECK(IDWriteFontFaceReference_Equals(ref, (IDWriteFontFaceReference *)g_noaccess) == FALSE, "FontFaceReference::Equals bad ptr");
                IDWriteFontFaceReference_Release(ref);
            }
        }
    }

    /* 2. FontSetBuilder2: CreateFontSet readonly, AddFontFile(path) noaccess, AddFontFile(custom_file) huge num_faces */
    IDWriteFontSetBuilder *b = NULL;
    CHECK(SUCCEEDED(IDWriteFactory3_CreateFontSetBuilder(f3, &b)) && b, "CreateFontSetBuilder");
    if (b) {
        CHECK(IDWriteFontSetBuilder_CreateFontSet(b, (IDWriteFontSet **)g_readonly) == E_INVALIDARG, "Builder CreateFontSet readonly");
        static const GUID IID_FSB2 = { 0xee5ba612, 0xb131, 0x463c, { 0x8f, 0x4f, 0x31, 0x89, 0xb9, 0x40, 0x1e, 0x45 } };
        void *b2 = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)b, &IID_FSB2, &b2)) && b2, "QI FontSetBuilder2");
        if (b2) {
            void **vt = *(void ***)b2;
            /* IDWriteFontSetBuilder: 0..2 IUnknown, 3 AddFontFaceRef(3), 4 AddFontFaceRef(1), 5 AddFontSet, 6 CreateFontSet
             * IDWriteFontSetBuilder1: 7 AddFontFile(IDWriteFontFile*)
             * IDWriteFontSetBuilder2: 8 AddFont, 9 AddFontFile(const WCHAR*) */
            typedef HRESULT (WINAPI *fn_add_file_obj)(void *, IDWriteFontFile *);
            typedef HRESULT (WINAPI *fn_add_file_path)(void *, const WCHAR *);
            MockFontFile mf = { { &g_mfile_vtbl }, 1, NULL, 0 };
            hr = ((fn_add_file_obj)vt[7])(b2, &mf.iface);
            CHECK(hr == E_OUTOFMEMORY, "Builder1::AddFontFile huge num_faces hr=%#lx", hr);
            hr = ((fn_add_file_path)vt[9])(b2, (const WCHAR *)g_noaccess);
            CHECK(hr == E_INVALIDARG, "Builder2::AddFontFile bad path hr=%#lx", hr);

            /* Review finding 2: AddFontFaceReference(3) & FindFontFaceReference & multi-item AddFontSet SEH unwind must release held file/ref */
            typedef HRESULT (WINAPI *fn_add_ref_props)(void *, IDWriteFontFaceReference *, const DWRITE_FONT_PROPERTY *, UINT32);
            MockFontFile mf_u = { { &g_mfile_vtbl }, 1, NULL, 0 };
            MockFaceRef mref_raise = { { &g_mref_vtbl }, 1, &mf_u, 1 };
            DWRITE_FONT_PROPERTY ok_prop = { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"400", NULL };
            LONG bh = g_veh_hits;
            if (!setjmp(g_jmp)) {
                g_veh_armed = 1;
                ((fn_add_ref_props)vt[3])(b2, &mref_raise.iface, &ok_prop, 1);
                g_veh_armed = 0;
                CHECK(0, "AddFontFaceReference SEH did not unwind");
            }
            CHECK(g_veh_hits == bh + 1 && mf_u.refs == 1, "AddFontFaceReference SEH unwind file refs=%ld", mf_u.refs);

            if (fs) {
                UINT32 fi = 0; WINBOOL fex = FALSE;
                bh = g_veh_hits;
                if (!setjmp(g_jmp)) {
                    g_veh_armed = 1;
                    IDWriteFontSet_FindFontFaceReference(fs, &mref_raise.iface, &fi, &fex);
                    g_veh_armed = 0;
                    CHECK(0, "FindFontFaceReference SEH did not unwind");
                }
                CHECK(g_veh_hits == bh + 1 && mf_u.refs == 1, "FindFontFaceReference SEH unwind file refs=%ld", mf_u.refs);
            }

            MockFontFile mf0 = { { &g_mfile_vtbl }, 1, NULL, 0 };
            MockFontFile mf1 = { { &g_mfile_vtbl }, 1, NULL, 0 };
            MockFaceRef mr0 = { { &g_mref_vtbl }, 1, &mf0, 0 };
            MockFaceRef mr1 = { { &g_mref_vtbl }, 1, &mf1, 1 };
            MockFontSet mfs = { { &g_mfs_vtbl }, 1, &mr0, &mr1 };
            bh = g_veh_hits;
            if (!setjmp(g_jmp)) {
                g_veh_armed = 1;
                IDWriteFontSetBuilder_AddFontSet(b, &mfs.iface);
                g_veh_armed = 0;
                CHECK(0, "AddFontSet SEH did not unwind");
            }
            CHECK(g_veh_hits == bh + 1 && mr0.refs == 1 && mf0.refs == 1 && mr1.refs == 1 && mf1.refs == 1,
                  "AddFontSet SEH unwind refs=(%ld,%ld,%ld,%ld)", mr0.refs, mf0.refs, mr1.refs, mf1.refs);

            /* Review finding 3: FontFaceReference::GetFileSize SEH unwind releases loader & file; GetFirstFontResources bad key safe */
            typedef HRESULT (WINAPI *fn_create_fref_file)(void *, IDWriteFontFile *, UINT32, int, IDWriteFontFaceReference **);
            void **f3_vt = *(void ***)f3;
            MockLoader mldr = { { &g_mldr_vtbl }, 1, 1 };
            MockFontFile mf_sz = { { &g_mfile_vtbl }, 1, &mldr, 0 };
            IDWriteFontFaceReference *fref = NULL;
            if (SUCCEEDED(((fn_create_fref_file)f3_vt[33])(f3, &mf_sz.iface, 0, DWRITE_FONT_SIMULATIONS_NONE, &fref)) && fref) {
                bh = g_veh_hits;
                if (!setjmp(g_jmp)) {
                    g_veh_armed = 1;
                    IDWriteFontFaceReference_GetFileSize(fref);
                    g_veh_armed = 0;
                    CHECK(0, "GetFileSize SEH did not unwind");
                }
                CHECK(g_veh_hits == bh + 1 && mldr.refs == 1 && mf_sz.refs == 2,
                      "GetFileSize SEH unwind ldr=%ld file=%ld", mldr.refs, mf_sz.refs);
                IDWriteFontFaceReference_Release(fref);
                CHECK(mf_sz.refs == 1, "GetFileSize ref release file=%ld", mf_sz.refs);
            }

            MockLoader mldr_ok = { { &g_mldr_vtbl }, 1, 0 };
            MockFontFile mf_badk = { { &g_mfile_vtbl }, 1, &mldr_ok, 1 };
            IDWriteFontSetBuilder *b_rk = NULL;
            if (SUCCEEDED(IDWriteFactory3_CreateFontSetBuilder(f3, &b_rk)) && b_rk) {
                void *b_rk2 = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)b_rk, &IID_FSB2, &b_rk2)) && b_rk2) {
                    typedef HRESULT (WINAPI *fn_add_font)(void *, IDWriteFontFile *, UINT32, int, const void *, UINT32, const void *, UINT32, const DWRITE_FONT_PROPERTY *, UINT32);
                    void **vt_rk = *(void ***)b_rk2;
                    DWRITE_FONT_PROPERTY rk_props[3] = {
                        { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"400", NULL },
                        { DWRITE_FONT_PROPERTY_ID_STRETCH, L"5", NULL },
                        { DWRITE_FONT_PROPERTY_ID_STYLE, L"0", NULL }
                    };
                    hr = ((fn_add_font)vt_rk[8])(b_rk2, &mf_badk.iface, 0, 0, NULL, 0, NULL, 0, rk_props, 3);
                    CHECK(SUCCEEDED(hr), "Builder2::AddFont bad-key file hr=%#lx", hr);
                    IDWriteFontSet *fs_rk = NULL;
                    if (SUCCEEDED(IDWriteFontSetBuilder_CreateFontSet(b_rk, &fs_rk)) && fs_rk) {
                        static const GUID IID_FS1_L = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };
                        void *fs_rk1 = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)fs_rk, &IID_FS1_L, &fs_rk1)) && fs_rk1) {
                            typedef HRESULT (WINAPI *fn_first)(void *, void **);
                            void **vtf = *(void ***)fs_rk1;
                            void *first_fs = NULL;
                            /* IDWriteFontSet1 slot 14: GetFirstFontResources */
                            hr = ((fn_first)vtf[14])(fs_rk1, &first_fs);
                            CHECK(SUCCEEDED(hr) && first_fs != NULL && mldr_ok.refs == 1,
                                  "GetFirstFontResources bad key hr=%#lx ldr=%ld", hr, mldr_ok.refs);
                            if (first_fs) IUnknown_Release((IUnknown *)first_fs);
                            IUnknown_Release((IUnknown *)fs_rk1);
                        }
                        IDWriteFontSet_Release(fs_rk);
                    }
                    IUnknown_Release((IUnknown *)b_rk2);
                }
                IDWriteFontSetBuilder_Release(b_rk);
            }
            IUnknown_Release((IUnknown *)b2);
        }
        IDWriteFontSetBuilder_Release(b);
    }
    if (fs) IDWriteFontSet_Release(fs);

    /* 3. dwrite_tables: dwrite_run_advances designUnitsPerEm == 0 & SEH unwind */
    static const GUID IID_F4 = { 0x4b0b5bd3, 0x0797, 0x4549, { 0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56 } };
    void *f4 = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)f3, &IID_F4, &f4)) && f4, "QI Factory4");
    if (f4) {
        /* Factory: 0..23 (24 slots), F1: 24..25, F2: 26..30, F3: 31..39, F4: 40 TranslateColorGlyphRun, 41 ComputeGlyphOrigins(3), 42 ComputeGlyphOrigins(5) */
        void **vt = *(void ***)f4;
        typedef struct { FLOAT x, y; } PT2F;
        typedef HRESULT (WINAPI *fn_compute_origins)(void *, const DWRITE_GLYPH_RUN *, PT2F, PT2F *);
        MockFontFace1 ff1 = { { &g_mff1_vtbl }, 1, 0, 0 };
        UINT16 glyphs[2] = { 1, 2 };
        DWRITE_GLYPH_RUN run = { 0 };
        run.fontFace = (IDWriteFontFace *)&ff1.iface;
        run.fontEmSize = 16.0f;
        run.glyphCount = 2;
        run.glyphIndices = glyphs;
        PT2F orig = { 0.0f, 0.0f }, out_pts[2] = { { 0, 0 }, { 0, 0 } };
        hr = ((fn_compute_origins)vt[41])(f4, &run, orig, out_pts);
        CHECK(FAILED(hr), "ComputeGlyphOrigins designUnitsPerEm==0 must fail, got hr=%#lx", hr);
        CHECK(ff1.refs == 1, "ComputeGlyphOrigins designUnitsPerEm==0 refs=%ld", ff1.refs);

        /* Review finding 1: QI(IDWriteFontFace1) returning S_OK + g_noaccess must return E_INVALIDARG without crashing on Release */
        ff1.bogus_qi = 1;
        hr = ((fn_compute_origins)vt[41])(f4, &run, orig, out_pts);
        CHECK(hr == E_INVALIDARG, "ComputeGlyphOrigins bogus QI ptr hr=%#lx", hr);
        ff1.bogus_qi = 0;

        /* SEH inside GetDesignGlyphAdvances must release face1 ref */
        ff1.raise_adv = 1;
        LONG before_hits = g_veh_hits;
        if (!setjmp(g_jmp)) {
            g_veh_armed = 1;
            ((fn_compute_origins)vt[41])(f4, &run, orig, out_pts);
            g_veh_armed = 0;
            CHECK(0, "GetDesignGlyphAdvances SEH did not unwind");
        }
        CHECK(g_veh_hits == before_hits + 1, "GetDesignGlyphAdvances SEH hit");
        CHECK(ff1.refs == 1, "GetDesignGlyphAdvances SEH unwind refs=%ld (must not leak)", ff1.refs);
        IUnknown_Release((IUnknown *)f4);
    }

    /* 4. dwrite_fallback: MapCharacters probes & SEH unwind */
    IDWriteFontFallback *fb = NULL;
    CHECK(SUCCEEDED(IDWriteFactory3_GetSystemFontFallback(f3, &fb)) && fb, "GetSystemFontFallback");
    if (fb) {
        MockTextSrc src = { { &g_msrc_vtbl }, 1, 0, 0 };
        UINT32 mlen = 0;
        IDWriteFont *mfont = NULL;
        FLOAT scale = 0;
        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, NULL, NULL, 400, 0, 5, (UINT32 *)g_readonly, &mfont, &scale) == E_INVALIDARG, "MapCharacters readonly mapped_len");
        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, NULL, NULL, 400, 0, 5, &mlen, (IDWriteFont **)g_readonly, &scale) == E_INVALIDARG, "MapCharacters readonly mapped_font");
        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, NULL, NULL, 400, 0, 5, &mlen, &mfont, (FLOAT *)g_readonly) == E_INVALIDARG, "MapCharacters readonly scale");
        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, NULL, (const WCHAR *)g_noaccess, 400, 0, 5, &mlen, &mfont, &scale) == E_INVALIDARG, "MapCharacters bad base_family");

        /* Bad locale pointer returned by custom IDWriteTextAnalysisSource::GetLocaleName */
        src.bad_locale = 1;
        hr = IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, NULL, NULL, 400, 0, 5, &mlen, &mfont, &scale);
        CHECK(SUCCEEDED(hr), "MapCharacters bad guest locale hr=%#lx", hr);
        if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

        /* SEH during GetTextAtPosition after base font/face opened -> must release base font/face! */
        MockFontFace1 base_face = { { &g_mff1_vtbl }, 1, 0, 0 };
        MockFont base_font = { { &g_mfont_vtbl }, 1, &base_face };
        MockFamily base_fam = { { &g_mfam_vtbl }, 1, &base_font };
        MockColl base_coll = { { &g_mcoll_vtbl }, 1, &base_fam };
        src.bad_locale = 0;
        src.raise_text = 1;
        LONG before_hits = g_veh_hits;
        if (!setjmp(g_jmp)) {
            g_veh_armed = 1;
            IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 3, &base_coll.iface, L"MockBase", 400, 0, 5, &mlen, &mfont, &scale);
            g_veh_armed = 0;
            CHECK(0, "MapCharacters SEH did not unwind");
        }
        CHECK(g_veh_hits == before_hits + 1, "MapCharacters SEH hit");
        CHECK(base_fam.refs == 1 && base_font.refs == 1 && base_face.refs == 1,
              "MapCharacters SEH unwind refs=(%ld,%ld,%ld)", base_fam.refs, base_font.refs, base_face.refs);

        /* IDWriteFontFallback1::MapCharacters readonly fontface */
        static const GUID IID_FB1 = { 0x2397599d, 0xdd0d, 0x4681, { 0xbd, 0x6a, 0xf4, 0xf3, 0x1e, 0xaa, 0xde, 0x77 } };
        void *fb1 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)fb, &IID_FB1, &fb1)) && fb1) {
            void **vt = *(void ***)fb1;
            typedef HRESULT (WINAPI *fn_map1)(void *, IDWriteTextAnalysisSource *, UINT32, UINT32, IDWriteFontCollection *, const WCHAR *, const void *, UINT32, UINT32 *, FLOAT *, void **);
            src.raise_text = 0;
            hr = ((fn_map1)vt[4])(fb1, &src.iface, 0, 3, NULL, NULL, NULL, 0, &mlen, &scale, (void **)g_readonly);
            CHECK(hr == E_INVALIDARG, "FontFallback1::MapCharacters readonly fontface hr=%#lx", hr);
            IUnknown_Release((IUnknown *)fb1);
        }
        IDWriteFontFallback_Release(fb);
    }

    IDWriteFactory3_Release(f3);
}

/* ================================================================== H13V-15: GDI misc/ext */

static int CALLBACK enum_obj_raise_cb(LPVOID lp, LPARAM l)
{
    (void)lp; (void)l;
    RaiseException(EXC_TEST, 0, 0, NULL);
    return 1;
}

static int CALLBACK enum_icm_raise_cb(LPWSTR name, LPARAM l)
{
    (void)name; (void)l;
    RaiseException(EXC_TEST, 0, 0, NULL);
    return 1;
}

static void test_h13v15_gdi(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;

    /* SetColorAdjustment with PAGE_NOACCESS */
    SetLastError(0);
    CHECK(!SetColorAdjustment(hdc, (const COLORADJUSTMENT *)g_noaccess), "SetColorAdjustment noaccess");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetColorAdjustment gle=%lu", GetLastError());

    /* EnumObjects with non-executable data pointer & SEH callback */
    CHECK(EnumObjects(hdc, OBJ_PEN, (GOBJENUMPROC)g_rwdata, 0) == 0, "EnumObjects non-exec callback");
    LONG before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        EnumObjects(hdc, OBJ_PEN, enum_obj_raise_cb, 0);
        g_veh_armed = 0;
        CHECK(0, "EnumObjects SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "EnumObjects SEH hit");

    /* EnumICMProfilesW/A with non-executable data pointer & SEH callback */
    CHECK(SetICMProfileW(hdc, L"sRGB.icm"), "SetICMProfileW");
    CHECK(EnumICMProfilesW(hdc, (ICMENUMPROCW)g_rwdata, 0) == -1, "EnumICMProfilesW non-exec");
    CHECK(EnumICMProfilesA(hdc, (ICMENUMPROCA)g_rwdata, 0) == -1, "EnumICMProfilesA non-exec");
    before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        EnumICMProfilesW(hdc, enum_icm_raise_cb, 0);
        g_veh_armed = 0;
        CHECK(0, "EnumICMProfilesW SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "EnumICMProfilesW SEH hit");

    DeleteDC(hdc);
}

/* ================================================================== H13V-21: D2D1 Geom */

typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

static void test_h13v21_d2d1_geom(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "load d2d1");
    if (!d2d) return;
    pD2D1CreateFactory pCreate = (pD2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=%#lx", hr);
    if (FAILED(hr) || !fac) return;

    D2D1_RECT_F r = { 0.0f, 0.0f, 10.0f, 10.0f };
    ID2D1RectangleGeometry *rg = NULL;
    CHECK(SUCCEEDED(ID2D1Factory_CreateRectangleGeometry(fac, &r, &rg)) && rg, "CreateRectangleGeometry");
    ID2D1Geometry *g = (ID2D1Geometry *)rg;

    D2D1_STROKE_STYLE_PROPERTIES ssp = { 0 };
    ssp.dashStyle = D2D1_DASH_STYLE_DASH;
    ID2D1StrokeStyle *ss = NULL;
    CHECK(SUCCEEDED(ID2D1Factory_CreateStrokeStyle(fac, &ssp, NULL, 0, &ss)) && ss, "CreateStrokeStyle");

    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    CHECK(SUCCEEDED(ID2D1Factory_CreatePathGeometry(fac, &pg)) && pg, "CreatePathGeometry");
    CHECK(SUCCEEDED(ID2D1PathGeometry_Open(pg, &sink)) && sink, "PathGeometry::Open");

    D2D1_RECT_F out_rc;
    BOOL contains = FALSE;
    D2D1_GEOMETRY_RELATION rel = D2D1_GEOMETRY_RELATION_UNKNOWN;
    FLOAT fval = 0.0f;
    D2D1_POINT_2F pt = { 5.0f, 5.0f }, out_pt, out_tan;

    CHECK(ID2D1Geometry_GetBounds(g, (const D2D1_MATRIX_3X2_F *)g_noaccess, &out_rc) == E_INVALIDARG, "GetBounds bad xf");
    CHECK(ID2D1Geometry_GetBounds(g, NULL, (D2D1_RECT_F *)g_readonly) == E_INVALIDARG, "GetBounds readonly out");

    CHECK(ID2D1Geometry_GetWidenedBounds(g, 2.0f, ss, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &out_rc) == E_INVALIDARG, "GetWidenedBounds bad xf");
    CHECK(ID2D1Geometry_GetWidenedBounds(g, 2.0f, ss, NULL, 0.25f, (D2D1_RECT_F *)g_readonly) == E_INVALIDARG, "GetWidenedBounds readonly out");

    CHECK(ID2D1Geometry_StrokeContainsPoint(g, pt, 2.0f, ss, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &contains) == E_INVALIDARG, "StrokeContainsPoint bad xf");
    CHECK(ID2D1Geometry_StrokeContainsPoint(g, pt, 2.0f, ss, NULL, 0.25f, (BOOL *)g_readonly) == E_INVALIDARG, "StrokeContainsPoint readonly out");

    CHECK(ID2D1Geometry_FillContainsPoint(g, pt, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &contains) == E_INVALIDARG, "FillContainsPoint bad xf");
    CHECK(ID2D1Geometry_FillContainsPoint(g, pt, NULL, 0.25f, (BOOL *)g_readonly) == E_INVALIDARG, "FillContainsPoint readonly out");

    CHECK(ID2D1Geometry_CompareWithGeometry(g, g, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &rel) == E_INVALIDARG, "CompareWithGeometry bad xf");
    CHECK(ID2D1Geometry_CompareWithGeometry(g, g, NULL, 0.25f, (D2D1_GEOMETRY_RELATION *)g_readonly) == E_INVALIDARG, "CompareWithGeometry readonly out");

    CHECK(ID2D1Geometry_ComputeArea(g, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &fval) == E_INVALIDARG, "ComputeArea bad xf");
    CHECK(ID2D1Geometry_ComputeArea(g, NULL, 0.25f, (FLOAT *)g_readonly) == E_INVALIDARG, "ComputeArea readonly out");

    CHECK(ID2D1Geometry_ComputeLength(g, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &fval) == E_INVALIDARG, "ComputeLength bad xf");
    CHECK(ID2D1Geometry_ComputeLength(g, NULL, 0.25f, (FLOAT *)g_readonly) == E_INVALIDARG, "ComputeLength readonly out");

    CHECK(ID2D1Geometry_ComputePointAtLength(g, 1.0f, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, &out_pt, &out_tan) == E_INVALIDARG, "ComputePointAtLength bad xf");
    CHECK(ID2D1Geometry_ComputePointAtLength(g, 1.0f, NULL, 0.25f, (D2D1_POINT_2F *)g_readonly, NULL) == E_INVALIDARG, "ComputePointAtLength readonly pt");
    CHECK(ID2D1Geometry_ComputePointAtLength(g, 1.0f, NULL, 0.25f, NULL, (D2D1_POINT_2F *)g_readonly) == E_INVALIDARG, "ComputePointAtLength readonly tan");

    CHECK(ID2D1Geometry_Simplify(g, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, (ID2D1SimplifiedGeometrySink *)sink) == E_INVALIDARG, "Simplify bad xf");
    CHECK(ID2D1Geometry_CombineWithGeometry(g, g, D2D1_COMBINE_MODE_UNION, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, (ID2D1SimplifiedGeometrySink *)sink) == E_INVALIDARG, "Combine bad xf");
    CHECK(ID2D1Geometry_Outline(g, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, (ID2D1SimplifiedGeometrySink *)sink) == E_INVALIDARG, "Outline bad xf");
    CHECK(ID2D1Geometry_Widen(g, 2.0f, ss, (const D2D1_MATRIX_3X2_F *)g_noaccess, 0.25f, (ID2D1SimplifiedGeometrySink *)sink) == E_INVALIDARG, "Widen bad xf");

    /* StrokeStyle::GetDashes with PAGE_READONLY */
    ID2D1StrokeStyle_GetDashes(ss, (FLOAT *)g_readonly, 2);

    ID2D1GeometrySink_Release(sink);
    ID2D1PathGeometry_Release(pg);
    ID2D1StrokeStyle_Release(ss);
    ID2D1RectangleGeometry_Release(rg);
    ID2D1Factory_Release(fac);
}

/* ================================================================== H13V-24: GdipCreateBitmapFromDirectDrawSurface */

typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } MockDDPF;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth; LONG lPitch; DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth,
    dwReserved; void *lpSurface; DWORD ckDestOverlay[2], ckDestBlt[2], ckSrcOverlay[2], ckSrcBlt[2]; MockDDPF ddpf;
    DWORD caps[4]; DWORD dwTextureStage;
} MockDDSD2;

static const GUID IID_DDS7 = { 0x06675a80, 0x3b9b, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };

typedef struct {
    const void **vtbl;
    LONG refs;
    int mode; /* 0: bad lpSurface, 1: raise in Lock, 2: raise in Unlock */
    int unlock_calls;
    DWORD px[4];
} MockDDS7;

static HRESULT WINAPI dds_qi(void *p, REFIID riid, void **out)
{
    MockDDS7 *s = (MockDDS7 *)p;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_DDS7)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dds_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockDDS7 *)p)->refs); }
static ULONG WINAPI dds_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockDDS7 *)p)->refs); }
static HRESULT WINAPI dds_stub(void *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dds_lock(void *p, void *rc, MockDDSD2 *d, DWORD flags, HANDLE ev)
{
    MockDDS7 *s = (MockDDS7 *)p;
    (void)rc; (void)flags; (void)ev;
    if (s->mode == 1) RaiseException(EXC_TEST, 0, 0, NULL);
    memset(d, 0, sizeof(*d));
    d->dwSize = sizeof(*d);
    d->dwWidth = 2;
    d->dwHeight = 2;
    d->lPitch = 8;
    d->lpSurface = (s->mode == 0) ? g_noaccess : (void *)s->px;
    d->ddpf.dwFlags = 0x41; /* DDPF_RGB | DDPF_ALPHAPIXELS */
    d->ddpf.dwRGBBitCount = 32;
    d->ddpf.dwRBitMask = 0xff0000;
    d->ddpf.dwGBitMask = 0x00ff00;
    d->ddpf.dwBBitMask = 0x0000ff;
    d->ddpf.dwRGBAlphaBitMask = 0xff000000;
    return S_OK;
}
static HRESULT WINAPI dds_unlock(void *p, void *rc)
{
    MockDDS7 *s = (MockDDS7 *)p;
    (void)rc;
    s->unlock_calls++;
    if (s->mode == 2) RaiseException(EXC_TEST, 0, 0, NULL);
    return S_OK;
}

typedef GpStatus (WINAPI *pGdipCreateBitmapFromDDS)(void *, void **);

static void test_h13v24_gdip_ddraw(HMODULE gp)
{
    pGdipCreateBitmapFromDDS pFromDDS = (pGdipCreateBitmapFromDDS)(void *)GetProcAddress(gp, "GdipCreateBitmapFromDirectDrawSurface");
    CHECK(pFromDDS != NULL, "GdipCreateBitmapFromDirectDrawSurface export");
    if (!pFromDDS) return;

    const void *vt[33];
    for (int i = 0; i < 33; i++) vt[i] = (const void *)dds_stub;
    vt[0] = (const void *)dds_qi;
    vt[1] = (const void *)dds_ar;
    vt[2] = (const void *)dds_rl;
    vt[25] = (const void *)dds_lock;
    vt[32] = (const void *)dds_unlock;

    /* 1. Lock returns PAGE_NOACCESS lpSurface -> InvalidParameter, Unlock called, refs back to 1 */
    MockDDS7 s0 = { vt, 1, 0, 0, { 1, 2, 3, 4 } };
    void *bmp = (void *)(uintptr_t)0x1234;
    CHECK(pFromDDS(&s0, &bmp) == 2 && bmp == NULL, "FromDDS bad lpSurface");
    CHECK(s0.unlock_calls == 1 && s0.refs == 1, "FromDDS bad lpSurface unlock=%d refs=%ld", s0.unlock_calls, s0.refs);

    /* 2. Lock raises SEH -> Release runs on unwind (refs back to 1) */
    MockDDS7 s1 = { vt, 1, 1, 0, { 1, 2, 3, 4 } };
    LONG before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        pFromDDS(&s1, &bmp);
        g_veh_armed = 0;
        CHECK(0, "FromDDS Lock SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "FromDDS Lock SEH hit");
    CHECK(s1.refs == 1, "FromDDS Lock SEH unwind refs=%ld (must not leak)", s1.refs);

    /* 3. Unlock raises SEH -> Release runs on unwind, bmp not leaked, *out stays NULL */
    MockDDS7 s2 = { vt, 1, 2, 0, { 1, 2, 3, 4 } };
    bmp = (void *)(uintptr_t)0x5678;
    before_hits = g_veh_hits;
    if (!setjmp(g_jmp)) {
        g_veh_armed = 1;
        pFromDDS(&s2, &bmp);
        g_veh_armed = 0;
        CHECK(0, "FromDDS Unlock SEH did not unwind");
    }
    CHECK(g_veh_hits == before_hits + 1, "FromDDS Unlock SEH hit");
    CHECK(s2.unlock_calls == 1 && s2.refs == 1 && bmp == NULL,
          "FromDDS Unlock SEH unwind unlock=%d refs=%ld bmp=%p", s2.unlock_calls, s2.refs, bmp);
}

/* ================================================================== H13V-27: gdiplus_brush */

typedef struct { float X, Y; } GpPtF;
typedef GpStatus (WINAPI *pGdipCreatePathGradient)(const GpPtF *, INT, INT, void **);
typedef GpStatus (WINAPI *pGdipDeleteBrush)(void *);

static void test_h13v27_gdip_brush(HMODULE gp)
{
    pGdipCreatePathGradient pCreatePG = (pGdipCreatePathGradient)(void *)GetProcAddress(gp, "GdipCreatePathGradient");
    pGdipDeleteBrush pDelBr = (pGdipDeleteBrush)(void *)GetProcAddress(gp, "GdipDeleteBrush");
    CHECK(pCreatePG && pDelBr, "h13v27 exports");
    if (!pCreatePG || !pDelBr) return;
    GpPtF pts[3] = { { 0, 0 }, { 10, 0 }, { 5, 10 } };
    void *br = NULL;
    CHECK(pCreatePG(pts, 3, 4 /* WrapModeClamp */, &br) == 0 && br != NULL, "CreatePathGradient");
    if (br) CHECK(pDelBr(br) == 0, "DeleteBrush");
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_rwdata   = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess && g_readonly && g_rwdata, "VirtualAlloc guards");
    if (!g_noaccess || !g_readonly || !g_rwdata) return 1;
    memset(g_rwdata, 0xCC, 64);

    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "load gdiplus");
    ULONG_PTR token = 0;
    if (gp) {
        pGdiplusStartup pStart = (pGdiplusStartup)(void *)GetProcAddress(gp, "GdiplusStartup");
        pGdiplusShutdown pShut = (pGdiplusShutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
        GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
        CHECK(pStart && pShut && pStart(&token, &in, NULL) == 0, "GdiplusStartup");
        test_h13v5_gdiplus_text(gp);
        test_h13v6_gdiplus_encode(gp);
        test_h13v24_gdip_ddraw(gp);
        test_h13v27_gdip_brush(gp);
        if (pShut) pShut(token);
    }

    test_h13v12_dwrite();
    test_h13v15_gdi();
    test_h13v21_d2d1_geom();

    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_readonly, 0, MEM_RELEASE);
    VirtualFree(g_rwdata, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H13_W11B2_GDIP_DW_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W11B2_GDIP_DW_1440 OK\n");
    return 0;
}
