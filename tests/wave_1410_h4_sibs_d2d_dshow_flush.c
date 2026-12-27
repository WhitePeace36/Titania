/*
 * Wave 1410 regression test — Post-Hunt-4 sibling scan batches 1 & 2:
 *   1. crypt32 file store (crypt32.cpp file_save): concurrent CertAddCertificateContextToStore and
 *      CertControlStore(COMMIT[, FORCE]) never lose the last change (saves serialized, dirty generation).
 *   2. d2d1 FUnlock (d2d1_internal.h): a fault unwinding out of application code called under FUnlock
 *      (IWICBitmap::Lock in a WIC target's BeginDraw) keeps the caller's ID2D1Multithread::Enter() hold.
 *   3. d2d1 glyph atlas (Device::atlas_reset, Device::Release): the font faces an emptied atlas or the device's last
 *      Release drop are released with the factory lock free, also when a command list replays the glyphs inside
 *      DrawImage (nested FLock: released when the outermost one ends).
 *   4. d2d1 EffectCycleGuard (d2d1_effect.cpp): 70 faults in a custom effect's PrepareForRender during
 *      GetImageLocalBounds, and a fault in the leaf of a 10-deep custom effect chain (deeper than the 8 unwind
 *      entries), leave no cycle entry behind (no D2DERR_CYCLIC_GRAPH afterwards).
 *   5. esent JetCompact / JetUpgradeDatabase right after JetDetachDatabase read and write the durable file.
 *   6. rsaenh key container (crypto_capi_rsa.inc) and msi database (msi_db.cpp) saved from concurrent threads:
 *      never a torn file, no fixed-name temp files left.
 *   7. dshow weak back-pointers (dshow_classes.cpp): QueryFilterInfo vs JoinFilterGraph, GetMultiMediaStream vs
 *      JoinAMMultiMediaStream (audio + ddraw streams), GetTimeline vs SetTimeline: refcounts balance.
 *   8. XInputGetKeystroke: an empty queue never touches (or un-guards) a PAGE_GUARD out-pointer.
 *   9. TEB.LastStatusValue (RtlGetLastNtStatus) set by failing Win32 wrappers that used to set only the Win32 error.
 *  10. LRU promotion: a BaseCheckAppcompatCache hit keeps an entry through 512 newer inserts.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <psapi.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <d2d1.h>
#include <dwrite.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- VEH + setjmp: a controlled access violation in application callbacks ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;
static int *volatile g_null = NULL;
static LONG CALLBACK wave_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static WCHAR g_dir[MAX_PATH];
static int files_in(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    int n = 0;
    wsprintfW(pat, L"%s\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

/* ================================================================== 1. crypt32 file store commit */
#define N_CERTS 48
static PCCERT_CONTEXT g_base_cert;
static HCERTSTORE g_fs;
static volatile LONG g_adds_done;
static PCCERT_CONTEXT cert_variant(int i)
{
    DWORD n = g_base_cert->cbCertEncoded;
    BYTE *d = (BYTE *)malloc(n);
    PCCERT_CONTEXT c = NULL;
    if (!d) return NULL;
    memcpy(d, g_base_cert->pbCertEncoded, n);
    /* v3 TBSCertificate: [0] { INTEGER 2 }, then the serial INTEGER: its last byte becomes i */
    for (DWORD k = 0; k + 7 < n; k++) {
        if (d[k] == 0xA0 && d[k + 1] == 3 && d[k + 2] == 2 && d[k + 3] == 1 && d[k + 4] == 2 && d[k + 5] == 2) {
            DWORD len = d[k + 6];
            if (len && len < 0x80 && k + 7 + len <= n) {
                d[k + 6 + len] = (BYTE)i;
                c = CertCreateCertificateContext(X509_ASN_ENCODING, d, n);
            }
            break;
        }
    }
    free(d);
    return c;
}
static DWORD WINAPI cert_adder(LPVOID p)
{
    (void)p;
    for (int i = 1; i <= N_CERTS; i++) {
        PCCERT_CONTEXT c = cert_variant(i);
        CHECK(c && CertAddCertificateContextToStore(g_fs, c, CERT_STORE_ADD_NEW, NULL), "add cert %d err=%lu", i, GetLastError());
        if (c) CertFreeCertificateContext(c);
    }
    InterlockedExchange(&g_adds_done, 1);
    return 0;
}
static DWORD WINAPI cert_committer(LPVOID p)
{
    DWORD flags = (DWORD)(ULONG_PTR)p;
    while (!InterlockedCompareExchange(&g_adds_done, 0, 0))
        CHECK(CertControlStore(g_fs, flags, CERT_STORE_CTRL_COMMIT, NULL), "COMMIT(%#lx) err=%lu", flags, GetLastError());
    return 0;
}
static void test_crypt32_commit(void)
{
    BYTE name[256];
    DWORD nl = sizeof name;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=w1410", CERT_X500_NAME_STR, NULL, name, &nl, NULL), "CertStrToNameW");
    CERT_NAME_BLOB subj = { nl, name };
    g_base_cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(g_base_cert != NULL, "CertCreateSelfSignCertificate err=%lu", GetLastError());
    if (!g_base_cert) return;
    WCHAR path[MAX_PATH];
    wsprintfW(path, L"%s\\store.sst", g_dir);
    g_fs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path);
    CHECK(g_fs != NULL, "CertOpenStore(file, commit) err=%lu", GetLastError());
    if (g_fs) {
        CHECK(CertControlStore(g_fs, 0, CERT_STORE_CTRL_COMMIT, NULL), "COMMIT clean store");
        g_adds_done = 0;
        HANDLE th[3] = {
            CreateThread(NULL, 0, cert_adder, NULL, 0, NULL),
            CreateThread(NULL, 0, cert_committer, (LPVOID)0, 0, NULL),
            CreateThread(NULL, 0, cert_committer, (LPVOID)(ULONG_PTR)CERT_STORE_CTRL_COMMIT_FORCE_FLAG, 0, NULL),
        };
        CHECK(WaitForMultipleObjects(3, th, TRUE, 60000) == WAIT_OBJECT_0, "crypt32 commit threads hung");
        for (int i = 0; i < 3; i++) CloseHandle(th[i]);
        CHECK(CertCloseStore(g_fs, 0), "CertCloseStore");
        HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, path);
        CHECK(ro != NULL, "reopen err=%lu", GetLastError());
        if (ro) {
            int n = 0;
            for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(ro, c)) != NULL;) n++;
            CHECK(n == N_CERTS, "file store kept %d of %d certificates (a stale save cleared the dirty state)", n, N_CERTS);
            CertCloseStore(ro, 0);
        }
        DeleteFileW(path);
    }
    CertFreeCertificateContext(g_base_cert);
}

/* ================================================================== 2-4. d2d1 */
typedef HRESULT (WINAPI *pCreateCmdList_t)(void *, void **);
typedef void (WINAPI *pSetTarget_t)(void *, void *);
typedef void (WINAPI *pGetTarget_t)(void *, void **);
typedef void (WINAPI *pDrawImage_t)(void *, void *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32);
typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
static const GUID kIID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1Multithread = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
static const GUID kIID_ID2D1DeviceContext = { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } };
static const GUID kIID_IWICBitmapSource = { 0x00000120, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID kIID_IWICBitmap = { 0x00000121, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID kPF_PBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID kCLSID_WIC = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID kIID_IDWriteFontFace = { 0x5f49804d, 0x7024, 0x4d43, { 0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49 } };

typedef struct ID2D1MT_T ID2D1MT_T;
typedef struct {
    HRESULT (WINAPI *QI)(ID2D1MT_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ID2D1MT_T *);
    ULONG (WINAPI *Release)(ID2D1MT_T *);
    BOOL (WINAPI *GetMultithreadProtected)(ID2D1MT_T *);
    void (WINAPI *Enter)(ID2D1MT_T *);
    void (WINAPI *Leave)(ID2D1MT_T *);
} ID2D1MT_Vtbl_;
struct ID2D1MT_T { const ID2D1MT_Vtbl_ *lpVtbl; };

static pD2D1CreateFactory_t g_d2d_create;
static ID2D1MT_T *g_mt;
static volatile LONG g_mt_entered;
static DWORD WINAPI mt_enter_worker(LPVOID p)
{
    (void)p;
    g_mt->lpVtbl->Enter(g_mt);
    InterlockedExchange(&g_mt_entered, 1);
    g_mt->lpVtbl->Leave(g_mt);
    return 0;
}
static ID2D1Factory *mt_factory(ID2D1MT_T **mt)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = g_d2d_create(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return NULL;
    *mt = NULL;
    hr = ID2D1Factory_QueryInterface(fac, &kIID_ID2D1Multithread, (void **)mt);
    CHECK(SUCCEEDED(hr) && *mt && (*mt)->lpVtbl->GetMultithreadProtected(*mt), "QI ID2D1Multithread hr=0x%08lx", (unsigned long)hr);
    if (!*mt) { ID2D1Factory_Release(fac); return NULL; }
    return fac;
}
static D2D1_RENDER_TARGET_PROPERTIES rt_props(void)
{
    D2D1_RENDER_TARGET_PROPERTIES rp;
    memset(&rp, 0, sizeof rp);
    rp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    return rp;
}
static IUnknown *wic_bitmap(UINT w, UINT h)
{
    void *wf = NULL, *wb = NULL;
    if (FAILED(CoCreateInstance(&kCLSID_WIC, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory, &wf)) || !wf) return NULL;
    typedef HRESULT (WINAPI *pCreateBmp)(void *, UINT, UINT, const GUID *, UINT, void **);
    if (FAILED(((pCreateBmp)(*(void ***)wf)[17])(wf, w, h, &kPF_PBGRA, 2 /* WICBitmapCacheOnLoad */, &wb))) wb = NULL;
    IUnknown_Release((IUnknown *)wf);
    return (IUnknown *)wb;
}

/* an application IWICBitmap whose Lock faults on request */
typedef struct FakeBmp { void **vtbl; LONG ref; } FakeBmp;
static volatile LONG g_bmp_fault;
static HRESULT WINAPI fb_qi(FakeBmp *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IWICBitmapSource) || IsEqualGUID(iid, &kIID_IWICBitmap)) {
        InterlockedIncrement(&s->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fb_addref(FakeBmp *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI fb_release(FakeBmp *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI fb_size(FakeBmp *s, UINT *w, UINT *h) { (void)s; *w = *h = 16; return S_OK; }
static HRESULT WINAPI fb_fmt(FakeBmp *s, GUID *g) { (void)s; *g = kPF_PBGRA; return S_OK; }
static HRESULT WINAPI fb_res(FakeBmp *s, double *x, double *y) { (void)s; *x = *y = 96; return S_OK; }
static HRESULT WINAPI fb_copypal(FakeBmp *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fb_copypix(FakeBmp *s, const void *rc, UINT stride, UINT n, BYTE *buf) { (void)s; (void)rc; (void)stride; (void)n; (void)buf; return E_NOTIMPL; }
static HRESULT WINAPI fb_lock(FakeBmp *s, const void *rc, DWORD flags, void **lk)
{
    (void)s; (void)rc; (void)flags;
    if (InterlockedExchange(&g_bmp_fault, 0)) *g_null = 1;
    *lk = NULL;
    return E_FAIL;
}
static HRESULT WINAPI fb_setpal(FakeBmp *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fb_setres(FakeBmp *s, double x, double y) { (void)s; (void)x; (void)y; return E_NOTIMPL; }
static void *fb_vtbl[] = { (void *)fb_qi, (void *)fb_addref, (void *)fb_release, (void *)fb_size, (void *)fb_fmt, (void *)fb_res,
                           (void *)fb_copypal, (void *)fb_copypix, (void *)fb_lock, (void *)fb_setpal, (void *)fb_setres };

static void test_d2d1_funlock(void)
{
    ID2D1MT_T *mt;
    ID2D1Factory *fac = mt_factory(&mt);
    if (!fac) return;
    FakeBmp fb = { fb_vtbl, 1 };
    D2D1_RENDER_TARGET_PROPERTIES rp = rt_props();
    ID2D1RenderTarget *rt = NULL;
    HRESULT hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, (IWICBitmap *)&fb, &rp, &rt);
    if (FAILED(hr) || !rt) {
        printf("skip: d2d1 WIC render target on an application bitmap hr=0x%08lx\n", (unsigned long)hr);
    } else {
        mt->lpVtbl->Enter(mt);
        int faulted = 0;
        g_veh_tid = GetCurrentThreadId();
        g_bmp_fault = 1;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) ID2D1RenderTarget_BeginDraw(rt);
        else faulted = 1;
        g_veh_armed = 0;
        g_bmp_fault = 0;
        CHECK(faulted, "IWICBitmap::Lock under FUnlock did not fault");
        /* the caller's Enter() still holds the factory lock: another thread waits until Leave() */
        g_mt = mt;
        g_mt_entered = 0;
        HANDLE th = CreateThread(NULL, 0, mt_enter_worker, NULL, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 300) == WAIT_TIMEOUT && !g_mt_entered,
              "ID2D1Multithread::Enter() hold lost: the unwind out of FUnlock unlocked the factory lock again");
        mt->lpVtbl->Leave(mt);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && g_mt_entered, "factory lock still held after Leave()");
        if (th) CloseHandle(th);
        ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        ID2D1RenderTarget_Release(rt);
    }
    mt->lpVtbl->Release(mt);
    ID2D1Factory_Release(fac);
}

/* an application IDWriteFontFace (forwarding to a real one) that checks the factory lock is free at each Release */
typedef struct ProxyFace { IDWriteFontFace iface; LONG ref; IDWriteFontFace *in; } ProxyFace;
static volatile LONG g_pf_check, g_pf_releases, g_pf_locked;
static HANDLE g_probe_th[16];
static int g_nprobe;
#define IN_(s) (((ProxyFace *)(s))->in)
static ULONG STDMETHODCALLTYPE pf_addref(IDWriteFontFace *s) { return (ULONG)InterlockedIncrement(&((ProxyFace *)s)->ref); }
static HRESULT STDMETHODCALLTYPE pf_qi(IDWriteFontFace *s, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IDWriteFontFace)) { *o = s; pf_addref(s); return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE pf_release(IDWriteFontFace *s)
{
    if (g_pf_check) {
        InterlockedIncrement(&g_pf_releases);
        HANDLE th = CreateThread(NULL, 0, mt_enter_worker, NULL, 0, NULL);
        if (th && WaitForSingleObject(th, 1000) == WAIT_TIMEOUT) {
            InterlockedIncrement(&g_pf_locked);
            if (g_nprobe < 16) g_probe_th[g_nprobe++] = th; else CloseHandle(th);
        } else if (th) CloseHandle(th);
    }
    return (ULONG)InterlockedDecrement(&((ProxyFace *)s)->ref);
}
static DWRITE_FONT_FACE_TYPE STDMETHODCALLTYPE pf_type(IDWriteFontFace *s) { return IDWriteFontFace_GetType(IN_(s)); }
static HRESULT STDMETHODCALLTYPE pf_files(IDWriteFontFace *s, UINT32 *n, IDWriteFontFile **f) { return IDWriteFontFace_GetFiles(IN_(s), n, f); }
static UINT32 STDMETHODCALLTYPE pf_index(IDWriteFontFace *s) { return IDWriteFontFace_GetIndex(IN_(s)); }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE pf_sims(IDWriteFontFace *s) { return IDWriteFontFace_GetSimulations(IN_(s)); }
static BOOL STDMETHODCALLTYPE pf_symbol(IDWriteFontFace *s) { return IDWriteFontFace_IsSymbolFont(IN_(s)); }
static void STDMETHODCALLTYPE pf_metrics(IDWriteFontFace *s, DWRITE_FONT_METRICS *m) { IDWriteFontFace_GetMetrics(IN_(s), m); }
static UINT16 STDMETHODCALLTYPE pf_count(IDWriteFontFace *s) { return IDWriteFontFace_GetGlyphCount(IN_(s)); }
static HRESULT STDMETHODCALLTYPE pf_gm(IDWriteFontFace *s, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{ return IDWriteFontFace_GetDesignGlyphMetrics(IN_(s), g, n, m, side); }
static HRESULT STDMETHODCALLTYPE pf_gi(IDWriteFontFace *s, const UINT32 *cp, UINT32 n, UINT16 *g) { return IDWriteFontFace_GetGlyphIndices(IN_(s), cp, n, g); }
static HRESULT STDMETHODCALLTYPE pf_table(IDWriteFontFace *s, UINT32 tag, const void **d, UINT32 *n, void **ctx, BOOL *e)
{ return IDWriteFontFace_TryGetFontTable(IN_(s), tag, d, n, ctx, e); }
static void STDMETHODCALLTYPE pf_reltable(IDWriteFontFace *s, void *ctx) { IDWriteFontFace_ReleaseFontTable(IN_(s), ctx); }
static HRESULT STDMETHODCALLTYPE pf_outline(IDWriteFontFace *s, FLOAT em, const UINT16 *g, const FLOAT *a, const DWRITE_GLYPH_OFFSET *o,
                                            UINT32 n, BOOL side, BOOL rtl, IDWriteGeometrySink *sink)
{ return IDWriteFontFace_GetGlyphRunOutline(IN_(s), em, g, a, o, n, side, rtl, sink); }
static HRESULT STDMETHODCALLTYPE pf_mode(IDWriteFontFace *s, FLOAT em, FLOAT ppd, DWRITE_MEASURING_MODE mm, IDWriteRenderingParams *p, DWRITE_RENDERING_MODE *r)
{ return IDWriteFontFace_GetRecommendedRenderingMode(IN_(s), em, ppd, mm, p, r); }
static HRESULT STDMETHODCALLTYPE pf_gdim(IDWriteFontFace *s, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, DWRITE_FONT_METRICS *m)
{ return IDWriteFontFace_GetGdiCompatibleMetrics(IN_(s), em, ppd, t, m); }
static HRESULT STDMETHODCALLTYPE pf_gdigm(IDWriteFontFace *s, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, BOOL nat, const UINT16 *g, UINT32 n,
                                          DWRITE_GLYPH_METRICS *m, BOOL side)
{ return IDWriteFontFace_GetGdiCompatibleGlyphMetrics(IN_(s), em, ppd, t, nat, g, n, m, side); }
static IDWriteFontFaceVtbl pf_vtbl = { pf_qi, pf_addref, pf_release, pf_type, pf_files, pf_index, pf_sims, pf_symbol, pf_metrics,
                                       pf_count, pf_gm, pf_gi, pf_table, pf_reltable, pf_outline, pf_mode, pf_gdim, pf_gdigm };

static IDWriteFontFace *real_face(void)
{
    IDWriteFactory *f = NULL;
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory, (IUnknown **)&f)) || !f) return NULL;
    if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE)) && coll) {
        UINT32 idx = 0;
        BOOL exists = FALSE;
        if (FAILED(IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists)) || !exists) idx = 0;
        if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) && fam) {
            if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) && font) {
                IDWriteFont_CreateFontFace(font, &face);
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(coll);
    }
    IDWriteFactory_Release(f);
    return face;
}

static void test_d2d1_atlas_off_lock(void)
{
    IDWriteFontFace *inner = real_face();
    if (!inner) { printf("skip: no DirectWrite font face\n"); return; }
    ID2D1MT_T *mt;
    ID2D1Factory *fac = mt_factory(&mt);
    IUnknown *wb = fac ? wic_bitmap(256, 256) : NULL;
    ID2D1RenderTarget *rt = NULL;
    D2D1_RENDER_TARGET_PROPERTIES rp = rt_props();
    HRESULT hr = wb ? ID2D1Factory_CreateWicBitmapRenderTarget(fac, (IWICBitmap *)wb, &rp, &rt) : E_FAIL;
    if (FAILED(hr) || !rt) {
        printf("skip: d2d1 WIC render target hr=0x%08lx\n", (unsigned long)hr);
    } else {
        ProxyFace pf = { { &pf_vtbl }, 1, inner };
        UINT32 n = IDWriteFontFace_GetGlyphCount(inner);
        if (n > 900) n = 900;
        UINT16 *idx = (UINT16 *)calloc(n ? n : 1, sizeof *idx);
        FLOAT *adv = (FLOAT *)calloc(n ? n : 1, sizeof *adv);
        for (UINT32 i = 0; i < n; i++) idx[i] = (UINT16)i;
        ID2D1SolidColorBrush *br = NULL;
        D2D1_COLOR_F col = { 0, 0, 0, 1 };
        hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &br);
        CHECK(SUCCEEDED(hr) && br, "CreateSolidColorBrush hr=0x%08lx", (unsigned long)hr);
        g_mt = mt;
        g_pf_check = 1;
        if (br) {
            /* ~180-pixel glyphs: the 2048x2048 atlas fills (and is emptied) every hundred or so */
            ID2D1RenderTarget_BeginDraw(rt);
            for (UINT32 at = 0; at < n; at += 100) {
                DWRITE_GLYPH_RUN run = { &pf.iface, 180.0f, n - at < 100 ? n - at : 100, idx + at, adv + at, NULL, FALSE, 0 };
                D2D1_POINT_2F o = { 20, 200 };
                ID2D1RenderTarget_DrawGlyphRun(rt, o, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
            }
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(SUCCEEDED(hr), "EndDraw hr=0x%08lx", (unsigned long)hr);
            if (n >= 400) CHECK(g_pf_releases > 0, "the glyph atlas was never emptied (%u glyphs)", n);
            /* the same glyphs recorded into a command list and replayed by DrawImage: the atlas is emptied under
             * the nested FLock of the replayed DrawGlyphRun */
            void *dc = NULL, *list = NULL, *target = NULL;
            if (SUCCEEDED(ID2D1RenderTarget_QueryInterface(rt, &kIID_ID2D1DeviceContext, &dc)) && dc) {
                void **dvt = *(void ***)dc;
                int rt_base = (int)(sizeof(ID2D1RenderTargetVtbl) / sizeof(void *));
                ((pGetTarget_t)dvt[rt_base + 18])(dc, &target);
                hr = ((pCreateCmdList_t)dvt[rt_base + 10])(dc, &list);
                CHECK(SUCCEEDED(hr) && list && target, "CreateCommandList hr=0x%08lx", (unsigned long)hr);
                if (list && target) {
                    ((pSetTarget_t)dvt[rt_base + 17])(dc, list);
                    ID2D1RenderTarget_BeginDraw(rt);
                    for (UINT32 at = 0; at < n; at += 100) {
                        DWRITE_GLYPH_RUN run = { &pf.iface, 170.0f, n - at < 100 ? n - at : 100, idx + at, adv + at, NULL, FALSE, 0 };
                        D2D1_POINT_2F o = { 20, 200 };
                        ID2D1RenderTarget_DrawGlyphRun(rt, o, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
                    }
                    CHECK(SUCCEEDED(ID2D1RenderTarget_EndDraw(rt, NULL, NULL)), "record EndDraw");
                    typedef HRESULT (WINAPI *pClose_t)(void *);
                    CHECK(SUCCEEDED(((pClose_t)(*(void ***)list)[5])(list)), "ID2D1CommandList::Close");
                    ((pSetTarget_t)dvt[rt_base + 17])(dc, target);
                    LONG before = g_pf_releases;
                    ID2D1RenderTarget_BeginDraw(rt);
                    ((pDrawImage_t)dvt[rt_base + 26])(dc, list, NULL, NULL, 1 /* LINEAR */, 0 /* SOURCE_OVER */);
                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                    CHECK(SUCCEEDED(hr), "replay EndDraw hr=0x%08lx", (unsigned long)hr);
                    if (n >= 400) CHECK(g_pf_releases > before, "the replay never emptied the glyph atlas");
                }
                if (list) IUnknown_Release((IUnknown *)list);
                if (target) IUnknown_Release((IUnknown *)target);
                IUnknown_Release((IUnknown *)dc);
            }
            ID2D1SolidColorBrush_Release(br);
        }
        ID2D1RenderTarget_Release(rt);   /* the device's last reference: its atlas faces go too */
        g_pf_check = 0;
        CHECK(g_pf_locked == 0, "%ld of %ld font face Releases ran under the factory lock", (long)g_pf_locked, (long)g_pf_releases);
        CHECK(pf.ref == 1, "font face references left: %ld", (long)pf.ref);
        for (int i = 0; i < g_nprobe; i++) { WaitForSingleObject(g_probe_th[i], 5000); CloseHandle(g_probe_th[i]); }
        free(idx);
        free(adv);
    }
    if (wb) IUnknown_Release(wb);
    if (fac) { mt->lpVtbl->Release(mt); ID2D1Factory_Release(fac); }
    IDWriteFontFace_Release(inner);
}

/* a custom effect whose PrepareForRender faults on request */
typedef struct { void **vtbl; LONG refs; LONG idx; int chain; } FxImpl;
static volatile LONG g_fx_fault, g_fx_created, g_fx_leaf = -1;
static const GUID kCLSID_FX1410 = { 0x14100001, 0x1410, 0x4410, { 0x84, 0x10, 0x14, 0x10, 0x14, 0x10, 0x14, 0x10 } };
static const GUID kCLSID_FX1410_CHAIN = { 0x14100002, 0x1410, 0x4410, { 0x84, 0x10, 0x14, 0x10, 0x14, 0x10, 0x14, 0x10 } };
static HRESULT WINAPI fx_qi(FxImpl *self, const GUID *iid, void **out)
{
    static const GUID IID_Impl_ = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_Impl_)) { InterlockedIncrement(&self->refs); *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fx_addref(FxImpl *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fx_release(FxImpl *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (!r) free(self);
    return (ULONG)r;
}
static HRESULT WINAPI fx_init(FxImpl *s, void *ctx, void *g)
{
    (void)ctx;
    typedef HRESULT (WINAPI *pPass_t)(void *, UINT32);
    return s->chain ? ((pPass_t)(*(void ***)g)[11])(g, 0) : S_OK;   /* ID2D1TransformGraph::SetPassthroughGraph(0) */
}
static HRESULT WINAPI fx_prep(FxImpl *s, UINT32 t)
{
    (void)t;
    if ((g_fx_leaf < 0 || s->idx == g_fx_leaf) && InterlockedExchange(&g_fx_fault, 0)) *g_null = 1;
    return S_OK;
}
static HRESULT WINAPI fx_setg(FxImpl *s, void *g) { (void)s; (void)g; return S_OK; }
static void *fx_vtbl[] = { (void *)fx_qi, (void *)fx_addref, (void *)fx_release, (void *)fx_init, (void *)fx_prep, (void *)fx_setg };
static HRESULT WINAPI fx_factory(void **out)
{
    FxImpl *p = (FxImpl *)malloc(sizeof *p);
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = fx_vtbl;
    p->refs = 1;
    p->idx = InterlockedIncrement(&g_fx_created) - 1;
    p->chain = 0;
    *out = p;
    return S_OK;
}
static HRESULT WINAPI fx_chain_factory(void **out)
{
    HRESULT hr = fx_factory(out);
    if (SUCCEEDED(hr)) ((FxImpl *)*out)->chain = 1;
    return hr;
}

static void test_d2d1_effect_cycle_guard(void)
{
    ID2D1MT_T *mt;
    ID2D1Factory *fac = mt_factory(&mt);
    if (!fac) return;
    mt->lpVtbl->Release(mt);
    IUnknown *wb = wic_bitmap(16, 16);
    ID2D1RenderTarget *rt = NULL;
    void *fac1 = NULL, *dc = NULL, *fx = NULL, *img = NULL;
    D2D1_RENDER_TARGET_PROPERTIES rp = rt_props();
    HRESULT hr = wb ? ID2D1Factory_CreateWicBitmapRenderTarget(fac, (IWICBitmap *)wb, &rp, &rt) : E_FAIL;
    if (FAILED(hr) || !rt || FAILED(ID2D1Factory_QueryInterface(fac, &kIID_ID2D1Factory1, &fac1)) ||
        FAILED(ID2D1RenderTarget_QueryInterface(rt, &kIID_ID2D1DeviceContext, &dc))) {
        printf("skip: d2d1 device context hr=0x%08lx\n", (unsigned long)hr);
    } else {
        typedef HRESULT (WINAPI *pRegStr)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
        typedef HRESULT (WINAPI *pUnreg)(void *, const GUID *);
        typedef HRESULT (WINAPI *pCreateFx)(void *, const GUID *, void **);
        typedef void (WINAPI *pGetOut)(void *, void **);
        typedef HRESULT (WINAPI *pBounds)(void *, void *, D2D1_RECT_F *);
        void **fvt = *(void ***)fac1, **dvt = *(void ***)dc;
        int rt_base = (int)(sizeof(ID2D1RenderTargetVtbl) / sizeof(void *));
        static const WCHAR xml[] = L"<?xml version='1.0'?><Effect>"
                                   L"<Property name='DisplayName' type='string' value='FX1410'/>"
                                   L"<Property name='Author' type='string' value='TT'/>"
                                   L"<Property name='Category' type='string' value='Test'/>"
                                   L"<Property name='Description' type='string' value='Test'/>"
                                   L"<Inputs/></Effect>";
        hr = ((pRegStr)fvt[23])(fac1, &kCLSID_FX1410, xml, NULL, 0, (void *)fx_factory);
        CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            hr = ((pCreateFx)dvt[rt_base + 6])(dc, &kCLSID_FX1410, &fx);
            CHECK(SUCCEEDED(hr) && fx, "CreateEffect(custom) hr=0x%08lx", (unsigned long)hr);
            if (fx) ((pGetOut)(*(void ***)fx)[18])(fx, &img);
            if (img) {
                pBounds bounds = (pBounds)dvt[rt_base + 13];
                D2D1_RECT_F r;
                hr = bounds(dc, img, &r);
                CHECK(hr == S_OK, "GetImageLocalBounds(custom) hr=0x%08lx", (unsigned long)hr);
                int faults = 0;
                for (int i = 0; i < 70; i++) {   /* more than MAX_LIST_DEPTH (64): a leaked entry each time would fill it */
                    g_veh_tid = GetCurrentThreadId();
                    g_fx_fault = 1;
                    g_veh_armed = 1;
                    if (setjmp(g_veh_jmp) == 0) (void)bounds(dc, img, &r);
                    else faults++;
                    g_veh_armed = 0;
                    g_fx_fault = 0;
                }
                CHECK(faults == 70, "PrepareForRender faulted %d of 70 times", faults);
                hr = bounds(dc, img, &r);
                CHECK(hr == S_OK, "GetImageLocalBounds after 70 unwound faults hr=0x%08lx (stale cycle entries)", (unsigned long)hr);
                IUnknown_Release((IUnknown *)img);
            }
            if (fx) IUnknown_Release((IUnknown *)fx);
            ((pUnreg)fvt[24])(fac1, &kCLSID_FX1410);
        }
        /* a 10-deep chain of pass-through custom effects over a bitmap, the leaf faulting: more guards than unwind entries */
        static const WCHAR xml1[] = L"<?xml version='1.0'?><Effect>"
                                    L"<Property name='DisplayName' type='string' value='FX1410C'/>"
                                    L"<Property name='Author' type='string' value='TT'/>"
                                    L"<Property name='Category' type='string' value='Test'/>"
                                    L"<Property name='Description' type='string' value='Test'/>"
                                    L"<Inputs><Input name='Source'/></Inputs></Effect>";
        hr = ((pRegStr)fvt[23])(fac1, &kCLSID_FX1410_CHAIN, xml1, NULL, 0, (void *)fx_chain_factory);
        CHECK(SUCCEEDED(hr), "RegisterEffectFromString(chain) hr=0x%08lx", (unsigned long)hr);
        BOOL chain_reg = SUCCEEDED(hr);
        ID2D1Bitmap *bmp = NULL;
        D2D1_SIZE_U sz = { 8, 8 };
        D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
        if (SUCCEEDED(hr) && SUCCEEDED(ID2D1RenderTarget_CreateBitmap(rt, sz, NULL, 0, &bp, &bmp)) && bmp) {
            enum { DEPTH = 10 };
            void *chain[DEPTH] = { 0 }, *out[DEPTH] = { 0 };
            typedef void (WINAPI *pSetInput_t)(void *, UINT32, void *, BOOL);
            int made = 0;
            for (int i = 0; i < DEPTH; i++, made++) {
                if (FAILED(((pCreateFx)dvt[rt_base + 6])(dc, &kCLSID_FX1410_CHAIN, &chain[i])) || !chain[i]) break;
                ((pGetOut)(*(void ***)chain[i])[18])(chain[i], &out[i]);
            }
            CHECK(made == DEPTH, "created %d of %d chain effects", made, DEPTH);
            if (made == DEPTH) {
                for (int i = 0; i < DEPTH; i++)
                    ((pSetInput_t)(*(void ***)chain[i])[14])(chain[i], 0, i + 1 < DEPTH ? out[i + 1] : (void *)bmp, TRUE);
                pBounds bounds = (pBounds)dvt[rt_base + 13];
                D2D1_RECT_F r;
                hr = bounds(dc, out[0], &r);
                CHECK(hr == S_OK, "bounds of the 10-deep chain hr=0x%08lx", (unsigned long)hr);
                g_fx_leaf = g_fx_created - 1;   /* the last one made: chain[DEPTH - 1] */
                int faulted = 0;
                g_veh_tid = GetCurrentThreadId();
                g_fx_fault = 1;
                g_veh_armed = 1;
                if (setjmp(g_veh_jmp) == 0) (void)bounds(dc, out[0], &r);
                else faulted = 1;
                g_veh_armed = 0;
                g_fx_fault = 0;
                g_fx_leaf = -1;
                CHECK(faulted, "the chain's leaf did not fault");
                hr = bounds(dc, out[0], &r);
                CHECK(hr == S_OK, "bounds after a fault 10 guards deep hr=0x%08lx (guards past the unwind entries stuck)", (unsigned long)hr);
            }
            for (int i = 0; i < DEPTH; i++) {
                if (out[i]) IUnknown_Release((IUnknown *)out[i]);
                if (chain[i]) IUnknown_Release((IUnknown *)chain[i]);
            }
            ID2D1Bitmap_Release(bmp);
        }
        if (chain_reg) ((pUnreg)fvt[24])(fac1, &kCLSID_FX1410_CHAIN);
    }
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (fac1) IUnknown_Release((IUnknown *)fac1);
    if (rt) ID2D1RenderTarget_Release(rt);
    if (wb) IUnknown_Release(wb);
    ID2D1Factory_Release(fac);
}

/* ================================================================== 5. esent compact / upgrade after detach */
typedef LONG (WINAPI *jet_create_inst_t)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *jet_init_t)(ULONG_PTR *);
typedef LONG (WINAPI *jet_term_t)(ULONG_PTR);
typedef LONG (WINAPI *jet_begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *jet_end_ses_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *jet_attach_t)(ULONG_PTR, const WCHAR *, ULONG);
typedef LONG (WINAPI *jet_detach_t)(ULONG_PTR, const WCHAR *);
typedef LONG (WINAPI *jet_open_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *jet_close_db_t)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *jet_create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *jet_open_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *jet_close_tbl_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *jet_compact_t)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
typedef LONG (WINAPI *jet_upgrade_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG);
static void test_esent_durability(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "esent.dll");
    if (!m) return;
#define JP(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL, #n); if (!f_##n) return
    JP(jet_create_inst_t, JetCreateInstanceW); JP(jet_init_t, JetInit); JP(jet_term_t, JetTerm);
    JP(jet_begin_ses_t, JetBeginSessionW); JP(jet_end_ses_t, JetEndSession); JP(jet_create_db_t, JetCreateDatabaseW);
    JP(jet_attach_t, JetAttachDatabaseW); JP(jet_detach_t, JetDetachDatabaseW); JP(jet_open_db_t, JetOpenDatabaseW);
    JP(jet_close_db_t, JetCloseDatabase); JP(jet_create_tbl_t, JetCreateTableW); JP(jet_open_tbl_t, JetOpenTableW);
    JP(jet_close_tbl_t, JetCloseTable); JP(jet_compact_t, JetCompactW); JP(jet_upgrade_t, JetUpgradeDatabaseW);
#undef JP
    WCHAR src[MAX_PATH], dst[MAX_PATH];
    wsprintfW(src, L"%s\\src.edb", g_dir);
    wsprintfW(dst, L"%s\\dst.edb", g_dir);
    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"w1410_esent") == 0 && f_JetInit(&inst) == 0, "JetCreateInstance/JetInit");
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0, "JetBeginSession");
    for (int round = 0; round < 8; round++) {
        WCHAR name[16];
        wsprintfW(name, L"T%d", round);
        if (round == 0) CHECK(f_JetCreateDatabaseW(ses, src, NULL, &dbid, 0) == 0, "JetCreateDatabase");
        else CHECK(f_JetAttachDatabaseW(ses, src, 0) == 0 && f_JetOpenDatabaseW(ses, src, NULL, &dbid, 0) == 0, "reattach src");
        CHECK(f_JetCreateTableW(ses, dbid, name, 1, 80, &tbl) == 0, "JetCreateTable %ls", name);
        CHECK(f_JetCloseTable(ses, tbl) == 0, "JetCloseTable");
        CHECK(f_JetCloseDatabase(ses, dbid, 0) == 0, "JetCloseDatabase");
        CHECK(f_JetDetachDatabaseW(ses, src) == 0, "JetDetachDatabase");
        /* straight after the detach: the compacted copy has the table the detach's save wrote */
        CHECK(f_JetCompactW(ses, src, dst, NULL, NULL, 0) == 0, "JetCompactW round %d", round);
        CHECK(f_JetUpgradeDatabaseW(ses, dst, NULL, 0) == 0, "JetUpgradeDatabaseW round %d", round);
        ULONG d2 = 0;
        CHECK(f_JetAttachDatabaseW(ses, dst, 0) == 0 && f_JetOpenDatabaseW(ses, dst, NULL, &d2, 0) == 0, "attach dst");
        CHECK(f_JetOpenTableW(ses, d2, name, NULL, 0, 0, &tbl) == 0, "compacted copy lacks table %ls (read before the detach's save landed)", name);
        f_JetCloseTable(ses, tbl);
        f_JetCloseDatabase(ses, d2, 0);
        CHECK(f_JetDetachDatabaseW(ses, dst) == 0, "detach dst");
    }
    f_JetEndSession(ses, 0);
    f_JetTerm(inst);
    DeleteFileW(src);
    DeleteFileW(dst);
}

/* ================================================================== 6. key container + msi saves from threads */
static volatile LONG g_kc_fail;
static DWORD WINAPI keygen_worker(LPVOID p)
{
    (void)p;
    for (int i = 0; i < 4; i++) {
        HCRYPTPROV h = 0;
        HCRYPTKEY k = 0;
        if (!CryptAcquireContextW(&h, L"w1410_kc", MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0)) { InterlockedIncrement(&g_kc_fail); continue; }
        if (CryptGenKey(h, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &k)) CryptDestroyKey(k);
        else InterlockedIncrement(&g_kc_fail);
        CryptReleaseContext(h, 0);
    }
    return 0;
}
typedef UINT (WINAPI *msi_open_t)(LPCWSTR, LPCWSTR, ULONG *);
typedef UINT (WINAPI *msi_commit_t)(ULONG);
typedef UINT (WINAPI *msi_close_t)(ULONG);
typedef UINT (WINAPI *msi_view_t)(ULONG, LPCWSTR, ULONG *);
typedef UINT (WINAPI *msi_exec_t)(ULONG, ULONG);
static msi_open_t f_MsiOpenDatabaseW;
static msi_commit_t f_MsiDatabaseCommit;
static msi_close_t f_MsiCloseHandle;
static msi_view_t f_MsiDatabaseOpenViewW;
static msi_exec_t f_MsiViewExecute;
static WCHAR g_msi_path[MAX_PATH];
static volatile LONG g_msi_fail, g_msi_tried, g_msi_refused;
static HANDLE g_msi_free;
static DWORD WINAPI msi_worker(LPVOID p)
{
    ULONG db = 0;
    UINT r = f_MsiOpenDatabaseW(g_msi_path, (LPCWSTR)1 /* MSIDBOPEN_TRANSACT */, &db);
    InterlockedIncrement(&g_msi_tried);
    while (g_msi_tried < 2) Sleep(1);
    if (r == ERROR_OPEN_FAILED) {   /* the other thread has it: win26100 sweep131 q1440.msi.first_transact_1.second_transact_1 */
        InterlockedIncrement(&g_msi_refused);
        WaitForSingleObject(g_msi_free, 30000);
        r = f_MsiOpenDatabaseW(g_msi_path, (LPCWSTR)1, &db);
    }
    if (r) { InterlockedIncrement(&g_msi_fail); return 0; }
    for (int i = 0; i < 8; i++) {
        WCHAR q[128];
        ULONG v = 0;
        wsprintfW(q, L"CREATE TABLE `T%d_%d` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", (int)(ULONG_PTR)p, i);
        if (f_MsiDatabaseOpenViewW(db, q, &v) || f_MsiViewExecute(v, 0)) InterlockedIncrement(&g_msi_fail);
        if (v) f_MsiCloseHandle(v);
        if (f_MsiDatabaseCommit(db)) InterlockedIncrement(&g_msi_fail);
    }
    f_MsiCloseHandle(db);
    SetEvent(g_msi_free);
    return 0;
}
static void test_concurrent_saves(void)
{
    HCRYPTPROV h = 0;
    CryptAcquireContextW(&h, L"w1410_kc", MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&h, L"w1410_kc", MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET), "CRYPT_NEWKEYSET err=%lu", GetLastError());
    if (h) CryptReleaseContext(h, 0);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, keygen_worker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 120000) == WAIT_OBJECT_0, "keygen threads hung");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_kc_fail == 0, "%ld key container operations failed", (long)g_kc_fail);
    h = 0;
    CHECK(CryptAcquireContextW(&h, L"w1410_kc", MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0), "reacquire key container err=%lu", GetLastError());
    if (h) {
        HCRYPTKEY k = 0;
        DWORD n = 0;
        CHECK(CryptGetUserKey(h, AT_KEYEXCHANGE, &k) && CryptExportKey(k, 0, PUBLICKEYBLOB, 0, NULL, &n) && n > 100,
              "stored key unreadable (torn key file) err=%lu", GetLastError());
        if (k) CryptDestroyKey(k);
        CryptReleaseContext(h, 0);
    }
    CryptAcquireContextW(&h, L"w1410_kc", MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);

    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "msi.dll");
    if (!msi) return;
    f_MsiOpenDatabaseW = (msi_open_t)GetProcAddress(msi, "MsiOpenDatabaseW");
    f_MsiDatabaseCommit = (msi_commit_t)GetProcAddress(msi, "MsiDatabaseCommit");
    f_MsiCloseHandle = (msi_close_t)GetProcAddress(msi, "MsiCloseHandle");
    f_MsiDatabaseOpenViewW = (msi_view_t)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    f_MsiViewExecute = (msi_exec_t)GetProcAddress(msi, "MsiViewExecute");
    if (!f_MsiOpenDatabaseW || !f_MsiDatabaseCommit || !f_MsiCloseHandle || !f_MsiDatabaseOpenViewW || !f_MsiViewExecute) {
        CHECK(0, "msi exports missing");
        return;
    }
    WCHAR dir[MAX_PATH];
    wsprintfW(dir, L"%s\\msi", g_dir);
    CreateDirectoryW(dir, NULL);
    wsprintfW(g_msi_path, L"%s\\w1410.msi", dir);
    ULONG db = 0;
    CHECK(f_MsiOpenDatabaseW(g_msi_path, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &db) == 0 && f_MsiDatabaseCommit(db) == 0, "create msi");
    if (db) f_MsiCloseHandle(db);
    g_msi_free = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, msi_worker, (LPVOID)(ULONG_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(2, th, TRUE, 60000) == WAIT_OBJECT_0, "msi threads hung");
    for (int i = 0; i < 2; i++) CloseHandle(th[i]);
    CHECK(g_msi_fail == 0, "%ld msi operations failed", (long)g_msi_fail);
    CHECK(g_msi_refused == 1, "%ld of two opens at the same moment refused", (long)g_msi_refused);
    CloseHandle(g_msi_free);
    db = 0;
    CHECK(f_MsiOpenDatabaseW(g_msi_path, (LPCWSTR)0 /* MSIDBOPEN_READONLY */, &db) == 0, "msi database torn by concurrent saves");
    if (db) f_MsiCloseHandle(db);
    CHECK(files_in(dir) == 1, "temp files left beside the msi database: %d entries", files_in(dir));
    DeleteFileW(g_msi_path);
    RemoveDirectoryW(dir);
}

/* ================================================================== 7. dshow weak back-pointer stress */
static const GUID kCLSID_AMTimeline = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID kIID_IAMTimeline = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID kIID_IAMTimelineGroup = { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80, 0x23, 0x00, 0xc0, 0xdf, 0x10, 0xd4, 0x34 } };
#define STRESS 3000
typedef struct { int kind; void *obj, *peer; } Stress;
static DWORD WINAPI stress_writer(LPVOID p)
{
    Stress *s = (Stress *)p;
    for (int i = 0; i < STRESS; i++) {
        if (s->kind == 0) { IBaseFilter_JoinFilterGraph((IBaseFilter *)s->obj, (IFilterGraph *)s->peer, L"w1410"); IBaseFilter_JoinFilterGraph((IBaseFilter *)s->obj, NULL, NULL); }
        else if (s->kind == 1) { IAMMediaStream_JoinAMMultiMediaStream((IAMMediaStream *)s->obj, (IAMMultiMediaStream *)s->peer); IAMMediaStream_JoinAMMultiMediaStream((IAMMediaStream *)s->obj, NULL); }
        else {
            typedef HRESULT (WINAPI *set_t)(void *, void *);
            set_t set = (set_t)(*(void ***)s->obj)[3];
            set(s->obj, s->peer);
            set(s->obj, NULL);
        }
    }
    return 0;
}
static DWORD WINAPI stress_reader(LPVOID p)
{
    Stress *s = (Stress *)p;
    for (int i = 0; i < STRESS; i++) {
        if (s->kind == 0) {
            FILTER_INFO fi;
            if (SUCCEEDED(IBaseFilter_QueryFilterInfo((IBaseFilter *)s->obj, &fi)) && fi.pGraph) IFilterGraph_Release(fi.pGraph);
        } else if (s->kind == 1) {
            IMultiMediaStream *mm = NULL;
            if (SUCCEEDED(IAMMediaStream_GetMultiMediaStream((IAMMediaStream *)s->obj, &mm)) && mm) IMultiMediaStream_Release(mm);
        } else {
            typedef HRESULT (WINAPI *get_t)(void *, void **);
            void *t = NULL;
            if (((get_t)(*(void ***)s->obj)[4])(s->obj, &t) == S_OK && t) IUnknown_Release((IUnknown *)t);
        }
    }
    return 0;
}
static ULONG refs_of(void *o) { IUnknown_AddRef((IUnknown *)o); return IUnknown_Release((IUnknown *)o); }
static void stress(const char *what, int kind, void *obj, void *peer)
{
    Stress s = { kind, obj, peer };
    ULONG before = refs_of(peer);
    HANDLE th[2] = { CreateThread(NULL, 0, stress_writer, &s, 0, NULL), CreateThread(NULL, 0, stress_reader, &s, 0, NULL) };
    CHECK(WaitForMultipleObjects(2, th, TRUE, 60000) == WAIT_OBJECT_0, "%s stress hung", what);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CHECK(refs_of(peer) == before, "%s: peer refcount %lu -> %lu", what, before, refs_of(peer));
}
static void test_dshow_backptrs(void)
{
    IBaseFilter *flt = NULL;
    IFilterGraph *g = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt)) &&
        SUCCEEDED(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph, (void **)&g)))
        stress("QueryFilterInfo/JoinFilterGraph", 0, flt, g);
    else CHECK(0, "MediaStreamFilter / FilterGraph");
    if (flt) IBaseFilter_Release(flt);
    if (g) IFilterGraph_Release(g);

    IAMMultiMediaStream *mm = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm)) && mm, "AMMultiMediaStream");
    const GUID *streams[2] = { &CLSID_AMAudioStream, &CLSID_AMDirectDrawStream };
    for (int i = 0; mm && i < 2; i++) {
        IAMMediaStream *as = NULL;
        CHECK(SUCCEEDED(CoCreateInstance(streams[i], NULL, CLSCTX_INPROC_SERVER, &IID_IAMMediaStream, (void **)&as)) && as, "media stream %d", i);
        if (as) {
            stress(i ? "DirectDraw GetMultiMediaStream/JoinAMMultiMediaStream" : "Audio GetMultiMediaStream/JoinAMMultiMediaStream", 1, as, mm);
            IAMMediaStream_Release(as);
        }
    }
    if (mm) IAMMultiMediaStream_Release(mm);

    void *tl = NULL, *grp = NULL;
    IUnknown *node = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, &tl)) && tl) {
        typedef HRESULT (WINAPI *node_t)(void *, IUnknown **, DWORD);
        if (SUCCEEDED(((node_t)(*(void ***)tl)[3])(tl, &node, 128 /* TIMELINE_MAJOR_TYPE_GROUP */)) && node &&
            SUCCEEDED(IUnknown_QueryInterface(node, &kIID_IAMTimelineGroup, &grp)) && grp)
            stress("GetTimeline/SetTimeline", 2, grp, tl);
        else CHECK(0, "timeline group");
        if (grp) IUnknown_Release((IUnknown *)grp);
        if (node) IUnknown_Release(node);
        IUnknown_Release((IUnknown *)tl);
    } else CHECK(0, "AMTimeline");
}

/* ================================================================== 8. XInputGetKeystroke on a PAGE_GUARD out-pointer */
static void test_xinput_guard(void)
{
    HMODULE x = LoadLibraryA("xinput1_4.dll");
    typedef DWORD (WINAPI *ks_t)(DWORD, DWORD, void *);
    ks_t ks = x ? (ks_t)GetProcAddress(x, "XInputGetKeystroke") : NULL;
    CHECK(ks != NULL, "XInputGetKeystroke");
    if (!ks) return;
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    CHECK(pg != NULL, "guard page");
    if (!pg) return;
    DWORD idx[2] = { 0xFF, 0 };
    for (int i = 0; i < 2; i++) {
        DWORD r = ks(idx[i], 0, pg);
        CHECK(r == ERROR_EMPTY || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetKeystroke(%#lx) = %lu", idx[i], r);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(pg, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD),
              "XInputGetKeystroke(%#lx) with nothing queued touched the PAGE_GUARD out-pointer (protect %#lx)", idx[i], mbi.Protect);
    }
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ================================================================== 9. TEB.LastStatusValue from Win32 wrappers */
typedef LONG (WINAPI *get_st_t)(void);
typedef ULONG (WINAPI *set_st_t)(LONG);
typedef ULONG (WINAPI *st2err_t)(LONG);
static get_st_t pRtlGetLastNtStatus;
static set_st_t pRtlSetLastWin32ErrorAndNtStatusFromNtStatus;
static st2err_t pRtlNtStatusToDosError;
static void preset(void) { pRtlSetLastWin32ErrorAndNtStatusFromNtStatus((LONG)0x80000005 /* STATUS_BUFFER_OVERFLOW: a stale marker */); }
static void check_st(const char *what, BOOL ok, LONG want)
{
    DWORD err = GetLastError();
    LONG st = pRtlGetLastNtStatus();
    CHECK(!ok, "%s succeeded", what);
    if (want) CHECK(st == want, "%s: LastStatusValue %#lx, want %#lx", what, (unsigned long)st, (unsigned long)want);
    else CHECK(st != (LONG)0x80000005 && st < 0, "%s: LastStatusValue %#lx not set", what, (unsigned long)st);
    CHECK(err == pRtlNtStatusToDosError(st), "%s: last error %lu vs status %#lx", what, err, (unsigned long)st);
}
static void test_last_nt_status(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlGetLastNtStatus = (get_st_t)GetProcAddress(nt, "RtlGetLastNtStatus");
    pRtlSetLastWin32ErrorAndNtStatusFromNtStatus = (set_st_t)GetProcAddress(nt, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    pRtlNtStatusToDosError = (st2err_t)GetProcAddress(nt, "RtlNtStatusToDosError");
    CHECK(pRtlGetLastNtStatus && pRtlSetLastWin32ErrorAndNtStatusFromNtStatus && pRtlNtStatusToDosError, "ntdll status exports");
    if (!pRtlGetLastNtStatus || !pRtlSetLastWin32ErrorAndNtStatusFromNtStatus || !pRtlNtStatusToDosError) return;
    HANDLE bad = (HANDLE)(ULONG_PTR)0x1234;
    ULONG64 cyc;
    preset(); check_st("QueryThreadCycleTime(bad handle)", QueryThreadCycleTime(bad, &cyc), (LONG)0xC0000008);
    preset(); check_st("QueryProcessCycleTime(bad handle)", QueryProcessCycleTime(bad, &cyc), (LONG)0xC0000008);
    BYTE buf[64] = { 0 };
    SIZE_T ret = 0;
    preset(); check_st("HeapQueryInformation(bad class)", HeapQueryInformation(GetProcessHeap(), (HEAP_INFORMATION_CLASS)99, buf, sizeof buf, &ret), 0);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *cmp_t)(HANDLE, HANDLE);
    cmp_t cmp = kb ? (cmp_t)GetProcAddress(kb, "CompareObjectHandles") : NULL;
    if (cmp) { preset(); check_st("CompareObjectHandles(bad handles)", cmp(bad, (HANDLE)(ULONG_PTR)0x1238), (LONG)0xC0000008); }
    preset(); check_st("CryptProtectMemory(7 bytes)", CryptProtectMemory(buf, 7, CRYPTPROTECTMEMORY_SAME_PROCESS), 0);
    USHORT cnt = 4, groups[4];
    preset(); check_st("GetProcessGroupAffinity(bad handle)", GetProcessGroupAffinity(bad, &cnt, groups), (LONG)0xC0000008);
    preset(); check_st("K32QueryWorkingSetEx(bad handle)", K32QueryWorkingSetEx(bad, buf, sizeof buf), (LONG)0xC0000008);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef BOOL (WINAPI *sd2s_t)(const void *, const void *, DWORD, DWORD, char **, ULONG *);
    sd2s_t sd2s = adv ? (sd2s_t)GetProcAddress(adv, "ConvertSDToStringSDRootDomainA") : NULL;
    if (sd2s && noacc) {
        char *s = NULL;
        ULONG len = 0;
        preset(); check_st("ConvertSDToStringSDRootDomainA(no-access SD)", sd2s(NULL, noacc, 1, 4, &s, &len), (LONG)0xC0000005);
        preset(); check_st("ConvertSDToStringSDRootDomainA(no-access root SID)", sd2s(noacc, buf, 1, 4, &s, &len), (LONG)0xC0000005);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    SetLastError(0);
    CHECK(!SetThreadErrorMode(0x10000, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SetThreadErrorMode(bad mode) err=%lu", GetLastError());
}

/* ================================================================== 10. LRU promotion (appcompat cache, 512 entries) */
static void test_lru_promotion(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *upd_t)(LPCWSTR, HANDLE, BOOL);
    typedef BOOL (WINAPI *chk_t)(LPCWSTR, HANDLE, LPCWSTR, ULONG *);
    upd_t upd = kb ? (upd_t)GetProcAddress(kb, "BaseUpdateAppcompatCache") : NULL;
    chk_t chk = kb ? (chk_t)GetProcAddress(kb, "BaseCheckAppcompatCache") : NULL;
    CHECK(upd && chk, "BaseUpdateAppcompatCache / BaseCheckAppcompatCache");
    if (!upd || !chk) return;
    WCHAR name[64];
    ULONG reason = 0;
    CHECK(upd(L"C:\\w1410\\keep.exe", NULL, FALSE), "insert keep");
    for (int i = 0; i < 600; i++) {
        wsprintfW(name, L"C:\\w1410\\n%d.exe", i);
        CHECK(upd(name, NULL, FALSE), "insert %d", i);
        if (i % 64 == 0) CHECK(chk(L"C:\\w1410\\keep.exe", NULL, NULL, &reason), "keep evicted after %d newer inserts though used", i);
    }
    CHECK(chk(L"C:\\w1410\\keep.exe", NULL, NULL, &reason), "keep.exe missing past 512 inserts");
    CHECK(chk(L"C:\\w1410\\n0.exe", NULL, NULL, &reason), "n0.exe preserved without artificial 512-entry eviction (H20-S1-29, cleared #5542)");
    CHECK(chk(L"C:\\w1410\\n599.exe", NULL, NULL, &reason), "newest entry missing");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, wave_veh);
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_dir, L"%sw1410_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    test_crypt32_commit();
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    g_d2d_create = d2d ? (pD2D1CreateFactory_t)GetProcAddress(d2d, "D2D1CreateFactory") : NULL;
    CHECK(g_d2d_create != NULL, "D2D1CreateFactory");
    if (g_d2d_create) {
        test_d2d1_funlock();
        test_d2d1_atlas_off_lock();
        test_d2d1_effect_cycle_guard();
    }
    test_esent_durability();
    test_concurrent_saves();
    test_dshow_backptrs();
    test_xinput_guard();
    test_last_nt_status();
    test_lru_promotion();

    RemoveDirectoryW(g_dir);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1410_H4_SIBS_D2D_DSHOW_FLUSH FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("WAVE_1410_H4_SIBS_D2D_DSHOW_FLUSH OK (%ld checks)\n", (long)g_pass);
    return 0;
}
