/*
 * Hunt-13 Wave 9A-2 Regression Test:
 *   - H13D-1:  GetCharacterPlacementA(nGlyphs=0) returns 0 + GLE 87 without overwriting output arrays;
 *              GetCharacterPlacementA/W probe GCP_RESULTS, string, and output sub-arrays without crashing.
 *   - H13D-7:  CMpegVideoCodec rejects oversized 16384x16384 RGB32 output without 1 GiB throwing alloc.
 *   - H13D-9:  NtUserRegisterClassExWOW probes wc->lpszClassName / wc->lpszMenuName when CSF_ANSIPROC
 *              and name/menu_name params are NULL.
 *   - H13D-10: quartz.cpp SEH unwind COM refcount leak guards in AddSourceFilterForMoniker,
 *              GraphConfig::Reconnect, AddFilterToCache, PushThroughData, RemoveFilterEx.
 *   - H13D-11: msctf.cpp SEH unwind COM refcount & BSTR leak guards in KeystrokeMgr::KeyDown,
 *              CompositionImpl::terminate_now, and PropertyStore::Load (Unserialize).
 *   - H13D-16: NtGdiMakeFontDir rejects len > W32_MAX_FONT_PATH_CHARS * 2 before allocating.
 *   - H13D-17: CategoryMgr::FindClosestCategory & FilterMapper2::EnumMatchingFilters handle >65536 / >4096
 *              entries without artificial caps while rejecting overflow/unreadable arrays; AddFontMemResourceEx works without throwing std::vector.
 *   - H13D-18: Smoke test PullSplitterFilter, AviDestFilter, DVDNavigatorFilter creation with nothrow pins.
 *   - H13D-19: dshow_classes.cpp SEH unwind COM refcount leak guards in FileWriterPersistStream::Load/Save
 *              and MediaDetImpl::scan_filter_streams (put_Filter).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <msctf.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0139A02u

DEFINE_GUID(T_CLSID_CMpegVideoCodec,   0xfeb50740, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_FileWriter,        0x8596e5f0, 0x0da5, 0x11d0, 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_MediaDet,          0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_CLSID_AviSplitter,       0x1b544c20, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);
DEFINE_GUID(T_CLSID_MPEG1Splitter,     0x336475d0, 0x942a, 0x11ce, 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5);
DEFINE_GUID(T_CLSID_WAVEParser,        0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);
DEFINE_GUID(T_CLSID_AviDest,           0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
DEFINE_GUID(T_CLSID_DVDNavigator,      0x9b8c4620, 0x2c1a, 0x11d0, 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48);
DEFINE_GUID(T_IID_IGraphConfig,        0x03a1eb8e, 0x32bf, 0x4245, 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88);
DEFINE_GUID(T_IID_IMediaDet,           0x65bd0710, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_SUB_MPEG1Payload,        0xe436eb81, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_FORMAT_MPEGVideo,        0x05589f82, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

static void *g_noaccess = NULL;
static void *g_readonly = NULL;

/* ================================================================== H13D-1 */
static void test_h13d_1_gcp(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "H13D-1: CreateCompatibleDC");
    if (!dc) return;

    int dx[8], caret[8];
    UINT order[8];
    WCHAR glyphs[8];
    char outa[8];
    for (int i = 0; i < 8; i++) {
        dx[i] = -7;
        caret[i] = -9;
        order[i] = 0x5A5A5A5Au;
        glyphs[i] = 0x5555;
        outa[i] = 0x5A;
    }

    GCP_RESULTSA ra;
    memset(&ra, 0, sizeof ra);
    ra.lStructSize = sizeof ra;
    ra.lpOutString = outa;
    ra.lpOrder = order;
    ra.lpDx = dx;
    ra.lpCaretPos = caret;
    ra.lpGlyphs = glyphs;
    ra.nGlyphs = 0;
    ra.nMaxFit = 77;

    SetLastError(0);
    DWORD ret = GetCharacterPlacementA(dc, "Hello", 5, 0, &ra, 0);
    DWORD gle = GetLastError();
    CHECK(ret == 0 && gle == ERROR_INVALID_PARAMETER,
          "H13D-1: GCP_A(nGlyphs=0) expected ret=0 gle=87, got ret=%lu gle=%lu",
          (unsigned long)ret, (unsigned long)gle);
    CHECK(ra.nGlyphs == 0 && ra.nMaxFit == 77,
          "H13D-1: GCP_A(nGlyphs=0) modified header nGlyphs=%u nMaxFit=%d",
          ra.nGlyphs, ra.nMaxFit);
    int clean = 1;
    for (int i = 0; i < 8; i++) {
        if (dx[i] != -7 || caret[i] != -9 || order[i] != 0x5A5A5A5Au ||
            glyphs[i] != 0x5555 || outa[i] != 0x5A) clean = 0;
    }
    CHECK(clean, "H13D-1: GCP_A(nGlyphs=0) corrupted output arrays!");

    /* Bad/unmapped pointers must fail cleanly without crashing */
    CHECK(GetCharacterPlacementA(dc, "Hello", 5, 0, (GCP_RESULTSA *)g_noaccess, 0) == 0,
          "H13D-1: GCP_A(noaccess r)");
    CHECK(GetCharacterPlacementA(dc, (LPCSTR)g_noaccess, 5, 0, NULL, 0) == 0,
          "H13D-1: GCP_A(noaccess s)");
    CHECK(GetCharacterPlacementW(dc, L"Hello", 5, 0, (GCP_RESULTSW *)g_noaccess, 0) == 0,
          "H13D-1: GCP_W(noaccess r)");
    CHECK(GetCharacterPlacementW(dc, (LPCWSTR)g_noaccess, 5, 0, NULL, 0) == 0,
          "H13D-1: GCP_W(noaccess s)");

    /* Sub-array read-only/unmapped probes (no crash, no partial write) */
    memset(&ra, 0, sizeof ra);
    ra.lStructSize = sizeof ra;
    ra.nGlyphs = 5;
    ra.lpDx = dx;
    ra.lpCaretPos = (int *)g_readonly;
    dx[0] = -7;
    CHECK(GetCharacterPlacementA(dc, "Hello", 5, 0, &ra, 0) == 0 && dx[0] == -7,
          "H13D-1: GCP_A(readonly lpCaretPos) failed cleanly without partial write");

    memset(&ra, 0, sizeof ra);
    ra.lStructSize = sizeof ra;
    ra.nGlyphs = 5;
    ra.lpOutString = (LPSTR)g_readonly;
    CHECK(GetCharacterPlacementA(dc, "Hello", 5, 0, &ra, 0) == 0,
          "H13D-1: GCP_A(readonly lpOutString)");

    GCP_RESULTSW rw;
    memset(&rw, 0, sizeof rw);
    rw.lStructSize = sizeof rw;
    rw.nGlyphs = 5;
    rw.lpDx = (int *)g_noaccess;
    CHECK(GetCharacterPlacementW(dc, L"Hello", 5, 0, &rw, 0) == 0,
          "H13D-1: GCP_W(noaccess lpDx)");

    /* Valid call still succeeds */
    memset(&ra, 0, sizeof ra);
    ra.lStructSize = sizeof ra;
    ra.nGlyphs = 8;
    ra.lpOutString = outa;
    ra.lpDx = dx;
    ret = GetCharacterPlacementA(dc, "Hello", 5, 0, &ra, 0);
    CHECK(ret != 0 && ra.nGlyphs == 5 && !memcmp(outa, "Hello", 5) && dx[0] > 0,
          "H13D-1: GCP_A valid call");

    DeleteDC(dc);
}

/* ================================================================== H13D-9 & H13D-16 */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} T_UNICODE_STRING;

typedef WORD (WINAPI *pNtUserRegisterClassExWOW_t)(
    const WNDCLASSEXW *, T_UNICODE_STRING *, T_UNICODE_STRING *, void *, DWORD, DWORD, DWORD *);
typedef ULONG (WINAPI *pNtGdiMakeFontDir_t)(
    DWORD, BYTE *, UINT, const WCHAR *, UINT);

static void test_h13d_9_16_win32u(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "H13D-9/16: LoadLibrary win32u");
    if (!w32) return;

    pNtUserRegisterClassExWOW_t pReg = (pNtUserRegisterClassExWOW_t)GetProcAddress(w32, "NtUserRegisterClassExWOW");
    CHECK(pReg != NULL, "H13D-9: GetProcAddress NtUserRegisterClassExWOW");
    if (pReg) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof wc);
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = DefWindowProcA;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = (LPCWSTR)g_noaccess;
        WORD atom = pReg(&wc, NULL, NULL, NULL, 0, 1 /* CSF_ANSIPROC */, NULL);
        CHECK(atom == 0, "H13D-9: CSF_ANSIPROC bad wc.lpszClassName returned %u", (unsigned)atom);

        wc.lpszClassName = L"H13D9ClsTest";
        wc.lpszMenuName = (LPCWSTR)g_noaccess;
        atom = pReg(&wc, NULL, NULL, NULL, 0, 1 /* CSF_ANSIPROC */, NULL);
        CHECK(atom == 0, "H13D-9: CSF_ANSIPROC bad wc.lpszMenuName returned %u", (unsigned)atom);

        wc.lpszClassName = (LPCWSTR)g_noaccess;
        wc.lpszMenuName = NULL;
        atom = pReg(&wc, NULL, NULL, NULL, 0, 0, NULL);
        CHECK(atom == 0, "H13D-9: unicode bad wc.lpszClassName returned %u", (unsigned)atom);
    }

    pNtGdiMakeFontDir_t pMfd = (pNtGdiMakeFontDir_t)GetProcAddress(w32, "NtGdiMakeFontDir");
    CHECK(pMfd != NULL, "H13D-16: GetProcAddress NtGdiMakeFontDir");
    if (pMfd) {
        /* Find any real font file in C:\windows\fonts to make len > 65536*2 distinguish cap vs uncapped */
        WCHAR font_path[MAX_PATH] = { 0 };
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(L"C:\\windows\\fonts\\*.ttf", &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            swprintf(font_path, MAX_PATH, L"C:\\windows\\fonts\\%ls", fd.cFileName);
            FindClose(hf);
        }
        BYTE dirbuf[512];
        memset(dirbuf, 0, sizeof dirbuf);
        const UINT over_bytes = (65536u + 1u) * sizeof(WCHAR);
        WCHAR *big_path = (WCHAR *)VirtualAlloc(NULL, over_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big_path != NULL, "H13D-16: VirtualAlloc big_path");
        if (big_path) {
            memset(big_path, 0, over_bytes);
            if (font_path[0]) {
                wcscpy(big_path, font_path);
                ULONG ok_r = pMfd(0, dirbuf, sizeof dirbuf, font_path, (UINT)((wcslen(font_path) + 1) * sizeof(WCHAR)));
                CHECK(ok_r != 0, "H13D-16: NtGdiMakeFontDir valid font baseline failed");
                ULONG over_r = pMfd(0, dirbuf, sizeof dirbuf, big_path, over_bytes);
                CHECK(over_r == 0, "H13D-16: NtGdiMakeFontDir len=%u (>65536 chars) expected 0, got %lu",
                      (unsigned)over_bytes, (unsigned long)over_r);
            } else {
                wcscpy(big_path, L"C:\\nonexistent.ttf");
                ULONG over_r = pMfd(0, dirbuf, sizeof dirbuf, big_path, over_bytes);
                CHECK(over_r == 0, "H13D-16: NtGdiMakeFontDir oversized len expected 0, got %lu",
                      (unsigned long)over_r);
            }
            VirtualFree(big_path, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== H13D-7 */
static const BYTE k_m1v_data[120] = {
    0x00, 0x00, 0x01, 0xb3, 0x02, 0x00, 0x18, 0x13, 0xff, 0xff, 0xe0, 0x18, 0x00, 0x00, 0x01, 0xb8,
    0x00, 0x08, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0xff, 0xf8, 0x00, 0x00, 0x01, 0x01,
    0x13, 0xf2, 0x14, 0xa5, 0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0x02,
    0x13, 0xf2, 0x14, 0xa5, 0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0xb3,
    0x02, 0x00, 0x18, 0x13, 0xff, 0xff, 0xe0, 0x18, 0x00, 0x00, 0x01, 0xb8, 0x00, 0x08, 0x00, 0xc0,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0xff, 0xf8, 0x00, 0x00, 0x01, 0x01, 0x13, 0xf2, 0x14, 0xa5,
    0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0x02, 0x13, 0xf2, 0x14, 0xa5,
    0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22,
};

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE *buf;
    LONG cap;
    LONG actual;
} BufSample;

static HRESULT WINAPI bs_qi(IMediaSample *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        InterlockedIncrement(&((BufSample *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bs_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((BufSample *)s)->ref); }
static ULONG WINAPI bs_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((BufSample *)s)->ref); }
static HRESULT WINAPI bs_getptr(IMediaSample *s, BYTE **p) { *p = ((BufSample *)s)->buf; return S_OK; }
static LONG WINAPI bs_getsize(IMediaSample *s) { return ((BufSample *)s)->cap; }
static HRESULT WINAPI bs_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { *a = 0; *b = 400000; return S_OK; }
static HRESULT WINAPI bs_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI bs_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI bs_setsync(IMediaSample *s, BOOL b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI bs_ispreroll(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI bs_setpreroll(IMediaSample *s, BOOL b) { (void)s; (void)b; return S_OK; }
static LONG WINAPI bs_getactual(IMediaSample *s) { return ((BufSample *)s)->actual; }
static HRESULT WINAPI bs_setactual(IMediaSample *s, LONG n) { ((BufSample *)s)->actual = n; return S_OK; }
static HRESULT WINAPI bs_getmt(IMediaSample *s, AM_MEDIA_TYPE **p) { (void)s; *p = NULL; return S_FALSE; }
static HRESULT WINAPI bs_setmt(IMediaSample *s, AM_MEDIA_TYPE *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI bs_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI bs_setdisc(IMediaSample *s, BOOL b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI bs_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI bs_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_bs_vtbl = {
    bs_qi, bs_addref, bs_release, bs_getptr, bs_getsize, bs_gettime, bs_settime,
    bs_issync, bs_setsync, bs_ispreroll, bs_setpreroll, bs_getactual, bs_setactual,
    bs_getmt, bs_setmt, bs_isdisc, bs_setdisc, bs_getmtime, bs_setmtime
};

typedef struct {
    IMemAllocator iface;
    LONG ref;
    BufSample out_smp;
    BYTE out_buf[4096];
} SmallAlloc;

static HRESULT WINAPI sa_qi(IMemAllocator *a, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMemAllocator)) {
        InterlockedIncrement(&((SmallAlloc *)a)->ref);
        *out = a;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sa_addref(IMemAllocator *a) { return (ULONG)InterlockedIncrement(&((SmallAlloc *)a)->ref); }
static ULONG WINAPI sa_release(IMemAllocator *a) { return (ULONG)InterlockedDecrement(&((SmallAlloc *)a)->ref); }
static HRESULT WINAPI sa_setprops(IMemAllocator *a, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{
    (void)a;
    if (act) { *act = *req; act->cbBuffer = 4096; act->cBuffers = 1; }
    return S_OK;
}
static HRESULT WINAPI sa_getprops(IMemAllocator *a, ALLOCATOR_PROPERTIES *p)
{
    (void)a;
    p->cBuffers = 1; p->cbBuffer = 4096; p->cbAlign = 1; p->cbPrefix = 0;
    return S_OK;
}
static HRESULT WINAPI sa_commit(IMemAllocator *a) { (void)a; return S_OK; }
static HRESULT WINAPI sa_decommit(IMemAllocator *a) { (void)a; return S_OK; }
static HRESULT WINAPI sa_getbuf(IMemAllocator *a, IMediaSample **pp, REFERENCE_TIME *s, REFERENCE_TIME *e, DWORD f)
{
    SmallAlloc *sa = (SmallAlloc *)a;
    (void)s; (void)e; (void)f;
    sa->out_smp.iface.lpVtbl = &g_bs_vtbl;
    sa->out_smp.ref = 1;
    sa->out_smp.buf = sa->out_buf;
    sa->out_smp.cap = sizeof(sa->out_buf);
    sa->out_smp.actual = 0;
    *pp = &sa->out_smp.iface;
    return S_OK;
}
static HRESULT WINAPI sa_relbuf(IMemAllocator *a, IMediaSample *p) { (void)a; (void)p; return S_OK; }

static IMemAllocatorVtbl g_sa_vtbl = {
    sa_qi, sa_addref, sa_release, sa_setprops, sa_getprops, sa_commit, sa_decommit, sa_getbuf, sa_relbuf
};

typedef struct {
    IPin iface;
    IMemInputPin mem_iface;
    LONG ref;
    IPin *peer;
    SmallAlloc *alloc;
    int delivered;
    int throw_disconnect;
    int throw_eos;
    int throw_connected_to;
    int throw_query_dir;
    PIN_DIRECTION dir;
} MockPin;

static MockPin *pin_from_mem(IMemInputPin *m)
{
    return (MockPin *)((BYTE *)m - offsetof(MockPin, mem_iface));
}

static HRESULT WINAPI mp_qi(IPin *p, REFIID iid, void **out)
{
    MockPin *mp = (MockPin *)p;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&mp->ref);
        *out = &mp->iface;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IMemInputPin)) {
        InterlockedIncrement(&mp->ref);
        *out = &mp->mem_iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IPin *p) { return (ULONG)InterlockedIncrement(&((MockPin *)p)->ref); }
static ULONG WINAPI mp_release(IPin *p) { return (ULONG)InterlockedDecrement(&((MockPin *)p)->ref); }
static HRESULT WINAPI mp_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return S_OK; }
static HRESULT WINAPI mp_recconn(IPin *p, IPin *c, const AM_MEDIA_TYPE *mt)
{
    MockPin *mp = (MockPin *)p;
    (void)mt;
    mp->peer = c;
    return S_OK;
}
static HRESULT WINAPI mp_disconnect(IPin *p)
{
    MockPin *mp = (MockPin *)p;
    if (mp->throw_disconnect) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    mp->peer = NULL;
    return S_OK;
}
static HRESULT WINAPI mp_connectedto(IPin *p, IPin **pp)
{
    MockPin *mp = (MockPin *)p;
    if (mp->throw_connected_to) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (!mp->peer) { *pp = NULL; return VFW_E_NOT_CONNECTED; }
    IPin_AddRef(mp->peer);
    *pp = mp->peer;
    return S_OK;
}
static HRESULT WINAPI mp_connmt(IPin *p, AM_MEDIA_TYPE *mt) { (void)p; memset(mt, 0, sizeof *mt); return S_OK; }
static HRESULT WINAPI mp_qinfo(IPin *p, PIN_INFO *pi)
{
    MockPin *mp = (MockPin *)p;
    memset(pi, 0, sizeof *pi);
    pi->dir = mp->dir;
    wcscpy(pi->achName, L"Mock");
    return S_OK;
}
static HRESULT WINAPI mp_qdir(IPin *p, PIN_DIRECTION *d)
{
    MockPin *mp = (MockPin *)p;
    if (mp->throw_query_dir) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    *d = mp->dir;
    return S_OK;
}
static HRESULT WINAPI mp_qid(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_qaccept(IPin *p, const AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI mp_enummt(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_qinternal(IPin *p, IPin **ap, ULONG *n) { (void)p; (void)ap; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI mp_eos(IPin *p)
{
    MockPin *mp = (MockPin *)p;
    if (mp->throw_eos) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mp_bflush(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mp_eflush(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mp_newseg(IPin *p, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)p; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_mp_vtbl = {
    mp_qi, mp_addref, mp_release, mp_connect, mp_recconn, mp_disconnect, mp_connectedto,
    mp_connmt, mp_qinfo, mp_qdir, mp_qid, mp_qaccept, mp_enummt, mp_qinternal,
    mp_eos, mp_bflush, mp_eflush, mp_newseg
};

static HRESULT WINAPI mm_qi(IMemInputPin *m, REFIID iid, void **out) { return mp_qi(&pin_from_mem(m)->iface, iid, out); }
static ULONG WINAPI mm_addref(IMemInputPin *m) { return mp_addref(&pin_from_mem(m)->iface); }
static ULONG WINAPI mm_release(IMemInputPin *m) { return mp_release(&pin_from_mem(m)->iface); }
static HRESULT WINAPI mm_getalloc(IMemInputPin *m, IMemAllocator **pp)
{
    MockPin *mp = pin_from_mem(m);
    if (!mp->alloc) return VFW_E_NO_ALLOCATOR;
    IMemAllocator_AddRef(&mp->alloc->iface);
    *pp = &mp->alloc->iface;
    return S_OK;
}
static HRESULT WINAPI mm_notifyalloc(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI mm_getreq(IMemInputPin *m, ALLOCATOR_PROPERTIES *p)
{
    (void)m;
    p->cBuffers = 1; p->cbBuffer = 4096; p->cbAlign = 1; p->cbPrefix = 0;
    return S_OK;
}
static HRESULT WINAPI mm_receive(IMemInputPin *m, IMediaSample *s)
{
    (void)s;
    pin_from_mem(m)->delivered++;
    return S_OK;
}
static HRESULT WINAPI mm_recmult(IMemInputPin *m, IMediaSample **s, long n, long *done) { (void)m; (void)s; (void)n; *done = 0; return S_OK; }
static HRESULT WINAPI mm_canblock(IMemInputPin *m) { (void)m; return S_FALSE; }

static IMemInputPinVtbl g_mm_vtbl = {
    mm_qi, mm_addref, mm_release, mm_getalloc, mm_notifyalloc, mm_getreq, mm_receive, mm_recmult, mm_canblock
};

static void test_h13d_7_mpeg_video_cap(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMpegVideoCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H13D-7: create CMpegVideoCodec hr=%#lx", (unsigned long)hr);
    if (!flt) return;

    IPin *in = NULL, *out = NULL;
    IMemInputPin *mip = NULL;
    SmallAlloc salloc;
    memset(&salloc, 0, sizeof salloc);
    salloc.iface.lpVtbl = &g_sa_vtbl;
    salloc.ref = 1;

    MockPin src, sink;
    memset(&src, 0, sizeof src);
    src.iface.lpVtbl = &g_mp_vtbl; src.mem_iface.lpVtbl = &g_mm_vtbl; src.ref = 1; src.dir = PINDIR_OUTPUT;
    memset(&sink, 0, sizeof sink);
    sink.iface.lpVtbl = &g_mp_vtbl; sink.mem_iface.lpVtbl = &g_mm_vtbl; sink.ref = 1; sink.dir = PINDIR_INPUT; sink.alloc = &salloc;

    VIDEOINFOHEADER iv, ov;
    memset(&iv, 0, sizeof iv); memset(&ov, 0, sizeof ov);
    iv.bmiHeader.biSize = ov.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    iv.bmiHeader.biWidth = 32; iv.bmiHeader.biHeight = 24; iv.bmiHeader.biPlanes = 1;
    ov.bmiHeader.biWidth = 16384; ov.bmiHeader.biHeight = 16384; ov.bmiHeader.biPlanes = 1;
    ov.bmiHeader.biBitCount = 32;
    ov.bmiHeader.biSizeImage = 4096;

    AM_MEDIA_TYPE it, ot;
    memset(&it, 0, sizeof it); memset(&ot, 0, sizeof ot);
    it.majortype = ot.majortype = MEDIATYPE_Video;
    it.subtype = T_SUB_MPEG1Payload; it.formattype = T_FORMAT_MPEGVideo; it.cbFormat = sizeof iv; it.pbFormat = (BYTE *)&iv;
    ot.subtype = MEDIASUBTYPE_RGB32; ot.formattype = FORMAT_VideoInfo; ot.cbFormat = sizeof ov; ot.pbFormat = (BYTE *)&ov;
    ot.lSampleSize = 4096;

    CHECK(IBaseFilter_FindPin(flt, L"In", &in) == S_OK && in, "H13D-7: FindPin In");
    CHECK(IBaseFilter_FindPin(flt, L"Out", &out) == S_OK && out, "H13D-7: FindPin Out");
    if (in && out) {
        hr = IPin_ReceiveConnection(in, &src.iface, &it);
        CHECK(hr == S_OK, "H13D-7: ReceiveConnection hr=%#lx", (unsigned long)hr);
        if (hr == S_OK) {
            hr = IPin_Connect(out, &sink.iface, &ot);
            CHECK(hr == S_OK, "H13D-7: Connect Out 16384x16384 hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mip) == S_OK && mip) {
                IBaseFilter_Run(flt, 0);
                BufSample smp;
                memset(&smp, 0, sizeof smp);
                smp.iface.lpVtbl = &g_bs_vtbl;
                smp.ref = 1;
                smp.buf = (BYTE *)k_m1v_data;
                smp.cap = (LONG)sizeof(k_m1v_data);
                smp.actual = (LONG)sizeof(k_m1v_data);
                IMemInputPin_Receive(mip, &smp.iface);
                IPin_EndOfStream(in);
                CHECK(sink.delivered == 0,
                      "H13D-7: 16384x16384 RGB32 frame must be rejected, delivered=%d", sink.delivered);
                IBaseFilter_Stop(flt);
                IMemInputPin_Release(mip);
            }
            IPin_Disconnect(out);
            IPin_Disconnect(in);
        }
    }
    if (out) IPin_Release(out);
    if (in) IPin_Release(in);
    IBaseFilter_Release(flt);
}

/* ================================================================== H13D-10 & H13D-19 mocks */
typedef struct {
    IEnumPins iface;
    LONG ref;
    IPin *pin;
    int idx;
} SingleEnumPins;

static HRESULT WINAPI sep_qi(IEnumPins *e, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumPins)) {
        InterlockedIncrement(&((SingleEnumPins *)e)->ref);
        *out = e;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sep_addref(IEnumPins *e) { return (ULONG)InterlockedIncrement(&((SingleEnumPins *)e)->ref); }
static ULONG WINAPI sep_release(IEnumPins *e) { return (ULONG)InterlockedDecrement(&((SingleEnumPins *)e)->ref); }
static HRESULT WINAPI sep_next(IEnumPins *e, ULONG c, IPin **pp, ULONG *got)
{
    SingleEnumPins *se = (SingleEnumPins *)e;
    if (se->idx == 0 && c >= 1 && se->pin) {
        se->idx = 1;
        IPin_AddRef(se->pin);
        pp[0] = se->pin;
        if (got) *got = 1;
        return S_OK;
    }
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI sep_skip(IEnumPins *e, ULONG c) { ((SingleEnumPins *)e)->idx += (int)c; return S_OK; }
static HRESULT WINAPI sep_reset(IEnumPins *e) { ((SingleEnumPins *)e)->idx = 0; return S_OK; }
static HRESULT WINAPI sep_clone(IEnumPins *e, IEnumPins **pp) { (void)e; *pp = NULL; return E_NOTIMPL; }

static IEnumPinsVtbl g_sep_vtbl = { sep_qi, sep_addref, sep_release, sep_next, sep_skip, sep_reset, sep_clone };

typedef struct {
    IBaseFilter iface;
    LONG ref;
    int throw_leave;
    SingleEnumPins *ep;
} ThrowFilter;

static HRESULT WINAPI tf_qi(IBaseFilter *f, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) ||
        IsEqualIID(iid, &IID_IMediaFilter) || IsEqualIID(iid, &IID_IBaseFilter)) {
        InterlockedIncrement(&((ThrowFilter *)f)->ref);
        *out = f;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tf_addref(IBaseFilter *f) { return (ULONG)InterlockedIncrement(&((ThrowFilter *)f)->ref); }
static ULONG WINAPI tf_release(IBaseFilter *f) { return (ULONG)InterlockedDecrement(&((ThrowFilter *)f)->ref); }
static HRESULT WINAPI tf_getclsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI tf_stop(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI tf_pause(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI tf_run(IBaseFilter *f, REFERENCE_TIME t) { (void)f; (void)t; return S_OK; }
static HRESULT WINAPI tf_getstate(IBaseFilter *f, DWORD ms, FILTER_STATE *s) { (void)f; (void)ms; *s = State_Stopped; return S_OK; }
static HRESULT WINAPI tf_setsync(IBaseFilter *f, IReferenceClock *c) { (void)f; (void)c; return S_OK; }
static HRESULT WINAPI tf_getsync(IBaseFilter *f, IReferenceClock **c) { (void)f; *c = NULL; return S_OK; }
static HRESULT WINAPI tf_enumpins(IBaseFilter *f, IEnumPins **pp)
{
    ThrowFilter *tf = (ThrowFilter *)f;
    if (!tf->ep) { *pp = NULL; return E_NOTIMPL; }
    tf->ep->idx = 0;
    InterlockedIncrement(&tf->ep->ref);
    *pp = &tf->ep->iface;
    return S_OK;
}
static HRESULT WINAPI tf_findpin(IBaseFilter *f, LPCWSTR id, IPin **pp) { (void)f; (void)id; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tf_qinfo(IBaseFilter *f, FILTER_INFO *fi) { (void)f; memset(fi, 0, sizeof *fi); return S_OK; }
static HRESULT WINAPI tf_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR n)
{
    ThrowFilter *tf = (ThrowFilter *)f;
    (void)n;
    if (!g && tf->throw_leave) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tf_vendor(IBaseFilter *f, LPWSTR *v) { (void)f; *v = NULL; return E_NOTIMPL; }

static IBaseFilterVtbl g_tf_vtbl = {
    tf_qi, tf_addref, tf_release, tf_getclsid, tf_stop, tf_pause, tf_run, tf_getstate,
    tf_setsync, tf_getsync, tf_enumpins, tf_findpin, tf_qinfo, tf_join, tf_vendor
};

typedef struct {
    IMoniker iface;
    LONG ref;
} ThrowMoniker;

static HRESULT WINAPI tm_qi(IMoniker *m, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMoniker)) {
        InterlockedIncrement(&((ThrowMoniker *)m)->ref);
        *out = m;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tm_addref(IMoniker *m) { return (ULONG)InterlockedIncrement(&((ThrowMoniker *)m)->ref); }
static ULONG WINAPI tm_release(IMoniker *m) { return (ULONG)InterlockedDecrement(&((ThrowMoniker *)m)->ref); }
static HRESULT WINAPI tm_stub(IMoniker *m, ...) { (void)m; return E_NOTIMPL; }
static HRESULT WINAPI tm_bind(IMoniker *m, IBindCtx *bc, IMoniker *left, REFIID riid, void **out)
{
    (void)m; (void)bc; (void)left; (void)riid; (void)out;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_FAIL;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMoniker *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMoniker *);
    ULONG   (WINAPI *Release)(IMoniker *);
    void   *pad[5]; /* IPersist + IPersistStream (slots 3..7) */
    HRESULT (WINAPI *BindToObject)(IMoniker *, IBindCtx *, IMoniker *, REFIID, void **);
} MiniMonikerVtbl;

static MiniMonikerVtbl g_tm_vtbl = {
    tm_qi, tm_addref, tm_release,
    { (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub },
    tm_bind
};

typedef struct T_IGraphConfig T_IGraphConfig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGraphConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGraphConfig *);
    ULONG   (WINAPI *Release)(T_IGraphConfig *);
    HRESULT (WINAPI *Reconnect)(T_IGraphConfig *, IPin *, IPin *, const AM_MEDIA_TYPE *, IBaseFilter *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(T_IGraphConfig *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(T_IGraphConfig *, IEnumFilters **);
    HRESULT (WINAPI *RemoveFilterFromCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *GetStartTime)(T_IGraphConfig *, REFERENCE_TIME *);
    HRESULT (WINAPI *PushThroughData)(T_IGraphConfig *, IPin *, void *, HANDLE);
    HRESULT (WINAPI *SetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD);
    HRESULT (WINAPI *GetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD *);
    HRESULT (WINAPI *RemoveFilterEx)(T_IGraphConfig *, IBaseFilter *, DWORD);
} T_IGraphConfigVtbl;
struct T_IGraphConfig { const T_IGraphConfigVtbl *lpVtbl; };

static void test_h13d_10_quartz_unwind(void)
{
    IFilterGraph2 *fg = NULL;
    T_IGraphConfig *gc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
    CHECK(hr == S_OK && fg, "H13D-10: CoCreateInstance FilterGraph hr=%#lx", (unsigned long)hr);
    if (!fg) return;
    hr = IFilterGraph2_QueryInterface(fg, &T_IID_IGraphConfig, (void **)&gc);
    CHECK(hr == S_OK && gc, "H13D-10: QI IGraphConfig hr=%#lx", (unsigned long)hr);
    if (!gc) { IFilterGraph2_Release(fg); return; }

    /* 10a: RemoveFilterEx(REMFILTERF_LEAVECONNECTED) unwind in JoinFilterGraph */
    ThrowFilter tf = { { &g_tf_vtbl }, 1, 0, NULL };
    CHECK(IFilterGraph2_AddFilter(fg, &tf.iface, L"TF") == S_OK, "H13D-10a: AddFilter");
    LONG before = tf.ref;
    tf.throw_leave = 1;
    int caught = CATCH_EXC(gc->lpVtbl->RemoveFilterEx(gc, &tf.iface, 1 /* REMFILTERF_LEAVECONNECTED */));
    CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13D-10a: caught SEH from JoinFilterGraph");
    tf.throw_leave = 0;
    CHECK(IFilterGraph2_RemoveFilter(fg, &tf.iface) == S_OK, "H13D-10a: RemoveFilter cleanup");
    CHECK(tf.ref == 1, "H13D-10a: RemoveFilterEx leaked FilterBox pin (ref=%ld, before=%ld)", (long)tf.ref, (long)before);

    /* 10b: AddSourceFilterForMoniker unwind in BindToObject */
    ThrowMoniker mk = { { (IMonikerVtbl *)&g_tm_vtbl }, 1 };
    IBaseFilter *outf = NULL;
    caught = CATCH_EXC(IFilterGraph2_AddSourceFilterForMoniker(fg, &mk.iface, NULL, L"Src", &outf));
    CHECK(caught && mk.ref == 1, "H13D-10b: AddSourceFilterForMoniker leaked mk (ref=%ld)", (long)mk.ref);

    /* 10c: Reconnect unwind in Disconnect */
    MockPin pout, pin;
    memset(&pout, 0, sizeof pout); memset(&pin, 0, sizeof pin);
    pout.iface.lpVtbl = &g_mp_vtbl; pout.ref = 1; pout.dir = PINDIR_OUTPUT; pout.throw_disconnect = 1;
    pin.iface.lpVtbl = &g_mp_vtbl; pin.ref = 1; pin.dir = PINDIR_INPUT;
    caught = CATCH_EXC(gc->lpVtbl->Reconnect(gc, &pout.iface, &pin.iface, NULL, NULL, NULL, 0));
    CHECK(caught && pout.ref == 1 && pin.ref == 1,
          "H13D-10c: Reconnect leaked pins (pout=%ld pin=%ld)", (long)pout.ref, (long)pin.ref);

    /* 10d: PushThroughData unwind in EndOfStream */
    pout.throw_disconnect = 0;
    pout.peer = &pin.iface;
    pin.throw_eos = 1;
    caught = CATCH_EXC(gc->lpVtbl->PushThroughData(gc, &pout.iface, NULL, NULL));
    CHECK(caught && pin.ref == 1,
          "H13D-10d: PushThroughData leaked peer (pin=%ld)", (long)pin.ref);

    /* 10e: AddFilterToCache unwind in ConnectedTo */
    pin.throw_eos = 0;
    pin.throw_connected_to = 1;
    SingleEnumPins sep = { { &g_sep_vtbl }, 1, &pin.iface, 0 };
    ThrowFilter cf = { { &g_tf_vtbl }, 1, 0, &sep };
    caught = CATCH_EXC(gc->lpVtbl->AddFilterToCache(gc, &cf.iface));
    CHECK(caught && pin.ref == 1 && sep.ref == 1,
          "H13D-10e: AddFilterToCache leaked pins (pin=%ld sep=%ld)", (long)pin.ref, (long)sep.ref);

    gc->lpVtbl->Release(gc);
    IFilterGraph2_Release(fg);
}

/* ================================================================== H13D-11 */
typedef struct {
    ITfKeyEventSink iface;
    LONG ref;
} ThrowKeySink;

static HRESULT WINAPI tks_qi(ITfKeyEventSink *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfKeyEventSink)) {
        InterlockedIncrement(&((ThrowKeySink *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tks_addref(ITfKeyEventSink *s) { return (ULONG)InterlockedIncrement(&((ThrowKeySink *)s)->ref); }
static ULONG WINAPI tks_release(ITfKeyEventSink *s) { return (ULONG)InterlockedDecrement(&((ThrowKeySink *)s)->ref); }
static HRESULT WINAPI tks_setfocus(ITfKeyEventSink *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI tks_testdown(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e) { (void)s; (void)c; (void)w; (void)l; *e = FALSE; return S_OK; }
static HRESULT WINAPI tks_testup(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e) { (void)s; (void)c; (void)w; (void)l; *e = FALSE; return S_OK; }
static HRESULT WINAPI tks_keydown(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e)
{
    (void)s; (void)c; (void)w; (void)l; (void)e;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tks_keyup(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e) { (void)s; (void)c; (void)w; (void)l; *e = FALSE; return S_OK; }
static HRESULT WINAPI tks_pres(ITfKeyEventSink *s, ITfContext *c, REFGUID g, BOOL *e) { (void)s; (void)c; (void)g; *e = FALSE; return S_OK; }

static ITfKeyEventSinkVtbl g_tks_vtbl = {
    tks_qi, tks_addref, tks_release, tks_setfocus, tks_testdown, tks_testup, tks_keydown, tks_keyup, tks_pres
};

static ULONG peek_ref(void *unk)
{
    IUnknown *u = (IUnknown *)unk;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* Mock ITfContext & ITfDocumentMgr to trigger focus->Release() SEH unwind in dispatch_key (R1 #3) */
typedef struct {
    IUnknown iface;
    LONG ref;
} DummyCtx;

static HRESULT WINAPI dctx_qi(IUnknown *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfContext)) {
        InterlockedIncrement(&((DummyCtx *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dctx_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyCtx *)s)->ref); }
static ULONG WINAPI dctx_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyCtx *)s)->ref); }
static IUnknownVtbl g_dctx_vtbl = { dctx_qi, dctx_addref, dctx_release };

typedef struct {
    ITfDocumentMgr iface;
    LONG ref;
    ITfThreadMgr *tm;
    DummyCtx *top_ctx;
    int throw_release;
} ThrowFocusDocMgr;

static HRESULT WINAPI tdm_qi(ITfDocumentMgr *d, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfDocumentMgr)) {
        InterlockedIncrement(&((ThrowFocusDocMgr *)d)->ref);
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tdm_addref(ITfDocumentMgr *d) { return (ULONG)InterlockedIncrement(&((ThrowFocusDocMgr *)d)->ref); }
static ULONG WINAPI tdm_release(ITfDocumentMgr *d)
{
    ThrowFocusDocMgr *td = (ThrowFocusDocMgr *)d;
    ULONG r = (ULONG)InterlockedDecrement(&td->ref);
    if (td->throw_release) {
        td->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI tdm_stub(ITfDocumentMgr *d, ...) { (void)d; return E_NOTIMPL; }
static HRESULT WINAPI tdm_gettop(ITfDocumentMgr *d, ITfContext **pp)
{
    ThrowFocusDocMgr *td = (ThrowFocusDocMgr *)d;
    InterlockedIncrement(&td->top_ctx->ref);
    *pp = (ITfContext *)&td->top_ctx->iface;
    /* Drop ThreadMgr's own ComHolder ref so dispatch_key's unref_holder(fh) invokes tdm_release */
    ITfThreadMgr_SetFocus(td->tm, NULL);
    td->throw_release = 1;
    return S_OK;
}
static ITfDocumentMgrVtbl g_tdm_vtbl = {
    tdm_qi, tdm_addref, tdm_release,
    (void *)tdm_stub, (void *)tdm_stub, (void *)tdm_stub,
    tdm_gettop, (void *)tdm_stub, (void *)tdm_stub
};

/* Mock ITfCompositionSink for CompositionImpl::terminate_now SEH unwind (H13D-11 / R1 #4) */
typedef struct {
    ITfCompositionSink iface;
    LONG ref;
} ThrowCompSink;

static HRESULT WINAPI tcs_qi(ITfCompositionSink *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfCompositionSink)) {
        InterlockedIncrement(&((ThrowCompSink *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcs_addref(ITfCompositionSink *s) { return (ULONG)InterlockedIncrement(&((ThrowCompSink *)s)->ref); }
static ULONG WINAPI tcs_release(ITfCompositionSink *s) { return (ULONG)InterlockedDecrement(&((ThrowCompSink *)s)->ref); }
static HRESULT WINAPI tcs_term(ITfCompositionSink *s, TfEditCookie ec, ITfComposition *c)
{
    (void)s; (void)ec; (void)c;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static ITfCompositionSinkVtbl g_tcs_vtbl = { tcs_qi, tcs_addref, tcs_release, tcs_term };

/* Mock stream + loader + ITfProperty for context_unserialize_property SEH unwind (H13D-11 / R1 #2 & #4) */
typedef struct {
    ISequentialStream iface;
    LONG ref;
    int throw_read;
    int throw_release;
    BYTE payload[16];
    ULONG payload_len;
} UnsecStream;

static HRESULT WINAPI us_qi(ISequentialStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&((UnsecStream *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI us_addref(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((UnsecStream *)s)->ref); }
static ULONG WINAPI us_release(ISequentialStream *s)
{
    UnsecStream *u = (UnsecStream *)s;
    ULONG r = (ULONG)InterlockedDecrement(&u->ref);
    if (u->throw_release) {
        u->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI us_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *got)
{
    UnsecStream *u = (UnsecStream *)s;
    if (u->throw_read) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    ULONG n = cb < u->payload_len ? cb : u->payload_len;
    memcpy(pv, u->payload, n);
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI us_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *wr)
{ (void)s; (void)pv; (void)cb; if (wr) *wr = 0; return E_NOTIMPL; }
static ISequentialStreamVtbl g_us_vtbl = { us_qi, us_addref, us_release, us_read, us_write };

typedef struct {
    ITfPersistentPropertyLoaderACP iface;
    LONG ref;
    UnsecStream *stm;
} MockPropLoader;

static HRESULT WINAPI mpl_qi(ITfPersistentPropertyLoaderACP *l, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfPersistentPropertyLoaderACP)) {
        InterlockedIncrement(&((MockPropLoader *)l)->ref);
        *out = l;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpl_addref(ITfPersistentPropertyLoaderACP *l) { return (ULONG)InterlockedIncrement(&((MockPropLoader *)l)->ref); }
static ULONG WINAPI mpl_release(ITfPersistentPropertyLoaderACP *l) { return (ULONG)InterlockedDecrement(&((MockPropLoader *)l)->ref); }
static HRESULT WINAPI mpl_load(ITfPersistentPropertyLoaderACP *l, const TF_PERSISTENT_PROPERTY_HEADER_ACP *h, IStream **pp)
{
    MockPropLoader *ml = (MockPropLoader *)l;
    (void)h;
    InterlockedIncrement(&ml->stm->ref);
    *pp = (IStream *)&ml->stm->iface;
    return S_OK;
}
static ITfPersistentPropertyLoaderACPVtbl g_mpl_vtbl = { mpl_qi, mpl_addref, mpl_release, mpl_load };

typedef struct {
    ITfProperty iface;
    LONG ref;
    ITfRange *seen_range;
} ThrowProp;

static HRESULT WINAPI tp_qi(ITfProperty *p, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfProperty)) {
        InterlockedIncrement(&((ThrowProp *)p)->ref);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tp_addref(ITfProperty *p) { return (ULONG)InterlockedIncrement(&((ThrowProp *)p)->ref); }
static ULONG WINAPI tp_release(ITfProperty *p) { return (ULONG)InterlockedDecrement(&((ThrowProp *)p)->ref); }
static HRESULT WINAPI tp_stub(ITfProperty *p, ...) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI tp_setval(ITfProperty *p, TfEditCookie ec, ITfRange *r, const VARIANT *v)
{
    ThrowProp *tp = (ThrowProp *)p;
    (void)ec; (void)v;
    tp->seen_range = r;
    if (r) ITfRange_AddRef(r);
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static ITfPropertyVtbl g_tp_vtbl = {
    tp_qi, tp_addref, tp_release,
    (void *)tp_stub, (void *)tp_stub, (void *)tp_stub, (void *)tp_stub,
    (void *)tp_stub, (void *)tp_stub, tp_setval, (void *)tp_stub
};

typedef struct {
    ITfEditSession iface;
    LONG ref;
    ITfContext *ctx;
    int comp_ok;
    int unsec_ok;
} UnwindEditSession;

static HRESULT WINAPI ues_qi(ITfEditSession *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfEditSession)) {
        InterlockedIncrement(&((UnwindEditSession *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ues_addref(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((UnwindEditSession *)s)->ref); }
static ULONG WINAPI ues_release(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((UnwindEditSession *)s)->ref); }
static HRESULT WINAPI ues_do(ITfEditSession *s, TfEditCookie ec)
{
    UnwindEditSession *u = (UnwindEditSession *)s;
    /* 11c: CompositionImpl::terminate_now SEH unwind */
    ITfContextComposition *cc = NULL;
    ITfRange *rng = NULL;
    if (ITfContext_QueryInterface(u->ctx, &IID_ITfContextComposition, (void **)&cc) == S_OK && cc &&
        ITfContext_GetStart(u->ctx, ec, &rng) == S_OK && rng) {
        ThrowCompSink cs = { { &g_tcs_vtbl }, 1 };
        ITfComposition *comp = NULL;
        if (ITfContextComposition_StartComposition(cc, ec, rng, &cs.iface, &comp) == S_OK && comp) {
            ULONG before = peek_ref(comp);
            int caught = CATCH_EXC(ITfComposition_EndComposition(comp, ec));
            ULONG after = peek_ref(comp);
            u->comp_ok = (caught && g_caught_code == TEST_EXC_CODE && cs.ref == 1 && after == before);
            ITfComposition_Release(comp);
        }
        ITfRange_Release(rng);
        ITfContextComposition_Release(cc);
    }

    /* 11d: context_unserialize_property SEH unwind (stm->Read, stm->Release, pProp->SetValue with VT_BSTR) */
    ITfContextOwnerServices *cos = NULL;
    if (ITfContext_QueryInterface(u->ctx, &IID_ITfContextOwnerServices, (void **)&cos) == S_OK && cos) {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.ichStart = 0;
        hdr.cch = 0;
        hdr.cb = 12;

        /* Case A: loader stream Read() throws */
        UnsecStream us1;
        memset(&us1, 0, sizeof us1);
        us1.iface.lpVtbl = &g_us_vtbl; us1.ref = 1; us1.throw_read = 1;
        MockPropLoader ldr1 = { { &g_mpl_vtbl }, 1, &us1 };
        ThrowProp tp1 = { { &g_tp_vtbl }, 1, NULL };
        int c1 = CATCH_EXC(ITfContextOwnerServices_Unserialize(cos, &tp1.iface, &hdr, NULL, &ldr1.iface));

        /* Case B: loader stream Release() throws after Read() (R1 #2: wire_guard stays armed) */
        UnsecStream us2;
        memset(&us2, 0, sizeof us2);
        us2.iface.lpVtbl = &g_us_vtbl; us2.ref = 1; us2.throw_release = 1;
        us2.payload[0] = (BYTE)VT_BSTR; us2.payload[1] = 0;
        us2.payload[2] = 4; /* 2 WCHARs */
        us2.payload[6] = 'H'; us2.payload[8] = 'i';
        us2.payload_len = 12;
        MockPropLoader ldr2 = { { &g_mpl_vtbl }, 1, &us2 };
        int c2 = CATCH_EXC(ITfContextOwnerServices_Unserialize(cos, &tp1.iface, &hdr, NULL, &ldr2.iface));

        /* Case C: pProp->SetValue() throws with VT_BSTR + RangeImpl */
        us2.throw_release = 0;
        int c3 = CATCH_EXC(ITfContextOwnerServices_Unserialize(cos, &tp1.iface, &hdr, (IStream *)&us2.iface, NULL));
        ULONG r_rem = tp1.seen_range ? ITfRange_Release(tp1.seen_range) : 99;
        u->unsec_ok = (c1 && us1.ref == 1 && c2 && us2.ref == 1 && c3 && r_rem == 0);
        ITfContextOwnerServices_Release(cos);
    }
    return S_OK;
}
static ITfEditSessionVtbl g_ues_vtbl = { ues_qi, ues_addref, ues_release, ues_do };

static void test_h13d_11_msctf_unwind(void)
{
    ITfThreadMgr *tm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm, "H13D-11: create ITfThreadMgr hr=%#lx", (unsigned long)hr);
    if (!tm) return;

    TfClientId cid = 0;
    CHECK(ITfThreadMgr_Activate(tm, &cid) == S_OK, "H13D-11: Activate");
    ITfDocumentMgr *dm = NULL;
    ITfContext *ctx = NULL;
    TfEditCookie ec = 0;
    ITfKeystrokeMgr *km = NULL;
    CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm, "H13D-11: CreateDocumentMgr");
    CHECK(ITfDocumentMgr_CreateContext(dm, cid, 0, NULL, &ctx, &ec) == S_OK && ctx, "H13D-11: CreateContext");
    CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK, "H13D-11: Push");
    CHECK(ITfThreadMgr_SetFocus(tm, dm) == S_OK, "H13D-11: SetFocus");
    CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km) == S_OK && km, "H13D-11: QI ITfKeystrokeMgr");

    if (km && dm && ctx) {
        /* 11a: dispatch_key OnKeyDown SEH unwind */
        ThrowKeySink ks = { { &g_tks_vtbl }, 1 };
        TfClientId tip = cid + 1;
        CHECK(ITfKeystrokeMgr_AdviseKeyEventSink(km, tip, &ks.iface, TRUE) == S_OK, "H13D-11a: AdviseKeyEventSink");

        ULONG ctx_before = peek_ref(ctx);
        ULONG dm_before = peek_ref(dm);
        LONG ks_before = ks.ref;
        BOOL eaten = FALSE;
        int caught = CATCH_EXC(ITfKeystrokeMgr_KeyDown(km, 'A', 0, &eaten));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13D-11a: caught SEH from OnKeyDown");
        CHECK(peek_ref(ctx) == ctx_before, "H13D-11a: dispatch_key leaked ctx (before=%lu after=%lu)",
              (unsigned long)ctx_before, (unsigned long)peek_ref(ctx));
        CHECK(peek_ref(dm) == dm_before, "H13D-11a: dispatch_key leaked focus dm (before=%lu after=%lu)",
              (unsigned long)dm_before, (unsigned long)peek_ref(dm));
        CHECK(ks.ref == ks_before, "H13D-11a: dispatch_key leaked sink (before=%ld after=%ld)",
              (long)ks_before, (long)ks.ref);

        /* 11b (R1 #3): dispatch_key focus->Release() SEH unwind must release top */
        DummyCtx dctx = { { &g_dctx_vtbl }, 1 };
        ThrowFocusDocMgr tdm = { { &g_tdm_vtbl }, 1, tm, &dctx, 0 };
        CHECK(ITfThreadMgr_SetFocus(tm, &tdm.iface) == S_OK, "H13D-11b: SetFocus mock dm");
        caught = CATCH_EXC(ITfKeystrokeMgr_KeyDown(km, 'B', 0, &eaten));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13D-11b: caught SEH from focus->Release");
        CHECK(dctx.ref == 1 && tdm.ref == 1 && ks.ref == ks_before,
              "H13D-11b: focus->Release unwind leaked top/dm/sink (dctx=%ld tdm=%ld ks=%ld)",
              (long)dctx.ref, (long)tdm.ref, (long)ks.ref);

        ITfKeystrokeMgr_UnadviseKeyEventSink(km, tip);
        CHECK(ks.ref == 1, "H13D-11: sink refcount back to 1 (ref=%ld)", (long)ks.ref);

        /* 11c & 11d: CompositionImpl::terminate_now & context_unserialize_property unwind */
        UnwindEditSession ues = { { &g_ues_vtbl }, 1, ctx, 0, 0 };
        HRESULT shr = E_FAIL;
        CHECK(ITfContext_RequestEditSession(ctx, cid, &ues.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr) == S_OK && shr == S_OK,
              "H13D-11cd: RequestEditSession");
        CHECK(ues.comp_ok, "H13D-11c: CompositionImpl::terminate_now SEH unwind leaked sink/comp");
        CHECK(ues.unsec_ok, "H13D-11d: context_unserialize_property SEH unwind leaked stm/wire/range/bstr");
    }

    if (km) ITfKeystrokeMgr_Release(km);
    if (dm) ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
    if (ctx) ITfContext_Release(ctx);
    if (dm) ITfDocumentMgr_Release(dm);
    ITfThreadMgr_Deactivate(tm);
    ITfThreadMgr_Release(tm);
}

/* ================================================================== H13D-17 */
static void test_h13d_17_caps(void)
{
    /* MSCTF ITfCategoryMgr::FindClosestCategory cap (> 65536) */
    ITfCategoryMgr *cm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_CategoryMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfCategoryMgr, (void **)&cm);
    CHECK(hr == S_OK && cm, "H13D-17: create ITfCategoryMgr hr=%#lx", (unsigned long)hr);
    if (cm) {
        const ULONG over = 65537u;
        const GUID **arr = (const GUID **)calloc(over, sizeof(const GUID *));
        CHECK(arr != NULL, "H13D-17: alloc cat ptr array");
        if (arr) {
            GUID item = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
            GUID cat_in = { 0x44444444, 0x5555, 0x6666, { 8,7,6,5,4,3,2,1 } };
            GUID cat = { 0 };
            for (ULONG i = 0; i < over; i++) arr[i] = &cat_in;
            /* FindClosestCategory handles >65536 entries without artificial cap (coordinator-approved #4827) */
            hr = ITfCategoryMgr_FindClosestCategory(cm, &item, &cat, arr, over);
            CHECK(hr == S_FALSE, "H13D-17: FindClosestCategory(65537) unmatched expected S_FALSE, got %#lx", (unsigned long)hr);
            CHECK(ITfCategoryMgr_RegisterCategory(cm, &item, &cat_in, &item) == S_OK, "H13D-17: RegisterCategory");
            hr = ITfCategoryMgr_FindClosestCategory(cm, &item, &cat, arr, over);
            CHECK(hr == S_OK && IsEqualGUID(&cat, &cat_in),
                  "H13D-17: FindClosestCategory(65537) matched expected S_OK + match, got %#lx", (unsigned long)hr);
            ITfCategoryMgr_UnregisterCategory(cm, &item, &cat_in, &item);
            free(arr);
        }
        ITfCategoryMgr_Release(cm);
    }

    /* DirectShow IFilterMapper2::EnumMatchingFilters handles > 4096 without artificial cap while rejecting overflow / unreadable arrays */
    IFilterMapper2 *fm = NULL;
    hr = CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm);
    CHECK(hr == S_OK && fm, "H13D-17: create IFilterMapper2 hr=%#lx", (unsigned long)hr);
    if (fm) {
        const DWORD over = 4097u;
        GUID *types = (GUID *)calloc((size_t)over * 2u, sizeof(GUID));
        CHECK(types != NULL, "H13D-17: alloc types array");
        if (types) {
            IEnumMoniker *en = NULL;
            hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, over, types, NULL, NULL,
                                                    FALSE, FALSE, 0, NULL, NULL, NULL);
            CHECK(hr == S_OK && en != NULL,
                  "H13D-17: EnumMatchingFilters(cInputTypes=4097) expected S_OK, got %#lx", (unsigned long)hr);
            if (en) IEnumMoniker_Release(en);

            en = NULL;
            hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 0, NULL, NULL, NULL,
                                                    FALSE, FALSE, over, types, NULL, NULL);
            CHECK(hr == S_OK && en != NULL,
                  "H13D-17: EnumMatchingFilters(cOutputTypes=4097) expected S_OK, got %#lx", (unsigned long)hr);
            if (en) IEnumMoniker_Release(en);

            en = (IEnumMoniker *)(uintptr_t)0x1;
            hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 0x20000000u, types, NULL, NULL,
                                                    FALSE, FALSE, 0, NULL, NULL, NULL);
            CHECK((hr == E_POINTER || hr == E_INVALIDARG) && en == NULL,
                  "H13D-17: EnumMatchingFilters(cInputTypes=0x20000000) expected E_POINTER/E_INVALIDARG, got %#lx", (unsigned long)hr);

            en = (IEnumMoniker *)(uintptr_t)0x1;
            hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 0, NULL, NULL, NULL,
                                                    FALSE, FALSE, 0x20000000u, types, NULL, NULL);
            CHECK((hr == E_POINTER || hr == E_INVALIDARG) && en == NULL,
                  "H13D-17: EnumMatchingFilters(cOutputTypes=0x20000000) expected E_POINTER/E_INVALIDARG, got %#lx", (unsigned long)hr);

            GUID *noacc = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(noacc != NULL, "H13D-17: alloc PAGE_NOACCESS");
            if (noacc) {
                en = (IEnumMoniker *)(uintptr_t)0x1;
                hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 1, noacc, NULL, NULL,
                                                        FALSE, FALSE, 0, NULL, NULL, NULL);
                CHECK((hr == E_POINTER || hr == E_INVALIDARG) && en == NULL,
                      "H13D-17: EnumMatchingFilters(cInputTypes=1, PAGE_NOACCESS) expected E_POINTER/E_INVALIDARG, got %#lx", (unsigned long)hr);

                en = (IEnumMoniker *)(uintptr_t)0x1;
                hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 0, NULL, NULL, NULL,
                                                        FALSE, FALSE, 1, noacc, NULL, NULL);
                CHECK((hr == E_POINTER || hr == E_INVALIDARG) && en == NULL,
                      "H13D-17: EnumMatchingFilters(cOutputTypes=1, PAGE_NOACCESS) expected E_POINTER/E_INVALIDARG, got %#lx", (unsigned long)hr);
                VirtualFree(noacc, 0, MEM_RELEASE);
            }

            en = NULL;
            hr = IFilterMapper2_EnumMatchingFilters(fm, &en, 0, FALSE, 0, FALSE, 1, types, NULL, NULL,
                                                    FALSE, FALSE, 0, NULL, NULL, NULL);
            CHECK(hr == S_OK && en != NULL,
                  "H13D-17: EnumMatchingFilters(cInputTypes=1) expected S_OK, got %#lx", (unsigned long)hr);
            if (en) IEnumMoniker_Release(en);
            free(types);
        }
        IFilterMapper2_Release(fm);
    }

    /* GDI AddFontMemResourceEx: rejects > 256 MiB and bogus data without aborting */
    DWORD nfonts = 0;
    BYTE dummy[16] = { 0 };
    CHECK(AddFontMemResourceEx(dummy, 256u * 1024u * 1024u + 1u, NULL, &nfonts) == NULL,
          "H13D-17: AddFontMemResourceEx(>256MiB) returns NULL");
    CHECK(AddFontMemResourceEx(dummy, sizeof dummy, NULL, &nfonts) == NULL,
          "H13D-17: AddFontMemResourceEx(invalid font) returns NULL");
}

/* ================================================================== H13D-18 */
static void test_h13d_18_dshow_ctors(void)
{
    const CLSID *clsids[] = {
        &T_CLSID_AviSplitter, &T_CLSID_MPEG1Splitter, &T_CLSID_WAVEParser,
        &T_CLSID_AviDest, &T_CLSID_DVDNavigator
    };
    const int min_pins[] = { 1, 1, 1, 2, 3 };
    for (int i = 0; i < 5; i++) {
        IBaseFilter *f = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
        CHECK(hr == S_OK && f != NULL, "H13D-18: create filter[%d] hr=%#lx", i, (unsigned long)hr);
        if (f) {
            IEnumPins *ep = NULL;
            int cnt = 0;
            if (IBaseFilter_EnumPins(f, &ep) == S_OK && ep) {
                IPin *p = NULL;
                while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK && p) { cnt++; IPin_Release(p); }
                IEnumPins_Release(ep);
            }
            CHECK(cnt >= min_pins[i], "H13D-18: filter[%d] pin count=%d expected >=%d", i, cnt, min_pins[i]);
            IBaseFilter_Release(f);
        }
    }
}

/* ================================================================== H13D-19 */
typedef struct {
    ISequentialStream iface;
    LONG ref;
} ThrowStream;

static HRESULT WINAPI ts_qi(ISequentialStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&((ThrowStream *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((ThrowStream *)s)->ref); }
static ULONG WINAPI ts_release(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((ThrowStream *)s)->ref); }
static HRESULT WINAPI ts_read(ISequentialStream *s, void *p, ULONG cb, ULONG *got)
{
    (void)s; (void)p; (void)cb; (void)got;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI ts_write(ISequentialStream *s, const void *p, ULONG cb, ULONG *wr)
{
    (void)s; (void)p; (void)cb; (void)wr;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_FAIL;
}

static ISequentialStreamVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release, ts_read, ts_write };

typedef struct T_IMediaDet T_IMediaDet;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaDet *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaDet *);
    ULONG   (WINAPI *Release)(T_IMediaDet *);
    HRESULT (WINAPI *get_Filter)(T_IMediaDet *, IUnknown **);
    HRESULT (WINAPI *put_Filter)(T_IMediaDet *, IUnknown *);
} T_IMediaDetVtbl;
struct T_IMediaDet { const T_IMediaDetVtbl *lpVtbl; };

static void test_h13d_19_dshow_unwind(void)
{
    /* 19a: FileWriter IPersistStream::Load & Save SEH unwind */
    IBaseFilter *fw = NULL;
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&fw);
    CHECK(hr == S_OK && fw, "H13D-19a: create FileWriter hr=%#lx", (unsigned long)hr);
    if (fw) {
        hr = IBaseFilter_QueryInterface(fw, &IID_IPersistStream, (void **)&ps);
        CHECK(hr == S_OK && ps, "H13D-19a: QI IPersistStream hr=%#lx", (unsigned long)hr);
        if (ps) {
            ThrowStream ts = { { &g_ts_vtbl }, 1 };
            int caught = CATCH_EXC(IPersistStream_Load(ps, (IStream *)&ts.iface));
            CHECK(caught && ts.ref == 1, "H13D-19a: FileWriter::Load leaked stm (ref=%ld)", (long)ts.ref);

            caught = CATCH_EXC(IPersistStream_Save(ps, (IStream *)&ts.iface, TRUE));
            CHECK(caught && ts.ref == 1, "H13D-19a: FileWriter::Save leaked stm (ref=%ld)", (long)ts.ref);
            IPersistStream_Release(ps);
        }
        IBaseFilter_Release(fw);
    }

    /* 19b: MediaDet::put_Filter -> scan_filter_streams SEH unwind */
    T_IMediaDet *md = NULL;
    hr = CoCreateInstance(&T_CLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaDet, (void **)&md);
    CHECK(hr == S_OK && md, "H13D-19b: create MediaDet hr=%#lx", (unsigned long)hr);
    if (md) {
        MockPin mpin;
        memset(&mpin, 0, sizeof mpin);
        mpin.iface.lpVtbl = &g_mp_vtbl;
        mpin.ref = 1;
        mpin.dir = PINDIR_OUTPUT;
        mpin.throw_query_dir = 1;
        SingleEnumPins sep = { { &g_sep_vtbl }, 1, &mpin.iface, 0 };
        ThrowFilter mf = { { &g_tf_vtbl }, 1, 0, &sep };
        int caught = CATCH_EXC(md->lpVtbl->put_Filter(md, (IUnknown *)&mf.iface));
        CHECK(caught && sep.ref == 1 && mpin.ref == 1 && mf.ref == 1,
              "H13D-19b: MediaDet::put_Filter/scan_filter_streams leaked COM refs (sep=%ld pin=%ld mf=%ld)",
              (long)sep.ref, (long)mpin.ref, (long)mf.ref);
        md->lpVtbl->Release(md);
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noaccess && g_readonly, "alloc guard pages");

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h13d_1_gcp();
    test_h13d_9_16_win32u();
    test_h13d_7_mpeg_video_cap();
    test_h13d_10_quartz_unwind();
    test_h13d_11_msctf_unwind();
    test_h13d_17_caps();
    test_h13d_18_dshow_ctors();
    test_h13d_19_dshow_unwind();

    CoUninitialize();
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_h13_w9a2_gdi_1440: %d checks, %d fails\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H13_W9A2_GDI_1440 OK\n");
    return g_fails ? 1 : 0;
}
