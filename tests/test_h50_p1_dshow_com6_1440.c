/*
 * Regression test for Hunt 50 P0/P1 tail fixes:
 *  1. H50-COM-06 (dshow_classes): MediaStreamFilter::FindPin read-only *pin rollback & SEH
 *     unwind refcount cleanup, plus AMMultiMediaStream::OpenMoniker SEH unwind safety.
 *  2. H50-ABI-01 (opcservices, urlmon): host-buffer ReadFile/WriteFile via tt_file_{read,write}_host
 *     on non-LAA i386 (OpcFileStream multi-chunk Write/Read & URLDownloadToFileW file:// download).
 *  3. H50-UNI-08 (sync, dwrite, shell32_ui): tt::try_hash_insert_probe hash-backed operations.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kTestSehCode = 0xE0501441u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H50-COM-06: MediaStreamFilter::FindPin & AMMultiMediaStream::OpenMoniker
 * ========================================================================= */
static const GUID T_CLSID_MediaStreamFilter  = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAMMultiMediaStream  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IAMMediaStream       = { 0xbebe595d, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IMediaStreamFilter   = { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IBaseFilter          = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IPin                 = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMoniker             = { 0x0000000f, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockPin {
    void **lpVtbl;
    LONG refs;
    int mode; /* 0 = normal, 1 = flip ro_page read-only, 2 = RaiseException */
    void *ro_page;
} MockPin;

static HRESULT WINAPI mpin_qi(void *self, const GUID *riid, void **out)
{
    MockPin *p = (MockPin *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IPin)) {
        InterlockedIncrement(&p->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mpin_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockPin *)self)->refs); }
static ULONG WINAPI mpin_release(void *self) { return (ULONG)InterlockedDecrement(&((MockPin *)self)->refs); }
static HRESULT WINAPI mpin_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mpin_query_id(void *self, WCHAR **pid)
{
    MockPin *p = (MockPin *)self;
    if (p->mode == 2) {
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    if (p->mode == 1 && p->ro_page) {
        DWORD oldp = 0;
        VirtualProtect(p->ro_page, 4096, PAGE_READONLY, &oldp);
    }
    WCHAR *s = (WCHAR *)CoTaskMemAlloc(6 * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY;
    memcpy(s, L"PinRO", 6 * sizeof(WCHAR));
    *pid = s;
    return S_OK;
}
static void *g_mpin_vtbl[18] = {
    (void *)mpin_qi, (void *)mpin_addref, (void *)mpin_release,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_query_id,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub
};

typedef struct MockStream {
    void **lpVtbl;
    LONG refs;
    MockPin *pin;
} MockStream;

static HRESULT WINAPI mstm_qi(void *self, const GUID *riid, void **out)
{
    MockStream *s = (MockStream *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IAMMediaStream)) {
        InterlockedIncrement(&s->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualGUID(riid, &T_IID_IPin) && s->pin) {
        InterlockedIncrement(&s->pin->refs);
        *out = s->pin;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mstm_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockStream *)self)->refs); }
static ULONG WINAPI mstm_release(void *self) { return (ULONG)InterlockedDecrement(&((MockStream *)self)->refs); }
static HRESULT WINAPI mstm_ok1(void *self, void *a) { (void)self; (void)a; return S_OK; }
static HRESULT WINAPI mstm_stub(void *self) { (void)self; return E_NOTIMPL; }
static void *g_mstm_vtbl[14] = {
    (void *)mstm_qi, (void *)mstm_addref, (void *)mstm_release,
    (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub,
    (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_ok1, (void *)mstm_ok1, (void *)mstm_ok1,
    (void *)mstm_stub
};

typedef struct MockMoniker {
    void **lpVtbl;
    LONG refs;
    int seh_on_disp;
} MockMoniker;

static HRESULT WINAPI mmk_qi(void *self, const GUID *riid, void **out)
{
    MockMoniker *m = (MockMoniker *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IMoniker)) {
        InterlockedIncrement(&m->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mmk_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMoniker *)self)->refs); }
static ULONG WINAPI mmk_release(void *self) { return (ULONG)InterlockedDecrement(&((MockMoniker *)self)->refs); }
static HRESULT WINAPI mmk_fail(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mmk_bind_obj(void *self, void *bc, void *left, const GUID *iid, void **out)
{
    (void)self; (void)bc; (void)left; (void)iid;
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mmk_get_disp(void *self, void *bc, void *left, WCHAR **out)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)bc; (void)left;
    if (out) *out = NULL;
    if (m->seh_on_disp) {
        m->seh_on_disp = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return E_FAIL;
}
static void *g_mmk_vtbl[23] = {
    (void *)mmk_qi, (void *)mmk_addref, (void *)mmk_release,
    (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail,
    (void *)mmk_bind_obj, (void *)mmk_bind_obj, (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail,
    (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_fail,
    (void *)mmk_fail, (void *)mmk_fail, (void *)mmk_get_disp, (void *)mmk_fail, (void *)mmk_fail
};

typedef HRESULT (WINAPI *pfn_AddMediaStream)(void *, void *);
typedef HRESULT (WINAPI *pfn_FindPin)(void *, const WCHAR *, void **);
typedef HRESULT (WINAPI *pfn_OpenMoniker)(void *, void *, void *, DWORD);
typedef ULONG   (WINAPI *pfn_Release)(void *);

static void test_dshow_com6(void)
{
    void *msf = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IMediaStreamFilter, &msf);
    CHECK(SUCCEEDED(hr) && msf != NULL, "CoCreateInstance(MediaStreamFilter) hr=0x%08lx", (unsigned long)hr);
    if (!msf) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");

    MockPin pin = { g_mpin_vtbl, 1, 1, ro_page };
    MockStream stm = { g_mstm_vtbl, 1, &pin };

    void **vt = *(void ***)msf;
    pfn_AddMediaStream add_ms = (pfn_AddMediaStream)vt[15]; /* IBaseFilter(0..14) + AddMediaStream(15) */
    pfn_FindPin find_pin = (pfn_FindPin)vt[11];             /* IBaseFilter::FindPin(11) */
    pfn_Release rel_fn = (pfn_Release)vt[2];

    hr = add_ms(msf, &stm);
    CHECK(hr == S_OK, "AddMediaStream hr=0x%08lx", (unsigned long)hr);
    LONG stm_base_refs = stm.refs;

    /* A. Read-only *pin flip inside QueryId -> E_POINTER, zero SIGSEGV, pin refcount unchanged */
    if (ro_page) {
        void **out_pin = (void **)ro_page;
        *out_pin = (void *)(uintptr_t)0x1234;
        hr = find_pin(msf, L"PinRO", out_pin);
        CHECK(hr == E_POINTER, "FindPin read-only *pin expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(pin.refs == 1, "FindPin read-only *pin leaked IPin ref (refs=%ld)", (long)pin.refs);
        CHECK(stm.refs == stm_base_refs, "FindPin read-only *pin leaked stream ref (refs=%ld vs %ld)",
              (long)stm.refs, (long)stm_base_refs);
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
    }

    /* B. SEH raised inside QueryId -> caught cleanly, pin & stream refcounts unwound */
    pin.mode = 2;
    void *found_pin = NULL;
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        (void)find_pin(msf, L"PinRO", &found_pin);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught == 1, "FindPin SEH was not raised/caught");
    CHECK(pin.refs == 1, "FindPin SEH leaked IPin ref (refs=%ld)", (long)pin.refs);
    CHECK(stm.refs == stm_base_refs, "FindPin SEH leaked stream ref (refs=%ld vs %ld)",
          (long)stm.refs, (long)stm_base_refs);

    /* C. Normal match succeeds and releases properly */
    pin.mode = 0;
    found_pin = NULL;
    hr = find_pin(msf, L"PinRO", &found_pin);
    CHECK(hr == S_OK && found_pin == &pin && pin.refs == 2,
          "FindPin normal match hr=0x%08lx pin=%p refs=%ld", (unsigned long)hr, found_pin, (long)pin.refs);
    if (found_pin) mpin_release(found_pin);

    rel_fn(msf);
    CHECK(stm.refs == 1, "MediaStreamFilter release left stream refs=%ld", (long)stm.refs);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    /* D. AMMultiMediaStream::OpenMoniker with throwing guest IMoniker */
    void *amm = NULL;
    hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER,
                          &T_IID_IAMMultiMediaStream, &amm);
    CHECK(SUCCEEDED(hr) && amm != NULL, "CoCreateInstance(AMMultiMediaStream) hr=0x%08lx", (unsigned long)hr);
    if (amm) {
        void **avt = *(void ***)amm;
        pfn_OpenMoniker open_mk = (pfn_OpenMoniker)avt[17]; /* IMultiMediaStream(0..11), IAM(12..18): OpenMoniker=17 */
        pfn_Release amm_rel = (pfn_Release)avt[2];
        MockMoniker mk = { g_mmk_vtbl, 1, 1 };
        int mk_caught = 0;
        HRESULT mk_hr = S_OK;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            mk_hr = open_mk(amm, NULL, &mk, 2 /* AMMSF_NORENDER */);
            g_seh_armed = 0;
        } else {
            mk_caught = 1;
        }
        CHECK(mk_caught == 1 || FAILED(mk_hr), "OpenMoniker mock moniker expected SEH or failure, hr=0x%08lx",
              (unsigned long)mk_hr);
        CHECK(mk.refs == 1, "OpenMoniker leaked IMoniker ref (refs=%ld)", (long)mk.refs);
        amm_rel(amm);
    }
}

/* =========================================================================
 * 2. H50-ABI-01: opcservices & urlmon host-buffer ReadFile/WriteFile on i386
 * ========================================================================= */
static const GUID T_CLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID T_IID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef HRESULT (WINAPI *pfn_CreateStreamOnFile)(void *, const WCHAR *, DWORD, void *, DWORD, IStream **);
typedef HRESULT (WINAPI *pfn_URLDownloadToFileW)(void *, LPCWSTR, LPCWSTR, DWORD, void *);

static void test_host_io_opc_urlmon(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 48, "GetTempPathW failed");
    if (!n) return;

    WCHAR opc_path[MAX_PATH], dl_path[MAX_PATH], url_buf[MAX_PATH + 32];
    wsprintfW(opc_path, L"%sh50_opc_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(dl_path,  L"%sh50_dl_%lu.bin",  tmp_dir, (unsigned long)GetCurrentProcessId());

    /* A. opcservices OpcFileStream Write + Read across >64 KiB host chunk buffer */
    void *ofac = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IOpcFactory, &ofac);
    CHECK(SUCCEEDED(hr) && ofac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    const size_t kBytes = 80000;
    BYTE *src = (BYTE *)malloc(kBytes);
    BYTE *dst = (BYTE *)malloc(kBytes);
    CHECK(src && dst, "malloc test buffers failed");
    if (ofac && src && dst) {
        for (size_t i = 0; i < kBytes; i++) src[i] = (BYTE)((i * 73u + 19u) & 0xFFu);
        void **vt = *(void ***)ofac;
        pfn_CreateStreamOnFile csof = (pfn_CreateStreamOnFile)vt[5]; /* CreateStreamOnFile = slot 5 */
        pfn_Release ofac_rel = (pfn_Release)vt[2];

        IStream *ws = NULL;
        hr = csof(ofac, opc_path, 2 /* OPC_STREAM_IO_WRITE */, NULL, FILE_ATTRIBUTE_NORMAL, &ws);
        CHECK(hr == S_OK && ws != NULL, "OpcFactory::CreateStreamOnFile(WRITE) hr=0x%08lx", (unsigned long)hr);
        if (ws) {
            ULONG wr = 0;
            hr = IStream_Write(ws, src, (ULONG)kBytes, &wr);
            CHECK(hr == S_OK && wr == (ULONG)kBytes, "OpcFileStream::Write hr=0x%08lx wr=%lu",
                  (unsigned long)hr, (unsigned long)wr);
            IStream_Release(ws);
        }

        IStream *rs = NULL;
        hr = csof(ofac, opc_path, 1 /* OPC_STREAM_IO_READ */, NULL, FILE_ATTRIBUTE_NORMAL, &rs);
        CHECK(hr == S_OK && rs != NULL, "OpcFactory::CreateStreamOnFile(READ) hr=0x%08lx", (unsigned long)hr);
        if (rs) {
            memset(dst, 0, kBytes);
            ULONG rd = 0;
            hr = IStream_Read(rs, dst, (ULONG)kBytes, &rd);
            CHECK(hr == S_OK && rd == (ULONG)kBytes && memcmp(src, dst, kBytes) == 0,
                  "OpcFileStream::Read hr=0x%08lx rd=%lu", (unsigned long)hr, (unsigned long)rd);
            IStream_Release(rs);
        }
        ofac_rel(ofac);
    }

    /* B. urlmon URLDownloadToFileW from file:/// URL */
    HMODULE um = LoadLibraryW(L"urlmon.dll");
    pfn_URLDownloadToFileW dl_fn = um ? (pfn_URLDownloadToFileW)GetProcAddress(um, "URLDownloadToFileW") : NULL;
    CHECK(dl_fn != NULL, "URLDownloadToFileW export missing");
    if (dl_fn && src && dst) {
        WCHAR slash_path[MAX_PATH];
        lstrcpynW(slash_path, opc_path, MAX_PATH);
        for (WCHAR *q = slash_path; *q; q++) if (*q == L'\\') *q = L'/';
        wsprintfW(url_buf, L"file:///%s", slash_path);
        hr = dl_fn(NULL, url_buf, dl_path, 0, NULL);
        CHECK(hr == S_OK, "URLDownloadToFileW hr=0x%08lx", (unsigned long)hr);
        HANDLE hf = CreateFileW(dl_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "Open downloaded file failed");
        if (hf != INVALID_HANDLE_VALUE) {
            memset(dst, 0, kBytes);
            DWORD got = 0;
            BOOL ok = ReadFile(hf, dst, (DWORD)kBytes, &got, NULL);
            CHECK(ok && got == (DWORD)kBytes && memcmp(src, dst, kBytes) == 0,
                  "URLDownloadToFileW content mismatch ok=%d got=%lu", (int)ok, (unsigned long)got);
            CloseHandle(hf);
        }
    }
    if (um) FreeLibrary(um);
    DeleteFileW(opc_path);
    DeleteFileW(dl_path);
    free(src);
    free(dst);
}

/* =========================================================================
 * 3. H50-UNI-08: sync, dwrite, shell32_ui hash-backed operations
 * ========================================================================= */
typedef struct CsContendArgs {
    CRITICAL_SECTION *cs;
    HANDLE ready_ev;
    volatile LONG entered;
} CsContendArgs;

static DWORD WINAPI cs_contend_thread(LPVOID arg)
{
    CsContendArgs *a = (CsContendArgs *)arg;
    SetEvent(a->ready_ev);
    EnterCriticalSection(a->cs);
    InterlockedIncrement(&a->entered);
    LeaveCriticalSection(a->cs);
    return 0;
}

static void test_uni8_hash_ops(void)
{
    /* A. sync: named_index + cs_rtl_sem hash probes across rehash */
    HANDLE evs[24];
    memset(evs, 0, sizeof(evs));
    for (int i = 0; i < 24; i++) {
        WCHAR nm[64];
        wsprintfW(nm, L"Local\\H50HashEv_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        evs[i] = CreateEventW(NULL, TRUE, FALSE, nm);
        CHECK(evs[i] != NULL, "CreateEventW[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (evs[i]) CloseHandle(evs[i]);
    }

    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    HANDLE rev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CsContendArgs ca = { &cs, rev, 0 };
    HANDLE th = CreateThread(NULL, 0, cs_contend_thread, &ca, 0, NULL);
    CHECK(th != NULL, "CreateThread cs_contend failed");
    if (th) {
        WaitForSingleObject(rev, 5000);
        Sleep(15);
        LeaveCriticalSection(&cs);
        WaitForSingleObject(th, 5000);
        CHECK(ca.entered == 1, "Contended CRITICAL_SECTION did not enter");
        CloseHandle(th);
    } else {
        LeaveCriticalSection(&cs);
    }
    if (rev) CloseHandle(rev);
    DeleteCriticalSection(&cs);

    /* B. dwrite: FaceReadCache cmap/dmetrics hash probes */
    static const GUID IID_IDWriteFactory_T = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
    typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(UINT, const GUID *, void **);
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    pfn_DWriteCreateFactory dw_cf = dw ? (pfn_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(dw_cf != NULL, "DWriteCreateFactory missing");
    if (dw_cf) {
        void *fac = NULL;
        HRESULT hr = dw_cf(0 /* DWRITE_FACTORY_TYPE_SHARED */, &IID_IDWriteFactory_T, &fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
        if (fac) {
            typedef HRESULT (WINAPI *pfn_GetSysColl)(void *, void **, BOOL);
            typedef HRESULT (WINAPI *pfn_GetFam)(void *, UINT32, void **);
            typedef HRESULT (WINAPI *pfn_GetFont)(void *, UINT32, void **);
            typedef HRESULT (WINAPI *pfn_CreateFace)(void *, void **);
            typedef HRESULT (WINAPI *pfn_GetGlyphIdx)(void *, const UINT32 *, UINT32, UINT16 *);
            void *coll = NULL;
            hr = ((pfn_GetSysColl)(*(void ***)fac)[3])(fac, &coll, FALSE);
            if (SUCCEEDED(hr) && coll) {
                void *fam = NULL;
                if (SUCCEEDED(((pfn_GetFam)(*(void ***)coll)[4])(coll, 0, &fam)) && fam) {
                    void *font = NULL;
                    if (SUCCEEDED(((pfn_GetFont)(*(void ***)fam)[5])(fam, 0, &font)) && font) {
                        void *face = NULL;
                        if (SUCCEEDED(((pfn_CreateFace)(*(void ***)font)[13])(font, &face)) && face) {
                            UINT32 cps[40];
                            UINT16 gids[40];
                            for (UINT32 i = 0; i < 40; i++) cps[i] = 'A' + i;
                            hr = ((pfn_GetGlyphIdx)(*(void ***)face)[11])(face, cps, 40, gids);
                            CHECK(hr == S_OK, "IDWriteFontFace::GetGlyphIndices hr=0x%08lx", (unsigned long)hr);
                            ((pfn_Release)(*(void ***)face)[2])(face);
                        }
                        ((pfn_Release)(*(void ***)font)[2])(font);
                    }
                    ((pfn_Release)(*(void ***)fam)[2])(fam);
                }
                ((pfn_Release)(*(void ***)coll)[2])(coll);
            }
            ((pfn_Release)(*(void ***)fac)[2])(fac);
        }
    }
    if (dw) FreeLibrary(dw);

    /* C. shell32_ui: SHUpdateImageW hash cache across rehash */
    typedef void (WINAPI *pfn_SHUpdateImageW)(LPCWSTR, int, UINT, int);
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    pfn_SHUpdateImageW sh_upd = sh ? (pfn_SHUpdateImageW)GetProcAddress(sh, "SHUpdateImageW") : NULL;
    CHECK(sh_upd != NULL, "SHUpdateImageW missing");
    if (sh_upd) {
        for (int i = 0; i < 24; i++) {
            WCHAR item[64];
            wsprintfW(item, L"C:\\h50_icon_%d.ico", i);
            sh_upd(item, i, 0, i + 1);
        }
    }
    if (sh) FreeLibrary(sh);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dshow_com6();
    test_host_io_opc_urlmon();
    test_uni8_hash_ops();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails == 0) {
        puts("TEST_H50_P1_DSHOW_COM6_1440 OK");
        return 0;
    }
    fprintf(stderr, "TOTAL FAILURES: %d\n", g_fails);
    return 1;
}
