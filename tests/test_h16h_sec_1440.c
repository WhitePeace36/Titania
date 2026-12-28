/*
 * Regression tests for Hunt-16 P4B Security / Crypto / WMI / ETW fixes:
 *   H16H-1 (apphelp.cpp): SdbReadBinaryTag / SdbWriteBinaryTag off-lock fault-safe guest copy
 *   H16H-2 (wmi.cpp, wevtapi.cpp): try_make_shared non-throwing shared_ptr sites
 *   H16H-3 (cryptxml.cpp): tt_code_callable NX callback probe in CryptXml*
 *   H16H-4 (etw.cpp): guest pointer probing in QueryTraceProcessingHandle & Wmi*
 *   H16H-5 (wintrust_cat, crypt32, cryptui, cryptnet, crypt_chain): <4 KiB stack frames on tight fiber stack
 *   H16H-6 (crypto.cpp, crypt_keys.cpp, winbio.cpp): secret/key/password/cred wipe lifecycle
 *   H16H-7 (crypt32.cpp): CertEnumSystemStore SEH unwind safety + FALSE parity
 *   H16H-8 (wintrust_cat.cpp): post-AppCall fault-safe guest writes in SoftpubLoadMessage / SoftpubCleanup
 *   SIB-H16SA-19 (wmi.cpp): IWbemLocator::ConnectServer rejects raw Linux hostname when spoofed
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- SEH helper via VEH + longjmp (mingw-gcc compatible on x64 & i386) ---- */
static const DWORD kTestSehCode = 0xE0164401u;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * Minimal COM vtables for WMI (IWbemLocator / IWbemServices / IWbemClassObject / IWbemQualifierSet / IWbemObjectSink)
 * ========================================================================= */
static const GUID kCLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID kIID_IWbemLocator  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID kIID_IWbemObjectSink = { 0x7c857801, 0x7381, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

typedef struct WbemLocatorVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ConnectServer)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
} WbemLocatorVtbl;
typedef struct { WbemLocatorVtbl *lpVtbl; } WbemLocatorObj;

typedef struct WbemServicesVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OpenNamespace)(void *, BSTR, LONG, void *, void **, void **);
    HRESULT (WINAPI *CancelAsyncCall)(void *, void *);
    HRESULT (WINAPI *QueryObjectSink)(void *, LONG, void **);
    HRESULT (WINAPI *GetObject)(void *, BSTR, LONG, void *, void **, void **);
    HRESULT (WINAPI *GetObjectAsync)(void *, BSTR, LONG, void *, void *);
} WbemServicesVtbl;
typedef struct { WbemServicesVtbl *lpVtbl; } WbemServicesObj;

typedef struct WbemClassObjVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetQualifierSet)(void *, void **);
} WbemClassObjVtbl;
typedef struct { WbemClassObjVtbl *lpVtbl; } WbemClassObj;

typedef struct WbemQualSetVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Get)(void *, LPCWSTR, LONG, VARIANT *, LONG *);
    HRESULT (WINAPI *Put)(void *, LPCWSTR, VARIANT *, LONG);
} WbemQualSetVtbl;
typedef struct { WbemQualSetVtbl *lpVtbl; } WbemQualSet;

typedef struct WbemSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Indicate)(void *, LONG, void **);
    HRESULT (WINAPI *SetStatus)(void *, LONG, HRESULT, BSTR, void *);
} WbemSinkVtbl;

typedef struct {
    WbemSinkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG indicated;
    volatile LONG status_done;
    HRESULT last_hr;
} TestSink;

static HRESULT WINAPI tsink_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IWbemObjectSink)) {
        *out = self;
        InterlockedIncrement(&((TestSink *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tsink_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestSink *)self)->refs); }
static ULONG WINAPI tsink_release(void *self) { return (ULONG)InterlockedDecrement(&((TestSink *)self)->refs); }
static HRESULT WINAPI tsink_indicate(void *self, LONG cnt, void **objs)
{
    (void)objs;
    InterlockedAdd(&((TestSink *)self)->indicated, cnt);
    return S_OK;
}
static HRESULT WINAPI tsink_setstatus(void *self, LONG flags, HRESULT hr, BSTR param, void *obj)
{
    (void)param; (void)obj;
    if (flags == 0 /* WBEM_STATUS_COMPLETE */) {
        ((TestSink *)self)->last_hr = hr;
        InterlockedIncrement(&((TestSink *)self)->status_done);
    }
    return S_OK;
}
static WbemSinkVtbl g_tsink_vtbl = { tsink_qi, tsink_addref, tsink_release, tsink_indicate, tsink_setstatus };

/* =========================================================================
 * Child mode for SIB-H16SA-19 (fresh process reading spoofed registry hostname)
 * ========================================================================= */
static int run_wmi_host_child(const WCHAR *real_host, const WCHAR *spoof_host)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "SIB-H16SA-19 child: CoInitializeEx");
    WbemLocatorObj *loc = NULL;
    hr = CoCreateInstance(&kCLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "SIB-H16SA-19 child: CoCreateInstance IWbemLocator");
    if (loc) {
        WCHAR ns_buf[512];
        WbemServicesObj *svc = NULL;

        _snwprintf(ns_buf, 512, L"\\\\%ls\\root\\cimv2", spoof_host);
        BSTR b_spoof = SysAllocString(ns_buf);
        hr = loc->lpVtbl->ConnectServer(loc, b_spoof, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
        SysFreeString(b_spoof);
        CHECK(hr == S_OK && svc != NULL, "SIB-H16SA-19 child: ConnectServer with spoofed hostname succeeds");
        if (svc) { svc->lpVtbl->Release(svc); svc = NULL; }

        _snwprintf(ns_buf, 512, L"\\\\%ls\\root\\cimv2", real_host);
        BSTR b_real = SysAllocString(ns_buf);
        hr = loc->lpVtbl->ConnectServer(loc, b_real, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
        SysFreeString(b_real);
        CHECK(hr == (HRESULT)0x800706BAu && svc == NULL, "SIB-H16SA-19 child: ConnectServer with raw Linux hostname rejected with RPC_S_SERVER_UNAVAILABLE");
        if (svc) svc->lpVtbl->Release(svc);
        loc->lpVtbl->Release(loc);
    }
    CoUninitialize();
    return g_fail ? 1 : 0;
}

/* =========================================================================
 * H16H-1: apphelp.dll SdbReadBinaryTag / SdbWriteBinaryTag off-lock fault safety
 * ========================================================================= */
typedef struct {
    BYTE *buf;
    SIZE_T size;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD old = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->buf, c->size, (flip & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &old);
        flip++;
    }
    VirtualProtect(c->buf, c->size, PAGE_READWRITE, &old);
    return 0;
}

static void test_h16h1_apphelp(const WCHAR *tmp_dir)
{
    HMODULE h = LoadLibraryA("apphelp.dll");
    CHECK(h != NULL, "H16H-1: LoadLibrary apphelp.dll");
    if (!h) return;

    typedef void *(WINAPI *pSdbCreateDatabase)(LPCWSTR, DWORD);
    typedef void (WINAPI *pSdbCloseDatabaseWrite)(void *);
    typedef void *(WINAPI *pSdbOpenDatabase)(LPCWSTR, DWORD);
    typedef void (WINAPI *pSdbCloseDatabase)(void *);
    typedef DWORD (WINAPI *pSdbBeginWriteListTag)(void *, WORD);
    typedef BOOL (WINAPI *pSdbEndWriteListTag)(void *, DWORD);
    typedef BOOL (WINAPI *pSdbWriteBinaryTag)(void *, WORD, const BYTE *, DWORD);
    typedef DWORD (WINAPI *pSdbFindFirstTag)(void *, DWORD, WORD);
    typedef BOOL (WINAPI *pSdbReadBinaryTag)(void *, DWORD, BYTE *, DWORD);

    pSdbCreateDatabase fnCreate = (pSdbCreateDatabase)(void *)GetProcAddress(h, "SdbCreateDatabase");
    pSdbCloseDatabaseWrite fnCloseW = (pSdbCloseDatabaseWrite)(void *)GetProcAddress(h, "SdbCloseDatabaseWrite");
    pSdbOpenDatabase fnOpen = (pSdbOpenDatabase)(void *)GetProcAddress(h, "SdbOpenDatabase");
    pSdbCloseDatabase fnClose = (pSdbCloseDatabase)(void *)GetProcAddress(h, "SdbCloseDatabase");
    pSdbBeginWriteListTag fnBegList = (pSdbBeginWriteListTag)(void *)GetProcAddress(h, "SdbBeginWriteListTag");
    pSdbEndWriteListTag fnEndList = (pSdbEndWriteListTag)(void *)GetProcAddress(h, "SdbEndWriteListTag");
    pSdbWriteBinaryTag fnWriteBin = (pSdbWriteBinaryTag)(void *)GetProcAddress(h, "SdbWriteBinaryTag");
    pSdbFindFirstTag fnFindFirst = (pSdbFindFirstTag)(void *)GetProcAddress(h, "SdbFindFirstTag");
    pSdbReadBinaryTag fnReadBin = (pSdbReadBinaryTag)(void *)GetProcAddress(h, "SdbReadBinaryTag");
    CHECK(fnCreate && fnCloseW && fnOpen && fnClose && fnBegList && fnEndList && fnWriteBin && fnFindFirst && fnReadBin,
          "H16H-1: resolve apphelp Sdb* exports");
    if (!fnCreate || !fnCloseW || !fnOpen || !fnClose || !fnBegList || !fnEndList || !fnWriteBin || !fnFindFirst || !fnReadBin) return;

    WCHAR sdb_path[MAX_PATH];
    _snwprintf(sdb_path, MAX_PATH, L"%ls\\h16h1_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());

    const WORD TAG_DATABASE = 0x7001;
    const WORD TAG_BIN_DATA = 0x9001; /* TAG_TYPE_BINARY (0x9000) | 1 */
    const DWORD kBufSz = 65536;

    BYTE *page_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *page_ro = (BYTE *)VirtualAlloc(NULL, kBufSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *race_buf = (BYTE *)VirtualAlloc(NULL, kBufSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page_na && page_ro && race_buf, "H16H-1: VirtualAlloc buffers");
    if (!page_na || !page_ro || !race_buf) return;

    memset(race_buf, 0x5A, kBufSz);
    DWORD oldp = 0;
    VirtualProtect(page_ro, kBufSz, PAGE_READONLY, &oldp);

    void *pdb = fnCreate(sdb_path, 0 /* DOS_PATH */);
    CHECK(pdb != NULL, "H16H-1: SdbCreateDatabase");
    if (pdb) {
        DWORD ti_db = fnBegList(pdb, TAG_DATABASE);
        CHECK(ti_db != 0, "H16H-1: SdbBeginWriteListTag");

        /* Unreadable guest source fails cleanly with ERROR_NOACCESS */
        SetLastError(0);
        CHECK(!fnWriteBin(pdb, TAG_BIN_DATA, page_na, 256), "H16H-1: SdbWriteBinaryTag PAGE_NOACCESS fails");
        CHECK(GetLastError() == ERROR_NOACCESS, "H16H-1: SdbWriteBinaryTag PAGE_NOACCESS gle == ERROR_NOACCESS");

        /* Valid 64 KiB write */
        CHECK(fnWriteBin(pdb, TAG_BIN_DATA, race_buf, kBufSz), "H16H-1: SdbWriteBinaryTag 64 KiB");

        /* Concurrent VirtualProtect race during SdbWriteBinaryTag (must not tt_host_fault_fatal) */
        ProtRaceCtx wctx = { race_buf, kBufSz, 0 };
        HANDLE wt = CreateThread(NULL, 0, prot_flip_thread, &wctx, 0, NULL);
        for (int i = 0; i < 60; i++) {
            fnWriteBin(pdb, TAG_BIN_DATA, race_buf, kBufSz);
        }
        InterlockedExchange(&wctx.stop, 1);
        if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }

        fnEndList(pdb, ti_db);
        fnCloseW(pdb);
    }

    pdb = fnOpen(sdb_path, 0);
    CHECK(pdb != NULL, "H16H-1: SdbOpenDatabase");
    if (pdb) {
        DWORD ti_db = fnFindFirst(pdb, 0, TAG_DATABASE);
        DWORD ti_bin = ti_db ? fnFindFirst(pdb, ti_db, TAG_BIN_DATA) : 0;
        CHECK(ti_bin != 0, "H16H-1: SdbFindFirstTag binary");
        if (ti_bin) {
            /* Read-only destination fails cleanly */
            CHECK(!fnReadBin(pdb, ti_bin, page_ro, kBufSz), "H16H-1: SdbReadBinaryTag PAGE_READONLY fails");

            /* Valid read round-trip */
            memset(race_buf, 0, kBufSz);
            CHECK(fnReadBin(pdb, ti_bin, race_buf, kBufSz), "H16H-1: SdbReadBinaryTag valid");
            CHECK(race_buf[0] == 0x5A && race_buf[kBufSz - 1] == 0x5A, "H16H-1: SdbReadBinaryTag payload matches");

            /* Concurrent VirtualProtect race during SdbReadBinaryTag (must not tt_host_fault_fatal) */
            ProtRaceCtx rctx = { race_buf, kBufSz, 0 };
            HANDLE rt = CreateThread(NULL, 0, prot_flip_thread, &rctx, 0, NULL);
            for (int i = 0; i < 200; i++) {
                fnReadBin(pdb, ti_bin, race_buf, kBufSz);
            }
            InterlockedExchange(&rctx.stop, 1);
            if (rt) { WaitForSingleObject(rt, 5000); CloseHandle(rt); }
        }
        fnClose(pdb);
    }

    DeleteFileW(sdb_path);
    VirtualFree(page_na, 0, MEM_RELEASE);
    VirtualFree(page_ro, 0, MEM_RELEASE);
    VirtualFree(race_buf, 0, MEM_RELEASE);
}

/* =========================================================================
 * H16H-2: wmi.cpp & wevtapi.cpp try_make_shared functional regression
 * ========================================================================= */
static void test_h16h2_wmi_wevtapi(void)
{
    WbemLocatorObj *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "H16H-2: CoCreateInstance IWbemLocator");
    if (loc) {
        BSTR bns = SysAllocString(L"ROOT\\CIMV2");
        WbemServicesObj *svc = NULL;
        hr = loc->lpVtbl->ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
        SysFreeString(bns);
        CHECK(hr == S_OK && svc != NULL, "H16H-2: ConnectServer ROOT\\CIMV2");
        if (svc) {
            /* Exercise VarBox::copy_of / VarBox::take via IWbemQualifierSet */
            WbemClassObj *cls = NULL;
            BSTR bcls = SysAllocString(L"Win32_OperatingSystem");
            hr = svc->lpVtbl->GetObject(svc, bcls, 0, NULL, (void **)&cls, NULL);
            CHECK(SUCCEEDED(hr) && cls != NULL, "H16H-2: GetObject Win32_OperatingSystem");
            if (cls) {
                WbemQualSet *qs = NULL;
                hr = cls->lpVtbl->GetQualifierSet(cls, (void **)&qs);
                CHECK(SUCCEEDED(hr) && qs != NULL, "H16H-2: GetQualifierSet");
                if (qs) {
                    VARIANT v;
                    VariantInit(&v);
                    v.vt = VT_BSTR;
                    v.bstrVal = SysAllocString(L"H16H2_Val");
                    hr = qs->lpVtbl->Put(qs, L"H16H2_Qual", &v, 0);
                    VariantClear(&v);
                    CHECK(SUCCEEDED(hr), "H16H-2: QualifierSet::Put");
                    VariantInit(&v);
                    hr = qs->lpVtbl->Get(qs, L"H16H2_Qual", 0, &v, NULL);
                    CHECK(SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"H16H2_Val") == 0,
                          "H16H-2: QualifierSet::Get round-trip");
                    VariantClear(&v);
                    qs->lpVtbl->Release(qs);
                }
                cls->lpVtbl->Release(cls);
            }

            /* Exercise Services::GetObjectAsync (try_make_shared<async_op>) */
            TestSink sink = { &g_tsink_vtbl, 1, 0, 0, E_FAIL };
            hr = svc->lpVtbl->GetObjectAsync(svc, bcls, 0, NULL, &sink);
            CHECK(SUCCEEDED(hr) && sink.status_done > 0 && SUCCEEDED(sink.last_hr),
                  "H16H-2: GetObjectAsync delivers status cleanly");
            SysFreeString(bcls);
            svc->lpVtbl->Release(svc);
        }
        loc->lpVtbl->Release(loc);
    }

    /* wevtapi.dll make_evt_obj via EvtCreateRenderContext */
    HMODULE hwe = LoadLibraryA("wevtapi.dll");
    CHECK(hwe != NULL, "H16H-2: LoadLibrary wevtapi.dll");
    if (hwe) {
        typedef HANDLE (WINAPI *pEvtCreateRenderContext)(DWORD, const LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *pEvtClose)(HANDLE);
        pEvtCreateRenderContext fnRC = (pEvtCreateRenderContext)(void *)GetProcAddress(hwe, "EvtCreateRenderContext");
        pEvtClose fnClose = (pEvtClose)(void *)GetProcAddress(hwe, "EvtClose");
        CHECK(fnRC && fnClose, "H16H-2: resolve wevtapi exports");
        if (fnRC && fnClose) {
            HANDLE hrc = fnRC(0, NULL, 1 /* EvtRenderContextSystem */);
            CHECK(hrc != NULL, "H16H-2: EvtCreateRenderContext");
            if (hrc) CHECK(fnClose(hrc), "H16H-2: EvtClose");
        }
    }
}

/* =========================================================================
 * H16H-3: cryptxml.dll NX callback pointers rejected via tt_code_callable
 * ========================================================================= */
typedef struct {
    void *pvCallbackState;
    ULONG cbBufferSize;
    HRESULT (WINAPI *pfnRead)(void *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *pfnClose)(void *);
} CX_DATA_PROVIDER;

typedef struct {
    DWORD dwCharset;
    ULONG cbData;
    BYTE *pbData;
} CX_BLOB;

typedef struct {
    ULONG cbSize;
    const WCHAR *wszAlgorithm;
    CX_BLOB Encoded;
} CX_ALGORITHM;

static volatile LONG g_cx_enum_cnt = 0;
static BOOL WINAPI cx_valid_enum_cb(const void *info, void *arg)
{
    (void)info; (void)arg;
    g_cx_enum_cnt++;
    return FALSE; /* stop after 1 */
}

static HRESULT WINAPI cx_valid_read_cb(void *state, BYTE *buf, ULONG cb, ULONG *pcbRead)
{
    int *done = (int *)state;
    if (*done) { *pcbRead = 0; return S_OK; }
    *done = 1;
    if (cb >= 4) { memcpy(buf, "test", 4); *pcbRead = 4; } else { *pcbRead = 0; }
    return S_OK;
}

static volatile LONG g_cx_write_bytes = 0;
static HRESULT WINAPI cx_valid_write_cb(void *state, const BYTE *data, ULONG cb)
{
    (void)state; (void)data;
    g_cx_write_bytes += (LONG)cb;
    return S_OK;
}

static void test_h16h3_cryptxml(void)
{
    HMODULE h = LoadLibraryA("cryptxml.dll");
    CHECK(h != NULL, "H16H-3: LoadLibrary cryptxml.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pEnumAlg)(DWORD, DWORD, void *, void *);
    typedef HRESULT (WINAPI *pOpenEnc)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
    typedef HRESULT (WINAPI *pOpenDec)(const void *, DWORD, const void *, ULONG, const CX_BLOB *, void **);
    typedef HRESULT (WINAPI *pCreateRef)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const CX_ALGORITHM *, ULONG, const void *, void **);
    typedef HRESULT (WINAPI *pDigestRef)(void *, DWORD, CX_DATA_PROVIDER *);
    typedef HRESULT (WINAPI *pEncode)(void *, DWORD, const void *, ULONG, void *, void *);
    typedef HRESULT (WINAPI *pClose)(void *);

    pEnumAlg fnEnum = (pEnumAlg)(void *)GetProcAddress(h, "CryptXmlEnumAlgorithmInfo");
    pOpenEnc fnOpenEnc = (pOpenEnc)(void *)GetProcAddress(h, "CryptXmlOpenToEncode");
    pOpenDec fnOpenDec = (pOpenDec)(void *)GetProcAddress(h, "CryptXmlOpenToDecode");
    pCreateRef fnCreateRef = (pCreateRef)(void *)GetProcAddress(h, "CryptXmlCreateReference");
    pDigestRef fnDigestRef = (pDigestRef)(void *)GetProcAddress(h, "CryptXmlDigestReference");
    pEncode fnEncode = (pEncode)(void *)GetProcAddress(h, "CryptXmlEncode");
    pClose fnClose = (pClose)(void *)GetProcAddress(h, "CryptXmlClose");
    CHECK(fnEnum && fnOpenEnc && fnOpenDec && fnCreateRef && fnDigestRef && fnEncode && fnClose, "H16H-3: resolve cryptxml exports");
    if (!fnEnum || !fnOpenEnc || !fnOpenDec || !fnCreateRef || !fnDigestRef || !fnEncode || !fnClose) return;

    BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "H16H-3: VirtualAlloc NX page");
    if (!nx_page) return;
    nx_page[0] = 0xC3; /* ret in RW non-exec page */

    /* 1. CryptXmlEnumAlgorithmInfo with NX callback */
    HRESULT hr = fnEnum(0, 0, NULL, nx_page);
    CHECK(hr == E_INVALIDARG, "H16H-3: CryptXmlEnumAlgorithmInfo rejects NX callback with E_INVALIDARG");

    /* Valid callback succeeds */
    g_cx_enum_cnt = 0;
    hr = fnEnum(0, 0, NULL, (void *)cx_valid_enum_cb);
    CHECK(hr == S_OK && g_cx_enum_cnt == 1, "H16H-3: CryptXmlEnumAlgorithmInfo accepts executable callback");

    /* 2 & 3. CryptXmlDigestReference (pfnRead & pfnClose) + CryptXmlEncode (pfnWrite) */
    void *hdoc = NULL;
    hr = fnOpenEnc(NULL, 0, L"sig1", NULL, 0, NULL, &hdoc);
    CHECK(hr == S_OK && hdoc != NULL, "H16H-3: CryptXmlOpenToEncode");
    if (hdoc) {
        CX_ALGORITHM dig = { sizeof(CX_ALGORITHM), L"http://www.w3.org/2001/04/xmlenc#sha256", { 0, 0, NULL } };
        void *href = NULL;
        hr = fnCreateRef(hdoc, 0, L"ref1", L"urn:h16h3", NULL, &dig, 0, NULL, &href);
        CHECK(hr == S_OK && href != NULL, "H16H-3: CryptXmlCreateReference");
        if (href) {
            CX_DATA_PROVIDER dp = { NULL, 64, (HRESULT (WINAPI *)(void *, BYTE *, ULONG, ULONG *))(void *)nx_page, NULL };
            hr = fnDigestRef(href, 0, &dp);
            CHECK(hr == E_INVALIDARG, "H16H-3: CryptXmlDigestReference rejects NX pfnRead with E_INVALIDARG");

            int rd_done = 0;
            dp.pvCallbackState = &rd_done;
            dp.pfnRead = cx_valid_read_cb;
            dp.pfnClose = (HRESULT (WINAPI *)(void *))(void *)nx_page;
            hr = fnDigestRef(href, 0, &dp);
            CHECK(hr == E_INVALIDARG, "H16H-3: CryptXmlDigestReference rejects NX pfnClose with E_INVALIDARG");

            rd_done = 0;
            dp.pfnClose = NULL;
            hr = fnDigestRef(href, 0, &dp);
            CHECK(hr == S_OK, "H16H-3: CryptXmlDigestReference succeeds with valid callback");
            fnClose(href);
        }

        fnClose(hdoc);
    }

    /* CryptXmlEncode with decoded XML doc: reject NX pfnWrite, accept executable pfnWrite */
    const char xml_sample[] = "<root><item>ok</item></root>";
    CX_BLOB xblob = { 1 /* UTF8 */, (ULONG)(sizeof(xml_sample) - 1), (BYTE *)xml_sample };
    void *hdec = NULL;
    hr = fnOpenDec(NULL, 0, NULL, 0, &xblob, &hdec);
    CHECK(hr == S_OK && hdec != NULL, "H16H-3: CryptXmlOpenToDecode");
    if (hdec) {
        hr = fnEncode(hdec, 1 /* UTF8 */, NULL, 0, NULL, nx_page);
        CHECK(hr == E_INVALIDARG, "H16H-3: CryptXmlEncode rejects NX pfnWrite with E_INVALIDARG");

        g_cx_write_bytes = 0;
        hr = fnEncode(hdec, 1 /* UTF8 */, NULL, 0, NULL, (void *)cx_valid_write_cb);
        CHECK(hr == S_OK && g_cx_write_bytes > 0, "H16H-3: CryptXmlEncode succeeds with valid callback");
        fnClose(hdec);
    }

    VirtualFree(nx_page, 0, MEM_RELEASE);
}

/* =========================================================================
 * H16H-4: etw.cpp guest pointer probing in 5 ETW/WMI exports
 * ========================================================================= */
typedef struct {
    ULONG Size;
    BOOLEAN IsExpensive;
    BOOLEAN IsEventOnly;
} WMI_GUID_INFO_LOCAL;

static void test_h16h4_etw(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "H16H-4: LoadLibrary advapi32.dll");
    if (!hadv) return;

    typedef ULONG (WINAPI *pQueryProc)(ULONG64, ULONG, void *, ULONG, void *, ULONG, ULONG *);
    typedef ULONG (WINAPI *pWmiOpenBlock)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pWmiCloseBlock)(HANDLE);
    typedef ULONG (WINAPI *pWmiQueryGuidInfo)(HANDLE, WMI_GUID_INFO_LOCAL *);
    typedef ULONG (WINAPI *pDevInstA)(char *, ULONG, char *, ULONG);
    typedef ULONG (WINAPI *pDevInstW)(WCHAR *, ULONG, WCHAR *, ULONG);
    typedef ULONG (WINAPI *pEnumGuids)(GUID *, ULONG *);

    pQueryProc fnQPH = (pQueryProc)(void *)GetProcAddress(hadv, "QueryTraceProcessingHandle");
    pWmiOpenBlock fnWmiOpen = (pWmiOpenBlock)(void *)GetProcAddress(hadv, "WmiOpenBlock");
    pWmiCloseBlock fnWmiClose = (pWmiCloseBlock)(void *)GetProcAddress(hadv, "WmiCloseBlock");
    pWmiQueryGuidInfo fnWmiQGI = (pWmiQueryGuidInfo)(void *)GetProcAddress(hadv, "WmiQueryGuidInformation");
    pDevInstA fnDevA = (pDevInstA)(void *)GetProcAddress(hadv, "WmiDevInstToInstanceNameA");
    pDevInstW fnDevW = (pDevInstW)(void *)GetProcAddress(hadv, "WmiDevInstToInstanceNameW");
    pEnumGuids fnEnumG = (pEnumGuids)(void *)GetProcAddress(hadv, "WmiEnumerateGuids");
    CHECK(fnQPH && fnWmiOpen && fnWmiClose && fnWmiQGI && fnDevA && fnDevW && fnEnumG, "H16H-4: resolve advapi32 ETW/WMI exports");
    if (!fnQPH || !fnWmiOpen || !fnWmiClose || !fnWmiQGI || !fnDevA || !fnDevW || !fnEnumG) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "H16H-4: VirtualAlloc RO/NA pages");
    if (!ro_page || !na_page) return;

    /* 1. QueryTraceProcessingHandle with RO ret */
    ULONG rc = fnQPH(0x12345678ULL, 1, NULL, 0, ro_page, 64, (ULONG *)ro_page);
    CHECK(rc == ERROR_NOACCESS, "H16H-4: QueryTraceProcessingHandle RO ret -> ERROR_NOACCESS");

    /* 2. WmiQueryGuidInformation with valid handle & RO info */
    GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE hblk = NULL;
    rc = fnWmiOpen(&g, 0x0001 /* WMIGUID_QUERY */, &hblk);
    CHECK(rc == ERROR_SUCCESS && hblk != NULL, "H16H-4: WmiOpenBlock");
    if (hblk) {
        rc = fnWmiQGI(hblk, (WMI_GUID_INFO_LOCAL *)ro_page);
        CHECK(rc == ERROR_NOACCESS, "H16H-4: WmiQueryGuidInformation RO info -> ERROR_NOACCESS");
        WMI_GUID_INFO_LOCAL gi;
        memset(&gi, 0xCC, sizeof gi);
        rc = fnWmiQGI(hblk, &gi);
        CHECK(rc == ERROR_SUCCESS && gi.Size == sizeof(gi) && !gi.IsExpensive && !gi.IsEventOnly,
              "H16H-4: WmiQueryGuidInformation valid info succeeds");
        fnWmiClose(hblk);
    }

    /* 3. WmiDevInstToInstanceNameA: RO out + overlapping out/devinst */
    SetLastError(0);
    rc = fnDevA((char *)ro_page, 64, "PCI\\DEV_0", 1);
    CHECK(rc == 0 && GetLastError() == ERROR_NOACCESS, "H16H-4: WmiDevInstToInstanceNameA RO out -> 0 / ERROR_NOACCESS");

    char ov_a[64];
    strcpy(ov_a, "PCI\\DEV_0");
    rc = fnDevA(ov_a + 2, 60, ov_a, 7);
    CHECK(rc == 12 && strcmp(ov_a + 2, "PCI\\DEV_0_7") == 0, "H16H-4: WmiDevInstToInstanceNameA overlap safe");

    /* 4. WmiDevInstToInstanceNameW: NA devinst + RO out + overlap */
    WCHAR ok_w[64];
    SetLastError(0);
    rc = fnDevW(ok_w, 64, (WCHAR *)na_page, 1);
    CHECK(rc == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "H16H-4: WmiDevInstToInstanceNameW NA devinst -> 0 / ERROR_INVALID_PARAMETER");

    SetLastError(0);
    rc = fnDevW((WCHAR *)ro_page, 64, L"PCI\\DEV_0", 1);
    CHECK(rc == 0 && GetLastError() == ERROR_NOACCESS, "H16H-4: WmiDevInstToInstanceNameW RO out -> 0 / ERROR_NOACCESS");

    WCHAR ov_w[64];
    wcscpy(ov_w, L"PCI\\DEV_0");
    rc = fnDevW(ov_w + 2, 60, ov_w, 7);
    CHECK(rc == 12 && wcscmp(ov_w + 2, L"PCI\\DEV_0_7") == 0, "H16H-4: WmiDevInstToInstanceNameW overlap safe");

    /* 5. WmiEnumerateGuids: RO count + valid count */
    rc = fnEnumG(NULL, (ULONG *)ro_page);
    CHECK(rc == ERROR_NOACCESS, "H16H-4: WmiEnumerateGuids RO count -> ERROR_NOACCESS");

    ULONG cnt = 99;
    rc = fnEnumG(NULL, &cnt);
    CHECK(rc == ERROR_SUCCESS && cnt == 0, "H16H-4: WmiEnumerateGuids valid count -> 0");

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

/* =========================================================================
 * H16H-5: Tight 32 KiB fiber stack executing CryptCATCDFOpen & CertOpenStore
 * ========================================================================= */
typedef struct {
    void *main_fiber;
    const WCHAR *cdf_path;
    const WCHAR *store_path;
    int cdf_ok;
    int store_ok;
} FiberH5Ctx;

static void WINAPI h5_fiber_proc(void *arg)
{
    FiberH5Ctx *c = (FiberH5Ctx *)arg;
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    if (hwt) {
        typedef void *(WINAPI *pCDFOpen)(LPWSTR, void *);
        typedef BOOL (WINAPI *pCDFClose)(void *);
        pCDFOpen fnOpen = (pCDFOpen)(void *)GetProcAddress(hwt, "CryptCATCDFOpen");
        pCDFClose fnClose = (pCDFClose)(void *)GetProcAddress(hwt, "CryptCATCDFClose");
        if (fnOpen && fnClose) {
            void *cdf = fnOpen((LPWSTR)c->cdf_path, NULL);
            if (cdf) {
                c->cdf_ok = 1;
                fnClose(cdf);
            }
        }
    }
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                  0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, c->store_path);
    if (st) {
        c->store_ok = 1;
        CertCloseStore(st, 0);
    }
    SwitchToFiber(c->main_fiber);
}

static void test_h16h5_small_stack(const WCHAR *tmp_dir)
{
    WCHAR cdf_path[MAX_PATH], cat_path[MAX_PATH], store_path[MAX_PATH];
    _snwprintf(cdf_path, MAX_PATH, L"%ls\\h16h5_%lu.cdf", tmp_dir, (unsigned long)GetCurrentProcessId());
    _snwprintf(cat_path, MAX_PATH, L"%ls\\h16h5_%lu.cat", tmp_dir, (unsigned long)GetCurrentProcessId());
    _snwprintf(store_path, MAX_PATH, L"%ls\\h16h5_%lu.sst", tmp_dir, (unsigned long)GetCurrentProcessId());

    /* Write minimal valid CDF */
    HANDLE hf = CreateFileW(cdf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H16H-5: create temp CDF");
    if (hf != INVALID_HANDLE_VALUE) {
        char body[512];
        int n = _snprintf(body, sizeof body,
                          "[CatalogHeader]\r\nName=h16h5_%lu.cat\r\nPublicVersion=0x0000001\r\n"
                          "EncodingType=0x00010001\r\nCATATTR1=0x10010001:OSAttr:2:6.0\r\n[CatalogFiles]\r\n",
                          (unsigned long)GetCurrentProcessId());
        DWORD wr = 0;
        WriteFile(hf, body, (DWORD)n, &wr, NULL);
        CloseHandle(hf);
    }

    /* Save an empty serialized store file for CertOpenStore(FILENAME_W) */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "H16H-5: CertOpenStore memory");
    if (mem) {
        CHECK(CertSaveStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE,
                            CERT_STORE_SAVE_TO_FILENAME_W, (void *)store_path, 0),
              "H16H-5: CertSaveStore to filename");
        CertCloseStore(mem, 0);
    }

    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "H16H-5: ConvertThreadToFiber");
    if (main_fib) {
        FiberH5Ctx fctx = { main_fib, cdf_path, store_path, 0, 0 };
        /* 32 KiB reserved, 4 KiB committed: a 64 KiB stack frame immediately overflows/jumps guard page */
        void *sub = CreateFiberEx(4096, 32768, 0, h5_fiber_proc, &fctx);
        CHECK(sub != NULL, "H16H-5: CreateFiberEx(4K, 32K)");
        if (sub) {
            SwitchToFiber(sub);
            DeleteFiber(sub);
            CHECK(fctx.cdf_ok == 1, "H16H-5: CryptCATCDFOpen succeeds on 32 KiB fiber stack");
            CHECK(fctx.store_ok == 1, "H16H-5: CertOpenStore(FILENAME_W) succeeds on 32 KiB fiber stack");
        }
        ConvertFiberToThread();
    }

    DeleteFileW(cdf_path);
    DeleteFileW(cat_path);
    DeleteFileW(store_path);
}

/* =========================================================================
 * H16H-6: crypto.cpp, crypt_keys.cpp, winbio.cpp functional lifecycle checks
 * ========================================================================= */
static void test_h16h6_wipe_paths(void)
{
    /* 1. CryptDeriveKey padded extension path (SHA1 20B -> CALG_AES_128) */
    HCRYPTPROV hprov = 0;
    CHECK(CryptAcquireContextW(&hprov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "H16H-6: CryptAcquireContextW");
    if (hprov) {
        HCRYPTHASH hh = 0;
        CHECK(CryptCreateHash(hprov, CALG_SHA1, 0, 0, &hh), "H16H-6: CryptCreateHash SHA1");
        if (hh) {
            const BYTE msg[] = "secret-password-material";
            CHECK(CryptHashData(hh, msg, sizeof(msg) - 1, 0), "H16H-6: CryptHashData");
            HCRYPTKEY hk = 0;
            CHECK(CryptDeriveKey(hprov, CALG_AES_128, hh, 0, &hk), "H16H-6: CryptDeriveKey AES-128 padded");
            if (hk) CryptDestroyKey(hk);
            CryptDestroyHash(hh);
        }
        CryptReleaseContext(hprov, 0);
    }

    /* 2. TLS 1.3 Ssl* key schedule (ncrypt.dll) */
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    if (hnc) {
        typedef LONG (WINAPI *pOpenProv)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *pDeriveTkt)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
        typedef LONG (WINAPI *pCombine)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD);
        typedef LONG (WINAPI *pExtEarly)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG_PTR, const BYTE *, ULONG_PTR *, DWORD);
        typedef LONG (WINAPI *pExtHs)(ULONG_PTR, ULONG_PTR, ULONG_PTR, const WCHAR *, const BYTE *, ULONG_PTR *, DWORD);
        typedef LONG (WINAPI *pExpTr)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, DWORD);
        typedef LONG (WINAPI *pFreeObj)(ULONG_PTR, DWORD);

        pOpenProv fnOpen = (pOpenProv)(void *)GetProcAddress(hnc, "SslOpenProvider");
        pDeriveTkt fnTkt = (pDeriveTkt)(void *)GetProcAddress(hnc, "SslDeriveSessionTicketKey");
        pCombine fnComb = (pCombine)(void *)GetProcAddress(hnc, "SslCombineKeys");
        pExtEarly fnEarly = (pExtEarly)(void *)GetProcAddress(hnc, "SslExtractEarlyKey");
        pExtHs fnHs = (pExtHs)(void *)GetProcAddress(hnc, "SslExtractHandshakeKey");
        pExpTr fnTr = (pExpTr)(void *)GetProcAddress(hnc, "SslExpandTrafficKeys");
        pFreeObj fnFree = (pFreeObj)(void *)GetProcAddress(hnc, "SslFreeObject");
        CHECK(fnOpen && fnTkt && fnComb && fnEarly && fnHs && fnTr && fnFree, "H16H-6: resolve ncrypt Ssl* exports");
        if (fnOpen && fnTkt && fnComb && fnEarly && fnHs && fnTr && fnFree) {
            ULONG_PTR sp = 0, k1 = 0, k2 = 0, kc = 0, ke = 0, kh = 0, tc = 0, ts = 0;
            const BYTE s1[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            const BYTE s2[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
            CHECK(fnOpen(&sp, L"Microsoft SSL Protocol Provider", 0) == 0 && sp != 0, "H16H-6: SslOpenProvider");
            if (sp) {
                CHECK(fnTkt(sp, &k1, s1, sizeof s1, 0) == 0 && k1 != 0, "H16H-6: SslDeriveSessionTicketKey 1");
                CHECK(fnTkt(sp, &k2, s2, sizeof s2, 0) == 0 && k2 != 0, "H16H-6: SslDeriveSessionTicketKey 2");
                if (k1 && k2) {
                    CHECK(fnComb(sp, k1, k2, &kc, 0) == 0 && kc != 0, "H16H-6: SslCombineKeys");
                    CHECK(fnEarly(sp, k1, L"SHA256", 0, NULL, &ke, 0) == 0 && ke != 0, "H16H-6: SslExtractEarlyKey");
                    if (ke) {
                        CHECK(fnHs(sp, ke, k2, L"SHA256", NULL, &kh, 0) == 0 && kh != 0, "H16H-6: SslExtractHandshakeKey");
                        if (kh) {
                            CHECK(fnTr(sp, kh, L"SHA256", 0, &tc, &ts, 0) == 0 && tc != 0 && ts != 0, "H16H-6: SslExpandTrafficKeys");
                            if (tc) fnFree(tc, 0);
                            if (ts) fnFree(ts, 0);
                            fnFree(kh, 0);
                        }
                        fnFree(ke, 0);
                    }
                    if (kc) fnFree(kc, 0);
                }
                if (k1) fnFree(k1, 0);
                if (k2) fnFree(k2, 0);
                fnFree(sp, 0);
            }
        }
    }

    /* 3. PFXExportCertStoreEx / PFXVerifyPassword / PFXImportCertStore */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "H16H-6: PFX CertOpenStore memory");
    if (mem) {
        CRYPT_DATA_BLOB blob = { 0, NULL };
        const WCHAR *pw = L"P4B-Secret-Pass!99";
        CHECK(PFXExportCertStoreEx(mem, &blob, pw, NULL, 0) && blob.cbData > 0, "H16H-6: PFXExportCertStoreEx size query");
        if (blob.cbData > 0) {
            blob.pbData = (BYTE *)malloc(blob.cbData);
            CHECK(blob.pbData && PFXExportCertStoreEx(mem, &blob, pw, NULL, 0), "H16H-6: PFXExportCertStoreEx export");
            if (blob.pbData) {
                CHECK(PFXVerifyPassword(&blob, pw, 0), "H16H-6: PFXVerifyPassword correct pw");
                CHECK(!PFXVerifyPassword(&blob, L"WrongPass", 0), "H16H-6: PFXVerifyPassword wrong pw fails");
                HCERTSTORE imp = PFXImportCertStore(&blob, pw, 0);
                CHECK(imp != NULL, "H16H-6: PFXImportCertStore");
                if (imp) CertCloseStore(imp, 0);
                free(blob.pbData);
            }
        }
        CertCloseStore(mem, 0);
    }

    /* 4. WinBio credential set/overwrite/remove lifecycle */
    HMODULE hwb = LoadLibraryA("winbio.dll");
    CHECK(hwb != NULL, "H16H-6: LoadLibrary winbio.dll");
    if (hwb) {
        typedef struct {
            ULONG Type;
            union {
                ULONG Null;
                ULONG Wildcard;
                GUID TemplateGuid;
                struct { ULONG Size; BYTE Data[68]; } AccountSid;
            } Value;
        } WB_ID;
        typedef HRESULT (WINAPI *pSetCred)(ULONG, BYTE *, SIZE_T, ULONG);
        typedef HRESULT (WINAPI *pGetCred)(WB_ID, ULONG, ULONG *);
        typedef HRESULT (WINAPI *pRemCred)(WB_ID, ULONG);
        typedef HRESULT (WINAPI *pRemDom)(void);
        typedef HRESULT (WINAPI *pRemAll)(void);

        pSetCred fnSet = (pSetCred)(void *)GetProcAddress(hwb, "WinBioSetCredential");
        pGetCred fnGet = (pGetCred)(void *)GetProcAddress(hwb, "WinBioGetCredentialState");
        pRemCred fnRem = (pRemCred)(void *)GetProcAddress(hwb, "WinBioRemoveCredential");
        pRemDom fnRemDom = (pRemDom)(void *)GetProcAddress(hwb, "WinBioRemoveAllDomainCredentials");
        pRemAll fnRemAll = (pRemAll)(void *)GetProcAddress(hwb, "WinBioRemoveAllCredentials");
        CHECK(fnSet && fnGet && fnRem && fnRemDom && fnRemAll, "H16H-6: resolve winbio cred exports");
        if (fnSet && fnGet && fnRem && fnRemDom && fnRemAll) {
            BYTE c1[16] = "secret_cred_001";
            BYTE c2[16] = "secret_cred_002";
            WB_ID wild;
            memset(&wild, 0, sizeof wild);
            wild.Type = 1 /* WB_ID_TYPE_WILDCARD */;
            ULONG st = 0;

            CHECK(fnSet(1, c1, sizeof c1, 1) == S_OK, "H16H-6: WinBioSetCredential type 1");
            CHECK(fnSet(1, c2, sizeof c2, 1) == S_OK, "H16H-6: WinBioSetCredential overwrite type 1");
            CHECK(fnSet(2, c1, sizeof c1, 1) == S_OK, "H16H-6: WinBioSetCredential type 2 (domain)");
            CHECK(fnGet(wild, 1, &st) == S_OK && st == 1, "H16H-6: WinBioGetCredentialState type 1 SET");
            CHECK(fnRemDom() == S_OK, "H16H-6: WinBioRemoveAllDomainCredentials");
            CHECK(fnGet(wild, 2, &st) == S_OK && st == 2, "H16H-6: WinBioGetCredentialState type 2 NOT_SET");
            CHECK(fnRem(wild, 1) == S_OK, "H16H-6: WinBioRemoveCredential type 1");
            CHECK(fnGet(wild, 1, &st) == S_OK && st == 2, "H16H-6: WinBioGetCredentialState type 1 NOT_SET");
            CHECK(fnSet(1, c1, sizeof c1, 1) == S_OK && fnRemAll() == S_OK, "H16H-6: WinBioRemoveAllCredentials");
        }
    }
}

/* =========================================================================
 * H16H-7: CertEnumSystemStore SEH unwind safety + FALSE parity
 * ========================================================================= */
static volatile LONG g_enum_sys_seen = 0;

static BOOL WINAPI enum_sys_stop_cb(const void *pvSys, DWORD dwFlags, PCERT_SYSTEM_STORE_INFO pInfo, void *pvRes, void *pvArg)
{
    (void)pvSys; (void)dwFlags; (void)pInfo; (void)pvRes; (void)pvArg;
    g_enum_sys_seen++;
    return FALSE;
}

static BOOL WINAPI enum_sys_seh_cb(const void *pvSys, DWORD dwFlags, PCERT_SYSTEM_STORE_INFO pInfo, void *pvRes, void *pvArg)
{
    (void)pvSys; (void)dwFlags; (void)pInfo; (void)pvRes; (void)pvArg;
    RaiseException(kTestSehCode, 0, 0, NULL);
    return TRUE;
}

static void test_h16h7_cert_enum_seh(void)
{
    /* Win11 parity: callback returning FALSE makes CertEnumSystemStore return FALSE */
    g_enum_sys_seen = 0;
    BOOL ok = CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, enum_sys_stop_cb);
    CHECK(!ok && g_enum_sys_seen == 1, "H16H-7: CertEnumSystemStore callback FALSE returns FALSE after 1 store");

    /* SEH unwind out of callback 64x (UnwindUndo frees EnumSysState without leak) */
    int caught = 0;
    for (int i = 0; i < 64; i++) {
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, enum_sys_seh_cb);
            g_seh_armed = 0;
            CHECK(0, "H16H-7: expected SEH unwind from CertEnumSystemStore callback");
            break;
        } else {
            caught++;
        }
    }
    CHECK(caught == 64, "H16H-7: 64 SEH unwinds out of CertEnumSystemStore succeeded cleanly");
}

/* =========================================================================
 * H16H-8: SoftpubLoadMessage & SoftpubCleanup post-AppCall guest access safety
 * ========================================================================= */
static void *g_h8_sip_page = NULL;
static void *g_h8_errs_page = NULL;
static volatile LONG g_h8_alloc_calls = 0;
static volatile LONG g_h8_free_calls = 0;

static void *WINAPI h8_evil_alloc(DWORD cb)
{
    LONG n = InterlockedIncrement(&g_h8_alloc_calls);
    if (n == 1 && g_h8_sip_page) {
        DWORD old = 0;
        VirtualProtect(g_h8_sip_page, 4096, PAGE_NOACCESS, &old);
        if (g_h8_errs_page) VirtualProtect(g_h8_errs_page, 4096, PAGE_NOACCESS, &old);
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb);
}

static void WINAPI h8_evil_free(void *p)
{
    LONG n = InterlockedIncrement(&g_h8_free_calls);
    if (n == 1 && g_h8_sip_page) {
        DWORD old = 0;
        VirtualProtect(g_h8_sip_page, 4096, PAGE_NOACCESS, &old);
    }
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static void test_h16h8_softpub_post_appcall(const WCHAR *tmp_dir)
{
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    CHECK(hwt != NULL, "H16H-8: LoadLibrary wintrust.dll");
    if (!hwt) return;

    typedef LONG (WINAPI *pSoftpubFn)(CRYPT_PROVIDER_DATA *);
    pSoftpubFn fnLoadMsg = (pSoftpubFn)(void *)GetProcAddress(hwt, "SoftpubLoadMessage");
    pSoftpubFn fnCleanup = (pSoftpubFn)(void *)GetProcAddress(hwt, "SoftpubCleanup");
    CHECK(fnLoadMsg && fnCleanup, "H16H-8: resolve SoftpubLoadMessage/SoftpubCleanup");
    if (!fnLoadMsg || !fnCleanup) return;

    /* Create a tiny dummy PE/file for SoftpubLoadMessage */
    WCHAR dummy_path[MAX_PATH];
    _snwprintf(dummy_path, MAX_PATH, L"%ls\\h16h8_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(dummy_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "MZ\x90\x00test", 8, &wr, NULL);
        CloseHandle(hf);
    }

    /* Known PE SIP GUID {C689AAB8-8E78-11D0-8C47-00C04FC295EE} */
    static const GUID kPeSipGuid = { 0xc689aab8, 0x8e78, 0x11d0, { 0x8c, 0x47, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };

    /* 1. SoftpubLoadMessage: pfnAlloc protects pPDSip + padwTrustStepErrors to PAGE_NOACCESS */
    PROVDATA_SIP *sip = (PROVDATA_SIP *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD *errs = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sip && errs, "H16H-8: VirtualAlloc sip & errs pages");
    if (sip && errs) {
        sip->cbStruct = sizeof(*sip);

        WINTRUST_FILE_INFO fi;
        memset(&fi, 0, sizeof fi);
        fi.cbStruct = sizeof fi;
        fi.pcwszFilePath = dummy_path;
        fi.pgKnownSubject = (GUID *)&kPeSipGuid;

        WINTRUST_DATA wd;
        memset(&wd, 0, sizeof wd);
        wd.cbStruct = sizeof wd;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;

        CRYPT_PROVIDER_FUNCTIONS pfns;
        memset(&pfns, 0, sizeof pfns);
        pfns.cbStruct = sizeof pfns;
        pfns.pfnAlloc = (PFN_CPD_MEM_ALLOC)(void *)h8_evil_alloc;
        pfns.pfnFree = (PFN_CPD_MEM_FREE)(void *)h8_evil_free;

        CRYPT_PROVIDER_DATA pd;
        memset(&pd, 0, sizeof pd);
        pd.cbStruct = sizeof pd;
        pd.pWintrustData = &wd;
        pd.padwTrustStepErrors = errs;
        pd.psPfns = &pfns;
        pd.pPDSip = sip;

        g_h8_sip_page = sip;
        g_h8_errs_page = errs;
        g_h8_alloc_calls = 0;

        (void)fnLoadMsg(&pd);
        CHECK(g_h8_alloc_calls >= 1, "H16H-8: SoftpubLoadMessage survived pPDSip/errs unprotect during pfnAlloc");

        /* 2. SoftpubCleanup: pfnFree protects pPDSip to PAGE_NOACCESS on first free */
        DWORD old = 0;
        VirtualProtect(sip, 4096, PAGE_READWRITE, &old);
        VirtualProtect(errs, 4096, PAGE_READWRITE, &old);
        memset(sip, 0, sizeof *sip);
        sip->cbStruct = sizeof *sip;
        sip->pSip = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
        sip->psSipSubjectInfo = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
        void *subj_backup = sip->psSipSubjectInfo;

        g_h8_sip_page = sip;
        g_h8_errs_page = NULL;
        g_h8_free_calls = 0;

        LONG clr = fnCleanup(&pd);
        CHECK(clr == 0 && g_h8_free_calls == 1,
              "H16H-8: SoftpubCleanup survived pPDSip PAGE_NOACCESS during first pfnFree without crashing");

        HeapFree(GetProcessHeap(), 0, subj_backup);
        VirtualFree(sip, 0, MEM_RELEASE);
        VirtualFree(errs, 0, MEM_RELEASE);
    }

    DeleteFileW(dummy_path);
}

/* =========================================================================
 * SIB-H16SA-19: WMI ConnectServer rejects raw Linux hostname when spoofed
 * ========================================================================= */
static void test_sib_h16sa19_wmi_hostname(void)
{
    /* Read real Linux hostname via Z:\proc\sys\kernel\hostname */
    char raw_hn[256] = { 0 };
    HANDLE hf = CreateFileA("Z:\\proc\\sys\\kernel\\hostname", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "SIB-H16SA-19: open Z:\\proc\\sys\\kernel\\hostname");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD rd = 0;
    ReadFile(hf, raw_hn, sizeof(raw_hn) - 1, &rd, NULL);
    CloseHandle(hf);
    while (rd > 0 && (raw_hn[rd - 1] == '\n' || raw_hn[rd - 1] == '\r' || raw_hn[rd - 1] == ' ')) raw_hn[--rd] = '\0';
    CHECK(rd > 0, "SIB-H16SA-19: non-empty Linux hostname");
    if (rd == 0) return;

    WCHAR real_w[256] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, raw_hn, -1, real_w, 256);
    const WCHAR *spoof_w = (_wcsicmp(real_w, L"TITANIA-FP-HOST") == 0) ? L"TITANIA-FP-ALT" : L"TITANIA-FP-HOST";

    /* Override prefix registry hostname keys, then spawn fresh child process */
    HKEY hk = NULL;
    LONG r1 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                              0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL);
    CHECK(r1 == ERROR_SUCCESS, "SIB-H16SA-19: open ComputerName reg key");
    if (r1 == ERROR_SUCCESS) {
        RegSetValueExW(hk, L"ComputerName", 0, REG_SZ, (const BYTE *)spoof_w, (DWORD)((wcslen(spoof_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    LONG r2 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                              0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL);
    CHECK(r2 == ERROR_SUCCESS, "SIB-H16SA-19: open Tcpip Parameters reg key");
    if (r2 == ERROR_SUCCESS) {
        RegSetValueExW(hk, L"Hostname", 0, REG_SZ, (const BYTE *)spoof_w, (DWORD)((wcslen(spoof_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    WCHAR exe_path[MAX_PATH], cmd[1024];
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    _snwprintf(cmd, 1024, L"\"%ls\" wmi_host_child \"%ls\" \"%ls\"", exe_path, real_w, spoof_w);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "SIB-H16SA-19: spawn wmi_host_child");
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "SIB-H16SA-19: wmi_host_child passed");
    }
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 4 && wcscmp(argv[1], L"wmi_host_child") == 0) {
        int rc = run_wmi_host_child(argv[2], argv[3]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    void *veh = AddVectoredExceptionHandler(1, seh_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    WCHAR tmp_dir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);

    test_h16h1_apphelp(tmp_dir);
    test_h16h2_wmi_wevtapi();
    test_h16h3_cryptxml();
    test_h16h4_etw();
    test_h16h5_small_stack(tmp_dir);
    test_h16h6_wipe_paths();
    test_h16h7_cert_enum_seh();
    test_h16h8_softpub_post_appcall(tmp_dir);
    test_sib_h16sa19_wmi_hostname();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H16H_SEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16H_SEC_1440 OK\n");
    return 0;
}
