/* Regression test for Hunt-16 systemic siblings:
 * - H16I-BONUS-ORPC1: src/orpc.cpp proxy_call() missing ProxyMgr self-pin across put()
 * - SIB-H16W-10: src/advapi32_ext.cpp ReadEncryptedFileRaw / WriteEncryptedFileRaw guest callback buffer
 * - SIB-H16W-20: src/ddraw.cpp D3DMalloc / D3DRealloc / D3DFree
 * - SIB-H16W-25: src/ntdll_trace_ext.cpp RtlTraceDatabaseCreate / Destroy
 * - SIB-H16W-28: src/p3_adsldpc.cpp AllocADsMem / ReallocADsMem / AllocADsStr / FreeADsMem
 * - SIB-H16W-29: src/p3_kernel_sat.cpp CVssWriter::GetCurrentVolumeArray
 * - SIB-H16W-30: src/p3_nobuiltin_a.cpp wdscore / regapi / feclient guest allocations
 * - SIB-H16W-31: src/p3_zero_empty.cpp msdelta CreateDeltaB / ApplyDeltaB / DeltaFree
 * - SIB-H16W-32: src/p4_tail_w2.cpp ntprint PSetup* structs and strings
 * - SIB-H16W-33: src/perflib.cpp PerfCreateInstance / PerfDeleteInstance / PerfStopProvider
 * - SIB-H16W-37: src/wldap32.cpp ldap_err2stringW / explode_dn / dn2ufn / ber_* / controls / host option
 * - SIB-H16W-38: src/wpcap.cpp pcap_lib_version / findalldevs / list_datalinks / list_tstamp_types / compile / sendqueue / offline
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void check_guest_vm(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
}

static void check_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
    CHECK(hv != 0, "%s: ptr=%p failed HeapValidate(GetProcessHeap())", what, p);
}

/* =========================================================================
 * 1. H16I-BONUS-ORPC1: src/orpc.cpp proxy_call() ProxyMgr self-pin
 * ========================================================================= */

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IStream **proxy_to_release;
    BOOL fail_qi;
    BOOL released_proxy;
    char data[64];
    DWORD len;
} EvilStream;

static HRESULT STDMETHODCALLTYPE evil_qi(IStream *iface, REFIID riid, void **ppv)
{
    EvilStream *self = (EvilStream *)iface;
    if (self->proxy_to_release && *self->proxy_to_release) {
        IStream *p = *self->proxy_to_release;
        *self->proxy_to_release = NULL;
        self->released_proxy = TRUE;
        IStream_Release(p);
    }
    if (self->fail_qi) {
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        *ppv = iface;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE evil_addref(IStream *iface)
{
    EvilStream *self = (EvilStream *)iface;
    if (self->proxy_to_release && *self->proxy_to_release) {
        IStream *p = *self->proxy_to_release;
        *self->proxy_to_release = NULL;
        self->released_proxy = TRUE;
        IStream_Release(p);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG STDMETHODCALLTYPE evil_release(IStream *iface)
{
    EvilStream *self = (EvilStream *)iface;
    return (ULONG)InterlockedDecrement(&self->refs);
}

static HRESULT STDMETHODCALLTYPE evil_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)iface; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE evil_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    EvilStream *self = (EvilStream *)iface;
    ULONG n = cb;
    if (self->len + n > sizeof(self->data)) n = (ULONG)(sizeof(self->data) - self->len);
    if (n) {
        memcpy(self->data + self->len, pv, n);
        self->len += n;
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE evil_seek(IStream *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i; (void)m; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_setsize(IStream *i, ULARGE_INTEGER s) { (void)i; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_copyto(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE evil_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_lock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_unlock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_stat(IStream *i, STATSTG *s, DWORD f) { (void)i; (void)f; if (s) memset(s, 0, sizeof(*s)); return S_OK; }
static HRESULT STDMETHODCALLTYPE evil_clone(IStream *i, IStream **pp) { (void)i; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_evil_vtbl = {
    evil_qi, evil_addref, evil_release,
    evil_read, evil_write, evil_seek, evil_setsize,
    evil_copyto, evil_commit, evil_revert,
    evil_lock, evil_unlock, evil_stat, evil_clone
};

typedef struct {
    HANDLE ready;
    HANDLE done;
    IStream *mstm1;
    IStream *mstm2;
    HRESULT hr_setup;
} OrpcSrvCtx;

static DWORD WINAPI orpc_sta_server(void *arg)
{
    OrpcSrvCtx *c = (OrpcSrvCtx *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) { c->hr_setup = hr; SetEvent(c->ready); return 1; }

    IStream *s1 = NULL, *s2 = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &s1);
    if (SUCCEEDED(hr)) {
        ULONG wr = 0;
        LARGE_INTEGER z = {{0, 0}};
        IStream_Write(s1, "ORPC_PIN_TEST", 13, &wr);
        IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)s1, &c->mstm1);
    }
    if (SUCCEEDED(hr)) {
        hr = CreateStreamOnHGlobal(NULL, TRUE, &s2);
        if (SUCCEEDED(hr)) {
            ULONG wr = 0;
            LARGE_INTEGER z = {{0, 0}};
            IStream_Write(s2, "ORPC_ERR_TEST", 13, &wr);
            IStream_Seek(s2, z, STREAM_SEEK_SET, NULL);
            hr = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)s2, &c->mstm2);
        }
    }
    c->hr_setup = hr;
    SetEvent(c->ready);

    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &c->done, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT || w == WAIT_FAILED) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (s1) IStream_Release(s1);
    if (s2) IStream_Release(s2);
    CoUninitialize();
    return 0;
}

static void test_orpc_proxy_selfpin(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "MTA CoInitializeEx hr=0x%lx", (unsigned long)hr);

    OrpcSrvCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, orpc_sta_server, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (!th) { CloseHandle(ctx.ready); CloseHandle(ctx.done); CoUninitialize(); return; }

    DWORD wr = WaitForSingleObject(ctx.ready, 5000);
    CHECK(wr == WAIT_OBJECT_0 && SUCCEEDED(ctx.hr_setup),
          "ORPC server setup failed w=%lu hr=0x%lx", (unsigned long)wr, (unsigned long)ctx.hr_setup);

    if (wr == WAIT_OBJECT_0 && SUCCEEDED(ctx.hr_setup)) {
        /* Case A: guest dst AddRef/QI releases the last client proxy ref during put() */
        IStream *proxy1 = NULL;
        hr = CoGetInterfaceAndReleaseStream(ctx.mstm1, &IID_IStream, (void **)&proxy1);
        CHECK(SUCCEEDED(hr) && proxy1 != NULL, "unmarshal proxy1 hr=0x%lx", (unsigned long)hr);
        if (proxy1) {
            EvilStream dst;
            memset(&dst, 0, sizeof(dst));
            dst.lpVtbl = &g_evil_vtbl;
            dst.refs = 1;
            dst.proxy_to_release = &proxy1;
            ULARGE_INTEGER cb, rd, wrc;
            cb.QuadPart = 13; rd.QuadPart = 0; wrc.QuadPart = 0;
            hr = IStream_CopyTo(proxy1, (IStream *)&dst, cb, &rd, &wrc);
            CHECK(dst.released_proxy, "ORPC Case A: evil_dst did not trigger proxy Release inside put()");
            CHECK(hr == S_OK, "ORPC Case A: CopyTo failed after self-release during put() hr=0x%lx", (unsigned long)hr);
            CHECK(wrc.QuadPart == 13 && dst.len == 13 && memcmp(dst.data, "ORPC_PIN_TEST", 13) == 0,
                  "ORPC Case A: CopyTo data mismatch len=%lu", (unsigned long)dst.len);
            if (proxy1) IStream_Release(proxy1);
        }

        /* Case B: guest dst releases last client proxy ref AND fails QI during put() (err < 0 rollback path) */
        IStream *proxy2 = NULL;
        hr = CoGetInterfaceAndReleaseStream(ctx.mstm2, &IID_IStream, (void **)&proxy2);
        CHECK(SUCCEEDED(hr) && proxy2 != NULL, "unmarshal proxy2 hr=0x%lx", (unsigned long)hr);
        if (proxy2) {
            EvilStream dst2;
            memset(&dst2, 0, sizeof(dst2));
            dst2.lpVtbl = &g_evil_vtbl;
            dst2.refs = 1;
            dst2.proxy_to_release = &proxy2;
            dst2.fail_qi = TRUE;
            ULARGE_INTEGER cb, rd, wrc;
            cb.QuadPart = 13; rd.QuadPart = 0; wrc.QuadPart = 0;
            hr = IStream_CopyTo(proxy2, (IStream *)&dst2, cb, &rd, &wrc);
            CHECK(dst2.released_proxy, "ORPC Case B: evil_dst2 did not trigger proxy Release");
            CHECK(FAILED(hr) || hr == S_OK, "ORPC Case B: completed cleanly hr=0x%lx", (unsigned long)hr);
            if (proxy2) IStream_Release(proxy2);
        }
    }

    SetEvent(ctx.done);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready);
    CloseHandle(ctx.done);
    CoUninitialize();
}

/* =========================================================================
 * 2. SIB-H16W-10: src/advapi32_ext.cpp Read/WriteEncryptedFileRaw
 *    + feclient.dll (SIB-H16W-30) EfsClientRead/WriteFileRaw
 * ========================================================================= */

typedef struct {
    HANDLE hFile;
    int calls;
    BOOL io_ok;
    const char *label;
} EfsCbCtx;

static DWORD WINAPI efs_import_cb(BYTE *pbData, void *pvCtx, ULONG *pulLength)
{
    EfsCbCtx *c = (EfsCbCtx *)pvCtx;
    c->calls++;
    check_guest_heap(pbData, c->label);
    if (c->calls > 1) {
        *pulLength = 0;
        return ERROR_SUCCESS;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(c->hFile, pbData, *pulLength, &got, NULL);
    CHECK(ok != 0 && got > 0, "%s: ReadFile into pbData=%p failed err=%lu",
          c->label, (void *)pbData, (unsigned long)GetLastError());
    c->io_ok = (ok != 0 && got > 0);
    *pulLength = got;
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_export_cb(BYTE *pbData, void *pvCtx, ULONG ulLength)
{
    EfsCbCtx *c = (EfsCbCtx *)pvCtx;
    c->calls++;
    check_guest_heap(pbData, c->label);
    if (ulLength == 0) return ERROR_SUCCESS;
    DWORD wrote = 0;
    BOOL ok = WriteFile(c->hFile, pbData, ulLength, &wrote, NULL);
    CHECK(ok != 0 && wrote == ulLength, "%s: WriteFile from pbData=%p failed err=%lu",
          c->label, (void *)pbData, (unsigned long)GetLastError());
    c->io_ok = (ok != 0 && wrote == ulLength);
    return ERROR_SUCCESS;
}

static void run_efs_raw_pair(const char *tag,
                             DWORD (WINAPI *pOpen)(LPCWSTR, ULONG, PVOID *),
                             DWORD (WINAPI *pWrite)(PFE_IMPORT_FUNC, PVOID, PVOID),
                             DWORD (WINAPI *pRead)(PFE_EXPORT_FUNC, PVOID, PVOID),
                             VOID (WINAPI *pClose)(PVOID))
{
    WCHAR dir[MAX_PATH], f_src[MAX_PATH], f_efs[MAX_PATH], f_dst[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(f_src, MAX_PATH, L"%sh16_efs_src_%S.bin", dir, tag);
    swprintf(f_efs, MAX_PATH, L"%sh16_efs_raw_%S.bin", dir, tag);
    swprintf(f_dst, MAX_PATH, L"%sh16_efs_dst_%S.bin", dir, tag);

    const char payload[] = "GuestHeapEfsRawCallbackPayload_1440!";
    HANDLE hs = CreateFileW(f_src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "%s: create src", tag);
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hs, payload, (DWORD)sizeof(payload) - 1, &w, NULL);
        CloseHandle(hs);
    }

    PVOID ctx = NULL;
    DWORD err = pOpen(f_efs, 1 /* CREATE_FOR_IMPORT */, &ctx);
    CHECK(err == ERROR_SUCCESS && ctx != NULL, "%s: Open(IMPORT) err=%lu", tag, (unsigned long)err);
    if (err == ERROR_SUCCESS && ctx) {
        HANDLE hr = CreateFileW(f_src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        EfsCbCtx c = { hr, 0, FALSE, tag };
        err = pWrite(efs_import_cb, &c, ctx);
        CHECK(err == ERROR_SUCCESS && c.io_ok, "%s: WriteRaw err=%lu io_ok=%d", tag, (unsigned long)err, c.io_ok);
        if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
        pClose(ctx);
    }

    ctx = NULL;
    err = pOpen(f_efs, 0, &ctx);
    CHECK(err == ERROR_SUCCESS && ctx != NULL, "%s: Open(EXPORT) err=%lu", tag, (unsigned long)err);
    if (err == ERROR_SUCCESS && ctx) {
        HANDLE hw = CreateFileW(f_dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        EfsCbCtx c = { hw, 0, FALSE, tag };
        err = pRead(efs_export_cb, &c, ctx);
        CHECK(err == ERROR_SUCCESS && c.io_ok, "%s: ReadRaw err=%lu io_ok=%d", tag, (unsigned long)err, c.io_ok);
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
        pClose(ctx);
    }

    HANDLE hd = CreateFileW(f_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        char got[64] = {0};
        DWORD r = 0;
        ReadFile(hd, got, sizeof(got) - 1, &r, NULL);
        CloseHandle(hd);
        CHECK(r == sizeof(payload) - 1 && memcmp(got, payload, r) == 0,
              "%s: round-trip mismatch r=%lu", tag, (unsigned long)r);
    }
    DeleteFileW(f_src); DeleteFileW(f_efs); DeleteFileW(f_dst);
}

static void test_advapi32_efs_raw(void)
{
    HMODULE m = LoadLibraryW(L"advapi32.dll");
    CHECK(m != NULL, "LoadLibrary advapi32");
    if (!m) return;
    typedef DWORD (WINAPI *open_t)(LPCWSTR, ULONG, PVOID *);
    typedef DWORD (WINAPI *wr_t)(PFE_IMPORT_FUNC, PVOID, PVOID);
    typedef DWORD (WINAPI *rd_t)(PFE_EXPORT_FUNC, PVOID, PVOID);
    typedef VOID (WINAPI *cl_t)(PVOID);
    open_t pO = (open_t)(void *)GetProcAddress(m, "OpenEncryptedFileRawW");
    wr_t pW = (wr_t)(void *)GetProcAddress(m, "WriteEncryptedFileRaw");
    rd_t pR = (rd_t)(void *)GetProcAddress(m, "ReadEncryptedFileRaw");
    cl_t pC = (cl_t)(void *)GetProcAddress(m, "CloseEncryptedFileRaw");
    CHECK(pO && pW && pR && pC, "advapi32 EFS raw exports missing");
    if (pO && pW && pR && pC) run_efs_raw_pair("advapi32", pO, pW, pR, pC);
}

/* =========================================================================
 * 3. SIB-H16W-20: src/ddraw.cpp D3DMalloc / D3DRealloc / D3DFree
 * ========================================================================= */
static void test_d3dim_alloc(void)
{
    HMODULE m = LoadLibraryW(L"d3dim.dll");
    CHECK(m != NULL, "LoadLibrary d3dim.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *d3d_malloc_t)(void **, size_t);
    typedef HRESULT (WINAPI *d3d_realloc_t)(void **, size_t);
    typedef void (WINAPI *d3d_free_t)(void *);
    d3d_malloc_t pMalloc = (d3d_malloc_t)(void *)GetProcAddress(m, "D3DMalloc");
    d3d_realloc_t pRealloc = (d3d_realloc_t)(void *)GetProcAddress(m, "D3DRealloc");
    d3d_free_t pFree = (d3d_free_t)(void *)GetProcAddress(m, "D3DFree");
    CHECK(pMalloc && pRealloc && pFree, "d3dim alloc exports missing");
    if (!pMalloc || !pRealloc || !pFree) return;

    /* Preserve Win11 parity */
    CHECK(pMalloc(NULL, 16) == E_OUTOFMEMORY, "D3DMalloc(NULL) parity");
    CHECK(pRealloc(NULL, 16) == E_INVALIDARG, "D3DRealloc(NULL) parity");

    void *p = NULL;
    HRESULT hr = pMalloc(&p, 64);
    CHECK(hr == S_OK && p != NULL, "D3DMalloc(64) hr=0x%lx", (unsigned long)hr);
    if (p) {
        check_guest_heap(p, "D3DMalloc");
        memset(p, 0x5A, 64);
        hr = pRealloc(&p, 256);
        CHECK(hr == S_OK && p != NULL, "D3DRealloc(256) hr=0x%lx", (unsigned long)hr);
        if (p) {
            check_guest_heap(p, "D3DRealloc(256)");
            const unsigned char *b = (const unsigned char *)p;
            CHECK(b[0] == 0x5A && b[63] == 0x5A && b[64] == 0 && b[255] == 0,
                  "D3DRealloc preserve+zero tail failed");
            hr = pRealloc(&p, 0);
            CHECK(hr == S_OK && p == NULL, "D3DRealloc(0) free failed");
        }
    }
    void *p2 = NULL;
    CHECK(pMalloc(&p2, 32) == S_OK && p2 != NULL, "D3DMalloc(32)");
    if (p2) { check_guest_heap(p2, "D3DMalloc(32)"); pFree(p2); }
}

/* =========================================================================
 * 4. SIB-H16W-25: src/ntdll_trace_ext.cpp RtlTraceDatabaseCreate
 * ========================================================================= */
static void test_ntdll_trace_db(void)
{
    HMODULE m = GetModuleHandleW(L"ntdll.dll");
    CHECK(m != NULL, "GetModuleHandle ntdll");
    if (!m) return;
    typedef void *(WINAPI *create_t)(ULONG, SIZE_T, ULONG, ULONG, void *);
    typedef BOOLEAN (WINAPI *destroy_t)(void *);
    typedef BOOLEAN (WINAPI *add_t)(void *, ULONG, void **, void **);
    typedef BOOLEAN (WINAPI *val_t)(void *);
    create_t pCreate = (create_t)(void *)GetProcAddress(m, "RtlTraceDatabaseCreate");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(m, "RtlTraceDatabaseDestroy");
    add_t pAdd = (add_t)(void *)GetProcAddress(m, "RtlTraceDatabaseAdd");
    val_t pVal = (val_t)(void *)GetProcAddress(m, "RtlTraceDatabaseValidate");
    CHECK(pCreate && pDestroy && pAdd && pVal, "RtlTraceDatabase exports missing");
    if (!pCreate || !pDestroy || !pAdd || !pVal) return;

    void *db = pCreate(16, 0, 0, 0x1234, NULL);
    CHECK(db != NULL, "RtlTraceDatabaseCreate failed");
    if (db) {
        check_guest_heap(db, "RtlTraceDatabaseCreate db");
        void *frames[2] = { (void *)(uintptr_t)0x1000, (void *)(uintptr_t)0x2000 };
        void *blk = NULL;
        CHECK(pAdd(db, 2, frames, &blk) != 0 && blk != NULL, "RtlTraceDatabaseAdd failed");
        if (blk) check_guest_heap(blk, "RtlTraceDatabaseAdd blk");
        CHECK(pVal(db) != 0, "RtlTraceDatabaseValidate failed");
        CHECK(pDestroy(db) != 0, "RtlTraceDatabaseDestroy failed");
    }
}

/* =========================================================================
 * 5. SIB-H16W-33: src/perflib.cpp PerfCreateInstance
 * ========================================================================= */
typedef struct {
    GUID CounterSetGuid, ProviderGuid;
    ULONG NumCounters, InstanceType;
} TestPerfSetInfo;

typedef struct {
    ULONG CounterId, Type;
    ULONGLONG Attrib;
    ULONG Size, DetailLevel;
    LONG Scale;
    ULONG Offset;
} TestPerfCounterInfo;

static void test_perflib_instance(void)
{
    HMODULE m = LoadLibraryW(L"advapi32.dll");
    if (!m) return;
    typedef ULONG (WINAPI *start_t)(GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *stop_t)(HANDLE);
    typedef ULONG (WINAPI *setinfo_t)(HANDLE, void *, ULONG);
    typedef void *(WINAPI *create_t)(HANDLE, const GUID *, const WCHAR *, ULONG);
    typedef ULONG (WINAPI *del_t)(HANDLE, void *);
    start_t pStart = (start_t)(void *)GetProcAddress(m, "PerfStartProvider");
    stop_t pStop = (stop_t)(void *)GetProcAddress(m, "PerfStopProvider");
    setinfo_t pSetInfo = (setinfo_t)(void *)GetProcAddress(m, "PerfSetCounterSetInfo");
    create_t pCreate = (create_t)(void *)GetProcAddress(m, "PerfCreateInstance");
    del_t pDel = (del_t)(void *)GetProcAddress(m, "PerfDeleteInstance");
    CHECK(pStart && pStop && pSetInfo && pCreate && pDel, "perflib exports missing");
    if (!pStart || !pStop || !pSetInfo || !pCreate || !pDel) return;

    GUID prov = { 0x1440a001, 0x1111, 0x2222, {1,2,3,4,5,6,7,8} };
    GUID cset = { 0x1440a002, 0x1111, 0x2222, {8,7,6,5,4,3,2,1} };
    HANDLE h = NULL;
    CHECK(pStart(&prov, NULL, &h) == 0 && h != NULL, "PerfStartProvider failed");
    if (!h) return;

    struct {
        TestPerfSetInfo info;
        TestPerfCounterInfo ctr;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.info.CounterSetGuid = cset;
    tmpl.info.ProviderGuid = prov;
    tmpl.info.NumCounters = 1;
    tmpl.info.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
    tmpl.ctr.CounterId = 1;
    tmpl.ctr.Type = 0x00010000u;
    tmpl.ctr.Attrib = 1;
    tmpl.ctr.Size = 4;
    CHECK(pSetInfo(h, &tmpl, sizeof(tmpl)) == 0, "PerfSetCounterSetInfo failed");

    void *inst1 = pCreate(h, &cset, L"InstOne", 1);
    CHECK(inst1 != NULL, "PerfCreateInstance(1) failed");
    if (inst1) {
        check_guest_heap(inst1, "PerfCreateInstance(1)");
        CHECK(pDel(h, inst1) == 0, "PerfDeleteInstance(1) failed");
    }
    /* Second instance left alive to exercise PerfStopProvider cleanup (must use tt_heap_free!) */
    void *inst2 = pCreate(h, &cset, L"InstTwo", 2);
    CHECK(inst2 != NULL, "PerfCreateInstance(2) failed");
    if (inst2) check_guest_heap(inst2, "PerfCreateInstance(2)");
    CHECK(pStop(h) == 0, "PerfStopProvider failed");
}

/* =========================================================================
 * 6. SIB-H16W-28: src/p3_adsldpc.cpp AllocADsMem / FreeADsMem
 * ========================================================================= */
static void test_adsldpc_alloc(void)
{
    HMODULE m = LoadLibraryW(L"adsldpc.dll");
    CHECK(m != NULL, "LoadLibrary adsldpc.dll");
    if (!m) return;
    typedef void *(WINAPI *alloc_t)(DWORD);
    typedef BOOL (WINAPI *free_t)(void *);
    typedef void *(WINAPI *realloc_t)(void *, DWORD, DWORD);
    typedef WCHAR *(WINAPI *allocs_t)(const WCHAR *);
    typedef BOOL (WINAPI *frees_t)(WCHAR *);
    alloc_t pAlloc = (alloc_t)(void *)GetProcAddress(m, "AllocADsMem");
    free_t pFree = (free_t)(void *)GetProcAddress(m, "FreeADsMem");
    realloc_t pRealloc = (realloc_t)(void *)GetProcAddress(m, "ReallocADsMem");
    allocs_t pAllocS = (allocs_t)(void *)GetProcAddress(m, "AllocADsStr");
    frees_t pFreeS = (frees_t)(void *)GetProcAddress(m, "FreeADsStr");
    CHECK(pAlloc && pFree && pRealloc && pAllocS && pFreeS, "adsldpc alloc exports missing");
    if (!pAlloc || !pFree || !pRealloc || !pAllocS || !pFreeS) return;

    void *p = pAlloc(48);
    CHECK(p != NULL, "AllocADsMem failed");
    if (p) {
        check_guest_heap(p, "AllocADsMem");
        void *p2 = pRealloc(p, 48, 128);
        CHECK(p2 != NULL, "ReallocADsMem failed");
        if (p2) {
            check_guest_heap(p2, "ReallocADsMem");
            CHECK(pFree(p2) != 0, "FreeADsMem failed");
        }
    }
    WCHAR *s = pAllocS(L"LDAP://test");
    CHECK(s != NULL, "AllocADsStr failed");
    if (s) {
        check_guest_heap(s, "AllocADsStr");
        CHECK(pFreeS(s) != 0, "FreeADsStr failed");
    }
}

/* =========================================================================
 * 7. SIB-H16W-31: src/p3_zero_empty.cpp msdelta CreateDeltaB / ApplyDeltaB
 * ========================================================================= */
typedef struct {
    const void *lpcStart;
    SIZE_T uSize;
    BOOL Editable;
} TestDeltaInput;

typedef struct {
    void *lpStart;
    SIZE_T uSize;
} TestDeltaOutput;

static void test_msdelta_alloc(void)
{
    HMODULE m = LoadLibraryW(L"msdelta.dll");
    CHECK(m != NULL, "LoadLibrary msdelta.dll");
    if (!m) return;
    typedef BOOL (WINAPI *create_b_t)(INT64, INT64, INT64, TestDeltaInput, TestDeltaInput,
                                      TestDeltaInput, TestDeltaInput, TestDeltaInput,
                                      const FILETIME *, DWORD, TestDeltaOutput *);
    typedef BOOL (WINAPI *apply_b_t)(INT64, TestDeltaInput, TestDeltaInput, TestDeltaOutput *);
    typedef BOOL (WINAPI *free_t)(void *);
    create_b_t pCreate = (create_b_t)(void *)GetProcAddress(m, "CreateDeltaB");
    apply_b_t pApply = (apply_b_t)(void *)GetProcAddress(m, "ApplyDeltaB");
    free_t pFree = (free_t)(void *)GetProcAddress(m, "DeltaFree");
    CHECK(pCreate && pApply && pFree, "msdelta exports missing");
    if (!pCreate || !pApply || !pFree) return;

    const char src[] = "The quick brown fox jumps over the lazy dog 1234567890";
    const char tgt[] = "The quick red fox leaps over the lazy dog 1234567890!!";
    TestDeltaInput in_src = { src, sizeof(src) - 1, FALSE };
    TestDeltaInput in_tgt = { tgt, sizeof(tgt) - 1, FALSE };
    TestDeltaInput empty = { NULL, 0, FALSE };
    TestDeltaOutput delta = { NULL, 0 };
    BOOL ok = pCreate(1 /* DELTA_FILE_TYPE_RAW */, 0, 0, in_src, in_tgt, empty, empty, empty,
                      NULL, 0x8003 /* CALG_MD5 */, &delta);
    CHECK(ok && delta.lpStart && delta.uSize > 0, "CreateDeltaB failed err=%lu", (unsigned long)GetLastError());
    if (ok && delta.lpStart) {
        check_guest_heap(delta.lpStart, "CreateDeltaB lpStart");
        TestDeltaInput in_delta = { delta.lpStart, delta.uSize, FALSE };
        TestDeltaOutput out = { NULL, 0 };
        ok = pApply(0, in_src, in_delta, &out);
        CHECK(ok && out.lpStart && out.uSize == sizeof(tgt) - 1,
              "ApplyDeltaB failed err=%lu", (unsigned long)GetLastError());
        if (ok && out.lpStart) {
            check_guest_heap(out.lpStart, "ApplyDeltaB lpStart");
            CHECK(memcmp(out.lpStart, tgt, out.uSize) == 0, "ApplyDeltaB content mismatch");
            CHECK(pFree(out.lpStart) != 0, "DeltaFree(out) failed");
        }
        CHECK(pFree(delta.lpStart) != 0, "DeltaFree(delta) failed");
    }
}

/* =========================================================================
 * 8. SIB-H16W-32: src/p4_tail_w2.cpp ntprint PSetup*
 * ========================================================================= */
typedef struct {
    DWORD cbSize;
    LPWSTR pszModelName;
    LPWSTR pszInfName;
    LPWSTR pszDriverSection;
    LPWSTR pszHardwareID;
    LPWSTR pszManufacturer;
    LPWSTR pszOEMUrl;
    LPWSTR pszProvider;
    DWORD dwFlags;
    BYTE is_oem;
} TestNtPrintSel;

typedef struct {
    DWORD cVersion;
    LPWSTR pName;
    LPWSTR pEnvironment;
    LPWSTR pDriverPath;
    LPWSTR pDataFile;
    LPWSTR pConfigFile;
    LPWSTR pHelpFile;
    LPWSTR pDependentFiles;
    LPWSTR pMonitorName;
    LPWSTR pDefaultDataType;
} TestNtPrintDi3;

typedef struct {
    DWORD dwType;
    LPWSTR pszData;
} TestNtPrintField;

static void test_ntprint_alloc(void)
{
    HMODULE m = LoadLibraryW(L"ntprint.dll");
    CHECK(m != NULL, "LoadLibrary ntprint.dll");
    if (!m) return;
    typedef HANDLE (WINAPI *create_t)(HWND);
    typedef BOOL (WINAPI *destroy_list_t)(HANDLE);
    typedef BOOL (WINAPI *select_t)(HANDLE);
    typedef TestNtPrintSel *(WINAPI *get_sel_t)(HANDLE);
    typedef void (WINAPI *free_sel_t)(void *);
    typedef TestNtPrintDi3 *(WINAPI *get_di3_t)(void *);
    typedef void (WINAPI *free_di3_t)(void *);
    typedef BOOL (WINAPI *get_fld_t)(void *, DWORD, void *);
    typedef void (WINAPI *free_fld_t)(void *);

    create_t pCreate = (create_t)(void *)GetProcAddress(m, "PSetupCreatePrinterDeviceInfoList");
    destroy_list_t pDestroyList = (destroy_list_t)(void *)GetProcAddress(m, "PSetupDestroyPrinterDeviceInfoList");
    select_t pSelect = (select_t)(void *)GetProcAddress(m, "PSetupSelectDriver");
    get_sel_t pGetSel = (get_sel_t)(void *)GetProcAddress(m, "PSetupGetSelectedDriverInfo");
    free_sel_t pFreeSel = (free_sel_t)(void *)GetProcAddress(m, "PSetupDestroySelectedDriverInfo");
    get_di3_t pGetDi3 = (get_di3_t)(void *)GetProcAddress(m, "PSetupGetDriverInfo3");
    free_di3_t pFreeDi3 = (free_di3_t)(void *)GetProcAddress(m, "PSetupDestroyDriverInfo3");
    get_fld_t pGetFld = (get_fld_t)(void *)GetProcAddress(m, "PSetupGetLocalDataField");
    free_fld_t pFreeFld = (free_fld_t)(void *)GetProcAddress(m, "PSetupFreeDrvField");
    CHECK(pCreate && pDestroyList && pSelect && pGetSel && pFreeSel && pGetDi3 && pFreeDi3 && pGetFld && pFreeFld,
          "ntprint exports missing");
    if (!pCreate || !pDestroyList || !pSelect || !pGetSel || !pFreeSel || !pGetDi3 || !pFreeDi3 || !pGetFld || !pFreeFld)
        return;

    HANDLE h = pCreate(NULL);
    CHECK(h != NULL, "PSetupCreatePrinterDeviceInfoList failed");
    if (!h) return;
    CHECK(pSelect(h) != 0, "PSetupSelectDriver failed");
    TestNtPrintSel *si = pGetSel(h);
    CHECK(si != NULL, "PSetupGetSelectedDriverInfo failed");
    if (si) {
        check_guest_heap(si, "PSetupGetSelectedDriverInfo si");
        check_guest_heap(si->pszModelName, "si->pszModelName");
        check_guest_heap(si->pszManufacturer, "si->pszManufacturer");

        TestNtPrintDi3 *di3 = pGetDi3(si);
        CHECK(di3 != NULL, "PSetupGetDriverInfo3 failed");
        if (di3) {
            check_guest_heap(di3, "PSetupGetDriverInfo3 di3");
            check_guest_heap(di3->pName, "di3->pName");
            check_guest_heap(di3->pDriverPath, "di3->pDriverPath");
            pFreeDi3(di3);
        }

        TestNtPrintField fld = { 0, NULL };
        CHECK(pGetFld(si, 0, &fld) != 0 && fld.pszData != NULL, "PSetupGetLocalDataField failed");
        if (fld.pszData) {
            check_guest_heap(fld.pszData, "PSetupGetLocalDataField pszData");
            pFreeFld(fld.pszData);
        }
        pFreeSel(si);
    }
    CHECK(pDestroyList(h) != 0, "PSetupDestroyPrinterDeviceInfoList failed");
}

/* =========================================================================
 * 9. SIB-H16W-30: src/p3_nobuiltin_a.cpp (wdscore, regapi, feclient)
 * ========================================================================= */
typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    };
} TestWdsData;

static void test_p3_nobuiltin_a(void)
{
    /* wdscore.dll */
    HMODULE mw = LoadLibraryW(L"wdscore.dll");
    CHECK(mw != NULL, "LoadLibrary wdscore.dll");
    if (mw) {
        typedef void *(WINAPI *seq_alloc_t)(SIZE_T, DWORD);
        typedef BOOL (WINAPI *seq_free_t)(void *);
        typedef BOOL (WINAPI *init_strw_t)(void *, const WCHAR *);
        typedef BOOL (WINAPI *free_data_t)(void *);
        typedef void *(WINAPI *log_init_t)(void *, DWORD, const WCHAR *);
        typedef void (WINAPI *log_destroy_t)(void);
        typedef BOOL (WINAPI *start_t)(const WCHAR *);
        typedef BOOL (WINAPI *end_t)(void);
        typedef const WCHAR *(WINAPI *getw_t)(void);
        typedef const char *(WINAPI *geta_t)(void);

        seq_alloc_t pSeqAlloc = (seq_alloc_t)(void *)GetProcAddress(mw, "WdsSeqAlloc");
        seq_free_t pSeqFree = (seq_free_t)(void *)GetProcAddress(mw, "WdsSeqFree");
        init_strw_t pInitW = (init_strw_t)(void *)GetProcAddress(mw, "WdsInitializeDataStringW");
        free_data_t pFreeData = (free_data_t)(void *)GetProcAddress(mw, "WdsFreeData");
        log_init_t pLogInit = (log_init_t)(void *)GetProcAddress(mw, "WdsSetupLogInit");
        log_destroy_t pLogDestroy = (log_destroy_t)(void *)GetProcAddress(mw, "WdsSetupLogDestroy");
        start_t pStartMaj = (start_t)(void *)GetProcAddress(mw, "StartMajorTask");
        end_t pEndMaj = (end_t)(void *)GetProcAddress(mw, "EndMajorTask");
        getw_t pGetMajW = (getw_t)(void *)GetProcAddress(mw, "GetMajorTask");
        geta_t pGetMajA = (geta_t)(void *)GetProcAddress(mw, "GetMajorTaskA");
        start_t pStartMin = (start_t)(void *)GetProcAddress(mw, "StartMinorTask");
        end_t pEndMin = (end_t)(void *)GetProcAddress(mw, "EndMinorTask");
        getw_t pGetMinW = (getw_t)(void *)GetProcAddress(mw, "GetMinorTask");
        geta_t pGetMinA = (geta_t)(void *)GetProcAddress(mw, "GetMinorTaskA");

        CHECK(pSeqAlloc && pSeqFree && pInitW && pFreeData && pGetMajW && pGetMajA && pGetMinW && pGetMinA,
              "wdscore exports missing");
        if (pSeqAlloc && pSeqFree) {
            void *p = pSeqAlloc(64, 1);
            CHECK(p != NULL, "WdsSeqAlloc failed");
            if (p) { check_guest_heap(p, "WdsSeqAlloc"); CHECK(pSeqFree(p) != 0, "WdsSeqFree failed"); }
        }
        if (pInitW && pFreeData) {
            TestWdsData d;
            memset(&d, 0, sizeof(d));
            CHECK(pInitW(&d, L"WdsGuestString") != 0 && d.pvData != NULL, "WdsInitializeDataStringW failed");
            if (d.pvData) {
                check_guest_heap(d.pvData, "WdsInitializeDataStringW pvData");
                pFreeData(&d);
            }
        }
        if (pLogInit && pStartMaj && pEndMaj && pStartMin && pEndMin && pGetMajW && pGetMajA && pGetMinW && pGetMinA) {
            pLogInit(NULL, 0, NULL);
            CHECK(pStartMaj(L"MajorTask1440") != 0, "StartMajorTask");
            CHECK(pStartMin(L"MinorTask1440") != 0, "StartMinorTask");
            const WCHAR *mw_s = pGetMajW();
            const char *ma_s = pGetMajA();
            const WCHAR *nw_s = pGetMinW();
            const char *na_s = pGetMinA();
            check_guest_heap(mw_s, "GetMajorTask");
            check_guest_heap(ma_s, "GetMajorTaskA");
            check_guest_heap(nw_s, "GetMinorTask");
            check_guest_heap(na_s, "GetMinorTaskA");
            CHECK(wcscmp(mw_s, L"MajorTask1440") == 0 && strcmp(ma_s, "MajorTask1440") == 0, "MajorTask content");
            CHECK(wcscmp(nw_s, L"MinorTask1440") == 0 && strcmp(na_s, "MinorTask1440") == 0, "MinorTask content");
            pEndMin();
            pEndMaj();
            if (pLogDestroy) pLogDestroy();
        }
    }

    /* regapi.dll */
    HMODULE mr = LoadLibraryW(L"regapi.dll");
    CHECK(mr != NULL, "LoadLibrary regapi.dll");
    if (mr) {
        typedef DWORD (WINAPI *q_t)(DWORD *, WCHAR ***);
        typedef DWORD (WINAPI *f_t)(WCHAR **);
        q_t pQ = (q_t)(void *)GetProcAddress(mr, "RegQueryUtilityCommandList");
        f_t pF = (f_t)(void *)GetProcAddress(mr, "RegFreeUtilityCommandList");
        CHECK(pQ && pF, "regapi utility command exports missing");
        if (pQ && pF) {
            DWORD cnt = 0;
            WCHAR **list = NULL;
            CHECK(pQ(&cnt, &list) == 0 && cnt == 1 && list != NULL && list[0] != NULL,
                  "RegQueryUtilityCommandList failed");
            if (list) {
                check_guest_heap(list, "RegQueryUtilityCommandList arr");
                check_guest_heap(list[0], "RegQueryUtilityCommandList arr[0]");
                CHECK(pF(list) == 0, "RegFreeUtilityCommandList failed");
            }
        }
    }

    /* feclient.dll */
    HMODULE mf = LoadLibraryW(L"feclient.dll");
    CHECK(mf != NULL, "LoadLibrary feclient.dll");
    if (mf) {
        typedef DWORD (WINAPI *open_t)(LPCWSTR, ULONG, PVOID *);
        typedef DWORD (WINAPI *wr_t)(PFE_IMPORT_FUNC, PVOID, PVOID);
        typedef DWORD (WINAPI *rd_t)(PFE_EXPORT_FUNC, PVOID, PVOID);
        typedef VOID (WINAPI *cl_t)(PVOID);
        typedef HRESULT (WINAPI *cc_t)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *cq_t)(DWORD, const WCHAR *, const WCHAR *, WCHAR **);
        typedef HRESULT (WINAPI *cd_t)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
        typedef VOID (WINAPI *fp_t)(void *);

        open_t pO = (open_t)(void *)GetProcAddress(mf, "EfsClientOpenFileRaw");
        wr_t pW = (wr_t)(void *)GetProcAddress(mf, "EfsClientWriteFileRaw");
        rd_t pR = (rd_t)(void *)GetProcAddress(mf, "EfsClientReadFileRaw");
        cl_t pC = (cl_t)(void *)GetProcAddress(mf, "EfsClientCloseFileRaw");
        if (pO && pW && pR && pC) run_efs_raw_pair("feclient", pO, pW, pR, pC);

        cc_t pCC = (cc_t)(void *)GetProcAddress(mf, "EdpCredentialCreate");
        cq_t pCQ = (cq_t)(void *)GetProcAddress(mf, "EdpCredentialQuery");
        cd_t pCD = (cd_t)(void *)GetProcAddress(mf, "EdpCredentialDelete");
        fp_t pFP = (fp_t)(void *)GetProcAddress(mf, "EfsClientFreeProtectorList");
        if (pCC && pCQ && pCD && pFP) {
            CHECK(SUCCEEDED(pCC(1, L"acct1440", L"id1440", L"cred1440")), "EdpCredentialCreate");
            WCHAR *out = NULL;
            CHECK(SUCCEEDED(pCQ(1, L"acct1440", L"id1440", &out)) && out != NULL, "EdpCredentialQuery");
            if (out) {
                check_guest_heap(out, "EdpCredentialQuery cred");
                CHECK(wcscmp(out, L"cred1440") == 0, "EdpCredentialQuery content");
                pFP(out);
            }
            pCD(1, L"acct1440", L"id1440", L"cred1440", 0);
        }
    }
}

/* =========================================================================
 * 10. SIB-H16W-37: src/wldap32.cpp
 * ========================================================================= */
typedef struct {
    ULONG bv_len;
    char *bv_val;
} TestBerVal;

typedef struct {
    char *ldctl_oid;
    TestBerVal ldctl_value;
    BOOLEAN ldctl_iscritical;
} TestLdapCtrlA;

typedef struct {
    WCHAR *ldctl_oid;
    TestBerVal ldctl_value;
    BOOLEAN ldctl_iscritical;
} TestLdapCtrlW;

typedef struct {
    char *sk_attrtype;
    char *sk_matchruleoid;
    BOOLEAN sk_reverseorder;
} TestSortKeyA;

typedef struct {
    WCHAR *sk_attrtype;
    WCHAR *sk_matchruleoid;
    BOOLEAN sk_reverseorder;
} TestSortKeyW;

static void test_wldap32_alloc(void)
{
    HMODULE m = LoadLibraryW(L"wldap32.dll");
    CHECK(m != NULL, "LoadLibrary wldap32.dll");
    if (!m) return;

    typedef WCHAR *(CDECL *err2w_t)(ULONG);
    typedef char **(CDECL *expa_t)(char *, ULONG);
    typedef WCHAR **(CDECL *expw_t)(WCHAR *, ULONG);
    typedef ULONG (CDECL *vfreea_t)(char **);
    typedef ULONG (CDECL *vfreew_t)(WCHAR **);
    typedef char *(CDECL *ufna_t)(char *);
    typedef WCHAR *(CDECL *ufnw_t)(WCHAR *);
    typedef void (CDECL *mfreea_t)(char *);
    typedef void (CDECL *mfreew_t)(WCHAR *);
    typedef void *(CDECL *ber_alloc_t)(INT);
    typedef void (CDECL *ber_free_t)(void *, INT);
    typedef INT (CDECL *ber_printf_t)(void *, const char *, ...);
    typedef ULONG (CDECL *ber_scanf_t)(void *, const char *, ...);
    typedef INT (CDECL *ber_flatten_t)(void *, TestBerVal **);
    typedef void *(CDECL *ber_init_t)(TestBerVal *);
    typedef void (CDECL *ber_bvfree_t)(TestBerVal *);
    typedef void (CDECL *ber_bvecfree_t)(TestBerVal **);
    typedef void *(CDECL *init_a_t)(char *, ULONG);
    typedef ULONG (CDECL *unbind_t)(void *);
    typedef ULONG (CDECL *getopt_a_t)(void *, INT, void *);
    typedef ULONG (CDECL *getopt_w_t)(void *, INT, void *);
    typedef ULONG (CDECL *csort_a_t)(void *, TestSortKeyA **, BOOLEAN, TestLdapCtrlA **);
    typedef ULONG (CDECL *csort_w_t)(void *, TestSortKeyW **, BOOLEAN, TestLdapCtrlW **);
    typedef ULONG (CDECL *cfree_a_t)(TestLdapCtrlA *);
    typedef ULONG (CDECL *cfree_w_t)(TestLdapCtrlW *);
    typedef ULONG (CDECL *esort_a_t)(void *, TestSortKeyA **, TestLdapCtrlA *, BOOLEAN);
    typedef ULONG (CDECL *esort_w_t)(void *, TestSortKeyW **, TestLdapCtrlW *, BOOLEAN);

    err2w_t pErrW = (err2w_t)(void *)GetProcAddress(m, "ldap_err2stringW");
    expa_t pExpA = (expa_t)(void *)GetProcAddress(m, "ldap_explode_dnA");
    expw_t pExpW = (expw_t)(void *)GetProcAddress(m, "ldap_explode_dnW");
    vfreea_t pVFreeA = (vfreea_t)(void *)GetProcAddress(m, "ldap_value_freeA");
    vfreew_t pVFreeW = (vfreew_t)(void *)GetProcAddress(m, "ldap_value_freeW");
    ufna_t pUfnA = (ufna_t)(void *)GetProcAddress(m, "ldap_dn2ufnA");
    ufnw_t pUfnW = (ufnw_t)(void *)GetProcAddress(m, "ldap_dn2ufnW");
    mfreea_t pMFreeA = (mfreea_t)(void *)GetProcAddress(m, "ldap_memfreeA");
    mfreew_t pMFreeW = (mfreew_t)(void *)GetProcAddress(m, "ldap_memfreeW");
    ber_alloc_t pBerAlloc = (ber_alloc_t)(void *)GetProcAddress(m, "ber_alloc_t");
    ber_free_t pBerFree = (ber_free_t)(void *)GetProcAddress(m, "ber_free");
    ber_printf_t pBerPrintf = (ber_printf_t)(void *)GetProcAddress(m, "ber_printf");
    ber_scanf_t pBerScanf = (ber_scanf_t)(void *)GetProcAddress(m, "ber_scanf");
    ber_flatten_t pBerFlat = (ber_flatten_t)(void *)GetProcAddress(m, "ber_flatten");
    ber_init_t pBerInit = (ber_init_t)(void *)GetProcAddress(m, "ber_init");
    ber_bvfree_t pBvFree = (ber_bvfree_t)(void *)GetProcAddress(m, "ber_bvfree");
    ber_bvecfree_t pBvecFree = (ber_bvecfree_t)(void *)GetProcAddress(m, "ber_bvecfree");
    init_a_t pInitA = (init_a_t)(void *)GetProcAddress(m, "ldap_initA");
    unbind_t pUnbind = (unbind_t)(void *)GetProcAddress(m, "ldap_unbind");
    getopt_a_t pGetOptA = (getopt_a_t)(void *)GetProcAddress(m, "ldap_get_optionA");
    getopt_w_t pGetOptW = (getopt_w_t)(void *)GetProcAddress(m, "ldap_get_optionW");
    csort_a_t pCSortA = (csort_a_t)(void *)GetProcAddress(m, "ldap_create_sort_controlA");
    csort_w_t pCSortW = (csort_w_t)(void *)GetProcAddress(m, "ldap_create_sort_controlW");
    cfree_a_t pCFreeA = (cfree_a_t)(void *)GetProcAddress(m, "ldap_control_freeA");
    cfree_w_t pCFreeW = (cfree_w_t)(void *)GetProcAddress(m, "ldap_control_freeW");
    esort_a_t pESortA = (esort_a_t)(void *)GetProcAddress(m, "ldap_encode_sort_controlA");
    esort_w_t pESortW = (esort_w_t)(void *)GetProcAddress(m, "ldap_encode_sort_controlW");

    CHECK(pErrW && pExpA && pExpW && pVFreeA && pVFreeW && pUfnA && pUfnW && pMFreeA && pMFreeW &&
          pBerAlloc && pBerFree && pBerPrintf && pBerScanf && pBerFlat && pBerInit && pBvFree && pBvecFree,
          "wldap32 exports missing");
    if (!pErrW) return;

    WCHAR *es = pErrW(0);
    check_guest_heap(es, "ldap_err2stringW(0)");

    char dn_a[] = "cn=Alice,dc=example,dc=com";
    char **pa = pExpA(dn_a, 0);
    CHECK(pa && pa[0], "ldap_explode_dnA failed");
    if (pa) {
        check_guest_heap(pa, "ldap_explode_dnA arr");
        check_guest_heap(pa[0], "ldap_explode_dnA arr[0]");
        pVFreeA(pa);
    }

    WCHAR dn_w[] = L"cn=Alice,dc=example,dc=com";
    WCHAR **pw = pExpW(dn_w, 0);
    CHECK(pw && pw[0], "ldap_explode_dnW failed");
    if (pw) {
        check_guest_heap(pw, "ldap_explode_dnW arr");
        check_guest_heap(pw[0], "ldap_explode_dnW arr[0]");
        pVFreeW(pw);
    }

    char *ua = pUfnA(dn_a);
    if (ua) { check_guest_heap(ua, "ldap_dn2ufnA"); pMFreeA(ua); }
    WCHAR *uw = pUfnW(dn_w);
    if (uw) { check_guest_heap(uw, "ldap_dn2ufnW"); pMFreeW(uw); }

    void *ber = pBerAlloc(1);
    CHECK(ber != NULL, "ber_alloc_t failed");
    if (ber) {
        check_guest_heap(ber, "ber_alloc_t");
        char *vec[] = { "one", "two", NULL };
        CHECK(pBerPrintf(ber, "{s{v}{v}}", "hello", vec, vec) >= 0, "ber_printf failed");
        TestBerVal *bv = NULL;
        CHECK(pBerFlat(ber, &bv) == 0 && bv != NULL, "ber_flatten failed");
        if (bv) {
            check_guest_heap(bv, "ber_flatten bv");
            check_guest_heap(bv->bv_val, "ber_flatten bv->bv_val");
            void *dec = pBerInit(bv);
            CHECK(dec != NULL, "ber_init failed");
            if (dec) {
                check_guest_heap(dec, "ber_init");
                char *s_out = NULL;
                char **v_out = NULL;
                TestBerVal **V_out = NULL;
                ULONG tag = pBerScanf(dec, "{a{v}{V}}", &s_out, &v_out, &V_out);
                CHECK(tag != 0xFFFFFFFFu, "ber_scanf failed");
                if (s_out) { check_guest_heap(s_out, "ber_scanf a"); pMFreeA(s_out); }
                if (v_out) {
                    check_guest_heap(v_out, "ber_scanf v");
                    if (v_out[0]) check_guest_heap(v_out[0], "ber_scanf v[0]");
                    pVFreeA(v_out);
                }
                if (V_out) {
                    check_guest_heap(V_out, "ber_scanf V");
                    if (V_out[0]) {
                        check_guest_heap(V_out[0], "ber_scanf V[0]");
                        check_guest_heap(V_out[0]->bv_val, "ber_scanf V[0]->bv_val");
                    }
                    pBvecFree(V_out);
                }
                pBerFree(dec, 1);
            }
            pBvFree(bv);
        }
        pBerFree(ber, 1);
    }

    if (pInitA && pUnbind && pGetOptA && pGetOptW && pCSortA && pCSortW && pCFreeA && pCFreeW && pESortA && pESortW) {
        char host[] = "ldap.local";
        void *ld = pInitA(host, 389);
        CHECK(ld != NULL, "ldap_initA failed");
        if (ld) {
            char *ha = NULL;
            WCHAR *hw = NULL;
            CHECK(pGetOptA(ld, 0x30 /* LDAP_OPT_HOST_NAME */, &ha) == 0 && ha != NULL, "ldap_get_optionA host");
            if (ha) check_guest_heap(ha, "ldap_get_optionA host");
            CHECK(pGetOptW(ld, 0x30 /* LDAP_OPT_HOST_NAME */, &hw) == 0 && hw != NULL, "ldap_get_optionW host");
            if (hw) check_guest_heap(hw, "ldap_get_optionW host");

            TestSortKeyA ska = { "cn", NULL, 0 };
            TestSortKeyA *skas[] = { &ska, NULL };
            TestLdapCtrlA *ca = NULL;
            CHECK(pCSortA(ld, skas, 1, &ca) == 0 && ca != NULL, "ldap_create_sort_controlA");
            if (ca) {
                check_guest_heap(ca, "sort_ctrlA");
                check_guest_heap(ca->ldctl_oid, "sort_ctrlA oid");
                check_guest_heap(ca->ldctl_value.bv_val, "sort_ctrlA val");
                pCFreeA(ca);
            }

            TestSortKeyW skw = { L"cn", NULL, 0 };
            TestSortKeyW *skws[] = { &skw, NULL };
            TestLdapCtrlW *cw = NULL;
            CHECK(pCSortW(ld, skws, 1, &cw) == 0 && cw != NULL, "ldap_create_sort_controlW");
            if (cw) {
                check_guest_heap(cw, "sort_ctrlW");
                check_guest_heap(cw->ldctl_oid, "sort_ctrlW oid");
                check_guest_heap(cw->ldctl_value.bv_val, "sort_ctrlW val");
                pCFreeW(cw);
            }

            TestLdapCtrlA eca = {0};
            CHECK(pESortA(ld, skas, &eca, 1) == 0 && eca.ldctl_oid && eca.ldctl_value.bv_val, "ldap_encode_sort_controlA");
            if (eca.ldctl_oid) { check_guest_heap(eca.ldctl_oid, "enc_sortA oid"); pMFreeA(eca.ldctl_oid); }
            if (eca.ldctl_value.bv_val) { check_guest_heap(eca.ldctl_value.bv_val, "enc_sortA val"); pMFreeA(eca.ldctl_value.bv_val); }

            TestLdapCtrlW ecw = {0};
            CHECK(pESortW(ld, skws, &ecw, 1) == 0 && ecw.ldctl_oid && ecw.ldctl_value.bv_val, "ldap_encode_sort_controlW");
            if (ecw.ldctl_oid) { check_guest_heap(ecw.ldctl_oid, "enc_sortW oid"); pMFreeW(ecw.ldctl_oid); }
            if (ecw.ldctl_value.bv_val) { check_guest_heap(ecw.ldctl_value.bv_val, "enc_sortW val"); pMFreeA(ecw.ldctl_value.bv_val); }

            pUnbind(ld);
        }
    }
}

/* =========================================================================
 * 11. SIB-H16W-38: src/wpcap.cpp
 * ========================================================================= */
typedef struct TestPcapAddr {
    struct TestPcapAddr *next;
    void *addr;
    void *netmask;
    void *broadaddr;
    void *dstaddr;
} TestPcapAddr;

typedef struct TestPcapIf {
    struct TestPcapIf *next;
    char *name;
    char *description;
    TestPcapAddr *addresses;
    uint32_t flags;
} TestPcapIf;

typedef struct {
    uint32_t bf_len;
    void *bf_insns;
} TestBpfProg;

typedef struct {
    uint32_t maxlen;
    uint32_t len;
    char *buffer;
} TestSendQueue;

typedef struct {
    int32_t tv_sec;
    int32_t tv_usec;
    uint32_t caplen;
    uint32_t len;
} TestPcapHdr;

static void test_wpcap_alloc(void)
{
    HMODULE m = LoadLibraryW(L"wpcap.dll");
    CHECK(m != NULL, "LoadLibrary wpcap.dll");
    if (!m) return;

    typedef const char *(CDECL *ver_t)(void);
    typedef int (CDECL *find_t)(TestPcapIf **, char *);
    typedef void (CDECL *freeall_t)(TestPcapIf *);
    typedef void *(CDECL *opendead_t)(int, int);
    typedef void *(CDECL *openoff_t)(const char *, char *);
    typedef void (CDECL *close_t)(void *);
    typedef int (CDECL *list_t)(void *, int **);
    typedef void (CDECL *freelist_t)(int *);
    typedef int (CDECL *compile_t)(void *, TestBpfProg *, const char *, int, uint32_t);
    typedef void (CDECL *freecode_t)(TestBpfProg *);
    typedef TestSendQueue *(CDECL *sq_alloc_t)(uint32_t);
    typedef void (CDECL *sq_free_t)(TestSendQueue *);
    typedef int (CDECL *next_ex_t)(void *, TestPcapHdr **, const uint8_t **);

    ver_t pVer = (ver_t)(void *)GetProcAddress(m, "pcap_lib_version");
    find_t pFind = (find_t)(void *)GetProcAddress(m, "pcap_findalldevs");
    freeall_t pFreeAll = (freeall_t)(void *)GetProcAddress(m, "pcap_freealldevs");
    opendead_t pOpenDead = (opendead_t)(void *)GetProcAddress(m, "pcap_open_dead");
    openoff_t pOpenOff = (openoff_t)(void *)GetProcAddress(m, "pcap_open_offline");
    close_t pClose = (close_t)(void *)GetProcAddress(m, "pcap_close");
    list_t pListDlt = (list_t)(void *)GetProcAddress(m, "pcap_list_datalinks");
    freelist_t pFreeDlt = (freelist_t)(void *)GetProcAddress(m, "pcap_free_datalinks");
    list_t pListTs = (list_t)(void *)GetProcAddress(m, "pcap_list_tstamp_types");
    freelist_t pFreeTs = (freelist_t)(void *)GetProcAddress(m, "pcap_free_tstamp_types");
    compile_t pCompile = (compile_t)(void *)GetProcAddress(m, "pcap_compile");
    freecode_t pFreeCode = (freecode_t)(void *)GetProcAddress(m, "pcap_freecode");
    sq_alloc_t pSqAlloc = (sq_alloc_t)(void *)GetProcAddress(m, "pcap_sendqueue_alloc");
    sq_free_t pSqFree = (sq_free_t)(void *)GetProcAddress(m, "pcap_sendqueue_destroy");
    next_ex_t pNextEx = (next_ex_t)(void *)GetProcAddress(m, "pcap_next_ex");

    CHECK(pVer && pFind && pFreeAll && pOpenDead && pClose && pListDlt && pFreeDlt &&
          pListTs && pFreeTs && pCompile && pFreeCode && pSqAlloc && pSqFree,
          "wpcap exports missing");
    if (!pVer) return;

    const char *ver = pVer();
    check_guest_heap(ver, "pcap_lib_version");

    char errbuf[256] = {0};
    TestPcapIf *devs = NULL;
    if (pFind(&devs, errbuf) == 0 && devs) {
        check_guest_heap(devs, "pcap_findalldevs dev");
        if (devs->name) check_guest_heap(devs->name, "pcap_findalldevs dev->name");
        if (devs->description) check_guest_heap(devs->description, "pcap_findalldevs dev->description");
        for (TestPcapIf *d = devs; d; d = d->next) {
            if (d->addresses) {
                check_guest_heap(d->addresses, "pcap_findalldevs addr");
                if (d->addresses->addr) check_guest_heap(d->addresses->addr, "pcap_findalldevs addr->addr");
                break;
            }
        }
        pFreeAll(devs);
    }

    void *p = pOpenDead(1 /* DLT_EN10MB */, 65535);
    CHECK(p != NULL, "pcap_open_dead failed");
    if (p) {
        int *dlts = NULL;
        int n = pListDlt(p, &dlts);
        CHECK(n >= 1 && dlts != NULL, "pcap_list_datalinks failed");
        if (dlts) { check_guest_heap(dlts, "pcap_list_datalinks"); pFreeDlt(dlts); }

        int *tsts = NULL;
        n = pListTs(p, &tsts);
        CHECK(n >= 1 && tsts != NULL, "pcap_list_tstamp_types failed");
        if (tsts) { check_guest_heap(tsts, "pcap_list_tstamp_types"); pFreeTs(tsts); }

        TestBpfProg fp = { 0, NULL };
        CHECK(pCompile(p, &fp, "tcp", 1, 0) == 0 && fp.bf_insns != NULL, "pcap_compile failed");
        if (fp.bf_insns) { check_guest_heap(fp.bf_insns, "pcap_compile bf_insns"); pFreeCode(&fp); }

        pClose(p);
    }

    TestSendQueue *q = pSqAlloc(1024);
    CHECK(q != NULL && q->buffer != NULL, "pcap_sendqueue_alloc failed");
    if (q) {
        check_guest_heap(q, "pcap_sendqueue_alloc q");
        check_guest_heap(q->buffer, "pcap_sendqueue_alloc q->buffer");
        pSqFree(q);
    }

    /* Offline .pcap packet header & data pointers in guest VM */
    if (pOpenOff && pNextEx) {
        char tmpdir[MAX_PATH], pcap_path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(pcap_path, sizeof(pcap_path), "%sh16_test_1440.pcap", tmpdir);
        HANDLE hf = CreateFileA(pcap_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            uint32_t ghdr[6] = { 0xA1B2C3D4u, 0x00040002u, 0, 0, 65535, 1 };
            uint32_t phdr[4] = { 1000, 500, 14, 14 };
            uint8_t pkt[14] = { 0,1,2,3,4,5, 6,7,8,9,10,11, 0x08,0x00 };
            DWORD w = 0;
            WriteFile(hf, ghdr, sizeof(ghdr), &w, NULL);
            WriteFile(hf, phdr, sizeof(phdr), &w, NULL);
            WriteFile(hf, pkt, sizeof(pkt), &w, NULL);
            CloseHandle(hf);

            void *po = pOpenOff(pcap_path, errbuf);
            CHECK(po != NULL, "pcap_open_offline failed: %s", errbuf);
            if (po) {
                TestPcapHdr *hdr = NULL;
                const uint8_t *data = NULL;
                int r = pNextEx(po, &hdr, &data);
                CHECK(r == 1 && hdr && data, "pcap_next_ex failed r=%d", r);
                if (r == 1 && hdr && data) {
                    check_guest_heap(hdr, "pcap_next_ex hdr");
                    check_guest_heap(data, "pcap_next_ex data");
                    CHECK(hdr->caplen == 14 && data[12] == 0x08, "pcap_next_ex content");
                }
                pClose(po);
            }
            DeleteFileA(pcap_path);
        }
    }
}

/* =========================================================================
 * 12. SIB-H16W-29: src/p3_kernel_sat.cpp CVssWriter::GetCurrentVolumeArray
 * ========================================================================= */
static void test_vss_writer_vol(void)
{
    HMODULE m = LoadLibraryW(L"vssapi.dll");
    CHECK(m != NULL, "LoadLibrary vssapi.dll");
    if (!m) return;
#if defined(_WIN64)
    const char *s_ctor = "??0CVssWriter@@QEAA@XZ";
    const char *s_dtor = "??1CVssWriter@@UEAA@XZ";
    const char *s_varr = "?GetCurrentVolumeArray@CVssWriter@@IEBAPEAPEBGXZ";
    const char *s_vcnt = "?GetCurrentVolumeCount@CVssWriter@@IEBAIXZ";
#else
    const char *s_ctor = "??0CVssWriter@@QAE@XZ";
    const char *s_dtor = "??1CVssWriter@@UAE@XZ";
    const char *s_varr = "?GetCurrentVolumeArray@CVssWriter@@IBGPAPBGXZ";
    const char *s_vcnt = "?GetCurrentVolumeCount@CVssWriter@@IBGIXZ";
#endif
    typedef void *(__thiscall *ctor_t)(void *);
    typedef void (__thiscall *dtor_t)(void *);
    typedef const WCHAR *const *(WINAPI *varr_t)(const void *);
    typedef UINT (WINAPI *vcnt_t)(const void *);
    ctor_t pCtor = (ctor_t)(void *)GetProcAddress(m, s_ctor);
    dtor_t pDtor = (dtor_t)(void *)GetProcAddress(m, s_dtor);
    varr_t pVarr = (varr_t)(void *)GetProcAddress(m, s_varr);
    vcnt_t pVcnt = (vcnt_t)(void *)GetProcAddress(m, s_vcnt);
    CHECK(pCtor && pDtor && pVarr && pVcnt, "vssapi CVssWriter exports missing");
    if (pCtor && pDtor && pVarr && pVcnt) {
        void *obj[8] = {0};
        pCtor(obj);
        CHECK(pVcnt(obj) == 0 && pVarr(obj) == NULL, "CVssWriter initial volume array");
        pDtor(obj);
    }
}

int main(void)
{
    test_advapi32_efs_raw();
    test_d3dim_alloc();
    test_ntdll_trace_db();
    test_perflib_instance();
    test_adsldpc_alloc();
    test_msdelta_alloc();
    test_ntprint_alloc();
    test_p3_nobuiltin_a();
    test_wldap32_alloc();
    test_wpcap_alloc();
    test_vss_writer_vol();
    test_orpc_proxy_selfpin();

    if (g_fails) {
        fprintf(stderr, "test_h16_sib_mal_1440: %d FAILURES\n", g_fails);
        return 1;
    }
    printf("test_h16_sib_mal_1440: ALL OK\n");
    return 0;
}
