/*
 * Regression test for Bug Hunt 46 P1 H46-PKO-03, H46-PKO-09, H46-AV-05, H46-AV-06:
 * - H46-PKO-03: secondary poke faults in CreateSortedAddressPairs, CredEnumerateW,
 *   BuildOtherNamesFromMachineName, CallDrvDevModeConversion, CryptObjectLocatorInitialize,
 *   and MonikerEnum::Next (deterministic mid-call VirtualProtect inside custom IMoniker::AddRef)
 *   must never publish or leave dangling freed/released pointers in primary output slots.
 * - H46-PKO-09: overlapping dst > src chunked guest-to-guest transfers (>4096 B in
 *   RtlpEnsureBufferSize, >1024 B in RtlConvertPropertyToVariant VT_BLOB/VT_LPSTR/VT_LPWSTR)
 *   must copy back-to-front without corrupting tail bytes.
 * - H46-AV-05/06: faulting pointers & under-lock state mutations in crypt32_ext and winspool_ext.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wincred.h>
#include <objbase.h>
#include <winspool.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- H46-PKO-03 #1: CreateSortedAddressPairs ---- */
typedef struct {
    SOCKADDR_IN6 *SourceAddress;
    SOCKADDR_IN6 *DestinationAddress;
} TEST_SOCKADDR_IN6_PAIR;

typedef DWORD (WINAPI *pfn_CreateSortedAddressPairs)(
    const void *, ULONG, const SOCKADDR_IN6 *, ULONG, ULONG, TEST_SOCKADDR_IN6_PAIR **, ULONG *);
typedef void (WINAPI *pfn_FreeMibTable)(void *);

static void test_create_sorted_address_pairs(void *ro_page)
{
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "LoadLibrary iphlpapi");
    if (!hip) return;
    pfn_CreateSortedAddressPairs fn = (pfn_CreateSortedAddressPairs)GetProcAddress(hip, "CreateSortedAddressPairs");
    pfn_FreeMibTable fn_free = (pfn_FreeMibTable)GetProcAddress(hip, "FreeMibTable");
    CHECK(fn && fn_free, "CreateSortedAddressPairs/FreeMibTable exports");
    if (!fn || !fn_free) return;

    SOCKADDR_IN6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_addr.s6_addr[15] = 1; /* ::1 */

    TEST_SOCKADDR_IN6_PAIR *sentinel = (TEST_SOCKADDR_IN6_PAIR *)(uintptr_t)0x12345678u;
    TEST_SOCKADDR_IN6_PAIR *pairs = sentinel;
    DWORD rc = fn(NULL, 0, &dst, 1, 0, &pairs, (ULONG *)ro_page);
    CHECK(rc == ERROR_INVALID_PARAMETER, "CreateSortedAddressPairs ro count rc=%lu", (unsigned long)rc);
    CHECK(pairs == sentinel, "CreateSortedAddressPairs published freed ptr on ro count: %p", (void *)pairs);

    ULONG count = 0;
    pairs = NULL;
    rc = fn(NULL, 0, &dst, 1, 0, &pairs, &count);
    CHECK(rc == NO_ERROR && count == 1 && pairs != NULL,
          "CreateSortedAddressPairs normal rc=%lu count=%lu pairs=%p",
          (unsigned long)rc, (unsigned long)count, (void *)pairs);
    if (pairs) fn_free(pairs);
}

/* ---- H46-PKO-03 #2: CredEnumerateW ---- */
static void test_cred_enumerate(void *ro_page)
{
    static const WCHAR kTarget[] = L"H46_PKO03_TEST_CRED_1440";
    static const WCHAR kUser[] = L"h46user";
    static const char kSecret[] = "s3cr3t";
    CREDENTIALW c;
    memset(&c, 0, sizeof(c));
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = (LPWSTR)kTarget;
    c.UserName = (LPWSTR)kUser;
    c.CredentialBlobSize = (DWORD)sizeof(kSecret) - 1;
    c.CredentialBlob = (LPBYTE)kSecret;
    c.Persist = CRED_PERSIST_SESSION;

    BOOL wok = CredWriteW(&c, 0);
    CHECK(wok, "CredWriteW gle=%lu", (unsigned long)GetLastError());
    if (!wok) return;

    PCREDENTIALW *sentinel = (PCREDENTIALW *)(uintptr_t)0x23456789u;
    PCREDENTIALW *out = sentinel;
    SetLastError(0);
    BOOL ok = CredEnumerateW(L"H46_PKO03_TEST_*", 0, (DWORD *)ro_page, &out);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "CredEnumerateW ro count ok=%d gle=%lu", (int)ok, (unsigned long)gle);
    CHECK(out == sentinel, "CredEnumerateW modified out on ro count: %p", (void *)out);

    DWORD cnt = 0xDEADBEEFu;
    SetLastError(0);
    ok = CredEnumerateW(L"H46_PKO03_TEST_*", 0, &cnt, (PCREDENTIALW **)ro_page);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "CredEnumerateW ro out ok=%d gle=%lu", (int)ok, (unsigned long)gle);

    cnt = 0;
    out = NULL;
    ok = CredEnumerateW(L"H46_PKO03_TEST_*", 0, &cnt, &out);
    CHECK(ok && cnt >= 1 && out != NULL, "CredEnumerateW normal ok=%d cnt=%lu", (int)ok, (unsigned long)cnt);
    if (out) CredFree(out);

    CredDeleteW(kTarget, CRED_TYPE_GENERIC, 0);
}

/* ---- H46-PKO-03 #3: MonikerEnum::Next deterministic mid-call fetched fault ---- */
static void *g_fault_page = NULL;
static volatile LONG g_arm_fault = 0;

typedef struct TestMoniker {
    IMonikerVtbl *lpVtbl;
    LONG refs;
} TestMoniker;

static HRESULT STDMETHODCALLTYPE tm_QI(IMoniker *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tm_AddRef(IMoniker *This)
{
    TestMoniker *m = (TestMoniker *)This;
    LONG r = InterlockedIncrement(&m->refs);
    if (InterlockedExchange(&g_arm_fault, 0) && g_fault_page) {
        DWORD oldp = 0;
        VirtualProtect(g_fault_page, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)r;
}
static ULONG STDMETHODCALLTYPE tm_Release(IMoniker *This)
{
    TestMoniker *m = (TestMoniker *)This;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT STDMETHODCALLTYPE tm_GetClassID(IMoniker *This, CLSID *p)
{
    (void)This;
    if (!p) return E_POINTER;
    memset(p, 0, sizeof(*p));
    p->Data1 = 0x46460303u;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tm_IsDirty(IMoniker *This) { (void)This; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE tm_Load(IMoniker *This, IStream *s) { (void)This; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_Save(IMoniker *This, IStream *s, BOOL b) { (void)This; (void)s; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_GetSizeMax(IMoniker *This, ULARGE_INTEGER *cb) { (void)This; (void)cb; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_BindToObject(IMoniker *This, IBindCtx *bc, IMoniker *l, REFIID riid, void **ppv)
{ (void)This; (void)bc; (void)l; (void)riid; (void)ppv; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_BindToStorage(IMoniker *This, IBindCtx *bc, IMoniker *l, REFIID riid, void **ppv)
{ (void)This; (void)bc; (void)l; (void)riid; (void)ppv; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_Reduce(IMoniker *This, IBindCtx *bc, DWORD how, IMoniker **l, IMoniker **out)
{
    (void)bc; (void)how; (void)l;
    if (out) { *out = This; This->lpVtbl->AddRef(This); }
    return MK_S_REDUCED_TO_SELF;
}
static HRESULT STDMETHODCALLTYPE tm_ComposeWith(IMoniker *This, IMoniker *r, BOOL only, IMoniker **out)
{ (void)This; (void)r; (void)only; (void)out; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_Enum(IMoniker *This, BOOL f, IEnumMoniker **out)
{ (void)This; (void)f; (void)out; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_IsEqual(IMoniker *This, IMoniker *o)
{ return This == o ? S_OK : S_FALSE; }
static HRESULT STDMETHODCALLTYPE tm_Hash(IMoniker *This, DWORD *h)
{ (void)This; if (h) *h = 0x13572468u; return S_OK; }
static HRESULT STDMETHODCALLTYPE tm_IsRunning(IMoniker *This, IBindCtx *bc, IMoniker *l, IMoniker *n)
{ (void)This; (void)bc; (void)l; (void)n; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE tm_GetTimeOfLastChange(IMoniker *This, IBindCtx *bc, IMoniker *l, FILETIME *ft)
{ (void)This; (void)bc; (void)l; (void)ft; return MK_E_UNAVAILABLE; }
static HRESULT STDMETHODCALLTYPE tm_Inverse(IMoniker *This, IMoniker **out)
{ (void)This; (void)out; return MK_E_NOINVERSE; }
static HRESULT STDMETHODCALLTYPE tm_CommonPrefixWith(IMoniker *This, IMoniker *o, IMoniker **out)
{ (void)This; (void)o; (void)out; return MK_E_NOPREFIX; }
static HRESULT STDMETHODCALLTYPE tm_RelativePathTo(IMoniker *This, IMoniker *o, IMoniker **out)
{ (void)This; (void)o; (void)out; return MK_E_NOTBINDABLE; }
static HRESULT STDMETHODCALLTYPE tm_GetDisplayName(IMoniker *This, IBindCtx *bc, IMoniker *l, LPOLESTR *out)
{
    (void)This; (void)bc; (void)l;
    if (!out) return E_POINTER;
    static const WCHAR kName[] = L"!H46_PKO03_MONIKER_1440";
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(sizeof(kName));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, kName, sizeof(kName));
    *out = p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tm_ParseDisplayName(IMoniker *This, IBindCtx *bc, IMoniker *l, LPOLESTR n, ULONG *e, IMoniker **out)
{ (void)This; (void)bc; (void)l; (void)n; (void)e; (void)out; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tm_IsSystemMoniker(IMoniker *This, DWORD *dw)
{ (void)This; if (dw) *dw = MKSYS_NONE; return S_FALSE; }

static IMonikerVtbl g_tm_vtbl = {
    tm_QI, tm_AddRef, tm_Release, tm_GetClassID, tm_IsDirty, tm_Load, tm_Save, tm_GetSizeMax,
    tm_BindToObject, tm_BindToStorage, tm_Reduce, tm_ComposeWith, tm_Enum, tm_IsEqual, tm_Hash,
    tm_IsRunning, tm_GetTimeOfLastChange, tm_Inverse, tm_CommonPrefixWith, tm_RelativePathTo,
    tm_GetDisplayName, tm_ParseDisplayName, tm_IsSystemMoniker
};

static void test_moniker_enum_next(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IRunningObjectTable *rot = NULL;
    hr = GetRunningObjectTable(0, &rot);
    CHECK(SUCCEEDED(hr) && rot != NULL, "GetRunningObjectTable hr=0x%08lx", (unsigned long)hr);
    if (!rot) { CoUninitialize(); return; }

    TestMoniker tm;
    tm.lpVtbl = &g_tm_vtbl;
    tm.refs = 1;
    DWORD cookie = 0;
    hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&tm, (IMoniker *)&tm, &cookie);
    CHECK(SUCCEEDED(hr) && cookie != 0, "ROT::Register hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IEnumMoniker *en = NULL;
        hr = IRunningObjectTable_EnumRunning(rot, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "ROT::EnumRunning hr=0x%08lx", (unsigned long)hr);
        if (en) {
            void *fp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(fp != NULL, "VirtualAlloc fetched page");
            if (fp) {
                ULONG *fetched = (ULONG *)fp;
                *fetched = 0x77777777u;
                IMoniker *sentinel = (IMoniker *)(uintptr_t)0x3456789Au;
                IMoniker *out[2] = { sentinel, sentinel };
                LONG refs_before = tm.refs;
                g_fault_page = fp;
                InterlockedExchange(&g_arm_fault, 1);
                hr = IEnumMoniker_Next(en, 1, out, fetched);
                DWORD oldp = 0;
                VirtualProtect(fp, 4096, PAGE_READWRITE, &oldp);
                g_fault_page = NULL;
                InterlockedExchange(&g_arm_fault, 0);
                CHECK(hr == E_POINTER, "MonikerEnum::Next mid-call fetched fault hr=0x%08lx", (unsigned long)hr);
                CHECK(out[0] == sentinel, "MonikerEnum::Next left released ptr in out[0]=%p", (void *)out[0]);
                CHECK(tm.refs == refs_before, "MonikerEnum::Next leaked refcount: before=%ld after=%ld",
                      (long)refs_before, (long)tm.refs);

                /* Now verify Next succeeds cleanly and returns the moniker when writable */
                *fetched = 0;
                out[0] = NULL;
                hr = IEnumMoniker_Next(en, 1, out, fetched);
                CHECK(hr == S_OK && *fetched == 1 && out[0] != NULL,
                      "MonikerEnum::Next recovery hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)*fetched);
                if (out[0]) IMoniker_Release(out[0]);
                VirtualFree(fp, 0, MEM_RELEASE);
            }
            IEnumMoniker_Release(en);
        }
        IRunningObjectTable_Revoke(rot, cookie);
    }
    IRunningObjectTable_Release(rot);
    CoUninitialize();
}

/* ---- H46-PKO-09 #1: RtlpEnsureBufferSize overlapping dst > src (>4096 B) ---- */
typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} TEST_RTL_BUFFER;

typedef LONG (WINAPI *pfn_RtlpEnsureBufferSize)(ULONG, TEST_RTL_BUFFER *, SIZE_T);

static void test_rtlp_ensure_buffer_size_overlap(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pfn_RtlpEnsureBufferSize fn = (pfn_RtlpEnsureBufferSize)GetProcAddress(hnt, "RtlpEnsureBufferSize");
    CHECK(fn != NULL, "RtlpEnsureBufferSize export");
    if (!fn) return;

    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 32768, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc rtl buffer");
    if (!mem) return;

    const SIZE_T copy_sz = 9000; /* > 2 * 4096 chunk size */
    const SIZE_T shift = 300;    /* dst > src, overlapping */
    BYTE expected[9000];
    for (SIZE_T i = 0; i < copy_sz; i++) {
        BYTE v = (BYTE)((i * 37u + (i >> 8) * 19u + 11u) & 0xFFu);
        mem[i] = v;
        expected[i] = v;
    }

    TEST_RTL_BUFFER b;
    memset(&b, 0, sizeof(b));
    b.Buffer = mem;
    b.StaticBuffer = mem + shift;
    b.Size = copy_sz;
    b.StaticSize = 16384;

    LONG st = fn(0, &b, 12000);
    CHECK(st == 0, "RtlpEnsureBufferSize overlap st=0x%08lx", (unsigned long)st);
    CHECK(b.Buffer == mem + shift && b.Size == 12000, "RtlpEnsureBufferSize updated fields");
    int diff = memcmp(mem + shift, expected, copy_sz);
    CHECK(diff == 0, "RtlpEnsureBufferSize overlapping dst>src corrupted data!");
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- H46-PKO-09 #2: RtlConvertPropertyToVariant overlapping dst > src (>1024 B) ---- */
typedef struct TestPMA TestPMA;
typedef struct TestPMAVtbl {
#if defined(_WIN64)
    void *(WINAPI *Allocate)(void *This, ULONG cbSize);
    void  (WINAPI *Free)(void *This, void *pv);
#else
    void *(__attribute__((thiscall)) *Allocate)(void *This, ULONG cbSize);
    void  (__attribute__((thiscall)) *Free)(void *This, void *pv);
#endif
} TestPMAVtbl;

struct TestPMA {
    TestPMAVtbl *lpVtbl;
    BYTE *fixed_dst;
};

#if defined(_WIN64)
static void *WINAPI pma_alloc_cb(void *This, ULONG cbSize)
#else
static void *__attribute__((thiscall)) pma_alloc_cb(void *This, ULONG cbSize)
#endif
{
    (void)cbSize;
    return ((TestPMA *)This)->fixed_dst;
}
#if defined(_WIN64)
static void WINAPI pma_free_cb(void *This, void *pv)
#else
static void __attribute__((thiscall)) pma_free_cb(void *This, void *pv)
#endif
{ (void)This; (void)pv; }

typedef struct {
    DWORD dwType;
    BYTE rgb[1];
} TEST_SERPROP;

typedef struct {
    USHORT vt;
    USHORT r1, r2, r3;
    union {
        char *pszVal;
        WCHAR *pwszVal;
        struct { ULONG cbSize; BYTE *pBlobData; } blob;
    };
} TEST_PROPVAR;

typedef BOOLEAN (WINAPI *pfn_RtlConvertPropertyToVariant)(const void *, USHORT, void *, void *);

static void test_rtl_convert_property_overlap(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pfn_RtlConvertPropertyToVariant fn =
        (pfn_RtlConvertPropertyToVariant)GetProcAddress(hnt, "RtlConvertPropertyToVariant");
    CHECK(fn != NULL, "RtlConvertPropertyToVariant export");
    if (!fn) return;

    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc propset buffer");
    if (!mem) return;

    TestPMAVtbl vtbl = { pma_alloc_cb, pma_free_cb };
    TestPMA pma;
    pma.lpVtbl = &vtbl;

    /* VT_BLOB (65), 3500 bytes (> 3 * 1024 chunks), dst = src + 128 */
    const DWORD blob_n = 3500;
    const DWORD shift = 128;
    BYTE expected[3500];
    *(DWORD *)(mem + 0) = 65; /* VT_BLOB */
    *(DWORD *)(mem + 4) = blob_n;
    for (DWORD i = 0; i < blob_n; i++) {
        BYTE v = (BYTE)((i * 53u + (i >> 7) * 29u + 3u) & 0xFFu);
        mem[8 + i] = v;
        expected[i] = v;
    }
    pma.fixed_dst = mem + 8 + shift;
    TEST_PROPVAR pv;
    memset(&pv, 0, sizeof(pv));
    BOOLEAN ok = fn(mem, 1252, &pv, &pma);
    CHECK(ok && pv.vt == 65 && pv.blob.cbSize == blob_n && pv.blob.pBlobData == mem + 8 + shift,
          "RtlConvertPropertyToVariant VT_BLOB overlap ok=%d vt=%u cb=%lu",
          (int)ok, (unsigned)pv.vt, (unsigned long)pv.blob.cbSize);
    CHECK(memcmp(pv.blob.pBlobData, expected, blob_n) == 0,
          "RtlConvertPropertyToVariant VT_BLOB overlapping dst>src corrupted data!");

    /* VT_LPSTR (30), 2500 bytes (> 2 * 1024 chunks), dst = src + 96 */
    const DWORD str_n = 2500;
    *(DWORD *)(mem + 0) = 30; /* VT_LPSTR */
    *(DWORD *)(mem + 4) = str_n;
    for (DWORD i = 0; i + 1 < str_n; i++) {
        BYTE v = (BYTE)('A' + ((i * 13u + (i >> 6)) % 26u));
        mem[8 + i] = v;
        expected[i] = v;
    }
    mem[8 + str_n - 1] = 0;
    expected[str_n - 1] = 0;
    pma.fixed_dst = mem + 8 + 96;
    memset(&pv, 0, sizeof(pv));
    ok = fn(mem, 1252, &pv, &pma);
    CHECK(ok && pv.vt == 30 && pv.pszVal == (char *)(mem + 8 + 96),
          "RtlConvertPropertyToVariant VT_LPSTR overlap ok=%d vt=%u", (int)ok, (unsigned)pv.vt);
    CHECK(memcmp(pv.pszVal, expected, str_n) == 0,
          "RtlConvertPropertyToVariant VT_LPSTR overlapping dst>src corrupted data!");

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- H46-PKO-03 + H46-AV-05/06: spoolss/winspool_ext & crypt32_ext ---- */
typedef BOOL (WINAPI *pfn_BuildOtherNamesFromMachineName)(WCHAR ***, DWORD *);
typedef BOOL (WINAPI *pfn_DllFreeSplMem)(void *);
typedef BOOL (WINAPI *pfn_CallDrvDevModeConversion)(HANDLE, LPWSTR, LPBYTE, LPBYTE *, LPDWORD, DWORD, BOOL);
typedef BOOL (WINAPI *pfn_CryptObjectLocatorInitialize)(DWORD, void *, void *, void **, void **);
typedef BOOL (WINAPI *pfn_I_CryptCreateLruCache)(void *, void **);

static void test_winspool_and_crypt32_ext(void *ro_page)
{
    HMODULE hsp = LoadLibraryA("spoolss.dll");
    CHECK(hsp != NULL, "LoadLibrary spoolss");
    if (hsp) {
        pfn_BuildOtherNamesFromMachineName fn_bn =
            (pfn_BuildOtherNamesFromMachineName)GetProcAddress(hsp, "BuildOtherNamesFromMachineName");
        pfn_DllFreeSplMem fn_free = (pfn_DllFreeSplMem)GetProcAddress(hsp, "DllFreeSplMem");
        CHECK(fn_bn && fn_free, "BuildOtherNamesFromMachineName/DllFreeSplMem exports");
        if (fn_bn && fn_free) {
            WCHAR **sentinel = (WCHAR **)(uintptr_t)0x456789ABu;
            WCHAR **names = sentinel;
            BOOL ok = fn_bn(&names, (DWORD *)ro_page);
            CHECK(!ok, "BuildOtherNamesFromMachineName ro pnNames should fail");
            CHECK(names == sentinel, "BuildOtherNamesFromMachineName published freed ptr: %p", (void *)names);

            DWORD n = 0;
            names = NULL;
            ok = fn_bn(&names, &n);
            CHECK(ok && n == 3 && names != NULL, "BuildOtherNamesFromMachineName normal ok=%d n=%lu", (int)ok, (unsigned long)n);
            if (names) fn_free(names);
        }

        /* winspool_ext: exercise under-lock mutations + faulting pointers */
        HANDLE hprn = NULL;
        if (OpenPrinterW(NULL, &hprn, NULL) && hprn) {
            DWORD val = 0x12345678u;
            DWORD rc = SetPrinterDataExW(hprn, L"H46TestKey", L"H46Val", REG_DWORD, (BYTE *)&val, sizeof(val));
            CHECK(rc == ERROR_SUCCESS, "SetPrinterDataExW rc=%lu", (unsigned long)rc);
            DWORD need = 0, cnt = 0;
            rc = EnumPrinterDataExW(hprn, L"H46TestKey", NULL, 0, &need, &cnt);
            CHECK(rc == ERROR_MORE_DATA && need > 0, "EnumPrinterDataExW size rc=%lu need=%lu", (unsigned long)rc, (unsigned long)need);
            rc = EnumPrinterKeyW(hprn, L"", NULL, 0, &need);
            CHECK(rc == ERROR_MORE_DATA && need > 0, "EnumPrinterKeyW size rc=%lu need=%lu", (unsigned long)rc, (unsigned long)need);
            /* Faulting output buffer must fail cleanly without host crash */
            rc = EnumPrinterKeyW(hprn, L"", (LPWSTR)ro_page, 64, &need);
            CHECK(rc != ERROR_SUCCESS, "EnumPrinterKeyW ro out should fail rc=%lu", (unsigned long)rc);

            pfn_CallDrvDevModeConversion fn_dmc =
                (pfn_CallDrvDevModeConversion)GetProcAddress(hsp, "CallDrvDevModeConversion");
            if (fn_dmc) {
                BYTE *sentinel = (BYTE *)(uintptr_t)0x56789ABCu;
                BYTE *out_dm = sentinel;
                BOOL ok = fn_dmc(hprn, (LPWSTR)L"Microsoft Print To PDF", NULL, &out_dm, (LPDWORD)ro_page, 0, FALSE);
                CHECK(!ok && out_dm == sentinel, "CallDrvDevModeConversion ro out_sz ok=%d out_dm=%p", (int)ok, (void *)out_dm);
            }
            DeletePrinterDataExW(hprn, L"H46TestKey", L"H46Val");
            ClosePrinter(hprn);
        }
    }

    HMODULE hc32 = LoadLibraryA("crypt32.dll");
    CHECK(hc32 != NULL, "LoadLibrary crypt32");
    if (hc32) {
        pfn_CryptObjectLocatorInitialize fn_oli =
            (pfn_CryptObjectLocatorInitialize)GetProcAddress(hc32, "CryptObjectLocatorInitialize");
        if (fn_oli) {
            void *sentinel = (void *)(uintptr_t)0x6789ABCDu;
            void *out_h = sentinel;
            BOOL ok = fn_oli(0, NULL, NULL, &out_h, (void **)ro_page);
            CHECK(!ok && out_h == sentinel, "CryptObjectLocatorInitialize ro out_ctx ok=%d out_h=%p", (int)ok, out_h);
        }
        pfn_I_CryptCreateLruCache fn_lru =
            (pfn_I_CryptCreateLruCache)GetProcAddress(hc32, "I_CryptCreateLruCache");
        if (fn_lru) {
            void *hcache = NULL;
            BOOL ok = fn_lru(ro_page, (void **)ro_page);
            CHECK(!ok, "I_CryptCreateLruCache ro out should fail");
            (void)hcache;
        }
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ro_page) { fprintf(stderr, "FAIL VirtualAlloc ro_page\n"); return 1; }
    memset(ro_page, 0xCC, 4096);
    DWORD oldp = 0;
    if (!VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp)) {
        fprintf(stderr, "FAIL VirtualProtect ro_page\n");
        return 1;
    }

    test_create_sorted_address_pairs(ro_page);
    test_cred_enumerate(ro_page);
    test_moniker_enum_next();
    test_rtlp_ensure_buffer_size_overlap();
    test_rtl_convert_property_overlap();
    test_winspool_and_crypt32_ext(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_PKO03_AV5_6_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_PKO03_AV5_6_1440 OK\n");
    return 0;
}
