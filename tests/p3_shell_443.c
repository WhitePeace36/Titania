/* Topic 443 (P3-4 Shell Part 1): shlwapi.dll, shcore.dll, and new builtin url.dll test.
 * Exercises new exports, COM/WinRT stream interop, property bags, MUI loader, inverse CMAP,
 * scale notifications, feature staging, and url.dll handlers on both x64 and i386.
 * Prints P3_SHELL_443 OK. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <ocidl.h>
#include <shlwapi.h>
#include <shellscalingapi.h>
#include <intshcut.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s ", __LINE__, #c); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ---- Minimal COM IPersist test object for SHSkipJunction ---- */
static const CLSID CLSID_TestSkip = { 0x12345678, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
static const CLSID CLSID_Other    = { 0x87654321, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };

typedef struct {
    IPersist iface;
    LONG refs;
    CLSID clsid;
} TestPersist;

static HRESULT WINAPI tp_qi(IPersist *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist)) {
        *ppv = self;
        InterlockedIncrement(&((TestPersist *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tp_addref(IPersist *self) { return (ULONG)InterlockedIncrement(&((TestPersist *)self)->refs); }
static ULONG WINAPI tp_release(IPersist *self) { return (ULONG)InterlockedDecrement(&((TestPersist *)self)->refs); }
static HRESULT WINAPI tp_getclsid(IPersist *self, CLSID *out) { *out = ((TestPersist *)self)->clsid; return S_OK; }
static IPersistVtbl g_tp_vtbl = { tp_qi, tp_addref, tp_release, tp_getclsid };

/* ---- Minimal IPersistPropertyBag test object for SHLoadFromPropertyBag ---- */
typedef struct {
    IPersistPropertyBag iface;
    LONG refs;
    LONG loaded_val;
} TestPersistBag;

static HRESULT WINAPI tpb_qi(IPersistPropertyBag *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersistPropertyBag)) {
        *ppv = self;
        InterlockedIncrement(&((TestPersistBag *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tpb_addref(IPersistPropertyBag *self) { return (ULONG)InterlockedIncrement(&((TestPersistBag *)self)->refs); }
static ULONG WINAPI tpb_release(IPersistPropertyBag *self) { return (ULONG)InterlockedDecrement(&((TestPersistBag *)self)->refs); }
static HRESULT WINAPI tpb_getclsid(IPersistPropertyBag *self, CLSID *out) { (void)self; *out = CLSID_TestSkip; return S_OK; }
static HRESULT WINAPI tpb_initnew(IPersistPropertyBag *self) { (void)self; return S_OK; }
static HRESULT WINAPI tpb_load(IPersistPropertyBag *self, IPropertyBag *bag, IErrorLog *log)
{
    TestPersistBag *o = (TestPersistBag *)self;
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    HRESULT hr = IPropertyBag_Read(bag, L"Answer", &v, log);
    if (SUCCEEDED(hr)) o->loaded_val = v.lVal;
    VariantClear(&v);
    return hr;
}
static HRESULT WINAPI tpb_save(IPersistPropertyBag *self, IPropertyBag *bag, BOOL fClear, BOOL fAll)
{
    (void)self; (void)bag; (void)fClear; (void)fAll;
    return S_OK;
}
static IPersistPropertyBagVtbl g_tpb_vtbl = { tpb_qi, tpb_addref, tpb_release, tpb_getclsid, tpb_initnew, tpb_load, tpb_save };

/* ---- Minimal WinRT IBuffer + IBufferByteAccess for CreateRandomAccessStreamOverStream ---- */
static const GUID IID_IBuffer_t           = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IBufferByteAccess_t = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IRandomAccessStream_t = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IInputStream_t      = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IOutputStream_t     = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IClosable_t         = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e } };
static const GUID IID_IAsyncInfo_t        = { 0x00000036, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct TestBuf TestBuf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Capacity)(void *, UINT32 *);
    HRESULT (WINAPI *get_Length)(void *, UINT32 *);
    HRESULT (WINAPI *put_Length)(void *, UINT32);
} IBufVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Buffer)(void *, BYTE **);
} IBufAccessVtbl_t;

struct TestBuf {
    const IBufVtbl_t *vtbl;
    const IBufAccessVtbl_t *ba_vtbl;
    LONG refs;
    UINT32 cap, len;
    BYTE bytes[128];
};

static HRESULT WINAPI tb_qi(void *self, REFIID riid, void **ppv)
{
    TestBuf *b = (TestBuf *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBuffer_t)) {
        *ppv = &b->vtbl; InterlockedIncrement(&b->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IBufferByteAccess_t)) {
        *ppv = &b->ba_vtbl; InterlockedIncrement(&b->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tb_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestBuf *)self)->refs); }
static ULONG WINAPI tb_release(void *self) { return (ULONG)InterlockedDecrement(&((TestBuf *)self)->refs); }
static HRESULT WINAPI tb_getiids(void *s, ULONG *c, GUID **i) { (void)s; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI tb_getname(void *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI tb_gettrust(void *s, int *l) { (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI tb_getcap(void *s, UINT32 *v) { *v = ((TestBuf *)s)->cap; return S_OK; }
static HRESULT WINAPI tb_getlen(void *s, UINT32 *v) { *v = ((TestBuf *)s)->len; return S_OK; }
static HRESULT WINAPI tb_putlen(void *s, UINT32 v) { ((TestBuf *)s)->len = v; return S_OK; }

static TestBuf *tb_from_ba(void *ba) { return (TestBuf *)((BYTE *)ba - offsetof(TestBuf, ba_vtbl)); }
static HRESULT WINAPI tba_qi(void *s, REFIID r, void **p) { return tb_qi(tb_from_ba(s), r, p); }
static ULONG WINAPI tba_addref(void *s) { return tb_addref(tb_from_ba(s)); }
static ULONG WINAPI tba_release(void *s) { return tb_release(tb_from_ba(s)); }
static HRESULT WINAPI tba_buf(void *s, BYTE **out) { *out = tb_from_ba(s)->bytes; return S_OK; }

static const IBufVtbl_t g_tb_vtbl = { tb_qi, tb_addref, tb_release, tb_getiids, tb_getname, tb_gettrust, tb_getcap, tb_getlen, tb_putlen };
static const IBufAccessVtbl_t g_tba_vtbl = { tba_qi, tba_addref, tba_release, tba_buf };

/* Raw WinRT vtable layouts matching windows.storage.streams.h */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Size)(void *, UINT64 *);
    HRESULT (WINAPI *put_Size)(void *, UINT64);
    HRESULT (WINAPI *GetInputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *get_Position)(void *, UINT64 *);
    HRESULT (WINAPI *Seek)(void *, UINT64);
    HRESULT (WINAPI *CloneStream)(void *, void **);
    HRESULT (WINAPI *get_CanRead)(void *, BYTE *);
    HRESULT (WINAPI *get_CanWrite)(void *, BYTE *);
} IRasVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *ReadAsync)(void *, void *, UINT32, UINT32, void **);
} IInStrmVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *WriteAsync)(void *, void *, void **);
    HRESULT (WINAPI *FlushAsync)(void *, void **);
} IOutStrmVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Close)(void *);
} IClosableVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Progress)(void *, void *);
    HRESULT (WINAPI *get_Progress)(void *, void **);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void *);
} IAsyncOpProgVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Id)(void *, UINT32 *);
    HRESULT (WINAPI *get_Status)(void *, int *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Close)(void *);
} IAsyncInfoVtbl_t;

static volatile LONG g_sync_ran = 0;
static volatile LONG g_proc_ran = 0;
static DWORD WINAPI thread_sync_cb(void *p) { (void)p; InterlockedIncrement(&g_sync_ran); return 0; }
static DWORD WINAPI thread_proc_cb(void *p) { (void)p; InterlockedIncrement(&g_proc_ran); return 42; }
static void WINAPI dummy_feat_cb(void *ctx) { (void)ctx; }

static void test_shlwapi(void)
{
    HMODULE shl = LoadLibraryW(L"shlwapi.dll");
    CHECK(shl != NULL, "LoadLibraryW(shlwapi.dll) failed");
    if (!shl) return;

    /* Verify expanded shlwapi exports still resolve cleanly */
    CHECK(GetProcAddress(shl, "PathFileExistsW") != NULL, "PathFileExistsW");
    CHECK(GetProcAddress(shl, "StrStrIA") != NULL, "StrStrIA");
    CHECK(GetProcAddress(shl, "UrlCanonicalizeW") != NULL, "UrlCanonicalizeW");
    CHECK(GetProcAddress(shl, "SHGetValueW") != NULL, "SHGetValueW");

    /* 1. MLLoadLibraryA/W + MLFreeLibrary + MLIsMLHInstance + MLBuildResURLW */
    typedef HMODULE (WINAPI *pMLLoadLibraryW)(LPCWSTR, HMODULE, DWORD);
    typedef HMODULE (WINAPI *pMLLoadLibraryA)(LPCSTR, HMODULE, DWORD);
    typedef BOOL    (WINAPI *pMLFreeLibrary)(HMODULE);
    typedef BOOL    (WINAPI *pMLIsMLHInstance)(HMODULE);
    typedef HRESULT (WINAPI *pMLBuildResURLW)(LPCWSTR, HMODULE, DWORD, LPCWSTR, LPWSTR, DWORD);
    pMLLoadLibraryW fnMLLoadW = (pMLLoadLibraryW)GetProcAddress(shl, "MLLoadLibraryW");
    pMLLoadLibraryA fnMLLoadA = (pMLLoadLibraryA)GetProcAddress(shl, "MLLoadLibraryA");
    pMLFreeLibrary  fnMLFree  = (pMLFreeLibrary)GetProcAddress(shl, "MLFreeLibrary");
    pMLIsMLHInstance fnMLIs   = (pMLIsMLHInstance)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)429);
    pMLBuildResURLW fnMLBuild = (pMLBuildResURLW)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)406);
    CHECK(fnMLLoadW && fnMLLoadA && fnMLFree && fnMLIs && fnMLBuild, "ML* exports");
    if (fnMLLoadW && fnMLLoadA && fnMLFree && fnMLIs && fnMLBuild) {
        CHECK(fnMLLoadW(NULL, NULL, 0) == NULL, "MLLoadLibraryW(NULL)");
        CHECK(fnMLLoadA("", NULL, 0) == NULL, "MLLoadLibraryA(empty)");
        HMODULE hK = fnMLLoadW(L"kernel32.dll", GetModuleHandleW(NULL), 0);
        CHECK(hK != NULL, "MLLoadLibraryW(kernel32.dll) failed");
        if (hK) {
            CHECK(fnMLIs(hK) == TRUE, "MLIsMLHInstance should be TRUE");
            CHECK(fnMLFree(hK) == TRUE, "MLFreeLibrary failed");
        }
        WCHAR res_url[512] = {0};
        HRESULT hr = fnMLBuild(L"kernel32.dll", GetModuleHandleW(NULL), 0, L"101", res_url, 512);
        CHECK(hr == S_OK && wcsncmp(res_url, L"res://", 6) == 0 && wcsstr(res_url, L"/101") != NULL,
              "MLBuildResURLW hr=0x%lx url=%ls", (unsigned long)hr, res_url);
        CHECK(fnMLBuild(NULL, GetModuleHandleW(NULL), 0, L"101", res_url, 512) == E_INVALIDARG, "MLBuildResURLW NULL");
    }

    /* 2. SHSendMessageBroadcastA/W */
    typedef LRESULT (WINAPI *pSHBroadcast)(UINT, WPARAM, LPARAM);
    pSHBroadcast fnBcA = (pSHBroadcast)GetProcAddress(shl, "SHSendMessageBroadcastA");
    pSHBroadcast fnBcW = (pSHBroadcast)GetProcAddress(shl, "SHSendMessageBroadcastW");
    CHECK(fnBcA && fnBcW, "SHSendMessageBroadcastA/W");
    if (fnBcA && fnBcW) {
        (void)fnBcA(WM_NULL, 0, 0);
        (void)fnBcW(WM_NULL, 0, 0);
    }

    /* 3. SHCreateShellPalette */
    typedef HPALETTE (WINAPI *pSHCreateShellPalette)(HDC);
    pSHCreateShellPalette fnPal = (pSHCreateShellPalette)GetProcAddress(shl, "SHCreateShellPalette");
    CHECK(fnPal != NULL, "SHCreateShellPalette");
    if (fnPal) {
        HPALETTE pal = fnPal(NULL);
        CHECK(pal != NULL, "SHCreateShellPalette returned NULL");
        if (pal) {
            UINT n = GetPaletteEntries(pal, 0, 0, NULL);
            CHECK(n >= 216, "palette entries=%u", n);
            DeleteObject(pal);
        }
    }

    /* 4. SHGetInverseCMAP */
    typedef HRESULT (WINAPI *pSHGetInverseCMAP)(BYTE *, ULONG);
    pSHGetInverseCMAP fnCmap = (pSHGetInverseCMAP)GetProcAddress(shl, "SHGetInverseCMAP");
    CHECK(fnCmap != NULL, "SHGetInverseCMAP");
    if (fnCmap) {
        CHECK(fnCmap(NULL, sizeof(BYTE *)) == E_POINTER, "NULL pbMap");
        BYTE dummy[16];
        CHECK(fnCmap(dummy, 123) == E_INVALIDARG, "bad size");
        const BYTE *ptr = NULL;
        HRESULT hr = fnCmap((BYTE *)&ptr, sizeof(ptr));
        CHECK(hr == S_OK && ptr != NULL, "ptr mode hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && ptr) {
            CHECK(ptr[0] == 0, "black index=%u", ptr[0]);
            CHECK(ptr[32767] == 215, "white index=%u", ptr[32767]);
        }
        BYTE *copy = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 32768);
        CHECK(copy != NULL, "HeapAlloc");
        if (copy) {
            hr = fnCmap(copy, 32768);
            CHECK(hr == S_OK && copy[0] == 0 && copy[32767] == 215, "32768 copy mode hr=0x%lx", (unsigned long)hr);
            HeapFree(GetProcessHeap(), 0, copy);
        }
    }

    /* 5. SHCreateStreamWrapper */
    typedef HRESULT (WINAPI *pSHCreateStreamWrapper)(BYTE *, DWORD, DWORD, IStream **);
    pSHCreateStreamWrapper fnWrap = (pSHCreateStreamWrapper)GetProcAddress(shl, "SHCreateStreamWrapper");
    CHECK(fnWrap != NULL, "SHCreateStreamWrapper");
    if (fnWrap) {
        IStream *stm = NULL;
        CHECK(fnWrap(NULL, 0, 1, &stm) == E_INVALIDARG, "non-zero reserved");
        CHECK(fnWrap(NULL, 0, 0, NULL) == E_INVALIDARG, "NULL out");
        BYTE init[] = "Titania443";
        HRESULT hr = fnWrap(init, 10, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "SHCreateStreamWrapper hr=0x%lx", (unsigned long)hr);
        if (stm) {
            char buf[16] = {0};
            ULONG got = 0;
            hr = IStream_Read(stm, buf, 10, &got);
            CHECK(hr == S_OK && got == 10 && memcmp(buf, "Titania443", 10) == 0, "Read got=%lu buf=%s", got, buf);
            ULONG wr = 0;
            hr = IStream_Write(stm, "!", 1, &wr);
            CHECK(hr == S_OK && wr == 1, "Write");
            STATSTG st = {0};
            hr = IStream_Stat(stm, &st, STATFLAG_NONAME);
            CHECK(hr == S_OK && st.cbSize.QuadPart == 11, "Stat size=%llu", (unsigned long long)st.cbSize.QuadPart);
            IStream *cloned = NULL;
            hr = IStream_Clone(stm, &cloned);
            CHECK(hr == S_OK && cloned != NULL, "Clone");
            if (cloned) {
                LARGE_INTEGER z = {{0, 0}};
                IStream_Seek(cloned, z, STREAM_SEEK_SET, NULL);
                memset(buf, 0, sizeof(buf));
                IStream_Read(cloned, buf, 11, &got);
                CHECK(got == 11 && memcmp(buf, "Titania443!", 11) == 0, "Cloned read=%s", buf);
                IStream_Release(cloned);
            }
            IStream_Release(stm);
        }
    }

    /* 6. SHSkipJunction */
    typedef BOOL (WINAPI *pSHSkipJunction)(IBindCtx *, const CLSID *);
    pSHSkipJunction fnSkip = (pSHSkipJunction)GetProcAddress(shl, "SHSkipJunction");
    CHECK(fnSkip != NULL, "SHSkipJunction");
    if (fnSkip) {
        CHECK(fnSkip(NULL, &CLSID_TestSkip) == FALSE, "NULL pbc");
        IBindCtx *bc = NULL;
        HRESULT hr = CreateBindCtx(0, &bc);
        CHECK(hr == S_OK && bc != NULL, "CreateBindCtx");
        if (bc) {
            TestPersist tp = { { &g_tp_vtbl }, 1, CLSID_TestSkip };
            CHECK(fnSkip(bc, &CLSID_TestSkip) == FALSE, "empty bindctx");
            hr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"Skip Binding CLSID", (IUnknown *)&tp.iface);
            CHECK(hr == S_OK, "RegisterObjectParam hr=0x%lx", (unsigned long)hr);
            CHECK(fnSkip(bc, &CLSID_TestSkip) == TRUE, "matching CLSID should skip");
            CHECK(fnSkip(bc, &CLSID_Other) == FALSE, "non-matching CLSID should not skip");
            IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"Skip Binding CLSID");
            IBindCtx_Release(bc);
        }
    }

    /* 7. SHGetViewStatePropertyBag + SHCreatePropertyBagOnMemory + SHLoadFromPropertyBag */
    typedef HRESULT (WINAPI *pSHGetVSPB)(LPCVOID, LPCWSTR, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pSHCreatePBMem)(DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pSHLoadFromPB)(IUnknown *, IPropertyBag *);
    pSHGetVSPB fnVspb = (pSHGetVSPB)GetProcAddress(shl, "SHGetViewStatePropertyBag");
    pSHCreatePBMem fnPbMem = (pSHCreatePBMem)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)477);
    pSHLoadFromPB fnLoadPb = (pSHLoadFromPB)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)187);
    CHECK(fnVspb && fnPbMem && fnLoadPb, "PropertyBag exports");
    if (fnVspb && fnPbMem && fnLoadPb) {
        IPropertyBag *bag = NULL;
        HRESULT hr = fnPbMem(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag);
        CHECK(hr == S_OK && bag != NULL, "SHCreatePropertyBagOnMemory hr=0x%lx", (unsigned long)hr);
        if (bag) {
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_I4; v.lVal = 1337;
            CHECK(IPropertyBag_Write(bag, L"Answer", &v) == S_OK, "PB Write LONG");
            TestPersistBag tpb = { { &g_tpb_vtbl }, 1, 0 };
            CHECK(fnLoadPb((IUnknown *)&tpb.iface, bag) == S_OK && tpb.loaded_val == 1337,
                  "SHLoadFromPropertyBag loaded=%ld", tpb.loaded_val);
            IPropertyBag_Release(bag);
        }
        IPropertyBag *vsbag = NULL;
        hr = fnVspb(NULL, L"TestBag443", SHGVSPB_FOLDER, &IID_IPropertyBag, (void **)&vsbag);
        CHECK(hr == S_OK && vsbag != NULL, "SHGetViewStatePropertyBag hr=0x%lx", (unsigned long)hr);
        if (vsbag) {
            VARIANT wv, rv;
            VariantInit(&wv); VariantInit(&rv);
            wv.vt = VT_BSTR; wv.bstrVal = SysAllocString(L"ShellView");
            CHECK(IPropertyBag_Write(vsbag, L"Mode", &wv) == S_OK, "VSBag Write BSTR");
            rv.vt = VT_BSTR;
            CHECK(IPropertyBag_Read(vsbag, L"Mode", &rv, NULL) == S_OK &&
                  rv.vt == VT_BSTR && wcscmp(rv.bstrVal, L"ShellView") == 0, "VSBag Read BSTR");
            VariantClear(&wv); VariantClear(&rv);
            IPropertyBag_Release(vsbag);
        }
    }

    /* 8. SHRegisterValidateTemplate */
    typedef HRESULT (WINAPI *pSHRegValTmpl)(LPCWSTR, DWORD);
    pSHRegValTmpl fnTmpl = (pSHRegValTmpl)GetProcAddress(shl, "SHRegisterValidateTemplate");
    CHECK(fnTmpl != NULL, "SHRegisterValidateTemplate");
    if (fnTmpl) {
        CHECK(fnTmpl(NULL, 1) == E_INVALIDARG, "NULL path");
        CHECK(fnTmpl(L"C:\\nonexistent_tmpl_443.htt", 1) < 0, "missing file should fail");
        WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"t44", 0, tmp_file);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "template-v1", 11, &wr, NULL);
            CloseHandle(hf);
            CHECK(fnTmpl(tmp_file, 1 /* SHRVT_REGISTER */) == S_OK, "Register template");
            CHECK(fnTmpl(tmp_file, 2 /* SHRVT_VALIDATE */) == S_OK, "Validate registered template");
            CHECK(fnTmpl(tmp_file, 0x100) == E_INVALIDARG, "Bad flags");
            hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "template-v2-modified", 20, &wr, NULL); CloseHandle(hf); }
            CHECK(fnTmpl(tmp_file, 2 /* SHRVT_VALIDATE */) == S_FALSE, "Modified template should return S_FALSE");
            DeleteFileW(tmp_file);
        }
    }

    /* 9. Key ordinal helpers & DllGetVersion */
    typedef BOOL (WINAPI *pSHAboutInfoA)(LPSTR, DWORD);
    typedef DWORD (WINAPI *pSHTruncateString)(LPSTR, DWORD);
    typedef void (WINAPI *pFixSlashes)(LPWSTR);
    typedef UINT (WINAPI *pZonePane)(HWND);
    typedef HRESULT (WINAPI *pDllGetVer)(DLLVERSIONINFO2 *);
    pSHAboutInfoA fnAbout = (pSHAboutInfoA)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)160);
    pSHTruncateString fnTrunc = (pSHTruncateString)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)162);
    pFixSlashes fnFix = (pFixSlashes)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)448);
    pZonePane fnZone = (pZonePane)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)382);
    pDllGetVer fnVer = (pDllGetVer)GetProcAddress(shl, "DllGetVersion");
    CHECK(fnAbout && fnTrunc && fnFix && fnZone && fnVer, "ordinal helpers + DllGetVersion");
    if (fnAbout && fnTrunc && fnFix && fnZone && fnVer) {
        char about[64] = {0};
        CHECK(fnAbout(about, sizeof(about)) && about[0] != 0, "SHAboutInfoA");
        char s[] = "abcdef";
        CHECK(fnTrunc(s, 4) == 3 && strcmp(s, "abc") == 0, "SHTruncateString=%s", s);
        WCHAR ws[] = L"a/b/c";
        fnFix(ws);
        CHECK(wcscmp(ws, L"a\\b\\c") == 0, "FixSlashesAndColonW");
        CHECK(fnZone(NULL) >= 100, "ZoneComputePaneSize");
        DLLVERSIONINFO2 dvi;
        memset(&dvi, 0, sizeof(dvi));
        dvi.info1.cbSize = sizeof(dvi);
        CHECK(fnVer(&dvi) == S_OK && dvi.info1.dwMajorVersion == 6, "DllGetVersion");
    }
}

static void test_shcore(void)
{
    HMODULE shc = LoadLibraryW(L"shcore.dll");
    CHECK(shc != NULL, "LoadLibraryW(shcore.dll) failed");
    if (!shc) return;

    /* Verify shcore resolves SH* registry helpers cleanly */
    CHECK(GetProcAddress(shc, "SHGetValueW") != NULL, "shcore!SHGetValueW");
    CHECK(GetProcAddress(shc, "SHRegGetValueW") != NULL, "shcore!SHRegGetValueW");
    CHECK(GetProcAddress(shc, "SHSetValueW") != NULL, "shcore!SHSetValueW");
    CHECK(GetProcAddress(shc, "SHCopyKeyW") != NULL, "shcore!SHCopyKeyW");

    /* 1. GetScaleFactorForDevice & GetDpiForShellUIComponent */
    typedef DEVICE_SCALE_FACTOR (WINAPI *pGetScaleDev)(DISPLAY_DEVICE_TYPE);
    typedef UINT (WINAPI *pGetDpiComp)(SHELL_UI_COMPONENT);
    pGetScaleDev fnScaleDev = (pGetScaleDev)GetProcAddress(shc, "GetScaleFactorForDevice");
    pGetDpiComp  fnDpiComp  = (pGetDpiComp)GetProcAddress(shc, "GetDpiForShellUIComponent");
    CHECK(fnScaleDev && fnDpiComp, "scale/dpi exports");
    if (fnScaleDev && fnDpiComp) {
        CHECK(fnScaleDev(DEVICE_PRIMARY) >= SCALE_100_PERCENT, "DEVICE_PRIMARY scale");
        CHECK(fnScaleDev(DEVICE_IMMERSIVE) >= SCALE_100_PERCENT, "DEVICE_IMMERSIVE scale");
        CHECK(fnScaleDev((DISPLAY_DEVICE_TYPE)99) == DEVICE_SCALE_FACTOR_INVALID, "invalid device");
        CHECK(fnDpiComp(SHELL_UI_COMPONENT_TASKBARS) >= 96, "GetDpiForShellUIComponent");
    }

    /* 2. RegisterScaleChangeEvent / UnregisterScaleChangeEvent */
    typedef HRESULT (WINAPI *pRegEv)(HANDLE, DWORD_PTR *);
    typedef HRESULT (WINAPI *pUnregEv)(DWORD_PTR);
    pRegEv   fnRegEv   = (pRegEv)GetProcAddress(shc, "RegisterScaleChangeEvent");
    pUnregEv fnUnregEv = (pUnregEv)GetProcAddress(shc, "UnregisterScaleChangeEvent");
    CHECK(fnRegEv && fnUnregEv, "RegisterScaleChangeEvent/Unregister");
    if (fnRegEv && fnUnregEv) {
        DWORD_PTR c1 = 0;
        CHECK(fnRegEv(NULL, &c1) == E_INVALIDARG, "NULL event");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(fnRegEv(ev, NULL) == E_POINTER, "NULL cookie");
        CHECK(fnRegEv(ev, &c1) == S_OK && c1 != 0, "RegisterScaleChangeEvent");
        CHECK(fnUnregEv(c1) == S_OK, "UnregisterScaleChangeEvent");
        CHECK(fnUnregEv(c1) == E_INVALIDARG, "Double UnregisterScaleChangeEvent");
        CloseHandle(ev);
    }

    /* 3. RegisterScaleChangeNotifications / RevokeScaleChangeNotifications */
    typedef HRESULT (WINAPI *pRegNotif)(DISPLAY_DEVICE_TYPE, HWND, UINT, DWORD *);
    typedef HRESULT (WINAPI *pRevNotif)(DISPLAY_DEVICE_TYPE, DWORD);
    pRegNotif fnRegN = (pRegNotif)GetProcAddress(shc, "RegisterScaleChangeNotifications");
    pRevNotif fnRevN = (pRevNotif)GetProcAddress(shc, "RevokeScaleChangeNotifications");
    CHECK(fnRegN && fnRevN, "RegisterScaleChangeNotifications/Revoke");
    if (fnRegN && fnRevN) {
        DWORD cookie = 0;
        CHECK(fnRegN(DEVICE_PRIMARY, NULL, WM_USER + 1, &cookie) == E_INVALIDARG, "NULL hwnd");
        HWND hw = CreateWindowExW(0, L"STATIC", L"s443", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW");
        if (hw) {
            CHECK(fnRegN(DEVICE_PRIMARY, hw, WM_USER + 1, NULL) == E_POINTER, "NULL cookie");
            CHECK(fnRegN((DISPLAY_DEVICE_TYPE)9, hw, WM_USER + 1, &cookie) == E_INVALIDARG, "bad device");
            CHECK(fnRegN(DEVICE_PRIMARY, hw, WM_USER + 1, &cookie) == S_OK && cookie != 0, "RegisterScaleChangeNotifications");
            CHECK(fnRevN(DEVICE_IMMERSIVE, cookie) == E_INVALIDARG, "wrong device revoke");
            CHECK(fnRevN(DEVICE_PRIMARY, cookie) == S_OK, "RevokeScaleChangeNotifications");
            CHECK(fnRevN(DEVICE_PRIMARY, cookie) == E_INVALIDARG, "double revoke");
            DestroyWindow(hw);
        }
    }

    /* 4. CreateRandomAccessStreamOverStream + CreateStreamOverRandomAccessStream */
    typedef HRESULT (WINAPI *pCreateRas)(IStream *, int, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateStmOverRas)(IUnknown *, REFIID, void **);
    pCreateRas fnCreateRas = (pCreateRas)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    pCreateStmOverRas fnUnwrapRas = (pCreateStmOverRas)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    CHECK(fnCreateRas && fnUnwrapRas, "CreateRandomAccessStreamOverStream/Unwrap");
    if (fnCreateRas && fnUnwrapRas) {
        void *ras = NULL;
        CHECK(fnCreateRas(NULL, 0, &IID_IRandomAccessStream_t, &ras) == E_INVALIDARG, "NULL stream");
        IStream *mem = SHCreateMemStream((const BYTE *)"HelloWinRT", 10);
        CHECK(mem != NULL, "SHCreateMemStream");
        if (mem) {
            CHECK(fnCreateRas(mem, 99, &IID_IRandomAccessStream_t, &ras) == E_INVALIDARG, "bad BSOS_OPTIONS");
            HRESULT hr = fnCreateRas(mem, 0, &IID_IRandomAccessStream_t, &ras);
            CHECK(hr == S_OK && ras != NULL, "CreateRandomAccessStreamOverStream hr=0x%lx", (unsigned long)hr);
            if (ras) {
                const IRasVtbl_t *rv = *(const IRasVtbl_t **)ras;
                UINT64 sz = 0, pos = 99;
                BYTE cr = 0, cw = 0;
                CHECK(rv->get_Size(ras, &sz) == S_OK && sz == 10, "get_Size=%llu", (unsigned long long)sz);
                CHECK(rv->get_Position(ras, &pos) == S_OK && pos == 0, "get_Position=%llu", (unsigned long long)pos);
                CHECK(rv->get_CanRead(ras, &cr) == S_OK && cr == 1, "CanRead");
                CHECK(rv->get_CanWrite(ras, &cw) == S_OK && cw == 1, "CanWrite");

                /* ReadAsync via IInputStream */
                void *inp = NULL;
                CHECK(rv->QueryInterface(ras, &IID_IInputStream_t, &inp) == S_OK && inp != NULL, "QI IInputStream");
                if (inp) {
                    const IInStrmVtbl_t *iv = *(const IInStrmVtbl_t **)inp;
                    TestBuf tb = { &g_tb_vtbl, &g_tba_vtbl, 1, 128, 0, {0} };
                    void *op = NULL;
                    CHECK(iv->ReadAsync(inp, &tb, 10, 0, &op) == S_OK && op != NULL, "ReadAsync");
                    if (op) {
                        const IAsyncOpProgVtbl_t *ov = *(const IAsyncOpProgVtbl_t **)op;
                        void *ai = NULL;
                        int st = -1;
                        CHECK(ov->QueryInterface(op, &IID_IAsyncInfo_t, &ai) == S_OK && ai != NULL, "QI IAsyncInfo");
                        if (ai) {
                            const IAsyncInfoVtbl_t *aiv = *(const IAsyncInfoVtbl_t **)ai;
                            CHECK(aiv->get_Status(ai, &st) == S_OK && st == 1 /* Completed */, "Async status=%d", st);
                            aiv->Release(ai);
                        }
                        void *res_buf = NULL;
                        CHECK(ov->GetResults(op, &res_buf) == S_OK && res_buf == &tb, "GetResults");
                        CHECK(tb.len == 10 && memcmp(tb.bytes, "HelloWinRT", 10) == 0, "ReadAsync data len=%u", tb.len);
                        if (res_buf) ((const IBufVtbl_t **)res_buf)[0]->Release(res_buf);
                        ov->Release(op);
                    }
                    iv->Release(inp);
                }

                /* Round-trip back to COM IStream */
                IStream *unwrapped = NULL;
                CHECK(fnUnwrapRas((IUnknown *)ras, &IID_IStream, (void **)&unwrapped) == S_OK && unwrapped != NULL,
                      "CreateStreamOverRandomAccessStream");
                if (unwrapped) IStream_Release(unwrapped);

                /* Close via IClosable -> subsequent ops fail with RO_E_CLOSED */
                void *cl = NULL;
                if (rv->QueryInterface(ras, &IID_IClosable_t, &cl) == S_OK && cl) {
                    const IClosableVtbl_t *cv = *(const IClosableVtbl_t **)cl;
                    CHECK(cv->Close(cl) == S_OK, "IClosable::Close");
                    cv->Release(cl);
                }
                CHECK(rv->get_Size(ras, &sz) == (HRESULT)0x80000013, "closed stream should return RO_E_CLOSED");
                rv->Release(ras);
            }
            IStream_Release(mem);
        }
    }

    /* 5. Feature staging APIs */
    typedef UINT32 (WINAPI *pGetFeat)(UINT32, UINT32);
    typedef void   (WINAPI *pRecFeat)(UINT32, UINT32, UINT32, LPCSTR);
    typedef void   (WINAPI *pSubFeat)(HANDLE *, void (WINAPI *)(void *), void *);
    typedef void   (WINAPI *pUnsubFeat)(HANDLE);
    pGetFeat   fnGetF   = (pGetFeat)GetProcAddress(shc, "GetFeatureEnabledState");
    pRecFeat   fnRecF   = (pRecFeat)GetProcAddress(shc, "RecordFeatureUsage");
    pSubFeat   fnSubF   = (pSubFeat)GetProcAddress(shc, "SubscribeFeatureStateChangeNotification");
    pUnsubFeat fnUnsubF = (pUnsubFeat)GetProcAddress(shc, "UnsubscribeFeatureStateChangeNotification");
    CHECK(fnGetF && fnRecF && fnSubF && fnUnsubF, "Feature staging exports");
    if (fnGetF && fnRecF && fnSubF && fnUnsubF) {
        CHECK(fnGetF(12345, 0) == 0, "GetFeatureEnabledState default");
        fnRecF(12345, 1, 1, "test_origin");
        fnRecF(12345, 1, 2, NULL);
        HANDLE sub = NULL;
        fnSubF(&sub, dummy_feat_cb, NULL);
        CHECK(sub != NULL, "SubscribeFeatureStateChangeNotification");
        fnUnsubF(sub);
    }

    /* 6. IStream_WriteStr / IStream_ReadStr / IStream_Copy + SHCreateThreadWithHandle */
    typedef HRESULT (WINAPI *pWrStr)(IStream *, LPCWSTR);
    typedef HRESULT (WINAPI *pRdStr)(IStream *, LPWSTR *);
    typedef HRESULT (WINAPI *pCopy)(IStream *, IStream *, DWORD);
    typedef BOOL    (WINAPI *pThreadH)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
    pWrStr   fnWrStr = (pWrStr)GetProcAddress(shc, "IStream_WriteStr");
    pRdStr   fnRdStr = (pRdStr)GetProcAddress(shc, "IStream_ReadStr");
    pCopy    fnCopy  = (pCopy)GetProcAddress(shc, "IStream_Copy");
    pThreadH fnThH   = (pThreadH)GetProcAddress(shc, "SHCreateThreadWithHandle");
    CHECK(fnWrStr && fnRdStr && fnCopy && fnThH, "IStream_*Str/Copy + SHCreateThreadWithHandle");
    if (fnWrStr && fnRdStr && fnCopy && fnThH) {
        IStream *s1 = SHCreateMemStream(NULL, 0);
        IStream *s2 = SHCreateMemStream(NULL, 0);
        if (s1 && s2) {
            CHECK(fnWrStr(s1, L"ShellStream443") == S_OK, "IStream_WriteStr");
            LARGE_INTEGER z = {{0, 0}};
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            CHECK(fnCopy(s1, s2, 64) == S_OK, "IStream_Copy");
            IStream_Seek(s2, z, STREAM_SEEK_SET, NULL);
            LPWSTR out = NULL;
            CHECK(fnRdStr(s2, &out) == S_OK && out && wcscmp(out, L"ShellStream443") == 0, "IStream_ReadStr");
            if (out) CoTaskMemFree(out);
            IStream_Release(s1);
            IStream_Release(s2);
        }
        HANDLE th = NULL;
        CHECK(fnThH(thread_proc_cb, NULL, 0, thread_sync_cb, &th) == TRUE && th != NULL, "SHCreateThreadWithHandle");
        CHECK(g_sync_ran == 1, "sync callback must finish before return");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "thread wait");
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 42 && g_proc_ran == 1, "thread exit=%lu", ec);
            CloseHandle(th);
        }
    }
}

static void test_url_dll(void)
{
    HMODULE u = LoadLibraryW(L"url.dll");
    CHECK(u != NULL, "LoadLibraryW(url.dll) failed: %lu", GetLastError());
    if (!u) return;

    FARPROC pInet   = GetProcAddress(u, "InetIsOffline");
    FARPROC pMime   = GetProcAddress(u, "AddMIMEFileTypesPS");
    FARPROC pFile   = GetProcAddress(u, "FileProtocolHandler");
    FARPROC pFileA  = GetProcAddress(u, "FileProtocolHandlerA");
    FARPROC pOpen   = GetProcAddress(u, "OpenURL");
    FARPROC pOpenA  = GetProcAddress(u, "OpenURLA");
    FARPROC pTelnet = GetProcAddress(u, "TelnetProtocolHandler");
    FARPROC pTelnetA = GetProcAddress(u, "TelnetProtocolHandlerA");
    FARPROC pTrA    = GetProcAddress(u, "TranslateURLA");
    FARPROC pTrW    = GetProcAddress(u, "TranslateURLW");
    CHECK(pInet && pMime && pFile && pFileA && pOpen && pOpenA && pTelnet && pTelnetA && pTrA && pTrW,
          "all url.dll exports must resolve");
    CHECK(pFile == pFileA && pOpen == pOpenA && pTelnet == pTelnetA, "alias parity");

    if (pInet) {
        BOOL off = ((BOOL (WINAPI *)(DWORD))pInet)(0);
        CHECK(off == TRUE || off == FALSE, "InetIsOffline=%d", off);
    }
    if (pMime) {
        typedef DWORD (WINAPI *pAddMime)(void *, void *);
        CHECK(((pAddMime)pMime)(NULL, NULL) != 0, "AddMIMEFileTypesPS(NULL, NULL)");
        DWORD psh[12];
        memset(psh, 0, sizeof(psh));
        psh[0] = sizeof(psh);
        CHECK(((pAddMime)pMime)(NULL, psh) == 0, "AddMIMEFileTypesPS valid header");
    }
    if (pFileA) {
        typedef void (WINAPI *pFph)(HWND, HINSTANCE, LPCSTR, int);
        ((pFph)pFileA)(NULL, NULL, "", SW_HIDE);
        ((pFph)pFileA)(NULL, NULL, NULL, SW_HIDE);
    }
    if (pOpenA) {
        typedef void (WINAPI *pOu)(HWND, HINSTANCE, LPCSTR, int);
        ((pOu)pOpenA)(NULL, NULL, "", SW_HIDE);
        ((pOu)pOpenA)(NULL, NULL, NULL, SW_HIDE);
    }
    if (pTelnetA) {
        typedef HRESULT (WINAPI *pTph)(HWND, LPSTR);
        CHECK(((pTph)pTelnetA)(NULL, NULL) == E_INVALIDARG, "TelnetProtocolHandlerA(NULL)");
        CHECK(((pTph)pTelnetA)(NULL, (LPSTR)"") == E_INVALIDARG, "TelnetProtocolHandlerA(empty)");
    }
    if (pTrA && pTrW) {
        typedef HRESULT (WINAPI *pTA)(LPCSTR, DWORD, LPSTR *);
        typedef HRESULT (WINAPI *pTW)(LPCWSTR, DWORD, LPWSTR *);
        LPSTR outA = NULL;
        CHECK(((pTA)pTrA)(NULL, TRANSLATEURL_FL_GUESS_PROTOCOL, &outA) == E_INVALIDARG, "TranslateURLA(NULL)");
        HRESULT hr = ((pTA)pTrA)("www.example.com", TRANSLATEURL_FL_GUESS_PROTOCOL, &outA);
        CHECK(hr == S_OK && outA != NULL && _stricmp(outA, "http://www.example.com") == 0,
              "TranslateURLA hr=0x%lx out=%s", (unsigned long)hr, outA ? outA : "(null)");
        if (outA) LocalFree(outA);
        outA = NULL;
        hr = ((pTA)pTrA)("https://example.com/a", TRANSLATEURL_FL_GUESS_PROTOCOL, &outA);
        CHECK(hr == S_FALSE && outA == NULL, "TranslateURLA already has scheme hr=0x%lx", (unsigned long)hr);

        LPWSTR outW = NULL;
        hr = ((pTW)pTrW)(L"www.example.org", TRANSLATEURL_FL_GUESS_PROTOCOL, &outW);
        CHECK(hr == S_OK && outW != NULL && _wcsicmp(outW, L"http://www.example.org") == 0,
              "TranslateURLW hr=0x%lx", (unsigned long)hr);
        if (outW) LocalFree(outW);
    }
    FreeLibrary(u);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_shlwapi();
    test_shcore();
    test_url_dll();
    CoUninitialize();
    if (fails) {
        printf("P3_SHELL_443 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P3_SHELL_443 OK\n");
    return 0;
}
