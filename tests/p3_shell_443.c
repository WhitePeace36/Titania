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
        CHECK(fnRegEv(NULL, &c1) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE), "NULL event");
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
            CHECK(fnCopy(s1, s2, 64) == E_FAIL, "IStream_Copy short copy -> E_FAIL (Win11)");
            IStream_Seek(s2, z, STREAM_SEEK_SET, NULL);
            LPWSTR out = NULL;
            CHECK(fnRdStr(s2, &out) == S_OK && out && wcscmp(out, L"ShellStream443") == 0, "IStream_ReadStr");
            if (out) CoTaskMemFree(out);
            /* Exact byte count (2 + 14*2 = 30) succeeds with S_OK */
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            IStream_Seek(s2, z, STREAM_SEEK_SET, NULL);
            CHECK(fnCopy(s1, s2, 30) == S_OK, "IStream_Copy exact count -> S_OK");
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
        CHECK(((pTA)pTrA)(NULL, TRANSLATEURL_FL_GUESS_PROTOCOL, &outA) == (HRESULT)0x80041001 /* URL_E_INVALID_SYNTAX */, "TranslateURLA(NULL)");
        HRESULT hr = ((pTA)pTrA)("www.example.com", TRANSLATEURL_FL_GUESS_PROTOCOL, &outA);
        CHECK(hr == S_OK && outA != NULL && _stricmp(outA, "http://www.example.com") == 0,
              "TranslateURLA hr=0x%lx out=%s", (unsigned long)hr, outA ? outA : "(null)");
        if (outA) LocalFree(outA);
        outA = NULL;
        hr = ((pTA)pTrA)("https://example.com/a", TRANSLATEURL_FL_GUESS_PROTOCOL, &outA);
        CHECK(hr == S_OK && outA != NULL && strcmp(outA, "https://example.com/a") == 0, "TranslateURLA already has scheme hr=0x%lx", (unsigned long)hr);
        if (outA) LocalFree(outA);

        LPWSTR outW = NULL;
        hr = ((pTW)pTrW)(L"www.example.org", TRANSLATEURL_FL_GUESS_PROTOCOL, &outW);
        CHECK(hr == S_OK && outW != NULL && _wcsicmp(outW, L"http://www.example.org") == 0,
              "TranslateURLW hr=0x%lx", (unsigned long)hr);
        if (outW) LocalFree(outW);
    }
    FreeLibrary(u);
}

/* ---- Helpers for Round 1 review regression tests (H4, H5, M3, M6) ---- */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE data[16];
    ULONG len;
    ULONG pos;
} NoCopyToStream;

static HRESULT WINAPI nct_qi(IStream *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *p = s; InterlockedIncrement(&((NoCopyToStream *)s)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nct_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((NoCopyToStream *)s)->refs); }
static ULONG WINAPI nct_release(IStream *s) { return (ULONG)InterlockedDecrement(&((NoCopyToStream *)s)->refs); }
static HRESULT WINAPI nct_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    NoCopyToStream *o = (NoCopyToStream *)s;
    ULONG avail = o->pos < o->len ? o->len - o->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, o->data + o->pos, take);
    o->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI nct_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI nct_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)m; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI nct_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI nct_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI nct_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI nct_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI nct_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI nct_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI nct_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI nct_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }
static IStreamVtbl g_nct_vtbl = { nct_qi, nct_addref, nct_release, nct_read, nct_write, nct_seek, nct_setsize, nct_copyto, nct_commit, nct_revert, nct_lock, nct_unlock, nct_stat, nct_clone };

/* H5: Completed handler that releases the last external reference to the op inside Invoke() */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, int);
} ICompletedHandlerVtbl_t;

typedef struct {
    const ICompletedHandlerVtbl_t *vtbl;
    LONG refs;
    void **op_slot;
    int invoked;
    int got_status;
} SelfReleasingHandler;

static HRESULT WINAPI srh_qi(void *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *p = s; InterlockedIncrement(&((SelfReleasingHandler *)s)->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI srh_addref(void *s) { return (ULONG)InterlockedIncrement(&((SelfReleasingHandler *)s)->refs); }
static ULONG WINAPI srh_release(void *s) { return (ULONG)InterlockedDecrement(&((SelfReleasingHandler *)s)->refs); }
static HRESULT WINAPI srh_invoke(void *s, void *op, int st)
{
    SelfReleasingHandler *h = (SelfReleasingHandler *)s;
    h->invoked++;
    h->got_status = st;
    /* Release the caller's last external ref to `op` right inside Invoke()! */
    if (h->op_slot && *h->op_slot) {
        void *p = *h->op_slot;
        *h->op_slot = NULL;
        (*(const IAsyncOpProgVtbl_t **)p)->Release(p);
    }
    (void)op;
    return S_OK;
}
static const ICompletedHandlerVtbl_t g_srh_vtbl = { srh_qi, srh_addref, srh_release, srh_invoke };

/* M3: External guest IRandomAccessStream (NOT created by Titania) to test StreamOverRas adapter */
typedef struct GuestRas GuestRas;
typedef struct {
    const IAsyncOpProgVtbl_t *vtbl;
    const IAsyncInfoVtbl_t *ai_vtbl;
    LONG refs;
    void *res_buf;
} GuestReadOp;

static HRESULT WINAPI gro_qi(void *s, REFIID r, void **p)
{
    GuestReadOp *o = (GuestReadOp *)s;
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *p = &o->vtbl; InterlockedIncrement(&o->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IAsyncInfo_t)) { *p = &o->ai_vtbl; InterlockedIncrement(&o->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gro_addref(void *s) { return (ULONG)InterlockedIncrement(&((GuestReadOp *)s)->refs); }
static ULONG WINAPI gro_release(void *s)
{
    GuestReadOp *o = (GuestReadOp *)s;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (!r) {
        if (o->res_buf) (*(const IBufVtbl_t **)o->res_buf)->Release(o->res_buf);
        HeapFree(GetProcessHeap(), 0, o);
    }
    return r;
}
static HRESULT WINAPI gro_iids(void *s, ULONG *c, GUID **i) { (void)s; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI gro_name(void *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI gro_trust(void *s, int *l) { (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI gro_pp(void *s, void *h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI gro_gp(void *s, void **h) { (void)s; *h = NULL; return S_OK; }
static HRESULT WINAPI gro_pc(void *s, void *h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI gro_gc(void *s, void **h) { (void)s; *h = NULL; return S_OK; }
static HRESULT WINAPI gro_res(void *s, void *out)
{
    GuestReadOp *o = (GuestReadOp *)s;
    void **pp = (void **)out;
    *pp = o->res_buf;
    if (o->res_buf) (*(const IBufVtbl_t **)o->res_buf)->AddRef(o->res_buf);
    return S_OK;
}
static GuestReadOp *gro_from_ai(void *p) { return (GuestReadOp *)((BYTE *)p - offsetof(GuestReadOp, ai_vtbl)); }
static HRESULT WINAPI gro_ai_qi(void *s, REFIID r, void **p) { return gro_qi(gro_from_ai(s), r, p); }
static ULONG WINAPI gro_ai_ar(void *s) { return gro_addref(gro_from_ai(s)); }
static ULONG WINAPI gro_ai_rl(void *s) { return gro_release(gro_from_ai(s)); }
static HRESULT WINAPI gro_ai_id(void *s, UINT32 *id) { (void)s; *id = 1; return S_OK; }
static HRESULT WINAPI gro_ai_st(void *s, int *st) { (void)s; *st = 1 /* Completed */; return S_OK; }
static HRESULT WINAPI gro_ai_ec(void *s, HRESULT *ec) { (void)s; *ec = S_OK; return S_OK; }
static HRESULT WINAPI gro_ai_can(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI gro_ai_cls(void *s) { (void)s; return S_OK; }
static const IAsyncOpProgVtbl_t g_gro_vtbl = { gro_qi, gro_addref, gro_release, gro_iids, gro_name, gro_trust, gro_pp, gro_gp, gro_pc, gro_gc, gro_res };
static const IAsyncInfoVtbl_t g_gro_ai_vtbl = { gro_ai_qi, gro_ai_ar, gro_ai_rl, gro_iids, gro_name, gro_trust, gro_ai_id, gro_ai_st, gro_ai_ec, gro_ai_can, gro_ai_cls };

struct GuestRas {
    const IRasVtbl_t *vtbl;
    const IInStrmVtbl_t *in_vtbl;
    LONG refs;
    BYTE data[16];
    UINT64 len, pos;
};

static HRESULT WINAPI gras_qi(void *s, REFIID r, void **p)
{
    GuestRas *g = (GuestRas *)s;
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRandomAccessStream_t)) { *p = &g->vtbl; InterlockedIncrement(&g->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IInputStream_t)) { *p = &g->in_vtbl; InterlockedIncrement(&g->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gras_ar(void *s) { return (ULONG)InterlockedIncrement(&((GuestRas *)s)->refs); }
static ULONG WINAPI gras_rl(void *s) { return (ULONG)InterlockedDecrement(&((GuestRas *)s)->refs); }
static HRESULT WINAPI gras_gsz(void *s, UINT64 *v) { *v = ((GuestRas *)s)->len; return S_OK; }
static HRESULT WINAPI gras_psz(void *s, UINT64 v) { (void)s; (void)v; return E_ACCESSDENIED; }
static HRESULT WINAPI gras_gia(void *s, UINT64 pos, void **out) { (void)s; (void)pos; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gras_goa(void *s, UINT64 pos, void **out) { (void)s; (void)pos; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gras_gpos(void *s, UINT64 *v) { *v = ((GuestRas *)s)->pos; return S_OK; }
static HRESULT WINAPI gras_seek(void *s, UINT64 v) { ((GuestRas *)s)->pos = v; return S_OK; }
static HRESULT WINAPI gras_clone(void *s, void **out) { (void)s; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gras_cr(void *s, BYTE *v) { (void)s; *v = 1; return S_OK; }
static HRESULT WINAPI gras_cw(void *s, BYTE *v) { (void)s; *v = 0; return S_OK; }

static GuestRas *gras_from_in(void *p) { return (GuestRas *)((BYTE *)p - offsetof(GuestRas, in_vtbl)); }
static HRESULT WINAPI gras_in_qi(void *s, REFIID r, void **p) { return gras_qi(gras_from_in(s), r, p); }
static ULONG WINAPI gras_in_ar(void *s) { return gras_ar(gras_from_in(s)); }
static ULONG WINAPI gras_in_rl(void *s) { return gras_rl(gras_from_in(s)); }
static HRESULT WINAPI gras_in_read(void *s, void *buf, UINT32 cnt, UINT32 opt, void **op_out)
{
    (void)opt;
    GuestRas *g = gras_from_in(s);
    const IBufVtbl_t *bv = *(const IBufVtbl_t **)buf;
    void *ba = NULL;
    BYTE *dst = NULL;
    bv->QueryInterface(buf, &IID_IBufferByteAccess_t, &ba);
    if (ba) {
        (*(const IBufAccessVtbl_t **)ba)->Buffer(ba, &dst);
        (*(const IBufAccessVtbl_t **)ba)->Release(ba);
    }
    UINT64 avail = g->pos < g->len ? g->len - g->pos : 0;
    UINT32 take = cnt < avail ? cnt : (UINT32)avail;
    if (take && dst) memcpy(dst, g->data + g->pos, take);
    g->pos += take;
    bv->put_Length(buf, take);
    GuestReadOp *op = (GuestReadOp *)HeapAlloc(GetProcessHeap(), 0, sizeof(GuestReadOp));
    op->vtbl = &g_gro_vtbl;
    op->ai_vtbl = &g_gro_ai_vtbl;
    op->refs = 1;
    op->res_buf = buf;
    bv->AddRef(buf);
    *op_out = &op->vtbl;
    return S_OK;
}
static const IRasVtbl_t g_gras_vtbl = { gras_qi, gras_ar, gras_rl, gro_iids, gro_name, gro_trust, gras_gsz, gras_psz, gras_gia, gras_goa, gras_gpos, gras_seek, gras_clone, gras_cr, gras_cw };
static const IInStrmVtbl_t g_gras_in_vtbl = { gras_in_qi, gras_in_ar, gras_in_rl, gro_iids, gro_name, gro_trust, gras_in_read };

/* H4: Verify MTA COM initialization on SHCreateThreadWithHandle(..., CTF_COINIT_MTA) */
static DWORD WINAPI mta_check_proc(void *p)
{
    HRESULT *out_hr = (HRESULT *)p;
    /* Calling CoInitializeEx(COINIT_APARTMENTTHREADED) on an already-MTA thread returns RPC_E_CHANGED_MODE */
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) CoUninitialize();
    *out_hr = hr;
    return 0;
}

static void test_review_regressions(void)
{
    HMODULE shl = LoadLibraryW(L"shlwapi.dll");
    HMODULE shc = LoadLibraryW(L"shcore.dll");
    HMODULE u   = LoadLibraryW(L"url.dll");
    CHECK(shl && shc && u, "LoadLibrary shlwapi/shcore/url");
    if (!shl || !shc || !u) return;

    /* H1: MLClearMLHInstance with high >4GiB HMODULE on x64 */
    typedef BOOL  (WINAPI *pMLIs)(HMODULE);
    typedef DWORD (WINAPI *pMLSet)(HMODULE, HANDLE);
    typedef DWORD (WINAPI *pMLClr)(HMODULE);
    pMLIs  fnMLIs  = (pMLIs)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)429);
    pMLSet fnMLSet = (pMLSet)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)430);
    pMLClr fnMLClr = (pMLClr)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)431);
    if (fnMLIs && fnMLSet && fnMLClr) {
        HMODULE hi_mod = (HMODULE)(uintptr_t)(sizeof(void *) == 8 ? 0x123456789000ULL : 0x12340000U);
        CHECK(fnMLSet(hi_mod, NULL) == S_OK, "H1 MLSetMLHInstance");
        CHECK(fnMLIs(hi_mod) == TRUE, "H1 MLIsMLHInstance TRUE");
        fnMLClr(hi_mod);
        CHECK(fnMLIs(hi_mod) == FALSE, "H1 MLClearMLHInstance cleared full-width HMODULE");
    }

    /* H2: CreateAllAccessSecurityAttributes on exact-size SECURITY_DESCRIPTOR at end of page before guard */
    typedef LPSECURITY_ATTRIBUTES (WINAPI *pCreateAASA)(LPSECURITY_ATTRIBUTES, PSECURITY_DESCRIPTOR, DWORD);
    pCreateAASA fnAASA = (pCreateAASA)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)356);
    if (fnAASA) {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc");
        if (pages) {
            DWORD old_p = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_p);
            void *sd_edge = pages + 4096 - sizeof(SECURITY_DESCRIPTOR);
            SECURITY_ATTRIBUTES sa = {0};
            LPSECURITY_ATTRIBUTES res = fnAASA(&sa, sd_edge, 0);
            CHECK(res == &sa && sa.lpSecurityDescriptor == sd_edge,
                  "H2 CreateAllAccessSecurityAttributes at page edge (sizeof SD=%u)", (unsigned)sizeof(SECURITY_DESCRIPTOR));
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* H3 + M4 + M5: Registry-backed PropertyBag with VT_BOOL, negative VT_I4, VT_I8, REG_EXPAND_SZ, E_NOINTERFACE */
    typedef HRESULT (WINAPI *pSHGetVSPB)(LPCVOID, LPCWSTR, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pSHRegPB)(HKEY, LPCWSTR, DWORD, REFIID, void **);
    pSHGetVSPB fnVspb  = (pSHGetVSPB)GetProcAddress(shl, "SHGetViewStatePropertyBag");
    pSHRegPB   fnRegPb = (pSHRegPB)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)471);
    if (fnVspb && fnRegPb) {
        /* M4: unsupported IID returns E_NOINTERFACE without creating key or falling back */
        void *bad_iface = (void *)0x1;
        CHECK(fnVspb(NULL, L"ShouldNotCreate443", SHGVSPB_FOLDER, &IID_IDispatch, &bad_iface) == E_NOINTERFACE && bad_iface == NULL,
              "M4 SHGetViewStatePropertyBag E_NOINTERFACE");

        IPropertyBag *rbag = NULL;
        HRESULT hr = fnRegPb(HKEY_CURRENT_USER, L"Software\\TitaniaTest443\\PB", STGM_READWRITE | STGM_CREATE, &IID_IPropertyBag, (void **)&rbag);
        CHECK(hr == S_OK && rbag != NULL, "H3 SHCreatePropertyBagOnRegKey hr=0x%lx", (unsigned long)hr);
        if (rbag) {
            VARIANT wv, rv;
            /* VT_BOOL VARIANT_TRUE (-1) */
            VariantInit(&wv); VariantInit(&rv);
            wv.vt = VT_BOOL; wv.boolVal = VARIANT_TRUE;
            CHECK(IPropertyBag_Write(rbag, L"Flag", &wv) == S_OK, "H3 Write VT_BOOL TRUE");
            rv.vt = VT_BOOL;
            CHECK(IPropertyBag_Read(rbag, L"Flag", &rv, NULL) == S_OK && rv.vt == VT_BOOL && rv.boolVal == VARIANT_TRUE,
                  "H3 Read VT_BOOL TRUE");
            /* Negative VT_I4 */
            VariantInit(&wv); VariantInit(&rv);
            wv.vt = VT_I4; wv.lVal = -42;
            CHECK(IPropertyBag_Write(rbag, L"Neg", &wv) == S_OK, "H3 Write negative VT_I4");
            rv.vt = VT_I4;
            CHECK(IPropertyBag_Read(rbag, L"Neg", &rv, NULL) == S_OK && rv.vt == VT_I4 && rv.lVal == -42,
                  "H3 Read negative VT_I4=%ld", rv.lVal);
            /* Negative VT_I8 */
            VariantInit(&wv); VariantInit(&rv);
            wv.vt = VT_I8; wv.llVal = -10000000000LL;
            CHECK(IPropertyBag_Write(rbag, L"Neg64", &wv) == S_OK, "H3 Write negative VT_I8");
            rv.vt = VT_I8;
            CHECK(IPropertyBag_Read(rbag, L"Neg64", &rv, NULL) == S_OK && rv.vt == VT_I8 && rv.llVal == -10000000000LL,
                  "H3 Read negative VT_I8");
            IPropertyBag_Release(rbag);

            /* M5 + H7: REG_EXPAND_SZ & non-NUL-terminated REG_SZ in SHLoadRegUIStringW + PropertyBag */
            HKEY hk = NULL;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest443\\PB", 0, KEY_READ | KEY_WRITE, &hk) == ERROR_SUCCESS) {
                const WCHAR exp_val[] = L"%SystemRoot%\\Web";
                RegSetValueExW(hk, L"Exp", 0, REG_EXPAND_SZ, (const BYTE *)exp_val, sizeof(exp_val));
                const WCHAR nonul[4] = { L'T', L'e', L's', L't' }; /* intentionally no trailing NUL */
                RegSetValueExW(hk, L"NoNul", 0, REG_SZ, (const BYTE *)nonul, sizeof(nonul));

                typedef HRESULT (WINAPI *pLoadRegUI)(HKEY, LPCWSTR, LPWSTR, DWORD);
                pLoadRegUI fnLoadUI = (pLoadRegUI)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)439);
                if (fnLoadUI) {
                    WCHAR out[128];
                    wmemset(out, L'X', 128);
                    CHECK(fnLoadUI(hk, L"NoNul", out, 128) == S_OK && wcscmp(out, L"Test") == 0,
                          "H7 SHLoadRegUIStringW non-NUL REG_SZ got=%ls", out);
                    memset(out, 0, sizeof(out));
                    CHECK(fnLoadUI(hk, L"Exp", out, 128) == S_OK && wcschr(out, L'%') == NULL && wcsstr(out, L"\\Web") != NULL,
                          "M5 SHLoadRegUIStringW expanded=%ls", out);
                }
                IPropertyBag *rbag2 = NULL;
                if (fnRegPb(hk, NULL, STGM_READ, &IID_IPropertyBag, (void **)&rbag2) == S_OK && rbag2) {
                    VARIANT rv2;
                    VariantInit(&rv2);
                    rv2.vt = VT_BSTR;
                    CHECK(IPropertyBag_Read(rbag2, L"Exp", &rv2, NULL) == S_OK && rv2.bstrVal && wcschr(rv2.bstrVal, L'%') == NULL,
                          "M5 PropertyBag expanded REG_EXPAND_SZ");
                    VariantClear(&rv2);
                    IPropertyBag_Release(rbag2);
                }
                RegCloseKey(hk);
            }
            SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest443");
        }
    }

    /* H8 + L2: SHGetWebFolderFilePathA huge len + MLBuildResURLA/W dest_len==0 consistency */
    typedef HRESULT (WINAPI *pWebA)(LPCSTR, LPSTR, DWORD);
    typedef HRESULT (WINAPI *pMLBuildA)(LPCSTR, HMODULE, DWORD, LPCSTR, LPSTR, DWORD);
    typedef HRESULT (WINAPI *pMLBuildW)(LPCWSTR, HMODULE, DWORD, LPCWSTR, LPWSTR, DWORD);
    pWebA fnWebA = (pWebA)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)440);
    pMLBuildA fnMLB_A = (pMLBuildA)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)405);
    pMLBuildW fnMLB_W = (pMLBuildW)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)406);
    if (fnWebA) {
        char *big = (char *)VirtualAlloc(NULL, 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (big) {
            CHECK(fnWebA("folder.htt", big, 1024 * 1024) == S_OK && strstr(big, "\\Web\\folder.htt") != NULL,
                  "H8 SHGetWebFolderFilePathA huge len");
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }
    if (fnMLB_A && fnMLB_W) {
        char ba[4] = {0}; WCHAR bw[4] = {0};
        CHECK(fnMLB_A("kernel32.dll", GetModuleHandleW(NULL), 0, "1", ba, 0) == E_FAIL, "L2 MLBuildResURLA dest_len=0");
        CHECK(fnMLB_W(L"kernel32.dll", GetModuleHandleW(NULL), 0, L"1", bw, 0) == E_FAIL, "L2 MLBuildResURLW dest_len=0");
    }

    /* M1: SHRegisterValidateTemplate with dwFlags == 0 must NOT register into TemplateRegistry */
    typedef HRESULT (WINAPI *pSHRegValTmpl)(LPCWSTR, DWORD);
    pSHRegValTmpl fnTmpl = (pSHRegValTmpl)GetProcAddress(shl, "SHRegisterValidateTemplate");
    if (fnTmpl) {
        WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"m1t", 0, tmp_file);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "unregistered-m1-template", 24, &wr, NULL);
            CloseHandle(hf);
            CHECK(fnTmpl(tmp_file, 0) == S_FALSE, "M1 dwFlags=0 returns S_FALSE");
            CHECK(fnTmpl(tmp_file, 2 /* SHRVT_VALIDATE */) == S_FALSE, "M1 dwFlags=0 did not write registry");
            DeleteFileW(tmp_file);
        }
    }

    /* L1: SHCreateStreamWrapper::Clone shares underlying byte store */
    typedef HRESULT (WINAPI *pSHCreateStreamWrapper)(BYTE *, DWORD, DWORD, IStream **);
    pSHCreateStreamWrapper fnWrap = (pSHCreateStreamWrapper)GetProcAddress(shl, "SHCreateStreamWrapper");
    if (fnWrap) {
        IStream *s1 = NULL, *s2 = NULL;
        BYTE init[] = "ABCD";
        if (fnWrap(init, 4, 0, &s1) == S_OK && s1) {
            if (IStream_Clone(s1, &s2) == S_OK && s2) {
                ULONG wr = 0, rd = 0;
                BYTE ch = 'Z', got = 0;
                IStream_Write(s2, &ch, 1, &wr);
                IStream_Read(s1, &got, 1, &rd);
                CHECK(rd == 1 && got == 'Z', "L1 Clone shares backing buffer got=%c", got);
                IStream_Release(s2);
            }
            IStream_Release(s1);
        }
    }

    /* H4: SHCreateThreadWithHandle CTF_COINIT_MTA (0x1000) initializes MTA COM */
    typedef BOOL (WINAPI *pThreadH)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
    pThreadH fnThH = (pThreadH)GetProcAddress(shc, "SHCreateThreadWithHandle");
    if (fnThH) {
        HRESULT mta_hr = S_OK;
        HANDLE th = NULL;
        CHECK(fnThH(mta_check_proc, &mta_hr, 0x1000 /* CTF_COINIT_MTA */, NULL, &th) == TRUE && th != NULL, "H4 CTF_COINIT_MTA");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(mta_hr == RPC_E_CHANGED_MODE, "H4 worker thread must be MTA (hr=0x%lx)", (unsigned long)mta_hr);
    }

    /* H5 + H6 + M2 + M3: WinRT async self-release + Close, GetInputStreamAt cursor isolation,
     * read-only enforcement + INT64_MAX seek + count>cap E_INVALIDARG, external guest RAS adapter */
    typedef HRESULT (WINAPI *pCreateRas)(IStream *, int, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateRasFile)(LPCWSTR, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateStmOverRas)(IUnknown *, REFIID, void **);
    pCreateRas fnCreateRas = (pCreateRas)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    pCreateRasFile fnCreateRasFile = (pCreateRasFile)GetProcAddress(shc, "CreateRandomAccessStreamOnFile");
    pCreateStmOverRas fnStmOverRas = (pCreateStmOverRas)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    if (fnCreateRas && fnCreateRasFile && fnStmOverRas) {
        IStream *mem = SHCreateMemStream((const BYTE *)"0123456789", 10);
        void *ras = NULL;
        if (mem && fnCreateRas(mem, 0, &IID_IRandomAccessStream_t, &ras) == S_OK && ras) {
            const IRasVtbl_t *rv = *(const IRasVtbl_t **)ras;
            /* M2: Seek > INT64_MAX returns E_INVALIDARG */
            CHECK(rv->Seek(ras, (UINT64)-1) == E_INVALIDARG, "M2 Seek > INT64_MAX");
            CHECK(rv->Seek(ras, 5) == S_OK, "Seek to 5");
            /* H6: GetInputStreamAt(0) + ReadAsync must NOT clobber parent Position (5) */
            void *inp0 = NULL;
            CHECK(rv->GetInputStreamAt(ras, 0, &inp0) == S_OK && inp0 != NULL, "H6 GetInputStreamAt(0)");
            if (inp0) {
                const IInStrmVtbl_t *iv = *(const IInStrmVtbl_t **)inp0;
                TestBuf tb = { &g_tb_vtbl, &g_tba_vtbl, 1, 4, 0, {0} };
                void *op = NULL;
                /* M2: count > cap returns S_OK with an Error op whose GetResults is E_INVALIDARG
                   (Wine windows.storage storage.c:416; d12e8e08) */
                CHECK(iv->ReadAsync(inp0, &tb, 10, 0, &op) == S_OK && op != NULL, "M2 count > cap op");
                if (op) {
                    void *rb = NULL;
                    const IAsyncOpProgVtbl_t *ov = *(const IAsyncOpProgVtbl_t **)op;
                    CHECK(ov->GetResults(op, &rb) == E_INVALIDARG && rb == NULL, "M2 count > cap E_INVALIDARG");
                    ov->Release(op);
                    op = NULL;
                }
                /* H5: valid ReadAsync + self-releasing put_Completed handler */
                CHECK(iv->ReadAsync(inp0, &tb, 3, 0, &op) == S_OK && op != NULL, "H5/H6 ReadAsync(3)");
                if (op) {
                    const IAsyncOpProgVtbl_t *ov = *(const IAsyncOpProgVtbl_t **)op;
                    SelfReleasingHandler srh = { &g_srh_vtbl, 1, &op, 0, -1 };
                    CHECK(ov->put_Completed(op, &srh) == S_OK && srh.invoked == 1 && srh.got_status == 1 && op == NULL,
                          "H5 self-releasing put_Completed");
                }
                CHECK(tb.len == 3 && memcmp(tb.bytes, "012", 3) == 0, "H6 ReadAsync at 0");
                /* H5: test IAsyncInfo::Close() -> RO_E_CLOSED */
                void *op2 = NULL;
                if (iv->ReadAsync(inp0, &tb, 2, 0, &op2) == S_OK && op2) {
                    const IAsyncOpProgVtbl_t *ov2 = *(const IAsyncOpProgVtbl_t **)op2;
                    void *ai = NULL;
                    if (ov2->QueryInterface(op2, &IID_IAsyncInfo_t, &ai) == S_OK && ai) {
                        const IAsyncInfoVtbl_t *aiv = *(const IAsyncInfoVtbl_t **)ai;
                        CHECK(aiv->Close(ai) == S_OK, "H5 IAsyncInfo::Close");
                        int st = 0;
                        CHECK(aiv->get_Status(ai, &st) == (HRESULT)0x80000013, "H5 closed get_Status RO_E_CLOSED");
                        aiv->Release(ai);
                    }
                    void *rb = NULL;
                    CHECK(ov2->GetResults(op2, &rb) == (HRESULT)0x80000013, "H5 closed GetResults RO_E_CLOSED");
                    ov2->Release(op2);
                }
                iv->Release(inp0);
            }
            UINT64 pos_after = 99;
            CHECK(rv->get_Position(ras, &pos_after) == S_OK && pos_after == 5,
                  "H6 parent Position preserved=%llu", (unsigned long long)pos_after);
            rv->Release(ras);
        }
        if (mem) IStream_Release(mem);

        /* M2: Read-only CreateRandomAccessStreamOnFile rejects writes with E_ACCESSDENIED */
        WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"m2r", 0, tmp_file);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "RODATA", 6, &wr, NULL); CloseHandle(hf); }
        void *ro_ras = NULL;
        if (fnCreateRasFile(tmp_file, 0 /* Read */, &IID_IRandomAccessStream_t, &ro_ras) == S_OK && ro_ras) {
            const IRasVtbl_t *rv = *(const IRasVtbl_t **)ro_ras;
            BYTE cw = 1;
            CHECK(rv->get_CanWrite(ro_ras, &cw) == S_OK && cw == 0, "M2 RO CanWrite=0");
            CHECK(rv->put_Size(ro_ras, 10) == E_ACCESSDENIED, "M2 RO put_Size E_ACCESSDENIED");
            void *outp = NULL;
            CHECK(rv->GetOutputStreamAt(ro_ras, 0, &outp) == E_ACCESSDENIED, "M2 RO GetOutputStreamAt E_ACCESSDENIED");
            rv->Release(ro_ras);
        }
        DeleteFileW(tmp_file);

        /* M3: External guest IRandomAccessStream wrapped via CreateStreamOverRandomAccessStream */
        GuestRas gras = { &g_gras_vtbl, &g_gras_in_vtbl, 1, "GuestRAS!", 9, 0 };
        IStream *wrapped = NULL;
        HRESULT hr = fnStmOverRas((IUnknown *)&gras.vtbl, &IID_IStream, (void **)&wrapped);
        CHECK(hr == S_OK && wrapped != NULL, "M3 StreamOverRas on guest RAS hr=0x%lx", (unsigned long)hr);
        if (wrapped) {
            STATSTG st = {0};
            CHECK(IStream_Stat(wrapped, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 9, "M3 Stat");
            char rbuf[16] = {0};
            ULONG got = 0;
            CHECK(IStream_Read(wrapped, rbuf, 9, &got) == S_OK && got == 9 && memcmp(rbuf, "GuestRAS!", 9) == 0,
                  "M3 Read=%s", rbuf);
            IStream_Release(wrapped);
        }
    }

    /* M6: IStream_Copy fallback when source IStream::CopyTo returns E_NOTIMPL */
    typedef HRESULT (WINAPI *pCopy)(IStream *, IStream *, DWORD);
    pCopy fnCopy = (pCopy)GetProcAddress(shc, "IStream_Copy");
    if (fnCopy) {
        NoCopyToStream src = { { &g_nct_vtbl }, 1, "FallbackCopy", 12, 0 };
        IStream *dst = SHCreateMemStream(NULL, 0);
        if (dst) {
            CHECK(fnCopy(&src.iface, dst, 12) == S_OK, "M6 IStream_Copy exact fallback on E_NOTIMPL");
            src.pos = 0;
            CHECK(fnCopy(&src.iface, dst, 64) == E_FAIL, "M6 IStream_Copy short fallback -> E_FAIL");
            LARGE_INTEGER z = {{0, 0}};
            IStream_Seek(dst, z, STREAM_SEEK_SET, NULL);
            char buf[16] = {0};
            ULONG got = 0;
            IStream_Read(dst, buf, 12, &got);
            CHECK(got == 12 && memcmp(buf, "FallbackCopy", 12) == 0, "M6 copied=%s", buf);
            IStream_Release(dst);
        }
    }

    /* L5: TranslateURLA with near-4096 char URL */
    typedef HRESULT (WINAPI *pTA)(LPCSTR, DWORD, LPSTR *);
    pTA fnTA = (pTA)GetProcAddress(u, "TranslateURLA");
    if (fnTA) {
        char long_url[4096];
        memcpy(long_url, "www.example.com/", 16);
        memset(long_url + 16, 'a', 4060);
        long_url[4076] = '\0';
        LPSTR out = NULL;
        HRESULT hr = fnTA(long_url, TRANSLATEURL_FL_GUESS_PROTOCOL, &out);
        CHECK(hr == S_OK && out != NULL && strncmp(out, "http://www.example.com/", 23) == 0 && strlen(out) == 4076 + 7,
              "L5 TranslateURLA near-4096 hr=0x%lx len=%u", (unsigned long)hr, out ? (unsigned)strlen(out) : 0u);
        if (out) LocalFree(out);
    }

    FreeLibrary(u);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_shlwapi();
    test_shcore();
    test_url_dll();
    test_review_regressions();
    CoUninitialize();
    if (fails) {
        printf("P3_SHELL_443 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P3_SHELL_443 OK\n");
    return 0;
}
