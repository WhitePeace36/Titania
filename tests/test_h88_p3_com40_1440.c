/* Regression test for Bug Hunt 88 P3 COM40 (H84-AV-12 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero COM/CoTaskMem/BSTR/HSTRING refcount leaks,
 * guest input reads, artificial-cap removal, happy-path round-trips, and
 * x64 XMM6-15 preservation across:
 *   1. src/shdocvw.cpp
 *   2. src/combase_winrt_co_ext.cpp
 *   3. src/combase_internal_ext.cpp
 *   4. src/comsvcs.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory"
    );
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_BEGIN() xmm128_t xmm_saved_[10]; load_xmm_canary(xmm_saved_)
#define XMM_END(lbl) CHECK(check_xmm_canary(xmm_saved_), "XMM6-15 clobbered in %s", lbl)
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(lbl) do { (void)(lbl); } while (0)
#endif

static void *g_ro;
static void *g_na;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- Shared dummy guest COM object ---- */
typedef struct DummyObj {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
} DummyObj;

static HRESULT WINAPI dummy_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    DummyObj *o = (DummyObj *)iface;
    o->qi_calls++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *iface)
{
    return (ULONG)InterlockedIncrement(&((DummyObj *)iface)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *iface)
{
    return (ULONG)InterlockedDecrement(&((DummyObj *)iface)->refs);
}
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static HRESULT WINAPI sfalse_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    DummyObj *o = (DummyObj *)iface;
    (void)riid;
    o->qi_calls++;
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&o->refs);
    *ppv = iface;
    return S_FALSE;
}
static const IUnknownVtbl g_sfalse_vtbl = { sfalse_qi, dummy_addref, dummy_release };

typedef HRESULT (WINAPI *push_sd_thr_t)(IUnknown *);
struct SdThrArg { push_sd_thr_t pPush; IUnknown *unk; HRESULT hr; };
static DWORD WINAPI sd_exit_thread_proc(LPVOID arg)
{
    struct SdThrArg *a = (struct SdThrArg *)arg;
    a->hr = a->pPush(a->unk);
    return 0;
}

/* ============================================================================
 * 1. shdocvw.cpp
 * ============================================================================ */
static const GUID CLSID_InternetShortcut_T = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };
static const GUID CLSID_CUrlHistory_T      = { 0x3c374a40, 0xbae4, 0x11cf, { 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee } };
static const GUID CLSID_FolderShortcut_T   = { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
static const GUID IID_IUniformResourceLocatorW_T = { 0xcabb0da0, 0xda57, 0x11cf, { 0x99, 0x74, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x62 } };
static const GUID IID_IUniformResourceLocatorA_T = { 0xfbf23b80, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };
static const GUID IID_IPropertySetStorage_T = { 0x0000013a, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IShellLinkW_T         = { 0x000214f9, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IShellLinkA_T         = { 0x000214ee, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IQueryInfo_T          = { 0x00021500, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID FMTID_Intshcut_T          = { 0x000214a0, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IUrlHistoryStg2_T     = { 0xafa0dc11, 0xc313, 0x11d0, { 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38 } };
static const GUID IID_IPersistFolder3_T     = { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87, 0xa5, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xcf } };

typedef struct IURLW_T IURLW_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IURLW_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IURLW_T *);
    ULONG   (WINAPI *Release)(IURLW_T *);
    HRESULT (WINAPI *SetURL)(IURLW_T *, LPCWSTR, DWORD);
    HRESULT (WINAPI *GetURL)(IURLW_T *, LPWSTR *);
    HRESULT (WINAPI *InvokeCommand)(IURLW_T *, void *);
} IURLW_Vtbl;
struct IURLW_T { const IURLW_Vtbl *lpVtbl; };

typedef struct IURLA_T IURLA_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IURLA_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IURLA_T *);
    ULONG   (WINAPI *Release)(IURLA_T *);
    HRESULT (WINAPI *SetURL)(IURLA_T *, LPCSTR, DWORD);
    HRESULT (WINAPI *GetURL)(IURLA_T *, LPSTR *);
    HRESULT (WINAPI *InvokeCommand)(IURLA_T *, void *);
} IURLA_Vtbl;
struct IURLA_T { const IURLA_Vtbl *lpVtbl; };

typedef struct IShellLinkW_T IShellLinkW_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IShellLinkW_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IShellLinkW_T *);
    ULONG   (WINAPI *Release)(IShellLinkW_T *);
    HRESULT (WINAPI *GetPath)(IShellLinkW_T *, LPWSTR, int, void *, DWORD);
    HRESULT (WINAPI *GetIDList)(IShellLinkW_T *, void **);
    HRESULT (WINAPI *SetIDList)(IShellLinkW_T *, const void *);
    HRESULT (WINAPI *GetDescription)(IShellLinkW_T *, LPWSTR, int);
    HRESULT (WINAPI *SetDescription)(IShellLinkW_T *, LPCWSTR);
    HRESULT (WINAPI *GetWorkingDirectory)(IShellLinkW_T *, LPWSTR, int);
    HRESULT (WINAPI *SetWorkingDirectory)(IShellLinkW_T *, LPCWSTR);
    HRESULT (WINAPI *GetArguments)(IShellLinkW_T *, LPWSTR, int);
    HRESULT (WINAPI *SetArguments)(IShellLinkW_T *, LPCWSTR);
    HRESULT (WINAPI *GetHotkey)(IShellLinkW_T *, WORD *);
    HRESULT (WINAPI *SetHotkey)(IShellLinkW_T *, WORD);
    HRESULT (WINAPI *GetShowCmd)(IShellLinkW_T *, int *);
    HRESULT (WINAPI *SetShowCmd)(IShellLinkW_T *, int);
    HRESULT (WINAPI *GetIconLocation)(IShellLinkW_T *, LPWSTR, int, int *);
    HRESULT (WINAPI *SetIconLocation)(IShellLinkW_T *, LPCWSTR, int);
    HRESULT (WINAPI *SetRelativePath)(IShellLinkW_T *, LPCWSTR, DWORD);
    HRESULT (WINAPI *Resolve)(IShellLinkW_T *, HWND, DWORD);
    HRESULT (WINAPI *SetPath)(IShellLinkW_T *, LPCWSTR);
} IShellLinkW_Vtbl;
struct IShellLinkW_T { const IShellLinkW_Vtbl *lpVtbl; };

typedef struct IQueryInfo_T IQueryInfo_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IQueryInfo_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IQueryInfo_T *);
    ULONG   (WINAPI *Release)(IQueryInfo_T *);
    HRESULT (WINAPI *GetInfoTip)(IQueryInfo_T *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetInfoFlags)(IQueryInfo_T *, DWORD *);
} IQueryInfo_Vtbl;
struct IQueryInfo_T { const IQueryInfo_Vtbl *lpVtbl; };

typedef struct IUrlHist2_T IUrlHist2_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUrlHist2_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUrlHist2_T *);
    ULONG   (WINAPI *Release)(IUrlHist2_T *);
    HRESULT (WINAPI *AddUrl)(IUrlHist2_T *, LPCWSTR, LPCWSTR, DWORD);
    HRESULT (WINAPI *DeleteUrl)(IUrlHist2_T *, LPCWSTR, DWORD);
    HRESULT (WINAPI *QueryUrl)(IUrlHist2_T *, LPCWSTR, DWORD, void *);
    HRESULT (WINAPI *BindToObject)(IUrlHist2_T *, LPCWSTR, REFIID, void **);
    HRESULT (WINAPI *EnumUrls)(IUrlHist2_T *, void **);
    HRESULT (WINAPI *AddUrlAndNotify)(IUrlHist2_T *, LPCWSTR, LPCWSTR, DWORD, BOOL, void *, IUnknown *);
    HRESULT (WINAPI *ClearHistory)(IUrlHist2_T *);
} IUrlHist2_Vtbl;
struct IUrlHist2_T { const IUrlHist2_Vtbl *lpVtbl; };

typedef struct IEnumSTATURL_T IEnumSTATURL_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumSTATURL_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumSTATURL_T *);
    ULONG   (WINAPI *Release)(IEnumSTATURL_T *);
    HRESULT (WINAPI *Next)(IEnumSTATURL_T *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumSTATURL_T *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumSTATURL_T *);
    HRESULT (WINAPI *Clone)(IEnumSTATURL_T *, IEnumSTATURL_T **);
    HRESULT (WINAPI *SetFilter)(IEnumSTATURL_T *, LPCWSTR, DWORD);
} IEnumSTATURL_Vtbl;
struct IEnumSTATURL_T { const IEnumSTATURL_Vtbl *lpVtbl; };

typedef struct IPersistFolder3_T IPersistFolder3_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPersistFolder3_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPersistFolder3_T *);
    ULONG   (WINAPI *Release)(IPersistFolder3_T *);
    HRESULT (WINAPI *GetClassID)(IPersistFolder3_T *, GUID *);
    HRESULT (WINAPI *Initialize)(IPersistFolder3_T *, const void *);
    HRESULT (WINAPI *GetCurFolder)(IPersistFolder3_T *, void **);
    HRESULT (WINAPI *InitializeEx)(IPersistFolder3_T *, void *, const void *, const void *);
    HRESULT (WINAPI *GetFolderTargetInfo)(IPersistFolder3_T *, void *);
} IPersistFolder3_Vtbl;
struct IPersistFolder3_T { const IPersistFolder3_Vtbl *lpVtbl; };

typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; } DLLVER_T;

static void test_shdocvw(void)
{
    IURLW_T *urlw = NULL;
    CHECK(CoCreateInstance(&CLSID_InternetShortcut_T, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IUniformResourceLocatorW_T, (void **)&urlw) == S_OK && urlw != NULL,
          "InternetShortcut CoCreateInstance");
    if (urlw) {
        ULONG r0 = get_refcount((IUnknown *)urlw);
        void *sentinel = (void *)(uintptr_t)0xdeadbeef;
        XMM_BEGIN();
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IUnknown, (void **)g_ro) == E_POINTER, "IS QI RO");
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IUnknown, (void **)g_na) == E_POINTER, "IS QI NA");
        CHECK(urlw->lpVtbl->QueryInterface(urlw, (const GUID *)g_na, &sentinel) == E_POINTER && sentinel == NULL, "IS QI bad iid clears out");
        XMM_END("InternetShortcut::QueryInterface");
        CHECK(get_refcount((IUnknown *)urlw) == r0, "IS QI zero ref leak");

        CHECK(urlw->lpVtbl->SetURL(urlw, L"https://example.com/path", 0) == S_OK, "IS SetURL");
        CHECK(urlw->lpVtbl->GetURL(urlw, (LPWSTR *)g_ro) == E_INVALIDARG, "IS GetURLW RO");
        CHECK(urlw->lpVtbl->GetURL(urlw, (LPWSTR *)g_na) == E_INVALIDARG, "IS GetURLW NA");
        LPWSTR gotw = NULL;
        CHECK(urlw->lpVtbl->GetURL(urlw, &gotw) == S_OK && gotw && wcscmp(gotw, L"https://example.com/path") == 0, "IS GetURLW ok");
        if (gotw) CoTaskMemFree(gotw);

        IURLA_T *urla = NULL;
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IUniformResourceLocatorA_T, (void **)&urla) == S_OK && urla, "IS QI URLA");
        if (urla) {
            CHECK(urla->lpVtbl->GetURL(urla, (LPSTR *)g_ro) == E_INVALIDARG, "IS GetURLA RO");
            LPSTR gota = NULL;
            CHECK(urla->lpVtbl->GetURL(urla, &gota) == S_OK && gota && strcmp(gota, "https://example.com/path") == 0, "IS GetURLA ok");
            if (gota) CoTaskMemFree(gota);
            urla->lpVtbl->Release(urla);
        }

        /* IShellLinkW: 0-spill GetHotkey/GetShowCmd + multi-out GetIconLocation non-clobber */
        IShellLinkW_T *slw = NULL;
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IShellLinkW_T, (void **)&slw) == S_OK && slw, "IS QI SLW");
        if (slw) {
            CHECK(slw->lpVtbl->SetHotkey(slw, 0x1234) == S_OK, "SLW SetHotkey");
            CHECK(slw->lpVtbl->SetShowCmd(slw, 3) == S_OK, "SLW SetShowCmd");
            CHECK(slw->lpVtbl->SetIconLocation(slw, L"C:\\icon.ico", 7) == S_OK, "SLW SetIconLocation");
            CHECK(slw->lpVtbl->SetIconLocation(slw, (LPCWSTR)g_na, 1) == E_INVALIDARG, "SLW SetIconLocation NA");
            CHECK(slw->lpVtbl->SetRelativePath(slw, (LPCWSTR)g_na, 0) == E_INVALIDARG, "SLW SetRelativePath NA");
            WORD hk = 0; int sc = 0;
            XMM_BEGIN();
            CHECK(slw->lpVtbl->GetHotkey(slw, (WORD *)g_ro) == E_POINTER, "SLW GetHotkey RO");
            CHECK(slw->lpVtbl->GetHotkey(slw, &hk) == S_OK && hk == 0x1234, "SLW GetHotkey ok");
            CHECK(slw->lpVtbl->GetShowCmd(slw, (int *)g_ro) == E_POINTER, "SLW GetShowCmd RO");
            CHECK(slw->lpVtbl->GetShowCmd(slw, &sc) == S_OK && sc == 3, "SLW GetShowCmd ok");
            XMM_END("IShellLinkW GetHotkey/GetShowCmd");
            /* Multi-out non-clobber: bad pszIconPath must NOT clobber *piIcon */
            int icon_idx = 0x55AA;
            CHECK(slw->lpVtbl->GetIconLocation(slw, (LPWSTR)g_ro, 16, &icon_idx) == E_INVALIDARG && icon_idx == 0x55AA,
                  "SLW GetIconLocation RO path preserves *piIcon");
            WCHAR ibuf[32] = {0};
            CHECK(slw->lpVtbl->GetIconLocation(slw, ibuf, 32, &icon_idx) == S_OK && icon_idx == 7 && wcscmp(ibuf, L"C:\\icon.ico") == 0,
                  "SLW GetIconLocation ok");
            slw->lpVtbl->Release(slw);
        }

        /* IQueryInfo fault safety */
        IQueryInfo_T *qi = NULL;
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IQueryInfo_T, (void **)&qi) == S_OK && qi, "IS QI IQueryInfo");
        if (qi) {
            DWORD fl = 99;
            CHECK(qi->lpVtbl->GetInfoFlags(qi, (DWORD *)g_ro) == E_POINTER, "IQueryInfo GetInfoFlags RO");
            CHECK(qi->lpVtbl->GetInfoFlags(qi, &fl) == S_OK && fl == 0, "IQueryInfo GetInfoFlags ok");
            CHECK(qi->lpVtbl->GetInfoTip(qi, 0, (WCHAR **)g_ro) == E_POINTER, "IQueryInfo GetInfoTip RO");
            WCHAR *tip = NULL;
            CHECK(qi->lpVtbl->GetInfoTip(qi, 0, &tip) == S_OK && tip && wcscmp(tip, L"https://example.com/path") == 0, "IQueryInfo GetInfoTip ok");
            if (tip) CoTaskMemFree(tip);
            qi->lpVtbl->Release(qi);
        }

        /* IPropertySetStorage / IPropertyStorage fault safety & non-clobber */
        IPropertySetStorage *pss = NULL;
        CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IPropertySetStorage_T, (void **)&pss) == S_OK && pss, "IS QI IPropertySetStorage");
        if (pss) {
            CHECK(IPropertySetStorage_Open(pss, &FMTID_Intshcut_T, STGM_READWRITE, (IPropertyStorage **)g_ro) == E_POINTER, "PSS Open RO");
            IPropertyStorage *ps = NULL;
            CHECK(IPropertySetStorage_Open(pss, &FMTID_Intshcut_T, STGM_READWRITE, &ps) == S_OK && ps, "PSS Open ok");
            if (ps) {
                PROPSPEC spec; spec.ulKind = PRSPEC_PROPID; spec.propid = 2; /* PID_IS_URL */
                CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, (PROPVARIANT *)g_ro) == E_INVALIDARG, "PS ReadMultiple RO");
                PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal &&
                      wcscmp(pv.pwszVal, L"https://example.com/path") == 0, "PS ReadMultiple ok");
                if (pv.vt == VT_LPWSTR && pv.pwszVal) CoTaskMemFree(pv.pwszVal);

                IEnumSTATPROPSTG *en = NULL;
                CHECK(IPropertyStorage_Enum(ps, (IEnumSTATPROPSTG **)g_ro) == E_POINTER, "PS Enum RO");
                CHECK(IPropertyStorage_Enum(ps, &en) == S_OK && en, "PS Enum ok");
                if (en) {
                    ULONG fetched = 0x7777;
                    CHECK(IEnumSTATPROPSTG_Next(en, 1, (STATPROPSTG *)g_ro, &fetched) == E_POINTER && fetched == 0x7777,
                          "PropStgEnum Next RO rgelt preserves *fetched");
                    STATPROPSTG stp; memset(&stp, 0, sizeof(stp));
                    CHECK(IEnumSTATPROPSTG_Next(en, 1, &stp, &fetched) == S_OK && fetched == 1, "PropStgEnum Next ok");
                    if (stp.lpwstrName) CoTaskMemFree(stp.lpwstrName);
                    IEnumSTATPROPSTG_Release(en);
                }
                IPropertyStorage_Release(ps);
            }
            IPropertySetStorage_Release(pss);
        }

        /* IPersistFile: artificial 1 MiB cap removed on Load() */
        WCHAR tmpdir[MAX_PATH], urlfile[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
            wsprintfW(urlfile, L"%scom40_big_%lu.url", tmpdir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(urlfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                const char *hdr = "[InternetShortcut]\r\n; ";
                DWORD wr = 0;
                WriteFile(hf, hdr, (DWORD)strlen(hdr), &wr, NULL);
                char pad[4096];
                memset(pad, 'A', sizeof(pad));
                for (int k = 0; k < 280; k++) /* > 1.1 MiB comment before URL= line */
                    WriteFile(hf, pad, sizeof(pad), &wr, NULL);
                const char *tail = "\r\nURL=https://over1mb.example/ok\r\n";
                WriteFile(hf, tail, (DWORD)strlen(tail), &wr, NULL);
                CloseHandle(hf);

                IURLW_T *url2 = NULL;
                if (CoCreateInstance(&CLSID_InternetShortcut_T, NULL, CLSCTX_INPROC_SERVER,
                                     &IID_IUniformResourceLocatorW_T, (void **)&url2) == S_OK && url2) {
                    IPersistFile *pf = NULL;
                    if (url2->lpVtbl->QueryInterface(url2, &IID_IPersistFile, (void **)&pf) == S_OK && pf) {
                        CHECK(IPersistFile_GetClassID(pf, (CLSID *)g_ro) == E_INVALIDARG, "PF GetClassID RO");
                        CHECK(IPersistFile_GetCurFile(pf, (LPOLESTR *)g_ro) == E_INVALIDARG, "PF GetCurFile RO");
                        CHECK(IPersistFile_Load(pf, urlfile, 0) == S_OK, "PF Load >1MiB .url succeeds (no 1MiB cap)");
                        LPWSTR loaded_u = NULL;
                        CHECK(url2->lpVtbl->GetURL(url2, &loaded_u) == S_OK && loaded_u &&
                              wcscmp(loaded_u, L"https://over1mb.example/ok") == 0, "PF Load >1MiB URL intact");
                        if (loaded_u) CoTaskMemFree(loaded_u);
                        IPersistFile_Release(pf);
                    }
                    url2->lpVtbl->Release(url2);
                }
                DeleteFileW(urlfile);
            }
        }
        urlw->lpVtbl->Release(urlw);
    }

    /* CUrlHistory: QI bad ptr, AddUrlAndNotify(FALSE, bad), EnumUrls Next non-clobber */
    IUrlHist2_T *hist = NULL;
    if (CoCreateInstance(&CLSID_CUrlHistory_T, NULL, CLSCTX_INPROC_SERVER, &IID_IUrlHistoryStg2_T, (void **)&hist) == S_OK && hist) {
        ULONG r0 = get_refcount((IUnknown *)hist);
        void *s = (void *)(uintptr_t)0xdead;
        CHECK(hist->lpVtbl->QueryInterface(hist, &IID_IUrlHistoryStg2_T, (void **)g_ro) == E_POINTER, "UrlHist QI RO");
        CHECK(hist->lpVtbl->QueryInterface(hist, (const GUID *)g_na, &s) == E_INVALIDARG && s == NULL, "UrlHist QI bad iid");
        CHECK(get_refcount((IUnknown *)hist) == r0, "UrlHist QI zero ref leak");
        CHECK(hist->lpVtbl->AddUrlAndNotify(hist, (LPCWSTR)g_na, NULL, 0, FALSE, NULL, NULL) == E_INVALIDARG, "UrlHist AddUrlAndNotify FALSE bad url");
        CHECK(hist->lpVtbl->AddUrl(hist, L"https://hist.example/", L"HistTitle", 0) == S_OK, "UrlHist AddUrl");
        CHECK(hist->lpVtbl->QueryUrl(hist, L"https://hist.example/", 0, g_ro) == E_INVALIDARG, "UrlHist QueryUrl RO");
        /* QueryUrl & EnumUrls::Next zero padding bytes (zero host heap leak) and preserve rgelt on bad fetched */
        typedef struct {
            DWORD cbSize;
            LPWSTR pwcsUrl;
            LPWSTR pwcsTitle;
            FILETIME ftLastVisited;
            FILETIME ftLastUpdated;
            FILETIME ftExpires;
            DWORD dwFlags;
        } STATURL_T;
        STATURL_T qst;
        memset(&qst, 0xAA, sizeof(qst));
        CHECK(hist->lpVtbl->QueryUrl(hist, L"https://hist.example/", 0, &qst) == S_OK, "UrlHist QueryUrl ok");
        if (qst.pwcsUrl) CoTaskMemFree(qst.pwcsUrl);
        if (qst.pwcsTitle) CoTaskMemFree(qst.pwcsTitle);
#ifdef _WIN64
        {
            const unsigned char *b = (const unsigned char *)&qst;
            CHECK(b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                  b[52] == 0 && b[53] == 0 && b[54] == 0 && b[55] == 0,
                  "UrlHist QueryUrl zeroes x64 struct padding");
        }
#endif
        IEnumSTATURL_T *en = NULL;
        CHECK(hist->lpVtbl->EnumUrls(hist, (void **)g_ro) == E_POINTER, "UrlHist EnumUrls RO");
        CHECK(hist->lpVtbl->EnumUrls(hist, (void **)&en) == S_OK && en, "UrlHist EnumUrls ok");
        if (en) {
            ULONG f = 0x4242;
            CHECK(en->lpVtbl->Next(en, 1, g_ro, &f) == E_POINTER && f == 0x4242, "UrlHistEnum Next RO preserves *fetched");
            STATURL_T est;
            memset(&est, 0xAA, sizeof(est));
            CHECK(en->lpVtbl->Next(en, 1, &est, (ULONG *)g_ro) == E_POINTER, "UrlHistEnum Next RO fetched");
            CHECK(est.cbSize == 0xAAAAAAAAu, "UrlHistEnum Next RO fetched preserves rgelt");
            ULONG got = 0;
            CHECK(en->lpVtbl->Next(en, 1, &est, &got) == S_OK && got == 1, "UrlHistEnum Next ok");
            if (est.pwcsUrl) CoTaskMemFree(est.pwcsUrl);
            if (est.pwcsTitle) CoTaskMemFree(est.pwcsTitle);
#ifdef _WIN64
            {
                const unsigned char *b = (const unsigned char *)&est;
                CHECK(b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                      b[52] == 0 && b[53] == 0 && b[54] == 0 && b[55] == 0,
                      "UrlHistEnum Next zeroes x64 struct padding");
            }
#endif
            en->lpVtbl->Release(en);
        }
        hist->lpVtbl->Release(hist);
    }

    /* FolderShortcut + shdocvw exports */
    HMODULE shd = LoadLibraryA("shdocvw.dll");
    CHECK(shd != NULL, "LoadLibrary shdocvw");
    if (shd) {
        typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
        typedef HRESULT (WINAPI *dgv_t)(DLLVER_T *);
        typedef BOOL    (WINAPI *ips_t)(LPCWSTR, BOOL *, BOOL *);
        dgco_t pDgco = (dgco_t)GetProcAddress(shd, "DllGetClassObject");
        dgv_t pDgv = (dgv_t)GetProcAddress(shd, "DllGetVersion");
        ips_t pIps = (ips_t)GetProcAddress(shd, "ImportPrivacySettings");
        if (pDgco) {
            CHECK(pDgco(&CLSID_FolderShortcut_T, &IID_IClassFactory, (void **)g_ro) == E_INVALIDARG, "shdocvw DGCO RO");
            IClassFactory *cf = NULL;
            if (pDgco(&CLSID_FolderShortcut_T, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
                IPersistFolder3_T *pf3 = NULL;
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IPersistFolder3_T, (void **)&pf3) == S_OK && pf3, "FolderShortcut CI");
                if (pf3) {
                    ULONG r0 = get_refcount((IUnknown *)pf3);
                    CHECK(pf3->lpVtbl->QueryInterface(pf3, &IID_IPersistFolder3_T, (void **)g_ro) == E_POINTER, "FS QI RO");
                    CHECK(get_refcount((IUnknown *)pf3) == r0, "FS QI zero ref leak");
                    CHECK(pf3->lpVtbl->GetClassID(pf3, (GUID *)g_ro) == E_POINTER, "FS GetClassID RO");
                    CHECK(pf3->lpVtbl->GetCurFolder(pf3, (void **)g_ro) == E_POINTER, "FS GetCurFolder RO");
                    pf3->lpVtbl->Release(pf3);
                }
                IClassFactory_Release(cf);
            }
        }
        if (pDgv) {
            CHECK(pDgv((DLLVER_T *)g_ro) == E_INVALIDARG, "shdocvw DllGetVersion RO");
            DLLVER_T dv; memset(&dv, 0, sizeof(dv)); dv.cbSize = sizeof(dv);
            CHECK(pDgv(&dv) == S_OK && dv.dwMajorVersion == 6, "shdocvw DllGetVersion ok");
        }
        if (pIps) {
            BOOL g_flag = TRUE;
            XMM_BEGIN();
            CHECK(!pIps(L"C:\\nonexistent_privacy.xml", &g_flag, (BOOL *)g_ro) && g_flag == TRUE,
                  "ImportPrivacySettings RO 2nd out preserves 1st");
            XMM_END("ImportPrivacySettings");
        }
        FreeLibrary(shd);
    }
}

/* ============================================================================
 * 2. combase_winrt_co_ext.cpp
 * ============================================================================ */
typedef void *HSTRING_T;
typedef struct IREI_T IREI_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IREI_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IREI_T *);
    ULONG   (WINAPI *Release)(IREI_T *);
    HRESULT (WINAPI *GetErrorDetails)(IREI_T *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(IREI_T *, BSTR *);
} IREI_Vtbl;
struct IREI_T { const IREI_Vtbl *lpVtbl; };

static void test_combase_winrt_co(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (!cb) return;

    typedef HRESULT (WINAPI *ro_gmrei_t)(HRESULT, void **);
    typedef HRESULT (WINAPI *wcreate_t)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *wdel_t)(HSTRING_T);
    typedef const WCHAR *(WINAPI *wraw_t)(HSTRING_T, UINT32 *);
    typedef HRESULT (WINAPI *wrep_t)(HSTRING_T, HSTRING_T, HSTRING_T, HSTRING_T *);
    typedef HRESULT (WINAPI *copush_t)(IUnknown *);
    typedef HRESULT (WINAPI *copop_t)(IUnknown **);
    typedef HRESULT (WINAPI *codeact_t)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *coreact_t)(IUnknown *, IUnknown *);
    typedef HRESULT (WINAPI *cogetstdm_t)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *cogetsd_t)(DWORD, void **);
    typedef HRESULT (WINAPI *cogetapt_t)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *cogetmod_t)(const WCHAR *, int *);
    typedef HRESULT (WINAPI *cogetarch_t)(const WCHAR *, USHORT *);
    typedef HRESULT (WINAPI *cogetpid_t)(GUID *);
    typedef HRESULT (WINAPI *coadddep_t)(const WCHAR *);
    typedef HRESULT (WINAPI *coregcon_t)(HANDLE, HANDLE, HANDLE, uint64_t *);
    typedef HRESULT (WINAPI *corevcon_t)(uint64_t);
    typedef HRESULT (WINAPI *cosetout_t)(int, int *);
    typedef HRESULT (WINAPI *getcat_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);

    ro_gmrei_t  pRoGmrei  = (ro_gmrei_t)GetProcAddress(cb, "RoGetMatchingRestrictedErrorInfo");
    wcreate_t   pWCreate  = (wcreate_t)GetProcAddress(cb, "WindowsCreateString");
    wdel_t      pWDel     = (wdel_t)GetProcAddress(cb, "WindowsDeleteString");
    wraw_t      pWRaw     = (wraw_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    wrep_t      pWRep     = (wrep_t)GetProcAddress(cb, "WindowsReplaceString");
    copush_t    pCoPush   = (copush_t)GetProcAddress(cb, "CoPushServiceDomain");
    copop_t     pCoPop    = (copop_t)GetProcAddress(cb, "CoPopServiceDomain");
    codeact_t   pCoDeact  = (codeact_t)GetProcAddress(cb, "CoDeactivateObject");
    coreact_t   pCoReact  = (coreact_t)GetProcAddress(cb, "CoReactivateObject");
    cogetstdm_t pCoStdm   = (cogetstdm_t)GetProcAddress(cb, "CoGetStdMarshalEx");
    cogetsd_t   pCoSd     = (cogetsd_t)GetProcAddress(cb, "CoGetSystemSecurityPermissions");
    cogetapt_t  pCoApt    = (cogetapt_t)GetProcAddress(cb, "CoGetApartmentID");
    cogetmod_t  pCoMod    = (cogetmod_t)GetProcAddress(cb, "CoGetModuleType");
    cogetarch_t pCoArch   = (cogetarch_t)GetProcAddress(cb, "CoGetModuleArchitecture");
    cogetpid_t  pCoPid    = (cogetpid_t)GetProcAddress(cb, "CoGetProcessIdentifier");
    coadddep_t  pCoDep    = (coadddep_t)GetProcAddress(cb, "CoAddComDependencyOnPackage");
    coregcon_t  pRegCon   = (coregcon_t)GetProcAddress(cb, "CoRegisterConsoleHandles");
    corevcon_t  pRevCon   = (corevcon_t)GetProcAddress(cb, "CoRevokeConsoleHandles");
    cosetout_t  pSetOut   = (cosetout_t)GetProcAddress(cb, "CoSetOutgoingCallState");
    getcat_t    pGetCat   = (getcat_t)GetProcAddress(cb, "GetCatalogHelper");
    dgco_t      pCbDgco   = (dgco_t)GetProcAddress(cb, "DllGetClassObject");

    /* 2a. RestrictedErrorInfo fault safety & multi-out non-clobber */
    if (pRoGmrei) {
        CHECK(pRoGmrei(E_FAIL, (void **)g_ro) == E_POINTER, "RoGetMatchingREI RO");
        IREI_T *rei = NULL;
        CHECK(pRoGmrei(E_FAIL, (void **)&rei) == S_OK && rei, "RoGetMatchingREI ok");
        if (rei) {
            ULONG r0 = get_refcount((IUnknown *)rei);
            CHECK(rei->lpVtbl->QueryInterface(rei, &IID_IUnknown, (void **)g_ro) == E_POINTER, "REI QI RO");
            CHECK(get_refcount((IUnknown *)rei) == r0, "REI QI zero ref leak");
            BSTR b1 = (BSTR)(uintptr_t)0x1234, b2 = (BSTR)(uintptr_t)0x5678;
            HRESULT ehr = 0x1111;
            CHECK(rei->lpVtbl->GetErrorDetails(rei, &b1, &ehr, &b2, (BSTR *)g_ro) == E_POINTER &&
                  b1 == (BSTR)(uintptr_t)0x1234 && ehr == 0x1111 && b2 == (BSTR)(uintptr_t)0x5678,
                  "REI GetErrorDetails RO 4th param preserves 1st..3rd");
            BSTR desc = NULL, rdesc = NULL, sid = NULL, ref = NULL;
            CHECK(rei->lpVtbl->GetErrorDetails(rei, &desc, &ehr, &rdesc, &sid) == S_OK && ehr == E_FAIL, "REI GetErrorDetails ok");
            if (desc) SysFreeString(desc);
            if (rdesc) SysFreeString(rdesc);
            if (sid) SysFreeString(sid);
            CHECK(rei->lpVtbl->GetReference(rei, (BSTR *)g_ro) == E_POINTER, "REI GetReference RO");
            CHECK(rei->lpVtbl->GetReference(rei, &ref) == S_OK, "REI GetReference ok");
            if (ref) SysFreeString(ref);
            rei->lpVtbl->Release(rei);
        }
    }

    /* 2b. WindowsReplaceString fault safety & round-trip */
    if (pWCreate && pWDel && pWRaw && pWRep) {
        HSTRING_T hs = NULL, hold = NULL, hnew = NULL, hout = NULL;
        CHECK(pWCreate(L"foo-bar-foo", 11, &hs) == S_OK, "WCreate hs");
        CHECK(pWCreate(L"foo", 3, &hold) == S_OK, "WCreate hold");
        CHECK(pWCreate(L"baz!", 4, &hnew) == S_OK, "WCreate hnew");
        CHECK(pWRep(hs, hold, hnew, (HSTRING_T *)g_ro) == E_INVALIDARG, "WReplace RO out");
        CHECK(pWRep(hs, hold, hnew, &hout) == S_OK && hout, "WReplace ok");
        if (hout) {
            UINT32 len = 0;
            const WCHAR *raw = pWRaw(hout, &len);
            CHECK(len == 13 && raw && wcscmp(raw, L"baz!-bar-baz!") == 0, "WReplace content");
            pWDel(hout);
        }
        if (hs) pWDel(hs);
        if (hold) pWDel(hold);
        if (hnew) pWDel(hnew);
    }

    /* 2c. CoPushServiceDomain / CoPopServiceDomain rollback on bad out-ptr */
    if (pCoPush && pCoPop) {
        DummyObj dom = { &g_dummy_vtbl, 1, 0 };
        CHECK(pCoPush((IUnknown *)&dom) == S_OK && dom.refs == 2, "CoPushServiceDomain ok");
        CHECK(pCoPop((IUnknown **)g_ro) == E_INVALIDARG, "CoPopServiceDomain RO");
        IUnknown *popped = NULL;
        CHECK(pCoPop(&popped) == S_OK && popped == (IUnknown *)&dom, "CoPopServiceDomain restored after RO fail");
        if (popped) IUnknown_Release(popped);
        CHECK(dom.refs == 1, "CoPopServiceDomain zero ref leak");
    }

    /* 2d. CoDeactivateObject / CoReactivateObject + CoGetStdMarshalEx */
    if (pCoDeact && pCoReact) {
        DummyObj obj = { &g_dummy_vtbl, 1, 0 };
        IUnknown *cookie = NULL;
        CHECK(pCoDeact((IUnknown *)&obj, (IUnknown **)g_ro) == E_POINTER && obj.refs == 1, "CoDeactivateObject RO zero leak");
        CHECK(pCoDeact((IUnknown *)&obj, &cookie) == S_OK && cookie && obj.refs == 2, "CoDeactivateObject ok");
        XMM_BEGIN();
        CHECK(pCoReact((IUnknown *)&obj, cookie) == S_OK, "CoReactivateObject ok");
        XMM_END("CoReactivateObject");
        IUnknown_Release(cookie);
        CHECK(obj.refs == 1, "CoDeactivate/Reactivate zero ref leak");
    }
    if (pCoStdm) {
        DummyObj outer = { &g_dummy_vtbl, 1, 0 };
        IUnknown *inner = NULL;
        CHECK(pCoStdm((IUnknown *)&outer, 1, (IUnknown **)g_ro) == E_POINTER, "CoGetStdMarshalEx RO");
        CHECK(pCoStdm((IUnknown *)&outer, 1, &inner) == S_OK && inner, "CoGetStdMarshalEx ok");
        if (inner) {
            ULONG r0 = get_refcount(inner);
            CHECK(IUnknown_QueryInterface(inner, &IID_IUnknown, (void **)g_ro) == E_POINTER, "AggStdMarshal QI RO");
            CHECK(get_refcount(inner) == r0, "AggStdMarshal QI zero ref leak");
            IUnknown_Release(inner);
        }
    }

    /* 2e. Misc combase exports + XMM6-15 checks */
    if (pCoSd) {
        void *sd = NULL;
        CHECK(pCoSd(0, (void **)g_ro) == E_INVALIDARG, "CoGetSystemSecurityPermissions RO");
        CHECK(pCoSd(0, &sd) == S_OK && sd != NULL, "CoGetSystemSecurityPermissions ok");
        if (sd) LocalFree(sd);
    }
    if (pCoApt) {
        DWORD apt = 0;
        CHECK(pCoApt(1, (DWORD *)g_ro) == E_INVALIDARG, "CoGetApartmentID RO");
        CHECK(pCoApt(1, &apt) == S_OK, "CoGetApartmentID ok");
    }
    if (pCoMod && pCoArch && pCoPid && pCoDep && pCbDgco) {
        WCHAR self_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        int mt = 0; USHORT arch = 0; GUID pid;
        XMM_BEGIN();
        CHECK(pCoMod(self_path, (int *)g_ro) == E_INVALIDARG, "CoGetModuleType RO");
        CHECK(pCoMod(self_path, &mt) == S_OK && (mt == 1 || mt == 2), "CoGetModuleType ok");
        CHECK(pCoArch(self_path, (USHORT *)g_ro) == E_INVALIDARG, "CoGetModuleArchitecture RO");
        CHECK(pCoArch(self_path, &arch) == S_OK && arch != 0, "CoGetModuleArchitecture ok");
        CHECK(pCoPid((GUID *)g_ro) == E_INVALIDARG, "CoGetProcessIdentifier RO");
        CHECK(pCoPid(&pid) == S_OK, "CoGetProcessIdentifier ok");
        CHECK(pCoDep((const WCHAR *)g_na) == E_INVALIDARG, "CoAddComDependencyOnPackage NA");
        CHECK(pCoDep(L"Pkg_1.0") == S_OK, "CoAddComDependencyOnPackage ok");
        CHECK(pCbDgco(&IID_IUnknown, &IID_IUnknown, (void **)g_ro) == E_POINTER, "combase DGCO RO");
        XMM_END("combase misc 0-spill exports");
    }
    if (pRegCon && pRevCon && pSetOut) {
        uint64_t ck = 0;
        int prev = 0;
        CHECK(pRegCon(NULL, NULL, NULL, (uint64_t *)g_ro) == E_INVALIDARG, "CoRegisterConsoleHandles RO");
        CHECK(pRegCon(NULL, NULL, NULL, &ck) == S_OK && ck != 0, "CoRegisterConsoleHandles ok");
        XMM_BEGIN();
        CHECK(pRevCon(0) == E_INVALIDARG, "CoRevokeConsoleHandles 0");
        CHECK(pRevCon(ck) == S_OK, "CoRevokeConsoleHandles ok");
        CHECK(pSetOut(1, (int *)g_ro) == E_INVALIDARG, "CoSetOutgoingCallState RO");
        CHECK(pSetOut(2, &prev) == S_OK, "CoSetOutgoingCallState ok");
        XMM_END("CoRevokeConsoleHandles/CoSetOutgoingCallState");
    }
    if (pGetCat) {
        static const GUID kIID_IComCatalog = { 0x000001E0, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        IUnknown *cat = NULL;
        CHECK(pGetCat(&kIID_IComCatalog, (void **)g_ro) == E_POINTER, "GetCatalogHelper RO");
        CHECK(pGetCat(&kIID_IComCatalog, (void **)&cat) == S_OK && cat, "GetCatalogHelper ok");
        if (cat) {
            ULONG r0 = get_refcount(cat);
            CHECK(IUnknown_QueryInterface(cat, &IID_IUnknown, (void **)g_ro) == E_POINTER, "Catalog QI RO");
            CHECK(get_refcount(cat) == r0, "Catalog QI zero ref leak");
            IUnknown_Release(cat);
        }
    }

    FreeLibrary(cb);
}

/* ============================================================================
 * 3. combase_internal_ext.cpp
 * ============================================================================ */
static void CALLBACK dummy_disc_cb(void *ctx) { (void)ctx; }

static HRESULT WINAPI dummy_gco(const GUID *clsid, const GUID *iid, void **ppv)
{
    (void)clsid; (void)iid;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}

static void test_combase_internal(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *cre_id_t)(IUnknown *, DWORD, void **);
    typedef HRESULT (WINAPI *cre_agg_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *mar_t)(void *, const GUID *, IUnknown *, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *unmar_t)(void *, void **, BOOL);
    typedef HRESULT (WINAPI *relmar_t)(void *);
    typedef HRESULT (WINAPI *comp_t)(void *, const void *, const GUID *, BOOL *);
    typedef HRESULT (WINAPI *regdisc_t)(const GUID *, DWORD, IUnknown *, void *, void **);
    typedef HRESULT (WINAPI *unregdisc_t)(void *);
    typedef HRESULT (WINAPI *doat_t)(HRESULT (WINAPI *)(const GUID *, const GUID *, void **), const GUID *, const GUID *, IUnknown **);
    typedef HRESULT (WINAPI *regopen_t)(const GUID *, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *regsurr_t)(IUnknown *);

    cre_id_t    pCreId    = (cre_id_t)GetProcAddress(cb, "InternalCreateIdentityHandler");
    cre_agg_t   pCreAgg   = (cre_agg_t)GetProcAddress(cb, "InternalCreateCAggId");
    mar_t       pMar      = (mar_t)GetProcAddress(cb, "InternalMarshalObjRef");
    unmar_t     pUnmar    = (unmar_t)GetProcAddress(cb, "InternalUnmarshalObjRef");
    relmar_t    pRelMar   = (relmar_t)GetProcAddress(cb, "InternalReleaseMarshalObjRef");
    comp_t      pComp     = (comp_t)GetProcAddress(cb, "InternalCompleteObjRef");
    regdisc_t   pRegDisc  = (regdisc_t)GetProcAddress(cb, "InternalCoRegisterDisconnectCallback");
    unregdisc_t pUnreg    = (unregdisc_t)GetProcAddress(cb, "InternalCoUnregisterDisconnectCallback");
    doat_t      pDoAt     = (doat_t)GetProcAddress(cb, "InternalDoATClassCreate");
    regopen_t   pRegOpen  = (regopen_t)GetProcAddress(cb, "InternalRegOpenClassKey");
    regsurr_t   pRegSurr  = (regsurr_t)GetProcAddress(cb, "InternalCoRegisterSurrogatedObject");

    if (pCreId) {
        IUnknown *id = NULL;
        CHECK(pCreId(NULL, 0, (void **)g_ro) == E_POINTER, "CreateIdentityHandler RO");
        CHECK(pCreId(NULL, 0, (void **)&id) == S_OK && id, "CreateIdentityHandler ok");
        if (id) {
            ULONG r0 = get_refcount(id);
            CHECK(IUnknown_QueryInterface(id, &IID_IUnknown, (void **)g_ro) == E_POINTER, "StdId QI RO");
            CHECK(IUnknown_QueryInterface(id, &IID_IMarshal, (void **)g_ro) == E_POINTER, "StdId QI IMarshal RO");
            CHECK(get_refcount(id) == r0, "StdId QI zero ref leak");
            IMarshal *im = NULL;
            if (IUnknown_QueryInterface(id, &IID_IMarshal, (void **)&im) == S_OK && im) {
                CHECK(IMarshal_GetMarshalSizeMax(im, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro) == E_POINTER,
                      "StdId IMarshal GetMarshalSizeMax RO");
                CHECK(IMarshal_GetUnmarshalClass(im, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro) == E_POINTER,
                      "StdId IMarshal GetUnmarshalClass RO");
                IMarshal_Release(im);
            }
            IUnknown_Release(id);
        }
    }

    if (pCreAgg) {
        IUnknown *agg = NULL;
        CHECK(pCreAgg(&IID_IUnknown, (void **)g_ro) == E_POINTER, "CreateCAggId RO");
        CHECK(pCreAgg(&IID_IUnknown, (void **)&agg) == S_OK && agg, "CreateCAggId ok");
        if (agg) {
            ULONG r0 = get_refcount(agg);
            CHECK(IUnknown_QueryInterface(agg, &IID_IUnknown, (void **)g_ro) == E_POINTER, "AggId QI RO");
            CHECK(get_refcount(agg) == r0, "AggId QI zero ref leak");
            IUnknown_Release(agg);
        }
    }

    if (pMar && pUnmar && pRelMar) {
        DummyObj obj = { &g_dummy_vtbl, 1, 0 };
        BYTE oref[96];
        memset(oref, 0, sizeof(oref));
        CHECK(pMar(oref, &IID_IUnknown, (IUnknown *)&obj, MSHLFLAGS_NORMAL, MSHCTX_INPROC, NULL) == S_OK && obj.refs == 2,
              "InternalMarshalObjRef ok");
        CHECK(pUnmar(oref, (void **)g_ro, FALSE) == E_POINTER, "InternalUnmarshalObjRef RO");
        IUnknown *unm = NULL;
        CHECK(pUnmar(oref, (void **)&unm, FALSE) == S_OK && unm == (IUnknown *)&obj, "InternalUnmarshalObjRef ok");
        if (unm) IUnknown_Release(unm);
        CHECK(obj.refs == 1, "Marshal/Unmarshal zero ref leak");
    }

    if (pComp) {
        BYTE oref[96]; memset(oref, 0, sizeof(oref));
        BYTE oxid[64]; memset(oxid, 0, sizeof(oxid));
        CHECK(pComp(oref, oxid, &IID_IUnknown, (BOOL *)g_ro) == E_INVALIDARG && oref[0] == 0,
              "InternalCompleteObjRef RO pfLocal leaves objref untouched");
    }

    if (pRegDisc && pUnreg) {
        DummyObj obj = { &g_dummy_vtbl, 1, 0 };
        void *cookie = NULL;
        CHECK(pRegDisc(&IID_IUnknown, 0, (IUnknown *)&obj, (void *)dummy_disc_cb, (void **)g_ro) == E_POINTER && obj.refs == 1,
              "InternalCoRegisterDisconnectCallback RO zero leak");
        CHECK(pRegDisc(&IID_IUnknown, 0, (IUnknown *)&obj, (void *)dummy_disc_cb, &cookie) == S_OK && cookie && obj.refs == 2,
              "InternalCoRegisterDisconnectCallback ok");
        XMM_BEGIN();
        CHECK(pUnreg(NULL) == E_INVALIDARG, "InternalCoUnregisterDisconnectCallback NULL");
        CHECK(pUnreg(cookie) == S_OK, "InternalCoUnregisterDisconnectCallback ok");
        XMM_END("InternalCoUnregisterDisconnectCallback");
        CHECK(obj.refs == 1, "DisconnectCallback zero ref leak");
    }

    if (pDoAt) {
        IUnknown *out = NULL;
        CHECK(pDoAt(dummy_gco, &IID_IUnknown, &IID_IUnknown, (IUnknown **)g_ro) == E_POINTER, "InternalDoATClassCreate RO");
        CHECK(pDoAt(dummy_gco, &IID_IUnknown, &IID_IUnknown, &out) == CLASS_E_CLASSNOTAVAILABLE && out == NULL,
              "InternalDoATClassCreate ok");
    }
    if (pRegOpen) {
        CHECK(pRegOpen(&IID_IUnknown, 0, (HANDLE *)g_ro) == E_POINTER, "InternalRegOpenClassKey RO");
    }
    if (pRegSurr) {
        DummyObj obj = { &g_dummy_vtbl, 1, 0 };
        CHECK(pRegSurr((IUnknown *)&obj) == S_OK && obj.qi_calls >= 1, "InternalCoRegisterSurrogatedObject ok");
    }

    FreeLibrary(cb);
}

/* ============================================================================
 * 4. comsvcs.cpp
 * ============================================================================ */
static const GUID CLSID_CServiceConfig_T = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
static const GUID IID_IObjectContext_T   = { 0x51372ae0, 0xcae7, 0x11cf, { 0xbe, 0x81, 0x00, 0xaa, 0x00, 0xa2, 0xfa, 0x25 } };
static const GUID IID_IContextState_T    = { 0x3c05e54b, 0xa42a, 0x11d2, { 0xaf, 0xc4, 0x00, 0xc0, 0x4f, 0x8e, 0xe1, 0xc4 } };
static const GUID IID_IServiceActivity_T = { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17 } };
static const GUID IID_IServiceTxCfg_T    = { 0x59f4c2a3, 0xd3d7, 0x4a31, { 0xb6, 0xe4, 0x6a, 0xb3, 0x17, 0x7c, 0x50, 0xb9 } };
static const GUID IID_ITxStatus_T        = { 0x594be71a, 0x4bc4, 0x438b, { 0x91, 0x97, 0xcf, 0xd1, 0x76, 0x24, 0x8b, 0x09 } };

typedef struct IObjCtx_T IObjCtx_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjCtx_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjCtx_T *);
    ULONG   (WINAPI *Release)(IObjCtx_T *);
    HRESULT (WINAPI *CreateInstance)(IObjCtx_T *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(IObjCtx_T *);
    HRESULT (WINAPI *SetAbort)(IObjCtx_T *);
    HRESULT (WINAPI *EnableCommit)(IObjCtx_T *);
    HRESULT (WINAPI *DisableCommit)(IObjCtx_T *);
    BOOL    (WINAPI *IsInTransaction)(IObjCtx_T *);
    BOOL    (WINAPI *IsSecurityEnabled)(IObjCtx_T *);
    HRESULT (WINAPI *IsCallerInRole)(IObjCtx_T *, WCHAR *, BOOL *);
} IObjCtx_Vtbl;
struct IObjCtx_T { const IObjCtx_Vtbl *lpVtbl; };

typedef struct ICtxState_T ICtxState_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICtxState_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICtxState_T *);
    ULONG   (WINAPI *Release)(ICtxState_T *);
    HRESULT (WINAPI *SetDeactivateOnReturn)(ICtxState_T *, SHORT);
    HRESULT (WINAPI *GetDeactivateOnReturn)(ICtxState_T *, SHORT *);
    HRESULT (WINAPI *SetMyTransactionVote)(ICtxState_T *, int);
    HRESULT (WINAPI *GetMyTransactionVote)(ICtxState_T *, int *);
} ICtxState_Vtbl;
struct ICtxState_T { const ICtxState_Vtbl *lpVtbl; };

typedef struct TxStatusObj TxStatusObj;
typedef struct TxStatusVtbl {
    HRESULT (WINAPI *QueryInterface)(TxStatusObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TxStatusObj *);
    ULONG   (WINAPI *Release)(TxStatusObj *);
    HRESULT (WINAPI *SetTransactionStatus)(TxStatusObj *, HRESULT);
    HRESULT (WINAPI *GetTransactionStatus)(TxStatusObj *, HRESULT *);
} TxStatusVtbl;
struct TxStatusObj {
    const TxStatusVtbl *lpVtbl;
    LONG refs;
    HRESULT last_hr;
    int called;
};

static HRESULT WINAPI txst_qi(TxStatusObj *o, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITxStatus_T)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI txst_addref(TxStatusObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI txst_release(TxStatusObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI txst_set(TxStatusObj *o, HRESULT hr) { o->last_hr = hr; o->called++; return S_OK; }
static HRESULT WINAPI txst_get(TxStatusObj *o, HRESULT *phr) { if (!phr) return E_POINTER; *phr = o->last_hr; return S_OK; }
static const TxStatusVtbl g_txst_vtbl = { txst_qi, txst_addref, txst_release, txst_set, txst_get };

static void test_comsvcs(void)
{
    HMODULE cs = LoadLibraryA("comsvcs.dll");
    CHECK(cs != NULL, "LoadLibrary comsvcs");
    if (!cs) return;

    typedef HRESULT (WINAPI *enter_t)(IUnknown *);
    typedef void    (WINAPI *leave_t)(IUnknown *);
    typedef HRESULT (WINAPI *getctx_t)(void **);
    typedef HRESULT (WINAPI *creact_t)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *mtsact_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *getme_t)(DWORD *);
    typedef void   *(CDECL  *saferef_t)(const GUID *, IUnknown *);
    typedef HRESULT (WINAPI *coload_t)(const GUID *, void *, const GUID *, void **);
    typedef LONG    (WINAPI *exflt_t)(void *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *logerr_t)(HRESULT, int, const WCHAR *, BOOL);
    typedef HRESULT (WINAPI *cosctx_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *dispman_t)(ULONG_PTR *, DWORD *);
    typedef HRESULT (WINAPI *metrics_t)(void *);
    typedef HRESULT (WINAPI *trk_t)(const GUID *, void **);

    enter_t   pEnter   = (enter_t)GetProcAddress(cs, "CoEnterServiceDomain");
    leave_t   pLeave   = (leave_t)GetProcAddress(cs, "CoLeaveServiceDomain");
    getctx_t  pGetCtx  = (getctx_t)GetProcAddress(cs, "GetObjectContext");
    creact_t  pCreAct  = (creact_t)GetProcAddress(cs, "CoCreateActivity");
    mtsact_t  pMtsAct  = (mtsact_t)GetProcAddress(cs, "MTSCreateActivity");
    getme_t   pGetMe   = (getme_t)GetProcAddress(cs, "GetManagedExtensions");
    saferef_t pSafeRef = (saferef_t)GetProcAddress(cs, "SafeRef");
    coload_t  pCoLoad  = (coload_t)GetProcAddress(cs, "CoLoadServices");
    exflt_t   pExFlt   = (exflt_t)GetProcAddress(cs, "ComSvcsExceptionFilter");
    logerr_t  pLogErr  = (logerr_t)GetProcAddress(cs, "ComSvcsLogError");
    cosctx_t  pCosCtx  = (cosctx_t)GetProcAddress(cs, "CosGetCallContext");
    dispman_t pDispMan = (dispman_t)GetProcAddress(cs, "DispManGetContext");
    metrics_t pMetrics = (metrics_t)GetProcAddress(cs, "GetMTAThreadPoolMetrics");
    trk_t     pTrk     = (trk_t)GetProcAddress(cs, "GetTrkSvrObject");

    /* 4a. ServiceConfigObj QI fault safety + 0-spill */
    IUnknown *cfg = NULL;
    CHECK(CoCreateInstance(&CLSID_CServiceConfig_T, NULL, CLSCTX_INPROC_SERVER, &IID_IServiceTxCfg_T, (void **)&cfg) == S_OK && cfg,
          "CServiceConfig CoCreateInstance");
    if (cfg) {
        ULONG r0 = get_refcount(cfg);
        void *s = (void *)(uintptr_t)0xdead;
        XMM_BEGIN();
        CHECK(IUnknown_QueryInterface(cfg, &IID_IServiceTxCfg_T, (void **)g_ro) == E_POINTER, "SvcCfg QI RO");
        CHECK(IUnknown_QueryInterface(cfg, (const GUID *)g_na, &s) == E_POINTER && s == NULL, "SvcCfg QI bad iid");
        XMM_END("ServiceConfigObj::QueryInterface");
        CHECK(get_refcount(cfg) == r0, "SvcCfg QI zero ref leak");

        /* 4b. ServiceDomain + ObjectContext + ContextState + DispManGetContext + TxStatus guest QI */
        if (pEnter && pLeave && pGetCtx && pDispMan) {
            CHECK(pEnter(cfg) == S_OK, "CoEnterServiceDomain ok");
            CHECK(pGetCtx((void **)g_ro) == E_POINTER, "GetObjectContext RO");
            IObjCtx_T *ctx = NULL;
            CHECK(pGetCtx((void **)&ctx) == S_OK && ctx, "GetObjectContext ok");
            if (ctx) {
                ULONG cr0 = get_refcount((IUnknown *)ctx);
                CHECK(ctx->lpVtbl->QueryInterface(ctx, &IID_IObjectContext_T, (void **)g_ro) == E_POINTER, "ObjCtx QI RO");
                CHECK(get_refcount((IUnknown *)ctx) == cr0, "ObjCtx QI zero ref leak");
                CHECK(ctx->lpVtbl->IsCallerInRole(ctx, NULL, NULL) == E_INVALIDARG, "IsCallerInRole NULL -> E_INVALIDARG");
                CHECK(ctx->lpVtbl->IsCallerInRole(ctx, L"Role", (BOOL *)g_ro) == E_POINTER, "IsCallerInRole RO -> E_POINTER");
                BOOL in_role = FALSE;
                CHECK(ctx->lpVtbl->IsCallerInRole(ctx, L"Role", &in_role) == S_OK && in_role == TRUE, "IsCallerInRole ok");
                CHECK(ctx->lpVtbl->CreateInstance(ctx, &CLSID_CServiceConfig_T, &IID_IUnknown, (void **)g_ro) == E_POINTER, "ObjCtx CreateInstance RO");

                ICtxState_T *cs_if = NULL;
                CHECK(ctx->lpVtbl->QueryInterface(ctx, &IID_IContextState_T, (void **)&cs_if) == S_OK && cs_if, "ObjCtx QI IContextState");
                if (cs_if) {
                    SHORT deact = 0; int vote = -1;
                    CHECK(cs_if->lpVtbl->SetDeactivateOnReturn(cs_if, -1) == S_OK, "SetDeactivateOnReturn");
                    CHECK(cs_if->lpVtbl->SetMyTransactionVote(cs_if, 1) == S_OK, "SetMyTransactionVote");
                    CHECK(cs_if->lpVtbl->GetDeactivateOnReturn(cs_if, (SHORT *)g_ro) == E_POINTER, "GetDeactivateOnReturn RO");
                    CHECK(cs_if->lpVtbl->GetMyTransactionVote(cs_if, (int *)g_ro) == E_POINTER, "GetMyTransactionVote RO");
                    CHECK(cs_if->lpVtbl->GetDeactivateOnReturn(cs_if, &deact) == S_OK && deact == -1, "GetDeactivateOnReturn ok");
                    CHECK(cs_if->lpVtbl->GetMyTransactionVote(cs_if, &vote) == S_OK && vote == 1, "GetMyTransactionVote ok");
                    cs_if->lpVtbl->Release(cs_if);
                }
                ctx->lpVtbl->Release(ctx);
            }
            /* Multi-out non-clobber on DispManGetContext */
            ULONG_PTR ctx_id = 0x123456;
            CHECK(pDispMan(&ctx_id, (DWORD *)g_ro) == E_POINTER && ctx_id == 0x123456, "DispManGetContext RO pFlags preserves *pdwContextId");
            DWORD dflags = 77;
            CHECK(pDispMan(&ctx_id, &dflags) == S_OK && ctx_id != 0 && dflags == 0, "DispManGetContext ok");

            TxStatusObj txs = { &g_txst_vtbl, 1, S_OK, 0 };
            pLeave((IUnknown *)&txs);
            CHECK(txs.called == 1 && txs.last_hr == (HRESULT)0x8004E002 && txs.refs == 1,
                  "CoLeaveServiceDomain invokes guest ITransactionStatus with CONTEXT_E_ABORTED & zero leak");
        }

        if (pCreAct && pMtsAct) {
            CHECK(pCreAct(cfg, &IID_IServiceActivity_T, (void **)g_ro) == E_POINTER, "CoCreateActivity RO");
            IUnknown *act = NULL;
            CHECK(pCreAct(cfg, &IID_IServiceActivity_T, (void **)&act) == S_OK && act, "CoCreateActivity ok");
            if (act) {
                ULONG r0 = get_refcount(act);
                CHECK(IUnknown_QueryInterface(act, &IID_IServiceActivity_T, (void **)g_ro) == E_POINTER, "SvcAct QI RO");
                CHECK(get_refcount(act) == r0, "SvcAct QI zero ref leak");
                IUnknown_Release(act);
            }
            CHECK(pMtsAct(&IID_IServiceActivity_T, (void **)g_ro) == E_POINTER, "MTSCreateActivity RO");
        }
        IUnknown_Release(cfg);
    }

    /* 4c. Standalone comsvcs exports + XMM6-15 preservation */
    if (pGetMe && pSafeRef && pCoLoad && pExFlt && pLogErr && pCosCtx && pMetrics && pTrk) {
        DWORD exts = 0;
        BYTE m_buf[24]; memset(m_buf, 0, sizeof(m_buf));
        DummyObj d = { &g_dummy_vtbl, 1, 0 };
        XMM_BEGIN();
        CHECK(pGetMe((DWORD *)g_ro) == E_POINTER, "GetManagedExtensions RO");
        CHECK(pGetMe(&exts) == S_OK && exts == 1, "GetManagedExtensions ok");
        CHECK(pCoLoad(&CLSID_CServiceConfig_T, NULL, &IID_IUnknown, (void **)g_ro) == E_POINTER, "CoLoadServices RO");
        CHECK(pExFlt(g_na, (const WCHAR *)g_na, (const WCHAR *)g_na) == 0, "ComSvcsExceptionFilter NA");
        CHECK(pLogErr(E_FAIL, 1, (const WCHAR *)g_na, FALSE) == E_INVALIDARG, "ComSvcsLogError NA");
        CHECK(pLogErr(E_FAIL, 1, L"ok", FALSE) == S_OK, "ComSvcsLogError ok");
        CHECK(pCosCtx(&IID_IUnknown, (void **)g_ro) == E_POINTER, "CosGetCallContext RO");
        CHECK(pMetrics(g_ro) == E_POINTER, "GetMTAThreadPoolMetrics RO");
        CHECK(pMetrics(m_buf) == S_OK, "GetMTAThreadPoolMetrics ok");
        CHECK(pTrk(&IID_IUnknown, (void **)g_ro) == E_POINTER, "GetTrkSvrObject RO");
        XMM_END("comsvcs exports");

        IUnknown *sr = (IUnknown *)pSafeRef(&IID_IUnknown, (IUnknown *)&d);
        CHECK(sr == (IUnknown *)&d && d.refs == 2, "SafeRef guest QI ok");
        if (sr) IUnknown_Release(sr);
        CHECK(pSafeRef((const GUID *)g_na, (IUnknown *)&d) == NULL && d.refs == 1, "SafeRef bad riid");
        /* SafeRef must release interface returned with S_FALSE */
        DummyObj sf = { &g_sfalse_vtbl, 1, 0 };
        CHECK(pSafeRef(&IID_IUnknown, (IUnknown *)&sf) == NULL && sf.refs == 1 && sf.qi_calls == 1,
              "SafeRef releases S_FALSE non-null interface");
    }

    /* 4d. CoPushServiceDomain clean thread-exit drain (no ref leak without another SD call) */
    {
        HMODULE cb = GetModuleHandleA("combase.dll");
        push_sd_thr_t pPushSD = cb ? (push_sd_thr_t)GetProcAddress(cb, "CoPushServiceDomain") : NULL;
        if (pPushSD) {
            DummyObj sd_obj = { &g_dummy_vtbl, 1, 0 };
            struct SdThrArg arg = { pPushSD, (IUnknown *)&sd_obj, E_FAIL };
            HANDLE ht = CreateThread(NULL, 0, sd_exit_thread_proc, &arg, 0, NULL);
            CHECK(ht != NULL, "CreateThread for SD exit");
            if (ht) {
                WaitForSingleObject(ht, 5000);
                CloseHandle(ht);
                CHECK(arg.hr == S_OK && sd_obj.refs == 1,
                      "CoPushServiceDomain drains ref on clean thread exit (refs=%ld)", (long)sd_obj.refs);
            }
        }
    }

    FreeLibrary(cs);
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro != NULL && g_na != NULL, "VirtualAlloc RO/NA pages");
    if (!g_ro || !g_na) return 1;

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_shdocvw();
    test_combase_winrt_co();
    test_combase_internal();
    test_comsvcs();

    CoUninitialize();
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM40_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM40_1440 OK\n");
    return 0;
}
