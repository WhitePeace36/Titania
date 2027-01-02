/*
 * Focused dual-arch regression test for Bug Hunt 86 P3 COM14 (H84-AV-12 Part 14):
 * Fault-safe COM/BSTR/VARIANT/SafeArray/scalar/struct out-parameter clears & publishes
 * + SysvScopedLock sweep across src/wmi.cpp, src/wbemdisp.cpp, and src/ieframe_webbrowser.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);

static void check_dgco(const char *dll_name, const GUID *clsid, int expect_ok, HRESULT expect_bad_hr)
{
    HMODULE h = LoadLibraryA(dll_name);
    CHECK(h != NULL, "LoadLibraryA(%s) failed", dll_name);
    if (!h) return;
    pfn_DllGetClassObject fn = (pfn_DllGetClassObject)(void *)GetProcAddress(h, "DllGetClassObject");
    CHECK(fn != NULL, "%s!DllGetClassObject missing", dll_name);
    if (!fn) return;

    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = fn(clsid, &IID_IClassFactory, NULL);
    XMM_GUARD_END(dll_name);
    CHECK(hr == expect_bad_hr, "%s DGCO(NULL) hr=0x%08lx", dll_name, (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = fn(clsid, &IID_IClassFactory, (void **)g_ro_page);
    XMM_GUARD_END(dll_name);
    CHECK(hr == expect_bad_hr, "%s DGCO(RO) hr=0x%08lx", dll_name, (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = fn(clsid, &IID_IClassFactory, (void **)g_na_page);
    XMM_GUARD_END(dll_name);
    CHECK(hr == expect_bad_hr, "%s DGCO(NA) hr=0x%08lx", dll_name, (unsigned long)hr);

    void *cf = (void *)(uintptr_t)0xCAFEBABEu;
    XMM_GUARD_BEGIN();
    hr = fn(clsid, &IID_IClassFactory, &cf);
    XMM_GUARD_END(dll_name);
    if (expect_ok) {
        CHECK(hr == S_OK && cf != NULL, "%s DGCO(RW) hr=0x%08lx cf=%p", dll_name, (unsigned long)hr, cf);
        if (SUCCEEDED(hr) && cf) ((IUnknown *)cf)->lpVtbl->Release((IUnknown *)cf);
    } else {
        CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && cf == NULL, "%s DGCO(unavail) hr=0x%08lx cf=%p", dll_name, (unsigned long)hr, cf);
    }
}

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* ---- WMI GUIDs & minimal C vtables ---- */
DEF_GUID(CLSID_WbemLocator_,            0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(CLSID_WbemContext_,            0x674b6698, 0xee92, 0x11d0, 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
DEF_GUID(CLSID_WbemRefresher_,          0xc71566f2, 0x561e, 0x11d1, 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
DEF_GUID(CLSID_UnsecuredApartment_,     0x49bd2028, 0x1523, 0x11d1, 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
DEF_GUID(CLSID_WbemClassObject_,        0x9a653086, 0x174f, 0x11d2, 0xb5, 0xf9, 0x00, 0x10, 0x4b, 0x70, 0x3e, 0xfd);

DEF_GUID(IID_IWbemLocator_,             0xdc12a687, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(IID_IWbemServices_,            0x9556dc99, 0x828c, 0x11cf, 0xa3, 0x7e, 0x00, 0xaa, 0x00, 0x32, 0x40, 0xc7);
DEF_GUID(IID_IEnumWbemClassObject_,     0x027947e1, 0xd731, 0x11ce, 0xa3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01);
DEF_GUID(IID_IWbemClassObject_,         0xdc12a681, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(IID_IWbemObjectAccess_,        0x49353c9a, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemQualifierSet_,        0xdc12a680, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_GUID(IID_IWbemContext_,             0x44aca674, 0xe8fc, 0x11d0, 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemRefresher_,           0x49353c99, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemConfigureRefresher_,  0x49353c92, 0x516b, 0x11d1, 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);
DEF_GUID(IID_IWbemUnsecuredApartment_,  0x31739d04, 0x3471, 0x4cf4, 0x9a, 0x7c, 0x57, 0xa4, 0x4a, 0xe7, 0x19, 0x56);
DEF_GUID(IID_IClientSecurity_,          0x0000013d, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

#define WBEM_E_INVALID_PARAMETER_ ((HRESULT)0x80041008L)
#define WBEM_E_BUFFER_TOO_SMALL_  ((HRESULT)0x8004103cL)
#define WBEM_E_ACCESS_DENIED_     ((HRESULT)0x80041003L)
#define WBEM_FLAG_RETURN_IMMEDIATELY_ 0x10

typedef struct WLocator_ WLocator_;
typedef struct WServices_ WServices_;
typedef struct WEnum_ WEnum_;
typedef struct WObj_ WObj_;
typedef struct WAccess_ WAccess_;
typedef struct WQual_ WQual_;
typedef struct WCtx_ WCtx_;
typedef struct WCfgRef_ WCfgRef_;
typedef struct WUnsec_ WUnsec_;
typedef struct WSec_ WSec_;

struct WLocator_ { struct {
    HRESULT (WINAPI *QI)(WLocator_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WLocator_ *);
    ULONG (WINAPI *Release)(WLocator_ *);
    HRESULT (WINAPI *ConnectServer)(WLocator_ *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, WServices_ **);
} *v; };

struct WSec_ { struct {
    HRESULT (WINAPI *QI)(WSec_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WSec_ *);
    ULONG (WINAPI *Release)(WSec_ *);
    HRESULT (WINAPI *QueryBlanket)(WSec_ *, IUnknown *, DWORD *, DWORD *, WCHAR **, DWORD *, DWORD *, void **, DWORD *);
    HRESULT (WINAPI *SetBlanket)(WSec_ *, IUnknown *, DWORD, DWORD, WCHAR *, DWORD, DWORD, void *, DWORD);
    HRESULT (WINAPI *CopyProxy)(WSec_ *, IUnknown *, IUnknown **);
} *v; };

struct WServices_ { struct {
    HRESULT (WINAPI *QI)(WServices_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WServices_ *);
    ULONG (WINAPI *Release)(WServices_ *);
    HRESULT (WINAPI *OpenNamespace)(WServices_ *, BSTR, LONG, void *, WServices_ **, void **);
    HRESULT (WINAPI *CancelAsyncCall)(WServices_ *, void *);
    HRESULT (WINAPI *QueryObjectSink)(WServices_ *, LONG, void **);
    HRESULT (WINAPI *GetObject)(WServices_ *, BSTR, LONG, void *, WObj_ **, void **);
    HRESULT (WINAPI *GetObjectAsync)(WServices_ *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *PutClass)(WServices_ *, WObj_ *, LONG, void *, void **);
    HRESULT (WINAPI *PutClassAsync)(WServices_ *, WObj_ *, LONG, void *, void *);
    HRESULT (WINAPI *DeleteClass)(WServices_ *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *DeleteClassAsync)(WServices_ *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *CreateClassEnum)(WServices_ *, BSTR, LONG, void *, WEnum_ **);
    HRESULT (WINAPI *CreateClassEnumAsync)(WServices_ *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *PutInstance)(WServices_ *, WObj_ *, LONG, void *, void **);
    HRESULT (WINAPI *PutInstanceAsync)(WServices_ *, WObj_ *, LONG, void *, void *);
    HRESULT (WINAPI *DeleteInstance)(WServices_ *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *DeleteInstanceAsync)(WServices_ *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *CreateInstanceEnum)(WServices_ *, BSTR, LONG, void *, WEnum_ **);
    HRESULT (WINAPI *CreateInstanceEnumAsync)(WServices_ *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecQuery)(WServices_ *, BSTR, BSTR, LONG, void *, WEnum_ **);
    HRESULT (WINAPI *ExecQueryAsync)(WServices_ *, BSTR, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecNotificationQuery)(WServices_ *, BSTR, BSTR, LONG, void *, WEnum_ **);
    HRESULT (WINAPI *ExecNotificationQueryAsync)(WServices_ *, BSTR, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecMethod)(WServices_ *, BSTR, BSTR, LONG, void *, WObj_ *, WObj_ **, void **);
} *v; };

struct WEnum_ { struct {
    HRESULT (WINAPI *QI)(WEnum_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WEnum_ *);
    ULONG (WINAPI *Release)(WEnum_ *);
    HRESULT (WINAPI *Reset)(WEnum_ *);
    HRESULT (WINAPI *Next)(WEnum_ *, LONG, ULONG, WObj_ **, ULONG *);
    HRESULT (WINAPI *NextAsync)(WEnum_ *, ULONG, void *);
    HRESULT (WINAPI *Clone)(WEnum_ *, WEnum_ **);
    HRESULT (WINAPI *Skip)(WEnum_ *, LONG, ULONG);
} *v; };

struct WQual_ { struct {
    HRESULT (WINAPI *QI)(WQual_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WQual_ *);
    ULONG (WINAPI *Release)(WQual_ *);
    HRESULT (WINAPI *Get)(WQual_ *, LPCWSTR, LONG, VARIANT *, LONG *);
    HRESULT (WINAPI *Put)(WQual_ *, LPCWSTR, VARIANT *, LONG);
    HRESULT (WINAPI *Delete)(WQual_ *, LPCWSTR);
    HRESULT (WINAPI *GetNames)(WQual_ *, LONG, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(WQual_ *, LONG);
    HRESULT (WINAPI *Next)(WQual_ *, LONG, BSTR *, VARIANT *, LONG *);
    HRESULT (WINAPI *EndEnumeration)(WQual_ *);
} *v; };

struct WAccess_ { struct {
    HRESULT (WINAPI *QI)(WAccess_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WAccess_ *);
    ULONG (WINAPI *Release)(WAccess_ *);
    HRESULT (WINAPI *GetQualifierSet)(WAccess_ *, WQual_ **);
    HRESULT (WINAPI *Get)(WAccess_ *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *Put)(WAccess_ *, LPCWSTR, LONG, VARIANT *, LONG);
    HRESULT (WINAPI *Delete)(WAccess_ *, LPCWSTR);
    HRESULT (WINAPI *GetNames)(WAccess_ *, LPCWSTR, LONG, VARIANT *, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(WAccess_ *, LONG);
    HRESULT (WINAPI *Next)(WAccess_ *, LONG, BSTR *, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *EndEnumeration)(WAccess_ *);
    HRESULT (WINAPI *GetPropertyQualifierSet)(WAccess_ *, LPCWSTR, WQual_ **);
    HRESULT (WINAPI *Clone)(WAccess_ *, WObj_ **);
    HRESULT (WINAPI *GetObjectText)(WAccess_ *, LONG, BSTR *);
    HRESULT (WINAPI *SpawnDerivedClass)(WAccess_ *, LONG, WObj_ **);
    HRESULT (WINAPI *SpawnInstance)(WAccess_ *, LONG, WObj_ **);
    HRESULT (WINAPI *CompareTo)(WAccess_ *, LONG, WObj_ *);
    HRESULT (WINAPI *GetPropertyOrigin)(WAccess_ *, LPCWSTR, BSTR *);
    HRESULT (WINAPI *InheritsFrom)(WAccess_ *, LPCWSTR);
    HRESULT (WINAPI *GetMethod)(WAccess_ *, LPCWSTR, LONG, WObj_ **, WObj_ **);
    HRESULT (WINAPI *PutMethod)(WAccess_ *, LPCWSTR, LONG, WObj_ *, WObj_ *);
    HRESULT (WINAPI *DeleteMethod)(WAccess_ *, LPCWSTR);
    HRESULT (WINAPI *BeginMethodEnumeration)(WAccess_ *, LONG);
    HRESULT (WINAPI *NextMethod)(WAccess_ *, LONG, BSTR *, WObj_ **, WObj_ **);
    HRESULT (WINAPI *EndMethodEnumeration)(WAccess_ *);
    HRESULT (WINAPI *GetMethodQualifierSet)(WAccess_ *, LPCWSTR, WQual_ **);
    HRESULT (WINAPI *GetMethodOrigin)(WAccess_ *, LPCWSTR, BSTR *);
    /* IWbemObjectAccess */
    HRESULT (WINAPI *GetPropertyHandle)(WAccess_ *, LPCWSTR, LONG *, LONG *);
    HRESULT (WINAPI *WritePropertyValue)(WAccess_ *, LONG, LONG, const BYTE *);
    HRESULT (WINAPI *ReadPropertyValue)(WAccess_ *, LONG, LONG, LONG *, BYTE *);
    HRESULT (WINAPI *ReadDWORD)(WAccess_ *, LONG, DWORD *);
    HRESULT (WINAPI *WriteDWORD)(WAccess_ *, LONG, DWORD);
    HRESULT (WINAPI *ReadQWORD)(WAccess_ *, LONG, ULONGLONG *);
    HRESULT (WINAPI *WriteQWORD)(WAccess_ *, LONG, ULONGLONG);
    HRESULT (WINAPI *GetPropertyInfoByHandle)(WAccess_ *, LONG, BSTR *, LONG *);
    HRESULT (WINAPI *Lock)(WAccess_ *, LONG);
    HRESULT (WINAPI *Unlock)(WAccess_ *, LONG);
} *v; };

struct WCtx_ { struct {
    HRESULT (WINAPI *QI)(WCtx_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WCtx_ *);
    ULONG (WINAPI *Release)(WCtx_ *);
    HRESULT (WINAPI *Clone)(WCtx_ *, WCtx_ **);
    HRESULT (WINAPI *GetNames)(WCtx_ *, LONG, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(WCtx_ *, LONG);
    HRESULT (WINAPI *Next)(WCtx_ *, LONG, BSTR *, VARIANT *);
    HRESULT (WINAPI *EndEnumeration)(WCtx_ *);
    HRESULT (WINAPI *SetValue)(WCtx_ *, LPCWSTR, LONG, VARIANT *);
    HRESULT (WINAPI *GetValue)(WCtx_ *, LPCWSTR, LONG, VARIANT *);
    HRESULT (WINAPI *DeleteValue)(WCtx_ *, LPCWSTR, LONG);
    HRESULT (WINAPI *DeleteAll)(WCtx_ *);
} *v; };

struct WCfgRef_ { struct {
    HRESULT (WINAPI *QI)(WCfgRef_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WCfgRef_ *);
    ULONG (WINAPI *Release)(WCfgRef_ *);
    HRESULT (WINAPI *AddObjectByPath)(WCfgRef_ *, WServices_ *, LPCWSTR, LONG, void *, WObj_ **, LONG *);
    HRESULT (WINAPI *AddObjectByTemplate)(WCfgRef_ *, WServices_ *, WObj_ *, LONG, void *, WObj_ **, LONG *);
    HRESULT (WINAPI *AddRefresher)(WCfgRef_ *, void *, LONG, LONG *);
    HRESULT (WINAPI *Remove)(WCfgRef_ *, LONG, LONG);
    HRESULT (WINAPI *AddEnum)(WCfgRef_ *, WServices_ *, LPCWSTR, LONG, void *, void **, LONG *);
} *v; };

struct WUnsec_ { struct {
    HRESULT (WINAPI *QI)(WUnsec_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WUnsec_ *);
    ULONG (WINAPI *Release)(WUnsec_ *);
    HRESULT (WINAPI *CreateObjectStub)(WUnsec_ *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *CreateSinkStub)(WUnsec_ *, void *, DWORD, LPCWSTR, void **);
} *v; };

static void test_wmi(void)
{
    check_dgco("wbemprox.dll", &CLSID_WbemLocator_, 1, E_POINTER);
    check_dgco("wbemsvc.dll", &CLSID_WbemLocator_, 0, E_POINTER);
    check_dgco("fastprox.dll", &CLSID_WbemContext_, 1, E_POINTER);

    WLocator_ *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    XMM_GUARD_BEGIN();
    hr = loc->v->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, NULL);
    XMM_GUARD_END("WMI ConnectServer NULL");
    CHECK(hr == WBEM_E_INVALID_PARAMETER_, "ConnectServer(NULL) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = loc->v->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (WServices_ **)g_ro_page);
    XMM_GUARD_END("WMI ConnectServer RO");
    CHECK(hr == WBEM_E_INVALID_PARAMETER_, "ConnectServer(RO) hr=0x%08lx", (unsigned long)hr);

    WServices_ *svc = NULL;
    hr = loc->v->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer(RW) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(ns);

    if (svc) {
        /* Services::QI(IClientSecurity) zero ref leak + XMM preservation */
        check_qi_fault_safe("WMI Services->IClientSecurity", (IUnknown *)svc, &IID_IClientSecurity_);
        WSec_ *sec = NULL;
        hr = svc->v->QI(svc, &IID_IClientSecurity_, (void **)&sec);
        CHECK(hr == S_OK && sec != NULL, "Services->IClientSecurity hr=0x%08lx", (unsigned long)hr);
        if (sec) {
            /* 7-out-param non-clobber on QueryBlanket */
            DWORD asvc = 0x12345678u, az = 0x87654321u, alvl = 0x11111111u, ilvl = 0x22222222u, caps = 0x33333333u;
            WCHAR *princ = (WCHAR *)(uintptr_t)0xDEADBEEFu;
            void *ainfo = (void *)(uintptr_t)0xCAFEBABEu;
            XMM_GUARD_BEGIN();
            hr = sec->v->QueryBlanket(sec, (IUnknown *)svc, &asvc, &az, &princ, &alvl, &ilvl, &ainfo, (DWORD *)g_ro_page);
            XMM_GUARD_END("QueryBlanket RO");
            CHECK(hr == E_POINTER, "QueryBlanket(caps=RO) hr=0x%08lx", (unsigned long)hr);
            CHECK(asvc == 0x12345678u && az == 0x87654321u && princ == (WCHAR *)(uintptr_t)0xDEADBEEFu && ainfo == (void *)(uintptr_t)0xCAFEBABEu,
                  "QueryBlanket clobbered earlier out-params on RO caps");

            XMM_GUARD_BEGIN();
            hr = sec->v->QueryBlanket(sec, (IUnknown *)svc, &asvc, &az, &princ, &alvl, &ilvl, (void **)g_na_page, &caps);
            XMM_GUARD_END("QueryBlanket NA");
            CHECK(hr == E_POINTER, "QueryBlanket(auth_info=NA) hr=0x%08lx", (unsigned long)hr);
            CHECK(asvc == 0x12345678u && caps == 0x33333333u, "QueryBlanket clobbered on NA");

            hr = sec->v->QueryBlanket(sec, (IUnknown *)svc, &asvc, &az, &princ, &alvl, &ilvl, &ainfo, &caps);
            CHECK(hr == S_OK && asvc == 10 && princ == NULL && ainfo == NULL, "QueryBlanket(RW) hr=0x%08lx asvc=%lu", (unsigned long)hr, (unsigned long)asvc);

            ULONG base_svc = peek_refcount((IUnknown *)svc);
            hr = sec->v->CopyProxy(sec, (IUnknown *)svc, (IUnknown **)g_ro_page);
            CHECK(hr == E_INVALIDARG && peek_refcount((IUnknown *)svc) == base_svc, "CopyProxy(RO) hr=0x%08lx", (unsigned long)hr);
            IUnknown *cp = NULL;
            hr = sec->v->CopyProxy(sec, (IUnknown *)svc, &cp);
            CHECK(hr == S_OK && cp != NULL, "CopyProxy(RW) hr=0x%08lx", (unsigned long)hr);
            if (cp) cp->lpVtbl->Release(cp);
            CHECK(peek_refcount((IUnknown *)svc) == base_svc, "CopyProxy ref mismatch");
            sec->v->Release(sec);
        }

        /* Services multi-out non-clobber & RO/NA tests */
        BSTR b_os = SysAllocString(L"Win32_OperatingSystem");
        BSTR b_proc = SysAllocString(L"Win32_Process");
        BSTR b_wql = SysAllocString(L"WQL");
        BSTR b_q = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem");

        WObj_ *sent_obj = (WObj_ *)(uintptr_t)0xDEADBEEFu;
        hr = svc->v->GetObject(svc, b_os, 0, NULL, &sent_obj, (void **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && sent_obj == (WObj_ *)(uintptr_t)0xDEADBEEFu,
              "GetObject(obj=RW, res=RO) clobber/hr=0x%08lx", (unsigned long)hr);

        WServices_ *sent_ns = (WServices_ *)(uintptr_t)0xDEADBEEFu;
        BSTR b_def = SysAllocString(L"ROOT\\DEFAULT");
        hr = svc->v->OpenNamespace(svc, b_def, 0, NULL, &sent_ns, (void **)g_na_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && sent_ns == (WServices_ *)(uintptr_t)0xDEADBEEFu,
              "OpenNamespace(out=RW, res=NA) clobber/hr=0x%08lx", (unsigned long)hr);
        SysFreeString(b_def);

        hr = svc->v->PutClass(svc, NULL, WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, (void **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "PutClass(RO) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->DeleteClass(svc, b_os, WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, (void **)g_na_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "DeleteClass(NA) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->PutInstance(svc, NULL, WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, (void **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "PutInstance(RO) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->DeleteInstance(svc, b_os, WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, (void **)g_na_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "DeleteInstance(NA) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->CreateClassEnum(svc, NULL, 0, NULL, (WEnum_ **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "CreateClassEnum(RO) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->CreateInstanceEnum(svc, b_os, 0, NULL, (WEnum_ **)g_na_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "CreateInstanceEnum(NA) hr=0x%08lx", (unsigned long)hr);
        hr = svc->v->QueryObjectSink(svc, 0, (void **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "QueryObjectSink(RO) hr=0x%08lx", (unsigned long)hr);

        /* ExecQuery -> Enumerator QI + Clone + Next */
        WEnum_ *en = NULL;
        hr = svc->v->ExecQuery(svc, b_wql, b_q, 0, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "ExecQuery hr=0x%08lx", (unsigned long)hr);
        if (en) {
            check_qi_fault_safe("WMI Enumerator->IClientSecurity", (IUnknown *)en, &IID_IClientSecurity_);
            hr = en->v->Clone(en, (WEnum_ **)g_ro_page);
            CHECK(hr == WBEM_E_INVALID_PARAMETER_, "Enum::Clone(RO) hr=0x%08lx", (unsigned long)hr);
            WEnum_ *en2 = NULL;
            hr = en->v->Clone(en, &en2);
            CHECK(hr == S_OK && en2 != NULL, "Enum::Clone(RW) hr=0x%08lx", (unsigned long)hr);
            if (en2) en2->v->Release(en2);

            WObj_ *o = NULL;
            ULONG got = 0x5555u;
            hr = en->v->Next(en, 0, 1, (WObj_ **)g_ro_page, &got);
            CHECK(hr == WBEM_E_INVALID_PARAMETER_ && got == 0x5555u, "Enum::Next(RO objs) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            hr = en->v->Next(en, 0, 1, &o, &got);
            CHECK(hr == S_OK && got == 1 && o != NULL, "Enum::Next(RW) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            if (o) ((IUnknown *)o)->lpVtbl->Release((IUnknown *)o);
            en->v->Release(en);
        }

        /* ClassObject + IWbemObjectAccess + GetMethod/NextMethod + ReadPropertyValue + QualifierSet */
        WObj_ *proc_cls = NULL;
        hr = svc->v->GetObject(svc, b_proc, 0, NULL, &proc_cls, NULL);
        CHECK(hr == S_OK && proc_cls != NULL, "GetObject(Win32_Process) hr=0x%08lx", (unsigned long)hr);
        if (proc_cls) {
            WAccess_ *acc = NULL;
            hr = ((IUnknown *)proc_cls)->lpVtbl->QueryInterface((IUnknown *)proc_cls, &IID_IWbemObjectAccess_, (void **)&acc);
            CHECK(hr == S_OK && acc != NULL, "QI IWbemObjectAccess hr=0x%08lx", (unsigned long)hr);
            if (acc) {
                /* GetMethod multi-out non-clobber */
                WObj_ *in_s = (WObj_ *)(uintptr_t)0xDEADBEEFu;
                hr = acc->v->GetMethod(acc, L"Create", 0, &in_s, (WObj_ **)g_ro_page);
                CHECK(hr == WBEM_E_INVALID_PARAMETER_ && in_s == (WObj_ *)(uintptr_t)0xDEADBEEFu,
                      "GetMethod(in=RW, out=RO) clobber/hr=0x%08lx", (unsigned long)hr);

                /* NextMethod multi-out non-clobber */
                hr = acc->v->BeginMethodEnumeration(acc, 0);
                CHECK(hr == S_OK, "BeginMethodEnumeration hr=0x%08lx", (unsigned long)hr);
                BSTR mn_s = (BSTR)(uintptr_t)0xDEADBEEFu;
                hr = acc->v->NextMethod(acc, 0, &mn_s, &in_s, (WObj_ **)g_na_page);
                CHECK(hr == WBEM_E_INVALID_PARAMETER_ && mn_s == (BSTR)(uintptr_t)0xDEADBEEFu && in_s == (WObj_ *)(uintptr_t)0xDEADBEEFu,
                      "NextMethod(n=RW, in=RW, out=NA) clobber/hr=0x%08lx", (unsigned long)hr);
                acc->v->EndMethodEnumeration(acc);

                /* SpawnInstance -> Put string + dword + qword -> ReadPropertyValue non-clobber, ReadDWORD, ReadQWORD */
                WObj_ *inst_o = NULL;
                hr = acc->v->SpawnInstance(acc, 0, &inst_o);
                CHECK(hr == S_OK && inst_o != NULL, "SpawnInstance hr=0x%08lx", (unsigned long)hr);
                if (inst_o) {
                    WAccess_ *iacc = NULL;
                    hr = ((IUnknown *)inst_o)->lpVtbl->QueryInterface((IUnknown *)inst_o, &IID_IWbemObjectAccess_, (void **)&iacc);
                    if (SUCCEEDED(hr) && iacc) {
                        VARIANT v;
                        VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"hello");
                        iacc->v->Put(iacc, L"Name", 0, &v, 8);
                        VariantClear(&v);
                        v.vt = VT_I4; v.lVal = 0x1234;
                        iacc->v->Put(iacc, L"ProcessId", 0, &v, 19);
                        VariantClear(&v);

                        LONG cim_t = 0x7777, h_name = 0, h_pid = 0;
                        hr = iacc->v->GetPropertyHandle(iacc, L"Name", &cim_t, (LONG *)g_ro_page);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && cim_t == 0x7777, "GetPropertyHandle(handle=RO) clobber");
                        hr = iacc->v->GetPropertyHandle(iacc, L"Name", &cim_t, &h_name);
                        CHECK(hr == S_OK && h_name > 0, "GetPropertyHandle(Name) hr=0x%08lx h=%ld", (unsigned long)hr, (long)h_name);
                        hr = iacc->v->GetPropertyHandle(iacc, L"ProcessId", &cim_t, &h_pid);
                        CHECK(hr == S_OK && h_pid > 0, "GetPropertyHandle(ProcessId) hr=0x%08lx h=%ld", (unsigned long)hr, (long)h_pid);

                        /* ReadPropertyValue: RO data must NOT clobber *num_bytes */
                        LONG nb = 0x424242;
                        hr = iacc->v->ReadPropertyValue(iacc, h_name, 64, &nb, (BYTE *)g_ro_page);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && nb == 0x424242,
                              "ReadPropertyValue(str, RO data) clobbered num_bytes=0x%lx hr=0x%08lx", (unsigned long)nb, (unsigned long)hr);
                        hr = iacc->v->ReadPropertyValue(iacc, h_pid, 64, &nb, (BYTE *)g_ro_page);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && nb == 0x424242,
                              "ReadPropertyValue(u32, RO data) clobbered num_bytes=0x%lx hr=0x%08lx", (unsigned long)nb, (unsigned long)hr);
                        /* Size query (buf_size=0, data=NULL) still returns WBEM_E_BUFFER_TOO_SMALL + need */
                        hr = iacc->v->ReadPropertyValue(iacc, h_pid, 0, &nb, NULL);
                        CHECK(hr == WBEM_E_BUFFER_TOO_SMALL_ && nb == 4, "ReadPropertyValue size query hr=0x%08lx nb=%ld", (unsigned long)hr, (long)nb);

                        hr = iacc->v->ReadDWORD(iacc, h_pid, (DWORD *)g_ro_page);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "ReadDWORD(RO) hr=0x%08lx", (unsigned long)hr);
                        DWORD dv = 0;
                        hr = iacc->v->ReadDWORD(iacc, h_pid, &dv);
                        CHECK(hr == S_OK && dv == 0x1234, "ReadDWORD(RW) hr=0x%08lx dv=0x%lx", (unsigned long)hr, (unsigned long)dv);

                        /* Get multi-out non-clobber */
                        VARIANT gv; VariantInit(&gv); gv.vt = VT_I4; gv.lVal = 99;
                        hr = iacc->v->Get(iacc, L"Name", 0, &gv, (LONG *)g_ro_page, NULL);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && gv.vt == VT_I4 && gv.lVal == 99, "ClassObject::Get(type=RO) clobbered val");

                        /* QualifierSet::Get & Next multi-out non-clobber */
                        WQual_ *qs = NULL;
                        hr = iacc->v->GetQualifierSet(iacc, &qs);
                        if (SUCCEEDED(hr) && qs) {
                            hr = qs->v->Get(qs, L"dynamic", 0, &gv, (LONG *)g_ro_page);
                            CHECK(hr == WBEM_E_INVALID_PARAMETER_ && gv.vt == VT_I4 && gv.lVal == 99, "QualifierSet::Get(flavor=RO) clobbered val");
                            qs->v->BeginEnumeration(qs, 0);
                            BSTR qn_s = (BSTR)(uintptr_t)0xDEADBEEFu;
                            hr = qs->v->Next(qs, 0, &qn_s, &gv, (LONG *)g_na_page);
                            CHECK(hr == WBEM_E_INVALID_PARAMETER_ && qn_s == (BSTR)(uintptr_t)0xDEADBEEFu && gv.vt == VT_I4,
                                  "QualifierSet::Next(flavor=NA) clobbered earlier outs");
                            qs->v->EndEnumeration(qs);
                            qs->v->Release(qs);
                        }
                        iacc->v->Release(iacc);
                    }
                    ((IUnknown *)inst_o)->lpVtbl->Release((IUnknown *)inst_o);
                }
                acc->v->Release(acc);
            }
            ((IUnknown *)proc_cls)->lpVtbl->Release((IUnknown *)proc_cls);
        }

        /* Refresher multi-out non-clobber (AddObjectByPath & AddEnum with out=RW, id=RO) */
        WCfgRef_ *cfg = NULL;
        hr = CoCreateInstance(&CLSID_WbemRefresher_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemConfigureRefresher_, (void **)&cfg);
        CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance(Refresher) hr=0x%08lx", (unsigned long)hr);
        if (cfg) {
            WObj_ *ro_s = (WObj_ *)(uintptr_t)0xDEADBEEFu;
            hr = cfg->v->AddObjectByPath(cfg, svc, L"Win32_OperatingSystem=@", 0, NULL, &ro_s, (LONG *)g_ro_page);
            CHECK(hr == WBEM_E_INVALID_PARAMETER_ && ro_s == (WObj_ *)(uintptr_t)0xDEADBEEFu,
                  "Refresher::AddObjectByPath(out=RW, id=RO) clobbered out!");
            void *re_s = (void *)(uintptr_t)0xCAFEBABEu;
            hr = cfg->v->AddEnum(cfg, svc, L"Win32_OperatingSystem", 0, NULL, &re_s, (LONG *)g_na_page);
            CHECK(hr == WBEM_E_INVALID_PARAMETER_ && re_s == (void *)(uintptr_t)0xCAFEBABEu,
                  "Refresher::AddEnum(out=RW, id=NA) clobbered out!");
            cfg->v->Release(cfg);
        }

        SysFreeString(b_os);
        SysFreeString(b_proc);
        SysFreeString(b_wql);
        SysFreeString(b_q);
        svc->v->Release(svc);
    }

    /* IWbemContext::Next multi-out non-clobber + iterator rollback */
    WCtx_ *ctx = NULL;
    hr = CoCreateInstance(&CLSID_WbemContext_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext_, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL, "CoCreateInstance(WbemContext) hr=0x%08lx", (unsigned long)hr);
    if (ctx) {
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 42;
        hr = ctx->v->SetValue(ctx, L"TestKey", 0, &v);
        CHECK(hr == S_OK, "Context::SetValue hr=0x%08lx", (unsigned long)hr);
        ctx->v->BeginEnumeration(ctx, 0);
        BSTR kn_s = (BSTR)(uintptr_t)0xDEADBEEFu;
        hr = ctx->v->Next(ctx, 0, &kn_s, (VARIANT *)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && kn_s == (BSTR)(uintptr_t)0xDEADBEEFu,
              "Context::Next(name=RW, val=RO) clobbered name or wrong hr=0x%08lx", (unsigned long)hr);
        VARIANT ov; VariantInit(&ov); ov.vt = VT_I4; ov.lVal = 99;
        hr = ctx->v->Next(ctx, 0, (BSTR *)g_na_page, &ov);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_ && ov.vt == VT_I4 && ov.lVal == 99,
              "Context::Next(name=NA, val=RW) clobbered val or wrong hr=0x%08lx", (unsigned long)hr);
        /* Verify iterator was NOT advanced by failed Next calls */
        BSTR kn = NULL;
        VariantInit(&ov);
        hr = ctx->v->Next(ctx, 0, &kn, &ov);
        CHECK(hr == S_OK && kn != NULL && wcscmp(kn, L"TestKey") == 0 && ov.vt == VT_I4 && ov.lVal == 42,
              "Context::Next after failed probe hr=0x%08lx", (unsigned long)hr);
        if (kn) SysFreeString(kn);
        VariantClear(&ov);
        ctx->v->EndEnumeration(ctx);
        ctx->v->Release(ctx);
    }

    /* UnsecuredApartment CreateObjectStub / CreateSinkStub */
    WUnsec_ *ua = NULL;
    hr = CoCreateInstance(&CLSID_UnsecuredApartment_, NULL, CLSCTX_LOCAL_SERVER, &IID_IWbemUnsecuredApartment_, (void **)&ua);
    CHECK(hr == S_OK && ua != NULL, "CoCreateInstance(UnsecuredApartment) hr=0x%08lx", (unsigned long)hr);
    if (ua) {
        hr = ua->v->CreateObjectStub(ua, (IUnknown *)loc, (IUnknown **)g_ro_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "CreateObjectStub(RO) hr=0x%08lx", (unsigned long)hr);
        hr = ua->v->CreateSinkStub(ua, NULL, 0, NULL, (void **)g_na_page);
        CHECK(hr == WBEM_E_INVALID_PARAMETER_, "CreateSinkStub(NA) hr=0x%08lx", (unsigned long)hr);
        ua->v->Release(ua);
    }

    loc->v->Release(loc);

    /* Firmware tables on RO/NA */
    UINT need = GetSystemFirmwareTable(0x52534D42u, 0, NULL, 0);
    CHECK(need > 0, "GetSystemFirmwareTable('RSMB') size=%u", need);
    SetLastError(0);
    UINT r = GetSystemFirmwareTable(0x52534D42u, 0, g_ro_page, need + 64);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetSystemFirmwareTable(RO) r=%u err=%lu", r, (unsigned long)GetLastError());
    SetLastError(0);
    r = EnumSystemFirmwareTables(0x52534D42u, g_na_page, 64);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "EnumSystemFirmwareTables(NA) r=%u err=%lu", r, (unsigned long)GetLastError());
}

/* ---- wbemdisp GUIDs & minimal C vtables ---- */
DEF_GUID(CLSID_SWbemLocator_,       0x76a64158, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(CLSID_SWbemNamedValueSet_, 0x9aed384e, 0xce8b, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(CLSID_WinMGMTS_,           0x172bddf8, 0xceea, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);

DEF_GUID(IID_IObjectSafety_,        0xcb5bdc81, 0x93c1, 0x11cf, 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64);
DEF_GUID(IID_ISWbemLocator_,        0x76a6415b, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemSecurity_,       0xb54d66e6, 0x2287, 0x11d2, 0x8b, 0x33, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemPrivilegeSet_,   0x26ee67bf, 0x5804, 0x11d2, 0x8b, 0x4a, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemNamedValueSet_,  0xcf2376ea, 0xce8c, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemServices_,       0x76a6415c, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemObject_,         0x76a6415a, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(IID_ISWbemObjectPath_,     0x5791bc27, 0xce9c, 0x11d1, 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c);
DEF_GUID(IID_IParseDisplayName_,    0x0000011a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

typedef struct SWLoc_ SWLoc_;
typedef struct SWSec_ SWSec_;
typedef struct SWPrivSet_ SWPrivSet_;
typedef struct SWObjSafety_ SWObjSafety_;
typedef struct SWNvs_ SWNvs_;
typedef struct SWPath_ SWPath_;
typedef struct SWParse_ SWParse_;

struct SWObjSafety_ { struct {
    HRESULT (WINAPI *QI)(SWObjSafety_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWObjSafety_ *);
    ULONG (WINAPI *Release)(SWObjSafety_ *);
    HRESULT (WINAPI *GetInterfaceSafetyOptions)(SWObjSafety_ *, REFIID, DWORD *, DWORD *);
    HRESULT (WINAPI *SetInterfaceSafetyOptions)(SWObjSafety_ *, REFIID, DWORD, DWORD);
} *v; };

struct SWLoc_ { struct {
    HRESULT (WINAPI *QI)(SWLoc_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWLoc_ *);
    ULONG (WINAPI *Release)(SWLoc_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(SWLoc_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(SWLoc_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(SWLoc_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(SWLoc_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *ConnectServer)(SWLoc_ *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, void **);
    HRESULT (WINAPI *get_Security_)(SWLoc_ *, SWSec_ **);
} *v; };

struct SWSec_ { struct {
    HRESULT (WINAPI *QI)(SWSec_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWSec_ *);
    ULONG (WINAPI *Release)(SWSec_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(SWSec_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(SWSec_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(SWSec_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(SWSec_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_ImpersonationLevel)(SWSec_ *, LONG *);
    HRESULT (WINAPI *put_ImpersonationLevel)(SWSec_ *, LONG);
    HRESULT (WINAPI *get_AuthenticationLevel)(SWSec_ *, LONG *);
    HRESULT (WINAPI *put_AuthenticationLevel)(SWSec_ *, LONG);
    HRESULT (WINAPI *get_Privileges)(SWSec_ *, SWPrivSet_ **);
} *v; };

struct SWPrivSet_ { struct {
    HRESULT (WINAPI *QI)(SWPrivSet_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWPrivSet_ *);
    ULONG (WINAPI *Release)(SWPrivSet_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(SWPrivSet_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(SWPrivSet_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(SWPrivSet_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(SWPrivSet_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(SWPrivSet_ *, IUnknown **);
    HRESULT (WINAPI *Item)(SWPrivSet_ *, LONG, void **);
    HRESULT (WINAPI *get_Count)(SWPrivSet_ *, LONG *);
    HRESULT (WINAPI *Add)(SWPrivSet_ *, LONG, VARIANT_BOOL, void **);
    HRESULT (WINAPI *Remove)(SWPrivSet_ *, LONG);
    HRESULT (WINAPI *DeleteAll)(SWPrivSet_ *);
} *v; };

struct SWNvs_ { struct {
    HRESULT (WINAPI *QI)(SWNvs_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWNvs_ *);
    ULONG (WINAPI *Release)(SWNvs_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(SWNvs_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(SWNvs_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(SWNvs_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(SWNvs_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(SWNvs_ *, IUnknown **);
    HRESULT (WINAPI *Item)(SWNvs_ *, BSTR, LONG, void **);
    HRESULT (WINAPI *get_Count)(SWNvs_ *, LONG *);
    HRESULT (WINAPI *Add)(SWNvs_ *, BSTR, VARIANT *, LONG, void **);
    HRESULT (WINAPI *Remove)(SWNvs_ *, BSTR, LONG);
    HRESULT (WINAPI *Clone)(SWNvs_ *, SWNvs_ **);
} *v; };

struct SWParse_ { struct {
    HRESULT (WINAPI *QI)(SWParse_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(SWParse_ *);
    ULONG (WINAPI *Release)(SWParse_ *);
    HRESULT (WINAPI *ParseDisplayName)(SWParse_ *, IBindCtx *, LPOLESTR, ULONG *, IMoniker **);
} *v; };

static void test_wbemdisp(void)
{
    check_dgco("wbemdisp.dll", &CLSID_SWbemLocator_, 1, E_POINTER);

    SWLoc_ *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SWbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator_, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    check_qi_fault_safe("SWbemLocator->ISWbemLocator", (IUnknown *)loc, &IID_ISWbemLocator_);
    check_qi_fault_safe("SWbemLocator->IObjectSafety", (IUnknown *)loc, &IID_IObjectSafety_);

    /* IObjectSafety multi-out non-clobber + XMM preservation */
    SWObjSafety_ *safe = NULL;
    hr = loc->v->QI(loc, &IID_IObjectSafety_, (void **)&safe);
    CHECK(hr == S_OK && safe != NULL, "SWbemLocator->IObjectSafety hr=0x%08lx", (unsigned long)hr);
    if (safe) {
        DWORD sup = 0xAABBCCDDu, en = 0x11223344u;
        XMM_GUARD_BEGIN();
        hr = safe->v->GetInterfaceSafetyOptions(safe, &IID_IDispatch, &sup, (DWORD *)g_ro_page);
        XMM_GUARD_END("Safety::GetInterfaceSafetyOptions RO");
        CHECK(hr == E_POINTER && sup == 0xAABBCCDDu, "GetInterfaceSafetyOptions(enabled=RO) clobbered sup=0x%lx", (unsigned long)sup);

        XMM_GUARD_BEGIN();
        hr = safe->v->GetInterfaceSafetyOptions(safe, &IID_IDispatch, (DWORD *)g_na_page, &en);
        XMM_GUARD_END("Safety::GetInterfaceSafetyOptions NA");
        CHECK(hr == E_POINTER && en == 0x11223344u, "GetInterfaceSafetyOptions(supported=NA) clobbered en=0x%lx", (unsigned long)en);

        XMM_GUARD_BEGIN();
        hr = safe->v->GetInterfaceSafetyOptions(safe, &IID_IDispatch, &sup, &en);
        XMM_GUARD_END("Safety::GetInterfaceSafetyOptions RW");
        CHECK(hr == S_OK && sup == 3, "GetInterfaceSafetyOptions(RW) hr=0x%08lx sup=%lu", (unsigned long)hr, (unsigned long)sup);
        safe->v->Release(safe);
    }

    /* SWbemTypeInfo multi-out non-clobber: GetNames, GetDocumentation, GetDllEntry, GetContainingTypeLib */
    ITypeInfo *ti = NULL;
    hr = loc->v->GetTypeInfo(loc, 0, 0, (ITypeInfo **)g_ro_page);
    CHECK(hr == E_POINTER, "SWbemLocator::GetTypeInfo(RO) hr=0x%08lx", (unsigned long)hr);
    hr = loc->v->GetTypeInfo(loc, 0, 0, &ti);
    CHECK(hr == S_OK && ti != NULL, "SWbemLocator::GetTypeInfo(RW) hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        BSTR b_s = (BSTR)(uintptr_t)0xDEADBEEFu;
        hr = ti->lpVtbl->GetNames(ti, 1, &b_s, 1, (UINT *)g_ro_page);
        CHECK(hr == E_POINTER && b_s == (BSTR)(uintptr_t)0xDEADBEEFu, "SWbemTypeInfo::GetNames(pcNames=RO) clobbered rg");

        DWORD hc_s = 0x55AA55AAu;
        hr = ti->lpVtbl->GetDocumentation(ti, -1, &b_s, (BSTR *)g_ro_page, &hc_s, NULL);
        CHECK(hr == E_POINTER && b_s == (BSTR)(uintptr_t)0xDEADBEEFu && hc_s == 0x55AA55AAu,
              "SWbemTypeInfo::GetDocumentation(doc=RO) clobbered name/helpctx");

        hr = ti->lpVtbl->GetDllEntry(ti, 1, INVOKE_FUNC, &b_s, NULL, (WORD *)g_na_page);
        CHECK(hr == E_POINTER && b_s == (BSTR)(uintptr_t)0xDEADBEEFu,
              "SWbemTypeInfo::GetDllEntry(ord=NA) clobbered dll");

        ITypeLib *tl_s = (ITypeLib *)(uintptr_t)0xCAFEBABEu;
        hr = ti->lpVtbl->GetContainingTypeLib(ti, &tl_s, (UINT *)g_ro_page);
        CHECK(hr == E_POINTER && tl_s == (ITypeLib *)(uintptr_t)0xCAFEBABEu,
              "SWbemTypeInfo::GetContainingTypeLib(idx=RO) clobbered tl");

        UINT tidx = 99;
        hr = ti->lpVtbl->GetContainingTypeLib(ti, &tl_s, &tidx);
        CHECK(hr == (HRESULT)0x8002801dL && tl_s == NULL && tidx == 0,
              "SWbemTypeInfo::GetContainingTypeLib(RW) hr=0x%08lx tl=%p idx=%u", (unsigned long)hr, (void *)tl_s, tidx);
        ti->lpVtbl->Release(ti);
    }

    /* SWbemSecurity & SWbemPrivilegeSet (SysvScopedLock + ScopedLock + com_publish_owned) */
    SWSec_ *sec = NULL;
    hr = loc->v->get_Security_(loc, (SWSec_ **)g_ro_page);
    CHECK(hr == E_POINTER, "SWbemLocator::get_Security_(RO) hr=0x%08lx", (unsigned long)hr);
    hr = loc->v->get_Security_(loc, &sec);
    CHECK(hr == S_OK && sec != NULL, "SWbemLocator::get_Security_(RW) hr=0x%08lx", (unsigned long)hr);
    if (sec) {
        check_qi_fault_safe("SWbemSecurity->ISWbemSecurity", (IUnknown *)sec, &IID_ISWbemSecurity_);
        hr = sec->v->get_ImpersonationLevel(sec, (LONG *)g_ro_page);
        CHECK(hr == E_POINTER, "get_ImpersonationLevel(RO) hr=0x%08lx", (unsigned long)hr);

        SWPrivSet_ *ps = NULL;
        hr = sec->v->get_Privileges(sec, &ps);
        CHECK(hr == S_OK && ps != NULL, "get_Privileges hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            check_qi_fault_safe("SWbemPrivilegeSet", (IUnknown *)ps, &IID_ISWbemPrivilegeSet_);
            hr = ps->v->Add(ps, 1, VARIANT_TRUE, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "PrivilegeSet::Add(RO) hr=0x%08lx", (unsigned long)hr);
            void *p1 = NULL;
            XMM_GUARD_BEGIN();
            hr = ps->v->Add(ps, 1, VARIANT_TRUE, &p1);
            XMM_GUARD_END("PrivilegeSet::Add RW");
            CHECK(hr == S_OK && p1 != NULL, "PrivilegeSet::Add(RW) hr=0x%08lx", (unsigned long)hr);
            if (p1) ((IUnknown *)p1)->lpVtbl->Release((IUnknown *)p1);

            LONG cnt = -1;
            XMM_GUARD_BEGIN();
            hr = ps->v->get_Count(ps, &cnt);
            XMM_GUARD_END("PrivilegeSet::get_Count RW");
            CHECK(hr == S_OK && cnt == 1, "PrivilegeSet::get_Count hr=0x%08lx cnt=%ld", (unsigned long)hr, (long)cnt);
            hr = ps->v->get_Count(ps, (LONG *)g_na_page);
            CHECK(hr == E_POINTER, "PrivilegeSet::get_Count(NA) hr=0x%08lx", (unsigned long)hr);

            XMM_GUARD_BEGIN();
            hr = ps->v->Item(ps, 1, NULL);
            XMM_GUARD_END("PrivilegeSet::Item NULL");
            CHECK(hr == E_POINTER, "PrivilegeSet::Item(NULL) hr=0x%08lx", (unsigned long)hr);
            hr = ps->v->Item(ps, 1, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "PrivilegeSet::Item(RO) hr=0x%08lx", (unsigned long)hr);
            void *p2 = NULL;
            XMM_GUARD_BEGIN();
            hr = ps->v->Item(ps, 1, &p2);
            XMM_GUARD_END("PrivilegeSet::Item RW");
            CHECK(hr == S_OK && p2 != NULL, "PrivilegeSet::Item(RW) hr=0x%08lx", (unsigned long)hr);
            if (p2) ((IUnknown *)p2)->lpVtbl->Release((IUnknown *)p2);

            hr = ps->v->get__NewEnum(ps, (IUnknown **)g_na_page);
            CHECK(hr == E_POINTER, "PrivilegeSet::get__NewEnum(NA) hr=0x%08lx", (unsigned long)hr);
            IUnknown *enu = NULL;
            hr = ps->v->get__NewEnum(ps, &enu);
            CHECK(hr == S_OK && enu != NULL, "PrivilegeSet::get__NewEnum(RW) hr=0x%08lx", (unsigned long)hr);
            if (enu) enu->lpVtbl->Release(enu);
            ps->v->Release(ps);
        }
        sec->v->Release(sec);
    }

    /* SWbemNamedValueSet */
    SWNvs_ *nvs = NULL;
    hr = CoCreateInstance(&CLSID_SWbemNamedValueSet_, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemNamedValueSet_, (void **)&nvs);
    CHECK(hr == S_OK && nvs != NULL, "CoCreateInstance(SWbemNamedValueSet) hr=0x%08lx", (unsigned long)hr);
    if (nvs) {
        check_qi_fault_safe("SWbemNamedValueSet", (IUnknown *)nvs, &IID_ISWbemNamedValueSet_);
        hr = nvs->v->Clone(nvs, (SWNvs_ **)g_ro_page);
        CHECK(hr == E_POINTER, "NamedValueSet::Clone(RO) hr=0x%08lx", (unsigned long)hr);
        hr = nvs->v->get_Count(nvs, (LONG *)g_na_page);
        CHECK(hr == E_POINTER, "NamedValueSet::get_Count(NA) hr=0x%08lx", (unsigned long)hr);
        nvs->v->Release(nvs);
    }

    /* WinMGMTS IParseDisplayName multi-out non-clobber */
    SWParse_ *pdn = NULL;
    hr = CoCreateInstance(&CLSID_WinMGMTS_, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName_, (void **)&pdn);
    CHECK(hr == S_OK && pdn != NULL, "CoCreateInstance(WinMGMTS) hr=0x%08lx", (unsigned long)hr);
    if (pdn) {
        ULONG eaten = 0x77665544u;
        hr = pdn->v->ParseDisplayName(pdn, NULL, (LPOLESTR)L"winmgmts:root\\cimv2", &eaten, (IMoniker **)g_ro_page);
        CHECK(hr == E_POINTER && eaten == 0x77665544u, "WinMGMTS::ParseDisplayName(ppmk=RO) clobbered pchEaten=0x%lx", (unsigned long)eaten);
        IMoniker *mk_s = (IMoniker *)(uintptr_t)0xDEADBEEFu;
        hr = pdn->v->ParseDisplayName(pdn, NULL, (LPOLESTR)L"winmgmts:root\\cimv2", (ULONG *)g_na_page, &mk_s);
        CHECK(hr == E_POINTER && mk_s == (IMoniker *)(uintptr_t)0xDEADBEEFu, "WinMGMTS::ParseDisplayName(pchEaten=NA) clobbered ppmk");
        pdn->v->Release(pdn);
    }

    loc->v->Release(loc);
}

/* ---- ieframe_webbrowser GUIDs & minimal C vtables ---- */
DEF_GUID(CLSID_WebBrowser_,           0x8856f961, 0x340a, 0x11d0, 0xa9, 0x6b, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2);
DEF_GUID(CLSID_InternetExplorer_,     0x0002df01, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_InternetExplorerMgr_,  0xdf4fcc34, 0x067a, 0x4e0a, 0x83, 0x52, 0x4a, 0x1a, 0x50, 0x95, 0x34, 0x6e);

DEF_GUID(IID_IWebBrowser2_,           0xd30c1661, 0xcdaf, 0x11d0, 0x8a, 0x3e, 0x00, 0xc0, 0x4f, 0xc9, 0xe2, 0x6e);
DEF_GUID(IID_IOleObject_,             0x00000112, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IOleInPlaceObject_,      0x00000113, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IViewObject2_,           0x00000127, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IProvideClassInfo2_,     0xa6bc3ac0, 0xdbaa, 0x11ce, 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
DEF_GUID(IID_IConnPointCont_,         0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
DEF_GUID(IID_IConnPoint_,             0xb196b286, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
DEF_GUID(DIID_DWebBrowserEvents2_,    0x34a715a0, 0x6587, 0x11d0, 0x92, 0x4a, 0x00, 0x20, 0xaf, 0xc7, 0xac, 0x4d);
DEF_GUID(IID_IPersistStorage_,        0x0000010a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IPersistStreamInit_,     0x7fd52380, 0x4e07, 0x101b, 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13);
DEF_GUID(IID_ITargetFrame_,           0xd5f78c80, 0x5252, 0x11cf, 0x90, 0xfa, 0x00, 0xaa, 0x00, 0x42, 0x10, 0x6e);
DEF_GUID(IID_ITargetFrame2_,          0x86d52e11, 0x94a8, 0x11d0, 0x82, 0xaf, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38);
DEF_GUID(IID_IServiceProvider_,       0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
DEF_GUID(IID_IHTMLDocument2_,         0x332c4425, 0x26cb, 0x11d0, 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19);
DEF_GUID(IID_IHTMLWindow2_,           0x332c4427, 0x26cb, 0x11d0, 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19);
DEF_GUID(IID_IHTMLLocation_,          0x163bb1e0, 0x6e00, 0x11cf, 0x83, 0x7a, 0x48, 0xdc, 0x04, 0xc1, 0x00, 0x00);

typedef struct IETargetFrame_ IETargetFrame_;
struct IETargetFrame_ { struct {
    HRESULT (WINAPI *QI)(IETargetFrame_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IETargetFrame_ *);
    ULONG (WINAPI *Release)(IETargetFrame_ *);
    HRESULT (WINAPI *SetFrameName)(IETargetFrame_ *, LPCWSTR);
    HRESULT (WINAPI *GetFrameName)(IETargetFrame_ *, LPWSTR *);
    HRESULT (WINAPI *GetParentFrame)(IETargetFrame_ *, IUnknown **);
    HRESULT (WINAPI *FindFrame)(IETargetFrame_ *, LPCWSTR, IUnknown *, DWORD, IUnknown **);
    HRESULT (WINAPI *SetFrameSrc)(IETargetFrame_ *, LPCWSTR);
    HRESULT (WINAPI *GetFrameSrc)(IETargetFrame_ *, LPWSTR *);
    HRESULT (WINAPI *GetFramesContainer)(IETargetFrame_ *, void **);
    HRESULT (WINAPI *SetFrameOptions)(IETargetFrame_ *, DWORD);
    HRESULT (WINAPI *GetFrameOptions)(IETargetFrame_ *, DWORD *);
    HRESULT (WINAPI *SetFrameMargins)(IETargetFrame_ *, DWORD, DWORD);
    HRESULT (WINAPI *GetFrameMargins)(IETargetFrame_ *, DWORD *, DWORD *);
} *v; };

typedef struct IEViewObj2_ IEViewObj2_;
struct IEViewObj2_ { struct {
    HRESULT (WINAPI *QI)(IEViewObj2_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IEViewObj2_ *);
    ULONG (WINAPI *Release)(IEViewObj2_ *);
    HRESULT (WINAPI *Draw)(IEViewObj2_ *, DWORD, LONG, void *, void *, HDC, HDC, const void *, const void *, void *, ULONG_PTR);
    HRESULT (WINAPI *GetColorSet)(IEViewObj2_ *, DWORD, LONG, void *, void *, HDC, void **);
    HRESULT (WINAPI *Freeze)(IEViewObj2_ *, DWORD, LONG, void *, DWORD *);
    HRESULT (WINAPI *Unfreeze)(IEViewObj2_ *, DWORD);
    HRESULT (WINAPI *SetAdvise)(IEViewObj2_ *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetAdvise)(IEViewObj2_ *, DWORD *, DWORD *, void **);
    HRESULT (WINAPI *GetExtent)(IEViewObj2_ *, DWORD, LONG, void *, SIZEL *);
} *v; };

typedef struct IEProvCI2_ IEProvCI2_;
struct IEProvCI2_ { struct {
    HRESULT (WINAPI *QI)(IEProvCI2_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IEProvCI2_ *);
    ULONG (WINAPI *Release)(IEProvCI2_ *);
    HRESULT (WINAPI *GetClassInfo)(IEProvCI2_ *, ITypeInfo **);
    HRESULT (WINAPI *GetGUID)(IEProvCI2_ *, DWORD, GUID *);
} *v; };

typedef struct IECPC_ IECPC_;
typedef struct IECP_ IECP_;
struct IECPC_ { struct {
    HRESULT (WINAPI *QI)(IECPC_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IECPC_ *);
    ULONG (WINAPI *Release)(IECPC_ *);
    HRESULT (WINAPI *EnumConnectionPoints)(IECPC_ *, void **);
    HRESULT (WINAPI *FindConnectionPoint)(IECPC_ *, REFIID, IECP_ **);
} *v; };
struct IECP_ { struct {
    HRESULT (WINAPI *QI)(IECP_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IECP_ *);
    ULONG (WINAPI *Release)(IECP_ *);
    HRESULT (WINAPI *GetConnectionInterface)(IECP_ *, IID *);
    HRESULT (WINAPI *GetConnectionPointContainer)(IECP_ *, IECPC_ **);
} *v; };

typedef struct IEPersistSI_ IEPersistSI_;
struct IEPersistSI_ { struct {
    HRESULT (WINAPI *QI)(IEPersistSI_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IEPersistSI_ *);
    ULONG (WINAPI *Release)(IEPersistSI_ *);
    HRESULT (WINAPI *GetClassID)(IEPersistSI_ *, CLSID *);
    HRESULT (WINAPI *IsDirty)(IEPersistSI_ *);
    HRESULT (WINAPI *Load)(IEPersistSI_ *, IStream *);
    HRESULT (WINAPI *Save)(IEPersistSI_ *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IEPersistSI_ *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IEPersistSI_ *);
} *v; };

static void test_ieframe(void)
{
    check_dgco("ieframe.dll", &CLSID_WebBrowser_, 1, E_INVALIDARG);
    check_dgco("ieframe.dll", &CLSID_InternetExplorer_, 1, E_INVALIDARG);
    check_dgco("ieframe.dll", &CLSID_InternetExplorerMgr_, 1, E_INVALIDARG);

    IDispatch *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser_, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2_, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!wb) return;

    /* QI zero refcount leak across tearoffs */
    check_qi_fault_safe("WebBrowser->IWebBrowser2", (IUnknown *)wb, &IID_IWebBrowser2_);
    check_qi_fault_safe("WebBrowser->IOleObject", (IUnknown *)wb, &IID_IOleObject_);
    check_qi_fault_safe("WebBrowser->IOleInPlaceObject", (IUnknown *)wb, &IID_IOleInPlaceObject_);
    check_qi_fault_safe("WebBrowser->IViewObject2", (IUnknown *)wb, &IID_IViewObject2_);
    check_qi_fault_safe("WebBrowser->IProvideClassInfo2", (IUnknown *)wb, &IID_IProvideClassInfo2_);
    check_qi_fault_safe("WebBrowser->IConnectionPointContainer", (IUnknown *)wb, &IID_IConnPointCont_);
    check_qi_fault_safe("WebBrowser->IPersistStorage", (IUnknown *)wb, &IID_IPersistStorage_);
    check_qi_fault_safe("WebBrowser->IPersistStreamInit", (IUnknown *)wb, &IID_IPersistStreamInit_);
    check_qi_fault_safe("WebBrowser->ITargetFrame", (IUnknown *)wb, &IID_ITargetFrame_);
    check_qi_fault_safe("WebBrowser->ITargetFrame2", (IUnknown *)wb, &IID_ITargetFrame2_);
    check_qi_fault_safe("WebBrowser->IServiceProvider", (IUnknown *)wb, &IID_IServiceProvider_);

    /* IDispatch::GetTypeInfoCount on NULL/RO/NA/RW */
    XMM_GUARD_BEGIN();
    hr = wb->lpVtbl->GetTypeInfoCount(wb, NULL);
    XMM_GUARD_END("WebBrowser::GetTypeInfoCount NULL");
    CHECK(hr == E_POINTER, "WB::GetTypeInfoCount(NULL) hr=0x%08lx", (unsigned long)hr);
    hr = wb->lpVtbl->GetTypeInfoCount(wb, (UINT *)g_ro_page);
    CHECK(hr == E_POINTER, "WB::GetTypeInfoCount(RO) hr=0x%08lx", (unsigned long)hr);
    UINT tc = 99;
    hr = wb->lpVtbl->GetTypeInfoCount(wb, &tc);
    CHECK(hr == S_OK && tc == 0, "WB::GetTypeInfoCount(RW) hr=0x%08lx tc=%u", (unsigned long)hr, tc);

    /* ITargetFrame::SetFrameName + GetFrameName + GetFrameMargins multi-out non-clobber */
    IETargetFrame_ *tf = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_ITargetFrame_, (void **)&tf);
    CHECK(hr == S_OK && tf != NULL, "WB->ITargetFrame hr=0x%08lx", (unsigned long)hr);
    if (tf) {
        XMM_GUARD_BEGIN();
        hr = tf->v->SetFrameName(tf, L"main_frame");
        XMM_GUARD_END("TargetFrame::SetFrameName");
        CHECK(hr == S_OK, "SetFrameName hr=0x%08lx", (unsigned long)hr);
        hr = tf->v->GetFrameName(tf, (LPWSTR *)g_ro_page);
        CHECK(hr == E_POINTER, "GetFrameName(RO) hr=0x%08lx", (unsigned long)hr);
        LPWSTR fn = NULL;
        hr = tf->v->GetFrameName(tf, &fn);
        CHECK(hr == S_OK && fn != NULL && wcscmp(fn, L"main_frame") == 0, "GetFrameName(RW) hr=0x%08lx", (unsigned long)hr);
        if (fn) CoTaskMemFree(fn);

        DWORD mw = 0x11223344u, mh = 0x55667788u;
        hr = tf->v->GetFrameMargins(tf, &mw, (DWORD *)g_ro_page);
        CHECK(hr == E_POINTER && mw == 0x11223344u, "GetFrameMargins(h=RO) clobbered w=0x%lx", (unsigned long)mw);
        hr = tf->v->GetFrameMargins(tf, (DWORD *)g_na_page, &mh);
        CHECK(hr == E_POINTER && mh == 0x55667788u, "GetFrameMargins(w=NA) clobbered h=0x%lx", (unsigned long)mh);
        hr = tf->v->GetFrameMargins(tf, &mw, &mh);
        CHECK(hr == S_OK, "GetFrameMargins(RW) hr=0x%08lx", (unsigned long)hr);
        tf->v->Release(tf);
    }

    /* ITargetFrame2::SetFrameName XMM preservation (tail-call 0-spill check) */
    IETargetFrame_ *tf2 = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_ITargetFrame2_, (void **)&tf2);
    if (SUCCEEDED(hr) && tf2) {
        XMM_GUARD_BEGIN();
        hr = tf2->v->SetFrameName(tf2, L"frame2");
        XMM_GUARD_END("TargetFrame2::SetFrameName");
        CHECK(hr == S_OK, "TargetFrame2::SetFrameName hr=0x%08lx", (unsigned long)hr);
        tf2->v->Release(tf2);
    }

    /* IViewObject2::GetAdvise multi-out non-clobber */
    IEViewObj2_ *vo = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_IViewObject2_, (void **)&vo);
    if (SUCCEEDED(hr) && vo) {
        DWORD asp = 0x1234u, advf = 0x5678u;
        void *sink_s = (void *)(uintptr_t)0xDEADBEEFu;
        hr = vo->v->GetAdvise(vo, &asp, (DWORD *)g_ro_page, &sink_s);
        CHECK(hr == E_POINTER && asp == 0x1234u && sink_s == (void *)(uintptr_t)0xDEADBEEFu,
              "ViewObject2::GetAdvise(advf=RO) clobbered asp/sink");
        hr = vo->v->GetAdvise(vo, &asp, &advf, (void **)g_na_page);
        CHECK(hr == E_POINTER && asp == 0x1234u && advf == 0x5678u,
              "ViewObject2::GetAdvise(sink=NA) clobbered asp/advf");
        hr = vo->v->GetAdvise(vo, &asp, &advf, &sink_s);
        CHECK(hr == S_OK && sink_s == NULL, "ViewObject2::GetAdvise(RW) hr=0x%08lx", (unsigned long)hr);
        vo->v->Release(vo);
    }

    /* IConnectionPointContainer -> IConnectionPoint QI zero ref leak + methods */
    IECPC_ *cpc = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_IConnPointCont_, (void **)&cpc);
    if (SUCCEEDED(hr) && cpc) {
        hr = cpc->v->FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2_, (IECP_ **)g_ro_page);
        CHECK(hr == E_POINTER, "FindConnectionPoint(RO) hr=0x%08lx", (unsigned long)hr);
        IECP_ *cp = NULL;
        hr = cpc->v->FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2_, &cp);
        CHECK(hr == S_OK && cp != NULL, "FindConnectionPoint(RW) hr=0x%08lx", (unsigned long)hr);
        if (cp) {
            check_qi_fault_safe("WebBrowser ConnPoint->IConnectionPoint", (IUnknown *)cp, &IID_IConnPoint_);
            hr = cp->v->GetConnectionInterface(cp, (IID *)g_ro_page);
            CHECK(hr == E_POINTER, "ConnPoint::GetConnectionInterface(RO) hr=0x%08lx", (unsigned long)hr);
            hr = cp->v->GetConnectionPointContainer(cp, (IECPC_ **)g_na_page);
            CHECK(hr == E_POINTER, "ConnPoint::GetConnectionPointContainer(NA) hr=0x%08lx", (unsigned long)hr);
            cp->v->Release(cp);
        }
        cpc->v->Release(cpc);
    }

    /* IProvideClassInfo2 */
    IEProvCI2_ *pci = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_IProvideClassInfo2_, (void **)&pci);
    if (SUCCEEDED(hr) && pci) {
        hr = pci->v->GetClassInfo(pci, (ITypeInfo **)g_ro_page);
        CHECK(hr == E_POINTER, "ProvideClassInfo2::GetClassInfo(RO) hr=0x%08lx", (unsigned long)hr);
        hr = pci->v->GetGUID(pci, 1, (GUID *)g_na_page);
        CHECK(hr == E_POINTER, "ProvideClassInfo2::GetGUID(NA) hr=0x%08lx", (unsigned long)hr);
        GUID g = {0};
        hr = pci->v->GetGUID(pci, 1, &g);
        CHECK(hr == S_OK && IsEqualGUID(&g, &DIID_DWebBrowserEvents2_), "ProvideClassInfo2::GetGUID(RW) hr=0x%08lx", (unsigned long)hr);
        pci->v->Release(pci);
    }

    /* IPersistStreamInit */
    IEPersistSI_ *psi = NULL;
    hr = wb->lpVtbl->QueryInterface(wb, &IID_IPersistStreamInit_, (void **)&psi);
    if (SUCCEEDED(hr) && psi) {
        hr = psi->v->GetClassID(psi, (CLSID *)g_ro_page);
        CHECK(hr == E_POINTER, "PersistStreamInit::GetClassID(RO) hr=0x%08lx", (unsigned long)hr);
        hr = psi->v->GetSizeMax(psi, (ULARGE_INTEGER *)g_na_page);
        CHECK(hr == E_POINTER, "PersistStreamInit::GetSizeMax(NA) hr=0x%08lx", (unsigned long)hr);
        ULARGE_INTEGER uli = {{0}};
        hr = psi->v->GetSizeMax(psi, &uli);
        CHECK(hr == S_OK, "PersistStreamInit::GetSizeMax(RW) hr=0x%08lx", (unsigned long)hr);
        psi->v->Release(psi);
    }

    wb->lpVtbl->Release(wb);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_wmi();
    test_wbemdisp();
    test_ieframe();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H86_P3_COM14_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H86_P3_COM14_1440 OK (%d checks)\n", g_checks);
    return 0;
}
