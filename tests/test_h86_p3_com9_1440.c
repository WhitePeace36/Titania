/*
 * Focused dual-arch regression test for Bug Hunt 86 P3 COM9 (H84-AV-12 Part 9):
 * Fault-safe COM/BSTR/CoTaskMem/VARIANT/scalar out-parameter clears & publishes
 * across src/p3_nobuiltin_c.cpp and src/p123_com_classes.cpp.
 *
 * Covers:
 *  1. p3_nobuiltin_c.cpp (chakra.dll + npptools.dll):
 *     - DllGetClassObject / CreateChakraEngine / CreateNPPInterface on NULL, RO, NA
 *     - ChakraEngineComObj / JsHeapEnumObj / NppInterfaceObj QI zero refcount leak
 *     - Multi-out-param non-clobber: JsStringToPointer, JsGetTypedArrayInfo,
 *       JsGetTypedArrayStorage, GetStringsFromBlob, MarshalBlob
 *     - Exception preservation on fault: JsGetAndClearException(RO/NA) keeps JsHasException==true
 *     - Heap-enum rollback on fault: JsEnumerateHeap(RO/NA) keeps JsIsEnumeratingHeap==false
 *     - JsCreateThreadService(RO/NA) rollback, XMM6-15 preservation on x64
 *  2. p123_com_classes.cpp (ddrawex, winhttp, dpnet, msxml, msi, activeds, adsldp,
 *     ole32, oleaut32, comsvcs, packager):
 *     - Per-DLL DllGetClassObject on NULL, RO, NA
 *     - SimpleDispTypeInfoObj / SimpleTypeCompObj: GetNames, GetDocumentation, GetDllEntry,
 *       GetContainingTypeLib, BindType, Bind multi-out-param non-clobber & zero ref leak
 *     - XMLDocument / XMLElement / XMLElement2 / XMLElementCollection / IEnumVARIANT:
 *       QI zero ref leak, exact E_INVALIDARG vs E_POINTER parity, getAttribute BSTR rollback
 *     - Pathname / DNWithBinary / ADSystemInfo (GetTrees SAFEARRAY rollback) /
 *       ADsNamespace (QI, Get/GetEx VARIANT rollback, OpenDSObject) / LdapParse (multi-out)
 *     - PackagerMoniker / NewMoniker (QI, Reduce zero ref leak, IROTData::GetComparisonData
 *       & ParseDisplayName multi-out non-clobber)
 *     - DispenserManager (GetContext multi-out non-clobber) / SharedPropertyGroupManager &
 *       SharedPropertyGroup & SharedProperty (multi-out non-clobber + get_Value VARIANT rollback)
 *     - StdOleLink & Package (QI, GetMiscStatus parity, GetExtent) / WinHttpRequest / MsiInstaller
 *     - XMM6-15 preservation on x64 across all calls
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

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(CLSID_DirectDrawFactory_,          0x4FD2A832, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEF_GUID(CLSID_WinHttpRequest_,             0x2087C2F4, 0x2CEF, 0x4953, 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95);
DEF_GUID(CLSID_XMLDocument_,                0xCFC399AF, 0xD876, 0x11D0, 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
DEF_GUID(CLSID_MsiInstaller_,               0x000C1090, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_DNWithBinary_,               0x7E99C0A3, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(CLSID_Pathname_,                   0x080D0D78, 0xF421, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
DEF_GUID(CLSID_ADSystemInfo_,               0x50B6327F, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
DEF_GUID(CLSID_ADs_,                        0x228D9A82, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);
DEF_GUID(CLSID_LDAP_,                       0x228D9A81, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);
DEF_GUID(CLSID_PackagerMoniker_,            0x00000308, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_StdOleLink_,                 0x00000300, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_DispenserManager_,           0xECABB0C0, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
DEF_GUID(CLSID_NewMoniker_,                 0xECABAFC6, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
DEF_GUID(CLSID_SharedPropertyGroupManager_, 0x2A005C11, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(CLSID_Package_,                    0xF20DA720, 0xC02F, 0x11CE, 0x92, 0x7B, 0x08, 0x00, 0x09, 0x5A, 0xE3, 0x40);

DEF_GUID(IID_IWinHttpRequest_,              0x016FE2EC, 0xB2C8, 0x45F8, 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B);
DEF_GUID(IID_IXMLDocument_,                 0xF52E2B61, 0x18A1, 0x11D1, 0xB1, 0x05, 0x00, 0x80, 0x5F, 0x49, 0x91, 0x6B);
DEF_GUID(IID_IXMLDocument2_,                0x2B8DE2FE, 0x8D2D, 0x11D1, 0xB2, 0xFC, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0xA9);
DEF_GUID(IID_IXMLElement_,                  0x3F7F31AC, 0xE15F, 0x11D0, 0x9C, 0x25, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
DEF_GUID(IID_IXMLElement2_,                 0x2B8DE2FF, 0x8D2D, 0x11D1, 0xB2, 0xFC, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0xA9);
DEF_GUID(IID_IXMLElementCollection_,        0x65725580, 0x9B5D, 0x11D0, 0x9B, 0xFE, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
DEF_GUID(IID_IPersistStreamInit_,           0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
DEF_GUID(IID_IADsDNWithBinary_,             0x7E99C0A2, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(IID_IADsPathname_,                 0xD592AED4, 0xF420, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
DEF_GUID(IID_IADsADSystemInfo_,             0x5BB11929, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
DEF_GUID(IID_IADs_,                         0xFD8256D0, 0xFD15, 0x11CE, 0xAB, 0xC4, 0x02, 0x60, 0x8C, 0x9E, 0x75, 0x53);
DEF_GUID(IID_IADsOpenDSObject_,             0xDDF2891E, 0x0F9C, 0x11D0, 0x8A, 0xD4, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03);
DEF_GUID(IID_IDispenserManager_,            0x5CB31E10, 0x2B5F, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
DEF_GUID(IID_ISharedProperty_,              0x2A005C01, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(IID_ISharedPropertyGroup_,         0x2A005C07, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(IID_ISharedPropertyGroupManager_,  0x2A005C0D, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(IID_IOleLink_,                     0x0000011D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IActiveScriptProfilerHeapEnum_,0x32E4694E, 0x0D37, 0x419B, 0xB9, 0x3D, 0xFA, 0x20, 0xDE, 0xD6, 0xDD, 0xE7);
DEF_GUID(IID_IActiveScript_,                0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);

/* ---- Minimal C vtables for custom p123 COM interfaces ---- */
typedef struct IXMLElementCollection_C IXMLElementCollection_C;
typedef struct IXMLElement_C IXMLElement_C;
typedef struct IXMLElement2_C IXMLElement2_C;
typedef struct IXMLDocument_C IXMLDocument_C;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElementCollection_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElementCollection_C *);
    ULONG   (WINAPI *Release)(IXMLElementCollection_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElementCollection_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElementCollection_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElementCollection_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElementCollection_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_length)(IXMLElementCollection_C *, LONG);
    HRESULT (WINAPI *get_length)(IXMLElementCollection_C *, LONG *);
    HRESULT (WINAPI *get__newEnum)(IXMLElementCollection_C *, IUnknown **);
    HRESULT (WINAPI *item)(IXMLElementCollection_C *, VARIANT, VARIANT, IDispatch **);
} IXMLElementCollection_Vtbl;
struct IXMLElementCollection_C { const IXMLElementCollection_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElement_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElement_C *);
    ULONG   (WINAPI *Release)(IXMLElement_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElement_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElement_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElement_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElement_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXMLElement_C *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *get_parent)(IXMLElement_C *, IXMLElement_C **);
    HRESULT (WINAPI *setAttribute)(IXMLElement_C *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXMLElement_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *get_children)(IXMLElement_C *, IXMLElementCollection_C **);
    HRESULT (WINAPI *get_type)(IXMLElement_C *, LONG *);
    HRESULT (WINAPI *get_text)(IXMLElement_C *, BSTR *);
    HRESULT (WINAPI *put_text)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *addChild)(IXMLElement_C *, IXMLElement_C *, LONG, LONG);
    HRESULT (WINAPI *removeChild)(IXMLElement_C *, IXMLElement_C *);
} IXMLElement_Vtbl;
struct IXMLElement_C { const IXMLElement_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElement2_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElement2_C *);
    ULONG   (WINAPI *Release)(IXMLElement2_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElement2_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElement2_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElement2_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElement2_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXMLElement2_C *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXMLElement2_C *, BSTR);
    HRESULT (WINAPI *get_parent)(IXMLElement2_C *, IXMLElement2_C **);
    HRESULT (WINAPI *setAttribute)(IXMLElement2_C *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXMLElement2_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXMLElement2_C *, BSTR);
    HRESULT (WINAPI *get_children)(IXMLElement2_C *, IXMLElementCollection_C **);
    HRESULT (WINAPI *get_type)(IXMLElement2_C *, LONG *);
    HRESULT (WINAPI *get_text)(IXMLElement2_C *, BSTR *);
    HRESULT (WINAPI *put_text)(IXMLElement2_C *, BSTR);
    HRESULT (WINAPI *addChild)(IXMLElement2_C *, IXMLElement2_C *, LONG, LONG);
    HRESULT (WINAPI *removeChild)(IXMLElement2_C *, IXMLElement2_C *);
    HRESULT (WINAPI *get_attributes)(IXMLElement2_C *, IXMLElementCollection_C **);
} IXMLElement2_Vtbl;
struct IXMLElement2_C { const IXMLElement2_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLDocument_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLDocument_C *);
    ULONG   (WINAPI *Release)(IXMLDocument_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLDocument_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLDocument_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLDocument_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLDocument_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXMLDocument_C *, IXMLElement_C **);
    HRESULT (WINAPI *get_fileSize)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_fileModifiedDate)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_fileUpdatedDate)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_URL)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *put_URL)(IXMLDocument_C *, BSTR);
    HRESULT (WINAPI *get_mimeType)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_readyState)(IXMLDocument_C *, LONG *);
    HRESULT (WINAPI *get_charset)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *put_charset)(IXMLDocument_C *, BSTR);
    HRESULT (WINAPI *get_version)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_doctype)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_dtdURL)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *createElement)(IXMLDocument_C *, VARIANT, VARIANT, IXMLElement_C **);
} IXMLDocument_Vtbl;
struct IXMLDocument_C { const IXMLDocument_Vtbl *lpVtbl; };

typedef struct IADsPathname_C IADsPathname_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsPathname_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsPathname_C *);
    ULONG   (WINAPI *Release)(IADsPathname_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsPathname_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsPathname_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsPathname_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsPathname_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Set)(IADsPathname_C *, BSTR, LONG);
    HRESULT (WINAPI *SetDisplayType)(IADsPathname_C *, LONG);
    HRESULT (WINAPI *Retrieve)(IADsPathname_C *, LONG, BSTR *);
    HRESULT (WINAPI *GetNumElements)(IADsPathname_C *, LONG *);
    HRESULT (WINAPI *GetElement)(IADsPathname_C *, LONG, BSTR *);
    HRESULT (WINAPI *AddLeafElement)(IADsPathname_C *, BSTR);
    HRESULT (WINAPI *RemoveLeafElement)(IADsPathname_C *);
    HRESULT (WINAPI *CopyPath)(IADsPathname_C *, IDispatch **);
    HRESULT (WINAPI *GetEscapedElement)(IADsPathname_C *, LONG, BSTR, BSTR *);
    HRESULT (WINAPI *get_EscapedMode)(IADsPathname_C *, LONG *);
    HRESULT (WINAPI *put_EscapedMode)(IADsPathname_C *, LONG);
} IADsPathname_Vtbl;
struct IADsPathname_C { const IADsPathname_Vtbl *lpVtbl; };

typedef struct IADsADSystemInfo_C IADsADSystemInfo_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsADSystemInfo_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsADSystemInfo_C *);
    ULONG   (WINAPI *Release)(IADsADSystemInfo_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsADSystemInfo_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsADSystemInfo_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsADSystemInfo_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsADSystemInfo_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_SiteName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_DomainShortName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_DomainDNSName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_ForestDNSName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_PDCRoleOwner)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_SchemaRoleOwner)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_IsNativeMode)(IADsADSystemInfo_C *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetAnyDCName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *GetDCSiteName)(IADsADSystemInfo_C *, BSTR, BSTR *);
    HRESULT (WINAPI *RefreshSchemaCache)(IADsADSystemInfo_C *);
    HRESULT (WINAPI *GetTrees)(IADsADSystemInfo_C *, VARIANT *);
} IADsADSystemInfo_Vtbl;
struct IADsADSystemInfo_C { const IADsADSystemInfo_Vtbl *lpVtbl; };

typedef struct IADs_C IADs_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADs_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADs_C *);
    ULONG   (WINAPI *Release)(IADs_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADs_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADs_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADs_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADs_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(IADs_C *, BSTR *);
    HRESULT (WINAPI *get_Class)(IADs_C *, BSTR *);
    HRESULT (WINAPI *get_GUID)(IADs_C *, BSTR *);
    HRESULT (WINAPI *get_ADsPath)(IADs_C *, BSTR *);
    HRESULT (WINAPI *get_Parent)(IADs_C *, BSTR *);
    HRESULT (WINAPI *get_Schema)(IADs_C *, BSTR *);
    HRESULT (WINAPI *GetInfo)(IADs_C *);
    HRESULT (WINAPI *SetInfo)(IADs_C *);
    HRESULT (WINAPI *Get)(IADs_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *Put)(IADs_C *, BSTR, VARIANT);
    HRESULT (WINAPI *GetEx)(IADs_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *PutEx)(IADs_C *, LONG, BSTR, VARIANT);
    HRESULT (WINAPI *GetInfoEx)(IADs_C *, VARIANT, LONG);
} IADs_Vtbl;
struct IADs_C { const IADs_Vtbl *lpVtbl; };

typedef struct IADsOpenDSObject_C IADsOpenDSObject_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsOpenDSObject_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsOpenDSObject_C *);
    ULONG   (WINAPI *Release)(IADsOpenDSObject_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsOpenDSObject_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsOpenDSObject_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsOpenDSObject_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsOpenDSObject_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *OpenDSObject)(IADsOpenDSObject_C *, BSTR, BSTR, BSTR, LONG, IDispatch **);
} IADsOpenDSObject_Vtbl;
struct IADsOpenDSObject_C { const IADsOpenDSObject_Vtbl *lpVtbl; };

typedef struct IDispenserManager_C IDispenserManager_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispenserManager_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispenserManager_C *);
    ULONG   (WINAPI *Release)(IDispenserManager_C *);
    HRESULT (WINAPI *RegisterDispenser)(IDispenserManager_C *, void *, const WCHAR *, void **);
    HRESULT (WINAPI *GetContext)(IDispenserManager_C *, DWORD_PTR *, DWORD_PTR *);
} IDispenserManager_Vtbl;
struct IDispenserManager_C { const IDispenserManager_Vtbl *lpVtbl; };

typedef struct ISharedProperty_C ISharedProperty_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedProperty_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedProperty_C *);
    ULONG   (WINAPI *Release)(ISharedProperty_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedProperty_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedProperty_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedProperty_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedProperty_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(ISharedProperty_C *, VARIANT *);
    HRESULT (WINAPI *put_Value)(ISharedProperty_C *, VARIANT);
} ISharedProperty_Vtbl;
struct ISharedProperty_C { const ISharedProperty_Vtbl *lpVtbl; };

typedef struct ISharedPropertyGroup_C ISharedPropertyGroup_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedPropertyGroup_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropertyGroup_C *);
    ULONG   (WINAPI *Release)(ISharedPropertyGroup_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropertyGroup_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropertyGroup_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropertyGroup_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropertyGroup_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyByPosition)(ISharedPropertyGroup_C *, INT, VARIANT_BOOL *, ISharedProperty_C **);
    HRESULT (WINAPI *get_PropertyByPosition)(ISharedPropertyGroup_C *, INT, ISharedProperty_C **);
    HRESULT (WINAPI *CreateProperty)(ISharedPropertyGroup_C *, BSTR, VARIANT_BOOL *, ISharedProperty_C **);
    HRESULT (WINAPI *get_Property)(ISharedPropertyGroup_C *, BSTR, ISharedProperty_C **);
} ISharedPropertyGroup_Vtbl;
struct ISharedPropertyGroup_C { const ISharedPropertyGroup_Vtbl *lpVtbl; };

typedef struct ISharedPropertyGroupManager_C ISharedPropertyGroupManager_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedPropertyGroupManager_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropertyGroupManager_C *);
    ULONG   (WINAPI *Release)(ISharedPropertyGroupManager_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropertyGroupManager_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropertyGroupManager_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropertyGroupManager_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropertyGroupManager_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyGroup)(ISharedPropertyGroupManager_C *, BSTR, LONG *, LONG *, VARIANT_BOOL *, ISharedPropertyGroup_C **);
    HRESULT (WINAPI *get_Group)(ISharedPropertyGroupManager_C *, BSTR, ISharedPropertyGroup_C **);
    HRESULT (WINAPI *get__NewEnum)(ISharedPropertyGroupManager_C *, IUnknown **);
} ISharedPropertyGroupManager_Vtbl;
struct ISharedPropertyGroupManager_C { const ISharedPropertyGroupManager_Vtbl *lpVtbl; };

typedef struct IWinHttpRequest_C IWinHttpRequest_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWinHttpRequest_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWinHttpRequest_C *);
    ULONG   (WINAPI *Release)(IWinHttpRequest_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWinHttpRequest_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWinHttpRequest_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWinHttpRequest_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWinHttpRequest_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *SetProxy)(IWinHttpRequest_C *, LONG, VARIANT, VARIANT);
    HRESULT (WINAPI *SetCredentials)(IWinHttpRequest_C *, BSTR, BSTR, LONG);
    HRESULT (WINAPI *Open)(IWinHttpRequest_C *, BSTR, BSTR, VARIANT);
    HRESULT (WINAPI *SetRequestHeader)(IWinHttpRequest_C *, BSTR, BSTR);
    HRESULT (WINAPI *GetResponseHeader)(IWinHttpRequest_C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *Send)(IWinHttpRequest_C *, VARIANT);
    HRESULT (WINAPI *get_Status)(IWinHttpRequest_C *, LONG *);
    HRESULT (WINAPI *get_StatusText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseBody)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_ResponseStream)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_Option)(IWinHttpRequest_C *, LONG, VARIANT *);
    HRESULT (WINAPI *put_Option)(IWinHttpRequest_C *, LONG, VARIANT);
    HRESULT (WINAPI *WaitForResponse)(IWinHttpRequest_C *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *Abort)(IWinHttpRequest_C *);
    HRESULT (WINAPI *SetTimeouts)(IWinHttpRequest_C *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetClientCertificate)(IWinHttpRequest_C *, BSTR);
    HRESULT (WINAPI *SetAutoLogonPolicy)(IWinHttpRequest_C *, LONG);
} IWinHttpRequest_Vtbl;
struct IWinHttpRequest_C { const IWinHttpRequest_Vtbl *lpVtbl; };

/* ================================================================== Part 1: p3_nobuiltin_c */

static void test_p3_nobuiltin_c(void)
{
    HMODULE hChakra = LoadLibraryA("chakra.dll");
    HMODULE hNpp = LoadLibraryA("npptools.dll");
    CHECK(hChakra != NULL && hNpp != NULL, "LoadLibrary chakra/npptools");
    if (!hChakra || !hNpp) return;

    typedef HRESULT (WINAPI *fn_DllGCO)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CreateChakraEngine)(const GUID *, void **);
    typedef uint32_t (WINAPI *fn_JsCreateRuntime)(uint32_t, void *, void **);
    typedef uint32_t (WINAPI *fn_JsDisposeRuntime)(void *);
    typedef uint32_t (WINAPI *fn_JsCreateContext)(void *, void **);
    typedef uint32_t (WINAPI *fn_JsGetCurrentContext)(void **);
    typedef uint32_t (WINAPI *fn_JsSetCurrentContext)(void *);
    typedef uint32_t (WINAPI *fn_JsPointerToString)(const WCHAR *, size_t, void **);
    typedef uint32_t (WINAPI *fn_JsStringToPointer)(void *, const WCHAR **, size_t *);
    typedef uint32_t (WINAPI *fn_JsCreateArrayBuffer)(uint32_t, void **);
    typedef uint32_t (WINAPI *fn_JsCreateTypedArray)(uint32_t, void *, uint32_t, uint32_t, void **);
    typedef uint32_t (WINAPI *fn_JsGetTypedArrayInfo)(void *, uint32_t *, void **, uint32_t *, uint32_t *);
    typedef uint32_t (WINAPI *fn_JsGetTypedArrayStorage)(void *, uint8_t **, uint32_t *, uint32_t *, int *);
    typedef uint32_t (WINAPI *fn_JsCreateError)(void *, void **);
    typedef uint32_t (WINAPI *fn_JsSetException)(void *);
    typedef uint32_t (WINAPI *fn_JsHasException)(bool *);
    typedef uint32_t (WINAPI *fn_JsGetAndClearException)(void **);
    typedef uint32_t (WINAPI *fn_JsEnumerateHeap)(void **);
    typedef uint32_t (WINAPI *fn_JsIsEnumeratingHeap)(bool *);
    typedef uint32_t (WINAPI *fn_JsCreateThreadService)(void *, void **);

    fn_DllGCO pChakraGCO = (fn_DllGCO)(void *)GetProcAddress(hChakra, "DllGetClassObject");
    fn_CreateChakraEngine pCreateEngine = (fn_CreateChakraEngine)(void *)GetProcAddress(hChakra, "CreateChakraEngine");
    fn_JsCreateRuntime pJsCreateRuntime = (fn_JsCreateRuntime)(void *)GetProcAddress(hChakra, "JsCreateRuntime");
    fn_JsDisposeRuntime pJsDisposeRuntime = (fn_JsDisposeRuntime)(void *)GetProcAddress(hChakra, "JsDisposeRuntime");
    fn_JsCreateContext pJsCreateContext = (fn_JsCreateContext)(void *)GetProcAddress(hChakra, "JsCreateContext");
    fn_JsGetCurrentContext pJsGetCurrentContext = (fn_JsGetCurrentContext)(void *)GetProcAddress(hChakra, "JsGetCurrentContext");
    fn_JsSetCurrentContext pJsSetCurrentContext = (fn_JsSetCurrentContext)(void *)GetProcAddress(hChakra, "JsSetCurrentContext");
    fn_JsPointerToString pJsPointerToString = (fn_JsPointerToString)(void *)GetProcAddress(hChakra, "JsPointerToString");
    fn_JsStringToPointer pJsStringToPointer = (fn_JsStringToPointer)(void *)GetProcAddress(hChakra, "JsStringToPointer");
    fn_JsCreateArrayBuffer pJsCreateArrayBuffer = (fn_JsCreateArrayBuffer)(void *)GetProcAddress(hChakra, "JsCreateArrayBuffer");
    fn_JsCreateTypedArray pJsCreateTypedArray = (fn_JsCreateTypedArray)(void *)GetProcAddress(hChakra, "JsCreateTypedArray");
    fn_JsGetTypedArrayInfo pJsGetTypedArrayInfo = (fn_JsGetTypedArrayInfo)(void *)GetProcAddress(hChakra, "JsGetTypedArrayInfo");
    fn_JsGetTypedArrayStorage pJsGetTypedArrayStorage = (fn_JsGetTypedArrayStorage)(void *)GetProcAddress(hChakra, "JsGetTypedArrayStorage");
    fn_JsCreateError pJsCreateError = (fn_JsCreateError)(void *)GetProcAddress(hChakra, "JsCreateError");
    fn_JsSetException pJsSetException = (fn_JsSetException)(void *)GetProcAddress(hChakra, "JsSetException");
    fn_JsHasException pJsHasException = (fn_JsHasException)(void *)GetProcAddress(hChakra, "JsHasException");
    fn_JsGetAndClearException pJsGetAndClearException = (fn_JsGetAndClearException)(void *)GetProcAddress(hChakra, "JsGetAndClearException");
    fn_JsEnumerateHeap pJsEnumerateHeap = (fn_JsEnumerateHeap)(void *)GetProcAddress(hChakra, "JsEnumerateHeap");
    fn_JsIsEnumeratingHeap pJsIsEnumeratingHeap = (fn_JsIsEnumeratingHeap)(void *)GetProcAddress(hChakra, "JsIsEnumeratingHeap");
    fn_JsCreateThreadService pJsCreateThreadService = (fn_JsCreateThreadService)(void *)GetProcAddress(hChakra, "JsCreateThreadService");

    CHECK(pChakraGCO && pCreateEngine && pJsCreateRuntime && pJsGetTypedArrayInfo &&
          pJsGetTypedArrayStorage && pJsEnumerateHeap && pJsCreateThreadService, "resolve chakra exports");

    /* 1a. chakra DllGetClassObject & CreateChakraEngine fault safety + QI refcount parity */
    XMM_GUARD_BEGIN();
    CHECK(pChakraGCO(&IID_IUnknown, &IID_IClassFactory, NULL) == E_POINTER, "chakra GCO(NULL)");
    CHECK(pChakraGCO(&IID_IUnknown, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "chakra GCO(RO)");
    CHECK(pChakraGCO(&IID_IUnknown, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "chakra GCO(NA)");
    CHECK(pCreateEngine(&IID_IUnknown, NULL) == E_POINTER, "CreateChakraEngine(NULL)");
    CHECK(pCreateEngine(&IID_IUnknown, (void **)g_ro_page) == E_POINTER, "CreateChakraEngine(RO)");
    CHECK(pCreateEngine(&IID_IUnknown, (void **)g_na_page) == E_POINTER, "CreateChakraEngine(NA)");
    XMM_GUARD_END("chakra factories");

    IUnknown *eng = NULL;
    CHECK(pCreateEngine(&IID_IUnknown, (void **)&eng) == S_OK && eng != NULL, "CreateChakraEngine(RW)");
    if (eng) {
        check_qi_fault_safe("ChakraEngineComObj(IUnknown)", eng, &IID_IUnknown);
        void *no_if = (void *)(uintptr_t)0xDEADBEEFu;
        CHECK(eng->lpVtbl->QueryInterface(eng, &IID_IActiveScript_, &no_if) == E_NOINTERFACE && no_if == NULL,
              "ChakraEngineComObj(IActiveScript)==E_NOINTERFACE + NULL clear");
        eng->lpVtbl->Release(eng);
    }

    /* 1b. JSRT runtime/context + multi-out non-clobber + rollback on fault */
    void *rt = NULL, *ctx = NULL;
    XMM_GUARD_BEGIN();
    CHECK(pJsCreateRuntime(0, NULL, (void **)g_ro_page) != 0, "JsCreateRuntime(RO)");
    CHECK(pJsCreateRuntime(0, NULL, (void **)g_na_page) != 0, "JsCreateRuntime(NA)");
    CHECK(pJsCreateRuntime(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime(RW)");
    XMM_GUARD_END("JsCreateRuntime");

    if (rt) {
        CHECK(pJsCreateContext(rt, (void **)g_ro_page) != 0, "JsCreateContext(RO)");
        CHECK(pJsCreateContext(rt, &ctx) == 0 && ctx != NULL, "JsCreateContext(RW)");
        CHECK(pJsSetCurrentContext(ctx) == 0, "JsSetCurrentContext");
        CHECK(pJsGetCurrentContext((void **)g_ro_page) != 0, "JsGetCurrentContext(RO)");
        CHECK(pJsGetCurrentContext((void **)g_na_page) != 0, "JsGetCurrentContext(NA)");

        /* JsStringToPointer multi-out non-clobber */
        void *jstr = NULL;
        CHECK(pJsPointerToString(L"hello", 5, &jstr) == 0 && jstr != NULL, "JsPointerToString");
        const WCHAR *s_sent = (const WCHAR *)(uintptr_t)0xCAFEBABEu;
        XMM_GUARD_BEGIN();
        CHECK(pJsStringToPointer(jstr, &s_sent, (size_t *)g_ro_page) != 0, "JsStringToPointer(str, RO len)");
        XMM_GUARD_END("JsStringToPointer(RO)");
        CHECK(s_sent == (const WCHAR *)(uintptr_t)0xCAFEBABEu, "JsStringToPointer non-clobber str=%p", (void *)s_sent);

        /* JsGetTypedArrayInfo & JsGetTypedArrayStorage multi-out non-clobber */
        void *ab = NULL, *ta = NULL;
        CHECK(pJsCreateArrayBuffer(16, &ab) == 0 && ab != NULL, "JsCreateArrayBuffer");
        CHECK(pJsCreateTypedArray(5 /* JsArrayTypeUint32 */, ab, 4, 2, &ta) == 0 && ta != NULL, "JsCreateTypedArray");
        uint32_t ta_type = 0x11111111u, ta_off = 0x22222222u, ta_len = 0x33333333u;
        void *ta_ab = (void *)(uintptr_t)0xDEADBEEFu;
        XMM_GUARD_BEGIN();
        CHECK(pJsGetTypedArrayInfo(ta, &ta_type, &ta_ab, &ta_off, (uint32_t *)g_ro_page) != 0, "JsGetTypedArrayInfo(RO byteLen)");
        XMM_GUARD_END("JsGetTypedArrayInfo(RO)");
        CHECK(ta_type == 0x11111111u && ta_ab == (void *)(uintptr_t)0xDEADBEEFu && ta_off == 0x22222222u,
              "JsGetTypedArrayInfo non-clobber type=0x%x ab=%p off=0x%x", ta_type, ta_ab, ta_off);
        CHECK(pJsGetTypedArrayInfo(ta, &ta_type, &ta_ab, &ta_off, &ta_len) == 0 && ta_type == 5 && ta_off == 4 && ta_len == 8,
              "JsGetTypedArrayInfo(RW) type=%u off=%u len=%u", ta_type, ta_off, ta_len);

        uint8_t *st_buf = (uint8_t *)(uintptr_t)0xDEADBEEFu;
        uint32_t st_len = 0x44444444u, st_type = 0x55555555u;
        int st_es = 0x66666666;
        XMM_GUARD_BEGIN();
        CHECK(pJsGetTypedArrayStorage(ta, &st_buf, &st_len, &st_type, (int *)g_ro_page) != 0, "JsGetTypedArrayStorage(RO elemSize)");
        XMM_GUARD_END("JsGetTypedArrayStorage(RO)");
        CHECK(st_buf == (uint8_t *)(uintptr_t)0xDEADBEEFu && st_len == 0x44444444u && st_type == 0x55555555u,
              "JsGetTypedArrayStorage non-clobber");
        CHECK(pJsGetTypedArrayStorage(ta, &st_buf, &st_len, &st_type, &st_es) == 0 && st_buf != NULL && st_len == 8 && st_es == 4,
              "JsGetTypedArrayStorage(RW)");

        /* JsGetAndClearException preserves exception state when out-param faults */
        void *errv = NULL;
        CHECK(pJsCreateError(jstr, &errv) == 0 && errv != NULL, "JsCreateError");
        CHECK(pJsSetException(errv) == 0, "JsSetException");
        bool has_ex = false;
        CHECK(pJsGetAndClearException((void **)g_ro_page) != 0, "JsGetAndClearException(RO)");
        CHECK(pJsHasException(&has_ex) == 0 && has_ex == true, "JsGetAndClearException(RO) preserves exception");
        void *got_ex = NULL;
        CHECK(pJsGetAndClearException(&got_ex) == 0 && got_ex != NULL, "JsGetAndClearException(RW)");
        CHECK(pJsHasException(&has_ex) == 0 && has_ex == false, "JsGetAndClearException(RW) clears exception");

        /* JsEnumerateHeap rollback on RO/NA + JsHeapEnumObj QI fault safety */
        bool is_enum = true;
        XMM_GUARD_BEGIN();
        CHECK(pJsEnumerateHeap((void **)g_ro_page) != 0, "JsEnumerateHeap(RO)");
        CHECK(pJsEnumerateHeap((void **)g_na_page) != 0, "JsEnumerateHeap(NA)");
        XMM_GUARD_END("JsEnumerateHeap(fault)");
        CHECK(pJsIsEnumeratingHeap(&is_enum) == 0 && is_enum == false, "JsEnumerateHeap(RO/NA) rolled back enumerating_heap");
        IUnknown *he = NULL;
        CHECK(pJsEnumerateHeap((void **)&he) == 0 && he != NULL, "JsEnumerateHeap(RW)");
        if (he) {
            CHECK(pJsIsEnumeratingHeap(&is_enum) == 0 && is_enum == true, "JsIsEnumeratingHeap==true");
            check_qi_fault_safe("JsHeapEnumObj(IUnknown)", he, &IID_IUnknown);
            void *no_if = (void *)(uintptr_t)0xDEADBEEFu;
            CHECK(he->lpVtbl->QueryInterface(he, &IID_IActiveScriptProfilerHeapEnum_, &no_if) == E_NOINTERFACE && no_if == NULL,
                  "JsHeapEnumObj(unknown)==E_NOINTERFACE + NULL clear");
            he->lpVtbl->Release(he);
            CHECK(pJsIsEnumeratingHeap(&is_enum) == 0 && is_enum == false, "JsIsEnumeratingHeap==false after Release");
        }

        /* JsCreateThreadService fault rollback */
        CHECK(pJsCreateThreadService((void *)(uintptr_t)test_p3_nobuiltin_c, (void **)g_ro_page) != 0, "JsCreateThreadService(RO)");
        CHECK(pJsCreateThreadService((void *)(uintptr_t)test_p3_nobuiltin_c, (void **)g_na_page) != 0, "JsCreateThreadService(NA)");

        pJsSetCurrentContext(NULL);
        pJsDisposeRuntime(rt);
    }

    /* 1c. npptools.dll fault safety, multi-out non-clobber & NppInterfaceObj QI */
    typedef DWORD (WINAPI *fn_CreateBlob)(void **);
    typedef DWORD (WINAPI *fn_DestroyBlob)(void *);
    typedef DWORD (WINAPI *fn_SetStringInBlob)(void *, const char *, const char *, const char *, const char *);
    typedef DWORD (WINAPI *fn_GetStringFromBlob)(void *, const char *, const char *, const char *, const char **);
    typedef DWORD (WINAPI *fn_GetStringsFromBlob)(void *, const char *, const char *, const char *, WORD *, const char ***);
    typedef DWORD (WINAPI *fn_MarshalBlob)(void *, DWORD *, BYTE **);
    typedef DWORD (WINAPI *fn_CreateNPPInterface)(void *, const GUID *, void **);

    fn_CreateBlob pCreateBlob = (fn_CreateBlob)(void *)GetProcAddress(hNpp, "CreateBlob");
    fn_DestroyBlob pDestroyBlob = (fn_DestroyBlob)(void *)GetProcAddress(hNpp, "DestroyBlob");
    fn_SetStringInBlob pSetStr = (fn_SetStringInBlob)(void *)GetProcAddress(hNpp, "SetStringInBlob");
    fn_GetStringFromBlob pGetStr = (fn_GetStringFromBlob)(void *)GetProcAddress(hNpp, "GetStringFromBlob");
    fn_GetStringsFromBlob pGetStrs = (fn_GetStringsFromBlob)(void *)GetProcAddress(hNpp, "GetStringsFromBlob");
    fn_MarshalBlob pMarshalBlob = (fn_MarshalBlob)(void *)GetProcAddress(hNpp, "MarshalBlob");
    fn_CreateNPPInterface pCreateNPP = (fn_CreateNPPInterface)(void *)GetProcAddress(hNpp, "CreateNPPInterface");
    CHECK(pCreateBlob && pDestroyBlob && pSetStr && pGetStr && pGetStrs && pMarshalBlob && pCreateNPP, "resolve npptools exports");

    XMM_GUARD_BEGIN();
    CHECK(pCreateBlob(NULL) != 0, "CreateBlob(NULL)");
    CHECK(pCreateBlob((void **)g_ro_page) != 0, "CreateBlob(RO)");
    CHECK(pCreateBlob((void **)g_na_page) != 0, "CreateBlob(NA)");
    XMM_GUARD_END("CreateBlob(fault)");

    void *blob = NULL;
    CHECK(pCreateBlob(&blob) == 0 && blob != NULL, "CreateBlob(RW)");
    if (blob) {
        CHECK(pSetStr(blob, "own", "cat", "tag", "val1") == 0, "SetStringInBlob");
        CHECK(pGetStr(blob, "own", "cat", "tag", (const char **)g_ro_page) != 0, "GetStringFromBlob(RO)");
        CHECK(pGetStr(blob, "own", "cat", "tag", (const char **)g_na_page) != 0, "GetStringFromBlob(NA)");

        WORD cnt_sent = 0x5A5Au;
        XMM_GUARD_BEGIN();
        CHECK(pGetStrs(blob, "own", "cat", "tag", &cnt_sent, (const char ***)g_ro_page) != 0, "GetStringsFromBlob(RO arr)");
        XMM_GUARD_END("GetStringsFromBlob(RO)");
        CHECK(cnt_sent == 0x5A5Au, "GetStringsFromBlob non-clobber cnt=0x%x", cnt_sent);

        DWORD sz_sent = 0xA5A5A5A5u;
        XMM_GUARD_BEGIN();
        CHECK(pMarshalBlob(blob, &sz_sent, (BYTE **)g_ro_page) != 0, "MarshalBlob(RO buf)");
        XMM_GUARD_END("MarshalBlob(RO)");
        CHECK(sz_sent == 0xA5A5A5A5u, "MarshalBlob non-clobber sz=0x%lx", (unsigned long)sz_sent);

        XMM_GUARD_BEGIN();
        CHECK(pCreateNPP(blob, &IID_IUnknown, NULL) != 0, "CreateNPPInterface(NULL)");
        CHECK(pCreateNPP(blob, &IID_IUnknown, (void **)g_ro_page) != 0, "CreateNPPInterface(RO)");
        CHECK(pCreateNPP(blob, &IID_IUnknown, (void **)g_na_page) != 0, "CreateNPPInterface(NA)");
        XMM_GUARD_END("CreateNPPInterface(fault)");

        IUnknown *npp = NULL;
        CHECK(pCreateNPP(blob, &IID_IUnknown, (void **)&npp) == 0 && npp != NULL, "CreateNPPInterface(RW)");
        if (npp) {
            check_qi_fault_safe("NppInterfaceObj", npp, &IID_IUnknown);
            npp->lpVtbl->Release(npp);
        }
        pDestroyBlob(blob);
    }
}

/* ================================================================== Part 2: p123_com_classes */

static void test_dll_gco_fault(const char *dll, const GUID *clsid)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL, "LoadLibrary(%s)", dll);
    if (!h) return;
    typedef HRESULT (WINAPI *fn_GCO)(const GUID *, const GUID *, void **);
    fn_GCO pGCO = (fn_GCO)(void *)GetProcAddress(h, "DllGetClassObject");
    CHECK(pGCO != NULL, "%s!DllGetClassObject", dll);
    if (!pGCO) return;
    XMM_GUARD_BEGIN();
    CHECK(pGCO(clsid, &IID_IClassFactory, NULL) == E_POINTER, "%s GCO(NULL)", dll);
    CHECK(pGCO(clsid, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "%s GCO(RO)", dll);
    CHECK(pGCO(clsid, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "%s GCO(NA)", dll);
    XMM_GUARD_END(dll);
}

static void test_p123_com_classes(void)
{
    /* 2a. Per-DLL DllGetClassObject fault safety */
    test_dll_gco_fault("ddrawex.dll", &CLSID_DirectDrawFactory_);
    test_dll_gco_fault("msxml.dll", &CLSID_XMLDocument_);
    test_dll_gco_fault("activeds.dll", &CLSID_Pathname_);
    test_dll_gco_fault("adsldp.dll", &CLSID_ADSystemInfo_);
    test_dll_gco_fault("comsvcs.dll", &CLSID_NewMoniker_);
    test_dll_gco_fault("packager.dll", &CLSID_Package_);

    /* 2b. XMLDocument + SimpleDispTypeInfoObj + SimpleTypeCompObj + XMLElement/2 + Collection/Enum */
    IXMLDocument_C *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDocument_, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance XMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        check_qi_fault_safe("XmlDocumentObj(IXMLDocument)", (IUnknown *)doc, &IID_IXMLDocument_);
        check_qi_fault_safe("XmlDocumentObj(IXMLDocument2)", (IUnknown *)doc, &IID_IXMLDocument2_);
        check_qi_fault_safe("XmlDocumentObj(IPersistStreamInit)", (IUnknown *)doc, &IID_IPersistStreamInit_);

        /* GetTypeInfoCount / GetTypeInfo -> SimpleDispTypeInfoObj & SimpleTypeCompObj */
        XMM_GUARD_BEGIN();
        CHECK(doc->lpVtbl->GetTypeInfoCount(doc, NULL) == E_POINTER, "XmlDoc GetTypeInfoCount(NULL)");
        CHECK(doc->lpVtbl->GetTypeInfoCount(doc, (UINT *)g_ro_page) == E_POINTER, "XmlDoc GetTypeInfoCount(RO)");
        CHECK(doc->lpVtbl->GetTypeInfoCount(doc, (UINT *)g_na_page) == E_POINTER, "XmlDoc GetTypeInfoCount(NA)");
        CHECK(doc->lpVtbl->GetTypeInfo(doc, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "XmlDoc GetTypeInfo(RO)");
        XMM_GUARD_END("XmlDoc TypeInfo");

        ITypeInfo *ti = NULL;
        CHECK(doc->lpVtbl->GetTypeInfo(doc, 0, 0, &ti) == S_OK && ti != NULL, "XmlDoc GetTypeInfo(RW)");
        if (ti) {
            check_qi_fault_safe("SimpleDispTypeInfoObj", (IUnknown *)ti, &IID_ITypeInfo);
            CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)g_ro_page) == E_POINTER, "TypeInfo GetTypeAttr(RO)");
            CHECK(ITypeInfo_GetFuncDesc(ti, 0, (FUNCDESC **)g_ro_page) == E_POINTER, "TypeInfo GetFuncDesc(RO)");

            /* GetNames multi-out non-clobber: valid pcNames + RO rgBstrNames */
            UINT cnt_sent = 0x7777u;
            XMM_GUARD_BEGIN();
            CHECK(ITypeInfo_GetNames(ti, 0x10065, (BSTR *)g_ro_page, 1, &cnt_sent) == E_POINTER, "TypeInfo GetNames(RO bstr)");
            XMM_GUARD_END("TypeInfo GetNames(RO)");
            CHECK(cnt_sent == 0x7777u, "TypeInfo GetNames non-clobber pcNames=0x%x", cnt_sent);

            /* GetDocumentation multi-out non-clobber: valid pName + RO pHelpCtx */
            BSTR b_sent = (BSTR)(uintptr_t)0xCAFEBABEu;
            XMM_GUARD_BEGIN();
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &b_sent, NULL, (DWORD *)g_ro_page, NULL) == E_POINTER,
                  "TypeInfo GetDocumentation(RO helpCtx)");
            XMM_GUARD_END("TypeInfo GetDocumentation(RO)");
            CHECK(b_sent == (BSTR)(uintptr_t)0xCAFEBABEu, "TypeInfo GetDocumentation non-clobber pName=%p", (void *)b_sent);

            /* GetContainingTypeLib multi-out non-clobber */
            ITypeLib *tl_sent = (ITypeLib *)(uintptr_t)0xDEADBEEFu;
            CHECK(ITypeInfo_GetContainingTypeLib(ti, &tl_sent, (UINT *)g_ro_page) == E_POINTER, "GetContainingTypeLib(RO idx)");
            CHECK(tl_sent == (ITypeLib *)(uintptr_t)0xDEADBEEFu, "GetContainingTypeLib non-clobber");

            /* GetTypeComp -> BindType & Bind multi-out non-clobber + zero refcount leak */
            ITypeComp *tc = NULL;
            CHECK(ITypeInfo_GetTypeComp(ti, (ITypeComp **)g_ro_page) == E_POINTER, "TypeInfo GetTypeComp(RO)");
            CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "TypeInfo GetTypeComp(RW)");
            if (tc) {
                ITypeInfo *bt_sent = (ITypeInfo *)(uintptr_t)0xCAFEBABEu;
                CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"root", 0, &bt_sent, (ITypeComp **)g_ro_page) == E_POINTER,
                      "TypeComp BindType(RO ppTComp)");
                CHECK(bt_sent == (ITypeInfo *)(uintptr_t)0xCAFEBABEu, "TypeComp BindType non-clobber");

                ULONG ti_base = peek_refcount((IUnknown *)ti);
                ITypeInfo *b_ti = (ITypeInfo *)(uintptr_t)0xCAFEBABEu;
                DESCKIND b_dk = (DESCKIND)0x12345678;
                XMM_GUARD_BEGIN();
                CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"root", 0, 0, &b_ti, &b_dk, (BINDPTR *)g_ro_page) == E_POINTER,
                      "TypeComp Bind(RO pBindPtr)");
                XMM_GUARD_END("TypeComp Bind(RO)");
                CHECK(b_ti == (ITypeInfo *)(uintptr_t)0xCAFEBABEu && b_dk == (DESCKIND)0x12345678,
                      "TypeComp Bind non-clobber ti=%p dk=0x%x", (void *)b_ti, (unsigned)b_dk);
                CHECK(peek_refcount((IUnknown *)ti) == ti_base, "TypeComp Bind(RO) zero ti ref leak");
                ITypeComp_Release(tc);
            }
            ITypeInfo_Release(ti);
        }

        /* XMLDocument::createElement + XMLElement::getAttribute BSTR rollback + XMLElement2::get_attributes */
        VARIANT vt, vtag;
        VariantInit(&vt); vt.vt = VT_I4; vt.lVal = 0;
        VariantInit(&vtag); vtag.vt = VT_BSTR; vtag.bstrVal = SysAllocString(L"root");
        CHECK(doc->lpVtbl->createElement(doc, vt, vtag, NULL) == E_INVALIDARG, "XmlDoc createElement(NULL)==E_INVALIDARG");
        CHECK(doc->lpVtbl->createElement(doc, vt, vtag, (IXMLElement_C **)g_ro_page) == E_POINTER, "XmlDoc createElement(RO)");
        IXMLElement_C *el = NULL;
        CHECK(doc->lpVtbl->createElement(doc, vt, vtag, &el) == S_OK && el != NULL, "XmlDoc createElement(RW)");
        if (el) {
            check_qi_fault_safe("XmlElemObj(IXMLElement)", (IUnknown *)el, &IID_IXMLElement_);
            check_qi_fault_safe("XmlElemObj(IXMLElement2)", (IUnknown *)el, &IID_IXMLElement2_);
            BSTR ak = SysAllocString(L"k");
            VARIANT av; VariantInit(&av); av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"val");
            CHECK(el->lpVtbl->setAttribute(el, ak, av) == S_OK, "XmlElem setAttribute");
            XMM_GUARD_BEGIN();
            CHECK(el->lpVtbl->getAttribute(el, ak, NULL) == E_INVALIDARG, "XmlElem getAttribute(NULL)==E_INVALIDARG");
            CHECK(el->lpVtbl->getAttribute(el, ak, (VARIANT *)g_ro_page) == E_POINTER, "XmlElem getAttribute(RO)");
            CHECK(el->lpVtbl->getAttribute(el, ak, (VARIANT *)g_na_page) == E_POINTER, "XmlElem getAttribute(NA)");
            XMM_GUARD_END("XmlElem getAttribute");
            VariantClear(&av);
            SysFreeString(ak);

            IXMLElement2_C *el2 = NULL;
            if (el->lpVtbl->QueryInterface(el, &IID_IXMLElement2_, (void **)&el2) == S_OK && el2) {
                CHECK(el2->lpVtbl->get_attributes(el2, (IXMLElementCollection_C **)g_ro_page) == E_POINTER, "XmlElem2 get_attributes(RO)");
                IXMLElementCollection_C *ac = NULL;
                CHECK(el2->lpVtbl->get_attributes(el2, &ac) == S_OK && ac != NULL, "XmlElem2 get_attributes(RW)");
                if (ac) {
                    CHECK(ac->lpVtbl->get__newEnum(ac, (IUnknown **)g_ro_page) == E_POINTER, "XmlAttrCol get__newEnum(RO)");
                    IUnknown *enu = NULL;
                    CHECK(ac->lpVtbl->get__newEnum(ac, &enu) == S_OK && enu != NULL, "XmlAttrCol get__newEnum(RW)");
                    if (enu) {
                        IEnumVARIANT *ev = NULL;
                        if (enu->lpVtbl->QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev) {
                            CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_ro_page) == E_POINTER, "VariantEnum Clone(RO)");
                            IEnumVARIANT_Release(ev);
                        }
                        enu->lpVtbl->Release(enu);
                    }
                    ac->lpVtbl->Release(ac);
                }
                el2->lpVtbl->Release(el2);
            }
            el->lpVtbl->Release(el);
        }
        VariantClear(&vtag);
        doc->lpVtbl->Release(doc);
    }

    /* 2c. Pathname & ADSystemInfo & ADsNamespace & LdapParse */
    IADsPathname_C *pn = NULL;
    if (CoCreateInstance(&CLSID_Pathname_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsPathname_, (void **)&pn) == S_OK && pn) {
        CHECK(pn->lpVtbl->GetNumElements(pn, (LONG *)g_ro_page) == E_POINTER, "Pathname GetNumElements(RO)");
        CHECK(pn->lpVtbl->CopyPath(pn, (IDispatch **)g_ro_page) == E_POINTER, "Pathname CopyPath(RO)");
        CHECK(pn->lpVtbl->get_EscapedMode(pn, (LONG *)g_ro_page) == E_POINTER, "Pathname get_EscapedMode(RO)");
        pn->lpVtbl->Release(pn);
    } else CHECK(0, "CoCreateInstance Pathname");

    IADsADSystemInfo_C *asi = NULL;
    if (CoCreateInstance(&CLSID_ADSystemInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsADSystemInfo_, (void **)&asi) == S_OK && asi) {
        XMM_GUARD_BEGIN();
        CHECK(asi->lpVtbl->get_IsNativeMode(asi, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "ADSystemInfo get_IsNativeMode(RO)");
        CHECK(asi->lpVtbl->GetTrees(asi, (VARIANT *)g_ro_page) == E_POINTER, "ADSystemInfo GetTrees(RO)");
        CHECK(asi->lpVtbl->GetTrees(asi, (VARIANT *)g_na_page) == E_POINTER, "ADSystemInfo GetTrees(NA)");
        XMM_GUARD_END("ADSystemInfo");
        VARIANT trees; VariantInit(&trees);
        CHECK(asi->lpVtbl->GetTrees(asi, &trees) == S_OK && trees.vt == (VT_ARRAY | VT_VARIANT), "ADSystemInfo GetTrees(RW)");
        VariantClear(&trees);
        asi->lpVtbl->Release(asi);
    } else CHECK(0, "CoCreateInstance ADSystemInfo");

    IADsOpenDSObject_C *ads_open = NULL;
    if (CoCreateInstance(&CLSID_ADs_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsOpenDSObject_, (void **)&ads_open) == S_OK && ads_open) {
        check_qi_fault_safe("ADsNamespace(IADsOpenDSObject)", (IUnknown *)ads_open, &IID_IADsOpenDSObject_);
        check_qi_fault_safe("ADsNamespace(IADs)", (IUnknown *)ads_open, &IID_IADs_);
        BSTR lp = SysAllocString(L"LDAP:");
        CHECK(ads_open->lpVtbl->OpenDSObject(ads_open, lp, NULL, NULL, 0, (IDispatch **)g_ro_page) == E_POINTER, "ADsNamespace OpenDSObject(RO)");
        SysFreeString(lp);
        IADs_C *iads = NULL;
        if (ads_open->lpVtbl->QueryInterface(ads_open, &IID_IADs_, (void **)&iads) == S_OK && iads) {
            BSTR pk = SysAllocString(L"prop1");
            VARIANT pv; VariantInit(&pv); pv.vt = VT_BSTR; pv.bstrVal = SysAllocString(L"hello");
            CHECK(iads->lpVtbl->Put(iads, pk, pv) == S_OK, "IADs Put");
            CHECK(iads->lpVtbl->Get(iads, pk, (VARIANT *)g_ro_page) == E_POINTER, "IADs Get(RO)");
            CHECK(iads->lpVtbl->GetEx(iads, pk, (VARIANT *)g_ro_page) == E_POINTER, "IADs GetEx(RO)");
            VariantClear(&pv);
            SysFreeString(pk);
            iads->lpVtbl->Release(iads);
        }
        ads_open->lpVtbl->Release(ads_open);
    } else CHECK(0, "CoCreateInstance ADs");

    IParseDisplayName *ldap = NULL;
    if (CoCreateInstance(&CLSID_LDAP_, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&ldap) == S_OK && ldap) {
        IMoniker *mk_sent = (IMoniker *)(uintptr_t)0xCAFEBABEu;
        XMM_GUARD_BEGIN();
        CHECK(IParseDisplayName_ParseDisplayName(ldap, NULL, (LPOLESTR)L"LDAP:", (ULONG *)g_ro_page, &mk_sent) == E_POINTER,
              "LdapParse ParseDisplayName(RO pchEaten)");
        XMM_GUARD_END("LdapParse(RO)");
        CHECK(mk_sent == (IMoniker *)(uintptr_t)0xCAFEBABEu, "LdapParse non-clobber ppmkOut=%p", (void *)mk_sent);
        IParseDisplayName_Release(ldap);
    } else CHECK(0, "CoCreateInstance LDAP");

    /* 2d. PackagerMoniker & NewMoniker: Reduce zero ref leak + multi-out non-clobber */
    IMoniker *pmk = NULL;
    if (CoCreateInstance(&CLSID_PackagerMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pmk) == S_OK && pmk) {
        ULONG base = peek_refcount((IUnknown *)pmk);
        XMM_GUARD_BEGIN();
        CHECK(IMoniker_Reduce(pmk, NULL, 0, NULL, (IMoniker **)g_ro_page) == E_POINTER, "PackagerMoniker Reduce(RO)");
        CHECK(IMoniker_Reduce(pmk, NULL, 0, NULL, (IMoniker **)g_na_page) == E_POINTER, "PackagerMoniker Reduce(NA)");
        XMM_GUARD_END("PackagerMoniker Reduce");
        CHECK(peek_refcount((IUnknown *)pmk) == base, "PackagerMoniker Reduce(RO/NA) zero ref leak");

        ULONG eaten_sent = 0x5A5A5A5Au;
        CHECK(IMoniker_ParseDisplayName(pmk, NULL, NULL, (LPOLESTR)L"x", &eaten_sent, (IMoniker **)g_ro_page) == E_POINTER,
              "PackagerMoniker ParseDisplayName(RO ppmkOut)");
        CHECK(eaten_sent == 0x5A5A5A5Au, "PackagerMoniker ParseDisplayName non-clobber pchEaten=0x%lx", (unsigned long)eaten_sent);
        IMoniker_Release(pmk);
    } else CHECK(0, "CoCreateInstance PackagerMoniker");

    IMoniker *nmk = NULL;
    if (CoCreateInstance(&CLSID_NewMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&nmk) == S_OK && nmk) {
        check_qi_fault_safe("NewMoniker(IMoniker)", (IUnknown *)nmk, &IID_IMoniker);
        check_qi_fault_safe("NewMoniker(IROTData)", (IUnknown *)nmk, &IID_IROTData);
        check_qi_fault_safe("NewMoniker(IParseDisplayName)", (IUnknown *)nmk, &IID_IParseDisplayName);

        ULONG base = peek_refcount((IUnknown *)nmk);
        CHECK(IMoniker_Reduce(nmk, NULL, 0, NULL, (IMoniker **)g_ro_page) == E_POINTER, "NewMoniker Reduce(RO)");
        CHECK(peek_refcount((IUnknown *)nmk) == base, "NewMoniker Reduce(RO) zero ref leak");

        IROTData *rot = NULL;
        if (IMoniker_QueryInterface(nmk, &IID_IROTData, (void **)&rot) == S_OK && rot) {
            ULONG cb_sent = 0x87654321u;
            XMM_GUARD_BEGIN();
            CHECK(IROTData_GetComparisonData(rot, (BYTE *)g_ro_page, 64, &cb_sent) == E_POINTER, "NewMoniker GetComparisonData(RO pbData)");
            XMM_GUARD_END("NewMoniker GetComparisonData");
            CHECK(cb_sent == 0x87654321u, "NewMoniker GetComparisonData non-clobber pcbData=0x%lx", (unsigned long)cb_sent);
            BYTE buf[64] = {0};
            ULONG cb_out = 0;
            CHECK(IROTData_GetComparisonData(rot, buf, sizeof(buf), &cb_out) == S_OK && cb_out == sizeof(GUID) * 2,
                  "NewMoniker GetComparisonData(RW)");
            IROTData_Release(rot);
        }

        IMoniker *mk_sent = (IMoniker *)(uintptr_t)0xCAFEBABEu;
        CHECK(IMoniker_ParseDisplayName(nmk, NULL, NULL, (LPOLESTR)L"new:{080D0D78-F421-11D0-A36E-00C04FB950DC}",
                                        (ULONG *)g_ro_page, &mk_sent) == E_POINTER,
              "NewMoniker ParseDisplayName(RO pchEaten)");
        CHECK(mk_sent == (IMoniker *)(uintptr_t)0xCAFEBABEu, "NewMoniker ParseDisplayName non-clobber");
        IMoniker_Release(nmk);
    } else CHECK(0, "CoCreateInstance NewMoniker");

    /* 2e. DispenserManager & SharedPropertyGroupManager/Group/Property */
    IDispenserManager_C *dm = NULL;
    if (CoCreateInstance(&CLSID_DispenserManager_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispenserManager_, (void **)&dm) == S_OK && dm) {
        DWORD_PTR id_sent = (DWORD_PTR)0xDEADBEEFu;
        XMM_GUARD_BEGIN();
        CHECK(dm->lpVtbl->GetContext(dm, &id_sent, (DWORD_PTR *)g_ro_page) == E_POINTER, "DispenserManager GetContext(RO transid)");
        XMM_GUARD_END("DispenserManager GetContext");
        CHECK(id_sent == (DWORD_PTR)0xDEADBEEFu, "DispenserManager GetContext non-clobber");
        dm->lpVtbl->Release(dm);
    } else CHECK(0, "CoCreateInstance DispenserManager");

    ISharedPropertyGroupManager_C *spm = NULL;
    if (CoCreateInstance(&CLSID_SharedPropertyGroupManager_, NULL, CLSCTX_INPROC_SERVER,
                         &IID_ISharedPropertyGroupManager_, (void **)&spm) == S_OK && spm) {
        BSTR gname = SysAllocString(L"h86_com9_grp");
        ISharedPropertyGroup_C *g_sent = (ISharedPropertyGroup_C *)(uintptr_t)0xCAFEBABEu;
        CHECK(spm->lpVtbl->CreatePropertyGroup(spm, gname, NULL, NULL, (VARIANT_BOOL *)g_ro_page, &g_sent) == E_POINTER,
              "SPM CreatePropertyGroup(RO exists)");
        CHECK(g_sent == (ISharedPropertyGroup_C *)(uintptr_t)0xCAFEBABEu, "SPM CreatePropertyGroup non-clobber");

        VARIANT_BOOL ex = VARIANT_FALSE;
        ISharedPropertyGroup_C *grp = NULL;
        CHECK(spm->lpVtbl->CreatePropertyGroup(spm, gname, NULL, NULL, &ex, &grp) == S_OK && grp != NULL,
              "SPM CreatePropertyGroup(RW)");
        if (grp) {
            BSTR pname = SysAllocString(L"p1");
            ISharedProperty_C *p_sent = (ISharedProperty_C *)(uintptr_t)0xCAFEBABEu;
            CHECK(grp->lpVtbl->CreateProperty(grp, pname, (VARIANT_BOOL *)g_ro_page, &p_sent) == E_POINTER,
                  "SPG CreateProperty(RO exists)");
            CHECK(p_sent == (ISharedProperty_C *)(uintptr_t)0xCAFEBABEu, "SPG CreateProperty non-clobber");

            ISharedProperty_C *prop = NULL;
            CHECK(grp->lpVtbl->CreateProperty(grp, pname, &ex, &prop) == S_OK && prop != NULL, "SPG CreateProperty(RW)");
            if (prop) {
                VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"val_bstr");
                CHECK(prop->lpVtbl->put_Value(prop, v) == S_OK, "SharedProperty put_Value");
                XMM_GUARD_BEGIN();
                CHECK(prop->lpVtbl->get_Value(prop, (VARIANT *)g_ro_page) == E_POINTER, "SharedProperty get_Value(RO)");
                CHECK(prop->lpVtbl->get_Value(prop, (VARIANT *)g_na_page) == E_POINTER, "SharedProperty get_Value(NA)");
                XMM_GUARD_END("SharedProperty get_Value");
                VariantClear(&v);
                prop->lpVtbl->Release(prop);
            }
            SysFreeString(pname);
            grp->lpVtbl->Release(grp);
        }
        SysFreeString(gname);
        spm->lpVtbl->Release(spm);
    } else CHECK(0, "CoCreateInstance SharedPropertyGroupManager");

    /* 2f. StdOleLink, Package (GetMiscStatus parity), WinHttpRequest, MsiInstaller */
    IOleObject *lnk = NULL;
    if (CoCreateInstance(&CLSID_StdOleLink_, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&lnk) == S_OK && lnk) {
        check_qi_fault_safe("StdOleLink(IOleObject)", (IUnknown *)lnk, &IID_IOleObject);
        check_qi_fault_safe("StdOleLink(IOleLink)", (IUnknown *)lnk, &IID_IOleLink_);
        CHECK(IOleObject_GetUserClassID(lnk, (CLSID *)g_ro_page) == E_POINTER, "StdOleLink GetUserClassID(RO)");
        CHECK(IOleObject_GetMiscStatus(lnk, 1, (DWORD *)g_ro_page) == E_POINTER, "StdOleLink GetMiscStatus(RO)==E_POINTER");
        IOleObject_Release(lnk);
    } else CHECK(0, "CoCreateInstance StdOleLink");

    IOleObject *pkg = NULL;
    if (CoCreateInstance(&CLSID_Package_, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&pkg) == S_OK && pkg) {
        check_qi_fault_safe("Package(IOleObject)", (IUnknown *)pkg, &IID_IOleObject);
        check_qi_fault_safe("Package(IPersistStorage)", (IUnknown *)pkg, &IID_IPersistStorage);
        check_qi_fault_safe("Package(IPersistFile)", (IUnknown *)pkg, &IID_IPersistFile);
        CHECK(IOleObject_GetUserClassID(pkg, (CLSID *)g_ro_page) == E_POINTER, "Package GetUserClassID(RO)");
        CHECK(IOleObject_GetMiscStatus(pkg, 1, NULL) == E_INVALIDARG, "Package GetMiscStatus(NULL)==E_INVALIDARG");
        CHECK(IOleObject_GetMiscStatus(pkg, 1, (DWORD *)g_ro_page) == E_INVALIDARG, "Package GetMiscStatus(RO)==E_INVALIDARG");
        IOleObject_Release(pkg);
    } else CHECK(0, "CoCreateInstance Package");

    IWinHttpRequest_C *wh = NULL;
    if (CoCreateInstance(&CLSID_WinHttpRequest_, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_, (void **)&wh) == S_OK && wh) {
        CHECK(wh->lpVtbl->get_Option(wh, 0, (VARIANT *)g_ro_page) == E_POINTER, "WinHttpRequest get_Option(RO)");
        VARIANT vto; VariantInit(&vto);
        CHECK(wh->lpVtbl->WaitForResponse(wh, vto, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "WinHttpRequest WaitForResponse(RO)");
        wh->lpVtbl->Release(wh);
    } else CHECK(0, "CoCreateInstance WinHttpRequest");

    IDispatch *msi = NULL;
    if (CoCreateInstance(&CLSID_MsiInstaller_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&msi) == S_OK && msi) {
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        XMM_GUARD_BEGIN();
        CHECK(IDispatch_Invoke(msi, 35 /* Products */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp,
                               (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "MsiInstaller Products(RO)");
        XMM_GUARD_END("MsiInstaller Products");
        VARIANT rv; VariantInit(&rv);
        if (IDispatch_Invoke(msi, 35, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &rv, NULL, NULL) == S_OK &&
            rv.vt == VT_DISPATCH && rv.pdispVal) {
            CHECK(IDispatch_Invoke(rv.pdispVal, 1 /* Count */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "MsiStringList Count(RO)");
            CHECK(IDispatch_Invoke(rv.pdispVal, -4 /* _NewEnum */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "MsiStringList _NewEnum(RO)");
            VariantClear(&rv);
        }
        IDispatch_Release(msi);
    } else CHECK(0, "CoCreateInstance MsiInstaller");
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xCC, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect PAGE_READONLY");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_p3_nobuiltin_c();
    test_p123_com_classes();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H86_P3_COM9_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H86_P3_COM9_1440 OK (%d checks)\n", g_checks);
    return 0;
}
