/* Regression test for Bug Hunt 88 P3 COM37 (H84-AV-12 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero COM/CoTaskMem leaks, guest input reads, overlap-safe copies, SysvScopedLock
 * DPA/DSA destroy paths, happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/atl.cpp
 *   2. src/dpa.cpp
 *   3. src/p3_nobuiltin_b.cpp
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
    xmm128_t got[10];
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
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* =========================================================================
 * 1. ATL (src/atl.cpp)
 * ========================================================================= */

static const GUID kCLSID_Registrar = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const GUID kIID_IRegistrar  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const GUID kIID_IAxWinHostWindow = { 0xB6EA2050, 0x048A, 0x11D1, { 0x82, 0xB9, 0x00, 0xC0, 0x4F, 0xB9, 0x94, 0x2E } };
static const GUID kIID_IOleClientSite   = { 0x00000118, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_TestCustom       = { 0x12345678, 0x1234, 0x5678, { 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateControl)(void *, LPCOLESTR, HWND, IStream *);
    HRESULT (WINAPI *CreateControlEx)(void *, LPCOLESTR, HWND, IStream *, IUnknown **, REFIID, IUnknown *);
    HRESULT (WINAPI *AttachControl)(void *, IUnknown *, HWND);
    HRESULT (WINAPI *QueryControl)(void *, REFIID, void **);
    HRESULT (WINAPI *SetExternalDispatch)(void *, void *);
    HRESULT (WINAPI *SetExternalUIHandler)(void *, void *);
} AxHostVtbl;

typedef struct { const AxHostVtbl *lpVtbl; } AxHostIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SaveObject)(void *);
    HRESULT (WINAPI *GetMoniker)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetContainer)(void *, void **);
    HRESULT (WINAPI *ShowObject)(void *);
    HRESULT (WINAPI *OnShowWindow)(void *, BOOL);
    HRESULT (WINAPI *RequestNewObjectLayout)(void *);
} ClientSiteVtbl;

typedef struct { const ClientSiteVtbl *lpVtbl; } ClientSiteIface;

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} MockCtrl;

static HRESULT WINAPI mock_ctrl_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_TestCustom)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_ctrl_addref(IUnknown *self)
{
    MockCtrl *m = (MockCtrl *)self;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mock_ctrl_release(IUnknown *self)
{
    MockCtrl *m = (MockCtrl *)self;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static const IUnknownVtbl g_mock_ctrl_vtbl = { mock_ctrl_qi, mock_ctrl_addref, mock_ctrl_release };

typedef struct {
    const GUID *piid;
    DWORD_PTR dw;
    void *pFunc;
} AtlIntMapEntry;

static void test_atl(void)
{
    HMODULE hAtl = LoadLibraryA("atl.dll");
    CHECK(hAtl != NULL, "LoadLibraryA(atl.dll) failed");
    if (!hAtl) return;

    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    typedef HRESULT (WINAPI *ax_attach_t)(IUnknown *, HWND, IUnknown **);
    typedef HRESULT (WINAPI *ax_create_ex_t)(LPCWSTR, HWND, IStream *, IUnknown **, IUnknown **, const GUID *, IUnknown *);
    typedef HRESULT (WINAPI *ax_get_t)(HWND, IUnknown **);
    typedef HRESULT (WINAPI *int_qi_t)(void *, const AtlIntMapEntry *, const GUID *, void **);
    typedef HRESULT (WINAPI *get_src_t)(IUnknown *, GUID *, GUID *, USHORT *, USHORT *);
    typedef IUnknown *(WINAPI *ptr_assign_t)(IUnknown **, IUnknown *);
    typedef IUnknown *(WINAPI *qi_assign_t)(IUnknown **, IUnknown *, const GUID *);
    typedef HRESULT (WINAPI *marshal_t)(IUnknown *, const GUID *, IStream **);
    typedef HRESULT (WINAPI *unmarshal_t)(IStream *, const GUID *, IUnknown **);
    typedef HRESULT (WINAPI *set_err_t)(const GUID *, LPCWSTR, DWORD, LPCWSTR, const GUID *, HRESULT, HINSTANCE);

    dgco_t pDGCO = (dgco_t)GetProcAddress(hAtl, "DllGetClassObject");
    ax_attach_t pAxAttach = (ax_attach_t)GetProcAddress(hAtl, "AtlAxAttachControl");
    ax_create_ex_t pAxCreateEx = (ax_create_ex_t)GetProcAddress(hAtl, "AtlAxCreateControlEx");
    ax_get_t pAxGetCtrl = (ax_get_t)GetProcAddress(hAtl, "AtlAxGetControl");
    ax_get_t pAxGetHost = (ax_get_t)GetProcAddress(hAtl, "AtlAxGetHost");
    int_qi_t pIntQI = (int_qi_t)GetProcAddress(hAtl, "AtlInternalQueryInterface");
    get_src_t pGetSrc = (get_src_t)GetProcAddress(hAtl, "AtlGetObjectSourceInterface");
    ptr_assign_t pPtrAssign = (ptr_assign_t)GetProcAddress(hAtl, "AtlComPtrAssign");
    qi_assign_t pQIAssign = (qi_assign_t)GetProcAddress(hAtl, "AtlComQIPtrAssign");
    marshal_t pMarshal = (marshal_t)GetProcAddress(hAtl, "AtlMarshalPtrInProc");
    unmarshal_t pUnmarshal = (unmarshal_t)GetProcAddress(hAtl, "AtlUnmarshalPtr");
    set_err_t pSetErr = (set_err_t)GetProcAddress(hAtl, "AtlSetErrorInfo");
    CHECK(pDGCO && pAxAttach && pAxCreateEx && pAxGetCtrl && pAxGetHost && pIntQI &&
          pGetSrc && pPtrAssign && pQIAssign && pMarshal && pUnmarshal && pSetErr,
          "atl exports missing");

    /* DllGetClassObject + RegistrarFactory + Registrar */
    void *pv = (void *)0xdeadbeef;
    XMM_BEGIN();
    CHECK(pDGCO(&kCLSID_Registrar, &IID_IClassFactory, NULL) == E_POINTER, "DGCO NULL ppv");
    CHECK(pDGCO(&kCLSID_Registrar, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "DGCO RO ppv");
    CHECK(pDGCO(&kCLSID_Registrar, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "DGCO NA ppv");
    CHECK(pDGCO((const GUID *)g_na_page, &IID_IClassFactory, &pv) == E_INVALIDARG && pv == NULL, "DGCO NA clsid");
    pv = (void *)0xdeadbeef;
    CHECK(pDGCO(&kCLSID_Registrar, (const GUID *)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "DGCO NA iid");
    XMM_CHECK("atl DGCO bad args");

    IClassFactory *cf = NULL;
    CHECK(pDGCO(&kCLSID_Registrar, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "DGCO ok");
    if (cf) {
        CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IRegistrar, NULL) == E_POINTER, "CF::CI NULL");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IRegistrar, (void **)g_ro_page) == E_POINTER, "CF::CI RO");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IRegistrar, (void **)g_na_page) == E_POINTER, "CF::CI NA");
        pv = (void *)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, NULL, (REFIID)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "CF::CI NA riid");
        IUnknown *reg = NULL;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IRegistrar, (void **)&reg) == S_OK && reg != NULL, "CF::CI ok");
        if (reg) {
            ULONG rc0 = com_refcount(reg);
            CHECK(IUnknown_QueryInterface(reg, &kIID_IRegistrar, (void **)g_ro_page) == E_POINTER, "Reg QI RO");
            CHECK(IUnknown_QueryInterface(reg, &kIID_IRegistrar, (void **)g_na_page) == E_POINTER, "Reg QI NA");
            CHECK(com_refcount(reg) == rc0, "Reg refcount leak on QI fault");
            IUnknown_Release(reg);
        }
        IClassFactory_Release(cf);
    }

    /* AxHostWindow + ClientSite + AtlAx* */
    MockCtrl ctrl = { &g_mock_ctrl_vtbl, 1 };
    CHECK(pAxAttach((IUnknown *)&ctrl, NULL, (IUnknown **)g_ro_page) == E_POINTER, "AxAttach RO");
    CHECK(pAxAttach((IUnknown *)&ctrl, NULL, (IUnknown **)g_na_page) == E_POINTER, "AxAttach NA");
    CHECK(ctrl.refs == 1, "AxAttach bad out leaked ctrl ref (%ld)", ctrl.refs);

    IUnknown *host_unk = NULL;
    CHECK(pAxAttach((IUnknown *)&ctrl, NULL, &host_unk) == S_FALSE && host_unk != NULL, "AxAttach null hwnd");
    if (host_unk) {
        ULONG hrc = com_refcount(host_unk);
        XMM_BEGIN();
        CHECK(IUnknown_QueryInterface(host_unk, &kIID_IOleClientSite, NULL) == E_POINTER, "AxHost QI NULL");
        CHECK(IUnknown_QueryInterface(host_unk, &kIID_IOleClientSite, (void **)g_ro_page) == E_POINTER, "AxHost QI RO");
        CHECK(IUnknown_QueryInterface(host_unk, &kIID_IOleClientSite, (void **)g_na_page) == E_POINTER, "AxHost QI NA");
        CHECK(com_refcount(host_unk) == hrc, "AxHost refcount leak on QI fault");
        XMM_CHECK("AxHost QI faults");

        ClientSiteIface *site = NULL;
        CHECK(IUnknown_QueryInterface(host_unk, &kIID_IOleClientSite, (void **)&site) == S_OK && site, "AxHost QI ClientSite");
        if (site) {
            CHECK(site->lpVtbl->GetContainer(site, NULL) == E_POINTER, "ClientSite::GetContainer NULL");
            CHECK(site->lpVtbl->GetContainer(site, (void **)g_ro_page) == E_POINTER, "ClientSite::GetContainer RO");
            CHECK(site->lpVtbl->GetContainer(site, (void **)g_na_page) == E_POINTER, "ClientSite::GetContainer NA");
            void *cont = (void *)0xdeadbeef;
            CHECK(site->lpVtbl->GetContainer(site, &cont) == E_NOINTERFACE && cont == NULL, "ClientSite::GetContainer ok");
            site->lpVtbl->Release(site);
        }

        AxHostIface *ax = NULL;
        CHECK(IUnknown_QueryInterface(host_unk, &kIID_IAxWinHostWindow, (void **)&ax) == S_OK && ax, "AxHost QI IAxWinHostWindow");
        if (ax) {
            LONG crc0 = ctrl.refs;
            CHECK(ax->lpVtbl->QueryControl(ax, &kIID_TestCustom, NULL) == E_POINTER, "QueryControl NULL");
            CHECK(ax->lpVtbl->QueryControl(ax, &kIID_TestCustom, (void **)g_ro_page) == E_POINTER, "QueryControl RO");
            CHECK(ax->lpVtbl->QueryControl(ax, &kIID_TestCustom, (void **)g_na_page) == E_POINTER, "QueryControl NA");
            pv = (void *)0xdeadbeef;
            CHECK(ax->lpVtbl->QueryControl(ax, (REFIID)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "QueryControl NA riid");
            CHECK(ctrl.refs == crc0, "QueryControl fault leaked ctrl ref (%ld != %ld)", ctrl.refs, crc0);
            IUnknown *qout = NULL;
            CHECK(ax->lpVtbl->QueryControl(ax, &kIID_TestCustom, (void **)&qout) == S_OK && qout == (IUnknown *)&ctrl, "QueryControl ok");
            if (qout) IUnknown_Release(qout);
            CHECK(ctrl.refs == crc0, "QueryControl release balanced");
            ax->lpVtbl->Release(ax);
        }
        IUnknown_Release(host_unk);
    }
    CHECK(ctrl.refs == 1, "AxHost destroy released ctrl (%ld)", ctrl.refs);

    /* AtlAxCreateControlEx multi-out non-clobber */
    IUnknown *sent_c = (IUnknown *)(uintptr_t)0x12345678u;
    CHECK(pAxCreateEx(L"", NULL, NULL, &sent_c, (IUnknown **)g_ro_page, NULL, NULL) == E_POINTER, "AxCreateEx RO ctrl");
    CHECK(sent_c == (IUnknown *)(uintptr_t)0x12345678u, "AxCreateEx clobbered container on RO ctrl");
    CHECK(pAxCreateEx(L"", NULL, NULL, (IUnknown **)g_na_page, &sent_c, NULL, NULL) == E_POINTER, "AxCreateEx NA cont");
    CHECK(sent_c == (IUnknown *)(uintptr_t)0x12345678u, "AxCreateEx clobbered ctrl on NA cont");
    CHECK(pAxGetCtrl(NULL, (IUnknown **)g_ro_page) == E_POINTER, "AxGetControl RO");
    CHECK(pAxGetHost(NULL, (IUnknown **)g_na_page) == E_POINTER, "AxGetHost NA");

    /* AtlInternalQueryInterface */
    AtlIntMapEntry entries[2] = {
        { &kIID_TestCustom, 0, (void *)(uintptr_t)1 },
        { NULL, 0, NULL }
    };
    LONG crc_before = ctrl.refs;
    CHECK(pIntQI(&ctrl, entries, &kIID_TestCustom, (void **)g_ro_page) == E_POINTER, "IntQI RO");
    CHECK(pIntQI(&ctrl, entries, &IID_IUnknown, (void **)g_na_page) == E_POINTER, "IntQI NA IUnk");
    pv = (void *)0xdeadbeef;
    CHECK(pIntQI(&ctrl, entries, (const GUID *)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "IntQI NA iid");
    CHECK(ctrl.refs == crc_before, "IntQI fault leaked ref");
    pv = NULL;
    CHECK(pIntQI(&ctrl, entries, &kIID_TestCustom, &pv) == S_OK && pv == &ctrl, "IntQI ok");
    if (pv) IUnknown_Release((IUnknown *)pv);
    CHECK(ctrl.refs == crc_before, "IntQI ref balanced");

    /* AtlGetObjectSourceInterface multi-out non-clobber */
    GUID g1 = kIID_TestCustom, g2 = kIID_TestCustom;
    USHORT maj = 0x55AAu, min = 0xAA55u;
    CHECK(pGetSrc((IUnknown *)&ctrl, &g1, &g2, &maj, (USHORT *)g_ro_page) == E_POINTER, "GetSrc RO minor");
    CHECK(memcmp(&g1, &kIID_TestCustom, sizeof(GUID)) == 0 && memcmp(&g2, &kIID_TestCustom, sizeof(GUID)) == 0 && maj == 0x55AAu,
          "GetSrc clobbered sibling out-ptrs");
    CHECK(pGetSrc((IUnknown *)&ctrl, (GUID *)g_na_page, &g2, &maj, &min) == E_POINTER, "GetSrc NA libid");
    CHECK(min == 0xAA55u, "GetSrc clobbered min on NA libid");

    /* AtlComPtrAssign & AtlComQIPtrAssign */
    CHECK(pPtrAssign((IUnknown **)g_ro_page, (IUnknown *)&ctrl) == NULL, "PtrAssign RO");
    CHECK(ctrl.refs == crc_before, "PtrAssign RO leaked ref");
    CHECK(pQIAssign((IUnknown **)g_na_page, (IUnknown *)&ctrl, &kIID_TestCustom) == NULL, "QIAssign NA");
    CHECK(ctrl.refs == crc_before, "QIAssign NA leaked ref");
    IUnknown *slot = NULL;
    CHECK(pQIAssign(&slot, (IUnknown *)&ctrl, &kIID_TestCustom) == (IUnknown *)&ctrl && slot == (IUnknown *)&ctrl, "QIAssign ok");
    CHECK(pPtrAssign(&slot, NULL) == NULL && slot == NULL && ctrl.refs == crc_before, "PtrAssign clear ok");

    /* AtlMarshalPtrInProc / AtlUnmarshalPtr / AtlSetErrorInfo */
    CHECK(pMarshal((IUnknown *)&ctrl, &IID_IUnknown, (IStream **)g_ro_page) == E_POINTER, "Marshal RO");
    CHECK(pMarshal((IUnknown *)&ctrl, (const GUID *)g_na_page, (IStream **)&pv) == E_INVALIDARG && pv == NULL, "Marshal NA iid");
    CHECK(pUnmarshal((IStream *)g_na_page, &IID_IUnknown, (IUnknown **)g_ro_page) == E_POINTER, "Unmarshal RO");
    CHECK(pUnmarshal((IStream *)g_na_page, &IID_IUnknown, (IUnknown **)&pv) == E_INVALIDARG && pv == NULL, "Unmarshal NA stm");
    CHECK(pSetErr((const GUID *)g_na_page, (LPCWSTR)g_na_page, 0, (LPCWSTR)g_na_page, (const GUID *)g_na_page, E_FAIL, NULL) == E_FAIL,
          "SetErrorInfo NA args");

    check_ro_untouched("atl");
}

/* =========================================================================
 * 2. DPA / DSA / Str_* (src/dpa.cpp)
 * ========================================================================= */

#ifdef __x86_64__
#define COM37_MANIFEST_ARCH "amd64"
#else
#define COM37_MANIFEST_ARCH "x86"
#endif

static const char g_cc6_manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "  <assemblyIdentity type=\"win32\" name=\"Titania.Com37.Test\" version=\"1.0.0.0\" processorArchitecture=\"" COM37_MANIFEST_ARCH "\"/>\n"
    "  <dependency><dependentAssembly>\n"
    "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
    "processorArchitecture=\"" COM37_MANIFEST_ARCH "\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\n"
    "  </dependentAssembly></dependency>\n"
    "</assembly>\n";

static HMODULE load_comctl32_v6(HANDLE *act_out, ULONG_PTR *cookie_out, WCHAR *mpath, size_t mpath_cch)
{
    *act_out = INVALID_HANDLE_VALUE;
    *cookie_out = 0;
    WCHAR tdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tdir);
    swprintf(mpath, mpath_cch, L"%scom37_%lu.manifest", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, g_cc6_manifest, (DWORD)(sizeof(g_cc6_manifest) - 1), &wr, NULL);
        CloseHandle(hf);
        ACTCTXW act;
        memset(&act, 0, sizeof(act));
        act.cbSize = sizeof(act);
        act.lpSource = mpath;
        HANDLE h = CreateActCtxW(&act);
        if (h != INVALID_HANDLE_VALUE) {
            if (ActivateActCtx(h, cookie_out)) *act_out = h;
            else ReleaseActCtx(h);
        }
    }
    return LoadLibraryW(L"comctl32.dll");
}

static void test_dpa(void)
{
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    WCHAR mpath[MAX_PATH] = {0};
    HMODULE hCc = load_comctl32_v6(&act, &cookie, mpath, MAX_PATH);
    CHECK(hCc != NULL, "LoadLibraryW(comctl32.dll v6) failed");
    if (!hCc) {
        if (act != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(act); }
        if (mpath[0]) DeleteFileW(mpath);
        return;
    }

    typedef void *(WINAPI *dpa_create_t)(int);
    typedef BOOL  (WINAPI *dpa_destroy_t)(void *);
    typedef int   (WINAPI *dpa_insert_t)(void *, int, void *);
    typedef BOOL  (WINAPI *dpa_set_t)(void *, int, void *);
    typedef void *(WINAPI *dpa_get_t)(void *, INT_PTR);
    typedef void *(WINAPI *dpa_del_t)(void *, int);
    typedef ULONGLONG (WINAPI *dpa_size_t)(void *);
    typedef HRESULT (WINAPI *dpa_load_t)(void **, void *, void *, void *);
    typedef HRESULT (WINAPI *dpa_save_t)(void *, void *, void *, void *);
    typedef void *(WINAPI *dsa_create_t)(int, int);
    typedef BOOL  (WINAPI *dsa_destroy_t)(void *);
    typedef int   (WINAPI *dsa_insert_t)(void *, int, void *);
    typedef BOOL  (WINAPI *dsa_set_t)(void *, int, void *);
    typedef BOOL  (WINAPI *dsa_get_t)(void *, int, void *);
    typedef BOOL  (WINAPI *dsa_del_t)(void *, int);
    typedef ULONGLONG (WINAPI *dsa_size_t)(void *);
    typedef int   (WINAPI *str_get_a_t)(const char *, char *, int);
    typedef int   (WINAPI *str_get_w_t)(const WCHAR *, WCHAR *, int);

    dpa_create_t pDpaCreate = (dpa_create_t)GetProcAddress(hCc, "DPA_Create");
    if (!pDpaCreate) pDpaCreate = (dpa_create_t)GetProcAddress(hCc, MAKEINTRESOURCEA(328));
    dpa_destroy_t pDpaDestroy = (dpa_destroy_t)GetProcAddress(hCc, "DPA_Destroy");
    if (!pDpaDestroy) pDpaDestroy = (dpa_destroy_t)GetProcAddress(hCc, MAKEINTRESOURCEA(329));
    dpa_insert_t pDpaInsert = (dpa_insert_t)GetProcAddress(hCc, "DPA_InsertPtr");
    if (!pDpaInsert) pDpaInsert = (dpa_insert_t)GetProcAddress(hCc, MAKEINTRESOURCEA(334));
    dpa_set_t pDpaSet = (dpa_set_t)GetProcAddress(hCc, "DPA_SetPtr");
    if (!pDpaSet) pDpaSet = (dpa_set_t)GetProcAddress(hCc, MAKEINTRESOURCEA(335));
    dpa_get_t pDpaGet = (dpa_get_t)GetProcAddress(hCc, "DPA_GetPtr");
    if (!pDpaGet) pDpaGet = (dpa_get_t)GetProcAddress(hCc, MAKEINTRESOURCEA(332));
    dpa_del_t pDpaDel = (dpa_del_t)GetProcAddress(hCc, "DPA_DeletePtr");
    if (!pDpaDel) pDpaDel = (dpa_del_t)GetProcAddress(hCc, MAKEINTRESOURCEA(336));
    dpa_size_t pDpaSize = (dpa_size_t)GetProcAddress(hCc, "DPA_GetSize");
    dpa_load_t pDpaLoad = (dpa_load_t)GetProcAddress(hCc, "DPA_LoadStream");
    if (!pDpaLoad) pDpaLoad = (dpa_load_t)GetProcAddress(hCc, MAKEINTRESOURCEA(9));
    dpa_save_t pDpaSave = (dpa_save_t)GetProcAddress(hCc, "DPA_SaveStream");
    if (!pDpaSave) pDpaSave = (dpa_save_t)GetProcAddress(hCc, MAKEINTRESOURCEA(10));
    dsa_create_t pDsaCreate = (dsa_create_t)GetProcAddress(hCc, "DSA_Create");
    if (!pDsaCreate) pDsaCreate = (dsa_create_t)GetProcAddress(hCc, MAKEINTRESOURCEA(320));
    dsa_destroy_t pDsaDestroy = (dsa_destroy_t)GetProcAddress(hCc, "DSA_Destroy");
    if (!pDsaDestroy) pDsaDestroy = (dsa_destroy_t)GetProcAddress(hCc, MAKEINTRESOURCEA(321));
    dsa_insert_t pDsaInsert = (dsa_insert_t)GetProcAddress(hCc, "DSA_InsertItem");
    if (!pDsaInsert) pDsaInsert = (dsa_insert_t)GetProcAddress(hCc, MAKEINTRESOURCEA(324));
    dsa_set_t pDsaSet = (dsa_set_t)GetProcAddress(hCc, "DSA_SetItem");
    if (!pDsaSet) pDsaSet = (dsa_set_t)GetProcAddress(hCc, MAKEINTRESOURCEA(325));
    dsa_get_t pDsaGet = (dsa_get_t)GetProcAddress(hCc, "DSA_GetItem");
    if (!pDsaGet) pDsaGet = (dsa_get_t)GetProcAddress(hCc, MAKEINTRESOURCEA(322));
    dsa_del_t pDsaDel = (dsa_del_t)GetProcAddress(hCc, "DSA_DeleteItem");
    if (!pDsaDel) pDsaDel = (dsa_del_t)GetProcAddress(hCc, MAKEINTRESOURCEA(326));
    dsa_size_t pDsaSize = (dsa_size_t)GetProcAddress(hCc, "DSA_GetSize");
    str_get_a_t pStrGetA = (str_get_a_t)GetProcAddress(hCc, "Str_GetPtrA");
    if (!pStrGetA) pStrGetA = (str_get_a_t)GetProcAddress(hCc, MAKEINTRESOURCEA(233));
    str_get_w_t pStrGetW = (str_get_w_t)GetProcAddress(hCc, "Str_GetPtrW");
    if (!pStrGetW) pStrGetW = (str_get_w_t)GetProcAddress(hCc, MAKEINTRESOURCEA(235));
    CHECK(pDpaCreate && pDpaDestroy && pDpaInsert && pDpaSet && pDpaGet && pDpaDel &&
          pDpaSize && pDpaLoad && pDpaSave && pDsaCreate && pDsaDestroy && pDsaInsert &&
          pDsaSet && pDsaGet && pDsaDel && pDsaSize && pStrGetA && pStrGetW, "dpa exports missing");
    if (!(pDpaCreate && pDpaDestroy && pDpaInsert && pDpaSet && pDpaGet && pDpaDel &&
          pDpaSize && pDpaLoad && pDpaSave && pDsaCreate && pDsaDestroy && pDsaInsert &&
          pDsaSet && pDsaGet && pDsaDel && pDsaSize && pStrGetA && pStrGetW)) return;

    /* DPA_GetSize fault-safety (NULL, NA, negative max) */
    XMM_BEGIN();
    CHECK(pDpaSize(NULL) == 0, "DPA_GetSize(NULL)");
    CHECK(pDpaSize(g_na_page) == 0, "DPA_GetSize(NA)");
    struct { int count; void **ptrs; HANDLE heap; int grow, max; } bad_dpa = { 0, NULL, NULL, 8, -5 };
    CHECK(pDpaSize(&bad_dpa) == 0, "DPA_GetSize(neg max)");
    CHECK(pDpaDestroy(NULL) == TRUE, "DPA_Destroy(NULL)");
    CHECK(pDsaDestroy(NULL) == TRUE, "DSA_Destroy(NULL)");
    XMM_CHECK("DPA_GetSize/Destroy NULL");

    /* DPA CRUD + SysvScopedLock destroy */
    void *dpa = pDpaCreate(4);
    CHECK(dpa != NULL, "DPA_Create");
    if (dpa) {
        CHECK(pDpaInsert(dpa, 0, (void *)(uintptr_t)0x111u) == 0, "DPA_Insert 0");
        CHECK(pDpaInsert(dpa, 0, (void *)(uintptr_t)0x222u) == 0, "DPA_Insert 0 shift");
        CHECK(pDpaSet(dpa, 3, (void *)(uintptr_t)0x444u) == TRUE, "DPA_Set gap");
        CHECK(pDpaGet(dpa, 0) == (void *)(uintptr_t)0x222u, "DPA_Get 0");
        CHECK(pDpaGet(dpa, 1) == (void *)(uintptr_t)0x111u, "DPA_Get 1");
        CHECK(pDpaGet(dpa, 2) == NULL, "DPA_Get gap 2");
        CHECK(pDpaGet(dpa, 3) == (void *)(uintptr_t)0x444u, "DPA_Get 3");
        CHECK(pDpaSize(dpa) >= sizeof(bad_dpa) + 4u * sizeof(void *), "DPA_GetSize valid");
        CHECK(pDpaDel(dpa, 1) == (void *)(uintptr_t)0x111u, "DPA_Del 1");
        CHECK(pDpaGet(dpa, 2) == (void *)(uintptr_t)0x444u, "DPA_Get after del");
        XMM_BEGIN();
        CHECK(pDpaDestroy(dpa) == TRUE, "DPA_Destroy valid");
        XMM_CHECK("DPA_Destroy SysvScopedLock");
    }

    /* DPA_LoadStream / DPA_SaveStream bad pointers */
    CHECK(pDpaLoad((void **)g_ro_page, (void *)test_dpa, g_na_page, NULL) == E_INVALIDARG, "DPA_LoadStream RO");
    CHECK(pDpaLoad((void **)g_na_page, (void *)test_dpa, g_na_page, NULL) == E_INVALIDARG, "DPA_LoadStream NA");
    void *dpa_out = (void *)0xdeadbeef;
    CHECK(pDpaLoad(&dpa_out, (void *)test_dpa, g_na_page, NULL) == E_INVALIDARG && dpa_out == NULL, "DPA_LoadStream NA stm");
    CHECK(pDpaSave(g_na_page, (void *)test_dpa, g_na_page, NULL) == E_INVALIDARG, "DPA_SaveStream NA dpa");

    /* DSA CRUD + SysvScopedLock destroy */
    void *dsa = pDsaCreate(sizeof(DWORD), 4);
    CHECK(dsa != NULL, "DSA_Create");
    if (dsa) {
        DWORD v1 = 0x11223344u, v2 = 0x55667788u, v3 = 0x99AABBCCu, got = 0;
        CHECK(pDsaInsert(dsa, 0, &v1) == 0, "DSA_Insert 0");
        CHECK(pDsaInsert(dsa, 0, &v2) == 0, "DSA_Insert shift");
        CHECK(pDsaSet(dsa, 3, &v3) == TRUE, "DSA_Set gap");
        CHECK(pDsaGet(dsa, 0, &got) && got == v2, "DSA_Get 0");
        CHECK(pDsaGet(dsa, 1, &got) && got == v1, "DSA_Get 1");
        CHECK(pDsaGet(dsa, 2, &got) && got == 0u, "DSA_Get gap");
        CHECK(pDsaGet(dsa, 3, &got) && got == v3, "DSA_Get 3");
        CHECK(pDsaDel(dsa, 1) == TRUE, "DSA_Del 1");
        CHECK(pDsaGet(dsa, 2, &got) && got == v3, "DSA_Get after del");
        CHECK(pDsaSize(dsa) > 0, "DSA_GetSize");
        XMM_BEGIN();
        CHECK(pDsaDestroy(dsa) == TRUE, "DSA_Destroy valid");
        XMM_CHECK("DSA_Destroy SysvScopedLock");
    }

    /* Str_GetPtrA/W overlap-safe (dst > src) + bad dst */
    char abuf[32] = "ABCDEFGH";
    CHECK(pStrGetA(abuf, abuf + 2, 16) == 9 && strcmp(abuf + 2, "ABCDEFGH") == 0, "Str_GetPtrA overlap");
    CHECK(pStrGetA("hello", (char *)g_ro_page, 8) == 0, "Str_GetPtrA RO");
    WCHAR wbuf[32] = L"ABCDEFGH";
    CHECK(pStrGetW(wbuf, wbuf + 2, 16) == 9 && wcscmp(wbuf + 2, L"ABCDEFGH") == 0, "Str_GetPtrW overlap");
    CHECK(pStrGetW(L"hello", (WCHAR *)g_ro_page, 8) == 0, "Str_GetPtrW RO");

    check_ro_untouched("dpa");
    FreeLibrary(hCc);
    if (act != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(act); }
    if (mpath[0]) DeleteFileW(mpath);
}

/* =========================================================================
 * 3. p3_nobuiltin_b.cpp (slbcsp, netcfgx, pwrshplugin, wuaueng, dxtrans, wlanui, dsquery, wpc)
 * ========================================================================= */

static const GUID kCLSID_CNetCfg = { 0x5B035261, 0x40F9, 0x11D1, { 0xAA, 0xEC, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
static const GUID kIID_INetCfg   = { 0xC0E8AE93, 0x306E, 0x11D1, { 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
static const GUID kIID_INetCfgLock = { 0xC0E8AE9F, 0x306E, 0x11D1, { 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
static const GUID kCLSID_CommonQuery = { 0x83BC5EC0, 0x6F2A, 0x11D0, { 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65 } };
static const GUID kIID_ICommonQuery  = { 0xAB50DEC0, 0x6F1D, 0x11D0, { 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65 } };
static const GUID kCLSID_WPC         = { 0xE77CC89B, 0x7401, 0x4C04, { 0x8C, 0xED, 0x14, 0x9D, 0xB3, 0x5A, 0xDD, 0x04 } };
static const GUID kIID_IWPC          = { 0x28B4D88B, 0xE072, 0x49E6, { 0x80, 0x4D, 0x26, 0xED, 0xBE, 0x21, 0xA7, 0xB9 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDisplayName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetHelpText)(void *, LPWSTR *);
    HRESULT (WINAPI *GetId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *GetInstanceGuid)(void *, GUID *);
    HRESULT (WINAPI *GetPnpDevNodeId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetClassGuid)(void *, GUID *);
    HRESULT (WINAPI *GetBindName)(void *, LPWSTR *);
    HRESULT (WINAPI *GetDeviceStatus)(void *, ULONG *);
    HRESULT (WINAPI *OpenParamKey)(void *, HANDLE *);
    HRESULT (WINAPI *RaisePropertyUi)(void *, HWND, DWORD, IUnknown *);
} NetCfgCompVtbl;
typedef struct { const NetCfgCompVtbl *lpVtbl; } NetCfgCompIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, NetCfgCompIface **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} EnumNetCfgVtbl;
typedef struct { const EnumNetCfgVtbl *lpVtbl; } EnumNetCfgIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AcquireWriteLock)(void *, DWORD, LPCWSTR, LPWSTR *);
    HRESULT (WINAPI *ReleaseWriteLock)(void *);
    HRESULT (WINAPI *IsWriteLocked)(void *, LPWSTR *);
} NetCfgLockVtbl;
typedef struct { const NetCfgLockVtbl *lpVtbl; } NetCfgLockIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *);
    HRESULT (WINAPI *Uninitialize)(void *);
    HRESULT (WINAPI *Apply)(void *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *EnumComponents)(void *, const GUID *, EnumNetCfgIface **);
    HRESULT (WINAPI *FindComponent)(void *, LPCWSTR, NetCfgCompIface **);
    HRESULT (WINAPI *QueryNetCfgClass)(void *, const GUID *, REFIID, void **);
} NetCfgVtbl;
typedef struct { const NetCfgVtbl *lpVtbl; } NetCfgIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OpenQueryWindow)(void *, HWND, void *, void **);
} CommonQueryVtbl;
typedef struct { const CommonQueryVtbl *lpVtbl; } CommonQueryIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsLoggingRequired)(void *, BOOL *);
    HRESULT (WINAPI *GetLastSettingsChangeTime)(void *, SYSTEMTIME *);
    HRESULT (WINAPI *GetRestrictions)(void *, DWORD *);
} WpcSetVtbl;
typedef struct { const WpcSetVtbl *lpVtbl; } WpcSetIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetVisibility)(void *, DWORD *);
    HRESULT (WINAPI *GetUserSettings)(void *, LPCWSTR, WpcSetIface **);
    HRESULT (WINAPI *GetWebSettings)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *GetWebFilterInfo)(void *, GUID *, LPWSTR *);
    HRESULT (WINAPI *GetGamesSettings)(void *, LPCWSTR, void **);
} WpcVtbl;
typedef struct { const WpcVtbl *lpVtbl; } WpcIface;

static void test_p3_nobuiltin_b(void)
{
    /* 3a. slbcsp.dll */
    HMODULE hSlb = LoadLibraryA("slbcsp.dll");
    CHECK(hSlb != NULL, "LoadLibraryA(slbcsp.dll)");
    if (hSlb) {
        typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const char *, DWORD, const void *);
        typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
        typedef BOOL (WINAPI *gpp_t)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
        typedef BOOL (WINAPI *grnd_t)(ULONG_PTR, DWORD, BYTE *);
        typedef BOOL (WINAPI *gkey_t)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
        typedef BOOL (WINAPI *dkey_t)(ULONG_PTR, ULONG_PTR);
        typedef BOOL (WINAPI *enc_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
        typedef BOOL (WINAPI *dec_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);

        acq_t pAcq = (acq_t)GetProcAddress(hSlb, "CPAcquireContext");
        rel_t pRel = (rel_t)GetProcAddress(hSlb, "CPReleaseContext");
        gpp_t pGpp = (gpp_t)GetProcAddress(hSlb, "CPGetProvParam");
        grnd_t pRnd = (grnd_t)GetProcAddress(hSlb, "CPGenRandom");
        gkey_t pGenKey = (gkey_t)GetProcAddress(hSlb, "CPGenKey");
        dkey_t pDelKey = (dkey_t)GetProcAddress(hSlb, "CPDestroyKey");
        enc_t pEnc = (enc_t)GetProcAddress(hSlb, "CPEncrypt");
        dec_t pDec = (dec_t)GetProcAddress(hSlb, "CPDecrypt");
        CHECK(pAcq && pRel && pGpp && pRnd && pGenKey && pDelKey && pEnc && pDec, "slbcsp exports");

        ULONG_PTR hProv = 0;
        CHECK(pAcq(&hProv, NULL, 0xF0000000u, NULL) && hProv != 0, "slbcsp CPAcquireContext");
        if (hProv) {
            DWORD len = 64;
            CHECK(!pGpp(hProv, 4u /* PP_NAME */, g_ro_page, &len, 0), "CPGetProvParam RO pbData");
            CHECK(len == 64u, "CPGetProvParam clobbered len (%lu) on RO pbData", (unsigned long)len);
            CHECK(!pGpp(hProv, 4u, NULL, (DWORD *)g_ro_page, 0), "CPGetProvParam RO pdwDataLen");
            CHECK(!pRnd(hProv, 32, g_ro_page), "CPGenRandom RO");
            BYTE rbuf[32] = {0};
            CHECK(pRnd(hProv, 32, rbuf), "CPGenRandom ok");

            ULONG_PTR hKey = 0;
            CHECK(pGenKey(hProv, 0x660Eu /* AES-128 */, 1u, &hKey) && hKey != 0, "CPGenKey AES-128");
            if (hKey) {
                BYTE buf[64];
                memcpy(buf, "HelloTitania1234", 16);
                DWORD dl = 16;
                CHECK(!pEnc(hProv, hKey, 0, TRUE, 0, g_ro_page, &dl, 64), "CPEncrypt RO");
                CHECK(pEnc(hProv, hKey, 0, TRUE, 0, buf, &dl, sizeof(buf)) && dl == 32, "CPEncrypt ok");
                CHECK(pDec(hProv, hKey, 0, TRUE, 0, buf, &dl) && dl == 16 && memcmp(buf, "HelloTitania1234", 16) == 0,
                      "CPDecrypt round-trip");
                pDelKey(hProv, hKey);
            }
            pRel(hProv, 0);
        }
    }

    /* 3b. netcfgx.dll (CLSID_CNetCfg) */
    NetCfgIface *nc = NULL;
    CHECK(CoCreateInstance(&kCLSID_CNetCfg, NULL, CLSCTX_INPROC_SERVER, &kIID_INetCfg, (void **)&nc) == S_OK && nc,
          "CoCreateInstance(CLSID_CNetCfg)");
    if (nc) {
        ULONG rc0 = com_refcount((IUnknown *)nc);
        XMM_BEGIN();
        CHECK(nc->lpVtbl->QueryInterface(nc, &kIID_INetCfgLock, NULL) == E_POINTER, "NetCfg QI NULL");
        CHECK(nc->lpVtbl->QueryInterface(nc, &kIID_INetCfgLock, (void **)g_ro_page) == E_POINTER, "NetCfg QI RO");
        CHECK(nc->lpVtbl->QueryInterface(nc, &kIID_INetCfgLock, (void **)g_na_page) == E_POINTER, "NetCfg QI NA");
        CHECK(com_refcount((IUnknown *)nc) == rc0, "NetCfg QI fault leaked ref");
        XMM_CHECK("NetCfg QI faults");

        NetCfgLockIface *ncl = NULL;
        CHECK(nc->lpVtbl->QueryInterface(nc, &kIID_INetCfgLock, (void **)&ncl) == S_OK && ncl, "NetCfg QI Lock");
        if (ncl) {
            CHECK(ncl->lpVtbl->AcquireWriteLock(ncl, 0, L"c1", (LPWSTR *)g_ro_page) == E_POINTER, "AcquireLock RO");
            CHECK(ncl->lpVtbl->AcquireWriteLock(ncl, 0, L"c1", NULL) == S_OK, "AcquireLock ok");
            CHECK(ncl->lpVtbl->IsWriteLocked(ncl, (LPWSTR *)g_ro_page) == E_POINTER, "IsWriteLocked RO");
            LPWSTR holder = NULL;
            CHECK(ncl->lpVtbl->IsWriteLocked(ncl, &holder) == S_OK && holder && wcscmp(holder, L"c1") == 0, "IsWriteLocked ok");
            CoTaskMemFree(holder);
            XMM_BEGIN();
            CHECK(ncl->lpVtbl->ReleaseWriteLock(ncl) == S_OK, "ReleaseWriteLock ok");
            XMM_CHECK("NetCfg ReleaseWriteLock");
            ncl->lpVtbl->Release(ncl);
        }

        XMM_BEGIN();
        CHECK(nc->lpVtbl->Initialize(nc, NULL) == S_OK, "NetCfg::Initialize");
        CHECK(nc->lpVtbl->QueryNetCfgClass(nc, &kIID_INetCfg, &kIID_INetCfg, (void **)g_ro_page) == E_POINTER, "QueryNetCfgClass RO");
        void *qcls = (void *)0xdeadbeef;
        CHECK(nc->lpVtbl->QueryNetCfgClass(nc, (const GUID *)g_na_page, &kIID_INetCfg, &qcls) == E_INVALIDARG && qcls == NULL, "QueryNetCfgClass NA");
        XMM_CHECK("NetCfg Initialize/QueryNetCfgClass");

        CHECK(nc->lpVtbl->EnumComponents(nc, NULL, (EnumNetCfgIface **)g_ro_page) == E_POINTER, "EnumComponents RO");
        EnumNetCfgIface *en = NULL;
        CHECK(nc->lpVtbl->EnumComponents(nc, NULL, &en) == S_OK && en, "EnumComponents ok");
        if (en) {
            /* Multi-out non-clobber on Next: bad rgelt must NOT clobber fetched or advance pos_ */
            ULONG fetched = 0x55AAu;
            CHECK(en->lpVtbl->Next(en, 2, (NetCfgCompIface **)g_ro_page, &fetched) == E_POINTER, "Enum::Next RO rgelt");
            CHECK(fetched == 0x55AAu, "Enum::Next clobbered fetched (%lu) on RO rgelt", (unsigned long)fetched);

            NetCfgCompIface *comps[4] = {0};
            fetched = 0;
            CHECK(en->lpVtbl->Next(en, 3, comps, &fetched) == S_OK && fetched == 3, "Enum::Next ok (fetched=%lu)", (unsigned long)fetched);
            if (fetched > 0 && comps[0]) {
                CHECK(comps[0]->lpVtbl->GetDisplayName(comps[0], (LPWSTR *)g_ro_page) == E_POINTER, "Comp::GetDisplayName RO");
                CHECK(comps[0]->lpVtbl->GetCharacteristics(comps[0], (DWORD *)g_ro_page) == E_POINTER, "Comp::GetChars RO");
                CHECK(comps[0]->lpVtbl->GetInstanceGuid(comps[0], (GUID *)g_ro_page) == E_POINTER, "Comp::GetInstGuid RO");
                CHECK(comps[0]->lpVtbl->GetClassGuid(comps[0], (GUID *)g_na_page) == E_POINTER, "Comp::GetClsGuid NA");
                CHECK(comps[0]->lpVtbl->GetDeviceStatus(comps[0], (ULONG *)g_ro_page) == E_POINTER, "Comp::GetStatus RO");
                CHECK(comps[0]->lpVtbl->OpenParamKey(comps[0], (HANDLE *)g_ro_page) == E_POINTER, "Comp::OpenParamKey RO");
                LPWSTR s = NULL;
                DWORD ch = 0;
                GUID g = {0};
                CHECK(comps[0]->lpVtbl->GetDisplayName(comps[0], &s) == S_OK && s, "Comp::GetDisplayName ok");
                CoTaskMemFree(s);
                CHECK(comps[0]->lpVtbl->GetPnpDevNodeId(comps[0], &s) == S_OK && s, "Comp::GetPnpDevNodeId ok");
                CoTaskMemFree(s);
                CHECK(comps[0]->lpVtbl->GetCharacteristics(comps[0], &ch) == S_OK, "Comp::GetChars ok");
                CHECK(comps[0]->lpVtbl->GetInstanceGuid(comps[0], &g) == S_OK, "Comp::GetInstGuid ok");
            }
            for (ULONG i = 0; i < fetched; i++) if (comps[i]) comps[i]->lpVtbl->Release(comps[i]);
            CHECK(en->lpVtbl->Clone(en, (void **)g_ro_page) == E_POINTER, "Enum::Clone RO");
            XMM_BEGIN();
            CHECK(en->lpVtbl->Reset(en) == S_OK, "Enum::Reset");
            CHECK(en->lpVtbl->Skip(en, 1) == S_OK, "Enum::Skip");
            XMM_CHECK("Enum Reset/Skip");
            en->lpVtbl->Release(en);
        }
        nc->lpVtbl->Uninitialize(nc);
        nc->lpVtbl->Release(nc);
    }

    HMODULE hNcx = LoadLibraryA("netcfgx.dll");
    if (hNcx) {
        typedef HRESULT (WINAPI *rcb_t)(void *, DWORD *);
        rcb_t pRcb = (rcb_t)GetProcAddress(hNcx, "RasCountBindings");
        if (pRcb) {
            DWORD cnt = 0;
            XMM_BEGIN();
            CHECK(pRcb(NULL, (DWORD *)g_ro_page) == E_POINTER, "RasCountBindings RO");
            CHECK(pRcb(NULL, &cnt) == S_OK, "RasCountBindings ok");
            XMM_CHECK("RasCountBindings");
        }
    }

    /* 3c. pwrshplugin.dll */
    HMODULE hPs = LoadLibraryA("pwrshplugin.dll");
    if (hPs) {
        typedef DWORD (WINAPI *gclr_t)(LPCWSTR, LPWSTR, DWORD *);
        gclr_t pGclr = (gclr_t)GetProcAddress(hPs, "GetCLRVersionForPSVersion");
        CHECK(pGclr != NULL, "GetCLRVersionForPSVersion export");
        if (pGclr) {
            DWORD cch = 32;
            CHECK(pGclr(L"5.1", (LPWSTR)g_ro_page, &cch) == ERROR_INVALID_PARAMETER, "GetCLRVersion RO buf");
            CHECK(cch == 32u, "GetCLRVersion clobbered cch (%lu) on RO buf", (unsigned long)cch);
            WCHAR out[32] = {0};
            CHECK(pGclr(L"5.1", out, &cch) == 0 && wcscmp(out, L"v4.0.30319") == 0, "GetCLRVersion ok");
        }
    }

    /* 3d. wuaueng.dll */
    HMODULE hWu = LoadLibraryA("wuaueng.dll");
    if (hWu) {
        typedef HRESULT (WINAPI *gau_t)(DWORD *, DWORD *, DWORD *);
        typedef HRESULT (WINAPI *chk_t)(BOOL *);
        typedef HRESULT (WINAPI *esi_t)(DWORD *);
        gau_t pGau = (gau_t)GetProcAddress(hWu, "GetAUOptionsEx");
        chk_t pChk = (chk_t)GetProcAddress(hWu, "WUCheckForUpdatesAtShutdown");
        esi_t pEsi = (esi_t)GetProcAddress(hWu, "GetEngineStatusInfo");
        CHECK(pGau && pChk && pEsi, "wuaueng exports");
        if (pGau && pChk && pEsi) {
            DWORD opts = 0x12345678u, day = 99u, tm = 99u;
            BOOL avail = -1;
            XMM_BEGIN();
            CHECK(pGau(&opts, (DWORD *)g_ro_page, &tm) == E_POINTER, "GetAUOptionsEx RO day");
            CHECK(opts == 0x12345678u && tm == 99u, "GetAUOptionsEx clobbered siblings");
            CHECK(pGau(&opts, &day, &tm) == S_OK && opts == 4u && day == 0u && tm == 3u, "GetAUOptionsEx ok");
            CHECK(pChk((BOOL *)g_ro_page) == E_POINTER, "WUCheck RO");
            CHECK(pChk(&avail) == S_OK && avail == FALSE, "WUCheck ok");
            CHECK(pEsi((DWORD *)g_na_page) == E_POINTER, "GetEngineStatusInfo NA");
            CHECK(pEsi(&opts) == S_OK, "GetEngineStatusInfo ok");
            XMM_CHECK("wuaueng 0-spill");
        }
    }

    /* 3e. dxtrans.dll */
    HMODULE hDxt = LoadLibraryA("dxtrans.dll");
    if (hDxt) {
        typedef HRESULT (WINAPI *deco_t)(ULONG, GUID *, IUnknown **);
        deco_t pDeco = (deco_t)GetProcAddress(hDxt, "DllEnumClassObjects");
        CHECK(pDeco != NULL, "dxtrans DllEnumClassObjects");
        if (pDeco) {
            GUID g = kIID_TestCustom;
            CHECK(pDeco(0, &g, (IUnknown **)g_ro_page) == E_POINTER, "DECO RO ppUnk");
            CHECK(memcmp(&g, &kIID_TestCustom, sizeof(GUID)) == 0, "DECO clobbered clsid on RO ppUnk");
            IUnknown *unk = NULL;
            CHECK(pDeco(0, &g, &unk) == S_OK && unk != NULL, "DECO ok");
            if (unk) IUnknown_Release(unk);
        }
    }

    /* 3f. wlanui.dll */
    HMODULE hWlan = LoadLibraryA("wlanui.dll");
    if (hWlan) {
        typedef HRESULT (WINAPI *wlxml_t)(HWND, LPCWSTR, DWORD, DWORD, const GUID *, void *, void *, void *, LPWSTR *, DWORD *);
        typedef void (WINAPI *wlfree_t)(LPWSTR);
        wlxml_t pWlXml = (wlxml_t)GetProcAddress(hWlan, "WLInvokeProfileUIFromXMLFile");
        wlfree_t pWlFree = (wlfree_t)GetProcAddress(hWlan, "WLFreeProfileXml");
        CHECK(pWlXml && pWlFree, "wlanui exports");
        if (pWlXml && pWlFree) {
            DWORD reason = 0x7777u;
            CHECK(pWlXml(NULL, L"prof.xml", 0, 0, NULL, NULL, NULL, NULL, (LPWSTR *)g_ro_page, &reason) == E_POINTER, "WLXml RO outXml");
            CHECK(reason == 0x7777u, "WLXml clobbered reason on RO outXml");
            LPWSTR out_xml = NULL;
            CHECK(pWlXml(NULL, L"prof.xml", 0, 0, NULL, NULL, NULL, NULL, &out_xml, &reason) == S_OK && out_xml && reason == 0, "WLXml ok");
            pWlFree(out_xml);
        }
    }

    /* 3g. dsquery.dll */
    CommonQueryIface *cq = NULL;
    CHECK(CoCreateInstance(&kCLSID_CommonQuery, NULL, CLSCTX_INPROC_SERVER, &kIID_ICommonQuery, (void **)&cq) == S_OK && cq,
          "CoCreateInstance(CLSID_CommonQuery)");
    if (cq) {
        CHECK(cq->lpVtbl->OpenQueryWindow(cq, NULL, g_na_page, (void **)g_ro_page) == E_POINTER, "CQ::Open RO out");
        void *dobj = (void *)0xdeadbeef;
        CHECK(cq->lpVtbl->OpenQueryWindow(cq, NULL, g_na_page, &dobj) == E_INVALIDARG && dobj == NULL, "CQ::Open NA qwnd");
        cq->lpVtbl->Release(cq);
    }

    /* 3h. wpc.dll */
    WpcIface *wpc = NULL;
    CHECK(CoCreateInstance(&kCLSID_WPC, NULL, CLSCTX_INPROC_SERVER, &kIID_IWPC, (void **)&wpc) == S_OK && wpc,
          "CoCreateInstance(CLSID_WPC)");
    if (wpc) {
        CHECK(wpc->lpVtbl->GetVisibility(wpc, (DWORD *)g_ro_page) == E_POINTER, "WPC::GetVis RO");
        CHECK(wpc->lpVtbl->GetUserSettings(wpc, NULL, (WpcSetIface **)g_ro_page) == E_POINTER, "WPC::GetUser RO");
        GUID fid = kIID_TestCustom;
        CHECK(wpc->lpVtbl->GetWebFilterInfo(wpc, &fid, (LPWSTR *)g_ro_page) == E_POINTER, "WPC::GetFilter RO name");
        CHECK(memcmp(&fid, &kIID_TestCustom, sizeof(GUID)) == 0, "WPC::GetFilter clobbered guid on RO name");
        LPWSTR fname = NULL;
        CHECK(wpc->lpVtbl->GetWebFilterInfo(wpc, &fid, &fname) == S_OK && fname, "WPC::GetFilter ok");
        CoTaskMemFree(fname);

        WpcSetIface *ws = NULL;
        CHECK(wpc->lpVtbl->GetUserSettings(wpc, L"S-1-5-21-1", &ws) == S_OK && ws, "WPC::GetUserSettings ok");
        if (ws) {
            CHECK(ws->lpVtbl->IsLoggingRequired(ws, (BOOL *)g_ro_page) == E_POINTER, "WpcSet::IsLog RO");
            CHECK(ws->lpVtbl->GetLastSettingsChangeTime(ws, (SYSTEMTIME *)g_ro_page) == E_POINTER, "WpcSet::GetTime RO");
            CHECK(ws->lpVtbl->GetRestrictions(ws, (DWORD *)g_na_page) == E_POINTER, "WpcSet::GetRestr NA");
            SYSTEMTIME st = {0};
            DWORD restr = 99;
            CHECK(ws->lpVtbl->GetLastSettingsChangeTime(ws, &st) == S_OK && st.wYear >= 2020, "WpcSet::GetTime ok");
            CHECK(ws->lpVtbl->GetRestrictions(ws, &restr) == S_OK && restr == 0, "WpcSet::GetRestr ok");
            ws->lpVtbl->Release(ws);
        }
        wpc->lpVtbl->Release(wpc);
    }

    check_ro_untouched("p3_nobuiltin_b");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    memset(g_ro_ref,  0xA5, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    test_atl();
    test_dpa();
    test_p3_nobuiltin_b();
    CoUninitialize();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM37_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM37_1440 OK\n");
    return 0;
}
