/*
 * Regression test for Hunt-14 P6C/P6A remaining owned slice (wave 1440):
 *  - H14P6A-2:  atl.dll m_csObjMap UnwindUndo, CallRefs on cf/pci2, guest probes & callable checks
 *  - H14P6C-2:  kernelbase!NlsValidateLocale guest-heap descriptor on non-LAA i386
 *  - H14P6C-3:  winspool.drv/printui.dll GuestScratch for OpenPrinterW/A on non-LAA i386
 *  - H14P6C-4:  ntdll!RtlCopyMemoryStreamTo GuestScratch, callable check, re-entrant bounds
 *  - H14P6C-5:  ntdll!RtlConvertPropertyToVariant PMemoryAllocator __thiscall on i386 & callable check
 *  - H14P6C-6:  ntdll!RtlTraceDatabase custom HashFunction GuestScratch & callable check
 *  - H14P6C-7:  kernelbase!GetFileMUIInfo saved_size check
 *  - H14P6C-9:  msvcr71!__security_error_handler AppCall & callable check
 *  - H14P6C-12: ntdll!EtwCreateTraceInstanceId preserves TEB LastError
 *  - H14P6C-14: ntdll!RtlLoadString out-pointer probes, single *buf_len snapshot, STATUS_BUFFER_TOO_SMALL
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- Dual-arch SEH catch helper (mirrors callback_exceptions_1440.c) ---- */
struct seh_node {
    volatile DWORD code;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame {
    struct seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *alloc_unmapped_addr(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x00010000u;
}

static BYTE *alloc_ro_page(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) {
        DWORD oldp = 0;
        VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    }
    return p;
}

/* ==================================================================
 * 1. H14P6A-2: atl.dll
 * ================================================================== */

typedef struct {
    const GUID *pclsid;
    HRESULT (WINAPI *pfnUpdateRegistry)(BOOL);
    HRESULT (WINAPI *pfnGetClassObject)(void *, const GUID *, void **);
    HRESULT (WINAPI *pfnCreateInstance)(void *, const GUID *, void **);
    IUnknown *pCF;
    DWORD dwRegister;
    const WCHAR *(WINAPI *pfnGetObjectDescription)(void);
    const void *(WINAPI *pfnGetCategoryMap)(void);
    void (WINAPI *pfnObjectMain)(BOOL);
} TEST_ATL_OBJMAP_ENTRYW;

typedef struct {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    TEST_ATL_OBJMAP_ENTRYW *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csStaticDataInit;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    void *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    void *m_pTermFuncs;
} TEST_ATL_MODULEW;

static const GUID CLSID_TEST_ATL_1 = { 0x14401111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
static const GUID CLSID_TEST_ATL_2 = { 0x14402222, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
static const GUID CLSID_TEST_ATL_3 = { 0x14403333, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };

static HRESULT WINAPI atl_gco_raise(void *pv, const GUID *riid, void **ppv)
{
    (void)pv; (void)riid; (void)ppv;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return E_FAIL;
}

typedef struct {
    void **vtbl;
    volatile LONG refs;
} FakeRaiseCF;

static HRESULT WINAPI cf_qi_raise(FakeRaiseCF *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid; (void)ppv;
    RaiseException(0xE0001441u, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(FakeRaiseCF *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI cf_release(FakeRaiseCF *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static void *g_cf_vtbl[3] = { (void *)cf_qi_raise, (void *)cf_addref, (void *)cf_release };
static FakeRaiseCF g_fake_cf = { g_cf_vtbl, 1 };

static HRESULT WINAPI atl_gco_ret_cf(void *pv, const GUID *riid, void **ppv)
{
    (void)pv; (void)riid;
    g_fake_cf.refs = 1;
    *ppv = &g_fake_cf;
    return S_OK;
}

typedef struct {
    HRESULT (WINAPI *fn)(TEST_ATL_MODULEW *, const GUID *, const GUID *, void **);
    TEST_ATL_MODULEW *mod;
    const GUID *clsid;
    void *out;
} AtlGcoArgs;

static void call_atl_gco(void *p)
{
    AtlGcoArgs *a = (AtlGcoArgs *)p;
    a->fn(a->mod, a->clsid, &IID_IUnknown, &a->out);
}

static DWORD WINAPI try_enter_cs_thread(LPVOID param)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)param;
    if (TryEnterCriticalSection(cs)) {
        LeaveCriticalSection(cs);
        return 1;
    }
    return 0;
}

/* Fake IProvideClassInfo2 whose GetGUID raises SEH */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} FakePCI2;

static HRESULT WINAPI pci2_qi(FakePCI2 *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pci2_addref(FakePCI2 *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI pci2_release(FakePCI2 *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI pci2_getclassinfo(FakePCI2 *self, void **pp) { (void)self; *pp = NULL; return E_FAIL; }
static HRESULT WINAPI pci2_getguid_raise(FakePCI2 *self, DWORD kind, GUID *g)
{
    (void)self; (void)kind; (void)g;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return E_FAIL;
}
static void *g_pci2_vtbl[5] = {
    (void *)pci2_qi, (void *)pci2_addref, (void *)pci2_release,
    (void *)pci2_getclassinfo, (void *)pci2_getguid_raise
};
static FakePCI2 g_fake_pci2 = { g_pci2_vtbl, 0 };

typedef struct { void **vtbl; } FakeObjForSrc;
static HRESULT WINAPI srcobj_qi(FakeObjForSrc *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    g_fake_pci2.refs = 1;
    *ppv = &g_fake_pci2;
    return S_OK;
}
static ULONG WINAPI srcobj_addref(FakeObjForSrc *self) { (void)self; return 1; }
static ULONG WINAPI srcobj_release(FakeObjForSrc *self) { (void)self; return 1; }
static void *g_srcobj_vtbl[3] = { (void *)srcobj_qi, (void *)srcobj_addref, (void *)srcobj_release };
static FakeObjForSrc g_fake_srcobj = { g_srcobj_vtbl };

typedef struct {
    HRESULT (WINAPI *fn)(IUnknown *, GUID *, GUID *, USHORT *, USHORT *);
} AtlSrcArgs;

static void call_atl_src(void *p)
{
    AtlSrcArgs *a = (AtlSrcArgs *)p;
    GUID l = {0}, i = {0};
    USHORT maj = 0, min = 0;
    a->fn((IUnknown *)&g_fake_srcobj, &l, &i, &maj, &min);
}

static void test_atl_h14p6a2(void *unmapped, BYTE *ro_page)
{
    HMODULE atl = LoadLibraryA("atl.dll");
    CHECK(atl != NULL, "LoadLibrary(atl.dll)");
    if (!atl) return;

    typedef HRESULT (WINAPI *init_t)(TEST_ATL_MODULEW *, TEST_ATL_OBJMAP_ENTRYW *, HINSTANCE);
    typedef HRESULT (WINAPI *term_t)(TEST_ATL_MODULEW *);
    typedef HRESULT (WINAPI *gco_t)(TEST_ATL_MODULEW *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *rco_t)(TEST_ATL_MODULEW *, DWORD, DWORD);
    typedef HRESULT (WINAPI *addterm_t)(TEST_ATL_MODULEW *, void (WINAPI *)(DWORD_PTR), DWORD_PTR);
    typedef void    (WINAPI *addwnd_t)(TEST_ATL_MODULEW *, void *, void *);
    typedef void   *(WINAPI *extwnd_t)(TEST_ATL_MODULEW *);
    typedef HRESULT (WINAPI *regcat_t)(const GUID *, const void *, BOOL);
    typedef HRESULT (WINAPI *getsrc_t)(IUnknown *, GUID *, GUID *, USHORT *, USHORT *);

    init_t    pInit    = (init_t)GetProcAddress(atl, "AtlModuleInit");
    term_t    pTerm    = (term_t)GetProcAddress(atl, "AtlModuleTerm");
    gco_t     pGco     = (gco_t)GetProcAddress(atl, "AtlModuleGetClassObject");
    rco_t     pRco     = (rco_t)GetProcAddress(atl, "AtlModuleRegisterClassObjects");
    addterm_t pAddTerm = (addterm_t)GetProcAddress(atl, "AtlModuleAddTermFunc");
    addwnd_t  pAddWnd  = (addwnd_t)GetProcAddress(atl, "AtlModuleAddCreateWndData");
    extwnd_t  pExtWnd  = (extwnd_t)GetProcAddress(atl, "AtlModuleExtractCreateWndData");
    regcat_t  pRegCat  = (regcat_t)GetProcAddress(atl, "AtlRegisterClassCategoriesHelper");
    getsrc_t  pGetSrc  = (getsrc_t)GetProcAddress(atl, "AtlGetObjectSourceInterface");

    CHECK(pInit && pTerm && pGco && pRco && pAddTerm && pAddWnd && pExtWnd && pRegCat && pGetSrc,
          "atl.dll exports resolved");
    if (!pInit || !pTerm || !pGco || !pRco || !pAddTerm || !pAddWnd || !pExtWnd || !pRegCat || !pGetSrc) {
        FreeLibrary(atl);
        return;
    }

    TEST_ATL_OBJMAP_ENTRYW map[4];
    memset(map, 0, sizeof(map));
    map[0].pclsid = &CLSID_TEST_ATL_1;
    map[0].pfnGetClassObject = atl_gco_raise;
    map[1].pclsid = &CLSID_TEST_ATL_2;
    map[1].pfnGetClassObject = atl_gco_ret_cf;
    map[2].pclsid = &CLSID_TEST_ATL_3;
    map[2].pfnGetClassObject = (HRESULT (WINAPI *)(void *, const GUID *, void **))ro_page; /* non-executable */

    TEST_ATL_MODULEW mod;
    memset(&mod, 0, sizeof(mod));
    mod.cbSize = sizeof(mod);
    CHECK(pInit(&mod, map, GetModuleHandleW(NULL)) == S_OK, "AtlModuleInit");

    /* 1a: pfnGetClassObject raises SEH -> m_csObjMap MUST be released (no deadlock) */
    AtlGcoArgs a1 = { pGco, &mod, &CLSID_TEST_ATL_1, NULL };
    struct seh_node n1 = { 0 };
    int caught1 = seh_call(call_atl_gco, &a1, &n1);
    CHECK(caught1 == 1 && n1.code == 0xE0001440u, "H14P6A-2: GCO SEH caught (%d, 0x%lx)", caught1, (unsigned long)n1.code);

    HANDLE th = CreateThread(NULL, 0, try_enter_cs_thread, &mod.m_csObjMap, 0, NULL);
    CHECK(th != NULL, "CreateThread try_enter_cs");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 3000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && ec == 1,
              "H14P6A-2: m_csObjMap NOT deadlocked after SEH unwind (wr=%lu ec=%lu)", (unsigned long)wr, (unsigned long)ec);
    }

    /* 1b: cf->QueryInterface raises SEH -> cf refcount MUST return to 1 (no leak) */
    AtlGcoArgs a2 = { pGco, &mod, &CLSID_TEST_ATL_2, NULL };
    struct seh_node n2 = { 0 };
    int caught2 = seh_call(call_atl_gco, &a2, &n2);
    CHECK(caught2 == 1 && n2.code == 0xE0001441u, "H14P6A-2: CF QI SEH caught (%d, 0x%lx)", caught2, (unsigned long)n2.code);
    CHECK(g_fake_cf.refs == 1, "H14P6A-2: cf refcount leaked on QI unwind (got %ld, want 1)", (long)g_fake_cf.refs);
    map[1].pCF = NULL; /* avoid Release in Term */

    /* 1c: non-callable pfnGetClassObject -> E_INVALIDARG without crash */
    void *out3 = (void *)(uintptr_t)0x1234;
    HRESULT hr3 = pGco(&mod, &CLSID_TEST_ATL_3, &IID_IUnknown, &out3);
    CHECK(hr3 == E_INVALIDARG && out3 == NULL, "H14P6A-2: non-callable pfnGetClassObject -> E_INVALIDARG (0x%lx)", (unsigned long)hr3);

    /* 1d: unmapped / read-only guest pointers across module/category/source helpers */
    CHECK(pGco((TEST_ATL_MODULEW *)unmapped, &CLSID_TEST_ATL_1, &IID_IUnknown, &out3) == E_INVALIDARG,
          "H14P6A-2: GCO unmapped pM");
    CHECK(pGco(&mod, (const GUID *)unmapped, &IID_IUnknown, &out3) == E_INVALIDARG,
          "H14P6A-2: GCO unmapped rclsid");
    CHECK(pRco((TEST_ATL_MODULEW *)unmapped, CLSCTX_INPROC_SERVER, 0) == E_INVALIDARG,
          "H14P6A-2: RCO unmapped pM");
    CHECK(pAddTerm((TEST_ATL_MODULEW *)unmapped, (void (WINAPI *)(DWORD_PTR))atl_gco_raise, 0) == E_INVALIDARG,
          "H14P6A-2: AddTermFunc unmapped pM");
    pAddWnd((TEST_ATL_MODULEW *)unmapped, (void *)unmapped, NULL);
    pAddWnd(&mod, ro_page, NULL);
    CHECK(pExtWnd((TEST_ATL_MODULEW *)unmapped) == NULL, "H14P6A-2: ExtractCreateWndData unmapped pM");
    CHECK(pRegCat((const GUID *)unmapped, ro_page, TRUE) == E_INVALIDARG, "H14P6A-2: RegCat unmapped clsid");
    CHECK(pRegCat(&CLSID_TEST_ATL_1, unmapped, TRUE) == E_INVALIDARG, "H14P6A-2: RegCat unmapped pCatMap");

    /* AtlGetObjectSourceInterface unmapped/RO out-pointers */
    GUID g1 = {0}, g2 = {0};
    USHORT maj = 0, min = 0;
    CHECK(pGetSrc((IUnknown *)&g_fake_srcobj, (GUID *)ro_page, &g2, &maj, &min) == E_POINTER,
          "H14P6A-2: GetObjectSourceInterface RO plibid");
    CHECK(pGetSrc((IUnknown *)&g_fake_srcobj, &g1, (GUID *)unmapped, &maj, &min) == E_POINTER,
          "H14P6A-2: GetObjectSourceInterface unmapped piid");

    /* 1e: AtlGetObjectSourceInterface pci2->GetGUID raises SEH -> pci2 released */
    AtlSrcArgs sa = { pGetSrc };
    struct seh_node n3 = { 0 };
    int caught3 = seh_call(call_atl_src, &sa, &n3);
    CHECK(caught3 == 1 && n3.code == 0xE0001442u, "H14P6A-2: GetObjectSourceInterface SEH caught");
    CHECK(g_fake_pci2.refs == 0, "H14P6A-2: pci2 refcount leaked on GetGUID unwind (got %ld, want 0)", (long)g_fake_pci2.refs);

    pTerm(&mod);
    FreeLibrary(atl);
}

/* ==================================================================
 * 2. H14P6C-2: kernelbase!NlsValidateLocale on non-LAA i386
 * ================================================================== */

static volatile LONG g_time_fmt_calls = 0;
static BOOL WINAPI test_time_fmt_cb(LPWSTR fmt)
{
    (void)fmt;
    InterlockedIncrement(&g_time_fmt_calls);
    return FALSE;
}

static void test_nls_desc_h14p6c2(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll loaded");
    if (!kb) return;

    typedef const void *(WINAPI *nvl_t)(DWORD *, ULONG);
    typedef BOOL (WINAPI *ietf_t)(void *, const void *, DWORD, BOOL, BOOL, LPARAM);
    nvl_t pNVL = (nvl_t)GetProcAddress(kb, "NlsValidateLocale");
    ietf_t pIETF = (ietf_t)GetProcAddress(kb, "Internal_EnumTimeFormats");
    CHECK(pNVL != NULL && pIETF != NULL, "NlsValidateLocale + Internal_EnumTimeFormats resolved");
    if (!pNVL || !pIETF) return;

    DWORD lcid = 0x0409u;
    const void *desc = pNVL(&lcid, 0);
    CHECK(desc != NULL, "H14P6C-2: NlsValidateLocale(0x0409) returned non-NULL");
#ifndef __x86_64__
    CHECK((uintptr_t)desc < 0x7FFF0000u,
          "H14P6C-2: i386 NlsValidateLocale descriptor must be guest-addressable (<0x7FFF0000, got %p)", desc);
#endif
    g_time_fmt_calls = 0;
    BOOL ok = pIETF((void *)test_time_fmt_cb, desc, 0, TRUE, FALSE, 0);
    CHECK(ok && g_time_fmt_calls >= 1,
          "H14P6C-2: Internal_EnumTimeFormats with NlsValidateLocale desc (ok=%d calls=%ld gle=%lu)",
          ok, (long)g_time_fmt_calls, (unsigned long)GetLastError());
}

/* ==================================================================
 * 3. H14P6C-3: winspool_ext.cpp GuestScratch on non-LAA i386
 * ================================================================== */

static void test_winspool_h14p6c3(void)
{
    HMODULE pui = LoadLibraryA("printui.dll");
    HMODULE wsp = LoadLibraryA("winspool.drv");
    CHECK(pui != NULL && wsp != NULL, "printui.dll + winspool.drv loaded");
    if (!pui || !wsp) {
        if (pui) FreeLibrary(pui);
        if (wsp) FreeLibrary(wsp);
        return;
    }

    typedef BOOL (WINAPI *fgp_t)(HANDLE, LPCWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    typedef BOOL (WINAPI *pset_t)(HWND, UINT, UINT, LPWSTR, UINT *, LPCWSTR);
    typedef void (WINAPI *dm_t)(HWND, HANDLE, LPSTR, LPSTR);

    fgp_t pFgp = (fgp_t)GetProcAddress(pui, "bFolderGetPrinter");
    pset_t pPset = (pset_t)GetProcAddress(pui, "bPrinterSetup");
    dm_t pDm = (dm_t)GetProcAddress(wsp, "DeviceMode");
    CHECK(pFgp && pPset && pDm, "printui/winspool exports resolved");

    if (pFgp) {
        DWORD need = 0;
        SetLastError(0);
        BOOL ok = pFgp(NULL, L"NoSuchPrinter_H14_1440", 2, NULL, 0, &need);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PRINTER_NAME,
              "H14P6C-3: bFolderGetPrinter gle=%lu (want %d, not 87)", (unsigned long)gle, ERROR_INVALID_PRINTER_NAME);
    }
    if (pPset) {
        WCHAR pname[64];
        wcscpy(pname, L"NoSuchPrinter_H14_1440");
        UINT out_cch = 99;
        SetLastError(0);
        BOOL ok = pPset(NULL, 3 /* MSP_REMOVEPRINTER */, 64, pname, &out_cch, NULL);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PRINTER_NAME,
              "H14P6C-3: bPrinterSetup(MSP_REMOVEPRINTER) gle=%lu (want %d, not 87)", (unsigned long)gle, ERROR_INVALID_PRINTER_NAME);
    }
    if (pDm) {
        SetLastError(0);
        pDm(NULL, NULL, (LPSTR)"NoSuchPrinter_H14_1440", NULL);
        DWORD gle = GetLastError();
        CHECK(gle == ERROR_INVALID_PRINTER_NAME,
              "H14P6C-3: DeviceMode gle=%lu (want %d, not 87)", (unsigned long)gle, ERROR_INVALID_PRINTER_NAME);
    }

    FreeLibrary(pui);
    FreeLibrary(wsp);
}

/* ==================================================================
 * 4. H14P6C-4: ntdll!RtlCopyMemoryStreamTo & RtlReleaseMemoryStream
 * ================================================================== */

typedef struct TEST_RTL_MEMSTREAM {
    const void *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void (WINAPI *FinalRelease)(struct TEST_RTL_MEMSTREAM *);
    HANDLE ProcessHandle;
} TEST_RTL_MEMSTREAM;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *SetSize)(void *, uint64_t);
    HRESULT (WINAPI *CopyTo)(void *, void *, uint64_t, uint64_t *, uint64_t *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *Stat)(void *, void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} TestStreamVtbl;

typedef struct {
    const TestStreamVtbl *lpVtbl;
    TEST_RTL_MEMSTREAM *src_to_mutate;
    int write_calls;
    int written_ptr_guest_ok;
} TestTargetStream;

static HRESULT WINAPI ts_qi(void *t, const GUID *r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ts_ar(void *t) { (void)t; return 1; }
static ULONG WINAPI ts_rl(void *t) { (void)t; return 1; }
static HRESULT WINAPI ts_write(void *t, const void *buf, ULONG cb, ULONG *pcbWritten)
{
    TestTargetStream *ts = (TestTargetStream *)t;
    (void)buf;
    ts->write_calls++;
    if (pcbWritten) {
#ifndef __x86_64__
        if ((uintptr_t)pcbWritten >= 0x7FFF0000u) ts->written_ptr_guest_ok = 0;
#endif
        *pcbWritten = cb;
    }
    if (ts->src_to_mutate) {
        /* Re-entrantly shrink src so End == Begin */
        ts->src_to_mutate->End = ts->src_to_mutate->Begin;
    }
    return S_OK;
}

static void test_memstream_h14p6c4(BYTE *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void    (WINAPI *init_t)(TEST_RTL_MEMSTREAM *);
    typedef HRESULT (WINAPI *copy_t)(void *, void *, uint64_t, uint64_t *, uint64_t *);
    typedef ULONG   (WINAPI *rel_t)(void *);

    init_t pInit = (init_t)GetProcAddress(nt, "RtlInitMemoryStream");
    copy_t pCopy = (copy_t)GetProcAddress(nt, "RtlCopyMemoryStreamTo");
    rel_t  pRel  = (rel_t)GetProcAddress(nt, "RtlReleaseMemoryStream");
    CHECK(pInit && pCopy && pRel, "ntdll memstream exports resolved");
    if (!pInit || !pCopy || !pRel) return;

    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 131072);
    CHECK(buf != NULL, "alloc 128KiB memstream buf");
    if (!buf) return;

    TestStreamVtbl vtbl;
    memset(&vtbl, 0, sizeof(vtbl));
    vtbl.QueryInterface = ts_qi;
    vtbl.AddRef = ts_ar;
    vtbl.Release = ts_rl;
    vtbl.Write = ts_write;

    /* 4a: Normal 70 KiB copy checks GuestScratch pcbWritten on i386 */
    TEST_RTL_MEMSTREAM src;
    pInit(&src);
    src.RefCount = 1;
    src.Begin = buf;
    src.Current = buf;
    src.End = buf + 70000;

    TestTargetStream tgt = { &vtbl, NULL, 0, 1 };
    uint64_t rd = 0, wr = 0;
    HRESULT hr = pCopy(&src, &tgt, 70000, &rd, &wr);
    CHECK(hr == S_OK && rd == 70000 && wr == 70000 && tgt.written_ptr_guest_ok == 1,
          "H14P6C-4: normal copy hr=0x%lx rd=%llu wr=%llu guest_ok=%d",
          (unsigned long)hr, (unsigned long long)rd, (unsigned long long)wr, tgt.written_ptr_guest_ok);

    /* 4b: Re-entrant Write shrinks src->End -> stops safely with E_INVALIDARG & Current <= End */
    src.Current = buf;
    src.End = buf + 131072;
    TestTargetStream tgt2 = { &vtbl, &src, 0, 1 };
    rd = 0; wr = 0;
    hr = pCopy(&src, &tgt2, 131072, &rd, &wr);
    CHECK(hr == E_INVALIDARG && tgt2.write_calls == 1 && src.Current <= src.End,
          "H14P6C-4: re-entrant shrink hr=0x%lx calls=%d cur<=end:%d",
          (unsigned long)hr, tgt2.write_calls, src.Current <= src.End);

    /* 4c: Non-callable tvtbl->Write -> E_INVALIDARG without crash */
    TestStreamVtbl bad_vtbl = vtbl;
    bad_vtbl.Write = (HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *))ro_page;
    TestTargetStream bad_tgt = { &bad_vtbl, NULL, 0, 1 };
    src.Current = buf;
    src.End = buf + 64;
    hr = pCopy(&src, &bad_tgt, 64, &rd, &wr);
    CHECK(hr == E_INVALIDARG, "H14P6C-4: non-callable Write -> E_INVALIDARG (0x%lx)", (unsigned long)hr);

    /* 4d: Non-callable FinalRelease -> returns 0 without crash */
    src.RefCount = 1;
    src.FinalRelease = (void (WINAPI *)(TEST_RTL_MEMSTREAM *))ro_page;
    CHECK(pRel(&src) == 0, "H14P6C-4: non-callable FinalRelease -> 0 without crash");

    HeapFree(GetProcessHeap(), 0, buf);
}

/* ==================================================================
 * 5. H14P6C-5: ntdll!RtlConvertPropertyToVariant PMemoryAllocator __thiscall
 * ================================================================== */

typedef struct {
    void **vtbl;
    volatile LONG calls;
    int self_ok;
    ULONG last_cb;
} TestPMA;

static TestPMA g_test_pma;

#ifdef __x86_64__
static void *WINAPI pma_alloc_cb(void *self, ULONG cb)
#else
static void *__attribute__((thiscall)) pma_alloc_cb(void *self, ULONG cb)
#endif
{
    TestPMA *p = (TestPMA *)self;
    if (p == &g_test_pma) {
        InterlockedIncrement(&p->calls);
        p->self_ok = 1;
        p->last_cb = cb;
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
}

#ifdef __x86_64__
static void WINAPI pma_free_cb(void *self, void *pv)
#else
static void __attribute__((thiscall)) pma_free_cb(void *self, void *pv)
#endif
{
    (void)self;
    if (pv) HeapFree(GetProcessHeap(), 0, pv);
}

static void test_propset_pma_h14p6c5(BYTE *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef BOOLEAN (WINAPI *rcpv_t)(const void *, USHORT, void *, void *);
    rcpv_t pRCPV = (rcpv_t)GetProcAddress(nt, "RtlConvertPropertyToVariant");
    CHECK(pRCPV != NULL, "ntdll!RtlConvertPropertyToVariant resolved");
    if (!pRCPV) return;

    /* Serialized VT_LPSTR (30): dwType=30, cb=6, "hello\0" */
    struct {
        DWORD dwType;
        DWORD cb;
        char str[8];
    } spv;
    memset(&spv, 0, sizeof(spv));
    spv.dwType = 30 /* VT_LPSTR */;
    spv.cb = 6;
    memcpy(spv.str, "hello", 6);

    void *pma_vtbl[2] = { (void *)pma_alloc_cb, (void *)pma_free_cb };
    memset(&g_test_pma, 0, sizeof(g_test_pma));
    g_test_pma.vtbl = pma_vtbl;

    struct {
        USHORT vt, r1, r2, r3;
        union {
            char *pszVal;
            uint64_t pad[2];
        };
    } pv;
    memset(&pv, 0, sizeof(pv));

    BOOLEAN ok = pRCPV(&spv, 1252, &pv, &g_test_pma);
    CHECK(ok == TRUE && g_test_pma.calls == 1 && g_test_pma.self_ok == 1 && g_test_pma.last_cb >= 6,
          "H14P6C-5: PMemoryAllocator __thiscall ok=%d calls=%ld self_ok=%d cb=%lu",
          (int)ok, (long)g_test_pma.calls, g_test_pma.self_ok, (unsigned long)g_test_pma.last_cb);
    CHECK(pv.vt == 30 && pv.pszVal != NULL && strcmp(pv.pszVal, "hello") == 0,
          "H14P6C-5: converted VT_LPSTR value match");
    if (pv.pszVal) HeapFree(GetProcessHeap(), 0, pv.pszVal);

    /* Non-callable Allocate slot -> returns FALSE without crash */
    void *bad_vtbl[2] = { (void *)ro_page, (void *)pma_free_cb };
    TestPMA bad_pma = { bad_vtbl, 0, 0, 0 };
    memset(&pv, 0, sizeof(pv));
    CHECK(pRCPV(&spv, 1252, &pv, &bad_pma) == FALSE,
          "H14P6C-5: non-callable PMemoryAllocator::Allocate -> FALSE");
}

/* ==================================================================
 * 6. H14P6C-6 & H14P6C-12: RtlTraceDatabase & EtwCreateTraceInstanceId
 * ================================================================== */

static volatile LONG g_trace_hash_calls = 0;
static volatile int  g_trace_hash_guest_ok = 1;
static volatile int  g_trace_hash_vals_ok = 1;

static ULONG WINAPI custom_trace_hash(ULONG count, void **trace)
{
    InterlockedIncrement(&g_trace_hash_calls);
#ifndef __x86_64__
    if ((uintptr_t)trace >= 0x7FFF0000u) g_trace_hash_guest_ok = 0;
#endif
    if (count != 3 ||
        trace[0] != (void *)(uintptr_t)0x1111 ||
        trace[1] != (void *)(uintptr_t)0x2222 ||
        trace[2] != (void *)(uintptr_t)0x3333)
        g_trace_hash_vals_ok = 0;
    return 0x5Au;
}

static void test_trace_and_etw_h14p6c6_12(BYTE *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void   *(WINAPI *tcreate_t)(ULONG, SIZE_T, ULONG, ULONG, ULONG (WINAPI *)(ULONG, void **));
    typedef BOOLEAN (WINAPI *tdestroy_t)(void *);
    typedef BOOLEAN (WINAPI *tadd_t)(void *, ULONG, void **, void **);
    typedef BOOLEAN (WINAPI *tfind_t)(void *, ULONG, void **, void **);
    typedef ULONG   (WINAPI *etw_inst_t)(HANDLE, void *);

    tcreate_t  pCreate  = (tcreate_t)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    tdestroy_t pDestroy = (tdestroy_t)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    tadd_t     pAdd     = (tadd_t)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    tfind_t    pFind    = (tfind_t)GetProcAddress(nt, "RtlTraceDatabaseFind");
    etw_inst_t pEtwInst = (etw_inst_t)GetProcAddress(nt, "EtwCreateTraceInstanceId");
    CHECK(pCreate && pDestroy && pAdd && pFind && pEtwInst, "ntdll trace/etw exports resolved");
    if (!pCreate || !pDestroy || !pAdd || !pFind || !pEtwInst) return;

    void *frames[3] = { (void *)(uintptr_t)0x1111, (void *)(uintptr_t)0x2222, (void *)(uintptr_t)0x3333 };
    void *db = pCreate(16, 0, 0, 0, custom_trace_hash);
    CHECK(db != NULL, "RtlTraceDatabaseCreate(custom)");
    if (db) {
        void *blk = NULL, *blk2 = NULL;
        g_trace_hash_calls = 0;
        g_trace_hash_guest_ok = 1;
        g_trace_hash_vals_ok = 1;
        CHECK(pAdd(db, 3, frames, &blk) == TRUE && blk != NULL, "H14P6C-6: Add with custom hash");
        CHECK(pFind(db, 3, frames, &blk2) == TRUE && blk2 == blk, "H14P6C-6: Find with custom hash");
        CHECK(g_trace_hash_calls >= 2 && g_trace_hash_guest_ok == 1 && g_trace_hash_vals_ok == 1,
              "H14P6C-6: custom HashFunction calls=%ld guest_ok=%d vals_ok=%d",
              (long)g_trace_hash_calls, g_trace_hash_guest_ok, g_trace_hash_vals_ok);
        pDestroy(db);
    }

    /* Non-callable HashFunction -> Add/Find return FALSE without crash */
    void *bad_db = pCreate(16, 0, 0, 0, (ULONG (WINAPI *)(ULONG, void **))ro_page);
    if (bad_db) {
        void *blk = NULL;
        CHECK(pAdd(bad_db, 3, frames, &blk) == FALSE, "H14P6C-6: non-callable HashFunction Add -> FALSE");
        CHECK(pFind(bad_db, 3, frames, &blk) == FALSE, "H14P6C-6: non-callable HashFunction Find -> FALSE");
        pDestroy(bad_db);
    }

    /* H14P6C-12: EtwCreateTraceInstanceId MUST NOT clobber TEB LastError */
    SetLastError(0x13579u);
    ULONG er = pEtwInst(NULL, NULL);
    DWORD gle = GetLastError();
    CHECK(er == 87u && gle == 0x13579u,
          "H14P6C-12: EtwCreateTraceInstanceId ret=%lu gle=0x%lx (want 87, 0x13579)",
          (unsigned long)er, (unsigned long)gle);
}

/* ==================================================================
 * 7. H14P6C-7: kernelbase!GetFileMUIInfo smoke check
 * ================================================================== */

static void test_mui_h14p6c7(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *gfmi_t)(DWORD, const WCHAR *, void *, DWORD *);
    gfmi_t pGFMI = kb ? (gfmi_t)GetProcAddress(kb, "GetFileMUIInfo") : NULL;
    CHECK(pGFMI != NULL, "GetFileMUIInfo resolved");
    if (!pGFMI) return;

    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    DWORD sz = 0;
    BOOL ok = pGFMI(0, self_path, NULL, &sz);
    CHECK(ok && sz >= 80, "H14P6C-7: GetFileMUIInfo size query ok=%d sz=%lu", ok, (unsigned long)sz);
    BYTE buf[128];
    memset(buf, 0, sizeof(buf));
    *(DWORD *)(buf + 0) = sizeof(buf);
    *(DWORD *)(buf + 4) = 1 /* MUI_FILEINFO_VERSION */;
    sz = sizeof(buf);
    ok = pGFMI(0, self_path, buf, &sz);
    CHECK(ok && *(DWORD *)(buf + 8) == 1, "H14P6C-7: GetFileMUIInfo fill ok=%d", ok);
}

/* ==================================================================
 * 8. H14P6C-9: msvcr71!__security_error_handler
 * ================================================================== */

typedef void (__cdecl *sec_handler_t)(int, void *);
static volatile int g_sec_code = 0;
static void *volatile g_sec_data = NULL;

static void __cdecl sec_raise_handler(int code, void *data)
{
    g_sec_code = code;
    g_sec_data = data;
    RaiseException(0xE0001449u, 0, 0, NULL);
}

typedef struct {
    void (__cdecl *fn)(int, void *);
} SecCallArgs;

static void call_sec_err(void *p)
{
    SecCallArgs *a = (SecCallArgs *)p;
    a->fn(42, (void *)(uintptr_t)0x5678u);
}

static void test_crt_sec_h14p6c9(void)
{
    HMODULE m71 = LoadLibraryA("msvcr71.dll");
    CHECK(m71 != NULL, "LoadLibrary(msvcr71.dll)");
    if (!m71) return;

    sec_handler_t (__cdecl *pSetSec)(sec_handler_t) =
        (sec_handler_t (__cdecl *)(sec_handler_t))GetProcAddress(m71, "_set_security_error_handler");
    void (__cdecl *pSecErr)(int, void *) =
        (void (__cdecl *)(int, void *))GetProcAddress(m71, "__security_error_handler");
    CHECK(pSetSec && pSecErr, "msvcr71 security error handler exports resolved");
    if (!pSetSec || !pSecErr) {
        FreeLibrary(m71);
        return;
    }

    sec_handler_t prev = pSetSec(sec_raise_handler);
    SecCallArgs sa = { pSecErr };
    struct seh_node sn = { 0 };
    int caught = seh_call(call_sec_err, &sa, &sn);
    pSetSec(prev);
    CHECK(caught == 1 && sn.code == 0xE0001449u && g_sec_code == 42 && g_sec_data == (void *)(uintptr_t)0x5678u,
          "H14P6C-9: __security_error_handler SEH unwind (caught=%d code=0x%lx sc=%d)",
          caught, (unsigned long)sn.code, g_sec_code);

    /* Spawn child to verify non-callable security handler exits cleanly with code 3 instead of crashing */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-sec-bad", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H14P6C-9: spawn child-sec-bad");
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(wr == WAIT_OBJECT_0 && ec == 3u,
              "H14P6C-9: non-callable __security_error_handler child exit=%lu (want 3)", (unsigned long)ec);
    }

    FreeLibrary(m71);
}

/* ==================================================================
 * 9. H14P6C-14: ntdll!RtlLoadString
 * ================================================================== */

static void test_rtlloadstring_h14p6c14(void *unmapped, BYTE *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *rls_t)(HMODULE, ULONG, const WCHAR *, ULONG, const WCHAR **, USHORT *, WCHAR *, ULONG *);
    rls_t pRLS = (rls_t)GetProcAddress(nt, "RtlLoadString");
    CHECK(pRLS != NULL, "ntdll!RtlLoadString resolved");
    if (!pRLS) return;

    /* Copy own exe into temp dir and inject RT_STRING block 1 (ID 1 = L"Hello1440") */
    WCHAR tmp_dir[MAX_PATH], self_exe[MAX_PATH], res_exe[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    swprintf(res_exe, MAX_PATH, L"%lsrls_1440_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileW(self_exe, res_exe, FALSE), "CopyFileW for RtlLoadString test");

    /* RT_STRING block 1 holds IDs 0..15; ID 0 = empty, ID 1 = "Hello1440" (9 chars) */
    WCHAR str_block[64];
    memset(str_block, 0, sizeof(str_block));
    str_block[0] = 0; /* ID 0 len */
    str_block[1] = 9; /* ID 1 len */
    memcpy(&str_block[2], L"Hello1440", 9 * sizeof(WCHAR));
    /* IDs 2..15 are 0-length (already zeroed) */

    HANDLE upd = BeginUpdateResourceW(res_exe, FALSE);
    CHECK(upd != NULL, "BeginUpdateResourceW");
    if (upd) {
        CHECK(UpdateResourceW(upd, (LPCWSTR)(ULONG_PTR)6 /* RT_STRING */, (LPCWSTR)(ULONG_PTR)1,
                              0x0409, str_block, sizeof(str_block)), "UpdateResourceW RT_STRING");
        CHECK(EndUpdateResourceW(upd, FALSE), "EndUpdateResourceW");
    }

    HMODULE rmod = LoadLibraryExW(res_exe, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(rmod != NULL, "LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE)");
    if (rmod) {
        const WCHAR *sout = NULL;
        USHORT lout = 0;
        WCHAR buf[32];
        ULONG blen = 32;

        /* Unmapped / RO out-pointers -> STATUS_ACCESS_VIOLATION (0xC0000005) */
        LONG st = pRLS(rmod, 1, NULL, 0, (const WCHAR **)unmapped, NULL, NULL, NULL);
        CHECK((ULONG)st == 0xC0000005u, "H14P6C-14: unmapped str_out -> 0x%lx", (unsigned long)st);

        st = pRLS(rmod, 1, NULL, 0, &sout, (USHORT *)ro_page, NULL, NULL);
        CHECK((ULONG)st == 0xC0000005u, "H14P6C-14: RO len_out -> 0x%lx", (unsigned long)st);

        blen = 16;
        st = pRLS(rmod, 1, NULL, 0, &sout, &lout, (WCHAR *)unmapped, &blen);
        CHECK((ULONG)st == 0xC0000005u, "H14P6C-14: unmapped buf -> 0x%lx", (unsigned long)st);

        st = pRLS(rmod, 1, NULL, 0, &sout, &lout, buf, (ULONG *)unmapped);
        CHECK((ULONG)st == 0xC0000005u, "H14P6C-14: unmapped buf_len -> 0x%lx", (unsigned long)st);

        /* Too-small buffer (cap=4 < 9+1) -> STATUS_BUFFER_TOO_SMALL (0xC0000023) */
        memset(buf, 0xCC, sizeof(buf));
        blen = 4;
        st = pRLS(rmod, 1, NULL, 0, &sout, &lout, buf, &blen);
        CHECK((ULONG)st == 0xC0000023u && blen == 10u && buf[3] == 0 && wcsncmp(buf, L"Hel", 3) == 0,
              "H14P6C-14: small buf st=0x%lx blen=%lu", (unsigned long)st, (unsigned long)blen);

        /* Sufficient buffer (cap=32 >= 9+1) -> STATUS_SUCCESS (0) */
        memset(buf, 0, sizeof(buf));
        blen = 32;
        st = pRLS(rmod, 1, NULL, 0, &sout, &lout, buf, &blen);
        CHECK(st == 0 && lout == 9 && blen == 9 && wcscmp(buf, L"Hello1440") == 0,
              "H14P6C-14: full buf st=0x%lx lout=%u blen=%lu", (unsigned long)st, (unsigned)lout, (unsigned long)blen);

        FreeLibrary(rmod);
    }
    DeleteFileW(res_exe);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-sec-bad") == 0) {
        BYTE *ro = alloc_ro_page();
        HMODULE m71 = LoadLibraryA("msvcr71.dll");
        if (!m71 || !ro) return 99;
        sec_handler_t (__cdecl *pSetSec)(sec_handler_t) =
            (sec_handler_t (__cdecl *)(sec_handler_t))GetProcAddress(m71, "_set_security_error_handler");
        void (__cdecl *pSecErr)(int, void *) =
            (void (__cdecl *)(int, void *))GetProcAddress(m71, "__security_error_handler");
        if (!pSetSec || !pSecErr) return 98;
        pSetSec((sec_handler_t)ro);
        pSecErr(1, NULL);
        return 97;
    }

    void *unmapped = alloc_unmapped_addr();
    BYTE *ro_page = alloc_ro_page();
    CHECK(ro_page != NULL, "alloc_ro_page");

    test_atl_h14p6a2(unmapped, ro_page);
    test_nls_desc_h14p6c2();
    test_winspool_h14p6c3();
    test_memstream_h14p6c4(ro_page);
    test_propset_pma_h14p6c5(ro_page);
    test_trace_and_etw_h14p6c6_12(ro_page);
    test_mui_h14p6c7();
    test_crt_sec_h14p6c9();
    test_rtlloadstring_h14p6c14(unmapped, ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (unmapped && unmapped != (void *)(uintptr_t)0x00010000u) VirtualFree(unmapped, 0, MEM_RELEASE);

    if (g_failures == 0) {
        printf("TEST_H14_P6C_REM_1440 OK\n");
        return 0;
    }
    printf("TEST_H14_P6C_REM_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
