/*
 * Hunt-13 Wave 9B-1 regression tests (MSI Installer P0/P1/P2 slices):
 *   - H13W-1 (msi_package.cpp):
 *       * MsiScriptHostSite & MsiScriptSession pointer probing (GetItemInfo, GetLCID,
 *         GetDocVersionString, GetTypeInfoCount, GetTypeInfo, GetIDsOfNames, Invoke,
 *         var_to_ustr/var_to_i4 with bad VT_BSTR / VT_VARIANT|VT_BYREF).
 *       * SEH unwind (RaiseException caught outside MsiDoActionW) out of ParseScriptText
 *         and IDispatch::Invoke: detaches Session->p (no UAF after Package closes),
 *         calls IActiveScript::Close and releases as/asp/disp, closes MSI handle hi
 *         (no handle leak), restores ca_depth and Wow64Redir/ActionRedir.
 *   - H13W-2 (msi_package.cpp):
 *       * send_ui_raw signed shift UB: MsiProcessMessage with 0x80000000 / 0x20000000
 *         must NOT trigger INSTALLLOGMODE_FATALEXIT (bit 0).
 *       * send_ui_raw AppCall & hr UnwindUndo: recoverable SEH inside MsiSetExternalUIRecord /
 *         MsiSetExternalUIW / MsiSetExternalUIA callbacks does not abort, and unwinding out
 *         of MsiSetExternalUIRecord does not leak record handles.
 *       * act_selfreg SEH guard + FreeLibrary: SelfReg DLL whose DllRegisterServer raises
 *         EXCEPTION_ACCESS_VIOLATION does not crash installer and is unloaded cleanly.
 *   - H13W-6 (msi_product.cpp):
 *       * MsiDetermineApplicablePatchesW/A cap n <= 65536 (no OOM abort) and probe
 *         pkg, info, and info[i].szPatchData.
 *   - H13W-7 (msi_api.cpp):
 *       * MsiRecordReadStream probes buf before advancing f.rpos (PAGE_READONLY /
 *         PAGE_NOACCESS / page-straddling buf return ERROR_INVALID_PARAMETER with f.rpos
 *         preserved; exact-fit buffer at end of page with req > remaining succeeds;
 *         EOF with PAGE_READONLY returns ERROR_SUCCESS and *len == 0).
 *   - H13W-14 (msi_package.cpp, msi_product.cpp, msi_remote.cpp) + H13W-15 (msi_package.cpp):
 *       * Functional round-trips for nothrow allocation paths (open_package, package_create,
 *         Error table lookup, MsiAdvertiseProductW) and QueryInterface AddRef-before-store.
 *   - H13W-16 (msi_rollback.cpp):
 *       * Rollback journaling (Config.Msi backup, meta-undo, reg marker, failed-install undo)
 *         completes cleanly under concurrent SuspendThread/ResumeThread (SIGUSR1 / EINTR).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE014409Bu

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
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
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static BYTE *g_guard_pair = NULL;
static BYTE *g_noaccess = NULL;
static BYTE *g_ro_page = NULL;

static UINT msi_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE view = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &view);
    if (r) return r;
    r = MsiViewExecute(view, 0);
    MsiCloseHandle(view);
    return r;
}

static void write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", path, GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    CHECK(WriteFile(h, data, len, &w, NULL) && w == len, "WriteFile(%ls) failed", path);
    CloseHandle(h);
}

/* =========================================================================
 * H13W-1 + H13W-15: ActiveScript CA probes, QI, SEH unwind UAF & leak checks
 * ========================================================================= */
static const CLSID CLSID_VBS_T = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const IID   IID_AS_T    = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const IID   IID_SITE_T  = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const IID   IID_ASP_T   = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const IID   IID_ASP_T   = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

typedef struct {
    void **lpVtbl;
    LONG refs;
} MockCom;

static MockCom g_as, g_asp, g_disp;
static void *g_as_vtbl[16];
static void *g_asp_vtbl[8];
static void *g_disp_vtbl[7];

static int g_ca_mode = 0; /* 1=probe site/session, 2=RaiseException in ParseScriptText, 3=RaiseException in disp->Invoke */
static int g_as_closed = 0;
static int g_check_mta_in_teardown = 0;
static int g_close_saw_live_session = 0;
static int g_close_saw_mta = 0;
static int g_asp_rel_saw_mta = 0;
static int g_as_rel_saw_mta = 0;
static HANDLE g_ev_in_site = NULL;
static HANDLE g_ev_main_uninit = NULL;
static IDispatch *g_saved_session = NULL;

typedef HRESULT (WINAPI *pfn_co_get_apt)(int *, int *);
static pfn_co_get_apt g_co_get_apt = NULL;

static int com_apt_is_mta(void)
{
    if (!g_co_get_apt) return 0;
    int t = -1, q = -1;
    HRESULT hr = g_co_get_apt(&t, &q);
    return hr == S_OK && t == 1 /* APTTYPE_MTA */;
}

typedef HRESULT (WINAPI *pfn_site_qi)(void *, REFIID, void **);
typedef ULONG   (WINAPI *pfn_site_rel)(void *);
typedef HRESULT (WINAPI *pfn_site_get_lcid)(void *, LCID *);
typedef HRESULT (WINAPI *pfn_site_get_item)(void *, const WCHAR *, DWORD, IUnknown **, ITypeInfo **);
typedef HRESULT (WINAPI *pfn_site_get_docver)(void *, BSTR *);

static HRESULT WINAPI h13_as_qi(void *self, REFIID iid, void **out)
{
    (void)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_AS_T)) {
        InterlockedIncrement(&g_as.refs);
        *out = &g_as;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_ASP_T)) {
        InterlockedIncrement(&g_asp.refs);
        *out = &g_asp;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h13_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockCom *)self)->refs); }
static ULONG WINAPI h13_release(void *self)
{
    ULONG rem = (ULONG)InterlockedDecrement(&((MockCom *)self)->refs);
    if (g_check_mta_in_teardown && rem == 0) {
        if (self == &g_asp) g_asp_rel_saw_mta = com_apt_is_mta();
        if (self == &g_as)  g_as_rel_saw_mta  = com_apt_is_mta();
    }
    return rem;
}

static HRESULT WINAPI h13_set_site(void *self, void *site)
{
    (void)self;
    void **vt = *(void ***)site;
    pfn_site_qi site_qi = (pfn_site_qi)vt[0];
    pfn_site_rel site_rel = (pfn_site_rel)vt[2];
    pfn_site_get_lcid site_lcid = (pfn_site_get_lcid)vt[3];
    pfn_site_get_item site_item = (pfn_site_get_item)vt[4];
    pfn_site_get_docver site_docver = (pfn_site_get_docver)vt[5];

    IUnknown *unk = NULL;
    if (g_ca_mode == 1) {
        /* Probe MsiScriptHostSite methods */
        void *tmp = NULL;
        CHECK(site_qi(site, &IID_SITE_T, (void **)g_ro_page) == E_POINTER, "HostSite::QI ro out");
        CHECK(site_qi(site, (REFIID)g_noaccess, &tmp) == E_INVALIDARG, "HostSite::QI bad iid");
        CHECK(site_qi(site, &IID_SITE_T, &tmp) == S_OK && tmp != NULL, "HostSite::QI valid");
        if (tmp) site_rel(tmp);

        LCID lcid = 0;
        CHECK(site_lcid(site, (LCID *)g_ro_page) == E_POINTER, "HostSite::GetLCID ro");
        CHECK(site_lcid(site, &lcid) == S_OK && lcid == 0x0409, "HostSite::GetLCID valid");

        CHECK(site_docver(site, (BSTR *)g_ro_page) == E_POINTER, "HostSite::GetDocVersionString ro");
        CHECK(site_item(site, (const WCHAR *)g_noaccess, 1, &unk, NULL) == E_INVALIDARG, "HostSite::GetItemInfo bad name");
        CHECK(site_item(site, L"Session", 1, (IUnknown **)g_ro_page, NULL) == E_POINTER, "HostSite::GetItemInfo ro ppunk");
        CHECK(site_item(site, L"Session", 1, &unk, (ITypeInfo **)g_ro_page) == E_POINTER, "HostSite::GetItemInfo ro ppti");

        CHECK(site_item(site, L"Session", 1, &unk, NULL) == S_OK && unk != NULL, "HostSite::GetItemInfo valid");
        if (unk) {
            IDispatch *sd = NULL;
            CHECK(IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)g_ro_page) == E_POINTER, "Session::QI ro");
            CHECK(IUnknown_QueryInterface(unk, (REFIID)g_noaccess, (void **)&sd) == E_INVALIDARG, "Session::QI bad iid");
            CHECK(IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&sd) == S_OK && sd != NULL, "Session::QI IDispatch");
            if (sd) {
                UINT ct = 99;
                CHECK(IDispatch_GetTypeInfoCount(sd, (UINT *)g_ro_page) == E_POINTER, "Session::GetTypeInfoCount ro");
                CHECK(IDispatch_GetTypeInfoCount(sd, &ct) == S_OK && ct == 0, "Session::GetTypeInfoCount valid");
                CHECK(IDispatch_GetTypeInfo(sd, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "Session::GetTypeInfo ro");

                DISPID did = -1;
                LPOLESTR nm_bad = (LPOLESTR)g_noaccess;
                LPOLESTR nm_ok = (LPOLESTR)L"Property";
                CHECK(IDispatch_GetIDsOfNames(sd, &IID_NULL, (LPOLESTR *)g_noaccess, 1, 0, &did) == E_INVALIDARG, "Session::GetIDsOfNames bad names");
                CHECK(IDispatch_GetIDsOfNames(sd, &IID_NULL, &nm_ok, 1, 0, (DISPID *)g_ro_page) == E_POINTER, "Session::GetIDsOfNames ro ids");
                CHECK(IDispatch_GetIDsOfNames(sd, &IID_NULL, &nm_bad, 1, 0, &did) == E_INVALIDARG, "Session::GetIDsOfNames bad names[0]");
                CHECK(IDispatch_GetIDsOfNames(sd, &IID_NULL, &nm_ok, 1, 0, &did) == S_OK && did == 1, "Session::GetIDsOfNames Property");

                /* Probe Invoke with bad dp, bad rgvarg, bad res, bad VT_BSTR, bad VT_VARIANT|VT_BYREF */
                VARIANT res;
                VariantInit(&res);
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)g_noaccess, &res, NULL, NULL) == E_INVALIDARG,
                      "Session::Invoke bad dp");
                DISPPARAMS dp_bad = { (VARIANT *)g_noaccess, NULL, 1, 0 };
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_bad, &res, NULL, NULL) == E_INVALIDARG,
                      "Session::Invoke bad rgvarg");

                VARIANT arg_bstr;
                VariantInit(&arg_bstr);
                V_VT(&arg_bstr) = VT_BSTR;
                V_BSTR(&arg_bstr) = (BSTR)g_noaccess;
                DISPPARAMS dp_bstr = { &arg_bstr, NULL, 1, 0 };
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_bstr, &res, NULL, NULL) == DISP_E_TYPEMISMATCH,
                      "Session::Invoke bad VT_BSTR");

                VARIANT arg_byref;
                VariantInit(&arg_byref);
                V_VT(&arg_byref) = VT_VARIANT | VT_BYREF;
                V_VARIANTREF(&arg_byref) = (VARIANT *)g_noaccess;
                DISPPARAMS dp_byref = { &arg_byref, NULL, 1, 0 };
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_byref, &res, NULL, NULL) == DISP_E_TYPEMISMATCH,
                      "Session::Invoke bad VT_VARIANT|VT_BYREF");

                VARIANT arg_ok;
                VariantInit(&arg_ok);
                V_VT(&arg_ok) = VT_BSTR;
                V_BSTR(&arg_ok) = SysAllocString(L"ProductName");
                DISPPARAMS dp_ok = { &arg_ok, NULL, 1, 0 };
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_ok, (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER,
                      "Session::Invoke ro res");
                CHECK(IDispatch_Invoke(sd, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_ok, &res, NULL, NULL) == S_OK &&
                      V_VT(&res) == VT_BSTR && V_BSTR(&res) && wcscmp(V_BSTR(&res), L"H13W9B1") == 0,
                      "Session::Invoke valid Property(ProductName)");
                VariantClear(&res);
                VariantClear(&arg_ok);
                IDispatch_Release(sd);
            }
            IUnknown_Release(unk);
        }
    } else if (g_ca_mode == 2 || g_ca_mode == 3) {
        if (site_item(site, L"Session", 1, &unk, NULL) == S_OK && unk) {
            if (!g_saved_session)
                IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&g_saved_session);
            IUnknown_Release(unk);
        }
        if (g_check_mta_in_teardown && g_ev_in_site && g_ev_main_uninit) {
            SetEvent(g_ev_in_site);
            WaitForSingleObject(g_ev_main_uninit, 5000);
        }
    }
    return S_OK;
}
static HRESULT WINAPI h13_set_state(void *self, LONG st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI h13_close(void *self)
{
    (void)self;
    g_as_closed++;
    if (g_check_mta_in_teardown) {
        g_close_saw_mta = com_apt_is_mta();
        if (g_saved_session) {
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            V_VT(&arg) = VT_BSTR;
            V_BSTR(&arg) = SysAllocString(L"ProductName");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            HRESULT hr = IDispatch_Invoke(g_saved_session, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            if (hr == S_OK && V_VT(&res) == VT_BSTR && V_BSTR(&res) && wcscmp(V_BSTR(&res), L"H13W9B1") == 0)
                g_close_saw_live_session = 1;
            VariantClear(&res);
            VariantClear(&arg);
        }
    }
    return S_OK;
}
static HRESULT WINAPI h13_add_named(void *self, const WCHAR *n, DWORD f) { (void)self; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI h13_get_disp(void *self, const WCHAR *n, IDispatch **out)
{
    (void)self; (void)n;
    InterlockedIncrement(&g_disp.refs);
    *out = (IDispatch *)&g_disp;
    return S_OK;
}
static HRESULT WINAPI h13_init_new(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI h13_parse(void *self, const WCHAR *code, const WCHAR *item, IUnknown *ctx,
                                const WCHAR *delim, DWORD_PTR cookie, ULONG line, DWORD flags,
                                VARIANT *res, EXCEPINFO *ei)
{
    (void)self; (void)code; (void)item; (void)ctx; (void)delim; (void)cookie; (void)line; (void)flags; (void)res; (void)ei;
    if (g_ca_mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h13_disp_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        h13_addref(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI h13_disp_get_ids(void *self, REFIID iid, LPOLESTR *nms, UINT c, LCID lcid, DISPID *ids)
{
    (void)self; (void)iid; (void)nms; (void)lcid;
    for (UINT i = 0; i < c; i++) ids[i] = 10;
    return S_OK;
}
static HRESULT WINAPI h13_disp_invoke(void *self, DISPID id, REFIID iid, LCID lcid, WORD flags,
                                      DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)iid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)ae;
    if (g_ca_mode == 3) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = 1; }
    return S_OK;
}

static HRESULT WINAPI h13_cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h13_cf_addref(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI h13_cf_release(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI h13_cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out)
{
    (void)i; (void)outer; (void)iid;
    g_as.lpVtbl = g_as_vtbl; g_as.refs = 1;
    g_asp.lpVtbl = g_asp_vtbl; g_asp.refs = 0;
    g_disp.lpVtbl = g_disp_vtbl; g_disp.refs = 0;
    *out = &g_as;
    return S_OK;
}
static HRESULT WINAPI h13_cf_lock(IClassFactory *i, BOOL l) { (void)i; (void)l; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { h13_cf_qi, h13_cf_addref, h13_cf_release, h13_cf_create, h13_cf_lock };
static IClassFactory g_cf = { &g_cf_vtbl };

static void build_script_msi(const WCHAR *path)
{
    MSIHANDLE db = 0;
    DeleteFileW(path);
    CHECK(MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS, "MsiOpenDatabaseW script");
    if (!db) return;
    msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14409B01-1440-4000-8000-000000000001}')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H13W9B1')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('SCRIPT_SRC', 'Sub Main()\nEnd Sub')");
    msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    msi_sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunVbs', 54, 'SCRIPT_SRC', 'Main')");
    {
        MSIHANDLE si = 0;
        if (MsiGetSummaryInformationW(db, NULL, 4, &si) == ERROR_SUCCESS && si) {
            MsiSummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{14409B01-1440-4000-8000-000000000099}");
            MsiSummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            MsiSummaryInfoPersist(si);
            MsiCloseHandle(si);
        }
    }
    CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit script");
    MsiCloseHandle(db);
}

struct do_action_ctx { MSIHANDLE hpkg; const WCHAR *action; UINT rc; };
static void call_do_action(void *a)
{
    struct do_action_ctx *c = (struct do_action_ctx *)a;
    c->rc = MsiDoActionW(c->hpkg, c->action);
}

static void test_h13w1_script_ca(void)
{
    memset(g_as_vtbl, 0, sizeof g_as_vtbl);
    g_as_vtbl[0] = (void *)h13_as_qi;
    g_as_vtbl[1] = (void *)h13_addref;
    g_as_vtbl[2] = (void *)h13_release;
    g_as_vtbl[3] = (void *)h13_set_site;
    g_as_vtbl[5] = (void *)h13_set_state;
    g_as_vtbl[7] = (void *)h13_close;
    g_as_vtbl[8] = (void *)h13_add_named;
    g_as_vtbl[10] = (void *)h13_get_disp;

    memset(g_asp_vtbl, 0, sizeof g_asp_vtbl);
    g_asp_vtbl[0] = (void *)h13_as_qi;
    g_asp_vtbl[1] = (void *)h13_addref;
    g_asp_vtbl[2] = (void *)h13_release;
    g_asp_vtbl[3] = (void *)h13_init_new;
    g_asp_vtbl[5] = (void *)h13_parse;

    memset(g_disp_vtbl, 0, sizeof g_disp_vtbl);
    g_disp_vtbl[0] = (void *)h13_disp_qi;
    g_disp_vtbl[1] = (void *)h13_addref;
    g_disp_vtbl[2] = (void *)h13_release;
    g_disp_vtbl[5] = (void *)h13_disp_get_ids;
    g_disp_vtbl[6] = (void *)h13_disp_invoke;

    WCHAR msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, msi_path);
    wcscat(msi_path, L"h13_w9b1_script.msi");
    build_script_msi(msi_path);

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_VBS_T, (IUnknown *)&g_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject: %#lx", (unsigned long)hr);
    if (hr != S_OK) { DeleteFileW(msi_path); return; }

    /* Mode 1: guest pointer probes & QI in MsiScriptHostSite / MsiScriptSession */
    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW script");
    if (hpkg) {
        g_ca_mode = 1;
        g_as_closed = 0;
        CHECK(MsiDoActionW(hpkg, L"RunVbs") == ERROR_SUCCESS, "MsiDoActionW mode 1");
        CHECK(g_as_closed == 1 && g_as.refs == 0 && g_asp.refs == 0 && g_disp.refs == 0,
              "mode 1 refs: closed=%d as=%ld asp=%ld disp=%ld",
              g_as_closed, (long)g_as.refs, (long)g_asp.refs, (long)g_disp.refs);
        MsiCloseHandle(hpkg);
    }

    /* Mode 2: SEH RaiseException out of ParseScriptText -> detach Session->p, release COM, restore ca_depth & Wow64Redir */
    typedef BOOL (WINAPI *pfn_wdis)(PVOID *);
    typedef BOOL (WINAPI *pfn_wrev)(PVOID);
    pfn_wdis fn_wdis = (pfn_wdis)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection");
    pfn_wrev fn_wrev = (pfn_wrev)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64RevertWow64FsRedirection");
    BOOL wow_avail = FALSE;
    if (fn_wdis && fn_wrev) {
        PVOID old = (PVOID)0x1234;
        if (fn_wdis(&old)) {
            wow_avail = TRUE;
            fn_wrev(old);
        }
    }

    hpkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW mode 2");
    if (hpkg) {
        g_ca_mode = 2;
        g_as_closed = 0;
        g_saved_session = NULL;
        struct seh_node sn = { 0, 0 };
        struct do_action_ctx ctx = { hpkg, L"RunVbs", 0 };
        int caught = seh_call(call_do_action, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "mode 2 SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(g_as_closed == 1 && g_as.refs == 0 && g_asp.refs == 0,
              "mode 2 COM cleanup: closed=%d as=%ld asp=%ld", g_as_closed, (long)g_as.refs, (long)g_asp.refs);

        /* Close Package now — saved Session MUST have sess->p == NULL (no UAF!) */
        MsiCloseHandle(hpkg);

        CHECK(g_saved_session != NULL, "mode 2 saved Session");
        if (g_saved_session) {
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            V_VT(&arg) = VT_BSTR;
            V_BSTR(&arg) = SysAllocString(L"ProductName");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            HRESULT ihr = IDispatch_Invoke(g_saved_session, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(ihr == (HRESULT)0x8000FFFFu /* E_UNEXPECTED */,
                  "mode 2 post-unwind Session::Invoke must return E_UNEXPECTED (got %#lx)", (unsigned long)ihr);
            VariantClear(&res);
            VariantClear(&arg);
            ULONG rem = IDispatch_Release(g_saved_session);
            CHECK(rem == 0, "mode 2 saved Session final Release=%lu (expected 0)", (unsigned long)rem);
            g_saved_session = NULL;
        }

        CHECK(MsiSetComponentStateW(0, NULL, INSTALLSTATE_LOCAL) == ERROR_INVALID_PARAMETER,
              "mode 2 ca_depth restored to 0");
        if (wow_avail) {
            PVOID old = (PVOID)0x1234;
            CHECK(fn_wdis(&old) && old == NULL,
                  "mode 2 Wow64Redir/ActionRedir restored (old=%p, expected NULL)", old);
            fn_wrev(old);
        }
    }

    /* Mode 3: SEH RaiseException out of disp->Invoke + handle-leak check over 16 unwinds */
    hpkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW mode 3");
    if (hpkg) {
        MSIHANDLE probe_before = MsiCreateRecord(1);
        MsiCloseHandle(probe_before);
        for (int iter = 0; iter < 16; iter++) {
            g_ca_mode = 3;
            g_as_closed = 0;
            g_saved_session = NULL;
            struct seh_node sn = { 0, 0 };
            struct do_action_ctx ctx = { hpkg, L"RunVbs", 0 };
            int caught = seh_call(call_do_action, &ctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "mode 3[%d] SEH caught", iter);
            CHECK(g_as_closed == 1 && g_as.refs == 0 && g_asp.refs == 0 && g_disp.refs == 0,
                  "mode 3[%d] COM cleanup: closed=%d as=%ld asp=%ld disp=%ld",
                  iter, g_as_closed, (long)g_as.refs, (long)g_asp.refs, (long)g_disp.refs);
            if (g_saved_session) {
                ULONG rem = IDispatch_Release(g_saved_session);
                CHECK(rem == 0, "mode 3[%d] Session final Release=%lu", iter, (unsigned long)rem);
                g_saved_session = NULL;
            }
        }
        MSIHANDLE probe_after = MsiCreateRecord(1);
        MsiCloseHandle(probe_after);
        CHECK(probe_after <= probe_before + 4,
              "mode 3 handle leak check: before=%lu after=%lu", (unsigned long)probe_before, (unsigned long)probe_after);
        MsiCloseHandle(hpkg);
    }

    CoRevokeClassObject(cookie);
    DeleteFileW(msi_path);
}

struct no_coinit_arg { const WCHAR *msi_path; };
static DWORD WINAPI no_coinit_unwind_thread(LPVOID param)
{
    struct no_coinit_arg *a = (struct no_coinit_arg *)param;
    /* Worker never calls CoInitializeEx; main holds MTA only until SetScriptSite so CoCreateInstance finds CLSID_VBS_T,
     * then main calls CoUninitialize so run_script_ca's own tt_com_mta_usage(1) is the sole MTA hold during unwind! */
    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(a->msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "no-CoInit MsiOpenPackageW");
    if (hpkg) {
        g_ca_mode = 2;
        g_as_closed = 0;
        g_saved_session = NULL;
        g_check_mta_in_teardown = 1;
        g_close_saw_live_session = g_close_saw_mta = g_asp_rel_saw_mta = g_as_rel_saw_mta = 0;

        struct seh_node sn = { 0, 0 };
        struct do_action_ctx ctx = { hpkg, L"RunVbs", 0 };
        int caught = seh_call(call_do_action, &ctx, &sn);
        g_check_mta_in_teardown = 0;

        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "no-CoInit SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(g_as_closed == 1 && g_as.refs == 0 && g_asp.refs == 0,
              "no-CoInit COM refs: closed=%d as=%ld asp=%ld", g_as_closed, (long)g_as.refs, (long)g_asp.refs);
        CHECK(g_close_saw_live_session == 1,
              "R1-F1: as->Close() must run BEFORE sess->p detach (saw_live=%d)", g_close_saw_live_session);
        CHECK(g_close_saw_mta == 1 && g_asp_rel_saw_mta == 1 && g_as_rel_saw_mta == 1,
              "R1-F1: COM MTA must stay alive through Close/asp->Release/as->Release (close=%d asp=%d as=%d)",
              g_close_saw_mta, g_asp_rel_saw_mta, g_as_rel_saw_mta);

        int t = -1, q = -1;
        HRESULT post_hr = g_co_get_apt ? g_co_get_apt(&t, &q) : E_FAIL;
        CHECK(post_hr == (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */,
              "R1-F1: post-unwind COM MTA must be released (CoGetApartmentType=%#lx)", (unsigned long)post_hr);

        MsiCloseHandle(hpkg);
        if (g_saved_session) {
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            V_VT(&arg) = VT_BSTR;
            V_BSTR(&arg) = SysAllocString(L"ProductName");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            CHECK(IDispatch_Invoke(g_saved_session, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == (HRESULT)0x8000FFFFu,
                  "R1-F1: post-unwind Session::Invoke returns E_UNEXPECTED");
            VariantClear(&res);
            VariantClear(&arg);
            CHECK(IDispatch_Release(g_saved_session) == 0, "R1-F1: saved Session Release == 0");
            g_saved_session = NULL;
        }
    }
    return 0;
}

static void test_h13w1_no_coinit_mta_order(void)
{
    g_co_get_apt = (pfn_co_get_apt)GetProcAddress(GetModuleHandleA("ole32.dll"), "CoGetApartmentType");
    CHECK(g_co_get_apt != NULL, "GetProcAddress(CoGetApartmentType)");
    if (!g_co_get_apt) return;

    WCHAR msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, msi_path);
    wcscat(msi_path, L"h13_w9b1_mta_order.msi");
    build_script_msi(msi_path);

    g_ev_in_site = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_main_uninit = CreateEventW(NULL, TRUE, FALSE, NULL);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_VBS_T, (IUnknown *)&g_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "no-CoInit CoRegisterClassObject: %#lx", (unsigned long)hr);
    if (hr == S_OK) {
        struct no_coinit_arg arg = { msi_path };
        HANDLE th = CreateThread(NULL, 0, no_coinit_unwind_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread no_coinit_unwind_thread");
        if (th) {
            /* Wait until worker is inside SetScriptSite, then drop main's MTA ref so run_script_ca owns the sole MTA ref */
            CHECK(WaitForSingleObject(g_ev_in_site, 5000) == WAIT_OBJECT_0, "R1-F1: wait ev_in_site");
            CoRevokeClassObject(cookie);
            CoUninitialize();
            SetEvent(g_ev_main_uninit);
            WaitForSingleObject(th, 10000);
            CloseHandle(th);
        } else {
            CoRevokeClassObject(cookie);
            CoUninitialize();
        }
    } else {
        CoUninitialize();
    }
    CloseHandle(g_ev_in_site); g_ev_in_site = NULL;
    CloseHandle(g_ev_main_uninit); g_ev_main_uninit = NULL;
    DeleteFileW(msi_path);
}

/* =========================================================================
 * H13W-2: send_ui_raw shift UB, AppCall/UnwindUndo, act_selfreg SEH guard
 * ========================================================================= */
static LONG g_ui_rec_hits = 0;
static LONG g_ui_w_hits = 0;
static LONG g_ui_a_hits = 0;
static int  g_ui_mode = 0; /* 0=count, 1=recoverable AV inside callback, 2=unwind out of callback */

static void trigger_null_write(void *a)
{
    (void)a;
    *(volatile DWORD *)g_noaccess = 0x12345678u;
}

static int WINAPI ui_rec_cb(LPVOID ctx, UINT type, MSIHANDLE hrec)
{
    (void)ctx; (void)type; (void)hrec;
    InterlockedIncrement(&g_ui_rec_hits);
    if (g_ui_mode == 1) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(trigger_null_write, NULL, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "ui_rec_cb recoverable AV");
    } else if (g_ui_mode == 2) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return 0;
}
static int WINAPI ui_w_cb(LPVOID ctx, UINT type, LPCWSTR msg)
{
    (void)ctx; (void)type; (void)msg;
    InterlockedIncrement(&g_ui_w_hits);
    if (g_ui_mode == 1) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(trigger_null_write, NULL, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "ui_w_cb recoverable AV");
    }
    return 0;
}
static int WINAPI ui_a_cb(LPVOID ctx, UINT type, LPCSTR msg)
{
    (void)ctx; (void)type; (void)msg;
    InterlockedIncrement(&g_ui_a_hits);
    if (g_ui_mode == 1) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(trigger_null_write, NULL, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "ui_a_cb recoverable AV");
    }
    return 0;
}

struct proc_msg_ctx { MSIHANDLE hpkg; INSTALLMESSAGE msg; MSIHANDLE hrec; int rc; };
static void call_proc_msg(void *a)
{
    struct proc_msg_ctx *c = (struct proc_msg_ctx *)a;
    c->rc = MsiProcessMessage(c->hpkg, c->msg, c->hrec);
}

/* Build a minimal 1024-byte PE DLL exporting DllRegisterServer that faults (write to NULL) */
static void write_faulting_selfreg_dll(const WCHAR *path)
{
    BYTE img[0x400];
    memset(img, 0, sizeof img);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.AddressOfEntryPoint = 0;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1040;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x80;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x200;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    /* RVA 0x1000 (file 0x200): xor eax, eax; mov dword ptr [rax/eax], 0; ret */
    static const BYTE code[] = { 0x31, 0xC0, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC3 };
    memcpy(img + 0x200, code, sizeof code);

    /* RVA 0x1040 (file 0x240): IMAGE_EXPORT_DIRECTORY */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(img + 0x240);
    ed->Name = 0x1078;
    ed->Base = 1;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 1;
    ed->AddressOfFunctions = 0x1068;
    ed->AddressOfNames = 0x106C;
    ed->AddressOfNameOrdinals = 0x1070;

    DWORD fn_rva = 0x1000;
    DWORD nm_rva = 0x1088;
    WORD  ord    = 0;
    memcpy(img + 0x268, &fn_rva, 4);
    memcpy(img + 0x26C, &nm_rva, 4);
    memcpy(img + 0x270, &ord, 2);
    memcpy(img + 0x278, "selfreg_av.dll", 15);
    memcpy(img + 0x288, "DllRegisterServer", 18);

    write_file_bytes(path, img, sizeof img);
}

static void build_selfreg_msi(const WCHAR *msi_path)
{
    MSIHANDLE db = 0;
    DeleteFileW(msi_path);
    CHECK(MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS, "MsiOpenDatabaseW selfreg");
    if (!db) return;
    msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    msi_sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    msi_sql(db, "CREATE TABLE `SelfReg` (`File_` CHAR(72) NOT NULL, `Cost` SHORT PRIMARY KEY `File_`)");
    msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14409B02-1440-4000-8000-000000000002}')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H13W2 SelfReg')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SRDIR', 'TARGETDIR', 'h13_selfreg')");
    msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'SRDIR', 0)");
    msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('CompSR', '{14409B02-1440-4000-8000-000000000022}', 'SRDIR', 0, '', 'FileSR')");
    msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CompSR')");
    msi_sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('FileSR', 'CompSR', 'selfreg_av.dll', 1024, '', '', 0, 1)");
    msi_sql(db, "INSERT INTO `SelfReg` (`File_`, `Cost`) VALUES ('FileSR', 0)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 100)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 200)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 300)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 400)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 500)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('SelfRegModules', '', 600)");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 700)");

    CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit selfreg");
    MsiCloseHandle(db);
}

static void test_h13w2_ui_and_selfreg(void)
{
    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(L"", &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW empty for UI");
    MSIHANDLE hrec = MsiCreateRecord(1);
    MsiRecordSetStringW(hrec, 0, L"H13W2 message");

    /* 1. Signed shift UB: 0x80000000 and 0x20000000 must NOT fire INSTALLLOGMODE_FATALEXIT (bit 0) */
    g_ui_mode = 0;
    g_ui_rec_hits = g_ui_w_hits = 0;
    MsiSetExternalUIRecord(ui_rec_cb, INSTALLLOGMODE_FATALEXIT, NULL, NULL);
    MsiSetExternalUIW(ui_w_cb, INSTALLLOGMODE_FATALEXIT, NULL);
    MsiProcessMessage(hpkg, (INSTALLMESSAGE)0x80000000u, hrec);
    MsiProcessMessage(hpkg, (INSTALLMESSAGE)0x20000000u, hrec);
    CHECK(g_ui_rec_hits == 0 && g_ui_w_hits == 0,
          "H13W-2: out-of-range message types fired FATALEXIT (rec=%ld w=%ld)", (long)g_ui_rec_hits, (long)g_ui_w_hits);

    /* Genuine INSTALLMESSAGE_FATALEXIT (0) still fires */
    MsiProcessMessage(hpkg, INSTALLMESSAGE_FATALEXIT, hrec);
    CHECK(g_ui_rec_hits == 1 && g_ui_w_hits == 1,
          "H13W-2: genuine FATALEXIT must fire (rec=%ld w=%ld)", (long)g_ui_rec_hits, (long)g_ui_w_hits);

    /* 2. AppCall inside send_ui_raw (record, W, A handlers) */
    g_ui_mode = 1;
    g_ui_rec_hits = g_ui_w_hits = g_ui_a_hits = 0;
    MsiSetExternalUIRecord(ui_rec_cb, INSTALLLOGMODE_INFO, NULL, NULL);
    MsiSetExternalUIW(ui_w_cb, INSTALLLOGMODE_INFO, NULL);
    MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hrec);
    CHECK(g_ui_rec_hits == 1 && g_ui_w_hits == 1, "H13W-2: AppCall W/Rec callbacks ran");

    MsiSetExternalUIRecord(NULL, 0, NULL, NULL);
    MsiSetExternalUIA(ui_a_cb, INSTALLLOGMODE_INFO, NULL);
    MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hrec);
    CHECK(g_ui_a_hits == 1, "H13W-2: AppCall A callback ran");
    MsiSetExternalUIA(NULL, 0, NULL);

    /* 3. Unwind out of MsiSetExternalUIRecord must close hr (no handle leak over 16 unwinds) */
    g_ui_mode = 2;
    MsiSetExternalUIRecord(ui_rec_cb, INSTALLLOGMODE_INFO, NULL, NULL);
    MSIHANDLE probe_before = MsiCreateRecord(1);
    MsiCloseHandle(probe_before);
    for (int i = 0; i < 16; i++) {
        struct seh_node sn = { 0, 0 };
        struct proc_msg_ctx ctx = { hpkg, INSTALLMESSAGE_INFO, hrec, 0 };
        int caught = seh_call(call_proc_msg, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13W-2: UI rec unwind[%d] caught", i);
    }
    MSIHANDLE probe_after = MsiCreateRecord(1);
    MsiCloseHandle(probe_after);
    CHECK(probe_after <= probe_before + 4,
          "H13W-2: send_ui_raw hr handle leak (before=%lu after=%lu)", (unsigned long)probe_before, (unsigned long)probe_after);
    MsiSetExternalUIRecord(NULL, 0, NULL, NULL);

    MsiCloseHandle(hrec);
    MsiCloseHandle(hpkg);

    /* 4. act_selfreg: SelfReg DLL whose DllRegisterServer raises AV must not crash and must be unloaded */
    CreateDirectoryW(L"C:\\h13_selfreg", NULL);
    const WCHAR *dll_path = L"C:\\h13_selfreg\\selfreg_av.dll";
    write_faulting_selfreg_dll(dll_path);

    WCHAR msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, msi_path);
    wcscat(msi_path, L"h13_w9b1_selfreg.msi");
    build_selfreg_msi(msi_path);

    UINT sr = MsiInstallProductW(msi_path, L"TARGETDIR=C:\\");
    CHECK(sr == ERROR_SUCCESS, "H13W-2: SelfReg AV installer returned %u (expected 0)", sr);
    CHECK(GetModuleHandleW(dll_path) == NULL && GetModuleHandleW(L"selfreg_av.dll") == NULL,
          "H13W-2: SelfReg DLL must be unloaded via FreeLibrary after AV");

    DeleteFileW(msi_path);
    DeleteFileW(dll_path);
    RemoveDirectoryW(L"C:\\h13_selfreg");
}

/* =========================================================================
 * H13W-6: MsiDetermineApplicablePatchesW/A bounds + pointer probes
 * ========================================================================= */
static void test_h13w6_applicable_patches(void)
{
    MSIPATCHSEQUENCEINFOW pw;
    memset(&pw, 0, sizeof pw);
    pw.szPatchData = L"C:\\no_such_patch.msp";
    pw.ePatchDataType = MSIPATCH_DATATYPE_PATCHFILE;

    MSIPATCHSEQUENCEINFOA pa;
    memset(&pa, 0, sizeof pa);
    pa.szPatchData = "C:\\no_such_patch.msp";
    pa.ePatchDataType = MSIPATCH_DATATYPE_PATCHFILE;

    /* Uncapped n (OOM abort on golden) */
    CHECK(MsiDetermineApplicablePatchesW(L"C:\\no_such_pkg.msi", 0x40000000u, &pw) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW huge n");
    CHECK(MsiDetermineApplicablePatchesA("C:\\no_such_pkg.msi", 0x40000000u, &pa) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA huge n");
    CHECK(MsiDetermineApplicablePatchesW(L"C:\\no_such_pkg.msi", 65537u, &pw) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW n=65537");
    CHECK(MsiDetermineApplicablePatchesA("C:\\no_such_pkg.msi", 65537u, &pa) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA n=65537");

    /* Unprobed pkg / info / info[0].szPatchData */
    CHECK(MsiDetermineApplicablePatchesW((LPCWSTR)g_noaccess, 1, &pw) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW bad pkg");
    CHECK(MsiDetermineApplicablePatchesA((LPCSTR)g_noaccess, 1, &pa) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA bad pkg");
    CHECK(MsiDetermineApplicablePatchesW(L"C:\\no_such_pkg.msi", 1, (PMSIPATCHSEQUENCEINFOW)g_noaccess) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW bad info");
    CHECK(MsiDetermineApplicablePatchesA("C:\\no_such_pkg.msi", 1, (PMSIPATCHSEQUENCEINFOA)g_noaccess) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA bad info");
    CHECK(MsiDetermineApplicablePatchesW(L"C:\\no_such_pkg.msi", 1, (PMSIPATCHSEQUENCEINFOW)g_ro_page) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW ro info");
    CHECK(MsiDetermineApplicablePatchesA("C:\\no_such_pkg.msi", 1, (PMSIPATCHSEQUENCEINFOA)g_ro_page) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA ro info");

    pw.szPatchData = (LPCWSTR)g_noaccess;
    pa.szPatchData = (LPCSTR)g_noaccess;
    CHECK(MsiDetermineApplicablePatchesW(L"C:\\no_such_pkg.msi", 1, &pw) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesW bad szPatchData");
    CHECK(MsiDetermineApplicablePatchesA("C:\\no_such_pkg.msi", 1, &pa) == ERROR_INVALID_PARAMETER,
          "H13W-6: ApplicablePatchesA bad szPatchData");
}

/* =========================================================================
 * H13W-7: MsiRecordReadStream buf probe + f.rpos preservation
 * ========================================================================= */
static void touch_guard_byte(void *p)
{
    volatile BYTE b = *(volatile BYTE *)p;
    (void)b;
}

static void test_h13w7_record_read_stream(void)
{
    WCHAR tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_file);
    wcscat(tmp_file, L"h13_w9b1_stream.bin");
    const char payload[32] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    write_file_bytes(tmp_file, payload, 32);

    MSIHANDLE rec = MsiCreateRecord(2);
    CHECK(MsiRecordSetStreamW(rec, 1, tmp_file) == ERROR_SUCCESS, "H13W-7: SetStreamW");
    MsiRecordSetInteger(rec, 2, 42);

    /* Read-only, unmapped, and page-straddling buf must fail without advancing f.rpos */
    DWORD len = 16;
    CHECK(MsiRecordReadStream(rec, 1, (char *)g_ro_page, &len) == ERROR_INVALID_PARAMETER,
          "H13W-7: ReadStream PAGE_READONLY");
    len = 16;
    CHECK(MsiRecordReadStream(rec, 1, (char *)g_noaccess, &len) == ERROR_INVALID_PARAMETER,
          "H13W-7: ReadStream PAGE_NOACCESS");
    len = 16;
    CHECK(MsiRecordReadStream(rec, 1, (char *)(g_noaccess - 8), &len) == ERROR_INVALID_PARAMETER,
          "H13W-7: ReadStream straddling page");

    /* Non-stream field still returns ERROR_INVALID_DATATYPE (1804) */
    len = 16;
    CHECK(MsiRecordReadStream(rec, 2, (char *)g_ro_page, &len) == 1804u,
          "H13W-7: ReadStream non-stream field precedence");

    /* Exact-fit 32-byte writable slice right before PAGE_NOACCESS with req = 4096 must succeed at offset 0! */
    char *exact_buf = (char *)(g_noaccess - 32);
    memset(exact_buf, 0, 32);
    len = 4096;
    CHECK(MsiRecordReadStream(rec, 1, exact_buf, &len) == ERROR_SUCCESS && len == 32 &&
          memcmp(exact_buf, payload, 32) == 0,
          "H13W-7: ReadStream exact-fit at offset 0 (len=%lu)", (unsigned long)len);

    /* At EOF (0 bytes remaining), PAGE_READONLY buf must succeed with len == 0 */
    len = 16;
    CHECK(MsiRecordReadStream(rec, 1, (char *)g_ro_page, &len) == ERROR_SUCCESS && len == 0,
          "H13W-7: ReadStream at EOF with ro buf (len=%lu)", (unsigned long)len);

    /* R1-F2: PAGE_GUARD adjacent to 32-byte buffer must NOT be stripped when req=4096 */
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gp != NULL, "R1-F2: VirtualAlloc guard pair");
    if (gp) {
        DWORD oldp = 0;
        BYTE *gpage = gp + 4096;
        /* Reset stream cursor to 0 */
        CHECK(MsiRecordSetStreamW(rec, 1, NULL) == ERROR_SUCCESS, "R1-F2: reset stream cursor");
        CHECK(VirtualProtect(gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "R1-F2: arm PAGE_GUARD (data)");
        len = 4096;
        CHECK(MsiRecordReadStream(rec, 1, (char *)(gpage - 32), &len) == ERROR_SUCCESS && len == 32 &&
              memcmp(gpage - 32, payload, 32) == 0,
              "R1-F2: ReadStream 32B before PAGE_GUARD with req=4096 (len=%lu)", (unsigned long)len);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(touch_guard_byte, gpage, &sn);
        CHECK(caught == 1 && sn.code == STATUS_GUARD_PAGE_VIOLATION,
              "R1-F2: PAGE_GUARD must survive ReadStream past stream end (caught=%d code=%#lx)",
              caught, (unsigned long)sn.code);

        /* Re-arm PAGE_GUARD and test EOF (0 bytes remaining) with req=4096 */
        CHECK(VirtualProtect(gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "R1-F2: arm PAGE_GUARD (EOF)");
        len = 4096;
        CHECK(MsiRecordReadStream(rec, 1, (char *)(gpage - 32), &len) == ERROR_SUCCESS && len == 0,
              "R1-F2: ReadStream EOF before PAGE_GUARD (len=%lu)", (unsigned long)len);
        sn.asked = 0; sn.code = 0;
        caught = seh_call(touch_guard_byte, gpage, &sn);
        CHECK(caught == 1 && sn.code == STATUS_GUARD_PAGE_VIOLATION,
              "R1-F2: PAGE_GUARD must survive ReadStream EOF (caught=%d code=%#lx)",
              caught, (unsigned long)sn.code);

        /* Re-arm PAGE_GUARD and test non-stream field with req=4096 */
        CHECK(VirtualProtect(gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "R1-F2: arm PAGE_GUARD (non-stream)");
        len = 4096;
        CHECK(MsiRecordReadStream(rec, 2, (char *)(gpage - 32), &len) == 1804u,
              "R1-F2: ReadStream non-stream before PAGE_GUARD");
        sn.asked = 0; sn.code = 0;
        caught = seh_call(touch_guard_byte, gpage, &sn);
        CHECK(caught == 1 && sn.code == STATUS_GUARD_PAGE_VIOLATION,
              "R1-F2: PAGE_GUARD must survive non-stream ReadStream (caught=%d code=%#lx)",
              caught, (unsigned long)sn.code);

        VirtualFree(gp, 0, MEM_RELEASE);
    }

    MsiCloseHandle(rec);
    DeleteFileW(tmp_file);
}

/* =========================================================================
 * H13W-14 (nothrow paths) + H13W-16 (msi_rollback EINTR resilience)
 * ========================================================================= */
static volatile LONG g_eintr_stop = 0;
static DWORD WINAPI eintr_hammer_thread(LPVOID arg)
{
    HANDLE target = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_eintr_stop, 0, 0)) {
        if (SuspendThread(target) != (DWORD)-1)
            ResumeThread(target);
        Sleep(1);
    }
    return 0;
}

static void test_h13w14_h13w16_nothrow_and_rollback(void)
{
    /* Exercise H13W-14 paths: open_package(""), Error table lookup, MsiAdvertiseProductW */
    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH], adv_path[MAX_PATH], rb_msi[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%lsh13_w9b1_adv.msi", tmp_dir);
    swprintf(adv_path, MAX_PATH, L"%lsh13_w9b1_adv.aas", tmp_dir);
    swprintf(rb_msi,   MAX_PATH, L"%lsh13_w9b1_rb.msi",  tmp_dir);

    MSIHANDLE db = 0;
    DeleteFileW(msi_path);
    DeleteFileW(adv_path);
    CHECK(MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS && db, "H13W-14: create adv msi");
    if (db) {
        msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
        msi_sql(db, "CREATE TABLE `Error` (`Error` SHORT NOT NULL, `Message` CHAR(255) PRIMARY KEY `Error`)");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14409B14-1440-4000-8000-000000000014}')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H13W14 Adv')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        msi_sql(db, "INSERT INTO `Error` (`Error`, `Message`) VALUES (25001, 'CustomError [1]')");
        {
            MSIHANDLE si = 0;
            if (MsiGetSummaryInformationW(db, NULL, 4, &si) == ERROR_SUCCESS && si) {
                MsiSummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{14409B14-1440-4000-8000-000000000099}");
                MsiSummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
                MsiSummaryInfoPersist(si);
                MsiCloseHandle(si);
            }
        }
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "H13W-14: commit adv msi");
        MsiCloseHandle(db);
    }
    CHECK(MsiAdvertiseProductW(msi_path, adv_path, NULL, 1033) == ERROR_SUCCESS, "H13W-14: MsiAdvertiseProductW");
    CHECK(GetFileAttributesW(adv_path) != INVALID_FILE_ATTRIBUTES, "H13W-14: adv script created");

    /* Exercise lookup_msi_string (Error table via MsiLoadStringW) */
    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "H13W-14: MsiOpenPackageW");
    if (hpkg) {
        typedef WORD (WINAPI *pfn_load_str_w)(MSIHANDLE, UINT, LPWSTR, int, WORD);
        pfn_load_str_w fn_ls = (pfn_load_str_w)GetProcAddress(GetModuleHandleA("msi.dll"), "MsiLoadStringW");
        CHECK(fn_ls != NULL, "H13W-14: GetProcAddress(MsiLoadStringW)");
        if (fn_ls) {
            WCHAR fbuf[128] = { 0 };
            WORD lang = fn_ls(hpkg, 25001, fbuf, 128, 1033);
            CHECK(lang == 1033 && wcsstr(fbuf, L"CustomError") != NULL,
                  "H13W-14: MsiLoadStringW Error table (lang=%u buf=%ls)", (unsigned)lang, fbuf);
        }
        MsiCloseHandle(hpkg);
    }
    DeleteFileW(adv_path);
    DeleteFileW(msi_path);

    /* H13W-16: MSI rollback journaling under SIGUSR1/EINTR delivery (SuspendThread/ResumeThread hammer) */
    CreateDirectoryW(L"C:\\h13_rb", NULL);
    const WCHAR *keep_file = L"C:\\h13_rb\\keep.txt";
    write_file_bytes(keep_file, "ORIG_DATA", 9);

    HKEY hk = NULL;
    const WCHAR *reg_sub = L"Software\\TitaniaH13W16Test";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, reg_sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *ov = L"OLD_VAL";
        RegSetValueExW(hk, L"K1", 0, REG_SZ, (const BYTE *)ov, (DWORD)((wcslen(ov) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    DeleteFileW(rb_msi);
    db = 0;
    CHECK(MsiOpenDatabaseW(rb_msi, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS && db, "H13W-16: create rb msi");
    if (db) {
        msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
        msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
        msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
        msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
        msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
        msi_sql(db, "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` LONGCHAR, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)");
        msi_sql(db, "CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255), `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)");
        msi_sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
        msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14409B16-1440-4000-8000-000000000016}')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H13W16 Rollback')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('RBDIR', 'TARGETDIR', 'h13_rb')");
        msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'RBDIR', 0)");
        msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('CompRB', '{14409B16-1440-4000-8000-000000000026}', 'RBDIR', 4, '', 'Reg1')");
        msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CompRB')");
        msi_sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('Reg1', 1, 'Software\\TitaniaH13W16Test', 'K1', 'NEW_VAL', 'CompRB')");
        msi_sql(db, "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('Rm1', 'CompRB', 'keep.txt', 'RBDIR', 1)");
        /* Type 19 = error custom action -> forces full rollback! */
        msi_sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('FailNow', 19, '', 'Forced rollback')");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 100)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 200)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 300)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 500)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RemoveFiles', '', 550)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('WriteRegistryValues', '', 560)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FailNow', '', 600)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 700)");
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "H13W-16: commit rb msi");
        MsiCloseHandle(db);
    }

    HANDLE self_th = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_th, 0, FALSE, DUPLICATE_SAME_ACCESS);
    InterlockedExchange(&g_eintr_stop, 0);
    HANDLE hammer = self_th ? CreateThread(NULL, 0, eintr_hammer_thread, self_th, 0, NULL) : NULL;

    UINT rr = MsiInstallProductW(rb_msi, L"TARGETDIR=C:\\");
    InterlockedExchange(&g_eintr_stop, 1);
    if (hammer) { WaitForSingleObject(hammer, 5000); CloseHandle(hammer); }
    if (self_th) CloseHandle(self_th);

    CHECK(rr == ERROR_INSTALL_FAILURE, "H13W-16: forced rollback returned %u (expected 1603)", rr);

    /* Verify keep.txt and HKCU\Software\TitaniaH13W16Test\K1 were restored */
    HANDLE fh = CreateFileW(keep_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "H13W-16: keep.txt restored");
    if (fh != INVALID_HANDLE_VALUE) {
        char buf[32] = { 0 };
        DWORD nr = 0;
        CHECK(ReadFile(fh, buf, sizeof buf - 1, &nr, NULL) && nr == 9 && memcmp(buf, "ORIG_DATA", 9) == 0,
              "H13W-16: keep.txt contents restored (%s)", buf);
        CloseHandle(fh);
    }
    if (RegOpenKeyExW(HKEY_CURRENT_USER, reg_sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        WCHAR vbuf[32] = { 0 };
        DWORD vsz = sizeof vbuf, vty = 0;
        CHECK(RegQueryValueExW(hk, L"K1", NULL, &vty, (BYTE *)vbuf, &vsz) == ERROR_SUCCESS &&
              wcscmp(vbuf, L"OLD_VAL") == 0,
              "H13W-16: registry value restored (%ls)", vbuf);
        RegCloseKey(hk);
    } else {
        CHECK(0, "H13W-16: registry key disappeared");
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, reg_sub);
    DeleteFileW(rb_msi);
    DeleteFileW(keep_file);
    RemoveDirectoryW(L"C:\\h13_rb");
}

int main(int argc, char **argv)
{
    DWORD old = 0;
    g_guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_ro_page    = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_guard_pair || !g_ro_page) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    g_noaccess = g_guard_pair + 4096;
    VirtualProtect(g_noaccess, 4096, PAGE_NOACCESS, &old);
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || !strcmp(only, "h13w1"))  test_h13w1_script_ca();
    if (!only || !strcmp(only, "h13w2"))  test_h13w2_ui_and_selfreg();
    if (!only || !strcmp(only, "h13w6"))  test_h13w6_applicable_patches();
    if (!only || !strcmp(only, "h13w7"))  test_h13w7_record_read_stream();
    if (!only || !strcmp(only, "h13w14")) test_h13w14_h13w16_nothrow_and_rollback();

    CoUninitialize();
    if (!only || !strcmp(only, "h13w1"))  test_h13w1_no_coinit_mta_order();
    VirtualFree(g_guard_pair, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W9B1_MSI_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W9B1_MSI_P0_1440 OK\n");
    return 0;
}
