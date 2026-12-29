/*
 * Dual-arch regression test for Bug Hunt 36 P1/P2 Batch (w1440-h36-p1-av04-u03):
 *   1. src/cli_wscript_exe.cpp (H36-UNIFY-03): probed GetTypeInfoCount / GetTypeInfo /
 *      GetIDsOfNames on WshHostObj, WshArguments, WshTextStream (NULL, unmapped, overflow cNames, cNames>1).
 *   2. src/hlink.cpp (H36-AV-04): SEH unwind safety across AppCalls in SetMonikerReference,
 *      Navigate (loc + file-moniker dn), GetFriendlyName, BrowseContext::Revoke/UpdateHlink/Close.
 *   3. src/mshtml_script.cpp (H36-AV-04 + H36-UNIFY-06): SEH unwind in ScriptHostImpl::get_script_dispid
 *      when IDispatchEx::GetMemberName throws (no stack canonical/BSTR/COM leak) + uncapped member name (>512).
 *   4. src/util/sent_text.h (H36-PERF-16): multi-thread ItemText TLS cache + thread-exit cleanup
 *      via ComboBox/ListBox ANSI/Unicode text queries.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dispex.h>
#include <activscp.h>
#include <mshtml.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const CLSID CLSID_H36WshProbe_ = { 0x71b3c436, 0x5d1e, 0x4b99, { 0x91, 0x36, 0x48, 0x71, 0x14, 0x40, 0x36, 0x01 } };
static const CLSID CLSID_H36Script_   = { 0x71b3c436, 0x5d1e, 0x4b99, { 0x91, 0x36, 0x48, 0x71, 0x14, 0x40, 0x36, 0x02 } };
static const CLSID CLSID_HTMLDoc_     = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const GUID  IID_IHlink_        = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID  IID_IHlinkBC_      = { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
typedef IActiveScriptParse64Vtbl H36ActiveScriptParseVtbl;
#else
static const GUID IID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
typedef IActiveScriptParse32Vtbl H36ActiveScriptParseVtbl;
#endif

/* =========================================================================
 * 1. H36-UNIFY-03: cscript.exe in-process IDispatch probe (zero IAT imports)
 * ========================================================================= */
static int h36_guid_eq(const GUID *a, const GUID *b)
{
    const DWORD *pa = (const DWORD *)a, *pb = (const DWORD *)b;
    return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2] && pa[3] == pb[3];
}
static int h36_wcs_ieq(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        WCHAR ca = (*a >= 'A' && *a <= 'Z') ? (WCHAR)(*a + 32) : *a;
        WCHAR cb = (*b >= 'A' && *b <= 'Z') ? (WCHAR)(*b + 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}

static int probe_one_disp(IDispatch *d, const WCHAR *valid_name, DISPID expected_id)
{
    static const GUID kNull = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    int fail = 0;
    UINT cnt = 77;
    if (d->lpVtbl->GetTypeInfoCount(d, NULL) != E_POINTER) fail |= 1;
    if (d->lpVtbl->GetTypeInfoCount(d, (UINT *)(uintptr_t)0x1000) != E_POINTER) fail |= 2;
    if (d->lpVtbl->GetTypeInfoCount(d, &cnt) != S_OK || cnt != 0) fail |= 4;

    ITypeInfo *ti = (ITypeInfo *)(uintptr_t)0xdead;
    if (d->lpVtbl->GetTypeInfo(d, 0, 0, NULL) != E_NOTIMPL) fail |= 8;
    if (d->lpVtbl->GetTypeInfo(d, 0, 0, (ITypeInfo **)(uintptr_t)0x1000) != E_POINTER) fail |= 16;
    if (d->lpVtbl->GetTypeInfo(d, 0, 0, &ti) != E_NOTIMPL || ti != NULL) fail |= 32;

    LPOLESTR good_nm = (LPOLESTR)valid_name;
    LPOLESTR bad_nm  = (LPOLESTR)(uintptr_t)0x1000;
    LPOLESTR two_nm[2] = { (LPOLESTR)valid_name, (LPOLESTR)L"extraParam" };
    DISPID ids[2] = { 99, 99 };

    if (d->lpVtbl->GetIDsOfNames(d, &kNull, (LPOLESTR *)(uintptr_t)0x1000, 1, 0, ids) != E_POINTER) fail |= 64;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, &good_nm, 1, 0, (DISPID *)(uintptr_t)0x1000) != E_POINTER) fail |= 128;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, &bad_nm, 1, 0, ids) != E_POINTER) fail |= 256;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, &good_nm, 0x40000000u, 0, ids) != E_POINTER) fail |= 512;

    ids[0] = 99; ids[1] = 99;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, two_nm, 2, 0, ids) != DISP_E_UNKNOWNNAME ||
        ids[0] != expected_id || ids[1] != DISPID_UNKNOWN)
        fail |= 1024;

    ids[0] = 99;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, &good_nm, 1, 0, ids) != S_OK || ids[0] != expected_id)
        fail |= 2048;

    return fail;
}

typedef struct { const IDispatchVtbl *lpVtbl; LONG ref; } WshProbeObj;
static HRESULT WINAPI wp_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    static const GUID kUnk  = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kDisp = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (!ppv) return E_POINTER;
    if (h36_guid_eq(riid, &kUnk) || h36_guid_eq(riid, &kDisp)) {
        *ppv = iface; iface->lpVtbl->AddRef(iface); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wp_addref(IDispatch *iface) { return (ULONG)__sync_add_and_fetch(&((WshProbeObj *)iface)->ref, 1); }
static ULONG WINAPI wp_release(IDispatch *iface) { return (ULONG)__sync_sub_and_fetch(&((WshProbeObj *)iface)->ref, 1); }
static HRESULT WINAPI wp_gtic(IDispatch *iface, UINT *p) { (void)iface; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI wp_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **p) { (void)iface; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wp_gion(IDispatch *iface, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)iface; (void)r; (void)l;
    if (!names || !ids || !c) return E_INVALIDARG;
    if (h36_wcs_ieq(names[0], L"CheckAll")) { ids[0] = 1; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI wp_inv(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface; (void)r; (void)l; (void)f; (void)ei; (void)ae;
    if (id == 1 && dp && dp->cArgs == 3 &&
        dp->rgvarg[2].vt == VT_DISPATCH && dp->rgvarg[1].vt == VT_DISPATCH && dp->rgvarg[0].vt == VT_DISPATCH) {
        int m = 0;
        if (probe_one_disp(dp->rgvarg[2].pdispVal, L"Echo", 12)) m |= 1;
        if (probe_one_disp(dp->rgvarg[1].pdispVal, L"Count", 1)) m |= 2;
        if (probe_one_disp(dp->rgvarg[0].pdispVal, L"WriteLine", 2)) m |= 4;
        if (res) { res->vt = VT_I4; res->lVal = m; }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl kWshProbeVtbl = { wp_qi, wp_addref, wp_release, wp_gtic, wp_gti, wp_gion, wp_inv };
static WshProbeObj g_wsh_probe = { &kWshProbeVtbl, 1 };

typedef struct { const IClassFactoryVtbl *lpVtbl; LONG ref; } WshProbeCF;
static HRESULT WINAPI wcf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    static const GUID kUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kCF  = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (!ppv) return E_POINTER;
    if (h36_guid_eq(riid, &kUnk) || h36_guid_eq(riid, &kCF)) {
        *ppv = iface; iface->lpVtbl->AddRef(iface); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wcf_addref(IClassFactory *iface) { return (ULONG)__sync_add_and_fetch(&((WshProbeCF *)iface)->ref, 1); }
static ULONG WINAPI wcf_release(IClassFactory *iface) { return (ULONG)__sync_sub_and_fetch(&((WshProbeCF *)iface)->ref, 1); }
static HRESULT WINAPI wcf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    return g_wsh_probe.lpVtbl->QueryInterface((IDispatch *)&g_wsh_probe, riid, ppv);
}
static HRESULT WINAPI wcf_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }
static const IClassFactoryVtbl kWshProbeCFVtbl = { wcf_qi, wcf_addref, wcf_release, wcf_create, wcf_lock };
static WshProbeCF g_wsh_cf = { &kWshProbeCFVtbl, 1 };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (h36_guid_eq(rclsid, &CLSID_H36WshProbe_))
        return g_wsh_cf.lpVtbl->QueryInterface((IClassFactory *)&g_wsh_cf, riid, ppv);
    *ppv = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}

static void reg_set_default(HKEY root, const WCHAR *subkey, const WCHAR *val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(root, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
}

static void test_wscript_disp_probes(void)
{
    WCHAR exePath[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exePath, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n) return;

    const WCHAR *clsidStr = L"{71B3C436-5D1E-4B99-9136-487114403601}";
    reg_set_default(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestH36Wsh1440\\CLSID", clsidStr);
    reg_set_default(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{71B3C436-5D1E-4B99-9136-487114403601}\\InprocServer32", exePath);

    WCHAR tmpDir[MAX_PATH], jsPath[MAX_PATH], cmd[MAX_PATH * 2];
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(jsPath, L"%sh36_wsh_%lu.js", tmpDir, GetCurrentProcessId());
    const char *js =
        "var p = WScript.CreateObject('Titania.TestH36Wsh1440');\r\n"
        "var rc = p.CheckAll(WScript, WScript.Arguments, WScript.StdOut);\r\n"
        "WScript.Quit(rc);\r\n";
    HANDLE hf = CreateFileW(jsPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create wsh js");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, js, (DWORD)strlen(js), &wr, NULL);
        CloseHandle(hf);
    }

    STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    wsprintfW(cmd, L"C:\\Windows\\System32\\cscript.exe //Nologo \"%s\" a0", jsPath);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(cscript.exe) gle=%lu", GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "cscript H36-UNIFY-03 probe exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileW(jsPath);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestH36Wsh1440");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{71B3C436-5D1E-4B99-9136-487114403601}");
}

/* =========================================================================
 * 2. H36-AV-04 (hlink.cpp): SEH unwind in SetMonikerReference / Navigate /
 *    GetFriendlyName / BrowseContext::Revoke / UpdateHlink / Close
 * ========================================================================= */
typedef struct T_IHlinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetHlinkSite)(void *, void *, DWORD);
    HRESULT (WINAPI *GetHlinkSite)(void *, void **, DWORD *);
    HRESULT (WINAPI *SetMonikerReference)(void *, DWORD, void *, LPCWSTR);
    HRESULT (WINAPI *GetMonikerReference)(void *, DWORD, void **, LPWSTR *);
    HRESULT (WINAPI *SetStringReference)(void *, DWORD, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringReference)(void *, DWORD, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *SetFriendlyName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetFriendlyName)(void *, DWORD, LPWSTR *);
    HRESULT (WINAPI *SetTargetFrameName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetTargetFrameName)(void *, LPWSTR *);
    HRESULT (WINAPI *GetMiscStatus)(void *, DWORD *);
    HRESULT (WINAPI *Navigate)(void *, DWORD, IBindCtx *, IBindStatusCallback *, void *);
    HRESULT (WINAPI *SetAdditionalParams)(void *, LPCWSTR);
    HRESULT (WINAPI *GetAdditionalParams)(void *, LPWSTR *);
} T_IHlinkVtbl;
typedef struct { const T_IHlinkVtbl *lpVtbl; } T_IHlink;

typedef struct T_IHlinkBCVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Register)(void *, DWORD, IUnknown *, IMoniker *, DWORD *);
    HRESULT (WINAPI *GetObject)(void *, IMoniker *, BOOL, IUnknown **);
    HRESULT (WINAPI *Revoke)(void *, DWORD);
    HRESULT (WINAPI *SetBrowseWindowInfo)(void *, void *);
    HRESULT (WINAPI *GetBrowseWindowInfo)(void *, void *);
    HRESULT (WINAPI *SetInitialHlink)(void *, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *OnNavigateHlink)(void *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
    HRESULT (WINAPI *UpdateHlink)(void *, ULONG, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumNavigationStack)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *QueryHlink)(void *, DWORD, ULONG);
    HRESULT (WINAPI *GetHlink)(void *, ULONG, void **);
    HRESULT (WINAPI *SetCurrentHlink)(void *, ULONG);
    HRESULT (WINAPI *Clone)(void *, IUnknown *, REFIID, IUnknown **);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_IHlinkBCVtbl;
typedef struct { const T_IHlinkBCVtbl *lpVtbl; } T_IHlinkBC;

typedef HRESULT (WINAPI *pfn_HlinkCreateFromMoniker)(void *, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkCreateBrowseContext)(IUnknown *, REFIID, void **);

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_reduce;
    int throw_bind;
    int throw_dispname;
    int throw_release;
    int is_file_mk;
} H36MockMk;

static HRESULT WINAPI mk_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mk_addref(void *s) { return (ULONG)InterlockedIncrement(&((H36MockMk *)s)->refs); }
static ULONG WINAPI mk_release(void *s)
{
    H36MockMk *m = (H36MockMk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_release) RaiseException(0xE0360002u, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mk_bind_obj(void *s, IBindCtx *bc, IMoniker *to, REFIID r, void **o)
{
    H36MockMk *m = (H36MockMk *)s;
    (void)bc; (void)to; (void)r;
    if (o) *o = NULL;
    if (m->throw_bind) RaiseException(0xE0360002u, 0, 0, NULL);
    return m->is_file_mk ? E_FAIL : S_OK;
}
static HRESULT WINAPI mk_bind_stg(void *s, IBindCtx *bc, IMoniker *to, REFIID r, void **o)
{
    (void)s; (void)bc; (void)to; (void)r;
    if (o) *o = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mk_reduce(void *s, IBindCtx *bc, DWORD h, IMoniker **to, IMoniker **o)
{
    H36MockMk *m = (H36MockMk *)s;
    (void)bc; (void)h; (void)to;
    if (o) *o = NULL;
    if (m->throw_reduce) RaiseException(0xE0360002u, 0, 0, NULL);
    return MK_S_REDUCED_TO_SELF;
}
static HRESULT WINAPI mk_enum(void *s, BOOL f, IEnumMoniker **o) { (void)s; (void)f; if (o) *o = NULL; return S_OK; }
static HRESULT WINAPI mk_dispname(void *s, IBindCtx *bc, IMoniker *to, LPOLESTR *o)
{
    H36MockMk *m = (H36MockMk *)s;
    (void)bc; (void)to;
    if (m->throw_dispname) RaiseException(0xE0360002u, 0, 0, NULL);
    const WCHAR *txt = L"C:\\Windows\\System32\\h36_nonexistent_test_file.txt";
    size_t cb = (wcslen(txt) + 1) * sizeof(WCHAR);
    *o = (LPOLESTR)CoTaskMemAlloc(cb);
    if (*o) memcpy(*o, txt, cb);
    return *o ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mk_issys(void *s, DWORD *o)
{
    H36MockMk *m = (H36MockMk *)s;
    if (o) *o = m->is_file_mk ? MKSYS_FILEMONIKER : 0;
    return m->is_file_mk ? S_OK : S_FALSE;
}
static void *g_mk_vtbl[23] = {
    (void *)mk_qi, (void *)mk_addref, (void *)mk_release,
    NULL, NULL, NULL, NULL, NULL,
    (void *)mk_bind_obj, (void *)mk_bind_stg, (void *)mk_reduce,
    NULL, (void *)mk_enum, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)mk_dispname, NULL, (void *)mk_issys
};

typedef struct { T_IHlink *hl; T_IHlinkBC *bc; H36MockMk *mk; DWORD cookie; ULONG hlid; const WCHAR *loc; } HlinkSehCtx;
static void seh_set_mk_ref(void *p) { HlinkSehCtx *c = (HlinkSehCtx *)p; c->hl->lpVtbl->SetMonikerReference(c->hl, 3, c->mk, c->loc); }
static void seh_navigate(void *p)   { HlinkSehCtx *c = (HlinkSehCtx *)p; c->hl->lpVtbl->Navigate(c->hl, 0, NULL, NULL, NULL); }
static void seh_friendly(void *p)   { HlinkSehCtx *c = (HlinkSehCtx *)p; LPWSTR out = NULL; c->hl->lpVtbl->GetFriendlyName(c->hl, 0, &out); if (out) CoTaskMemFree(out); }
static void seh_revoke(void *p)     { HlinkSehCtx *c = (HlinkSehCtx *)p; c->bc->lpVtbl->Revoke(c->bc, c->cookie); }
static void seh_update(void *p)     { HlinkSehCtx *c = (HlinkSehCtx *)p; c->bc->lpVtbl->UpdateHlink(c->bc, c->hlid, (IMoniker *)c->mk, c->loc, NULL); }
static void seh_close(void *p)      { HlinkSehCtx *c = (HlinkSehCtx *)p; c->bc->lpVtbl->Close(c->bc, 0); }

static void test_hlink_seh_unwind(void)
{
    HMODULE hm = LoadLibraryA("hlink.dll");
    CHECK(hm != NULL, "LoadLibrary(hlink.dll)");
    if (!hm) return;
    pfn_HlinkCreateFromMoniker pCreate = (pfn_HlinkCreateFromMoniker)GetProcAddress(hm, "HlinkCreateFromMoniker");
    pfn_HlinkCreateBrowseContext pCreateBC = (pfn_HlinkCreateBrowseContext)GetProcAddress(hm, "HlinkCreateBrowseContext");
    CHECK(pCreate && pCreateBC, "hlink exports");
    if (!pCreate || !pCreateBC) return;

    const WCHAR *longLoc = L"section_long_location_heap_allocated_std_u16string_0123456789abcdef_h36_av04";

    /* 2a. SetMonikerReference SEH unwind with heap-allocated loc */
    H36MockMk mk1 = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
    T_IHlink *hl = NULL;
    CHECK(pCreate(&mk1, longLoc, NULL, NULL, 0, NULL, &IID_IHlink_, (void **)&hl) == S_OK && hl != NULL, "HlinkCreateFromMoniker");
    if (hl) {
        H36MockMk mkThrow = { g_mk_vtbl, 1, 1, 0, 0, 0, 0 };
        HlinkSehCtx ctx = { hl, NULL, &mkThrow, 0, 0, longLoc };
        for (int i = 0; i < 4; i++) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_set_mk_ref, &ctx, &sn);
            CHECK(caught && sn.code == 0xE0360002u, "SetMonikerReference SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        }
        CHECK(mkThrow.refs == 1, "mkThrow refs balanced after SetMonikerReference unwind (%ld)", (long)mkThrow.refs);

        /* 2b. Navigate SEH unwind with heap-allocated loc + recovery */
        mk1.throw_bind = 1;
        for (int i = 0; i < 4; i++) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_navigate, &ctx, &sn);
            CHECK(caught && sn.code == 0xE0360002u, "Navigate SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        }
        mk1.throw_bind = 0;
        /* Also exercise MKSYS_FILEMONIKER dn -> CreateURLMonikerEx -> BindToStorage fallback */
        mk1.is_file_mk = 1;
        HRESULT nhr = hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
        CHECK(nhr != (HRESULT)0x8000FFFF, "Navigate unwedged after SEH (hr=0x%08lx)", (unsigned long)nhr);

        /* 2c. GetFriendlyName SEH unwind with heap-allocated loc */
        mk1.throw_dispname = 1;
        for (int i = 0; i < 4; i++) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_friendly, &ctx, &sn);
            CHECK(caught && sn.code == 0xE0360002u, "GetFriendlyName SEH caught=%d", caught);
        }
        mk1.throw_dispname = 0;
        hl->lpVtbl->Release(hl);
    }
    CHECK(mk1.refs == 1, "mk1 refs balanced (%ld)", (long)mk1.refs);

    /* 2d. BrowseContext::Revoke, UpdateHlink, Close SEH unwinds */
    T_IHlinkBC *bc = NULL;
    CHECK(pCreateBC(NULL, &IID_IHlinkBC_, (void **)&bc) == S_OK && bc != NULL, "HlinkCreateBrowseContext");
    if (bc) {
        H36MockMk uThrow = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        H36MockMk mKeep  = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        DWORD ck = 0;
        CHECK(bc->lpVtbl->Register(bc, 0, (IUnknown *)&uThrow, (IMoniker *)&mKeep, &ck) == S_OK, "BC::Register");
        uThrow.throw_release = 1;
        HlinkSehCtx ctx = { NULL, bc, NULL, ck, 0, longLoc };
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(seh_revoke, &ctx, &sn);
        CHECK(caught && sn.code == 0xE0360002u, "BC::Revoke SEH caught=%d", caught);
        CHECK(mKeep.refs == 1, "BC::Revoke unwind released mKeep (refs=%ld)", (long)mKeep.refs);

        /* UpdateHlink unwind */
        H36MockMk mInit = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        H36MockMk mUpdThrow = { g_mk_vtbl, 1, 1, 0, 0, 0, 0 };
        ULONG hlid = 0;
        CHECK(bc->lpVtbl->OnNavigateHlink(bc, 0, (IMoniker *)&mInit, longLoc, L"fn", &hlid) == S_OK, "BC::OnNavigateHlink");
        ctx.mk = &mUpdThrow;
        ctx.hlid = hlid;
        sn.code = 0; sn.asked = 0;
        caught = seh_run(seh_update, &ctx, &sn);
        CHECK(caught && sn.code == 0xE0360002u, "BC::UpdateHlink SEH caught=%d", caught);
        CHECK(mUpdThrow.refs == 1, "BC::UpdateHlink mUpdThrow refs=%ld", (long)mUpdThrow.refs);

        /* Close unwind: last reg (popped first) throws in Release -> its moniker, earlier reg & stack must still be released */
        H36MockMk u2 = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        H36MockMk m2 = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        H36MockMk u3 = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        H36MockMk m3 = { g_mk_vtbl, 1, 0, 0, 0, 0, 0 };
        DWORD c2 = 0, c3 = 0;
        CHECK(bc->lpVtbl->Register(bc, 0, (IUnknown *)&u2, (IMoniker *)&m2, &c2) == S_OK, "BC::Register 2");
        CHECK(bc->lpVtbl->Register(bc, 0, (IUnknown *)&u3, (IMoniker *)&m3, &c3) == S_OK, "BC::Register 3");
        u3.throw_release = 1;
        sn.code = 0; sn.asked = 0;
        caught = seh_run(seh_close, &ctx, &sn);
        CHECK(caught && sn.code == 0xE0360002u, "BC::Close SEH caught=%d", caught);
        CHECK(u2.refs == 1 && m2.refs == 1 && m3.refs == 1 && mInit.refs == 1,
              "BC::Close unwind released all peers (u2=%ld m2=%ld m3=%ld mInit=%ld)",
              (long)u2.refs, (long)m2.refs, (long)m3.refs, (long)mInit.refs);
        bc->lpVtbl->Release(bc);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 3. H36-AV-04 (mshtml_script.cpp): custom ActiveScript engine whose
 *    IDispatchEx::GetMemberName throws SEH + returns >512-char canonical name
 * ========================================================================= */
typedef struct {
    const IDispatchExVtbl *lpVtbl;
    LONG refs;
    int throw_member_name;
    WCHAR long_name[620];
} H36ScriptDispEx;

static HRESULT WINAPI sd_qi(IDispatchEx *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx)) {
        *p = i; IDispatchEx_AddRef(i); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sd_ar(IDispatchEx *i) { return (ULONG)InterlockedIncrement(&((H36ScriptDispEx *)i)->refs); }
static ULONG WINAPI sd_rl(IDispatchEx *i) { return (ULONG)InterlockedDecrement(&((H36ScriptDispEx *)i)->refs); }
static HRESULT WINAPI sd_gtic(IDispatchEx *i, UINT *p) { (void)i; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI sd_gti(IDispatchEx *i, UINT x, LCID l, ITypeInfo **p) { (void)i; (void)x; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sd_gion(IDispatchEx *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI sd_inv(IDispatchEx *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)i; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI sd_gdid(IDispatchEx *i, BSTR nm, DWORD f, DISPID *pid)
{
    (void)i; (void)f;
    if (!nm || !pid) return E_INVALIDARG;
    if (wcsncmp(nm, L"h36_unwind_prop_", 16) == 0) { *pid = 77; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI sd_invex(IDispatchEx *i, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp)
{ (void)i; (void)id; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)sp; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI sd_dn(IDispatchEx *i, BSTR n, DWORD f) { (void)i; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI sd_di(IDispatchEx *i, DISPID id) { (void)i; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI sd_gmp(IDispatchEx *i, DISPID id, DWORD f, DWORD *p) { (void)i; (void)id; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI sd_gmn(IDispatchEx *i, DISPID id, BSTR *out)
{
    H36ScriptDispEx *s = (H36ScriptDispEx *)i;
    if (id == 77) {
        if (s->throw_member_name) RaiseException(0xE0360003u, 0, 0, NULL);
        *out = SysAllocString(s->long_name);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI sd_gnid(IDispatchEx *i, DWORD f, DISPID id, DISPID *p) { (void)i; (void)f; (void)id; (void)p; return S_FALSE; }
static HRESULT WINAPI sd_gnsp(IDispatchEx *i, IUnknown **p) { (void)i; (void)p; return E_NOTIMPL; }
static const IDispatchExVtbl kH36DispExVtbl = {
    sd_qi, sd_ar, sd_rl, sd_gtic, sd_gti, sd_gion, sd_inv,
    sd_gdid, sd_invex, sd_dn, sd_di, sd_gmp, sd_gmn, sd_gnid, sd_gnsp
};
static H36ScriptDispEx g_script_disp = { &kH36DispExVtbl, 1, 0, {0} };

typedef struct {
    const IActiveScriptVtbl *as_vtbl;
    const H36ActiveScriptParseVtbl *asp_vtbl;
    LONG refs;
    IActiveScriptSite *site;
    SCRIPTSTATE state;
} H36ScriptEng;

static H36ScriptEng *eng_from_parse(IActiveScriptParse *p) { return (H36ScriptEng *)((char *)p - offsetof(H36ScriptEng, asp_vtbl)); }
static HRESULT WINAPI eng_qi(IActiveScript *i, REFIID r, void **p)
{
    H36ScriptEng *e = (H36ScriptEng *)i;
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScript)) { *p = &e->as_vtbl; InterlockedIncrement(&e->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IActiveScriptParse_)) { *p = &e->asp_vtbl; InterlockedIncrement(&e->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI eng_ar(IActiveScript *i) { return (ULONG)InterlockedIncrement(&((H36ScriptEng *)i)->refs); }
static ULONG WINAPI eng_rl(IActiveScript *i)
{
    H36ScriptEng *e = (H36ScriptEng *)i;
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (!r) { if (e->site) IActiveScriptSite_Release(e->site); free(e); }
    return r;
}
static HRESULT WINAPI eng_set_site(IActiveScript *i, IActiveScriptSite *s)
{
    H36ScriptEng *e = (H36ScriptEng *)i;
    if (e->site) IActiveScriptSite_Release(e->site);
    e->site = s;
    if (s) IActiveScriptSite_AddRef(s);
    return S_OK;
}
static HRESULT WINAPI eng_get_site(IActiveScript *i, REFIID r, void **p) { (void)i; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI eng_set_state(IActiveScript *i, SCRIPTSTATE st) { ((H36ScriptEng *)i)->state = st; return S_OK; }
static HRESULT WINAPI eng_get_state(IActiveScript *i, SCRIPTSTATE *st) { if (st) *st = ((H36ScriptEng *)i)->state; return S_OK; }
static HRESULT WINAPI eng_close(IActiveScript *i)
{
    H36ScriptEng *e = (H36ScriptEng *)i;
    if (e->site) { IActiveScriptSite_Release(e->site); e->site = NULL; }
    e->state = SCRIPTSTATE_CLOSED;
    return S_OK;
}
static HRESULT WINAPI eng_add_item(IActiveScript *i, LPCOLESTR n, DWORD f) { (void)i; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI eng_add_tlb(IActiveScript *i, REFGUID g, DWORD maj, DWORD min, DWORD f) { (void)i; (void)g; (void)maj; (void)min; (void)f; return S_OK; }
static HRESULT WINAPI eng_get_disp(IActiveScript *i, LPCOLESTR n, IDispatch **ppd)
{
    (void)i; (void)n;
    if (!ppd) return E_POINTER;
    InterlockedIncrement(&g_script_disp.refs);
    *ppd = (IDispatch *)&g_script_disp;
    return S_OK;
}
static HRESULT WINAPI eng_cur_tid(IActiveScript *i, SCRIPTTHREADID *t) { (void)i; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI eng_tid(IActiveScript *i, DWORD w, SCRIPTTHREADID *t) { (void)i; (void)w; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI eng_tstate(IActiveScript *i, SCRIPTTHREADID t, SCRIPTTHREADSTATE *s) { (void)i; (void)t; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI eng_int(IActiveScript *i, SCRIPTTHREADID t, const EXCEPINFO *e, DWORD f) { (void)i; (void)t; (void)e; (void)f; return S_OK; }
static HRESULT WINAPI eng_clone(IActiveScript *i, IActiveScript **p) { (void)i; if (p) *p = NULL; return E_NOTIMPL; }
static const IActiveScriptVtbl kEngAsVtbl = {
    eng_qi, eng_ar, eng_rl, eng_set_site, eng_get_site, eng_set_state, eng_get_state,
    eng_close, eng_add_item, eng_add_tlb, eng_get_disp, eng_cur_tid, eng_tid, eng_tstate, eng_int, eng_clone
};
static HRESULT WINAPI ep_qi(IActiveScriptParse *p, REFIID r, void **o) { return eng_qi((IActiveScript *)eng_from_parse(p), r, o); }
static ULONG WINAPI ep_ar(IActiveScriptParse *p) { return eng_ar((IActiveScript *)eng_from_parse(p)); }
static ULONG WINAPI ep_rl(IActiveScriptParse *p) { return eng_rl((IActiveScript *)eng_from_parse(p)); }
static HRESULT WINAPI ep_init(IActiveScriptParse *p) { (void)p; return S_OK; }
static HRESULT WINAPI ep_add(IActiveScriptParse *p, LPCOLESTR a, LPCOLESTR b, LPCOLESTR c, LPCOLESTR d, LPCOLESTR e, LPCOLESTR f, DWORD_PTR g, ULONG h, DWORD j, BSTR *k, EXCEPINFO *l)
{ (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)j;(void)k;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ep_parse(IActiveScriptParse *p, LPCOLESTR code, LPCOLESTR item, IUnknown *ctx, LPCOLESTR del, DWORD_PTR cookie, ULONG line, DWORD fl, VARIANT *res, EXCEPINFO *ei)
{ (void)p;(void)code;(void)item;(void)ctx;(void)del;(void)cookie;(void)line;(void)fl;(void)res;(void)ei; return S_OK; }
static const H36ActiveScriptParseVtbl kEngAspVtbl = { ep_qi, ep_ar, ep_rl, ep_init, ep_add, ep_parse };

typedef struct { const IClassFactoryVtbl *lpVtbl; LONG refs; } ScriptCF;
static HRESULT WINAPI scf_qi(IClassFactory *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *p = i; InterlockedIncrement(&((ScriptCF *)i)->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scf_ar(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((ScriptCF *)i)->refs); }
static ULONG WINAPI scf_rl(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((ScriptCF *)i)->refs); }
static HRESULT WINAPI scf_create(IClassFactory *i, IUnknown *outer, REFIID r, void **p)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    H36ScriptEng *e = (H36ScriptEng *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->as_vtbl = &kEngAsVtbl;
    e->asp_vtbl = &kEngAspVtbl;
    e->refs = 1;
    e->state = SCRIPTSTATE_UNINITIALIZED;
    HRESULT hr = eng_qi((IActiveScript *)e, r, p);
    eng_rl((IActiveScript *)e);
    return hr;
}
static HRESULT WINAPI scf_lock(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static const IClassFactoryVtbl kScriptCFVtbl = { scf_qi, scf_ar, scf_rl, scf_create, scf_lock };

typedef struct { IDispatchEx *win_dx; BSTR prop; DISPID out_id; HRESULT hr; } MshtmlSehCtx;
static void seh_get_dispid(void *p)
{
    MshtmlSehCtx *c = (MshtmlSehCtx *)p;
    c->hr = IDispatchEx_GetDispID(c->win_dx, c->prop, 0, &c->out_id);
}

static void test_mshtml_script_unwind(void)
{
    for (int i = 0; i < 600; i++) g_script_disp.long_name[i] = (WCHAR)(L'A' + (i % 26));
    g_script_disp.long_name[600] = 0;

    ScriptCF cf = { &kScriptCFVtbl, 1 };
    DWORD reg = 0;
    const WCHAR *clsidStr = L"{71B3C436-5D1E-4B99-9136-487114403602}";
    reg_set_default(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestH36Script1440\\CLSID", clsidStr);
    HRESULT hr = CoRegisterClassObject(&CLSID_H36Script_, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&CLSID_HTMLDoc_, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        IHTMLWindow2 *win = NULL;
        hr = IHTMLDocument2_get_parentWindow(doc, &win);
        CHECK(hr == S_OK && win != NULL, "get_parentWindow hr=0x%08lx", (unsigned long)hr);
        if (win) {
            BSTR code = SysAllocString(L"noop");
            BSTR lang = SysAllocString(L"Titania.TestH36Script1440");
            VARIANT ret; VariantInit(&ret);
            hr = IHTMLWindow2_execScript(win, code, lang, &ret);
            CHECK(hr == S_OK, "execScript custom engine hr=0x%08lx", (unsigned long)hr);
            VariantClear(&ret);
            SysFreeString(code);
            SysFreeString(lang);

            IDispatchEx *win_dx = NULL;
            hr = IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&win_dx);
            CHECK(hr == S_OK && win_dx != NULL, "QI window IDispatchEx hr=0x%08lx", (unsigned long)hr);
            if (win_dx) {
                LONG base_refs = g_script_disp.refs;
                BSTR prop = SysAllocString(L"h36_unwind_prop_long_heap_name_0123456789abcdef");
                g_script_disp.throw_member_name = 1;
                for (int i = 0; i < 5; i++) {
                    MshtmlSehCtx ctx = { win_dx, prop, -1, E_FAIL };
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_run(seh_get_dispid, &ctx, &sn);
                    CHECK(caught && sn.code == 0xE0360003u, "GetMemberName SEH iter=%d caught=%d code=0x%08lx", i, caught, (unsigned long)sn.code);
                }
                CHECK(g_script_disp.refs == base_refs, "script_disp refs balanced after SEH (%ld vs %ld)",
                      (long)g_script_disp.refs, (long)base_refs);

                g_script_disp.throw_member_name = 0;
                DISPID id = -1;
                hr = IDispatchEx_GetDispID(win_dx, prop, 0, &id);
                CHECK(hr == S_OK && id != -1, "GetDispID after SEH recovery hr=0x%08lx id=%ld", (unsigned long)hr, (long)id);
                if (hr == S_OK && id != -1) {
                    BSTR canon = NULL;
                    hr = IDispatchEx_GetMemberName(win_dx, id, &canon);
                    CHECK(hr == S_OK && canon != NULL && wcslen(canon) == 600 && wcscmp(canon, g_script_disp.long_name) == 0,
                          "GetMemberName uncapped 600 chars hr=0x%08lx len=%zu",
                          (unsigned long)hr, canon ? wcslen(canon) : (size_t)0);
                    if (canon) SysFreeString(canon);
                }
                SysFreeString(prop);
                IDispatchEx_Release(win_dx);
            }
            IHTMLWindow2_Release(win);
        }
        IHTMLDocument2_Release(doc);
    }
    if (reg) CoRevokeClassObject(reg);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestH36Script1440");
}

/* =========================================================================
 * 4. H36-PERF-16 (sent_text.h): multi-thread ItemText TLS cache + cleanup
 * ========================================================================= */
static DWORD WINAPI sent_text_worker(void *arg)
{
    int tid_idx = (int)(intptr_t)arg;
    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_POPUP, 0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", LBS_HASSTRINGS | WS_POPUP, 0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!cb || !lb) { InterlockedIncrement(&g_fail); return 1; }

    char longA[2600];
    WCHAR longW[2600];
    for (int i = 0; i < 2500; i++) {
        char ch = (char)('a' + ((i + tid_idx) % 26));
        longA[i] = ch;
        longW[i] = (WCHAR)ch;
    }
    longA[2500] = 0;
    longW[2500] = 0;

    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"short_item");
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)longW);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"lb_short");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)longW);

    for (int iter = 0; iter < 8; iter++) {
        char bufA[2600];
        WCHAR bufW[2600];
        LRESULT l1 = SendMessageA(cb, CB_GETLBTEXT, 0, (LPARAM)bufA);
        CHECK(l1 == 10 && strcmp(bufA, "short_item") == 0, "cb short A l=%ld", (long)l1);
        LRESULT l2 = SendMessageA(cb, CB_GETLBTEXT, 1, (LPARAM)bufA);
        CHECK(l2 == 2500 && strcmp(bufA, longA) == 0, "cb long A l=%ld", (long)l2);
        LRESULT l3 = SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)bufA);
        CHECK(l3 == 8 && strcmp(bufA, "lb_short") == 0, "lb short A l=%ld", (long)l3);
        LRESULT l4 = SendMessageW(lb, LB_GETTEXT, 1, (LPARAM)bufW);
        CHECK(l4 == 2500 && wcscmp(bufW, longW) == 0, "lb long W l=%ld", (long)l4);
    }

    DestroyWindow(cb);
    DestroyWindow(lb);
    return 0;
}

static void test_sent_text_threads(void)
{
    for (int round = 0; round < 2; round++) {
        HANDLE hs[4];
        for (int i = 0; i < 4; i++) {
            hs[i] = CreateThread(NULL, 0, sent_text_worker, (void *)(intptr_t)(round * 4 + i), 0, NULL);
            CHECK(hs[i] != NULL, "CreateThread %d", i);
        }
        for (int i = 0; i < 4; i++) {
            if (hs[i]) {
                CHECK(WaitForSingleObject(hs[i], 15000) == WAIT_OBJECT_0, "worker join %d", i);
                CloseHandle(hs[i]);
            }
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_wscript_disp_probes();
    test_hlink_seh_unwind();
    test_mshtml_script_unwind();
    test_sent_text_threads();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_AV04_U03_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H36_P1_AV04_U03_1440 OK\n");
    return 0;
}
