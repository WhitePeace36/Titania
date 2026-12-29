/*
 * Bug Hunt 36 P2 Unify, Caps & errno Hygiene regression test (dual-arch x64 + i386):
 *  - netprofm.cpp (H36-UNIFY-08): IConnectionPoint Advise/EnumConnections/EnumConnectionPoints/
 *    FindConnectionPoint probes, pdwCookie==NULL non-leak, ConnSnapEnum::Clone
 *  - ole32_moniker.cpp (H36-UNIFY-06): MkUnwindBox always_inline dtor via MkParseDisplayName
 *  - d3dcompiler_link.cpp (H36-UNIFY-06): AsmUnwindBox always_inline dtor + SEH unwind via D3DAssemble
 *  - hnetcfg.cpp (H36-UNIFY-06 + H36-SC-09): FwUnwindBox + uncapped current_exe_path / normalize_image_path
 *  - jsproxy.cpp (H36-ABI-06 + H36-UNIFY-11): KeepErrno across strtod_l/strtoll/strtoull/open + FNV-1a TryMap
 *  - odbc32.cpp (H36-SC-09): get_sysdir_u16 via odbccp32!SQLInstallDriverManagerW
 *  - msgbox.cpp (H36-SC-09): uncapped LoadStringW(0) in res_string_w & res_string_a (>1024 WCHAR resource)
 *  - newdev.cpp (H36-SC-08): uncapped DiInstallDevice cbSize (>4096), InstallWindowsUpdateDriver hw_id (>4096),
 *    DeviceInternetSettingUiW / pDiDeviceInstallActionW / pDiDeviceInstallNotificationW cmdline (>4096),
 *    and verify_inf_file KeepErrno
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. netprofm.cpp (H36-UNIFY-08) ---- */

static const GUID kCLSID_NetworkListManager =
    { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID kIID_INetworkListManagerEvents =
    { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };

typedef struct DummySink {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummySink;

static HRESULT STDMETHODCALLTYPE sink_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_INetworkListManagerEvents)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sink_addref(IUnknown *This)
{
    return (ULONG)InterlockedIncrement(&((DummySink *)This)->refs);
}
static ULONG STDMETHODCALLTYPE sink_release(IUnknown *This)
{
    return (ULONG)InterlockedDecrement(&((DummySink *)This)->refs);
}
static const IUnknownVtbl g_sink_vtbl = { sink_qi, sink_addref, sink_release };

static ULONG count_enum_connections(IConnectionPoint *cp)
{
    IEnumConnections *en = NULL;
    HRESULT hr = IConnectionPoint_EnumConnections(cp, &en);
    if (FAILED(hr) || !en) return (ULONG)-1;
    ULONG total = 0;
    for (;;) {
        CONNECTDATA cd[4];
        ULONG got = 0;
        hr = IEnumConnections_Next(en, 4, cd, &got);
        for (ULONG i = 0; i < got; i++) {
            if (cd[i].pUnk) IUnknown_Release(cd[i].pUnk);
        }
        total += got;
        if (hr != S_OK || got == 0) break;
    }
    IEnumConnections_Release(en);
    return total;
}

static void test_netprofm(void)
{
    IUnknown *nlm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_IUnknown, (void **)&nlm);
    CHECK(SUCCEEDED(hr) && nlm != NULL, "CoCreateInstance(NLM) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !nlm) return;

    IConnectionPointContainer *cpc = NULL;
    hr = IUnknown_QueryInterface(nlm, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "QI(IConnectionPointContainer) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cpc) {
        /* Unreadable GUID & unwritable out pointer */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(ro != NULL, "VirtualAlloc NOACCESS");
        IConnectionPoint *cp = NULL;
        if (ro) {
            hr = IConnectionPointContainer_FindConnectionPoint(cpc, (const IID *)ro, &cp);
            CHECK(hr == E_INVALIDARG && cp == NULL, "FindConnectionPoint(unreadable iid) hr=0x%lx", (unsigned long)hr);
            hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kIID_INetworkListManagerEvents, (IConnectionPoint **)ro);
            CHECK(hr == E_POINTER, "FindConnectionPoint(unwritable out) hr=0x%lx", (unsigned long)hr);
        }

        /* EnumConnectionPoints */
        IEnumConnectionPoints *ecp = NULL;
        hr = IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp);
        CHECK(SUCCEEDED(hr) && ecp != NULL, "EnumConnectionPoints hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ecp) {
            IConnectionPoint *pts[8] = {0};
            ULONG got = 0;
            hr = IEnumConnectionPoints_Next(ecp, 8, pts, &got);
            CHECK(got == 4, "EnumConnectionPoints got=%lu", (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (pts[i]) IConnectionPoint_Release(pts[i]);
            IEnumConnectionPoints_Release(ecp);
        }

        /* FindConnectionPoint + Advise pdwCookie==NULL non-leak + Clone */
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kIID_INetworkListManagerEvents, &cp);
        CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cp) {
            DummySink sink = { &g_sink_vtbl, 1 };
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, NULL);
            CHECK(hr == E_POINTER, "Advise(NULL cookie) hr=0x%lx", (unsigned long)hr);
            CHECK(sink.refs == 1, "Advise(NULL cookie) leaked ref=%ld", (long)sink.refs);
            CHECK(count_enum_connections(cp) == 0, "Advise(NULL cookie) leaked sink entry");

            if (ro) {
                hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)ro);
                CHECK(hr == E_POINTER, "Advise(NOACCESS cookie) hr=0x%lx", (unsigned long)hr);
                CHECK(sink.refs == 1, "Advise(NOACCESS cookie) leaked ref=%ld", (long)sink.refs);
                CHECK(count_enum_connections(cp) == 0, "Advise(NOACCESS cookie) leaked sink entry");
            }

            DWORD cookie = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
            CHECK(SUCCEEDED(hr) && cookie != 0, "Advise(valid) hr=0x%lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);
            CHECK(count_enum_connections(cp) == 1, "EnumConnections after Advise");

            /* Clone ConnSnapEnum */
            IEnumConnections *en = NULL, *cl = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &en);
            CHECK(SUCCEEDED(hr) && en != NULL, "EnumConnections for Clone hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && en) {
                hr = IEnumConnections_Clone(en, &cl);
                CHECK(SUCCEEDED(hr) && cl != NULL, "ConnSnapEnum::Clone hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && cl) {
                    CONNECTDATA cd = {0};
                    ULONG got = 0;
                    hr = IEnumConnections_Next(cl, 1, &cd, &got);
                    CHECK(hr == S_OK && got == 1 && cd.dwCookie == cookie, "Clone Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    if (cd.pUnk) IUnknown_Release(cd.pUnk);
                    IEnumConnections_Release(cl);
                }
                IEnumConnections_Release(en);
            }

            hr = IConnectionPoint_Unadvise(cp, cookie);
            CHECK(SUCCEEDED(hr), "Unadvise hr=0x%lx", (unsigned long)hr);
            CHECK(count_enum_connections(cp) == 0, "EnumConnections after Unadvise");
            CHECK(sink.refs == 1, "sink refcount after Unadvise=%ld", (long)sink.refs);
            IConnectionPoint_Release(cp);
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        IConnectionPointContainer_Release(cpc);
    }
    IUnknown_Release(nlm);
}

/* ---- 2. jsproxy.cpp (H36-ABI-06 + H36-UNIFY-11) ---- */

typedef struct {
    DWORD dwStructSize;
    LPSTR lpszScriptBuffer;
    DWORD dwScriptBufferSize;
} AUTO_PROXY_SCRIPT_BUFFER_;

typedef BOOL (WINAPI *init_ex_t)(DWORD, LPSTR, LPSTR, void *, AUTO_PROXY_SCRIPT_BUFFER_ *);
typedef BOOL (WINAPI *deinit_ex_t)(LPSTR, DWORD);
typedef BOOL (WINAPI *get_info_ex_t)(LPCSTR, DWORD, LPSTR, DWORD, LPSTR *, LPDWORD);
typedef int *(__cdecl *msvcrt_errno_t)(void);

static void test_jsproxy(void)
{
    HMODULE js = LoadLibraryA("jsproxy.dll");
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(js != NULL && crt != NULL, "LoadLibrary jsproxy/msvcrt");
    if (!js || !crt) return;

    init_ex_t pInit = (init_ex_t)GetProcAddress(js, "InternetInitializeAutoProxyDllEx");
    deinit_ex_t pDeinit = (deinit_ex_t)GetProcAddress(js, "InternetDeInitializeAutoProxyDllEx");
    get_info_ex_t pGet = (get_info_ex_t)GetProcAddress(js, "InternetGetProxyInfoEx");
    msvcrt_errno_t pErrno = (msvcrt_errno_t)GetProcAddress(crt, "_errno");
    CHECK(pInit && pDeinit && pGet && pErrno, "jsproxy/msvcrt exports");
    if (!pInit || !pDeinit || !pGet || !pErrno) return;

    const int SENTINEL = 42;
    /* 1. Non-existent PAC file (open() fails with ENOENT) must preserve CRT errno */
    *pErrno() = SENTINEL;
    BOOL ok = pInit(0, (LPSTR)"C:\\definitely_no_such_pac_file_h36.pac", NULL, NULL, NULL);
    CHECK(!ok, "InitEx(missing file) expected FALSE");
    CHECK(*pErrno() == SENTINEL, "InitEx(missing file) clobbered errno=%d", *pErrno());

    /* 2. PAC script exercising strtod_l (1e999 -> ERANGE), strtoll (parseInt overflow -> ERANGE),
     *    strtoull (huge hex literal -> ERANGE), and TryMap FNV-1a lookups */
    const char *script =
        "function FindProxyForURL(url, host) {\n"
        "  var bigf = 1e999;\n"
        "  var bigi = parseInt('99999999999999999999999999999999', 10);\n"
        "  var bigh = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF;\n"
        "  var k1 = 'alpha', k2 = 'beta', k3 = 'gamma', k4 = 'delta';\n"
        "  if (bigf > 0 && bigi > 0 && bigh > 0 && k1 == 'alpha' && k4 == 'delta')\n"
        "    return 'PROXY 10.0.0.1:8080';\n"
        "  return 'DIRECT';\n"
        "}\n";
    AUTO_PROXY_SCRIPT_BUFFER_ sb;
    sb.dwStructSize = sizeof(sb);
    sb.lpszScriptBuffer = (LPSTR)script;
    sb.dwScriptBufferSize = (DWORD)strlen(script) + 1;

    *pErrno() = SENTINEL;
    ok = pInit(0, NULL, NULL, NULL, &sb);
    CHECK(ok, "InitEx(buffer) failed gle=%lu", (unsigned long)GetLastError());
    CHECK(*pErrno() == SENTINEL, "InitEx(buffer) clobbered errno=%d", *pErrno());

    LPSTR proxy = NULL;
    DWORD plen = 0;
    const char *url = "http://example.com/test";
    char host[] = "example.com";
    *pErrno() = SENTINEL;
    ok = pGet(url, (DWORD)strlen(url), host, (DWORD)strlen(host), &proxy, &plen);
    CHECK(ok && proxy != NULL, "GetProxyInfoEx failed gle=%lu", (unsigned long)GetLastError());
    CHECK(*pErrno() == SENTINEL, "GetProxyInfoEx(ERANGE strto*) clobbered errno=%d", *pErrno());
    if (proxy) {
        CHECK(strcmp(proxy, "PROXY 10.0.0.1:8080") == 0, "PAC result='%s'", proxy);
        GlobalFree(proxy);
    }

    *pErrno() = SENTINEL;
    ok = pDeinit(NULL, 0);
    CHECK(ok, "DeinitEx failed");
    CHECK(*pErrno() == SENTINEL, "DeinitEx clobbered errno=%d", *pErrno());
}

/* ---- 3. newdev.cpp (H36-SC-08) ---- */

typedef struct {
    DWORD cbSize;
    GUID ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
} SP_DEVINFO_DATA_;

typedef BOOL (WINAPI *di_inst_dev_t)(HWND, void *, void *, void *, DWORD, BOOL *);
typedef BOOL (WINAPI *inst_wu_drv_t)(HWND, LPCWSTR, DWORD, BOOL *);
typedef void (WINAPI *inet_ui_t)(HWND, HANDLE, LPCWSTR, int);
typedef DWORD (WINAPI *di_act_t)(HWND, HANDLE, LPCWSTR, int);
typedef BOOL (WINAPI *di_inst_drv_w_t)(HWND, LPCWSTR, DWORD, BOOL *);

static void test_newdev(void)
{
    HMODULE nd = LoadLibraryA("newdev.dll");
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(nd != NULL, "LoadLibrary newdev.dll");
    if (!nd) return;

    di_inst_dev_t pInstDev = (di_inst_dev_t)GetProcAddress(nd, "DiInstallDevice");
    inst_wu_drv_t pInstWu = (inst_wu_drv_t)GetProcAddress(nd, "InstallWindowsUpdateDriver");
    inet_ui_t pInetUi = (inet_ui_t)GetProcAddress(nd, "DeviceInternetSettingUiW");
    di_act_t pAct = (di_act_t)GetProcAddress(nd, "pDiDeviceInstallActionW");
    di_act_t pNotif = (di_act_t)GetProcAddress(nd, "pDiDeviceInstallNotificationW");
    di_inst_drv_w_t pInstDrvW = (di_inst_drv_w_t)GetProcAddress(nd, "DiInstallDriverW");
    msvcrt_errno_t pErrno = crt ? (msvcrt_errno_t)GetProcAddress(crt, "_errno") : NULL;
    CHECK(pInstDev && pInstWu && pInetUi && pAct && pNotif && pInstDrvW, "newdev exports");
    if (!pInstDev || !pInstWu || !pInetUi || !pAct || !pNotif || !pInstDrvW) return;

    /* DiInstallDevice: drv_info_data cbSize = 8192 (> old 4096 cap) must pass buffer validation */
    SP_DEVINFO_DATA_ dev = {0};
    dev.cbSize = sizeof(dev);
    BYTE *big_drv = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_drv != NULL, "VirtualAlloc big_drv");
    if (big_drv) {
        *(DWORD *)big_drv = 8192;
        BOOL reboot = TRUE;
        SetLastError(0);
        BOOL r = pInstDev(NULL, (void *)(uintptr_t)0x1234, &dev, big_drv, 0, &reboot);
        DWORD gle = GetLastError();
        CHECK(!r && !reboot, "DiInstallDevice(cbSize=8192) ret=%d reboot=%d", r, reboot);
        CHECK(gle == 0xE000020Bu || gle == ERROR_ACCESS_DENIED,
              "DiInstallDevice(cbSize=8192) rejected with gle=0x%lx", (unsigned long)gle);

        /* cbSize < sizeof(DWORD) still rejected */
        *(DWORD *)big_drv = 2;
        SetLastError(0);
        r = pInstDev(NULL, (void *)(uintptr_t)0x1234, &dev, big_drv, 0, &reboot);
        CHECK(!r && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "DiInstallDevice(cbSize=2) gle=%lu", (unsigned long)GetLastError());
        VirtualFree(big_drv, 0, MEM_RELEASE);
    }

    /* 5000-WCHAR string (> old 4096 cap) for InstallWindowsUpdateDriver + DeviceInternetSettingUiW + pDiDeviceInstall* */
    WCHAR *long_w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 5001 * sizeof(WCHAR));
    CHECK(long_w != NULL, "HeapAlloc long_w");
    if (long_w) {
        for (int i = 0; i < 5000; i++) long_w[i] = L'X';
        long_w[5000] = 0;

        BOOL reboot = TRUE;
        SetLastError(0);
        BOOL r = pInstWu(NULL, long_w, 0, &reboot);
        DWORD gle = GetLastError();
        CHECK(!r && (gle == 0xE000020Bu || gle == ERROR_ACCESS_DENIED),
              "InstallWindowsUpdateDriver(5000 chars) gle=0x%lx", (unsigned long)gle);

        SetLastError(0);
        r = pInstWu(NULL, L"", 0, &reboot);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER,
              "InstallWindowsUpdateDriver(empty) gle=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        pInetUi(NULL, NULL, long_w, SW_HIDE);
        gle = GetLastError();
        CHECK(gle == ERROR_CANCELLED || gle == ERROR_ACCESS_DENIED,
              "DeviceInternetSettingUiW(5000 chars) gle=%lu", (unsigned long)gle);

        DWORD rc = pAct(NULL, NULL, long_w, SW_HIDE);
        CHECK(rc == 0xE000020Bu || rc == ERROR_ACCESS_DENIED,
              "pDiDeviceInstallActionW(5000 chars) rc=0x%lx", (unsigned long)rc);

        rc = pNotif(NULL, NULL, long_w, SW_HIDE);
        CHECK(rc == 0xE000020Bu || rc == ERROR_ACCESS_DENIED,
              "pDiDeviceInstallNotificationW(5000 chars) rc=0x%lx", (unsigned long)rc);

        HeapFree(GetProcessHeap(), 0, long_w);
    }

    /* verify_inf_file preserves CRT errno on missing INF */
    if (pErrno) {
        *pErrno() = 37;
        BOOL reboot = FALSE;
        pInstDrvW(NULL, L"C:\\no_such_inf_h36.inf", 0, &reboot);
        CHECK(*pErrno() == 37, "DiInstallDriverW clobbered errno=%d", *pErrno());
    }
}

/* ---- 4. ole32_moniker.cpp (H36-UNIFY-06) ---- */

static void test_ole32_moniker(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !bc) return;

    ULONG eaten = 0;
    IMoniker *mk = NULL;
    hr = MkParseDisplayName(bc, L"clsid:00000303-0000-0000-C000-000000000046", &eaten, &mk);
    CHECK(SUCCEEDED(hr) && mk != NULL && eaten > 0, "MkParseDisplayName(clsid) hr=0x%lx eaten=%lu",
          (unsigned long)hr, (unsigned long)eaten);
    if (mk) IMoniker_Release(mk);
    IBindCtx_Release(bc);
}

/* ---- 5. d3dcompiler_link.cpp (H36-UNIFY-06) ---- */

typedef struct ID3DInclude_ ID3DInclude_;
typedef struct ID3DIncludeVtbl_ {
    HRESULT (STDMETHODCALLTYPE *Open)(ID3DInclude_ *, int, LPCSTR, LPCVOID, LPCVOID *, UINT *);
    HRESULT (STDMETHODCALLTYPE *Close)(ID3DInclude_ *, LPCVOID);
} ID3DIncludeVtbl_;
struct ID3DInclude_ { const ID3DIncludeVtbl_ *lpVtbl; };

static jmp_buf g_inc_jmp;
static int g_inc_throw = 0;

static HRESULT STDMETHODCALLTYPE inc_open(ID3DInclude_ *This, int type, LPCSTR fname, LPCVOID parent, LPCVOID *data, UINT *bytes)
{
    (void)This; (void)type; (void)fname; (void)parent;
    if (g_inc_throw) longjmp(g_inc_jmp, 1);
    static const char body[] = "#define MY_REG r0\n";
    *data = body;
    *bytes = (UINT)(sizeof(body) - 1);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE inc_close(ID3DInclude_ *This, LPCVOID data)
{
    (void)This; (void)data;
    return S_OK;
}
static const ID3DIncludeVtbl_ g_inc_vtbl = { inc_open, inc_close };

typedef HRESULT (WINAPI *d3d_assemble_t)(LPCVOID, SIZE_T, LPCSTR, const void *, ID3DInclude_ *, UINT, IUnknown **, IUnknown **);

static void test_d3dcompiler_link(void)
{
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibrary d3dcompiler_47.dll");
    if (!d3dc) return;
    d3d_assemble_t pAsm = (d3d_assemble_t)GetProcAddress(d3dc, "D3DAssemble");
    if (!pAsm) {
        /* Fallback: some builds export D3DAssemble from d3dcompiler_43 */
        HMODULE d43 = LoadLibraryA("d3dcompiler_43.dll");
        if (d43) pAsm = (d3d_assemble_t)GetProcAddress(d43, "D3DAssemble");
    }
    CHECK(pAsm != NULL, "D3DAssemble export");
    if (!pAsm) return;

    const char *src = "#include \"hdr.inc\"\nvs_2_0\ndcl_position v0\nmov MY_REG, v0\nmov oPos, MY_REG\n";
    ID3DInclude_ inc = { &g_inc_vtbl };
    IUnknown *code = NULL, *err = NULL;

    /* Normal path exercising AsmUnwindBox ctor + always_inline dtor */
    g_inc_throw = 0;
    HRESULT hr = pAsm(src, strlen(src), "test.asm", NULL, &inc, 0, &code, &err);
    CHECK(SUCCEEDED(hr) && code != NULL, "D3DAssemble(normal) hr=0x%lx", (unsigned long)hr);
    if (code) IUnknown_Release(code);
    if (err) IUnknown_Release(err);

    /* longjmp unwind out of ID3DInclude::Open exercising AsmUnwindBox UnwindUndo drop */
    g_inc_throw = 1;
    if (setjmp(g_inc_jmp) == 0) {
        pAsm(src, strlen(src), "test.asm", NULL, &inc, 0, &code, &err);
        CHECK(0, "D3DAssemble(longjmp) unexpectedly returned");
    } else {
        CHECK(1, "D3DAssemble(longjmp) unwound");
    }
    g_inc_throw = 0;

    /* Subsequent normal call after unwind succeeds cleanly */
    code = NULL; err = NULL;
    hr = pAsm(src, strlen(src), "test.asm", NULL, &inc, 0, &code, &err);
    CHECK(SUCCEEDED(hr) && code != NULL, "D3DAssemble(post-unwind) hr=0x%lx", (unsigned long)hr);
    if (code) IUnknown_Release(code);
    if (err) IUnknown_Release(err);
}

/* ---- 6. hnetcfg.cpp (H36-UNIFY-06 + H36-SC-09) ---- */

static const GUID kCLSID_NetFwAuthorizedApplication =
    { 0xEC9846B3, 0x2762, 0x4A6B, { 0xA2, 0x14, 0x6A, 0xCB, 0x60, 0x34, 0x62, 0xD2 } };
static const GUID kIID_INetFwAuthorizedApplication =
    { 0xB5E64FFA, 0xC2C5, 0x444E, { 0xA3, 0x01, 0xFB, 0x5E, 0x00, 0x01, 0x80, 0x50 } };
static const GUID kCLSID_NetFwProducts =
    { 0xCC19079B, 0x8272, 0x4D73, { 0xBB, 0x70, 0xCD, 0xB5, 0x33, 0x52, 0x7B, 0x61 } };
static const GUID kIID_INetFwProducts =
    { 0x39EB36E0, 0x2097, 0x40BD, { 0x8A, 0xF2, 0x63, 0xA1, 0x3B, 0x52, 0x53, 0x62 } };
static const GUID kCLSID_NetFwProduct =
    { 0x9D745ED8, 0xC514, 0x4D1D, { 0xBF, 0x42, 0x75, 0x1F, 0xED, 0x2D, 0x5A, 0xC7 } };
static const GUID kIID_INetFwProduct =
    { 0x71881699, 0x18F4, 0x458B, { 0xB8, 0x92, 0x3F, 0xFC, 0xE5, 0xE0, 0x7F, 0x75 } };

typedef struct IFwAppVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_Name)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *put_Name)(void *, BSTR);
    HRESULT (STDMETHODCALLTYPE *get_ProcessImageFileName)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *put_ProcessImageFileName)(void *, BSTR);
} IFwAppVtbl_;
typedef struct { const IFwAppVtbl_ *lpVtbl; } IFwApp_;

typedef struct IFwProductVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_RuleCategories)(void *, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *put_RuleCategories)(void *, VARIANT);
    HRESULT (STDMETHODCALLTYPE *get_DisplayName)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *put_DisplayName)(void *, BSTR);
    HRESULT (STDMETHODCALLTYPE *get_PathToSignedProductExe)(void *, BSTR *);
} IFwProductVtbl_;
typedef struct { const IFwProductVtbl_ *lpVtbl; } IFwProduct_;

typedef struct IFwProductsVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_Count)(void *, LONG *);
    HRESULT (STDMETHODCALLTYPE *Register)(void *, void *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *Item)(void *, LONG, void **);
} IFwProductsVtbl_;
typedef struct { const IFwProductsVtbl_ *lpVtbl; } IFwProducts_;

static void test_hnetcfg(void)
{
    /* Exercise normalize_image_path with a long (>1200-char) path */
    IFwApp_ *app = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetFwAuthorizedApplication, NULL, CLSCTX_ALL,
                                  &kIID_INetFwAuthorizedApplication, (void **)&app);
    CHECK(SUCCEEDED(hr) && app != NULL, "CoCreateInstance(NetFwAuthorizedApplication) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && app) {
        WCHAR long_path[1500];
        wcscpy(long_path, L"C:\\");
        while (wcslen(long_path) < 1300) wcscat(long_path, L"longdir_h36\\");
        wcscat(long_path, L"app.exe");
        BSTR b = SysAllocString(long_path);
        hr = app->lpVtbl->put_ProcessImageFileName(app, b);
        SysFreeString(b);
        CHECK(SUCCEEDED(hr), "put_ProcessImageFileName(long) hr=0x%lx", (unsigned long)hr);
        BSTR got = NULL;
        hr = app->lpVtbl->get_ProcessImageFileName(app, &got);
        CHECK(SUCCEEDED(hr) && got != NULL && wcslen(got) >= 1300,
              "get_ProcessImageFileName(long) hr=0x%lx len=%u",
              (unsigned long)hr, got ? (unsigned)wcslen(got) : 0u);
        if (got) SysFreeString(got);
        app->lpVtbl->Release(app);
    }

    /* Exercise FwUnwindBox + current_exe_path via INetFwProducts::Register */
    IFwProducts_ *prods = NULL;
    IFwProduct_ *prod = NULL;
    hr = CoCreateInstance(&kCLSID_NetFwProducts, NULL, CLSCTX_ALL, &kIID_INetFwProducts, (void **)&prods);
    HRESULT hr2 = CoCreateInstance(&kCLSID_NetFwProduct, NULL, CLSCTX_ALL, &kIID_INetFwProduct, (void **)&prod);
    CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && prods && prod, "CoCreateInstance(NetFwProducts/Product)");
    if (prods && prod) {
        BSTR dn = SysAllocString(L"H36TestProduct");
        hr = prod->lpVtbl->put_DisplayName(prod, dn);
        SysFreeString(dn);
        CHECK(SUCCEEDED(hr), "put_DisplayName hr=0x%lx", (unsigned long)hr);
        IUnknown *reg = NULL;
        hr = prods->lpVtbl->Register(prods, prod, &reg);
        CHECK(SUCCEEDED(hr) && reg != NULL, "INetFwProducts::Register hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && reg) {
            IFwProduct_ *item = NULL;
            LONG cnt = 0;
            prods->lpVtbl->get_Count(prods, &cnt);
            CHECK(cnt >= 1, "INetFwProducts::get_Count=%ld", (long)cnt);
            hr = prods->lpVtbl->Item(prods, cnt - 1, (void **)&item);
            if (SUCCEEDED(hr) && item) {
                BSTR exe = NULL;
                hr = item->lpVtbl->get_PathToSignedProductExe(item, &exe);
                CHECK(SUCCEEDED(hr) && exe != NULL && wcslen(exe) > 0,
                      "PathToSignedProductExe hr=0x%lx", (unsigned long)hr);
                if (exe) SysFreeString(exe);
                item->lpVtbl->Release(item);
            }
            IUnknown_Release(reg);
        }
    }
    if (prod) prod->lpVtbl->Release(prod);
    if (prods) prods->lpVtbl->Release(prods);
}

/* ---- 7. odbc32.cpp (H36-SC-09) ---- */

typedef BOOL (WINAPI *sql_inst_dm_w_t)(LPWSTR, WORD, WORD *);

static void test_odbc32(void)
{
    HMODULE mod = LoadLibraryA("odbccp32.dll");
    CHECK(mod != NULL, "LoadLibrary odbccp32.dll");
    if (!mod) return;
    sql_inst_dm_w_t pDm = (sql_inst_dm_w_t)GetProcAddress(mod, "SQLInstallDriverManagerW");
    CHECK(pDm != NULL, "SQLInstallDriverManagerW export");
    if (!pDm) return;
    WCHAR out[1024] = {0};
    WORD len = 0;
    BOOL ok = pDm(out, (WORD)(sizeof(out) / sizeof(out[0])), &len);
    CHECK(ok && len > 0 && wcslen(out) == (size_t)len,
          "SQLInstallDriverManagerW ok=%d len=%u", ok, (unsigned)len);
}

/* ---- 8. msgbox.cpp (H36-SC-09: >1024 WCHAR resource string without truncation) ---- */

static BOOL write_long_string_res_dll(const WCHAR *path, UINT str_id, const WCHAR *text, UINT text_len)
{
    /* Minimal valid PE32/PE32+ resource-only DLL containing RT_STRING block (str_id/16 + 1) */
    const DWORD rsrc_rva = 0x1000;
    const DWORD rsrc_raw = 0x200;
    /* 16 Pascal-counted UTF-16LE strings: 15 empty (1 WORD each) + 1 with (1 + text_len) WORDs */
    DWORD data_size = (16 + text_len) * sizeof(WORD);
    /* Resource directory tree: 3 levels (16+8 = 24 bytes each) + IMAGE_RESOURCE_DATA_ENTRY (16 bytes) = 88 bytes */
    const DWORD dir_bytes = 3 * (sizeof(IMAGE_RESOURCE_DIRECTORY) + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY))
                          + sizeof(IMAGE_RESOURCE_DATA_ENTRY);
    DWORD rsrc_virt = dir_bytes + data_size;
    DWORD rsrc_file_sz = (rsrc_virt + 0x1FFu) & ~0x1FFu;
    DWORD total_size = rsrc_raw + rsrc_file_sz;
    BYTE *img = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total_size);
    if (!img) return FALSE;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = rsrc_rva + ((rsrc_virt + 0xFFFu) & ~0xFFFu);
    nt->OptionalHeader.SizeOfHeaders = rsrc_raw;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = rsrc_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = rsrc_virt;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rsrc", 5);
    sec->Misc.VirtualSize = rsrc_virt;
    sec->VirtualAddress = rsrc_rva;
    sec->SizeOfRawData = rsrc_file_sz;
    sec->PointerToRawData = rsrc_raw;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    BYTE *r = img + rsrc_raw;
    DWORD off_lvl1 = 0;
    DWORD off_lvl2 = sizeof(IMAGE_RESOURCE_DIRECTORY) + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
    DWORD off_lvl3 = 2 * off_lvl2;
    DWORD off_data_ent = 3 * off_lvl2;

    /* Level 1: Type = RT_STRING (6) */
    IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(r + off_lvl1);
    d1->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
    e1->Id = 6; /* RT_STRING */
    e1->OffsetToData = 0x80000000u | off_lvl2;

    /* Level 2: Block ID = (str_id >> 4) + 1 */
    IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(r + off_lvl2);
    d2->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
    e2->Id = (WORD)((str_id >> 4) + 1);
    e2->OffsetToData = 0x80000000u | off_lvl3;

    /* Level 3: Lang = 0x0409 (en-US) */
    IMAGE_RESOURCE_DIRECTORY *d3 = (IMAGE_RESOURCE_DIRECTORY *)(r + off_lvl3);
    d3->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e3 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d3 + 1);
    e3->Id = 0x0409;
    e3->OffsetToData = off_data_ent;

    IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(r + off_data_ent);
    de->OffsetToData = rsrc_rva + dir_bytes;
    de->Size = data_size;

    WORD *p = (WORD *)(r + dir_bytes);
    UINT slot = str_id & 15u;
    for (UINT i = 0; i < 16; i++) {
        if (i == slot) {
            *p++ = (WORD)text_len;
            memcpy(p, text, text_len * sizeof(WCHAR));
            p += text_len;
        } else {
            *p++ = 0;
        }
    }

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = FALSE;
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        ok = WriteFile(hf, img, total_size, &wr, NULL) && wr == total_size;
        CloseHandle(hf);
    }
    HeapFree(GetProcessHeap(), 0, img);
    return ok;
}

static int run_msgbox_child(const WCHAR *dll_path)
{
    HMODULE hres = LoadLibraryExW(dll_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!hres) return 2;

    MSGBOXPARAMSW mbw = {0};
    mbw.cbSize = sizeof(mbw);
    mbw.hInstance = hres;
    mbw.lpszText = MAKEINTRESOURCEW(1);
    mbw.lpszCaption = L"H36_MSGBOX_W";
    mbw.dwStyle = MB_OK;
    int rw = MessageBoxIndirectW(&mbw);

    MSGBOXPARAMSA mba = {0};
    mba.cbSize = sizeof(mba);
    mba.hInstance = hres;
    mba.lpszText = MAKEINTRESOURCEA(1);
    mba.lpszCaption = "H36_MSGBOX_A";
    mba.dwStyle = MB_OK;
    int ra = MessageBoxIndirectA(&mba);

    FreeLibrary(hres);
    return (rw == IDOK && ra == IDOK) ? 0 : 3;
}

static void test_msgbox(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n || n >= MAX_PATH) return;

    WCHAR dll_path[MAX_PATH + 64];
    WCHAR log_path[MAX_PATH + 64];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(dll_path, sizeof(dll_path) / sizeof(dll_path[0]), L"%sh36_res_%lu.dll", tmp_dir, (unsigned long)pid);
    _snwprintf(log_path, sizeof(log_path) / sizeof(log_path[0]), L"%sh36_mb_%lu.log", tmp_dir, (unsigned long)pid);

    /* Build a 1500-WCHAR string (> old 1024-WCHAR stack cap) ending in a distinct marker */
    WCHAR big_str[1501];
    for (int i = 0; i < 1490; i++) big_str[i] = L'M';
    wcscpy(big_str + 1490, L"TAIL_1500!");
    CHECK(write_long_string_res_dll(dll_path, 1, big_str, 1500), "write_long_string_res_dll");

    /* Sanity-check LoadStringW(0) directly */
    HMODULE hres = LoadLibraryExW(dll_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hres != NULL, "LoadLibraryExW(DATAFILE) gle=%lu", (unsigned long)GetLastError());
    if (hres) {
        const WCHAR *ptr = NULL;
        int len = LoadStringW(hres, 1, (LPWSTR)&ptr, 0);
        CHECK(len == 1500 && ptr != NULL, "LoadStringW(0) len=%d", len);
        FreeLibrary(hres);
    }

    /* Spawn child with stderr redirected to log_path (TITANIA_LOG unset) to verify MessageBoxIndirectW/A
     * do not truncate >1024-WCHAR resource strings */
    WCHAR self_exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    WCHAR cmd[MAX_PATH * 2 + 64];
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%s\" --msgbox-child \"%s\"", self_exe, dll_path);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hlog = CreateFileW(log_path, GENERIC_WRITE | GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hlog != INVALID_HANDLE_VALUE, "CreateFileW(log_path) gle=%lu", (unsigned long)GetLastError());
    if (hlog != INVALID_HANDLE_VALUE) {
        WCHAR saved_log[MAX_PATH] = {0};
        DWORD had_log = GetEnvironmentVariableW(L"TITANIA_LOG", saved_log, MAX_PATH);
        SetEnvironmentVariableW(L"TITANIA_LOG", NULL);
        STARTUPINFOW si = {0};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = hlog;
        si.hStdError = hlog;
        PROCESS_INFORMATION pi = {0};
        BOOL created = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        if (had_log) SetEnvironmentVariableW(L"TITANIA_LOG", saved_log);
        CHECK(created, "CreateProcessW(--msgbox-child) gle=%lu", (unsigned long)GetLastError());
        if (created) {
            WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            CHECK(ec == 0, "msgbox child exit=%lu", (unsigned long)ec);

            DWORD sz = GetFileSize(hlog, NULL);
            SetFilePointer(hlog, 0, NULL, FILE_BEGIN);
            char *buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz + 1);
            if (buf) {
                DWORD rd = 0;
                ReadFile(hlog, buf, sz, &rd, NULL);
                buf[rd] = '\0';
                const char *wline = strstr(buf, "MessageBox [H36_MSGBOX_W]:");
                const char *aline = strstr(buf, "MessageBox [H36_MSGBOX_A]:");
                CHECK(wline != NULL && strstr(wline, "TAIL_1500!") != NULL,
                      "MessageBoxIndirectW truncated >1024 resource string");
                CHECK(aline != NULL && strstr(aline, "TAIL_1500!") != NULL,
                      "MessageBoxIndirectA truncated >1024 resource string");
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
        CloseHandle(hlog);
    }
    DeleteFileW(log_path);
    DeleteFileW(dll_path);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--msgbox-child") == 0) {
        WCHAR wpath[MAX_PATH + 64] = {0};
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
        return run_msgbox_child(wpath);
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_netprofm();
    test_jsproxy();
    test_newdev();
    test_ole32_moniker();
    test_d3dcompiler_link();
    test_hnetcfg();
    test_odbc32();
    test_msgbox();

    CoUninitialize();
    if (!g_fails) printf("TEST_H36_P2_UNIFY_MISC_1440 OK\n");
    return g_fails ? 1 : 0;
}
