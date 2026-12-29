/*
 * Regression tests for Bug Hunt 34/35/36 fixes across com_runtime, debugapi, and eat_grouped_sat:
 *   1. com_runtime (H35-SC-04): O(S) CoFreeUnusedLibrariesEx + CoFreeAllLibraries compaction across
 *      multiple loaded COM server DLLs (mixed referenced/unreferenced + ThreadingModel), plus
 *      post-AppCall unmap TOCTOU safety on CoCreateInstance(out) and CoCreateInstanceEx(MULTI_QI).
 *   2. debugapi (H35-CONT-03 + H36-SC-09): contended ev_lock_word wake-1 delivery across 8 debuggee
 *      threads (128 OutputDebugString events, zero lost wakeups) + uncapped AeDebug\Debugger
 *      (>1024 WCHARs) and REG_EXPAND_SZ expansion (>4096 WCHARs).
 *   3. eat_grouped_sat (H34-UNIFY-02 + H36-SC-06): fault-safe CredParseUserNameWithType
 *      UNICODE_STRING probing (guard pages, malformed fields, concurrent VirtualProtect TOCTOU) +
 *      SetLocalRpcServerInterfaceSecurity / SetLocalRpcServerProtseqSecurity validation & repeated
 *      calls without unbounded write-only global maps.
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. com_runtime: post-AppCall unmap TOCTOU & O(S) server unload ---- */

static const GUID CLSID_TestAdd = { 0x6d1f4a60, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Toctou  = { 0x8b35a001, 0x1440, 0x4c11, { 0x9a, 0x01, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const GUID IID_Dummy1    = { 0x8b35a002, 0x1440, 0x4c11, { 0x9a, 0x01, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const GUID IID_Dummy2    = { 0x8b35a003, 0x1440, 0x4c11, { 0x9a, 0x01, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };

static void *g_unmap_page = NULL;
static int g_toctou_mode = 0; /* 1=unmap+obj+S_OK, 2=unmap+E_FAIL, 3=QI #2 unmaps, 4=QI #2 PAGE_NOACCESS page 1 */
static LONG g_toctou_obj_refs = 0;
static LONG g_toctou_qi_calls = 0;

static HRESULT WINAPI toctou_obj_qi(IUnknown *u, REFIID iid, void **out)
{
    LONG c = InterlockedIncrement(&g_toctou_qi_calls);
    if (g_toctou_mode == 3 && c == 2 && g_unmap_page) {
        VirtualFree(g_unmap_page, 0, MEM_RELEASE);
        g_unmap_page = NULL;
    } else if (g_toctou_mode == 4 && c == 2 && g_unmap_page) {
        DWORD oldp = 0;
        VirtualProtect((BYTE *)g_unmap_page + 4096, 4096, PAGE_NOACCESS, &oldp);
    }
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_Dummy1) || IsEqualGUID(iid, &IID_Dummy2)) {
        *out = u;
        IUnknown_AddRef(u);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI toctou_obj_addref(IUnknown *u) { (void)u; return (ULONG)InterlockedIncrement(&g_toctou_obj_refs); }
static ULONG WINAPI toctou_obj_release(IUnknown *u) { (void)u; return (ULONG)InterlockedDecrement(&g_toctou_obj_refs); }
static const IUnknownVtbl g_toctou_obj_vt = { toctou_obj_qi, toctou_obj_addref, toctou_obj_release };
static IUnknown g_toctou_obj = { (IUnknownVtbl *)&g_toctou_obj_vt };

static LONG g_toctou_cf_refs = 1;
static HRESULT WINAPI toctou_cf_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) {
        *out = f;
        IClassFactory_AddRef(f);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI toctou_cf_addref(IClassFactory *f) { (void)f; return (ULONG)InterlockedIncrement(&g_toctou_cf_refs); }
static ULONG WINAPI toctou_cf_release(IClassFactory *f) { (void)f; return (ULONG)InterlockedDecrement(&g_toctou_cf_refs); }
static HRESULT WINAPI toctou_cf_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out)
{
    (void)f; (void)outer;
    if (g_toctou_mode == 1 && g_unmap_page) {
        *out = &g_toctou_obj;
        IUnknown_AddRef(&g_toctou_obj);
        VirtualFree(g_unmap_page, 0, MEM_RELEASE);
        g_unmap_page = NULL;
        return S_OK;
    }
    if (g_toctou_mode == 2 && g_unmap_page) {
        VirtualFree(g_unmap_page, 0, MEM_RELEASE);
        g_unmap_page = NULL;
        return E_FAIL;
    }
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        *out = &g_toctou_obj;
        IUnknown_AddRef(&g_toctou_obj);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI toctou_cf_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl g_toctou_cf_vt = { toctou_cf_qi, toctou_cf_addref, toctou_cf_release, toctou_cf_create, toctou_cf_lock };
static IClassFactory g_toctou_cf = { (IClassFactoryVtbl *)&g_toctou_cf_vt };

static void set_testadd_server(const char *dll_path, const char *model)
{
    HKEY k = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER,
                              "Software\\Classes\\CLSID\\{6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11}\\InprocServer32",
                              0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(rc == ERROR_SUCCESS && k != NULL, "RegCreateKeyEx InprocServer32 rc=%ld", rc);
    if (k) {
        RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)dll_path, (DWORD)strlen(dll_path) + 1);
        RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (const BYTE *)model, (DWORD)strlen(model) + 1);
        RegCloseKey(k);
    }
}

static void test_com_runtime(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    /* A. Post-AppCall unmap TOCTOU on CoCreateInstance and CoCreateInstanceEx */
    DWORD cookie = 0;
    hr = CoRegisterClassObject(&CLSID_Toctou, (IUnknown *)&g_toctou_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK && cookie != 0, "CoRegisterClassObject hr=%#lx", (unsigned long)hr);

    void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page 1");
    if (out_page) {
        g_unmap_page = out_page;
        g_toctou_mode = 1;
        g_toctou_obj_refs = 0;
        hr = CoCreateInstance(&CLSID_Toctou, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, out_page);
        CHECK(hr == E_POINTER, "CoCreateInstance(post-AppCall unmap S_OK) hr=%#lx", (unsigned long)hr);
        CHECK(g_toctou_obj_refs == 0, "CoCreateInstance(post-AppCall unmap) leaked refs=%ld", (long)g_toctou_obj_refs);
    }

    out_page = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page 2");
    if (out_page) {
        g_unmap_page = out_page;
        g_toctou_mode = 2;
        hr = CoCreateInstance(&CLSID_Toctou, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, out_page);
        CHECK(hr == E_FAIL, "CoCreateInstance(post-AppCall unmap E_FAIL) hr=%#lx", (unsigned long)hr);
    }

    MULTI_QI *mqi = (MULTI_QI *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mqi != NULL, "VirtualAlloc mqi");
    if (mqi) {
        mqi[0].pIID = &IID_Dummy1; mqi[0].pItf = NULL; mqi[0].hr = 0;
        mqi[1].pIID = &IID_Dummy2; mqi[1].pItf = NULL; mqi[1].hr = 0;
        g_unmap_page = mqi;
        g_toctou_mode = 3;
        g_toctou_obj_refs = 0;
        g_toctou_qi_calls = 0;
        hr = CoCreateInstanceEx(&CLSID_Toctou, NULL, CLSCTX_INPROC_SERVER, NULL, 2, mqi);
        CHECK(hr == E_POINTER, "CoCreateInstanceEx(post-QI unmap) hr=%#lx", (unsigned long)hr);
        CHECK(g_toctou_obj_refs == 0, "CoCreateInstanceEx leaked object refs=%ld", (long)g_toctou_obj_refs);
    }

    /* Two-page straddling MULTI_QI: r[0] on page 0 (RW), r[1] on page 1 turned PAGE_NOACCESS during QI #2.
     * Must roll back r[0] to {NULL, E_NOINTERFACE} so no dangling pointer remains after ~CallRefs(). */
    BYTE *mqi_2p = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mqi_2p != NULL, "VirtualAlloc 2-page mqi");
    if (mqi_2p) {
        MULTI_QI *smqi = (MULTI_QI *)(mqi_2p + 4096 - sizeof(MULTI_QI));
        smqi[0].pIID = &IID_Dummy1; smqi[0].pItf = NULL; smqi[0].hr = 0;
        smqi[1].pIID = &IID_Dummy2; smqi[1].pItf = NULL; smqi[1].hr = 0;
        g_unmap_page = mqi_2p;
        g_toctou_mode = 4;
        g_toctou_obj_refs = 0;
        g_toctou_qi_calls = 0;
        hr = CoCreateInstanceEx(&CLSID_Toctou, NULL, CLSCTX_INPROC_SERVER, NULL, 2, smqi);
        CHECK(hr == E_POINTER, "CoCreateInstanceEx(straddle PAGE_NOACCESS) hr=%#lx", (unsigned long)hr);
        CHECK(g_toctou_obj_refs == 0, "CoCreateInstanceEx(straddle) leaked refs=%ld", (long)g_toctou_obj_refs);
        CHECK(smqi[0].pItf == NULL && smqi[0].hr == E_NOINTERFACE,
              "CoCreateInstanceEx(straddle) left dangling r[0] pItf=%p hr=%#lx",
              (void *)smqi[0].pItf, (unsigned long)smqi[0].hr);
        VirtualFree(mqi_2p, 0, MEM_RELEASE);
    }

    if (cookie) CoRevokeClassObject(cookie);

    /* B. Multi-server O(S) CoFreeUnusedLibrariesEx + CoFreeAllLibraries compaction */
    char exe_dir[MAX_PATH] = {0}, src_dll[MAX_PATH + 32] = {0}, tmp_dir[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, exe_dir, sizeof(exe_dir));
    char *slash = strrchr(exe_dir, '\\');
    if (slash) *slash = 0;
    snprintf(src_dll, sizeof(src_dll), "%s\\comserver.dll", exe_dir);
    GetTempPathA(sizeof(tmp_dir), tmp_dir);

    enum { N_SRVS = 16 };
    char copy_paths[N_SRVS][MAX_PATH + 64];
    IClassFactory *held[N_SRVS];
    memset(held, 0, sizeof(held));
    DWORD pid = GetCurrentProcessId();

    int loaded = 0;
    for (int i = 0; i < N_SRVS; i++) {
        snprintf(copy_paths[i], sizeof(copy_paths[i]), "%sh35_comsrv_%lu_%d.dll", tmp_dir, (unsigned long)pid, i);
        if (!CopyFileA(src_dll, copy_paths[i], FALSE)) {
            copy_paths[i][0] = 0;
            continue;
        }
        set_testadd_server(copy_paths[i], (i & 1) ? "Apartment" : "Both");
        IClassFactory *cf = NULL;
        hr = CoGetClassObject(&CLSID_TestAdd, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "CoGetClassObject copy %d hr=%#lx", i, (unsigned long)hr);
        if (cf) {
            loaded++;
            if (i & 1) IClassFactory_Release(cf); /* odd: eligible to unload immediately */
            else held[i] = cf;                    /* even: stays referenced */
        }
    }
    CHECK(loaded == N_SRVS, "loaded %d/%d COM server copies", loaded, N_SRVS);

    /* Unload all unreferenced odd servers while keeping even servers active */
    CoFreeUnusedLibrariesEx(0, 0);

    /* Re-verify even servers still serve CreateInstance */
    for (int i = 0; i < N_SRVS; i += 2) {
        if (!held[i]) continue;
        IUnknown *u = NULL;
        hr = IClassFactory_CreateInstance(held[i], NULL, &IID_IUnknown, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "held[%d] CreateInstance hr=%#lx", i, (unsigned long)hr);
        if (u) IUnknown_Release(u);
        IClassFactory_Release(held[i]);
        held[i] = NULL;
    }

    /* Unload remaining servers via CoFreeUnusedLibrariesEx(0, 0) and CoFreeAllLibraries() */
    CoFreeUnusedLibrariesEx(0, 0);
    CoFreeAllLibraries();

    /* Re-activate one copy cleanly after full unload */
    if (copy_paths[0][0]) {
        set_testadd_server(copy_paths[0], "Apartment");
        IUnknown *u = NULL;
        hr = CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "re-activate after unload hr=%#lx", (unsigned long)hr);
        if (u) IUnknown_Release(u);
        CoFreeAllLibraries();
    }

    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11}");
    for (int i = 0; i < N_SRVS; i++) {
        if (copy_paths[i][0]) DeleteFileA(copy_paths[i]);
    }
    CoUninitialize();
}

/* ---- 2. debugapi: H35-CONT-03 contended ev_lock_word + H36-SC-09 uncapped AeDebug ---- */

static HANDLE g_dbg_go = NULL;
static DWORD WINAPI dbg_spam_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    WaitForSingleObject(g_dbg_go, 5000);
    char msg[48];
    for (int i = 0; i < 16; i++) {
        snprintf(msg, sizeof(msg), "H35_EV_%d_%d", id, i);
        OutputDebugStringA(msg);
    }
    return 0;
}

static int run_dbg_child(void)
{
    g_dbg_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[8];
    for (int i = 0; i < 8; i++)
        th[i] = CreateThread(NULL, 0, dbg_spam_worker, (void *)(intptr_t)i, 0, NULL);
    SetEvent(g_dbg_go);
    WaitForMultipleObjects(8, th, TRUE, 15000);
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    CloseHandle(g_dbg_go);
    return 0;
}

static void test_debugapi_contended_ev_lock(const char *self_exe)
{
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --dbgchild", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(--dbgchild) err=%lu", (unsigned long)GetLastError());
    if (!ok) return;

    int seen_ods = 0;
    BOOL exited = FALSE;
    DEBUG_EVENT ev;
    while (!exited) {
        if (!WaitForDebugEvent(&ev, 10000)) {
            CHECK(0, "WaitForDebugEvent timed out (seen_ods=%d)", seen_ods);
            TerminateProcess(pi.hProcess, 1);
            break;
        }
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            seen_ods++;
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT)
                cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            exited = TRUE;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(exited && seen_ods >= 128, "contended ev_lock_word: exited=%d seen_ods=%d (want >=128)", exited, seen_ods);
}

static void test_debugapi_long_aedebug(const char *self_exe)
{
    HKEY hk = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
                              0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, &disp);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx(AeDebug) rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    char marker_name[64];
    snprintf(marker_name, sizeof(marker_name), "Local\\H35AeDbgLong_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hmark = CreateEventA(NULL, TRUE, FALSE, marker_name);
    CHECK(hmark != NULL, "CreateEvent(marker)");

    /* Environment variable > 4096 chars (exceeds old 4096 ExpandEnvironmentStringsW cap) */
    enum { ENV_LEN = 4300, REG_PAD_LEN = 1200 };
    char *env_pad = (char *)malloc(ENV_LEN + 1);
    char *reg_pad = (char *)malloc(REG_PAD_LEN + 1);
    char *dbg_tpl = (char *)malloc(MAX_PATH + REG_PAD_LEN + 256);
    CHECK(env_pad && reg_pad && dbg_tpl, "malloc AeDebug buffers");
    if (env_pad && reg_pad && dbg_tpl) {
        memset(env_pad, 'E', ENV_LEN);
        env_pad[ENV_LEN] = 0;
        memset(reg_pad, 'R', REG_PAD_LEN);
        reg_pad[REG_PAD_LEN] = 0;
        SetEnvironmentVariableA("H35_AEDBG_LONG_PAD", env_pad);

        /* Registry template itself > 1200 chars (exceeds old dbg_tpl[1024]) + REG_EXPAND_SZ > 5500 chars */
        snprintf(dbg_tpl, MAX_PATH + REG_PAD_LEN + 256,
                 "\"%s\" --aedbg %%ld %%ld %s %s %%H35_AEDBG_LONG_PAD%%",
                 self_exe, marker_name, reg_pad);
        CHECK(strlen(dbg_tpl) > 1200, "dbg_tpl len=%zu", strlen(dbg_tpl));

        RegSetValueExA(hk, "Auto", 0, REG_SZ, (const BYTE *)"1", 2);
        RegSetValueExA(hk, "Debugger", 0, REG_EXPAND_SZ, (const BYTE *)dbg_tpl, (DWORD)strlen(dbg_tpl) + 1);

        char child_cmd[MAX_PATH + 32];
        snprintf(child_cmd, sizeof(child_cmd), "\"%s\" --aecrash", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        BOOL ok = CreateProcessA(NULL, child_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess(--aecrash) err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0, "AeDebug long child timed out wr=%lu", (unsigned long)wr);
            CHECK(ec == EXCEPTION_ACCESS_VIOLATION, "AeDebug child exit=%#lx", (unsigned long)ec);
            CHECK(WaitForSingleObject(hmark, 2000) == WAIT_OBJECT_0,
                  "AeDebug debugger did not verify >1024 reg + >4096 expanded cmdline");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        SetEnvironmentVariableA("H35_AEDBG_LONG_PAD", NULL);
    }
    free(env_pad);
    free(reg_pad);
    free(dbg_tpl);
    RegDeleteValueA(hk, "Auto");
    RegDeleteValueA(hk, "Debugger");
    RegCloseKey(hk);
    if (hmark) CloseHandle(hmark);
}

/* ---- 3. eat_grouped_sat: H34-UNIFY-02 UNICODE_STRING probe + H36-SC-06 write-only RPC sec maps ---- */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;

static volatile LONG g_toctou_stop = 0;
static void *g_flip_page = NULL;
static DWORD WINAPI flip_prot_thread(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_toctou_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_eat_grouped_sat(void)
{
    HMODULE hsh = LoadLibraryA("sechost.dll");
    CHECK(hsh != NULL, "LoadLibrary(sechost.dll)");
    if (!hsh) return;

    typedef LONG (WINAPI *fn_parse_t)(US_ *, US_ *, US_ *, ULONG *);
    typedef DWORD (WINAPI *fn_ifsec_t)(void *, void *, DWORD);
    typedef DWORD (WINAPI *fn_pssec_t)(const WCHAR *, const WCHAR *, void *, DWORD);
    fn_parse_t pParse = (fn_parse_t)(void *)GetProcAddress(hsh, "CredParseUserNameWithType");
    fn_ifsec_t pIfSec = (fn_ifsec_t)(void *)GetProcAddress(hsh, "SetLocalRpcServerInterfaceSecurity");
    fn_pssec_t pPsSec = (fn_pssec_t)(void *)GetProcAddress(hsh, "SetLocalRpcServerProtseqSecurity");
    CHECK(pParse && pIfSec && pPsSec, "sechost GetProcAddress");
    if (!pParse || !pIfSec || !pPsSec) return;

    /* A. CredParseUserNameWithType normal + malformed + guard page + concurrent TOCTOU */
    WCHAR ntlm[] = L"CORP\\alice";
    US_ full = { (USHORT)(wcslen(ntlm) * 2), (USHORT)(wcslen(ntlm) * 2), ntlm };
    US_ user = {0}, dom = {0};
    ULONG ty = 99;
    LONG st = pParse(&full, &user, &dom, &ty);
    CHECK(st == 0 && ty == 2 && dom.Length == 8 && user.Length == 10,
          "CredParseUserNameWithType NTLM st=%#lx ty=%lu d=%u u=%u",
          (unsigned long)st, (unsigned long)ty, dom.Length, user.Length);

    US_ empty = { 0, 0, NULL };
    ty = 99;
    st = pParse(&empty, &user, &dom, &ty);
    CHECK(st == 0 && ty == 0 && user.Length == 0, "CredParseUserNameWithType empty st=%#lx", (unsigned long)st);

    /* Unmapped struct, odd length, Length > MaximumLength, unmapped Buffer */
    CHECK(pParse((US_ *)(uintptr_t)0x1234, &user, &dom, &ty) == (LONG)0xC000000Du, "unmapped US");
    US_ odd = { 3, 4, ntlm };
    CHECK(pParse(&odd, &user, &dom, &ty) == (LONG)0xC000000Du, "odd Length");
    US_ over = { 10, 4, ntlm };
    CHECK(pParse(&over, &user, &dom, &ty) == (LONG)0xC000000Du, "Length > MaximumLength");
    US_ badbuf = { 8, 8, (WCHAR *)(uintptr_t)0x1234 };
    CHECK(pParse(&badbuf, &user, &dom, &ty) == (LONG)0xC000000Du, "unmapped Buffer");

    /* Buffer straddling valid page into PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        US_ straddle = { 16, 16, (WCHAR *)(pages + 4096 - 8) };
        CHECK(pParse(&straddle, &user, &dom, &ty) == (LONG)0xC000000Du, "straddle PAGE_NOACCESS");
        CHECK(pParse(&full, (US_ *)(pages + 4096), &dom, &ty) == (LONG)0xC000000Du, "unwritable user_out");
        CHECK(pParse(&full, &user, &dom, (ULONG *)(pages + 4096)) == (LONG)0xC000000Du, "unwritable type_out");

        /* Concurrent VirtualProtect TOCTOU race on both US_ header and Buffer */
        g_flip_page = pages;
        US_ *race_us = (US_ *)pages;
        WCHAR *race_buf = (WCHAR *)(pages + 64);
        memcpy(race_buf, L"DOM\\user", 18);
        race_us->Length = 16;
        race_us->MaximumLength = 16;
        race_us->Buffer = race_buf;
        InterlockedExchange(&g_toctou_stop, 0);
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, NULL, 0, NULL);
        for (int i = 0; i < 4000; i++) {
            LONG r = pParse(race_us, &user, &dom, &ty);
            if (r != 0 && r != (LONG)0xC000000Du) {
                CHECK(0, "unexpected TOCTOU status %#lx", (unsigned long)r);
                break;
            }
        }
        InterlockedExchange(&g_toctou_stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* B. SetLocalRpcServer*Security: full validation preserved + 5000 distinct calls without retaining blobs */
    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE);
    BYTE bad_sd[40];
    memset(bad_sd, 0, sizeof(bad_sd));
    bad_sd[0] = 77;
    DWORD fake_if[4] = { sizeof(fake_if), 0, 0, 0 };

    CHECK(pIfSec(NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "IfSec NULL");
    CHECK(pIfSec(fake_if, bad_sd, 0) == ERROR_INVALID_SECURITY_DESCR, "IfSec bad_sd");
    CHECK(pPsSec(L"bogus_proto", NULL, &abs_sd, 0) == RPC_S_PROTSEQ_NOT_SUPPORTED, "PsSec bogus_proto");
    CHECK(pPsSec(L"ncalrpc", L"ep", bad_sd, 0) == ERROR_INVALID_SECURITY_DESCR, "PsSec bad_sd");

    SetLastError(0x12345678u);
    CHECK(pIfSec(fake_if, &abs_sd, 0) == ERROR_SUCCESS, "IfSec abs_sd");
    CHECK(GetLastError() == 0x12345678u, "IfSec clobbered LastError=%#lx", (unsigned long)GetLastError());

    int ok_calls = 0;
    for (int i = 0; i < 5000; i++) {
        WCHAR ep[64];
        swprintf(ep, 64, L"h35_ep_%d", i);
        if (pPsSec(L"ncalrpc", ep, &abs_sd, (DWORD)i) == ERROR_SUCCESS &&
            pIfSec(fake_if, &abs_sd, (DWORD)i) == ERROR_SUCCESS)
            ok_calls++;
    }
    CHECK(ok_calls == 5000, "5000 repeated SetLocalRpcServer*Security calls ok=%d", ok_calls);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--dbgchild") == 0)
        return run_dbg_child();
    if (argc >= 2 && strcmp(argv[1], "--aecrash") == 0) {
        volatile int *p = (volatile int *)(uintptr_t)0x10;
        *p = 42;
        return 0;
    }
    if (argc >= 7 && strcmp(argv[1], "--aedbg") == 0) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        HANDLE ev = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 0);
        const char *marker = argv[4];
        size_t reg_pad_len = strlen(argv[5]);
        size_t env_pad_len = strlen(argv[6]);
        if (pid != 0 && reg_pad_len == 1200 && env_pad_len == 4300) {
            HANDLE hm = OpenEventA(EVENT_MODIFY_STATE, FALSE, marker);
            if (hm) { SetEvent(hm); CloseHandle(hm); }
        }
        if (ev) SetEvent(ev);
        return 0;
    }

    char self_exe[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));

    test_com_runtime();
    test_debugapi_contended_ev_lock(self_exe);
    test_debugapi_long_aedebug(self_exe);
    test_eat_grouped_sat();

    if (g_fails) {
        printf("TEST_H35_P1_COMRT_DBG_EAT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_COMRT_DBG_EAT_1440 OK\n");
    return 0;
}
