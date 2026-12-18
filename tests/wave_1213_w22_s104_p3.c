/*
 * Wave 1213: Win11 10.0.26100 parity regression suite for Wave #22 sweep104 P3 domains:
 *   1. netapi32!NetValidateName (NERR_InvalidComputer 2351, DNS_ERROR_INVALID_NAME_CHAR 9560,
 *      NERR_InvalidWorkgroupName 2695, ERROR_INVALID_NAME 123, ERROR_INVALID_PARAMETER 87)
 *   2. dnsapi!DnsQueryConfig (DnsConfigPrimaryDomainName_* / DnsConfigAdapterDomainName_*
 *      on workgroup with empty suffix -> ERROR_OUTOFMEMORY 14 + *pBufLen = 0)
 *   3. websocket!WebSocketCreateClientHandle / WebSocketCreateServerHandle (NULL out -> AV 0xC0000005)
 *   4. newdev!UpdateDriverForPlugAndPlayDevicesW/A (WOW64 x86 -> ERROR_IN_WOW64 0xE0000235)
 *   5. tdh!TdhLoadManifest (ERROR_PATH_NOT_FOUND 3 for missing drive/parent vs ERROR_FILE_NOT_FOUND 2)
 *   6. comdlg32!GetFileTitleW/A (empty string -> -10; trailing backslash "C:\\dir\\" -> "dir",
 *      cch=0 size query W=4, A=8)
 *   7. ninput!CreateInteractionContext / ResetInteractionContext (default MEASUREMENT_UNITS = 1)
 *   8. dbgeng!DebugCreate / DebugCreateEx (NULL out -> AV 0xC0000005 before IID check)
 *   9. esent!JetGetSystemParameterW/A (default JET_paramMaxSessions = 126)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *gpa(HMODULE m, const char *s) { return m ? (void *)GetProcAddress(m, s) : NULL; }

static jmp_buf g_av_jb;
static volatile DWORD g_av_code;
static volatile int g_av_armed;
static DWORD g_main_tid;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && GetCurrentThreadId() == g_main_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call_expr, label) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { \
        g_av_armed = 1; \
        (void)(call_expr); \
        g_av_armed = 0; \
    } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV, got 0x%08lx", (label), (unsigned long)g_av_code); \
} while (0)

static void test_netapi32_validate_name(void)
{
    HMODULE m = LoadLibraryA("netapi32.dll");
    DWORD (WINAPI *pVal)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = gpa(m, "NetValidateName");
    CHECK(pVal != NULL, "NetValidateName export");
    if (!pVal) return;

    CHECK(pVal(NULL, L"", NULL, NULL, 1 /* NetSetupMachine */) == 2351u, "empty machine -> 2351");
    CHECK(pVal(NULL, L"bad/name", NULL, NULL, 1 /* NetSetupMachine */) == 2351u, "bad/name machine -> 2351");
    CHECK(pVal(NULL, L"VALIDHOST1213", NULL, NULL, 1 /* NetSetupMachine */) == 0u, "valid machine -> 0");

    CHECK(pVal(NULL, L"", NULL, NULL, 2 /* NetSetupWorkgroup */) == 2695u, "empty workgroup -> 2695");
    CHECK(pVal(NULL, L"bad/name", NULL, NULL, 2 /* NetSetupWorkgroup */) == 2695u, "bad/name workgroup -> 2695");

    CHECK(pVal(NULL, L"bad/name", NULL, NULL, 3 /* NetSetupDomain */) == 9560u, "bad/name domain -> 9560");
    CHECK(pVal(NULL, L"", NULL, NULL, 3 /* NetSetupDomain */) == 123u, "empty domain -> 123");
    CHECK(pVal(NULL, L"example.com", NULL, NULL, 3 /* NetSetupDomain */) == 1355u, "valid domain -> NO_SUCH_DOMAIN");

    CHECK(pVal(NULL, L"", NULL, NULL, 4 /* NetSetupNonExistentDomain */) == 123u, "empty nonexist domain -> 123");
    CHECK(pVal(NULL, L"bad/name", NULL, NULL, 4 /* NetSetupNonExistentDomain */) == 9560u, "bad/name nonexist domain -> 9560");
    CHECK(pVal(NULL, L"example.com", NULL, NULL, 4 /* NetSetupNonExistentDomain */) == 0u, "valid nonexist domain -> 0");

    CHECK(pVal(NULL, L"bad/name", NULL, NULL, 5 /* NetSetupDnsMachine */) == 9560u, "bad/name dns machine -> 9560");
    CHECK(pVal(NULL, L"", NULL, NULL, 5 /* NetSetupDnsMachine */) == 123u, "empty dns machine -> 123");
    CHECK(pVal(NULL, L"WORKSTATION1", NULL, NULL, 5 /* NetSetupDnsMachine */) == 0u, "WORKSTATION1 dns machine -> 0");
    CHECK(pVal(NULL, L"host.example.com", NULL, NULL, 5 /* NetSetupDnsMachine */) == 0u, "host.example.com dns machine -> 0");

    CHECK(pVal(NULL, L"host.example.com", NULL, NULL, 0u) == 87u, "nty=0 -> 87");
    CHECK(pVal(NULL, L"host.example.com", NULL, NULL, 99u) == 87u, "nty=99 -> 87");
    CHECK(pVal(NULL, L"", NULL, NULL, 99u) == 87u, "empty + nty=99 -> 87");
}

static void test_dnsapi_query_config(void)
{
    HMODULE m = LoadLibraryA("dnsapi.dll");
    DWORD (WINAPI *pQCfg)(DWORD, DWORD, LPCWSTR, PVOID, PVOID, PDWORD) = gpa(m, "DnsQueryConfig");
    CHECK(pQCfg != NULL, "DnsQueryConfig export");
    if (!pQCfg) return;

    for (DWORD cfg = 0; cfg <= 5; cfg++) {
        DWORD cb = 123;
        DWORD r = pQCfg(cfg, 0, NULL, NULL, NULL, &cb);
        CHECK(r == 14u && cb == 0u, "DnsQueryConfig(%lu, NULL) r=%lu cb=%lu", (unsigned long)cfg, (unsigned long)r, (unsigned long)cb);

        BYTE buf[64];
        cb = sizeof(buf);
        r = pQCfg(cfg, 0, NULL, NULL, buf, &cb);
        CHECK(r == 14u && cb == 0u, "DnsQueryConfig(%lu, buf) r=%lu cb=%lu", (unsigned long)cfg, (unsigned long)r, (unsigned long)cb);

        cb = 0;
        r = pQCfg(cfg, 1 /* DNS_CONFIG_FLAG_ALLOC */, NULL, NULL, NULL, &cb);
        CHECK(r == ERROR_INVALID_PARAMETER, "DnsQueryConfig(%lu, ALLOC, NULL) r=%lu", (unsigned long)cfg, (unsigned long)r);
    }

    DWORD cb = 99;
    CHECK(pQCfg(999, 0, NULL, NULL, NULL, &cb) == ERROR_INVALID_PARAMETER, "DnsQueryConfig(999) -> 87");
}

static void test_websocket_null_av(void)
{
    HMODULE m = LoadLibraryA("websocket.dll");
    HRESULT (WINAPI *pCli)(const void *, ULONG, void **) = gpa(m, "WebSocketCreateClientHandle");
    HRESULT (WINAPI *pSrv)(const void *, ULONG, void **) = gpa(m, "WebSocketCreateServerHandle");
    void (WINAPI *pDel)(void *) = gpa(m, "WebSocketDeleteHandle");
    CHECK(pCli && pSrv && pDel, "websocket exports");
    if (!pCli || !pSrv || !pDel) return;

    EXPECT_AV(pCli(NULL, 0, NULL), "WebSocketCreateClientHandle(NULL out)");
    EXPECT_AV(pSrv(NULL, 0, NULL), "WebSocketCreateServerHandle(NULL out)");

    void *h1 = NULL, *h2 = NULL;
    CHECK(pCli(NULL, 0, &h1) == S_OK && h1 != NULL, "WebSocketCreateClientHandle valid");
    CHECK(pSrv(NULL, 0, &h2) == S_OK && h2 != NULL, "WebSocketCreateServerHandle valid");
    if (h1) pDel(h1);
    if (h2) pDel(h2);
}

static void test_newdev_wow64(void)
{
    HMODULE m = LoadLibraryA("newdev.dll");
    BOOL (WINAPI *pW)(HWND, LPCWSTR, LPCWSTR, DWORD, PBOOL) = gpa(m, "UpdateDriverForPlugAndPlayDevicesW");
    BOOL (WINAPI *pA)(HWND, LPCSTR, LPCSTR, DWORD, PBOOL) = gpa(m, "UpdateDriverForPlugAndPlayDevicesA");
    CHECK(pW && pA, "newdev exports");
    if (!pW || !pA) return;

    SetLastError(0);
    BOOL rw = pW(NULL, NULL, NULL, 0, NULL);
    DWORD ew = GetLastError();
    SetLastError(0);
    BOOL ra = pA(NULL, NULL, NULL, 0, NULL);
    DWORD ea = GetLastError();
#ifdef _WIN64
    CHECK(!rw && ew == ERROR_INVALID_PARAMETER, "x64 UpdateDriverW(NULL) e=%lu", (unsigned long)ew);
    CHECK(!ra && ea == ERROR_INVALID_PARAMETER, "x64 UpdateDriverA(NULL) e=%lu", (unsigned long)ea);
#else
    CHECK(!rw && ew == 0xE0000235u, "x86 WOW64 UpdateDriverW(NULL) e=0x%08lx", (unsigned long)ew);
    CHECK(!ra && ea == 0xE0000235u, "x86 WOW64 UpdateDriverA(NULL) e=0x%08lx", (unsigned long)ea);
#endif
}

static void test_tdh_load_manifest(void)
{
    HMODULE m = LoadLibraryA("tdh.dll");
    ULONG (WINAPI *pLoad)(LPWSTR) = gpa(m, "TdhLoadManifest");
    CHECK(pLoad != NULL, "TdhLoadManifest export");
    if (!pLoad) return;

    CHECK(pLoad(NULL) == ERROR_INVALID_PARAMETER, "TdhLoadManifest(NULL) -> 87");
    CHECK(pLoad(L"") == ERROR_INVALID_PARAMETER, "TdhLoadManifest(empty) -> 87");
    CHECK(pLoad(L"Q:\\no_such_1213.man") == ERROR_PATH_NOT_FOUND, "TdhLoadManifest(missing drive) -> 3");
    CHECK(pLoad(L"C:\\no_such_dir_1213\\a.man") == ERROR_PATH_NOT_FOUND, "TdhLoadManifest(missing dir) -> 3");
    CHECK(pLoad(L"C:\\no_such_1213.man") == ERROR_FILE_NOT_FOUND, "TdhLoadManifest(missing file) -> 2");
    CHECK(pLoad(L"C:\\Windows") == ERROR_ACCESS_DENIED, "TdhLoadManifest(dir) -> 5");
}

static void test_comdlg_getfiletitle(void)
{
    HMODULE m = LoadLibraryA("comdlg32.dll");
    short (WINAPI *pW)(LPCWSTR, LPWSTR, WORD) = gpa(m, "GetFileTitleW");
    short (WINAPI *pA)(LPCSTR, LPSTR, WORD) = gpa(m, "GetFileTitleA");
    CHECK(pW && pA, "GetFileTitle exports");
    if (!pW || !pA) return;

    WCHAR wb[64];
    char ab[64];

    SetLastError(0x12345678u);
    CHECK(pW(L"", NULL, 0) == -10 && GetLastError() == 0x12345678u, "GetFileTitleW(empty, 0) -> -10");
    CHECK(pW(L"", wb, 64) == -10 && GetLastError() == 0x12345678u, "GetFileTitleW(empty, 64) -> -10");
    CHECK(pA("", NULL, 0) == -10 && GetLastError() == 0x12345678u, "GetFileTitleA(empty, 0) -> -10");
    CHECK(pA("", ab, 64) == -10 && GetLastError() == 0x12345678u, "GetFileTitleA(empty, 64) -> -10");

    CHECK(pW(L"C:\\dir\\", NULL, 0) == 4, "GetFileTitleW(C:\\dir\\, 0) -> 4");
    CHECK(pA("C:\\dir\\", NULL, 0) == 8, "GetFileTitleA(C:\\dir\\, 0) -> 8");

    memset(wb, 0, sizeof(wb));
    memset(ab, 0, sizeof(ab));
    CHECK(pW(L"C:\\dir\\", wb, 4) == 0 && wcscmp(wb, L"dir") == 0, "GetFileTitleW(C:\\dir\\, 4) -> dir");
    CHECK(pA("C:\\dir\\", ab, 4) == 0 && strcmp(ab, "dir") == 0, "GetFileTitleA(C:\\dir\\, 4) -> dir");

    memset(wb, 0, sizeof(wb));
    memset(ab, 0, sizeof(ab));
    CHECK(pW(L"C:\\dir\\", wb, 64) == 0 && wcscmp(wb, L"dir") == 0, "GetFileTitleW(C:\\dir\\, 64) -> dir");
    CHECK(pA("C:\\dir\\", ab, 64) == 0 && strcmp(ab, "dir") == 0, "GetFileTitleA(C:\\dir\\, 64) -> dir");

    CHECK(pW(L"C:\\dir\\hello.txt", NULL, 0) == 6, "GetFileTitleW(hello.txt, 0) -> 6");
    CHECK(pA("C:\\dir\\hello.txt", NULL, 0) == 10, "GetFileTitleA(hello.txt, 0) -> 10");
    CHECK(pW(L"plain.dat", NULL, 0) == 10, "GetFileTitleW(plain.dat, 0) -> 10");
    CHECK(pA("plain.dat", NULL, 0) == 10, "GetFileTitleA(plain.dat, 0) -> 10");
}

static void test_ninput_default_units(void)
{
    HMODULE m = LoadLibraryA("ninput.dll");
    HRESULT (WINAPI *pCreate)(void **) = gpa(m, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(void *) = gpa(m, "DestroyInteractionContext");
    HRESULT (WINAPI *pGet)(void *, UINT32, UINT32 *) = gpa(m, "GetPropertyInteractionContext");
    HRESULT (WINAPI *pSet)(void *, UINT32, UINT32) = gpa(m, "SetPropertyInteractionContext");
    HRESULT (WINAPI *pReset)(void *) = gpa(m, "ResetInteractionContext");
    CHECK(pCreate && pDestroy && pGet && pSet && pReset, "ninput exports");
    if (!pCreate || !pDestroy || !pGet || !pSet || !pReset) return;

    void *ctx = NULL;
    UINT32 pv = 99;
    CHECK(pCreate(&ctx) == S_OK && ctx != NULL, "CreateInteractionContext");
    if (!ctx) return;
    CHECK(pGet(ctx, 1 /* MEASUREMENT_UNITS */, &pv) == S_OK && pv == 1u, "default MEASUREMENT_UNITS=%u (want 1)", pv);
    CHECK(pSet(ctx, 1, 0) == S_OK, "Set MEASUREMENT_UNITS=0");
    CHECK(pGet(ctx, 1, &pv) == S_OK && pv == 0u, "updated MEASUREMENT_UNITS=%u (want 0)", pv);
    CHECK(pReset(ctx) == S_OK, "ResetInteractionContext");
    CHECK(pGet(ctx, 1, &pv) == S_OK && pv == 1u, "post-reset MEASUREMENT_UNITS=%u (want 1)", pv);
    CHECK(pDestroy(ctx) == S_OK, "DestroyInteractionContext");
}

static void test_dbgeng_null_av(void)
{
    static const GUID kBogus = { 0xDEADBEEF, 0x4242, 0x1040, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    static const GUID kDbgClient = { 0x27FE5639, 0x8407, 0x4F47, { 0x83,0x64,0xEE,0x11,0x8F,0xB0,0x8A,0xC8 } };
    HMODULE m = LoadLibraryA("dbgeng.dll");
    HRESULT (WINAPI *pDC)(const GUID *, void **) = gpa(m, "DebugCreate");
    HRESULT (WINAPI *pDCEx)(const GUID *, DWORD, void **) = gpa(m, "DebugCreateEx");
    CHECK(pDC && pDCEx, "dbgeng exports");
    if (!pDC || !pDCEx) return;

    EXPECT_AV(pDC(&kDbgClient, NULL), "DebugCreate(valid IID, NULL out)");
    EXPECT_AV(pDC(&kBogus, NULL), "DebugCreate(bogus IID, NULL out)");
    EXPECT_AV(pDCEx(&kDbgClient, 0, NULL), "DebugCreateEx(valid IID, NULL out)");
    EXPECT_AV(pDCEx(&kBogus, 0, NULL), "DebugCreateEx(bogus IID, NULL out)");

    void *cli = (void *)(uintptr_t)0xdead;
    CHECK(pDC(&kBogus, &cli) == (HRESULT)0x80004002u && cli == NULL, "DebugCreate(bogus IID) -> E_NOINTERFACE");
    CHECK(pDC(&kDbgClient, &cli) == S_OK && cli != NULL, "DebugCreate(valid IID) -> S_OK");
    if (cli) {
        typedef ULONG (STDMETHODCALLTYPE *rel_t)(void *);
        ((rel_t)(*(void ***)cli)[2])(cli);
    }
}

static void test_esent_default_max_sessions(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    LONG (WINAPI *pCreate)(ULONG_PTR *, LPCWSTR) = gpa(m, "JetCreateInstanceW");
    LONG (WINAPI *pSet)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, LPCWSTR) = gpa(m, "JetSetSystemParameterW");
    LONG (WINAPI *pGet)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, LPWSTR, ULONG) = gpa(m, "JetGetSystemParameterW");
    LONG (WINAPI *pGetA)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, LPSTR, ULONG) = gpa(m, "JetGetSystemParameterA");
    LONG (WINAPI *pTerm2)(ULONG_PTR, DWORD) = gpa(m, "JetTerm2");
    CHECK(pCreate && pSet && pGet && pGetA && pTerm2, "esent exports");
    if (!pCreate || !pSet || !pGet || !pGetA || !pTerm2) return;

    ULONG_PTR gval = 0;
    CHECK(pGet(0, 0, 12 /* JET_paramMaxSessions */, &gval, NULL, 0) == 0 && gval == 126u,
          "global MaxSessions=%lu (want 126)", (unsigned long)gval);

    ULONG_PTR inst = 0;
    CHECK(pCreate(&inst, L"TitW1213") == 0 && inst != 0, "JetCreateInstanceW");
    if (!inst) return;

    CHECK(pSet(&inst, 0, 99999u, 32, NULL) == -1003, "invalid param -> -1003");
    ULONG_PTR val = 0;
    CHECK(pGet(inst, 0, 12, &val, NULL, 0) == 0 && val == 126u,
          "default inst MaxSessions W=%lu (want 126)", (unsigned long)val);
    val = 0;
    CHECK(pGetA(inst, 0, 12, &val, NULL, 0) == 0 && val == 126u,
          "default inst MaxSessions A=%lu (want 126)", (unsigned long)val);

    CHECK(pSet(&inst, 0, 12, 32, NULL) == 0, "set MaxSessions=32");
    CHECK(pGet(inst, 0, 12, &val, NULL, 0) == 0 && val == 32u, "updated MaxSessions=%lu", (unsigned long)val);
    CHECK(pTerm2(inst, 0) == 0, "JetTerm2");
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);

    test_netapi32_validate_name();
    test_dnsapi_query_config();
    test_websocket_null_av();
    test_newdev_wow64();
    test_tdh_load_manifest();
    test_comdlg_getfiletitle();
    test_ninput_default_units();
    test_dbgeng_null_av();
    test_esent_default_max_sessions();

    if (vh) RemoveVectoredExceptionHandler(vh);
    printf("wave_1213_w22_s104_p3: %d checks, %d fails\n", g_checks, g_fails);
    if (g_fails != 0) return 1;
    printf("WAVE_1213 OK\n");
    return 0;
}
