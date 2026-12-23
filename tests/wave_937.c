/*
 * Wave 937 regression test: Win11 10.0.26100 parity across ETW, Token, Registry, and SCM:
 *  1. ETW: TraceQueryInformation (classes 0..30 error/retlen/handle precedence),
 *     QueryAllTracesW (count == 0 -> ERROR_MORE_DATA + >0; count1_tiny -> ERROR_SUCCESS + 0),
 *     ControlTraceW (props BufferSize check precedes control code validation).
 *  2. Token: GetTokenInformation (invalid/set-only classes before handle check, TokenAuditPolicy
 *     ERROR_PRIVILEGE_NOT_HELD, TokenElevation/TokenLinkedToken exact length, TokenHasRestrictions
 *     1-byte BOOLEAN, Win11 classes 13/15/22/30/33/34/37/39/40/41/42/43/44/47/48, x86 WoW64 quirks).
 *  3. Registry: RegGetValueW (*pdwType = 0 on missing value; conservative +2 / +4 NUL padding on
 *     NULL or undersized buffer for REG_SZ/REG_EXPAND_SZ(NOEXPAND)/REG_MULTI_SZ; exact length for
 *     expanded REG_EXPAND_SZ).
 *  4. SCM: EnumServicesStatusExW (0xFF type mask + active 0x10 & inactive 0x01/0x02 builtins),
 *     QueryServiceConfig2W (level 1 EventLog >512B, level 8 need unchanged on success, level 9
 *     ERROR_INVALID_PARAMETER + need=0, level 11 4-byte DWORD), QueryServiceStatusEx (bad handle
 *     with buf64 leaves *need unchanged).
 */
#include <windows.h>
#include <evntrace.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define SENTINEL 0xCAFEBABEu

static void test_etw(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL);
    if (!adv) return;

    typedef ULONG (WINAPI *fn_TQI)(ULONG64, ULONG, PVOID, ULONG, PULONG);
    typedef ULONG (WINAPI *fn_QAll)(PVOID *, ULONG, PULONG);
    typedef ULONG (WINAPI *fn_Ctrl)(ULONG64, LPCWSTR, PVOID, ULONG);
    fn_TQI pTQI = (fn_TQI)(void *)GetProcAddress(adv, "TraceQueryInformation");
    fn_QAll pQAll = (fn_QAll)(void *)GetProcAddress(adv, "QueryAllTracesW");
    fn_Ctrl pCtrl = (fn_Ctrl)(void *)GetProcAddress(adv, "ControlTraceW");
    CHECK(pTQI && pQAll && pCtrl);
    if (!pTQI || !pQAll || !pCtrl) return;

    BYTE buf[64];
    ULONG rl = 0;
    const ULONG64 badh = 0xDEADBEEFULL;

    /* Unsupported classes return ERROR_NOT_SUPPORTED without touching ReturnLength, even on bad handle */
    static const ULONG unsup[] = { 0, 1, 2, 3, 8, 9, 10, 12, 13, 16, 18, 19, 20, 21, 24, 26, 28, 29, 30 };
    for (size_t i = 0; i < sizeof(unsup) / sizeof(unsup[0]); i++) {
        rl = SENTINEL;
        CHECK(pTQI(0, unsup[i], buf, 64, &rl) == ERROR_NOT_SUPPORTED && rl == SENTINEL);
        rl = SENTINEL;
        CHECK(pTQI(badh, unsup[i], NULL, 0, &rl) == ERROR_NOT_SUPPORTED && rl == SENTINEL);
    }

    /* cls 4 (TraceSystemTraceEnableFlagsInfo): 32-byte PERFINFO_GROUPMASK checked before handle */
    rl = SENTINEL;
    CHECK(pTQI(0, 4, buf, 4, &rl) == ERROR_BAD_LENGTH && rl == 32);
    rl = SENTINEL;
    CHECK(pTQI(badh, 4, buf, 4, &rl) == ERROR_BAD_LENGTH && rl == 32);
    rl = SENTINEL;
    CHECK(pTQI(0, 4, buf, 64, &rl) == ERROR_WMI_INSTANCE_NOT_FOUND && rl == 32);
    rl = SENTINEL;
    CHECK(pTQI(badh, 4, buf, 64, &rl) == ERROR_WMI_INSTANCE_NOT_FOUND && rl == 32);

    /* cls 5 & 11: SessionHandle must be 0, exact 8-byte buffer */
    rl = SENTINEL;
    CHECK(pTQI(badh, 5, buf, 8, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pTQI(0, 5, buf, 64, &rl) == ERROR_BAD_LENGTH && rl == 8);
    rl = SENTINEL;
    CHECK(pTQI(0, 11, buf, 64, &rl) == ERROR_BAD_LENGTH && rl == 8);
    rl = SENTINEL;
    CHECK(pTQI(0, 11, buf, 8, &rl) == ERROR_SUCCESS && rl == 8);
    rl = SENTINEL;
    CHECK(pTQI(badh, 11, buf, 8, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);

    /* cls 6, 7, 14, 15, 17, 22, 23, 25, 27 */
    rl = SENTINEL; CHECK(pTQI(0, 6, buf, 64, &rl) == ERROR_INSUFFICIENT_BUFFER && rl == 0);
    rl = SENTINEL; CHECK(pTQI(badh, 6, buf, 64, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 7, NULL, 0, &rl) == ERROR_BAD_LENGTH && rl > 0);
    rl = SENTINEL; CHECK(pTQI(0, 7, buf, 4, &rl) == ERROR_BAD_LENGTH && rl == 0);
    rl = SENTINEL; CHECK(pTQI(0, 7, buf, 64, &rl) == ERROR_SUCCESS && rl > 0);
    rl = SENTINEL; CHECK(pTQI(0, 14, NULL, 0, &rl) == ERROR_INVALID_PARAMETER && rl == 0);
    rl = SENTINEL; CHECK(pTQI(0, 14, buf, 4, &rl) == ERROR_INVALID_PARAMETER && rl > 0);
    rl = SENTINEL; CHECK(pTQI(0, 15, buf, 64, &rl) == ERROR_BAD_LENGTH && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 17, NULL, 0, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 17, buf, 4, &rl) == 1462 /* ERROR_INCORRECT_SIZE */ && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 17, buf, 64, &rl) == ERROR_SUCCESS && rl > 0);
    rl = SENTINEL; CHECK(pTQI(0, 22, buf, 4, &rl) == ERROR_SUCCESS && rl == 4);
    rl = SENTINEL; CHECK(pTQI(0, 22, buf, 64, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 23, buf, 4, &rl) == ERROR_INVALID_PARAMETER && rl == 0);
    rl = SENTINEL; CHECK(pTQI(0, 25, buf, 4, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL; CHECK(pTQI(0, 25, buf, 64, &rl) == ERROR_PRIVILEGE_NOT_HELD && rl == 0);
    rl = SENTINEL; CHECK(pTQI(0, 27, NULL, 0, &rl) == ERROR_SUCCESS && rl == 0);
    rl = SENTINEL; CHECK(pTQI(badh, 27, NULL, 0, &rl) == ERROR_INVALID_PARAMETER && rl == SENTINEL);

    /* QueryAllTracesW */
    EVENT_TRACE_PROPERTIES tiny;
    memset(&tiny, 0, sizeof tiny);
    tiny.Wnode.BufferSize = 16;
    PVOID arr[1] = { &tiny };
    ULONG sc = SENTINEL;
    CHECK(pQAll(NULL, 0, &sc) == ERROR_MORE_DATA && sc > 0);
    sc = SENTINEL;
    CHECK(pQAll(arr, 0, &sc) == ERROR_MORE_DATA && sc > 0);
    sc = SENTINEL;
    CHECK(pQAll(arr, 1, &sc) == ERROR_SUCCESS && sc == 0);
    sc = SENTINEL;
    arr[0] = NULL;
    CHECK(pQAll(arr, 1, &sc) == ERROR_INVALID_PARAMETER && sc == SENTINEL);

    /* ControlTraceW: BufferSize validation precedes control code check */
    CHECK(pCtrl(0, L"TitaniaNoSuchEtw937", &tiny, 6) == ERROR_BAD_LENGTH);
}

static void test_token(void)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok) && tok);
    if (!tok) return;

    HANDLE bad = (HANDLE)(uintptr_t)0xDEAD0u;
    BYTE buf[4096];
    DWORD rl = 0;

    /* Invalid/set-only classes fail ERROR_INVALID_PARAMETER before handle check */
    static const int inv[] = { 0, 14, 35, 36, 38, 45, 46, 50, 51 };
    for (size_t i = 0; i < sizeof(inv) / sizeof(inv[0]); i++) {
        rl = SENTINEL;
        SetLastError(0);
        CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)inv[i], buf, 256, &rl)
              && GetLastError() == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    }

    /* TokenAuditPolicy (16): ERROR_PRIVILEGE_NOT_HELD before handle check */
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)16, buf, 256, &rl)
          && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && rl == SENTINEL);

    /* TokenElevation (20): *ret = 4 and exact len == 4 before handle check */
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)20, buf, 256, &rl)
          && GetLastError() == ERROR_BAD_LENGTH && rl == 4);
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)20, NULL, 0, &rl)
          && GetLastError() == ERROR_BAD_LENGTH && rl == 4);
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)20, buf, 4, &rl)
          && GetLastError() == ERROR_INVALID_HANDLE && rl == 4);
    rl = SENTINEL;
    CHECK(GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)20, buf, 4, &rl) && rl == 4);

    /* TokenLinkedToken (19): exact sizeof(HANDLE) after handle check */
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)19, buf, 256, &rl)
          && GetLastError() == ERROR_BAD_LENGTH && rl == sizeof(HANDLE));

    /* TokenHasRestrictions (21): 1-byte BOOLEAN */
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)21, NULL, 0, &rl)
          && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl == 1);
    buf[0] = 0xAA; rl = SENTINEL;
    CHECK(GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)21, buf, 4, &rl) && rl == 1 && buf[0] == 0);

    /* Win11 classes 13, 15, 22, 30, 33, 34, 37, 39, 40(x64), 41, 42, 43, 44, 47, 48 */
    static const int dw_cls[] = { 15, 42, 47, 48 };
    for (size_t i = 0; i < sizeof(dw_cls) / sizeof(dw_cls[0]); i++) {
        rl = SENTINEL; SetLastError(0);
        CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)dw_cls[i], NULL, 0, &rl)
              && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl == 4);
        CHECK(GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)dw_cls[i], buf, 4, &rl) && rl == 4);
    }
    rl = SENTINEL; SetLastError(0);
#ifdef _WIN64
    CHECK(GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)40, buf, 4, &rl) && rl == 4);
#else
    CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)40, buf, 4, &rl)
          && GetLastError() == ERROR_INVALID_PARAMETER && rl == SENTINEL);
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)49, NULL, 0, &rl)
          && GetLastError() == ERROR_INVALID_PARAMETER && rl != SENTINEL && rl > 0);
    rl = SENTINEL; SetLastError(0);
    CHECK(!GetTokenInformation(bad, (TOKEN_INFORMATION_CLASS)1, NULL, 0, &rl)
          && GetLastError() == ERROR_INVALID_HANDLE && rl != SENTINEL && rl > 0);
#endif
    static const int var_cls[] = { 13, 22, 30, 33, 34, 37, 39, 41, 43, 44 };
    for (size_t i = 0; i < sizeof(var_cls) / sizeof(var_cls[0]); i++) {
        rl = SENTINEL; SetLastError(0);
        CHECK(!GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)var_cls[i], NULL, 0, &rl)
              && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl > 0);
        CHECK(GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)var_cls[i], buf, sizeof buf, &rl) && rl > 0);
    }

    CloseHandle(tok);
}

static void test_registry(void)
{
    static const WCHAR sub[] = L"Software\\TitaniaWave937Tmp";
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk);
    if (!hk) return;

    static const WCHAR v_sz[] = L"hello";
    static const WCHAR v_expsz[] = L"%TT_UNSET_W937_VAR%\\x";
    static const WCHAR v_msz[] = L"aa\0bb\0";
    CHECK(RegSetValueExW(hk, L"sz", 0, REG_SZ, (const BYTE *)v_sz, sizeof v_sz) == 0);
    CHECK(RegSetValueExW(hk, L"expsz", 0, REG_EXPAND_SZ, (const BYTE *)v_expsz, sizeof v_expsz) == 0);
    CHECK(RegSetValueExW(hk, L"msz", 0, REG_MULTI_SZ, (const BYTE *)v_msz, sizeof v_msz) == 0);

    BYTE buf[128];
    DWORD typ = SENTINEL, cb = 0;

    /* Missing value clears *pdwType to 0 (REG_NONE) */
    typ = SENTINEL; cb = sizeof buf;
    CHECK(RegGetValueW(hk, NULL, L"missing", RRF_RT_ANY, &typ, buf, &cb) == ERROR_FILE_NOT_FOUND && typ == 0);
    /* Invalid flags == 0 leaves *pdwType untouched */
    typ = SENTINEL; cb = sizeof buf;
    CHECK(RegGetValueW(hk, NULL, L"missing", 0, &typ, buf, &cb) == ERROR_INVALID_PARAMETER && typ == SENTINEL);

    /* REG_SZ: +2 padding on NULL or undersized buf (W), exact strlen+1 (6) on NULL (A), exact 12 on sufficient buf (W) */
    typ = SENTINEL; cb = 0;
    CHECK(RegGetValueW(hk, NULL, L"sz", RRF_RT_REG_SZ, &typ, NULL, &cb) == 0 && typ == REG_SZ && cb == 14);
    typ = SENTINEL; cb = 0;
    CHECK(RegGetValueA(hk, NULL, "sz", RRF_RT_REG_SZ, &typ, NULL, &cb) == 0 && typ == REG_SZ && cb == 6);
    typ = SENTINEL; cb = 2;
    CHECK(RegGetValueW(hk, NULL, L"sz", RRF_RT_REG_DWORD, &typ, buf, &cb) == ERROR_UNSUPPORTED_TYPE && typ == REG_SZ && cb == 14);
    typ = SENTINEL; cb = sizeof buf;
    CHECK(RegGetValueW(hk, NULL, L"sz", RRF_RT_REG_SZ, &typ, buf, &cb) == 0 && typ == REG_SZ && cb == 12);

    /* REG_MULTI_SZ: +4 padding on NULL or undersized buf, exact 14 on sufficient buf */
    typ = SENTINEL; cb = 0;
    CHECK(RegGetValueW(hk, NULL, L"msz", RRF_RT_REG_MULTI_SZ, &typ, NULL, &cb) == 0 && typ == REG_MULTI_SZ && cb == 18);
    typ = SENTINEL; cb = 2;
    CHECK(RegGetValueW(hk, NULL, L"msz", RRF_RT_REG_MULTI_SZ, &typ, buf, &cb) == ERROR_MORE_DATA && typ == REG_MULTI_SZ && cb == 18);
    typ = SENTINEL; cb = sizeof buf;
    CHECK(RegGetValueW(hk, NULL, L"msz", RRF_RT_REG_MULTI_SZ, &typ, buf, &cb) == 0 && typ == REG_MULTI_SZ && cb == 14);

    /* REG_EXPAND_SZ: exact expanded size without RRF_NOEXPAND, +2 with RRF_NOEXPAND */
    typ = SENTINEL; cb = 2;
    CHECK(RegGetValueW(hk, NULL, L"expsz", RRF_RT_REG_SZ, &typ, buf, &cb) == ERROR_MORE_DATA && typ == REG_SZ && cb == sizeof v_expsz);
    typ = SENTINEL; cb = 0;
    CHECK(RegGetValueW(hk, NULL, L"expsz", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &typ, NULL, &cb) == 0 && typ == REG_EXPAND_SZ && cb == sizeof v_expsz + sizeof(WCHAR));

    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
}

static void test_scm(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    if (!scm) return;

    DWORD need = 0, cnt = 0, resume = 0;
    /* EnumServicesStatusExW: 0xFF type mask accepted; inactive drivers and active own-process present */
    static const struct { DWORD type; DWORD state; } enums[] = {
        { 0x01, SERVICE_INACTIVE },
        { 0x02, SERVICE_INACTIVE },
        { 0x03, SERVICE_INACTIVE },
        { 0x10, SERVICE_ACTIVE },
        { 0xFF, SERVICE_ACTIVE },
        { 0xFF, SERVICE_INACTIVE },
        { 0xFF, SERVICE_STATE_ALL },
    };
    for (size_t i = 0; i < sizeof(enums) / sizeof(enums[0]); i++) {
        need = SENTINEL; cnt = 0; resume = 0; SetLastError(0);
        CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, enums[i].type, enums[i].state,
                                     NULL, 0, &need, &cnt, &resume, NULL)
              && GetLastError() == ERROR_MORE_DATA && need > 0);
    }

    SC_HANDLE svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    CHECK(svc != NULL);
    if (svc) {
        BYTE buf[512];
        SC_HANDLE bad = (SC_HANDLE)(uintptr_t)0xDEAD0u;

        /* Level 1: EventLog real description exceeds 512 bytes */
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceConfig2W(svc, 1, buf, sizeof buf, &need)
              && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 512);

        /* Level 8: *need unchanged on success */
        need = SENTINEL;
        CHECK(QueryServiceConfig2W(svc, 8, buf, sizeof buf, &need) && need == SENTINEL);

        /* Level 9: ERROR_INVALID_PARAMETER + need=0 on valid svc, ERROR_INVALID_HANDLE on bad */
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceConfig2W(svc, 9, buf, sizeof buf, &need)
              && GetLastError() == ERROR_INVALID_PARAMETER && need == 0);
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceConfig2W(bad, 9, buf, sizeof buf, &need)
              && GetLastError() == ERROR_INVALID_HANDLE && need == SENTINEL);

        /* Level 11: one byte (Windows 11 26100, win-26100-q1440 own-tests/classified.tsv: need is 1 in both calls) */
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceConfig2W(svc, 11, NULL, 0, &need)
              && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 1);
        need = SENTINEL;
        CHECK(QueryServiceConfig2W(svc, 11, buf, 4, &need) && need == 1);
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceConfig2W(bad, 11, buf, 4, &need)
              && GetLastError() == ERROR_INVALID_HANDLE && need == SENTINEL);

        /* QueryServiceStatusEx: bad handle with sufficient buffer leaves *need unchanged */
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceStatusEx(bad, SC_STATUS_PROCESS_INFO, buf, 64, &need)
              && GetLastError() == ERROR_INVALID_HANDLE && need == SENTINEL);
        need = SENTINEL; SetLastError(0);
        CHECK(!QueryServiceStatusEx(bad, SC_STATUS_PROCESS_INFO, buf, 4, &need)
              && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 36);

        CloseServiceHandle(svc);
    }

    CloseServiceHandle(scm);
}

int main(void)
{
    test_etw();
    test_token();
    test_registry();
    test_scm();
    if (fails) { printf("WAVE_937 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_937 OK\n");
    return 0;
}
