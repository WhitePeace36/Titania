/*
 * Wave 1181: Win11 26100 parity regression tests for Wave #19 sweep97
 *            Domain 1 (s97_setup_shell), Domain 2 (s97_ole_comctl_dwm),
 *            and Domain 5 (s97_ac_sec_net_vm).
 *
 * Covers every adapted behavior + edge cases on both x86_64 and i386:
 *  1. setupapi: SetupInstallLogCreateEventGroup(NULL) -> ERROR_INVALID_DATA (13);
 *     SetupInstallLogCloseEventGroup(token, status) arg order;
 *     pSetupCreateTextLogSectionW/A BOOL return + flags==0 -> FALSE/0 + unreadable AV;
 *     PnpEnumDrpFile(NULL) -> AV; PnpIsFile{AclIntact,ContentIntact,PnpDriver} -> TRUE/e0/FALSE;
 *     PnpRepairWindowsProtectedDriver(NULL) -> ERROR_BAD_ARGUMENTS (160), file -> ERROR_FILE_NOT_FOUND (2);
 *     pSetupDoLastKnownGoodBackup(NULL -> 123, first non-NULL -> 1150, next -> preserve LastError);
 *     pSetupUninstallCatalog(NULL -> AV, path -> 0 without deleting caller file).
 *  2. shell32: PrintersGetCommand_RunDLLW read-only literal with ',' -> AV, writable buf ok;
 *     SHELL32_StampIconForFile(NULL out) -> AV; SHELL32_ShowHideIconOnlyOnDesktop(NULL) -> AV;
 *     SHELL32_GetDPIAdjustedLogicalSize returns scaled int directly;
 *     SHELL32_VerifySaferTrust -> S_OK; SHUpdateRecycleBinIcon -> S_FALSE (1).
 *  3. ole32/combase/usrmarshal: WriteStorageProperties/ReadStorageProperties(NULL stg) -> AV;
 *     CLIPFORMAT_UserSize (+4 on x64 for all contexts, by-name marshaling for LOCAL & DIFFERENTMACHINE).
 *  4. comctl32: #383 DoReaderMode (NULL/NULL-pfnScroll -> AV, bad cbSize/NULL hwnd preserve LastError,
 *     invalid hwnd -> ERROR_INVALID_WINDOW_HANDLE 1400); #389 SHGetProcessDword -> 0.
 *  5. dwmapi: #136 DwmpAllocateSecurityDescriptor(NULL out) -> AV;
 *     #112 DwmpSetGraphicsStreamTransformHint & DwmGetGraphicsStreamTransformHint -> DWM_E_COMPOSITIONDISABLED;
 *     #114 DwmpQueryThumbnailType invalid -> E_INVALIDARG (leaves *pType untouched), valid -> S_OK (*pType == 2);
 *     #118 DwmpGetAssessment -> DWM_E_COMPOSITIONDISABLED; #119 DwmpGetAssessmentUsage -> E_INVALIDARG.
 *  6. ntdll: ApiSetQueryApiSetPresenceEx NULL/RO pointer -> AV;
 *     RtlUnicodeStringToAnsiString(MaxLen=0) -> STATUS_BUFFER_OVERFLOW leaving dst->Length untouched;
 *     NtQuerySystemInformation(88) i386 WoW64 short len with cur_pid -> STATUS_INFO_LENGTH_MISMATCH + ret=12.
 *  7. security/bcrypt/wintrust: CheckTokenMembership(+Ex) RO IsMember -> AV, NA sid -> ERROR_NOACCESS;
 *     BCryptEncrypt chained GCM NULL pbIV -> AV, chained CCM NULL pbIV / non-chained pbMacContext -> C000000D;
 *     BCryptDuplicateKey on RSA asymmetric key -> STATUS_NOT_SUPPORTED (0xC00000BB);
 *     WinVerifyTrust WTD_CHOICE_CERT NULL pCert / NULL psCertContext -> ERROR_INVALID_PARAMETER (0x57).
 * Prints WAVE_1181 OK.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static jmp_buf g_av_jb;

static LONG CALLBACK w1181_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}

#define CHECK_AV(expr, msg) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, msg " (exc=0x%08lx)", (unsigned long)g_av_code); \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_T;
typedef struct { USHORT Length, MaximumLength; PSTR  Buffer; } ASTR_T;
typedef struct { HANDLE ProcessId; USTR_T ImageName; } PII_T;
typedef struct { double S_11, S_12, S_21, S_22, DX, DY; } MIL_MAT_T;
typedef struct {
    UINT cbSize; HWND hwnd; DWORD fFlags; RECT *prc;
    void *pfnScroll; void *pfnTranslateDispatch; LPARAM lParam;
} RM_INFO_T;

static BOOL CALLBACK dummy_scroll(void *p, int dx, int dy) { (void)p; (void)dx; (void)dy; return TRUE; }

static void test_d1_setup_shell(void *noacc)
{
    HMODULE msa = LoadLibraryA("setupapi.dll");
    HMODULE msh = LoadLibraryA("shell32.dll");
    CHECK(msa && msh, "LoadLibrary setupapi/shell32");
    if (!msa || !msh) return;

    BOOL  (WINAPI *pCreateGrp)(uint64_t, DWORD, DWORD, uint64_t *) = (void *)GetProcAddress(msa, "SetupInstallLogCreateEventGroup");
    BOOL  (WINAPI *pCloseGrp)(uint64_t, DWORD) = (void *)GetProcAddress(msa, "SetupInstallLogCloseEventGroup");
    DWORD (WINAPI *pCreateSecW)(const WCHAR *, DWORD, const WCHAR *, uint64_t *) = (void *)GetProcAddress(msa, "pSetupCreateTextLogSectionW");
    DWORD (WINAPI *pCloseSec)(uint64_t, DWORD) = (void *)GetProcAddress(msa, "pSetupCloseTextLogSection");
    DWORD (WINAPI *pEnumDrp)(void *, void *) = (void *)GetProcAddress(msa, "PnpEnumDrpFile");
    BOOL  (WINAPI *pAcl)(const WCHAR *, BOOL *) = (void *)GetProcAddress(msa, "PnpIsFileAclIntact");
    BOOL  (WINAPI *pCnt)(const WCHAR *, BOOL *) = (void *)GetProcAddress(msa, "PnpIsFileContentIntact");
    BOOL  (WINAPI *pDrv)(const WCHAR *, BOOL *) = (void *)GetProcAddress(msa, "PnpIsFilePnpDriver");
    DWORD (WINAPI *pRep)(const WCHAR *) = (void *)GetProcAddress(msa, "PnpRepairWindowsProtectedDriver");
    BOOL  (WINAPI *pLkg)(const WCHAR *, DWORD) = (void *)GetProcAddress(msa, "pSetupDoLastKnownGoodBackup");
    DWORD (WINAPI *pCat)(const WCHAR *) = (void *)GetProcAddress(msa, "pSetupUninstallCatalog");

    SetLastError(0);
    CHECK(pCreateGrp && !pCreateGrp(0, 0, 0, NULL) && GetLastError() == ERROR_INVALID_DATA, "CreateEventGroup NULL -> e13");
    uint64_t tok = 0;
    CHECK(pCreateGrp && pCreateGrp(0, 0, 0, &tok) && tok != 0, "CreateEventGroup valid");
    SetLastError(0);
    CHECK(pCloseGrp && !pCloseGrp(0, (DWORD)tok) && GetLastError() == ERROR_INVALID_PARAMETER, "CloseEventGroup(0, grp) -> e87");
    CHECK(pCloseGrp && pCloseGrp(tok, 0), "CloseEventGroup(tok, 0) ok");
    CHECK(pCloseGrp && !pCloseGrp(tok, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CloseEventGroup double close -> e87");

    uint64_t st = 0x55;
    CHECK(pCreateSecW && pCreateSecW(L"sec", 0, NULL, NULL) == 0, "CreateTextLogSectionW NULL out -> 0");
    CHECK(pCreateSecW && pCreateSecW(L"sec", 0, L"a.inf", &st) == 0 && st == 0, "CreateTextLogSectionW flags=0 -> 0");
    CHECK_AV(pCreateSecW((const WCHAR *)noacc, 0, NULL, &st), "CreateTextLogSectionW noacc -> AV");
    CHECK(pCloseSec && pCloseSec(0, 0) == 0, "CloseTextLogSection(0) -> 0");

    CHECK_AV(pEnumDrp(NULL, NULL), "PnpEnumDrpFile(NULL) -> AV");
    BOOL fl = TRUE;
    SetLastError(99);
    CHECK(pAcl(NULL, &fl) && fl == TRUE && GetLastError() == 0, "PnpIsFileAclIntact(NULL) preserves flag");
    CHECK(pCnt(L"C:\\no_such_w1181.dat", &fl) && fl == FALSE && GetLastError() == 0, "PnpIsFileContentIntact missing");
    fl = TRUE;
    CHECK(pDrv(L"C:\\no_such_w1181.dat", &fl) && fl == FALSE && GetLastError() == 0, "PnpIsFilePnpDriver missing");
    CHECK(pRep(NULL) == ERROR_BAD_ARGUMENTS, "PnpRepair(NULL) -> 160");
    CHECK(pRep(L"C:\\Windows\\System32\\kernel32.dll") == ERROR_FILE_NOT_FOUND, "PnpRepair -> 2");

    SetLastError(0);
    CHECK(!pLkg(NULL, 0) && GetLastError() == ERROR_INVALID_NAME, "LKG(NULL) -> 123");
    SetLastError(0);
    CHECK(!pLkg(L"C:\\no_such_w1181.dat", 0) && GetLastError() == ERROR_OLD_WIN_VERSION, "LKG first -> 1150");
    SetLastError(0);
    CHECK(!pLkg(L"C:\\no_such_w1181.dat", 0) && GetLastError() == 0, "LKG second preserves LastError");

    WCHAR tdir[MAX_PATH] = { 0 }, tf[MAX_PATH] = { 0 };
    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"w81", 0, tf)) {
        CHECK_AV(pCat(NULL), "pSetupUninstallCatalog(NULL) -> AV");
        CHECK(pCat(tf) == 0 && GetFileAttributesW(tf) != INVALID_FILE_ATTRIBUTES, "pSetupUninstallCatalog preserves caller file");
        DeleteFileW(tf);
    }

    void (WINAPI *pPrnW)(HWND, HINSTANCE, const WCHAR *, int) = (void *)GetProcAddress(msh, "PrintersGetCommand_RunDLLW");
    HRESULT (WINAPI *pStamp)(const WCHAR *, HICON, HICON *) = (void *)GetProcAddress(msh, "SHELL32_StampIconForFile");
    int (WINAPI *pDpi)(HWND, int, int) = (void *)GetProcAddress(msh, "SHELL32_GetDPIAdjustedLogicalSize");
    HRESULT (WINAPI *pDesk)(const GUID *) = (void *)GetProcAddress(msh, "SHELL32_ShowHideIconOnlyOnDesktop");
    HRESULT (WINAPI *pTrust)(const WCHAR *, HANDLE, HWND, DWORD, DWORD *) = (void *)GetProcAddress(msh, "SHELL32_VerifySaferTrust");
    HRESULT (WINAPI *pRb)(void) = (void *)GetProcAddress(msh, "SHUpdateRecycleBinIcon");

    /* Read-only literal with ',' faults in PrintersGetCommand_RunDLLW; writable buffer does not */
    CHECK_AV(pPrnW(NULL, NULL, L"not_a_num,w1181", SW_HIDE), "PrintersGetCommand_RunDLLW ro literal -> AV");
    {
        WCHAR wcmd[] = L"not_a_num,w1181";
        pPrnW(NULL, NULL, wcmd, SW_HIDE);
    }
    CHECK_AV(pStamp(L"C:\\a.txt", NULL, NULL), "StampIconForFile NULL out -> AV");
    CHECK_AV(pDesk(NULL), "ShowHideIconOnlyOnDesktop NULL -> AV");
    CHECK(pDpi(NULL, 24, 0) == 24 && pDpi(NULL, 96, 0) == 96, "GetDPIAdjustedLogicalSize returns scaled int");
    DWORD tr = 99;
    CHECK(pTrust(NULL, NULL, NULL, 0, &tr) == S_OK && pTrust((const WCHAR *)noacc, NULL, NULL, 0, &tr) == S_OK, "VerifySaferTrust S_OK");
    CHECK(pRb() == S_FALSE, "SHUpdateRecycleBinIcon S_FALSE");

    FreeLibrary(msh);
    FreeLibrary(msa);
}

static void test_d2_ole_comctl_dwm_apiset(void *ro, void *noacc)
{
    HMODULE mole = LoadLibraryA("ole32.dll");
    HMODULE mcc  = LoadLibraryA("comctl32.dll");
    HMODULE mdwm = LoadLibraryA("dwmapi.dll");
    HMODULE mnt  = GetModuleHandleW(L"ntdll.dll");
    CHECK(mole && mcc && mdwm && mnt, "LoadLibrary D2 modules");
    if (!mole || !mcc || !mdwm || !mnt) return;

    HRESULT (WINAPI *pWProps)(void *, const GUID *, DWORD, ULONG, const void *, const void *) = (void *)GetProcAddress(mole, "WriteStorageProperties");
    ULONG (WINAPI *pCfSz)(ULONG *, ULONG, CLIPFORMAT *) = (void *)GetProcAddress(mole, "CLIPFORMAT_UserSize");
    BYTE *(WINAPI *pCfM)(ULONG *, BYTE *, CLIPFORMAT *) = (void *)GetProcAddress(mole, "CLIPFORMAT_UserMarshal");
    BYTE *(WINAPI *pCfU)(ULONG *, BYTE *, CLIPFORMAT *) = (void *)GetProcAddress(mole, "CLIPFORMAT_UserUnmarshal");
    static const GUID kFmt = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    CHECK_AV(pWProps(NULL, &kFmt, 0, 0, NULL, NULL), "WriteStorageProperties(NULL) -> AV");

    /* CLIPFORMAT_UserSize: x64 adds +4 for all contexts; LOCAL marshals registered formats by name */
    ULONG fl_in = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
    ULONG fl_loc = MAKELONG(MSHCTX_LOCAL, NDR_LOCAL_DATA_REPRESENTATION);
    CLIPFORMAT std_cf = CF_TEXT;
    ULONG base_want = (sizeof(void *) == 8) ? 12u : 8u;
    CHECK(pCfSz(&fl_in, 0, &std_cf) == base_want, "CLIPFORMAT_UserSize INPROC CF_TEXT=%lu", (unsigned long)pCfSz(&fl_in, 0, &std_cf));
    CHECK(pCfSz(&fl_loc, 0, &std_cf) == base_want, "CLIPFORMAT_UserSize LOCAL CF_TEXT=%lu", (unsigned long)pCfSz(&fl_loc, 0, &std_cf));
    CLIPFORMAT reg_cf = (CLIPFORMAT)RegisterClipboardFormatA("W1181_CF_11");
    ULONG rsz = pCfSz(&fl_loc, 2, &reg_cf);
    /* align4(2)=4, wire=4+8+12+(11+1)*2=48; x64 sz=52, x86 sz=48 */
    ULONG want_rsz = (sizeof(void *) == 8) ? 52u : 48u;
    CHECK(rsz == want_rsz, "CLIPFORMAT_UserSize LOCAL reg got %lu want %lu", (unsigned long)rsz, (unsigned long)want_rsz);
    {
        unsigned char buf[128];
        memset(buf, 0xCC, sizeof(buf));
        BYTE *end = pCfM(&fl_loc, buf + 2, &reg_cf);
        CHECK((ULONG)(end - buf) == 48u, "CLIPFORMAT_UserMarshal LOCAL reg w=%lu", (unsigned long)(end - buf));
        CLIPFORMAT cf2 = 0;
        BYTE *uend = pCfU(&fl_loc, buf + 2, &cf2);
        CHECK((ULONG)(uend - buf) == 48u && cf2 == reg_cf, "CLIPFORMAT_UserUnmarshal LOCAL reg");
    }

    /* comctl32 #383 DoReaderMode & #389 SHGetProcessDword */
    void  (WINAPI *pRM)(const RM_INFO_T *) = (void *)GetProcAddress(mcc, MAKEINTRESOURCEA(383));
    DWORD (WINAPI *pGPD)(DWORD, LONG) = (void *)GetProcAddress(mcc, MAKEINTRESOURCEA(389));
    CHECK_AV(pRM(NULL), "DoReaderMode(NULL) -> AV");
    {
        RM_INFO_T ri = { 0 };
        SetLastError(0);
        pRM(&ri);
        CHECK(GetLastError() == 0, "DoReaderMode bad cbSize preserves LastError");
        ri.cbSize = sizeof(ri);
        ri.hwnd = NULL;
        ri.pfnScroll = (void *)dummy_scroll;
        SetLastError(0);
        pRM(&ri);
        CHECK(GetLastError() == 0, "DoReaderMode NULL hwnd preserves LastError");
        ri.hwnd = (HWND)(uintptr_t)0x00123456u;
        SetLastError(0);
        pRM(&ri);
        CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DoReaderMode bad hwnd -> 1400 (got %lu)", GetLastError());
        HWND hw = CreateWindowA("STATIC", "w1181_rm", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        if (hw) {
            ri.hwnd = hw;
            ri.pfnScroll = NULL;
            CHECK_AV(pRM(&ri), "DoReaderMode NULL pfnScroll -> AV");
            DestroyWindow(hw);
        }
    }
    CHECK(pGPD(0, -4) == 0 && pGPD(GetCurrentProcessId(), -4) == 0, "SHGetProcessDword -> 0");

    /* dwmapi #136/#112/#114/#118/#119 */
    HRESULT (WINAPI *pAllocSD)(DWORD, void **) = (void *)GetProcAddress(mdwm, MAKEINTRESOURCEA(136));
    HRESULT (WINAPI *pSetXf)(UINT, const MIL_MAT_T *) = (void *)GetProcAddress(mdwm, MAKEINTRESOURCEA(112));
    HRESULT (WINAPI *pGetXf)(UINT, MIL_MAT_T *) = (void *)GetProcAddress(mdwm, "DwmGetGraphicsStreamTransformHint");
    HRESULT (WINAPI *pRegTh)(HWND, HWND, HANDLE *) = (void *)GetProcAddress(mdwm, "DwmRegisterThumbnail");
    HRESULT (WINAPI *pUnregTh)(HANDLE) = (void *)GetProcAddress(mdwm, "DwmUnregisterThumbnail");
    HRESULT (WINAPI *pQTh)(HANDLE, DWORD *) = (void *)GetProcAddress(mdwm, MAKEINTRESOURCEA(114));
    HRESULT (WINAPI *pGetAs)(DWORD *) = (void *)GetProcAddress(mdwm, "DwmpGetAssessment");
    HRESULT (WINAPI *pGetAsU)(DWORD *) = (void *)GetProcAddress(mdwm, "DwmpGetAssessmentUsage");
    CHECK_AV(pAllocSD(0, NULL), "DwmpAllocateSecurityDescriptor(NULL) -> AV");
    MIL_MAT_T m = { 1, 0, 0, 1, 0, 0 };
    CHECK(pSetXf(0, NULL) == (HRESULT)0x80263001 && pSetXf(0, &m) == (HRESULT)0x80263001 && pGetXf(0, &m) == (HRESULT)0x80263001,
          "GraphicsStreamTransformHint -> DWM_E_COMPOSITIONDISABLED");
    DWORD tt = 99;
    CHECK(pQTh(NULL, &tt) == E_INVALIDARG && tt == 99, "DwmpQueryThumbnailType(NULL) -> E_INVALIDARG unchanged");
    HWND h1 = CreateWindowA("STATIC", "d1", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    HWND h2 = CreateWindowA("STATIC", "d2", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    if (h1 && h2) {
        HANDLE th = NULL;
        if (SUCCEEDED(pRegTh(h1, h2, &th)) && th) {
            CHECK(pQTh(th, &tt) == S_OK && tt == 2, "DwmpQueryThumbnailType valid -> t2");
            pUnregTh(th);
            tt = 99;
            CHECK(pQTh(th, &tt) == E_INVALIDARG && tt == 99, "DwmpQueryThumbnailType closed -> E_INVALIDARG unchanged");
        }
    }
    if (h1) DestroyWindow(h1);
    if (h2) DestroyWindow(h2);
    DWORD av = 0;
    CHECK(pGetAs(NULL) == (HRESULT)0x80263001 && pGetAs(&av) == (HRESULT)0x80263001 && pGetAsU(&av) == E_INVALIDARG,
          "DwmpGetAssessment / Usage");

    /* ntdll ApiSetQueryApiSetPresenceEx */
    LONG (WINAPI *pApiEx)(const USTR_T *, BOOLEAN *, BOOLEAN *) = (void *)GetProcAddress(mnt, "ApiSetQueryApiSetPresenceEx");
    WCHAR foo[] = L"foo";
    USTR_T ufoo = { 6, 8, foo };
    BOOLEAN ins = 0xAA, pres = 0xBB;
    CHECK_AV(pApiEx(NULL, &ins, &pres), "ApiSetQueryApiSetPresenceEx(NULL ns) -> AV");
    CHECK_AV(pApiEx(&ufoo, NULL, &pres), "ApiSetQueryApiSetPresenceEx(NULL ins) -> AV");
    CHECK_AV(pApiEx(&ufoo, &ins, NULL), "ApiSetQueryApiSetPresenceEx(NULL pres) -> AV");
    CHECK_AV(pApiEx(&ufoo, (BOOLEAN *)ro, &pres), "ApiSetQueryApiSetPresenceEx(RO ins) -> AV");
    CHECK_AV(pApiEx(&ufoo, &ins, (BOOLEAN *)ro), "ApiSetQueryApiSetPresenceEx(RO pres) -> AV");
    CHECK_AV(pApiEx((const USTR_T *)noacc, &ins, &pres), "ApiSetQueryApiSetPresenceEx(NA ns) -> AV");

    FreeLibrary(mdwm);
    FreeLibrary(mcc);
    FreeLibrary(mole);
}

static void test_d5_ac_sec_bcrypt_wvt(void *ro, void *noacc)
{
    HMODULE mnt  = GetModuleHandleW(L"ntdll.dll");
    HMODULE mkb  = GetModuleHandleW(L"kernelbase.dll");
    HMODULE madv = LoadLibraryA("advapi32.dll");
    HMODULE mbcr = LoadLibraryA("bcrypt.dll");
    HMODULE mwt  = LoadLibraryA("wintrust.dll");
    CHECK(mnt && mkb && madv && mbcr && mwt, "LoadLibrary D5 modules");
    if (!mnt || !mkb || !madv || !mbcr || !mwt) return;

    /* RtlUnicodeStringToAnsiString(MaxLen=0) preserves Length */
    LONG (WINAPI *pU2A)(ASTR_T *, const USTR_T *, BOOLEAN) = (void *)GetProcAddress(mnt, "RtlUnicodeStringToAnsiString");
    WCHAR hw[] = L"hello";
    USTR_T src = { 10, 12, hw };
    char ab[8] = "ZZZZZZZ";
    ASTR_T dst = { 99, 0, ab };
    CHECK(pU2A(&dst, &src, FALSE) == (LONG)0x80000005u && dst.Length == 99 && ab[0] == 'Z',
          "RtlUnicodeStringToAnsiString(MaxLen=0) preserves Length=99 (got %u)", (unsigned)dst.Length);

    /* NtQuerySystemInformation(88) short len -> C0000004 + ret=sizeof(PII_T) on both x64 and i386 */
    LONG (WINAPI *pQsi)(ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(mnt, "NtQuerySystemInformation");
    PII_T pii;
    memset(&pii, 0, sizeof(pii));
    pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    ULONG rl = 0;
    CHECK(pQsi(88, &pii, 0, &rl) == (LONG)0xC0000004u && rl == sizeof(pii), "QSI(88, len=0) -> C0000004");
    rl = 0;
    CHECK(pQsi(88, &pii, (ULONG)sizeof(pii) - 1u, &rl) == (LONG)0xC0000004u && rl == sizeof(pii), "QSI(88, len=sz-1) -> C0000004");

    /* CheckTokenMembership(+Ex): RO IsMember -> AV, NA sid -> ERROR_NOACCESS */
    BOOL (WINAPI *pCwk)(WELL_KNOWN_SID_TYPE, PSID, PSID, DWORD *) = (void *)GetProcAddress(madv, "CreateWellKnownSid");
    BOOL (WINAPI *pCtm)(HANDLE, PSID, PBOOL) = (void *)GetProcAddress(madv, "CheckTokenMembership");
    BOOL (WINAPI *pCtme)(HANDLE, PSID, DWORD, PBOOL) = (void *)GetProcAddress(mkb, "CheckTokenMembershipEx");
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sl = sizeof(sid);
    if (pCwk && pCwk(WinWorldSid, NULL, sid, &sl)) {
        CHECK_AV(pCtm(NULL, sid, (BOOL *)ro), "CheckTokenMembership RO out -> AV");
        if (pCtme) CHECK_AV(pCtme(NULL, sid, 0xFF, (BOOL *)ro), "CheckTokenMembershipEx RO out -> AV");
        BOOL mem = TRUE;
        SetLastError(0);
        CHECK(!pCtm(NULL, noacc, &mem) && GetLastError() == ERROR_NOACCESS, "CheckTokenMembership NA sid -> 998");
    }

    /* BCrypt chained GCM NULL pbIV -> AV; CCM NULL pbIV / non-chained pbMacContext -> C000000D; DuplicateKey RSA -> C00000BB */
    NTSTATUS (WINAPI *pOpen)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG) = (void *)GetProcAddress(mbcr, "BCryptOpenAlgorithmProvider");
    NTSTATUS (WINAPI *pClose)(BCRYPT_ALG_HANDLE, ULONG) = (void *)GetProcAddress(mbcr, "BCryptCloseAlgorithmProvider");
    NTSTATUS (WINAPI *pSetP)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG) = (void *)GetProcAddress(mbcr, "BCryptSetProperty");
    NTSTATUS (WINAPI *pGenSym)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG) = (void *)GetProcAddress(mbcr, "BCryptGenerateSymmetricKey");
    NTSTATUS (WINAPI *pGenKP)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG) = (void *)GetProcAddress(mbcr, "BCryptGenerateKeyPair");
    NTSTATUS (WINAPI *pFinKP)(BCRYPT_KEY_HANDLE, ULONG) = (void *)GetProcAddress(mbcr, "BCryptFinalizeKeyPair");
    NTSTATUS (WINAPI *pDup)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG) = (void *)GetProcAddress(mbcr, "BCryptDuplicateKey");
    NTSTATUS (WINAPI *pDest)(BCRYPT_KEY_HANDLE) = (void *)GetProcAddress(mbcr, "BCryptDestroyKey");
    NTSTATUS (WINAPI *pEnc)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG) = (void *)GetProcAddress(mbcr, "BCryptEncrypt");
    if (pOpen && pSetP && pGenSym && pEnc && pDest && pClose) {
        BYTE kb[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        BYTE nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 }, aad[8] = { 1,2,3,4,5,6,7,8 };
        BYTE tag[16] = { 0 }, mac[16] = { 0 }, pt[16] = { 0 }, ct[16] = { 0 };
        ULONG n = 0;
        BCRYPT_ALG_HANDLE alg = NULL; BCRYPT_KEY_HANDLE key = NULL;
        if (pOpen(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
            pSetP(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, (ULONG)((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(WCHAR)), 0) == 0 &&
            pGenSym(alg, &key, NULL, 0, kb, 16, 0) == 0) {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
            BCRYPT_INIT_AUTH_MODE_INFO(ai);
            ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16;
            ai.pbAuthData = aad; ai.cbAuthData = 8; ai.pbMacContext = mac; ai.cbMacContext = 16;
            ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            CHECK_AV(pEnc(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0), "GCM chained NULL pbIV -> AV");
            /* Key lock must not have leaked across AV: subsequent valid call succeeds */
            BYTE iv[16] = { 0 };
            CHECK(pEnc(key, pt, 16, &ai, iv, 16, ct, 16, &n, 0) == 0, "GCM chained with 16B pbIV ok after AV");
            ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            CHECK(pEnc(key, NULL, 0, &ai, iv, 16, NULL, 0, &n, 0) == 0, "GCM chained finish ok");
            pDest(key);
        }
        if (alg) pClose(alg, 0);

        alg = NULL; key = NULL;
        if (pOpen(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
            pSetP(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CCM, (ULONG)((wcslen(BCRYPT_CHAIN_MODE_CCM) + 1) * sizeof(WCHAR)), 0) == 0 &&
            pGenSym(alg, &key, NULL, 0, kb, 16, 0) == 0) {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
            BCRYPT_INIT_AUTH_MODE_INFO(ai);
            ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16;
            ai.pbMacContext = mac; ai.cbMacContext = 16; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            CHECK(pEnc(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0) == (NTSTATUS)0xC000000Du, "CCM chained NULL pbIV -> C000000D");
            ai.dwFlags = 0;
            CHECK(pEnc(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == (NTSTATUS)0xC000000Du, "CCM non-chained pbMacContext -> C000000D");
            pDest(key);
        }
        if (alg) pClose(alg, 0);

        alg = NULL; key = NULL;
        if (pGenKP && pFinKP && pDup &&
            pOpen(&alg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 &&
            pGenKP(alg, &key, 1024, 0) == 0 && pFinKP(key, 0) == 0) {
            BCRYPT_KEY_HANDLE dup = NULL;
            CHECK(pDup(key, &dup, NULL, 0, 0) == (NTSTATUS)0xC00000BBu && dup == NULL, "BCryptDuplicateKey RSA -> NOT_SUPPORTED");
            pDest(key);
        }
        if (alg) pClose(alg, 0);
    }

    /* WinVerifyTrust WTD_CHOICE_CERT NULL pCert / NULL psCertContext -> ERROR_INVALID_PARAMETER (0x57) */
    LONG (WINAPI *pWvt)(HWND, GUID *, LPVOID) = (void *)GetProcAddress(mwt, "WinVerifyTrust");
    if (pWvt) {
        GUID act = WINTRUST_ACTION_GENERIC_CERT_VERIFY;
        WINTRUST_DATA wd;
        WINTRUST_CERT_INFO wci;
        memset(&wd, 0, sizeof(wd)); memset(&wci, 0, sizeof(wci));
        wd.cbStruct = sizeof(wd); wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE; wd.dwUnionChoice = WTD_CHOICE_CERT;
        wd.dwStateAction = WTD_STATEACTION_IGNORE;
        wd.pCert = NULL;
        CHECK(pWvt(NULL, &act, &wd) == ERROR_INVALID_PARAMETER, "WTD_CHOICE_CERT NULL pCert -> 0x57");
        wci.cbStruct = sizeof(wci); wci.psCertContext = NULL;
        wd.pCert = &wci;
        CHECK(pWvt(NULL, &act, &wd) == ERROR_INVALID_PARAMETER, "WTD_CHOICE_CERT NULL psCertContext -> 0x57");
    }

    FreeLibrary(mwt);
    FreeLibrary(mbcr);
    FreeLibrary(madv);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, w1181_veh);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro) { memset(ro, 0xAA, 4096); VirtualProtect(ro, 4096, PAGE_READONLY, &oldp); }
    CHECK(noacc && ro, "VirtualAlloc guard pages");
    if (noacc && ro) {
        test_d1_setup_shell(noacc);
        test_d2_ole_comctl_dwm_apiset(ro, noacc);
        test_d5_ac_sec_bcrypt_wvt(ro, noacc);
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        fprintf(stderr, "WAVE_1181 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1181 OK\n");
    return 0;
}
