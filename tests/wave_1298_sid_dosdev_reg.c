/*
 * Wave 1298 regression test:
 *   1. User-SID unification: TokenUser SID matches WinStationGetProcessSid (winsta.dll),
 *      GetSecurityUserInfo (secur32.dll), NtAlpcQueryInformationMessage(ALPC_MSG_SID_INFO),
 *      OpenState/OpenStateExplicit* (kernelbase.dll), and HKU\<sid> registry key.
 *   2. dosdevices/ cache in tt_unix_to_win: adding and removing <prefix>/dosdevices/e:
 *      in-process invalidates the cache and switches GetFinalPathNameByHandleW between
 *      \\?\Z:\... and \\?\E:\probe.txt.
 *   3. Registry transparent TrackedMap + LowerBuf: case-insensitive key & value lookups
 *      for both <=128 char (stack path) and >128 char (heap fallback) names.
 *   4. Hot-path 0-spill Win32/NT exports smoke test: Encode/Decode(System)Pointer,
 *      RtlNtStatusToDosError(NoTeb), (Rtl)IsProcessorFeaturePresent, SwitchToThread,
 *      NtYieldExecution, CloseHandle, NtClose.
 */
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct {
    UNICODE_STRING_ UserName;
    UNICODE_STRING_ LogonDomainName;
    UNICODE_STRING_ LogonServer;
    void *pSid;
} SECURITY_USER_DATA_;

typedef struct {
    USHORT DataLength;
    USHORT TotalLength;
    USHORT Type;
    USHORT DataInfoOffset;
    SIZE_T UniqueProcess;
    SIZE_T UniqueThread;
    ULONG  MessageId;
    SIZE_T CallbackId;
} PORT_MESSAGE_;

typedef BOOLEAN (WINAPI *pWinStationGetProcessSid_t)(HANDLE, DWORD, ULONGLONG, void *, DWORD *);
typedef NTSTATUS (WINAPI *pGetSecurityUserInfo_t)(const LUID *, ULONG, SECURITY_USER_DATA_ **);
typedef NTSTATUS (WINAPI *pLsaFreeReturnBuffer_t)(void *);
typedef NTSTATUS (NTAPI *pNtAlpcCreatePort_t)(HANDLE *, OBJECT_ATTRIBUTES_ *, void *);
typedef NTSTATUS (NTAPI *pNtAlpcQueryInformationMessage_t)(HANDLE, PORT_MESSAGE_ *, ULONG, void *, ULONG, ULONG *);
typedef HANDLE (WINAPI *pOpenState_t)(void);
typedef HANDLE (WINAPI *pOpenStateExplicit_t)(HANDLE, const WCHAR *);
typedef HANDLE (WINAPI *pOpenStateExplicitForUserSid_t)(void *, const WCHAR *);
typedef HANDLE (WINAPI *pOpenStateExplicitForUserSidString_t)(const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *pCloseState_t)(HANDLE);
typedef PVOID (WINAPI *pPtrCodec_t)(PVOID);
typedef DWORD (NTAPI *pRtlNtStatusToDosError_t)(NTSTATUS);
typedef BOOLEAN (NTAPI *pRtlIsProcessorFeaturePresent_t)(UINT);
typedef NTSTATUS (NTAPI *pNtYieldExecution_t)(void);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);

static void test_user_sid_unification(void)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok);
    if (!tok) return;

    BYTE tbuf[256] = { 0 };
    DWORD tlen = 0;
    CHECK(GetTokenInformation(tok, TokenUser, tbuf, sizeof tbuf, &tlen));
    CloseHandle(tok);

    PSID canon_sid = ((TOKEN_USER *)tbuf)->User.Sid;
    CHECK(canon_sid != NULL && IsValidSid(canon_sid));
    DWORD canon_len = GetLengthSid(canon_sid);
    CHECK(canon_len == 28);

    LPWSTR canon_str = NULL;
    CHECK(ConvertSidToStringSidW(canon_sid, &canon_str) && canon_str != NULL);
    if (!canon_str) return;

    /* Must not be any of the old bogus hardcoded SIDs */
    CHECK(wcscmp(canon_str, L"S-1-5-21-0-0-0-1000") != 0);
    CHECK(wcscmp(canon_str, L"S-1-5-21-1000-1000-1000-1000") != 0);
    CHECK(wcscmp(canon_str, L"S-1-5-21-305419896-591751049-878082202-1000") != 0);

    /* 1. winsta.dll!WinStationGetProcessSid */
    HMODULE winsta = LoadLibraryA("winsta.dll");
    CHECK(winsta != NULL);
    if (winsta) {
        pWinStationGetProcessSid_t pGetSid =
            (pWinStationGetProcessSid_t)(void *)GetProcAddress(winsta, "WinStationGetProcessSid");
        CHECK(pGetSid != NULL);
        if (pGetSid) {
            BYTE wsid[64] = { 0 };
            DWORD wsz = sizeof wsid;
            CHECK(pGetSid(NULL, GetCurrentProcessId(), 0, wsid, &wsz));
            CHECK(wsz == canon_len && EqualSid(wsid, canon_sid));
        }
    }

    /* 2. secur32.dll!GetSecurityUserInfo */
    HMODULE sec32 = LoadLibraryA("secur32.dll");
    CHECK(sec32 != NULL);
    if (sec32) {
        pGetSecurityUserInfo_t pGSUI =
            (pGetSecurityUserInfo_t)(void *)GetProcAddress(sec32, "GetSecurityUserInfo");
        pLsaFreeReturnBuffer_t pLsaFree =
            (pLsaFreeReturnBuffer_t)(void *)GetProcAddress(sec32, "LsaFreeReturnBuffer");
        CHECK(pGSUI != NULL);
        if (pGSUI) {
            SECURITY_USER_DATA_ *ud = NULL;
            NTSTATUS st = pGSUI(NULL, 0, &ud);
            CHECK(st == 0 && ud != NULL && ud->pSid != NULL);
            if (st == 0 && ud) {
                CHECK(IsValidSid(ud->pSid) && EqualSid(ud->pSid, canon_sid));
                if (pLsaFree) pLsaFree(ud);
            }
        }
    }

    /* 3. ntdll.dll!NtAlpcQueryInformationMessage(ALPC_MSG_SID_INFO = 1) */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtAlpcCreatePort_t pAlpcCreate = (pNtAlpcCreatePort_t)(void *)GetProcAddress(ntdll, "NtAlpcCreatePort");
    pNtAlpcQueryInformationMessage_t pAlpcQIM =
        (pNtAlpcQueryInformationMessage_t)(void *)GetProcAddress(ntdll, "NtAlpcQueryInformationMessage");
    pNtClose_t pNtClose = (pNtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pAlpcCreate && pAlpcQIM && pNtClose);
    if (pAlpcCreate && pAlpcQIM && pNtClose) {
        OBJECT_ATTRIBUTES_ oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
        HANDLE port = NULL;
        NTSTATUS st = pAlpcCreate(&port, &oa, NULL);
        CHECK(st == 0 && port != NULL);
        if (st == 0 && port) {
            PORT_MESSAGE_ msg;
            memset(&msg, 0, sizeof msg);
            msg.TotalLength = sizeof msg;
            BYTE asid[64] = { 0 };
            ULONG retlen = 0;
            st = pAlpcQIM(port, &msg, 1 /* AlpcMessageSidInformation */, asid, sizeof asid, &retlen);
            CHECK(st == 0 && retlen == canon_len && EqualSid(asid, canon_sid));
            pNtClose(port);
        }
    }

    /* 4. kernelbase.dll!OpenState* default user SID consistency */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL);
    if (kb) {
        pOpenState_t pOS = (pOpenState_t)(void *)GetProcAddress(kb, "OpenState");
        pOpenStateExplicit_t pOSE = (pOpenStateExplicit_t)(void *)GetProcAddress(kb, "OpenStateExplicit");
        pOpenStateExplicitForUserSid_t pOSS =
            (pOpenStateExplicitForUserSid_t)(void *)GetProcAddress(kb, "OpenStateExplicitForUserSid");
        pOpenStateExplicitForUserSidString_t pOSSS =
            (pOpenStateExplicitForUserSidString_t)(void *)GetProcAddress(kb, "OpenStateExplicitForUserSidString");
        pCloseState_t pCS = (pCloseState_t)(void *)GetProcAddress(kb, "CloseState");
        CHECK(pOS && pOSE && pOSS && pOSSS && pCS);
        if (pOS && pOSE && pOSS && pOSSS && pCS) {
            /* Win11 26100 (Wave R1 41d0ca666): OpenState fails APPMODEL_ERROR_NO_PACKAGE (15700) in unpackaged Win32. */
            SetLastError(0);
            HANDLE h0 = pOS();
            CHECK(h0 == NULL && GetLastError() == 15700u);
            HANDLE h1 = pOSE(NULL, L"Wave1298Pkg_0000000000000");
            HANDLE h2 = pOSS(NULL, L"Wave1298Pkg_0000000000000");
            HANDLE h3 = pOSS(canon_sid, L"Wave1298Pkg_0000000000000");
            HANDLE h4 = pOSSS(NULL, L"Wave1298Pkg_0000000000000");
            HANDLE h5 = pOSSS(canon_str, L"Wave1298Pkg_0000000000000");
            CHECK(h1 && h2 && h3 && h4 && h5);
            if (h0) pCS(h0);
            if (h1) pCS(h1);
            if (h2) pCS(h2);
            if (h3) pCS(h3);
            if (h4) pCS(h4);
            if (h5) pCS(h5);
        }
    }

    /* 5. HKU\<canon_sid> opens cleanly */
    HKEY hku = NULL;
    CHECK(RegOpenKeyExW(HKEY_USERS, canon_str, 0, KEY_READ, &hku) == ERROR_SUCCESS && hku);
    if (hku) RegCloseKey(hku);

    LocalFree(canon_str);
}

static void unix_to_z_win(const char *u, WCHAR *out, size_t cap)
{
    size_t j = 0;
    if (j + 2 < cap) { out[j++] = L'Z'; out[j++] = L':'; }
    for (size_t i = 0; u[i] && j + 1 < cap; i++)
        out[j++] = (u[i] == '/') ? L'\\' : (WCHAR)(unsigned char)u[i];
    out[j] = 0;
}

static void test_dosdevices_cache_invalidation(void)
{
    char pfx[MAX_PATH] = { 0 }, ext[MAX_PATH] = { 0 };
    if (!GetEnvironmentVariableA("WAVE_1298_PREFIX", pfx, sizeof pfx) ||
        !GetEnvironmentVariableA("WAVE_1298_EXT", ext, sizeof ext)) {
        CHECK(0);
        return;
    }

    char probe_u[MAX_PATH * 2], link_u[MAX_PATH * 2];
    snprintf(probe_u, sizeof probe_u, "%s/probe.txt", ext);
    snprintf(link_u, sizeof link_u, "%s/dosdevices/e:", pfx);

    WCHAR probe_w[MAX_PATH * 2], link_w[MAX_PATH * 2], ext_w[MAX_PATH * 2];
    unix_to_z_win(probe_u, probe_w, MAX_PATH * 2);
    unix_to_z_win(link_u, link_w, MAX_PATH * 2);
    unix_to_z_win(ext, ext_w, MAX_PATH * 2);

    HANDLE hf = CreateFileW(probe_w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf == INVALID_HANDLE_VALUE) return;

    WCHAR fin1[MAX_PATH * 2] = { 0 };
    DWORD n1 = GetFinalPathNameByHandleW(hf, fin1, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n1 > 0 && _wcsnicmp(fin1, L"\\\\?\\Z:\\", 7) == 0);

    /* Add <prefix>/dosdevices/e: -> <ext> in-process and verify cache invalidates */
    CHECK(CreateSymbolicLinkW(link_w, ext_w, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0);
    WCHAR fin2[MAX_PATH * 2] = { 0 };
    DWORD n2 = GetFinalPathNameByHandleW(hf, fin2, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n2 > 0 && _wcsicmp(fin2, L"\\\\?\\E:\\probe.txt") == 0);
    if (_wcsicmp(fin2, L"\\\\?\\E:\\probe.txt") != 0)
        printf("  dosdev add mismatch: got '%ls'\n", fin2);

    /* Remove <prefix>/dosdevices/e: and verify cache invalidates back to Z: */
    CHECK(RemoveDirectoryW(link_w) != 0);
    WCHAR fin3[MAX_PATH * 2] = { 0 };
    DWORD n3 = GetFinalPathNameByHandleW(hf, fin3, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n3 > 0 && _wcsnicmp(fin3, L"\\\\?\\Z:\\", 7) == 0);
    if (_wcsnicmp(fin3, L"\\\\?\\Z:\\", 7) != 0)
        printf("  dosdev remove mismatch: got '%ls'\n", fin3);

    CloseHandle(hf);
}

static void test_registry_zero_alloc_lookups(void)
{
    HKEY root = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Wave1298RegTest", 0, NULL,
                          REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &root, NULL) == ERROR_SUCCESS && root);
    if (!root) return;

    /* Short (<= 128) and long (> 128, heap fallback) mixed-case subkey & value names */
    WCHAR long_key_set[165], long_key_qry[165];
    WCHAR long_val_set[165], long_val_qry[165];
    for (int i = 0; i < 160; i++) {
        long_key_set[i] = (i & 1) ? L'A' : L'b';
        long_key_qry[i] = (i & 1) ? L'a' : L'B';
        long_val_set[i] = (i & 1) ? L'X' : L'y';
        long_val_qry[i] = (i & 1) ? L'x' : L'Y';
    }
    long_key_set[160] = long_key_qry[160] = 0;
    long_val_set[160] = long_val_qry[160] = 0;

    HKEY sub_short = NULL, sub_long = NULL;
    CHECK(RegCreateKeyExW(root, L"ShortMixedKey", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &sub_short, NULL) == ERROR_SUCCESS);
    CHECK(RegCreateKeyExW(root, long_key_set, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &sub_long, NULL) == ERROR_SUCCESS);
    DWORD v1 = 0x12345678u, v2 = 0xCAFEBABEu;
    if (sub_short) {
        CHECK(RegSetValueExW(sub_short, L"ShortVal", 0, REG_DWORD, (const BYTE *)&v1, sizeof v1) == ERROR_SUCCESS);
        RegCloseKey(sub_short);
    }
    if (sub_long) {
        CHECK(RegSetValueExW(sub_long, long_val_set, 0, REG_DWORD, (const BYTE *)&v2, sizeof v2) == ERROR_SUCCESS);
        RegCloseKey(sub_long);
    }

    HKEY q_short = NULL, q_long = NULL;
    DWORD got = 0, cb = sizeof got, type = 0;
    CHECK(RegOpenKeyExW(root, L"SHORTMIXEDKEY", 0, KEY_READ, &q_short) == ERROR_SUCCESS && q_short);
    if (q_short) {
        cb = sizeof got;
        CHECK(RegQueryValueExW(q_short, L"shortval", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == v1);
        RegCloseKey(q_short);
    }
    CHECK(RegOpenKeyExW(root, long_key_qry, 0, KEY_READ, &q_long) == ERROR_SUCCESS && q_long);
    if (q_long) {
        cb = sizeof got;
        CHECK(RegQueryValueExW(q_long, long_val_qry, NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == v2);
        RegCloseKey(q_long);
    }

    RegDeleteKeyW(root, L"ShortMixedKey");
    RegDeleteKeyW(root, long_key_set);
    RegCloseKey(root);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Wave1298RegTest");
}

static void test_hot_path_exports(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    void *sentinel = (void *)(uintptr_t)0x12345678u;
    void *ep = EncodePointer(sentinel);
    CHECK(ep != sentinel && DecodePointer(ep) == sentinel);
    void *esp = EncodeSystemPointer(sentinel);
    CHECK(esp != sentinel && DecodeSystemPointer(esp) == sentinel);

    pPtrCodec_t pRtlEnc = (pPtrCodec_t)(void *)GetProcAddress(ntdll, "RtlEncodePointer");
    pPtrCodec_t pRtlDec = (pPtrCodec_t)(void *)GetProcAddress(ntdll, "RtlDecodePointer");
    CHECK(pRtlEnc && pRtlDec);
    if (pRtlEnc && pRtlDec) {
        CHECK(pRtlEnc(sentinel) == ep && pRtlDec(ep) == sentinel);
    }

    pRtlNtStatusToDosError_t pDos = (pRtlNtStatusToDosError_t)(void *)GetProcAddress(ntdll, "RtlNtStatusToDosError");
    pRtlNtStatusToDosError_t pDosNoTeb =
        (pRtlNtStatusToDosError_t)(void *)GetProcAddress(ntdll, "RtlNtStatusToDosErrorNoTeb");
    CHECK(pDos && pDosNoTeb);
    if (pDos && pDosNoTeb) {
        CHECK(pDos((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED);
        CHECK(pDosNoTeb((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED);
        CHECK(pDos((NTSTATUS)0x000000FF) == 0);
        CHECK(pDosNoTeb((NTSTATUS)0x000000FF) == 0);
    }

    pRtlIsProcessorFeaturePresent_t pRtlPF =
        (pRtlIsProcessorFeaturePresent_t)(void *)GetProcAddress(ntdll, "RtlIsProcessorFeaturePresent");
    CHECK(pRtlPF != NULL);
    if (pRtlPF) {
        for (UINT f = 0; f < 45; f++)
            CHECK((pRtlPF(f) != 0) == (IsProcessorFeaturePresent(f) != 0));
    }

    pNtYieldExecution_t pYield = (pNtYieldExecution_t)(void *)GetProcAddress(ntdll, "NtYieldExecution");
    pNtClose_t pNtClose = (pNtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pYield && pNtClose);
    (void)SwitchToThread();
    if (pYield) {
        NTSTATUS yst = pYield();
        CHECK(yst == 0 || yst == (NTSTATUS)0x40000024);
    }
    CHECK(CloseHandle(GetCurrentProcess()));
    if (pNtClose) CHECK(pNtClose(GetCurrentThread()) == 0);
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev1 && ev2 && CloseHandle(ev1) && pNtClose && pNtClose(ev2) == 0);
    (void)k32;
}

int main(void)
{
    test_user_sid_unification();
    test_dosdevices_cache_invalidation();
    test_registry_zero_alloc_lookups();
    test_hot_path_exports();
    if (g_fail) {
        printf("WAVE_1298_SID_DOSDEV_REG FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1298_SID_DOSDEV_REG OK\n");
    return 0;
}
