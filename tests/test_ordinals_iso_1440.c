/*
 * Regression test for WW10-2-SIB & TEST-ISO-WS-DUPLEX-1:
 *  - Win11 26100 pinned ordinals & ordinal-only non-collision for combase, shdocvw,
 *    userenv, comsvcs, and comdlg32 on both x64 and i386 (including combase x86 #205..#224
 *    unshadowed named exports and x64 #205..#224 ordinal-only exports).
 *  - --check-no-cert <pem>: verifies <pem> is not leaked into CURRENT_USER\ROOT.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

static int g_fails;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL L%d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct { WORD ord; const char *name; } ord_case_t;

static void check_ord_table(const char *dll, const ord_case_t *tab, size_t n)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL, "LoadLibrary(%s)", dll);
    if (!h) return;
    for (size_t i = 0; i < n; i++) {
        FARPROC by_name = GetProcAddress(h, tab[i].name);
        FARPROC by_ord = GetProcAddress(h, MAKEINTRESOURCEA(tab[i].ord));
        CHECK(by_name != NULL, "%s!%s missing by name", dll, tab[i].name);
        CHECK(by_ord != NULL && by_ord == by_name,
              "%s #%u (%p) != %s (%p)", dll, (unsigned)tab[i].ord,
              (void *)by_ord, tab[i].name, (void *)by_name);
    }
}

static void check_ord_only_distinct(HMODULE h, const char *dll, const WORD *ords, size_t n,
                                    FARPROC ref_a, FARPROC ref_b)
{
    for (size_t i = 0; i < n; i++) {
        FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(ords[i]));
        CHECK(p != NULL, "%s ord-only #%u missing", dll, (unsigned)ords[i]);
        CHECK(p != ref_a && p != ref_b,
              "%s ord-only #%u (%p) collided with named export", dll, (unsigned)ords[i], (void *)p);
    }
}

static void test_combase(void)
{
    static const ord_case_t common[] = {
        { 2, "ObjectStublessClient3" },
        { 61, "NdrProxyForwardingFunction32" },
    };
    check_ord_table("combase.dll", common, sizeof(common) / sizeof(common[0]));

#ifdef _WIN64
    static const ord_case_t arch[] = {
        { 62, "HRGN_UserFree64" },
        { 72, "HRGN_UserFree" },
        { 113, "CLSIDFromProgID" },
        { 115, "CLSIDFromString" },
        { 260, "CoCreateGuid" },
        { 261, "CoCreateInstance" },
        { 308, "CoInitializeEx" },
        { 352, "CoTaskMemAlloc" },
        { 548, "RoGetActivationFactory" },
        { 555, "RoInitialize" },
        { 591, "WindowsCreateString" },
        { 593, "WindowsDeleteString" },
    };
    const WORD guid_ord = 260;
#else
    static const ord_case_t arch[] = {
        { 62, "HRGN_UserFree" },
        { 72, "HRGN_UserMarshal" },
        { 89, "CLSIDFromProgID" },
        { 94, "CLSIDFromString" },
        { 205, "CStdStubBuffer_CountRefs" },
        { 206, "CStdStubBuffer_DebugServerQueryInterface" },
        { 207, "CStdStubBuffer_DebugServerRelease" },
        { 208, "CStdStubBuffer_Disconnect" },
        { 209, "CStdStubBuffer_Invoke" },
        { 210, "CStdStubBuffer_IsIIDSupported" },
        { 211, "CStdStubBuffer_QueryInterface" },
        { 212, "CleanupComl2StateInAllTls" },
        { 213, "CleanupOleStateInAllTls" },
        { 214, "CleanupTlsComl2State" },
        { 215, "CleanupTlsOleState" },
        { 216, "ClearCleanupFlag" },
        { 217, "CoAddComDependencyOnPackage" },
        { 218, "CoAddRefServerProcess" },
        { 219, "CoAllowUnmarshalerCLSID" },
        { 220, "CoCancelCall" },
        { 221, "CoCopyProxy" },
        { 222, "CoCreateErrorInfo" },
        { 223, "CoCreateFreeThreadedMarshaler" },
        { 224, "CoCreateGuid" },
        { 233, "CoCreateInstance" },
        { 280, "CoInitializeEx" },
        { 324, "CoTaskMemAlloc" },
        { 476, "RoGetActivationFactory" },
        { 483, "RoInitialize" },
        { 515, "WindowsCreateString" },
        { 517, "WindowsDeleteString" },
    };
    const WORD guid_ord = 224;
#endif
    check_ord_table("combase.dll", arch, sizeof(arch) / sizeof(arch[0]));

    HMODULE cb = GetModuleHandleA("combase.dll");
    if (!cb) return;
    FARPROC ccg = GetProcAddress(cb, "CoCreateGuid");
    FARPROC cie = GetProcAddress(cb, "CoInitializeEx");
    static const WORD oo_common[] = { 1, 63, 110, 111, 112, 120, 225, 232 };
    check_ord_only_distinct(cb, "combase.dll", oo_common, sizeof(oo_common) / sizeof(oo_common[0]), ccg, cie);
#ifdef _WIN64
    FARPROC cstb = GetProcAddress(cb, "CStdStubBuffer_CountRefs");
    for (WORD o = 205; o <= 224; o++) {
        FARPROC p = GetProcAddress(cb, MAKEINTRESOURCEA(o));
        CHECK(p != NULL && p != ccg && p != cstb,
              "x64 combase #%u (%p) should be ord-only, not named", (unsigned)o, (void *)p);
    }
#endif
    typedef HRESULT (WINAPI *ccg_t)(GUID *);
    ccg_t fn = (ccg_t)(void *)GetProcAddress(cb, MAKEINTRESOURCEA(guid_ord));
    if (fn && (FARPROC)fn == ccg) {
        GUID g;
        memset(&g, 0, sizeof g);
        HRESULT hr = fn(&g);
        GUID z;
        memset(&z, 0, sizeof z);
        CHECK(hr == S_OK && memcmp(&g, &z, sizeof g) != 0,
              "combase #%u (CoCreateGuid) functional call failed hr=0x%08lx",
              (unsigned)guid_ord, (unsigned long)hr);
    }
}

static void test_shdocvw(void)
{
    static const ord_case_t tab[] = {
        { 106, "AddUrlToFavorites" },
        { 107, "DllCanUnloadNow" },
        { 108, "DllGetClassObject" },
        { 109, "DllGetVersion" },
        { 112, "DllRegisterWindowClasses" },
        { 113, "DoAddToFavDlg" },
        { 114, "DoAddToFavDlgW" },
        { 124, "DoFileDownload" },
        { 126, "DoFileDownloadEx" },
        { 127, "DoOrganizeFavDlg" },
        { 128, "DoOrganizeFavDlgW" },
        { 129, "DoPrivacyDlg" },
        { 132, "HlinkFindFrame" },
        { 133, "HlinkFrameNavigate" },
        { 134, "HlinkFrameNavigateNHL" },
        { 144, "ImportPrivacySettings" },
        { 154, "OpenURL" },
        { 155, "SHGetIDispatchForFolder" },
        { 156, "SetQueryNetSessionCount" },
        { 157, "SetShellOfflineState" },
        { 163, "SHAddSubscribeFavorite" },
        { 166, "SoftwareUpdateMessageBox" },
        { 168, "URLQualifyA" },
        { 182, "URLQualifyW" },
    };
    check_ord_table("shdocvw.dll", tab, sizeof(tab) / sizeof(tab[0]));
    HMODULE sh = GetModuleHandleA("shdocvw.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    if (sh && shlw) {
        CHECK(GetProcAddress(sh, MAKEINTRESOURCEA(104)) == GetProcAddress(shlw, "WhichPlatform"),
              "shdocvw #104 forwards to shlwapi!WhichPlatform");
        CHECK(GetProcAddress(sh, MAKEINTRESOURCEA(190)) == GetProcAddress(shlw, "SHRunIndirectRegClientCommand"),
              "shdocvw #190 forwards to shlwapi!SHRunIndirectRegClientCommand");
    }
}

static void test_userenv(void)
{
    static const ord_case_t tab[] = {
        { 105, "RsopLoggingEnabled" },
        { 106, "AreThereVisibleLogoffScripts" },
        { 108, "CreateAppContainerProfile" },
        { 109, "CreateEnvironmentBlock" },
        { 113, "DeleteProfileW" },
        { 116, "DestroyEnvironmentBlock" },
        { 121, "EnterCriticalPolicySection" },
        { 124, "ExpandEnvironmentStringsForUserW" },
        { 130, "GetAllUsersProfileDirectoryW" },
        { 136, "GetDefaultUserProfileDirectoryA" },
        { 138, "GetDefaultUserProfileDirectoryW" },
        { 144, "GetProfileType" },
        { 148, "GetUserProfileDirectoryW" },
        { 153, "LoadUserProfileW" },
        { 156, "RefreshPolicy" },
        { 158, "RegisterGPNotification" },
        { 164, "UnloadUserProfile" },
        { 165, "UnregisterGPNotification" },
        { 167, "WaitForUserPolicyForegroundProcessing" },
    };
    check_ord_table("userenv.dll", tab, sizeof(tab) / sizeof(tab[0]));
    HMODULE ue = GetModuleHandleA("userenv.dll");
    if (!ue) return;
    static const WORD oo[] = { 104, 122, 135, 137, 139, 175, 202, 219 };
    check_ord_only_distinct(ue, "userenv.dll", oo, sizeof(oo) / sizeof(oo[0]),
                            GetProcAddress(ue, "CreateEnvironmentBlock"),
                            GetProcAddress(ue, "GetUserProfileDirectoryW"));
}

static void test_comsvcs(void)
{
    static const ord_case_t tab[] = {
        { 5, "CosGetCallContext" },
        { 8, "CoCreateActivity" },
        { 9, "CoEnterServiceDomain" },
        { 10, "CoLeaveServiceDomain" },
        { 11, "CoLoadServices" },
        { 12, "ComSvcsExceptionFilter" },
        { 13, "ComSvcsLogError" },
        { 14, "DispManGetContext" },
        { 15, "DllCanUnloadNow" },
        { 16, "DllGetClassObject" },
        { 17, "DllRegisterServer" },
        { 18, "DllUnregisterServer" },
        { 19, "GetMTAThreadPoolMetrics" },
        { 20, "GetManagedExtensions" },
        { 21, "GetObjectContext" },
        { 22, "GetTrkSvrObject" },
        { 23, "MTSCreateActivity" },
        { 24, "MiniDumpW" },
        { 25, "RecycleSurrogate" },
        { 26, "SafeRef" },
    };
    check_ord_table("comsvcs.dll", tab, sizeof(tab) / sizeof(tab[0]));
    HMODULE cs = GetModuleHandleA("comsvcs.dll");
    if (!cs) return;
    CHECK(GetProcAddress(cs, MAKEINTRESOURCEA(6)) == NULL, "comsvcs #6 not hijacked by named export");
    CHECK(GetProcAddress(cs, MAKEINTRESOURCEA(7)) == NULL, "comsvcs #7 not hijacked by named export");
}

static void test_comdlg32(void)
{
    static const ord_case_t tab[] = {
        { 102, "ChooseColorA" },
        { 103, "ChooseColorW" },
        { 104, "ChooseFontA" },
        { 105, "ChooseFontW" },
        { 106, "CommDlgExtendedError" },
        { 107, "DllCanUnloadNow" },
        { 108, "DllGetClassObject" },
        { 109, "FindTextA" },
        { 110, "FindTextW" },
        { 111, "GetFileTitleA" },
        { 112, "GetFileTitleW" },
        { 113, "GetOpenFileNameA" },
        { 114, "GetOpenFileNameW" },
        { 115, "GetSaveFileNameA" },
        { 116, "GetSaveFileNameW" },
        { 117, "LoadAlterBitmap" },
        { 118, "PageSetupDlgA" },
        { 119, "PageSetupDlgW" },
        { 120, "PrintDlgA" },
        { 121, "PrintDlgExA" },
        { 122, "PrintDlgExW" },
        { 123, "PrintDlgW" },
        { 124, "ReplaceTextA" },
        { 125, "ReplaceTextW" },
        { 126, "Ssync_ANSI_UNICODE_Struct_For_WOW" },
        { 127, "WantArrows" },
        { 128, "dwLBSubclass" },
        { 129, "dwOKSubclass" },
    };
    check_ord_table("comdlg32.dll", tab, sizeof(tab) / sizeof(tab[0]));
    HMODULE cd = GetModuleHandleA("comdlg32.dll");
    if (!cd) return;
    static const WORD oo[] = { 100, 101 };
    check_ord_only_distinct(cd, "comdlg32.dll", oo, sizeof(oo) / sizeof(oo[0]),
                            GetProcAddress(cd, "ChooseColorA"),
                            GetProcAddress(cd, "GetOpenFileNameW"));
}

static int check_no_cert(const char *pem_path)
{
    char pem[4096];
    BYTE der[4096];
    DWORD got = 0, len = sizeof der;
    HANDLE f = CreateFileA(pem_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, pem, sizeof pem - 1, &got, NULL) && got > 0,
          "read pem %s", pem_path);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    CHECK(CryptStringToBinaryA(pem, got, CRYPT_STRING_BASE64HEADER, der, &len, NULL, NULL) && len > 0,
          "decode pem %s", pem_path);
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
    CHECK(root != NULL, "CertOpenStore(CURRENT_USER\\ROOT)");
    if (root && !g_fails) {
        BOOL found = FALSE;
        PCCERT_CONTEXT cur = NULL;
        while ((cur = CertEnumCertificatesInStore(root, cur)) != NULL) {
            if (cur->cbCertEncoded == len && memcmp(cur->pbCertEncoded, der, len) == 0) {
                found = TRUE;
                CertFreeCertificateContext(cur);
                break;
            }
        }
        CHECK(!found, "certificate from %s leaked in CURRENT_USER\\ROOT", pem_path);
    }
    if (root) CertCloseStore(root, 0);
    if (g_fails) {
        printf("TEST_ORDINALS_ISO_1440 NOCERT FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_ORDINALS_ISO_1440 NOCERT OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 3 && strcmp(argv[1], "--check-no-cert") == 0)
        return check_no_cert(argv[2]);
    test_combase();
    test_shdocvw();
    test_userenv();
    test_comsvcs();
    test_comdlg32();
    if (g_fails) {
        printf("TEST_ORDINALS_ISO_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_ORDINALS_ISO_1440 OK\n");
    return 0;
}
