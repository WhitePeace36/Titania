/*
 * Regression test for Win11 26100 pinned ordinal sweep + SetMaxTouchpadSensitivity(BOOL) parity:
 *  - user32 #2806 SetMaxTouchpadSensitivity(BOOL) + win32u NtUserSetMaxTouchpadSensitivity(BOOL)
 *  - user32, xinput9_1_0, dwmapi, uxtheme, shlwapi, shell32, oleaut32, ws2_32, oledlg, msftedit, shdocvw
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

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

static void test_touchpad_sensitivity(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(u32 != NULL && w32 != NULL, "load user32/win32u");
    if (!u32 || !w32) return;

    typedef BOOL (WINAPI *set_t)(BOOL);
    set_t by_name = (set_t)(void *)GetProcAddress(u32, "SetMaxTouchpadSensitivity");
    set_t by_ord = (set_t)(void *)GetProcAddress(u32, MAKEINTRESOURCEA(2806));
    set_t nt_fn = (set_t)(void *)GetProcAddress(w32, "NtUserSetMaxTouchpadSensitivity");
    CHECK(by_name != NULL && by_ord == by_name, "user32 #2806 == SetMaxTouchpadSensitivity");
    CHECK(nt_fn != NULL, "win32u!NtUserSetMaxTouchpadSensitivity");
    if (by_ord) {
        SetLastError(0x13579u);
        CHECK(by_ord(FALSE) == TRUE, "SetMaxTouchpadSensitivity(FALSE)");
        CHECK(by_ord(TRUE) == TRUE, "SetMaxTouchpadSensitivity(TRUE)");
        CHECK(by_ord(5) == TRUE, "SetMaxTouchpadSensitivity(5) accepts nonzero BOOL");
        CHECK(by_ord(-1) == TRUE, "SetMaxTouchpadSensitivity(-1) accepts nonzero BOOL");
        CHECK(GetLastError() == 0x13579u, "SetMaxTouchpadSensitivity preserves LastError");
    }
    if (nt_fn) {
        CHECK(nt_fn(FALSE) == TRUE, "NtUserSetMaxTouchpadSensitivity(FALSE)");
        CHECK(nt_fn(TRUE) == TRUE, "NtUserSetMaxTouchpadSensitivity(TRUE)");
        CHECK(nt_fn(42) == TRUE, "NtUserSetMaxTouchpadSensitivity(42)");
    }
}

static void test_user32(void)
{
    static const ord_case_t common[] = {
        { 1795, "GetAppCompatFlags2" },
        { 2079, "SetThreadCursorCreationScaling" },
        { 2675, "ConvertToInterceptWindow" },
        { 2676, "IsInterceptWindow" },
        { 2683, "GetCurrentMonitorTopologyId" },
        { 2686, "EnterMoveSizeLoop" },
        { 2688, "RegisterTouchpadCapableThread" },
        { 2689, "RegisterTouchpadCapableWindow" },
        { 2690, "CreateSyntheticPointerDevice2" },
        { 2806, "SetMaxTouchpadSensitivity" },
    };
    check_ord_table("user32.dll", common, sizeof(common) / sizeof(common[0]));
    HMODULE u32 = GetModuleHandleA("user32.dll");
#ifdef _WIN64
    CHECK(GetProcAddress(u32, "Wow64Transition") == NULL, "x64 user32 has no Wow64Transition");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(1504)) == GetProcAddress(u32, "ActivateKeyboardLayout"),
          "x64 user32 #1504 == ActivateKeyboardLayout");
#else
    CHECK(GetProcAddress(u32, "Wow64Transition") != NULL, "x86 user32 has Wow64Transition");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(1504)) == GetProcAddress(u32, "Wow64Transition"),
          "x86 user32 #1504 == Wow64Transition");
#endif
}

static void test_xinput9_1_0(void)
{
    static const ord_case_t tab[] = {
        { 2, "XInputGetCapabilities" },
        { 3, "XInputGetDSoundAudioDeviceGuids" },
        { 4, "XInputGetState" },
        { 5, "XInputSetState" },
    };
    check_ord_table("xinput9_1_0.dll", tab, sizeof(tab) / sizeof(tab[0]));
}

static void test_dwmapi_uxtheme_ws2_oledlg_msftedit_shdocvw(void)
{
    static const ord_case_t dwm[] = {
        { 115, "DllGetClassObject" },
        { 118, "DwmDetachMilContent" },
        { 119, "DwmEnableBlurBehindWindow" },
        { 120, "DwmEnableMMCSS" },
        { 121, "DwmExtendFrameIntoClientArea" },
        { 125, "DwmGetCompositionTimingInfo" },
        { 126, "DwmGetGraphicsStreamClient" },
        { 129, "DwmGetGraphicsStreamTransformHint" },
        { 130, "DwmGetTransportAttributes" },
        { 133, "DwmGetUnmetTabRequirements" },
        { 134, "DwmGetWindowAttribute" },
        { 183, "DwmpUpdateProxyWindowForCapture" },
    };
    check_ord_table("dwmapi.dll", dwm, sizeof(dwm) / sizeof(dwm[0]));

    static const ord_case_t ux[] = {
        { 120, "GetUserColorPreference" },
        { 121, "GetColorFromPreference" },
    };
    check_ord_table("uxtheme.dll", ux, sizeof(ux) / sizeof(ux[0]));

    static const ord_case_t ws2[] = {
        { 100, "WSASetEvent" },
    };
    check_ord_table("ws2_32.dll", ws2, sizeof(ws2) / sizeof(ws2[0]));

    static const ord_case_t oldlg[] = {
        { 13, "OleUIAddVerbMenuW" },
        { 14, "OleUIBusyW" },
        { 15, "OleUIChangeIconW" },
        { 16, "OleUIChangeSourceW" },
        { 17, "OleUIConvertW" },
        { 18, "OleUIEditLinksW" },
        { 19, "OleUIInsertObjectW" },
        { 20, "OleUIObjectPropertiesW" },
        { 21, "OleUIPasteSpecialW" },
        { 22, "OleUIPromptUserW" },
    };
    check_ord_table("oledlg.dll", oldlg, sizeof(oldlg) / sizeof(oldlg[0]));

    static const ord_case_t msft[] = {
#ifdef _WIN64
        { 8, "DisableOleinitCheck" },
#else
        { 8, "_DisableOleinitCheck@0" },   /* Win11 x86 (q1440_exports_x86.tsv msftedit.dll #8) */
#endif
        { 9, "RichEditANSIWndProc" },
        { 10, "RichEdit10ANSIWndProc" },
    };
    check_ord_table("msftedit.dll", msft, sizeof(msft) / sizeof(msft[0]));

    static const ord_case_t shdoc[] = {
        { 106, "AddUrlToFavorites" },
        { 107, "DllCanUnloadNow" },
        { 108, "DllGetClassObject" },
        { 109, "DllGetVersion" },
        { 132, "HlinkFindFrame" },
        { 157, "SetShellOfflineState" },
        { 163, "SHAddSubscribeFavorite" },
    };
    check_ord_table("shdocvw.dll", shdoc, sizeof(shdoc) / sizeof(shdoc[0]));
}

static void test_shlwapi_shell32_oleaut32(void)
{
    static const ord_case_t shl[] = {
        { 553, "IsInternetESCEnabled" },
        { 567, "SHPropertyBag_ReadStrAlloc" },
        { 569, "DelayLoadFailureHook" },
        { 570, "SHPropertyBag_WriteBSTR" },
        { 629, "SHRegGetValueFromHKCUHKLM" },
        { 630, "SHRegGetBoolValueFromHKCUHKLM" },
    };
    check_ord_table("shlwapi.dll", shl, sizeof(shl) / sizeof(shl[0]));
    {
        static const ord_case_t shl_x86[] = {
            { 500, "AssocCreate" },
            { 501, "AssocGetPerceivedType" },
            { 502, "AssocIsDangerous" },
            { 503, "AssocQueryKeyA" },
            { 504, "AssocQueryKeyW" },
        };
#ifdef _WIN64
        HMODULE h = LoadLibraryA("shlwapi.dll");
        for (size_t i = 0; h && i < sizeof(shl_x86) / sizeof(shl_x86[0]); i++) {
            FARPROC by_ord = GetProcAddress(h, MAKEINTRESOURCEA(shl_x86[i].ord));
            FARPROC by_name = GetProcAddress(h, shl_x86[i].name);
            CHECK(by_ord != NULL && by_ord != by_name,
                  "x64 shlwapi #%u should be noname stub, not %s", (unsigned)shl_x86[i].ord, shl_x86[i].name);
        }
#else
        check_ord_table("shlwapi.dll", shl_x86, sizeof(shl_x86) / sizeof(shl_x86[0]));
#endif
    }

    static const ord_case_t sh32[] = {
        { 14, "SHStartNetConnectionDialogW" },
        { 22, "DAD_DragEnterEx2" },
        { 80, "SHOpenPropSheetW" },
        { 81, "OpenAs_RunDLL" },
        { 125, "OpenAs_RunDLLA" },
        { 133, "OpenAs_RunDLLW" },
        { 135, "PrepareDiscForBurnRunDllW" },
        { 138, "PrintersGetCommand_RunDLL" },
        { 139, "PrintersGetCommand_RunDLLA" },
        { 150, "PrintersGetCommand_RunDLLW" },
        { 199, "RealShellExecuteA" },
        { 207, "RealShellExecuteExA" },
        { 208, "RealShellExecuteExW" },
        { 226, "RealShellExecuteW" },
        { 228, "SHHelpShortcuts_RunDLL" },
        { 229, "SHHelpShortcuts_RunDLLA" },
        { 231, "SHSetFolderPathA" },
        { 232, "SHSetFolderPathW" },
        { 238, "SHHelpShortcuts_RunDLLW" },
        { 239, "PathIsSlowW" },
        { 240, "PathIsSlowA" },
        { 245, "SHTestTokenMembership" },
        { 505, "SHGetFolderPathEx" },
        { 506, "SHGetFolderPathW" },
        { 507, "SHGetIDListFromObject" },
        { 508, "SHGetIconOverlayIndexA" },
        { 509, "SHGetIconOverlayIndexW" },
        { 510, "SHGetInstanceExplorer" },
        { 511, "SHGetItemFromDataObject" },
        { 512, "SHGetItemFromObject" },
        { 682, "StgMakeUniqueName" },
        { 750, "SHGetAttributesFromDataObject" },
        { 846, "ILLoadFromStreamEx" },
        { 919, "GetSystemPersistedStorageItemList" },
        { 920, "CreateStorageItemFromPath_PartialTrustCaller" },
        { 921, "CreateStorageItemFromShellItem_FullTrustCaller" },
        { 925, "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage" },
        { 929, "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle" },
        { 931, "CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage" },
        { 935, "CreateStorageItemFromPath_FullTrustCaller" },
        { 936, "CreateStorageItemFromPath_FullTrustCaller_ForPackage" },
        { 937, "CStorageItem_GetValidatedStorageItemObject" },
        { 941, "IsProcessAnExplorer" },
        { 942, "IsDesktopExplorerProcess" },
    };
    check_ord_table("shell32.dll", sh32, sizeof(sh32) / sizeof(sh32[0]));
#ifdef _WIN64
    static const ord_case_t sh32_arch[] = {
        { 366, "SHELL32_CDBurn_IsBlankDisc" },
        { 367, "SHELL32_CDBurn_IsBlankDisc2" },
        { 424, "SHELL32_GetThumbnailAdornerFromFactory" },
        { 425, "SHELL32_GetThumbnailAdornerFromFactory2" },
    };
#else
    static const ord_case_t sh32_arch[] = {
        { 366, "SHELL32_CDBurn_IsBlankDisc2" },
        { 367, "SHELL32_CDBurn_IsBlankDisc" },
        { 424, "SHELL32_GetThumbnailAdornerFromFactory2" },
        { 425, "SHELL32_GetThumbnailAdornerFromFactory" },
    };
#endif
    check_ord_table("shell32.dll", sh32_arch, sizeof(sh32_arch) / sizeof(sh32_arch[0]));

    static const ord_case_t oa_common[] = {
        { 444, "OaEnablePerUserTLibRegistration" },
        { 500, "OACleanup" },
    };
    check_ord_table("oleaut32.dll", oa_common, sizeof(oa_common) / sizeof(oa_common[0]));
#ifdef _WIN64
    static const ord_case_t oa_arch[] = {
        { 144, "BSTR_UserFree64" },
        { 301, "DllCanUnloadNow" },
        { 352, "OACreateTypeLib2" },
        { 380, "VARIANT_UserSize64" },
        { 381, "VARIANT_UserUnmarshal64" },
    };
    check_ord_table("oleaut32.dll", oa_arch, sizeof(oa_arch) / sizeof(oa_arch[0]));
#else
    static const ord_case_t oa_arch[] = {
        { 144, "DllCanUnloadNow" },
        { 301, "OACreateTypeLib2" },
    };
    check_ord_table("oleaut32.dll", oa_arch, sizeof(oa_arch) / sizeof(oa_arch[0]));
    {
        HMODULE oa = LoadLibraryA("oleaut32.dll");
        CHECK(GetProcAddress(oa, MAKEINTRESOURCEA(352)) == NULL, "x86 oleaut32 #352 absent");
        CHECK(GetProcAddress(oa, MAKEINTRESOURCEA(380)) == NULL, "x86 oleaut32 #380 absent");
        CHECK(GetProcAddress(oa, MAKEINTRESOURCEA(381)) == NULL, "x86 oleaut32 #381 absent");
    }
#endif
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_touchpad_sensitivity();
    test_user32();
    test_xinput9_1_0();
    test_dwmapi_uxtheme_ws2_oledlg_msftedit_shdocvw();
    test_shlwapi_shell32_oleaut32();
    if (g_fails) {
        printf("TEST_WIN11_ORDINALS_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_WIN11_ORDINALS_1440 OK\n");
    return 0;
}
