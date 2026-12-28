/*
 * user32_mag_desk_ime_562.c: Wave U32-3 (Topic 562) comprehensive test covering all 55 exports:
 *   - 13 Magnification & Desktop Color Transform exports
 *   - 8  Shutdown Reason & UI Warnings exports
 *   - 16 Desktop, WindowStation, Session & MMCSS exports
 *   - 18 IME, LPK, TSF, DBCS, MBCS & Remote Fonts exports
 *   - Real behavioral round-trips, PAGE_NOACCESS probes, and i386 ESP balance.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winnls32.h>
#include <reason.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG TEST_NTSTATUS;

typedef struct {
    float v[3][3];
} TEST_MAGTRANSFORM;

typedef struct {
    float transform[5][5];
} TEST_MAGCOLOREFFECT;

typedef struct {
    BOOL enabled;
    RECT src;
    RECT dst;
} TEST_MAG_INPUT_XFORM;

typedef struct {
    DWORD dwCode;
    WCHAR szName[MAX_REASON_NAME_LEN];
    WCHAR szDesc[MAX_REASON_DESC_LEN];
} TEST_REASON;

typedef struct {
    TEST_REASON **rgReasons;
    int cReasons;
    int cReasonCapacity;
    int cMaxReasons;
} TEST_REASONDATA;

typedef struct {
    DWORD cbSize;
    DWORD uFlags;
    DWORD dwReasonCode;
    DWORD dwEventType;
    DWORD dwEventID;
    WCHAR szComment[MAX_REASON_COMMENT_LEN];
    WCHAR szBugID[MAX_REASON_BUGID_LEN];
} TEST_SHUTDOWN_REASON;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TEST_UNICODE_STRING;

typedef struct {
    void *lpfnLpkTabbedTextOut;
    void *lpfnLpkPSMTextOut;
    void *lpfnLpkDrawTextEx;
    void *lpfnLpkEditControl;
} TEST_LPK_HOOKS;

static void *find_eat_export(HMODULE mod, const char *target_name)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!exp_rva) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, target_name) == 0) {
            return (void *)(base + funcs[ords[i]]);
        }
    }
    return NULL;
}

#ifdef __i386__
static __attribute__((noinline)) uint32_t read_esp(void)
{
    uint32_t v;
    __asm__ __volatile__("movl %%esp, %0" : "=r"(v));
    return v;
}
#endif

static int g_lpk_psm_hook_calls = 0;
static int g_lpk_tab_hook_calls = 0;

static BOOL WINAPI test_lpk_psm_hook(HDC hdc, int x, int y, LPCWSTR s, int n, DWORD flags)
{
    (void)hdc; (void)x; (void)y; (void)s; (void)n; (void)flags;
    g_lpk_psm_hook_calls++;
    return TRUE;
}

static LONG WINAPI test_lpk_tab_hook(HDC hdc, int x, int y, LPCWSTR s, int n, int ntabs,
                                     const INT *tabs, int origin, BOOL draw,
                                     int cw, int ch, int cs)
{
    (void)hdc; (void)x; (void)y; (void)s; (void)n; (void)ntabs;
    (void)tabs; (void)origin; (void)draw; (void)cw; (void)ch; (void)cs;
    g_lpk_tab_hook_calls++;
    return MAKELONG(77, 19);
}

/* 0, or the error; 1000: no desktop handle of its own */
static DWORD WINAPI own_desktop_handle_thread(void *hwnd)
{
    BOOL (WINAPI *check)(HWND, DWORD) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "CheckWindowThreadDesktop");
    HDESK old = GetThreadDesktop(GetCurrentThreadId()), own = OpenDesktopW(L"Default", 0, FALSE, GENERIC_ALL);
    if (!own || own == old || !SetThreadDesktop(own) || GetThreadDesktop(GetCurrentThreadId()) != own) return 1000;
    DWORD r = check(hwnd, 0) ? 0 : GetLastError();
    SetThreadDesktop(old);
    CloseDesktop(own);
    return r;
}

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32.dll loaded");
    if (!u32) return 1;

    static const char *const k_exports[55] = {
        /* 13 Magnification & Desktop Color Transform */
        "ControlMagnification",
        "GetMagnificationDesktopColorEffect",
        "GetMagnificationDesktopMagnification",
        "GetMagnificationDesktopSamplingMode",
        "GetMagnificationLensCtxInformation",
        "SetDesktopColorTransform",
        "SetFullscreenMagnifierOffsetsDWMUpdated",
        "SetMagnificationDesktopColorEffect",
        "SetMagnificationDesktopMagnification",
        "SetMagnificationDesktopMagnifierOffsetsDWMUpdated",
        "SetMagnificationDesktopSamplingMode",
        "SetMagnificationLensCtxInformation",
        "SetMirrorRendering",
        /* 8 Shutdown Reason & UI Warnings */
        "BuildReasonArray",
        "CancelShutdown",
        "DestroyReasons",
        "DisplayExitWindowsWarnings",
        "GetReasonTitleFromReasonCode",
        "ReasonCodeNeedsBugID",
        "ReasonCodeNeedsComment",
        "RecordShutdownReason",
        /* 16 Desktop, WindowStation, Session & MMCSS */
        "CheckProcessSession",
        "CheckWindowThreadDesktop",
        "EnableSessionForMMCSS",
        "GetDesktopID",
        "GetInputDesktop",
        "GetWinStationInfo",
        "LockWindowStation",
        "OpenThreadDesktop",
        "RegisterSessionPort",
        "ResolveDesktopForWOW",
        "SwitchDesktopWithFade",
        "UnlockWindowStation",
        "UnregisterSessionPort",
        "UpdateDefaultDesktopThumbnail",
        "UpdatePerUserSystemParameters",
        "_UserTestTokenForInteractive",
        /* 18 IME, LPK, TSF, DBCS, MBCS & Remote Fonts */
        "CheckDBCSEnabledExt",
        "CliImmSetHotKey",
        "IMPGetIMEA",
        "IMPGetIMEW",
        "IMPQueryIMEA",
        "IMPQueryIMEW",
        "IMPSetIMEA",
        "IMPSetIMEW",
        "InitializeLpkHooks",
        "IsThreadTSFEventAware",
        "LoadRemoteFonts",
        "MBToWCSEx",
        "MBToWCSExt",
        "MakeThreadTSFEventAware",
        "RemoveThreadTSFEventAwareness",
        "UserLpkPSMTextOut",
        "UserLpkTabbedTextOut",
        "WCSToMBEx",
    };

    for (int i = 0; i < 55; i++) {
        void *gpa = (void *)GetProcAddress(u32, k_exports[i]);
        void *eat = find_eat_export(u32, k_exports[i]);
        CHECK(gpa != NULL, "GetProcAddress(%s)", k_exports[i]);
        CHECK(eat != NULL, "EAT(%s)", k_exports[i]);
    }

#define RESOLVE(ret, name, args) \
    typedef ret (WINAPI *pfn_##name) args; \
    pfn_##name fn_##name = (pfn_##name)(void *)GetProcAddress(u32, #name); \
    CHECK(fn_##name != NULL, "resolve %s", #name)

    /* Group 1 */
    RESOLVE(BOOL, ControlMagnification, (DWORD, void *));
    RESOLVE(BOOL, GetMagnificationDesktopColorEffect, (TEST_MAGCOLOREFFECT *));
    RESOLVE(BOOL, GetMagnificationDesktopMagnification, (double *, int *, int *));
    RESOLVE(BOOL, GetMagnificationDesktopSamplingMode, (DWORD *));
    RESOLVE(BOOL, GetMagnificationLensCtxInformation, (HWND, DWORD, void *, SIZE_T));
    RESOLVE(BOOL, SetDesktopColorTransform, (const void *));
    RESOLVE(BOOL, SetFullscreenMagnifierOffsetsDWMUpdated, (DWORD, int, int));
    RESOLVE(BOOL, SetMagnificationDesktopColorEffect, (const TEST_MAGCOLOREFFECT *));
    RESOLVE(BOOL, SetMagnificationDesktopMagnification, (double, int, int));
    RESOLVE(BOOL, SetMagnificationDesktopMagnifierOffsetsDWMUpdated, (const void *));
    RESOLVE(BOOL, SetMagnificationDesktopSamplingMode, (DWORD));
    RESOLVE(BOOL, SetMagnificationLensCtxInformation, (HWND, DWORD, const void *, SIZE_T));
    RESOLVE(BOOL, SetMirrorRendering, (HWND, BOOL));
    /* Group 2 */
    RESOLVE(BOOL, BuildReasonArray, (TEST_REASONDATA *, BOOL, BOOL));
    RESOLVE(BOOL, CancelShutdown, (void));
    RESOLVE(void, DestroyReasons, (TEST_REASONDATA *));
    RESOLVE(BOOL, DisplayExitWindowsWarnings, (ULONG));
    RESOLVE(BOOL, GetReasonTitleFromReasonCode, (DWORD, WCHAR *, DWORD));
    RESOLVE(BOOL, ReasonCodeNeedsBugID, (DWORD));
    RESOLVE(BOOL, ReasonCodeNeedsComment, (DWORD));
    RESOLVE(BOOL, RecordShutdownReason, (const void *));
    /* Group 3 */
    RESOLVE(TEST_NTSTATUS, CheckProcessSession, (DWORD));
    RESOLVE(BOOL, CheckWindowThreadDesktop, (HWND, DWORD));
    RESOLVE(BOOL, EnableSessionForMMCSS, (BOOL));
    RESOLVE(BOOL, GetDesktopID, (HANDLE, ULONG_PTR *));
    RESOLVE(HANDLE, GetInputDesktop, (void));
    RESOLVE(BOOL, GetWinStationInfo, (void *));
    RESOLVE(BOOL, LockWindowStation, (HANDLE));
    RESOLVE(HANDLE, OpenThreadDesktop, (DWORD, DWORD, BOOL, DWORD));
    RESOLVE(TEST_NTSTATUS, RegisterSessionPort, (HANDLE));
    RESOLVE(TEST_NTSTATUS, ResolveDesktopForWOW, (TEST_UNICODE_STRING *));
    RESOLVE(BOOL, SwitchDesktopWithFade, (HANDLE, DWORD, DWORD));
    RESOLVE(BOOL, UnlockWindowStation, (HANDLE));
    RESOLVE(TEST_NTSTATUS, UnregisterSessionPort, (void));
    RESOLVE(BOOL, UpdateDefaultDesktopThumbnail, (HANDLE, HANDLE, DWORD, DWORD, DWORD));
    RESOLVE(BOOL, UpdatePerUserSystemParameters, (DWORD));
    RESOLVE(TEST_NTSTATUS, _UserTestTokenForInteractive, (HANDLE, LUID *));
    /* Group 4 */
    RESOLVE(BOOL, CheckDBCSEnabledExt, (void));
    RESOLVE(BOOL, CliImmSetHotKey, (DWORD, UINT, UINT, HKL));
    RESOLVE(BOOL, IMPGetIMEA, (HWND, LPIMEPROA));
    RESOLVE(BOOL, IMPGetIMEW, (HWND, LPIMEPROW));
    RESOLVE(BOOL, IMPQueryIMEA, (LPIMEPROA));
    RESOLVE(BOOL, IMPQueryIMEW, (LPIMEPROW));
    RESOLVE(BOOL, IMPSetIMEA, (HWND, const IMEPROA *));
    RESOLVE(BOOL, IMPSetIMEW, (HWND, const IMEPROW *));
    RESOLVE(void, InitializeLpkHooks, (const TEST_LPK_HOOKS *));
    RESOLVE(BOOL, IsThreadTSFEventAware, (DWORD));
    RESOLVE(void, LoadRemoteFonts, (void));
    RESOLVE(int, MBToWCSEx, (WORD, LPCSTR, int, LPWSTR *, int, BOOL));
    RESOLVE(int, MBToWCSExt, (LPCSTR, int, LPWSTR *, int, BOOL));
    RESOLVE(BOOL, MakeThreadTSFEventAware, (DWORD));
    RESOLVE(BOOL, RemoveThreadTSFEventAwareness, (DWORD));
    RESOLVE(BOOL, UserLpkPSMTextOut, (HDC, int, int, LPCWSTR, int, DWORD));
    RESOLVE(LONG, UserLpkTabbedTextOut, (HDC, int, int, LPCWSTR, int, int, const INT *, int, BOOL, int, int, int));
    RESOLVE(int, WCSToMBEx, (WORD, LPCWSTR, int, LPSTR *, int, BOOL));
#undef RESOLVE

    if (g_fails) return 1;

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"U32-3 Test", WS_OVERLAPPEDWINDOW,
                                10, 10, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

#ifdef __i386__
    uint32_t esp_before = read_esp();
#endif

    /* ========================================================================
     * 1. Magnification & Desktop Color Transform (13 exports)
     * ======================================================================== */
    {
        DWORD active = 99;
        CHECK(fn_ControlMagnification(3, &active) && active == 0, "ControlMagnification query initial");
        CHECK(fn_ControlMagnification(1, NULL), "ControlMagnification start");
        CHECK(fn_ControlMagnification(3, &active) && active == 1, "ControlMagnification query active");
        TEST_MAG_INPUT_XFORM ix_in = { TRUE, { 0, 0, 800, 600 }, { 10, 20, 410, 320 } };
        TEST_MAG_INPUT_XFORM ix_out = { 0 };
        CHECK(fn_ControlMagnification(4, &ix_in), "ControlMagnification set input xform");
        CHECK(fn_ControlMagnification(5, &ix_out) && ix_out.enabled && ix_out.dst.right == 410,
              "ControlMagnification get input xform");
        CHECK(fn_ControlMagnification(0, NULL), "ControlMagnification stop");
        CHECK(fn_ControlMagnification(3, &active) && active == 0, "ControlMagnification stopped");
        SetLastError(0);
        CHECK(!fn_ControlMagnification(99, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ControlMagnification invalid cmd");

        double sc = 0.0;
        int xo = -1, yo = -1;
        CHECK(fn_GetMagnificationDesktopMagnification(&sc, &xo, &yo) && sc == 1.0 && xo == 0 && yo == 0,
              "GetMagnificationDesktopMagnification default");
        CHECK(fn_SetMagnificationDesktopMagnification(2.5, 120, -45), "SetMagnificationDesktopMagnification");
        CHECK(fn_GetMagnificationDesktopMagnification(&sc, &xo, &yo) && sc == 2.5 && xo == 120 && yo == -45,
              "GetMagnificationDesktopMagnification round-trip");
        SetLastError(0);
        CHECK(!fn_SetMagnificationDesktopMagnification(0.5, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetMagnificationDesktopMagnification rejects <1.0");
        CHECK(!fn_SetMagnificationDesktopMagnification(NAN, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetMagnificationDesktopMagnification rejects NaN");

        TEST_MAGCOLOREFFECT eff = { 0 }, got_eff = { 0 };
        CHECK(fn_GetMagnificationDesktopColorEffect(&got_eff) && got_eff.transform[0][0] == 1.0f && got_eff.transform[4][4] == 1.0f,
              "GetMagnificationDesktopColorEffect identity");
        eff.transform[0][0] = -1.0f; eff.transform[1][1] = -1.0f; eff.transform[2][2] = -1.0f;
        eff.transform[3][3] = 1.0f; eff.transform[4][0] = 1.0f; eff.transform[4][1] = 1.0f;
        eff.transform[4][2] = 1.0f; eff.transform[4][4] = 1.0f;
        CHECK(fn_SetMagnificationDesktopColorEffect(&eff), "SetMagnificationDesktopColorEffect");
        CHECK(fn_GetMagnificationDesktopColorEffect(&got_eff) && memcmp(&eff, &got_eff, sizeof(eff)) == 0,
              "GetMagnificationDesktopColorEffect round-trip");
        eff.transform[0][0] = 0.75f;
        CHECK(fn_SetDesktopColorTransform(&eff), "SetDesktopColorTransform");
        CHECK(fn_GetMagnificationDesktopColorEffect(&got_eff) && got_eff.transform[0][0] == 0.75f,
              "SetDesktopColorTransform visible via GetMagnificationDesktopColorEffect");
        CHECK(fn_SetDesktopColorTransform(NULL), "SetDesktopColorTransform(NULL) resets");
        CHECK(fn_GetMagnificationDesktopColorEffect(&got_eff) && got_eff.transform[0][0] == 1.0f,
              "SetDesktopColorTransform(NULL) identity");

        DWORD smode = 99;
        CHECK(fn_GetMagnificationDesktopSamplingMode(&smode) && smode == 0, "GetMagnificationDesktopSamplingMode default");
        CHECK(fn_SetMagnificationDesktopSamplingMode(1), "SetMagnificationDesktopSamplingMode(1)");
        CHECK(fn_GetMagnificationDesktopSamplingMode(&smode) && smode == 1, "GetMagnificationDesktopSamplingMode(1)");
        SetLastError(0);
        CHECK(!fn_SetMagnificationDesktopSamplingMode(2) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetMagnificationDesktopSamplingMode rejects 2");

        RECT src_in = { 10, 20, 310, 220 }, src_out = { 0 };
        CHECK(fn_SetMagnificationLensCtxInformation(hwnd, 1, &src_in, sizeof(src_in)), "SetMagnificationLensCtxInformation source");
        CHECK(fn_GetMagnificationLensCtxInformation(hwnd, 1, &src_out, sizeof(src_out)) &&
              memcmp(&src_in, &src_out, sizeof(src_in)) == 0, "GetMagnificationLensCtxInformation source");
        TEST_MAGTRANSFORM xform = { 0 };
        CHECK(fn_GetMagnificationLensCtxInformation(hwnd, 2, &xform, sizeof(xform)) && xform.v[0][0] == 1.0f,
              "GetMagnificationLensCtxInformation default transform");
        DWORD custom_in = 0xCAFEBABEu, custom_out = 0;
        CHECK(fn_SetMagnificationLensCtxInformation(hwnd, 9, &custom_in, sizeof(custom_in)), "SetMagnificationLensCtxInformation custom");
        CHECK(fn_GetMagnificationLensCtxInformation(hwnd, 9, &custom_out, sizeof(custom_out)) && custom_out == 0xCAFEBABEu,
              "GetMagnificationLensCtxInformation custom");
        SetLastError(0);
        CHECK(!fn_GetMagnificationLensCtxInformation((HWND)(uintptr_t)0xDEAD, 1, &src_out, sizeof(src_out)) &&
              GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetMagnificationLensCtxInformation invalid hwnd");

        CHECK(fn_SetFullscreenMagnifierOffsetsDWMUpdated(1, 33, 44), "SetFullscreenMagnifierOffsetsDWMUpdated");
        CHECK(fn_GetMagnificationDesktopMagnification(&sc, &xo, &yo) && xo == 33 && yo == 44,
              "SetFullscreenMagnifierOffsetsDWMUpdated updates offsets");
        POINT pt_off = { 77, 88 };
        CHECK(fn_SetMagnificationDesktopMagnifierOffsetsDWMUpdated(&pt_off), "SetMagnificationDesktopMagnifierOffsetsDWMUpdated");
        CHECK(fn_GetMagnificationDesktopMagnification(&sc, &xo, &yo) && xo == 77 && yo == 88,
              "SetMagnificationDesktopMagnifierOffsetsDWMUpdated updates offsets");
        CHECK(fn_ControlMagnification(2, NULL), "ControlMagnification reset");

        CHECK(fn_SetMirrorRendering(hwnd, TRUE), "SetMirrorRendering TRUE");
        CHECK(fn_SetMirrorRendering(hwnd, FALSE), "SetMirrorRendering FALSE");
        SetLastError(0);
        CHECK(!fn_SetMirrorRendering((HWND)(uintptr_t)0xDEAD, TRUE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "SetMirrorRendering invalid hwnd");
    }

    /* ========================================================================
     * 2. Shutdown Reason & UI Warnings (8 exports)
     * ======================================================================== */
    {
        TEST_REASONDATA rd = { 0 };
        CHECK(fn_BuildReasonArray(&rd, TRUE, TRUE), "BuildReasonArray planned");
        CHECK(rd.rgReasons != NULL && rd.cReasons > 0 && rd.cMaxReasons == MAX_NUM_REASONS,
              "BuildReasonArray populated (%d)", rd.cReasons);
        for (int i = 0; i < rd.cReasons; i++) {
            CHECK(rd.rgReasons[i] != NULL && (rd.rgReasons[i]->dwCode & SHTDN_REASON_FLAG_PLANNED) != 0,
                  "BuildReasonArray entry %d planned", i);
        }
        fn_DestroyReasons(&rd);
        CHECK(rd.rgReasons == NULL && rd.cReasons == 0, "DestroyReasons cleared");

        /* C2 regression: forged DestroyReasons struct must NOT free arbitrary guest LocalAlloc */
        void *live_blk = LocalAlloc(LPTR, 64);
        CHECK(live_blk != NULL, "LocalAlloc live block for C2");
        if (live_blk) {
            memset(live_blk, 0x5A, 64);
            TEST_REASONDATA forged = { (TEST_REASON **)live_blk, 1, 1, 1 };
            fn_DestroyReasons(&forged);
            CHECK(forged.rgReasons == NULL && forged.cReasons == 0, "DestroyReasons zeros forged struct");
            CHECK(((BYTE *)live_blk)[0] == 0x5A && ((BYTE *)live_blk)[63] == 0x5A, "forged block untouched");
            CHECK(LocalFree(live_blk) == NULL, "forged block still valid to LocalFree");
        }
        /* C2 regression: shrunk cReasons still frees cleanly without crash */
        if (fn_BuildReasonArray(&rd, TRUE, FALSE) && rd.cReasons > 1) {
            rd.cReasons = 1;
            fn_DestroyReasons(&rd);
            CHECK(rd.rgReasons == NULL && rd.cReasons == 0, "DestroyReasons after shrunk cReasons");
        }

        WCHAR title[128] = { 0 };
        CHECK(fn_GetReasonTitleFromReasonCode(SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_HARDWARE | SHTDN_REASON_MINOR_MAINTENANCE,
                                              title, 128) && title[0] != 0,
              "GetReasonTitleFromReasonCode hardware maintenance");
        SetLastError(0);
        CHECK(!fn_GetReasonTitleFromReasonCode(SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_HARDWARE | SHTDN_REASON_MINOR_MAINTENANCE,
                                               title, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetReasonTitleFromReasonCode small buffer");

        CHECK(fn_ReasonCodeNeedsBugID(SHTDN_REASON_FLAG_DIRTY_PROBLEM_ID_REQUIRED), "ReasonCodeNeedsBugID flag");
        CHECK(fn_ReasonCodeNeedsBugID(SHTDN_REASON_MAJOR_SYSTEM | SHTDN_REASON_MINOR_BLUESCREEN), "ReasonCodeNeedsBugID bluescreen");
        CHECK(!fn_ReasonCodeNeedsBugID(SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_OTHER), "ReasonCodeNeedsBugID false");

        CHECK(fn_ReasonCodeNeedsComment(SHTDN_REASON_FLAG_COMMENT_REQUIRED), "ReasonCodeNeedsComment flag");
        CHECK(fn_ReasonCodeNeedsComment(SHTDN_REASON_MAJOR_SYSTEM | SHTDN_REASON_MINOR_SECURITY), "ReasonCodeNeedsComment security");
        CHECK(!fn_ReasonCodeNeedsComment(SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_SECURITYFIX),
              "ReasonCodeNeedsComment planned securityfix FALSE (m2)");
        CHECK(fn_ReasonCodeNeedsComment(SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_SECURITYFIX),
              "ReasonCodeNeedsComment unplanned securityfix TRUE (m2)");
        CHECK(!fn_ReasonCodeNeedsComment(SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_OTHER), "ReasonCodeNeedsComment false");

        SetLastError(0);
        CHECK(!fn_CancelShutdown() && GetLastError() == ERROR_NO_SHUTDOWN_IN_PROGRESS,
              "CancelShutdown without pending shutdown");
        TEST_SHUTDOWN_REASON srec = { 0 };
        srec.cbSize = sizeof(srec);
        srec.uFlags = EWX_REBOOT;
        srec.dwReasonCode = SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_SOFTWARE | SHTDN_REASON_MINOR_UPGRADE;
        wcscpy(srec.szComment, L"Planned test reboot");
        CHECK(fn_RecordShutdownReason(&srec), "RecordShutdownReason");
        CHECK(fn_CancelShutdown(), "CancelShutdown clears pending");
        SetLastError(0);
        CHECK(!fn_CancelShutdown() && GetLastError() == ERROR_NO_SHUTDOWN_IN_PROGRESS,
              "CancelShutdown second call fails");

        CHECK(fn_DisplayExitWindowsWarnings(EWX_SHUTDOWN | EWX_FORCEIFHUNG), "DisplayExitWindowsWarnings valid");
        SetLastError(0);
        CHECK(!fn_DisplayExitWindowsWarnings(0x80000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
              "DisplayExitWindowsWarnings invalid flags");
    }

    /* ========================================================================
     * 3. Desktop, WindowStation, Session & MMCSS (16 exports)
     * ======================================================================== */
    {
        CHECK(fn_CheckProcessSession(GetCurrentProcessId()) == 0, "CheckProcessSession self");
        CHECK(fn_CheckProcessSession(0) == (TEST_NTSTATUS)0xC000000Du, "CheckProcessSession 0");
        CHECK(fn_CheckProcessSession(0x7FFFFFF0u) == (TEST_NTSTATUS)0xC000000Bu, "CheckProcessSession invalid pid");

        CHECK(fn_CheckWindowThreadDesktop(hwnd, GetCurrentThreadId()), "CheckWindowThreadDesktop same thread");
        CHECK(fn_CheckWindowThreadDesktop(hwnd, 0), "CheckWindowThreadDesktop 0=current");
        SetLastError(0);
        CHECK(!fn_CheckWindowThreadDesktop((HWND)(uintptr_t)0xDEAD, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "CheckWindowThreadDesktop invalid hwnd");
        HANDLE odt = CreateThread(NULL, 0, own_desktop_handle_thread, hwnd, 0, NULL);
        DWORD odr = 9999;
        CHECK(odt && WaitForSingleObject(odt, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(odt, &odr) && odr == 0,
              "CheckWindowThreadDesktop from a thread on its own handle of Default: %lu", (unsigned long)odr);
        CloseHandle(odt);

        CHECK(fn_EnableSessionForMMCSS(TRUE), "EnableSessionForMMCSS TRUE");
        CHECK(fn_EnableSessionForMMCSS(FALSE), "EnableSessionForMMCSS FALSE");

        HDESK def_desk = fn_GetInputDesktop();
        CHECK(def_desk != NULL, "GetInputDesktop non-null");
        ULONG_PTR id_def = 0, id_custom = 0;
        SetLastError(0);
        CHECK(!fn_GetDesktopID(def_desk, &id_def) && GetLastError() == ERROR_ACCESS_DENIED,
              "GetDesktopID requires SeTcbPrivilege (Win11 26100 p8r5)");

        HDESK custom_desk = CreateDesktopW(L"U32_3_TestDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
        CHECK(custom_desk != NULL, "CreateDesktopW");
        if (custom_desk) {
            SetLastError(0);
            CHECK(!fn_GetDesktopID(custom_desk, &id_custom) && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetDesktopID custom requires SeTcbPrivilege (err=%lu)", (unsigned long)GetLastError());
            CHECK(fn_SwitchDesktopWithFade(custom_desk, 150, 1), "SwitchDesktopWithFade custom");
            CHECK(fn_GetInputDesktop() == custom_desk, "GetInputDesktop reflects SwitchDesktopWithFade");
            /* M3 regression: GetDesktopWindow() stays on Default desktop even after SwitchDesktop */
            CHECK(fn_CheckWindowThreadDesktop(GetDesktopWindow(), GetCurrentThreadId()),
                  "CheckWindowThreadDesktop(GetDesktopWindow) stays TRUE after SwitchDesktop (M3)");
            CHECK(fn_SwitchDesktopWithFade(def_desk, 100, 0), "SwitchDesktopWithFade back to Default");
            CHECK(fn_GetInputDesktop() == def_desk, "GetInputDesktop restored to Default");
            CloseDesktop(custom_desk);
        }
        SetLastError(0);
        CHECK(!fn_SwitchDesktopWithFade((HANDLE)(uintptr_t)0xDEAD, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "SwitchDesktopWithFade invalid handle");

        HWINSTA ws = GetProcessWindowStation();
        CHECK(ws != NULL, "GetProcessWindowStation");
        DWORD ws_flags = 0;
        CHECK(fn_GetWinStationInfo(&ws_flags) && (ws_flags & 1u) != 0 && (ws_flags & 2u) == 0,
              "GetWinStationInfo unlocked (%#x)", ws_flags);
        CHECK(fn_LockWindowStation(ws), "LockWindowStation");
        CHECK(fn_GetWinStationInfo(&ws_flags) && (ws_flags & 2u) != 0,
              "GetWinStationInfo locked (%#x)", ws_flags);
        CHECK(fn_UnlockWindowStation(ws), "UnlockWindowStation");
        CHECK(fn_GetWinStationInfo(&ws_flags) && (ws_flags & 2u) == 0,
              "GetWinStationInfo unlocked again (%#x)", ws_flags);
        SetLastError(0);
        CHECK(!fn_LockWindowStation(def_desk) && GetLastError() == ERROR_INVALID_HANDLE,
              "LockWindowStation rejects desktop handle");

        HDESK opened = fn_OpenThreadDesktop(GetCurrentThreadId(), 0, FALSE, GENERIC_ALL);
        CHECK(opened != NULL, "OpenThreadDesktop self");
        if (opened) CloseDesktop(opened);
        SetLastError(0);
        CHECK(fn_OpenThreadDesktop(GetCurrentThreadId(), 0x80u, FALSE, GENERIC_ALL) == NULL &&
              GetLastError() == ERROR_INVALID_FLAGS, "OpenThreadDesktop invalid flags");
        SetLastError(0);
        CHECK(fn_OpenThreadDesktop(0, 0, FALSE, GENERIC_ALL) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "OpenThreadDesktop tid 0");

        CHECK(fn_UnregisterSessionPort() == (TEST_NTSTATUS)0xC0000225u, "UnregisterSessionPort when empty");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW");
        CHECK(fn_RegisterSessionPort(ev) == 0, "RegisterSessionPort valid");
        CHECK(fn_UnregisterSessionPort() == 0, "UnregisterSessionPort registered");
        CHECK(fn_RegisterSessionPort(NULL) == (TEST_NTSTATUS)0xC0000008u, "RegisterSessionPort NULL");
        /* M1 regression: reject negative pseudo-handles (-1, -2) */
        CHECK(fn_RegisterSessionPort((HANDLE)(LONG_PTR)-1) == (TEST_NTSTATUS)0xC0000008u, "RegisterSessionPort -1 rejected");
        CHECK(fn_RegisterSessionPort((HANDLE)(LONG_PTR)-2) == (TEST_NTSTATUS)0xC0000008u, "RegisterSessionPort -2 rejected (M1)");
        CloseHandle(ev);

        WCHAR wow_buf[64] = { 0 };
        TEST_UNICODE_STRING wow_us = { 0, sizeof(wow_buf), wow_buf };
        CHECK(fn_ResolveDesktopForWOW(&wow_us) == 0 && wow_us.Length > 0 &&
              wcsicmp(wow_buf, L"WinSta0\\Default") == 0,
              "ResolveDesktopForWOW empty -> WinSta0\\Default");
        wcscpy(wow_buf, L"CustomDesktop");
        wow_us.Length = (USHORT)(wcslen(wow_buf) * sizeof(WCHAR));
        wow_us.MaximumLength = sizeof(wow_buf);
        CHECK(fn_ResolveDesktopForWOW(&wow_us) == 0 &&
              wcsicmp(wow_buf, L"WinSta0\\CustomDesktop") == 0,
              "ResolveDesktopForWOW bare name");
        TEST_UNICODE_STRING small_us = { 0, 4, wow_buf };
        CHECK(fn_ResolveDesktopForWOW(&small_us) == (TEST_NTSTATUS)0xC0000023u,
              "ResolveDesktopForWOW small buffer");

        HDC scr = GetDC(NULL);
        HBITMAP hbmp = CreateCompatibleBitmap(scr, 32, 32);
        CHECK(hbmp != NULL, "CreateCompatibleBitmap");
        CHECK(fn_UpdateDefaultDesktopThumbnail(def_desk, hbmp, 32, 32, 0), "UpdateDefaultDesktopThumbnail set");
        CHECK(fn_UpdateDefaultDesktopThumbnail(def_desk, NULL, 0, 0, 0), "UpdateDefaultDesktopThumbnail clear");
        SetLastError(0);
        CHECK(!fn_UpdateDefaultDesktopThumbnail(def_desk, hbmp, 0, 32, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "UpdateDefaultDesktopThumbnail zero width");
        DeleteObject(hbmp);
        ReleaseDC(NULL, scr);

        CHECK(fn_UpdatePerUserSystemParameters(1), "UpdatePerUserSystemParameters");

        HANDLE tok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL, "OpenProcessToken");
        LUID auth_id = { 0, 0 };
        CHECK(fn__UserTestTokenForInteractive(tok, &auth_id) == 0 && (auth_id.LowPart != 0 || auth_id.HighPart != 0),
              "_UserTestTokenForInteractive valid token");
        CHECK(fn__UserTestTokenForInteractive(NULL, NULL) == (TEST_NTSTATUS)0xC0000008u,
              "_UserTestTokenForInteractive NULL token");
        CloseHandle(tok);
    }

    /* ========================================================================
     * 4. IME, LPK, TSF, DBCS, MBCS & Remote Fonts (18 exports)
     * ======================================================================== */
    {
        UINT acp = GetACP();
        BOOL expect_dbcs = (acp == 932 || acp == 936 || acp == 949 || acp == 950 || acp == 1361);
        CHECK(fn_CheckDBCSEnabledExt() == expect_dbcs, "CheckDBCSEnabledExt matches ACP=%u", acp);

        CHECK(fn_CliImmSetHotKey(0x30u, 0x0001u, VK_SPACE, NULL), "CliImmSetHotKey set");
        CHECK(fn_CliImmSetHotKey(0x30u, 0, 0, NULL), "CliImmSetHotKey clear");
        SetLastError(0);
        CHECK(!fn_CliImmSetHotKey(0, 1, VK_SPACE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CliImmSetHotKey id 0 rejected");

        IMEPROW imew = { 0 }, imew_got = { 0 };
        CHECK(fn_IMPGetIMEW(hwnd, &imew_got) && imew_got.wVersion != 0 && wcscmp(imew_got.szName, L"MSIME") == 0,
              "IMPGetIMEW default");
        imew.hWnd = hwnd;
        imew.wVersion = 0x00040001u;
        wcscpy(imew.szName, L"CustomIME");
        wcscpy(imew.szDescription, L"Custom Test IME");
        wcscpy(imew.szOptions, L"opt1");
        CHECK(fn_IMPSetIMEW(hwnd, &imew), "IMPSetIMEW");
        memset(&imew_got, 0, sizeof(imew_got));
        CHECK(fn_IMPGetIMEW(hwnd, &imew_got) && imew_got.wVersion == 0x00040001u &&
              wcscmp(imew_got.szName, L"CustomIME") == 0, "IMPGetIMEW round-trip");

        IMEPROW q_w = { 0 };
        wcscpy(q_w.szName, L"CustomIME");
        CHECK(fn_IMPQueryIMEW(&q_w) && wcscmp(q_w.szDescription, L"Custom Test IME") == 0, "IMPQueryIMEW match");
        IMEPROW q_miss = { 0 };
        wcscpy(q_miss.szName, L"NonExistentIME");
        CHECK(!fn_IMPQueryIMEW(&q_miss), "IMPQueryIMEW unknown fails");

        IMEPROA imea = { 0 }, imea_got = { 0 };
        CHECK(fn_IMPGetIMEA(hwnd, &imea_got) && strcmp((const char *)imea_got.szName, "CustomIME") == 0,
              "IMPGetIMEA matches wide");
        imea.hWnd = hwnd;
        imea.wVersion = 0x00050002u;
        strcpy((char *)imea.szName, "AnsiIME");
        strcpy((char *)imea.szDescription, "ANSI Test IME");
        CHECK(fn_IMPSetIMEA(hwnd, &imea), "IMPSetIMEA");
        IMEPROA q_a = { 0 };
        strcpy((char *)q_a.szName, "AnsiIME");
        CHECK(fn_IMPQueryIMEA(&q_a) && q_a.wVersion == 0x00050002u, "IMPQueryIMEA match");

        DWORD my_tid = GetCurrentThreadId();
        CHECK(!fn_IsThreadTSFEventAware(my_tid), "IsThreadTSFEventAware initially FALSE");
        CHECK(fn_MakeThreadTSFEventAware(my_tid), "MakeThreadTSFEventAware");
        CHECK(fn_IsThreadTSFEventAware(my_tid), "IsThreadTSFEventAware TRUE after make");
        CHECK(fn_RemoveThreadTSFEventAwareness(my_tid), "RemoveThreadTSFEventAwareness");
        CHECK(!fn_IsThreadTSFEventAware(my_tid), "IsThreadTSFEventAware FALSE after remove");
        CHECK(!fn_IsThreadTSFEventAware(0x7FFFFFF0u), "IsThreadTSFEventAware invalid tid");

        fn_LoadRemoteFonts();

        /* MBToWCSEx / MBToWCSExt / WCSToMBEx */
        WCHAR wdst[64] = { 0 };
        LPWSTR p_wdst = wdst;
        int n1 = fn_MBToWCSEx(CP_UTF8, "Hello \xC3\xA9", -1, &p_wdst, 64, FALSE);
        CHECK(n1 == 8 && wdst[6] == 0x00E9 && wdst[7] == 0, "MBToWCSEx UTF-8 fixed buf (n=%d)", n1);

        LPWSTR p_walloc = NULL;
        int n2 = fn_MBToWCSEx(CP_UTF8, "Alloc \xE2\x9C\x93", -1, &p_walloc, 0, TRUE);
        CHECK(n2 == 8 && p_walloc != NULL && p_walloc[6] == 0x2713, "MBToWCSEx bAllocate (n=%d)", n2);
        if (p_walloc) LocalFree(p_walloc);

        LPWSTR p_ext = NULL;
        int n3 = fn_MBToWCSExt("ExtTest", -1, &p_ext, 0, TRUE);
        CHECK(n3 == 8 && p_ext != NULL && wcscmp(p_ext, L"ExtTest") == 0, "MBToWCSExt bAllocate");
        if (p_ext) LocalFree(p_ext);

        char mbdst[64] = { 0 };
        LPSTR p_mbdst = mbdst;
        const WCHAR wsrc[] = { 'O', 'K', ' ', 0x00E9, 0 };
        int n4 = fn_WCSToMBEx(CP_UTF8, wsrc, -1, &p_mbdst, 64, FALSE);
        CHECK(n4 == 6 && memcmp(mbdst, "OK \xC3\xA9", 5) == 0, "WCSToMBEx UTF-8 fixed buf (n=%d)", n4);

        LPSTR p_mballoc = NULL;
        int n5 = fn_WCSToMBEx(CP_UTF8, wsrc, -1, &p_mballoc, 0, TRUE);
        CHECK(n5 == 6 && p_mballoc != NULL && memcmp(p_mballoc, "OK \xC3\xA9", 5) == 0, "WCSToMBEx bAllocate");
        if (p_mballoc) LocalFree(p_mballoc);

        /* M4 regression: pure length-query mode allows NULL ppUnicodeString/ppMBString */
        int q_wlen = fn_MBToWCSEx(CP_UTF8, "Hello \xC3\xA9", -1, NULL, 0, FALSE);
        CHECK(q_wlen == 8, "MBToWCSEx length-query with NULL out ptr (got %d)", q_wlen);
        int q_mlen = fn_WCSToMBEx(CP_UTF8, wsrc, -1, NULL, 0, FALSE);
        CHECK(q_mlen == 6, "WCSToMBEx length-query with NULL out ptr (got %d)", q_mlen);
        SetLastError(0);
        CHECK(fn_MBToWCSEx(CP_UTF8, "abc", 0, NULL, -1, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "MBToWCSEx rejects negative outCount when inCount==0 (M4)");
        SetLastError(0);
        CHECK(fn_WCSToMBEx(CP_UTF8, wsrc, 0, NULL, -1, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "WCSToMBEx rejects negative outCount when inCount==0 (M4)");

        /* LPK hooks + UserLpkPSMTextOut + UserLpkTabbedTextOut */
        HDC memdc = CreateCompatibleDC(NULL);
        HBITMAP dib = CreateCompatibleBitmap(memdc, 128, 32);
        HGDIOBJ oldbmp = SelectObject(memdc, dib);
        CHECK(fn_UserLpkPSMTextOut(memdc, 2, 2, L"&File", -1, 0), "UserLpkPSMTextOut default");
        INT tabs[2] = { 40, 80 };
        LONG ext_draw = fn_UserLpkTabbedTextOut(memdc, 0, 0, L"A\tB", 3, 2, tabs, 0, TRUE, 8, 16, 0);
        LONG ext_calc = fn_UserLpkTabbedTextOut(memdc, 0, 0, L"A\tB", 3, 2, tabs, 0, FALSE, 8, 16, 0);
        CHECK(LOWORD(ext_draw) > 0 && HIWORD(ext_draw) > 0, "UserLpkTabbedTextOut draw (%#lx)", (unsigned long)ext_draw);
        CHECK(LOWORD(ext_calc) > 0 && HIWORD(ext_calc) > 0, "UserLpkTabbedTextOut measure (%#lx)", (unsigned long)ext_calc);

        TEST_LPK_HOOKS hooks = { (void *)test_lpk_tab_hook, (void *)test_lpk_psm_hook, NULL, NULL };
        fn_InitializeLpkHooks(&hooks);
        CHECK(fn_UserLpkPSMTextOut(memdc, 0, 0, L"Hooked", 6, 0) && g_lpk_psm_hook_calls == 1,
              "UserLpkPSMTextOut invokes LPK hook");
        LONG ext_hook = fn_UserLpkTabbedTextOut(memdc, 0, 0, L"Hooked", 6, 0, NULL, 0, TRUE, 8, 16, 0);
        CHECK(ext_hook == MAKELONG(77, 19) && g_lpk_tab_hook_calls == 1,
              "UserLpkTabbedTextOut invokes LPK hook");
        fn_InitializeLpkHooks(NULL);

        SelectObject(memdc, oldbmp);
        DeleteObject(dib);
        DeleteDC(memdc);
    }

    /* ========================================================================
     * 5. PAGE_NOACCESS probe checks across all pointer-taking exports
     * ======================================================================== */
    if (noacc) {
        SetLastError(0);
        CHECK(!fn_GetMagnificationDesktopColorEffect((TEST_MAGCOLOREFFECT *)noacc) && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationDesktopColorEffect PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_SetMagnificationDesktopColorEffect((const TEST_MAGCOLOREFFECT *)noacc) && GetLastError() == ERROR_NOACCESS,
              "SetMagnificationDesktopColorEffect PAGE_NOACCESS");
        int xo = 0, yo = 0;
        SetLastError(0);
        CHECK(!fn_GetMagnificationDesktopMagnification((double *)noacc, &xo, &yo) && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationDesktopMagnification PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_GetMagnificationDesktopSamplingMode((DWORD *)noacc) && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationDesktopSamplingMode PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_GetMagnificationLensCtxInformation(hwnd, 1, noacc, sizeof(RECT)) && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationLensCtxInformation PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_SetMagnificationLensCtxInformation(hwnd, 1, noacc, sizeof(RECT)) && GetLastError() == ERROR_NOACCESS,
              "SetMagnificationLensCtxInformation PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_SetMagnificationDesktopMagnifierOffsetsDWMUpdated(noacc) && GetLastError() == ERROR_NOACCESS,
              "SetMagnificationDesktopMagnifierOffsetsDWMUpdated PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_BuildReasonArray((TEST_REASONDATA *)noacc, TRUE, TRUE) && GetLastError() == ERROR_NOACCESS,
              "BuildReasonArray PAGE_NOACCESS");
        SetLastError(0);
        fn_DestroyReasons((TEST_REASONDATA *)noacc);
        CHECK(GetLastError() == ERROR_NOACCESS, "DestroyReasons PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_GetReasonTitleFromReasonCode(0, (WCHAR *)noacc, 32) && GetLastError() == ERROR_NOACCESS,
              "GetReasonTitleFromReasonCode PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_RecordShutdownReason(noacc) && GetLastError() == ERROR_NOACCESS,
              "RecordShutdownReason PAGE_NOACCESS");
        SetLastError(0);
        /* Probe-before-handle precedence on GetDesktopID and _UserTestTokenForInteractive */
        CHECK(!fn_GetDesktopID((HANDLE)(uintptr_t)0xDEADBEEF, (ULONG_PTR *)noacc) && GetLastError() == ERROR_NOACCESS,
              "GetDesktopID probe-before-handle PAGE_NOACCESS");
        CHECK(fn__UserTestTokenForInteractive((HANDLE)(uintptr_t)0xDEADBEEF, (LUID *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "_UserTestTokenForInteractive probe-before-handle PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_GetWinStationInfo(noacc) && GetLastError() == ERROR_NOACCESS,
              "GetWinStationInfo PAGE_NOACCESS");
        CHECK(fn_ResolveDesktopForWOW((TEST_UNICODE_STRING *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "ResolveDesktopForWOW PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_IMPGetIMEW(hwnd, (LPIMEPROW)noacc) && GetLastError() == ERROR_NOACCESS,
              "IMPGetIMEW PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_IMPSetIMEA(hwnd, (const IMEPROA *)noacc) && GetLastError() == ERROR_NOACCESS,
              "IMPSetIMEA PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_IMPQueryIMEW((LPIMEPROW)noacc) && GetLastError() == ERROR_NOACCESS,
              "IMPQueryIMEW PAGE_NOACCESS");
        SetLastError(0);
        fn_InitializeLpkHooks((const TEST_LPK_HOOKS *)noacc);
        CHECK(GetLastError() == ERROR_NOACCESS, "InitializeLpkHooks PAGE_NOACCESS");
        /* C1 regression: invalid hook function pointer inside valid LPK_HOOKS table rejected */
        TEST_LPK_HOOKS bad_hooks = { noacc, noacc, NULL, NULL };
        SetLastError(0);
        fn_InitializeLpkHooks(&bad_hooks);
        CHECK(GetLastError() == ERROR_NOACCESS, "InitializeLpkHooks invalid hook fn ptr rejected (C1)");
        LPWSTR p_bad = NULL;
        SetLastError(0);
        CHECK(fn_MBToWCSEx(CP_UTF8, (LPCSTR)noacc, -1, &p_bad, 0, TRUE) == 0 && GetLastError() == ERROR_NOACCESS,
              "MBToWCSEx PAGE_NOACCESS");
        LPSTR p_mb = NULL;
        SetLastError(0);
        CHECK(fn_WCSToMBEx(CP_UTF8, (LPCWSTR)noacc, -1, &p_mb, 0, TRUE) == 0 && GetLastError() == ERROR_NOACCESS,
              "WCSToMBEx PAGE_NOACCESS");
        HDC dc = CreateCompatibleDC(NULL);
        SetLastError(0);
        CHECK(!fn_UserLpkPSMTextOut(dc, 0, 0, (LPCWSTR)noacc, 4, 0) && GetLastError() == ERROR_NOACCESS,
              "UserLpkPSMTextOut PAGE_NOACCESS");
        SetLastError(0);
        CHECK(fn_UserLpkTabbedTextOut(dc, 0, 0, (LPCWSTR)noacc, 4, 0, NULL, 0, FALSE, 8, 16, 0) == 0 &&
              GetLastError() == ERROR_NOACCESS, "UserLpkTabbedTextOut PAGE_NOACCESS");
        DeleteDC(dc);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

#ifdef __i386__
    uint32_t esp_after = read_esp();
    CHECK(esp_before == esp_after, "i386 ESP drift: before=%#x after=%#x", esp_before, esp_after);
#endif

    DestroyWindow(hwnd);

    if (g_fails) {
        fprintf(stderr, "USER32_MAG_DESK_IME_562 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("USER32_MAG_DESK_IME_562 OK\n");
    return 0;
}
