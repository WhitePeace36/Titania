/*
 * user32_dwm_band_556.c: Wave U32-1 (Topic 556) comprehensive test covering all 60 items:
 *   - In-image .data exports: gSharedInfo, gapfnScSendMessage (GetProcAddress == EAT, inside user32 image)
 *   - Stub fix: SetProcessRestrictionExemption (gated on Developer Mode + GetProcessUIContextInformation)
 *   - 3 win32u wrappers: DeferWindowPosAndBand, EndDeferWindowPosEx, GetWindowRgnEx
 *   - 3 documented exports: IsWow64Message, RegisterForTooltipDismissNotification (#2666), SetThreadCursorCreationScaling
 *   - 14 window band / creation / toplevel / composition exports
 *   - 24 DComp / visual ID / DWM / redirection exports (including DwmGetDxRgn #1553)
 *   - 13 CoreWindow & modern shell window action exports
 *   - PAGE_NOACCESS probe checks & i386 ESP drift verification
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

typedef struct {
    DWORD maxMsgs;
    BYTE *abMsgs;
} TEST_WNDMSG;

typedef struct {
    void *psi;
    void *aheList;
    ULONG HeEntrySize;
    void *pDispInfo;
    ULONG_PTR ulSharedDelta;
    TEST_WNDMSG awmControl[31];
    TEST_WNDMSG DefWindowMsgs;
    TEST_WNDMSG DefWindowSpecMsgs;
} TEST_SHAREDINFO;

typedef struct {
    DWORD Attrib;
    void *pvData;
    SIZE_T cbData;
} TEST_WCA_DATA;

typedef struct {
    DWORD Context;
    DWORD Flags;
} TEST_PROC_UICONTEXT;

static void *find_eat_export(HMODULE mod, const char *target_name, WORD *out_ord)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, target_name) == 0) {
            WORD ord_idx = ords[i];
            if (out_ord) *out_ord = (WORD)(ed->Base + ord_idx);
            return (void *)(base + funcs[ord_idx]);
        }
    }
    return NULL;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

#ifdef __i386__
static uint32_t read_esp(void)
{
    uint32_t sp;
    __asm__ volatile("movl %%esp, %0" : "=r"(sp));
    return sp;
}
#endif

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll)");
    CHECK(kb != NULL, "GetModuleHandleA(kernelbase.dll)");
    if (!u32) return 1;

    const BYTE *u32_base = (const BYTE *)u32;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)u32_base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(u32_base + dos->e_lfanew);
    SIZE_T u32_size = nt->OptionalHeader.SizeOfImage;

    /* 1. In-image .data exports: gSharedInfo & gapfnScSendMessage */
    void *pShared = (void *)GetProcAddress(u32, "gSharedInfo");
    void *pScSend = (void *)GetProcAddress(u32, "gapfnScSendMessage");
    void *eatShared = find_eat_export(u32, "gSharedInfo", NULL);
    void *eatScSend = find_eat_export(u32, "gapfnScSendMessage", NULL);
    CHECK(pShared != NULL && pShared == eatShared, "gSharedInfo GetProcAddress (%p) == EAT (%p)", pShared, eatShared);
    CHECK(pScSend != NULL && pScSend == eatScSend, "gapfnScSendMessage GetProcAddress (%p) == EAT (%p)", pScSend, eatScSend);
    CHECK((const BYTE *)pShared >= u32_base && (const BYTE *)pShared + sizeof(TEST_SHAREDINFO) <= u32_base + u32_size,
          "gSharedInfo inside user32 image");
    CHECK((const BYTE *)pScSend >= u32_base && (const BYTE *)pScSend + 32 * sizeof(void *) <= u32_base + u32_size,
          "gapfnScSendMessage inside user32 image");
    if (pShared) {
        const TEST_SHAREDINFO *si = (const TEST_SHAREDINFO *)pShared;
        ULONG expected_he = (sizeof(void *) == 8) ? 24u : 12u;
        CHECK(si->HeEntrySize == expected_he, "gSharedInfo.HeEntrySize=%lu expected=%lu",
              (unsigned long)si->HeEntrySize, (unsigned long)expected_he);
        CHECK((const BYTE *)si->psi >= u32_base && (const BYTE *)si->psi < u32_base + u32_size,
              "gSharedInfo.psi inside user32 image");
        CHECK((const BYTE *)si->aheList >= u32_base && (const BYTE *)si->aheList < u32_base + u32_size,
              "gSharedInfo.aheList inside user32 image");
        CHECK((const BYTE *)si->pDispInfo >= u32_base && (const BYTE *)si->pDispInfo < u32_base + u32_size,
              "gSharedInfo.pDispInfo inside user32 image");
    }
    if (pScSend) {
        volatile uintptr_t sum = 0;
        void *const *arr = (void *const *)pScSend;
        for (int i = 0; i < 32; i++) sum ^= (uintptr_t)arr[i];
        (void)sum;
    }

    /* Resolve all 58 function exports */
#define LOAD(ret, name, args) \
    typedef ret (WINAPI *pfn_##name) args; \
    pfn_##name fn_##name = (pfn_##name)(void *)GetProcAddress(u32, #name); \
    CHECK(fn_##name != NULL, "GetProcAddress(user32, %s)", #name)

    LOAD(BOOL, SetProcessRestrictionExemption, (BOOL));
    LOAD(HDWP, DeferWindowPosAndBand, (HDWP, HWND, HWND, int, int, int, int, UINT, UINT));
    LOAD(BOOL, EndDeferWindowPosEx, (HDWP, BOOL));
    LOAD(int, GetWindowRgnEx, (HWND, HRGN, UINT));
    LOAD(BOOL, IsWow64Message, (void));
    LOAD(BOOL, RegisterForTooltipDismissNotification, (HWND, UINT));
    LOAD(UINT, SetThreadCursorCreationScaling, (UINT));
    LOAD(HWND, CreateWindowInBand, (DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *, DWORD));
    LOAD(HWND, CreateWindowInBandEx, (DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *, DWORD, DWORD));
    LOAD(HWND, CreateWindowIndirect, (const void *));
    LOAD(HWND, GetTopLevelWindow, (HWND));
    LOAD(BOOL, GetWindowBand, (HWND, DWORD *));
    LOAD(BOOL, SetWindowCompositionAttribute, (HWND, const void *));
    LOAD(BOOL, GetWindowCompositionAttribute, (HWND, void *));
    LOAD(BOOL, GetWindowCompositionInfo, (HWND, void *));
    LOAD(BOOL, GetWindowMinimizeRect, (HWND, RECT *));
    LOAD(HANDLE, GetWindowProcessHandle, (HWND, DWORD));
    LOAD(BOOL, IsInDesktopWindowBand, (HWND));
    LOAD(BOOL, IsTopLevelWindow, (HWND));
    LOAD(BOOL, SetWindowBand, (HWND, HWND, DWORD));
    LOAD(BOOL, SetWindowCompositionTransition, (HWND, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD));
    LOAD(int, SetWindowRgnEx, (HWND, HRGN, UINT));
    LOAD(BOOL, AddVisualIdentifier, (HWND, const GUID *));
    LOAD(BOOL, CreateDCompositionHwndTarget, (HWND, BOOL, HANDLE *));
    LOAD(BOOL, DestroyDCompositionHwndTarget, (HWND, BOOL));
    LOAD(int, DwmGetDxRgn, (HWND, HRGN, DWORD));
    LOAD(BOOL, DwmGetDxSharedSurface, (HWND, HANDLE *, LUID *, ULONG *, ULONG *, ULONGLONG *));
    LOAD(HANDLE, DwmGetRemoteSessionOcclusionEvent, (void));
    LOAD(DWORD, DwmGetRemoteSessionOcclusionState, (void));
    LOAD(LONG, DwmKernelShutdown, (void));
    LOAD(LONG, DwmKernelStartup, (void));
    LOAD(BOOL, DwmLockScreenUpdates, (BOOL));
    LOAD(BOOL, DwmValidateWindow, (HWND, ULONG));
    LOAD(BOOL, DwmWindowNotificationsEnabled, (HWND));
    LOAD(BOOL, GetDCompositionHwndBitmap, (HWND, HANDLE *));
    LOAD(BOOL, IsServerSideWindow, (HWND));
    LOAD(BOOL, IsThreadDesktopComposited, (void));
    LOAD(BOOL, IsWindowInDestroy, (HWND));
    LOAD(BOOL, MapPointsByVisualIdentifier, (HWND, const GUID *, const POINT *, POINT *, UINT));
    LOAD(int, MapVisualRelativePoints, (HWND, const GUID *, HWND, const GUID *, const POINT *, POINT *, UINT));
    LOAD(BOOL, NotifyOverlayWindow, (HWND, BOOL));
    LOAD(BOOL, ReleaseDwmHitTestWaiters, (void));
    LOAD(BOOL, RemoveVisualIdentifier, (HWND));
    LOAD(BOOL, ShowStartGlass, (DWORD));
    LOAD(BOOL, SignalRedirectionStartComplete, (void));
    LOAD(BOOL, WaitForRedirectionStartComplete, (void));
    LOAD(BOOL, ApplyWindowAction, (HWND, const void *));
    LOAD(BOOL, EnableWindowShellWindowManagementBehavior, (HWND, DWORD, BOOL));
    LOAD(BOOL, GetProcessUIContextInformation, (HANDLE, void *));
    LOAD(BOOL, GetSuppressedWindowActions, (HWND, DWORD *));
    LOAD(BOOL, InternalStartMoveSize, (HWND, UINT, LPARAM));
    LOAD(BOOL, IsWindowDisplayChangeSuppressed, (HWND));
    LOAD(BOOL, RaiseLowerShellWindow, (HWND, BOOL));
    LOAD(BOOL, RegisterCloakedNotification, (HWND, BOOL));
    LOAD(BOOL, RegisterForCustomDockTargets, (HWND));
    LOAD(BOOL, SetCoreWindow, (HWND, BOOL));
    LOAD(BOOL, SetCoveredWindowStates, (const HWND *, UINT, DWORD));
    LOAD(BOOL, SuppressWindowActions, (HWND, DWORD));
    LOAD(BOOL, SuppressWindowDisplayChange, (HWND, BOOL));
#undef LOAD

    /* Verify key numbered ordinals */
    WORD ord_dxrgn = 0, ord_tip = 0, ord_dwmnotif = 0, ord_apply = 0, ord_uic = 0, ord_shellbeh = 0;
    CHECK(find_eat_export(u32, "DwmGetDxRgn", &ord_dxrgn) == (void *)fn_DwmGetDxRgn && ord_dxrgn == 1553,
          "DwmGetDxRgn ordinal=%u expected=1553", ord_dxrgn);
    CHECK(find_eat_export(u32, "RegisterForTooltipDismissNotification", &ord_tip) == (void *)fn_RegisterForTooltipDismissNotification && ord_tip == 2666,
          "RegisterForTooltipDismissNotification ordinal=%u expected=2666", ord_tip);
    CHECK(find_eat_export(u32, "DwmWindowNotificationsEnabled", &ord_dwmnotif) == (void *)fn_DwmWindowNotificationsEnabled && ord_dwmnotif == 2680,
          "DwmWindowNotificationsEnabled ordinal=%u expected=2680", ord_dwmnotif);
    CHECK(find_eat_export(u32, "ApplyWindowAction", &ord_apply) == (void *)fn_ApplyWindowAction && ord_apply == 2681,
          "ApplyWindowAction ordinal=%u expected=2681", ord_apply);
    CHECK(find_eat_export(u32, "GetProcessUIContextInformation", &ord_uic) == (void *)fn_GetProcessUIContextInformation && ord_uic == 2521,
          "GetProcessUIContextInformation ordinal=%u expected=2521", ord_uic);
    CHECK(find_eat_export(u32, "EnableWindowShellWindowManagementBehavior", &ord_shellbeh) == (void *)fn_EnableWindowShellWindowManagementBehavior && ord_shellbeh == 2804,
          "EnableWindowShellWindowManagementBehavior ordinal=%u expected=2804", ord_shellbeh);
    CHECK((void *)GetProcAddress(u32, MAKEINTRESOURCEA(1553)) == (void *)fn_DwmGetDxRgn,
          "GetProcAddress(user32, #1553) == DwmGetDxRgn");

    /* Allocate a PAGE_NOACCESS page for probe checks */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* Register test window class */
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"U32BandTest556";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

#ifdef __i386__
    uint32_t sp_before = read_esp();
#endif

    /* 2. SetProcessRestrictionExemption + GetProcessUIContextInformation */
    typedef HRESULT (WINAPI *pfn_SetDevMode)(BOOL);
    pfn_SetDevMode fn_SetDevMode = (pfn_SetDevMode)(void *)GetProcAddress(kb, "SetIsDeveloperModeEnabled");
    CHECK(fn_SetDevMode != NULL, "kernelbase!SetIsDeveloperModeEnabled");

    SetLastError(0);
    CHECK(!fn_SetProcessRestrictionExemption(TRUE) && GetLastError() == ERROR_ACCESS_DENIED,
          "SetProcessRestrictionExemption fails with ERROR_ACCESS_DENIED without dev mode");

    TEST_PROC_UICONTEXT uic = { 99, 99 };
    CHECK(fn_GetProcessUIContextInformation(GetCurrentProcess(), &uic) && uic.Context == 0 && uic.Flags == 0,
          "GetProcessUIContextInformation default desktop/0");

    if (fn_SetDevMode) {
        CHECK(fn_SetDevMode(TRUE) == S_OK, "SetIsDeveloperModeEnabled(TRUE)");
        CHECK(fn_SetProcessRestrictionExemption(TRUE), "SetProcessRestrictionExemption(TRUE) with dev mode");
        CHECK(fn_GetProcessUIContextInformation(GetCurrentProcess(), &uic) && uic.Flags == 2u,
              "GetProcessUIContextInformation flags=2 after exemption");
        CHECK(fn_SetProcessRestrictionExemption(FALSE), "SetProcessRestrictionExemption(FALSE)");
        CHECK(fn_GetProcessUIContextInformation(GetCurrentProcess(), &uic) && uic.Flags == 0u,
              "GetProcessUIContextInformation flags=0 after disabling exemption");
        CHECK(fn_SetDevMode(FALSE) == S_OK, "SetIsDeveloperModeEnabled(FALSE)");
    }
    CHECK(!fn_GetProcessUIContextInformation(NULL, &uic) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetProcessUIContextInformation(NULL) fails");
    CHECK(!fn_GetProcessUIContextInformation(GetCurrentProcess(), noacc) && GetLastError() == ERROR_NOACCESS,
          "GetProcessUIContextInformation(noacc) fails");

    /* 3. Documented exports: IsWow64Message, SetThreadCursorCreationScaling */
    CHECK(fn_IsWow64Message() == FALSE, "IsWow64Message() == FALSE");
    CHECK(fn_SetThreadCursorCreationScaling(192) == 2u, "SetThreadCursorCreationScaling(192) prev=2");
    CHECK(fn_SetThreadCursorCreationScaling(1) == 192u, "SetThreadCursorCreationScaling(1) prev=192");
    CHECK(fn_SetThreadCursorCreationScaling(2) == 1u, "SetThreadCursorCreationScaling(2) prev=1");
    SetLastError(0);
    CHECK(fn_SetThreadCursorCreationScaling(0) == 0u && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetThreadCursorCreationScaling(0) rejected");
    SetLastError(0);
    CHECK(fn_SetThreadCursorCreationScaling(48) == 0u && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetThreadCursorCreationScaling(48) rejected");

    /* 4. Window Bands, Creation, TopLevel, Region & Composition */
    HWND hw1 = fn_CreateWindowInBand(0, L"U32BandTest556", L"Band1", WS_OVERLAPPEDWINDOW,
                                     10, 20, 300, 200, NULL, NULL, wc.hInstance, NULL, 1 /* ZBID_DESKTOP */);
    CHECK(hw1 != NULL, "CreateWindowInBand(ZBID_DESKTOP)");
    DWORD band = 0;
    CHECK(fn_GetWindowBand(hw1, &band) && band == 1u, "GetWindowBand(hw1) == 1 (got %lu)", (unsigned long)band);
    CHECK(fn_IsInDesktopWindowBand(hw1) == TRUE, "IsInDesktopWindowBand(hw1) == TRUE");
    CHECK(fn_SetWindowBand(hw1, NULL, 2 /* ZBID_UIACCESS */), "SetWindowBand(hw1, 2)");
    CHECK(fn_GetWindowBand(hw1, &band) && band == 2u, "GetWindowBand(hw1) == 2");
    CHECK(fn_IsInDesktopWindowBand(hw1) == FALSE, "IsInDesktopWindowBand(hw1) == FALSE in band 2");
    CHECK(!fn_SetWindowBand(hw1, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetWindowBand(ZBID_DEFAULT=0) rejected");
    CHECK(!fn_SetWindowBand(hw1, NULL, 99) && GetLastError() == ERROR_INVALID_PARAMETER, "SetWindowBand invalid band");
    CHECK(!fn_SetWindowBand(hw1, (HWND)(uintptr_t)0xBAD0BEEFu, 3) && fn_GetWindowBand(hw1, &band) && band == 2u,
          "SetWindowBand invalid hwndInsertAfter fails without mutating band");
    CHECK(!fn_GetWindowBand(hw1, (DWORD *)noacc) && GetLastError() == ERROR_NOACCESS, "GetWindowBand(noacc)");

    /* M3: CreateWindowInBand / Ex probe lpClassName & lpWindowName */
    SetLastError(0);
    CHECK(fn_CreateWindowInBand(0, (LPCWSTR)noacc, L"Title", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL, 1) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateWindowInBand(noacc class) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(fn_CreateWindowInBand(0, L"U32BandTest556", (LPCWSTR)noacc, WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL, 1) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateWindowInBand(noacc title) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(fn_CreateWindowInBandEx(0, (LPCWSTR)noacc, L"Title", WS_OVERLAPPEDWINDOW,
                                  0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL, 1, 0) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateWindowInBandEx(noacc class) -> ERROR_NOACCESS");

    HWND hw2 = fn_CreateWindowInBandEx(0, L"U32BandTest556", L"Band2", WS_OVERLAPPEDWINDOW,
                                       30, 40, 240, 180, NULL, NULL, wc.hInstance, NULL, 0, 0x10);
    CHECK(hw2 != NULL, "CreateWindowInBandEx");
    CHECK(fn_GetWindowBand(hw2, &band) && band == 1u, "CreateWindowInBandEx ZBID_DEFAULT -> ZBID_DESKTOP");

    CREATESTRUCTW cs = {0};
    cs.lpszClass = L"U32BandTest556";
    cs.lpszName = L"Indirect";
    cs.style = WS_CHILD;
    cs.hwndParent = hw1;
    cs.x = 5; cs.y = 6; cs.cx = 80; cs.cy = 60;
    cs.hInstance = wc.hInstance;
    HWND hwChild = fn_CreateWindowIndirect(&cs);
    CHECK(hwChild != NULL, "CreateWindowIndirect child");
    CHECK(fn_CreateWindowIndirect(noacc) == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowIndirect(noacc)");
    CHECK(!fn_SetWindowBand(hwChild, NULL, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "SetWindowBand(child) rejected");

    HWND hwMsg = CreateWindowExW(0, L"U32BandTest556", L"MsgOnly", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwMsg != NULL && fn_IsTopLevelWindow(hwMsg) == FALSE, "IsTopLevelWindow(HWND_MESSAGE) == FALSE");
    if (hwMsg) DestroyWindow(hwMsg);

    CHECK(fn_IsTopLevelWindow(hw1) == TRUE, "IsTopLevelWindow(hw1) == TRUE");
    CHECK(fn_IsTopLevelWindow(hwChild) == FALSE, "IsTopLevelWindow(hwChild) == FALSE");
    CHECK(fn_IsTopLevelWindow(GetDesktopWindow()) == FALSE, "IsTopLevelWindow(desktop) == FALSE");
    CHECK(fn_GetTopLevelWindow(hwChild) == hw1, "GetTopLevelWindow(hwChild) == hw1");
    CHECK(fn_GetTopLevelWindow(hw1) == hw1, "GetTopLevelWindow(hw1) == hw1");
    CHECK(fn_GetTopLevelWindow(GetDesktopWindow()) == NULL, "GetTopLevelWindow(desktop) == NULL");
    SetLastError(0);
    CHECK(fn_GetTopLevelWindow(NULL) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetTopLevelWindow(NULL) sets ERROR_INVALID_WINDOW_HANDLE");

    /* DeferWindowPosAndBand + EndDeferWindowPosEx */
    HDWP hdwp = BeginDeferWindowPos(1);
    CHECK(hdwp != NULL, "BeginDeferWindowPos");
    hdwp = fn_DeferWindowPosAndBand(hdwp, hw1, NULL, 15, 25, 320, 220, SWP_NOZORDER | SWP_NOACTIVATE, 1);
    CHECK(hdwp != NULL, "DeferWindowPosAndBand");
    CHECK(fn_EndDeferWindowPosEx(hdwp, FALSE), "EndDeferWindowPosEx");
    CHECK(fn_GetWindowBand(hw1, &band) && band == 1u, "DeferWindowPosAndBand updated band to 1");

    /* SetWindowRgnEx + GetWindowRgnEx */
    HRGN rgnSet = CreateRectRgn(0, 0, 100, 80);
    HRGN rgnOut = CreateRectRgn(0, 0, 1, 1);
    CHECK(fn_SetWindowRgnEx(hw1, rgnSet, 1) != 0, "SetWindowRgnEx");
    CHECK(fn_GetWindowRgnEx(hw1, rgnOut, 0) != 0, "GetWindowRgnEx(flags=0)");
    CHECK(fn_GetWindowRgnEx(hw1, rgnOut, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetWindowRgnEx(flags=1) fails");
    DeleteObject(rgnOut);

    /* GetWindowCompositionAttribute / SetWindowCompositionAttribute round-trip (M4) */
    BOOL nc_en = FALSE;
    TEST_WCA_DATA wca = { 1 /* WCA_NCRENDERING_ENABLED */, &nc_en, sizeof(nc_en) };
    CHECK(fn_GetWindowCompositionAttribute(hw1, &wca) && nc_en == TRUE, "GetWindowCompositionAttribute(NCRENDERING)");
    BOOL dark_in = TRUE, dark_out = FALSE;
    TEST_WCA_DATA wca_set = { 26 /* WCA_USEDARKMODECOLORS */, &dark_in, sizeof(dark_in) };
    TEST_WCA_DATA wca_get = { 26 /* WCA_USEDARKMODECOLORS */, &dark_out, sizeof(dark_out) };
    CHECK(fn_SetWindowCompositionAttribute(hw1, &wca_set), "SetWindowCompositionAttribute(DARKMODE=TRUE)");
    CHECK(fn_GetWindowCompositionAttribute(hw1, &wca_get) && dark_out == TRUE,
          "GetWindowCompositionAttribute round-trip DARKMODE==TRUE");
    BYTE tiny_buf = 0;
    TEST_WCA_DATA wca_small = { 26, &tiny_buf, sizeof(tiny_buf) };
    SetLastError(0);
    CHECK(!fn_GetWindowCompositionAttribute(hw1, &wca_small) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetWindowCompositionAttribute small buffer -> ERROR_INSUFFICIENT_BUFFER");
    TEST_WCA_DATA wca_bad = { 1, noacc, sizeof(nc_en) };
    CHECK(!fn_GetWindowCompositionAttribute(hw1, &wca_bad) && GetLastError() == ERROR_NOACCESS, "GetWindowCompositionAttribute(noacc pvData)");
    CHECK(!fn_GetWindowCompositionAttribute(hw1, noacc) && GetLastError() == ERROR_NOACCESS, "GetWindowCompositionAttribute(noacc)");

    DWORD comp_info[4] = { 16, 0, 0, 0 };
    CHECK(fn_GetWindowCompositionInfo(hw1, comp_info) && comp_info[0] == 16 && comp_info[1] == 1, "GetWindowCompositionInfo");
    CHECK(!fn_GetWindowCompositionInfo(hw1, noacc) && GetLastError() == ERROR_NOACCESS, "GetWindowCompositionInfo(noacc)");

    CHECK(fn_SetWindowCompositionTransition(hw1, 1, 2, 3, 4, 5, 6), "SetWindowCompositionTransition");

    RECT min_rc = {0};
    CHECK(fn_GetWindowMinimizeRect(hw1, &min_rc) && min_rc.right > min_rc.left && min_rc.bottom > min_rc.top,
          "GetWindowMinimizeRect");
    CHECK(!fn_GetWindowMinimizeRect(hw1, (RECT *)noacc) && GetLastError() == ERROR_NOACCESS, "GetWindowMinimizeRect(noacc)");

    HANDLE hp = fn_GetWindowProcessHandle(hw1, PROCESS_QUERY_LIMITED_INFORMATION);
    CHECK(hp != NULL && GetProcessId(hp) == GetCurrentProcessId(), "GetWindowProcessHandle returns current process");
    if (hp) CloseHandle(hp);

    /* Tooltip dismiss notification */
    CHECK(fn_RegisterForTooltipDismissNotification(hw1, 1 /* TDF_REGISTER */), "RegisterForTooltipDismissNotification(REGISTER)");
    CHECK(fn_RegisterForTooltipDismissNotification(hw1, 2 /* TDF_UNREGISTER */), "RegisterForTooltipDismissNotification(UNREGISTER)");
    CHECK(!fn_RegisterForTooltipDismissNotification(hw1, 2) && GetLastError() == ERROR_NOT_FOUND, "Tooltip double-unregister");
    CHECK(!fn_RegisterForTooltipDismissNotification(hw1, 99) && GetLastError() == ERROR_INVALID_PARAMETER, "Tooltip bad flags");

    /* 5. DComposition, Visual Identifiers, DWM & Redirection */
    GUID vis1 = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID vis2 = { 0xAABBCCDD, 0x1122, 0x3344, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    CHECK(fn_AddVisualIdentifier(hw1, &vis1), "AddVisualIdentifier");
    CHECK(!fn_AddVisualIdentifier(hw1, (const GUID *)noacc) && GetLastError() == ERROR_NOACCESS, "AddVisualIdentifier(noacc)");

    POINT pt_in[2] = { { 10, 20 }, { 30, 40 } };
    POINT pt_out[2] = { { 0, 0 }, { 0, 0 } };
    CHECK(fn_MapPointsByVisualIdentifier(hw1, &vis1, pt_in, pt_out, 2), "MapPointsByVisualIdentifier match");
    CHECK(!fn_MapPointsByVisualIdentifier(hw1, &vis2, pt_in, pt_out, 2) && GetLastError() == ERROR_NOT_FOUND,
          "MapPointsByVisualIdentifier mismatch");
    CHECK(!fn_MapPointsByVisualIdentifier(hw1, &vis1, (const POINT *)noacc, pt_out, 1) && GetLastError() == ERROR_NOACCESS,
          "MapPointsByVisualIdentifier(noacc in)");
    CHECK(!fn_MapPointsByVisualIdentifier(hw1, &vis1, pt_in, (POINT *)noacc, 1) && GetLastError() == ERROR_NOACCESS,
          "MapPointsByVisualIdentifier(noacc out)");
    CHECK(fn_MapVisualRelativePoints(hwChild, &vis1, hw1, &vis1, pt_in, pt_out, 2) != 0, "MapVisualRelativePoints");
    CHECK(fn_MapVisualRelativePoints(hwChild, &vis1, hw1, &vis1, pt_in, (POINT *)noacc, 1) == 0 && GetLastError() == ERROR_NOACCESS,
          "MapVisualRelativePoints(noacc)");
    CHECK(fn_RemoveVisualIdentifier(hw1), "RemoveVisualIdentifier");
    CHECK(!fn_RemoveVisualIdentifier(hw1) && GetLastError() == ERROR_NOT_FOUND, "RemoveVisualIdentifier twice");

    HANDLE dcomp_tgt = NULL;
    CHECK(fn_CreateDCompositionHwndTarget(hw1, FALSE, &dcomp_tgt) && dcomp_tgt != NULL, "CreateDCompositionHwndTarget");
    CHECK(!fn_CreateDCompositionHwndTarget(hw1, FALSE, &dcomp_tgt) && GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDCompositionHwndTarget duplicate");
    CHECK(!fn_CreateDCompositionHwndTarget(hw1, TRUE, (HANDLE *)noacc) && GetLastError() == ERROR_NOACCESS,
          "CreateDCompositionHwndTarget(noacc)");
    CHECK(fn_DestroyDCompositionHwndTarget(hw1, FALSE), "DestroyDCompositionHwndTarget");
    CHECK(!fn_DestroyDCompositionHwndTarget(hw1, FALSE) && GetLastError() == ERROR_NOT_FOUND,
          "DestroyDCompositionHwndTarget twice");

    HANDLE hbmp = NULL;
    CHECK(fn_GetDCompositionHwndBitmap(hw1, &hbmp) && hbmp != NULL && GetObjectType(hbmp) == OBJ_BITMAP,
          "GetDCompositionHwndBitmap returns real OBJ_BITMAP");
    if (hbmp) DeleteObject(hbmp);
    CHECK(!fn_GetDCompositionHwndBitmap(hw1, (HANDLE *)noacc) && GetLastError() == ERROR_NOACCESS,
          "GetDCompositionHwndBitmap(noacc)");

    HRGN dxrgn = CreateRectRgn(0, 0, 1, 1);
    int dxrk = fn_DwmGetDxRgn(hw1, dxrgn, 0);
    CHECK(dxrk == SIMPLEREGION || dxrk == COMPLEXREGION || dxrk == NULLREGION, "DwmGetDxRgn complexity=%d", dxrk);
    DeleteObject(dxrgn);

    HANDLE surf = (HANDLE)(uintptr_t)0xdead;
    LUID luid = { 0, 0 };
    ULONG fmt = 0, pflags = 99;
    ULONGLONG uid1 = 0, uid2 = 0;
    CHECK(fn_DwmGetDxSharedSurface(hw1, &surf, &luid, &fmt, &pflags, &uid1) && surf == NULL && (luid.LowPart != 0 || luid.HighPart != 0) && !(luid.LowPart == 1 && luid.HighPart == 0) && fmt == 87 && uid1 > 0,
          "DwmGetDxSharedSurface");
    CHECK(fn_DwmGetDxSharedSurface(hw1, NULL, NULL, NULL, NULL, &uid2) && uid2 > uid1,
          "DwmGetDxSharedSurface monotonic updateId");
    CHECK(!fn_DwmGetDxSharedSurface(hw1, (HANDLE *)noacc, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "DwmGetDxSharedSurface(noacc)");

    HANDLE occ_ev = fn_DwmGetRemoteSessionOcclusionEvent();
    CHECK(occ_ev != NULL && WaitForSingleObject(occ_ev, 0) == WAIT_TIMEOUT, "DwmGetRemoteSessionOcclusionEvent");
    CHECK(fn_DwmGetRemoteSessionOcclusionState() == 0u, "DwmGetRemoteSessionOcclusionState == 0");
    CHECK(fn_DwmKernelShutdown() == 0 && fn_DwmKernelStartup() == 0, "DwmKernelShutdown/Startup");
    CHECK(fn_DwmLockScreenUpdates(TRUE) && fn_DwmLockScreenUpdates(FALSE), "DwmLockScreenUpdates");
    CHECK(fn_DwmValidateWindow(hw1, 0), "DwmValidateWindow");
    CHECK(fn_DwmWindowNotificationsEnabled(hw1) == TRUE, "DwmWindowNotificationsEnabled");
    CHECK(fn_IsServerSideWindow(GetDesktopWindow()) == TRUE && fn_IsServerSideWindow(hw1) == FALSE,
          "IsServerSideWindow");
    CHECK(fn_IsThreadDesktopComposited() == TRUE, "IsThreadDesktopComposited");
    CHECK(fn_IsWindowInDestroy(hw1) == FALSE, "IsWindowInDestroy(live) == FALSE");
    CHECK(fn_NotifyOverlayWindow(hw1, TRUE) && fn_NotifyOverlayWindow(hw1, FALSE), "NotifyOverlayWindow");
    CHECK(fn_ReleaseDwmHitTestWaiters() == TRUE, "ReleaseDwmHitTestWaiters");
    CHECK(fn_ShowStartGlass(1) == TRUE, "ShowStartGlass");
    CHECK(fn_SignalRedirectionStartComplete() == TRUE, "SignalRedirectionStartComplete");
    CHECK(fn_WaitForRedirectionStartComplete() == TRUE, "WaitForRedirectionStartComplete");

    /* 6. CoreWindow & Modern Shell Window Actions */
    DWORD supp = 99;
    CHECK(fn_GetSuppressedWindowActions(hw1, &supp) && supp == 0u, "GetSuppressedWindowActions default=0");
    CHECK(fn_SuppressWindowActions(hw1, 0x04u), "SuppressWindowActions(0x04)");
    CHECK(fn_GetSuppressedWindowActions(hw1, &supp) && supp == 0x04u, "GetSuppressedWindowActions == 0x04");
    DWORD act_blocked = 0x04u, act_ok = 0x01u;
    CHECK(!fn_ApplyWindowAction(hw1, &act_blocked) && GetLastError() == ERROR_ACCESS_DENIED,
          "ApplyWindowAction blocked by suppression");
    CHECK(fn_ApplyWindowAction(hw1, &act_ok), "ApplyWindowAction allowed");
    CHECK(!fn_ApplyWindowAction(hw1, noacc) && GetLastError() == ERROR_NOACCESS, "ApplyWindowAction(noacc)");
    CHECK(!fn_GetSuppressedWindowActions(hw1, (DWORD *)noacc) && GetLastError() == ERROR_NOACCESS,
          "GetSuppressedWindowActions(noacc)");

    CHECK(fn_EnableWindowShellWindowManagementBehavior(hw1, 0x3, TRUE), "EnableWindowShellWindowManagementBehavior(TRUE)");
    CHECK(fn_EnableWindowShellWindowManagementBehavior(hw1, 0x1, FALSE), "EnableWindowShellWindowManagementBehavior(FALSE)");
    CHECK(fn_InternalStartMoveSize(hw1, 1, 0), "InternalStartMoveSize");
    CHECK(fn_IsWindowDisplayChangeSuppressed(hw1) == FALSE, "IsWindowDisplayChangeSuppressed default=FALSE");
    CHECK(fn_SuppressWindowDisplayChange(hw1, TRUE) && fn_IsWindowDisplayChangeSuppressed(hw1) == TRUE,
          "SuppressWindowDisplayChange(TRUE)");
    CHECK(fn_SuppressWindowDisplayChange(hw1, FALSE) && fn_IsWindowDisplayChangeSuppressed(hw1) == FALSE,
          "SuppressWindowDisplayChange(FALSE)");
    CHECK(fn_RaiseLowerShellWindow(hw1, TRUE) && fn_RaiseLowerShellWindow(hw1, FALSE), "RaiseLowerShellWindow");
    CHECK(fn_RegisterCloakedNotification(hw1, TRUE) && fn_RegisterCloakedNotification(hw1, FALSE),
          "RegisterCloakedNotification");
    CHECK(fn_RegisterForCustomDockTargets(hw1) && !fn_RegisterForCustomDockTargets(NULL),
          "RegisterForCustomDockTargets");
    CHECK(fn_SetCoreWindow(hw1, TRUE) && fn_SetCoreWindow(hw1, FALSE), "SetCoreWindow");
    HWND covered[2] = { hw1, hw2 };
    CHECK(fn_SetCoveredWindowStates(covered, 2, 0), "SetCoveredWindowStates(2)");
    CHECK(fn_SetCoveredWindowStates(NULL, 0, 0), "SetCoveredWindowStates(0)");
    CHECK(!fn_SetCoveredWindowStates((const HWND *)noacc, 1, 0) && GetLastError() == ERROR_NOACCESS,
          "SetCoveredWindowStates(noacc)");

#ifdef __i386__
    uint32_t sp_after = read_esp();
    CHECK(sp_before == sp_after, "i386 ESP drift detected: before=0x%x after=0x%x", sp_before, sp_after);
#endif

    DestroyWindow(hwChild);
    DestroyWindow(hw2);
    DestroyWindow(hw1);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("USER32_DWM_BAND_556 OK\n");
        return 0;
    }
    fprintf(stderr, "USER32_DWM_BAND_556 FAILED (%d failures)\n", g_fails);
    return 1;
}
