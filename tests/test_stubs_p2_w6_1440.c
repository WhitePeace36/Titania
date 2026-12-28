/*
 * Dual-arch regression tests for Slice 3 P2 Stubs Wave 6 (10 src/ files):
 *   1. shlwapi_ext.cpp   : SHCreateStreamWrapper IStream::Revert/LockRegion/UnlockRegion
 *   2. user32_ui_ext.cpp : LockWorkStation, UserHandleGrantAccess, SetWindowStationUser, EnterMoveSizeLoop
 *   3. user32_events.cpp : post_raw_hid RIDEV_EXINPUTSINK background skip when foreground owns usage
 *   4. user32_xlate.cpp  : SendMessageTimeout cross-thread pointer-message timeout without UAF
 *   5. hid.cpp           : IOCTL_HID_GET_HARDWARE_ID, SET/GET_POLL_FREQUENCY_MSEC, GET_INDEXED_STRING,
 *                          GET_PHYSICAL_DESCRIPTOR, GET_MS_GENRE_DESCRIPTOR, virtual HID strings
 *   6. wgi.cpp           : IHidGameControllerProvider GetFeatureReport/SendFeatureReport/SendOutputReport
 *   7. comdlg_extra.cpp  : Ssync_ANSI_UNICODE_Struct_For_WOW, #100 FormatCharDlgProc, #101 LoadAlterBitmap
 *   8. imm.cpp           : ImmGetImeInfoEx, ImmLoadLayout, ImmGetImeMenuItemsA/W, ImmPutImeMenuItemsIntoMappedFile,
 *                          CtfImmGetGuidAtom, CtfImmIsGuidMapEnable, ImmCallImeConsoleIME
 *   9. msctf.cpp         : ITfRange GetText/SetText/ShiftStart/ShiftEnd/ShiftStartToRange/ShiftEndToRange,
 *                          DeactivateProfile, ReleaseInputProcessor, SetDefaultLanguageProfile,
 *                          GetItemFloatingRect, SetModalInput, TF_RunInputCPL
 *  10. dinput.cpp        : WriteEffectToFile/EnumEffectsInFile (.ffe RIFF), GetImageInfo, Escape,
 *                          SendDeviceData, ConfigureDevices
 */
#define COBJMACROS
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <imm.h>
#include <dinput.h>
#include <hidsdi.h>
#include <setupapi.h>
#include <roapi.h>
#include <winstring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================ 1. shlwapi_ext */
static void test_shlwapi_ext(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi");
    if (!shl) return;
    typedef HRESULT (WINAPI *wrap_t)(BYTE *, DWORD, DWORD, IStream **);
    wrap_t pWrap = (wrap_t)GetProcAddress(shl, "SHCreateStreamWrapper");
    CHECK(pWrap != NULL, "SHCreateStreamWrapper export");
    if (!pWrap) return;

    BYTE init[4] = { 1, 2, 3, 4 };
    IStream *stm = NULL;
    HRESULT hr = pWrap(init, sizeof init, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "SHCreateStreamWrapper hr=0x%08lx", (unsigned long)hr);
    if (!stm) return;

    ULARGE_INTEGER off = { .QuadPart = 0 }, cb = { .QuadPart = 4 };
    CHECK(IStream_Revert(stm) == S_OK, "WrapperStream::Revert -> S_OK");
    CHECK(IStream_LockRegion(stm, off, cb, LOCK_EXCLUSIVE) == STG_E_INVALIDFUNCTION,
          "WrapperStream::LockRegion -> STG_E_INVALIDFUNCTION");
    CHECK(IStream_UnlockRegion(stm, off, cb, LOCK_EXCLUSIVE) == STG_E_INVALIDFUNCTION,
          "WrapperStream::UnlockRegion -> STG_E_INVALIDFUNCTION");
    IStream_Release(stm);
}

/* ================================================================ 2. user32_ui_ext */
static volatile int g_ms_enter = 0, g_ms_exit = 0;
static LRESULT CALLBACK ms_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERSIZEMOVE) {
        g_ms_enter++;
        PostMessageW(h, WM_LBUTTONUP, 0, 0);
        return 0;
    }
    if (m == WM_EXITSIZEMOVE) {
        g_ms_exit++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_user32_ui_ext(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32 loaded");

    /* LockWorkStation: interactive winsta succeeds without locking Linux host */
    SetLastError(0);
    CHECK(LockWorkStation() == TRUE, "LockWorkStation -> TRUE");

    /* UserHandleGrantAccess */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ms_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W6MoveSizeCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"W6MoveSizeCls", L"w6", WS_OVERLAPPEDWINDOW,
                              40, 40, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW for user32_ui_ext");

    HANDLE job = CreateJobObjectW(NULL, NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(job != NULL && ev != NULL, "CreateJobObjectW / CreateEventW");

    SetLastError(0);
    CHECK(!UserHandleGrantAccess(NULL, job, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UserHandleGrantAccess(NULL, job) -> ERROR_INVALID_PARAMETER (S145-OPEN-3)");
    SetLastError(0);
    CHECK(!UserHandleGrantAccess((HANDLE)(uintptr_t)0x12345678, job, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UserHandleGrantAccess(bad_hwnd, job) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!UserHandleGrantAccess(hw, NULL, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UserHandleGrantAccess(hw, NULL) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!UserHandleGrantAccess(hw, ev, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UserHandleGrantAccess(hw, non-job) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!UserHandleGrantAccess(hw, job, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UserHandleGrantAccess(hw, job without UILIMIT_HANDLES) -> ERROR_INVALID_PARAMETER (S145-OPEN-3)");
    JOBOBJECT_BASIC_UI_RESTRICTIONS uir = { JOB_OBJECT_UILIMIT_HANDLES };
    CHECK(SetInformationJobObject(job, JobObjectBasicUIRestrictions, &uir, sizeof uir),
          "SetInformationJobObject(JOB_OBJECT_UILIMIT_HANDLES)");
    CHECK(UserHandleGrantAccess(hw, job, TRUE) == TRUE, "UserHandleGrantAccess grant TRUE");
    CHECK(UserHandleGrantAccess(hw, job, FALSE) == TRUE, "UserHandleGrantAccess revoke TRUE");
    HMENU hm = CreateMenu();
    if (hm) {
        CHECK(UserHandleGrantAccess(hm, job, TRUE) == TRUE, "UserHandleGrantAccess non-HWND grant TRUE");
        CHECK(UserHandleGrantAccess(hm, job, FALSE) == TRUE, "UserHandleGrantAccess non-HWND revoke TRUE");
        DestroyMenu(hm);
    }
    CloseHandle(ev);
    CloseHandle(job);

    /* SetWindowStationUser (S145-OPEN-3: NULL->6, non-logon->5, registered logon->validates & stores) */
    typedef BOOL (WINAPI *swsu_t)(HWINSTA, LUID *, PSID, DWORD);
    typedef BOOL (WINAPI *rlp_t)(DWORD, BOOL);
    swsu_t pSwsu = (swsu_t)GetProcAddress(u32, "SetWindowStationUser");
    rlp_t pRlp = (rlp_t)GetProcAddress(u32, "RegisterLogonProcess");
    CHECK(pSwsu != NULL && pRlp != NULL, "SetWindowStationUser / RegisterLogonProcess exports");
    if (pSwsu && pRlp) {
        HWINSTA ws = GetProcessWindowStation();
        LUID luid = { 0x1234, 0 };
        BYTE good_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
        BYTE bad_sid[4] = { 99, 0, 0, 0 };
        SetLastError(0);
        CHECK(!pSwsu(NULL, &luid, good_sid, sizeof good_sid) && GetLastError() == ERROR_INVALID_HANDLE,
              "SetWindowStationUser(NULL) -> ERROR_INVALID_HANDLE (6)");
        SetLastError(0);
        CHECK(!pSwsu(ws, &luid, good_sid, sizeof good_sid) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetWindowStationUser(cur non-logon) -> ERROR_ACCESS_DENIED (5, S145-OPEN-3)");
        CHECK(pRlp(GetCurrentProcessId(), TRUE) == TRUE, "RegisterLogonProcess(self, TRUE)");
        SetLastError(0);
        CHECK(!pSwsu(ws, NULL, good_sid, sizeof good_sid) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetWindowStationUser(NULL luid) -> ERROR_INVALID_PARAMETER");
        SetLastError(0);
        CHECK(!pSwsu(ws, &luid, bad_sid, sizeof bad_sid) && GetLastError() == ERROR_INVALID_SID,
              "SetWindowStationUser(bad sid) -> ERROR_INVALID_SID");
        BYTE over_sid[80];
        memset(over_sid, 0, sizeof over_sid);
        SetLastError(0);
        CHECK(!pSwsu(ws, &luid, over_sid, sizeof over_sid) && GetLastError() == ERROR_INVALID_SID,
              "SetWindowStationUser(cbSid>68) -> ERROR_INVALID_SID");
        CHECK(pSwsu(ws, &luid, good_sid, sizeof good_sid) == TRUE,
              "SetWindowStationUser(valid sid as logon proc) -> TRUE");
        CHECK(pSwsu(ws, &luid, NULL, 0) == TRUE,
              "SetWindowStationUser(clear sid) -> TRUE");
        pRlp(GetCurrentProcessId(), FALSE);
    }

    /* EnterMoveSizeLoop */
    typedef BOOL (WINAPI *emsl_t)(HWND, POINT, UINT);
    emsl_t pEmsl = (emsl_t)GetProcAddress(u32, "EnterMoveSizeLoop");
    CHECK(pEmsl != NULL, "EnterMoveSizeLoop export");
    if (pEmsl && hw) {
        POINT pt = { 50, 50 };
        SetLastError(0);
        CHECK(!pEmsl(NULL, pt, HTCAPTION) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "EnterMoveSizeLoop(NULL) -> ERROR_INVALID_WINDOW_HANDLE");
        SetLastError(0);
        CHECK(!pEmsl(hw, pt, 99) && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnterMoveSizeLoop(bad hitTest) -> ERROR_INVALID_PARAMETER");
        g_ms_enter = 0; g_ms_exit = 0;
        SetLastError(0x12345);
        CHECK(pEmsl(hw, pt, HTCAPTION) == TRUE && GetLastError() == 0, "EnterMoveSizeLoop(HTCAPTION) -> TRUE, gle=0");
        CHECK(g_ms_enter == 1 && g_ms_exit == 1, "EnterMoveSizeLoop fired ENTER/EXIT (%d/%d)", g_ms_enter, g_ms_exit);
        /* Win11 26100 (S150-RP-03): HTRIGHT on hidden window returns FALSE without entering loop; visible succeeds. */
        g_ms_enter = 0; g_ms_exit = 0;
        CHECK(pEmsl(hw, pt, HTRIGHT) == FALSE && g_ms_enter == 0 && g_ms_exit == 0,
              "EnterMoveSizeLoop(HTRIGHT, hidden) -> FALSE (0/0)");
        ShowWindow(hw, SW_SHOW);
        g_ms_enter = 0; g_ms_exit = 0;
        CHECK(pEmsl(hw, pt, HTRIGHT) == TRUE, "EnterMoveSizeLoop(HTRIGHT, visible) -> TRUE");
        CHECK(g_ms_enter == 1 && g_ms_exit == 1, "EnterMoveSizeLoop resize fired ENTER/EXIT (%d/%d)", g_ms_enter, g_ms_exit);
    }

    if (hw) DestroyWindow(hw);
}

/* ================================================================ 4. user32_xlate */
static HANDLE g_xlate_ready = NULL, g_xlate_started = NULL, g_xlate_done = NULL;
static volatile HWND g_xlate_hwnd = NULL;
static volatile int g_xlate_slow = 0;
static volatile DWORD g_xlate_cd_val = 0;

static LRESULT CALLBACK xlate_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT) {
        if (g_xlate_slow) {
            SetEvent(g_xlate_started);
            Sleep(350);
            if (lp && wp >= 6) lstrcpynW((LPWSTR)lp, L"LATE!", (int)wp);
            SetEvent(g_xlate_done);
            return 5;
        }
        if (lp && wp >= 6) lstrcpynW((LPWSTR)lp, L"FAST!", (int)wp);
        return 5;
    }
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        if (g_xlate_slow) {
            SetEvent(g_xlate_started);
            Sleep(350);
            if (cds && cds->cbData == 4 && cds->lpData) g_xlate_cd_val = *(const DWORD *)cds->lpData;
            SetEvent(g_xlate_done);
            return 77;
        }
        if (cds && cds->cbData == 4 && cds->lpData) g_xlate_cd_val = *(const DWORD *)cds->lpData;
        return 42;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI xlate_worker(void *arg)
{
    (void)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = xlate_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W6XlateCls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"W6XlateCls", L"xl", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    g_xlate_hwnd = h;
    SetEvent(g_xlate_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(h);
    return 0;
}

static void test_user32_xlate(void)
{
    g_xlate_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_xlate_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_xlate_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, xlate_worker, NULL, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(g_xlate_ready, 3000) == WAIT_OBJECT_0 && g_xlate_hwnd != NULL,
          "xlate worker started");
    if (!th || !g_xlate_hwnd) return;

    /* Fast path round-trip */
    g_xlate_slow = 0;
    WCHAR buf[32] = { 0 };
    DWORD_PTR res = 0;
    CHECK(SendMessageTimeoutW(g_xlate_hwnd, WM_GETTEXT, 32, (LPARAM)buf, SMTO_NORMAL, 2000, &res) != 0 &&
          res == 5 && wcscmp(buf, L"FAST!") == 0,
          "SendMessageTimeoutW WM_GETTEXT fast roundtrip");

    DWORD payload = 0xCAFEBABEu;
    COPYDATASTRUCT cds = { 1, 4, &payload };
    g_xlate_cd_val = 0;
    CHECK(SendMessageTimeoutW(g_xlate_hwnd, WM_COPYDATA, 0, (LPARAM)&cds, SMTO_NORMAL, 2000, &res) != 0 &&
          res == 42 && g_xlate_cd_val == 0xCAFEBABEu,
          "SendMessageTimeoutW WM_COPYDATA fast roundtrip");

    /* Timeout AFTER receiver already started WM_GETTEXT (must NOT block 350ms or UAF stack_buf!) */
    g_xlate_slow = 1;
    ResetEvent(g_xlate_started);
    ResetEvent(g_xlate_done);
    WCHAR stack_buf[32];
    memset(stack_buf, 0x41, sizeof stack_buf);
    DWORD t0 = GetTickCount();
    SetLastError(0);
    LRESULT ok = SendMessageTimeoutW(g_xlate_hwnd, WM_GETTEXT, 32, (LPARAM)stack_buf, SMTO_NORMAL, 60, &res);
    DWORD dt = GetTickCount() - t0;
    DWORD err = GetLastError();
    CHECK(ok == 0 && err == ERROR_TIMEOUT, "WM_GETTEXT timeout ok=%ld err=%lu", (long)ok, (unsigned long)err);
    CHECK(dt < 260, "WM_GETTEXT timed out promptly (%lu ms, not waiting 350ms)", (unsigned long)dt);
    /* Overwrite stack_buf while worker is still inside WndProc, then wait for worker to finish */
    memset(stack_buf, 0x55, sizeof stack_buf);
    CHECK(WaitForSingleObject(g_xlate_done, 2000) == WAIT_OBJECT_0, "worker finished slow WM_GETTEXT");
    int intact = 1;
    for (size_t i = 0; i < sizeof stack_buf; i++) if (((const BYTE *)stack_buf)[i] != 0x55) intact = 0;
    CHECK(intact, "stack_buf untouched by late receiver write (zero UAF)");

    /* Timeout AFTER receiver started WM_COPYDATA: receiver still reads valid marshaled payload */
    ResetEvent(g_xlate_started);
    ResetEvent(g_xlate_done);
    g_xlate_cd_val = 0;
    DWORD late_pay = 0x13572468u;
    COPYDATASTRUCT cds2 = { 2, 4, &late_pay };
    t0 = GetTickCount();
    SetLastError(0);
    ok = SendMessageTimeoutW(g_xlate_hwnd, WM_COPYDATA, 0, (LPARAM)&cds2, SMTO_NORMAL, 60, &res);
    dt = GetTickCount() - t0;
    err = GetLastError();
    CHECK(ok == 0 && err == ERROR_TIMEOUT && dt < 260,
          "WM_COPYDATA timeout ok=%ld err=%lu dt=%lu", (long)ok, (unsigned long)err, (unsigned long)dt);
    late_pay = 0xDEADBEEFu; /* mutate sender stack before worker reads */
    CHECK(WaitForSingleObject(g_xlate_done, 2000) == WAIT_OBJECT_0, "worker finished slow WM_COPYDATA");
    CHECK(g_xlate_cd_val == 0x13572468u, "worker read marshaled WM_COPYDATA snapshot (got 0x%08lx)", (unsigned long)g_xlate_cd_val);

    /* Pre-probe check: huge unmapped WM_COPYDATA payload fails ERROR_NOACCESS, not OOM */
    COPYDATASTRUCT bad_cds = { 3, 0x40000000u, (void *)(uintptr_t)0x1000u };
    SetLastError(0);
    ok = SendMessageTimeoutW(g_xlate_hwnd, WM_COPYDATA, 0, (LPARAM)&bad_cds, SMTO_NORMAL, 500, &res);
    CHECK(ok == 0 && GetLastError() == ERROR_NOACCESS,
          "WM_COPYDATA huge unmapped payload -> ERROR_NOACCESS (got %lu)", (unsigned long)GetLastError());

    PostMessageW(g_xlate_hwnd, WM_QUIT, 0, 0);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(g_xlate_ready);
    CloseHandle(g_xlate_started);
    CloseHandle(g_xlate_done);
}

/* ================================================================ 5. hid.cpp */
#define HID_CTL(id, m) ((0x0bu << 16) | ((id) << 2) | (m))
#define IOCTL_HID_GET_POLL_FREQ  HID_CTL(102, 0)
#define IOCTL_HID_SET_POLL_FREQ  HID_CTL(103, 0)
#define IOCTL_HID_GET_HWID       HID_CTL(103, 2)
#define IOCTL_HID_GET_MS_GENRE   HID_CTL(121, 2)

static void test_hid_ioctls(void)
{
    GUID hid_guid;
    HidD_GetHidGuid(&hid_guid);
    HDEVINFO di = SetupDiGetClassDevsW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(di != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW(HID)");
    if (di == INVALID_HANDLE_VALUE) return;

    HANDLE h = INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did = { sizeof did };
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(di, NULL, &hid_guid, i, &did); i++) {
        BYTE det_buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)det_buf;
        det->cbSize = sizeof(*det);
        if (SetupDiGetDeviceInterfaceDetailW(di, &did, det, sizeof det_buf, NULL, NULL)) {
            if (wcsstr(det->DevicePath, L"vid_054c") || wcsstr(det->DevicePath, L"VID_054C")) {
                h = CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (h != INVALID_HANDLE_VALUE) break;
            }
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    CHECK(h != INVALID_HANDLE_VALUE, "opened test HID device (054C:0CE6)");
    if (h != INVALID_HANDLE_VALUE) {
        /* IOCTL_HID_GET_HARDWARE_ID */
        WCHAR hwid[256] = { 0 };
        DWORD ret = 0;
        CHECK(DeviceIoControl(h, IOCTL_HID_GET_HWID, NULL, 0, hwid, sizeof hwid, &ret, NULL) && ret >= 40,
              "IOCTL_HID_GET_HARDWARE_ID ok ret=%lu", (unsigned long)ret);
        CHECK(wcsstr(hwid, L"HID\\VID_054C&PID_0CE6") != NULL, "hardware ID contains HID\\VID_054C&PID_0CE6");
        /* Multi-sz double-NUL check */
        DWORD wchars = ret / 2;
        CHECK(wchars >= 2 && hwid[wchars - 1] == 0 && hwid[wchars - 2] == 0, "hardware ID double-NUL terminated");

        /* IOCTL_HID_SET/GET_POLL_FREQUENCY_MSEC */
        ULONG pf = 999;
        CHECK(DeviceIoControl(h, IOCTL_HID_GET_POLL_FREQ, NULL, 0, &pf, sizeof pf, &ret, NULL) && pf == 0,
              "initial poll freq == 0");
        ULONG set_pf = 25;
        CHECK(DeviceIoControl(h, IOCTL_HID_SET_POLL_FREQ, &set_pf, sizeof set_pf, NULL, 0, &ret, NULL),
              "set poll freq 25");
        CHECK(DeviceIoControl(h, IOCTL_HID_GET_POLL_FREQ, NULL, 0, &pf, sizeof pf, &ret, NULL) && pf == 25,
              "poll freq readback == 25");
        ULONG bad_pf = 20000;
        SetLastError(0);
        CHECK(!DeviceIoControl(h, IOCTL_HID_SET_POLL_FREQ, &bad_pf, sizeof bad_pf, NULL, 0, &ret, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "poll freq > 10000 rejected");

        /* IOCTL_HID_GET_INDEXED_STRING (backed by sysfs descriptors + string_5) */
        WCHAR s[128] = { 0 };
        CHECK(HidD_GetIndexedString(h, 1, s, sizeof s) && wcscmp(s, L"W6Mfg") == 0,
              "HidD_GetIndexedString(1) -> W6Mfg");
        CHECK(HidD_GetIndexedString(h, 2, s, sizeof s) && wcscmp(s, L"W6Pad") == 0,
              "HidD_GetIndexedString(2) -> W6Pad");
        CHECK(HidD_GetIndexedString(h, 3, s, sizeof s) && wcscmp(s, L"W6SER9") == 0,
              "HidD_GetIndexedString(3) -> W6SER9");
        CHECK(HidD_GetIndexedString(h, 5, s, sizeof s) && wcscmp(s, L"IndexedFive") == 0,
              "HidD_GetIndexedString(5) -> IndexedFive");
        SetLastError(0);
        CHECK(!HidD_GetIndexedString(h, 9, s, sizeof s) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HidD_GetIndexedString(9) -> ERROR_INVALID_PARAMETER");

        /* IOCTL_GET_PHYSICAL_DESCRIPTOR */
        BYTE phys[32] = { 0 };
        CHECK(HidD_GetPhysicalDescriptor(h, phys, sizeof phys) && memcmp(phys, "\x11\x22\x33\x44", 4) == 0,
              "HidD_GetPhysicalDescriptor returns sysfs bytes");

        /* IOCTL_HID_GET_MS_GENRE_DESCRIPTOR */
        BYTE genre[32] = { 0 };
        ret = 0;
        CHECK(DeviceIoControl(h, IOCTL_HID_GET_MS_GENRE, NULL, 0, genre, sizeof genre, &ret, NULL) &&
              ret == 4 && memcmp(genre, "\xAA\xBB\xCC\xDD", 4) == 0,
              "IOCTL_HID_GET_MS_GENRE_DESCRIPTOR returns sysfs bytes");
        CloseHandle(h);
    }

    /* Virtual HID node (h->dev < 0): mouse/kbd rawinput device */
    UINT ndev = 0;
    GetRawInputDeviceList(NULL, &ndev, sizeof(RAWINPUTDEVICELIST));
    if (ndev > 0) {
        RAWINPUTDEVICELIST *list = (RAWINPUTDEVICELIST *)calloc(ndev, sizeof(RAWINPUTDEVICELIST));
        if (list && GetRawInputDeviceList(list, &ndev, sizeof(RAWINPUTDEVICELIST)) != (UINT)-1) {
            for (UINT i = 0; i < ndev; i++) {
                if (list[i].dwType == RIM_TYPEKEYBOARD) {
                    WCHAR name[512] = { 0 };
                    UINT sz = 512;
                    if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, name, &sz) > 0) {
                        HANDLE vh = CreateFileW(name, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                        if (vh != INVALID_HANDLE_VALUE) {
                            WCHAR mfg[64] = { 0 }, prod[64] = { 0 };
                            CHECK(HidD_GetManufacturerString(vh, mfg, sizeof mfg) && wcscmp(mfg, L"Microsoft") == 0,
                                  "virtual HID kbd manufacturer string");
                            CHECK(HidD_GetProductString(vh, prod, sizeof prod) && wcscmp(prod, L"HID Keyboard Device") == 0,
                                  "virtual HID kbd product string");
                            CloseHandle(vh);
                        }
                    }
                    break;
                }
            }
        }
        free(list);
    }
}

/* ================================================================ 6. wgi.cpp */
DEFINE_GUID(IID_IGameControllerFactoryManagerStatics_, 0x36CB66E3, 0xD0A1, 0x4986, 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E);
DEFINE_GUID(IID_ICustomGameControllerFactory_,         0x69A0AE5E, 0x758E, 0x4CBE, 0xAC, 0xE6, 0x62, 0x15, 0x5F, 0xE9, 0x12, 0x6F);
DEFINE_GUID(IID_IHidGameControllerProvider_,           0x95CE3AF4, 0xABF0, 0x4B68, 0xA0, 0x81, 0x3B, 0x7D, 0xE7, 0x3F, 0xF0, 0xE7);

typedef struct WgiFactoryMgrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *RegisterCustomFactoryForGipInterface)(void *, void *, GUID);
    HRESULT (WINAPI *RegisterCustomFactoryForHardwareId)(void *, void *, UINT16, UINT16);
    HRESULT (WINAPI *RegisterCustomFactoryForXusbType)(void *, void *, int, int);
} WgiFactoryMgrVtbl;

typedef struct WgiHidProvVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_UsageId)(void *, UINT16 *);
    HRESULT (WINAPI *get_UsagePage)(void *, UINT16 *);
    HRESULT (WINAPI *GetFeatureReport)(void *, BYTE, UINT32, BYTE *);
    HRESULT (WINAPI *SendFeatureReport)(void *, BYTE, UINT32, BYTE *);
    HRESULT (WINAPI *SendOutputReport)(void *, BYTE, UINT32, BYTE *);
} WgiHidProvVtbl;

typedef struct WgiCustFactory WgiCustFactory;
typedef struct WgiCustFactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(WgiCustFactory *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WgiCustFactory *);
    ULONG (WINAPI *Release)(WgiCustFactory *);
    HRESULT (WINAPI *GetIids)(WgiCustFactory *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(WgiCustFactory *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(WgiCustFactory *, int *);
    HRESULT (WINAPI *CreateGameController)(WgiCustFactory *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *OnGameControllerAdded)(WgiCustFactory *, IUnknown *);
    HRESULT (WINAPI *OnGameControllerRemoved)(WgiCustFactory *, IUnknown *);
} WgiCustFactoryVtbl;

struct WgiCustFactory {
    const WgiCustFactoryVtbl *lpVtbl;
    IUnknown *provider;
};

static HRESULT WINAPI wf_qi(WgiCustFactory *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ICustomGameControllerFactory_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wf_ar(WgiCustFactory *t) { (void)t; return 1; }
static HRESULT WINAPI wf_iids(WgiCustFactory *t, ULONG *c, IID **g) { (void)t; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI wf_rcn(WgiCustFactory *t, HSTRING *n) { (void)t; *n = NULL; return S_OK; }
static HRESULT WINAPI wf_tl(WgiCustFactory *t, int *tl) { (void)t; *tl = 0; return S_OK; }
static HRESULT WINAPI wf_create(WgiCustFactory *t, IUnknown *prov, IUnknown **out)
{
    if (prov && !t->provider) { IUnknown_AddRef(prov); t->provider = prov; }
    *out = NULL;
    return S_OK;
}
static HRESULT WINAPI wf_added(WgiCustFactory *t, IUnknown *c) { (void)t; (void)c; return S_OK; }
static const WgiCustFactoryVtbl g_wf_vtbl = { wf_qi, wf_ar, wf_ar, wf_iids, wf_rcn, wf_tl, wf_create, wf_added, wf_added };

static void test_wgi_hidraw(void)
{
    const char *wgi_out_log = getenv("W6_WGI_OUT_LOG");
    if (!wgi_out_log || !wgi_out_log[0]) return;
    if (FAILED(RoInitialize(RO_INIT_MULTITHREADED))) return;
    HSTRING hs = NULL;
    const WCHAR *cls = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
    WindowsCreateString(cls, (UINT32)wcslen(cls), &hs);
    struct { const WgiFactoryMgrVtbl *lpVtbl; } *fm = NULL;
    HRESULT hr = RoGetActivationFactory(hs, &IID_IGameControllerFactoryManagerStatics_, (void **)&fm);
    WindowsDeleteString(hs);
    CHECK(hr == S_OK && fm != NULL, "RoGetActivationFactory(GameControllerFactoryManager) hr=0x%08lx", (unsigned long)hr);
    if (fm) {
        WgiCustFactory fac = { &g_wf_vtbl, NULL };
        hr = fm->lpVtbl->RegisterCustomFactoryForHardwareId(fm, &fac, 0x054C, 0x0CE6);
        CHECK(hr == S_OK, "RegisterCustomFactoryForHardwareId(054C:0CE6) hr=0x%08lx", (unsigned long)hr);
        for (int i = 0; i < 40 && !fac.provider; i++) Sleep(25);
        CHECK(fac.provider != NULL, "WGI provider attached for 054C:0CE6");
        if (fac.provider) {
            struct { const WgiHidProvVtbl *lpVtbl; } *hp = NULL;
            hr = IUnknown_QueryInterface(fac.provider, &IID_IHidGameControllerProvider_, (void **)&hp);
            CHECK(hr == S_OK && hp != NULL, "QI IHidGameControllerProvider");
            if (hp) {
                CHECK(hp->lpVtbl->SendOutputReport(hp, 0x05, 4, NULL) == E_POINTER, "WGI SendOutputReport NULL -> E_POINTER");
                BYTE pay[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
                hr = hp->lpVtbl->SendOutputReport(hp, 0x05, 4, pay);
                CHECK(hr == S_OK, "WGI SendOutputReport via sibling hidraw hr=0x%08lx", (unsigned long)hr);
                /* Verify socket server received [0x05, DE, AD, BE, EF] */
                for (int w = 0; w < 20; w++) {
                    FILE *f = fopen(wgi_out_log, "rb");
                    if (f) {
                        BYTE got[8] = { 0 };
                        size_t nr = fread(got, 1, sizeof got, f);
                        fclose(f);
                        if (nr >= 5) {
                            CHECK(nr == 5 && got[0] == 0x05 && memcmp(got + 1, pay, 4) == 0,
                                  "WGI hidraw received exact output report (%zu bytes)", nr);
                            break;
                        }
                    }
                    Sleep(20);
                }
                hp->lpVtbl->Release(hp);
            }
            IUnknown_Release(fac.provider);
        }
        fm->lpVtbl->Release(fm);
    }
    RoUninitialize();
}

/* ================================================================ 7. comdlg_extra */
static void test_comdlg_extra(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    CHECK(cd != NULL, "load comdlg32");
    if (!cd) return;

    typedef void (WINAPI *ssync_t)(HWND, BOOL, UINT);
    typedef INT_PTR (WINAPI *fmt_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HBITMAP (WINAPI *lab_t)(int, DWORD, DWORD);
    ssync_t pSsync = (ssync_t)GetProcAddress(cd, "Ssync_ANSI_UNICODE_Struct_For_WOW");
    fmt_t pOrd100 = (fmt_t)GetProcAddress(cd, MAKEINTRESOURCEA(100));
    lab_t pOrd101 = (lab_t)GetProcAddress(cd, MAKEINTRESOURCEA(101));
    lab_t pOrd117 = (lab_t)GetProcAddress(cd, MAKEINTRESOURCEA(117));
    lab_t pLab = (lab_t)GetProcAddress(cd, "LoadAlterBitmap");
    CHECK(pSsync && pOrd100 && pOrd101 && pOrd117 && pLab, "comdlg32 Ssync/#100/#101/#117/LoadAlterBitmap exports");
    CHECK((void *)pOrd101 != (void *)pLab && (void *)pOrd117 == (void *)pLab,
          "comdlg32 S146-RP-10 ordinal identity (eq101=0, eq117=1)");

    HWND hw = CreateWindowExW(0, L"STATIC", L"cd", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (pSsync && hw) {
        /* Win11 26100 (p8s5 ssync_*): Ssync_ANSI_UNICODE_Struct_For_WOW returns void and preserves LastError. */
        SetLastError(0x55AA1234u);
        pSsync(NULL, TRUE, 0);
        CHECK(GetLastError() == 0x55AA1234u, "Ssync(NULL) preserves LastError (0x%lx)", GetLastError());
        SetLastError(0x55AA1234u);
        pSsync(hw, TRUE, 99);
        CHECK(GetLastError() == 0x55AA1234u, "Ssync(bad type) preserves LastError (0x%lx)", GetLastError());
        SetLastError(0x55AA1234u);
        pSsync(hw, TRUE, 2);
        CHECK(GetLastError() == 0x55AA1234u, "Ssync(valid hwnd, CF) preserves LastError (0x%lx)", GetLastError());
    }
    if (pOrd100 && hw) {
        CHECK(pOrd100(hw, WM_INITDIALOG, 0, 0) == 1, "comdlg32 #100 WM_INITDIALOG -> 1");
        CHECK(pOrd100(hw, WM_USER + 1, 0, 0) == 0, "comdlg32 #100 unhandled -> 0");
    }
    if (pOrd101) {
        SetLastError(0);
        CHECK(pOrd101(9999, 0, 0) == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND,
              "comdlg32 #101 LoadAlterBitmap missing resource -> ERROR_RESOURCE_TYPE_NOT_FOUND");
    }
    if (hw) DestroyWindow(hw);
}

/* ================================================================ 8 & 9. imm + msctf */
DEFINE_GUID(IID_ITfThreadMgr_,                0xaa80e801, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfDocumentMgr_,              0xaa80e7f4, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfContext_,                  0xaa80e7fd, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfEditSession_,              0xaa80e803, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfRange_,                    0xaa80e7ff, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfRangeACP_,                 0x057a6296, 0x029b, 0x4154, 0xb7, 0x9a, 0x0d, 0x46, 0x1d, 0x4e, 0xa9, 0x4c);
DEFINE_GUID(IID_ITextStoreACP_,               0x28888fe3, 0xc2a0, 0x483a, 0xa3, 0xea, 0x8c, 0xb1, 0xce, 0x51, 0xff, 0x3d);
DEFINE_GUID(IID_ITfCategoryMgr_,              0xc3acefb5, 0xf69d, 0x4905, 0x93, 0x8f, 0xfc, 0xad, 0xcf, 0x4b, 0xe8, 0x30);
DEFINE_GUID(IID_ITfInputProcessorProfiles_,   0x1f02b6c5, 0x7842, 0x4ee6, 0x8a, 0x0b, 0x9a, 0x24, 0x18, 0x3a, 0x95, 0xca);
DEFINE_GUID(IID_ITfInputProcessorProfileMgr_, 0x71c6e74c, 0x0f28, 0x11d8, 0xa8, 0x2a, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
DEFINE_GUID(IID_ITfLangBarItemMgr_,           0xba468c55, 0x9956, 0x4fb1, 0xa5, 0x9d, 0x52, 0xa7, 0xdd, 0x7c, 0xc6, 0xaa);
DEFINE_GUID(IID_ITfLangBarItem_,              0x73540d69, 0xedeb, 0x4ee9, 0x96, 0xc9, 0x23, 0xaa, 0x30, 0xb2, 0x59, 0x16);
DEFINE_GUID(IID_ITfLangBarMgr_,               0x87955690, 0xe627, 0x11d2, 0x8d, 0xdb, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
DEFINE_GUID(GUID_TFCAT_TIP_KEYBOARD_,         0x34745c63, 0xb2f0, 0x4784, 0x8b, 0x67, 0x5e, 0x12, 0xc8, 0x70, 0x1a, 0x31);
DEFINE_GUID(W6_TIP_CLSID1, 0x11112222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x01);
DEFINE_GUID(W6_TIP_PROF1,  0x11112222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x02);
DEFINE_GUID(W6_TIP_CLSID2, 0x11112222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x03);
DEFINE_GUID(W6_TIP_PROF2,  0x11112222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x04);
DEFINE_GUID(W6_LBAR_ITEM,  0x22223333, 0x4444, 0x5555, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0x01);

typedef struct { DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps, fdwUICaps, fdwSCSCaps, fdwSelectCaps; } T_IMEINFO;
typedef struct {
    HKL hkl; T_IMEINFO ImeInfo; WCHAR wszUIClass[16];
    DWORD fdwInitConvMode; BOOL fInitOpen; BOOL fLoadFlag;
    DWORD dwProdVersion; DWORD dwImeWinVersion;
    WCHAR wszImeDescription[50]; WCHAR wszImeFile[80]; DWORD fFlags;
} T_IMEINFOEX;

/* Minimal ITextStoreACP mock */
typedef struct { LONG acpStart, acpOldEnd, acpNewEnd; } T_TS_TEXTCHANGE;
typedef struct { DWORD dwDynamicFlags, dwStaticFlags; } T_TS_STATUS;
typedef struct MockAcp MockAcp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockAcp *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockAcp *);
    ULONG (WINAPI *Release)(MockAcp *);
    HRESULT (WINAPI *AdviseSink)(MockAcp *, REFIID, IUnknown *, DWORD);
    HRESULT (WINAPI *UnadviseSink)(MockAcp *, IUnknown *);
    HRESULT (WINAPI *RequestLock)(MockAcp *, DWORD, HRESULT *);
    HRESULT (WINAPI *GetStatus)(MockAcp *, T_TS_STATUS *);
    void *slot7, *slot8, *slot9;
    HRESULT (WINAPI *GetText)(MockAcp *, LONG, LONG, WCHAR *, ULONG, ULONG *, void *, ULONG, ULONG *, LONG *);
    HRESULT (WINAPI *SetText)(MockAcp *, DWORD, LONG, LONG, const WCHAR *, ULONG, T_TS_TEXTCHANGE *);
    void *slot12, *slot13, *slot14, *slot15, *slot16, *slot17, *slot18, *slot19, *slot20, *slot21, *slot22;
    HRESULT (WINAPI *GetEndACP)(MockAcp *, LONG *);
} MockAcpVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *OnTextChange, *OnSelectionChange, *OnLayoutChange, *OnStatusChange, *OnAttrsChange;
    HRESULT (WINAPI *OnLockGranted)(void *, DWORD);
} T_SinkVtbl;

struct MockAcp {
    const MockAcpVtbl *lpVtbl;
    struct { const T_SinkVtbl *lpVtbl; } *sink;
    WCHAR text[128];
    LONG len;
};

static HRESULT WINAPI ma_qi(MockAcp *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITextStoreACP_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_ar(MockAcp *t) { (void)t; return 1; }
static HRESULT WINAPI ma_advise(MockAcp *t, REFIID r, IUnknown *p, DWORD m)
{
    (void)r; (void)m; t->sink = (void *)p; return S_OK;
}
static HRESULT WINAPI ma_unadvise(MockAcp *t, IUnknown *p) { (void)p; t->sink = NULL; return S_OK; }
static HRESULT WINAPI ma_req_lock(MockAcp *t, DWORD f, HRESULT *phr)
{
    if (t->sink) *phr = t->sink->lpVtbl->OnLockGranted(t->sink, f);
    else *phr = S_OK;
    return S_OK;
}
static HRESULT WINAPI ma_status(MockAcp *t, T_TS_STATUS *s) { (void)t; s->dwDynamicFlags = 0; s->dwStaticFlags = 0; return S_OK; }
static HRESULT WINAPI ma_get_text(MockAcp *t, LONG s, LONG e, WCHAR *out, ULONG cchMax, ULONG *pcch,
                                  void *ri, ULONG cRi, ULONG *pcRi, LONG *pNext)
{
    if (pcRi) *pcRi = 0;
    if (e < 0 || e > t->len) e = t->len;
    if (s < 0) s = 0;
    if (s > e) s = e;
    ULONG avail = (ULONG)(e - s);
    ULONG take = avail < cchMax ? avail : cchMax;
    if (out && take) memcpy(out, t->text + s, take * sizeof(WCHAR));
    if (pcch) *pcch = take;
    if (ri && cRi > 0 && avail > 0) {
        struct { ULONG uCount; DWORD type; } *runs = ri;
        runs[0].uCount = avail;
        runs[0].type = 0 /* TS_RT_PLAIN */;
        if (pcRi) *pcRi = 1;
        if (pNext) *pNext = s + (LONG)avail;
        return S_OK;
    }
    if (pNext) *pNext = s + (LONG)take;
    return S_OK;
}
static HRESULT WINAPI ma_set_text(MockAcp *t, DWORD f, LONG s, LONG e, const WCHAR *in, ULONG cch, T_TS_TEXTCHANGE *tc)
{
    (void)f;
    if (s < 0) s = 0;
    if (e > t->len) e = t->len;
    if (s > e) s = e;
    LONG tail = t->len - e;
    if (s + (LONG)cch + tail >= 127) return E_OUTOFMEMORY;
    memmove(t->text + s + cch, t->text + e, (size_t)(tail + 1) * sizeof(WCHAR));
    if (cch) memcpy(t->text + s, in, cch * sizeof(WCHAR));
    t->len = s + (LONG)cch + tail;
    t->text[t->len] = 0;
    if (tc) { tc->acpStart = s; tc->acpOldEnd = e; tc->acpNewEnd = s + (LONG)cch; }
    return S_OK;
}
static HRESULT WINAPI ma_get_end(MockAcp *t, LONG *p) { *p = t->len; return S_OK; }
static const MockAcpVtbl g_ma_vtbl = {
    ma_qi, ma_ar, ma_ar, ma_advise, ma_unadvise, ma_req_lock, ma_status,
    NULL, NULL, NULL, ma_get_text, ma_set_text,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, ma_get_end
};

typedef struct T_RangeVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetText)(void *, DWORD, DWORD, WCHAR *, ULONG, ULONG *);
    HRESULT (WINAPI *SetText)(void *, DWORD, DWORD, const WCHAR *, LONG);
    void *GetFormattedText, *GetEmbedded, *InsertEmbedded;
    HRESULT (WINAPI *ShiftStart)(void *, DWORD, LONG, LONG *, const void *);
    HRESULT (WINAPI *ShiftEnd)(void *, DWORD, LONG, LONG *, const void *);
    HRESULT (WINAPI *ShiftStartToRange)(void *, DWORD, void *, int);
    HRESULT (WINAPI *ShiftEndToRange)(void *, DWORD, void *, int);
    void *ShiftStartRegion, *ShiftEndRegion, *IsEmpty, *Collapse;
    HRESULT (WINAPI *IsEqualStart)(void *, DWORD, void *, int, BOOL *);
    HRESULT (WINAPI *IsEqualEnd)(void *, DWORD, void *, int, BOOL *);
    HRESULT (WINAPI *CompareStart)(void *, DWORD, void *, int, LONG *);
    HRESULT (WINAPI *CompareEnd)(void *, DWORD, void *, int, LONG *);
    void *AdjustForInsert, *GetGravity, *SetGravity;
    HRESULT (WINAPI *Clone)(void *, void **);
    void *GetContext;
    HRESULT (WINAPI *GetExtent)(void *, LONG *, LONG *);
    HRESULT (WINAPI *SetExtent)(void *, LONG, LONG);
} T_RangeVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *RequestEditSession)(void *, DWORD, void *, DWORD, HRESULT *);
    void *InWriteSession, *GetSelection, *SetSelection;
    HRESULT (WINAPI *GetStart)(void *, DWORD, void **);
    HRESULT (WINAPI *GetEnd)(void *, DWORD, void **);
} T_CtxVtbl;
typedef struct T_Ctx { const T_CtxVtbl *lpVtbl; } T_Ctx;

typedef struct EditSess EditSess;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EditSess *, REFIID, void **);
    ULONG (WINAPI *AddRef)(EditSess *);
    ULONG (WINAPI *Release)(EditSess *);
    HRESULT (WINAPI *DoEditSession)(EditSess *, DWORD);
} EditSessVtbl;
struct EditSess {
    const EditSessVtbl *lpVtbl;
    T_Ctx *ctx;
    MockAcp *acp;
    int ran;
};
static HRESULT WINAPI es_qi(EditSess *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITfEditSession_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI es_ar(EditSess *t) { (void)t; return 1; }
/* Hostile truncated 22-slot ITfRangeACP mock placed right before a PAGE_NOACCESS guard page */
static HRESULT WINAPI trunc_qi(void *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITfRange_) || IsEqualGUID(r, &IID_ITfRangeACP_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI trunc_ar(void *t) { (void)t; return 1; }
static HRESULT WINAPI es_do(EditSess *t, DWORD ec)
{
    t->ran = 1;
    struct { const T_RangeVtbl *lpVtbl; } *r = NULL, *r2 = NULL;
    CHECK(t->ctx->lpVtbl->GetStart(t->ctx, ec, (void **)&r) == S_OK && r != NULL, "ITfContext::GetStart");
    if (!r) return E_FAIL;
    LONG sh = 0;
    CHECK(r->lpVtbl->ShiftEnd(r, ec, 5, &sh, NULL) == S_OK && sh == 5, "ITfRange::ShiftEnd(5) sh=%ld", sh);
    WCHAR buf[32] = { 0 };
    ULONG got = 0;
    CHECK(r->lpVtbl->GetText(r, ec, 0, buf, 32, &got) == S_OK && got == 5 && wcsncmp(buf, L"Hello", 5) == 0,
          "ITfRange::GetText -> Hello (got=%lu)", (unsigned long)got);
    CHECK(r->lpVtbl->ShiftStart(r, ec, 2, &sh, NULL) == S_OK && sh == 2, "ITfRange::ShiftStart(2)");
    got = 0;
    CHECK(r->lpVtbl->GetText(r, ec, 0, buf, 32, &got) == S_OK && got == 3 && wcsncmp(buf, L"llo", 3) == 0,
          "ITfRange::GetText -> llo");
    CHECK(r->lpVtbl->SetText(r, ec, 0, L"XYZ", 3) == S_OK, "ITfRange::SetText(XYZ)");
    CHECK(wcscmp(t->acp->text, L"HeXYZ World") == 0, "ITextStoreACP updated to HeXYZ World");
    /* Signed overflow in start_ (2) + cch (INT32_MAX) -> E_INVALIDARG without UB */
    CHECK(r->lpVtbl->SetText(r, ec, 0, L"A", 0x7FFFFFFF) == E_INVALIDARG, "ITfRange::SetText overflow -> E_INVALIDARG");
    /* Truncated 22-slot ITfRangeACP vtable right before unmapped guard page must not crash probing slot 25 */
    BYTE *guard_mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (guard_mem) {
        DWORD oldp = 0;
        VirtualProtect(guard_mem + 4096, 4096, PAGE_NOACCESS, &oldp);
        void **vt = (void **)(guard_mem + 4096 - 22 * sizeof(void *));
        for (int i = 0; i < 22; i++) vt[i] = (void *)trunc_ar;
        vt[0] = (void *)trunc_qi; vt[1] = (void *)trunc_ar; vt[2] = (void *)trunc_ar;
        struct { void **lpVtbl; } trunc_obj = { vt };
        CHECK(r->lpVtbl->ShiftStartToRange(r, ec, &trunc_obj, 0) == E_INVALIDARG,
              "ShiftStartToRange rejects truncated 22-slot ITfRangeACP vtable");
        VirtualFree(guard_mem, 0, MEM_RELEASE);
    }
    CHECK(r->lpVtbl->Clone(r, (void **)&r2) == S_OK && r2 != NULL, "ITfRange::Clone");
    if (r2) {
        CHECK(r2->lpVtbl->ShiftStartToRange(r2, ec, r, 1 /* TF_ANCHOR_END */) == S_OK, "ShiftStartToRange");
        BOOL eq = FALSE;
        CHECK(r2->lpVtbl->IsEqualStart(r2, ec, r, 1, &eq) == S_OK && eq == TRUE, "IsEqualStart == TRUE");
        LONG cmp = 99;
        CHECK(r2->lpVtbl->CompareStart(r2, ec, r, 0, &cmp) == S_OK && cmp == 1, "CompareStart == +1");
        CHECK(r2->lpVtbl->ShiftEndToRange(r2, ec, r, 0) == S_OK, "ShiftEndToRange");
        LONG a = -1, c = -1;
        CHECK(r2->lpVtbl->GetExtent(r2, &a, &c) == S_OK && a == 2 && c == 0, "collapsed extent (2,0)");
        r2->lpVtbl->Release(r2);
    }
    r->lpVtbl->Release(r);
    return S_OK;
}
static const EditSessVtbl g_es_vtbl = { es_qi, es_ar, es_ar, es_do };

/* Minimal ITfLangBarItem mock */
typedef struct { GUID clsidService, guidItem; DWORD dwStyle, ulSort; WCHAR szDescription[32]; } T_LBINFO;
typedef struct MockLbItem MockLbItem;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockLbItem *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockLbItem *);
    ULONG (WINAPI *Release)(MockLbItem *);
    HRESULT (WINAPI *GetInfo)(MockLbItem *, T_LBINFO *);
} MockLbItemVtbl;
struct MockLbItem { const MockLbItemVtbl *lpVtbl; };
static HRESULT WINAPI mlb_qi(MockLbItem *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITfLangBarItem_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mlb_ar(MockLbItem *t) { (void)t; return 1; }
static HRESULT WINAPI mlb_info(MockLbItem *t, T_LBINFO *i)
{
    (void)t; memset(i, 0, sizeof *i); i->guidItem = W6_LBAR_ITEM; return S_OK;
}
static const MockLbItemVtbl g_mlb_vtbl = { mlb_qi, mlb_ar, mlb_ar, mlb_info };

static void test_imm_and_msctf(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    HMODULE hctf = LoadLibraryA("msctf.dll");
    CHECK(himm != NULL && hctf != NULL, "load imm32 & msctf");
    if (!himm || !hctf) return;

    /* imm32: ImmInstallIMEW -> ImmGetImeInfoEx + ImmLoadLayout */
    typedef BOOL (WINAPI *giie_t)(T_IMEINFOEX *, DWORD, const void *);
    typedef BOOL (WINAPI *ill_t)(HKL, T_IMEINFOEX *);
    typedef LONG (WINAPI *ga_t)(HIMC, BYTE, DWORD *);
    typedef BOOL (WINAPI *gme_t)(HIMC);
    typedef BOOL (WINAPI *con_t)(HWND, UINT, WPARAM, LPARAM, UINT *);
    typedef DWORD (WINAPI *putm_t)(HIMC);
    giie_t pGiie = (giie_t)GetProcAddress(himm, "ImmGetImeInfoEx");
    ill_t pIll = (ill_t)GetProcAddress(himm, "ImmLoadLayout");
    ga_t pGa = (ga_t)GetProcAddress(himm, "CtfImmGetGuidAtom");
    gme_t pGme = (gme_t)GetProcAddress(himm, "CtfImmIsGuidMapEnable");
    con_t pCon = (con_t)GetProcAddress(himm, "ImmCallImeConsoleIME");
    putm_t pPutM = (putm_t)GetProcAddress(himm, "ImmPutImeMenuItemsIntoMappedFile");

    HKL hkl = ImmInstallIMEW(L"w6test.ime", L"W6 Test IME");
    CHECK(hkl != NULL, "ImmInstallIMEW");
    if (hkl && pGiie && pIll) {
        T_IMEINFOEX ex;
        memset(&ex, 0, sizeof ex);
        CHECK(pGiie(&ex, 0, &hkl) == TRUE && ex.hkl == hkl && wcscmp(ex.wszImeFile, L"W6TEST.IME") == 0 &&
              wcscmp(ex.wszImeDescription, L"W6 Test IME") == 0,
              "ImmGetImeInfoEx(HKL) populated IMEINFOEX");
        memset(&ex, 0, sizeof ex);
        CHECK(pGiie(&ex, 3, L"w6test.ime") == TRUE && ex.hkl == hkl,
              "ImmGetImeInfoEx(ImeFileName) matched case-insensitively");
        memset(&ex, 0, sizeof ex);
        CHECK(pIll(hkl, &ex) == TRUE && ex.hkl == hkl, "ImmLoadLayout populated IMEINFOEX");
    }

    HIMC himc = ImmCreateContext();
    CHECK(himc != NULL, "ImmCreateContext");
    if (himc) {
        CHECK(ImmGetImeMenuItemsW(himc, 0, 0, NULL, NULL, 0) == 0, "ImmGetImeMenuItemsW -> 0");
        CHECK(ImmGetImeMenuItemsA(himc, 0, 0, NULL, NULL, 0) == 0, "ImmGetImeMenuItemsA -> 0");
        CHECK(pPutM && pPutM(himc) == 0, "ImmPutImeMenuItemsIntoMappedFile -> 0");
        CHECK(pGme && pGme(himc) == FALSE, "CtfImmIsGuidMapEnable FALSE before TSF active");
    }

    /* ImmCallImeConsoleIME */
    if (pCon) {
        UINT vk = 0;
        SetLastError(0);
        CHECK(!pCon(NULL, WM_KEYDOWN, 'A', 0, &vk) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "ImmCallImeConsoleIME(NULL) -> ERROR_INVALID_WINDOW_HANDLE");
        HWND hw = CreateWindowExW(0, L"STATIC", L"c", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(pCon(hw, WM_KEYDOWN, 'A', 0, &vk) == FALSE && vk == 'A', "ImmCallImeConsoleIME valid hwnd");
        DestroyWindow(hw);
    }

    /* msctf: ThreadMgr + ITfRange + CategoryMgr + CtfImmGetGuidAtom bridge */
    typedef HRESULT (WINAPI *ctm_t)(void **);
    typedef HRESULT (WINAPI *ccm_t)(void **);
    typedef HRESULT (WINAPI *cipp_t)(void **);
    typedef HRESULT (WINAPI *clbim_t)(void **);
    typedef HRESULT (WINAPI *clbm_t)(void **);
    typedef HRESULT (WINAPI *rcpl_t)(void);
    ctm_t pCtm = (ctm_t)GetProcAddress(hctf, "TF_CreateThreadMgr");
    ccm_t pCcm = (ccm_t)GetProcAddress(hctf, "TF_CreateCategoryMgr");
    cipp_t pCipp = (cipp_t)GetProcAddress(hctf, "TF_CreateInputProcessorProfiles");
    clbim_t pClbim = (clbim_t)GetProcAddress(hctf, "TF_CreateLangBarItemMgr");
    clbm_t pClbm = (clbm_t)GetProcAddress(hctf, "TF_CreateLangBarMgr");
    rcpl_t pRcpl = (rcpl_t)GetProcAddress(hctf, "TF_RunInputCPL");

    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *Activate)(void *, DWORD *);
        HRESULT (WINAPI *Deactivate)(void *);
        HRESULT (WINAPI *CreateDocumentMgr)(void *, void **);
    } T_TmVtbl;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateContext)(void *, DWORD, DWORD, IUnknown *, void **, DWORD *);
        HRESULT (WINAPI *Push)(void *, void *);
        HRESULT (WINAPI *Pop)(void *, DWORD);
    } T_DmVtbl;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *RegCat, *UnregCat, *EnumCat, *EnumItems, *FindClosest, *RegDesc, *UnregDesc, *GetDesc;
        void *RegDw, *UnregDw, *GetDw, *RegAtom;
        HRESULT (WINAPI *GetGUID)(void *, DWORD, GUID *);
    } T_CatVtbl;

    struct { const T_TmVtbl *lpVtbl; } *tm = NULL;
    if (pCtm && pCtm((void **)&tm) == S_OK && tm) {
        DWORD tid = 0;
        CHECK(tm->lpVtbl->Activate(tm, &tid) == S_OK, "ITfThreadMgr::Activate");
        if (himc && pGme && pGa) {
            /* Win11 26100 (S150-RP-06): plain ImmCreateContext() without active CTF IME guid-map returns FALSE / E_FAIL. */
            CHECK(pGme(himc) == FALSE, "CtfImmIsGuidMapEnable FALSE on plain HIMC even after ITfThreadMgr::Activate");
            DWORD atom = 0xDEADBEEFu;
            CHECK(pGa(himc, 1 /* ATTR_TARGET_CONVERTED */, &atom) == E_FAIL && atom == 0,
                  "CtfImmGetGuidAtom returned E_FAIL and zeroed atom=%lu", (unsigned long)atom);
        }
        struct { const T_DmVtbl *lpVtbl; } *dm = NULL;
        if (tm->lpVtbl->CreateDocumentMgr(tm, (void **)&dm) == S_OK && dm) {
            MockAcp acp = { &g_ma_vtbl, NULL, L"Hello World", 11 };
            T_Ctx *ctx = NULL;
            DWORD ec0 = 0;
            CHECK(dm->lpVtbl->CreateContext(dm, tid, 0, (IUnknown *)&acp, (void **)&ctx, &ec0) == S_OK && ctx != NULL,
                  "CreateContext with ITextStoreACP");
            if (ctx) {
                dm->lpVtbl->Push(dm, ctx);
                EditSess es = { &g_es_vtbl, ctx, &acp, 0 };
                HRESULT shr = E_FAIL;
                CHECK(ctx->lpVtbl->RequestEditSession(ctx, tid, &es, 0x7 /* TF_ES_SYNC|TF_ES_READWRITE */, &shr) == S_OK &&
                      shr == S_OK && es.ran == 1, "RequestEditSession ran ITfRange tests");
                dm->lpVtbl->Pop(dm, 1);
                ctx->lpVtbl->Release(ctx);
            }
            dm->lpVtbl->Release(dm);
        }
        /* CtfImmIsGuidMapEnable must respect ImmDisableTextFrameService even while ITfThreadMgr is active */
        typedef BOOL (WINAPI *dts_t)(DWORD);
        dts_t pDts = (dts_t)GetProcAddress(himm, "ImmDisableTextFrameService");
        if (himc && pGme && pDts) {
            CHECK(pDts(GetCurrentThreadId()) == TRUE, "ImmDisableTextFrameService(cur tid)");
            CHECK(pGme(himc) == FALSE, "CtfImmIsGuidMapEnable FALSE when TSF disabled on thread");
        }
        tm->lpVtbl->Deactivate(tm);
        tm->lpVtbl->Release(tm);
    }
    if (himc) ImmDestroyContext(himc);

    /* Profiles: SetDefaultLanguageProfile / DeactivateProfile / ReleaseInputProcessor */
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *Register, *Unregister;
        HRESULT (WINAPI *AddLanguageProfile)(void *, REFGUID, LANGID, REFGUID, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
        void *RemoveLanguageProfile, *EnumInputProcessorInfo;
        HRESULT (WINAPI *GetDefaultLanguageProfile)(void *, LANGID, REFGUID, GUID *, GUID *);
        HRESULT (WINAPI *SetDefaultLanguageProfile)(void *, LANGID, REFGUID, REFGUID);
        HRESULT (WINAPI *ActivateLanguageProfile)(void *, REFGUID, LANGID, REFGUID);
    } T_IppVtbl;
    typedef struct {
        DWORD dwProfileType; LANGID langid; GUID clsid; GUID guidProfile; GUID catid;
        HKL hklSubstitute; DWORD dwCaps; HKL hkl; DWORD dwFlags;
    } T_IPP;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *ActivateProfile)(void *, DWORD, LANGID, REFGUID, REFGUID, HKL, DWORD);
        HRESULT (WINAPI *DeactivateProfile)(void *, DWORD, LANGID, REFGUID, REFGUID, HKL, DWORD);
        HRESULT (WINAPI *GetProfile)(void *, DWORD, LANGID, REFGUID, REFGUID, HKL, T_IPP *);
        void *EnumProfiles;
        HRESULT (WINAPI *ReleaseInputProcessor)(void *, REFGUID, DWORD);
    } T_IppMgrVtbl;

    struct { const T_IppVtbl *lpVtbl; } *ipp = NULL;
    if (pCipp && pCipp((void **)&ipp) == S_OK && ipp) {
        CHECK(ipp->lpVtbl->AddLanguageProfile(ipp, &W6_TIP_CLSID1, 0x0409, &W6_TIP_PROF1, L"P1", 2, L"", 0, 0) == S_OK, "AddProfile 1");
        CHECK(ipp->lpVtbl->AddLanguageProfile(ipp, &W6_TIP_CLSID2, 0x0409, &W6_TIP_PROF2, L"P2", 2, L"", 0, 0) == S_OK, "AddProfile 2");
        CHECK(ipp->lpVtbl->SetDefaultLanguageProfile(ipp, 0x0409, &W6_TIP_CLSID2, &W6_TIP_PROF2) == S_OK,
              "SetDefaultLanguageProfile(P2)");
        GUID dc, dp;
        CHECK(ipp->lpVtbl->GetDefaultLanguageProfile(ipp, 0x0409, &GUID_TFCAT_TIP_KEYBOARD_, &dc, &dp) == S_OK &&
              IsEqualGUID(&dc, &W6_TIP_CLSID2) && IsEqualGUID(&dp, &W6_TIP_PROF2),
              "GetDefaultLanguageProfile returned P2");
        struct { const T_IppMgrVtbl *lpVtbl; } *mgr = NULL;
        if (ipp->lpVtbl->QueryInterface(ipp, &IID_ITfInputProcessorProfileMgr_, (void **)&mgr) == S_OK && mgr) {
            CHECK(mgr->lpVtbl->ActivateProfile(mgr, 1, 0x0409, &W6_TIP_CLSID2, &W6_TIP_PROF2, NULL, 0) == S_OK, "ActivateProfile");
            T_IPP info;
            CHECK(mgr->lpVtbl->GetProfile(mgr, 1, 0x0409, &W6_TIP_CLSID2, &W6_TIP_PROF2, NULL, &info) == S_OK &&
                  (info.dwFlags & 1), "GetProfile shows ACTIVE");
            CHECK(mgr->lpVtbl->DeactivateProfile(mgr, 1, 0x0409, &W6_TIP_CLSID2, &W6_TIP_PROF2, NULL, 0) == S_OK, "DeactivateProfile");
            CHECK(mgr->lpVtbl->GetProfile(mgr, 1, 0x0409, &W6_TIP_CLSID2, &W6_TIP_PROF2, NULL, &info) == S_OK &&
                  !(info.dwFlags & 1), "GetProfile cleared ACTIVE after DeactivateProfile");
            CHECK(mgr->lpVtbl->ActivateProfile(mgr, 1, 0x0409, &W6_TIP_CLSID1, &W6_TIP_PROF1, NULL, 0) == S_OK, "ActivateProfile P1");
            CHECK(mgr->lpVtbl->ReleaseInputProcessor(mgr, &W6_TIP_CLSID1, 0) == S_OK, "ReleaseInputProcessor P1");
            CHECK(mgr->lpVtbl->GetProfile(mgr, 1, 0x0409, &W6_TIP_CLSID1, &W6_TIP_PROF1, NULL, &info) == S_OK &&
                  !(info.dwFlags & 1), "ReleaseInputProcessor deactivated P1");
            mgr->lpVtbl->Release(mgr);
        }
        ipp->lpVtbl->Release(ipp);
    }

    /* LangBarItemMgr::GetItemFloatingRect & LangBarMgr::SetModalInput & TF_RunInputCPL */
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *EnumItems, *GetItem;
        HRESULT (WINAPI *AddItem)(void *, void *);
        HRESULT (WINAPI *RemoveItem)(void *, void *);
        void *AdviseItemSink, *UnadviseItemSink;
        HRESULT (WINAPI *GetItemFloatingRect)(void *, DWORD, REFGUID, RECT *);
    } T_LbimVtbl;
    struct { const T_LbimVtbl *lpVtbl; } *lbim = NULL;
    if (pClbim && pClbim((void **)&lbim) == S_OK && lbim) {
        RECT rc = { 9, 9, 9, 9 };
        CHECK(lbim->lpVtbl->GetItemFloatingRect(lbim, 0, &W6_LBAR_ITEM, &rc) == S_FALSE && rc.right == 0,
              "GetItemFloatingRect unregistered -> S_FALSE");
        MockLbItem item = { &g_mlb_vtbl };
        CHECK(lbim->lpVtbl->AddItem(lbim, &item) == S_OK, "LangBarItemMgr::AddItem");
        CHECK(lbim->lpVtbl->GetItemFloatingRect(lbim, 0, &W6_LBAR_ITEM, &rc) == S_FALSE && rc.right == 0 && rc.bottom == 0,
              "GetItemFloatingRect registered non-floating -> S_FALSE zero rect");
        lbim->lpVtbl->RemoveItem(lbim, &item);
        lbim->lpVtbl->Release(lbim);
    }
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *Advise, *UnAdvise, *GetMarshal, *GetItemMgr, *GetIpp, *Restore;
        HRESULT (WINAPI *SetModalInput)(void *, void *, DWORD, DWORD);
    } T_LbmVtbl;
    struct { const T_LbmVtbl *lpVtbl; } *lbm = NULL;
    if (pClbm && pClbm((void **)&lbm) == S_OK && lbm) {
        CHECK(lbm->lpVtbl->SetModalInput(lbm, (void *)(uintptr_t)0x1234, 0, 0) == E_INVALIDARG,
              "SetModalInput bad sink -> E_INVALIDARG");
        CHECK(lbm->lpVtbl->SetModalInput(lbm, NULL, 0, 0) == S_OK, "SetModalInput NULL -> S_OK");
        lbm->lpVtbl->Release(lbm);
    }
    CHECK(pRcpl && pRcpl() == S_OK, "TF_RunInputCPL -> S_OK");
}

/* ================================================================ 10. dinput.cpp */
struct FfeCheck { int count; int stop_after; };
static BOOL CALLBACK ffe_enum_cb(LPCDIFILEEFFECT fe, void *ref)
{
    struct FfeCheck *c = (struct FfeCheck *)ref;
    if (c->count == 0) {
        CHECK(fe->dwSize == sizeof(DIFILEEFFECT) && IsEqualGUID(&fe->GuidEffect, &GUID_ConstantForce),
              "FFE[0] ConstantForce GUID");
        CHECK(strcmp(fe->szFriendlyName, "Kick") == 0, "FFE[0] name=%s", fe->szFriendlyName);
        CHECK(fe->lpDiEffect && fe->lpDiEffect->dwDuration == 500000 && fe->lpDiEffect->dwGain == 8000 &&
              fe->lpDiEffect->cAxes == 1 && fe->lpDiEffect->lpEnvelope && fe->lpDiEffect->lpEnvelope->dwAttackLevel == 2000 &&
              fe->lpDiEffect->cbTypeSpecificParams == sizeof(DICONSTANTFORCE) &&
              ((const DICONSTANTFORCE *)fe->lpDiEffect->lpvTypeSpecificParams)->lMagnitude == 7500,
              "FFE[0] params/envelope/magnitude roundtrip");
    } else if (c->count == 1) {
        CHECK(IsEqualGUID(&fe->GuidEffect, &GUID_Sine) && strcmp(fe->szFriendlyName, "Rumble") == 0 &&
              fe->lpDiEffect && fe->lpDiEffect->cbTypeSpecificParams == sizeof(DIPERIODIC) &&
              ((const DIPERIODIC *)fe->lpDiEffect->lpvTypeSpecificParams)->dwPeriod == 100000,
              "FFE[1] Sine params roundtrip");
    }
    c->count++;
    return (c->stop_after && c->count >= c->stop_after) ? DIENUM_STOP : DIENUM_CONTINUE;
}

static void test_dinput(void)
{
    IDirectInput8W *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DirectInput8CreateW");
    if (!di) return;

    /* ConfigureDevices */
    CHECK(IDirectInput8_ConfigureDevices(di, NULL, NULL, 0, NULL) == E_POINTER,
          "ConfigureDevices(NULL) -> E_POINTER");
    DICONFIGUREDEVICESPARAMSW cdp = { 0 };
    cdp.dwSize = 16;
    CHECK(IDirectInput8_ConfigureDevices(di, NULL, &cdp, 0, NULL) == DIERR_INVALIDPARAM,
          "ConfigureDevices(bad dwSize) -> DIERR_INVALIDPARAM");
    cdp.dwSize = sizeof cdp;
    CHECK(IDirectInput8_ConfigureDevices(di, NULL, &cdp, 0, NULL) == DIERR_UNSUPPORTED,
          "ConfigureDevices(valid) -> DIERR_UNSUPPORTED");

    IDirectInputDevice8W *kb = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL);
    CHECK(hr == DI_OK && kb != NULL, "CreateDevice(SysKeyboard)");
    if (kb) {
        /* GetImageInfo */
        CHECK(IDirectInputDevice8_GetImageInfo(kb, NULL) == E_POINTER, "GetImageInfo(NULL) -> E_POINTER");
        DIDEVICEIMAGEINFOHEADERW ih = { 0 };
        ih.dwSize = 12;
        CHECK(IDirectInputDevice8_GetImageInfo(kb, &ih) == DIERR_INVALIDPARAM, "GetImageInfo(bad dwSize)");
        memset(&ih, 0, sizeof ih);
        ih.dwSize = sizeof ih;
        ih.dwSizeImageInfo = sizeof(DIDEVICEIMAGEINFOW);
        CHECK(IDirectInputDevice8_GetImageInfo(kb, &ih) == DI_OK && ih.dwcButtons > 100 && ih.dwBufferUsed == 0,
              "GetImageInfo(valid) -> DI_OK buttons=%lu", (unsigned long)ih.dwcButtons);

        /* Escape */
        CHECK(IDirectInputDevice8_Escape(kb, NULL) == E_POINTER, "Escape(NULL) -> E_POINTER");
        DIEFFESCAPE esc = { 0 };
        esc.dwSize = 8;
        CHECK(IDirectInputDevice8_Escape(kb, &esc) == DIERR_INVALIDPARAM, "Escape(bad dwSize)");
        esc.dwSize = sizeof esc;
        CHECK(IDirectInputDevice8_Escape(kb, &esc) == DIERR_UNSUPPORTED, "Escape(valid) -> DIERR_UNSUPPORTED");

        /* SendDeviceData */
        IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard);
        IDirectInputDevice8_SetCooperativeLevel(kb, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND);
        IDirectInputDevice8_Acquire(kb);
        DWORD cnt = 0;
        CHECK(IDirectInputDevice8_SendDeviceData(kb, sizeof(DIDEVICEOBJECTDATA), NULL, &cnt, 0) == DI_OK,
              "SendDeviceData(0 items) -> DI_OK");
        cnt = 1;
        CHECK(IDirectInputDevice8_SendDeviceData(kb, sizeof(DIDEVICEOBJECTDATA), (const DIDEVICEOBJECTDATA *)(uintptr_t)0x1234, &cnt, 0) == E_POINTER,
              "SendDeviceData(1, bad ptr) -> E_POINTER");
        DIDEVICEOBJECTDATA od = { 0 };
        cnt = 1;
        CHECK(IDirectInputDevice8_SendDeviceData(kb, sizeof(DIDEVICEOBJECTDATA), &od, &cnt, 1u /* DISDD_CONTINUE */) == DIERR_UNSUPPORTED && cnt == 0,
              "SendDeviceData(DISDD_CONTINUE) -> DIERR_UNSUPPORTED");
        IDirectInputDevice8_Unacquire(kb);

        /* WriteEffectToFile / EnumEffectsInFile RIFF .ffe roundtrip */
        DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
        DIENVELOPE env = { sizeof env, 2000, 100000, 500, 50000 };
        DICONSTANTFORCE cf = { 7500 };
        DIEFFECT e0 = { sizeof e0, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 500000, 0, 8000, DIEB_NOTRIGGER, 0, 1, ax, dir, &env, sizeof cf, &cf, 1000 };
        DIPERIODIC per = { 5000, 0, 0, 100000 };
        DIEFFECT e1 = { sizeof e1, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 250000, 0, 10000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof per, &per, 0 };
        DIFILEEFFECT fes[2];
        memset(fes, 0, sizeof fes);
        fes[0].dwSize = sizeof(DIFILEEFFECT); fes[0].GuidEffect = GUID_ConstantForce; fes[0].lpDiEffect = &e0; strcpy(fes[0].szFriendlyName, "Kick");
        fes[1].dwSize = sizeof(DIFILEEFFECT); fes[1].GuidEffect = GUID_Sine; fes[1].lpDiEffect = &e1; strcpy(fes[1].szFriendlyName, "Rumble");

        WCHAR tmpdir[MAX_PATH], ffe_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(ffe_path, MAX_PATH, L"%sw6_test_%lu.ffe", tmpdir, (unsigned long)GetCurrentProcessId());
        CHECK(IDirectInputDevice8_WriteEffectToFile(kb, ffe_path, 2, fes, 0) == DI_OK, "WriteEffectToFile -> DI_OK");

        struct FfeCheck fc = { 0, 0 };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, ffe_path, ffe_enum_cb, &fc, 0) == DI_OK && fc.count == 2,
              "EnumEffectsInFile read back 2 effects (got %d)", fc.count);
        struct FfeCheck fc_stop = { 0, 1 };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, ffe_path, ffe_enum_cb, &fc_stop, 0) == DI_OK && fc_stop.count == 1,
              "EnumEffectsInFile honored DIENUM_STOP");
        DeleteFileW(ffe_path);

        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, NULL, ffe_enum_cb, &fc, 0) == DIERR_INVALIDPARAM,
              "EnumEffectsInFile(NULL) -> DIERR_INVALIDPARAM (S146-OPEN-8)");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, L"Z:\\no_such_file_w6_999.ffe", ffe_enum_cb, &fc, 0) == DIERR_NOTFOUND,
              "EnumEffectsInFile missing -> DIERR_NOTFOUND");

        /* WriteEffectToFile huge cbTypeSpecificParams with NULL ptr -> E_POINTER (no OOM) */
        DIEFFECT bad_e = e0;
        bad_e.cbTypeSpecificParams = 0x7FFFFFFFu;
        bad_e.lpvTypeSpecificParams = NULL;
        DIFILEEFFECT bad_fe = fes[0];
        bad_fe.lpDiEffect = &bad_e;
        CHECK(IDirectInputDevice8_WriteEffectToFile(kb, ffe_path, 1, &bad_fe, 0) == E_POINTER,
              "WriteEffectToFile huge NULL spec -> E_POINTER");

        /* Crafted RIFF with riff_sz = 0xFFFFFFFF must not overflow 32-bit size_t on i386 */
        HANDLE cfh = CreateFileW(ffe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (cfh != INVALID_HANDLE_VALUE) {
            BYTE hdr12[12] = { 'R','I','F','F', 0xFF,0xFF,0xFF,0xFF, 'F','O','R','C' };
            DWORD wr = 0;
            WriteFile(cfh, hdr12, sizeof hdr12, &wr, NULL);
            CloseHandle(cfh);
            struct FfeCheck fc_max = { 0, 0 };
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, ffe_path, ffe_enum_cb, &fc_max, 0) == (HRESULT)0x8007001Bu && fc_max.count == 0,
                  "EnumEffectsInFile(riff_sz=0xFFFFFFFF) -> 0x8007001B (S150-RP-09)");
            DeleteFileW(ffe_path);
        }
        IDirectInputDevice8_Release(kb);
    }
    IDirectInput8_Release(di);

    /* ANSI WriteEffectToFileA / EnumEffectsInFileA roundtrip (tt_acp2w path) */
    IDirectInput8A *dia = NULL;
    if (DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&dia, NULL) == DI_OK && dia) {
        IDirectInputDevice8A *kba = NULL;
        if (IDirectInput8_CreateDevice(dia, &GUID_SysKeyboard, &kba, NULL) == DI_OK && kba) {
            char tmpa[MAX_PATH], patha[MAX_PATH];
            GetTempPathA(MAX_PATH, tmpa);
            snprintf(patha, sizeof patha, "%sw6_ansi_%lu.ffe", tmpa, (unsigned long)GetCurrentProcessId());
            CHECK(IDirectInputDevice8_WriteEffectToFile(kba, patha, 0, NULL, 0) == DI_OK, "WriteEffectToFileA(0) -> DI_OK");
            struct FfeCheck fca = { 0, 0 };
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kba, patha, ffe_enum_cb, &fca, 0) == DI_OK && fca.count == 0,
                  "EnumEffectsInFileA roundtrip");
            DeleteFileA(patha);
            IDirectInputDevice8_Release(kba);
        }
        IDirectInput8_Release(dia);
    }
}

/* ================================================================ 3. user32_events RIDEV_EXINPUTSINK */
static int run_exinputsink_fg_child(void)
{
    int reg_pad = getenv("W6_FG_REG_PAD") && atoi(getenv("W6_FG_REG_PAD")) != 0;
    HWND hw = CreateWindowExW(0, L"STATIC", L"fg", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 100, NULL, NULL, NULL, NULL);
    if (!hw) return 2;
    if (reg_pad) {
        RAWINPUTDEVICE rid = { 1, 5 /* Gamepad */, 0, hw };
        RegisterRawInputDevices(&rid, 1, sizeof rid);
    }
    SetForegroundWindow(hw);
    /* Notify parent via event */
    HANDLE ev_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"W6_EXIN_READY");
    HANDLE ev_quit = OpenEventW(SYNCHRONIZE, FALSE, L"W6_EXIN_QUIT");
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }
    if (ev_quit) {
        MSG msg;
        DWORD end = GetTickCount() + 2500;
        while (GetTickCount() < end) {
            if (WaitForSingleObject(ev_quit, 10) == WAIT_OBJECT_0) break;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        CloseHandle(ev_quit);
    }
    DestroyWindow(hw);
    return 0;
}

static volatile int g_raw_hid_got = 0;
static LRESULT CALLBACK raw_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        RAWINPUTHEADER hdr = { 0 };
        UINT sz = sizeof hdr;
        if (GetRawInputData((HRAWINPUT)lp, RID_HEADER, &hdr, &sz, sizeof hdr) == sizeof hdr && hdr.dwType == RIM_TYPEHID)
            g_raw_hid_got++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_user32_exinputsink(void)
{
    const char *trigger = getenv("W6_HID_TRIGGER");
    if (!trigger || !trigger[0]) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = raw_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W6RawBgCls";
    RegisterClassW(&wc);
    HWND bg = CreateWindowExW(0, L"W6RawBgCls", L"bg", WS_OVERLAPPEDWINDOW,
                              10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(bg != NULL, "created bg window for RIDEV_EXINPUTSINK");
    if (!bg) return;

    RAWINPUTDEVICE rid = { 1, 5 /* Gamepad */, RIDEV_EXINPUTSINK, bg };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices(RIDEV_EXINPUTSINK)");

    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%s\" --exin-fg", self);

    for (int round = 0; round < 2; round++) {
        HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, L"W6_EXIN_READY");
        HANDLE ev_quit = CreateEventW(NULL, TRUE, FALSE, L"W6_EXIN_QUIT");
        SetEnvironmentVariableA("W6_FG_REG_PAD", round == 0 ? "1" : "0");
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawned fg child round=%d", round);
        if (ok) {
            WaitForSingleObject(ev_ready, 2500);
            Sleep(80);
            g_raw_hid_got = 0;
            /* Ask host harness to inject a HID input report */
            FILE *tf = fopen(trigger, "wb");
            if (tf) { fputc('1' + round, tf); fclose(tf); }
            DWORD end = GetTickCount() + 350;
            MSG msg;
            while (GetTickCount() < end) {
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                if (g_raw_hid_got > 0) break;
                Sleep(15);
            }
            if (round == 0) CHECK(g_raw_hid_got == 0, "RIDEV_EXINPUTSINK skipped when fg registered usage (got=%d)", g_raw_hid_got);
            else            CHECK(g_raw_hid_got > 0, "RIDEV_EXINPUTSINK delivered when fg did NOT register usage (got=%d)", g_raw_hid_got);
            SetEvent(ev_quit);
            WaitForSingleObject(pi.hProcess, 2500);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(ev_ready);
        CloseHandle(ev_quit);
    }
    DestroyWindow(bg);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--exin-fg") == 0)
        return run_exinputsink_fg_child();

    test_shlwapi_ext();
    test_user32_ui_ext();
    test_user32_xlate();
    test_hid_ioctls();
    test_wgi_hidraw();
    test_comdlg_extra();
    test_imm_and_msctf();
    test_dinput();
    test_user32_exinputsink();

    if (g_fail == 0) {
        printf("TEST_STUBS_P2_W6_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_STUBS_P2_W6_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
    return 1;
}
