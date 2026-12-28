/*
 * user32_shell_legacy_564.c: comprehensive test for Topic 564 — user32.dll Wave U32-4
 * (final 58 user32 exports: Shell/Caps/Ghost/Frost/BSDR/Clipboard/Queue/CSR/Menus/Drawing/DDE/Sound/Display/OneCore).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dde.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#define STATUS_SUCCESS_              ((NTSTATUS)0x00000000)
#define STATUS_INVALID_INFO_CLASS_   ((NTSTATUS)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH_ ((NTSTATUS)0xC0000004)
#define STATUS_ACCESS_VIOLATION_     ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_HANDLE_       ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER_    ((NTSTATUS)0xC000000D)

typedef struct {
    DWORD cbSize;
    DWORD dwSequenceNumber;
    UINT uFormat;
    DWORD dwOwnerPid;
    DWORD dwFlags;
    DWORD dwDataSize;
} CLIPBOARD_METADATA_T;

typedef struct {
    HANDLE hProcess;
    BOOL bForeground;
} CONSOLE_FOREGROUND_T;

typedef struct {
    HWND hwnd;
    DWORD dwProcessId;
    DWORD dwThreadId;
} CONSOLE_WINDOW_OWNER_T;

typedef struct {
    HANDLE ProcessId;
    HWND hwnd;
    DWORD ConsoleEventCode;
    DWORD ConsoleFlags;
} CONSOLE_END_TASK_T;

typedef struct {
    MSGBOXPARAMSW mbp;
    HWND pwndOwner;
    DWORD dwPadding;
    WORD wLanguageId;
    int *pidButton;
    LPCWSTR *ppszButtonText;
    DWORD cButtons;
    UINT DefButton;
    UINT CancelId;
    DWORD dwTimeout;
} MSGBOXDATA_T;

/* Function pointer types for all 58 exports */
typedef BOOL (WINAPI *pAllowForegroundActivation_t)(void);
typedef HWND (WINAPI *pGetShellChangeNotifyWindow_t)(void);
typedef BOOL (WINAPI *pSetShellChangeNotifyWindow_t)(HWND);
typedef BOOL (WINAPI *pSetForegroundRedirectionForActivationObject_t)(HANDLE, DWORD);
typedef BOOL (WINAPI *pSetUserObjectCapability_t)(HANDLE, DWORD, BOOL);
typedef BOOL (WINAPI *pSetWindowMessageCapability_t)(HWND, UINT, DWORD);
typedef BOOL (WINAPI *pShellForegroundBoostProcess_t)(HANDLE, DWORD);
typedef BOOL (WINAPI *pShellMigrateWindow_t)(HWND, HMONITOR, DWORD);
typedef BOOL (WINAPI *pShellRegisterHotKey_t)(HWND, int, UINT, UINT, HWND, DWORD);
typedef BOOL (WINAPI *pShellSetWindowPos_t)(HWND, HWND, int, int, int, UINT);
typedef BOOL (WINAPI *pRegisterNetworkCapabilities_t)(DWORD, void *);

typedef BOOL (WINAPI *pCheckProcessForClipboardAccess_t)(DWORD, BOOL *);
typedef BOOL (WINAPI *pFrostCrashedWindow_t)(HWND, HWND);
typedef NTSTATUS (WINAPI *pGetClipboardAccessToken_t)(HANDLE *, DWORD);
typedef BOOL (WINAPI *pGetClipboardMetadata_t)(UINT, void *, DWORD *);
typedef HWND (WINAPI *pGhostWindowFromHungWindow_t)(HWND);
typedef HWND (WINAPI *pHungWindowFromGhostWindow_t)(HWND);
typedef HWND (WINAPI *pQueryBSDRWindow_t)(void);
typedef BOOL (WINAPI *pRegisterBSDRWindow_t)(HWND, LPARAM);
typedef BOOL (WINAPI *pRegisterErrorReportingDialog_t)(HWND, DWORD);
typedef BOOL (WINAPI *pRegisterFrostWindow_t)(HWND, HWND);
typedef BOOL (WINAPI *pRegisterGhostWindow_t)(HWND, HWND);

typedef BOOL (WINAPI *pClientThreadConnect_t)(void);
typedef BOOL (WINAPI *pClientThreadSetup_t)(void);
typedef NTSTATUS (WINAPI *pConsoleControl_t)(DWORD, void *, ULONG);
typedef BOOL (WINAPI *pCreateSystemThreads_t)(DWORD, void *, DWORD, DWORD);
typedef LONG (WINAPI *pCsrBroadcastSystemMessageExW_t)(DWORD, DWORD *, UINT, WPARAM, LPARAM, PBSMINFO);
typedef BOOL (WINAPI *pCtxInitUser32_t)(void);
typedef HWND (WINAPI *pGetSendMessageReceiver_t)(DWORD);
typedef BOOL (WINAPI *pIsThreadMessageQueueAttached_t)(DWORD);
typedef BOOL (WINAPI *pQuerySendMessage_t)(MSG *);
typedef BOOL (WINAPI *pRegisterMessagePumpHook_t)(void *);
typedef BOOL (WINAPI *pServerSetFunctionPointers_t)(const void *);
typedef BOOL (WINAPI *pTranslateMessageEx_t)(const MSG *, UINT);
typedef BOOL (WINAPI *pUnregisterMessagePumpHook_t)(void);
typedef LRESULT (WINAPI *pWNDPROC_CALLBACK_t)(HWND, UINT, WPARAM, LPARAM);

typedef BOOL (WINAPI *pDdeGetQualityOfService_t)(HWND, HWND, PSECURITY_QUALITY_OF_SERVICE);
typedef NTSTATUS (WINAPI *pDoSoundConnect_t)(void);
typedef NTSTATUS (WINAPI *pDoSoundDisconnect_t)(void);
typedef BOOL (WINAPI *pDrawFrame_t)(HDC, RECT *, int, DWORD);
typedef BOOL (WINAPI *pEnterReaderModeHelper_t)(HWND);
typedef BOOL (WINAPI *pEnumDisplayDeviceModesA_t)(LPCSTR, DWORD, DEVMODEA *);
typedef BOOL (WINAPI *pEnumDisplayDeviceModesW_t)(LPCWSTR, DWORD, DEVMODEW *);
typedef DWORD (WINAPI *pGetMenuIndex_t)(HMENU, HMENU);
typedef LPCWSTR (WINAPI *pMB_GetString_t)(UINT);
typedef LRESULT (WINAPI *pMenuWindowProcA_t)(HWND, HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *pMenuWindowProcW_t)(HWND, HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *pPaintMenuBar_t)(HWND, HDC, ULONG, ULONG, ULONG, BOOL);
typedef BOOL (WINAPI *pPlaySoundEvent_t)(DWORD, HWND, DWORD);
typedef BOOL (WINAPI *pResetDisplay_t)(void);

typedef BOOL (WINAPI *pCheckBannedOneCoreTransformApi_t)(DWORD);
typedef BOOL (WINAPI *pEnableOneCoreTransformMode_t)(void);
typedef BOOL (WINAPI *pIsOneCoreTransformMode_t)(void);
typedef BOOL (WINAPI *pIsSETEnabled_t)(void);
typedef BOOL (WINAPI *pPrivateRegisterICSProc_t)(void *);
typedef int (WINAPI *pSoftModalMessageBox_t)(void *);
typedef void (WINAPI *pVRipOutput_t)(void);
typedef void (WINAPI *pVTagOutput_t)(void);

/* Globals for WNDPROC & cross-thread SendMessage test */
static int g_bcast_hits = 0;
static pQuerySendMessage_t g_pQuerySendMessage = NULL;
static pGetSendMessageReceiver_t g_pGetSendMessageReceiver = NULL;
static DWORD g_sender_tid = 0;
static BOOL g_qsm_ok = FALSE;
static MSG g_qsm_msg;
static HWND g_sm_recv_observed = NULL;
static HANDLE g_sender_ready_ev = NULL;
static HANDLE g_receiver_allow_ev = NULL;

#define WM_TEST_XTHREAD (WM_APP + 0x42)
#define WM_TEST_BCAST   (WM_APP + 0x43)
#define WM_TEST_CB      (WM_APP + 0x44)

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_TEST_BCAST) {
        g_bcast_hits++;
        return 1;
    }
    if (m == WM_TEST_CB) {
        return (LRESULT)(w ^ l ^ 0x5A5A);
    }
    if (m == WM_TEST_XTHREAD) {
        if (g_pQuerySendMessage) {
            memset(&g_qsm_msg, 0, sizeof(g_qsm_msg));
            g_qsm_ok = g_pQuerySendMessage(&g_qsm_msg);
        }
        if (g_pGetSendMessageReceiver && g_sender_tid) {
            /* Sender thread is blocked in SendMessage right now; receiver is this window or already popped. */
            g_sm_recv_observed = g_pGetSendMessageReceiver(g_sender_tid);
        }
        return 0x1234;
    }
    return DefWindowProcW(h, m, w, l);
}

static BOOL CALLBACK dummy_mph_proc(int code, WPARAM w, LPARAM l)
{
    (void)code; (void)w; (void)l;
    return TRUE;
}

static BOOL CALLBACK dummy_mph_proc2(int code, WPARAM w, LPARAM l)
{
    (void)code; (void)w; (void)l;
    return FALSE;
}

static BOOL CALLBACK dummy_ics_proc(void *a, void *b)
{
    (void)a; (void)b;
    return TRUE;
}

static BOOL CALLBACK dummy_ics_proc2(void *a, void *b)
{
    (void)a; (void)b;
    return FALSE;
}

struct xsend_args {
    HWND target;
    LRESULT res;
};

struct nongui_args {
    HANDLE ready_ev;
    HANDLE stop_ev;
    DWORD tid;
};

static DWORD WINAPI nongui_worker(void *p)
{
    struct nongui_args *a = (struct nongui_args *)p;
    a->tid = GetCurrentThreadId();
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->stop_ev, 10000);
    return 0;
}

static DWORD WINAPI xsend_thread(void *p)
{
    struct xsend_args *a = (struct xsend_args *)p;
    g_sender_tid = GetCurrentThreadId();
    SetEvent(g_sender_ready_ev);
    a->res = SendMessageW(a->target, WM_TEST_XTHREAD, 0x1122, 0x3344);
    return 0;
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleW(user32.dll)");

    /* Resolve all 58 exports */
#define LOAD(name) p##name##_t p##name = (p##name##_t)GetProcAddress(u32, #name); \
    CHECK(p##name != NULL, "GetProcAddress(" #name ")")

    LOAD(AllowForegroundActivation);
    LOAD(GetShellChangeNotifyWindow);
    LOAD(SetForegroundRedirectionForActivationObject);
    LOAD(SetShellChangeNotifyWindow);
    LOAD(SetUserObjectCapability);
    LOAD(SetWindowMessageCapability);
    LOAD(ShellForegroundBoostProcess);
    LOAD(ShellMigrateWindow);
    LOAD(ShellRegisterHotKey);
    LOAD(ShellSetWindowPos);
    LOAD(RegisterNetworkCapabilities);

    LOAD(CheckProcessForClipboardAccess);
    LOAD(FrostCrashedWindow);
    LOAD(GetClipboardAccessToken);
    LOAD(GetClipboardMetadata);
    LOAD(GhostWindowFromHungWindow);
    LOAD(HungWindowFromGhostWindow);
    LOAD(QueryBSDRWindow);
    LOAD(RegisterBSDRWindow);
    LOAD(RegisterErrorReportingDialog);
    LOAD(RegisterFrostWindow);
    LOAD(RegisterGhostWindow);

    LOAD(ClientThreadConnect);
    LOAD(ClientThreadSetup);
    LOAD(ConsoleControl);
    LOAD(CreateSystemThreads);
    LOAD(CsrBroadcastSystemMessageExW);
    LOAD(CtxInitUser32);
    LOAD(GetSendMessageReceiver);
    LOAD(IsThreadMessageQueueAttached);
    LOAD(QuerySendMessage);
    LOAD(RegisterMessagePumpHook);
    LOAD(ServerSetFunctionPointers);
    LOAD(TranslateMessageEx);
    LOAD(UnregisterMessagePumpHook);
    LOAD(WNDPROC_CALLBACK);

    LOAD(DdeGetQualityOfService);
    LOAD(DoSoundConnect);
    LOAD(DoSoundDisconnect);
    LOAD(DrawFrame);
    LOAD(EnterReaderModeHelper);
    LOAD(EnumDisplayDeviceModesA);
    LOAD(EnumDisplayDeviceModesW);
    LOAD(GetMenuIndex);
    LOAD(MB_GetString);
    LOAD(MenuWindowProcA);
    LOAD(MenuWindowProcW);
    LOAD(PaintMenuBar);
    LOAD(PlaySoundEvent);
    LOAD(ResetDisplay);

    LOAD(CheckBannedOneCoreTransformApi);
    LOAD(EnableOneCoreTransformMode);
    LOAD(IsOneCoreTransformMode);
    LOAD(IsSETEnabled);
    LOAD(PrivateRegisterICSProc);
    LOAD(SoftModalMessageBox);
    LOAD(VRipOutput);
    LOAD(VTagOutput);
#undef LOAD

    g_pQuerySendMessage = pQuerySendMessage;
    g_pGetSendMessageReceiver = pGetSendMessageReceiver;

    /* Verify numbered ordinals match name exports */
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2528)) == (FARPROC)pIsThreadMessageQueueAttached, "ord 2528");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2664)) == (FARPROC)pShellMigrateWindow, "ord 2664");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2668)) == (FARPROC)pGetClipboardMetadata, "ord 2668");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2671)) == (FARPROC)pShellRegisterHotKey, "ord 2671");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2672)) == (FARPROC)pSetUserObjectCapability, "ord 2672");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2673)) == (FARPROC)pSetWindowMessageCapability, "ord 2673");
    CHECK(GetProcAddress(u32, MAKEINTRESOURCEA(2674)) == (FARPROC)pShellForegroundBoostProcess, "ord 2674");

    /* Allocate a PAGE_NOACCESS page for probe tests */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* Register test window class & create windows */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"U32W4TestClass";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND w1 = CreateWindowExW(0, L"U32W4TestClass", L"W1", WS_OVERLAPPEDWINDOW,
                              50, 50, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"U32W4TestClass", L"W2", WS_OVERLAPPEDWINDOW,
                              100, 100, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND w3 = CreateWindowExW(0, L"U32W4TestClass", L"W3", WS_OVERLAPPEDWINDOW,
                              120, 120, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2 && w3, "CreateWindowExW");

#ifdef _WIN64
    HWND forged_w1 = (HWND)((uintptr_t)w1 | ((uintptr_t)1 << 32));
#endif

    /* ==== 1. Shell, Activation & Capability Controls ==== */
    CHECK(pAllowForegroundActivation() == TRUE, "AllowForegroundActivation");

    CHECK(pGetShellChangeNotifyWindow() == NULL, "initial ShellChangeNotifyWindow NULL");
    CHECK(pSetShellChangeNotifyWindow(w1) == TRUE, "SetShellChangeNotifyWindow(w1)");
    CHECK(pGetShellChangeNotifyWindow() == w1, "GetShellChangeNotifyWindow == w1");
    CHECK(pSetShellChangeNotifyWindow((HWND)(uintptr_t)0xDEADBEEF) == FALSE, "SetShellChangeNotifyWindow(bad)");
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "bad hwnd error");
#ifdef _WIN64
    CHECK(pSetShellChangeNotifyWindow(forged_w1) == FALSE, "SetShellChangeNotifyWindow(forged high32)");
#endif
    CHECK(pSetShellChangeNotifyWindow(w3) == TRUE, "SetShellChangeNotifyWindow(w3)");
    DestroyWindow(w3);
    CHECK(pGetShellChangeNotifyWindow() == NULL, "destroyed ShellChangeNotifyWindow pruned");
    w3 = CreateWindowExW(0, L"U32W4TestClass", L"W3b", WS_OVERLAPPEDWINDOW,
                         120, 120, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(w3 != NULL, "recreate w3");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    CHECK(pSetForegroundRedirectionForActivationObject(ev, GetCurrentProcessId()) == TRUE, "SetForegroundRedirection(ev, pid)");
    CHECK(pSetForegroundRedirectionForActivationObject(ev, 0) == TRUE, "SetForegroundRedirection clear");
    CHECK(pSetForegroundRedirectionForActivationObject((HANDLE)(INT_PTR)-2, GetCurrentProcessId()) == FALSE, "reject pseudo -2");
    CHECK(pSetForegroundRedirectionForActivationObject(NULL, GetCurrentProcessId()) == FALSE, "reject NULL");

    CHECK(pSetUserObjectCapability(w1, 0x3, TRUE) == TRUE, "SetUserObjectCapability(w1, enable)");
    CHECK(pSetUserObjectCapability(w1, 0x1, FALSE) == TRUE, "SetUserObjectCapability(w1, disable)");
    HDESK desk = GetThreadDesktop(GetCurrentThreadId());
    CHECK(pSetUserObjectCapability(desk, 0x1, TRUE) == TRUE, "SetUserObjectCapability(desk)");
    CHECK(pSetUserObjectCapability(ev, 0x1, TRUE) == TRUE, "SetUserObjectCapability(ev)");
    CHECK(pSetUserObjectCapability((HANDLE)(INT_PTR)-2, 0x1, TRUE) == FALSE, "SetUserObjectCapability(-2) rejected");

    CHECK(pSetWindowMessageCapability(w1, WM_USER + 5, 1) == TRUE, "SetWindowMessageCapability");
    CHECK(pSetWindowMessageCapability(w1, WM_USER + 5, 0) == TRUE, "SetWindowMessageCapability clear");
    CHECK(pSetWindowMessageCapability(NULL, WM_USER + 5, 1) == FALSE, "SetWindowMessageCapability(NULL)");

    CHECK(pShellForegroundBoostProcess(GetCurrentProcess(), 1) == TRUE, "ShellForegroundBoostProcess(-1)");
    CHECK(pShellForegroundBoostProcess((HANDLE)(INT_PTR)-2, 1) == FALSE, "ShellForegroundBoostProcess(-2) rejected");
    HANDLE proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    if (proc_h) {
        CHECK(pShellForegroundBoostProcess(proc_h, 2) == TRUE, "ShellForegroundBoostProcess(real handle)");
        CloseHandle(proc_h);
    }

    HMONITOR mon = MonitorFromWindow(w1, MONITOR_DEFAULTTOPRIMARY);
    CHECK(pShellMigrateWindow(w1, mon, 0) == TRUE, "ShellMigrateWindow(w1, primary)");
    CHECK(pShellMigrateWindow(w1, (HMONITOR)(uintptr_t)0xBAD0, 0) == FALSE, "ShellMigrateWindow(bad mon)");

    CHECK(pShellRegisterHotKey(w1, 77, MOD_CONTROL | MOD_ALT, 'K', w2, 0) == TRUE, "ShellRegisterHotKey");
    CHECK(UnregisterHotKey(w1, 77) == TRUE, "UnregisterHotKey(77)");

    CHECK(pShellSetWindowPos(w1, NULL, 75, 85, 320, SWP_NOZORDER | SWP_NOACTIVATE) == TRUE, "ShellSetWindowPos");
    RECT r1;
    GetWindowRect(w1, &r1);
    CHECK(r1.left == 75 && r1.top == 85 && (r1.right - r1.left) == 320, "ShellSetWindowPos rect (%ld,%ld %ldx%ld)", r1.left, r1.top, r1.right - r1.left, r1.bottom - r1.top);

    CHECK(pRegisterNetworkCapabilities(0x5, NULL) == TRUE, "RegisterNetworkCapabilities");
    CHECK(pRegisterNetworkCapabilities(0x5, noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "RegisterNetworkCapabilities probe");

    /* ==== 2. Ghost / Frost / BSDR / WER / Clipboard Security ==== */
    BOOL allowed = TRUE;
    CHECK(pCheckProcessForClipboardAccess(GetCurrentProcessId(), &allowed) == TRUE && allowed == FALSE, "CheckProcessForClipboardAccess(self bg)");
    ShowWindow(w1, SW_SHOW);
    SetForegroundWindow(w1);
    if (GetForegroundWindow() == w1) {
        allowed = FALSE;
        CHECK(pCheckProcessForClipboardAccess(GetCurrentProcessId(), &allowed) == TRUE && allowed == TRUE, "CheckProcessForClipboardAccess(self fg)");
    }
    ShowWindow(w1, SW_HIDE);
    CHECK(pCheckProcessForClipboardAccess(0, &allowed) == FALSE && allowed == FALSE, "CheckProcessForClipboardAccess(0)");
    CHECK(pCheckProcessForClipboardAccess(GetCurrentProcessId(), (BOOL *)noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "CheckProcessForClipboardAccess probe");

    SetLastError(0x1357);
    HANDLE ctok = NULL;
    CHECK(pGetClipboardAccessToken(&ctok, TOKEN_QUERY) == STATUS_SUCCESS_ && ctok != NULL, "GetClipboardAccessToken");
    CHECK(GetLastError() == 0x1357, "GetClipboardAccessToken preserves LastError");
    if (ctok) CloseHandle(ctok);
    CHECK(pGetClipboardAccessToken((HANDLE *)noacc, TOKEN_QUERY) == STATUS_ACCESS_VIOLATION_, "GetClipboardAccessToken probe");

    if (OpenClipboard(w1)) {
        EmptyClipboard();
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg) {
            WCHAR *p = (WCHAR *)GlobalLock(hg);
            if (p) { wcscpy(p, L"Hello"); GlobalUnlock(hg); }
            SetClipboardData(CF_UNICODETEXT, hg);
        }
        CloseClipboard();
    }
    DWORD md_cb = 0;
    CHECK(pGetClipboardMetadata(CF_UNICODETEXT, NULL, &md_cb) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && md_cb == sizeof(CLIPBOARD_METADATA_T), "GetClipboardMetadata size query");
    CLIPBOARD_METADATA_T md;
    memset(&md, 0, sizeof(md));
    CHECK(pGetClipboardMetadata(CF_UNICODETEXT, &md, &md_cb) == TRUE, "GetClipboardMetadata");
    CHECK(md.cbSize == sizeof(CLIPBOARD_METADATA_T) && md.uFormat == CF_UNICODETEXT && md.dwFlags == 1, "GetClipboardMetadata fields");
    CHECK(pGetClipboardMetadata(CF_UNICODETEXT, noacc, &md_cb) == FALSE && GetLastError() == ERROR_NOACCESS, "GetClipboardMetadata probe");

    /* Ghost pairing + bijection + destruction pruning */
    CHECK(pGhostWindowFromHungWindow(w1) == NULL, "no ghost initially");
    CHECK(pRegisterGhostWindow(w1, w2) == TRUE, "RegisterGhostWindow(w1, w2)");
    CHECK(pGhostWindowFromHungWindow(w1) == w2, "GhostWindowFromHungWindow(w1) == w2");
    CHECK(pHungWindowFromGhostWindow(w2) == w1, "HungWindowFromGhostWindow(w2) == w1");
    CHECK(pRegisterGhostWindow(w1, w1) == FALSE, "RegisterGhostWindow(self) rejected");
#ifdef _WIN64
    CHECK(pGhostWindowFromHungWindow(forged_w1) == NULL, "GhostWindowFromHungWindow(forged high32)");
#endif
    CHECK(pRegisterGhostWindow(w1, w3) == TRUE, "reassign ghost w1 -> w3");
    CHECK(pHungWindowFromGhostWindow(w2) == NULL, "old ghost w2 cleared");
    CHECK(pGhostWindowFromHungWindow(w1) == w3, "new ghost w3");
    /* m4 regression: cross-role transition (w3 was ghost of w1, now becomes hung with ghost w2) */
    CHECK(pRegisterGhostWindow(w3, w2) == TRUE, "cross-role RegisterGhostWindow(w3, w2)");
    CHECK(pGhostWindowFromHungWindow(w1) == NULL, "m4: w1 ghost evicted when w3 became hung");
    CHECK(pHungWindowFromGhostWindow(w3) == NULL, "m4: w3 no longer a ghost");
    CHECK(pGhostWindowFromHungWindow(w3) == w2 && pHungWindowFromGhostWindow(w2) == w3, "m4: new pair (w3, w2)");
    CHECK(pRegisterGhostWindow(w1, w3) == TRUE, "restore ghost w1 -> w3");
    DestroyWindow(w3);
    CHECK(pGhostWindowFromHungWindow(w1) == NULL, "destroyed ghost auto-pruned");
    w3 = CreateWindowExW(0, L"U32W4TestClass", L"W3c", WS_OVERLAPPEDWINDOW,
                         120, 120, 200, 150, NULL, NULL, wc.hInstance, NULL);

    CHECK(pRegisterFrostWindow(w1, w2) == TRUE, "RegisterFrostWindow(w1, w2)");
    CHECK(pFrostCrashedWindow(w1, w2) == TRUE, "FrostCrashedWindow(w1, w2)");
    CHECK(pRegisterFrostWindow(w1, NULL) == TRUE, "RegisterFrostWindow unregister");

    CHECK(pQueryBSDRWindow() == NULL, "QueryBSDRWindow initially NULL");
    CHECK(pRegisterBSDRWindow(w2, 0xCAFE) == TRUE, "RegisterBSDRWindow(w2)");
    CHECK(pQueryBSDRWindow() == w2, "QueryBSDRWindow == w2");
    CHECK(pRegisterBSDRWindow(NULL, 0) == TRUE && pQueryBSDRWindow() == NULL, "RegisterBSDRWindow clear");

    CHECK(pRegisterErrorReportingDialog(w1, 1) == TRUE, "RegisterErrorReportingDialog(w1)");
    CHECK(pRegisterErrorReportingDialog(NULL, 1) == FALSE, "RegisterErrorReportingDialog(NULL)");

    /* ==== 3. Message Queue, Hooks, CSR, Client/Server Bootstrap & Callbacks ==== */
    CHECK(pClientThreadConnect() == TRUE, "ClientThreadConnect");
    CHECK(pClientThreadSetup() == TRUE, "ClientThreadSetup");
    CHECK(pCtxInitUser32() == TRUE, "CtxInitUser32");

    SetLastError(0x2468);
    CONSOLE_FOREGROUND_T cf = { GetCurrentProcess(), TRUE };
    CHECK(pConsoleControl(5, &cf, sizeof(cf)) == STATUS_SUCCESS_, "ConsoleControl(SetForeground)");
    CONSOLE_WINDOW_OWNER_T cwo = { w1, GetCurrentProcessId(), GetCurrentThreadId() };
    CHECK(pConsoleControl(6, &cwo, sizeof(cwo)) == STATUS_SUCCESS_, "ConsoleControl(SetWindowOwner)");
    CONSOLE_END_TASK_T cet = { (HANDLE)(uintptr_t)GetCurrentProcessId(), w1, 0, 0 };
    CHECK(pConsoleControl(7, &cet, sizeof(cet)) == STATUS_SUCCESS_, "ConsoleControl(EndTask)");
    CHECK(pConsoleControl(5, &cf, 2) == STATUS_INFO_LENGTH_MISMATCH_, "ConsoleControl short len");
    CHECK(pConsoleControl(99, &cf, sizeof(cf)) == STATUS_INVALID_INFO_CLASS_, "ConsoleControl bad cmd");
    CHECK(pConsoleControl(5, noacc, sizeof(cf)) == STATUS_ACCESS_VIOLATION_, "ConsoleControl probe");
    CHECK(GetLastError() == 0x2468, "ConsoleControl preserves LastError");

    CHECK(pCreateSystemThreads(0, NULL, 0, 0) == TRUE, "CreateSystemThreads(0)");
    CHECK(pCreateSystemThreads(0, noacc, 0, 0) == FALSE && GetLastError() == ERROR_NOACCESS, "CreateSystemThreads probe");
    CHECK(pCreateSystemThreads(0, NULL, 1, 0) == FALSE && GetLastError() == ERROR_ACCESS_DENIED, "CreateSystemThreads(1) denied");

    DWORD recips = BSM_APPLICATIONS;
    g_bcast_hits = 0;
    CHECK(pCsrBroadcastSystemMessageExW(BSF_NOHANG, &recips, WM_TEST_BCAST, 1, 2, NULL) > 0, "CsrBroadcastSystemMessageExW");
    CHECK(g_bcast_hits >= 1, "CsrBroadcastSystemMessageExW delivered (%d)", g_bcast_hits);
    CHECK(pCsrBroadcastSystemMessageExW(0, (DWORD *)noacc, WM_TEST_BCAST, 0, 0, NULL) == -1 && GetLastError() == ERROR_NOACCESS, "CsrBroadcast probe");

    CHECK(pIsThreadMessageQueueAttached(GetCurrentThreadId()) == TRUE, "IsThreadMessageQueueAttached(self)");
    CHECK(pIsThreadMessageQueueAttached(0x7FFFFF00u) == FALSE && GetLastError() == ERROR_INVALID_THREAD_ID, "IsThreadMessageQueueAttached(bad tid)");

    MSG qmsg;
    CHECK(pQuerySendMessage(&qmsg) == FALSE, "QuerySendMessage idle == FALSE");
    CHECK(pQuerySendMessage((MSG *)noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "QuerySendMessage probe");
    CHECK(pGetSendMessageReceiver(GetCurrentThreadId()) == NULL, "GetSendMessageReceiver idle == NULL");
    CHECK(pGetSendMessageReceiver(0x7FFFFF00u) == NULL && GetLastError() == ERROR_INVALID_THREAD_ID, "GetSendMessageReceiver(bad tid)");

    /* M1 regression: GetSendMessageReceiver must NOT attach a tt_msgq to a non-GUI worker thread */
    struct nongui_args nga;
    nga.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    nga.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    nga.tid = 0;
    HANDLE ng_th = CreateThread(NULL, 0, nongui_worker, &nga, 0, NULL);
    CHECK(ng_th != NULL, "CreateThread nongui_worker");
    if (ng_th) {
        WaitForSingleObject(nga.ready_ev, 5000);
        CHECK(pIsThreadMessageQueueAttached(nga.tid) == FALSE, "M1: non-GUI thread starts unattached");
        CHECK(pGetSendMessageReceiver(nga.tid) == NULL, "M1: GetSendMessageReceiver(non-GUI) == NULL");
        CHECK(pIsThreadMessageQueueAttached(nga.tid) == FALSE, "M1: non-GUI thread stays unattached after GetSendMessageReceiver");
        SetEvent(nga.stop_ev);
        WaitForSingleObject(ng_th, 5000);
        CloseHandle(ng_th);
    }
    CloseHandle(nga.ready_ev);
    CloseHandle(nga.stop_ev);

    /* Real cross-thread SendMessage test for QuerySendMessage + GetSendMessageReceiver */
    g_sender_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_receiver_allow_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct xsend_args xa = { w1, 0 };
    HANDLE th = CreateThread(NULL, 0, xsend_thread, &xa, 0, NULL);
    CHECK(th != NULL, "CreateThread xsend");
    if (th) {
        WaitForSingleObject(g_sender_ready_ev, 5000);
        /* Wait briefly until the cross-thread SendMessage is queued on our thread, then inspect GetSendMessageReceiver! */
        HWND queued_recv = NULL;
        for (int i = 0; i < 100 && !queued_recv; i++) {
            queued_recv = pGetSendMessageReceiver(g_sender_tid);
            if (!queued_recv) Sleep(5);
        }
        CHECK(queued_recv == w1, "GetSendMessageReceiver saw queued w1 (%p vs %p)", queued_recv, w1);
        /* Pump sent messages via PeekMessage */
        MSG pm;
        PeekMessageW(&pm, NULL, 0, 0, PM_NOREMOVE);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(xa.res == 0x1234, "xsend result == 0x1234");
        CHECK(g_qsm_ok == TRUE && g_qsm_msg.hwnd == w1 && g_qsm_msg.message == WM_TEST_XTHREAD &&
              g_qsm_msg.wParam == 0x1122 && g_qsm_msg.lParam == 0x3344,
              "QuerySendMessage inside cross-thread SendMessage (ok=%d msg=%#x)", g_qsm_ok, g_qsm_msg.message);
    }
    CloseHandle(g_sender_ready_ev);
    CloseHandle(g_receiver_allow_ev);

    /* MessagePumpHook */
    CHECK(pUnregisterMessagePumpHook() == FALSE, "UnregisterMessagePumpHook when none");
    CHECK(pRegisterMessagePumpHook(noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "RegisterMessagePumpHook probe");
    CHECK(pRegisterMessagePumpHook((void *)dummy_mph_proc) == TRUE, "RegisterMessagePumpHook #1");
    CHECK(pRegisterMessagePumpHook((void *)dummy_mph_proc) == TRUE, "RegisterMessagePumpHook #2 refcount");
    CHECK(pRegisterMessagePumpHook((void *)dummy_mph_proc2) == FALSE && GetLastError() == ERROR_ALREADY_EXISTS, "RegisterMessagePumpHook conflict");
    CHECK(pUnregisterMessagePumpHook() == TRUE, "UnregisterMessagePumpHook #1");
    CHECK(pUnregisterMessagePumpHook() == TRUE, "UnregisterMessagePumpHook #2");
    CHECK(pUnregisterMessagePumpHook() == FALSE, "UnregisterMessagePumpHook #3 underflow");

    void *fn_tbl[2] = { (void *)dummy_mph_proc, NULL };
    CHECK(pServerSetFunctionPointers(fn_tbl) == TRUE, "ServerSetFunctionPointers");
    CHECK(pServerSetFunctionPointers(noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "ServerSetFunctionPointers probe");
    void *bad_tbl[1] = { noacc };
    CHECK(pServerSetFunctionPointers(bad_tbl) == FALSE && GetLastError() == ERROR_NOACCESS, "ServerSetFunctionPointers bad entry probe");

    MSG km;
    memset(&km, 0, sizeof(km));
    km.hwnd = w1;
    km.message = WM_KEYDOWN;
    km.wParam = 'A';
    km.lParam = (0x1Eu << 16) | 1u;
    CHECK(pTranslateMessageEx(&km, 0) == TRUE, "TranslateMessageEx(WM_KEYDOWN)");
    CHECK(pTranslateMessageEx((const MSG *)noacc, 0) == FALSE && GetLastError() == ERROR_NOACCESS, "TranslateMessageEx probe");
    MSG gm;
    BOOL got_char = FALSE;
    while (PeekMessageW(&gm, w1, WM_CHAR, WM_CHAR, PM_REMOVE)) {
        if (gm.wParam == 'a' || gm.wParam == 'A') got_char = TRUE;
    }
    CHECK(got_char == TRUE, "TranslateMessageEx posted WM_CHAR");

    LRESULT cb_r = pWNDPROC_CALLBACK(w1, WM_TEST_CB, 0x1111, 0x2222);
    CHECK(cb_r == (LRESULT)(0x1111 ^ 0x2222 ^ 0x5A5A), "WNDPROC_CALLBACK (%Id)", (intptr_t)cb_r);

    /* ==== 4. Legacy Menus, Drawing, DDE, Sound & Display Modes ==== */
    SECURITY_QUALITY_OF_SERVICE sq_new, sq_prev, sq_got;
    memset(&sq_new, 0, sizeof(sq_new));
    sq_new.Length = sizeof(sq_new);
    sq_new.ImpersonationLevel = SecurityDelegation;
    sq_new.ContextTrackingMode = SECURITY_STATIC_TRACKING;
    sq_new.EffectiveOnly = FALSE;
    CHECK(DdeSetQualityOfService(w1, &sq_new, &sq_prev) == TRUE, "DdeSetQualityOfService");
    memset(&sq_got, 0, sizeof(sq_got));
    CHECK(pDdeGetQualityOfService(w1, w2, &sq_got) == TRUE, "DdeGetQualityOfService");
    CHECK(sq_got.ImpersonationLevel == SecurityDelegation &&
          sq_got.ContextTrackingMode == SECURITY_STATIC_TRACKING &&
          sq_got.EffectiveOnly == FALSE, "DdeGetQualityOfService round-trip");
    CHECK(pDdeGetQualityOfService(w1, w2, (PSECURITY_QUALITY_OF_SERVICE)noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "DdeGetQualityOfService probe");

    CHECK(pDoSoundDisconnect() == STATUS_SUCCESS_, "DoSoundDisconnect");
    CHECK(pPlaySoundEvent(1, w1, 0) == TRUE, "PlaySoundEvent while disconnected");
    CHECK(pDoSoundConnect() == STATUS_SUCCESS_, "DoSoundConnect");
    CHECK(pPlaySoundEvent(4, w1, 0) == TRUE, "PlaySoundEvent while connected");
    CHECK(pPlaySoundEvent(1, (HWND)(uintptr_t)0xDEADBEEF, 0) == FALSE, "PlaySoundEvent bad hwnd");

    /* DrawFrame onto a real 32x32 DIB section */
    HDC mdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HBITMAP bmp = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old_bmp = SelectObject(mdc, bmp);
    CHECK(mdc && bmp && bits, "DIB section for DrawFrame");
    memset(bits, 0, 32 * 32 * 4);
    RECT frc = { 4, 4, 28, 28 };
    CHECK(pDrawFrame(mdc, &frc, 2, 0x0002 /* DF_PATINVERT */) == TRUE, "DrawFrame(DF_PATINVERT)");
    /* Top-left corner (4,4) should be inverted to non-zero, interior (16,16) stays 0 */
    CHECK((bits[4 * 32 + 4] & 0x00FFFFFFu) == 0x00FFFFFFu, "DrawFrame corner inverted (%08x)", bits[4 * 32 + 4]);
    CHECK((bits[16 * 32 + 16] & 0x00FFFFFFu) == 0u, "DrawFrame interior untouched (%08x)", bits[16 * 32 + 16]);
    CHECK(pDrawFrame(mdc, (RECT *)noacc, 2, 0) == FALSE && GetLastError() == ERROR_NOACCESS, "DrawFrame probe");
    CHECK(pDrawFrame(NULL, &frc, 2, 0) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "DrawFrame NULL dc");

    CHECK(pEnterReaderModeHelper(w1) == TRUE, "EnterReaderModeHelper(w1)");
    CHECK(pEnterReaderModeHelper(NULL) == FALSE, "EnterReaderModeHelper(NULL)");

    DEVMODEW dmw;
    memset(&dmw, 0, sizeof(dmw));
    dmw.dmSize = sizeof(dmw);
    CHECK(pEnumDisplayDeviceModesW(NULL, ENUM_CURRENT_SETTINGS, &dmw) == TRUE && dmw.dmPelsWidth > 0 && dmw.dmPelsHeight > 0, "EnumDisplayDeviceModesW");
    CHECK(pEnumDisplayDeviceModesW(NULL, 0, (DEVMODEW *)noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesW probe");

    DEVMODEA dma;
    memset(&dma, 0, sizeof(dma));
    dma.dmSize = sizeof(dma);
    CHECK(pEnumDisplayDeviceModesA(NULL, ENUM_CURRENT_SETTINGS, &dma) == TRUE && dma.dmPelsWidth > 0, "EnumDisplayDeviceModesA");
    CHECK(pEnumDisplayDeviceModesA(NULL, 0, (DEVMODEA *)noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesA probe");

    HMENU hbar = CreateMenu();
    HMENU hsub0 = CreatePopupMenu();
    HMENU hsub1 = CreatePopupMenu();
    HMENU hsub_other = CreatePopupMenu();
    AppendMenuW(hbar, MF_POPUP, (UINT_PTR)hsub0, L"&File");
    AppendMenuW(hbar, MF_POPUP, (UINT_PTR)hsub1, L"&Edit");
    CHECK(pGetMenuIndex(hbar, hsub0) == 0, "GetMenuIndex(sub0) == 0");
    CHECK(pGetMenuIndex(hbar, hsub1) == 1, "GetMenuIndex(sub1) == 1");
    CHECK(pGetMenuIndex(hbar, hsub_other) == 0xFFFFFFFFu, "GetMenuIndex(unattached) == -1");
    CHECK(SetMenu(w1, hbar) == TRUE, "SetMenu(w1, hbar)");
    CHECK(pPaintMenuBar(w1, mdc, 0, 32, 0, TRUE) == TRUE, "PaintMenuBar");
    CHECK(pPaintMenuBar(NULL, mdc, 0, 32, 0, TRUE) == FALSE, "PaintMenuBar(NULL)");
    DestroyMenu(hsub_other);

    /* MB_GetString */
    LPCWSTR s_ok = pMB_GetString(0);
    LPCWSTR s_cancel = pMB_GetString(1);
    LPCWSTR s_cont = pMB_GetString(10);
    CHECK(s_ok && wcscmp(s_ok, L"OK") == 0, "MB_GetString(0) == OK");
    CHECK(s_cancel && wcscmp(s_cancel, L"Cancel") == 0, "MB_GetString(1) == Cancel");
    CHECK(s_cont && wcscmp(s_cont, L"&Continue") == 0, "MB_GetString(10) == &Continue");
    CHECK(pMB_GetString(11) == NULL, "MB_GetString(11) == NULL");
    /* Verify returned string is accepted by guest-probing Win32 APIs (guest VA on i386 too) */
    CHECK(SetWindowTextW(w1, s_ok) == TRUE, "SetWindowTextW(MB_GetString(0))");

    CHECK(pMenuWindowProcW(w1, w2, WM_NCCREATE, 0, 0) == TRUE, "MenuWindowProcW(WM_NCCREATE)");
    CHECK(pMenuWindowProcW(w1, w2, WM_ERASEBKGND, 0, 0) == 1, "MenuWindowProcW(WM_ERASEBKGND)");
    CHECK(pMenuWindowProcA(w1, w2, WM_MOUSEACTIVATE, 0, 0) == MA_NOACTIVATE, "MenuWindowProcA(WM_MOUSEACTIVATE)");

    CHECK(pResetDisplay() == TRUE, "ResetDisplay");

    /* ==== 5. OneCore Transform, ICS, SET, SoftModalMessageBox & Diagnostics ==== */
    CHECK(pIsOneCoreTransformMode() == FALSE, "IsOneCoreTransformMode initially FALSE");
    CHECK(pCheckBannedOneCoreTransformApi(1) == FALSE, "CheckBannedOneCoreTransformApi while off");
    CHECK(pEnableOneCoreTransformMode() == TRUE, "EnableOneCoreTransformMode");
    CHECK(pIsOneCoreTransformMode() == TRUE, "IsOneCoreTransformMode now TRUE");
    CHECK(pCheckBannedOneCoreTransformApi(1) == TRUE, "CheckBannedOneCoreTransformApi(1) while on");
    CHECK(pCheckBannedOneCoreTransformApi(0) == FALSE, "CheckBannedOneCoreTransformApi(0)");

    CHECK(pIsSETEnabled() == FALSE, "IsSETEnabled == FALSE on Win10 22H2");

    CHECK(pPrivateRegisterICSProc(noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "PrivateRegisterICSProc probe");
    CHECK(pPrivateRegisterICSProc((void *)dummy_ics_proc) == TRUE, "PrivateRegisterICSProc #1");
    CHECK(pPrivateRegisterICSProc((void *)dummy_ics_proc) == TRUE, "PrivateRegisterICSProc same");
    CHECK(pPrivateRegisterICSProc((void *)dummy_ics_proc2) == FALSE && GetLastError() == ERROR_ALREADY_EXISTS, "PrivateRegisterICSProc conflict");

    /* SoftModalMessageBox (standard + custom buttons + probes) */
    MSGBOXDATA_T mbd;
    memset(&mbd, 0, sizeof(mbd));
    mbd.mbp.cbSize = sizeof(MSGBOXPARAMSW);
    mbd.mbp.hwndOwner = w1;
    mbd.mbp.lpszText = L"Test SoftModal";
    mbd.mbp.lpszCaption = L"Caption";
    mbd.mbp.dwStyle = MB_YESNO;
    CHECK(pSoftModalMessageBox(&mbd) == IDYES, "SoftModalMessageBox(MB_YESNO)");

    int custom_ids[2] = { 101, 202 };
    LPCWSTR custom_txts[2] = { L"First", L"Second" };
    mbd.pidButton = custom_ids;
    mbd.ppszButtonText = custom_txts;
    mbd.cButtons = 2;
    mbd.DefButton = 1;
    CHECK(pSoftModalMessageBox(&mbd) == 202, "SoftModalMessageBox custom DefButton=1 -> 202");
    CHECK(pSoftModalMessageBox(noacc) == 0 && GetLastError() == ERROR_NOACCESS, "SoftModalMessageBox probe");

    /* C1 regression: bare MSGBOXPARAMSW abutting PAGE_NOACCESS must be rejected with ERROR_NOACCESS */
    BYTE *twopage = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(twopage != NULL, "VirtualAlloc 2 pages for C1");
    if (twopage) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(twopage + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");
        MSGBOXPARAMSW *bare = (MSGBOXPARAMSW *)(twopage + 4096 - sizeof(MSGBOXPARAMSW));
        memset(bare, 0, sizeof(*bare));
        bare->cbSize = sizeof(MSGBOXPARAMSW);
        bare->lpszText = L"Short";
        bare->lpszCaption = L"Cap";
        bare->dwStyle = MB_OK;
        CHECK(pSoftModalMessageBox(bare) == 0 && GetLastError() == ERROR_NOACCESS, "C1: short MSGBOXPARAMSW rejected");
        VirtualFree(twopage, 0, MEM_RELEASE);
    }

    /* M2 regression: unprobed callback and MB_USERICON string pointers rejected */
    MSGBOXDATA_T mbd_bad = mbd;
    mbd_bad.cButtons = 0;
    mbd_bad.mbp.lpfnMsgBoxCallback = (MSGBOXCALLBACK)noacc;
    CHECK(pSoftModalMessageBox(&mbd_bad) == 0 && GetLastError() == ERROR_NOACCESS, "M2: bad callback rejected");
    mbd_bad = mbd;
    mbd_bad.cButtons = 0;
    mbd_bad.mbp.dwStyle = MB_OK | MB_USERICON;
    mbd_bad.mbp.lpszIcon = (LPCWSTR)noacc;
    CHECK(pSoftModalMessageBox(&mbd_bad) == 0 && GetLastError() == ERROR_NOACCESS, "M2: bad MB_USERICON string rejected");

    pVRipOutput();
    pVTagOutput();

    /* Cleanup */
    SelectObject(mdc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mdc);
    CloseHandle(ev);
    DestroyWindow(w1);
    DestroyWindow(w2);
    DestroyWindow(w3);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "USER32_SHELL_LEGACY_564 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("USER32_SHELL_LEGACY_564 OK\n");
    return 0;
}
