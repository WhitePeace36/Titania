/* Regression test for Bug Hunt 48 P1 H48-AV-08/09 (locked STL OOM guards across 13 subsystems),
 * H48-PRF-08 (user32_window visible_children SBO + sub_windows direct Z-order walk), and
 * H48-PRF-09 (ws2_32_ext merged WSAEventSelect poll + cached IsWindow in WSAAsyncSelect). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H48-PRF-08: user32_window SBO (>32 children) & Z-order sibling clipping ---- */
static void test_user32_visible_children(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H48Prf08Cls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H48Prf08Cls", L"Parent",
                                  WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                                  10, 10, 400, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "parent created");
    if (!parent) return;

    /* Create 40 visible children (>32 SBO inline buffer) so both inline & overflow paths run */
    HWND kids[40];
    for (int i = 0; i < 40; i++) {
        int x = (i % 8) * 40;
        int y = (i / 8) * 40;
        kids[i] = CreateWindowExW(0, L"H48Prf08Cls", L"Kid",
                                  WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                  x, y, 36, 36, parent, NULL, wc.hInstance, NULL);
        CHECK(kids[i] != NULL, "child created");
    }

    /* Overlapping sibling pair to verify Z-order clipping (top clips bottom, bottom does NOT clip top) */
    HWND bottom = CreateWindowExW(0, L"H48Prf08Cls", L"Bottom",
                                  WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                  0, 260, 100, 100, parent, NULL, wc.hInstance, NULL);
    HWND top = CreateWindowExW(0, L"H48Prf08Cls", L"Top",
                               WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                               0, 260, 100, 100, parent, NULL, wc.hInstance, NULL);
    CHECK(bottom != NULL && top != NULL, "overlapping siblings created");
    SetWindowPos(top, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetWindowPos(bottom, top, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

    /* GetDC on top must NOT be clipped by bottom (below it in Z-order) */
    HDC dc_top = GetDC(top);
    CHECK(dc_top != NULL, "GetDC(top)");
    if (dc_top) {
        RECT box = {0, 0, 0, 0};
        int rtype = GetClipBox(dc_top, &box);
        CHECK(rtype != NULLREGION && rtype != ERROR, "top clip box non-empty");
        CHECK((box.right - box.left) >= 100 && (box.bottom - box.top) >= 100, "top unclipped by bottom");
        ReleaseDC(top, dc_top);
    }

    /* GetDC on bottom MUST be clipped completely by top (above it in Z-order) */
    HDC dc_bot = GetDC(bottom);
    CHECK(dc_bot != NULL, "GetDC(bottom)");
    if (dc_bot) {
        RECT box = {0, 0, 0, 0};
        int rtype = GetClipBox(dc_bot, &box);
        CHECK(rtype == NULLREGION || (box.right <= box.left) || (box.bottom <= box.top),
              "bottom completely clipped by covering top sibling");
        ReleaseDC(bottom, dc_bot);
    }

    /* Exercise redraw_rgn (RDW_INTERNALPAINT), clip_update_locked (MoveWindow), ShowWindow(SW_MINIMIZE) */
    CHECK(RedrawWindow(parent, NULL, NULL, RDW_INTERNALPAINT | RDW_ALLCHILDREN), "RedrawWindow internalpaint");
    CHECK(MoveWindow(parent, 20, 20, 420, 420, TRUE), "MoveWindow parent with >32 children");
    CHECK(MoveWindow(kids[0], 5, 5, 36, 36, TRUE), "MoveWindow child");
    ShowWindow(parent, SW_MINIMIZE);
    ShowWindow(parent, SW_RESTORE);

    DestroyWindow(parent);
    UnregisterClassW(L"H48Prf08Cls", wc.hInstance);
}

/* ---- 2. H48-PRF-09: merged WSAEventSelect(FD_READ|FD_WRITE) poll + cached IsWindow ---- */
typedef int (WSAAPI *pWSAStartup_t)(WORD, LPWSADATA);
typedef int (WSAAPI *pWSACleanup_t)(void);
typedef SOCKET (WSAAPI *psocket_t)(int, int, int);
typedef int (WSAAPI *pclosesocket_t)(SOCKET);
typedef int (WSAAPI *pbind_t)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *plisten_t)(SOCKET, int);
typedef int (WSAAPI *pgetsockname_t)(SOCKET, struct sockaddr *, int *);
typedef SOCKET (WSAAPI *paccept_t)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *pconnect_t)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *psend_t)(SOCKET, const char *, int, int);
typedef int (WSAAPI *precv_t)(SOCKET, char *, int, int);
typedef int (WSAAPI *pshutdown_t)(SOCKET, int);
typedef int (WSAAPI *pWSAEventSelect_t)(SOCKET, WSAEVENT, long);
typedef int (WSAAPI *pWSAEnumNetworkEvents_t)(SOCKET, WSAEVENT, LPWSANETWORKEVENTS);
typedef int (WSAAPI *pWSAAsyncSelect_t)(SOCKET, HWND, u_int, long);
typedef int (WSAAPI *pWSAGetLastError_t)(void);
typedef WSAEVENT (WSAAPI *pWSACreateEvent_t)(void);
typedef BOOL (WSAAPI *pWSACloseEvent_t)(WSAEVENT);

static void test_ws2_merged_poll_and_async(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "load ws2_32");
    if (!ws) return;

    pWSAStartup_t fnWSAStartup = (pWSAStartup_t)GetProcAddress(ws, "WSAStartup");
    pWSACleanup_t fnWSACleanup = (pWSACleanup_t)GetProcAddress(ws, "WSACleanup");
    psocket_t fnsocket = (psocket_t)GetProcAddress(ws, "socket");
    pclosesocket_t fnclosesocket = (pclosesocket_t)GetProcAddress(ws, "closesocket");
    pbind_t fnbind = (pbind_t)GetProcAddress(ws, "bind");
    plisten_t fnlisten = (plisten_t)GetProcAddress(ws, "listen");
    pgetsockname_t fngetsockname = (pgetsockname_t)GetProcAddress(ws, "getsockname");
    paccept_t fnaccept = (paccept_t)GetProcAddress(ws, "accept");
    pconnect_t fnconnect = (pconnect_t)GetProcAddress(ws, "connect");
    psend_t fnsend = (psend_t)GetProcAddress(ws, "send");
    pshutdown_t fnshutdown = (pshutdown_t)GetProcAddress(ws, "shutdown");
    pWSAEventSelect_t fnWSAEventSelect = (pWSAEventSelect_t)GetProcAddress(ws, "WSAEventSelect");
    pWSAEnumNetworkEvents_t fnWSAEnumNetworkEvents = (pWSAEnumNetworkEvents_t)GetProcAddress(ws, "WSAEnumNetworkEvents");
    pWSAAsyncSelect_t fnWSAAsyncSelect = (pWSAAsyncSelect_t)GetProcAddress(ws, "WSAAsyncSelect");
    pWSAGetLastError_t fnWSAGetLastError = (pWSAGetLastError_t)GetProcAddress(ws, "WSAGetLastError");
    pWSACreateEvent_t fnWSACreateEvent = (pWSACreateEvent_t)GetProcAddress(ws, "WSACreateEvent");
    pWSACloseEvent_t fnWSACloseEvent = (pWSACloseEvent_t)GetProcAddress(ws, "WSACloseEvent");

    WSADATA wd;
    CHECK(fnWSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET srv = fnsocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(fnbind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    CHECK(fnlisten(srv, 4) == 0, "listen");
    int alen = sizeof(sa);
    CHECK(fngetsockname(srv, (struct sockaddr *)&sa, &alen) == 0, "getsockname");

    /* Case A: writable-only socket -> FD_WRITE fires, FD_READ does NOT */
    SOCKET cli1 = fnsocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(fnconnect(cli1, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect cli1");
    SOCKET acc1 = fnaccept(srv, NULL, NULL);
    CHECK(acc1 != INVALID_SOCKET, "accept acc1");

    WSAEVENT ev1 = fnWSACreateEvent();
    CHECK(fnWSAEventSelect(cli1, ev1, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAEventSelect writable-only");
    CHECK(WaitForSingleObject(ev1, 500) == WAIT_OBJECT_0, "ev1 signaled for FD_WRITE");
    WSANETWORKEVENTS ne;
    memset(&ne, 0, sizeof(ne));
    CHECK(fnWSAEnumNetworkEvents(cli1, ev1, &ne) == 0, "WSAEnumNetworkEvents cli1");
    CHECK((ne.lNetworkEvents & FD_WRITE) != 0 && ne.iErrorCode[FD_WRITE_BIT] == 0, "FD_WRITE set with err 0");
    CHECK((ne.lNetworkEvents & FD_READ) == 0, "FD_READ not set when no data");

    /* Case B: BOTH readable AND writable BEFORE WSAEventSelect -> single merged poll reports BOTH */
    SOCKET cli2 = fnsocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(fnconnect(cli2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect cli2");
    SOCKET acc2 = fnaccept(srv, NULL, NULL);
    CHECK(acc2 != INVALID_SOCKET, "accept acc2");
    CHECK(fnsend(acc2, "hello", 5, 0) == 5, "peer send before WSAEventSelect");
    Sleep(20);

    WSAEVENT ev2 = fnWSACreateEvent();
    CHECK(fnWSAEventSelect(cli2, ev2, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAEventSelect rd+wr");
    CHECK(WaitForSingleObject(ev2, 500) == WAIT_OBJECT_0, "ev2 signaled");
    memset(&ne, 0, sizeof(ne));
    CHECK(fnWSAEnumNetworkEvents(cli2, ev2, &ne) == 0, "WSAEnumNetworkEvents cli2");
    CHECK((ne.lNetworkEvents & FD_READ) != 0 && ne.iErrorCode[FD_READ_BIT] == 0, "FD_READ set from merged poll");
    CHECK((ne.lNetworkEvents & FD_WRITE) != 0 && ne.iErrorCode[FD_WRITE_BIT] == 0, "FD_WRITE set from merged poll");

    /* Case C: data + peer EOF before WSAEventSelect -> FD_READ | FD_CLOSE | FD_WRITE */
    SOCKET cli3 = fnsocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(fnconnect(cli3, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect cli3");
    SOCKET acc3 = fnaccept(srv, NULL, NULL);
    CHECK(acc3 != INVALID_SOCKET, "accept acc3");
    CHECK(fnsend(acc3, "bye", 3, 0) == 3, "peer send before shutdown");
    fnshutdown(acc3, SD_SEND);
    Sleep(20);

    WSAEVENT ev3 = fnWSACreateEvent();
    CHECK(fnWSAEventSelect(cli3, ev3, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAEventSelect rd+wr+eof");
    CHECK(WaitForSingleObject(ev3, 500) == WAIT_OBJECT_0, "ev3 signaled");
    memset(&ne, 0, sizeof(ne));
    CHECK(fnWSAEnumNetworkEvents(cli3, ev3, &ne) == 0, "WSAEnumNetworkEvents cli3");
    CHECK((ne.lNetworkEvents & (FD_READ | FD_CLOSE)) == (FD_READ | FD_CLOSE), "FD_READ|FD_CLOSE on data+EOF");

    /* Case D: WSAAsyncSelect cached IsWindow (valid HWND, invalid HWND, cancel) */
    HWND hw = CreateWindowExW(0, L"STATIC", L"ws", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "async hwnd created");
    CHECK(fnWSAAsyncSelect(cli1, (HWND)(uintptr_t)0x12345678u, WM_USER + 1, FD_READ) == SOCKET_ERROR,
          "WSAAsyncSelect rejects invalid HWND");
    CHECK(fnWSAGetLastError() == WSAEINVAL, "WSAAsyncSelect invalid HWND -> WSAEINVAL");
    for (int i = 0; i < 4; i++) {
        CHECK(fnWSAAsyncSelect(cli1, hw, WM_USER + 1, FD_READ | FD_WRITE) == 0, "WSAAsyncSelect valid HWND");
    }
    CHECK(fnWSAAsyncSelect(cli1, hw, 0, 0) == 0, "WSAAsyncSelect cancel");
    DestroyWindow(hw);

    fnWSACloseEvent(ev1); fnWSACloseEvent(ev2); fnWSACloseEvent(ev3);
    fnclosesocket(cli1); fnclosesocket(acc1);
    fnclosesocket(cli2); fnclosesocket(acc2);
    fnclosesocket(cli3); fnclosesocket(acc3);
    fnclosesocket(srv);
    fnWSACleanup();
}

/* ---- 3. H48-AV-08/09: locked STL containers across mpr, avrt, t2embed, propsheet, misc, ui_satellites, mapi32, profile, power_events ---- */
typedef struct {
    DWORD dwScope, dwType, dwDisplayType, dwUsage;
    LPWSTR lpLocalName, lpRemoteName, lpComment, lpProvider;
} NR_W;

static void test_mpr_avrt_t2_propsheet_misc_ui_mapi(void)
{
    /* mpr.dll */
    HMODULE mpr = LoadLibraryA("mpr.dll");
    CHECK(mpr != NULL, "load mpr");
    if (mpr) {
        typedef DWORD (WINAPI *pAdd2W)(NR_W *, LPCWSTR, LPCWSTR, DWORD);
        typedef DWORD (WINAPI *pCancel2W)(LPCWSTR, DWORD, BOOL);
        typedef DWORD (WINAPI *pOpenEnumW)(DWORD, DWORD, DWORD, NR_W *, HANDLE *);
        typedef DWORD (WINAPI *pEnumResW)(HANDLE, LPDWORD, LPVOID, LPDWORD);
        typedef DWORD (WINAPI *pCloseEnum)(HANDLE);
        typedef DWORD (WINAPI *pSetPwdW)(LPCWSTR, DWORD, DWORD);
        typedef DWORD (WINAPI *pGetPwdW)(LPCWSTR, DWORD, LPDWORD);
        typedef DWORD (WINAPI *pCachePw)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
        typedef DWORD (WINAPI *pNpsReg)(DWORD, void *);
        pAdd2W fnAdd = (pAdd2W)GetProcAddress(mpr, "WNetAddConnection2W");
        pCancel2W fnCancel = (pCancel2W)GetProcAddress(mpr, "WNetCancelConnection2W");
        pOpenEnumW fnOpen = (pOpenEnumW)GetProcAddress(mpr, "WNetOpenEnumW");
        pEnumResW fnEnum = (pEnumResW)GetProcAddress(mpr, "WNetEnumResourceW");
        pCloseEnum fnClose = (pCloseEnum)GetProcAddress(mpr, "WNetCloseEnum");
        pSetPwdW fnSetPwd = (pSetPwdW)GetProcAddress(mpr, "PwdSetPasswordStatusW");
        pGetPwdW fnGetPwd = (pGetPwdW)GetProcAddress(mpr, "PwdGetPasswordStatusW");
        pCachePw fnCache = (pCachePw)GetProcAddress(mpr, "WNetCachePassword");
        pNpsReg fnNps = (pNpsReg)GetProcAddress(mpr, "NPSNotifyRegisterA");

        NR_W nr;
        memset(&nr, 0, sizeof(nr));
        nr.dwType = 1 /* RESOURCETYPE_DISK */;
        nr.lpLocalName = L"Y:";
        nr.lpRemoteName = L"\\\\h48srv\\share";
        CHECK(fnAdd(&nr, NULL, NULL, 0) == 0, "WNetAddConnection2W");
        HANDLE he = NULL;
        CHECK(fnOpen(1 /* RESOURCE_CONNECTED */, 0, 0, NULL, &he) == 0 && he != NULL, "WNetOpenEnumW");
        BYTE buf[4096];
        DWORD cnt = 0xFFFFFFFFu, bsz = sizeof(buf);
        CHECK(fnEnum(he, &cnt, buf, &bsz) == 0 && cnt >= 1, "WNetEnumResourceW");
        CHECK(fnClose(he) == 0, "WNetCloseEnum");
        CHECK(fnCancel(L"Y:", 0, TRUE) == 0, "WNetCancelConnection2W");

        CHECK(fnSetPwd(L"TestProv", 1, 0x55) == 0, "PwdSetPasswordStatusW");
        DWORD st = 0;
        CHECK(fnGetPwd(L"TestProv", 1, &st) == 0 && st == 0x55, "PwdGetPasswordStatusW");
        CHECK(fnCache("res1", 4, "pw1", 3, 1, 0) == 0, "WNetCachePassword");
        CHECK(fnNps(1, (void *)(uintptr_t)0x1234) == 0, "NPSNotifyRegisterA");
    }

    /* avrt.dll */
    HMODULE avrt = LoadLibraryA("avrt.dll");
    CHECK(avrt != NULL, "load avrt");
    if (avrt) {
        typedef HANDLE (WINAPI *pSetChrW)(LPCWSTR, LPDWORD);
        typedef BOOL (WINAPI *pRevChr)(HANDLE);
        typedef BOOL (WINAPI *pCreateTOG)(PHANDLE, PLARGE_INTEGER, GUID *, PLARGE_INTEGER);
        typedef BOOL (WINAPI *pDelTOG)(HANDLE);
        pSetChrW fnSet = (pSetChrW)GetProcAddress(avrt, "AvSetMmThreadCharacteristicsW");
        pRevChr fnRev = (pRevChr)GetProcAddress(avrt, "AvRevertMmThreadCharacteristics");
        pCreateTOG fnCreateTOG = (pCreateTOG)GetProcAddress(avrt, "AvRtCreateThreadOrderingGroup");
        pDelTOG fnDelTOG = (pDelTOG)GetProcAddress(avrt, "AvRtDeleteThreadOrderingGroup");

        DWORD idx = 0;
        HANDLE h = fnSet(L"Audio", &idx);
        CHECK(h != NULL && idx >= 1, "AvSetMmThreadCharacteristicsW");
        if (h) CHECK(fnRev(h), "AvRevertMmThreadCharacteristics");

        HANDLE ctx = NULL;
        LARGE_INTEGER per, tmo;
        per.QuadPart = 100000; /* 10ms */
        tmo.QuadPart = 500000;
        GUID gid;
        memset(&gid, 0, sizeof(gid));
        CHECK(fnCreateTOG(&ctx, &per, &gid, &tmo) && ctx != NULL, "AvRtCreateThreadOrderingGroup");
        if (ctx) CHECK(fnDelTOG(ctx), "AvRtDeleteThreadOrderingGroup");
    }

    /* t2embed.dll */
    HMODULE t2 = LoadLibraryA("t2embed.dll");
    CHECK(t2 != NULL, "load t2embed");
    if (t2) {
        typedef LONG (WINAPI *pEn)(LPCSTR, BOOL);
        typedef LONG (WINAPI *pIs)(LPCSTR, BOOL *);
        pEn fnEn = (pEn)GetProcAddress(t2, "TTEnableEmbeddingForFacename");
        pIs fnIs = (pIs)GetProcAddress(t2, "TTIsEmbeddingEnabledForFacename");
        BOOL en = TRUE;
        CHECK(fnEn("H48TestFace", FALSE) == 0, "TTEnableEmbeddingForFacename disable");
        CHECK(fnIs("H48TestFace", &en) == 0 && en == FALSE, "TTIsEmbeddingEnabledForFacename == FALSE");
        CHECK(fnEn("H48TestFace", TRUE) == 0, "TTEnableEmbeddingForFacename re-enable");
        CHECK(fnIs("H48TestFace", &en) == 0 && en == TRUE, "TTIsEmbeddingEnabledForFacename == TRUE");
    }

    /* comctl32.dll (propsheet.cpp) */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32");
    if (cc) {
        typedef HANDLE (WINAPI *pCreatePspW)(const void *);
        typedef BOOL (WINAPI *pDestroyPsp)(HANDLE);
        pCreatePspW fnCreate = (pCreatePspW)GetProcAddress(cc, "CreatePropertySheetPageW");
        pDestroyPsp fnDestroy = (pDestroyPsp)GetProcAddress(cc, "DestroyPropertySheetPage");
        BYTE psp[128];
        memset(psp, 0, sizeof(psp));
        *(DWORD *)psp = 72; /* >= PROPSHEETPAGEW_V1_SIZE */
        HANDLE pg = fnCreate(psp);
        CHECK(pg != NULL, "CreatePropertySheetPageW");
        if (pg) CHECK(fnDestroy(pg), "DestroyPropertySheetPage");
    }

    /* dwmapi.dll (misc.cpp: dwm_attr_map + dwm_attr_gc at 64+ windows) */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "load dwmapi");
    if (dwm) {
        typedef HRESULT (WINAPI *pSetAttr)(HWND, DWORD, const void *, DWORD);
        typedef HRESULT (WINAPI *pGetAttr)(HWND, DWORD, void *, DWORD);
        pSetAttr fnSet = (pSetAttr)GetProcAddress(dwm, "DwmSetWindowAttribute");
        pGetAttr fnGet = (pGetAttr)GetProcAddress(dwm, "DwmGetWindowAttribute");
        for (int i = 0; i < 68; i++) {
            HWND w = CreateWindowExW(0, L"STATIC", L"d", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            DWORD v = 1, got = 0;
            CHECK(fnSet(w, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &v, sizeof(v)) == S_OK, "DwmSetWindowAttribute");
            CHECK(fnGet(w, 20, &got, sizeof(got)) == S_OK && got == 1, "DwmGetWindowAttribute");
            DestroyWindow(w);
        }
    }

    /* dciman32.dll & magnification.dll (ui_satellites.cpp) */
    HMODULE dci = LoadLibraryA("dciman32.dll");
    if (dci) {
        typedef HDC (WINAPI *pOpen)(void);
        typedef void (WINAPI *pClose)(HDC);
        typedef HANDLE (WINAPI *pWWOpen)(HWND);
        typedef void (WINAPI *pWWClose)(HANDLE);
        pOpen fnOpen = (pOpen)GetProcAddress(dci, "DCIOpenProvider");
        pClose fnClose = (pClose)GetProcAddress(dci, "DCICloseProvider");
        pWWOpen fnWWO = (pWWOpen)GetProcAddress(dci, "WinWatchOpen");
        pWWClose fnWWC = (pWWClose)GetProcAddress(dci, "WinWatchClose");
        HDC hdc = fnOpen();
        CHECK(hdc != NULL, "DCIOpenProvider");
        if (hdc) fnClose(hdc);
        HWND w = CreateWindowExW(0, L"STATIC", L"ww", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        HANDLE ww = fnWWO(w);
        CHECK(ww != NULL, "WinWatchOpen");
        if (ww) fnWWC(ww);
        DestroyWindow(w);
    }
    HMODULE mag = LoadLibraryA("magnification.dll");
    if (mag) {
        typedef BOOL (WINAPI *pInit)(void);
        typedef BOOL (WINAPI *pUninit)(void);
        typedef BOOL (WINAPI *pSetSrc)(HWND, RECT);
        typedef BOOL (WINAPI *pGetSrc)(HWND, RECT *);
        pInit fnInit = (pInit)GetProcAddress(mag, "MagInitialize");
        pUninit fnUninit = (pUninit)GetProcAddress(mag, "MagUninitialize");
        pSetSrc fnSetSrc = (pSetSrc)GetProcAddress(mag, "MagSetWindowSource");
        pGetSrc fnGetSrc = (pGetSrc)GetProcAddress(mag, "MagGetWindowSource");
        if (fnInit && fnInit()) {
            HWND w = CreateWindowExW(0, L"STATIC", L"mg", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
            RECT sr = { 1, 2, 30, 40 }, gr = { 0, 0, 0, 0 };
            CHECK(fnSetSrc(w, sr), "MagSetWindowSource");
            CHECK(fnGetSrc(w, &gr) && gr.left == 1 && gr.right == 30, "MagGetWindowSource");
            DestroyWindow(w);
            fnUninit();
        }
    }

    /* mapi32.dll */
    HMODULE mapi = LoadLibraryA("mapi32.dll");
    CHECK(mapi != NULL, "load mapi32");
    if (mapi) {
        typedef LONG (WINAPI *pAllocBuf)(ULONG, LPVOID *);
        typedef LONG (WINAPI *pAllocMore)(ULONG, LPVOID, LPVOID *);
        typedef ULONG (WINAPI *pFreeBuf)(LPVOID);
        typedef LONG (WINAPI *pOpenSess)(void *, ULONG, void **);
        typedef void (WINAPI *pCloseSess)(void *);
        typedef LONG (WINAPI *pSetAttr)(LPVOID, void *, void *, void **);
        typedef LONG (WINAPI *pGetAttr)(LPVOID, void *, void **);
        typedef LPVOID (WINAPI *pRegIdle)(void *, LPVOID, short, ULONG, USHORT);
        typedef void (WINAPI *pDeregIdle)(LPVOID);
        pAllocBuf fnAB = (pAllocBuf)GetProcAddress(mapi, "MAPIAllocateBuffer");
        pAllocMore fnAM = (pAllocMore)GetProcAddress(mapi, "MAPIAllocateMore");
        pFreeBuf fnFB = (pFreeBuf)GetProcAddress(mapi, "MAPIFreeBuffer");
        pOpenSess fnOS = (pOpenSess)GetProcAddress(mapi, "OpenIMsgSession@12");
        pCloseSess fnCS = (pCloseSess)GetProcAddress(mapi, "CloseIMsgSession@4");
        pSetAttr fnSA = (pSetAttr)GetProcAddress(mapi, "SetAttribIMsgOnIStg@16");
        pGetAttr fnGA = (pGetAttr)GetProcAddress(mapi, "GetAttribIMsgOnIStg@12");
        pRegIdle fnRI = (pRegIdle)GetProcAddress(mapi, "FtgRegisterIdleRoutine@20");
        pDeregIdle fnDI = (pDeregIdle)GetProcAddress(mapi, "DeregisterIdleRoutine@4");
        CHECK(fnAB && fnAM && fnFB && fnOS && fnCS && fnSA && fnGA && fnRI && fnDI, "mapi32 exports resolved");
        if (fnAB && fnAM && fnFB && fnOS && fnCS && fnSA && fnGA && fnRI && fnDI) {
            LPVOID b1 = NULL, b2 = NULL;
            CHECK(fnAB(64, &b1) == S_OK && b1 != NULL, "MAPIAllocateBuffer");
            CHECK(fnAM(32, b1, &b2) == S_OK && b2 != NULL, "MAPIAllocateMore");
            CHECK(fnFB(b1) == 0, "MAPIFreeBuffer");

            void *sess = NULL;
            CHECK(fnOS(NULL, 0, &sess) == S_OK && sess != NULL, "OpenIMsgSession");
            struct { ULONG cValues; ULONG aul[4]; } tags = { 4, { 0x0037001Eu, 0x001A001Eu, 0x0070001Eu, 0x0E04001Eu } };
            struct { ULONG cValues; ULONG aul[4]; } attrs = { 4, { 1, 2, 4, 6 } };
            CHECK(fnSA(sess, &tags, &attrs, NULL) == S_OK, "SetAttribIMsgOnIStg");
            struct { ULONG cValues; ULONG aul[1]; } *got = NULL;
            CHECK(fnGA(sess, &tags, (void **)&got) == S_OK && got != NULL && got->cValues == 4 && got->aul[2] == 4,
                  "GetAttribIMsgOnIStg round-trip");
            if (got) fnFB(got);
            if (sess) fnCS(sess);

            LPVOID ftg = fnRI((void *)(uintptr_t)test_user32_visible_children, NULL, 1, 10, 0);
            CHECK(ftg != NULL, "FtgRegisterIdleRoutine");
            if (ftg) fnDI(ftg);
        }
    }

    /* profile.cpp (WritePrivateProfileStringW / GetPrivateProfileStringW) */
    WCHAR tmp_dir[MAX_PATH], ini_path[MAX_PATH], out_val[64];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(ini_path, MAX_PATH, L"%ls\\h48_stl_w1_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
        CHECK(WritePrivateProfileStringW(L"Sec", L"Key", L"Val123", ini_path), "WritePrivateProfileStringW");
        DWORD n = GetPrivateProfileStringW(L"Sec", L"Key", L"", out_val, 64, ini_path);
        CHECK(n == 6 && wcscmp(out_val, L"Val123") == 0, "GetPrivateProfileStringW round-trip");
        DeleteFileW(ini_path);
    }

    /* power_events.cpp (RegisterPowerSettingNotification / UnregisterPowerSettingNotification) */
    typedef HANDLE (WINAPI *pRegPwr)(HANDLE, const GUID *, DWORD);
    typedef BOOL (WINAPI *pUnregPwr)(HANDLE);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pRegPwr fnRegPwr = (pRegPwr)GetProcAddress(u32, "RegisterPowerSettingNotification");
    pUnregPwr fnUnregPwr = (pUnregPwr)GetProcAddress(u32, "UnregisterPowerSettingNotification");
    if (fnRegPwr && fnUnregPwr) {
        HWND pw = CreateWindowExW(0, L"STATIC", L"pw", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        static const GUID GUID_ACDC = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } };
        HANDLE hp = fnRegPwr(pw, &GUID_ACDC, 0 /* DEVICE_NOTIFY_WINDOW_HANDLE */);
        CHECK(hp != NULL, "RegisterPowerSettingNotification");
        if (hp) CHECK(fnUnregPwr(hp), "UnregisterPowerSettingNotification");
        DestroyWindow(pw);
    }
}

int main(void)
{
    test_user32_visible_children();
    test_ws2_merged_poll_and_async();
    test_mpr_avrt_t2_propsheet_misc_ui_mapi();
    if (g_fail) {
        fprintf(stderr, "TEST_H48_P1_AV08_STL_W1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H48_P1_AV08_STL_W1_1440 OK\n");
    return 0;
}
