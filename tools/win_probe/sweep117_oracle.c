/*
 * sweep117_oracle.c - wave 1440 questions 45, 48, 50, 53 to 58 (frame and row format: q1440.h).
 *   sockread   ReadFile, ReadFileEx, recv and WSARecv on sockets that cannot receive
 *   messages   message numbers above 0xFFFF
 *   nosync     waits registered on handles without SYNCHRONIZE
 *   lasterror  text and scroll functions on windows that have neither
 *   font       IPersistStream of the standard font object
 *   install    package dependencies, SetupVerifyInfFile, a second CoInitializeSecurity
 *   joblimit   memory beyond a job's limit
 *   fullprog   certificate store, security descriptor, CopyFile2 and streams on a full 64 MB volume (virtual disk)
 *   handles    a process that has no handle left (only on Windows itself)
 */
#define COBJMACROS
#include "q1440.h"
#include <ws2tcpip.h>
#include <mswsock.h>
#include <ole2.h>
#include <olectl.h>
#include <wincrypt.h>
#include <setupapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "setupapi.lib")
#endif

/* ==== sockets that cannot receive ==== */
typedef struct { SOCKET s; int f; volatile LONG done; LONGLONG ret; DWORD err, n, wait, apc_err; int apc; OVERLAPPED ov; char b[64]; } SJob;
static VOID CALLBACK s_done(DWORD e, DWORD n, OVERLAPPED *o) { SJob *j = CONTAINING_RECORD(o, SJob, ov); (void)n; j->apc++; j->apc_err = e; }
static DWORD WINAPI s_worker(void *q)
{
    SJob *j = q;
    WSABUF wb;
    DWORD fl = 0;
    wb.len = sizeof j->b; wb.buf = j->b;
    SetLastError(SEED);
    switch (j->f) {
    case 0: j->ret = ReadFile((HANDLE)j->s, j->b, sizeof j->b, &j->n, NULL); break;
    case 1: j->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); j->ret = ReadFile((HANDLE)j->s, j->b, sizeof j->b, &j->n, &j->ov); break;
    case 2: j->ret = ReadFileEx((HANDLE)j->s, j->b, sizeof j->b, &j->ov, s_done); break;
    case 3: j->ret = recv(j->s, j->b, sizeof j->b, 0); break;
    case 4: j->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); j->ret = WSARecv(j->s, &wb, 1, &j->n, &fl, &j->ov, NULL); break;
    case 5: j->ret = WriteFile((HANDLE)j->s, j->b, 1, &j->n, NULL); break;
    }
    j->err = GetLastError();
    if (j->f == 2) j->wait = SleepEx(100, TRUE);
    else if (j->ov.hEvent) j->wait = WaitForSingleObject(j->ov.hEvent, 100);
    InterlockedExchange(&j->done, 1);
    return 0;
}
static void grp_sockread(int arg)
{
    static const char *const sn[] = { "tcp_not_connected", "tcp_bound", "tcp_listening", "tcp_shutdown_receive", "tcp_shutdown_receive_with_data", "tcp_shutdown_send", "tcp_peer_closed", "udp_unbound", "udp_bound_shutdown_receive",
        "udp_unbound_shutdown_receive" }, *const fn[] = { "ReadFile.no_overlapped", "ReadFile.overlapped", "ReadFileEx", "recv", "WSARecv.overlapped", "WriteFile.no_overlapped" }, *const kn[] = { "overlapped_socket", "plain_socket" };
    WSADATA wd;
    int s, f, k;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);
    for (k = 0; k < 2; k++) for (s = 0; s < 10; s++) for (f = 0; f < 6; f++) {
        SOCKET x, l = INVALID_SOCKET, y = INVALID_SOCKET;
        struct sockaddr_in a;
        int len = sizeof a, sd = 0;
        SJob *j;
        HANDLE t;
        if (!CASE("%s.%s.%s", kn[k], sn[s], fn[f])) continue;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        x = WSASocketW(AF_INET, s >= 7 ? SOCK_DGRAM : SOCK_STREAM, 0, NULL, 0, k ? 0 : WSA_FLAG_OVERLAPPED);
        if (s == 1 || s == 2 || s == 8) bind(x, (struct sockaddr *)&a, sizeof a);
        if (s == 2) listen(x, 1);
        if (s >= 3 && s <= 6) {
            l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &len);
            connect(x, (struct sockaddr *)&a, sizeof a);
            y = accept(l, NULL, NULL);
            if (s == 4) { send(y, "data", 4, 0); Sleep(20); }
            if (s == 6) { closesocket(y); y = INVALID_SOCKET; Sleep(20); }
        }
        if (s == 3 || s == 4 || s >= 8) sd = shutdown(x, SD_RECEIVE) ? WSAGetLastError() : 0;
        if (s == 5) sd = shutdown(x, SD_SEND) ? WSAGetLastError() : 0;
        j = calloc(1, sizeof *j);
        j->s = x; j->f = f; j->n = 0x5555;
        t = CreateThread(NULL, 0, s_worker, j, 0, NULL);
        WaitForSingleObject(t, 400);
        g_ret = j->done ? j->ret : -99; g_err = j->done ? j->err : SEED;
        ROW("ends=%ld count=%lX shutdown=%d wait=%lX internal=%08lX callbacks=%d/%lu", j->done, j->done ? j->n : 0, sd, j->done ? j->wait : 0, (unsigned long)j->ov.Internal, j->apc, j->apc_err);
        closesocket(x);
        if (l != INVALID_SOCKET) closesocket(l);
        if (y != INVALID_SOCKET) closesocket(y);
        WaitForSingleObject(t, 300);
    }
}

/* ==== message numbers ==== */
static UINT g_seen[8];
static int g_nseen;
static LRESULT CALLBACK msg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (w == 0x1440 && l == 0x44) { if (g_nseen < 8) g_seen[g_nseen++] = m; return 77; }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI msg_thread(void *p)
{
    MSG m;
    HWND *h = p;
    *h = CreateWindowExW(0, L"q1440msg", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}
static VOID CALLBACK send_cb(HWND h, UINT m, ULONG_PTR d, LRESULT r) { (void)h; (void)d; (void)r; if (g_nseen < 8) g_seen[g_nseen++] = m | 0x80000000u; }
static void grp_messages(int arg)
{
    static const DWORD num[] = { 0x400, 0xFFFF, 0x10000, 0x10400, 0x1FFFF, 0x20000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF };
    static const char *const fn[] = { "PostMessageW", "PostMessageW.other_thread", "SendMessageW", "SendMessageW.other_thread", "PostThreadMessageW", "SendNotifyMessageW", "SendMessageTimeoutW.other_thread", "SendMessageCallbackW",
        "PostMessageW.null_window", "RegisterHotKey_like.PeekMessage_range", "SendMessageA", "PostMessageA", "SendDlgItemMessageW", "DispatchMessageW" };
    WNDCLASSW wc;
    HWND own, other = NULL;
    int i, f;
    MSG m;
    (void)arg;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = msg_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440msg";
    RegisterClassW(&wc);
    own = CreateWindowExW(0, L"q1440msg", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CreateThread(NULL, 0, msg_thread, (void *)&other, 0, NULL);
    for (i = 0; i < 200 && !other; i++) Sleep(5);
    for (f = 0; f < 14; f++) for (i = 0; i < 9; i++) {
        DWORD_PTR res = 0x5555;
        UINT q = 0xEEEEEEEE;
        LONGLONG r;
        DWORD e;
        if (!CASE("%s.%lX", fn[f], num[i])) continue;
        g_nseen = 0;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
        switch (f) {
        case 0: CALL(PostMessageW(own, num[i], 0x1440, 0x44)); break;
        case 1: CALL(PostMessageW(other, num[i], 0x1440, 0x44)); break;
        case 2: CALL(SendMessageW(own, num[i], 0x1440, 0x44)); break;
        case 3: CALL(SendMessageW(other, num[i], 0x1440, 0x44)); break;
        case 4: CALL(PostThreadMessageW(GetCurrentThreadId(), num[i], 0x1440, 0x44)); break;
        case 5: CALL(SendNotifyMessageW(other, num[i], 0x1440, 0x44)); break;
        case 6: CALL(SendMessageTimeoutW(other, num[i], 0x1440, 0x44, SMTO_NORMAL, 500, &res)); break;
        case 7: CALL(SendMessageCallbackW(own, num[i], 0x1440, 0x44, send_cb, 0)); break;
        case 8: CALL(PostMessageW(NULL, num[i], 0x1440, 0x44)); break;
        case 9: PostMessageW(own, 0x400, 0x1440, 0x44); CALL(PeekMessageW(&m, own, 0x400, num[i], PM_REMOVE)); break;
        case 10: CALL(SendMessageA(own, num[i], 0x1440, 0x44)); break;
        case 11: CALL(PostMessageA(own, num[i], 0x1440, 0x44)); break;
        case 12: CALL(SendDlgItemMessageW(own, 5, num[i], 0x1440, 0x44)); break;
        case 13: memset(&m, 0, sizeof m); m.hwnd = own; m.message = num[i]; m.wParam = 0x1440; m.lParam = 0x44; CALL(DispatchMessageW(&m)); break;
        }
        r = g_ret; e = g_err;
        if (f == 1 || f == 5) Sleep(30);
        if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { q = m.message; DispatchMessageW(&m); }
        g_ret = r; g_err = e;
        ROW("in_queue=%X window_got=%d first=%X result=%llX", q, g_nseen, g_nseen ? g_seen[0] : 0, (unsigned long long)res);
    }
}

/* ==== waits without the right to wait ==== */
static volatile LONG g_cb;
static VOID CALLBACK reg_cb(void *p, BOOLEAN timeout) { (void)p; g_cb = timeout ? 2 : 1; }
static VOID CALLBACK tp_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; g_cb = (LONG)r + 1; }
static void grp_nosync(int arg)
{
    static const char *const hn[] = { "event_modify_only", "event_all", "process_query_only", "closed", "file_without_synchronize", "null", "pseudo_process" };
    static const char *const fn[] = { "WaitForSingleObject", "RegisterWaitForSingleObject", "RegisterWaitForSingleObject.in_wait_thread", "SetThreadpoolWait", "SetThreadpoolWaitEx", "WaitForMultipleObjects", "SignalObjectAndWait" };
    int h, f;
    (void)arg;
    for (h = 0; h < 7; h++) for (f = 0; f < 7; f++) {
        HANDLE ev, x = NULL, wt = NULL;
        FILETIME ft;
        DWORD un = 0;
        LONGLONG r;
        DWORD e, xc;
        if (!CASE("%s.%s", hn[h], fn[f])) continue;
        ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        ft.dwLowDateTime = (DWORD)-3000000; ft.dwHighDateTime = 0xFFFFFFFF;       /* 300 ms */
        if (h == 0) DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, EVENT_MODIFY_STATE, FALSE, 0);
        if (h == 1) x = ev;
        if (h == 2) x = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (h == 3) { DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, 0, FALSE, DUPLICATE_SAME_ACCESS); CloseHandle(x); }
        if (h == 4) { WCHAR p[MAX_PATH]; HANDLE q = CreateFileW(path_in(p, L"ns.bin"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); DuplicateHandle(GetCurrentProcess(), q, GetCurrentProcess(), &x, FILE_WRITE_DATA, FALSE, 0); CloseHandle(q); }
        if (h == 6) x = GetCurrentProcess();
        g_cb = 0;
        switch (f) {
        case 0: CALL(WaitForSingleObject(x, 0)); break;
        case 1: case 2: CALL(RegisterWaitForSingleObject(&wt, x, reg_cb, NULL, 300, WT_EXECUTEONLYONCE | (f == 2 ? WT_EXECUTEINWAITTHREAD : 0))); break;
        case 3: { PTP_WAIT w = CreateThreadpoolWait(tp_cb, NULL, NULL); CALL((SetThreadpoolWait(w, x, &ft), 1)); break; }
        case 4: { PTP_WAIT w = CreateThreadpoolWait(tp_cb, NULL, NULL); PF(BOOL, (WINAPI *ex))(PTP_WAIT, HANDLE, FILETIME *, void *) = GET(g_k32, "SetThreadpoolWaitEx"); if (!ex) { SKIPROW("no_function"); continue; } CALL(ex(w, x, &ft, NULL)); break; }
        case 5: { HANDLE two[2]; two[0] = x; two[1] = ev; CALL(WaitForMultipleObjects(2, two, FALSE, 0)); break; }
        case 6: CALL(SignalObjectAndWait(ev, x, 0, FALSE)); break;
        }
        r = g_ret; e = g_err; xc = g_exc;
        if (f >= 1 && f <= 4) Sleep(450);
        if (wt) { SetLastError(SEED); un = UnregisterWaitEx(wt, INVALID_HANDLE_VALUE) ? 1 : 0; }
        g_ret = r; g_err = e; g_exc = xc;
        ROW("callback=%ld unregister=%lu", g_cb, un);
    }
}

/* ==== last error of text and scroll functions ==== */
static void grp_lasterror(int arg)
{
    static const char *const wn[] = { "empty_title", "title", "child_without_text", "other_thread_empty", "bad_window", "desktop" };
    static const char *const fn[] = { "GetWindowTextW", "GetWindowTextA", "GetWindowTextLengthW", "GetWindowTextLengthA", "InternalGetWindowText", "GetScrollInfo.VERT", "GetScrollInfo.CTL", "GetScrollPos.VERT", "GetScrollPos.CTL",
        "GetScrollRange.VERT", "GetScrollRange.CTL", "SetScrollPos.VERT", "GetScrollBarInfo", "ShowScrollBar", "EnableScrollBar", "GetWindowTextW.count_0", "GetWindowTextW.count_1", "GetMenu", "GetWindow.OWNER", "GetParent", "GetPropW",
        "GetWindowLongW.USERDATA", "SetWindowLongW.USERDATA", "GetDlgItem", "GetLastActivePopup", "IsDialogMessageW" };
    HWND w[6];
    HWND ot = NULL;
    WNDCLASSW wc;
    int i, f;
    (void)arg;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = msg_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440msg";
    RegisterClassW(&wc);
    w[0] = CreateWindowExW(0, L"q1440msg", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    w[1] = CreateWindowExW(0, L"q1440msg", L"abc", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    w[2] = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD, 0, 0, 20, 20, w[1], NULL, wc.hInstance, NULL);
    CreateThread(NULL, 0, msg_thread, (void *)&ot, 0, NULL);
    for (i = 0; i < 200 && !ot; i++) Sleep(5);
    w[3] = ot; w[4] = (HWND)(ULONG_PTR)0xDEAD; w[5] = GetDesktopWindow();
    for (f = 0; f < 26; f++) for (i = 0; i < 6; i++) {
        WCHAR b[64];
        char a[64];
        SCROLLINFO si = { sizeof si, SIF_ALL, -7, -7, 7, -7, -7 };
        SCROLLBARINFO sb;
        int lo = -7, hi = -7;
        MSG m;
        if (i == 5 && f >= 11 && f <= 14) continue;       /* nothing is changed on the desktop window */
        if (i == 5 && f == 22) continue;
        if (!CASE("%s.%s", fn[f], wn[i])) continue;
        memset(b, 0x55, sizeof b); memset(a, 0x55, sizeof a); memset(&m, 0, sizeof m); memset(&sb, 0, sizeof sb);
        sb.cbSize = sizeof sb;
        switch (f) {
        case 0: CALL(GetWindowTextW(w[i], b, 64)); break;
        case 1: CALL(GetWindowTextA(w[i], a, 64)); break;
        case 2: CALL(GetWindowTextLengthW(w[i])); break;
        case 3: CALL(GetWindowTextLengthA(w[i])); break;
        case 4: CALL(InternalGetWindowText(w[i], b, 64)); break;
        case 5: case 6: CALL(GetScrollInfo(w[i], f == 5 ? SB_VERT : SB_CTL, &si)); break;
        case 7: case 8: CALL(GetScrollPos(w[i], f == 7 ? SB_VERT : SB_CTL)); break;
        case 9: case 10: CALL(GetScrollRange(w[i], f == 9 ? SB_VERT : SB_CTL, &lo, &hi)); break;
        case 11: CALL(SetScrollPos(w[i], SB_VERT, 3, FALSE)); break;
        case 12: CALL(GetScrollBarInfo(w[i], OBJID_VSCROLL, &sb)); break;
        case 13: CALL(ShowScrollBar(w[i], SB_VERT, FALSE)); break;
        case 14: CALL(EnableScrollBar(w[i], SB_VERT, ESB_DISABLE_BOTH)); break;
        case 15: CALL(GetWindowTextW(w[i], b, 0)); break;
        case 16: CALL(GetWindowTextW(w[i], b, 1)); break;
        case 17: PCALL(GetMenu(w[i])); g_ret = g_ret != 0; break;
        case 18: PCALL(GetWindow(w[i], GW_OWNER)); g_ret = g_ret != 0; break;
        case 19: PCALL(GetParent(w[i])); g_ret = g_ret != 0; break;
        case 20: PCALL(GetPropW(w[i], L"q1440none")); break;
        case 21: CALL(GetWindowLongW(w[i], GWLP_USERDATA)); break;
        case 22: CALL(SetWindowLongW(w[i], GWLP_USERDATA, 0)); break;
        case 23: PCALL(GetDlgItem(w[i], 999)); break;
        case 24: PCALL(GetLastActivePopup(w[i])); g_ret = g_ret != 0; break;
        case 25: CALL(IsDialogMessageW(w[i], &m)); break;
        }
        ROW("first_char=%04X/%02X info=%d,%d,%u,%d range=%d,%d", b[0], (BYTE)a[0], si.nMin, si.nMax, si.nPage, si.nPos, lo, hi);
    }
}

/* ==== the standard font object ==== */
static void grp_font(int arg)
{
    static const WCHAR *const name[] = { L"Tahoma", L"A", L"", L"A name of 33 characters, too long!" };
    int i, k;
    (void)arg;
    OleInitialize(NULL);
    for (i = 0; i < 4; i++) for (k = 0; k < 4; k++) {
        static const char *const sn[] = { "fresh", "after_put_Size", "after_Save_clear", "after_Load" };
        FONTDESC fd;
        IFont *fo = NULL;
        IPersistStream *ps = NULL;
        IStream *st = NULL;
        ULARGE_INTEGER mx, pos;
        LARGE_INTEGER zero;
        HRESULT d1, d2, hm, hs, hq, hl = 0;
        BYTE b[200];
        char hex[401] = "";
        ULONG got = 0, q;
        CLSID id;
        CY cy;
        if (!CASE("%d_characters.%s", (int)wcslen(name[i]), sn[k])) continue;
        memset(&fd, 0, sizeof fd);
        fd.cbSizeofstruct = sizeof fd; fd.lpstrName = (WCHAR *)name[i]; fd.cySize.int64 = 82500; fd.sWeight = 700; fd.sCharset = 0; fd.fItalic = 1;
        CALL(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&fo));
        g_err = SEED;
        if (!fo) { ROWST("no_font"); continue; }
        hq = IFont_QueryInterface(fo, &IID_IPersistStream, (void **)&ps);
        if (!ps) { ROW("no IPersistStream %08lX", (unsigned long)hq); IFont_Release(fo); continue; }
        zero.QuadPart = 0; mx.QuadPart = 0x5555; pos.QuadPart = 0;
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        if (k == 1) { cy.int64 = 120000; IFont_put_Size(fo, cy); }
        if (k == 2) IPersistStream_Save(ps, st, TRUE);
        if (k == 3) { IPersistStream_Save(ps, st, FALSE); IStream_Seek(st, zero, STREAM_SEEK_SET, NULL); hl = IPersistStream_Load(ps, st); }
        IStream_Release(st);
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        d1 = IPersistStream_IsDirty(ps);
        hm = IPersistStream_GetSizeMax(ps, &mx);
        hs = IPersistStream_Save(ps, st, TRUE);
        d2 = IPersistStream_IsDirty(ps);
        IStream_Seek(st, zero, STREAM_SEEK_CUR, &pos);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        IStream_Read(st, b, sizeof b, &got);
        for (q = 0; q < got && q < 200; q++) sprintf(hex + 2 * q, "%02X", b[q]);
        memset(&id, 0, sizeof id);
        IPersistStream_GetClassID(ps, &id);
        g_ret = hs; g_err = SEED;
        ROWST("size_max=%08lX/%llu dirty=%08lX dirty_after_save=%08lX load=%08lX written=%llu class=%08lX bytes=%s", (unsigned long)hm, (unsigned long long)mx.QuadPart, (unsigned long)d1, (unsigned long)d2, (unsigned long)hl,
            (unsigned long long)pos.QuadPart, id.Data1, hex);
        IStream_Release(st); IPersistStream_Release(ps); IFont_Release(fo);
    }
}

/* ==== packages, INF files, COM security ==== */
static void grp_install(int arg)
{
    typedef HRESULT (WINAPI *tcpd_t)(PSID, const WCHAR *, UINT64, int, int, const WCHAR *, int, WCHAR **);
    typedef HRESULT (WINAPI *apd_t)(const WCHAR *, INT32, int, void **, WCHAR **);
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    tcpd_t tc = GET(kb, "TryCreatePackageDependency");
    apd_t ad = GET(kb, "AddPackageDependency");
    int i;
    (void)arg;
    for (i = 0; i < 9; i++) {
        static const char *const cn[] = { "not_installed", "not_installed.no_check", "bad_family", "null_family", "empty_family", "null_out", "file_lifetime_missing_file", "registry_lifetime_missing_key", "null_artifact_for_file" };
        static const WCHAR *const fam[] = { L"Q1440.NotThere_8wekyb3d8bbwe", L"Q1440.NotThere_8wekyb3d8bbwe", L"no underscore!", NULL, L"" };
        WCHAR *id = (WCHAR *)(ULONG_PTR)0x55;
        if (!CASE("TryCreatePackageDependency.%s", cn[i])) continue;
        if (!tc) { SKIPROW("no_function"); continue; }
        CALL(tc(NULL, i < 5 ? fam[i] : fam[0], 0, 0, i < 6 ? 0 : i == 7 ? 2 : 1, i == 6 ? L"C:\\q1440\\none.txt" : i == 7 ? L"HKCU\\Software\\q1440none" : NULL, i == 1 ? 1 : 0, i == 5 ? NULL : &id));
        ROWST("id=%s", id == (WCHAR *)(ULONG_PTR)0x55 ? "untouched" : id ? "set" : "null");
    }
    if (CASE("AddPackageDependency.unknown_id")) { void *cx = NULL; WCHAR *full = NULL; if (!ad) SKIPROW("no_function"); else { CALL(ad(L"q1440 unknown", 0, 0, &cx, &full)); ROWST("context=%d name=%d", cx != NULL, full != NULL); } }
    for (i = 0; i < 9; i++) {
        static const char *const cn[] = { "missing_full_path", "missing_bare_name", "null_name", "text_file", "unsigned_inf", "signer_size_0", "signer_size_large", "system_inf", "directory" };
        WCHAR p[MAX_PATH], sys[MAX_PATH];
        SP_INF_SIGNER_INFO_W si;
        HANDLE h;
        DWORD n;
        if (!CASE("SetupVerifyInfFileW.%s", cn[i])) continue;
        memset(&si, 0, sizeof si);
        si.cbSize = i == 5 ? 0 : i == 6 ? sizeof si + 8 : sizeof si;
        path_in(p, i == 0 ? L"none.inf" : i == 3 ? L"t.txt" : L"u.inf");
        if (i == 3 || i == 4 || i == 5 || i == 6) {
            static const char t[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Net\r\nProvider=q\r\nDriverVer=01/01/2020,1.0.0.0\r\n";
            h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, t, i == 3 ? 5 : sizeof t - 1, &n, NULL); CloseHandle(h);
        }
        if (i == 7) { GetWindowsDirectoryW(sys, MAX_PATH); _snwprintf(p, MAX_PATH, L"%ls\\INF\\msmouse.inf", sys); }
        if (i == 8) wcscpy(p, g_dir);
        CALL(SetupVerifyInfFileW(i == 1 ? L"q1440none.inf" : i == 2 ? NULL : p, NULL, &si));
        ROW("catalog=%d signer=%d", si.CatalogFile[0] != 0, si.DigitalSigner[0] != 0);
    }
    if (CASE("CoInitializeSecurity.before_CoInitialize")) { CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL)); ROWST(NULL); }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (i = 0; i < 3; i++) if (CASE("CoInitializeSecurity.call_%d", i + 1)) { CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, i == 2 ? 6 : 0, 3, NULL, 0, NULL)); ROWST(NULL); }
    if (CASE("CoInitializeSecurity.after_marshal_in_a_fresh_start")) {     /* after the others: only a repeat in the same process */
        IStream *st = NULL, *m = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)st, &m);
        CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL));
        ROWST(NULL);
    }
}

/* ==== a job's memory limit ==== */
static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static void grp_joblimit(int kind)        /* 0 process memory, 1 job memory */
{
    static const char *const cn[] = { "VirtualAlloc.reserve_commit_300M", "VirtualAlloc.reserve_300M", "VirtualAlloc.commit_300M", "NtAllocateVirtualMemory.commit_300M", "HeapAlloc.300M", "malloc.300M", "CreateFileMapping.300M",
        "CreateThread.commit_300M", "CreateThread.reserve_300M", "all_used.VirtualAlloc.64K", "all_used.HeapAlloc.200000", "all_used.HeapAlloc.small_until_it_fails", "all_used.CreateThread", "all_used.CreateFileMapping.1M",
        "all_used.MapViewOfFile", "all_used.write_copy_page", "all_used.LoadLibrary", "all_used.CreateProcess", "all_used.HeapCreate", "all_used.CreateEvent" };
    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    BOOL set, in;
    int c;
    SIZE_T big = 300 << 20;
    memset(&li, 0, sizeof li);
    li.BasicLimitInformation.LimitFlags = kind ? JOB_OBJECT_LIMIT_JOB_MEMORY : JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    li.ProcessMemoryLimit = li.JobMemoryLimit = 100 << 20;
    set = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
    in = AssignProcessToJobObject(job, GetCurrentProcess());
    INFO("setup", "set=%d assigned=%d error=%lu", set, in, in ? 0 : GetLastError());
    if (!set || !in) return;
    for (c = 0; c < 20; c++) {
        void *p = NULL, *r = NULL;
        HANDLE h = NULL;
        SIZE_T z = big;
        int st = 0;
        if (!CASE("%s", cn[c])) continue;
        if (c == 14) { h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x100000, NULL); if (!h) { SKIPROW("no_section"); continue; } }
        if (c >= 9 && (r = VirtualAlloc(NULL, big, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL) { VirtualFree(r, 0, MEM_RELEASE); SKIPROW("the_limit_does_not_work"); continue; }
        if (c >= 9) { static const SIZE_T step[] = { 1 << 20, 65536, 4096 }; int k; for (k = 0; k < 3; k++) while (VirtualAlloc(NULL, step[k], MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) {} }
        switch (c) {
        case 0: PCALL(VirtualAlloc(NULL, big, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)); break;
        case 1: PCALL(VirtualAlloc(NULL, big, MEM_RESERVE, PAGE_READWRITE)); break;
        case 2: r = VirtualAlloc(NULL, big, MEM_RESERVE, PAGE_READWRITE); PCALL(VirtualAlloc(r, big, MEM_COMMIT, PAGE_READWRITE)); break;
        case 3: r = p = VirtualAlloc(NULL, big, MEM_RESERVE, PAGE_READWRITE); st = 1; { PF(NTS, (WINAPI *nta))(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG) = GET(g_nt, "NtAllocateVirtualMemory"); CALL(nta(GetCurrentProcess(), &p, 0, &z, MEM_COMMIT, PAGE_READWRITE)); } break;
        case 4: PCALL(HeapAlloc(GetProcessHeap(), 0, big)); break;
        case 5: PCALL(malloc(big)); break;
        case 6: CALL((h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)big, NULL)) != NULL); if (h) CloseHandle(h); break;
        case 7: CALL(CreateThread(NULL, big, nothing, NULL, 0, NULL) != NULL); break;
        case 8: CALL(CreateThread(NULL, big, nothing, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL) != NULL); break;
        case 9: PCALL(VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)); break;
        case 10: PCALL(HeapAlloc(GetProcessHeap(), 0, 200000)); break;
        case 11: { int q; for (q = 0; q < 200000; q++) { PCALL(HeapAlloc(GetProcessHeap(), 0, 1000)); if (!g_ret) break; } st = 2; break; }
        case 12: CALL(CreateThread(NULL, 0, nothing, NULL, 0, NULL) != NULL); break;
        case 13: CALL((h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x100000, NULL)) != NULL); break;
        case 14: PCALL(MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0)); break;
        case 15: { static BYTE data[3 * 4096] = { 1 }; CALL(((volatile BYTE *)data)[4096] = 5); if (g_exc) g_ret = (LONGLONG)g_xp[2]; break; }
        case 16: CALL(LoadLibraryW(L"msxml6.dll") != NULL); break;
        case 17: { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR e[MAX_PATH]; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, e, MAX_PATH); CALL(CreateProcessW(e, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); if (g_ret) TerminateProcess(pi.hProcess, 0); break; }
        case 18: PCALL(HeapCreate(0, 0, 0)); break;
        case 19: CALL(CreateEventW(NULL, TRUE, FALSE, NULL) != NULL); break;
        }
        if (st == 1) { ROWST(NULL); } else { if (c < 6 || (c >= 9 && c <= 11) || c == 14 || c == 18) g_ret = g_ret != 0; ROW("%s", g_exc ? "exception" : "-"); }
        if (c >= 9) NEXT_PROCESS();         /* everything is used up: go on in a new process */
        if (r) VirtualFree(r, 0, MEM_RELEASE);
    }
}

/* ==== programs on a full volume ==== */
static WCHAR g_vhd[MAX_PATH];
static DWORD diskpart(const WCHAR *script)
{
    WCHAR f[MAX_PATH], cmd[MAX_PATH + 40];
    char a[1600];
    DWORD n, code = 0xFFFF;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE h = CreateFileW(path_in(f, L"dp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WideCharToMultiByte(CP_ACP, 0, script, -1, a, sizeof a, NULL, NULL);
    WriteFile(h, a, (DWORD)strlen(a), &n, NULL);
    CloseHandle(h);
    _snwprintf(cmd, MAX_PATH + 40, L"diskpart.exe /s \"%ls\"", f);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0x10000 | GetLastError();
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 1);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static int ours(void)
{
    WCHAR l[64] = L"";
    ULARGE_INTEGER tot;
    return GetVolumeInformationW(L"S:\\", l, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(l, L"Q1440P") && GetDiskFreeSpaceExW(L"S:\\", NULL, &tot, NULL) && tot.QuadPart < 400ULL << 20;
}
static BYTE g_data[1 << 20];
static void put_file(const WCHAR *p, DWORD size) { DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (size) WriteFile(h, g_data, size, &n, NULL); CloseHandle(h); }
static void fill(void)
{
    HANDLE h = CreateFileW(L"S:\\fill.bin", GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL);
    DWORD z = sizeof g_data, n;
    SetFilePointer(h, 0, NULL, FILE_END);
    while (z >= 512) if (!WriteFile(h, g_data, z, &n, NULL)) z /= 2;
    CloseHandle(h);
}
static LONGLONG fsize(const WCHAR *p) { WIN32_FILE_ATTRIBUTE_DATA d; return GetFileAttributesExW(p, GetFileExInfoStandard, &d) ? ((LONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow : -1; }
static int g_when, g_calls_cb;
static COPYFILE2_MESSAGE_ACTION CALLBACK cf2(const COPYFILE2_MESSAGE *m, void *c) { (void)c; g_calls_cb++; return (int)m->Type == g_when ? COPYFILE2_PROGRESS_CANCEL : COPYFILE2_PROGRESS_CONTINUE; }
static void grp_fullprog(int arg)
{
    WCHAR script[900], big[MAX_PATH], st[MAX_PATH + 10], small_[MAX_PATH];
    int i, k;
    DWORD code;
    (void)arg;
    path_in(big, L"big.bin"); path_in(small_, L"small.bin");
    put_file(big, 1 << 20);
    put_file(small_, 10);
    _snwprintf(st, MAX_PATH + 10, L"%ls:str", small_);
    put_file(st, 200000);
    for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) {       /* CopyFile2 that is cancelled, on the system volume */
        static const char *const wn[] = { "chunk_started", "chunk_finished", "stream_started", "stream_finished", "poll_continue", "error" };
        COPYFILE2_EXTENDED_PARAMETERS ep;
        WCHAR t[MAX_PATH];
        if (!CASE("CopyFile2.cancel_at_%s.%s", wn[i], k ? "over_existing" : "new")) continue;
        path_in(t, L"cf2.bin");
        DeleteFileW(t);
        if (k) put_file(t, 7);
        memset(&ep, 0, sizeof ep);
        ep.dwSize = sizeof ep; ep.pProgressRoutine = cf2;
        g_when = i + 1; g_calls_cb = 0;
        CALL(CopyFile2(big, t, &ep));
        ROWST("callbacks=%d target_size=%lld", g_calls_cb, fsize(t));
    }
    _snwprintf(g_vhd, MAX_PATH, L"%ls\\p.vhdx", g_dir);
    if (!ours()) {
        if ((GetLogicalDrives() >> 18) & 1) { INFO("setup", "drive letter taken"); return; }
        _snwprintf(script, 900, L"create vdisk file=\"%ls\" maximum=100 type=expandable\r\nselect vdisk file=\"%ls\"\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary\r\nformat fs=ntfs quick label=Q1440P\r\nassign letter=S\r\n", g_vhd, g_vhd);
        code = diskpart(script);
        for (i = 0; i < 20 && !ours(); i++) Sleep(100);
        INFO("setup", "diskpart=%lu ready=%d", code, ours());
        if (!ours()) return;
    }
    put_file(L"S:\\old.bin", 3000);
    put_file(L"S:\\small.bin", 10);
    fill();
    if (CASE("full.CopyFile2.new")) { CALL(CopyFile2(big, L"S:\\c1.bin", NULL)); ROWST("target_size=%lld", fsize(L"S:\\c1.bin")); }
    fill();
    if (CASE("full.CopyFileEx.with_stream")) { CALL(CopyFileExW(small_, L"S:\\c2.bin", NULL, NULL, NULL, 0)); ROW("target_size=%lld", fsize(L"S:\\c2.bin")); }
    fill();
    if (CASE("full.write_stream")) { HANDLE h = CreateFileW(L"S:\\small.bin:s", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); DWORD n = 0; CALL(WriteFile(h, g_data, 200000, &n, NULL)); ROW("written=%lu", n); CloseHandle(h); }
    fill();
    for (i = 0; i < 2; i++) if (CASE("full.SetFileSecurity.%s", i ? "60000_bytes" : "small")) {
        static BYTE ab[64000];
        ACL *acl = (ACL *)ab;
        SECURITY_DESCRIPTOR sd;
        SID_IDENTIFIER_AUTHORITY au = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        DWORD q;
        InitializeAcl(acl, i ? 60000 : 400, ACL_REVISION);
        for (q = 0; q < (i ? 1500u : 5u); q++) { AllocateAndInitializeSid(&au, 5, 21, 1440, q, 7, 1000 + q, 0, 0, 0, &sid); AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid); FreeSid(sid); }
        InitializeSecurityDescriptor(&sd, 1);
        SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
        CALL(SetFileSecurityW(L"S:\\old.bin", DACL_SECURITY_INFORMATION, &sd));
        ROW("aces=%u", acl->AceCount);
    }
    fill();
    if (CASE("full.CertStore.save_and_close")) {       /* a file store with the system's root certificates */
        HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT"), fs;
        const CERT_CONTEXT *cc = NULL;
        int added = 0, commit, ce, cl;
        fs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, L"S:\\store.sst");
        INFO("full.CertStore.opened", "root=%d file_store=%d", root != NULL, fs != NULL);
        while (root && fs && (cc = CertEnumCertificatesInStore(root, cc)) != NULL) if (CertAddCertificateContextToStore(fs, cc, CERT_STORE_ADD_ALWAYS, NULL)) added++;
        SetLastError(0);
        commit = CertControlStore(fs, 0, CERT_STORE_CTRL_COMMIT, NULL); ce = (int)GetLastError();
        CALL(CertCloseStore(fs, 0));
        cl = (int)fsize(L"S:\\store.sst");
        ROW("added=%d commit=%d/%08X file_size=%d", added > 0, commit, commit ? 0 : ce, cl > 1 ? 2 : cl);
    }
    fill();
    if (CASE("full.WritePrivateProfileString.new_file")) { CALL(WritePrivateProfileStringW(L"s", L"k", L"value", L"S:\\n.ini")); ROW("size=%lld", fsize(L"S:\\n.ini")); }
    put_file(L"S:\\x.ini", 0);
    fill();
    if (CASE("full.WritePrivateProfileString.16000")) {
        static WCHAR v[16001];
        for (i = 0; i < 16000; i++) v[i] = L'x';
        CALL(WritePrivateProfileStringW(L"s", L"k", v, L"S:\\x.ini"));
        ROW("size=%lld", fsize(L"S:\\x.ini"));
    }
    {
        struct { ULONG device; GUID vendor; } type;
        HMODULE m = LoadLibraryW(L"virtdisk.dll");
        PF(DWORD, (WINAPI *open_))(void *, const WCHAR *, DWORD, DWORD, void *, HANDLE *) = GET(m, "OpenVirtualDisk");
        PF(DWORD, (WINAPI *det))(HANDLE, DWORD, ULONG) = GET(m, "DetachVirtualDisk");
        HANDLE h = NULL;
        DWORD e;
        memset(&type, 0, sizeof type);
        e = open_ ? open_(&type, g_vhd, 0x003F0000, 0, NULL, &h) : 1;
        if (!e) { e = det(h, 0, 0); CloseHandle(h); }
        for (i = 0; i < 20 && !DeleteFileW(g_vhd); i++) Sleep(100);
        INFO("remove", "error=%lu file_deleted=%d", e, i < 20);
    }
}

/* ==== no handle left ==== */
static void grp_handles(int arg)
{
    static const char *const cn[] = { "DuplicateHandle", "CreateEvent", "CreateFile", "FindFirstFile", "CreatePipe", "CreateProcess", "CreateThread", "OpenProcess", "CreateFileMapping", "RegOpenKeyEx", "NtCreateEvent", "socket" };
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), x = NULL, y = NULL;
    DWORD t0 = GetTickCount(), n = 0;
    int c;
    HKEY k;
    WCHAR me[MAX_PATH];
    WIN32_FIND_DATAW fd;
    WSADATA wd;
    (void)arg;
    if (GetProcAddress(g_nt, "wine_get_version")) { INFO("setup", "not run here: it would use the machine's memory"); return; }
    WSAStartup(MAKEWORD(2, 2), &wd);
    { SOCKET s = socket(AF_INET, SOCK_STREAM, 0); closesocket(s); }
    GetModuleFileNameW(NULL, me, MAX_PATH);
    while (DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, 0, FALSE, DUPLICATE_SAME_ACCESS)) if (!(++n & 0xFFFF) && GetTickCount() - t0 > 22000) { INFO("setup", "stopped by time after %lu handles", n); return; }
    INFO("setup", "handles=%lu seconds=%lu", n, (GetTickCount() - t0) / 1000);
    for (c = 0; c < 12; c++) {
        if (!CASE("%s", cn[c])) continue;
        x = y = (HANDLE)(ULONG_PTR)0x55;
        switch (c) {
        case 0: CALL(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, 0, FALSE, DUPLICATE_SAME_ACCESS)); break;
        case 1: CALL(CreateEventW(NULL, TRUE, FALSE, NULL) != NULL); break;
        case 2: CALL(CreateFileW(me, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE); break;
        case 3: CALL(FindFirstFileW(L"C:\\*", &fd) != INVALID_HANDLE_VALUE); break;
        case 4: CALL(CreatePipe(&x, &y, NULL, 0)); break;
        case 5: { STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; CALL(CreateProcessW(me, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); if (g_ret) TerminateProcess(pi.hProcess, 0); break; }
        case 6: CALL(CreateThread(NULL, 0, nothing, NULL, 0, NULL) != NULL); break;
        case 7: CALL(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId()) != NULL); break;
        case 8: CALL(CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL) != NULL); break;
        case 9: CALL(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &k)); g_err = SEED; break;
        case 10: CALL(((PF(NTS, (WINAPI *))(HANDLE *, DWORD, void *, int, BOOLEAN))(void *)GetProcAddress(g_nt, "NtCreateEvent"))(&x, 0x1F0003, NULL, 0, FALSE)); ROWST("out=%llX", (unsigned long long)(ULONG_PTR)x); continue;
        case 11: { SOCKET s; CALL((s = socket(AF_INET, SOCK_STREAM, 0)) != INVALID_SOCKET); break; }
        }
        ROW("out=%s", x == (HANDLE)(ULONG_PTR)0x55 ? "untouched" : x ? "set" : "null");
    }
}

static const Group groups[] = {
    { "mixed_env", grp_env, 0, 0, 10000 },
    { "sockread", grp_sockread, 0, 0, 40000 },
    { "messages", grp_messages, 0, 0, 10000 },
    { "nosync", grp_nosync, 0, 0, 20000 },
    { "lasterror", grp_lasterror, 0, 0, 10000 },
    { "font", grp_font, 0, 0, 10000 },
    { "install", grp_install, 0, 0, 15000 },
    { "joblimit.process", grp_joblimit, 0, 0, 20000 },
    { "joblimit.job", grp_joblimit, 1, 0, 20000 },
    { "fullprog", grp_fullprog, 0, 0, 46000 },
    { "handles", grp_handles, 0, 0, 46000 },
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440mix"); }
