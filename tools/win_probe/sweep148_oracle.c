/*
 * sweep148_oracle.c - suite "q1440con2": console input (question 138; helpers of sweep133_oracle.c) and what the A functions
 * write when a character of several bytes does not fit any more (137): this program with the code page UTF-8 in its manifest.
 * Frame and output: see q1440.h.
 */
#define main main_133
#define groups groups_133
#include "sweep133_oracle.c"
#undef main
#undef groups
#include <commctrl.h>
#include <shlwapi.h>
#include <wininet.h>
#include <winnetwk.h>
#include <winspool.h>
#include <winver.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wininet.lib")
#endif

/* ==== 138 ==== */
typedef struct { int how; DWORD want, n, err; BOOL ret; volatile LONG done; BYTE b[128]; INPUT_RECORD rec[8]; } Rq;
static DWORD WINAPI rq(void *q)
{
    Rq *r = q;
    SetLastError(SEED);
    switch (r->how) {
    case 0: r->ret = ReadFile(g_in, r->b, r->want, &r->n, NULL); break;
    case 1: r->ret = ReadConsoleA(g_in, r->b, r->want, &r->n, NULL); break;
    case 2: r->ret = ReadConsoleW(g_in, r->b, r->want, &r->n, NULL); break;
    case 3: r->ret = ReadConsoleInputA(g_in, r->rec, r->want, &r->n); break;
    case 4: r->ret = PeekConsoleInputA(g_in, r->rec, r->want, &r->n); break;
    }
    r->err = GetLastError();
    InterlockedExchange(&r->done, 1);
    return 0;
}
static void shown(const Rq *r, char *o)
{
    DWORD i;
    o += sprintf(o, "%d/", r->ret);
    o += r->err == SEED ? sprintf(o, "kept/%lu:", r->n) : sprintf(o, "%lu/%lu:", r->err, r->n);
    if (r->how < 3) for (i = 0; i < r->n * (r->how == 2 ? 2 : 1) && i < 40; i++) o += sprintf(o, "%02X", r->b[i]);
    else for (i = 0; i < r->n && i < 8; i++) o += sprintf(o, "[%s %02X]", r->rec[i].EventType != KEY_EVENT ? "other" : r->rec[i].Event.KeyEvent.bKeyDown ? "down" : "up", (WORD)r->rec[i].Event.KeyEvent.uChar.UnicodeChar);
    strcpy(o, " ");
}
static void grp_con2(int arg)
{
    static const WCHAR emo[] = L"\xD83D\xDE00" L"abc\r", kanji[] = L"\x3042\x3044" L"a\r";
    static const struct { const char *n; UINT cp; int how; const WCHAR *text; DWORD mode, size; int reads; } c[] = {
        { "utf8.emoji_abc.line.ReadFile_4", 65001, 0, emo, LN, 4, 5 }, { "utf8.emoji_abc.line.ReadFile_6", 65001, 0, emo, LN, 6, 4 }, { "utf8.emoji_abc.line.ReadFile_5", 65001, 0, emo, LN, 5, 4 }, { "utf8.emoji_abc.line.ReadConsoleA_4", 65001, 1, emo, LN, 4, 5 }, { "utf8.emoji_abc.line.ReadConsoleA_6", 65001, 1, emo, LN, 6, 4 }, { "utf8.emoji_abc.line.ReadConsoleW_4", 65001, 2, emo, LN, 4, 4 },
        { "ctrl_z.first.ReadConsoleA", 437, 1, L"\x1A" L"abc\r", LN, 64, 2 }, { "ctrl_z.alone.ReadConsoleA", 437, 1, L"\x1A\r", LN, 64, 2 }, { "ctrl_z.later.ReadFile_2", 437, 0, L"ab\x1A" L"c\r", LN, 2, 5 }, { "ctrl_z.later.ReadConsoleA_2", 437, 1, L"ab\x1A" L"c\r", LN, 2, 5 }, { "ctrl_z.first.raw.ReadConsoleA", 437, 1, L"\x1A" L"abc\r", 0, 64, 2 },
        { "cp932.kana.line.ReadFile_1", 932, 0, kanji, LN, 1, 9 }, { "cp932.kana.line.ReadConsoleA_1", 932, 1, kanji, LN, 1, 9 }, { "cp932.kana.line.ReadFile_3", 932, 0, kanji, LN, 3, 5 }, { "cp932.kana.raw.ReadFile_1", 932, 0, kanji, 0, 1, 9 }, { "cp932.kana.line.ReadFile_64", 932, 0, kanji, LN, 64, 2 },
        { "cp932.kana.ReadConsoleInputA_1", 932, 3, kanji, 0, 1, 10 }, { "cp932.kana.ReadConsoleInputA_8", 932, 3, kanji, 0, 8, 2 }, { "cp932.kana.PeekConsoleInputA_8", 932, 4, kanji, 0, 8, 1 }, { "cp932.kana.PeekConsoleInputA_1", 932, 4, kanji, 0, 1, 2 }, { "utf8.kana.ReadConsoleInputA_1", 65001, 3, kanji, 0, 1, 12 }, { "utf8.kana.ReadConsoleInputA_8", 65001, 3, kanji, 0, 8, 2 } };
    int i, k;
    (void)arg;
    con_open();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char log[2500] = "";
        DWORD ev = 0;
        if (!CASE("%s", c[i].n)) continue;
        if (g_in == INVALID_HANDLE_VALUE) { SKIPROW("no_console"); continue; }
        FlushConsoleInputBuffer(g_in);
        CALL(SetConsoleCP(c[i].cp));
        SetConsoleMode(g_in, c[i].mode);
        con_type(c[i].text);
        for (k = 0; k < c[i].reads && strlen(log) < 2000; k++) {
            Rq *r = calloc(1, sizeof *r);
            HANDLE t;
            r->how = c[i].how; r->want = c[i].size;
            t = CreateThread(NULL, 0, rq, r, 0, NULL);
            if (WaitForSingleObject(t, 300)) { strcat(log, "waits "); break; }
            CloseHandle(t);
            shown(r, log + strlen(log));
        }
        GetNumberOfConsoleInputEvents(g_in, &ev);
        ROW("result/last error/count:bytes: %s events_left=%lu", log, ev);
        NEXT_PROCESS();
    }
    for (i = 0; i < 3; i++) {               /* records with single bytes */
        static const char *const n[] = { "cp932.lead_and_trail", "cp932.lead_only", "utf8.three_bytes" };
        static const BYTE b[3][3] = { { 0x82, 0xA0, 0 }, { 0x82, 0, 0 }, { 0xE3, 0x81, 0x82 } };
        INPUT_RECORD r[3], g[8];
        DWORD n2 = 0, m = 0;
        int j, cnt = i == 0 ? 2 : i == 1 ? 1 : 3;
        char o[300] = "";
        if (!CASE("WriteConsoleInputA.%s", n[i])) continue;
        SetConsoleCP(i == 2 ? 65001 : 932); FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, 0);
        memset(r, 0, sizeof r);
        for (j = 0; j < cnt; j++) { r[j].EventType = KEY_EVENT; r[j].Event.KeyEvent.bKeyDown = TRUE; r[j].Event.KeyEvent.wRepeatCount = 1; r[j].Event.KeyEvent.uChar.AsciiChar = (char)b[i][j]; }
        CALL(WriteConsoleInputA(g_in, r, (DWORD)cnt, &n2));
        PeekConsoleInputW(g_in, g, 8, &m);
        for (j = 0; j < (int)m; j++) sprintf(o + strlen(o), " %04X", g[j].Event.KeyEvent.uChar.UnicodeChar);
        ROW("written=%lu records_afterwards=%lu:%s", n2, m, o);
        NEXT_PROCESS();
    }
    {
        static const char *const n[] = { "CancelSynchronousIo.ReadFile", "CancelSynchronousIo.ReadConsoleW", "CancelIoEx.ReadFile", "CancelIoEx.ReadConsoleW", "CloseHandle.ReadConsoleW" };
        for (i = 0; i < 5; i++) {
            Rq *r;
            HANDLE t;
            char o[400] = "still_waiting ", o2[400] = "";
            BOOL b;
            DWORD e;
            if (!CASE("cancelled_line_read.%s", n[i])) continue;
            FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, LN);
            r = calloc(1, sizeof *r); r->how = i == 0 || i == 2 ? 0 : 2; r->want = 32;
            t = CreateThread(NULL, 0, rq, r, 0, NULL);
            Sleep(100); con_type(L"ab"); Sleep(50);
            CALL(i < 2 ? CancelSynchronousIo(t) : i < 4 ? CancelIoEx(g_in, NULL) : (CloseHandle(g_in), 1)); b = (BOOL)g_ret; e = g_err;
            if (!WaitForSingleObject(t, 700)) shown(r, o);
            if (i == 4) g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
            con_type(L"cd\r");
            if (!r->done) { if (!WaitForSingleObject(t, 700)) shown(r, o2); else strcpy(o2, "never"); }
            else { Rq *s = calloc(1, sizeof *s); HANDLE u; s->how = 2; s->want = 32; u = CreateThread(NULL, 0, rq, s, 0, NULL); if (WaitForSingleObject(u, 700)) strcpy(o2, "waits"); else shown(s, o2); }
            g_ret = b; g_err = e;
            ROW("after_the_cancel: %s; after 'cd' and Enter the next read gives: %s", o, o2);
            NEXT_PROCESS();
        }
    }
}
static DWORD WINAPI getch_thread(void *p) { int (__cdecl *f)(void) = (int (__cdecl *)(void))(void *)GetProcAddress(LoadLibraryW(p), "_getch"); return (DWORD)f(); }
static BOOL WINAPI on_ctrl(DWORD c) { return c == CTRL_C_EVENT; }
static void grp_con3(int arg)
{
    static const char *const bn[] = { "null", "noaccess", "readonly" };
    int i, k;
    (void)arg;
    con_open();
    for (i = 0; i < 2; i++) for (k = 0; k < 2; k++) {
        HANDLE t; DWORD c = 0;
        if (!CASE("_getch.%s.Ctrl_C%s", i ? "ucrtbase" : "msvcrt", k ? "_then_a" : "")) continue;
        FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, EC); SetConsoleCtrlHandler(on_ctrl, TRUE);
        con_type(k ? L"\x03" L"a" : L"\x03");
        t = CreateThread(NULL, 0, getch_thread, (void *)(i ? L"ucrtbase.dll" : L"msvcrt.dll"), 0, NULL);
        CALL(WaitForSingleObject(t, 700)); GetExitCodeThread(t, &c);
        ROW("(0: it came back) character=%lX", g_ret ? 0 : c);
        NEXT_PROCESS();
    }
    for (k = 0; k < 3; k++) {
        BYTE *na, *p = guarded(0x4000, 0x4000, &na);
        DWORD old, n = 0;
        HANDLE out;
        void *bad = k == 0 ? NULL : k == 1 ? (void *)na : (void *)p;
        out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        if (k == 2) { strcpy((char *)p, "title"); ((CONSOLE_FONT_INFOEX *)p)->cbSize = 0x656C7469; }
        if (k == 2) VirtualProtect(p, 0x4000, PAGE_READONLY, &old);
        if (CASE("SetConsoleTitleA.%s", bn[k])) { CALL(SetConsoleTitleA(bad)); ROW(NULL); }
        if (CASE("SetConsoleTitleW.%s", bn[k])) { CALL(SetConsoleTitleW(bad)); ROW(NULL); }
        if (CASE("GetConsoleTitleA.%s", bn[k])) { CALL(GetConsoleTitleA(bad, 100)); ROW(NULL); }
        if (CASE("GetCurrentConsoleFontEx.%s", bn[k])) { CALL(GetCurrentConsoleFontEx(out, FALSE, bad)); ROW(NULL); }
        if (CASE("GetConsoleMode.%s", bn[k])) { CALL(GetConsoleMode(g_in, bad)); ROW(NULL); }
        if (CASE("GetConsoleScreenBufferInfo.%s", bn[k])) { CALL(GetConsoleScreenBufferInfo(out, bad)); ROW(NULL); }
        if (CASE("WriteConsoleW.%s", bn[k])) { CALL(WriteConsoleW(out, bad, 3, &n, NULL)); ROW("n=%lu", n); }
        if (CASE("WriteConsoleW.count_%s", bn[k])) { CALL(WriteConsoleW(out, L"x", 1, bad, NULL)); ROW(NULL); }
        for (i = 0; i < 3; i++) {
            static const char *const hn[] = { "null_handle", "event", "console" };
            HANDLE h = i == 0 ? NULL : i == 1 ? CreateEventW(NULL, 1, 0, NULL) : g_in;
            n = 0;
            if (i == 2) { FlushConsoleInputBuffer(g_in); con_type(L"q"); }
            if (CASE("PeekConsoleInputW.%s.buffer_%s", hn[i], bn[k])) { CALL(PeekConsoleInputW(h, bad, 2, &n)); ROW("n=%lu", n); }
            if (CASE("ReadConsoleInputW.%s.buffer_%s", hn[i], bn[k])) { CALL(ReadConsoleInputW(h, bad, 2, &n)); ROW("n=%lu", n); }
            if (i < 2 && CASE("ReadConsoleW.%s.buffer_%s", hn[i], bn[k])) { CALL(ReadConsoleW(h, bad, 2, &n, NULL)); ROW("n=%lu", n); }
        }
    }
    {
        static const char *const n[] = { "event", "null", "INVALID_HANDLE_VALUE", "file", "closed_handle", "CONIN$", "CONIN$_twice", "pseudo_process", "registry_key" };
        PF(BOOL, (WINAPI *cl))(HANDLE) = GET(g_k32, "CloseConsoleHandle"), (WINAPI *vf)(HANDLE) = GET(g_k32, "VerifyConsoleIoHandle");
        for (i = 0; i < 9; i++) for (k = 0; k < 2; k++) {
            HANDLE h = NULL; WCHAR p[MAX_PATH]; DWORD f; BOOL (WINAPI *fn)(HANDLE) = k ? vf : cl;
            if (!CASE("%s.%s", k ? "VerifyConsoleIoHandle" : "CloseConsoleHandle", n[i])) continue;
            if (!fn) { SKIPROW("no_export"); continue; }
            if (i == 0 || i == 4) h = CreateEventW(NULL, 1, 0, NULL);
            if (i == 4) CloseHandle(h);
            if (i == 2) h = INVALID_HANDLE_VALUE;
            if (i == 3) h = mk(path_in(p, L"cc"), 3);
            if (i == 5 || i == 6) h = CreateFileW(L"CONIN$", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
            if (i == 6) fn(h);
            if (i == 7) h = GetCurrentProcess();
            if (i == 8) { HKEY x; RegOpenKeyExW(HKEY_CURRENT_USER, NULL, 0, KEY_READ, &x); h = (HANDLE)x; }
            CALL(fn(h));
            { LONGLONG r = g_ret; DWORD e = g_err; f = 0; g_ret = r; g_err = e; ROW("handle_still_valid=%d", h && i != 2 && i != 7 ? GetHandleInformation(h, &f) : -1); }
            NEXT_PROCESS();
        }
    }
}

/* ==== 137 ==== */
static const WCHAR g_txt[] = L"a\x00E9\x4E2D" L"b";     /* UTF-8: 61 | C3 A9 | E4 B8 AD | 62 */
static void grp_acp_manifest(int arg)
{
    static const char m[] = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">"
        "<application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility>\r\n<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>"
        "<activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">UTF-8</activeCodePage></windowsSettings></application>\r\n</assembly>\r\n";
    WCHAR p[MAX_PATH];
    HANDLE h;
    DWORD n = 0;
    (void)arg;
    if (!CASE("write")) return;
    h = CreateFileW(path_in(p, L"laa.exe.manifest"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CALL(WriteFile(h, m, sizeof m - 1, &n, NULL));
    CloseHandle(h);
    ROW("complete=%d", n == sizeof m - 1);
}
static const char *const an[] = { "WideCharToMultiByte", "GetWindowTextA", "GetWindowTextA.edit", "WM_GETTEXT.edit", "GetDlgItemTextA", "GetClassNameA", "GetMenuStringA", "GetMenuItemInfoA", "GetEnvironmentVariableA", "GetAtomNameA", "GlobalGetAtomNameA", "GetPrivateProfileStringA", "RegQueryValueExA", "RegEnumKeyExA", "SHRegGetUSValueA", "SHGetValueA", "SHUnicodeToAnsi", "UrlEscapeA_of_W_is_not_here", "StrRetToBufA", "LVM_GETITEMTEXTA", "TVM_GETITEMA", "TCM_GETITEMA", "SB_GETTEXTA", "HDM_GETITEMA", "LB_GETTEXT", "CB_GETLBTEXT", "EM_GETLINE", "InternetQueryOptionA.USER_AGENT", "InternetCanonicalizeUrlA", "GetClipboardFormatNameA", "GetUserObjectInformationA", "GetModuleFileNameA", "GetTempFileNameA_is_not_here", "GetFullPathNameA", "GetCurrentDirectoryA", "FormatMessageA", "GetTextFaceA", "GetConsoleTitleA", "VerQueryValueA_is_not_here", "GetPrinterDriverDirectoryA", "WNetGetConnectionA", "wsprintfA", "wnsprintfA", "snprintf.msvcrt" };
static HWND w_top, w_edit, w_ctl[6];
static void acp_setup(void)
{
    static WCHAR t[] = L"a\x00E9\x4E2D" L"b";
    HINSTANCE hi = GetModuleHandleW(NULL);
    INITCOMMONCONTROLSEX ic = { sizeof ic, ICC_WIN95_CLASSES };
    WNDCLASSW wc;
    LVITEMW li; TVINSERTSTRUCTW ti; TCITEMW tc; HDITEMW hd;
    HKEY k;
    WCHAR p[MAX_PATH], q[MAX_PATH];
    InitCommonControlsEx(&ic);
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = DefWindowProcW; wc.hInstance = hi; wc.lpszClassName = g_txt; RegisterClassW(&wc);
    w_top = CreateWindowExW(0, g_txt, g_txt, WS_POPUP, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    w_edit = CreateWindowExW(0, L"EDIT", g_txt, WS_CHILD, 0, 0, 50, 20, w_top, (HMENU)7, hi, NULL);
    w_ctl[0] = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_LIST, 0, 0, 50, 50, w_top, (HMENU)8, hi, NULL);
    w_ctl[1] = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 50, 50, w_top, (HMENU)9, hi, NULL);
    w_ctl[2] = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD, 0, 0, 50, 50, w_top, (HMENU)10, hi, NULL);
    w_ctl[3] = CreateWindowExW(0, STATUSCLASSNAMEW, g_txt, WS_CHILD, 0, 0, 50, 50, w_top, (HMENU)11, hi, NULL);
    w_ctl[4] = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD, 0, 0, 50, 50, w_top, (HMENU)12, hi, NULL);
    w_ctl[5] = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 50, 50, w_top, (HMENU)13, hi, NULL);
    memset(&li, 0, sizeof li); li.mask = LVIF_TEXT; li.pszText = t; SendMessageW(w_ctl[0], LVM_INSERTITEMW, 0, (LPARAM)&li);
    memset(&ti, 0, sizeof ti); ti.item.mask = TVIF_TEXT; ti.item.pszText = t; SendMessageW(w_ctl[1], TVM_INSERTITEMW, 0, (LPARAM)&ti);
    memset(&tc, 0, sizeof tc); tc.mask = TCIF_TEXT; tc.pszText = t; SendMessageW(w_ctl[2], TCM_INSERTITEMW, 0, (LPARAM)&tc);
    memset(&hd, 0, sizeof hd); hd.mask = HDI_TEXT; hd.pszText = t; SendMessageW(w_ctl[4], HDM_INSERTITEMW, 0, (LPARAM)&hd);
    SendMessageW(w_ctl[5], LB_ADDSTRING, 0, (LPARAM)t);
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440acp", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    RegSetValueExW(k, L"v", 0, REG_SZ, (const BYTE *)g_txt, sizeof g_txt);
    { HKEY s; if (!RegCreateKeyExW(k, g_txt, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &s, NULL)) RegCloseKey(s); }
    RegCloseKey(k);
    SetEnvironmentVariableW(L"Q1440ACP", g_txt);
    WritePrivateProfileStringW(NULL, NULL, NULL, NULL);
    { HANDLE h = CreateFileW(path_in(p, L"acp.ini"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD n; static const WCHAR bom[] = L"\xFEFF[s]\r\nk="; WriteFile(h, bom, sizeof bom - 2, &n, NULL); WriteFile(h, g_txt, sizeof g_txt - 2, &n, NULL); WriteFile(h, L"\r\n", 4, &n, NULL); CloseHandle(h); }
    _snwprintf(q, MAX_PATH, L"%ls\\%ls", g_dir, g_txt); CreateDirectoryW(q, NULL);
    SetConsoleTitleW(g_txt);
}
/* fills b (n bytes) through API a; the result, SKIP: -999 */
static LONGLONG ansi(int a, char *b, int n)
{
    static HMENU mn;
    static HINTERNET hi;
    static HDC dc;
    char p[MAX_PATH], q[MAX_PATH];
    DWORD z = (DWORD)n, y;
    HKEY k;
    LONG e;
    switch (a) {
    case 0: return WideCharToMultiByte(CP_ACP, 0, g_txt, -1, b, n, NULL, NULL);
    case 1: return GetWindowTextA(w_top, b, n);
    case 2: return GetWindowTextA(w_edit, b, n);
    case 3: return SendMessageA(w_edit, WM_GETTEXT, (WPARAM)n, (LPARAM)b);
    case 4: return GetDlgItemTextA(w_top, 7, b, n);
    case 5: return GetClassNameA(w_top, b, n);
    case 6: if (!mn) { mn = CreateMenu(); AppendMenuW(mn, MF_STRING, 5, g_txt); } return GetMenuStringA(mn, 5, b, n, MF_BYCOMMAND);
    case 7: { MENUITEMINFOA m; if (!mn) { mn = CreateMenu(); AppendMenuW(mn, MF_STRING, 5, g_txt); } memset(&m, 0, sizeof m); m.cbSize = sizeof m; m.fMask = MIIM_STRING; m.dwTypeData = b; m.cch = (UINT)n; e = GetMenuItemInfoA(mn, 5, FALSE, &m); return e * 100 + m.cch; }
    case 8: return GetEnvironmentVariableA("Q1440ACP", b, (DWORD)n);
    case 9: return GetAtomNameA(AddAtomW(g_txt), b, n);
    case 10: { ATOM t = GlobalAddAtomW(g_txt); LONGLONG r = GlobalGetAtomNameA(t, b, n); DWORD ge = GetLastError(); GlobalDeleteAtom(t); SetLastError(ge); return r; }
    case 11: { WCHAR w[MAX_PATH]; WideCharToMultiByte(CP_ACP, 0, path_in(w, L"acp.ini"), -1, p, MAX_PATH, NULL, NULL); return GetPrivateProfileStringA("s", "k", "", b, (DWORD)n, p); }
    case 12: RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440acp", 0, KEY_READ, &k); e = RegQueryValueExA(k, "v", NULL, NULL, (BYTE *)b, &z); RegCloseKey(k); return e * 100LL + z;
    case 13: RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440acp", 0, KEY_READ, &k); e = RegEnumKeyExA(k, 0, b, &z, NULL, NULL, NULL, NULL); RegCloseKey(k); return e * 100LL + z;
    case 14: e = SHRegGetUSValueA("Software\\Q1440acp", "v", &y, b, &z, FALSE, NULL, 0); return e * 100LL + z;
    case 15: e = (LONG)SHGetValueA(HKEY_CURRENT_USER, "Software\\Q1440acp", "v", &y, b, &z); return e * 100LL + z;
    case 16: return SHUnicodeToAnsi(g_txt, b, n);
    case 18: { STRRET s; s.uType = STRRET_WSTR; SHStrDupW(g_txt, &s.pOleStr); return (LONG)StrRetToBufA(&s, NULL, b, (UINT)n); }
    case 19: { LVITEMA l; memset(&l, 0, sizeof l); l.pszText = b; l.cchTextMax = n; return SendMessageA(w_ctl[0], LVM_GETITEMTEXTA, 0, (LPARAM)&l); }
    case 20: { TVITEMA t; memset(&t, 0, sizeof t); t.mask = TVIF_TEXT; t.hItem = (HTREEITEM)SendMessageW(w_ctl[1], TVM_GETNEXTITEM, TVGN_ROOT, 0); t.pszText = b; t.cchTextMax = n; return SendMessageA(w_ctl[1], TVM_GETITEMA, 0, (LPARAM)&t); }
    case 21: { TCITEMA t; memset(&t, 0, sizeof t); t.mask = TCIF_TEXT; t.pszText = b; t.cchTextMax = n; return SendMessageA(w_ctl[2], TCM_GETITEMA, 0, (LPARAM)&t); }
    case 22: return n > 10 ? SendMessageA(w_ctl[3], SB_GETTEXTA, 0, (LPARAM)b) : -999;      /* takes no size */
    case 23: { HDITEMA t; memset(&t, 0, sizeof t); t.mask = HDI_TEXT; t.pszText = b; t.cchTextMax = n; return SendMessageA(w_ctl[4], HDM_GETITEMA, 0, (LPARAM)&t); }
    case 24: return n > 10 ? SendMessageA(w_ctl[5], LB_GETTEXT, 0, (LPARAM)b) : -999;
    case 26: if (n < 2) return -999; *(WORD *)b = (WORD)n; return SendMessageA(w_edit, EM_GETLINE, 0, (LPARAM)b);
    case 27: if (!hi) hi = InternetOpenW(g_txt, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0); e = InternetQueryOptionA(hi, INTERNET_OPTION_USER_AGENT, b, &z); return e * 100LL + z;
    case 28: e = InternetCanonicalizeUrlA("http://h/a\xC3\xA9", b, &z, ICU_NO_ENCODE); return e * 100LL + z;
    case 29: return GetClipboardFormatNameA(RegisterClipboardFormatW(g_txt), b, n);
    case 30: { HDESK d = GetThreadDesktop(GetCurrentThreadId()); e = GetUserObjectInformationA(d, UOI_NAME, b, (DWORD)n, &y); return e * 100LL + y; }
    case 33: return GetFullPathNameA("C:\\a\xC3\xA9", (DWORD)n, b, NULL);
    case 34: { WCHAR w[MAX_PATH]; _snwprintf(w, MAX_PATH, L"%ls\\%ls", g_dir, g_txt); SetCurrentDirectoryW(w); return GetCurrentDirectoryA((DWORD)n, b); }
    case 35: return FormatMessageA(FORMAT_MESSAGE_FROM_STRING, "a\xC3\xA9\xE4\xB8\xAD" "b", 0, 0, b, (DWORD)n, NULL);
    case 36: if (!dc) { dc = CreateCompatibleDC(NULL); SelectObject(dc, CreateFontW(10, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, g_txt)); } return GetTextFaceA(dc, n, b);
    case 37: return GetConsoleTitleA(b, (DWORD)n);
    case 41: return n > 10 ? wsprintfA(b, "%ls", g_txt) : -999;
    case 42: return wnsprintfA(b, n, "%ls", g_txt);
    case 43: { int (__cdecl *f)(char *, size_t, const char *, ...) = (int (__cdecl *)(char *, size_t, const char *, ...))(void *)GetProcAddress(LoadLibraryW(L"msvcrt.dll"), "_snprintf"); return f(b, (size_t)n, "%ls", g_txt); }
    }
    (void)q;
    return -999;
}
static void grp_acp(int arg)
{
    int i, n, j;
    (void)arg;
    INFO("start", "GetACP=%u; the text in bytes: 61 | C3A9 | E4B8AD | 62 | 00; every entry: size of the buffer -> result/last error, all bytes that changed (the buffer is full of FF)", GetACP());
    acp_setup();
    for (i = 0; i < (int)(sizeof an / sizeof *an); i++) {
        char o[1500] = "";
        int k = 0;
        if (strstr(an[i], "_is_not_here")) continue;
        if (!CASE("%s.%s", arg ? "utf8" : "system_code_page", an[i])) continue;
        for (n = 1; n < 21; n += n < 8 ? 1 : 12) {
            BYTE b[64];
            int top = -1;
            memset(b, 0xFF, sizeof b);
            CALL(ansi(i, (char *)b, n));
            if (g_ret == -999) { k += snprintf(o + k, sizeof o - (size_t)k, " %d->-", n); continue; }
            for (j = 0; j < 40; j++) if (b[j] != 0xFF) top = j;
            if (g_exc) { k += snprintf(o + k, sizeof o - (size_t)k, " %d->exception", n); continue; }
            k += snprintf(o + k, sizeof o - (size_t)k, g_err == SEED ? " %d->%lld/kept:" : " %d->%lld/%lu:", n, (long long)g_ret, g_err);
            for (j = 0; j <= top; j++) k += snprintf(o + k, sizeof o - (size_t)k, "%02X", b[j]);
        }
        g_ret = 0; g_err = SEED; g_exc = 0;
        ROW("%s", o);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Q1440acp");
}

static const Group groups[] = {
    { "con2_env", grp_env, 0, 0, 5000 },
    { "con2", grp_con2, 0, 0, 40000 },
    { "con3", grp_con3, 0, 0, 25000 },
    { "acp_manifest", grp_acp_manifest, 0, 0, 5000 },
    { "acp", grp_acp, 1, 2, 10000 },
    { "acp.system", grp_acp, 0, 0, 10000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440con2"); }
