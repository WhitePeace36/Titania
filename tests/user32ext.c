/* user32: string/menu/accelerator resources, menus, the clipboard, message time and position. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static WPARAM last_command; static int clip_updates;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND) last_command = w;
    if (m == WM_CLIPBOARDUPDATE) clip_updates++;
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    /* strings */
    WCHAR buf[64];
    CHECK(LoadStringW(inst, 1, buf, 64) == 5 && !wcscmp(buf, L"Hello"));
    CHECK(LoadStringW(inst, 17, buf, 64) == 9 && !wcscmp(buf, L"Seventeen"));   /* the second bundle */
    CHECK(LoadStringW(inst, 2, buf, 4) == 3 && !wcscmp(buf, L"Wor"));
    CHECK(LoadStringW(inst, 3, buf, 64) == 0 && buf[0] == 0);
    const WCHAR *raw = NULL;
    CHECK(LoadStringW(inst, 2, (LPWSTR)&raw, 0) == 12 && raw && !wcsncmp(raw, L"World string", 12));
    char abuf[64];
    CHECK(LoadStringA(inst, 1, abuf, 64) == 5 && !strcmp(abuf, "Hello"));

    /* menus from resources */
    HMENU m = LoadMenuW(inst, MAKEINTRESOURCEW(100));
    CHECK(m && IsMenu(m) && GetMenuItemCount(m) == 2);
    HMENU file = GetSubMenu(m, 0);
    CHECK(file && GetMenuItemCount(file) == 3 && GetMenuItemID(m, 0) == (UINT)-1 && GetMenuItemID(m, 1) == 1003);
    CHECK(GetMenuItemID(file, 0) == 1001 && GetMenuStringW(m, 1001, buf, 64, MF_BYCOMMAND) == 12 && !wcscmp(buf, L"&Open\tCtrl+O"));
    CHECK(GetMenuState(file, 1, MF_BYPOSITION) & MF_SEPARATOR);
    CHECK(GetMenuState(m, 1002, MF_BYCOMMAND) & MF_GRAYED);
    HMENU ex = LoadMenuW(inst, MAKEINTRESOURCEW(101));
    HMENU edit = ex ? GetSubMenu(ex, 0) : NULL;
    CHECK(edit && GetMenuItemCount(edit) == 2 && (GetMenuState(ex, 2001, MF_BYCOMMAND) & MF_CHECKED) && !(GetMenuState(ex, 2002, MF_BYCOMMAND) & MF_CHECKED));
    MENUITEMINFOW mi = { sizeof mi }; mi.fMask = MIIM_ID | MIIM_SUBMENU;
    CHECK(GetMenuItemInfoW(ex, 0, TRUE, &mi) && mi.wID == 200 && mi.hSubMenu == edit);

    /* menus built at run time */
    HMENU p = CreatePopupMenu();
    CHECK(AppendMenuW(p, MF_STRING, 10, L"Ten") && AppendMenuW(p, MF_STRING, 30, L"Thirty"));
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID | MIIM_STRING | MIIM_DATA; mi.wID = 20; mi.dwTypeData = (LPWSTR)L"Twenty"; mi.dwItemData = 0x1234;
    CHECK(InsertMenuItemW(p, 1, TRUE, &mi));
    CHECK(GetMenuItemCount(p) == 3 && GetMenuItemID(p, 1) == 20);
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_STRING | MIIM_DATA;
    CHECK(GetMenuItemInfoW(p, 20, FALSE, &mi) && mi.cch == 6 && mi.dwItemData == 0x1234);   /* length query */
    mi.dwTypeData = buf; mi.cch = 64;
    CHECK(GetMenuItemInfoW(p, 20, FALSE, &mi) && !wcscmp(buf, L"Twenty"));
    CHECK(CheckMenuRadioItem(p, 0, 2, 1, MF_BYPOSITION) && (GetMenuState(p, 20, MF_BYCOMMAND) & MF_CHECKED) && !(GetMenuState(p, 10, MF_BYCOMMAND) & MF_CHECKED));
    CHECK(EnableMenuItem(p, 30, MF_GRAYED) == MF_ENABLED && EnableMenuItem(p, 30, MF_ENABLED) == MF_GRAYED);
    CHECK(SetMenuDefaultItem(p, 30, FALSE) && GetMenuDefaultItem(p, FALSE, 0) == 30 && GetMenuDefaultItem(p, TRUE, 0) == 2);
    MENUINFO inf = { sizeof inf }; inf.fMask = MIM_MENUDATA; inf.dwMenuData = 77;
    CHECK(SetMenuInfo(p, &inf));
    inf.dwMenuData = 0;
    CHECK(GetMenuInfo(p, &inf) && inf.dwMenuData == 77);
    CHECK(DeleteMenu(p, 10, MF_BYCOMMAND) && GetMenuItemCount(p) == 2 && !DeleteMenu(p, 10, MF_BYCOMMAND));
    CHECK(DestroyMenu(p) && !IsMenu(p));

    /* a window with a menu, accelerators */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"TitaniaUser32Ext"; wc.hInstance = inst;
    CHECK(RegisterClassW(&wc));
    WNDCLASSW got = { 0 };
    CHECK(GetClassInfoW(inst, L"TitaniaUser32Ext", &got) && got.lpfnWndProc == proc);
    HWND w = CreateWindowExW(0, L"TitaniaUser32Ext", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK(w && SetMenu(w, m) && GetMenu(w) == m);
    HMENU sys = GetSystemMenu(w, FALSE);
    CHECK(sys && GetMenuState(sys, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1 && GetSystemMenu(w, FALSE) == sys);
    HACCEL acc = LoadAcceleratorsW(inst, MAKEINTRESOURCEW(102));
    ACCEL ae[4];
    CHECK(acc && CopyAcceleratorTableW(acc, NULL, 0) == 2 && CopyAcceleratorTableW(acc, ae, 4) == 2 && ae[0].cmd == 1001 && (ae[0].fVirt & FVIRTKEY) && (ae[0].fVirt & FCONTROL));
    CHECK(ae[1].cmd == 1002);   /* "^Q": windres stores VIRTKEY|CONTROL 'Q', Microsoft's rc the character 0x11 */
    ACCEL chars[1] = { { 0, 'q', 1004 } };   /* an ASCII accelerator: matched on WM_CHAR */
    HACCEL acc2 = CreateAcceleratorTableW(chars, 1);
    MSG msg = { w, WM_CHAR, 'q', 0 };
    CHECK(acc2 && TranslateAcceleratorW(w, acc2, &msg) == 1 && LOWORD(last_command) == 1004 && HIWORD(last_command) == 1);
    msg.wParam = 'x';
    CHECK(TranslateAcceleratorW(w, acc2, &msg) == 0);
    msg.message = WM_KEYDOWN; msg.wParam = 'O';   /* Ctrl is not held: the Ctrl+O entry does not fire */
    CHECK(TranslateAcceleratorW(w, acc, &msg) == 0);
    CHECK(DestroyAcceleratorTable(acc) && DestroyAcceleratorTable(acc2));

    /* clipboard */
    CHECK(AddClipboardFormatListener(w));
    DWORD seq = GetClipboardSequenceNumber();
    CHECK(OpenClipboard(w) && EmptyClipboard());
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16);
    memcpy(GlobalLock(g), L"Titania", 16); GlobalUnlock(g);
    CHECK(SetClipboardData(CF_UNICODETEXT, g) == g);
    CHECK(CloseClipboard() && !CloseClipboard());
    CHECK(GetClipboardSequenceNumber() != seq && GetClipboardOwner() == w);
    pump();
    CHECK(clip_updates == 1);
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(CF_TEXT));
    CHECK(OpenClipboard(NULL));
    HANDLE t = GetClipboardData(CF_TEXT);
    CHECK(t && !strcmp((const char *)GlobalLock(t), "Titania"));
    if (t) GlobalUnlock(t);
    UINT f = EnumClipboardFormats(0); int nf = 0;
    while (f) { nf++; f = EnumClipboardFormats(f); }
    CHECK(nf == CountClipboardFormats() && nf >= 1);
    CHECK(CloseClipboard());
    UINT cf = RegisterClipboardFormatW(L"Titania Format");
    CHECK(cf >= 0xC000 && RegisterClipboardFormatW(L"TITANIA format") == cf && RegisterClipboardFormatA("Other") != cf);
    CHECK(GetClipboardFormatNameW(cf, buf, 64) == 14 && !wcscmp(buf, L"Titania Format"));
    CHECK(RemoveClipboardFormatListener(w));

    /* message time and position follow the last retrieved message */
    PostMessageW(w, WM_USER, 0, 0);
    Sleep(5);
    MSG pm;
    CHECK(PeekMessageW(&pm, w, WM_USER, WM_USER, PM_REMOVE) && GetMessageTime() == (LONG)pm.time && pm.time != 0);
    DWORD pos = GetMessagePos();
    CHECK((short)LOWORD(pos) == pm.pt.x && (short)HIWORD(pos) == pm.pt.y);

    /* version resources: our own (RT_VERSION in the file) and a builtin DLL's (synthesised) */
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    DWORD vh, vs = GetFileVersionInfoSizeW(self, &vh);
    CHECK(vs > 0);
    void *vb = malloc(vs);
    CHECK(GetFileVersionInfoW(self, 0, vs, vb));
    VS_FIXEDFILEINFO *ffi = NULL; UINT fl = 0;
    CHECK(VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) && fl == sizeof *ffi && ffi->dwSignature == 0xFEEF04BD && ffi->dwFileVersionMS == 0x10002 && ffi->dwFileVersionLS == 0x30004);
    WCHAR *pn = NULL; UINT pl = 0;
    CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductName", (void **)&pn, &pl) && !wcscmp(pn, L"Titania Test"));
    char *pa = NULL;
    CHECK(VerQueryValueA(vb, "\\StringFileInfo\\040904b0\\FileVersion", (void **)&pa, &pl) && !strcmp(pa, "1.2.3.4"));
    WORD *tr = NULL;
    CHECK(VerQueryValueW(vb, L"\\VarFileInfo\\Translation", (void **)&tr, &pl) && pl == 4 && tr[0] == 0x409 && tr[1] == 1200);
    CHECK(!VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\Missing", (void **)&pn, &pl));
    free(vb);
    vs = GetFileVersionInfoSizeW(L"kernel32.dll", &vh);
    CHECK(vs > 0);
    vb = malloc(vs);
    CHECK(GetFileVersionInfoW(L"kernel32.dll", 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) && HIWORD(ffi->dwFileVersionMS) == 10);
    free(vb);
    CHECK(!GetFileVersionInfoSizeW(L"C:\\no\\such\\file.dll", &vh));

    DestroyWindow(w);
    DestroyMenu(m); DestroyMenu(ex);
    if (!fails) printf("USER32EXT OK\n");
    return fails;
}
