/* The window procedure of a system class as a program reads it (GetClassInfoEx, GetClassLongPtr, GetWindowLongPtr) is
 * code inside the image of the DLL that owns the class, as on Windows: VirtualQuery says MEM_IMAGE, executable,
 * AllocationBase == the module. Before: Titania's host code address, which VirtualQuery reported as MEM_FREE (a
 * protector that checks the STATIC procedure that way reported a detection). The pointer round-trips: subclassing and
 * handing on through CallWindowProcA/W, calling it directly, superclassing, setting it back. */
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* p is code in module mod's image */
static BOOL in_image(const void *p, HMODULE mod)
{
    MEMORY_BASIC_INFORMATION mi;
    HMODULE at = NULL;
    if (!p || ((ULONG_PTR)p >> 16) == 0xFFFF) return FALSE;   /* a procedure handle is no address */
    if (VirtualQuery(p, &mi, sizeof mi) != sizeof mi) return FALSE;
    if (mi.State != MEM_COMMIT || mi.Type != MEM_IMAGE) return FALSE;
    if (mi.Protect != PAGE_EXECUTE_READ && mi.Protect != PAGE_EXECUTE) return FALSE;
    if (mod && mi.AllocationBase != (void *)mod) return FALSE;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const WCHAR *)p, &at)) return FALSE;
    return !mod || at == mod;
}

static WNDPROC old_proc;
static int sub_seen;
static BOOL sub_wide;
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT || m == WM_GETTEXT || m == WM_GETTEXTLENGTH) sub_seen++;
    return sub_wide ? CallWindowProcW(old_proc, h, m, w, l) : CallWindowProcA(old_proc, h, m, w, l);
}
static int hook_seen, hook_bad;
static HWND hook_wnd;
static LRESULT CALLBACK cwp_hook(int code, WPARAM w, LPARAM l)
{
    const CWPSTRUCT *s = (const CWPSTRUCT *)l;
    if (code == HC_ACTION && s->hwnd == hook_wnd && s->message == WM_GETTEXTLENGTH) {
        hook_seen++;
        /* the window the hook sees is the one whose procedure is about to run: the same image address */
        if (!in_image((const void *)GetWindowLongPtrW(s->hwnd, GWLP_WNDPROC), NULL) || !IsWindow(s->hwnd)) hook_bad++;
    }
    return CallNextHookEx(NULL, code, w, l);
}

/* one class of module mod; unicode: what IsWindowUnicode says (a system class: its creating API's kind); text: the class keeps window text (WM_SETTEXT/WM_GETTEXT round trip through its procedure) */
static void test_class(const char *cls, HMODULE mod, BOOL text, BOOL wide_made, BOOL unicode)
{
    WCHAR wcls[64];
    WNDCLASSEXA ca = { sizeof ca };
    WNDCLASSEXW cw = { sizeof cw };
    HWND parent, h;
    WNDPROC pw, pa, cpw, cpa;
    char a[32];
    WCHAR w[32];
    MultiByteToWideChar(CP_ACP, 0, cls, -1, wcls, 64);
    printf("  %s (%s)\n", cls, wide_made ? "W" : "A"); fflush(stdout);
    CHECK(GetClassInfoExA(NULL, cls, &ca) && in_image((const void *)ca.lpfnWndProc, mod));
    CHECK(GetClassInfoExW(NULL, wcls, &cw) && in_image((const void *)cw.lpfnWndProc, mod));
    parent = CreateWindowExA(0, "wp575", "p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    h = wide_made ? CreateWindowExW(0, wcls, L"one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, parent, NULL, NULL, NULL)
                  : CreateWindowExA(0, cls, "one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, parent, NULL, NULL, NULL);
    CHECK(parent && h);
    if (!h) { DestroyWindow(parent); return; }
    /* both kinds of every getter: an address in the module, never a procedure handle or host memory */
    pw = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC); pa = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    cpw = (WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC); cpa = (WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC);
    CHECK(in_image((const void *)pw, mod)); CHECK(in_image((const void *)pa, mod));
    CHECK(in_image((const void *)cpw, mod)); CHECK(in_image((const void *)cpa, mod));
    CHECK(cpw == cw.lpfnWndProc && cpa == ca.lpfnWndProc);
    CHECK(pw == (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC));   /* created once: the same address every time */
    CHECK(IsWindowUnicode(h) == unicode);
    /* called directly as a function, and through CallWindowProcA/W */
    if (text) {
        CHECK(pw(h, WM_GETTEXTLENGTH, 0, 0) == 3);
        CHECK(CallWindowProcW(pw, h, WM_GETTEXTLENGTH, 0, 0) == 3 && CallWindowProcA(pa, h, WM_GETTEXTLENGTH, 0, 0) == 3);
        w[0] = 0; CHECK(CallWindowProcW(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 3 && !lstrcmpW(w, L"one"));
        a[0] = 0; CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 32, (LPARAM)a) == 3 && !strcmp(a, "one"));
    } else {
        pw(h, WM_NULL, 0, 0); CallWindowProcW(pw, h, WM_NULL, 0, 0); CallWindowProcA(pa, h, WM_NULL, 0, 0);
    }
    /* WH_CALLWNDPROC sees the window with the same procedure */
    {
        HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook, NULL, GetCurrentThreadId());
        hook_seen = hook_bad = 0; hook_wnd = h;
        SendMessageW(h, WM_GETTEXTLENGTH, 0, 0);
        CHECK(hk && hook_seen == 1 && !hook_bad);
        UnhookWindowsHookEx(hk);
    }
    /* subclass with the W API, hand on through CallWindowProcW; then with the A API through CallWindowProcA */
    for (int wide = 1; wide >= 0; wide--) {
        WNDPROC prev;
        sub_wide = wide; sub_seen = 0;
        old_proc = wide ? (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)sub_proc) : (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)sub_proc);
        CHECK(in_image((const void *)old_proc, mod));
        CHECK(old_proc == (wide ? pw : pa));
        CHECK((WNDPROC)(wide ? GetWindowLongPtrW(h, GWLP_WNDPROC) : GetWindowLongPtrA(h, GWLP_WNDPROC)) == sub_proc);
        CHECK(in_image((const void *)GetClassLongPtrW(h, GCLP_WNDPROC), mod));   /* the class keeps its own */
        if (text) {
            CHECK(wide ? SetWindowTextW(h, L"zwei") : SetWindowTextA(h, "zwei"));
            a[0] = 0; CHECK(GetWindowTextA(h, a, 32) == 4 && !strcmp(a, "zwei"));
            w[0] = 0; CHECK(GetWindowTextW(h, w, 32) == 4 && !lstrcmpW(w, L"zwei"));
            CHECK(sub_seen >= 3);
            CHECK(wide ? SetWindowTextW(h, L"one") : SetWindowTextA(h, "one"));
        } else {
            SendMessageW(h, WM_NULL, 0, 0); SendMessageA(h, WM_NULL, 0, 0);
        }
        /* setting the old procedure back gives the subclass, and the window reads its image address again */
        prev = wide ? (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old_proc) : (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)old_proc);
        CHECK(prev == sub_proc);
        CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == pw && (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC) == pa);
        if (text) { w[0] = 0; CHECK(GetWindowTextW(h, w, 32) == 3 && !lstrcmpW(w, L"one")); }
    }
    DestroyWindow(parent);
}

/* a superclass: the system procedure from GetClassInfo registered under a new name, and through SetClassLongPtr */
static void test_superclass(void)
{
    WNDCLASSEXW c = { sizeof c };
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HWND h;
    WCHAR w[16];
    WNDPROC sys, old;
    printf("  superclass\n");
    CHECK(GetClassInfoExW(NULL, L"EDIT", &c));
    sys = c.lpfnWndProc;
    c.lpszClassName = L"wp575edit"; c.hInstance = GetModuleHandleW(NULL); c.style &= ~CS_GLOBALCLASS;
    CHECK(RegisterClassExW(&c));
    h = CreateWindowExW(0, L"wp575edit", L"abc", WS_POPUP, 0, 0, 100, 30, NULL, NULL, c.hInstance, NULL);
    CHECK(h != NULL);
    CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == sys && (WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC) == sys);
    CHECK(in_image((const void *)GetWindowLongPtrW(h, GWLP_WNDPROC), u32));
    w[0] = 0; CHECK(GetWindowTextW(h, w, 16) == 3 && !lstrcmpW(w, L"abc"));
    CHECK(SendMessageW(h, EM_GETLIMITTEXT, 0, 0) > 0);   /* it is an edit control */
    /* SetClassLongPtr: the old value is the image address, an application procedure and back */
    old = (WNDPROC)SetClassLongPtrW(h, GCLP_WNDPROC, (LONG_PTR)DefWindowProcW);
    CHECK(old == sys);
    CHECK((WNDPROC)SetClassLongPtrW(h, GCLP_WNDPROC, (LONG_PTR)sys) == (WNDPROC)DefWindowProcW);
    CHECK((WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC) == sys);
    DestroyWindow(h);
    CHECK(UnregisterClassW(L"wp575edit", c.hInstance));
}

/* what is not a window: errors as before, nothing to read */
static void test_misuse(void)
{
    WNDCLASSEXA c = { sizeof c };
    printf("  misuse\n");
    SetLastError(0xdead); CHECK(!GetWindowLongPtrW(NULL, GWLP_WNDPROC) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead); CHECK(!GetClassLongPtrW(NULL, GCLP_WNDPROC) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead); CHECK(!GetClassInfoExA(NULL, "wp575-no-such-class", &c) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST);
    SetLastError(0xdead); CHECK(!SetWindowLongPtrW(NULL, GWLP_WNDPROC, (LONG_PTR)DefWindowProcW) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(CallWindowProcW(NULL, NULL, WM_NULL, 0, 0) == 0);
    /* an application's own procedure stays the pointer it registered */
    {
        HWND h = CreateWindowExA(0, "wp575", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(h && (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC) == DefWindowProcA && (WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC) == DefWindowProcA);
        CHECK(in_image((const void *)DefWindowProcA, NULL) && in_image((const void *)DefWindowProcW, NULL) && in_image((const void *)DefDlgProcW, NULL));
        DestroyWindow(h);
    }
}

/* a builtin dialog: the message box's DWLP_DLGPROC is an address in user32, read from a timer while the box is up */
static int box_checked;
static void CALLBACK box_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    HWND box = FindWindowA("#32770", "wp575box");
    (void)h; (void)m; (void)t;
    KillTimer(NULL, id);
    if (!box) return;
    box_checked = 1 + in_image((const void *)GetWindowLongPtrW(box, DWLP_DLGPROC), GetModuleHandleA("user32.dll"));
    CHECK(in_image((const void *)GetWindowLongPtrW(box, GWLP_WNDPROC), NULL));
    PostMessageA(box, WM_COMMAND, IDOK, 0);
}

int main(void)
{
    static const char *const user[] = { "STATIC", "BUTTON", "EDIT", "LISTBOX", "COMBOBOX", "SCROLLBAR", "ComboLBox" };
    static const char *const comctl[] = { "SysListView32", "SysHeader32", "SysTreeView32", "msctls_progress32", "msctls_statusbar32",
        "msctls_trackbar32", "msctls_updown32", "msctls_hotkey32", "tooltips_class32", "ToolbarWindow32", "SysTabControl32", "SysLink" };
    WNDCLASSA wc = { 0 };
    WNDCLASSEXA ci = { sizeof ci };
    HMODULE u32 = GetModuleHandleA("user32.dll"), cc, re;
    INITCOMMONCONTROLSEX icc = { sizeof icc, 0xFFFF };
    wc.lpfnWndProc = DefWindowProcA; wc.lpszClassName = "wp575"; wc.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&wc));
    printf("user32\n");
    for (unsigned i = 0; i < sizeof user / sizeof *user; i++)
        for (int wide = 0; wide < 2; wide++) test_class(user[i], u32, i < 3, wide, wide);
    /* the dialog and menu classes: the dialog procedure is DefDlgProc (an export, which user32 forwards to ntdll as
     * Windows does), the menu's an unnamed one */
    CHECK(GetClassInfoExA(NULL, "#32770", &ci) && in_image((const void *)ci.lpfnWndProc, NULL));
    CHECK(GetClassInfoExA(NULL, "#32768", &ci) && in_image((const void *)ci.lpfnWndProc, u32));
    printf("comctl32\n");
    cc = LoadLibraryA("comctl32.dll");
    CHECK(cc && InitCommonControlsEx(&icc));
    for (unsigned i = 0; i < sizeof comctl / sizeof *comctl; i++)
        for (int wide = 0; wide < 2; wide++) test_class(comctl[i], cc, FALSE, wide, TRUE);   /* comctl32 registers Unicode classes */
    /* a class comctl32 registers without a procedure of its own is a default procedure: an image address too */
    CHECK(GetClassInfoExA(NULL, "ReBarWindow32", &ci) && in_image((const void *)ci.lpfnWndProc, NULL));
    printf("richedit\n");
    re = LoadLibraryA("riched20.dll");
    CHECK(re != NULL);
    test_class("RichEdit20W", re, TRUE, TRUE, TRUE); test_class("RichEdit20A", re, TRUE, FALSE, FALSE);
    re = LoadLibraryA("msftedit.dll");
    CHECK(re != NULL);
    test_class("RICHEDIT50W", re, TRUE, TRUE, TRUE);
    re = LoadLibraryA("riched32.dll");
    CHECK(re != NULL);
    test_class("RichEdit", re, TRUE, FALSE, FALSE);
    printf("message box\n");
    SetTimer(NULL, 0, 200, box_timer);
    CHECK(MessageBoxA(NULL, "text", "wp575box", MB_OK) == IDOK);
    CHECK(box_checked != 1);   /* 0: headless, a message box is only logged */
    printf("  dialog procedure %s\n", box_checked ? "checked" : "not checked (headless)");
    test_superclass();
    test_misuse();
    printf(fails ? "WNDPROC_IMAGE_575: %d failures\n" : "WNDPROC_IMAGE_575 OK\n", fails);
    return fails != 0;
}
