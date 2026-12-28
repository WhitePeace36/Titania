/* The window procedure of a system class as a program reads it (GetClassInfoEx, GetClassLongPtr, GetWindowLongPtr) is
 * code inside the image of the DLL that owns the class, as on Windows: VirtualQuery says MEM_IMAGE, executable,
 * AllocationBase == the module. Before: Titania's host code address, which VirtualQuery reported as MEM_FREE (a
 * protector that checks the STATIC procedure that way reported a detection). The pointer round-trips: subclassing and
 * handing on through CallWindowProcA/W, calling it directly, superclassing, setting it back. */
#include <windows.h>
#include <commctrl.h>
#include <ole2.h>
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

#define IS_HANDLE(p) (((ULONG_PTR)(p) >> 16) == 0xFFFF)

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
        BOOL use_a = !IsWindowUnicode(s->hwnd);
        if (!in_image((const void *)(use_a ? GetWindowLongPtrA(s->hwnd, GWLP_WNDPROC) : GetWindowLongPtrW(s->hwnd, GWLP_WNDPROC)), NULL) || !IsWindow(s->hwnd)) hook_bad++;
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
    WNDPROC pw, pa, cpw, cpa, own, other;
    /* Win11 26100 (p15_sweep207_win26100_{x64,x86}.tsv q1440.procs.*): user32 dual classes have distinct A and W
     * addresses (EDIT gives a handle for the opposite kind of the window); non-dual comctl32/RichEdit classes
     * give an image address for their native kind and a WNDPROC handle (0xFFFFxxxx) for the opposite kind. */
    BOOL dual = (mod == GetModuleHandleA("user32.dll"));
    BOOL edit = !strcmp(cls, "EDIT");
    BOOL a_is_handle = !dual && unicode;
    BOOL w_is_handle = !dual && !unicode;
    BOOL other_is_handle = edit || a_is_handle || w_is_handle;
    char a[32];
    WCHAR w[32];
    MultiByteToWideChar(CP_ACP, 0, cls, -1, wcls, 64);
    printf("  %s (%s)\n", cls, wide_made ? "W" : "A"); fflush(stdout);
    CHECK(GetClassInfoExA(NULL, cls, &ca) && (a_is_handle ? IS_HANDLE(ca.lpfnWndProc) : in_image((const void *)ca.lpfnWndProc, mod)));
    CHECK(GetClassInfoExW(NULL, wcls, &cw) && (w_is_handle ? IS_HANDLE(cw.lpfnWndProc) : in_image((const void *)cw.lpfnWndProc, mod)));
    CHECK(ca.lpfnWndProc != cw.lpfnWndProc);
    parent = CreateWindowExA(0, "wp575", "p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    h = wide_made ? CreateWindowExW(0, wcls, L"one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, parent, NULL, NULL, NULL)
                  : CreateWindowExA(0, cls, "one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, parent, NULL, NULL, NULL);
    CHECK(parent && h);
    if (!h) { DestroyWindow(parent); return; }
    pw = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC); pa = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    cpw = (WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC); cpa = (WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC);
    own = (w_is_handle || (edit && !wide_made)) ? pa : pw; other = own == pw ? pa : pw;
    CHECK(in_image((const void *)own, mod)); CHECK(other_is_handle ? IS_HANDLE(other) : in_image((const void *)other, mod));
    CHECK(w_is_handle ? IS_HANDLE(cpw) : in_image((const void *)cpw, mod));
    CHECK(a_is_handle ? IS_HANDLE(cpa) : in_image((const void *)cpa, mod));
    CHECK(cpw == cw.lpfnWndProc && cpa == ca.lpfnWndProc && pa != pw);
    CHECK(pw == (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC));   /* created once: the same address every time */
    CHECK(IsWindowUnicode(h) == unicode);
    /* called directly as a function, and through CallWindowProcA/W */
    if (text) {
        CHECK(own(h, WM_GETTEXTLENGTH, 0, 0) == 3);
        CHECK(CallWindowProcW(pw, h, WM_GETTEXTLENGTH, 0, 0) == 3 && CallWindowProcA(pa, h, WM_GETTEXTLENGTH, 0, 0) == 3);
        w[0] = 0; CHECK(CallWindowProcW(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 3 && !lstrcmpW(w, L"one"));
        a[0] = 0; CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 32, (LPARAM)a) == 3 && !strcmp(a, "one"));
    } else {
        own(h, WM_NULL, 0, 0); CallWindowProcW(pw, h, WM_NULL, 0, 0); CallWindowProcA(pa, h, WM_NULL, 0, 0);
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
        CHECK(other_is_handle && old_proc == other ? IS_HANDLE(old_proc) : in_image((const void *)old_proc, mod));
        CHECK(old_proc == (wide ? pw : pa));
        CHECK((WNDPROC)(wide ? GetWindowLongPtrW(h, GWLP_WNDPROC) : GetWindowLongPtrA(h, GWLP_WNDPROC)) == sub_proc);
        CHECK(w_is_handle ? IS_HANDLE(GetClassLongPtrW(h, GCLP_WNDPROC)) : in_image((const void *)GetClassLongPtrW(h, GCLP_WNDPROC), mod));   /* the class keeps its own */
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
        /* a system procedure's kind is its own: setting it back leaves the window the kind it had, whatever API
         * does it (review 575 M2: the W-made control restored through the A API read as ANSI) */
        CHECK(IsWindowUnicode(h) == unicode);
    }
    /* subclassed with one API, restored with the other: an application procedure takes the setting API's kind
     * (Wine class.c: "SetWindowLongPtrA should have changed window to ANSI"), the system one gives the window's back */
    for (int wide = 1; wide >= 0; wide--) {
        WNDPROC o = wide ? (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)sub_proc) : (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)sub_proc);
        sub_wide = wide; old_proc = o;
        CHECK(!IsWindowUnicode(h) == !wide);
        /* the application's procedure, read by the other kind's API, is a procedure handle (as on Windows) */
        CHECK(((ULONG_PTR)(wide ? SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)o) : SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)o)) >> 16) == 0xFFFF);
        CHECK(IsWindowUnicode(h) == unicode);
        CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == pw && (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC) == pa);
    }
    /* Win11 26100 (p15_sweep207_win26100_{x64,x86}.tsv q1440.text.*): a raw procedure address runs in its own A/W
     * kind regardless of CallWindowProcA/W; a WNDPROC handle (0xFFFFxxxx) converts between caller and procedure. */
    if (text && !edit) {
        CHECK(SetWindowTextW(h, L"drei"));
        if (dual) {
            /* Dual A/W addresses (STATIC, BUTTON): pa takes ANSI, pw takes UTF-16 */
            memset(w, 0, sizeof w); CHECK(CallWindowProcW(pa, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && !strcmp((char *)w, "drei"));
            memset(w, 0, sizeof w); CHECK(CallWindowProcA(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && !lstrcmpW(w, L"drei"));
            CHECK(CallWindowProcW(pa, h, WM_SETTEXT, 0, (LPARAM)L"vier!") == TRUE);
            memset(w, 0, sizeof w); CHECK(GetWindowTextW(h, w, 32) == 1 && w[0] == L'v');
            CHECK(CallWindowProcW(pw, h, WM_SETTEXT, 0, (LPARAM)L"vier!") == TRUE);
            a[0] = 0; CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 32, (LPARAM)a) == 5 && !strcmp(a, "vier!"));
            w[0] = 0; CHECK(CallWindowProcW(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 5 && !lstrcmpW(w, L"vier!"));
            a[0] = 0; CHECK(GetWindowTextA(h, a, 32) == 5 && !strcmp(a, "vier!"));
        } else {
            /* Non-dual (RichEdit20W/RICHEDIT50W: W=addr, A=handle; RichEdit20A/RichEdit: A=addr, W=handle) */
            for (int by_w = 0; by_w < 2; by_w++) {
                LRESULT (WINAPI *call)(WNDPROC, HWND, UINT, WPARAM, LPARAM) = by_w ? CallWindowProcW : CallWindowProcA;
                memset(w, 0, sizeof w); CHECK(call(own, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (unicode ? !lstrcmpW(w, L"drei") : !strcmp((char *)w, "drei")));
                memset(w, 0, sizeof w); CHECK(call(other, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (by_w ? !lstrcmpW(w, L"drei") : !strcmp((char *)w, "drei")));
            }
            CHECK(CallWindowProcW(pw, h, WM_SETTEXT, 0, (LPARAM)L"vier!") == TRUE);
            a[0] = 0; CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 32, (LPARAM)a) == 5 && !strcmp(a, "vier!"));
            w[0] = 0; CHECK(CallWindowProcW(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 5 && !lstrcmpW(w, L"vier!"));
            a[0] = 0; CHECK(GetWindowTextA(h, a, 32) == 5 && !strcmp(a, "vier!"));
        }
    }
    if (edit) {   /* the address: the control's own kind, whichever API calls it; the handle: the caller's (class.c:817-828, 857-868) */
        CHECK(SetWindowTextW(h, L"drei"));
        for (int by_w = 0; by_w < 2; by_w++) {
            LRESULT (WINAPI *call)(WNDPROC, HWND, UINT, WPARAM, LPARAM) = by_w ? CallWindowProcW : CallWindowProcA;
            memset(w, 0, sizeof w); CHECK(call(own, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (wide_made ? !lstrcmpW(w, L"drei") : !strcmp((char *)w, "drei")));
            memset(w, 0, sizeof w); CHECK(call(other, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (by_w ? !lstrcmpW(w, L"drei") : !strcmp((char *)w, "drei")));
        }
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

/* comctl32's window subclassing: the window's procedure is then comctl32's master procedure, an address in comctl32's
 * image (review 575 H1: the host address); removing the last subclass gives the original back, the kind never changes */
static BOOL (WINAPI *pInitCommonControlsEx)(const INITCOMMONCONTROLSEX *);
static BOOL (WINAPI *pSetWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR);
static BOOL (WINAPI *pGetWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR *);
static BOOL (WINAPI *pRemoveWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR);
static LRESULT (WINAPI *pDefSubclassProc)(HWND, UINT, WPARAM, LPARAM);

static int ssub_seen;
static LRESULT CALLBACK ssub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_GETTEXTLENGTH && id == 7 && ref == 0x575) ssub_seen++;
    return pDefSubclassProc(h, m, w, l);
}
static void test_subclass(HMODULE cc)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pSetWindowSubclass = (BOOL (WINAPI *)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR))(void *)GetProcAddress(cc, "SetWindowSubclass");
    pGetWindowSubclass = (BOOL (WINAPI *)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR *))(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)411);
    pRemoveWindowSubclass = (BOOL (WINAPI *)(HWND, SUBCLASSPROC, UINT_PTR))(void *)GetProcAddress(cc, "RemoveWindowSubclass");
    pDefSubclassProc = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(void *)GetProcAddress(cc, "DefSubclassProc");
    CHECK(pSetWindowSubclass && pGetWindowSubclass && pRemoveWindowSubclass && pDefSubclassProc);
    if (!pSetWindowSubclass || !pGetWindowSubclass || !pRemoveWindowSubclass || !pDefSubclassProc) return;
    printf("  SetWindowSubclass\n");
    for (int kind = 0; kind < 3; kind++) {   /* an application's ANSI window, a W-made and an A-made EDIT */
        HWND h = kind == 0 ? CreateWindowExA(0, "wp575", "abc", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL)
               : kind == 1 ? CreateWindowExW(0, L"EDIT", L"abc", WS_POPUP, 0, 0, 80, 20, NULL, NULL, NULL, NULL)
                           : CreateWindowExA(0, "EDIT", "abc", WS_POPUP, 0, 0, 80, 20, NULL, NULL, NULL, NULL);
        WNDPROC before, during;
        DWORD_PTR ref = 0;
        CHECK(h != NULL);
        if (!h) continue;
        before = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
        CHECK(IsWindowUnicode(h) == (kind == 1));
        CHECK(pSetWindowSubclass(h, ssub_proc, 7, 0x575));
        during = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
        CHECK(in_image((const void *)during, cc));
        /* comctl32's subclass procedure is Unicode: an ANSI window turns Unicode and A callers read a
           WNDPROC handle (0xFFFFxxxx), matching Windows 11 (Wine comctl32:subclass). */
        CHECK((((ULONG_PTR)GetWindowLongPtrA(h, GWLP_WNDPROC)) >> 16) == 0xFFFF);
        CHECK(IsWindowUnicode(h));
        CHECK(pGetWindowSubclass(h, ssub_proc, 7, &ref) && ref == 0x575);
        ssub_seen = 0;
        CHECK(SendMessageA(h, WM_GETTEXTLENGTH, 0, 0) == 3 && ssub_seen == 1);
        CHECK(CallWindowProcW(during, h, WM_GETTEXTLENGTH, 0, 0) == 3 && ssub_seen == 2);   /* the address is callable */
        /* a program's own subclass on top, set back afterwards: comctl32's procedure and Unicode kind are restored */
        old_proc = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)sub_proc); sub_wide = FALSE;
        CHECK((((ULONG_PTR)old_proc) >> 16) == 0xFFFF);
        CHECK(SendMessageA(h, WM_GETTEXTLENGTH, 0, 0) == 3 && ssub_seen == 3);
        CHECK((WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)old_proc) == sub_proc);
        CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == during && IsWindowUnicode(h));
        CHECK(pRemoveWindowSubclass(h, ssub_proc, 7));
        CHECK(!pRemoveWindowSubclass(h, ssub_proc, 7));   /* no longer there */
        CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == before);
        CHECK(IsWindowUnicode(h) == (kind == 1));
        CHECK(SendMessageA(h, WM_GETTEXTLENGTH, 0, 0) == 3 && ssub_seen == 3);
        DestroyWindow(h);
    }
    SetLastError(0xdead); CHECK(!pSetWindowSubclass(NULL, ssub_proc, 1, 0));
    CHECK(!pSetWindowSubclass(GetDesktopWindow(), NULL, 1, 0));
    /* procedures Titania itself puts on windows a program can reach: an up-down control's buddy (through comctl32's
     * subclassing), a combo box's edit and list */
    {
        HWND p = CreateWindowExA(0, "wp575", "p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
        HWND e = CreateWindowExW(0, L"EDIT", L"1", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, p, NULL, NULL, NULL);
        HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, NULL, WS_CHILD | WS_VISIBLE | UDS_ARROWKEYS | UDS_SETBUDDYINT, 60, 0, 16, 20, p, NULL, NULL, NULL);
        HWND cb = CreateWindowExW(0, L"COMBOBOX", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 0, 30, 100, 100, p, NULL, NULL, NULL);
        COMBOBOXINFO ci = { sizeof ci };
        CHECK(p && e && ud && cb);
        SendMessageW(ud, UDM_SETBUDDY, (WPARAM)e, 0);
        CHECK((HWND)SendMessageW(ud, UDM_GETBUDDY, 0, 0) == e);
        CHECK(in_image((const void *)GetWindowLongPtrW(e, GWLP_WNDPROC), NULL));
        CHECK(IsWindowUnicode(e));
        CHECK(GetComboBoxInfo(cb, &ci) && ci.hwndItem && ci.hwndList);
        CHECK(in_image((const void *)GetWindowLongPtrW(ci.hwndItem, GWLP_WNDPROC), u32));
        CHECK(in_image((const void *)GetWindowLongPtrW(ci.hwndList, GWLP_WNDPROC), u32));
        CHECK(in_image((const void *)GetWindowLongPtrA(ci.hwndItem, GWLP_WNDPROC), u32));
        DestroyWindow(p);
    }
}

/* OleSetMenuDescriptor hooks the application's frame window: ole32's procedure, an address in ole32's image */
static void test_ole_frame(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    OLEMENUGROUPWIDTHS widths = { { 1, 0, 0, 0, 0, 0 } };
    HMENU menu = CreateMenu();
    HOLEMENU om;
    HWND frame = CreateWindowExA(0, "wp575", "frame", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND obj = CreateWindowExA(0, "wp575", "obj", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    WNDPROC before = (WNDPROC)GetWindowLongPtrA(frame, GWLP_WNDPROC);
    printf("  OleSetMenuDescriptor\n");
    CHECK(SUCCEEDED(OleInitialize(NULL)));
    CHECK(ole && menu && frame && obj);
    om = OleCreateMenuDescriptor(menu, &widths);
    CHECK(om != NULL);
    CHECK(OleSetMenuDescriptor(om, frame, obj, NULL, NULL) == S_OK);
    CHECK(in_image((const void *)GetWindowLongPtrA(frame, GWLP_WNDPROC), ole));
    CHECK(in_image((const void *)GetWindowLongPtrW(frame, GWLP_WNDPROC), ole));
    CHECK(SendMessageA(frame, WM_GETTEXTLENGTH, 0, 0) == 5);   /* messages still reach the frame's own procedure */
    CHECK(OleSetMenuDescriptor(NULL, frame, NULL, NULL, NULL) == S_OK);
    CHECK((WNDPROC)GetWindowLongPtrA(frame, GWLP_WNDPROC) == before);
    CHECK(!IsWindowUnicode(frame));
    CHECK(OleSetMenuDescriptor(om, NULL, obj, NULL, NULL) == E_INVALIDARG);
    OleDestroyMenuDescriptor(om);
    DestroyWindow(obj); DestroyWindow(frame); DestroyMenu(menu);
    OleUninitialize();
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
    /* its buttons carry a procedure of the box's: user32 too (review 575 M3) */
    CHECK(GetDlgItem(box, IDOK) && in_image((const void *)GetWindowLongPtrW(GetDlgItem(box, IDOK), GWLP_WNDPROC), GetModuleHandleA("user32.dll")));
    PostMessageA(box, WM_COMMAND, IDOK, 0);
}

static int test_syslink_v6_child(void)
{
    static const char kMan[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
        "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
        "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\r\n";
    WNDCLASSA wc = { 0 };
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    wc.lpfnWndProc = DefWindowProcA; wc.lpszClassName = "wp575"; wc.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&wc));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);
    CHECK(tn > 0 && tn < MAX_PATH);
    swprintf(mpath, MAX_PATH + 32, L"%lswp575_v6_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        CHECK(WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL) && nw == sizeof(kMan) - 1);
        CloseHandle(fh);
        ACTCTXW ac = { sizeof(ac) };
        ac.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ac);
        CHECK(hctx != INVALID_HANDLE_VALUE);
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            CHECK(ActivateActCtx(hctx, &ck));
            if (ck) {
                INITCOMMONCONTROLSEX icc_link = { sizeof icc_link, 0x8000 /* ICC_LINK_CLASS */ };
                HMODULE cc6 = LoadLibraryA("comctl32.dll");
                pInitCommonControlsEx = cc6 ? (BOOL (WINAPI *)(const INITCOMMONCONTROLSEX *))(void *)GetProcAddress(cc6, "InitCommonControlsEx") : NULL;
                CHECK(cc6 && pInitCommonControlsEx && pInitCommonControlsEx(&icc_link));
                for (int wide = 0; wide < 2; wide++) test_class("SysLink", cc6, FALSE, wide, TRUE);
                if (cc6) FreeLibrary(cc6);
                DeactivateActCtx(0, ck);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileW(mpath);
    }
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "syslink-v6")) return test_syslink_v6_child();
    static const char *const user[] = { "STATIC", "BUTTON", "EDIT", "LISTBOX", "COMBOBOX", "SCROLLBAR", "ComboLBox" };
    static const char *const comctl[] = { "SysListView32", "SysHeader32", "SysTreeView32", "msctls_progress32", "msctls_statusbar32",
        "msctls_trackbar32", "msctls_updown32", "msctls_hotkey32", "tooltips_class32", "ToolbarWindow32", "SysTabControl32" };
    WNDCLASSA wc = { 0 };
    WNDCLASSEXA ci = { sizeof ci };
    HMODULE u32 = GetModuleHandleA("user32.dll"), cc, re;
    /* Win11 26100 (73acaac9f): comctl32 v5 rejects v6-only ICC_STANDARD_CLASSES (0x4000) & ICC_LINK_CLASS (0x8000) */
    INITCOMMONCONTROLSEX icc = { sizeof icc, 0x3FFF };
    INITCOMMONCONTROLSEX icc_v6std = { sizeof icc_v6std, 0x4000 };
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
    pInitCommonControlsEx = cc ? (BOOL (WINAPI *)(const INITCOMMONCONTROLSEX *))(void *)GetProcAddress(cc, "InitCommonControlsEx") : NULL;
    CHECK(cc && pInitCommonControlsEx && !pInitCommonControlsEx(&icc_v6std));
    CHECK(cc && pInitCommonControlsEx && pInitCommonControlsEx(&icc));
    for (unsigned i = 0; i < sizeof comctl / sizeof *comctl; i++)
        for (int wide = 0; wide < 2; wide++) test_class(comctl[i], cc, FALSE, wide, TRUE);   /* comctl32 registers Unicode classes */
    /* Win11 26100 (commit cc30ef584): SysLink is comctl32 v6-only; absent in v5, verified in fresh v6-ActCtx child */
    SetLastError(0);
    CHECK(!GetClassInfoExA(NULL, "SysLink", &ci) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST);
    {
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" syslink-v6", self);
        CHECK(CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            DWORD ec = 99;
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    /* Win11 26100 (p15_sweep207_win26100_{x64,x86}.tsv q1440.procs.ReBarWindow32.*): Unicode comctl32 class, A gives a handle, W gives comctl32 image address */
    {
        WNDCLASSEXW ciw = { sizeof ciw };
        CHECK(GetClassInfoExA(NULL, "ReBarWindow32", &ci) && IS_HANDLE(ci.lpfnWndProc));
        CHECK(GetClassInfoExW(NULL, L"ReBarWindow32", &ciw) && in_image((const void *)ciw.lpfnWndProc, cc));
    }
    test_subclass(cc);
    test_ole_frame();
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
