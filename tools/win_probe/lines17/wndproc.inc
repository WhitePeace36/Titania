/* tests/wndproc_image_575.c lines 16-162, unchanged; which commit: lines17.h */
#line 16 "wndproc_image_575.c"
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
        char cls[8] = { 0 };   /* (an ANSI EDIT gives GetWindowLongPtrW a handle: test_class) */
        BOOL ansi_edit = GetClassNameA(s->hwnd, cls, sizeof cls) && !lstrcmpiA(cls, "EDIT") && !IsWindowUnicode(s->hwnd);
        if (!in_image((const void *)(ansi_edit ? GetWindowLongPtrA(s->hwnd, GWLP_WNDPROC) : GetWindowLongPtrW(s->hwnd, GWLP_WNDPROC)), NULL) || !IsWindow(s->hwnd)) hook_bad++;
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
    /* the one class whose window has a single procedure: the getter of the other kind gives a procedure handle (Wine's class.c:
     * 815, 816, 830, 855, 856, which pass on Windows 26100 x64 and x86) */
    BOOL edit = !strcmp(cls, "EDIT");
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
    own = edit && !wide_made ? pa : pw; other = own == pw ? pa : pw;
    CHECK(in_image((const void *)own, mod)); CHECK(edit ? IS_HANDLE(other) : in_image((const void *)other, mod));
    CHECK(in_image((const void *)cpw, mod)); CHECK(in_image((const void *)cpa, mod));
    CHECK(cpw == cw.lpfnWndProc && cpa == ca.lpfnWndProc);
    CHECK(pw == (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC));   /* created once: the same address every time */
    CHECK(IsWindowUnicode(h) == unicode);
    /* called directly as a function, and through CallWindowProcA/W */
    if (text) {
        CHECK(own(h, WM_GETTEXTLENGTH, 0, 0) == 3);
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
        CHECK(edit && old_proc == other ? IS_HANDLE(old_proc) : in_image((const void *)old_proc, mod));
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
    /* text through the address with either API: each caller gets and gives text of its own kind, also with the
     * address the other getter returned (Titania: one address for both; on Windows the A and W procedures of most
     * system classes are two addresses, each run as is) */
    if (text) {
        CHECK(CallWindowProcA(pw, h, WM_SETTEXT, 0, (LPARAM)"drei") == TRUE);
        /* (EDIT read through its address: the control's own kind, class.c:817-820, 859-862) */
        memset(w, 0, sizeof w); CHECK(CallWindowProcW(pa, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (edit && !wide_made ? !strcmp((char *)w, "drei") : !lstrcmpW(w, L"drei")));
        memset(w, 0, sizeof w); CHECK(CallWindowProcA(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 4 && (edit && wide_made ? !lstrcmpW(w, L"drei") : !strcmp((char *)w, "drei")));
        CHECK(CallWindowProcW(pa, h, WM_SETTEXT, 0, (LPARAM)L"vier!") == TRUE);
        a[0] = 0; CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 32, (LPARAM)a) == 5 && !strcmp(a, "vier!"));
        w[0] = 0; CHECK(CallWindowProcW(pw, h, WM_GETTEXT, 32, (LPARAM)w) == 5 && !lstrcmpW(w, L"vier!"));
        a[0] = 0; CHECK(GetWindowTextA(h, a, 32) == 5 && !strcmp(a, "vier!"));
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
