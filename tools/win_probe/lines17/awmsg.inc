/* tests/codepage.c lines 963-1375, unchanged; which commit: lines17.h */
#line 963 "codepage.c"
static struct { UINT msg; WPARAM wp; WCHAR text[64]; char texta[64]; int n; } aw_log[16];
static int aw_n;
static void aw_note(UINT m, WPARAM wp, LPARAM lp, BOOL uni)
{
    if (aw_n >= 16) return;
    aw_log[aw_n].msg = m; aw_log[aw_n].wp = wp; aw_log[aw_n].text[0] = 0; aw_log[aw_n].texta[0] = 0;
    if ((m == WM_SETTEXT || m == LB_ADDSTRING) && lp) { if (uni) lstrcpynW(aw_log[aw_n].text, (const WCHAR *)lp, 64); else lstrcpynA(aw_log[aw_n].texta, (const char *)lp, 64); }
    if (m == WM_CREATE && lp) {
        const void *nm = ((CREATESTRUCTW *)lp)->lpszName;
        if (nm) { if (uni) lstrcpynW(aw_log[aw_n].text, (const WCHAR *)nm, 64); else lstrcpynA(aw_log[aw_n].texta, (const char *)nm, 64); }
    }
    aw_n++;
}
static BOOL aw_logged(UINT m) { return m == WM_CHAR || m == WM_SYSCHAR || m == WM_DEADCHAR || m == WM_IME_CHAR || m == WM_SETTEXT || m == WM_CREATE || m == WM_USER; }
static WPARAM aw_gettext_wp;   /* wParam of the last WM_GETTEXT a procedure got */
static LRESULT CALLBACK aw_procw(HWND h, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_GETTEXT) aw_gettext_wp = wp; if (aw_logged(m)) aw_note(m, wp, lp, TRUE); return m == WM_USER ? 0x55 : DefWindowProcW(h, m, wp, lp); }
static LRESULT CALLBACK aw_proca(HWND h, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_GETTEXT) aw_gettext_wp = wp; if (aw_logged(m)) aw_note(m, wp, lp, FALSE); return m == WM_USER ? 0x55 : DefWindowProcA(h, m, wp, lp); }
static char aw_big[8192]; static WCHAR aw_bigw[0x8000];
/* a dialog procedure logs what it gets like the window procedures (its kind: the API that made the dialog) */
static INT_PTR CALLBACK aw_dlgproc_a(HWND h, UINT m, WPARAM wp, LPARAM lp) { (void)h; if (m == WM_SETTEXT || m == WM_CHAR) aw_note(m, wp, lp, FALSE); return m == WM_INITDIALOG; }
static INT_PTR CALLBACK aw_dlgproc_w(HWND h, UINT m, WPARAM wp, LPARAM lp) { (void)h; if (m == WM_SETTEXT || m == WM_CHAR) aw_note(m, wp, lp, TRUE); return m == WM_INITDIALOG; }
static UINT aw_dlgcode_msg; static WPARAM aw_dlgcode_wp;
static LRESULT CALLBACK aw_dlgcode_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETDLGCODE && lp) { aw_dlgcode_msg = ((MSG *)lp)->message; aw_dlgcode_wp = ((MSG *)lp)->wParam; }
    return DefWindowProcA(h, m, wp, lp);
}
/* a dialog template: an EDIT (id 100) and a STATIC (id 101, text "st") */
static DWORD aw_tpl_mem[64];
static const DLGTEMPLATE *aw_template(void)
{
    memset(aw_tpl_mem, 0, sizeof aw_tpl_mem);
    DLGTEMPLATE *t = (DLGTEMPLATE *)aw_tpl_mem;
    t->style = WS_POPUP; t->cdit = 2; t->cx = 100; t->cy = 50;
    WORD *p = (WORD *)((BYTE *)t + 18);
    *p++ = 0; *p++ = 0; *p++ = 0;                                   /* no menu, the dialog class, no title */
    for (int i = 0; i < 2; i++) {
        p = (WORD *)(((ULONG_PTR)p + 3) & ~(ULONG_PTR)3);
        DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
        it->style = WS_CHILD | WS_VISIBLE | (i ? 0 : ES_AUTOHSCROLL); it->x = 2; it->y = (short)(2 + i * 14); it->cx = 90; it->cy = 12; it->id = (WORD)(100 + i);
        p = (WORD *)((BYTE *)it + 18);
        *p++ = 0xFFFF; *p++ = i ? 0x0082 : 0x0081;                  /* STATIC / EDIT */
        if (i) { *p++ = 's'; *p++ = 't'; } *p++ = 0;                 /* title */
        *p++ = 0;                                                    /* no creation data */
    }
    return t;
}
static HWND aw_other_target; static HANDLE aw_other_ready, aw_other_done;
static DWORD WINAPI aw_other_thread(void *p)
{
    (void)p;
    aw_other_target = CreateWindowExW(0, L"aw_w", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetEvent(aw_other_ready);
    MSG m;
    while (WaitForSingleObject(aw_other_done, 0) == WAIT_TIMEOUT) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(1); }
    DestroyWindow(aw_other_target);
    return 0;
}
static int test_awmsg(UINT cp, WCHAR ch)
{
    CHECK(GetACP() == cp);
    unsigned char b[4] = { 0 }; BOOL used = FALSE;
    int nb = WideCharToMultiByte(CP_ACP, 0, &ch, 1, (char *)b, sizeof b, NULL, &used);
    CHECK(nb >= 1 && nb <= 2 && !used);
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSW cw = { 0 }; cw.lpfnWndProc = aw_procw; cw.hInstance = inst; cw.lpszClassName = L"aw_w";
    WNDCLASSA ca = { 0 }; ca.lpfnWndProc = aw_proca; ca.hInstance = inst; ca.lpszClassName = "aw_a";
    CHECK(RegisterClassW(&cw) && RegisterClassA(&ca));
    char ta[8]; memcpy(ta, b, (size_t)nb); ta[nb] = 'x'; ta[nb + 1] = 0;   /* the character + 'x' in ANSI */
    WCHAR tw[3] = { ch, 'x', 0 };
    /* the class decides the procedure's kind, not the creating API (bug: CreateWindowExA made a Unicode
     * class's window ANSI); WM_CREATE's name arrives in the procedure's kind */
    aw_n = 0;
    HWND hw = CreateWindowExA(0, "aw_w", ta, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
    CHECK(hw && IsWindowUnicode(hw));
    { int found = 0; for (int i = 0; i < aw_n; i++) if (aw_log[i].msg == WM_CREATE) { found = 1; CHECK(!lstrcmpW(aw_log[i].text, tw)); } CHECK(found); }
    aw_n = 0;
    HWND ha = CreateWindowExW(0, L"aw_a", tw, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
    CHECK(ha && !IsWindowUnicode(ha));
    { int found = 0; for (int i = 0; i < aw_n; i++) if (aw_log[i].msg == WM_CREATE) { found = 1; CHECK(!lstrcmpA(aw_log[i].texta, ta)); } CHECK(found); }
    char a[64]; WCHAR w[64];
    CHECK(GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
    CHECK(GetWindowTextA(ha, a, 64) == nb + 1 && !lstrcmpA(a, ta));

    /* SendMessageA(WM_CHAR) to a Unicode procedure: one UTF-16 character; a lead byte waits for its trail
     * byte (bug: the bytes arrived as UTF-16 codes) */
    aw_n = 0;
    if (nb == 2) {
        CHECK(SendMessageA(hw, WM_CHAR, b[0], 1) == 0 && aw_n == 0);
        SendMessageA(hw, WM_CHAR, b[1], 1);
    } else SendMessageA(hw, WM_CHAR, b[0], 1);
    CHECK(aw_n == 1 && aw_log[0].msg == WM_CHAR && aw_log[0].wp == ch);
    /* SendMessageW(WM_CHAR) to an ANSI procedure: the ANSI bytes, one call each */
    aw_n = 0;
    SendMessageW(ha, WM_CHAR, ch, 1);
    CHECK(aw_n == nb && aw_log[0].wp == b[0] && (nb == 1 || aw_log[1].wp == b[1]));
    /* the same kind: untouched; a plain ASCII character: the same either way */
    aw_n = 0; SendMessageA(ha, WM_CHAR, b[0], 1); CHECK(aw_n == 1 && aw_log[0].wp == b[0]);
    if (nb == 2) { aw_n = 0; SendMessageA(ha, WM_CHAR, b[1], 1); }
    aw_n = 0; SendMessageW(hw, WM_CHAR, 'q', 1); SendMessageA(hw, WM_CHAR, 'r', 1); CHECK(aw_n == 2 && aw_log[0].wp == 'q' && aw_log[1].wp == 'r');
    /* WM_IME_CHAR carries both bytes at once (lead byte high) */
    aw_n = 0; SendMessageA(hw, WM_IME_CHAR, nb == 2 ? (b[0] << 8 | b[1]) : b[0], 1);
    CHECK(aw_n >= 1 && aw_log[0].msg == WM_IME_CHAR && aw_log[0].wp == ch);
    aw_n = 0; SendMessageW(ha, WM_IME_CHAR, ch, 1);
    CHECK(aw_n >= 1 && aw_log[0].msg == WM_IME_CHAR && aw_log[0].wp == (nb == 2 ? (WPARAM)(b[0] << 8 | b[1]) : b[0]));
    /* other messages are not touched (the fast path) */
    CHECK(SendMessageA(hw, WM_USER, 0x1234, 0x5678) == 0x55 && aw_log[aw_n - 1].wp == 0x1234);

    /* text: WM_SETTEXT/GETTEXT/GETTEXTLENGTH across kinds */
    aw_n = 0;
    CHECK(SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    aw_n = 0;
    CHECK(SendMessageW(ha, WM_SETTEXT, 0, (LPARAM)tw) == TRUE && aw_n == 1 && !lstrcmpA(aw_log[0].texta, ta));
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(ha, WM_GETTEXT, 64, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(SendMessageA(hw, WM_GETTEXTLENGTH, 0, 0) == nb + 1);   /* bytes (bug: UTF-16 units) */
    CHECK(GetWindowTextLengthA(hw) == nb + 1 && GetWindowTextLengthW(hw) == 2);
    CHECK(SendMessageW(ha, WM_GETTEXTLENGTH, 0, 0) >= 2);       /* the ANSI length: an upper bound */
    /* a buffer too small for the double-byte character: whole characters only, NUL-terminated */
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, nb, (LPARAM)a) == 0 && a[0] == 0);
    CHECK(SendMessageA(hw, WM_GETTEXT, nb + 1, (LPARAM)a) == nb && !memcmp(a, b, (size_t)nb) && a[nb] == 0);
    CHECK(SendMessageA(hw, WM_GETTEXT, 0, (LPARAM)a) == 0);
    /* the receiver's buffer: as many characters for a Unicode procedure, twice as many bytes for an ANSI
     * one (Windows, Wine: wParam * 2; bug: the same number, a DBCS text was cut to half of what fits) */
    CHECK(SendMessageA(hw, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && aw_gettext_wp == 64);
    CHECK(SendMessageW(ha, WM_GETTEXT, 64, (LPARAM)w) == 2 && aw_gettext_wp == 128);
    CHECK(SendMessageW(ha, WM_GETTEXT, 3, (LPARAM)w) == 2 && !lstrcmpW(w, tw));   /* fits in 3 characters, more bytes */
    /* a buffer size beyond any text (review 99 M1: n * 2 + 2 wrapped to a few bytes for (WPARAM)-1, or
     * INT_MAX on i386, and the whole text was written into that block) */
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(hw, WM_GETTEXT, (WPARAM)-1, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(GetWindowTextA(hw, a, INT_MAX) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(ha, WM_GETTEXT, (WPARAM)-1, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(GetWindowTextW(ha, w, INT_MAX) == 2 && !lstrcmpW(w, tw));
    {   /* a long text: whatever the size math, it lands in a buffer that holds it */
        for (int i = 0; i < 3000; i++) aw_bigw[i] = (WCHAR)('a' + i % 26);
        aw_bigw[3000] = 0;
        CHECK(SetWindowTextW(hw, aw_bigw) && SetWindowTextW(ha, aw_bigw));
        memset(aw_big, 0x7f, sizeof aw_big);
        CHECK(GetWindowTextA(hw, aw_big, INT_MAX) == 3000 && aw_big[2999] == 'a' + 2999 % 26 && !aw_big[3000]);
        CHECK(SendMessageA(hw, WM_GETTEXT, (WPARAM)-1, (LPARAM)aw_big) == 3000 && !aw_big[3000]);
        memset(aw_bigw, 0, sizeof aw_bigw);
        CHECK(SendMessageW(ha, WM_GETTEXT, (WPARAM)-1, (LPARAM)aw_bigw) == 3000 && aw_bigw[2999] == 'a' + 2999 % 26 && !aw_bigw[3000]);
        CHECK(GetWindowTextW(ha, aw_bigw, INT_MAX) == 3000);
        CHECK(GetWindowTextA(hw, aw_big, 10) == 9 && !aw_big[9]);   /* a small size still cuts */
        SetWindowTextW(hw, tw); SetWindowTextW(ha, tw);
    }
    /* SendMessageTimeoutA, SendNotifyMessageA (same thread: at once) */
    { DWORD_PTR r = 0; aw_n = 0; CHECK(SendMessageTimeoutA(hw, WM_SETTEXT, 0, (LPARAM)ta, SMTO_NORMAL, 1000, &r) && r == TRUE && !lstrcmpW(aw_log[0].text, tw)); }
    aw_n = 0;
    if (nb == 2) CHECK(SendNotifyMessageA(hw, WM_CHAR, b[0], 0));
    CHECK(SendNotifyMessageA(hw, WM_CHAR, b[nb - 1], 0) && aw_n == 1 && aw_log[0].wp == ch);
    /* the failing case: no such window */
    SetLastError(0xdeadbeef);
    CHECK(SendMessageA((HWND)(ULONG_PTR)0x1234560, WM_SETTEXT, 0, (LPARAM)"x") == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!PostMessageA((HWND)(ULONG_PTR)0x1234560, WM_CHAR, 'a', 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* posted characters are queued in UTF-16: PostMessageA joins a lead and a trail byte; PeekMessageA /
     * GetMessageA give the ANSI bytes (lead byte first, the trail byte from the next call) and PeekMessageW
     * the character (bug: whatever was posted came back as is) */
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) ;
    for (int i = 0; i < nb; i++) CHECK(PostMessageA(hw, WM_CHAR, b[i], 7));
    CHECK(PeekMessageW(&m, hw, WM_CHAR, WM_CHAR, PM_REMOVE) && m.wParam == ch && m.lParam == 7);
    CHECK(!PeekMessageW(&m, hw, WM_CHAR, WM_CHAR, PM_REMOVE));
    CHECK(PostMessageW(hw, WM_CHAR, ch, 8));
    CHECK(PeekMessageA(&m, hw, 0, 0, PM_NOREMOVE) && m.message == WM_CHAR && m.wParam == b[0]);   /* not removed: no trail kept */
    CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[0] && m.lParam == 8);
    if (nb == 2) {
        CHECK(!PeekMessageA(&m, hw, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE));   /* a filter without WM_CHAR: not the trail byte */
        CHECK(PeekMessageA(&m, hw, 0, 0, PM_NOREMOVE) && m.wParam == b[1]);
        PostMessageW(hw, WM_USER + 1, 0, 0);   /* a guard: GetMessageA never blocks here, fixed or not */
        CHECK(GetMessageA(&m, hw, 0, 0) && m.message == WM_CHAR && m.wParam == b[1] && m.lParam == 8 && m.hwnd == hw);
        CHECK(PeekMessageW(&m, hw, WM_USER + 1, WM_USER + 1, PM_REMOVE));
    }
    CHECK(!PeekMessageA(&m, hw, 0, 0, PM_REMOVE));
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_CHAR, b[0], 9));
    if (nb == 2) { CHECK(!PeekMessageW(&m, NULL, WM_CHAR, WM_CHAR, PM_NOREMOVE)); CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_CHAR, b[1], 9)); }
    CHECK(PeekMessageW(&m, NULL, WM_CHAR, WM_CHAR, PM_REMOVE) && !m.hwnd && m.wParam == ch);
    /* DispatchMessageA of ANSI bytes to a Unicode procedure: one character; DispatchMessageW of a character to
     * an ANSI procedure: its bytes */
    aw_n = 0;
    { MSG d = { hw, WM_CHAR, b[0], 0 }; DispatchMessageA(&d); if (nb == 2) { d.wParam = b[1]; DispatchMessageA(&d); } }
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    aw_n = 0;
    { MSG d = { ha, WM_CHAR, ch, 0 }; DispatchMessageW(&d); }
    CHECK(aw_n == nb && aw_log[0].wp == b[0]);
    /* the whole loop: GetMessageA + DispatchMessageA to a Unicode window */
    aw_n = 0;
    PostMessageW(hw, WM_CHAR, ch, 0);
    for (int i = 0; i < nb; i++) { CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[i]); DispatchMessageA(&m); }
    CHECK(aw_n == 1 && aw_log[0].wp == ch);

    /* GetWindowLongPtrA/W(GWLP_WNDPROC): a procedure of the other kind is a handle, CallWindowProc
     * translates through it (bug: the procedure itself, called with the other kind's parameters) */
    WNDPROC pa = (WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC), pw = (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC);
    CHECK(pw == aw_procw && pa && pa != aw_procw);
    CHECK((WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC) == pa);   /* the same handle again */
    CHECK((WNDPROC)GetWindowLongPtrA(ha, GWLP_WNDPROC) == aw_proca && (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC) != aw_proca);
    aw_n = 0;
    CHECK(CallWindowProcA(pa, hw, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    aw_n = 0;
    for (int i = 0; i < nb; i++) CallWindowProcA(pa, hw, WM_CHAR, b[i], 0);
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    aw_n = 0;
    WNDPROC pwa = (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC);
    CallWindowProcW(pwa, ha, WM_CHAR, ch, 0);   /* CallWindowProcW to an ANSI procedure */
    CHECK(aw_n == nb && aw_log[0].wp == b[0]);
    aw_n = 0;
    CHECK(CallWindowProcW(aw_procw, hw, WM_USER, 1, 2) == 0x55 && aw_n == 1);   /* a plain pointer: the caller's kind */
    CHECK(CallWindowProcA(NULL, hw, WM_USER, 0, 0) == 0);
    CHECK(CallWindowProcA((WNDPROC)(ULONG_PTR)0xFFFF0FFF, hw, WM_USER, 0, 0) == 0);   /* no such handle */
    /* subclassing: SetWindowLongPtrA gives the old Unicode procedure as a handle; setting the handle back
     * restores the procedure and its kind */
    WNDPROC old = (WNDPROC)SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)aw_proca);
    CHECK(old == pa && !IsWindowUnicode(hw));
    CHECK((WNDPROC)SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)old) == aw_proca);
    CHECK(IsWindowUnicode(hw) && (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC) == aw_procw);

    /* cross-thread: the receiver's thread translates for its procedure */
    aw_other_ready = CreateEventW(NULL, TRUE, FALSE, NULL); aw_other_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, aw_other_thread, NULL, 0, NULL);
    WaitForSingleObject(aw_other_ready, 5000);
    aw_n = 0;
    CHECK(SendMessageA(aw_other_target, WM_SETTEXT, 0, (LPARAM)ta) == TRUE && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
    memset(a, 0, sizeof a);
    CHECK(SendMessageA(aw_other_target, WM_GETTEXT, 64, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    aw_n = 0;
    for (int i = 0; i < nb; i++) SendMessageA(aw_other_target, WM_CHAR, b[i], 0);
    CHECK(aw_n == 1 && aw_log[0].wp == ch);
    SetEvent(aw_other_done); WaitForSingleObject(th, 5000); CloseHandle(th);

    /* builtin controls of either kind: list box and combo box strings, EDIT text, typed-in characters
     * (review 67: SendMessageA(WM_CHAR) to an un-subclassed builtin EDIT was misread) */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 100, 100, ha, NULL, inst, NULL);
    CHECK(lb && IsWindowUnicode(lb));
    CHECK(SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)ta) == 0);
    CHECK(SendMessageW(lb, LB_GETTEXTLEN, 0, 0) == 2 && SendMessageA(lb, LB_GETTEXTLEN, 0, 0) == nb + 1);
    CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageA(lb, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)ta) == 0);
    CHECK(SendMessageA(lb, LB_GETTEXT, 5, (LPARAM)a) == LB_ERR);   /* no such item */
    HWND cb = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 100, 100, ha, NULL, inst, NULL);
    CHECK(cb && !IsWindowUnicode(cb));
    CHECK(SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)tw) == 0);
    memset(a, 0x7f, sizeof a);
    CHECK(SendMessageA(cb, CB_GETLBTEXT, 0, (LPARAM)a) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(SendMessageW(cb, CB_GETLBTEXT, 0, (LPARAM)w) == 2 && !lstrcmpW(w, tw));
    CHECK(SendMessageW(cb, CB_GETLBTEXTLEN, 0, 0) >= 2);
    HWND ed = CreateWindowExW(0, L"EDIT", L"", WS_CHILD, 0, 0, 100, 30, ha, NULL, inst, NULL);
    CHECK(ed && IsWindowUnicode(ed));
    SendMessageA(ed, EM_REPLACESEL, 0, (LPARAM)ta);
    CHECK(GetWindowTextW(ed, w, 64) == 2 && !lstrcmpW(w, tw));
    { char line[16]; *(WORD *)line = sizeof line; CHECK(SendMessageA(ed, EM_GETLINE, 0, (LPARAM)line) == nb + 1 && !memcmp(line, ta, (size_t)nb + 1)); }
    SetWindowTextW(ed, L"");
    for (int i = 0; i < nb; i++) SendMessageA(ed, WM_CHAR, b[i], 1);
    CHECK(GetWindowTextW(ed, w, 64) == 1 && w[0] == ch);
    HWND eda = CreateWindowExA(0, "EDIT", "", WS_CHILD, 0, 0, 100, 30, ha, NULL, inst, NULL);
    SendMessageW(eda, WM_SETTEXT, 0, (LPARAM)tw);
    CHECK(GetWindowTextA(eda, a, 64) == nb + 1 && !lstrcmpA(a, ta));
    CHECK(GetWindowTextW(eda, w, 64) == 2 && !lstrcmpW(w, tw));
    /* EM_GETLINE from a Unicode caller to an ANSI control with a buffer of 0x8000 characters: the control's
     * byte size is a WORD (review 99 M1: 0x8000 * 2 became 0, the line came back empty) */
    memset(aw_bigw, 0, sizeof aw_bigw);
    *(WORD *)aw_bigw = 0x8000;
    CHECK(SendMessageW(eda, EM_GETLINE, 0, (LPARAM)aw_bigw) == 2 && aw_bigw[0] == ch && aw_bigw[1] == 'x');

    /* dialogs: DialogBox*A / CreateDialog*A make the dialog and its controls ANSI, as on Windows; the
     * dialog procedure gets text and characters in that kind (review 99 M3: every dialog and control was
     * Unicode, an ANSI program's dialog procedure got UTF-16, and GetWindowLongPtrA(GWLP_WNDPROC) of its
     * own controls gave procedure handles where Windows gives the procedure) */
    HWND dla = CreateDialogIndirectParamA(inst, aw_template(), NULL, aw_dlgproc_a, 0);
    HWND dlw = CreateDialogIndirectParamW(inst, aw_template(), NULL, aw_dlgproc_w, 0);
    CHECK(dla && dlw);
    HWND dea = GetDlgItem(dla, 100), dew = GetDlgItem(dlw, 100), dsa = GetDlgItem(dla, 101);
    CHECK(dea && dew && dsa);
    CHECK(!IsWindowUnicode(dla) && !IsWindowUnicode(dea) && !IsWindowUnicode(dsa));
    CHECK(IsWindowUnicode(dlw) && IsWindowUnicode(dew));
    CHECK(GetWindowTextA(dsa, a, 64) == 2 && !lstrcmpA(a, "st"));
    WNDPROC epa = (WNDPROC)GetWindowLongPtrA(dea, GWLP_WNDPROC);
    CHECK(epa && ((ULONG_PTR)epa >> 16) != 0xFFFF && epa == (WNDPROC)GetClassLongPtrA(dea, GCLP_WNDPROC));   /* the procedure itself */
    CHECK(((ULONG)GetWindowLongA(dea, -4 /* GWL_WNDPROC */) >> 16) != 0xFFFF);
    CHECK((WNDPROC)GetWindowLongPtrA(dla, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
    CHECK((WNDPROC)GetWindowLongPtrW(dlw, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
    CHECK((WNDPROC)GetClassLongPtrA(dla, GCLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
    CHECK((WNDPROC)GetClassLongPtrW(dlw, GCLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
    {
        WNDCLASSA dca = { 0 }; WNDCLASSW dcw = { 0 };
        CHECK(GetClassInfoA(NULL, "#32770", &dca) && dca.lpfnWndProc == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcA"));
        CHECK(GetClassInfoW(NULL, L"#32770", &dcw) && dcw.lpfnWndProc == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefDlgProcW"));
        /* a class with DefWindowProcA/W as its procedure shows GetProcAddress' address */
        WNDCLASSA uca = { .lpfnWndProc = DefWindowProcA, .hInstance = inst, .lpszClassName = "AwAutoHelperA_375" };
        WNDCLASSW ucw = { .lpfnWndProc = DefWindowProcW, .hInstance = inst, .lpszClassName = L"AwAutoHelperW_375" };
        CHECK(RegisterClassA(&uca) && RegisterClassW(&ucw));
        HWND uka = CreateWindowExA(0, "AwAutoHelperA_375", "a", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        HWND ukw = CreateWindowExW(0, L"AwAutoHelperW_375", L"w", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(uka && (WNDPROC)GetWindowLongPtrA(uka, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefWindowProcA"));
        CHECK(ukw && (WNDPROC)GetWindowLongPtrW(ukw, GWLP_WNDPROC) == (WNDPROC)GetProcAddress(GetModuleHandleA("user32.dll"), "DefWindowProcW"));
        if (uka) DestroyWindow(uka);
        if (ukw) DestroyWindow(ukw);
        /* DefWindowProc/DefDlgProc/DefMDIChildProc in-image thunks translate A<->W through CallWindowProc */
        HMODULE u32 = GetModuleHandleA("user32.dll");
        WNDPROC uDefA = (WNDPROC)GetProcAddress(u32, "DefWindowProcA");
        WNDPROC uDefW = (WNDPROC)GetProcAddress(u32, "DefWindowProcW");
        WNDPROC uMdiA = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcA");
        WNDPROC uMdiW = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcW");
        CHECK(uDefA && uDefW && uMdiA && uMdiW);
        if (uDefA && uDefW && uMdiA && uMdiW) {
            CHECK(CallWindowProcW(uDefA, hw, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcA(uDefW, ha, WM_SETTEXT, 0, (LPARAM)ta) && GetWindowTextW(ha, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcW(uMdiA, hw, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(hw, w, 64) == 2 && !lstrcmpW(w, tw));
            CHECK(CallWindowProcA(uMdiW, ha, WM_SETTEXT, 0, (LPARAM)ta) && GetWindowTextW(ha, w, 64) == 2 && !lstrcmpW(w, tw));
        }
    }
    aw_n = 0;
    CHECK(SendMessageW(dla, WM_SETTEXT, 0, (LPARAM)tw) && aw_n >= 1 && aw_log[0].msg == WM_SETTEXT && !lstrcmpA(aw_log[0].texta, ta));
    CHECK(GetWindowTextW(dla, w, 64) == 2 && !lstrcmpW(w, tw));      /* DefDlgProcA -> DefWindowProcA kept it */
    aw_n = 0;
    SendMessageW(dla, WM_CHAR, ch, 0);
    CHECK(aw_n == nb && aw_log[0].wp == b[0] && (nb == 1 || aw_log[1].wp == b[1]));
    aw_n = 0;
    CHECK(SendMessageA(dlw, WM_SETTEXT, 0, (LPARAM)ta) && aw_n >= 1 && !lstrcmpW(aw_log[0].text, tw));
    SendMessageW(dea, WM_SETTEXT, 0, (LPARAM)tw);
    CHECK(GetWindowTextA(dea, a, 64) == nb + 1 && !lstrcmpA(a, ta) && GetDlgItemTextA(dla, 100, a, 64) == nb + 1);
    /* a raw control procedure (GetClassLongPtrA, of the ANSI kind) called by CallWindowProcA for a control
     * made Unicode: the text in the control's kind (bug: the ANSI bytes read as UTF-16) */
    CHECK(CallWindowProcA(epa, dew, WM_SETTEXT, 0, (LPARAM)ta) == TRUE);
    CHECK(GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, tw));
    {   /* the same procedure set back by SetWindowLongPtrA on the Unicode control */
        WNDPROC old = (WNDPROC)SetWindowLongPtrA(dew, GWLP_WNDPROC, (LONG_PTR)epa);
        CHECK(old && SendMessageA(dew, WM_SETTEXT, 0, (LPARAM)"zz") && GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, L"zz"));
        CHECK(SendMessageW(dew, WM_SETTEXT, 0, (LPARAM)tw) && GetWindowTextW(dew, w, 64) == 2 && !lstrcmpW(w, tw));
        SetWindowLongPtrA(dew, GWLP_WNDPROC, (LONG_PTR)old);
    }
    /* IsDialogMessageA: a message for a window outside the dialog is left alone, its lead byte too (review
     * 99 M2: the lead byte was kept for the dialog and the program dispatched the lone trail byte) */
    {
        MSG dm = { hw, WM_CHAR, b[0], 0 };
        CHECK(!IsDialogMessageA(dla, &dm) && dm.wParam == b[0]);
        aw_n = 0;
        DispatchMessageA(&dm);
        if (nb == 2) { dm.wParam = b[1]; CHECK(!IsDialogMessageA(dla, &dm)); DispatchMessageA(&dm); }
        CHECK(aw_n == 1 && aw_log[0].wp == ch);
        MSG own = { dea, WM_CHAR, 'k', 0 };
        SetWindowTextA(dea, "");
        CHECK(IsDialogMessageA(dla, &own) && GetWindowTextA(dea, a, 64) == 1 && a[0] == 'k');   /* its own control: handled */
        CHECK(!IsDialogMessageA(NULL, &own) && !IsDialogMessageA((HWND)(ULONG_PTR)0x1234560, &own));
    }
    /* WM_GETDLGCODE: the character message in lParam's MSG in the receiver's kind (Windows, Wine) */
    {
        WNDPROC old = (WNDPROC)SetWindowLongPtrA(dsa, GWLP_WNDPROC, (LONG_PTR)aw_dlgcode_a);
        MSG cm = { dsa, WM_CHAR, ch, 0 };
        aw_dlgcode_msg = 0; aw_dlgcode_wp = 0;
        SendMessageW(dsa, WM_GETDLGCODE, 0, (LPARAM)&cm);
        CHECK(aw_dlgcode_msg == WM_CHAR && (aw_dlgcode_wp & 0xFF) == b[0] && cm.wParam == ch);
        SendMessageW(dsa, WM_GETDLGCODE, 0, 0);   /* no MSG */
        SetWindowLongPtrA(dsa, GWLP_WNDPROC, (LONG_PTR)old);
    }
    DestroyWindow(dla); DestroyWindow(dlw);
    /* the trail byte kept by PeekMessageA honours the hWnd filter (review 99 L5) */
    if (nb == 2) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) ;
        PostMessageW(hw, WM_CHAR, ch, 3);
        CHECK(PeekMessageA(&m, hw, 0, 0, PM_REMOVE) && m.wParam == b[0]);
        CHECK(!PeekMessageA(&m, ha, 0, 0, PM_REMOVE));                  /* another window: not its trail byte */
        CHECK(PeekMessageA(&m, NULL, 0, 0, PM_REMOVE) && m.hwnd == hw && m.wParam == b[1]);
    }
    /* RegisterClass / SetClassLongPtr with a procedure handle: the procedure and kind it names (review 99
     * M3: the handle itself was stored and the first message to such a window called it) */
    {
        WNDCLASSA hc = { 0 }; hc.lpfnWndProc = (WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC); hc.hInstance = inst; hc.lpszClassName = "aw_h";
        CHECK(((ULONG_PTR)hc.lpfnWndProc >> 16) == 0xFFFF && RegisterClassA(&hc));
        HWND hx = CreateWindowExA(0, "aw_h", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(hx && IsWindowUnicode(hx) && (WNDPROC)GetWindowLongPtrW(hx, GWLP_WNDPROC) == aw_procw);
        aw_n = 0;
        CHECK(SendMessageA(hx, WM_SETTEXT, 0, (LPARAM)ta) && aw_n == 1 && !lstrcmpW(aw_log[0].text, tw));
        CHECK((WNDPROC)GetClassLongPtrW(hx, GCLP_WNDPROC) == aw_procw && (WNDPROC)GetClassLongPtrA(hx, GCLP_WNDPROC) != aw_procw);
        WNDPROC pha = (WNDPROC)GetWindowLongPtrW(ha, GWLP_WNDPROC);   /* aw_proca as a handle */
        SetClassLongPtrW(hx, GCLP_WNDPROC, (LONG_PTR)pha);
        CHECK((WNDPROC)GetClassLongPtrA(hx, GCLP_WNDPROC) == aw_proca);
        HWND hy = CreateWindowExW(0, L"aw_h", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(hy && !IsWindowUnicode(hy));
        aw_n = 0;
        CHECK(SendMessageW(hy, WM_SETTEXT, 0, (LPARAM)tw) && aw_n == 1 && !lstrcmpA(aw_log[0].texta, ta));
        WNDCLASSA got = { 0 };
        CHECK(GetClassInfoA(inst, "aw_h", &got) && got.lpfnWndProc == aw_proca);
        DestroyWindow(hx); DestroyWindow(hy);
    }
    /* an unknown procedure handle is refused like SetClassLongPtr does (review 99 N3: kept and called) */
    {
        WNDCLASSA bc = { 0 }; bc.lpfnWndProc = (WNDPROC)(ULONG_PTR)0xFFFF0FFF; bc.hInstance = inst; bc.lpszClassName = "aw_bad";
        SetLastError(0xdeadbeef);
        CHECK(!RegisterClassA(&bc) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* RichEdit made before riched20 is loaded: its kind goes by the class name, not the creating API
     * (review 99 N2: an ANSI-made RichEdit20W was ANSI) */
    {
        HWND r1 = CreateWindowExA(0, "RichEdit20W", "", WS_CHILD, 0, 0, 50, 20, ha, NULL, inst, NULL);
        HWND r2 = CreateWindowExW(0, L"RichEdit20A", L"", WS_CHILD, 0, 0, 50, 20, hw, NULL, inst, NULL);
        CHECK(r1 && IsWindowUnicode(r1) && r2 && !IsWindowUnicode(r2));
        SetWindowTextA(r1, ta);
        CHECK(GetWindowTextW(r1, w, 64) == 2 && !lstrcmpW(w, tw));
        DestroyWindow(r1); DestroyWindow(r2);
    }

    DestroyWindow(hw); DestroyWindow(ha);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CODEPAGE AWMSG OK\n");
    return 0;
}
