/* imm32 and the WM_IME_* messages (src/imm.cpp): input contexts and associations, open and
 * conversion status, the composition strings and their attributes, ImmNotifyIME, composition and
 * candidate windows, the default IME window, DefWindowProc's WM_IME_COMPOSITION -> WM_IME_CHAR ->
 * WM_CHAR. The input method's events (text-input-v3 preedit / commit / delete_surrounding) are
 * injected through Titania's test hook (TITANIA_TEST_HOOKS=1), which feeds the same path. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <imm.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct { UINT msg; WPARAM wp; LPARAM lp; } note;
static note notes[256]; static int nnotes;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_IME_STARTCOMPOSITION: case WM_IME_ENDCOMPOSITION: case WM_IME_COMPOSITION: case WM_IME_NOTIFY: case WM_IME_SETCONTEXT:
    case WM_IME_CHAR: case WM_CHAR: case WM_KEYDOWN:
        if (nnotes < 256) { notes[nnotes].msg = m; notes[nnotes].wp = w; notes[nnotes].lp = l; nnotes++; }
        break;
    }
    return IsWindowUnicode(h) ? DefWindowProcW(h, m, w, l) : DefWindowProcA(h, m, w, l);
}
static int find(UINT m, int from) { for (int i = from; i < nnotes; i++) if (notes[i].msg == m) return i; return -1; }
static int count(UINT m) { int n = 0; for (int i = 0; i < nnotes; i++) if (notes[i].msg == m) n++; return n; }
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
typedef BOOL (WINAPI *inject_t)(const WCHAR *, int, int, const WCHAR *, unsigned, unsigned);
static inject_t inject;
static void ime(const WCHAR *pre, int b, int e, const WCHAR *commit, unsigned before, unsigned after) { if (inject) inject(pre, b, e, commit, before, after); pump(); }

int main(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"ImeTest";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"ImeTest", L"ime", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExW(0, L"ImeTest", L"", WS_CHILD | WS_VISIBLE, 0, 0, 50, 20, w, NULL, NULL, NULL);
    inject = (inject_t)GetProcAddress(GetModuleHandleW(L"imm32.dll") ? GetModuleHandleW(L"imm32.dll") : LoadLibraryW(L"imm32.dll"), "TitaniaInjectIme");
    SetFocus(child);
    nnotes = 0;
    SetFocus(w);   /* WM_IME_SETCONTEXT: FALSE to the child, TRUE to w */
    CHECK(count(WM_IME_SETCONTEXT) == 2 && notes[0].wp == FALSE && notes[1].wp == TRUE && notes[1].lp == (LPARAM)ISC_SHOWUIALL);

    /* contexts */
    HIMC def = ImmGetContext(w);
    CHECK(def != NULL && ImmGetContext(child) == def && ImmReleaseContext(w, def));
    SetLastError(0);
    CHECK(ImmGetContext((HWND)0x1234) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* failure */
    HIMC mine = ImmCreateContext();
    CHECK(mine != NULL && mine != def);
    CHECK(ImmAssociateContext(child, mine) == def && ImmGetContext(child) == mine);
    CHECK(ImmAssociateContext(child, NULL) == mine && ImmGetContext(child) == NULL);   /* no IME for the child */
    CHECK(ImmAssociateContextEx(w, NULL, IACE_DEFAULT) && ImmGetContext(w) == def);
    CHECK(ImmAssociateContextEx(w, mine, IACE_CHILDREN) && ImmGetContext(child) == mine && ImmGetContext(w) == mine);
    CHECK(ImmAssociateContextEx(w, NULL, IACE_CHILDREN | IACE_DEFAULT) && ImmGetContext(child) == def);
    CHECK(!ImmAssociateContextEx((HWND)0x1234, NULL, 0));   /* failure */
    CHECK(ImmDestroyContext(mine) && !ImmDestroyContext(def));   /* the default context stays */

    /* open and conversion status */
    CHECK(ImmGetOpenStatus(def));
    nnotes = 0;
    CHECK(ImmSetOpenStatus(def, FALSE) && !ImmGetOpenStatus(def));
    int i = find(WM_IME_NOTIFY, 0);
    CHECK(i >= 0 && notes[i].wp == IMN_SETOPENSTATUS);
    CHECK(ImmSetOpenStatus(def, TRUE) && ImmGetOpenStatus(def));
    CHECK(!ImmSetOpenStatus(NULL, TRUE));   /* failure */
    DWORD conv = 0, sent = 0;
    CHECK(ImmSetConversionStatus(def, IME_CMODE_NATIVE | IME_CMODE_FULLSHAPE, IME_SMODE_NONE) && ImmGetConversionStatus(def, &conv, &sent) && conv == (IME_CMODE_NATIVE | IME_CMODE_FULLSHAPE) && sent == IME_SMODE_NONE);
    CHECK(!ImmGetConversionStatus(NULL, &conv, &sent));

    /* ImmSetCompositionString: the messages, the strings, attributes, clauses, cursor */
    nnotes = 0;
    CHECK(ImmSetCompositionStringW(def, SCS_SETSTR, L"abc", 6, NULL, 0));
    i = find(WM_IME_COMPOSITION, 0);
    CHECK(find(WM_IME_STARTCOMPOSITION, 0) == 0 && i > 0 && (notes[i].lp & GCS_COMPSTR) && (notes[i].lp & GCS_CURSORPOS));
    WCHAR buf[32]; char abuf[32]; BYTE attr[8]; DWORD clause[4];
    CHECK(ImmGetCompositionStringW(def, GCS_COMPSTR, NULL, 0) == 6);
    CHECK(ImmGetCompositionStringW(def, GCS_COMPSTR, buf, sizeof buf) == 6 && !memcmp(buf, L"abc", 6));
    CHECK(ImmGetCompositionStringA(def, GCS_COMPSTR, abuf, sizeof abuf) == 3 && !memcmp(abuf, "abc", 3));
    CHECK(ImmGetCompositionStringW(def, GCS_COMPATTR, attr, sizeof attr) == 3 && attr[0] == ATTR_INPUT);
    CHECK(ImmGetCompositionStringW(def, GCS_COMPCLAUSE, clause, sizeof clause) == 8 && clause[0] == 0 && clause[1] == 3);
    CHECK(ImmGetCompositionStringW(def, GCS_CURSORPOS, NULL, 0) == 3);
    CHECK(ImmGetCompositionStringW(def, 0x12345, buf, sizeof buf) == IMM_ERROR_GENERAL);   /* failure: unknown index */
    CHECK(!ImmSetCompositionStringW(def, 0x77, L"x", 2, NULL, 0));                        /* failure: unsupported action */
    /* ImmNotifyIME: complete makes the result (WM_IME_CHAR, then WM_CHAR through DefWindowProc) */
    nnotes = 0;
    CHECK(ImmNotifyIME(def, NI_COMPOSITIONSTR, CPS_COMPLETE, 0));
    pump();
    i = find(WM_IME_COMPOSITION, 0);
    CHECK(i >= 0 && (notes[i].lp & GCS_RESULTSTR) && notes[i].wp == 'a' && find(WM_IME_ENDCOMPOSITION, i) > i);
    CHECK(count(WM_IME_CHAR) == 3 && count(WM_CHAR) == 3 && notes[find(WM_CHAR, 0)].wp == 'a');
    CHECK(ImmGetCompositionStringW(def, GCS_RESULTSTR, buf, sizeof buf) == 6 && ImmGetCompositionStringW(def, GCS_COMPSTR, NULL, 0) == 0);
    CHECK(!ImmNotifyIME(def, NI_COMPOSITIONSTR, CPS_COMPLETE, 0));   /* failure: nothing to complete */
    ImmSetCompositionStringA(def, SCS_SETSTR, "xy", 2, NULL, 0);
    nnotes = 0;
    CHECK(ImmNotifyIME(def, NI_COMPOSITIONSTR, CPS_CANCEL, 0));
    CHECK(count(WM_IME_CHAR) == 0 && find(WM_IME_ENDCOMPOSITION, 0) >= 0 && ImmGetCompositionStringW(def, GCS_COMPSTR, NULL, 0) == 0);

    /* composition and candidate windows */
    COMPOSITIONFORM cf = { CFS_POINT, { 10, 12 } }, gcf = { 0 };
    nnotes = 0;
    CHECK(ImmSetCompositionWindow(def, &cf) && ImmGetCompositionWindow(def, &gcf) && gcf.dwStyle == CFS_POINT && gcf.ptCurrentPos.y == 12);
    CHECK(find(WM_IME_NOTIFY, 0) >= 0 && notes[find(WM_IME_NOTIFY, 0)].wp == IMN_SETCOMPOSITIONWINDOW);
    CANDIDATEFORM cand = { 1, CFS_CANDIDATEPOS, { 5, 6 } }, gc = { 0 };
    CHECK(ImmSetCandidateWindow(def, &cand) && ImmGetCandidateWindow(def, 1, &gc) && gc.ptCurrentPos.x == 5);
    cand.dwIndex = 4;
    CHECK(!ImmSetCandidateWindow(def, &cand) && !ImmGetCandidateWindow(def, 2, &gc));   /* failures: bad index, never set */

    /* the default IME window */
    HWND imew = ImmGetDefaultIMEWnd(w);
    CHECK(imew && GetClassNameW(imew, buf, 32) && !wcscmp(buf, L"IME") && ImmGetDefaultIMEWnd(child) == imew);
    CHECK(ImmGetDefaultIMEWnd((HWND)0x1234) == NULL);

    /* the input method (text-input-v3) through the test hook */
    CHECK(inject != NULL);
    if (inject && inject(L"", -1, -1, L"", 0, 0)) {
        nnotes = 0;
        ime(L"ni", 0, 2, L"", 0, 0);   /* a preedit with its target range */
        i = find(WM_IME_COMPOSITION, 0);
        CHECK(find(WM_IME_STARTCOMPOSITION, 0) == 0 && i > 0 && (notes[i].lp & GCS_COMPSTR) && notes[i].wp == 'i');
        CHECK(ImmGetCompositionStringW(def, GCS_COMPSTR, buf, sizeof buf) == 4 && !memcmp(buf, L"ni", 4));
        CHECK(ImmGetCompositionStringW(def, GCS_COMPATTR, attr, sizeof attr) == 2 && attr[0] == ATTR_TARGET_CONVERTED && ImmGetCompositionStringW(def, GCS_CURSORPOS, NULL, 0) == 0);
        ime(L"nih", 3, 3, L"", 0, 0);
        CHECK(ImmGetCompositionStringW(def, GCS_DELTASTART, NULL, 0) == 2 && count(WM_IME_STARTCOMPOSITION) == 1);
        nnotes = 0;
        ime(L"", -1, -1, L"\x4F60", 0, 0);   /* the commit: result, end, then the character */
        i = find(WM_IME_COMPOSITION, 0);
        CHECK(i >= 0 && (notes[i].lp & GCS_RESULTSTR) && notes[i].wp == 0x4F60 && find(WM_IME_ENDCOMPOSITION, i) > i);
        CHECK(find(WM_IME_CHAR, 0) >= 0 && find(WM_CHAR, 0) >= 0 && notes[find(WM_CHAR, 0)].wp == 0x4F60);
        /* a commit without a preedit still goes through a (short) composition */
        nnotes = 0;
        ime(L"", -1, -1, L"ok", 0, 0);
        CHECK(count(WM_IME_STARTCOMPOSITION) == 1 && count(WM_IME_ENDCOMPOSITION) == 1 && count(WM_CHAR) == 2);
        /* delete_surrounding: Backspace and Delete */
        nnotes = 0;
        ime(L"", -1, -1, L"", 2, 1);
        CHECK(count(WM_KEYDOWN) == 3 && notes[find(WM_KEYDOWN, 0)].wp == VK_BACK && count(WM_CHAR) == 2 && notes[find(WM_CHAR, 0)].wp == 8);
        /* a window without an input context gets the text as characters, no IME messages */
        ImmAssociateContext(child, NULL);
        SetFocus(child);
        nnotes = 0;
        ime(L"", -1, -1, L"zq", 0, 0);
        CHECK(count(WM_CHAR) == 2 && count(WM_IME_COMPOSITION) == 0 && notes[find(WM_CHAR, 0)].wp == 'z');
        /* the IME closed: also characters */
        SetFocus(w);
        ImmSetOpenStatus(def, FALSE);
        nnotes = 0;
        ime(L"", -1, -1, L"c", 0, 0);
        CHECK(count(WM_CHAR) == 1 && count(WM_IME_COMPOSITION) == 0);
        ImmSetOpenStatus(def, TRUE);
        /* an ANSI window: WM_IME_CHAR and WM_CHAR in the code page */
        WNDCLASSA wa = { 0 }; wa.lpfnWndProc = proc; wa.lpszClassName = "ImeTestA";
        RegisterClassA(&wa);
        HWND aw = CreateWindowExA(0, "ImeTestA", "ansi", WS_CHILD | WS_VISIBLE, 0, 30, 50, 20, w, NULL, NULL, NULL);
        SetFocus(aw);
        nnotes = 0;
        ime(L"", -1, -1, L"hi", 0, 0);
        CHECK(count(WM_IME_CHAR) == 2 && count(WM_CHAR) == 2 && notes[find(WM_CHAR, 0)].wp == 'h');
        DestroyWindow(aw);
    } else printf("ime: no test hook (TITANIA_TEST_HOOKS=1)\n");
    /* ImmDisableIME: no contexts for this thread any more */
    CHECK(ImmDisableIME(0) && ImmGetContext(w) == NULL);
    DestroyWindow(w);
    if (!fails) printf("IME OK\n");
    return fails;
}
