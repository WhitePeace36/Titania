/* imm32 and the WM_IME_* messages (src/imm.cpp): input contexts and associations, open and
 * conversion status, the composition strings and their attributes, ImmNotifyIME, composition and
 * candidate windows, the default IME window, DefWindowProc's WM_IME_COMPOSITION -> WM_IME_CHAR ->
 * WM_CHAR. The input method's events (text-input-v3 preedit / commit / delete_surrounding) are
 * injected through Titania's test hook (TITANIA_TEST_HOOKS=1), which feeds the same path. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <imm.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct { UINT msg; WPARAM wp; LPARAM lp; } note;
static note notes[256]; static int nnotes;
static int aware_ime;   /* the window takes GCS_RESULTSTR itself (an IME-aware editor) */
#define NOTE_RESULT 0xFFFF
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_IME_COMPOSITION && aware_ime && (l & GCS_RESULTSTR)) {
        HIMC c = ImmGetContext(h); WCHAR r[16] = { 0 };
        ImmGetCompositionStringW(c, GCS_RESULTSTR, r, sizeof r - 2);
        ImmReleaseContext(h, c);
        if (nnotes < 256) { notes[nnotes].msg = NOTE_RESULT; notes[nnotes].wp = r[0]; notes[nnotes].lp = 0; nnotes++; }
        return 0;
    }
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
/* the WM_CHARs seen, in order, are exactly these */
static int chars_are(const WCHAR *want)
{
    int k = 0;
    for (int i = 0; i < nnotes; i++) if (notes[i].msg == WM_CHAR) { if (!want[k] || notes[i].wp != want[k]) return 0; k++; }
    return !want[k];
}
/* the key-downs, characters and taken results seen, in order: "K08 C08 Rx" */
static const char *seq(void)
{
    static char b[512]; b[0] = 0;
    for (int i = 0; i < nnotes && strlen(b) < 480; i++) {
        char t[16];
        if (notes[i].msg == WM_KEYDOWN) sprintf(t, "K%02x ", (unsigned)notes[i].wp);
        else if (notes[i].msg == WM_CHAR) sprintf(t, notes[i].wp >= 0x20 ? "C%c " : "C%02x ", (unsigned)notes[i].wp);
        else if (notes[i].msg == NOTE_RESULT) sprintf(t, "R%c ", (int)notes[i].wp);
        else continue;
        strcat(b, t);
    }
    return b;
}
static int seq_is(const char *want)
{
    const char *got = seq();
    if (strcmp(got, want)) { printf("ime sequence: got \"%s\", want \"%s\"\n", got, want); return 0; }
    return 1;
}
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
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(child, mine) && GetLastError() == ERROR_SUCCESS);   /* success clears the last error (Windows) */
    SetLastError(0xdeadbeef);
    CHECK(ImmDestroyContext(mine) && GetLastError() == ERROR_SUCCESS);   /* the child goes back to the default one */
    HIMC lone = ImmCreateContext();
    SetLastError(0xdeadbeef);
    CHECK(lone && ImmDestroyContext(lone) && GetLastError() == 0xdeadbeef);   /* associated with nothing: last error kept */
    SetLastError(0xdeadbeef);
    CHECK(!ImmDestroyContext(def) && GetLastError() == 0xdeadbeef);   /* the default context stays, the last error too */
    SetLastError(0xdeadbeef);
    CHECK(!ImmDestroyContext(mine) && GetLastError() == ERROR_INVALID_HANDLE);   /* gone */
    CHECK(ImmIsIME(GetKeyboardLayout(0)) && !ImmIsIME(NULL));   /* the text services' IME serves any layout */
    CHECK(ImmGetDescriptionW(GetKeyboardLayout(0), NULL, 0) == 0);   /* ...but a plain layout is no IME of its own */

    /* open and conversion status */
    SetLastError(0xdeadbeef);
    CHECK(ImmGetOpenStatus(def) && GetLastError() == ERROR_SUCCESS);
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
    CHECK(ImmNotifyIME(def, NI_COMPOSITIONSTR, CPS_COMPLETE, 0));    /* Win11 26100: empty CPS_COMPLETE succeeds */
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
    /* candidate lists: the compositor's input method shows its own candidates, a context holds none (topic 231:
     * ImmGetCandidateListA/W were missing); every index, size and context gives 0 and leaves the buffer alone */
    {
        BYTE cl[256]; memset(cl, 0xcc, sizeof cl);
        CHECK(ImmGetCandidateListW(def, 0, NULL, 0) == 0 && ImmGetCandidateListA(def, 0, NULL, 0) == 0);
        CHECK(ImmGetCandidateListW(def, 0, (CANDIDATELIST *)cl, sizeof cl) == 0 && cl[0] == 0xcc);
        CHECK(ImmGetCandidateListA(def, 3, (CANDIDATELIST *)cl, sizeof cl) == 0 && cl[0] == 0xcc);
        CHECK(ImmGetCandidateListW(def, 0xffffffff, (CANDIDATELIST *)cl, 1) == 0 && cl[0] == 0xcc);
        CHECK(ImmGetCandidateListW(NULL, 0, (CANDIDATELIST *)cl, sizeof cl) == 0 && ImmGetCandidateListA(NULL, 0, NULL, 0) == 0);
        CHECK(ImmGetCandidateListW((HIMC)0x1234, 0, (CANDIDATELIST *)cl, sizeof cl) == 0 && cl[0] == 0xcc);
        HIMC own = ImmCreateContext();
        CHECK(own && ImmGetCandidateListW(own, 0, (CANDIDATELIST *)cl, sizeof cl) == 0 && cl[0] == 0xcc);
        ImmDestroyContext(own);
    }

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
        /* a deletion with a commit (autocorrect): the Backspace's character comes before the new text
         * (bug: TranslateMessage made it after the already-posted commit, deleting the new character) */
        nnotes = 0;
        ime(L"", -1, -1, L"x", 1, 0);
        CHECK(chars_are(L"\bx"));
        /* a key still queued when the input method commits: its character comes first */
        typedef BOOL (WINAPI *key_t)(UINT, BOOL, UINT);
        key_t inject_key = (key_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
        CHECK(inject_key && inject_key(0, FALSE, 0));
        if (inject_key) {
            nnotes = 0;
            inject_key(30 /* KEY_A */, TRUE, 'a'); inject_key(30, FALSE, 'a');
            inject(L"", -1, -1, L"x", 0, 0);
            pump();
            CHECK(chars_are(L"ax"));
            /* the same with a mouse-only PeekMessage in between: it skips the key, and the commit
             * behind it waits (bug: it ran: "xa") */
            nnotes = 0;
            inject_key(30, TRUE, 'a'); inject_key(30, FALSE, 'a');
            inject(L"", -1, -1, L"x", 0, 0);
            MSG pm;
            PeekMessageW(&pm, NULL, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE);
            pump();
            CHECK(chars_are(L"ax"));
            /* and with a MsgWaitForMultipleObjects in between, the key already seen: the wait does
             * not run the commit ahead of the key (bug: "xa"), nor does it spin on it.
             * Drain asynchronous initial compositor map/focus messages (WM_ACTIVATEAPP/WM_ACTIVATE/
             * WM_SETFOCUS on KWin) before asserting 200 ms of QS_POSTMESSAGE silence. */
            for (DWORD end = GetTickCount() + 100; (LONG)(end - GetTickCount()) > 0; Sleep(5)) pump();
            nnotes = 0;
            inject_key(30, TRUE, 'a'); inject_key(30, FALSE, 'a');
            GetQueueStatus(QS_ALLINPUT);
            inject(L"", -1, -1, L"x", 0, 0);
            DWORD t0 = GetTickCount();
            CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_POSTMESSAGE | QS_SENDMESSAGE) == WAIT_TIMEOUT);
            CHECK(GetTickCount() - t0 >= 150);
            CHECK(nnotes == 0);
            pump();
            CHECK(chars_are(L"ax"));
        }
        /* events that follow a replacing one before the program looks keep their order: the keys and
         * the commit of the first stay where it was (bug: they went to the tail of the queue, so the
         * next event or key overtook the commit) */
        if (inject_key) {
            for (int aware = 0; aware < 2; aware++) {
                aware_ime = aware;
                nnotes = 0;
                inject(L"", -1, -1, L"x", 1, 0); inject(L"", -1, -1, L"y", 1, 0);
                pump();
                CHECK(seq_is(aware ? "K08 C08 Rx K08 C08 Ry " : "K08 C08 Cx K08 C08 Cy "));
                nnotes = 0;
                inject(L"", -1, -1, L"x", 1, 0); inject_key(30, TRUE, 'a'); inject_key(30, FALSE, 'a');
                pump();
                CHECK(seq_is(aware ? "K08 C08 Rx K41 Ca " : "K08 C08 Cx K41 Ca "));
                nnotes = 0;
                inject(L"", -1, -1, L"x", 1, 0); inject(L"", -1, -1, L"y", 0, 0);
                pump();
                CHECK(seq_is(aware ? "K08 C08 Rx Ry " : "K08 C08 Cx Cy "));
            }
            aware_ime = 0;
        }
        /* an IME-aware window takes the result itself: the Backspace (key and character) still comes
         * first (bug: the result was sent inside the event, ahead of the posted Backspace) */
        nnotes = 0; aware_ime = 1;
        ime(L"", -1, -1, L"x", 1, 0);
        aware_ime = 0;
        {
            int kd = find(WM_KEYDOWN, 0), ch = find(WM_CHAR, 0), res = find(NOTE_RESULT, 0);
            if (!(kd >= 0 && ch > kd && res > ch)) printf("ime aware order: kd %d char %d result %d\n", kd, ch, res);
            CHECK(kd >= 0 && notes[kd].wp == VK_BACK && ch > kd && notes[ch].wp == 8 && res > ch && notes[res].wp == 'x');
            CHECK(count(WM_CHAR) == 1);   /* only the Backspace: the result was taken, never turned into characters */
        }
        /* a window without an input context gets the text as characters, no IME messages */
        ImmAssociateContext(child, NULL);
        SetFocus(child);
        nnotes = 0;
        ime(L"", -1, -1, L"zq", 0, 0);
        CHECK(count(WM_CHAR) == 2 && count(WM_IME_COMPOSITION) == 0 && notes[find(WM_CHAR, 0)].wp == 'z');
        nnotes = 0;
        ime(L"", -1, -1, L"y", 1, 0);   /* without an input context too */
        CHECK(chars_are(L"\by"));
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
    } else { CHECK(!test_hooks_on()); printf("ime: no test hook (TITANIA_TEST_HOOKS=1)\n"); }
    /* ImmGetCandidateListCountA/W: valid context returns sizeof(CANDIDATEINFO) == 144 with count == 0 */
    {
        DWORD cnt = 99;
        CHECK(ImmGetCandidateListCountW(def, &cnt) == 144 && cnt == 0);
        cnt = 99;
        CHECK(ImmGetCandidateListCountA(def, &cnt) == 144 && cnt == 0);
        cnt = 99;
        CHECK(ImmGetCandidateListCountW(NULL, &cnt) == 0 && cnt == 0);
        CHECK(ImmGetCandidateListCountW(def, NULL) == 0);
    }
    /* ImmDisableIME: no contexts for this thread any more */
    CHECK(ImmDisableIME(0) && ImmGetContext(w) == NULL);
    DestroyWindow(w);
    if (!fails) printf("IME OK\n");
    return fails;
}
