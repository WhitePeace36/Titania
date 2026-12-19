/* Wave 1255: Farever / KDE Plasma 6 Wayland text-input-v3 gating regression test.
 * Plain focused game windows must NOT enable zwp_text_input_v3 (which causes KWin's
 * hold-for-accents popup to hijack WASD/123 keys), while EDIT/RichEdit controls,
 * caret-bearing windows, and explicit ImmSetOpenStatus(TRUE)/ImmSetCompositionWindow/
 * ImmSetCandidateWindow/ImmSetStatusWindowPos opt-ins DO enable it and clean up on
 * focus change, DestroyCaret, ImmSetOpenStatus(FALSE), SetFocus(NULL), or ImmDisableIME. */
#include <stdio.h>
#include <windows.h>
#include <imm.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef int (WINAPI *hints_t)(HWND, int);
static hints_t wl_hints;

static int ti_wanted(HWND h) { return wl_hints ? wl_hints(h, 0x50) : -1; }
static int ti_wl_state(HWND h) { return wl_hints ? wl_hints(h, 0x51) : -1; }

static void check_ti(HWND h, int expect, int line)
{
    int got = ti_wanted(h);
    if (got != expect) {
        printf("FAIL line %d: ti_wanted=%d expect=%d\n", line, got, expect);
        fails++;
    }
    int wl = ti_wl_state(h);
    if (wl >= 0) {
        int wl_on = wl > 0 ? 1 : 0;
        if (wl_on != expect) {
            printf("FAIL line %d: ti_wl_state=%d expect_on=%d\n", line, wl, expect);
            fails++;
        }
    }
}
#define CHECK_TI(h, expect) check_ti((h), (expect), __LINE__)

static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    wl_hints = (hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    CHECK(wl_hints != NULL);
    if (!wl_hints) return 1;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.lpszClassName = L"HL_WIN";
    CHECK(RegisterClassW(&wc) != 0);

    HWND game = CreateWindowExW(0, L"HL_WIN", L"Farever", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                0, 0, 320, 200, NULL, NULL, NULL, NULL);
    HWND custom = CreateWindowExW(0, L"HL_WIN", L"Custom", WS_CHILD | WS_VISIBLE,
                                  10, 10, 120, 30, game, NULL, NULL, NULL);
    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE,
                                10, 50, 120, 24, game, NULL, NULL, NULL);
    CHECK(game && custom && edit);

    /* 1. Plain focused game window: ImmGetOpenStatus stays TRUE, but text-input-v3 stays OFF. */
    SetFocus(game);
    HIMC def = ImmGetContext(game);
    CHECK(def != NULL && ImmGetOpenStatus(def));
    CHECK_TI(game, 0);
    CHECK(ti_wanted(NULL) == 0);

    /* 2. Focusing an EDIT control enables text-input-v3; switching back to game disables it. */
    SetFocus(edit);
    CHECK_TI(edit, 1);
    SetFocus(game);
    CHECK_TI(game, 0);
    CHECK(ti_wanted(NULL) == 0);

    /* 3. Focusing a RichEdit20W control enables text-input-v3; switching back disables it. */
    if (LoadLibraryW(L"riched20.dll")) {
        HWND re = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | WS_VISIBLE,
                                  10, 80, 120, 24, game, NULL, NULL, NULL);
        CHECK(re != NULL);
        if (re) {
            SetFocus(re);
            CHECK_TI(re, 1);
            SetFocus(game);
            CHECK_TI(game, 0);
            DestroyWindow(re);
        }
    }

    /* 4. Custom window with caret: CreateCaret + ShowCaret enables; DestroyCaret disables.
     * Also verify GetLastError() is not clobbered by caret/IMM sync. */
    SetFocus(custom);
    CHECK_TI(custom, 0);
    SetLastError(0x13572468u);
    CHECK(CreateCaret(custom, NULL, 1, 16) && GetLastError() == 0x13572468u);
    CHECK(ShowCaret(custom) && GetLastError() == 0x13572468u);
    CHECK_TI(custom, 1);
    SetLastError(0x24681357u);
    CHECK(SetCaretPos(24, 12) && GetLastError() == 0x24681357u);
    CHECK_TI(custom, 1);
    SetLastError(0x11223344u);
    CHECK(DestroyCaret() && GetLastError() == 0x11223344u);
    CHECK_TI(custom, 0);

    /* 5. Explicit ImmSetOpenStatus(TRUE) opts in even though default_imc.open was already TRUE;
     * focus change to plain game window clears default opt-in; ImmSetOpenStatus(FALSE) disables. */
    SetFocus(custom);
    CHECK_TI(custom, 0);
    CHECK(ImmGetOpenStatus(def));
    CHECK(ImmSetOpenStatus(def, TRUE));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);
    SetFocus(custom);
    CHECK_TI(custom, 0);
    CHECK(ImmSetOpenStatus(def, TRUE));
    CHECK_TI(custom, 1);
    CHECK(ImmSetOpenStatus(def, FALSE));
    CHECK_TI(custom, 0);
    CHECK(ImmSetOpenStatus(def, TRUE));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);

    /* 6. Explicit ImmSetCompositionWindow / ImmSetCandidateWindow / ImmSetStatusWindowPos opt in. */
    SetFocus(custom);
    CHECK_TI(custom, 0);
    COMPOSITIONFORM cf = { CFS_POINT, { 10, 12 }, { 0, 0, 0, 0 } };
    CHECK(ImmSetCompositionWindow(def, &cf));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);

    SetFocus(custom);
    CHECK_TI(custom, 0);
    CANDIDATEFORM cand = { 0, CFS_CANDIDATEPOS, { 14, 16 }, { 0, 0, 0, 0 } };
    CHECK(ImmSetCandidateWindow(def, &cand));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);

    SetFocus(custom);
    CHECK_TI(custom, 0);
    POINT spt = { 5, 6 };
    CHECK(ImmSetStatusWindowPos(def, &spt));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);

    /* 7. Custom HIMC: created closed, opens on ImmSetOpenStatus(TRUE), survives focus round-trip,
     * does not leak to plain game window, disables on ImmAssociateContext(NULL) or restore to def. */
    HIMC mine = ImmCreateContext();
    CHECK(mine != NULL);
    CHECK(ImmAssociateContext(custom, mine) == def);
    SetFocus(custom);
    CHECK_TI(custom, 0);
    CHECK(ImmSetOpenStatus(mine, TRUE));
    CHECK_TI(custom, 1);
    SetFocus(game);
    CHECK_TI(game, 0);
    SetFocus(custom);
    CHECK_TI(custom, 1);
    CHECK(ImmAssociateContext(custom, NULL) == mine);
    CHECK_TI(custom, 0);
    CHECK(ImmAssociateContext(custom, def) == NULL);
    CHECK_TI(custom, 0);
    CHECK(ImmDestroyContext(mine));

    /* 8. EDIT respects ImmSetOpenStatus(FALSE), SetFocus(NULL), and ImmDisableIME(0). */
    SetFocus(edit);
    CHECK_TI(edit, 1);
    CHECK(ImmSetOpenStatus(def, FALSE));
    CHECK_TI(edit, 0);
    CHECK(ImmSetOpenStatus(def, TRUE));
    CHECK_TI(edit, 1);
    SetFocus(NULL);
    CHECK(ti_wanted(NULL) == 0);
    SetFocus(edit);
    CHECK_TI(edit, 1);
    CHECK(ImmDisableIME(0));
    CHECK_TI(edit, 0);

    ImmReleaseContext(game, def);
    DestroyWindow(game);
    if (!fails) printf("WAVE_1255_FAREVER_TEXT_INPUT OK\n");
    return fails;
}
