/* Wave 1123: ReactOS gdi32:CreateFontIndirect (23 checks), user32:RegisterClassEx (ScrollBar),
 * and imm32 input-ordered ime_event stale-state race under filtered PeekMessage + focus/cancel. */
#include <windows.h>
#include <imm.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ---- 1. gdi32:CreateFontIndirect / EnumFontFamiliesEx ---- */
#define VAR_PITCH_BIT TMPF_FIXED_PITCH

static int CALLBACK tt_installed_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)lp;
    return type == TRUETYPE_FONTTYPE ? 0 : 1;
}
static BOOL is_tt_installed(HDC dc, const char *name)
{
    LOGFONTA lf;
    ZeroMemory(&lf, sizeof lf);
    lf.lfCharSet = DEFAULT_CHARSET;
    lstrcpynA(lf.lfFaceName, name, LF_FACESIZE);
    return EnumFontFamiliesExA(dc, &lf, tt_installed_cb, 0, 0) == 0;
}

static int CALLBACK cs_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)type;
    return tm->tmCharSet == (BYTE)lp ? 0 : 1;
}
static BOOL is_cs_installed(HDC dc, BYTE cs)
{
    LOGFONTA lf;
    ZeroMemory(&lf, sizeof lf);
    lf.lfCharSet = DEFAULT_CHARSET;
    return EnumFontFamiliesExA(dc, &lf, cs_cb, cs, 0) == 0;
}

static int CALLBACK fixed_cs_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)type;
    return (tm->tmCharSet == (BYTE)lp && !(tm->tmPitchAndFamily & VAR_PITCH_BIT)) ? 0 : 1;
}
static BOOL is_fixed_cs_installed(HDC dc, BYTE cs)
{
    LOGFONTA lf;
    ZeroMemory(&lf, sizeof lf);
    lf.lfCharSet = DEFAULT_CHARSET;
    return EnumFontFamiliesExA(dc, &lf, fixed_cs_cb, cs, 0) == 0;
}

struct subst_ctx { const char *alias; int count; int bad_face; int bad_full; };
static int CALLBACK subst_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    const ENUMLOGFONTA *e = (const ENUMLOGFONTA *)lf;
    struct subst_ctx *c = (struct subst_ctx *)lp;
    (void)tm; (void)type;
    if (lstrcmpiA(lf->lfFaceName, c->alias) == 0) {
        c->count++;
        if (lstrcmpA(lf->lfFaceName, c->alias) != 0) c->bad_face++;
        if (lstrcmpA((const char *)e->elfFullName, c->alias) == 0) c->bad_full++;
    }
    return 1;
}

static int CALLBACK count_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    return 1;
}

static void test_fonts(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL);

    /* FontPresence: Marlett, MS Shell Dlg, MS Shell Dlg 2, SYMBOL_CHARSET, OEM_CHARSET (incl. fixed) */
    CHECK(is_tt_installed(dc, "Marlett"));
    CHECK(is_tt_installed(dc, "MS Shell Dlg"));
    CHECK(is_tt_installed(dc, "MS Shell Dlg 2"));
    CHECK(is_cs_installed(dc, SYMBOL_CHARSET));
    CHECK(is_cs_installed(dc, OEM_CHARSET));
    CHECK(is_fixed_cs_installed(dc, OEM_CHARSET));

    /* Marlett is SYMBOL_CHARSET only (ANSI_CHARSET enumerates 0 entries) */
    {
        LOGFONTA lf;
        int n = 0;
        ZeroMemory(&lf, sizeof lf);
        lf.lfCharSet = ANSI_CHARSET;
        lstrcpyA(lf.lfFaceName, "Marlett");
        EnumFontFamiliesExA(dc, &lf, count_cb, (LPARAM)&n, 0);
        CHECK(n == 0);
        lf.lfCharSet = SYMBOL_CHARSET;
        EnumFontFamiliesExA(dc, &lf, count_cb, (LPARAM)&n, 0);
        CHECK(n > 0);
    }

    /* FontSubstitutes aliases: enumerated by name (lfFaceName=alias, elfFullName!=alias), not on wildcard */
    {
        static const char *const aliases[2] = { "MS Shell Dlg", "MS Shell Dlg 2" };
        for (int i = 0; i < 2; i++) {
            struct subst_ctx sc = { aliases[i], 0, 0, 0 };
            EnumFontFamiliesExA(dc, NULL, subst_cb, (LPARAM)&sc, 0);
            CHECK(sc.count == 0);
            LOGFONTA lf;
            ZeroMemory(&lf, sizeof lf);
            lf.lfCharSet = DEFAULT_CHARSET;
            lstrcpyA(lf.lfFaceName, aliases[i]);
            EnumFontFamiliesExA(dc, &lf, subst_cb, (LPARAM)&sc, 0);
            CHECK(sc.count > 0 && sc.bad_face == 0 && sc.bad_full == 0);
        }
    }

    /* Marlett with DEFAULT_CHARSET and "" with SYMBOL_CHARSET realize SYMBOL_CHARSET */
    {
        LOGFONTA lf;
        TEXTMETRICA tm;
        FONTSIGNATURE fs;
        ZeroMemory(&lf, sizeof lf);
        lf.lfCharSet = DEFAULT_CHARSET;
        lstrcpyA(lf.lfFaceName, "Marlett");
        HFONT f = CreateFontIndirectA(&lf), old = SelectObject(dc, f);
        CHECK(f && GetTextMetricsA(dc, &tm) && tm.tmCharSet == SYMBOL_CHARSET);
        CHECK(GetTextCharsetInfo(dc, &fs, 0) == SYMBOL_CHARSET && (fs.fsCsb[0] & 0x80000000u));
        SelectObject(dc, old); DeleteObject(f);

        ZeroMemory(&lf, sizeof lf);
        lf.lfCharSet = SYMBOL_CHARSET;
        f = CreateFontIndirectA(&lf); old = SelectObject(dc, f);
        CHECK(f && GetTextMetricsA(dc, &tm) && tm.tmCharSet == SYMBOL_CHARSET);
        SelectObject(dc, old); DeleteObject(f);
    }

    /* Unnamed CreateFontIndirectA for every installed charset (OEM, CJK, Thai, Cyrillic, Greek) */
    {
        static const BYTE charsets[] = {
            OEM_CHARSET, CHINESEBIG5_CHARSET, GB2312_CHARSET, SHIFTJIS_CHARSET,
            HANGUL_CHARSET, JOHAB_CHARSET, THAI_CHARSET, RUSSIAN_CHARSET, GREEK_CHARSET
        };
        for (size_t i = 0; i < sizeof charsets; i++) {
            BYTE cs = charsets[i];
            if (!is_cs_installed(dc, cs)) continue;
            for (int mode = 0; mode < 3; mode++) {
                LOGFONTA lf;
                TEXTMETRICA tm;
                ZeroMemory(&lf, sizeof lf);
                lf.lfCharSet = cs;
                lf.lfWeight = (mode == 1) ? FW_BOLD : FW_DONTCARE;
                lf.lfPitchAndFamily = (mode == 2) ? (FIXED_PITCH | FF_DONTCARE) : (DEFAULT_PITCH | FF_DONTCARE);
                HFONT f = CreateFontIndirectA(&lf), old = SelectObject(dc, f);
                CHECK(f && GetTextMetricsA(dc, &tm));
                if (tm.tmCharSet != cs)
                    printf("  charset %u mode %d: got tmCharSet=%u\n", (unsigned)cs, mode, (unsigned)tm.tmCharSet);
                CHECK(tm.tmCharSet == cs);
                if (mode == 1) CHECK(tm.tmWeight >= FW_BOLD);
                else if (cs != JOHAB_CHARSET) CHECK(tm.tmWeight <= FW_MEDIUM);
                SelectObject(dc, old); DeleteObject(f);
            }
        }
    }

    /* Terminal (OEM/DEFAULT) and raster + OEM_CHARSET realize OEM_CHARSET; Fixedsys + DEFAULT stays ANSI */
    {
        LOGFONTA lf;
        FONTSIGNATURE fs;
        ZeroMemory(&lf, sizeof lf);
        lf.lfHeight = 12;
        lf.lfCharSet = OEM_CHARSET;
        lf.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
        lstrcpyA(lf.lfFaceName, "Terminal");
        HFONT f = CreateFontIndirectA(&lf), old = SelectObject(dc, f);
        CHECK(f && GetTextCharsetInfo(dc, &fs, 0) == OEM_CHARSET && (fs.fsCsb[0] & 0x40000000u));
        SelectObject(dc, old); DeleteObject(f);

        lf.lfCharSet = DEFAULT_CHARSET;
        f = CreateFontIndirectA(&lf); old = SelectObject(dc, f);
        CHECK(f && GetTextCharset(dc) == OEM_CHARSET);
        SelectObject(dc, old); DeleteObject(f);

        lstrcpyA(lf.lfFaceName, "Fixedsys");
        lf.lfCharSet = OEM_CHARSET;
        f = CreateFontIndirectA(&lf); old = SelectObject(dc, f);
        CHECK(f && GetTextCharset(dc) == OEM_CHARSET);
        SelectObject(dc, old); DeleteObject(f);

        lf.lfCharSet = DEFAULT_CHARSET;
        f = CreateFontIndirectA(&lf); old = SelectObject(dc, f);
        CHECK(f && GetTextCharset(dc) == ANSI_CHARSET);
        SelectObject(dc, old); DeleteObject(f);
    }

    DeleteDC(dc);
}

/* ---- 2. user32:RegisterClassEx (ScrollBar is unregisterable like Win11 26100) ---- */
static void test_regclass_scrollbar(void)
{
    HMODULE hmod = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    ATOM a = (ATOM)GetClassInfoExW(hmod, L"ScrollBar", &wc);
    CHECK(a != 0);
    CHECK(UnregisterClassW(L"ScrollBar", hmod));
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    SetLastError(0);
    ATOM b = (ATOM)GetClassInfoExW(hmod, L"ScrollBar", &wc);
    CHECK(b == 0 && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST);

    /* win32k server class (#32768 menu) still cannot be unregistered */
    SetLastError(0);
    CHECK(!UnregisterClassW(L"#32768", NULL) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST);
}

/* ---- 3. imm32: stale ime_event held behind skipped input during filtered PeekMessage ---- */
static int ime_comp_msgs, ime_char_msgs;
static LRESULT CALLBACK imm_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_IME_STARTCOMPOSITION || m == WM_IME_COMPOSITION) ime_comp_msgs++;
    if (m == WM_CHAR) ime_char_msgs++;
    return DefWindowProcW(h, m, w, l);
}
static void pump_all(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
}

static void test_imm_stale_event(void)
{
    typedef BOOL (WINAPI *inject_ime_t)(const WCHAR *, int, int, const WCHAR *, unsigned, unsigned);
    typedef BOOL (WINAPI *inject_key_t)(UINT, BOOL, UINT);
    inject_ime_t inject_ime = (inject_ime_t)(void *)GetProcAddress(GetModuleHandleW(L"imm32.dll"), "TitaniaInjectIme");
    inject_key_t inject_key = (inject_key_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
    if (!inject_ime || !inject_key || !inject_ime(L"", -1, -1, L"", 0, 0)) {
        CHECK(!test_hooks_on());
        printf("imm stale test skipped (no TITANIA_TEST_HOOKS=1)\n");
        return;
    }

    WNDCLASSW wc = { 0, imm_wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Wave1123Imm" };
    CHECK(RegisterClassW(&wc) != 0);
    HWND w1 = CreateWindowExW(0, L"Wave1123Imm", L"w1", WS_OVERLAPPEDWINDOW, 0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"Wave1123Imm", L"w2", WS_OVERLAPPEDWINDOW, 0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2);
    SetActiveWindow(w1);
    SetFocus(w1);
    HIMC himc = ImmGetContext(w1);
    CHECK(himc != NULL);
    CHECK(ImmSetOpenStatus(himc, TRUE));
    pump_all();

    /* Case A: key queued ahead of ime_event; mouse-only PeekMessage skips key (holding ime_event back);
     * focus bounces w1 -> w2 -> w1 before pump; stale preedit must be dropped (not start composition). */
    ime_comp_msgs = ime_char_msgs = 0;
    CHECK(inject_key(30 /* KEY_A */, TRUE, 'a'));
    CHECK(inject_ime(L"stale", 0, 5, L"", 0, 0));
    { MSG pm; PeekMessageW(&pm, NULL, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE); }
    SetFocus(w2);
    SetFocus(w1);
    pump_all();
    CHECK(ime_comp_msgs == 0);
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPSTR, NULL, 0) == 0);

    /* Case B: live composition active; stale preedit queued behind key; ImmNotifyIME(CPS_CANCEL) runs
     * before pump; stale preedit must NOT resurrect the cancelled composition. */
    CHECK(inject_ime(L"live", 0, 4, L"", 0, 0));
    pump_all();
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPSTR, NULL, 0) == 8);
    ime_comp_msgs = 0;
    CHECK(inject_key(30, FALSE, 'a'));
    CHECK(inject_ime(L"zombie", 0, 6, L"", 0, 0));
    { MSG pm; PeekMessageW(&pm, NULL, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE); }
    CHECK(ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_CANCEL, 0));
    ime_comp_msgs = 0;
    pump_all();
    CHECK(ime_comp_msgs == 0);
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPSTR, NULL, 0) == 0);

    /* Case C: a fresh IME commit after the focus bounce and cancel still delivers normally */
    ime_comp_msgs = ime_char_msgs = 0;
    CHECK(inject_ime(L"", -1, -1, L"ok", 0, 0));
    pump_all();
    CHECK(ime_comp_msgs >= 2 && ime_char_msgs == 2);

    ImmReleaseContext(w1, himc);
    DestroyWindow(w2);
    DestroyWindow(w1);
    UnregisterClassW(L"Wave1123Imm", wc.hInstance);
}

int main(void)
{
    test_fonts();
    test_imm_stale_event();
    test_regclass_scrollbar();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1123 OK\n");
    return 0;
}
