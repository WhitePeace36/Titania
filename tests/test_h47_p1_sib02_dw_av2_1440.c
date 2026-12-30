/*
 * test_h47_p1_sib02_dw_av2_1440.c — Regression tests for:
 *   1. H47-SIB-02 (dwrite_layout.cpp): SetFontFamilyName / SetLocaleName concurrent NUL race
 *      (must truncate at embedded NUL so GetFontFamilyNameLength == lstrlenW(GetFontFamilyName)).
 *   2. H46-SEC-04 (user32_misc.cpp): Unlabeled (default-SD) WindowStation & Desktop enforce
 *      default Medium-IL NO_WRITE_UP and < 2 impersonation rejection across OpenWindowStation,
 *      OpenDesktop, OpenInputDesktop, and DuplicateHandle access expansion.
 *   3. H47-AV-02 (dwrite.cpp & user32_misc.cpp):
 *      - dwrite zero_glyphs_cold / get_glyph_indices_chunked / get_design_glyph_metrics_chunked /
 *        get_design_glyph_advances_chunked / GetKerningPairAdjustments faulting buffers.
 *      - user32_misc attached_queue_bfs_locked >64-thread overflow path with open-addressed htab.
 *   4. H46-NLS-08 (nls.cpp):
 *      - Multi-LCID TLS cache alternation across 6 LCIDs (GetLocaleInfoW, CompareStringW,
 *        LCMapStringW, GetStringTypeExW, SetThreadLocale).
 *      - Special/invalid/transient locale name negative-cache parity.
 *      - Concurrent multi-thread collator() construction across distinct locales & flags.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        if (g_fail <= 30) { \
            fprintf(stderr, "FAIL [%s:%d] (gle=%lu): " fmt "\n", __FILE__, __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
            fflush(stderr); \
        } \
    } \
} while (0)

/* ---- SEH helper via VEH + setjmp/longjmp (MinGW GCC dual-arch safe) ---- */
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

/* ================================================================== 1. H47-SIB-02 */
static struct { volatile LONG on; volatile WCHAR *p; } g_flip;

static DWORD WINAPI flip_w_thread(void *arg)
{
    (void)arg;
    for (int i = 0; g_flip.on; i++) {
        *g_flip.p = (i & 1) ? L'x' : 0;
        for (int k = 0; k < (i * 7 & 63); k++) YieldProcessor();
    }
    return 0;
}

static void test_dwrite_sib02_and_av02(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL, "LoadLibrary(dwrite.dll)");
    if (!mod) return;
    pDWriteCreateFactory create_f = (pDWriteCreateFactory)(void *)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(create_f != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!create_f) return;

    IDWriteFactory *f0 = NULL;
    HRESULT hr = create_f(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&f0);
    CHECK(hr == S_OK && f0 != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!f0) return;

    /* 1a. H47-SIB-02: SetFontFamilyName / SetLocaleName race with embedded NUL */
    IDWriteTextFormat *fmt = NULL;
    IDWriteTextLayout *lay = NULL;
    hr = IDWriteFactory_CreateTextFormat(f0, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         16.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (fmt) {
        hr = IDWriteFactory_CreateTextLayout(f0, L"abc", 3, fmt, 200.0f, 200.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=%#lx", (unsigned long)hr);
    }
    if (lay) {
        static const DWRITE_TEXT_RANGE all = { 0, 1000 };
        for (UINT32 pos = 0; pos < 3; pos++) {
            DWRITE_TEXT_RANGE r = { pos, 1 };
            CHECK(IDWriteTextLayout_SetFontSize(lay, 20.0f + pos, r) == S_OK, "SetFontSize %u", pos);
        }
        static WCHAR name[41];
        for (int i = 0; i < 40; i++) name[i] = L'x';
        name[11] = L'-';
        name[40] = 0;

        g_flip.p = &name[20];
        g_flip.on = 1;
        HANDLE th = CreateThread(NULL, 0, flip_w_thread, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread flip");
        if (th) {
            ULONGLONG end = GetTickCount64() + 250;
            int iters = 0, bad_fam = 0, bad_loc = 0;
            while (GetTickCount64() < end || iters < 200) {
                UINT32 m[3] = { 0, 0, 0 }, n = 0;
                WCHAR back[41];
                memset(back, 0, sizeof back);
                if (IDWriteTextLayout_SetFontFamilyName(lay, name, all) != S_OK ||
                    IDWriteTextLayout_GetFontFamilyName(lay, 0, back, 41, NULL) != S_OK) {
                    bad_fam++;
                } else {
                    for (UINT32 i = 0; i < 3; i++)
                        IDWriteTextLayout_GetFontFamilyNameLength(lay, i, &m[i], NULL);
                    if (!(m[0] == m[1] && m[1] == m[2] && m[0] == (UINT32)lstrlenW(back)))
                        bad_fam++;
                }
                HRESULT lhr = IDWriteTextLayout_SetLocaleName(lay, name + 3, all);
                IDWriteTextLayout_GetLocaleNameLength(lay, 0, &n, NULL);
                if (!((lhr == S_OK && n == 17) || (lhr == E_INVALIDARG && n == 5)))
                    bad_loc++;
                IDWriteTextLayout_SetLocaleName(lay, L"en-us", all);
                iters++;
            }
            g_flip.on = 0;
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            CHECK(bad_fam == 0, "SetFontFamilyName race mismatches=%d (iters=%d)", bad_fam, iters);
            CHECK(bad_loc == 0, "SetLocaleName race mismatches=%d (iters=%d)", bad_loc, iters);
        }
        IDWriteTextLayout_Release(lay);
    }
    if (fmt) IDWriteTextFormat_Release(fmt);

    /* 1b. H47-AV-02: dwrite.cpp faulting / readonly buffers on chunked & cold paths */
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *ffam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace1 *face1 = NULL;
    UINT32 idx = 0;
    BOOL exists = FALSE;
    if (IDWriteFactory_GetSystemFontCollection(f0, &coll, FALSE) == S_OK && coll) {
        IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists);
        if (IDWriteFontCollection_GetFontFamily(coll, exists ? idx : 0, &ffam) == S_OK && ffam) {
            if (IDWriteFontFamily_GetFirstMatchingFont(ffam, DWRITE_FONT_WEIGHT_NORMAL,
                                                       DWRITE_FONT_STRETCH_NORMAL,
                                                       DWRITE_FONT_STYLE_NORMAL, &font) == S_OK && font) {
                IDWriteFont_CreateFontFace(font, &face);
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(ffam);
        }
        IDWriteFontCollection_Release(coll);
    }
    CHECK(face != NULL, "IDWriteFontFace created");
    if (face) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(ro != NULL && noacc != NULL, "VirtualAlloc ro/noacc");
        if (ro && noacc) {
            memset(ro, 0x5A, 4096);
            DWORD oldp = 0;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

            /* zero_glyphs_cold with PAGE_READONLY: must NOT SIGSEGV, returns E_INVALIDARG */
            hr = IDWriteFontFace_GetGlyphIndices(face, NULL, 64, (UINT16 *)ro);
            CHECK(hr == E_INVALIDARG && ((const BYTE *)ro)[0] == 0x5A, "GetGlyphIndices(NULL,64,ro) hr=%#lx", (unsigned long)hr);

            /* zero_glyphs_cold with writable buffer: zeroes and returns E_INVALIDARG */
            UINT16 gbuf[40];
            memset(gbuf, 0x77, sizeof gbuf);
            hr = IDWriteFontFace_GetGlyphIndices(face, NULL, 40, gbuf);
            CHECK(hr == E_INVALIDARG && gbuf[0] == 0 && gbuf[39] == 0, "GetGlyphIndices(NULL,40,rw) hr=%#lx", (unsigned long)hr);

            /* Chunked (>16) GetGlyphIndices & GetDesignGlyphMetrics normal + faulting buffers */
            UINT32 cps[40];
            for (int i = 0; i < 40; i++) cps[i] = (UINT32)('A' + (i % 26));
            hr = IDWriteFontFace_GetGlyphIndices(face, cps, 40, gbuf);
            CHECK(hr == S_OK && gbuf[0] != 0, "GetGlyphIndices chunked normal hr=%#lx g0=%u", (unsigned long)hr, gbuf[0]);

            DWRITE_GLYPH_METRICS gm[40];
            hr = IDWriteFontFace_GetDesignGlyphMetrics(face, gbuf, 40, gm, FALSE);
            CHECK(hr == S_OK && gm[0].advanceWidth > 0, "GetDesignGlyphMetrics chunked hr=%#lx adv=%u", (unsigned long)hr, gm[0].advanceWidth);

            void *veh = AddVectoredExceptionHandler(1, seh_veh);
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                IDWriteFontFace_GetGlyphIndices(face, (const UINT32 *)noacc, 40, gbuf);
                g_seh_armed = 0;
            }
            CHECK(g_seh_code == STATUS_ACCESS_VIOLATION, "GetGlyphIndices(noacc) AV=%#lx", (unsigned long)g_seh_code);

            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                IDWriteFontFace_GetGlyphIndices(face, cps, 40, (UINT16 *)ro);
                g_seh_armed = 0;
            }
            CHECK(g_seh_code == STATUS_ACCESS_VIOLATION, "GetGlyphIndices(ro out) AV=%#lx", (unsigned long)g_seh_code);

            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                IDWriteFontFace_GetDesignGlyphMetrics(face, (const UINT16 *)noacc, 40, gm, FALSE);
                g_seh_armed = 0;
            }
            CHECK(g_seh_code == STATUS_ACCESS_VIOLATION, "GetDesignGlyphMetrics(noacc) AV=%#lx", (unsigned long)g_seh_code);

            if (IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&face1) == S_OK && face1) {
                INT32 adv[40];
                hr = IDWriteFontFace1_GetDesignGlyphAdvances(face1, 40, gbuf, adv, FALSE);
                CHECK(hr == S_OK && adv[0] > 0, "GetDesignGlyphAdvances chunked hr=%#lx adv0=%d", (unsigned long)hr, adv[0]);

                INT32 kern[40];
                memset(kern, 0x33, sizeof kern);
                hr = IDWriteFontFace1_GetKerningPairAdjustments(face1, 40, NULL, kern);
                CHECK(hr == E_INVALIDARG && kern[0] == 0 && kern[39] == 0, "GetKerningPairAdjustments(NULL,rw) hr=%#lx", (unsigned long)hr);

                g_seh_code = 0;
                if (setjmp(g_seh_jb) == 0) {
                    g_seh_armed = 1;
                    IDWriteFontFace1_GetKerningPairAdjustments(face1, 40, NULL, (INT32 *)ro);
                    g_seh_armed = 0;
                }
                CHECK(g_seh_code == STATUS_ACCESS_VIOLATION, "GetKerningPairAdjustments(NULL,ro) AV=%#lx", (unsigned long)g_seh_code);
                IDWriteFontFace1_Release(face1);
            }
            if (veh) RemoveVectoredExceptionHandler(veh);
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        IDWriteFontFace_Release(face);
    }
    IDWriteFactory_Release(f0);
}

/* ================================================================== 2. H46-SEC-04 */
static BOOL set_tok_il(HANDLE tok, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&ml, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(sid));
    FreeSid(sid);
    return ok;
}

static HANDLE make_imp_tok(SECURITY_IMPERSONATION_LEVEL lvl, BOOL low_il)
{
    HANDLE ptok = NULL, dup = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok)) return NULL;
    BOOL ok = DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, lvl, TokenImpersonation, &dup);
    CloseHandle(ptok);
    if (!ok) return NULL;
    if (low_il && !set_tok_il(dup, SECURITY_MANDATORY_LOW_RID)) { CloseHandle(dup); return NULL; }
    return dup;
}

#ifndef DESKTOP_ALL_ACCESS
#define DESKTOP_ALL_ACCESS 0x000F01FFu
#endif
static void test_sec04_user_objects(void)
{
    WCHAR ws_name[64], dk_name[64];
    swprintf(ws_name, 64, L"tt_h47_ws_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(dk_name, 64, L"tt_h47_dk_%lu", (unsigned long)GetCurrentProcessId());

    /* Create unlabeled (NULL SA -> stored.empty()) custom WindowStation & Desktop */
    HWINSTA ws_own = CreateWindowStationW(ws_name, 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(ws_own != NULL, "CreateWindowStationW");
    HDESK dk_own = CreateDesktopW(dk_name, NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL);
    CHECK(dk_own != NULL, "CreateDesktopW");

    /* Acquire read-only handles before lowering IL to test DuplicateHandle expansion */
    HWINSTA ws_ro = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS | READ_CONTROL);
    HDESK dk_ro = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS | READ_CONTROL);
    CHECK(ws_ro != NULL && dk_ro != NULL, "baseline OpenWindowStation/OpenDesktop read-only");

    /* 2a. Low-IL impersonation: NO_WRITE_UP blocks write/DELETE/WRITE_DAC, allows read-only & MAXIMUM_ALLOWED (stripped) */
    HANDLE low = make_imp_tok(SecurityImpersonation, TRUE);
    CHECK(low != NULL, "make_imp_tok(Low)");
    if (low && SetThreadToken(NULL, low)) {
        HWINSTA hw = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ALL_ACCESS);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenWindowStation(ALL) denied");
        if (hw) CloseWindowStation(hw);

        hw = OpenWindowStationW(ws_name, FALSE, DELETE);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenWindowStation(DELETE) denied");
        if (hw) CloseWindowStation(hw);

        hw = OpenWindowStationW(ws_name, FALSE, WINSTA_WRITEATTRIBUTES);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenWindowStation(WRITEATTRIBUTES) denied");
        if (hw) CloseWindowStation(hw);

        hw = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS | READ_CONTROL);
        CHECK(hw != NULL, "Low-IL OpenWindowStation(READ) allowed");
        if (hw) CloseWindowStation(hw);

        hw = OpenWindowStationW(L"WinSta0", FALSE, MAXIMUM_ALLOWED);
        CHECK(hw != NULL, "Low-IL OpenWindowStation(MAXIMUM_ALLOWED) allowed");
        if (hw) CloseWindowStation(hw);

        HDESK hd = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_CREATEWINDOW);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenDesktop(CREATEWINDOW) denied");
        if (hd) CloseDesktop(hd);

        hd = OpenDesktopW(dk_name, 0, FALSE, DESKTOP_WRITEOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenDesktop(WRITEOBJECTS) denied");
        if (hd) CloseDesktop(hd);

        hd = OpenDesktopW(dk_name, 0, FALSE, WRITE_DAC);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenDesktop(WRITE_DAC) denied");
        if (hd) CloseDesktop(hd);

        hd = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS | READ_CONTROL);
        CHECK(hd != NULL, "Low-IL OpenDesktop(READOBJECTS) allowed");
        if (hd) CloseDesktop(hd);

        hd = OpenInputDesktop(0, FALSE, DESKTOP_WRITEOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL OpenInputDesktop(WRITEOBJECTS) denied");
        if (hd) CloseDesktop(hd);

        hd = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        CHECK(hd != NULL, "Low-IL OpenInputDesktop(READOBJECTS) allowed");
        if (hd) CloseDesktop(hd);

        /* DuplicateHandle access expansion on default-SD handles must be denied at Low IL */
        HANDLE dup = NULL;
        if (ws_ro) {
            BOOL ok = DuplicateHandle(GetCurrentProcess(), ws_ro, GetCurrentProcess(), &dup,
                                      WINSTA_WRITEATTRIBUTES, FALSE, 0);
            CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL DuplicateHandle(ws_ro -> WRITE) denied");
            if (dup) CloseWindowStation((HWINSTA)dup);
        }
        dup = NULL;
        if (dk_ro) {
            BOOL ok = DuplicateHandle(GetCurrentProcess(), dk_ro, GetCurrentProcess(), &dup,
                                      DESKTOP_CREATEWINDOW, FALSE, 0);
            CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "Low-IL DuplicateHandle(dk_ro -> CREATEWINDOW) denied");
            if (dup) CloseDesktop((HDESK)dup);
        }

        RevertToSelf();
    }
    if (low) CloseHandle(low);

    /* 2b. SecurityIdentification (< 2): denies even read-only opens */
    HANDLE ident = make_imp_tok(SecurityIdentification, FALSE);
    CHECK(ident != NULL, "make_imp_tok(Identification)");
    if (ident && SetThreadToken(NULL, ident)) {
        HWINSTA hw = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Ident OpenWindowStation(READ) denied");
        if (hw) CloseWindowStation(hw);

        HDESK hd = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Ident OpenDesktop(READ) denied");
        if (hd) CloseDesktop(hd);

        hd = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "Ident OpenInputDesktop(READ) denied");
        if (hd) CloseDesktop(hd);

        RevertToSelf();
    }
    if (ident) CloseHandle(ident);

    /* 2c. SecurityAnonymous (< 2): denies even read-only opens */
    HANDLE anon = make_imp_tok(SecurityAnonymous, FALSE);
    CHECK(anon != NULL, "make_imp_tok(Anonymous)");
    if (anon && SetThreadToken(NULL, anon)) {
        HWINSTA hw = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "SecurityAnonymous OpenWindowStation(READ) denied");
        if (hw) CloseWindowStation(hw);

        HDESK hd = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "SecurityAnonymous OpenDesktop(READ) denied");
        if (hd) CloseDesktop(hd);

        RevertToSelf();
    }
    if (anon) CloseHandle(anon);

    /* 2d. ImpersonateAnonymousToken (Untrusted IL 0): denies write-up on unlabeled objects */
    if (ImpersonateAnonymousToken(GetCurrentThread())) {
        HWINSTA hw = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_WRITEATTRIBUTES);
        CHECK(hw == NULL && GetLastError() == ERROR_ACCESS_DENIED, "ImpersonateAnonymous OpenWindowStation(WRITE) denied");
        if (hw) CloseWindowStation(hw);

        HDESK hd = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_WRITEOBJECTS);
        CHECK(hd == NULL && GetLastError() == ERROR_ACCESS_DENIED, "ImpersonateAnonymous OpenDesktop(WRITE) denied");
        if (hd) CloseDesktop(hd);

        RevertToSelf();
    }

    /* 2d. Back to normal token: full access succeeds */
    HWINSTA hw_ok = OpenWindowStationW(ws_name, FALSE, WINSTA_ALL_ACCESS);
    HDESK hd_ok = OpenDesktopW(dk_name, 0, FALSE, DESKTOP_ALL_ACCESS);
    CHECK(hw_ok != NULL && hd_ok != NULL, "normal-IL OpenWindowStation/OpenDesktop(ALL) succeeds");
    if (hw_ok) CloseWindowStation(hw_ok);
    if (hd_ok) CloseDesktop(hd_ok);
    if (ws_ro) CloseWindowStation(ws_ro);
    if (dk_ro) CloseDesktop(dk_ro);
    if (dk_own) CloseDesktop(dk_own);
    if (ws_own) CloseWindowStation(ws_own);
}

/* ================================================================== 3. H47-AV-02 user32_misc BFS >64 */
struct bfs_thr_ctx {
    HANDLE ready;
    HANDLE stop;
};

static DWORD WINAPI bfs_queue_thread(void *arg)
{
    struct bfs_thr_ctx *c = (struct bfs_thr_ctx *)arg;
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, INFINITE);
    return 0;
}

static void test_user32_attach_bfs_overflow(void)
{
    enum { N = 70 };
    HANDLE th[N], ready[N];
    DWORD tids[N];
    struct bfs_thr_ctx ctx[N];
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(stop != NULL, "CreateEvent stop");
    if (!stop) return;

    int created = 0;
    for (int i = 0; i < N; i++) {
        ready[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx[i].ready = ready[i];
        ctx[i].stop = stop;
        th[i] = CreateThread(NULL, 64 * 1024, bfs_queue_thread, &ctx[i], 0, &tids[i]);
        if (!th[i]) break;
        created++;
    }
    CHECK(created == N, "created %d/%d BFS threads", created, N);
    for (int i = 0; i < created; i++) WaitForSingleObject(ready[i], 5000);

    /* Chain all 70 threads into one attached input queue (>64 SBO cap -> exercises open-addressed htab) */
    int linked = 0;
    for (int i = 0; i + 1 < created; i++) {
        if (AttachThreadInput(tids[i], tids[i + 1], TRUE)) linked++;
    }
    CHECK(linked == created - 1, "AttachThreadInput chain linked=%d/%d", linked, created - 1);

    /* Close the cycle and detach cleanly */
    if (created >= 2) {
        CHECK(AttachThreadInput(tids[created - 1], tids[0], TRUE), "AttachThreadInput cycle");
        GUITHREADINFO gti;
        gti.cbSize = sizeof gti;
        CHECK(GetGUIThreadInfo(tids[0], &gti), "GetGUIThreadInfo on 70-thread cycle");
        CHECK(AttachThreadInput(tids[created - 1], tids[0], FALSE), "Detach cycle");
    }
    for (int i = 0; i + 1 < created; i++)
        AttachThreadInput(tids[i], tids[i + 1], FALSE);

    SetEvent(stop);
    for (int i = 0; i < created; i++) {
        WaitForSingleObject(th[i], 5000);
        CloseHandle(th[i]);
        CloseHandle(ready[i]);
    }
    CloseHandle(stop);
}

/* ================================================================== 4. H46-NLS-08 */
static DWORD WINAPI nls_coll_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    static const WCHAR *const locs[] = { L"de-DE", L"fr-FR", L"tr-TR", L"pl-PL", L"sv-SE", L"rm-CH" };
    static const DWORD flags[] = { 0, NORM_IGNORECASE, SORT_STRINGSORT, NORM_LINGUISTIC_CASING | NORM_IGNORECASE };
    for (int r = 0; r < 24; r++) {
        const WCHAR *loc = locs[(id + r) % 6];
        DWORD fl = flags[(id + r) % 4];
        int c1 = CompareStringEx(loc, fl, L"co-op", -1, L"coop", -1, NULL, NULL, 0);
        int c2 = CompareStringEx(loc, fl, L"strasse", -1, L"stra\x00DFe", -1, NULL, NULL, 0);
        if (c1 == 0 || c2 == 0) return 1;
    }
    return 0;
}

static void test_nls08_caches_and_collator(void)
{
    /* 4a. Multi-LCID TLS cache alternation across 6 non-default LCIDs */
    static const DWORD lcids[6] = { 0x0409, 0x0407, 0x040C, 0x0410, 0x0411, 0x0415 };
    static const WCHAR *const expect_names[6] = { L"en-US", L"de-DE", L"fr-FR", L"it-IT", L"ja-JP", L"pl-PL" };
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < 6; i++) {
            WCHAR buf[64] = { 0 };
            int n = GetLocaleInfoW(lcids[i], LOCALE_SNAME, buf, 64);
            CHECK(n > 0 && lstrcmpiW(buf, expect_names[i]) == 0,
                  "GetLocaleInfoW(%#lx) round=%d got=\"%ls\"", (unsigned long)lcids[i], round, buf);

            int cmp = CompareStringW(lcids[i], NORM_IGNORECASE, L"Alpha", -1, L"alpha", -1);
            CHECK(cmp == CSTR_EQUAL, "CompareStringW(%#lx) cmp=%d", (unsigned long)lcids[i], cmp);

            WCHAR up[16] = { 0 };
            int ln = LCMapStringW(lcids[i], LCMAP_UPPERCASE, L"abc", 4, up, 16);
            CHECK(ln == 4 && lstrcmpW(up, L"ABC") == 0, "LCMapStringW(%#lx) got=\"%ls\"", (unsigned long)lcids[i], up);

            WORD ct[3] = { 0 };
            CHECK(GetStringTypeExW(lcids[i], CT_CTYPE1, L"A1 ", 3, ct) &&
                  (ct[0] & C1_UPPER) && (ct[1] & C1_DIGIT) && (ct[2] & C1_SPACE),
                  "GetStringTypeExW(%#lx)", (unsigned long)lcids[i]);
        }
    }

    /* SetThreadLocale alternation across 4 LCIDs and restore */
    LCID orig_tl = GetThreadLocale();
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 4; i++) {
            CHECK(SetThreadLocale(lcids[i]) && GetThreadLocale() == lcids[i],
                  "SetThreadLocale(%#lx)", (unsigned long)lcids[i]);
        }
    }
    SetThreadLocale(orig_tl);

    /* 4b. Negative-cache & special-name parity across repeated calls */
    for (int round = 0; round < 4; round++) {
        CHECK(!IsValidLocaleName(L"not-a-valid-locale-tag"), "invalid tag round=%d", round);
        CHECK(LocaleNameToLCID(L"not-a-valid-locale-tag", 0) == 0, "LocaleNameToLCID invalid round=%d", round);
        CHECK(IsValidLocaleName(L"en-ZZ"), "transient BCP-47 en-ZZ round=%d", round);
        CHECK(LocaleNameToLCID(L"x-iv_mathan", 0) == 0x0001007F, "x-iv_mathan round=%d", round);
        CHECK(LocaleNameToLCID(L"x-iv-mathan", 0) == 0x0001007F, "x-iv-mathan round=%d", round);
        CHECK(!IsValidLocaleName(L"!x-sys-default-locale"), "!x-sys-default-locale round=%d", round);
        CHECK(CompareStringEx(L"!x-sys-default-locale", NORM_IGNORECASE, L"hi", -1, L"HI", -1, NULL, NULL, 0) == CSTR_EQUAL,
              "CompareStringEx(!x-sys-default-locale) round=%d", round);
    }

    /* 4c. Concurrent collator() creation across threads without holding global coll_lock across ICU/IO */
    HANDLE w[4];
    for (int i = 0; i < 4; i++)
        w[i] = CreateThread(NULL, 0, nls_coll_worker, (void *)(intptr_t)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(w[i] != NULL, "nls_coll_worker %d created", i);
        if (w[i]) {
            WaitForSingleObject(w[i], 30000);
            DWORD ec = 99;
            GetExitCodeThread(w[i], &ec);
            CHECK(ec == 0, "nls_coll_worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(w[i]);
        }
    }
}

int main(void)
{
    test_dwrite_sib02_and_av02();
    test_sec04_user_objects();
    test_user32_attach_bfs_overflow();
    test_nls08_caches_and_collator();

    if (g_fail == 0) {
        printf("TEST_H47_P1_SIB02_DW_AV2_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H47_P1_SIB02_DW_AV2_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
