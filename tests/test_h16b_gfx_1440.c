/*
 * Regression test for Hunt-16 P1B GDI & User32 Hooks fixes:
 *   1. H16B-2  (src/gdi.cpp): tt_LineDDA tt_code_callable + tt::AppCall re-entry/SEH safety
 *   2. H16B-7  (src/user32_hooks.cpp): cwp_marshal_call & call_msg_filter_slow post-callback tt_poke_copy
 *   3. H16B-10 (src/gdi_region.cpp): window_surface fallback/try_wrap_shared & place_window_dc null safety
 *   4. H16B-12 (src/gdi_draw.cpp): ellipse_points/add_circle float-to-int clamp & AngleArc NaN/Inf rejection
 *   5. H16B-13 (src/gdi.cpp): nothrow new_brush/new_pen/new_bitmap/init_stock
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0161440u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ==================================================================
 * 1. H16B-2: tt_LineDDA tt_code_callable + tt::AppCall
 * ================================================================== */
struct dda_ctx {
    HDC dc;
    int count;
    int nested;
    POINT pts[16];
};

static void CALLBACK dda_inner_cb(int x, int y, LPARAM lp)
{
    (void)x; (void)y;
    struct dda_ctx *c = (struct dda_ctx *)lp;
    c->nested++;
}

static void CALLBACK dda_reenter_cb(int x, int y, LPARAM lp)
{
    struct dda_ctx *c = (struct dda_ctx *)lp;
    if (c->count < 16) {
        c->pts[c->count].x = x;
        c->pts[c->count].y = y;
    }
    c->count++;
    /* Re-enter GDI & Win32 APIs inside callback to stress x64 tt_sys_stack via AppCall */
    HBRUSH br = CreateSolidBrush(RGB(10 + x * 5, 20 + y * 5, 30));
    if (br) DeleteObject(br);
    SetPixel(c->dc, x, y, RGB(0x11 * (x + 1), 0x22 * (y + 1), 0x33));
    MoveToEx(c->dc, x, y, NULL);
    LineDDA(0, 0, 2, 0, dda_inner_cb, lp);
}

static void CALLBACK dda_throw_cb(int x, int y, LPARAM lp)
{
    (void)x; (void)y;
    int *hits = (int *)lp;
    (*hits)++;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static void dda_seh_runner(void *arg)
{
    LineDDA(0, 0, 4, 0, dda_throw_cb, (LPARAM)arg);
}

static void test_h16b2_linedda(void)
{
    CHECK(!LineDDA(0, 0, 5, 0, NULL, 0), "H16B-2: NULL callback should return FALSE");

    /* Non-executable RW page and NOACCESS page must be rejected via tt_code_callable */
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(rw && na, "H16B-2: VirtualAlloc failed");
    if (rw) {
        ((unsigned char *)rw)[0] = 0xC3; /* ret */
        SetLastError(0);
        BOOL ok = LineDDA(0, 0, 5, 0, (LINEDDAPROC)rw, 0);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "H16B-2: RW non-exec callback ok=%d err=%lu", (int)ok, (unsigned long)err);

        /* Zero-length line with bad callback must also fail */
        SetLastError(0);
        ok = LineDDA(1, 1, 1, 1, (LINEDDAPROC)rw, 0);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "H16B-2: zero-len RW callback ok=%d err=%lu", (int)ok, (unsigned long)err);
        VirtualFree(rw, 0, MEM_RELEASE);
    }
    if (na) {
        SetLastError(0);
        BOOL ok = LineDDA(0, 0, 5, 0, (LINEDDAPROC)na, 0);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "H16B-2: NOACCESS callback ok=%d err=%lu", (int)ok, (unsigned long)err);
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* Re-entrant GDI calls + nested LineDDA in both dx>=dy and dy>dx branches */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateBitmap(32, 32, 1, 32, NULL);
    HGDIOBJ old = SelectObject(dc, bmp);
    struct dda_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.dc = dc;

    CHECK(LineDDA(0, 0, 6, 0, dda_reenter_cb, (LPARAM)&ctx), "H16B-2: horiz LineDDA failed");
    CHECK(ctx.count == 6 && ctx.nested == 12,
          "H16B-2: horiz count=%d nested=%d", ctx.count, ctx.nested);
    CHECK(ctx.pts[0].x == 0 && ctx.pts[5].x == 5 && ctx.pts[5].y == 0,
          "H16B-2: horiz pts (%ld,%ld)..(%ld,%ld)",
          ctx.pts[0].x, ctx.pts[0].y, ctx.pts[5].x, ctx.pts[5].y);
    CHECK(GetPixel(dc, 5, 0) == RGB(0x66, 0x22, 0x33),
          "H16B-2: horiz pixel=0x%08lx", (unsigned long)GetPixel(dc, 5, 0));

    memset(&ctx, 0, sizeof ctx);
    ctx.dc = dc;
    CHECK(LineDDA(1, 0, 1, 6, dda_reenter_cb, (LPARAM)&ctx), "H16B-2: vert LineDDA failed");
    CHECK(ctx.count == 6 && ctx.nested == 12,
          "H16B-2: vert count=%d nested=%d", ctx.count, ctx.nested);
    CHECK(ctx.pts[0].y == 0 && ctx.pts[5].x == 1 && ctx.pts[5].y == 5,
          "H16B-2: vert pts (%ld,%ld)..(%ld,%ld)",
          ctx.pts[0].x, ctx.pts[0].y, ctx.pts[5].x, ctx.pts[5].y);
    CHECK(GetPixel(dc, 1, 5) == RGB(0x22, 0xCC, 0x33),
          "H16B-2: vert pixel=0x%08lx", (unsigned long)GetPixel(dc, 1, 5));

    /* SEH unwind from LineDDA callback */
    struct seh_node sn = { 0, 0 };
    int hits = 0;
    int caught = seh_call(dda_seh_runner, &hits, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE && hits == 1,
          "H16B-2: SEH caught=%d code=0x%08lx hits=%d", caught, (unsigned long)sn.code, hits);

    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ==================================================================
 * 2. H16B-7: user32_hooks post-callback raw memcpy/memset
 * ================================================================== */
static void *g_prot_target = NULL;
static DWORD g_prot_new = PAGE_NOACCESS;
static int g_zero_gettext = 0;

static void maybe_protect_target(void)
{
    if (g_prot_target) {
        DWORD oldp = 0;
        VirtualProtect(g_prot_target, 4096, g_prot_new, &oldp);
        g_prot_target = NULL;
    }
}

static LRESULT CALLBACK h7_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_GETTEXT:
        if (g_zero_gettext) {
            maybe_protect_target();
            return 0;
        }
        if (wp >= 6) {
            if (IsWindowUnicode(h)) {
                memcpy((void *)lp, L"hello", 6 * sizeof(WCHAR));
            } else {
                memcpy((void *)lp, "hello", 6);
            }
            maybe_protect_target();
            return 5;
        }
        maybe_protect_target();
        return 0;
    case EM_GETLINE:
        memcpy((void *)lp, L"line", 5 * sizeof(WCHAR));
        maybe_protect_target();
        return 4;
    case LB_GETSELITEMS:
        if (wp >= 2) {
            UINT *a = (UINT *)lp;
            a[0] = 3;
            a[1] = 7;
            maybe_protect_target();
            return 2;
        }
        maybe_protect_target();
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = 111;
        mm->ptMinTrackSize.y = 222;
        maybe_protect_target();
        return 0;
    }
    case EM_GETSEL:
        if (wp) *(DWORD *)wp = 4;
        if (lp) *(DWORD *)lp = 9;
        maybe_protect_target();
        return MAKELRESULT(4, 9);
    case LB_GETTEXTLEN:
        return 4;
    case LB_GETTEXT:
        memcpy((void *)lp, L"item", 5 * sizeof(WCHAR));
        maybe_protect_target();
        return 4;
    default:
        break;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK h7_cwp_hook(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static void *g_msgf_prot = NULL;
static DWORD g_msgf_prot_new = PAGE_NOACCESS;

static LRESULT CALLBACK h7_msgf_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && lp) {
        MSG *m = (MSG *)lp;
        m->wParam = 0x55AA;
        if (g_msgf_prot) {
            DWORD oldp = 0;
            VirtualProtect(g_msgf_prot, 4096, g_msgf_prot_new, &oldp);
            g_msgf_prot = NULL;
        }
        return 1;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_h16b7_hooks(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h7_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16B7TestCls";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "H16B-7: RegisterClassW failed err=%lu", (unsigned long)GetLastError());

    HWND hwnd = CreateWindowExW(0, L"H16B7TestCls", L"t", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H16B-7: CreateWindowExW failed");

    HHOOK hcwp = SetWindowsHookExW(WH_CALLWNDPROC, h7_cwp_hook, NULL, GetCurrentThreadId());
    CHECK(hcwp != NULL, "H16B-7: SetWindowsHookExW(WH_CALLWNDPROC) failed");

    void *buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "H16B-7: VirtualAlloc failed");
    DWORD oldp = 0;

    if (hwnd && hcwp && buf) {
        /* 1a. WM_GETTEXT W (r > 0): normal + PAGE_NOACCESS + PAGE_READONLY */
        g_zero_gettext = 0;
        memset(buf, 0xCC, 64);
        LRESULT r = SendMessageW(hwnd, WM_GETTEXT, 16, (LPARAM)buf);
        CHECK(r == 5 && wcscmp((WCHAR *)buf, L"hello") == 0, "H16B-7: WM_GETTEXTW normal r=%ld", (long)r);

        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageW(hwnd, WM_GETTEXT, 16, (LPARAM)buf);
        CHECK(r == 5, "H16B-7: WM_GETTEXTW NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        /* 1b. WM_GETTEXT W (r == 0, memset path): normal + PAGE_READONLY */
        g_zero_gettext = 1;
        ((WCHAR *)buf)[0] = L'X';
        r = SendMessageW(hwnd, WM_GETTEXT, 16, (LPARAM)buf);
        CHECK(r == 0 && ((WCHAR *)buf)[0] == 0, "H16B-7: WM_GETTEXTW r=0 normal");

        g_prot_target = buf; g_prot_new = PAGE_READONLY;
        r = SendMessageW(hwnd, WM_GETTEXT, 16, (LPARAM)buf);
        CHECK(r == 0, "H16B-7: WM_GETTEXTW r=0 READONLY r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        /* 1c. WM_GETTEXT A (r == 0): PAGE_NOACCESS */
        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageA(hwnd, WM_GETTEXT, 16, (LPARAM)buf);
        CHECK(r == 0, "H16B-7: WM_GETTEXTA r=0 NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);
        g_zero_gettext = 0;

        /* 2. EM_GETLINE: normal + PAGE_NOACCESS */
        *(WORD *)buf = 32;
        r = SendMessageW(hwnd, EM_GETLINE, 0, (LPARAM)buf);
        CHECK(r == 4 && wcscmp((WCHAR *)buf, L"line") == 0, "H16B-7: EM_GETLINE normal r=%ld", (long)r);

        *(WORD *)buf = 32;
        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageW(hwnd, EM_GETLINE, 0, (LPARAM)buf);
        CHECK(r == 4, "H16B-7: EM_GETLINE NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        /* 3. LB_GETSELITEMS: normal + PAGE_NOACCESS */
        memset(buf, 0, 32);
        r = SendMessageW(hwnd, LB_GETSELITEMS, 4, (LPARAM)buf);
        CHECK(r == 2 && ((UINT *)buf)[0] == 3 && ((UINT *)buf)[1] == 7,
              "H16B-7: LB_GETSELITEMS normal r=%ld", (long)r);

        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageW(hwnd, LB_GETSELITEMS, 4, (LPARAM)buf);
        CHECK(r == 2, "H16B-7: LB_GETSELITEMS NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        /* 4. WM_GETMINMAXINFO (copy_out): normal + PAGE_NOACCESS */
        memset(buf, 0, sizeof(MINMAXINFO));
        r = SendMessageW(hwnd, WM_GETMINMAXINFO, 0, (LPARAM)buf);
        CHECK(r == 0 && ((MINMAXINFO *)buf)->ptMinTrackSize.x == 111 &&
              ((MINMAXINFO *)buf)->ptMinTrackSize.y == 222,
              "H16B-7: WM_GETMINMAXINFO normal");

        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageW(hwnd, WM_GETMINMAXINFO, 0, (LPARAM)buf);
        CHECK(r == 0, "H16B-7: WM_GETMINMAXINFO NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        /* 5. EM_GETSEL & LB_GETTEXT: normal + PAGE_NOACCESS */
        DWORD *s0 = (DWORD *)buf, *s1 = (DWORD *)buf + 1;
        *s0 = 0; *s1 = 0;
        SendMessageW(hwnd, EM_GETSEL, (WPARAM)s0, (LPARAM)s1);
        CHECK(*s0 == 4 && *s1 == 9, "H16B-7: EM_GETSEL normal (%lu,%lu)",
              (unsigned long)*s0, (unsigned long)*s1);
        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        SendMessageW(hwnd, EM_GETSEL, (WPARAM)s0, (LPARAM)s1);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        memset(buf, 0, 32);
        r = SendMessageW(hwnd, LB_GETTEXT, 0, (LPARAM)buf);
        CHECK(r == 4 && wcscmp((WCHAR *)buf, L"item") == 0, "H16B-7: LB_GETTEXT normal r=%ld", (long)r);
        g_prot_target = buf; g_prot_new = PAGE_NOACCESS;
        r = SendMessageW(hwnd, LB_GETTEXT, 0, (LPARAM)buf);
        CHECK(r == 4, "H16B-7: LB_GETTEXT NOACCESS r=%ld", (long)r);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);
    }

    if (hcwp) UnhookWindowsHookEx(hcwp);
    if (hwnd) DestroyWindow(hwnd);
    if (a) UnregisterClassW(L"H16B7TestCls", wc.hInstance);

    /* 6. NtUserCallMsgFilter post-hook write-back fault safety */
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    BOOL (WINAPI *pNtCallMsgFilter)(MSG *, int) =
        w32u ? (BOOL (WINAPI *)(MSG *, int))GetProcAddress(w32u, "NtUserCallMsgFilter") : NULL;
    CHECK(pNtCallMsgFilter != NULL, "H16B-7: NtUserCallMsgFilter lookup failed");

    HHOOK hmf = SetWindowsHookExW(WH_MSGFILTER, h7_msgf_hook, NULL, GetCurrentThreadId());
    CHECK(hmf != NULL, "H16B-7: SetWindowsHookExW(WH_MSGFILTER) failed");

    if (pNtCallMsgFilter && hmf && buf) {
        MSG *pm = (MSG *)buf;
        memset(pm, 0, sizeof *pm);
        pm->message = WM_APP;
        pm->wParam = 1;
        g_msgf_prot = NULL;
        BOOL mr = pNtCallMsgFilter(pm, 7);
        CHECK(mr && pm->wParam == 0x55AA,
              "H16B-7: NtUserCallMsgFilter normal mr=%d wp=0x%lx",
              (int)mr, (unsigned long)pm->wParam);

        /* Protect MSG page inside WH_MSGFILTER hook -> must NOT crash */
        pm->wParam = 2;
        g_msgf_prot = buf; g_msgf_prot_new = PAGE_NOACCESS;
        SetLastError(0);
        mr = pNtCallMsgFilter(pm, 7);
        DWORD err = GetLastError();
        CHECK(!mr && err == ERROR_NOACCESS,
              "H16B-7: NtUserCallMsgFilter NOACCESS mr=%d err=%lu", (int)mr, (unsigned long)err);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);

        pm->wParam = 3;
        g_msgf_prot = buf; g_msgf_prot_new = PAGE_READONLY;
        SetLastError(0);
        mr = pNtCallMsgFilter(pm, 7);
        err = GetLastError();
        CHECK(!mr && err == ERROR_NOACCESS,
              "H16B-7: NtUserCallMsgFilter READONLY mr=%d err=%lu", (int)mr, (unsigned long)err);
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);
    }

    if (hmf) UnhookWindowsHookEx(hmf);
    if (buf) VirtualFree(buf, 0, MEM_RELEASE);
}

/* ==================================================================
 * 3. H16B-12 (GDI parts): ellipse_points/add_circle clamp & AngleArc NaN/Inf
 * ================================================================== */
static void test_h16b12_gdi_draw(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateBitmap(256, 256, 1, 32, NULL);
    HGDIOBJ old_b = SelectObject(dc, bmp);

    /* 3a. AngleArc rejects NaN / +Inf / -Inf without poisoning cur_x/cur_y */
    MoveToEx(dc, 42, 77, NULL);
    const float bad_angles[4][2] = {
        { NAN, 90.0f },
        { 0.0f, NAN },
        { INFINITY, 90.0f },
        { 0.0f, -INFINITY },
    };
    for (int i = 0; i < 4; i++) {
        SetLastError(0);
        BOOL ok = AngleArc(dc, 30, 30, 10, bad_angles[i][0], bad_angles[i][1]);
        DWORD err = GetLastError();
        POINT pt = { -1, -1 };
        GetCurrentPositionEx(dc, &pt);
        CHECK(!ok && err == ERROR_INVALID_PARAMETER && pt.x == 42 && pt.y == 77,
              "H16B-12: AngleArc bad[%d] ok=%d err=%lu pt=(%ld,%ld)",
              i, (int)ok, (unsigned long)err, pt.x, pt.y);
    }

    /* Also inside BeginPath */
    CHECK(BeginPath(dc), "H16B-12: BeginPath failed");
    SetLastError(0);
    BOOL pok = AngleArc(dc, 30, 30, 10, NAN, 90.0f);
    DWORD perr = GetLastError();
    POINT ppt = { -1, -1 };
    GetCurrentPositionEx(dc, &ppt);
    CHECK(!pok && perr == ERROR_INVALID_PARAMETER && ppt.x == 42 && ppt.y == 77,
          "H16B-12: path AngleArc NaN ok=%d err=%lu pt=(%ld,%ld)",
          (int)pok, (unsigned long)perr, ppt.x, ppt.y);
    AbortPath(dc);

    /* Valid AngleArc still works */
    CHECK(AngleArc(dc, 20, 20, 10, 0.0f, 90.0f), "H16B-12: valid AngleArc failed");
    POINT vpt = { 0, 0 };
    GetCurrentPositionEx(dc, &vpt);
    CHECK(vpt.x == 20 && vpt.y == 10, "H16B-12: valid AngleArc pt=(%ld,%ld)", vpt.x, vpt.y);

    /* 3b. ellipse_points (int) overflow on huge radius (rx=1e9 -> sweep*dr/2 = 3.14e9 > INT_MAX):
     * Bug: (int)3.14e9 overflows to INT_MIN -> n collapses from 720 to 8, so the chord from top
     * apex (100,50) drops to y~=87 at x=190 instead of staying flat near y=50. */
    PatBlt(dc, 0, 0, 256, 256, WHITENESS);
    HGDIOBJ old_p = SelectObject(dc, GetStockObject(BLACK_PEN));
    HGDIOBJ old_br = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
    CHECK(Ellipse(dc, -999999900, 50, 1000000100, 2000000050), "H16B-12: huge Ellipse failed");
    int found_y = -1;
    for (int y = 0; y < 256; y++) {
        if (GetPixel(dc, 190, y) == RGB(0, 0, 0)) {
            found_y = y;
            break;
        }
    }
    CHECK(found_y >= 49 && found_y <= 52,
          "H16B-12: huge Ellipse at x=190 hit y=%d (expected 49..52; ~87 means n collapsed to 8)",
          found_y);

    /* 3c. add_circle (int) overflow with huge geometric pen width under scale */
    LOGBRUSH lb = { BS_SOLID, RGB(0, 0, 0), 0 };
    HPEN wpen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_ROUND | PS_JOIN_ROUND,
                             1500000000u, &lb, 0, NULL);
    CHECK(wpen != NULL, "H16B-12: ExtCreatePen huge width failed");
    if (wpen) {
        SelectObject(dc, wpen);
        SetGraphicsMode(dc, GM_ADVANCED);
        XFORM xf = { 4.0f, 0.0f, 0.0f, 4.0f, 0.0f, 0.0f };
        SetWorldTransform(dc, &xf);
        MoveToEx(dc, 1, 1, NULL);
        CHECK(LineTo(dc, 5, 5), "H16B-12: wide round-cap LineTo failed");
        SelectObject(dc, old_p);
        DeleteObject(wpen);
    }

    SelectObject(dc, old_br);
    SelectObject(dc, old_p);
    SelectObject(dc, old_b);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ==================================================================
 * 4. H16B-10 & H16B-13: GDI object/surface creation & fallback lifecycle
 * ================================================================== */
static void test_h16b10_13_gdi_alloc(void)
{
    for (int i = 0; i <= 19; i++) {
        if (i == 9) continue;
        CHECK(GetStockObject(i) != NULL, "H16B-13: stock[%d] NULL", i);
    }
    HBRUSH sb = CreateSolidBrush(RGB(1, 2, 3));
    HBRUSH hb = CreateHatchBrush(HS_CROSS, RGB(4, 5, 6));
    HPEN sp = CreatePen(PS_SOLID, 2, RGB(7, 8, 9));
    LOGBRUSH lb = { BS_SOLID, RGB(10, 11, 12), 0 };
    HPEN ep = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 3, &lb, 0, NULL);
    HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
    CHECK(sb && hb && sp && ep && bm, "H16B-13: GDI object creation failed");
    if (sb) DeleteObject(sb);
    if (hb) DeleteObject(hb);
    if (sp) DeleteObject(sp);
    if (ep) DeleteObject(ep);
    if (bm) DeleteObject(bm);

    /* Window surface creation, resize, and huge-dimension 1x1 fallback */
    HWND hw = CreateWindowExW(0, L"STATIC", L"surf", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "H16B-10: CreateWindowExW failed");
    if (hw) {
        HDC wdc = GetDC(hw);
        CHECK(wdc != NULL, "H16B-10: initial GetDC failed");
        if (wdc) {
            SetPixel(wdc, 2, 2, RGB(0x12, 0x34, 0x56));
            ReleaseDC(hw, wdc);
        }
        SetWindowPos(hw, NULL, 0, 0, 96, 80, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        wdc = GetDC(hw);
        CHECK(wdc != NULL, "H16B-10: resized GetDC failed");
        if (wdc) ReleaseDC(hw, wdc);

        /* Huge window that triggers 1x1 fallback in window_surface */
        HWND huge = CreateWindowExW(0, L"STATIC", L"huge", WS_POPUP,
                                    0, 0, 40000, 40000, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (huge) {
            HDC hdc_huge = GetDC(huge);
            CHECK(hdc_huge != NULL, "H16B-10: huge window GetDC failed");
            if (hdc_huge) ReleaseDC(huge, hdc_huge);
            DestroyWindow(huge);
        }
        DestroyWindow(hw);
    }
}

int main(int argc, char **argv)
{
    int only = argc > 1 ? atoi(argv[1]) : 0;
    if (!only || only == 1) test_h16b2_linedda();
    if (!only || only == 2) test_h16b7_hooks();
    if (!only || only == 3) test_h16b12_gdi_draw();
    if (!only || only == 4) test_h16b10_13_gdi_alloc();

    if (g_fails) {
        fprintf(stderr, "TEST_H16B_GFX_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16B_GFX_1440 OK\n");
    fflush(stdout);
    return 0;
}
