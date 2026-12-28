/*
 * Regression tests for Hunt-14 P6A UI/GDI slice (w1440-h14-p6a-uigdi):
 *   - H14P6A-3  (user32_mag_desk_ime_ext.cpp): CheckWindowThreadDesktop unclamped get_desktop_id_internal
 *   - H14P6A-5  (user32_ui_ext.cpp, msgbox.cpp, tooltips.cpp, syslink.cpp): GuestScratch<POINT> for GetCursorPos
 *               and zero-initialized POINT in syslink WM_SETCURSOR
 *   - H14P6A-10 (stdctrls.cpp): EDITWORDBREAKPROC tt_code_callable + AppCall + UnwindUndo + e->dead check;
 *               probed/bounded from_lparam in WM_SETTEXT / EM_REPLACESEL
 *   - H14P6A-11 (syslink.cpp, trackbar.cpp): probed guest lParam structs (WM_GETDLGCODE, LM_HITTEST,
 *               LM_GETIDEALHEIGHT/SIZE, LM_SETITEM, LM_GETITEM, TBM_GETTHUMBRECT, TBM_GETCHANNELRECT)
 *   - H14P6A-12 (user32_more.cpp): probed guest pointers/strings in OpenDesktopA, ShutdownBlockReasonCreate/Query
 *   - H14P6A-13 (gdi_region.cpp): probed PAINTSTRUCT *ps in BeginPaint
 *   - H14P6A-14 (gdi_ext.cpp): probed guest strings in CreateScalableFontResourceW/A, GdiGetSpoolFileHandle,
 *               GetFontResourceInfoW
 *   - H14P6A-15 (uxtheme_ext.cpp): bounded full-string probe in GetThemeDocumentationProperty
 *   - H14P6A-24 (atlthunk.cpp): AtlThunk allocate/init/call/reinit/free without striping PROT_EXEC from siblings
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ------------------------------------------------------------------ dual-arch SEH helper */
struct seh_node { volatile DWORD code; };
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
extern char seh_run_land[];
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static SIZE_T current_rss_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return pmc.WorkingSetSize;
    return 0;
}

/* 3 adjacent pages: RW (non-exec), RO (non-exec), NOACCESS; plus 2 pages for ASCII boundary */
static BYTE *g_rw_page = NULL;
static BYTE *g_ro_page = NULL;
static BYTE *g_noacc_page = NULL;
static BYTE *g_ascii_ro = NULL;
static BYTE *g_ascii_noacc = NULL;

static void setup_pages(void)
{
    DWORD old = 0;
    g_rw_page = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_rw_page != NULL, "VirtualAlloc 3 pages failed");
    g_rw_page[0] = 0xC3; /* ret in non-exec RW page */
    g_ro_page = g_rw_page + 0x1000;
    g_ro_page[0] = 0xC3;
    /* Place unterminated UTF-16 prefix ("Disp") right before g_noacc_page */
    {
        WCHAR *w = (WCHAR *)(g_ro_page + 0x1000 - 8);
        w[0] = L'D'; w[1] = L'i'; w[2] = L's'; w[3] = L'p';
    }
    VirtualProtect(g_ro_page, 0x1000, PAGE_READONLY, &old);
    g_noacc_page = g_rw_page + 0x2000;
    VirtualProtect(g_noacc_page, 0x1000, PAGE_NOACCESS, &old);

    g_ascii_ro = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_ascii_ro != NULL, "VirtualAlloc 2 ascii pages failed");
    memset(g_ascii_ro + 0x1000 - 16, 'A', 16);
    VirtualProtect(g_ascii_ro, 0x1000, PAGE_READONLY, &old);
    g_ascii_noacc = g_ascii_ro + 0x1000;
    VirtualProtect(g_ascii_noacc, 0x1000, PAGE_NOACCESS, &old);
}

struct send_args {
    HWND hwnd;
    UINT msg;
    WPARAM wp;
    LPARAM lp;
    int ansi;
    LRESULT ret;
};

static void call_sendmsg(void *p)
{
    struct send_args *a = (struct send_args *)p;
    a->ret = a->ansi ? SendMessageA(a->hwnd, a->msg, a->wp, a->lp)
                     : SendMessageW(a->hwnd, a->msg, a->wp, a->lp);
}

/* ========================================================================= */
/* H14P6A-3: CheckWindowThreadDesktop & GetDesktopID                         */
/* ========================================================================= */
static DWORD WINAPI desk_worker_thread(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    SetEvent(ev);
    Sleep(500);
    return 0;
}

static void test_h14p6a_3_desktop_id(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *pfn_CheckWindowThreadDesktop)(HWND, DWORD);
    typedef BOOL (WINAPI *pfn_GetDesktopID)(HANDLE, ULONG_PTR *);
    pfn_CheckWindowThreadDesktop pCwtd = (pfn_CheckWindowThreadDesktop)GetProcAddress(u32, "CheckWindowThreadDesktop");
    pfn_GetDesktopID pGdid = (pfn_GetDesktopID)GetProcAddress(u32, "GetDesktopID");
    CHECK(pCwtd != NULL && pGdid != NULL, "H14P6A-3: missing exports");
    if (!pCwtd || !pGdid) return;

    HDESK cur = GetThreadDesktop(GetCurrentThreadId());
    ULONG_PTR id = 0;
    SetLastError(0);
    CHECK(!pGdid(cur, &id) && GetLastError() == ERROR_ACCESS_DENIED,
          "H14P6A-3: GetDesktopID(cur) requires SeTcbPrivilege id=%lu err=%lu",
          (unsigned long)id, GetLastError());

    SetLastError(0);
    CHECK(!pGdid(cur, (ULONG_PTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "H14P6A-3: GetDesktopID(RO) err=%lu", GetLastError());

    /* Desktop window forces OpenDesktopW("Default") + win_desk != target_desk comparison */
    HWND dwin = GetDesktopWindow();
    CHECK(pCwtd(dwin, GetCurrentThreadId()),
          "H14P6A-3: CheckWindowThreadDesktop(DesktopWindow, curTid) failed err=%lu", GetLastError());

    HWND w = CreateWindowExW(0, L"STATIC", L"desk", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "H14P6A-3: CreateWindowExW failed");
    if (w) {
        CHECK(pCwtd(w, GetCurrentThreadId()),
              "H14P6A-3: CheckWindowThreadDesktop(w, curTid) failed err=%lu", GetLastError());

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD tid2 = 0;
        HANDLE th = CreateThread(NULL, 0, desk_worker_thread, ev, 0, &tid2);
        if (th && ev) {
            WaitForSingleObject(ev, 2000);
            CHECK(pCwtd(w, tid2),
                  "H14P6A-3: CheckWindowThreadDesktop(w, tid2) failed err=%lu", GetLastError());
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        if (ev) CloseHandle(ev);
        DestroyWindow(w);
    }
}

/* ========================================================================= */
/* H14P6A-5: DragObject / GetCursorPos via GuestScratch                      */
/* ========================================================================= */
typedef struct {
    HWND hwndSource;
    HWND hwndSink;
    DWORD wFmt;
    ULONG_PTR dwData;
    POINT ptDrop;
    DWORD dwControlData;
} TT_DROPSTRUCT;

static POINT g_drag_seen_pt = { -1, -1 };
static int g_drag_query_called = 0;

static LRESULT CALLBACK drag_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x022B /* WM_QUERYDROPOBJECT */ && lp) {
        const TT_DROPSTRUCT *ds = (const TT_DROPSTRUCT *)lp;
        g_drag_seen_pt = ds->ptDrop;
        g_drag_query_called = 1;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h14p6a_5_drag_cursor(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef DWORD (WINAPI *pfn_DragObject)(HWND, HWND, UINT, ULONG_PTR, HCURSOR);
    pfn_DragObject pDrag = (pfn_DragObject)GetProcAddress(u32, "DragObject");
    CHECK(pDrag != NULL, "H14P6A-5: missing DragObject");
    if (!pDrag) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = drag_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14P6A5DragCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"H14P6A5DragCls", L"d", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "H14P6A-5: CreateWindowExW failed");
    if (h) {
        SetCursorPos(123, 234);
        POINT cur = { 0, 0 };
        GetCursorPos(&cur);
        g_drag_query_called = 0;
        g_drag_seen_pt.x = -1; g_drag_seen_pt.y = -1;
        pDrag(h, h, 1, 0, NULL);
        CHECK(g_drag_query_called && g_drag_seen_pt.x == cur.x && g_drag_seen_pt.y == cur.y,
              "H14P6A-5: DragObject ptDrop=(%ld,%ld) expected (%ld,%ld) called=%d",
              g_drag_seen_pt.x, g_drag_seen_pt.y, cur.x, cur.y, g_drag_query_called);
        DestroyWindow(h);
    }
}

/* ========================================================================= */
/* H14P6A-10: stdctrls.cpp EDITWORDBREAKPROC & from_lparam                   */
/* ========================================================================= */
static HWND g_edit_destroy_hwnd = NULL;
static int g_edit_destroy_ran = 0;

static int CALLBACK edit_wb_throw_a(LPSTR text, int ichCurrent, int cch, int code)
{
    (void)text; (void)ichCurrent; (void)cch; (void)code;
    RaiseException(0xE0140010u, 0, 0, NULL);
    return 0;
}

static int CALLBACK edit_wb_throw_w(LPWSTR text, int ichCurrent, int cch, int code)
{
    (void)text; (void)ichCurrent; (void)cch; (void)code;
    RaiseException(0xE0140011u, 0, 0, NULL);
    return 0;
}

static int CALLBACK edit_wb_destroy_w(LPWSTR text, int ichCurrent, int cch, int code)
{
    (void)text; (void)ichCurrent; (void)cch; (void)code;
    g_edit_destroy_ran = 1;
    if (g_edit_destroy_hwnd) DestroyWindow(g_edit_destroy_hwnd);
    return 0;
}

static void test_h14p6a_10_stdctrls_edit(void)
{
    /* 1. Non-exec wordbreak proc on Unicode & ANSI EDIT must not crash */
    HWND hw = CreateWindowExW(0, L"EDIT", L"alpha beta gamma", WS_POPUP, 0, 0, 120, 30, NULL, NULL, NULL, NULL);
    HWND ha = CreateWindowExA(0, "EDIT", "alpha beta gamma", WS_POPUP, 0, 0, 120, 30, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL && ha != NULL, "H14P6A-10: CreateWindowEx EDIT failed");
    if (!hw || !ha) { if (hw) DestroyWindow(hw); if (ha) DestroyWindow(ha); return; }

    BYTE ks[256];
    memset(ks, 0, sizeof(ks));
    ks[VK_CONTROL] = 0x80;
    SetKeyboardState(ks);

    /* Non-executable RW page as wordbreak proc */
    SendMessageW(hw, EM_SETWORDBREAKPROC, 0, (LPARAM)g_rw_page);
    SendMessageW(hw, EM_SETSEL, 10, 10);
    {
        struct send_args a = { hw, WM_KEYDOWN, VK_LEFT, 0, 0, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught, "H14P6A-10: Unicode EDIT non-exec wordbreak crashed caught=%d code=%#lx",
              caught, (unsigned long)sn.code);
        DWORD s = 0, e = 0;
        SendMessageW(hw, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        CHECK(s < 10, "H14P6A-10: Unicode EDIT non-exec fallback caret=%lu", (unsigned long)s);
    }

    SendMessageA(ha, EM_SETWORDBREAKPROC, 0, (LPARAM)g_rw_page);
    SendMessageA(ha, EM_SETSEL, 10, 10);
    {
        struct send_args a = { ha, WM_KEYDOWN, VK_LEFT, 0, 1, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught, "H14P6A-10: ANSI EDIT non-exec wordbreak crashed caught=%d code=%#lx",
              caught, (unsigned long)sn.code);
    }

    /* 2. SEH unwind out of ANSI & Unicode EDITWORDBREAKPROC must not leak a/pre/wbuf */
    {
        const size_t nch = 256u * 1024u;
        char *big_a = (char *)malloc(nch + 1);
        WCHAR *big_w = (WCHAR *)malloc((nch + 1) * sizeof(WCHAR));
        if (big_a && big_w) {
            memset(big_a, 'a', nch);
            big_a[nch] = 0;
            for (size_t i = 0; i < nch; i++) big_w[i] = L'w';
            big_w[nch] = 0;

            SendMessageA(ha, EM_SETLIMITTEXT, (WPARAM)(nch + 16), 0);
            SendMessageA(ha, WM_SETTEXT, 0, (LPARAM)big_a);
            SendMessageA(ha, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_wb_throw_a);
            SendMessageA(ha, EM_SETSEL, 1000, 1000);
            /* warm up */
            {
                struct send_args a = { ha, WM_KEYDOWN, VK_LEFT, 0, 1, 0 };
                struct seh_node sn = { 0 };
                seh_run(call_sendmsg, &a, &sn);
            }
            SIZE_T rss0 = current_rss_bytes();
            int caught_ok = 0;
            for (int i = 0; i < 32; i++) {
                struct send_args a = { ha, WM_KEYDOWN, VK_LEFT, 0, 1, 0 };
                struct seh_node sn = { 0 };
                if (seh_run(call_sendmsg, &a, &sn) && sn.code == 0xE0140010u) caught_ok++;
            }
            SIZE_T rss1 = current_rss_bytes();
            SIZE_T delta = rss1 > rss0 ? rss1 - rss0 : 0;
            /* 32 x 256 KiB = 8 MiB would leak if a/pre were unguarded */
            CHECK(caught_ok == 32 && delta < 5u * 1024u * 1024u,
                  "H14P6A-10: ANSI wordbreak SEH unwind caught=%d/32 rss_delta=%lu KiB",
                  caught_ok, (unsigned long)(delta / 1024));
            SendMessageA(ha, EM_SETWORDBREAKPROC, 0, 0);

            SendMessageW(hw, EM_SETLIMITTEXT, (WPARAM)(nch + 16), 0);
            SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)big_w);
            SendMessageW(hw, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_wb_throw_w);
            SendMessageW(hw, EM_SETSEL, 1000, 1000);
            {
                struct send_args a = { hw, WM_KEYDOWN, VK_LEFT, 0, 0, 0 };
                struct seh_node sn = { 0 };
                seh_run(call_sendmsg, &a, &sn);
            }
            rss0 = current_rss_bytes();
            caught_ok = 0;
            for (int i = 0; i < 20; i++) {
                struct send_args a = { hw, WM_KEYDOWN, VK_LEFT, 0, 0, 0 };
                struct seh_node sn = { 0 };
                if (seh_run(call_sendmsg, &a, &sn) && sn.code == 0xE0140011u) caught_ok++;
            }
            rss1 = current_rss_bytes();
            delta = rss1 > rss0 ? rss1 - rss0 : 0;
            /* 20 x 512 KiB = 10 MiB would leak if wbuf/line were unguarded */
            CHECK(caught_ok == 20 && delta < 6u * 1024u * 1024u,
                  "H14P6A-10: Unicode wordbreak SEH unwind caught=%d/20 rss_delta=%lu KiB",
                  caught_ok, (unsigned long)(delta / 1024));
            SendMessageW(hw, EM_SETWORDBREAKPROC, 0, 0);
        }
        free(big_a);
        free(big_w);
    }

    /* 3. Callback destroying window during Ctrl+Left must not UAF/crash */
    {
        HWND hd = CreateWindowExW(0, L"EDIT", L"one two", WS_POPUP, 0, 0, 120, 30, NULL, NULL, NULL, NULL);
        if (hd) {
            g_edit_destroy_hwnd = hd;
            g_edit_destroy_ran = 0;
            SendMessageW(hd, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_wb_destroy_w);
            SendMessageW(hd, EM_SETSEL, 5, 5);
            struct send_args a = { hd, WM_KEYDOWN, VK_LEFT, 0, 0, 0 };
            struct seh_node sn = { 0 };
            int caught = seh_run(call_sendmsg, &a, &sn);
            CHECK(!caught && g_edit_destroy_ran == 1 && !IsWindow(hd),
                  "H14P6A-10: destroy-in-wordbreak caught=%d ran=%d alive=%d",
                  caught, g_edit_destroy_ran, IsWindow(hd));
            g_edit_destroy_hwnd = NULL;
        }
    }

    ks[VK_CONTROL] = 0;
    SetKeyboardState(ks);

    /* 4. Unprobed lParam in WM_SETTEXT & EM_REPLACESEL (from_lparam) */
    {
        struct send_args cases[] = {
            { hw, WM_SETTEXT, 0, (LPARAM)g_noacc_page, 0, 0 },
            { hw, WM_SETTEXT, 0, (LPARAM)(g_ro_page + 0x1000 - 4), 0, 0 },
            { hw, EM_REPLACESEL, 0, (LPARAM)g_noacc_page, 0, 0 },
            { ha, WM_SETTEXT, 0, (LPARAM)g_noacc_page, 1, 0 },
            { ha, WM_SETTEXT, 0, (LPARAM)(g_ascii_ro + 0x1000 - 8), 1, 0 },
            { ha, EM_REPLACESEL, 0, (LPARAM)g_noacc_page, 1, 0 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct seh_node sn = { 0 };
            int caught = seh_run(call_sendmsg, &cases[i], &sn);
            CHECK(!caught, "H14P6A-10: from_lparam case %u crashed caught=%d code=%#lx",
                  (unsigned)i, caught, (unsigned long)sn.code);
        }
        /* Normal WM_SETTEXT / EM_REPLACESEL still works */
        SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"hello");
        WCHAR buf[32] = { 0 };
        GetWindowTextW(hw, buf, 32);
        CHECK(wcscmp(buf, L"hello") == 0, "H14P6A-10: valid Unicode WM_SETTEXT failed");
        SendMessageA(ha, WM_SETTEXT, 0, (LPARAM)"world");
        char abuf[32] = { 0 };
        GetWindowTextA(ha, abuf, 32);
        CHECK(strcmp(abuf, "world") == 0, "H14P6A-10: valid ANSI WM_SETTEXT failed");
    }

    DestroyWindow(hw);
    DestroyWindow(ha);
}

/* ========================================================================= */
/* H14P6A-11: syslink.cpp & trackbar.cpp unprobed lParam structs             */
/* ========================================================================= */
#define TT_LM_HITTEST         (WM_USER + 0x300)
#define TT_LM_GETIDEALHEIGHT  (WM_USER + 0x301)
#define TT_LM_SETITEM         (WM_USER + 0x302)
#define TT_LM_GETITEM         (WM_USER + 0x303)

typedef struct {
    UINT mask;
    int iLink;
    UINT state;
    UINT stateMask;
    WCHAR szID[48];
    WCHAR szUrl[2084];
} TT_LITEM;

typedef struct {
    POINT pt;
    TT_LITEM item;
} TT_LHITTESTINFO;

static void test_h14p6a_11_syslink_trackbar(void)
{
    /* Activate ComCtl32 v6 manifest so SysLink class is registered */
    WCHAR tmp_dir[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(man_path, L"%s\\h14_p6a_v6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    HANDLE mf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    if (mf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(mf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(mf);
        ACTCTXW ac;
        memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.lpSource = man_path;
        act = CreateActCtxW(&ac);
        if (act != INVALID_HANDLE_VALUE) ActivateActCtx(act, &cookie);
    }

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LINK_CLASS | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    HWND sl = CreateWindowExW(0, L"SysLink", L"<a id=\"l1\" href=\"https://example.com\">click</a>",
                              WS_POPUP, 0, 0, 200, 40, NULL, NULL, NULL, NULL);
    CHECK(sl != NULL, "H14P6A-11: CreateWindowEx SysLink failed");
    if (sl) {
        struct send_args cases[] = {
            { sl, WM_GETDLGCODE, 0, (LPARAM)g_noacc_page, 0, 0 },
            { sl, WM_GETDLGCODE, 0, (LPARAM)(g_ro_page + 0x1000 - 4), 0, 0 },
            { sl, TT_LM_HITTEST, 0, (LPARAM)g_noacc_page, 0, 0 },
            { sl, TT_LM_HITTEST, 0, (LPARAM)g_ro_page, 0, 0 },
            { sl, TT_LM_GETIDEALHEIGHT, 100, (LPARAM)g_noacc_page, 0, 0 },
            { sl, TT_LM_GETIDEALHEIGHT, 100, (LPARAM)g_ro_page, 0, 0 },
            { sl, TT_LM_SETITEM, 0, (LPARAM)g_noacc_page, 0, 0 },
            { sl, TT_LM_SETITEM, 0, (LPARAM)(g_ro_page + 0x1000 - 4), 0, 0 },
            { sl, TT_LM_GETITEM, 0, (LPARAM)g_noacc_page, 0, 0 },
            { sl, TT_LM_GETITEM, 0, (LPARAM)g_ro_page, 0, 0 },
            { sl, WM_SETCURSOR, (WPARAM)sl, 1 /* HTCLIENT */, 0, 0 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct seh_node sn = { 0 };
            int caught = seh_run(call_sendmsg, &cases[i], &sn);
            CHECK(!caught, "H14P6A-11: SysLink case %u crashed caught=%d code=%#lx",
                  (unsigned)i, caught, (unsigned long)sn.code);
        }
        /* Valid LM_GETITEM & LM_GETIDEALSIZE still work */
        SIZE sz = { 0, 0 };
        LRESULT ih = SendMessageW(sl, TT_LM_GETIDEALHEIGHT, 120, (LPARAM)&sz);
        CHECK(ih >= 0 && sz.cy == ih, "H14P6A-11: valid LM_GETIDEALSIZE ih=%ld cy=%ld", (long)ih, sz.cy);

        TT_LITEM it;
        memset(&it, 0, sizeof(it));
        it.mask = 0x1 /* LIF_ITEMINDEX */ | 0x8 /* LIF_URL */ | 0x4 /* LIF_ITEMID */;
        it.iLink = 0;
        CHECK(SendMessageW(sl, TT_LM_GETITEM, 0, (LPARAM)&it) == TRUE && wcscmp(it.szID, L"l1") == 0,
              "H14P6A-11: valid LM_GETITEM failed");
        DestroyWindow(sl);
    }

    HWND tb = CreateWindowExW(0, L"msctls_trackbar32", L"", WS_POPUP, 0, 0, 120, 30, NULL, NULL, NULL, NULL);
    CHECK(tb != NULL, "H14P6A-11: CreateWindowEx trackbar failed");
    if (tb) {
        struct send_args cases[] = {
            { tb, TBM_GETTHUMBRECT, 0, (LPARAM)g_noacc_page, 0, 0 },
            { tb, TBM_GETTHUMBRECT, 0, (LPARAM)g_ro_page, 0, 0 },
            { tb, TBM_GETTHUMBRECT, 0, (LPARAM)(g_ro_page + 0x1000 - 4), 0, 0 },
            { tb, TBM_GETCHANNELRECT, 0, (LPARAM)g_noacc_page, 0, 0 },
            { tb, TBM_GETCHANNELRECT, 0, (LPARAM)g_ro_page, 0, 0 },
            { tb, TBM_GETCHANNELRECT, 0, (LPARAM)(g_ro_page + 0x1000 - 4), 0, 0 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct seh_node sn = { 0 };
            int caught = seh_run(call_sendmsg, &cases[i], &sn);
            CHECK(!caught && cases[i].ret == 0,
                  "H14P6A-11: Trackbar case %u caught=%d ret=%ld code=%#lx",
                  (unsigned)i, caught, (long)cases[i].ret, (unsigned long)sn.code);
        }
        RECT r = { 0, 0, 0, 0 };
        CHECK(SendMessageW(tb, TBM_GETTHUMBRECT, 0, (LPARAM)&r) == TRUE, "H14P6A-11: valid TBM_GETTHUMBRECT");
        CHECK(SendMessageW(tb, TBM_GETCHANNELRECT, 0, (LPARAM)&r) == TRUE, "H14P6A-11: valid TBM_GETCHANNELRECT");
        DestroyWindow(tb);
    }

    if (cookie) DeactivateActCtx(0, cookie);
    if (act != INVALID_HANDLE_VALUE) ReleaseActCtx(act);
    DeleteFileW(man_path);
}

/* ========================================================================= */
/* H14P6A-12: user32_more.cpp OpenDesktopA & ShutdownBlockReason*            */
/* ========================================================================= */
struct u32more_args {
    int op;
    HWND h;
    void *p1;
    void *p2;
    DWORD_PTR ret;
    DWORD err;
};

static void call_u32more(void *vp)
{
    struct u32more_args *a = (struct u32more_args *)vp;
    HMODULE u32 = GetModuleHandleA("user32.dll");
    SetLastError(0);
    if (a->op == 0) {
        typedef HDESK (WINAPI *fn_t)(LPCSTR, DWORD, BOOL, ACCESS_MASK);
        fn_t fn = (fn_t)GetProcAddress(u32, "OpenDesktopA");
        a->ret = (DWORD_PTR)fn((LPCSTR)a->p1, 0, FALSE, 0);
    } else if (a->op == 1) {
        typedef BOOL (WINAPI *fn_t)(HWND, LPCWSTR);
        fn_t fn = (fn_t)GetProcAddress(u32, "ShutdownBlockReasonCreate");
        a->ret = (DWORD_PTR)fn(a->h, (LPCWSTR)a->p1);
    } else if (a->op == 2) {
        typedef BOOL (WINAPI *fn_t)(HWND, LPWSTR, DWORD *);
        fn_t fn = (fn_t)GetProcAddress(u32, "ShutdownBlockReasonQuery");
        a->ret = (DWORD_PTR)fn(a->h, (LPWSTR)a->p1, (DWORD *)a->p2);
    }
    a->err = GetLastError();
}

static void test_h14p6a_12_user32_more(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"sbr", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "H14P6A-12: CreateWindowExW failed");
    if (!h) return;

    /* OpenDesktopA with bad pointers */
    {
        struct u32more_args a = { 0, NULL, g_noacc_page, NULL, 1, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: OpenDesktopA(NOACC) caught=%d ret=%p err=%lu", caught, (void *)a.ret, a.err);

        a.p1 = g_ascii_ro + 0x1000 - 8; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: OpenDesktopA(boundary) caught=%d ret=%p err=%lu", caught, (void *)a.ret, a.err);

        HDESK d = OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS);
        CHECK(d != NULL, "H14P6A-12: valid OpenDesktopA(\"Default\") failed err=%lu", GetLastError());
        if (d) CloseDesktop(d);
    }

    /* ShutdownBlockReasonCreate with bad reason */
    {
        struct u32more_args a = { 1, h, g_noacc_page, NULL, 1, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: ShutdownBlockReasonCreate(NOACC) caught=%d ret=%lu err=%lu",
              caught, (unsigned long)a.ret, a.err);

        a.p1 = g_ro_page + 0x1000 - 4; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: ShutdownBlockReasonCreate(boundary) caught=%d ret=%lu err=%lu",
              caught, (unsigned long)a.ret, a.err);
    }

    /* Valid create, then Query with bad len / bad buf */
    {
        struct u32more_args a = { 1, h, (void *)L"Saving work", NULL, 0, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == TRUE, "H14P6A-12: valid ShutdownBlockReasonCreate failed");

        /* bad len (NOACC, RO) */
        a.op = 2; a.p1 = NULL; a.p2 = g_noacc_page; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: Query(len=NOACC) caught=%d ret=%lu err=%lu", caught, (unsigned long)a.ret, a.err);

        a.p1 = NULL; a.p2 = g_ro_page; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: Query(len=RO) caught=%d ret=%lu err=%lu", caught, (unsigned long)a.ret, a.err);

        /* bad buf (NOACC, RO, partial boundary) */
        DWORD big = 64;
        a.p1 = g_noacc_page; a.p2 = &big; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: Query(buf=NOACC) caught=%d ret=%lu err=%lu", caught, (unsigned long)a.ret, a.err);

        big = 64;
        a.p1 = g_ro_page; a.p2 = &big; a.ret = 1; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == 0 && a.err == ERROR_NOACCESS,
              "H14P6A-12: Query(buf=RO) caught=%d ret=%lu err=%lu", caught, (unsigned long)a.ret, a.err);

        /* valid query */
        WCHAR qbuf[32] = { 0 };
        DWORD qlen = 32;
        a.p1 = qbuf; a.p2 = &qlen; a.ret = 0; a.err = 0; sn.code = 0;
        caught = seh_run(call_u32more, &a, &sn);
        CHECK(!caught && a.ret == TRUE && qlen == 12 && wcscmp(qbuf, L"Saving work") == 0,
              "H14P6A-12: valid Query ret=%lu qlen=%lu", (unsigned long)a.ret, qlen);
    }

    DestroyWindow(h);
}

/* ========================================================================= */
/* H14P6A-13: gdi_region.cpp BeginPaint unprobed PAINTSTRUCT                 */
/* ========================================================================= */
struct bp_args {
    HWND h;
    PAINTSTRUCT *ps;
    HDC ret;
    DWORD err;
};

static void call_beginpaint(void *vp)
{
    struct bp_args *a = (struct bp_args *)vp;
    SetLastError(0);
    a->ret = BeginPaint(a->h, a->ps);
    a->err = GetLastError();
}

static void test_h14p6a_13_beginpaint(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"bp", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "H14P6A-13: CreateWindowExW failed");
    if (!h) return;

    PAINTSTRUCT *bad_ps[] = {
        (PAINTSTRUCT *)g_noacc_page,
        (PAINTSTRUCT *)g_ro_page,
        (PAINTSTRUCT *)(g_ro_page + 0x1000 - 4),
    };
    for (size_t i = 0; i < sizeof(bad_ps) / sizeof(bad_ps[0]); i++) {
        struct bp_args a = { h, bad_ps[i], (HDC)1, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_beginpaint, &a, &sn);
        CHECK(!caught && a.ret == NULL && a.err == ERROR_NOACCESS,
              "H14P6A-13: BeginPaint bad[%u] caught=%d ret=%p err=%lu",
              (unsigned)i, caught, (void *)a.ret, a.err);
    }

    PAINTSTRUCT ps;
    memset(&ps, 0, sizeof(ps));
    HDC dc = BeginPaint(h, &ps);
    CHECK(dc != NULL, "H14P6A-13: valid BeginPaint failed");
    if (dc) EndPaint(h, &ps);
    DestroyWindow(h);
}

/* ========================================================================= */
/* H14P6A-14: gdi_ext.cpp CreateScalableFontResourceW/A, Spool, FontResInfo  */
/* ========================================================================= */
struct gdiext_args {
    int op;
    void *p1, *p2, *p3;
    DWORD type;
    DWORD *psz;
    void *buf;
    DWORD_PTR ret;
};

static void call_gdiext(void *vp)
{
    struct gdiext_args *a = (struct gdiext_args *)vp;
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (a->op == 0) {
        typedef BOOL (WINAPI *fn_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR);
        fn_t fn = (fn_t)GetProcAddress(gdi, "CreateScalableFontResourceW");
        a->ret = (DWORD_PTR)fn(0, (LPCWSTR)a->p1, (LPCWSTR)a->p2, (LPCWSTR)a->p3);
    } else if (a->op == 1) {
        typedef BOOL (WINAPI *fn_t)(DWORD, LPCSTR, LPCSTR, LPCSTR);
        fn_t fn = (fn_t)GetProcAddress(gdi, "CreateScalableFontResourceA");
        a->ret = (DWORD_PTR)fn(0, (LPCSTR)a->p1, (LPCSTR)a->p2, (LPCSTR)a->p3);
    } else if (a->op == 2) {
        typedef HANDLE (WINAPI *fn_t)(LPWSTR, void *, LPWSTR);
        fn_t fn = (fn_t)GetProcAddress(gdi, "GdiGetSpoolFileHandle");
        a->ret = (DWORD_PTR)fn((LPWSTR)a->p1, a->p2, (LPWSTR)a->p3);
    } else if (a->op == 3) {
        typedef BOOL (WINAPI *fn_t)(LPCWSTR, DWORD *, void *, DWORD);
        fn_t fn = (fn_t)GetProcAddress(gdi, "GetFontResourceInfoW");
        a->ret = (DWORD_PTR)fn((LPCWSTR)a->p1, a->psz, a->buf, a->type);
    }
}

static void test_h14p6a_14_gdi_ext(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *pfn_DelSpool)(HANDLE);
    pfn_DelSpool pDelSpool = (pfn_DelSpool)GetProcAddress(gdi, "GdiDeleteSpoolFileHandle");

    WCHAR *w_bnd = (WCHAR *)(g_ro_page + 0x1000 - 8);
    char  *a_bnd = (char  *)(g_ascii_ro + 0x1000 - 8);

    struct gdiext_args cs_cases[] = {
        { 0, g_noacc_page, (void *)L"x", NULL, 0, NULL, NULL, 1 },
        { 0, (void *)L"x", g_noacc_page, NULL, 0, NULL, NULL, 1 },
        { 0, (void *)L"x", (void *)L"y", g_noacc_page, 0, NULL, NULL, 1 },
        { 0, w_bnd, (void *)L"x", NULL, 0, NULL, NULL, 1 },
        { 0, (void *)L"x", w_bnd, NULL, 0, NULL, NULL, 1 },
        { 1, g_noacc_page, (void *)"x", NULL, 0, NULL, NULL, 1 },
        { 1, (void *)"x", g_noacc_page, NULL, 0, NULL, NULL, 1 },
        { 1, (void *)"x", (void *)"y", g_noacc_page, 0, NULL, NULL, 1 },
        { 1, a_bnd, (void *)"x", NULL, 0, NULL, NULL, 1 },
        { 2, g_noacc_page, NULL, NULL, 0, NULL, NULL, 1 },
        { 2, NULL, NULL, g_noacc_page, 0, NULL, NULL, 1 },
        { 2, w_bnd, NULL, NULL, 0, NULL, NULL, 1 },
    };
    for (size_t i = 0; i < sizeof(cs_cases) / sizeof(cs_cases[0]); i++) {
        struct seh_node sn = { 0 };
        int caught = seh_run(call_gdiext, &cs_cases[i], &sn);
        CHECK(!caught && cs_cases[i].ret == 0,
              "H14P6A-14: gdi_ext case %u caught=%d ret=%p code=%#lx",
              (unsigned)i, caught, (void *)cs_cases[i].ret, (unsigned long)sn.code);
    }

    /* Valid GdiGetSpoolFileHandle */
    {
        struct gdiext_args a = { 2, (void *)L"Printer1", NULL, (void *)L"Doc1", 0, NULL, NULL, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_gdiext, &a, &sn);
        CHECK(!caught && a.ret != 0, "H14P6A-14: valid GdiGetSpoolFileHandle failed");
        if (a.ret && pDelSpool) pDelSpool((HANDLE)a.ret);
    }

    /* GetFontResourceInfoW with bad name / boundary name */
    {
        WCHAR buf[64] = { 0 };
        DWORD cb = sizeof(buf);
        struct gdiext_args cases[] = {
            { 3, g_noacc_page, NULL, NULL, 1, &cb, buf, 1 },
            { 3, w_bnd, NULL, NULL, 1, &cb, buf, 1 },
            { 3, w_bnd, NULL, NULL, 2, &cb, buf, 1 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            cb = sizeof(buf);
            struct seh_node sn = { 0 };
            int caught = seh_run(call_gdiext, &cases[i], &sn);
            CHECK(!caught && cases[i].ret == 0,
                  "H14P6A-14: GetFontResourceInfoW bad[%u] caught=%d ret=%lu",
                  (unsigned)i, caught, (unsigned long)cases[i].ret);
        }
        /* Valid GetFontResourceInfoW */
        cb = sizeof(buf);
        struct gdiext_args ok = { 3, (void *)L"Arial", NULL, NULL, 1, &cb, buf, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_gdiext, &ok, &sn);
        CHECK(!caught && ok.ret == TRUE && wcscmp(buf, L"Arial") == 0,
              "H14P6A-14: valid GetFontResourceInfoW failed");
    }
}

/* ========================================================================= */
/* H14P6A-15: uxtheme_ext.cpp GetThemeDocumentationProperty                  */
/* ========================================================================= */
struct ux_args {
    LPCWSTR theme;
    LPCWSTR prop;
    LPWSTR out;
    int cch;
    HRESULT hr;
};

static void call_ux_doc_prop(void *vp)
{
    struct ux_args *a = (struct ux_args *)vp;
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    typedef HRESULT (WINAPI *fn_t)(LPCWSTR, LPCWSTR, LPWSTR, int);
    fn_t fn = ux ? (fn_t)GetProcAddress(ux, "GetThemeDocumentationProperty") : NULL;
    a->hr = fn ? fn(a->theme, a->prop, a->out, a->cch) : E_FAIL;
}

static void test_h14p6a_15_uxtheme(void)
{
    WCHAR out[64] = { 0 };
    /* 4 valid WCHARs ("Disp") immediately followed by PAGE_NOACCESS */
    LPCWSTR bnd = (LPCWSTR)(g_ro_page + 0x1000 - 8);

    struct ux_args a1 = { L"Aero", bnd, out, 64, S_OK };
    struct seh_node sn = { 0 };
    int caught = seh_run(call_ux_doc_prop, &a1, &sn);
    CHECK(!caught && a1.hr == E_POINTER,
          "H14P6A-15: prop boundary caught=%d hr=%#lx", caught, (unsigned long)a1.hr);

    struct ux_args a2 = { bnd, L"DisplayName", out, 64, S_OK };
    sn.code = 0;
    caught = seh_run(call_ux_doc_prop, &a2, &sn);
    CHECK(!caught && a2.hr == E_POINTER,
          "H14P6A-15: theme boundary caught=%d hr=%#lx", caught, (unsigned long)a2.hr);

    struct ux_args a3 = { L"Aero", L"DisplayName", out, 64, E_FAIL };
    sn.code = 0;
    caught = seh_run(call_ux_doc_prop, &a3, &sn);
    CHECK(!caught && a3.hr == S_OK && wcscmp(out, L"Windows Aero") == 0,
          "H14P6A-15: valid DisplayName hr=%#lx", (unsigned long)a3.hr);
}

/* ========================================================================= */
/* H14P6A-24: atlthunk.cpp AtlThunk_* allocate/init/call/reinit/free         */
/* ========================================================================= */
static LRESULT CALLBACK thunk_target(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return (LRESULT)((uintptr_t)h + (uintptr_t)m + (uintptr_t)wp + (uintptr_t)lp);
}

static void test_h14p6a_24_atlthunk(void)
{
    HMODULE mod = LoadLibraryA("atlthunk.dll");
    CHECK(mod != NULL, "H14P6A-24: LoadLibrary atlthunk.dll failed");
    if (!mod) return;

    typedef void * (WINAPI *pfn_Alloc)(void);
    typedef void   (WINAPI *pfn_Init)(void *, void *, SIZE_T);
    typedef WNDPROC (WINAPI *pfn_ToCode)(void *);
    typedef void   (WINAPI *pfn_Free)(void *);
    pfn_Alloc pAlloc = (pfn_Alloc)GetProcAddress(mod, "AtlThunk_AllocateData");
    pfn_Init pInit = (pfn_Init)GetProcAddress(mod, "AtlThunk_InitData");
    pfn_ToCode pToCode = (pfn_ToCode)GetProcAddress(mod, "AtlThunk_DataToCode");
    pfn_Free pFree = (pfn_Free)GetProcAddress(mod, "AtlThunk_FreeData");
    CHECK(pAlloc && pInit && pToCode && pFree, "H14P6A-24: missing AtlThunk exports");
    if (!pAlloc || !pInit || !pToCode || !pFree) return;

    void *t1 = pAlloc();
    void *t2 = pAlloc();
    CHECK(t1 != NULL && t2 != NULL && t1 != t2, "H14P6A-24: AtlThunk_AllocateData failed");
    if (t1 && t2) {
        pInit(t1, (void *)thunk_target, (SIZE_T)0x1000u);
        pInit(t2, (void *)thunk_target, (SIZE_T)0x2000u);
        WNDPROC fn1 = pToCode(t1);
        WNDPROC fn2 = pToCode(t2);
        CHECK(fn1 && fn2, "H14P6A-24: AtlThunk_DataToCode failed");
        if (fn1 && fn2) {
            LRESULT r1 = fn1((HWND)(uintptr_t)0x9999u, 10, 20, 30);
            LRESULT r2 = fn2((HWND)(uintptr_t)0x8888u, 1, 2, 3);
            CHECK(r1 == (LRESULT)(0x1000 + 60) && r2 == (LRESULT)(0x2000 + 6),
                  "H14P6A-24: thunk results r1=%ld r2=%ld", (long)r1, (long)r2);
            /* Re-init t1 and free t2, then verify t1 still executes */
            pInit(t1, (void *)thunk_target, (SIZE_T)0x3000u);
            pFree(t2);
            LRESULT r3 = fn1((HWND)(uintptr_t)0x7777u, 5, 6, 7);
            CHECK(r3 == (LRESULT)(0x3000 + 18), "H14P6A-24: post-reinit/sibling-free r3=%ld", (long)r3);
        }
        pFree(t1);
    }
}

int main(void)
{
    setup_pages();
    test_h14p6a_3_desktop_id();
    test_h14p6a_5_drag_cursor();
    test_h14p6a_10_stdctrls_edit();
    test_h14p6a_11_syslink_trackbar();
    test_h14p6a_12_user32_more();
    test_h14p6a_13_beginpaint();
    test_h14p6a_14_gdi_ext();
    test_h14p6a_15_uxtheme();
    test_h14p6a_24_atlthunk();

    if (g_fails) {
        fprintf(stderr, "TEST_H14_P6A_UIGDI_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H14_P6A_UIGDI_1440 OK (%d checks)\n", g_checks);
    return 0;
}
