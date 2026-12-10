/* Wave 627 regression test: 7 Wine conformance timeouts + winhttp:notification crash:
 * 1. comctl32:propsheet (PSN_QUERYINITIALFOCUS, WC_DIALOG class atom in WH_CBT, wizard hotkeys)
 * 2. comdlg32:printdlg (PD_ENABLEPRINTHOOK dispatch + preserving hook edits to hDevMode)
 * 3. dbghelp:dbghelp (StackWalk64 clears AddrReturn.Offset at end of stack, no infinite loop)
 * 4. msvcirt:msvcirt (filebuf::open OPENMODE_in creates file, nocreate|noreplace fails before lock, setbuf keeps pbase)
 * 5. ntdll:pipe (FILE_SYNCHRONOUS_IO_ALERT alertable FSCTL_PIPE_LISTEN breaks on user APC)
 * 6. winhttp:notification (WinHttpSendRequest(..., dwContext=0) preserves inherited WINHTTP_OPTION_CONTEXT_VALUE)
 * 7. wininet:http (InternetCloseHandle recursively closes children + HANDLE_CLOSING; HttpQueryInfo STATUS_CODE before send)
 * 8. ws2_32:afd (IOCTL_AFD_POLL cancelled on thread exit/terminate unless IOCP + apc_context + !event) */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. comctl32:propsheet ---- */
static int g_ps_qif_count = 0;
static int g_ps_cbt_wc_dialog = 0;

static LRESULT CALLBACK ps_cbt_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) {
        const CBT_CREATEWNDW *c = (const CBT_CREATEWNDW *)lp;
        if (c && c->lpcs && c->lpcs->lpszClass == (LPCWSTR)WC_DIALOG)
            g_ps_cbt_wc_dialog++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static INT_PTR CALLBACK ps_page_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_NOTIFY) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm && nm->code == (UINT)PSN_QUERYINITIALFOCUS) {
            g_ps_qif_count++;
            HWND target = GetDlgItem(hwnd, 102);
            SetWindowLongPtrW(hwnd, DWLP_MSGRESULT, (LONG_PTR)target);
            return TRUE;
        }
    }
    return FALSE;
}

static void build_page_template(WORD *buf, size_t *out_words)
{
    /* DLGTEMPLATE with 2 EDIT controls (IDs 101 and 102) */
    WORD *p = buf;
    DWORD style = WS_CHILD | WS_CAPTION | DS_SETFONT;
    *p++ = (WORD)(style & 0xFFFF); *p++ = (WORD)(style >> 16);
    *p++ = 0; *p++ = 0; /* exStyle */
    *p++ = 2; /* cdit */
    *p++ = 0; *p++ = 0; *p++ = 140; *p++ = 80;
    *p++ = 0; *p++ = 0; *p++ = 0; /* menu, class, title */
    *p++ = 8; /* font size */
    const WCHAR font[] = L"MS Shell Dlg";
    for (size_t i = 0; i < sizeof(font) / sizeof(WCHAR); i++) *p++ = font[i];

    for (int k = 0; k < 2; k++) {
        if ((p - buf) & 1) *p++ = 0;
        DWORD cs = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER;
        *p++ = (WORD)(cs & 0xFFFF); *p++ = (WORD)(cs >> 16);
        *p++ = 0; *p++ = 0;
        *p++ = 8; *p++ = (WORD)(8 + k * 20); *p++ = 80; *p++ = 14;
        *p++ = (WORD)(101 + k);
        *p++ = 0xFFFF; *p++ = 0x0081; /* Edit */
        *p++ = 0; /* title */
        *p++ = 0; /* creation data */
    }
    *out_words = (size_t)(p - buf);
}

static void test_propsheet(void)
{
    InitCommonControls();
    WORD tpl[128];
    size_t nw = 0;
    memset(tpl, 0, sizeof(tpl));
    build_page_template(tpl, &nw);

    PROPSHEETPAGEW psp[2];
    memset(psp, 0, sizeof(psp));
    for (int i = 0; i < 2; i++) {
        psp[i].dwSize = sizeof(psp[i]);
        psp[i].dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
        psp[i].pResource = (LPCDLGTEMPLATEW)tpl;
        psp[i].pfnDlgProc = ps_page_proc;
        psp[i].pszTitle = (i == 0) ? L"Page1" : L"Page2";
    }

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_WIZARD | PSH_MODELESS;
    psh.pszCaption = L"Wizard627";
    psh.nPages = 2;
    psh.ppsp = psp;

    g_ps_qif_count = 0;
    g_ps_cbt_wc_dialog = 0;
    HHOOK hk = SetWindowsHookExW(WH_CBT, ps_cbt_hook, NULL, GetCurrentThreadId());
    HWND hp = (HWND)PropertySheetW(&psh);
    if (hk) UnhookWindowsHookEx(hk);

    CHECK(hp != NULL, "PropertySheetW(modeless wizard) failed");
    CHECK(g_ps_cbt_wc_dialog > 0, "WH_CBT HCBT_CREATEWND did not see WC_DIALOG class atom");
    CHECK(g_ps_qif_count >= 1, "PSN_QUERYINITIALFOCUS not sent on wizard start");
    CHECK(GetDlgCtrlID(GetFocus()) == 102, "WM_INITDIALOG clobbered PSN_QUERYINITIALFOCUS focus (got id=%d)", GetDlgCtrlID(GetFocus()));

    if (hp) {
        g_ps_qif_count = 0;
        SendMessageW(hp, PSM_PRESSBUTTON, PSBTN_NEXT, 0);
        CHECK(g_ps_qif_count >= 1, "PSN_QUERYINITIALFOCUS not sent on PSBTN_NEXT");
        CHECK(GetDlgCtrlID(GetFocus()) == 102, "PSBTN_NEXT focus mismatch (got id=%d)", GetDlgCtrlID(GetFocus()));
        DestroyWindow(hp);
    }
}

/* ---- 2. comdlg32:printdlg ---- */
static int g_print_hook_called = 0;

static UINT_PTR CALLBACK test_print_hook_copies(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        g_print_hook_called++;
        SetDlgItemInt(hdlg, 0x482 /* edt3 */, 123, FALSE);
        PostMessageA(hdlg, WM_COMMAND, IDOK, 0);
    }
    return 0;
}

static UINT_PTR CALLBACK test_print_hook_dm(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_INITDIALOG) {
        PostMessageW(hdlg, WM_COMMAND, 0x401 /* psh2 */, lp);
    } else if (msg == WM_COMMAND && LOWORD(wp) == 0x401) {
        PRINTDLGA *dlg = (PRINTDLGA *)lp;
        if (dlg && dlg->hDevMode) {
            DEVMODEA *dm = (DEVMODEA *)GlobalLock(dlg->hDevMode);
            if (dm) {
                dm->dmDuplex = 999;
                dm->dmPaperSize = 888;
                GlobalUnlock(dlg->hDevMode);
            }
        }
        PostMessageW(hdlg, WM_COMMAND, IDOK, 0);
        return TRUE;
    }
    return 0;
}

static void test_printdlg(void)
{
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(hcd != NULL, "LoadLibrary(comdlg32) failed");
    if (!hcd) return;
    typedef BOOL (WINAPI *pd_t)(LPPRINTDLGA);
    pd_t pPrintDlgA = (pd_t)(void *)GetProcAddress(hcd, "PrintDlgA");
    CHECK(pPrintDlgA != NULL, "GetProcAddress(PrintDlgA) failed");
    if (!pPrintDlgA) { FreeLibrary(hcd); return; }

    PRINTDLGA pd;
    memset(&pd, 0, sizeof(pd));
    pd.lStructSize = sizeof(pd);
    pd.Flags = PD_ENABLEPRINTHOOK | PD_USEDEVMODECOPIESANDCOLLATE;
    pd.lpfnPrintHook = test_print_hook_copies;
    g_print_hook_called = 0;
    BOOL ok = pPrintDlgA(&pd);
    if (ok) {
        CHECK(g_print_hook_called == 1, "print hook not called (%d)", g_print_hook_called);
        CHECK(pd.nCopies == 1, "expected nCopies=1 with PD_USEDEVMODECOPIES, got %u", pd.nCopies);
        if (pd.hDevMode) {
            DEVMODEA *dm = (DEVMODEA *)GlobalLock(pd.hDevMode);
            CHECK(dm && dm->dmCopies == 123, "expected dmCopies=123, got %d", dm ? dm->dmCopies : -1);
            GlobalUnlock(pd.hDevMode);
            GlobalFree(pd.hDevMode);
        }
        if (pd.hDevNames) GlobalFree(pd.hDevNames);
    }

    memset(&pd, 0, sizeof(pd));
    pd.lStructSize = sizeof(pd);
    pd.Flags = PD_ENABLEPRINTHOOK;
    pd.lpfnPrintHook = test_print_hook_dm;
    pd.hDevMode = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DEVMODEA));
    if (pd.hDevMode) {
        DEVMODEA *dm = (DEVMODEA *)GlobalLock(pd.hDevMode);
        dm->dmSize = sizeof(*dm);
        dm->dmFields = DM_DUPLEX | DM_PAPERSIZE;
        dm->dmDuplex = 123;
        dm->dmPaperSize = 321;
        GlobalUnlock(pd.hDevMode);
        if (pPrintDlgA(&pd)) {
            dm = (DEVMODEA *)GlobalLock(pd.hDevMode);
            CHECK(dm && dm->dmDuplex == 999 && dm->dmPaperSize == 888,
                  "hook DEVMODE edits lost: duplex=%d paper=%d",
                  dm ? dm->dmDuplex : -1, dm ? dm->dmPaperSize : -1);
            GlobalUnlock(pd.hDevMode);
        }
        GlobalFree(pd.hDevMode);
        if (pd.hDevNames) GlobalFree(pd.hDevNames);
    }
    FreeLibrary(hcd);
}

/* ---- 3. dbghelp:dbghelp ---- */
typedef struct { DWORD64 Offset; WORD Segment; DWORD Mode; } ADDR64_;
typedef struct {
    DWORD64 Thread; DWORD ThCallbackStack, ThCallbackBStore, NextCallback, FramePointer;
    DWORD64 KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, KiUserExceptionDispatcher, StackBase, StackLimit;
    DWORD BuildVersion, RetpolineStubFunctionTableSize; DWORD64 RetpolineStubFunctionTable;
    DWORD RetpolineStubOffset, RetpolineStubSize; DWORD64 Reserved0[2];
} KDHELP64_;
typedef struct {
    ADDR64_ AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore;
    void *FuncTableEntry; DWORD64 Params[4]; BOOL Far, Virtual;
    DWORD64 Reserved[3]; KDHELP64_ KdHelp;
} SF64_;

static DWORD WINAPI sw_worker(void *arg)
{
    (void)arg;
    SuspendThread(GetCurrentThread());
    return 0;
}

static void test_dbghelp_stackwalk(void)
{
    HMODULE hdh = LoadLibraryA("dbghelp.dll");
    CHECK(hdh != NULL, "LoadLibrary(dbghelp) failed");
    if (!hdh) return;
    typedef BOOL (WINAPI *sw_t)(DWORD, HANDLE, HANDLE, SF64_ *, void *, void *, void *, void *, void *);
    sw_t pSW = (sw_t)(void *)GetProcAddress(hdh, "StackWalk64");
    void *pFTA = (void *)GetProcAddress(hdh, "SymFunctionTableAccess64");
    void *pGMB = (void *)GetProcAddress(hdh, "SymGetModuleBase64");
    CHECK(pSW != NULL, "GetProcAddress(StackWalk64) failed");
    if (!pSW) { FreeLibrary(hdh); return; }

    HANDLE th = CreateThread(NULL, 0, sw_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(sw_worker) failed");
    if (!th) { FreeLibrary(hdh); return; }

    DWORD cnt = 0;
    for (int tries = 0; tries < 50 && !cnt; tries++) {
        Sleep(20);
        cnt = SuspendThread(th);
        ResumeThread(th);
    }
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    BOOL got = GetThreadContext(th, &ctx);
    CHECK(got, "GetThreadContext failed");
    if (got) {
        SF64_ sf;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Mode = sf.AddrFrame.Mode = sf.AddrStack.Mode = 3;
#ifdef _WIN64
        DWORD mach = IMAGE_FILE_MACHINE_AMD64;
        sf.AddrPC.Offset = ctx.Rip;
        sf.AddrFrame.Offset = ctx.Rbp;
        sf.AddrStack.Offset = ctx.Rsp;
#else
        DWORD mach = IMAGE_FILE_MACHINE_I386;
        sf.AddrPC.Offset = ctx.Eip;
        sf.AddrFrame.Offset = ctx.Ebp;
        sf.AddrStack.Offset = ctx.Esp;
#endif
        BOOL r = pSW(mach, GetCurrentProcess(), th, &sf, &ctx, NULL, pFTA, pGMB, NULL);
        CHECK(r, "initial StackWalk64 failed");
        int steps = 0;
        while (sf.AddrReturn.Offset && steps < 64) {
            r = pSW(mach, GetCurrentProcess(), th, &sf, &ctx, NULL, pFTA, pGMB, NULL);
            steps++;
            if (!r) break;
        }
        CHECK(steps < 64 && sf.AddrReturn.Offset == 0,
              "StackWalk64 did not terminate cleanly (steps=%d ret=0x%llx)",
              steps, (unsigned long long)sf.AddrReturn.Offset);
        r = pSW(mach, GetCurrentProcess(), th, &sf, &ctx, NULL, pFTA, pGMB, NULL);
        CHECK(!r && sf.AddrReturn.Offset == 0, "post-end StackWalk64 should return FALSE with AddrReturn==0");
    }
    ResumeThread(th);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    FreeLibrary(hdh);
}

/* ---- 4. msvcirt:msvcirt ---- */
typedef struct {
    void *vtable;
    int allocated;
    int unbuffered;
    int pad;
    char *base, *ebuf, *pbase, *pptr, *epptr, *eback, *gptr, *egptr;
    int do_lock;
    CRITICAL_SECTION lock;
} irt_streambuf;
typedef struct {
    irt_streambuf base;
    int fd;
    int close;
} irt_filebuf;

static CRITICAL_SECTION *g_irt_cs = NULL;
static HANDLE g_irt_locked = NULL, g_irt_done = NULL;
static DWORD WINAPI irt_lock_holder(void *arg)
{
    (void)arg;
    EnterCriticalSection(g_irt_cs);
    SetEvent(g_irt_locked);
    WaitForSingleObject(g_irt_done, 5000);
    LeaveCriticalSection(g_irt_cs);
    return 0;
}

#ifdef _WIN64
typedef void *(__cdecl *fb_open_t)(irt_filebuf *, const char *, int, int);
typedef void *(__cdecl *fb_close_t)(irt_filebuf *);
typedef void *(__cdecl *fb_setbuf_t)(irt_filebuf *, char *, int);
#define IRT_OPEN_SYM "?open@filebuf@@QEAAPEAV1@PEBDHH@Z"
#define IRT_CLOSE_SYM "?close@filebuf@@QEAAPEAV1@XZ"
#define IRT_SETBUF_SYM "?setbuf@filebuf@@UEAAPEAVstreambuf@@PEADH@Z"
#else
typedef void *(__thiscall *fb_open_t)(irt_filebuf *, const char *, int, int);
typedef void *(__thiscall *fb_close_t)(irt_filebuf *);
typedef void *(__thiscall *fb_setbuf_t)(irt_filebuf *, char *, int);
#define IRT_OPEN_SYM "?open@filebuf@@QAEPAV1@PBDHH@Z"
#define IRT_CLOSE_SYM "?close@filebuf@@QAEPAV1@XZ"
#define IRT_SETBUF_SYM "?setbuf@filebuf@@UAEPAVstreambuf@@PADH@Z"
#endif

static void test_msvcirt(void)
{
    HMODULE hm = LoadLibraryA("msvcirt.dll");
    CHECK(hm != NULL, "LoadLibrary(msvcirt.dll) failed");
    if (!hm) return;
    fb_open_t pOpen = (fb_open_t)(void *)GetProcAddress(hm, IRT_OPEN_SYM);
    fb_close_t pClose = (fb_close_t)(void *)GetProcAddress(hm, IRT_CLOSE_SYM);
    fb_setbuf_t pSetbuf = (fb_setbuf_t)(void *)GetProcAddress(hm, IRT_SETBUF_SYM);
    CHECK(pOpen && pClose && pSetbuf, "missing msvcirt filebuf symbols");
    if (!pOpen || !pClose || !pSetbuf) { FreeLibrary(hm); return; }

    char tmp[MAX_PATH] = {0}, fpath[MAX_PATH] = {0};
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(fpath, sizeof(fpath), "%smsvcirt_627_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileA(fpath);

    irt_filebuf fb;
    memset(&fb, 0, sizeof(fb));
    fb.fd = -1;
    InitializeCriticalSection(&fb.base.lock);

    /* Hold fb.base.lock on another thread to test do_lock == -1 deadlock trap */
    g_irt_cs = &fb.base.lock;
    g_irt_locked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_irt_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hth = CreateThread(NULL, 0, irt_lock_holder, NULL, 0, NULL);
    WaitForSingleObject(g_irt_locked, 5000);

    /* OPENMODE_in (1) without nocreate must create non-existent file (with do_lock == 0) */
    fb.base.do_lock = 0;
    void *r = pOpen(&fb, fpath, 1 /* in */, 420);
    CHECK(r == &fb && fb.fd >= 0, "filebuf::open(OPENMODE_in) should create missing file");
    if (r == &fb) pClose(&fb);

    /* Now file exists; do_lock = -1 traps any lock acquisition on failure paths */
    fb.base.do_lock = -1;
    CHECK(pOpen(&fb, fpath, 1 | 0x40 /* in|noreplace */, 420) == NULL, "open(in|noreplace) on existing file should fail without locking");
    CHECK(pOpen(&fb, fpath, 2 | 0x20 | 0x40 /* out|nocreate|noreplace */, 420) == NULL, "open(nocreate|noreplace) should fail without locking");

    /* setbuf(NULL, 0) preserves pbase */
    char buf[32];
    fb.base.do_lock = 0;
    fb.base.base = fb.base.ebuf = NULL;
    fb.base.pbase = buf;
    fb.base.unbuffered = 0;
    CHECK(pSetbuf(&fb, buf, 0) == &fb.base, "filebuf::setbuf(buf, 0) failed");
    CHECK(fb.base.unbuffered == 1 && fb.base.pbase == buf, "filebuf::setbuf clobbered pbase");

    SetEvent(g_irt_done);
    WaitForSingleObject(hth, 5000);
    CloseHandle(hth);
    CloseHandle(g_irt_locked);
    CloseHandle(g_irt_done);
    DeleteCriticalSection(&fb.base.lock);
    DeleteFileA(fpath);
    FreeLibrary(hm);
}

/* ---- 5. ntdll:pipe (FILE_SYNCHRONOUS_IO_ALERT) ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

static volatile LONG g_pipe_apc_ran = 0;
static void CALLBACK pipe_user_apc(ULONG_PTR arg)
{
    (void)arg;
    InterlockedIncrement(&g_pipe_apc_ran);
}

static DWORD WINAPI pipe_apc_sender(void *arg)
{
    HANDLE hth = (HANDLE)arg;
    Sleep(50);
    QueueUserAPC(pipe_user_apc, hth, 0);
    CloseHandle(hth);
    return 0;
}

static void test_ntdll_pipe_alertable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *np_create_t)(HANDLE *, ULONG, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
    typedef LONG (WINAPI *fsctl_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, ULONG, void *, ULONG, void *, ULONG);
    np_create_t pCreate = (np_create_t)(void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    fsctl_t pFsctl = (fsctl_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    CHECK(pCreate && pFsctl, "missing NtCreateNamedPipeFile/NtFsControlFile");
    if (!pCreate || !pFsctl) return;

    WCHAR pname[96];
    swprintf(pname, 96, L"\\??\\pipe\\sec627_alert_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    OA_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ iosb;
    LARGE_INTEGER timeout;
    timeout.QuadPart = -10000000LL;
    HANDLE hpipe = NULL;
    LONG st = pCreate(&hpipe, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */,
                      0x10 /* FILE_SYNCHRONOUS_IO_ALERT */, 0, 0, 0, 1, 4096, 4096, &timeout);
    CHECK(st == 0 && hpipe != NULL, "NtCreateNamedPipeFile(ALERT) failed: 0x%lx", (unsigned long)st);
    if (st != 0 || !hpipe) return;

    /* 1. Pre-queued user APC breaks FSCTL_PIPE_LISTEN immediately */
    g_pipe_apc_ran = 0;
    QueueUserAPC(pipe_user_apc, GetCurrentThread(), 0);
    memset(&iosb, 0x55, sizeof(iosb));
    st = pFsctl(hpipe, NULL, NULL, NULL, &iosb, 0x110008 /* FSCTL_PIPE_LISTEN */, NULL, 0, NULL, 0);
    CHECK(st == (LONG)0xC0000120L && g_pipe_apc_ran == 1,
          "pre-queued APC listen st=0x%lx apc=%ld", (unsigned long)st, (long)g_pipe_apc_ran);

    /* 2. Cross-thread user APC wakes blocked FSCTL_PIPE_LISTEN */
    g_pipe_apc_ran = 0;
    HANDLE me = OpenThread(THREAD_SET_CONTEXT, FALSE, GetCurrentThreadId());
    HANDLE hth = CreateThread(NULL, 0, pipe_apc_sender, me, 0, NULL);
    st = pFsctl(hpipe, NULL, NULL, NULL, &iosb, 0x110008 /* FSCTL_PIPE_LISTEN */, NULL, 0, NULL, 0);
    CHECK(st == (LONG)0xC0000120L && g_pipe_apc_ran == 1,
          "cross-thread APC listen st=0x%lx apc=%ld", (unsigned long)st, (long)g_pipe_apc_ran);
    WaitForSingleObject(hth, 5000);
    CloseHandle(hth);
    CloseHandle(hpipe);
}

/* ---- 6. winhttp:notification ---- */
struct wh_ctx_box {
    DWORD pad[11]; /* places last_status at offset 0x2C like Wine notification.c */
    DWORD last_status;
};
static volatile LONG g_wh_null_ctx = 0;
static volatile LONG g_wh_cb_hits = 0;
static void CALLBACK wh_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID buf, DWORD len)
{
    (void)h; (void)buf; (void)len;
    InterlockedIncrement(&g_wh_cb_hits);
    if (!ctx) { InterlockedIncrement(&g_wh_null_ctx); return; }
    struct wh_ctx_box *b = (struct wh_ctx_box *)ctx;
    b->last_status = status;
}

static void test_winhttp_context(void)
{
    HMODULE hw = LoadLibraryA("winhttp.dll");
    CHECK(hw != NULL, "LoadLibrary(winhttp.dll) failed");
    if (!hw) return;
    typedef HINTERNET (WINAPI *wh_open_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HINTERNET (WINAPI *wh_conn_t)(HINTERNET, LPCWSTR, WORD, DWORD);
    typedef HINTERNET (WINAPI *wh_req_t)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    typedef BOOL (WINAPI *wh_send_t)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *wh_setopt_t)(HINTERNET, DWORD, LPVOID, DWORD);
    typedef BOOL (WINAPI *wh_qopt_t)(HINTERNET, DWORD, LPVOID, DWORD *);
    typedef void *(WINAPI *wh_setcb_t)(HINTERNET, void *, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *wh_close_t)(HINTERNET);
    wh_open_t pOpen = (wh_open_t)(void *)GetProcAddress(hw, "WinHttpOpen");
    wh_conn_t pConn = (wh_conn_t)(void *)GetProcAddress(hw, "WinHttpConnect");
    wh_req_t pReq = (wh_req_t)(void *)GetProcAddress(hw, "WinHttpOpenRequest");
    wh_send_t pSend = (wh_send_t)(void *)GetProcAddress(hw, "WinHttpSendRequest");
    wh_setopt_t pSetOpt = (wh_setopt_t)(void *)GetProcAddress(hw, "WinHttpSetOption");
    wh_qopt_t pQOpt = (wh_qopt_t)(void *)GetProcAddress(hw, "WinHttpQueryOption");
    wh_setcb_t pSetCb = (wh_setcb_t)(void *)GetProcAddress(hw, "WinHttpSetStatusCallback");
    wh_close_t pClose = (wh_close_t)(void *)GetProcAddress(hw, "WinHttpCloseHandle");
    CHECK(pOpen && pConn && pReq && pSend && pSetOpt && pQOpt && pSetCb && pClose, "missing WinHTTP exports");
    if (!pOpen || !pConn || !pReq || !pSend || !pSetOpt || !pQOpt || !pSetCb || !pClose) { FreeLibrary(hw); return; }

    HINTERNET ses = pOpen(L"Test627", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen failed: %lu", GetLastError());
    if (!ses) { FreeLibrary(hw); return; }
    struct wh_ctx_box box;
    memset(&box, 0, sizeof(box));
    struct wh_ctx_box *ctx = &box;
    pSetCb(ses, (void *)wh_cb, 0xFFFFFFFFu /* WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS */, 0);
    CHECK(pSetOpt(ses, 45 /* WINHTTP_OPTION_CONTEXT_VALUE */, &ctx, sizeof(ctx)), "WinHttpSetOption(CONTEXT_VALUE) failed");

    HINTERNET con = pConn(ses, L"127.0.0.1", 1, 0);
    HINTERNET req = con ? pReq(con, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    CHECK(con && req, "WinHttpConnect/OpenRequest failed");
    if (req) {
        /* Passing dwContext = 0 must preserve inherited context value */
        DWORD tm = 500;
        pSetOpt(req, 3 /* WINHTTP_OPTION_CONNECT_TIMEOUT */, &tm, sizeof(tm));
        pSend(req, NULL, 0, NULL, 0, 0, 0);
        DWORD_PTR qctx = 0;
        DWORD qsz = sizeof(qctx);
        CHECK(pQOpt(req, 45 /* WINHTTP_OPTION_CONTEXT_VALUE */, &qctx, &qsz) && qctx == (DWORD_PTR)ctx,
              "WinHttpSendRequest(dwContext=0) clobbered context: got 0x%llx expected 0x%llx",
              (unsigned long long)qctx, (unsigned long long)(uintptr_t)ctx);
        pClose(req);
    }
    if (con) pClose(con);
    pClose(ses);
    FreeLibrary(hw);
    CHECK(g_wh_cb_hits > 0 && g_wh_null_ctx == 0,
          "WinHTTP callback hits=%ld null_ctx=%ld", (long)g_wh_cb_hits, (long)g_wh_null_ctx);
}

/* ---- 7. wininet:http ---- */
static volatile LONG g_inet_close_cnt = 0;
static HANDLE g_inet_close_ev = NULL;
static void CALLBACK inet_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (status == INTERNET_STATUS_HANDLE_CLOSING) {
        if (InterlockedDecrement(&g_inet_close_cnt) == 0 && g_inet_close_ev)
            SetEvent(g_inet_close_ev);
    }
}

static void test_wininet_close_and_status(void)
{
    HINTERNET hi = InternetOpenA("Test627", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    CHECK(hi != NULL, "InternetOpenA failed");
    if (!hi) return;
    InternetSetStatusCallbackA(hi, inet_cb);
    HINTERNET hc = InternetConnectA(hi, "127.0.0.1", 1, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0xdeadbeef);
    HINTERNET hr = hc ? HttpOpenRequestA(hc, "GET", "/", NULL, NULL, NULL, 0, 0xdeadbead) : NULL;
    CHECK(hc && hr, "InternetConnect/HttpOpenRequest failed");

    if (hr) {
        char buf[16] = {0};
        DWORD sz = sizeof(buf);
        CHECK(HttpQueryInfoA(hr, HTTP_QUERY_STATUS_CODE, buf, &sz, NULL) && strcmp(buf, "0") == 0,
              "HttpQueryInfoA(STATUS_CODE before send) failed: err=%lu buf=%s", GetLastError(), buf);
        DWORD num = 99, idx = 0;
        sz = sizeof(num);
        CHECK(HttpQueryInfoA(hr, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &num, &sz, &idx) && num == 0 && idx == 0,
              "HttpQueryInfoA(STATUS_CODE|NUMBER before send) failed: err=%lu num=%lu idx=%lu", GetLastError(), num, idx);
    }

    g_inet_close_cnt = 2;
    g_inet_close_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(InternetCloseHandle(hi), "InternetCloseHandle(session) failed");
    CHECK(WaitForSingleObject(g_inet_close_ev, 3000) == WAIT_OBJECT_0,
          "InternetCloseHandle(session) did not close children / fire HANDLE_CLOSING x2 (left=%ld)",
          (long)g_inet_close_cnt);
    CHECK(!InternetCloseHandle(hc) && GetLastError() == ERROR_INVALID_HANDLE, "child conn still valid after session close");
    CHECK(!InternetCloseHandle(hr) && GetLastError() == ERROR_INVALID_HANDLE, "child req still valid after session close");
    CloseHandle(g_inet_close_ev);
    g_inet_close_ev = NULL;
}

/* ---- 8. ws2_32:afd ---- */
#pragma pack(push, 4)
struct afd_poll_sock_ { ULONG_PTR socket; int flags, status; };
struct afd_poll_in_ { int64_t timeout; ULONG count; BYTE exclusive, pad[3]; struct afd_poll_sock_ s[1]; };
#pragma pack(pop)

typedef LONG (WINAPI *nt_devioctl_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, ULONG, void *, ULONG, void *, ULONG);
typedef LONG (WINAPI *nt_rm_iocp_t)(HANDLE, ULONG_PTR *, ULONG_PTR *, IOSB_ *, LARGE_INTEGER *);

struct afd_th_arg {
    nt_devioctl_t fn;
    HANDLE sock, ev;
    void *ctx;
    IOSB_ *iosb;
    struct afd_poll_in_ *in, *out;
    HANDLE ready;
    BOOL hang_for_kill;
    LONG ret;
};

static DWORD WINAPI afd_submit_thread(void *p)
{
    struct afd_th_arg *a = (struct afd_th_arg *)p;
    a->ret = a->fn(a->sock, a->ev, NULL, a->ctx, a->iosb, 0x00012024 /* IOCTL_AFD_POLL */,
                   a->in, sizeof(*a->in), a->out, sizeof(*a->out));
    SetEvent(a->ready);
    if (a->hang_for_kill) Sleep(5000);
    return 0;
}

static void test_afd_thread_exit(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup failed"); return; }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_devioctl_t pDevIoctl = (nt_devioctl_t)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    nt_rm_iocp_t pRmIocp = (nt_rm_iocp_t)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    CHECK(pDevIoctl && pRmIocp, "missing NtDeviceIoControlFile/NtRemoveIoCompletion");
    if (!pDevIoctl || !pRmIocp) { WSACleanup(); return; }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(s, 1) == 0, "listen socket setup failed");

    struct afd_poll_in_ inp, outp;
    memset(&inp, 0, sizeof(inp));
    inp.timeout = -50000000LL; /* 5 s */
    inp.count = 1;
    inp.s[0].socket = (ULONG_PTR)s;
    inp.s[0].flags = ~0;

    /* Case A: no IOCP, NULL event, thread exits normally -> synchronously cancelled BEFORE WaitForSingleObject(th) returns */
    IOSB_ iosb;
    memset(&iosb, 0xcc, sizeof(iosb));
    struct afd_th_arg arg = { pDevIoctl, (HANDLE)s, NULL, NULL, &iosb, &inp, &outp, CreateEventW(NULL, FALSE, FALSE, NULL), FALSE, 0 };
    HANDLE th = CreateThread(NULL, 0, afd_submit_thread, &arg, 0, NULL);
    WaitForSingleObject(arg.ready, 3000);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(arg.ready);
    CHECK(arg.ret == 0x103 /* STATUS_PENDING */, "AFD poll A ret=0x%lx", (unsigned long)arg.ret);
    CHECK(iosb.Status == (LONG)0xC0000120L, "AFD poll A not synchronously cancelled on join (status=0x%lx)", (unsigned long)iosb.Status);

    /* Case A2: with IOCP + event != NULL -> synchronously cancelled & queued to IOCP BEFORE WaitForSingleObject(th) returns */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE port = CreateIoCompletionPort((HANDLE)s, NULL, 0, 0);
    memset(&iosb, 0xcc, sizeof(iosb));
    struct afd_th_arg argA2 = { pDevIoctl, (HANDLE)s, ev, (void *)(uintptr_t)0x12345678, &iosb, &inp, &outp, CreateEventW(NULL, FALSE, FALSE, NULL), FALSE, 0 };
    th = CreateThread(NULL, 0, afd_submit_thread, &argA2, 0, NULL);
    WaitForSingleObject(argA2.ready, 3000);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(argA2.ready);
    CHECK(argA2.ret == 0x103 && iosb.Status == (LONG)0xC0000120L,
          "AFD poll A2 immediate status=0x%lx expected STATUS_CANCELLED", (unsigned long)iosb.Status);
    {
        ULONG_PTR k0 = 0, v0 = 0;
        IOSB_ cio0;
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        LONG rm0 = pRmIocp(port, &k0, &v0, &cio0, &zero);
        CHECK(rm0 == 0 && v0 == 0x12345678 && cio0.Status == (LONG)0xC0000120L,
              "AFD poll A2 0-timeout NtRemoveIoCompletion failed rm=0x%lx val=0x%llx st=0x%lx",
              (unsigned long)rm0, (unsigned long long)v0, (unsigned long)cio0.Status);
    }

    /* Case B: with IOCP + apc_context + NULL event -> NOT cancelled on thread exit, cancelled by CancelIoEx */
    memset(&iosb, 0xcc, sizeof(iosb));
    struct afd_th_arg arg2 = { pDevIoctl, (HANDLE)s, NULL, (void *)(uintptr_t)0xdeadbeef, &iosb, &inp, &outp, CreateEventW(NULL, FALSE, FALSE, NULL), TRUE, 0 };
    th = CreateThread(NULL, 0, afd_submit_thread, &arg2, 0, NULL);
    WaitForSingleObject(arg2.ready, 3000);
    TerminateThread(th, 1);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(arg2.ready);
    Sleep(30);
    CHECK(arg2.ret == 0x103 && iosb.Status == (LONG)0xccccccccL,
          "AFD poll B should stay pending on IOCP+ctx+!ev (ret=0x%lx st=0x%lx)",
          (unsigned long)arg2.ret, (unsigned long)iosb.Status);
    CancelIoEx((HANDLE)s, NULL);
    ULONG_PTR key = 0, val = 0;
    IOSB_ cio;
    LARGE_INTEGER z;
    z.QuadPart = -10000000LL;
    LONG rm = pRmIocp(port, &key, &val, &cio, &z);
    CHECK(rm == 0 && val == 0xdeadbeef && cio.Status == (LONG)0xC0000120L,
          "AFD poll B IOCP cancel failed rm=0x%lx val=0x%llx st=0x%lx",
          (unsigned long)rm, (unsigned long long)val, (unsigned long)cio.Status);

    CloseHandle(port);
    CloseHandle(ev);
    closesocket(s);
    WSACleanup();
}

int main(void)
{
    test_propsheet();
    test_printdlg();
    test_dbghelp_stackwalk();
    test_msvcirt();
    test_ntdll_pipe_alertable();
    test_winhttp_context();
    test_wininet_close_and_status();
    test_afd_thread_exit();

    if (g_fail) {
        fprintf(stderr, "TIMEOUTS_627 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TIMEOUTS_627 OK\n");
    return 0;
}
