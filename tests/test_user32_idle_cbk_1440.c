/* Regression tests for USER32-IDLE-CBK-DBCS (ENG-1, WI-1, CBK-1, AN-1):
 *   idle   ENG-1: WaitForInputIdle real cross-process GUI idle signaling, handle/access/console/exit rules
 *   wi     WI-1:  layered child manifest gate, hidden-window update region rules, WS_EX_TRANSPARENT hit-testing
 *   cbk    CBK-1: sweep143 cb2 callback exception parity (KernelCallback C000041D + GetWindowText swallow)
 *   an     AN-1:  DBCS (CP932/CP936) whole-character ANSI truncation in menu, comctl32, and winspool */
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ==== Dual-arch SEH helper (same pattern as callback_exceptions_1440.c) ==== */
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

/* Copy our own executable to dst and optionally patch PE OptionalHeader.Subsystem */
static BOOL copy_self_exe(const WCHAR *dst, WORD new_subsys)
{
    WCHAR self[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return FALSE;
    if (!CopyFileW(self, dst, FALSE)) return FALSE;
    if (!new_subsys) return TRUE;
    HANDLE f = CreateFileW(dst, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    BYTE dos[64];
    DWORD got = 0;
    BOOL ok = ReadFile(f, dos, sizeof dos, &got, NULL) && got == sizeof dos && dos[0] == 'M' && dos[1] == 'Z';
    if (ok) {
        DWORD lfanew = 0;
        memcpy(&lfanew, dos + 60, 4);
        ok = SetFilePointer(f, (LONG)(lfanew + 24 + 68), NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER &&
             WriteFile(f, &new_subsys, sizeof new_subsys, &got, NULL) && got == sizeof new_subsys;
    }
    CloseHandle(f);
    return ok;
}

static BOOL spawn_exe(const WCHAR *exe, const WCHAR *args, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[1024];
    _snwprintf(cmd, 1024, L"\"%ls\" %ls", exe, args);
    cmd[1023] = 0;
    STARTUPINFOW si = { sizeof si };
    memset(pi, 0, sizeof *pi);
    return CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}

/* ============================================================================
 * ENG-1: WaitForInputIdle
 * ============================================================================ */
static int child_idle_getmsg(const WCHAR *tag)
{
    WCHAR n_ready[64], n_go[64], n_busy[64], n_resume[64];
    _snwprintf(n_ready, 64, L"tt_idle_ready_%ls", tag);
    _snwprintf(n_go, 64, L"tt_idle_go_%ls", tag);
    _snwprintf(n_busy, 64, L"tt_idle_busy_%ls", tag);
    _snwprintf(n_resume, 64, L"tt_idle_resume_%ls", tag);
    HANDLE ev_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_ready);
    HANDLE ev_go = OpenEventW(SYNCHRONIZE, FALSE, n_go);
    HANDLE ev_busy = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_busy);
    HANDLE ev_resume = OpenEventW(SYNCHRONIZE, FALSE, n_resume);
    if (!ev_ready || !ev_go || !ev_busy || !ev_resume) return 2;
    /* Create a window WITHOUT entering a message loop yet: must NOT be idle! */
    WCHAR wtitle[64];
    _snwprintf(wtitle, 64, L"tt_idle_w_%ls", tag);
    HWND h = CreateWindowExW(0, L"STATIC", wtitle, WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    SetEvent(ev_ready);
    WaitForSingleObject(ev_go, 5000);
    /* Now enter GetMessageW loop (becomes idle). Parent posts WM_USER+1 to our window to make us busy. */
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (m.message == WM_USER + 1) {
            SetEvent(ev_busy);
            WaitForSingleObject(ev_resume, 5000);
            break;
        }
        DispatchMessageW(&m);
    }
    if (h) DestroyWindow(h);
    return 0;
}

static int child_idle_variants(const WCHAR *tag)
{
    WCHAR n_r1[64], n_g1[64], n_g2[64], n_g3[64], n_g4[64];
    _snwprintf(n_r1, 64, L"tt_idv_r1_%ls", tag);
    _snwprintf(n_g1, 64, L"tt_idv_g1_%ls", tag);
    _snwprintf(n_g2, 64, L"tt_idv_g2_%ls", tag);
    _snwprintf(n_g3, 64, L"tt_idv_g3_%ls", tag);
    _snwprintf(n_g4, 64, L"tt_idv_g4_%ls", tag);
    HANDLE ev_r1 = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_r1);
    HANDLE ev_g1 = OpenEventW(SYNCHRONIZE, FALSE, n_g1);
    HANDLE ev_g2 = OpenEventW(SYNCHRONIZE, FALSE, n_g2);
    HANDLE ev_g3 = OpenEventW(SYNCHRONIZE, FALSE, n_g3);
    HANDLE ev_g4 = OpenEventW(SYNCHRONIZE, FALSE, n_g4);
    if (!ev_r1 || !ev_g1 || !ev_g2 || !ev_g3 || !ev_g4) return 2;

    /* 1. Single PeekMessage(PM_NOREMOVE) must NOT signal input idle */
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ev_r1);
    WaitForSingleObject(ev_g1, 5000);

    /* 2. Polling loop with PeekMessage(PM_REMOVE) MUST signal input idle */
    while (WaitForSingleObject(ev_g2, 0) != WAIT_OBJECT_0) {
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        Sleep(5);
    }

    /* 3. MsgWaitForMultipleObjects MUST signal input idle */
    MsgWaitForMultipleObjects(1, &ev_g3, FALSE, 5000, QS_ALLINPUT);

    /* 4. WaitMessage MUST signal input idle (parent posts WM_USER+2 to our window to wake) */
    WCHAR wtitle[64];
    _snwprintf(wtitle, 64, L"tt_idv_w_%ls", tag);
    HWND hw = CreateWindowExW(0, L"STATIC", wtitle, WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    WaitForSingleObject(ev_g4, 5000);
    WaitMessage();
    if (hw) DestroyWindow(hw);
    return 0;
}

static int child_idle_exit(void)
{
    Sleep(120);
    return 0;
}

/* Review #592 F2 regression: PeekMessage(PM_REMOVE) -> >150ms busy gap with no incoming message -> resume PeekMessage(PM_REMOVE) */
static int child_idle_peek_gap(const WCHAR *tag)
{
    WCHAR n_g1[64], n_gap[64], n_g2[64];
    _snwprintf(n_g1, 64, L"tt_ipg_g1_%ls", tag);
    _snwprintf(n_gap, 64, L"tt_ipg_gap_%ls", tag);
    _snwprintf(n_g2, 64, L"tt_ipg_g2_%ls", tag);
    HANDLE ev_g1 = OpenEventW(SYNCHRONIZE, FALSE, n_g1);
    HANDLE ev_gap = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_gap);
    HANDLE ev_g2 = OpenEventW(SYNCHRONIZE, FALSE, n_g2);
    if (!ev_g1 || !ev_gap || !ev_g2) return 2;
    MSG m;
    while (WaitForSingleObject(ev_g1, 0) != WAIT_OBJECT_0) {
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        Sleep(5);
    }
    /* Busy gap > 150ms with no incoming message so last_peek_100ns expires while idle_peek_notified stayed 1 */
    Sleep(220);
    SetEvent(ev_gap);
    Sleep(80);
    /* Resume polling: must re-poke inotify and wake blocked WaitForInputIdle */
    while (WaitForSingleObject(ev_g2, 0) != WAIT_OBJECT_0) {
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        Sleep(5);
    }
    return 0;
}

/* Review #592 F3 regression: TerminateThread on worker blocked in GetMessageW must not leak s->waiters */
static DWORD WINAPI blocked_getmsg_worker(void *arg)
{
    (void)arg;
    MSG m;
    GetMessageW(&m, NULL, 0, 0);
    return 0;
}
static int child_idle_termthr(const WCHAR *tag)
{
    WCHAR n_kill[64], n_killed[64], n_done[64];
    _snwprintf(n_kill, 64, L"tt_itt_kill_%ls", tag);
    _snwprintf(n_killed, 64, L"tt_itt_killed_%ls", tag);
    _snwprintf(n_done, 64, L"tt_itt_done_%ls", tag);
    HANDLE ev_kill = OpenEventW(SYNCHRONIZE, FALSE, n_kill);
    HANDLE ev_killed = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_killed);
    HANDLE ev_done = OpenEventW(SYNCHRONIZE, FALSE, n_done);
    if (!ev_kill || !ev_killed || !ev_done) return 2;
    HANDLE th = CreateThread(NULL, 0, blocked_getmsg_worker, NULL, 0, NULL);
    if (!th) return 3;
    WaitForSingleObject(ev_kill, 5000);
    TerminateThread(th, 0);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    SetEvent(ev_killed);
    WaitForSingleObject(ev_done, 5000);
    return 0;
}

static void test_idle(void)
{
    /* 1. Bad handles & own process & console process */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(WaitForInputIdle(NULL, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE,
          "NULL handle: err=%lu", GetLastError());
    SetLastError(0);
    CHECK(WaitForInputIdle((HANDLE)(ULONG_PTR)6, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE,
          "bogus handle 6: err=%lu", GetLastError());
    SetLastError(0);
    CHECK(WaitForInputIdle(ev, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE,
          "event handle: err=%lu", GetLastError());
    SetLastError(0);
    CHECK(WaitForInputIdle((HANDLE)(LONG_PTR)-2, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER,
          "handle -2: err=%lu", GetLastError());
    SetLastError(0);
    CHECK(WaitForInputIdle(GetCurrentProcess(), 0) == WAIT_FAILED && GetLastError() == 1471,
          "own pseudo handle: err=%lu", GetLastError());
    HANDLE hSelf = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hSelf != NULL, "OpenProcess self");
    if (hSelf) {
        SetLastError(0);
        CHECK(WaitForInputIdle(hSelf, 0) == WAIT_FAILED && GetLastError() == 1471,
              "own real handle: err=%lu", GetLastError());
        CloseHandle(hSelf);
    }
    CloseHandle(ev);

    /* Console child (self, subsys=3) -> WAIT_FAILED / 1471 immediately */
    WCHAR self[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0, "GetModuleFileNameW");
    PROCESS_INFORMATION pi;
    CHECK(spawn_exe(self, L"child-idle-exit", &pi), "spawn console child");
    if (pi.hProcess) {
        SetLastError(0);
        DWORD r = WaitForInputIdle(pi.hProcess, 1000);
        CHECK(r == WAIT_FAILED && GetLastError() == 1471,
              "console child: r=0x%lx err=%lu", r, GetLastError());
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Prepare GUI-subsystem copy in %TEMP% */
    WCHAR tmpdir[MAX_PATH], gui_exe[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(gui_exe, MAX_PATH, L"%ls\\tt_idle_gui_%lu.exe", tmpdir, GetCurrentProcessId());
    CHECK(copy_self_exe(gui_exe, 2 /* IMAGE_SUBSYSTEM_WINDOWS_GUI */), "copy_self_exe GUI");

    /* 2. Sleeping GUI child with window but no message loop -> WAIT_TIMEOUT, then GetMessage -> 0, then busy -> WAIT_TIMEOUT */
    WCHAR tag[32];
    _snwprintf(tag, 32, L"%lu", GetCurrentProcessId());
    WCHAR n_ready[64], n_go[64], n_busy[64], n_resume[64], args[128];
    _snwprintf(n_ready, 64, L"tt_idle_ready_%ls", tag);
    _snwprintf(n_go, 64, L"tt_idle_go_%ls", tag);
    _snwprintf(n_busy, 64, L"tt_idle_busy_%ls", tag);
    _snwprintf(n_resume, 64, L"tt_idle_resume_%ls", tag);
    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, n_ready);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, n_go);
    HANDLE ev_busy = CreateEventW(NULL, TRUE, FALSE, n_busy);
    HANDLE ev_resume = CreateEventW(NULL, TRUE, FALSE, n_resume);
    _snwprintf(args, 128, L"child-idle-getmsg %ls", tag);

    CHECK(spawn_exe(gui_exe, args, &pi), "spawn GUI child A");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(ev_ready, 3000) == WAIT_OBJECT_0, "child A ready");
        /* SYNCHRONIZE-only handle must fail with ERROR_INVALID_HANDLE (6) */
        HANDLE hSync = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
        if (hSync) {
            SetLastError(0);
            DWORD rs = WaitForInputIdle(hSync, 50);
            CHECK(rs == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE,
                  "SYNCHRONIZE-only handle: r=0x%lx err=%lu", rs, GetLastError());
            CloseHandle(hSync);
        }
        /* Child has a window but has NOT entered GetMessage yet -> WAIT_TIMEOUT */
        CHECK(WaitForInputIdle(pi.hProcess, 0) == WAIT_TIMEOUT, "GUI busy ms=0 must WAIT_TIMEOUT");
        ULONGLONG t0 = GetTickCount64();
        DWORD r1 = WaitForInputIdle(pi.hProcess, 120);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(r1 == WAIT_TIMEOUT && dt >= 80, "GUI busy ms=120: r=0x%lx dt=%llu", r1, (unsigned long long)dt);

        /* Let child enter GetMessage -> WaitForInputIdle must succeed with 0 */
        SetEvent(ev_go);
        DWORD r2 = WaitForInputIdle(pi.hProcess, 2000);
        CHECK(r2 == 0, "GUI in GetMessage: r=0x%lx err=%lu", r2, GetLastError());
        /* Second call while still idle -> 0 at once */
        CHECK(WaitForInputIdle(pi.hProcess, 0) == 0, "GUI still idle second call ms=0");
        /* PROCESS_QUERY_LIMITED_INFORMATION is sufficient */
        HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(hLim != NULL, "OpenProcess LIMITED");
        if (hLim) {
            CHECK(WaitForInputIdle(hLim, 0) == 0, "LIMITED handle idle");
            CloseHandle(hLim);
        }
        /* Wake child via cross-process PostMessage to its window and make it busy again -> WAIT_TIMEOUT */
        WCHAR wtitle[64];
        _snwprintf(wtitle, 64, L"tt_idle_w_%ls", tag);
        HWND cw = FindWindowW(L"STATIC", wtitle);
        CHECK(cw != NULL, "FindWindowW child A");
        if (cw) PostMessageW(cw, WM_USER + 1, 0, 0);
        CHECK(WaitForSingleObject(ev_busy, 2000) == WAIT_OBJECT_0, "child A busy");
        DWORD r3 = WaitForInputIdle(pi.hProcess, 80);
        CHECK(r3 == WAIT_TIMEOUT, "GUI busy after first idle: r=0x%lx", r3);

        /* Let child exit -> ended before WaitForInputIdle must return WAIT_FAILED */
        SetEvent(ev_resume);
        CHECK(WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0, "child A exit");
        CHECK(WaitForInputIdle(pi.hProcess, 0) == WAIT_FAILED, "ended GUI child must WAIT_FAILED");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready); CloseHandle(ev_go); CloseHandle(ev_busy); CloseHandle(ev_resume);

    /* 3. Variants: single PeekMessage(PM_NOREMOVE) -> TIMEOUT; PeekMessage(PM_REMOVE) loop -> 0; MsgWait -> 0; WaitMessage -> 0 */
    WCHAR n_r1[64], n_g1[64], n_g2[64], n_g3[64], n_g4[64];
    _snwprintf(n_r1, 64, L"tt_idv_r1_%ls", tag);
    _snwprintf(n_g1, 64, L"tt_idv_g1_%ls", tag);
    _snwprintf(n_g2, 64, L"tt_idv_g2_%ls", tag);
    _snwprintf(n_g3, 64, L"tt_idv_g3_%ls", tag);
    _snwprintf(n_g4, 64, L"tt_idv_g4_%ls", tag);
    HANDLE ev_r1 = CreateEventW(NULL, TRUE, FALSE, n_r1);
    HANDLE ev_g1 = CreateEventW(NULL, TRUE, FALSE, n_g1);
    HANDLE ev_g2 = CreateEventW(NULL, TRUE, FALSE, n_g2);
    HANDLE ev_g3 = CreateEventW(NULL, TRUE, FALSE, n_g3);
    HANDLE ev_g4 = CreateEventW(NULL, TRUE, FALSE, n_g4);
    _snwprintf(args, 128, L"child-idle-variants %ls", tag);
    CHECK(spawn_exe(gui_exe, args, &pi), "spawn GUI child B");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(ev_r1, 3000) == WAIT_OBJECT_0, "child B r1");
        CHECK(WaitForInputIdle(pi.hProcess, 80) == WAIT_TIMEOUT, "single PeekMessage(PM_NOREMOVE) must WAIT_TIMEOUT");
        SetEvent(ev_g1);
        CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "PeekMessage(PM_REMOVE) loop must return 0");
        SetEvent(ev_g2);
        CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "MsgWaitForMultipleObjects must return 0");
        SetEvent(ev_g3);
        SetEvent(ev_g4);
        CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "WaitMessage must return 0");
        WCHAR wtitle[64];
        _snwprintf(wtitle, 64, L"tt_idv_w_%ls", tag);
        HWND cw = FindWindowW(L"STATIC", wtitle);
        if (cw) PostMessageW(cw, WM_USER + 2, 0, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_r1); CloseHandle(ev_g1); CloseHandle(ev_g2); CloseHandle(ev_g3); CloseHandle(ev_g4);

    /* 4. GUI child exits WHILE waited for -> WaitForInputIdle returns 0 (Win11 sweep343) */
    CHECK(spawn_exe(gui_exe, L"child-idle-exit", &pi), "spawn GUI child C");
    if (pi.hProcess) {
        ULONGLONG t0 = GetTickCount64();
        DWORD r = WaitForInputIdle(pi.hProcess, 2000);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(r == 0 && dt >= 60, "child exits while waited for: r=0x%lx dt=%llu", r, (unsigned long long)dt);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 5. Review #592 F2 regression: PeekMessage(PM_REMOVE) -> >150ms busy gap (no msg) -> resume PeekMessage wakes blocked WaitForInputIdle */
    {
        WCHAR n_g1[64], n_gap[64], n_g2[64];
        _snwprintf(n_g1, 64, L"tt_ipg_g1_%ls", tag);
        _snwprintf(n_gap, 64, L"tt_ipg_gap_%ls", tag);
        _snwprintf(n_g2, 64, L"tt_ipg_g2_%ls", tag);
        HANDLE ev_g1 = CreateEventW(NULL, TRUE, FALSE, n_g1);
        HANDLE ev_gap = CreateEventW(NULL, TRUE, FALSE, n_gap);
        HANDLE ev_g2 = CreateEventW(NULL, TRUE, FALSE, n_g2);
        _snwprintf(args, 128, L"child-idle-peek-gap %ls", tag);
        CHECK(spawn_exe(gui_exe, args, &pi), "spawn GUI child D (peek-gap)");
        if (pi.hProcess) {
            CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "peek-gap initial idle");
            SetEvent(ev_g1);
            CHECK(WaitForSingleObject(ev_gap, 3000) == WAIT_OBJECT_0, "peek-gap entered");
            CHECK(WaitForInputIdle(pi.hProcess, 0) == WAIT_TIMEOUT, "peek-gap ms=0 must WAIT_TIMEOUT");
            CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "peek-gap resume PeekMessage must wake WaitForInputIdle");
            SetEvent(ev_g2);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(ev_g1); CloseHandle(ev_gap); CloseHandle(ev_g2);
    }

    /* 6. Review #592 F3 regression: TerminateThread while blocked in GetMessageW must not leak s->waiters */
    {
        WCHAR n_kill[64], n_killed[64], n_done[64];
        _snwprintf(n_kill, 64, L"tt_itt_kill_%ls", tag);
        _snwprintf(n_killed, 64, L"tt_itt_killed_%ls", tag);
        _snwprintf(n_done, 64, L"tt_itt_done_%ls", tag);
        HANDLE ev_kill = CreateEventW(NULL, TRUE, FALSE, n_kill);
        HANDLE ev_killed = CreateEventW(NULL, TRUE, FALSE, n_killed);
        HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, n_done);
        _snwprintf(args, 128, L"child-idle-termthr %ls", tag);
        CHECK(spawn_exe(gui_exe, args, &pi), "spawn GUI child E (termthr)");
        if (pi.hProcess) {
            CHECK(WaitForInputIdle(pi.hProcess, 1500) == 0, "termthr worker idle in GetMessage");
            /* WFII-SUBSYS-1: swapping live GUI child's .exe on disk with a CUI .exe must NOT flip it to ERROR_NOT_GUI_PROCESS */
            WCHAR gui_run[MAX_PATH];
            _snwprintf(gui_run, MAX_PATH, L"%ls\\tt_idle_gui_%lu.run.exe", tmpdir, GetCurrentProcessId());
            BOOL sw = MoveFileExW(gui_exe, gui_run, MOVEFILE_REPLACE_EXISTING) && CopyFileW(self, gui_exe, FALSE);
            CHECK(sw, "swap GUI child exe on disk with CUI exe err=%lu", GetLastError());
            if (sw) {
                SetLastError(0);
                DWORD rsw = WaitForInputIdle(pi.hProcess, 0);
                CHECK(rsw == 0, "GUI child after on-disk CUI swap: r=0x%lx err=%lu", rsw, GetLastError());
            }
            SetEvent(ev_kill);
            CHECK(WaitForSingleObject(ev_killed, 3000) == WAIT_OBJECT_0, "termthr worker killed");
            CHECK(WaitForInputIdle(pi.hProcess, 80) == WAIT_TIMEOUT, "after TerminateThread child must NOT stay idle");
            SetEvent(ev_done);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            DeleteFileW(gui_run);
        }
        CloseHandle(ev_kill); CloseHandle(ev_killed); CloseHandle(ev_done);
    }

    DeleteFileW(gui_exe);
}

/* ============================================================================
 * WI-1: Layered child manifest gate, hidden-window update region, WS_EX_TRANSPARENT
 * ============================================================================ */
static int g_wi_paints, g_wi_erases;
static LRESULT CALLBACK wi_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        g_wi_paints++;
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_ERASEBKGND) { g_wi_erases++; return 1; }
    return DefWindowProcW(h, m, w, l);
}

struct other_thr_ctx {
    HANDLE ready, stop;
    HWND popup;
    int x, y;
};
static DWORD WINAPI other_transparent_thread(void *arg)
{
    struct other_thr_ctx *c = (struct other_thr_ctx *)arg;
    c->popup = CreateWindowExW(WS_EX_TRANSPARENT | WS_EX_TOPMOST, L"tt_wi_cls", L"oth_tr",
                               WS_POPUP | WS_VISIBLE, c->x, c->y, 120, 120, NULL, NULL, NULL, NULL);
    SetEvent(c->ready);
    while (MsgWaitForMultipleObjects(1, &c->stop, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    if (c->popup) DestroyWindow(c->popup);
    return 0;
}

static int child_wi_manifest(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_wi_man";
    RegisterClassW(&wc);
    HWND p = CreateWindowExW(0, wc.lpszClassName, L"p", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND c = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"c", WS_CHILD | WS_VISIBLE, 5, 5, 40, 40, p, NULL, wc.hInstance, NULL);
    int ok = (p != NULL && c != NULL && (GetWindowLongW(c, GWL_EXSTYLE) & WS_EX_LAYERED) != 0);
    if (c) DestroyWindow(c);
    if (p) DestroyWindow(p);
    return ok ? 0 : 1;
}

static void test_wi(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wi_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_wi_cls";
    RegisterClassW(&wc);

    /* 1. Layered child WITHOUT a Windows 8+ manifest must fail (NULL, LastError preserved per sweep147/235) */
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"par", WS_POPUP | WS_VISIBLE, 20, 20, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "parent created");
    SetLastError(0x1234);
    HWND lc = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"lc", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, par, NULL, wc.hInstance, NULL);
    CHECK(lc == NULL && GetLastError() == 0x1234,
          "WS_CHILD|WS_EX_LAYERED without Win8 manifest: hwnd=%p err=0x%lx", lc, GetLastError());
    if (lc) DestroyWindow(lc);

    /* SetWindowLong adding WS_EX_LAYERED to a child without Win8+ manifest must fail & not set WS_EX_LAYERED */
    HWND plain_child = CreateWindowExW(0, wc.lpszClassName, L"pc", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, par, NULL, wc.hInstance, NULL);
    CHECK(plain_child != NULL, "plain child created");
    SetLastError(0);
    LONG_PTR swl_r = SetWindowLongPtrW(plain_child, GWL_EXSTYLE, GetWindowLongPtrW(plain_child, GWL_EXSTYLE) | WS_EX_LAYERED);
    CHECK(swl_r == 0 && GetLastError() == ERROR_INVALID_PARAMETER &&
          (GetWindowLongPtrW(plain_child, GWL_EXSTYLE) & WS_EX_LAYERED) == 0,
          "SetWindowLong WS_EX_LAYERED on child without Win8 manifest: r=%ld err=%lu ex=0x%lx",
          (long)swl_r, GetLastError(), (unsigned long)GetWindowLongPtrW(plain_child, GWL_EXSTYLE));
    DestroyWindow(plain_child);

    /* With a Windows 8 compatibility manifest (external .manifest), layered child MUST succeed */
    WCHAR tmpdir[MAX_PATH], man_exe[MAX_PATH], man_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(man_exe, MAX_PATH, L"%ls\\tt_wi_win8_%lu.exe", tmpdir, GetCurrentProcessId());
    _snwprintf(man_file, MAX_PATH, L"%ls.manifest", man_exe);
    if (copy_self_exe(man_exe, 0)) {
        static const char win8_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>"
            "<supportedOS Id=\"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}\"/>"
            "</application></compatibility></assembly>";
        HANDLE mf = CreateFileW(man_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (mf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(mf, win8_xml, (DWORD)(sizeof(win8_xml) - 1), &wr, NULL);
            CloseHandle(mf);
            PROCESS_INFORMATION pi;
            if (spawn_exe(man_exe, L"child-wi-manifest", &pi)) {
                DWORD code = 99;
                WaitForSingleObject(pi.hProcess, 3000);
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(code == 0, "layered child WITH Win8 manifest: exit=%lu", code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            DeleteFileW(man_file);
        }
        DeleteFileW(man_exe);
    }

    /* 2. Hidden windows get NO update region (sweep147 paint) */
    HWND never_shown = CreateWindowExW(0, wc.lpszClassName, L"ns", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(never_shown != NULL, "never_shown");
    CHECK(!GetUpdateRect(never_shown, NULL, FALSE), "never_shown before InvalidateRect");
    CHECK(InvalidateRect(never_shown, NULL, TRUE), "InvalidateRect never_shown returns TRUE");
    CHECK(!GetUpdateRect(never_shown, NULL, FALSE), "never_shown must have NO update rect");
    MSG pm;
    CHECK(!PeekMessageW(&pm, never_shown, WM_PAINT, WM_PAINT, PM_NOREMOVE), "never_shown no WM_PAINT");

    /* Shown then hidden */
    ShowWindow(never_shown, SW_SHOWNA);
    ShowWindow(never_shown, SW_HIDE);
    CHECK(!GetUpdateRect(never_shown, NULL, FALSE), "hidden before InvalidateRect");
    CHECK(InvalidateRect(never_shown, NULL, TRUE), "InvalidateRect hidden returns TRUE");
    CHECK(!GetUpdateRect(never_shown, NULL, FALSE), "shown-then-hidden must have NO update rect");
    CHECK(!PeekMessageW(&pm, never_shown, WM_PAINT, WM_PAINT, PM_NOREMOVE), "hidden no WM_PAINT");

    /* Visible child of hidden parent -> no update rect, UpdateWindow paints nothing */
    HWND hch = CreateWindowExW(0, wc.lpszClassName, L"hch", WS_CHILD | WS_VISIBLE, 5, 5, 40, 40, never_shown, NULL, wc.hInstance, NULL);
    CHECK(hch != NULL && !IsWindowVisible(hch), "child of hidden parent not visible");
    g_wi_paints = g_wi_erases = 0;
    CHECK(InvalidateRect(hch, NULL, TRUE), "InvalidateRect child of hidden parent");
    CHECK(!GetUpdateRect(hch, NULL, FALSE), "child of hidden parent must have NO update rect");
    UpdateWindow(hch);
    CHECK(g_wi_paints == 0 && g_wi_erases == 0, "UpdateWindow child of hidden parent: p=%d e=%d", g_wi_paints, g_wi_erases);

    /* Visible grandchild of hidden grandparent */
    HWND gch = CreateWindowExW(0, wc.lpszClassName, L"gch", WS_CHILD | WS_VISIBLE, 2, 2, 20, 20, hch, NULL, wc.hInstance, NULL);
    g_wi_paints = g_wi_erases = 0;
    CHECK(InvalidateRect(gch, NULL, TRUE) && !GetUpdateRect(gch, NULL, FALSE), "grandchild of hidden grandparent no update rect");
    UpdateWindow(gch);
    CHECK(g_wi_paints == 0 && g_wi_erases == 0, "UpdateWindow grandchild of hidden grandparent: p=%d e=%d", g_wi_paints, g_wi_erases);

    /* Visible child of minimized parent -> no update rect, UpdateWindow paints nothing */
    HWND min_par = CreateWindowExW(0, wc.lpszClassName, L"mp", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 150, 150, NULL, NULL, wc.hInstance, NULL);
    HWND mch = CreateWindowExW(0, wc.lpszClassName, L"mch", WS_CHILD | WS_VISIBLE, 5, 5, 40, 40, min_par, NULL, wc.hInstance, NULL);
    ShowWindow(min_par, SW_MINIMIZE);
    g_wi_paints = g_wi_erases = 0;
    CHECK(InvalidateRect(mch, NULL, TRUE) && !GetUpdateRect(mch, NULL, FALSE), "child of minimized parent no update rect");
    UpdateWindow(mch);
    CHECK(g_wi_paints == 0 && g_wi_erases == 0, "UpdateWindow child of minimized parent: p=%d e=%d", g_wi_paints, g_wi_erases);
    DestroyWindow(min_par);
    DestroyWindow(never_shown);

    /* 3. WS_EX_TRANSPARENT hit-testing (sweep147 hit & hit2):
     *    Same-thread popup with WS_EX_TRANSPARENT (no WS_EX_LAYERED) -> skipped, WindowFromPoint returns window below.
     *    Other-thread popup with WS_EX_TRANSPARENT (no WS_EX_LAYERED) -> NOT skipped, WindowFromPoint returns popup. */
    HWND below = CreateWindowExW(0, wc.lpszClassName, L"below", WS_POPUP | WS_VISIBLE, 200, 200, 150, 150, NULL, NULL, wc.hInstance, NULL);
    HWND same_tr = CreateWindowExW(WS_EX_TRANSPARENT, wc.lpszClassName, L"same_tr", WS_POPUP | WS_VISIBLE, 200, 200, 150, 150, NULL, NULL, wc.hInstance, NULL);
    SetWindowPos(same_tr, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    POINT pt = { 250, 250 };
    HWND hit_same = WindowFromPoint(pt);
    CHECK(hit_same == below, "same-thread WS_EX_TRANSPARENT popup must be skipped: got=%p want=%p (popup=%p)", hit_same, below, same_tr);
    DestroyWindow(same_tr);

    struct other_thr_ctx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 200, 200 };
    HANDLE th = CreateThread(NULL, 0, other_transparent_thread, &ctx, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(ctx.ready, 3000) == WAIT_OBJECT_0 && ctx.popup != NULL, "other thread transparent popup");
    if (ctx.popup) {
        HWND hit_oth = WindowFromPoint(pt);
        CHECK(hit_oth == ctx.popup, "other-thread WS_EX_TRANSPARENT popup must NOT be skipped: got=%p want=%p (below=%p)", hit_oth, ctx.popup, below);
    }
    SetEvent(ctx.stop);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    CloseHandle(ctx.ready);
    CloseHandle(ctx.stop);
    DestroyWindow(below);
    DestroyWindow(par);
}

/* ============================================================================
 * CBK-1: Callback exception parity (sweep143 cb2)
 * ============================================================================ */
#define CBK_CODE 0xE0001234u
static UINT g_cbk_boom_msg;
static volatile LONG g_cbk_ran;
static HHOOK g_cbk_hook;

static __attribute__((noinline)) void cbk_raise(void)
{
    InterlockedIncrement(&g_cbk_ran);
    RaiseException(CBK_CODE, 0, 0, NULL);
}

static LRESULT CALLBACK cbk_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_cbk_boom_msg) { cbk_raise(); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK cbk_hook_pass(int code, WPARAM w, LPARAM l)
{
    return CallNextHookEx(g_cbk_hook, code, w, l);
}

static LRESULT CALLBACK cbk_hook_boom(int code, WPARAM w, LPARAM l)
{
    if (code >= 0) cbk_raise();
    return CallNextHookEx(g_cbk_hook, code, w, l);
}

static void CALLBACK cbk_async_boom(HWND h, UINT m, ULONG_PTR data, LRESULT r)
{
    (void)h; (void)m; (void)data; (void)r;
    cbk_raise();
}

static void cbk_invoke_case(void *arg)
{
    const char *name = (const char *)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cbk_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_cbk_cls";
    RegisterClassW(&wc);

    if (!strcmp(name, "send_notify")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_APP + 1;
        SendNotifyMessageW(h, WM_APP + 1, 0, 0);
    } else if (!strcmp(name, "send_timeout")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_APP + 2;
        DWORD_PTR res = 0;
        SendMessageTimeoutW(h, WM_APP + 2, 0, 0, SMTO_NORMAL, 1000, &res);
    } else if (!strcmp(name, "send_cb")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = 0;
        SendMessageCallbackW(h, WM_APP + 3, 0, 0, cbk_async_boom, 0);
    } else if (!strcmp(name, "under_cwp")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_hook = SetWindowsHookExW(WH_CALLWNDPROC, cbk_hook_pass, NULL, GetCurrentThreadId());
        g_cbk_boom_msg = WM_APP + 4;
        SendMessageW(h, WM_APP + 4, 0, 0);
    } else if (!strcmp(name, "under_cwpret")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_hook = SetWindowsHookExW(WH_CALLWNDPROCRET, cbk_hook_pass, NULL, GetCurrentThreadId());
        g_cbk_boom_msg = WM_APP + 5;
        SendMessageW(h, WM_APP + 5, 0, 0);
    } else if (!strcmp(name, "cwp_hook")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_hook = SetWindowsHookExW(WH_CALLWNDPROC, cbk_hook_boom, NULL, GetCurrentThreadId());
        g_cbk_boom_msg = 0;
        SendMessageW(h, WM_APP + 6, 0, 0);
    } else if (!strcmp(name, "redraw_erase")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_ERASEBKGND;
        RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW);
    } else if (!strcmp(name, "redraw_ctlcolor")) {
        HWND p = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        HWND e = CreateWindowExW(0, L"EDIT", L"hi", WS_CHILD | WS_VISIBLE, 5, 5, 80, 24, p, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_CTLCOLOREDIT;
        RedrawWindow(e, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
    } else if (!strcmp(name, "swp_changing")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_WINDOWPOSCHANGING;
        SetWindowPos(h, NULL, 10, 10, 80, 80, SWP_NOZORDER | SWP_NOACTIVATE);
    } else if (!strcmp(name, "swp_size")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_SIZE;
        SetWindowPos(h, NULL, 10, 10, 90, 90, SWP_NOZORDER | SWP_NOACTIVATE);
    } else if (!strcmp(name, "show_win")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_SHOWWINDOW;
        ShowWindow(h, SW_SHOWNA);
    } else if (!strcmp(name, "swl_style")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_STYLECHANGED;
        SetWindowLongW(h, GWL_STYLE, GetWindowLongW(h, GWL_STYLE) | WS_BORDER);
    } else if (!strcmp(name, "destroy_cbt")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        g_cbk_hook = SetWindowsHookExW(WH_CBT, cbk_hook_boom, NULL, GetCurrentThreadId());
        g_cbk_boom_msg = 0;
        DestroyWindow(h);
    } else if (!strcmp(name, "tpm_initmenu")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
        HMENU hm = CreatePopupMenu();
        AppendMenuW(hm, MF_STRING, 1, L"item");
        g_cbk_boom_msg = WM_INITMENUPOPUP;
        TrackPopupMenu(hm, TPM_RETURNCMD, 0, 0, 0, h, NULL);
    } else if (!strcmp(name, "plain_send")) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        g_cbk_boom_msg = WM_APP + 9;
        SendMessageW(h, WM_APP + 9, 0, 0);
    }
}

static int child_cbk_run(const char *case_name)
{
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    struct seh_node n = { 0, 0 };
    int caught = seh_call(cbk_invoke_case, (void *)case_name, &n);
    if (caught) return 42;
    return g_cbk_ran ? 43 : 44;
}

static void cbk_call_getwindowtext_w(void *arg)
{
    HWND h = (HWND)arg;
    WCHAR buf[32] = L"XXXX";
    SetLastError(0);
    int r = GetWindowTextW(h, buf, 32);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetWindowTextW swallow: r=%d err=%lu", r, GetLastError());
}

static void cbk_call_getwindowtext_a(void *arg)
{
    HWND h = (HWND)arg;
    char buf[32] = "XXXX";
    SetLastError(0);
    int r = GetWindowTextA(h, buf, 32);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetWindowTextA swallow: r=%d err=%lu", r, GetLastError());
}

static void test_cbk(void)
{
    /* 1. GetWindowTextW / GetWindowTextA swallows exception -> 0 / ERROR_INVALID_WINDOW_HANDLE (1400) */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cbk_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_cbk_gt";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"ok", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    g_cbk_boom_msg = WM_GETTEXT;
    struct seh_node n1 = { 0, 0 }, n2 = { 0, 0 };
    int c1 = seh_call(cbk_call_getwindowtext_w, h, &n1);
    CHECK(c1 == 0 && n1.asked == 0, "GetWindowTextW must swallow exception: caught=%d asked=%ld", c1, n1.asked);
    int c2 = seh_call(cbk_call_getwindowtext_a, h, &n2);
    CHECK(c2 == 0 && n2.asked == 0, "GetWindowTextA must swallow exception: caught=%d asked=%ld", c2, n2.asked);
    g_cbk_boom_msg = 0;
    DestroyWindow(h);

    /* 2. Negative control: plain SendMessageW WITHOUT hooks still reaches caller SEH (SE-1 intact!) */
    struct seh_node n3 = { 0, 0 };
    int c3 = seh_call(cbk_invoke_case, (void *)"plain_send", &n3);
    CHECK(c3 == 1 && n3.code == CBK_CODE, "plain SendMessageW must still reach SEH: caught=%d code=0x%lx", c3, n3.code);

    /* 3. KernelCallback cases: child must exit with STATUS_FATAL_USER_CALLBACK_EXCEPTION (0xC000041D) */
    static const char *const cases[] = {
        "send_notify", "send_timeout", "send_cb",
        "under_cwp", "under_cwpret", "cwp_hook",
        "redraw_erase", "redraw_ctlcolor",
        "swp_changing", "swp_size", "show_win", "swl_style",
        "destroy_cbt", "tpm_initmenu"
    };
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WCHAR args[128];
        _snwprintf(args, 128, L"child-cbk %hs", cases[i]);
        PROCESS_INFORMATION pi;
        if (!spawn_exe(self, args, &pi)) {
            CHECK(0, "spawn cbk %s failed", cases[i]);
            continue;
        }
        DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
        CHECK(wr == WAIT_OBJECT_0 && code == 0xC000041Du,
              "cbk %s: wr=%lu exit=0x%08lx (want 0xC000041D)", cases[i], wr, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ============================================================================
 * AN-1: DBCS whole-character ANSI truncation (CP932 / CP936)
 * ============================================================================ */
static BOOL valid_dbcs_str(UINT cp, const char *s, size_t max_len)
{
    size_t i = 0;
    while (i < max_len && s[i]) {
        if (IsDBCSLeadByteEx(cp, (BYTE)s[i])) {
            if (i + 1 >= max_len || s[i + 1] == 0) return FALSE; /* orphaned lead byte! */
            i += 2;
        } else {
            i += 1;
        }
    }
    return i < max_len && s[i] == 0;
}

typedef HANDLE (WINAPI *create_mru_w_t)(const void *);
typedef int (WINAPI *add_mru_w_t)(HANDLE, LPCWSTR);
typedef int (WINAPI *enum_mru_a_t)(HANDLE, int, LPSTR, UINT);
typedef int (WINAPI *free_mru_t)(HANDLE);
struct mru_info_w { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR lpszSubKey; void *lpfnCompare; };

typedef BOOL (WINAPI *open_printer_w_t)(LPWSTR, HANDLE *, void *);
typedef BOOL (WINAPI *close_printer_t)(HANDLE);
typedef LONG (WINAPI *doc_props_w_t)(HWND, HANDLE, LPWSTR, DEVMODEW *, DEVMODEW *, DWORD);
typedef LONG (WINAPI *doc_props_a_t)(HWND, HANDLE, LPSTR, DEVMODEA *, DEVMODEA *, DWORD);
typedef BOOL (WINAPI *set_printer_w_t)(HANDLE, DWORD, LPBYTE, DWORD);
typedef BOOL (WINAPI *get_printer_a_t)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD);
typedef DWORD (WINAPI *dev_caps_a_t)(LPCSTR, LPCSTR, WORD, LPSTR, const DEVMODEA *);

static void test_an(UINT want_cp)
{
    UINT acp = GetACP();
    CHECK(acp == want_cp, "expected ACP=%u got=%u", want_cp, acp);
    /* Sample: "a" + 3 CJK chars (each 2 bytes in CP932 & CP936): total 7 bytes (1 + 2 + 2 + 2) */
    const WCHAR sample[] = { 'a', 0x4E2D, 0x6587, 0x5B57, 0 };
    char full[32] = { 0 };
    int full_len = WideCharToMultiByte(acp, 0, sample, -1, full, sizeof full, NULL, NULL) - 1;
    CHECK(full_len == 7 && valid_dbcs_str(acp, full, sizeof full), "sample full_len=%d", full_len);

    /* Expected truncated lengths for caps 1..8:
     * cap=1 -> 0, cap=2 -> 1 ("a"), cap=3 -> 1 ("a", NOT orphan lead!),
     * cap=4 -> 3, cap=5 -> 3 (NOT orphan lead!), cap=6 -> 5, cap=7 -> 5, cap=8 -> 7 */
    static const int want_len[9] = { 0, 0, 1, 1, 3, 3, 5, 5, 7 };

    /* 1. menu.cpp: GetMenuStringA & GetMenuItemInfoA */
    HMENU hm = CreatePopupMenu();
    CHECK(hm != NULL && AppendMenuW(hm, MF_STRING, 10, sample), "AppendMenuW");
    for (int cap = 1; cap <= 8; cap++) {
        char buf[16];
        memset(buf, 0xCC, sizeof buf);
        int r = GetMenuStringA(hm, 10, buf, cap, MF_BYCOMMAND);
        CHECK(r == want_len[cap] && valid_dbcs_str(acp, buf, (size_t)cap) &&
              memcmp(buf, full, (size_t)want_len[cap]) == 0 && buf[want_len[cap]] == 0,
              "GetMenuStringA cap=%d: r=%d want=%d b0=%02x b1=%02x", cap, r, want_len[cap], (BYTE)buf[0], (BYTE)buf[1]);

        memset(buf, 0xCC, sizeof buf);
        MENUITEMINFOA mii;
        memset(&mii, 0, sizeof mii);
        mii.cbSize = sizeof mii;
        mii.fMask = MIIM_STRING;
        mii.dwTypeData = buf;
        mii.cch = (UINT)cap;
        BOOL ok = GetMenuItemInfoA(hm, 10, FALSE, &mii);
        CHECK(ok && (int)mii.cch == want_len[cap] && valid_dbcs_str(acp, buf, (size_t)cap) &&
              memcmp(buf, full, (size_t)want_len[cap]) == 0 && buf[want_len[cap]] == 0,
              "GetMenuItemInfoA cap=%d: ok=%d cch=%u want=%d", cap, ok, mii.cch, want_len[cap]);
    }
    DestroyMenu(hm);

    /* 2. comctl32.cpp: ComboBoxEx CBEM_GETITEMA + EnumMRUListA */
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_USEREX_CLASSES };
    InitCommonControlsEx(&icc);
    HWND par = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND cbe = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWN, 0, 0, 180, 120, par, NULL, NULL, NULL);
    CHECK(cbe != NULL, "ComboBoxEx created");
    if (cbe) {
        COMBOBOXEXITEMW ins;
        memset(&ins, 0, sizeof ins);
        ins.mask = CBEIF_TEXT;
        ins.iItem = 0;
        ins.pszText = (LPWSTR)sample;
        CHECK(SendMessageW(cbe, CBEM_INSERTITEMW, 0, (LPARAM)&ins) == 0, "CBEM_INSERTITEMW");
        for (int cap = 1; cap <= 8; cap++) {
            char buf[16];
            memset(buf, 0xCC, sizeof buf);
            COMBOBOXEXITEMA gi;
            memset(&gi, 0, sizeof gi);
            gi.mask = CBEIF_TEXT;
            gi.iItem = 0;
            gi.pszText = buf;
            gi.cchTextMax = cap;
            CHECK(SendMessageA(cbe, CBEM_GETITEMA, 0, (LPARAM)&gi) != 0, "CBEM_GETITEMA cap=%d", cap);
            CHECK(valid_dbcs_str(acp, buf, (size_t)cap) && (int)strlen(buf) == want_len[cap] &&
                  memcmp(buf, full, (size_t)want_len[cap]) == 0,
                  "CBEM_GETITEMA cap=%d: len=%zu want=%d", cap, strlen(buf), want_len[cap]);
        }
        DestroyWindow(cbe);
    }
    DestroyWindow(par);

    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    create_mru_w_t pCreateMruW = cc ? (create_mru_w_t)(void *)GetProcAddress(cc, (LPCSTR)400) : NULL;
    add_mru_w_t pAddMruW = cc ? (add_mru_w_t)(void *)GetProcAddress(cc, (LPCSTR)401) : NULL;
    enum_mru_a_t pEnumMruA = cc ? (enum_mru_a_t)(void *)GetProcAddress(cc, (LPCSTR)154) : NULL;
    free_mru_t pFreeMru = cc ? (free_mru_t)(void *)GetProcAddress(cc, (LPCSTR)152) : NULL;
    if (pCreateMruW && pAddMruW && pEnumMruA && pFreeMru) {
        HKEY hk = NULL;
        WCHAR subkey[64];
        _snwprintf(subkey, 64, L"Software\\TitaniaTestMRU_%lu", GetCurrentProcessId());
        if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            struct mru_info_w mi = { sizeof mi, 4, 0, HKEY_CURRENT_USER, subkey, NULL };
            HANDLE hmru = pCreateMruW(&mi);
            CHECK(hmru != NULL, "CreateMRUListW");
            if (hmru) {
                pAddMruW(hmru, sample);
                for (int cap = 1; cap <= 8; cap++) {
                    char buf[16];
                    memset(buf, 0xCC, sizeof buf);
                    int ret = pEnumMruA(hmru, 0, buf, (UINT)cap);
                    CHECK(ret == full_len && valid_dbcs_str(acp, buf, (size_t)cap) &&
                          (int)strlen(buf) == want_len[cap] && memcmp(buf, full, (size_t)want_len[cap]) == 0,
                          "EnumMRUListA cap=%d: ret=%d len=%zu want=%d", cap, ret, strlen(buf), want_len[cap]);
                }
                pFreeMru(hmru);
            }
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
        }
    }

    /* 3. winspool.cpp: DocumentPropertiesA returns valid DBCS-safe DEVMODEA */
    HMODULE ws = LoadLibraryW(L"winspool.drv");
    open_printer_w_t pOpenPrinterW = ws ? (open_printer_w_t)(void *)GetProcAddress(ws, "OpenPrinterW") : NULL;
    close_printer_t pClosePrinter = ws ? (close_printer_t)(void *)GetProcAddress(ws, "ClosePrinter") : NULL;
    doc_props_a_t pDocPropsA = ws ? (doc_props_a_t)(void *)GetProcAddress(ws, "DocumentPropertiesA") : NULL;
    if (pOpenPrinterW && pClosePrinter && pDocPropsA) {
        HANDLE hp = NULL;
        WCHAR pname[] = L"Microsoft Print to PDF";
        if (pOpenPrinterW(pname, &hp, NULL) && hp) {
            DEVMODEA dm_a;
            memset(&dm_a, 0xCC, sizeof dm_a);
            LONG dr = pDocPropsA(NULL, hp, "Microsoft Print to PDF", &dm_a, NULL, DM_OUT_BUFFER);
            CHECK(dr == IDOK && valid_dbcs_str(acp, (const char *)dm_a.dmDeviceName, 32) &&
                  valid_dbcs_str(acp, (const char *)dm_a.dmFormName, 32),
                  "DocumentPropertiesA DEVMODEA valid DBCS: dr=%ld", dr);
            pClosePrinter(hp);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "child-idle-getmsg") && argc >= 3) {
            WCHAR wtag[32]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wtag, 32);
            return child_idle_getmsg(wtag);
        }
        if (!strcmp(argv[1], "child-idle-variants") && argc >= 3) {
            WCHAR wtag[32]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wtag, 32);
            return child_idle_variants(wtag);
        }
        if (!strcmp(argv[1], "child-idle-exit")) return child_idle_exit();
        if (!strcmp(argv[1], "child-idle-peek-gap") && argc >= 3) {
            WCHAR wtag[32]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wtag, 32);
            return child_idle_peek_gap(wtag);
        }
        if (!strcmp(argv[1], "child-idle-termthr") && argc >= 3) {
            WCHAR wtag[32]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wtag, 32);
            return child_idle_termthr(wtag);
        }
        if (!strcmp(argv[1], "child-wi-manifest")) return child_wi_manifest();
        if (!strcmp(argv[1], "child-cbk") && argc >= 3) return child_cbk_run(argv[2]);
    }

    const char *mode = argc >= 2 ? argv[1] : "all";
    if (!strcmp(mode, "idle") || !strcmp(mode, "all")) test_idle();
    if (!strcmp(mode, "wi") || !strcmp(mode, "all")) test_wi();
    if (!strcmp(mode, "cbk") || !strcmp(mode, "all")) test_cbk();
    if (!strcmp(mode, "an932")) test_an(932);
    if (!strcmp(mode, "an936")) test_an(936);

    if (g_fails) {
        printf("TEST_USER32_IDLE_CBK_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_USER32_IDLE_CBK_1440 OK\n");
    return 0;
}
