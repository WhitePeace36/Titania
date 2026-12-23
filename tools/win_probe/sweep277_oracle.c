/*
 * sweep277_oracle.c - suite "q1440dr": debug registers (rows WWA-1, 3, 4, 5, 6 of the bug list).
 *   own      the own thread: what was set, what GetThreadContext and the context of an exception show, a hit
 *   never    a suspended thread that never ran, the same after it has run, set again while it is stopped
 *   handler  registers set by an exception handler, NtContinue, RtlRestoreContext, SetThreadContext with other flags
 *   hit      Dr6 and the context after a hit or a single step
 *   event    a debugger sets them at a debug event of the program it started (this program again)
 *   wow      x64 only: a 64-bit program and the thread of a 32-bit one
 * A, B, C, D: four variables of this program, F: a function of it, K: an address of the kernel's half. No addresses.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }

#ifdef _MSC_VER
#define ALIGNED(n) __declspec(align(n))
#else
#define ALIGNED(n) __attribute__((aligned(n)))
#endif
#ifdef _WIN64
#define PCREG Rip
#define ARCH 0x00100000u
#define OTHER 0x00010000u
#else
#define PCREG Eip
#define ARCH 0x00010000u
#define OTHER 0x00100000u
#endif
#define DRF (ARCH | 0x10u)
#define KADDR ((ULONG_PTR)-0x1000)

static ALIGNED(8) volatile LONG va[2], vb[2], vc[2], vd[2];
static __declspec(noinline) int WINAPI hw_fn(int x) { static volatile int n; n += x; return n; }
typedef int (WINAPI *fn_t)(int);
static fn_t volatile p_fn = hw_fn;

static ULONG_PTR ad(int c)
{
    return c == 1 ? (ULONG_PTR)va : c == 2 ? (ULONG_PTR)vb : c == 3 ? (ULONG_PTR)vc : c == 4 ? (ULONG_PTR)vd : c == 5 ? KADDR
         : c == 6 ? (ULONG_PTR)va + 1 : c == 7 ? 0x12345000u : c == 8 ? (ULONG_PTR)hw_fn : 0;
}
static const char *dn(ULONG_PTR v)
{
    static const char *const n[] = { "0", "A", "B", "C", "D", "K", "A+1", "12345000", "F" };
    int i;
    for (i = 0; i < 9; i++) if (v == ad(i)) return n[i];
    return "other";
}
static const struct { const char *n; BYTE a[4]; DWORD dr6, dr7; } val[] = {
    { "nothing_0", { 1, 2, 3, 4 }, 0, 0 }, { "nothing_0.Dr6_FFFFFFFF", { 1, 2, 0, 0 }, 0xFFFFFFFF, 0 },
    { "nothing_2.Dr6_F00F", { 7, 0, 0, 0 }, 0xF00F, 2 }, { "nothing_FC00.Dr0_K.Dr6_FFFFFFFF", { 5, 7, 0, 0 }, 0xFFFFFFFF, 0xFC00 },
    { "nothing_300", { 1, 2, 0, 0 }, 0, 0x300 }, { "armed_1", { 1, 0, 0, 0 }, 0, 1 }, { "armed_5", { 1, 2, 0, 0 }, 0, 5 },
    { "armed_155", { 1, 2, 3, 4 }, 0, 0x155 }, { "armed_write_D0001", { 1, 2, 0, 0 }, 0, 0xD0001 },
    { "armed_write_D0001.Dr6_FFFFFFFF", { 1, 2, 0, 0 }, 0xFFFFFFFF, 0xD0001 }, { "armed_FC01.Dr2_K.Dr6_FFFFFFFF", { 7, 0, 5, 0 }, 0xFFFFFFFF, 0xFC01 },
    { "armed_write_DDDD0055", { 1, 2, 3, 4 }, 0, 0xDDDD0055 }, { "armed_local_and_global_D0003", { 1, 0, 0, 0 }, 0, 0xD0003 },
    { "armed_io_E0001", { 1, 0, 0, 0 }, 0, 0xE0001 }, { "armed_write_misaligned_D0001", { 6, 0, 0, 0 }, 0, 0xD0001 },
    { "armed_write_K_D0001", { 5, 2, 0, 0 }, 0, 0xD0001 }, { "armed_execute_F_write_A_D00005", { 8, 1, 0, 0 }, 0, 0xD00005 },
};
#define NVAL ((int)(sizeof val / sizeof *val))

static void show(const char *what, const CONTEXT *c)
{
    SAY(" | %s: flags=%lX", what, c->ContextFlags);
    if ((c->ContextFlags & 0x10) == 0) {
        SAY(" no_debug_registers%s", c->Dr0 || c->Dr1 || c->Dr2 || c->Dr3 || c->Dr6 || c->Dr7 ? "" : " (fields 0)");
        return;
    }
    SAY(" %s,%s,%s,%s Dr6=%llX Dr7=%llX", dn((ULONG_PTR)c->Dr0), dn((ULONG_PTR)c->Dr1), dn((ULONG_PTR)c->Dr2), dn((ULONG_PTR)c->Dr3),
        (unsigned long long)c->Dr6, (unsigned long long)c->Dr7);
#ifdef _WIN64
    SAY(" DebugControl=%llX", (unsigned long long)c->DebugControl);
#endif
}
static void get(const char *what, HANDLE t)
{
    CONTEXT c;
    memset(&c, 0xCC, sizeof c);
    c.ContextFlags = DRF;
    SetLastError(0);
    if (GetThreadContext(t, &c)) show(what, &c); else SAY(" | %s: error %lu", what, GetLastError());
}
static void fill(CONTEXT *c, int v)
{
    c->Dr0 = ad(val[v].a[0]); c->Dr1 = ad(val[v].a[1]); c->Dr2 = ad(val[v].a[2]); c->Dr3 = ad(val[v].a[3]);
    c->Dr6 = val[v].dr6; c->Dr7 = val[v].dr7;
}
static void set(const char *what, HANDLE t, int v)
{
    CONTEXT c;
    BOOL ok;
    memset(&c, 0, sizeof c);
    c.ContextFlags = DRF;
    fill(&c, v);
    SetLastError(0);
    ok = SetThreadContext(t, &c);
    SAY(" | %s=%d/%lu", what, ok, GetLastError());
}

/* the handler: shows the context of every exception, up to `steps` single steps; mode: what it changes */
static volatile int h_steps, h_mode, h_rf = 1;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    DWORD old;
    if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        SAY(" | SINGLE_STEP: pc-address=%d parameters=%lu TF=%d RF=%d", (int)(c->PCREG - (ULONG_PTR)r->ExceptionAddress), r->NumberParameters,
            !!(c->EFlags & 0x100), !!(c->EFlags & 0x10000));
        if ((ULONG_PTR)r->ExceptionAddress == (ULONG_PTR)hw_fn) SAY(" at_F");
        show("its context", c);
        if (--h_steps <= 0) { c->EFlags &= ~0x100u; c->Dr7 = 0; c->ContextFlags |= DRF; }
        else if (h_mode == 5) { c->Dr7 = 0; }
        else if (h_mode == 6) c->EFlags |= 0x100;
        else if (h_rf) c->EFlags |= 0x10000;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (r->ExceptionCode != 0xE0001440 && !(r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->NumberParameters == 2)) return EXCEPTION_CONTINUE_SEARCH;
    show(r->ExceptionCode == 0xE0001440 ? "RaiseException" : "access violation", c);
    if (r->ExceptionCode != 0xE0001440 && !VirtualProtect((void *)r->ExceptionInformation[1], 1, PAGE_READWRITE, &old)) return EXCEPTION_CONTINUE_SEARCH;
    if (h_mode == 1 || h_mode == 2) {   /* the usual way of a program: change the context and go on */
        c->Dr0 = (ULONG_PTR)va; c->Dr1 = 0; c->Dr2 = 0; c->Dr3 = 0; c->Dr6 = 0; c->Dr7 = 0xD0001;
        if (h_mode == 2) c->ContextFlags |= DRF;
        h_mode = 0;
    }
    if (h_mode == 6) c->EFlags |= 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void raise_one(void) { RaiseException(0xE0001440, 0, 0, NULL); }
static void fault_one(void) { volatile char *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS); if (p) *p = 1; }

/* ==== own ==== */
typedef struct { HANDLE t; int v; } Setter;
static DWORD WINAPI setter(void *p) { Setter *s = p; SuspendThread(s->t); set("set by another thread", s->t, s->v); get("get there", s->t); ResumeThread(s->t); return 0; }
static void grp_own(int arg)
{
    int v, by;
    (void)arg;
    AddVectoredExceptionHandler(1, veh);
    if (CASE("never_set")) { o_[0] = 0; get("get", GetCurrentThread()); raise_one(); fault_one(); put_row(); }
    for (by = 0; by < 2; by++) for (v = 0; v < NVAL; v++) {
        if (by && v != 0 && v != 3 && v != 8 && v != 11) continue;
        if (!CASE("%s.%s", by ? "set_by_another_thread" : "set_by_itself", val[v].n)) continue;
        o_[0] = 0; h_steps = 4;
        if (by) {
            Setter s; HANDLE h;
            DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &s.t, 0, FALSE, DUPLICATE_SAME_ACCESS); s.v = v;
            h = CreateThread(NULL, 0, setter, &s, 0, NULL); WaitForSingleObject(h, 5000);
        } else set("set", GetCurrentThread(), v);
        get("get", GetCurrentThread()); raise_one(); fault_one(); SAY(" | write A"); va[0] = 1; SAY(" call F"); p_fn(1);
        get("get at the end", GetCurrentThread()); raise_one(); put_row(); NEXT_PROCESS();
    }
}

/* ==== never ==== */
static volatile LONG n_stop, n_runs;
static DWORD WINAPI spin(void *p) { (void)p; n_runs = 1; while (!n_stop) Sleep(1); return 0; }
static void grp_never(int arg)
{
    int v;
    (void)arg;
    if (CASE("never_set")) { HANDLE t = CreateThread(NULL, 0, spin, NULL, CREATE_SUSPENDED, NULL); o_[0] = 0; get("get", t); ResumeThread(t); while (!n_runs) Sleep(1); SuspendThread(t); get("has run", t); put_row(); NEXT_PROCESS(); }
    for (v = 0; v < NVAL; v++) if (CASE("%s", val[v].n)) {
        HANDLE t = CreateThread(NULL, 0, spin, NULL, CREATE_SUSPENDED, NULL);
        o_[0] = 0; n_runs = 0;
        set("set", t, v); get("never ran", t); get("again", t);
        ResumeThread(t); while (!n_runs) Sleep(1); Sleep(20); SuspendThread(t); get("has run", t);
        set("set while stopped", t, v); get("get", t);
        ResumeThread(t); Sleep(20); SuspendThread(t); get("went on", t);
        ResumeThread(t); set("set while it runs", t, v); get("get", t);
        put_row(); NEXT_PROCESS();
    }
}

/* ==== handler ==== */
static void h_finish(void) { h_steps = 3; get("get", GetCurrentThread()); SAY(" | write A"); va[0] = 1; get("get after it", GetCurrentThread()); put_row(); NEXT_PROCESS(); }
static void __cdecl h_landing(void) { SAY(" | landed"); h_finish(); }
static __declspec(noinline) void h_go(int w)
{
    static BYTE room[0x20000];      /* the stack of h_landing, which never returns */
    PF(NTS, (WINAPI *cont))(CONTEXT *, BOOLEAN) = GET(g_nt, "NtContinue");
    PF(void, (WINAPI *rest))(CONTEXT *, EXCEPTION_RECORD *) = GET(g_nt, "RtlRestoreContext");
    static ALIGNED(16) CONTEXT c;
    ULONG_PTR sp = ((ULONG_PTR)room + sizeof room - 0x400) & ~(ULONG_PTR)15;
    DWORD f = w == 0 || w == 7 ? DRF : w == 1 || w == 6 ? (ARCH | 0x1F) : w == 2 || w == 8 ? (OTHER | 0x10u) : w == 3 || w == 9 ? 0x10u : (OTHER | 0x1Fu);
    c.ContextFlags = ARCH | 0xFu;
    GetThreadContext(GetCurrentThread(), &c);
    RtlCaptureContext(&c);
    c.PCREG = (ULONG_PTR)h_landing;
#ifdef _WIN64
    c.Rsp = sp - 8;
#else
    c.Esp = (DWORD)sp - 4;
#endif
    c.Dr0 = (ULONG_PTR)va; c.Dr1 = c.Dr2 = c.Dr3 = 0; c.Dr6 = 0; c.Dr7 = 0xD0001;
    c.ContextFlags = f;
    if (w <= 5) { NTS s = cont(&c, FALSE); SAY(" | NtContinue came back"); if (w >= 2) SAY(" %08lX", s); }
    else if (w == 6) { if (rest) rest(&c, NULL); else SAY(" | no RtlRestoreContext"); }
    else { BOOL ok; SetLastError(0); ok = SetThreadContext(GetCurrentThread(), &c); SAY(" | SetThreadContext=%d/%lu", ok, GetLastError()); }
    h_finish();
}
static void grp_handler(int arg)
{
    static const char *const wn[] = { "NtContinue.debug_registers_alone", "NtContinue.all", "NtContinue.0x10_of_the_other_architecture", "NtContinue.0x10_without_architecture", "NtContinue.all_of_the_other_architecture", "",
        "RtlRestoreContext.all", "SetThreadContext.good_flags", "SetThreadContext.0x10_of_the_other_architecture", "SetThreadContext.0x10_without_architecture" };
    int w, s;
    (void)arg;
    AddVectoredExceptionHandler(1, veh);
    for (s = 0; s < 2; s++) for (w = 0; w < 14; w++) {
        if (w == 5) continue;
        if (!CASE("%s.%s", w < 10 ? wn[w] : w == 10 ? "RaiseException.flags_kept" : w == 11 ? "RaiseException.flags_with_10" : w == 12 ? "access_violation.flags_kept" : "access_violation.flags_with_10", s ? "write_B_armed_before" : "nothing_before")) continue;
        o_[0] = 0;
        if (s) { CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = (ULONG_PTR)vb; c.Dr7 = 0xD0001; SetThreadContext(GetCurrentThread(), &c); }
        if (w < 10) h_go(w);
        h_mode = w & 1 ? 2 : 1;
        if (w < 12) raise_one(); else fault_one();
        h_finish();
    }
}

/* ==== hit ==== */
static void grp_hit(int arg)
{
    static const struct { const char *n; BYTE a, b; DWORD dr6, dr7; } k[] = {
        { "write", 1, 0, 0, 0xD0001 }, { "read_and_write_watch.read", 1, 0, 0, 0xF0001 }, { "write_watch.read", 1, 0, 0, 0xD0001 },
        { "two_on_the_same_variable", 1, 1, 0, 0xDD0005 }, { "one_armed_two_at_the_address", 1, 1, 0, 0xDD0004 }, { "execute.handler_sets_RF", 8, 0, 0, 1 }, { "execute.handler_clears_Dr7", 8, 0, 0, 1 },
        { "execute.handler_changes_nothing", 8, 0, 0, 1 }, { "trap_flag.nothing_armed", 0, 0, 0, 0 }, { "trap_flag.write_B_armed", 2, 0, 0, 0xD0001 },
        { "write.Dr6_F00F_before", 1, 0, 0xF00F, 0xD0001 }, { "the_kernel_writes", 1, 0, 0, 0xD0001 } };
    int i;
    (void)arg;
    AddVectoredExceptionHandler(1, veh);
    for (i = 0; i < 12; i++) if (CASE("%s", k[i].n)) {
        CONTEXT c; volatile LONG got = 0;
        o_[0] = 0; h_steps = 3; h_rf = i != 7; h_mode = i == 6 ? 5 : 0;
        memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = ad(k[i].a); c.Dr1 = ad(k[i].b); c.Dr6 = k[i].dr6; c.Dr7 = k[i].dr7;
        if (k[i].dr7) SetThreadContext(GetCurrentThread(), &c);
        if (i == 8 || i == 9) { h_mode = 6; raise_one(); h_mode = 0; }
        else if (i == 1 || i == 2) got = va[0];
        else if (i >= 5 && i <= 7) p_fn(1);
        else if (i == 11) { PF(NTS, (WINAPI *qt))(LARGE_INTEGER *) = GET(g_nt, "NtQuerySystemTime"); NTS s = qt((LARGE_INTEGER *)va); SAY(" | NtQuerySystemTime=%08lX", s); }
        else va[0] = 2;
        (void)got;
        get("get after it", GetCurrentThread()); raise_one(); get("get after RaiseException", GetCurrentThread());
        if (i == 0) { SAY(" | second write"); va[0] = 3; get("get after it", GetCurrentThread()); }
        put_row(); NEXT_PROCESS();
    }
}

/* ==== event ==== */
static volatile LONG c_hits;
static LONG CALLBACK c_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) { if (++c_hits > 8) ep->ContextRecord->Dr7 = 0; ep->ContextRecord->EFlags |= 0x10000; return EXCEPTION_CONTINUE_EXECUTION; }
    return ep->ExceptionRecord->ExceptionCode == 0xE0001440 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI c_thread(void *p) { (void)p; va[0] = 5; vb[0] = 5; return 0; }
static int c_main(void)         /* the program that is debugged */
{
    HANDLE t;
    AddVectoredExceptionHandler(1, c_veh);
    OutputDebugStringA("q1440");
    t = CreateThread(NULL, 0, c_thread, NULL, 0, NULL);
    WaitForSingleObject(t, 5000);
    raise_one();
    va[0] = 6; p_fn(1); vb[0] = 6;
    OutputDebugStringA("q1440 end");
    ExitProcess(1440 + (UINT)c_hits);
}
static const char *ev_name(DWORD c) { static const char *const n[] = { "0", "EXCEPTION", "CREATE_THREAD", "CREATE_PROCESS", "EXIT_THREAD", "EXIT_PROCESS", "LOAD_DLL", "UNLOAD_DLL", "OUTPUT_DEBUG_STRING", "RIP" }; return c < 10 ? n[c] : "?"; }
static void grp_event(int arg)
{
    static const char *const wn[] = { "CREATE_PROCESS", "first_LOAD_DLL", "first_breakpoint", "CREATE_THREAD", "OUTPUT_DEBUG_STRING", "first_chance_exception" };
    int w, v, pass;
    (void)arg;
    for (pass = 0; pass < 6; pass++) for (v = 0; v < NVAL; v++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 16]; DEBUG_EVENT e; DWORD set_tid = 0, code = 0, t0; int done = 0, next = 0, hits = 0, n = 0; HANDLE th[8]; DWORD tid[8]; int nt = 0, i;
        w = pass == 0 ? 2 : pass <= 2 ? pass - 1 : pass;        /* the first breakpoint first */
        if (w != 2 && v != 1 && v != 3 && v != 8 && v != 9 && v != 16) continue;
        if (!CASE("at_%s.%s", wn[w], val[v].n)) continue;
        o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 16, L"\"%ls\" debugged", g_exe[0]);
        if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        t0 = GetTickCount();
        while (n++ < 300 && GetTickCount() - t0 < 6000) {
            DWORD ex = 0, how = DBG_CONTINUE; int me = 0, here = 0; HANDLE t = NULL;
            if (!WaitForDebugEvent(&e, 3000)) { SAY(" | no event for 3 s"); break; }
            if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) { if (nt < 8) { th[nt] = e.u.CreateProcessInfo.hThread; tid[nt++] = e.dwThreadId; } if (e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile); }
            if (e.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && nt < 8) { th[nt] = e.u.CreateThread.hThread; tid[nt++] = e.dwThreadId; }
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            for (i = 0; i < nt; i++) if (tid[i] == e.dwThreadId) t = th[i];
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { ex = e.u.Exception.ExceptionRecord.ExceptionCode; if (ex != EXCEPTION_BREAKPOINT && ex != EXCEPTION_SINGLE_STEP) how = DBG_EXCEPTION_NOT_HANDLED; }
            here = w == 0 ? e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT : w == 1 ? e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT : w == 2 ? ex == EXCEPTION_BREAKPOINT
                 : w == 3 ? e.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && e.u.CreateThread.lpStartAddress == c_thread : w == 4 ? e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT : ex == 0xE0001440;
            if (here && !done && t) { done = 1; set_tid = e.dwThreadId; me = 1; get("before", t); set("set", t, v); get("get", t); }
            if (e.dwThreadId == set_tid && !me && done && t) {
                if (!next || ex == EXCEPTION_SINGLE_STEP) {
                    char what[64]; snprintf(what, sizeof what, "%s%s %s", next ? "" : "next event: ", ev_name(e.dwDebugEventCode), ex == EXCEPTION_SINGLE_STEP ? "SINGLE_STEP" : ""); get(what, t); next = 1;
                }
                if (ex == EXCEPTION_SINGLE_STEP) {
                    if ((ULONG_PTR)e.u.Exception.ExceptionRecord.ExceptionAddress == (ULONG_PTR)hw_fn) SAY(" at_F");
                    if (++hits >= 3) { CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = DRF; SetThreadContext(t, &c); SAY(" | cleared after 3 hits"); }
                }
            } else if (ex == EXCEPTION_SINGLE_STEP) SAY(" | SINGLE_STEP of another thread");
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
        }
        SAY(" | hits=%d exit=%lu", hits, code);
        if (code == 0) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); put_row(); NEXT_PROCESS();
    }
}

/* ==== wow ==== */
#ifdef _WIN64
static void raw(const char *what, HANDLE t)
{
    CONTEXT c; WOW64_CONTEXT w;
    memset(&c, 0xCC, sizeof c); c.ContextFlags = DRF; memset(&w, 0xCC, sizeof w); w.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(t, &c)) SAY(" | %s, 64: %llX,%llX,%llX,%llX Dr6=%llX Dr7=%llX DebugControl=%llX", what, c.Dr0, c.Dr1, c.Dr2, c.Dr3, c.Dr6, c.Dr7, c.DebugControl); else SAY(" | %s, 64: error %lu", what, GetLastError());
    if (Wow64GetThreadContext(t, &w)) SAY(" 32: %lX,%lX,%lX,%lX Dr6=%lX Dr7=%lX", w.Dr0, w.Dr1, w.Dr2, w.Dr3, w.Dr6, w.Dr7); else SAY(" 32: error %lu", GetLastError());
}
static void grp_wow(int arg)
{
    static const struct { const char *n; DWORD64 d[4]; DWORD dr6, dr7; } k[] = {
        { "addresses_above_4_GB.armed_2155", { 0x100012340000ull, 0x12340001, 0x12340002, 0x90000000 }, 0, 0x2155 }, { "addresses_above_4_GB.nothing_0", { 0x100012340000ull, 0x12340001, 0x12340002, 0x90000000 }, 0, 0 },
        { "armed_155", { 0x12340000, 0x12340001, 0x12340002, 0x12340003 }, 0xFFFFFFFF, 0x155 }, { "nothing_FC00", { 0x12340000, 0x12340001, 0, 0 }, 0xFFFFFFFF, 0xFC00 }, { "armed_105.one_above_max", { 0x100022220000ull, 0x22220001, 0xFFFFFFFF22220002ull, 0 }, 0, 0x105 } };
    int i, w, p;
    (void)arg;
    for (w = 0; w < 3; w++) for (p = 0; p < 2; p++) for (i = 0; i < 5; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR app[MAX_PATH], cmd[] = L"cmd.exe /k"; CONTEXT c; WOW64_CONTEXT c3; HANDLE t; BOOL ok, is = FALSE;
        if (!CASE("%s.%s.%s", w == 0 ? "SetThreadContext" : w == 1 ? "Wow64SetThreadContext" : "SetThreadContext_by_OpenThread", p ? "has_run" : "never_ran", k[i].n)) continue;
        o_[0] = 0; GetWindowsDirectoryW(app, MAX_PATH - 30); wcscat(app, L"\\SysWOW64\\cmd.exe"); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessW(app, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        IsWow64Process(pi.hProcess, &is); SAY("wow64=%d", is); t = pi.hThread;
        if (w == 2) t = OpenThread(THREAD_ALL_ACCESS, FALSE, pi.dwThreadId);
        if (p) { ResumeThread(t); Sleep(150); SuspendThread(t); }
        raw("before", t); SetLastError(0);
        if (w != 1) { memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = k[i].d[0]; c.Dr1 = k[i].d[1]; c.Dr2 = k[i].d[2]; c.Dr3 = k[i].d[3]; c.Dr6 = k[i].dr6; c.Dr7 = k[i].dr7; ok = SetThreadContext(t, &c); }
        else { memset(&c3, 0, sizeof c3); c3.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS; c3.Dr0 = (DWORD)k[i].d[0]; c3.Dr1 = (DWORD)k[i].d[1]; c3.Dr2 = (DWORD)k[i].d[2]; c3.Dr3 = (DWORD)k[i].d[3]; c3.Dr6 = k[i].dr6; c3.Dr7 = k[i].dr7; ok = Wow64SetThreadContext(t, &c3); }
        SAY(" | set=%d/%lu", ok, GetLastError()); raw("get", t); ResumeThread(t); Sleep(100); SuspendThread(t); raw("after it ran", t);
        TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 3000); put_row(); NEXT_PROCESS();
    }
}
#else
static void grp_wow(int arg) { (void)arg; if (CASE("all")) SKIPROW("x64_only"); }
#endif

static const Group groups[] = { { "own", grp_own, 0, 0, 15000 }, { "never", grp_never, 0, 0, 15000 }, { "handler", grp_handler, 0, 0, 15000 }, { "hit", grp_hit, 0, 0, 12000 },
    { "event", grp_event, 0, 0, 30000 }, { "wow", grp_wow, 0, 0, 25000 } };
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "debugged")) return c_main();
    (void)grp_env; (void)guarded;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440dr");
}
