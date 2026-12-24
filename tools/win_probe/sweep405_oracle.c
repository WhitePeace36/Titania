/*
 * sweep405_oracle.c - suite "q1440exitwait": waits in DLL_PROCESS_DETACH and in FlsCallbacks after ExitProcess(42), CXR-1.
 * A child loads first.dll, wait.dll and last.dll; a second thread holds a lock (or never signals); the main thread calls ExitProcess(42), which ends that thread.
 * wait.dll's PROCESS_DETACH (or an FLS callback of the program) then waits. The row: exit code, time from ExitProcess to the end of the process, what the wait gave, which DLLs got their detach.
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "synchronization.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { volatile LONG n, got; volatile LONGLONG t0, t1; volatile DWORD ret, err; char say[400]; } Mem; static Mem *mem; static const WCHAR mn[] = L"q1440exitwait_mem";
static LONGLONG ms(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return c.QuadPart * 1000 / f.QuadPart; }
static void step(const char *s) { strcat(mem->say, " "); strcat(mem->say, s); }
enum { SRW_X_X, SRW_S_X, SRW_X_S, CS_HELD, CV_SRW, CV_CS, WOA, ALERT_ID, INIT_BEGIN, INIT_EXEC, EVENT, MUTEX_, THREAD_, POOL_WORK, POOL_TIMER, RESOURCE_, SRW_TRY, SRW_FREE, CV_THEN_EVENT, KEYED, TWO_SRW, BARRIER, COND_CS_LOCK_LOST, NKINDS };
static const char *const kn[] = { "AcquireSRWLockExclusive.held_exclusive", "AcquireSRWLockShared.held_exclusive", "AcquireSRWLockExclusive.held_shared", "EnterCriticalSection.held", "SleepConditionVariableSRW", "SleepConditionVariableCS", "WaitOnAddress", "NtWaitForAlertByThreadId", "InitOnceBeginInitialize.pending", "InitOnceExecuteOnce.pending", "WaitForSingleObject.event", "WaitForSingleObject.mutex_of_the_ended_thread", "WaitForSingleObject.the_ended_thread", "WaitForThreadpoolWorkCallbacks.ended_in_the_callback", "WaitForThreadpoolTimerCallbacks.ended_in_the_callback", "RtlAcquireResourceExclusive.held", "TryAcquireSRWLockExclusive.held", "AcquireSRWLockExclusive.free", "SleepConditionVariableSRW_60_ms_then_AcquireSRWLock", "NtWaitForKeyedEvent", "two_waits.SRW_after_critical_section", "EnterSynchronizationBarrier.of_two", "SleepConditionVariableCS.the_section_is_held_by_the_ended_thread" };
static SRWLOCK srw; static CRITICAL_SECTION cs; static CONDITION_VARIABLE cv; static volatile LONG word_ = 1; static INIT_ONCE io; static HANDLE ev, mx, thr, busy; static PTP_WORK wk; static PTP_TIMER tm; static BYTE rs[256]; static int what; static DWORD limit_; static SYNCHRONIZATION_BARRIER bar;
static BOOL CALLBACK io_slow(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; (void)c; if ((LONG)GetCurrentThreadId() == mem->got) { step("[callback]"); return TRUE; } SetEvent(busy); Sleep(INFINITE); return TRUE; }
static void hold(void)
{
    BOOL pend; void *c;
    switch (what) { case SRW_X_X: case SRW_S_X: case SRW_TRY: case CV_THEN_EVENT: AcquireSRWLockExclusive(&srw); break; case SRW_X_S: AcquireSRWLockShared(&srw); break; case CS_HELD: case TWO_SRW: case COND_CS_LOCK_LOST: EnterCriticalSection(&cs); if (what == TWO_SRW) AcquireSRWLockExclusive(&srw); break; case INIT_BEGIN: InitOnceBeginInitialize(&io, 0, &pend, &c); break; case INIT_EXEC: InitOnceExecuteOnce(&io, io_slow, NULL, NULL); break; case MUTEX_: WaitForSingleObject(mx, 0); break; case RESOURCE_: NT(BOOLEAN, "RtlAcquireResourceExclusive", void *, BOOLEAN)(rs, 1); break; default: break; }
    SetEvent(busy); Sleep(INFINITE);
}
static DWORD WINAPI holder(void *x) { (void)x; hold(); return 0; }
static void CALLBACK wcb(PTP_CALLBACK_INSTANCE i, void *x, PTP_WORK w) { (void)i; (void)x; (void)w; SetEvent(busy); Sleep(INFINITE); }
static void CALLBACK tcb(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER w) { (void)i; (void)x; (void)w; SetEvent(busy); Sleep(INFINITE); }
static void the_wait(void)
{
    DWORD r = 0; LONG one = 1; LARGE_INTEGER t, *pt = NULL; BOOL pend = 7; void *c; HANDLE ke = NULL; if (limit_ != INFINITE) { t.QuadPart = -10000LL * limit_; pt = &t; }
    mem->got = (LONG)GetCurrentThreadId(); step("wait"); mem->n++; SetLastError(SEED);
    switch (what) {
    case SRW_X_X: case SRW_X_S: case SRW_FREE: AcquireSRWLockExclusive(&srw); r = 1; break; case SRW_S_X: AcquireSRWLockShared(&srw); r = 1; break; case CS_HELD: EnterCriticalSection(&cs); r = 1; break;
    case CV_SRW: AcquireSRWLockExclusive(&srw); r = SleepConditionVariableSRW(&cv, &srw, limit_, 0); break; case CV_CS: EnterCriticalSection(&cs); r = SleepConditionVariableCS(&cv, &cs, limit_); break; case COND_CS_LOCK_LOST: r = SleepConditionVariableCS(&cv, &cs, limit_); break;
    case WOA: r = WaitOnAddress(&word_, &one, 4, limit_); break; case ALERT_ID: r = (DWORD)NT(LONG, "NtWaitForAlertByThreadId", void *, LARGE_INTEGER *)(NULL, pt); break;
    case INIT_BEGIN: r = InitOnceBeginInitialize(&io, 0, &pend, &c); break; case INIT_EXEC: r = InitOnceExecuteOnce(&io, io_slow, NULL, NULL); break;
    case EVENT: r = WaitForSingleObject(ev, limit_); break; case MUTEX_: r = WaitForSingleObject(mx, limit_); break; case THREAD_: r = WaitForSingleObject(thr, limit_); break;
    case POOL_WORK: WaitForThreadpoolWorkCallbacks(wk, FALSE); r = 1; break; case POOL_TIMER: WaitForThreadpoolTimerCallbacks(tm, TRUE); r = 1; break; case RESOURCE_: r = NT(BOOLEAN, "RtlAcquireResourceExclusive", void *, BOOLEAN)(rs, 1); break;
    case SRW_TRY: r = TryAcquireSRWLockExclusive(&srw); break; case CV_THEN_EVENT: { SRWLOCK l2 = SRWLOCK_INIT; AcquireSRWLockExclusive(&l2); r = SleepConditionVariableSRW(&cv, &l2, 60, 0); step(r ? "sleep=1" : "sleep=0"); AcquireSRWLockExclusive(&srw); r = 1; break; }
    case KEYED: NT(LONG, "NtCreateKeyedEvent", HANDLE *, ACCESS_MASK, void *, ULONG)(&ke, 0x1F0003, NULL, 0); r = (DWORD)NT(LONG, "NtWaitForKeyedEvent", HANDLE, void *, BOOLEAN, LARGE_INTEGER *)(ke, &t, 0, pt); break;
    case TWO_SRW: EnterCriticalSection(&cs); step("section"); AcquireSRWLockExclusive(&srw); r = 1; break; case BARRIER: r = EnterSynchronizationBarrier(&bar, 0); break; default: break; }
    mem->err = GetLastError(); mem->ret = r; mem->n++; step("back"); mem->t1 = ms(); (void)pend;
}
static BOOL WINAPI dll_wait(HINSTANCE h, DWORD why, void *x) { (void)h; if (why == DLL_PROCESS_DETACH) { step(x ? "wait.dll" : "wait.dll(unload)"); the_wait(); step("wait.dll_ends"); } return TRUE; }
static BOOL WINAPI dll_first(HINSTANCE h, DWORD why, void *x) { (void)h; (void)x; if (why == DLL_PROCESS_DETACH) step("first.dll"); return TRUE; }
static BOOL WINAPI dll_last(HINSTANCE h, DWORD why, void *x) { (void)h; (void)x; if (why == DLL_PROCESS_DETACH) step("last.dll"); return TRUE; }
static void WINAPI fls_cb(void *x) { (void)x; step("fls"); the_wait(); step("fls_ends"); }
static HMODULE dll(const WCHAR *name, void *fn) { WCHAR f[MAX_PATH]; BYTE c[16]; ULONG_PTR a = (ULONG_PTR)fn; int z = sizeof(void *) == 8; HMODULE h; memset(c, 0xCC, sizeof c); if (z) { c[0] = 0x48; c[1] = 0xB8; memcpy(c + 2, &a, sizeof a); c[10] = 0xFF; c[11] = 0xE0; } else { c[0] = 0xB8; memcpy(c + 1, &a, sizeof a); c[5] = 0xFF; c[6] = 0xE0; } path_in(f, name); mkpe(f, z, 1, 0x20000000 + (((ULONG_PTR)fn >> 4 & 0xFF) << 20), c, sizeof c, NULL, NULL, 0, "x.dll", "f", 0x1000); h = LoadLibraryW(f); if (!h) step("NO DLL"); return h; }
static int child(int k, int where, DWORD lim, const char *dir)
{
    FILETIME ft = { 0, 0 }; MultiByteToWideChar(CP_ACP, 0, dir, -1, g_dir, MAX_PATH); mem = MapViewOfFile(OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, mn), FILE_MAP_ALL_ACCESS, 0, 0, 0); if (!mem) return 1; what = k; limit_ = lim; InitializeCriticalSection(&cs); NT(void, "RtlInitializeResource", void *)(rs); InitializeSynchronizationBarrier(&bar, 2, 0); ev = CreateEventW(NULL, 1, 0, NULL); busy = CreateEventW(NULL, 1, 0, NULL); mx = CreateMutexW(NULL, 0, NULL);
    dll(L"first.dll", (void *)dll_first); if (!where) dll(L"wait.dll", (void *)dll_wait); dll(L"last.dll", (void *)dll_last); if (where) { DWORD i = FlsAlloc(fls_cb); FlsSetValue(i, (void *)1); }
    if (k == POOL_WORK) { wk = CreateThreadpoolWork(wcb, NULL, NULL); SubmitThreadpoolWork(wk); } else if (k == POOL_TIMER) { tm = CreateThreadpoolTimer(tcb, NULL, NULL); SetThreadpoolTimer(tm, &ft, 0, 0); } else thr = CreateThread(NULL, 0, holder, NULL, 0, NULL);
    WaitForSingleObject(busy, 2000); mem->t0 = ms(); ExitProcess(42);
}
static void grp_wait(int arg)
{
    int k, w, l; WCHAR me[MAX_PATH], a[3 * MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (k = 0; k < NKINDS; k++) for (w = 0; w < 2; w++) for (l = 0; l < 2; l++) {
        int timed = (k >= CV_SRW && k <= ALERT_ID) || (k >= EVENT && k <= THREAD_) || k == KEYED || k == COND_CS_LOCK_LOST; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 0, late, t; LONGLONG e;
        if ((l && !timed) || (w && (l || k > RESOURCE_)) || k % 3 != arg) continue; if (!CASE("%s.%s%s", w ? "FlsCallback" : "DETACH", kn[k], !timed ? "" : l ? ".200_ms" : ".INFINITE")) continue;
        o_[0] = 0; mem = MapViewOfFile(CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(Mem), mn), FILE_MAP_ALL_ACCESS, 0, 0, 0); memset(mem, 0, sizeof *mem); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(a, 3 * MAX_PATH, L"\"%ls\" xw %d %d %lu \"%ls\"", me, k, w, l ? 200ul : INFINITE, g_dir);
        if (!CreateProcessW(me, a, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { ROW("no child"); continue; } for (t = 0; t < 4000 && !mem->t0 && WaitForSingleObject(pi.hProcess, 1); t++) { } late = WaitForSingleObject(pi.hProcess, 2000); e = ms() - mem->t0; if (late) { TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 3000); } GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (late) SAY("THE PROCESS STANDS (over 2 s);"); else SAY("exit code=%lX after %s;", code, e < 130 ? "less than 130 ms" : e < 600 ? "130 to 600 ms" : "more than 600 ms"); if (mem->n > 1) SAY(" the wait gave %lX", mem->ret); if (mem->n > 1 && mem->err != SEED) SAY("/%lu", mem->err); SAY(" order:%s", mem->say); put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "a", grp_wait, 0, 0, 40000 }, { "b", grp_wait, 1, 0, 40000 }, { "c", grp_wait, 2, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; if (argc == 6 && !strcmp(argv[1], "xw")) { g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll"); return child(atoi(argv[2]), atoi(argv[3]), (DWORD)strtoul(argv[4], NULL, 10), argv[5]); } return frame_main(argc, argv, groups, 3, "q1440exitwait"); }
