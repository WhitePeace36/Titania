/*
 * sweep392_oracle.c - suite "q1440i386": the questions of wave4-i386-core.md and EXR-1, EXR-4, EXT-2.
 *   pos    SetFilePointer without a high part, positions over 4 GB      num   numbers too large or too small with floating-point exceptions unmasked
 *   exit   SuspendThread, TerminateThread on a thread inside ExitProcess      race   the same without a lock, many starts
 *   recall _recalloc with size 0 or a size that fails      thr   threads across 32 and 64 bit      tail   a datafile with bytes behind its last section
 *   room   address space per thread (x86)      mmx   GDI shapes while the MMX registers are in use (x86)
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <xmmintrin.h>
#include <tlhelp32.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "gdi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return 1000.0 * (double)c.QuadPart / (double)f.QuadPart; }
/* ==== pos ==== */
static void grp_pos(int arg)
{
    static const LONGLONG at[] = { 5, 0x7FFFFFFF, 0x80000000LL, 0xFFFFFFFELL, 0xFFFFFFFFLL, 0x100000000LL, 0x100000010LL, 0x1FFFFFFFFLL }; static const char *const mn[] = { "FILE_BEGIN", "FILE_CURRENT", "FILE_END" }; int i, m, s, hi; WCHAR f[MAX_PATH]; HANDLE h; DWORD w; (void)arg;
    path_in(f, L"pos.bin"); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DeviceIoControl(h, 0x900C4, NULL, 0, NULL, 0, &w, NULL);
    for (m = 1; m < 3; m++) for (i = 0; i < 8; i++) if (CASE("%s.to_%llX", mn[m], at[i])) { o_[0] = 0; for (hi = 0; hi < 2; hi++) for (s = 0; s < 2; s++) { LARGE_INTEGER p, z; LONG up = 0; DWORD r, e; int d; for (d = 0; d < 2; d++) { p.QuadPart = at[i] - d; SetFilePointerEx(h, p, NULL, FILE_BEGIN); if (m == 2) { SetEndOfFile(h); p.QuadPart = 5; SetFilePointerEx(h, p, NULL, FILE_BEGIN); } up = 0; SetLastError(s ? 1234 : 0); r = SetFilePointer(h, d, hi ? &up : NULL, (DWORD)m); e = GetLastError(); z.QuadPart = 0; SetFilePointerEx(h, z, &p, FILE_CURRENT); SAY(" %smove %d, last error %d before: %lX/%lu", hi ? "with a high part, " : "", d, s ? 1234 : 0, r, e); if (hi) SAY(" high %lX", up); SAY(" position %llX;", p.QuadPart); } } put_row(); }
    for (i = 0; i < 5; i++) { static const LONG ds[] = { 0x7FFFFFFF, (LONG)0x80000000, -1, -2, 0 }; if (CASE("FILE_BEGIN.distance_%lX", ds[i])) { LARGE_INTEGER z, p; DWORD r, e; o_[0] = 0; p.QuadPart = 5; SetFilePointerEx(h, p, NULL, FILE_BEGIN); SetLastError(1234); r = SetFilePointer(h, ds[i], NULL, FILE_BEGIN); e = GetLastError(); z.QuadPart = 0; SetFilePointerEx(h, z, &p, FILE_CURRENT); SAY("%lX/%lu position %llX", r, e, p.QuadPart); put_row(); } }
    for (i = 0; i < 4; i++) { static const LONGLONG fr[] = { 0x100000010LL, 0x100000010LL, 0x80000010LL, 5 }; static const LONG ds[] = { -0x20, -0x10, 0x7FFFFFFF, -6 }; if (CASE("FILE_CURRENT.from_%llX_by_%ld", fr[i], ds[i])) { LARGE_INTEGER z, p; DWORD r, e; o_[0] = 0; p.QuadPart = fr[i]; SetFilePointerEx(h, p, NULL, FILE_BEGIN); SetLastError(1234); r = SetFilePointer(h, ds[i], NULL, FILE_CURRENT); e = GetLastError(); z.QuadPart = 0; SetFilePointerEx(h, z, &p, FILE_CURRENT); SAY("%lX/%lu position %llX", r, e, p.QuadPart); put_row(); } }
    CloseHandle(h);
}
/* ==== num ==== */
typedef struct { const char *n; WORD cw; DWORD mx; } Mode; static const Mode md[] = { { "masked", 0x037F, 0x1F80 }, { "x87_1332_MXCSR_1900", 0x1332, 0x1900 }, { "overflow_open", 0x0377, 0x1B80 }, { "underflow_open", 0x036F, 0x1780 }, { "inexact_open", 0x035F, 0x0F80 }, { "only_x87_1332", 0x1332, 0x1F80 }, { "only_MXCSR_1900", 0x037F, 0x1900 } };
static WORD x_sw; static DWORD x_mx;
#ifdef _WIN64
static void fp_in(const Mode *m) { _mm_setcsr(m->mx); } static void fp_out(void) { x_mx = _mm_getcsr() & 0x3F; x_sw = 0; _mm_setcsr(0x1F80); }
#elif defined _MSC_VER
static void fp_in(const Mode *m) { WORD c = m->cw; __asm { fninit
    fldcw c } _mm_setcsr(m->mx); } static void fp_out(void) { WORD s; __asm { fnstsw s
    fninit } x_sw = s & 0x3F; x_mx = _mm_getcsr() & 0x3F; _mm_setcsr(0x1F80); }
#else
static void __attribute__((target("sse"))) fp_in(const Mode *m) { WORD c = m->cw; __asm__ volatile("fninit; fldcw %0" : : "m"(c)); _mm_setcsr(m->mx); } static void __attribute__((target("sse"))) fp_out(void) { WORD s; __asm__ volatile("fnstsw %0; fninit" : "=m"(s)); x_sw = s & 0x3F; x_mx = _mm_getcsr() & 0x3F; _mm_setcsr(0x1F80); }
#endif
static void grp_num(int arg)
{
    static const char *const tx[] = { "1e400", "-1e400", "1e-400", "1e-310", "4.9e-324", "1e60", "1e-60", "0.1", "nan", "1.0" }; static const char *const fn[] = { "atof", "strtod", "strtof", "sscanf_lf", "sscanf_f", "_atoflt" }, *const dn[] = { "msvcrt", "ucrtbase" }; int d, f, t, m; (void)arg;
    for (d = 0; d < 2; d++) { HMODULE L = LoadLibraryA(d ? "ucrtbase.dll" : "msvcrt.dll"); int *(__cdecl *en)(void) = GET(L, "_errno"); double(__cdecl * vf)(const char *) = GET(L, "atof"); double(__cdecl * vd)(const char *, char **) = GET(L, "strtod"); float(__cdecl * vs)(const char *, char **) = GET(L, "strtof"); int(__cdecl * sc)(const char *, const char *, ...) = GET(L, "sscanf"); int(__cdecl * al)(float *, const char *) = GET(L, "_atoflt"); int(__cdecl * vsc)(ULONGLONG, const char *, size_t, const char *, void *, va_list) = GET(L, "__stdio_common_vsscanf"); if (d) sc = NULL;
        for (f = 0; f < 6; f++) for (t = 0; t < 10; t++) if (CASE("%s.%s.%s", dn[d], fn[f], tx[t])) { o_[0] = 0; for (m = 0; m < (sizeof(void *) == 8 ? 5 : 7); m++) { volatile double r = 0; volatile float s = 0; volatile int n = -99; DWORD ex = 0; ULONGLONG bits; int e; if ((f == 0 && !vf) || (f == 1 && !vd) || (f == 2 && !vs) || ((f == 3 || f == 4) && !sc && !vsc) || (f == 5 && !al)) { SAY("no such function"); break; } *en() = 77; g_exc = 0;
            TRY fp_in(&md[m]); if (f == 0) r = vf(tx[t]); else if (f == 1) r = vd(tx[t], NULL); else if (f == 2) s = vs(tx[t], NULL); else if (f == 5) n = al((float *)&s, tx[t]); else { void *a[1]; a[0] = f == 3 ? (void *)&r : (void *)&s; if (sc) n = sc(tx[t], f == 3 ? "%lf" : "%f", a[0]); else n = vsc(0, tx[t], (size_t)-1, f == 3 ? "%lf" : "%f", NULL, (va_list)(void *)a); } fp_out(); CATCH
            ex = g_exc; g_exc = 0; if (ex) fp_out(); e = *en(); SAY("%s%s: ", m ? " | " : "", md[m].n); if (ex) SAY("EXC:%08lX", (unsigned long)ex); else { if (n != -99) SAY("%d ", n); if (f == 2 || f == 4 || f == 5) { DWORD b4; memcpy(&b4, (void *)&s, 4); SAY("%08lX", (unsigned long)b4); } else { memcpy(&bits, (void *)&r, 8); SAY("%016llX", bits); } } SAY(" errno %d", e); if (sizeof(void *) == 4) SAY(" x87 %02X", x_sw); SAY(" sse %02lX", (unsigned long)x_mx); } put_row(); } }
}
/* ==== exit ==== a child of this program; every step is written into shared memory */
typedef struct { volatile LONG at, tid_main, go; volatile LONG a, b, c; double t0; } Mem; static Mem *mem; static HANDLE mainth;
/* what ExitProcess takes before it ends the others: loader lock, PEB lock, process heap */
static LONG lock_(int in) { static ULONG_PTR ck; if (in) { LONG s = NT(LONG, "LdrLockLoaderLock", ULONG, ULONG *, ULONG_PTR *)(0, NULL, &ck); NT(void, "RtlAcquirePebLock", void)(); HeapLock(GetProcessHeap()); return s; } HeapUnlock(GetProcessHeap()); NT(void, "RtlReleasePebLock", void)(); return NT(LONG, "LdrUnlockLoaderLock", ULONG, ULONG_PTR)(0, ck); }
static int ex_kind, ex_us;
static DWORD WINAPI ex_third(void *x) { (void)x; while (mem->at != 2) Sleep(1); Sleep(100); mem->c = 1; ExitProcess(13); }
static DWORD WINAPI ex_other(void *x)
{
    DWORD c = 0; (void)x;
    if (ex_kind >= 20) { double t; while (!mem->go) { } t = now() + ex_us / 1000.0; while (now() < t) { } if (ex_kind == 20) { mem->a = (LONG)SuspendThread(mainth); mem->at = 5; Sleep(20); mem->b = (LONG)ResumeThread(mainth); mem->at = 6; } else { mem->a = TerminateThread(mainth, 9); mem->at = 5; Sleep(20); mem->at = 6; ExitProcess(11); } return 5; }
    lock_(1); mem->at = 1; while (mem->at != 2) Sleep(1); Sleep(150);       /* the main thread is in ExitProcess and waits for the loader lock */
    switch (ex_kind) {
    case 0: case 1: case 2: c = SuspendThread(mainth); mem->a = (LONG)c; mem->at = 3; break; case 3: case 4: case 5: c = (DWORD)TerminateThread(mainth, 9); mem->a = (LONG)c; mem->at = 3; Sleep(50); break; default: mem->at = 3; }
    lock_(0); mem->at = 4; if (ex_kind == 6) { Sleep(5000); return 5; } Sleep(300); mem->at = 5; if (ex_kind == 0) { mem->b = (LONG)ResumeThread(mainth); mem->at = 6; Sleep(3000); return 5; } if (ex_kind == 2 || ex_kind == 3) ExitProcess(11); return 5;
}
static void NTAPI fls_cb(void *x) { if (x && (ex_kind == 10 || ex_kind == 11)) { mem->at = 7; Sleep(700); mem->at = 8; } }
static int ex_child(int kind, int us)
{
    HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"q1440i386_mem"), t; DWORD f; ex_kind = kind; ex_us = us; g_nt = GetModuleHandleW(L"ntdll.dll"); mem = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0); if (!mem) return 99; mem->tid_main = (LONG)GetCurrentThreadId(); DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &mainth, 0, FALSE, 2); f = FlsAlloc(fls_cb); FlsSetValue(f, (void *)1);
    if (kind < 10 || kind >= 20) { t = CreateThread(NULL, 0, ex_other, NULL, 0, NULL); if (kind == 5) CreateThread(NULL, 0, ex_third, NULL, 0, NULL); if (kind < 10) { while (mem->at != 1) Sleep(1); mem->at = 2; } else { Sleep(5); mem->go = 1; } (void)t; } ExitProcess(7);
}
static int threads(DWORD pid) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 e; int n = 0; e.dwSize = sizeof e; if (Thread32First(s, &e)) do n += e.th32OwnerProcessID == pid; while (Thread32Next(s, &e)); CloseHandle(s); return n; }
static HANDLE ex_start(int kind, int us, DWORD *pid) { WCHAR me[MAX_PATH], c[MAX_PATH + 60]; STARTUPINFOW si; PROCESS_INFORMATION pi; if (!mem) mem = MapViewOfFile(CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"q1440i386_mem"), FILE_MAP_ALL_ACCESS, 0, 0, 0); memset((void *)mem, 0, sizeof *mem); mem->a = mem->b = mem->c = 77; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH + 60, L"\"%ls\" ex_ %d %d", me, kind, us); if (!CreateProcessW(me, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL; CloseHandle(pi.hThread); *pid = pi.dwProcessId; return pi.hProcess; }
static void grp_exit(int arg)
{
    static const struct { const char *n; int k; } t[] = { { "suspended_by_a_thread.resumed_after_300_ms", 0 }, { "suspended_by_a_thread.that_ends_then", 1 }, { "suspended_by_a_thread.that_calls_ExitProcess(11)", 2 }, { "terminated_by_a_thread.that_calls_ExitProcess(11)", 3 }, { "terminated_by_a_thread.that_ends_then", 4 }, { "terminated_by_a_thread.a_third_waits_in_ExitProcess(13)", 5 }, { "nothing_done.other_threads_run_on", 6 }, { "last_thread_in_a_callback.suspended_from_outside_then_resumed", 10 }, { "last_thread_in_a_callback.terminated_from_outside", 11 } }; int i; (void)arg;
    for (i = 0; i < 9; i++) if (CASE("%s", t[i].n)) { DWORD pid = 0, code; HANDLE p = ex_start(t[i].k, 0, &pid), th; double b = now(); DWORD r; o_[0] = 0; if (t[i].k >= 10) { while (mem->at != 7 && now() - b < 3000) Sleep(1); Sleep(100); SAY("threads in the callback=%d;", threads(pid)); th = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)mem->tid_main); if (t[i].k == 10) { DWORD q = SuspendThread(th); SAY(" SuspendThread=%lX", q); r = WaitForSingleObject(p, 2000); SAY(" 2 s later: %s, step %ld; ResumeThread=%lX", r ? "stands" : "ended", mem->at, ResumeThread(th)); } else { SAY(" TerminateThread=%d", TerminateThread(th, 9)); } }
        r = WaitForSingleObject(p, 4000); GetExitCodeProcess(p, &code); SAY(" %s after %s, step %ld, results %ld %ld %ld", r ? "STANDS" : "ended", now() - b < 1000 ? "less than 1 s" : now() - b < 2500 ? "1 to 2.5 s" : "more", mem->at, mem->a, mem->b, mem->c); if (r) { SAY(" threads=%d", threads(pid)); th = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)mem->tid_main); if (th) { DWORD q = ResumeThread(th); SAY(" ResumeThread from outside=%lX", q); r = WaitForSingleObject(p, 2000); GetExitCodeProcess(p, &code); SAY(" then %s", r ? "stands on" : "ended"); } else SAY(" main thread %lu", GetLastError()); } SAY(" code=%lX", code); if (r) TerminateProcess(p, 0); put_row(); }
}
static void grp_race(int arg)
{
    int k, i; (void)arg;
    for (k = 20; k < 22; k++) if (CASE("%s", k == 20 ? "SuspendThread" : "TerminateThread_then_ExitProcess(11)")) { int n = 0, stand = 0, c7 = 0, c5 = 0, c9 = 0, c11 = 0, oth = 0; double t0 = now(); static const int us[] = { 0, 2, 5, 10, 20, 40, 60, 80, 100, 130, 160, 200, 250, 300, 400, 600, 1000 }; o_[0] = 0;
        for (i = 0; i < 119 && stand < 6 && now() - t0 < 9000; i++) { DWORD pid, code = 0, r; HANDLE p = ex_start(k, us[i % 17], &pid); if (!p) break; n++; r = WaitForSingleObject(p, 700); if (r) { HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)mem->tid_main); stand++; if (stand < 4) { DWORD q = 99; SAY(" [%d us: stands, threads %d, step %ld", us[i % 17], threads(pid), mem->at); if (th) q = ResumeThread(th); r = WaitForSingleObject(p, 6000); GetExitCodeProcess(p, &code); SAY(", ResumeThread from outside %lX: %s %lX]", q, r ? "stands on" : "ends with", code); } TerminateProcess(p, 0); } else { GetExitCodeProcess(p, &code); if (code == 7) c7++; else if (code == 5) c5++; else if (code == 9) c9++; else if (code == 11) c11++; else { oth++; SAY(" [code %lX]", code); } } CloseHandle(p); }
        SAY(" %d starts: code 7 %s, 5 %s, 9 %s, 11 %s, other %d, stands %s (%d %d %d %d %d)", n, c7 ? "yes" : "no", c5 ? "yes" : "no", c9 ? "yes" : "no", c11 ? "yes" : "no", oth, stand ? "yes" : "no", c7, c5, c9, c11, stand); put_row(); }
}
/* ==== recall ==== */
static int nh_calls; static int __cdecl nh_(size_t n) { (void)n; nh_calls++; return 0; }
static void grp_recall(int arg)
{
    static const struct { const char *n; int p; size_t c, s; } t[] = { { "p.0x5", 1, 0, 5 }, { "p.5x0", 1, 5, 0 }, { "NULL.0x5", 0, 0, 5 }, { "NULL.1x100", 0, 1, 100 }, { "p.1x7FFFFFDF", 1, 1, 0x7FFFFFDF }, { "p.1xhalf", 1, 1, ((size_t)-1) / 2 - 100 }, { "p.1xFFF0", 1, 1, (size_t)-16 }, { "p.overflow", 1, (size_t)-1, 16 }, { "p.larger", 1, 3, 100 }, { "p.smaller", 1, 1, 8 } }; int d, i, m; (void)arg;
    for (d = 0; d < 2; d++) for (m = 0; m < 2; m++) for (i = 0; i < 10; i++) if (CASE("%s.%s%s", d ? "ucrtbase" : "msvcrt", t[i].n, m ? ".new_mode_1" : "")) { HMODULE L = LoadLibraryA(d ? "ucrtbase.dll" : "msvcrt.dll"); int *(__cdecl *en)(void) = GET(L, "_errno"); void *(__cdecl *ma)(size_t) = GET(L, "malloc"); void *(__cdecl *rc)(void *, size_t, size_t) = GET(L, "_recalloc"); int(__cdecl * sm)(int) = GET(L, "_set_new_mode"); void *(__cdecl *sh)(int(__cdecl *)(size_t)) = GET(L, d ? "_set_new_handler" : "?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z"); size_t(__cdecl * ms)(void *) = GET(L, "_msize"); HANDLE hp = d ? ((HANDLE(__cdecl *)(void))GET(L, "_get_heap_handle"))() : GetProcessHeap(); BYTE *p, *r; int k, z = 1; DWORD_PTR u; o_[0] = 0; if (!rc) { SAY("no _recalloc"); put_row(); continue; }
        if (!sh && !d) sh = GET(L, "?_set_new_handler@@YAP6AH_K@ZP6AH0@Z@Z"); if (m && sm) { if (sh) sh(nh_); else SAY("[no _set_new_handler] "); sm(1); } if (sizeof(void *) == 8 && t[i].s == 0x7FFFFFDF) { SAY("2 GB: not asked in 64 bit"); put_row(); continue; } p = t[i].p ? ma(50) : NULL; if (p) memset(p, 0x5A, 50); *en() = 1234; g_exc = 0; r = NULL; SetLastError(SEED); TRY r = rc(p, t[i].c, t[i].s); CATCH if (g_exc) SAY("EXC:%08lX", (unsigned long)g_exc); else SAY("%s", !r ? "NULL" : r == p ? "the same block" : "a block"); g_exc = 0; SAY(" errno %d handler called %d", *en(), nh_calls); if (r) { SAY(" size %lu", (unsigned long)ms(r)); for (k = 50; k < (int)(t[i].c * t[i].s); k++) z &= !r[k]; SAY(" rest zero=%d", z); } u = p ? (DWORD_PTR)HeapSize(hp, 0, p) : 0; if (p && r != p) SAY(" p afterwards: %s", u == (DWORD_PTR)-1 ? "not a block" : u == 50 ? "50 bytes" : "another size"); put_row(); NEXT_PROCESS(); }
}
/* ==== thr ==== a tiny program of the other bitness; its function at +40h gives back argument + 1 */
static void grp_thr(int arg)
{
    int other = sizeof(void *) == 4, k; WCHAR f[MAX_PATH]; static const char *const fn[] = { "Sleep" }; BYTE c[0x60]; STARTUPINFOW si; PROCESS_INFORMATION pi; ULONGLONG base = other ? 0x140000000ULL : 0x10000000ULL; (void)arg; memset(c, 0xCC, sizeof c);
    if (other) { static const BYTE a[] = { 0x48, 0x83, 0xEC, 0x28, 0xB9, 0xE8, 3, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0xEB, 0xF3 }; memcpy(c, a, sizeof a); *(LONG *)(c + 11) = PE_IAT - 0x1000 - 15; { static const BYTE b[] = { 0x8D, 0x41, 1, 0xC3 }; memcpy(c + 0x40, b, 4); } } else { static const BYTE a[] = { 0x68, 0xE8, 3, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0xEB, 0xF3 }; memcpy(c, a, sizeof a); *(DWORD *)(c + 7) = (DWORD)base + PE_IAT; { static const BYTE b[] = { 0x8B, 0x44, 0x24, 4, 0x40, 0xC2, 4, 0 }; memcpy(c + 0x40, b, 8); } }
    path_in(f, L"other.exe"); mkpe(f, other, 0, base, c, sizeof c, "kernel32.dll", fn, 1, NULL, NULL, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(f, NULL, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) memset(&pi, 0, sizeof pi); Sleep(300);
    for (k = 0; k < 8; k++) if (CASE("%s.%s", other ? "32_to_64" : "64_to_32", k == 0 ? "CreateRemoteThread" : k == 1 ? "CreateRemoteThread.suspended" : k == 2 ? "NtCreateThreadEx" : k == 3 ? "NtCreateThreadEx.suspended" : k == 4 ? "RtlCreateUserThread" : k == 5 ? "CreateRemoteThreadEx" : k == 6 ? "contexts_of_its_first_thread" : "VirtualAllocEx_and_ReadProcessMemory")) { HANDLE h = NULL; DWORD id = 0, code = 0, w; LONG st; void *fnp = (void *)(ULONG_PTR)(base + 0x1040); o_[0] = 0; if (!pi.hProcess) { SAY("the other program did not start"); put_row(); continue; }
        if (k == 7) { void *a; char b[4]; SIZE_T g = 0; PCALL(VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT, PAGE_READWRITE)); a = (void *)(ULONG_PTR)g_ret; SAY("VirtualAllocEx=%s/%lu", a ? "yes" : "NULL", a ? 0 : g_err); YES("ReadProcessMemory", ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)base, b, 2, &g)); put_row(); continue; }
        if (k == 6) h = pi.hThread; else if (k < 2) { PCALL(CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)fnp, (void *)7, k == 1 ? CREATE_SUSPENDED : 0, &id)); h = (HANDLE)(ULONG_PTR)g_ret; SAY("%s/%lu id=%s", h ? "handle" : "NULL", h ? 0 : g_err, id ? "given" : "0"); } else if (k == 5) { PCALL(CreateRemoteThreadEx(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)fnp, (void *)7, 0, NULL, &id)); h = (HANDLE)(ULONG_PTR)g_ret; SAY("%s/%lu id=%s", h ? "handle" : "NULL", h ? 0 : g_err, id ? "given" : "0"); } else if (k < 4) { st = NT(LONG, "NtCreateThreadEx", HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *)(&h, THREAD_ALL_ACCESS, NULL, pi.hProcess, fnp, (void *)7, k == 3, 0, 0, 0, NULL); SAY("%08lX", (unsigned long)st); } else { ULONG_PTR cid[2]; st = NT(LONG, "RtlCreateUserThread", HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, ULONG_PTR *)(pi.hProcess, NULL, 0, 0, 0, 0, fnp, (void *)7, &h, cid); SAY("%08lX", (unsigned long)st); }
        if (h) { if (k == 1 || k == 3 || k == 6) { static union { CONTEXT c; BYTE b[4096]; LONGLONG a[512]; } u; if (k == 6) SAY("SuspendThread=%lX", SuspendThread(h)); memset(&u, 0, sizeof u); { CONTEXT *q = (CONTEXT *)(((ULONG_PTR)u.b + 15) & ~(ULONG_PTR)15); q->ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS; YES("; GetThreadContext", GetThreadContext(h, q));
#ifdef _WIN64
                SAY("(cs %X %s, rcx %s rdx %s)", q->SegCs, q->Rip == (ULONG_PTR)fnp ? "at the function" : q->Rip > 0xFFFFFFFFULL ? "above 4 GB" : "below 4 GB", q->Rcx == (ULONG_PTR)fnp ? "function" : "other", q->Rdx == 7 ? "7" : "other"); { WOW64_CONTEXT x; memset(&x, 0, sizeof x); x.ContextFlags = WOW64_CONTEXT_FULL; YES("Wow64GetThreadContext", Wow64GetThreadContext(h, &x)); SAY("(cs %lX, eip %s, eax %s, ebx %s)", x.SegCs, x.Eip == (DWORD)(ULONG_PTR)fnp ? "at the function" : x.Eip ? "elsewhere" : "0", x.Eax == (DWORD)(ULONG_PTR)fnp ? "function" : "other", x.Ebx == 7 ? "7" : "other"); }
#else
                SAY("(cs %lX, eip %s, eax %s, ebx %s)", q->SegCs, q->Eip == (DWORD)fnp ? "at the function" : q->Eip ? "elsewhere" : "0", q->Eax == (DWORD)fnp ? "function" : "other", q->Ebx == 7 ? "7" : "other");
#endif
                } ResumeThread(h); } if (k != 6) { w = WaitForSingleObject(h, 1500); GetExitCodeThread(h, &code); SAY("; %s code=%lX", w ? "runs on" : "ended", code); CloseHandle(h); } { DWORD pc = 0; GetExitCodeProcess(pi.hProcess, &pc); SAY("; the program %s", pc == STILL_ACTIVE ? "lives" : "is gone"); } } put_row(); }
    if (pi.hProcess) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); }
}
/* ==== tail ==== */
static void grp_tail(int arg)
{
    int k; WCHAR f[MAX_PATH]; static const BYTE c[] = { 0xB8, 1, 0, 0, 0, 0xC3 }; static BYTE big[1 << 20]; (void)arg; path_in(f, L"tail.dll"); memset(big, 0xAB, sizeof big); mkpe(f, sizeof(void *) == 8, 1, 0x20000000, c, sizeof c, NULL, NULL, 0, "tail.dll", "f", 0x1000); { HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD w; SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, big, sizeof big, &w, NULL); CloseHandle(h); }
    for (k = 0; k < 5; k++) { static const DWORD fl[] = { 2, 0x20, 0x40, 1, 0 }; if (CASE("flags_%lX", fl[k])) { HMODULE m; BYTE *b; MEMORY_BASIC_INFORMATION i; int j; o_[0] = 0; PCALL(LoadLibraryExW(f, NULL, fl[k])); m = (HMODULE)(ULONG_PTR)g_ret; SAY("%s/%lu low bits %X", m ? "yes" : "NULL", m ? 0 : g_err, (unsigned)((ULONG_PTR)m & 3)); b = (BYTE *)((ULONG_PTR)m & ~(ULONG_PTR)3); if (m) { for (j = 0; j < 4; j++) { static const DWORD at[] = { 0x200, 0x2200, 0x2200 + 0x80000, 0x2200 + 0xFFFFF }; volatile DWORD v = 0; g_exc = 0; TRY v = b[at[j]]; CATCH if (g_exc) SAY(" +%lX: EXC", at[j]); else SAY(" +%lX: %02lX", at[j], (unsigned long)v); g_exc = 0; } for (j = 0; j < 4; j++) { BYTE *q = j ? (BYTE *)i.BaseAddress + i.RegionSize : b; if (!VirtualQuery(q, &i, sizeof i) || i.AllocationBase != b) break; SAY(" region +%lX size %lX protect %lX type %lX", (unsigned long)((BYTE *)i.BaseAddress - b), (unsigned long)i.RegionSize, i.Protect, i.Type); } FreeLibrary(m); } put_row(); } }
}
/* ==== room ==== */
static DWORD WINAPI idle(void *x) { WaitForSingleObject(x, INFINITE); return 0; }
static void grp_room(int arg)
{
    if (sizeof(void *) == 8) { if (CASE("x64")) SKIPROW("x86 only"); return; } (void)arg;
    if (CASE("32_threads")) { HANDLE e = CreateEventW(NULL, 1, 0, NULL), h[32]; MEMORYSTATUSEX a, b; int i; o_[0] = 0; a.dwLength = b.dwLength = sizeof a; h[0] = CreateThread(NULL, 0, idle, e, 0, NULL); Sleep(20); GlobalMemoryStatusEx(&a); for (i = 1; i < 32; i++) h[i] = CreateThread(NULL, 0, idle, e, 0, NULL); Sleep(100); GlobalMemoryStatusEx(&b); SAY("%llu KB per thread", (a.ullAvailVirtual - b.ullAvailVirtual) / 1024 / 31); SetEvent(e); for (i = 0; i < 32; i++) { WaitForSingleObject(h[i], 1000); CloseHandle(h[i]); } GlobalMemoryStatusEx(&b); SAY("; after their end %lld KB more than before", (LONGLONG)(b.ullAvailVirtual - a.ullAvailVirtual) / 1024); put_row(); }
    if (CASE("until_it_fails")) { HANDLE e = CreateEventW(NULL, 1, 0, NULL), h; int i; DWORD er = 0; o_[0] = 0; if (getenv("Q1440_THROWAWAY")) { SAY("not on the user's computer"); put_row(); return; } for (i = 0; i < 3000; i++) { h = CreateThread(NULL, 0, idle, e, 0, NULL); if (!h) { er = GetLastError(); break; } CloseHandle(h); } SAY("%d threads, then %lu", i, er); put_row(); NEXT_PROCESS(); }
}
/* ==== mmx ==== */
#ifndef _WIN64
#ifdef _MSC_VER
static ULONGLONG mm_in[8], mm_out[8]; static BYTE fenv_[108];
#pragma warning(disable : 4799)
static void mm_load(void) { __asm { movq mm0, qword ptr mm_in[0]
    movq mm1, qword ptr mm_in[8]
    movq mm2, qword ptr mm_in[16]
    movq mm3, qword ptr mm_in[24]
    movq mm4, qword ptr mm_in[32]
    movq mm5, qword ptr mm_in[40]
    movq mm6, qword ptr mm_in[48]
    movq mm7, qword ptr mm_in[56] } } static void mm_save(void) { __asm { lea eax, fenv_
    fnstenv [eax]
    movq qword ptr mm_out[0], mm0
    movq qword ptr mm_out[8], mm1
    movq qword ptr mm_out[16], mm2
    movq qword ptr mm_out[24], mm3
    movq qword ptr mm_out[32], mm4
    movq qword ptr mm_out[40], mm5
    movq qword ptr mm_out[48], mm6
    movq qword ptr mm_out[56], mm7
    emms
    fninit } }
#else
static ULONGLONG __attribute__((used)) mm_in[8]; static volatile ULONGLONG __attribute__((used)) mm_out[8]; static volatile BYTE __attribute__((used)) fenv_[108];
static void mm_load(void) { __asm__ volatile("movq _mm_in,%mm0; movq _mm_in+8,%mm1; movq _mm_in+16,%mm2; movq _mm_in+24,%mm3; movq _mm_in+32,%mm4; movq _mm_in+40,%mm5; movq _mm_in+48,%mm6; movq _mm_in+56,%mm7"); }
static void mm_save(void) { __asm__ volatile("fnstenv _fenv_; movq %mm0,_mm_out; movq %mm1,_mm_out+8; movq %mm2,_mm_out+16; movq %mm3,_mm_out+24; movq %mm4,_mm_out+32; movq %mm5,_mm_out+40; movq %mm6,_mm_out+48; movq %mm7,_mm_out+56; emms; fninit"); }
#endif
static void grp_mmx(int arg)
{
    static const char *const n[] = { "Ellipse", "RoundRect", "Pie", "AngleArc", "PolyBezier", "Rectangle.world_transform", "Arc", "Chord", "Ellipse.wide_pen", "TextOut", "StretchBlt", "LineTo" }; BITMAPINFO bi; int k, q, i; static DWORD *px[2]; HDC dc[2]; (void)arg; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 100; bi.bmiHeader.biHeight = -100; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; for (i = 0; i < 8; i++) mm_in[i] = 0x1122334455667700ULL + (unsigned)i;
    for (q = 0; q < 2; q++) { dc[q] = CreateCompatibleDC(NULL); SelectObject(dc[q], CreateDIBSection(dc[q], &bi, 0, (void **)&px[q], NULL, 0)); SelectObject(dc[q], GetStockObject(GRAY_BRUSH)); SetGraphicsMode(dc[q], GM_ADVANCED); }
    for (k = 0; k < 12; k++) if (CASE("%s", n[k])) { BOOL r[2]; int diff = 0, some = 0, kept = 0; POINT z[4] = { { 5, 5 }, { 40, 90 }, { 70, 10 }, { 95, 80 } }; o_[0] = 0; for (q = 0; q < 2; q++) { HDC d = dc[q]; XFORM x = { 0.9f, 0.3f, -0.3f, 0.9f, 20.5f, 3.25f }; HPEN pen = NULL; memset(px[q], 0xFF, 40000); if (k == 10) for (i = 0; i < 10000; i++) px[q][i] = (DWORD)i * 0x10305; if (k == 5) SetWorldTransform(d, &x); if (k == 8) { pen = CreatePen(PS_SOLID, 7, RGB(200, 0, 0)); SelectObject(d, pen); } MoveToEx(d, 3, 4, NULL); GdiFlush(); if (q) mm_load(); switch (k) { case 0: case 8: r[q] = Ellipse(d, 5, 5, 90, 70); break; case 1: r[q] = RoundRect(d, 5, 5, 90, 70, 20, 30); break; case 2: r[q] = Pie(d, 5, 5, 90, 70, 90, 10, 10, 60); break; case 3: r[q] = AngleArc(d, 50, 50, 30, 30.0f, 200.0f); break; case 4: r[q] = PolyBezier(d, z, 4); break; case 5: r[q] = Rectangle(d, 10, 10, 60, 50); break; case 6: r[q] = Arc(d, 5, 5, 90, 70, 90, 10, 10, 60); break; case 7: r[q] = Chord(d, 5, 5, 90, 70, 90, 10, 10, 60); break; case 9: r[q] = TextOutA(d, 5, 20, "MMX 1440", 8); break; case 10: r[q] = StretchBlt(d, 0, 0, 90, 77, d, 0, 0, 30, 31, SRCCOPY); break; default: r[q] = LineTo(d, 90, 61); } if (q) mm_save(); GdiFlush(); if (k == 5) ModifyWorldTransform(d, NULL, MWT_IDENTITY); if (pen) DeleteObject(SelectObject(d, GetStockObject(BLACK_PEN))); }
        for (i = 0; i < 10000; i++) { diff += px[0][i] != px[1][i]; some += px[0][i] != 0xFFFFFFFF; } for (i = 0; i < 8; i++) kept += mm_out[i] == mm_in[i]; SAY("results %d %d, drawn %s, other pixels than without MMX %d, MM registers kept %d of 8, tag word %04X status %04X", r[0], r[1], some ? "yes" : "nothing", diff, kept, *(WORD *)(ULONG_PTR)(fenv_ + 8), *(WORD *)(ULONG_PTR)(fenv_ + 4)); put_row(); }
}
#else
static void grp_mmx(int arg) { (void)arg; if (CASE("x64")) SKIPROW("x86 only"); }
#endif
static const Group groups[] = { { "pos", grp_pos, 0, 0, 8000 }, { "num", grp_num, 0, 0, 20000 }, { "exit", grp_exit, 0, 0, 30000 }, { "race", grp_race, 0, 0, 24000 }, { "recall", grp_recall, 0, 0, 15000 }, { "thr", grp_thr, 0, 0, 12000 }, { "tail", grp_tail, 0, 0, 6000 }, { "room", grp_room, 0, 0, 8000 }, { "mmx", grp_mmx, 0, 0, 6000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; if (argc == 4 && !strcmp(argv[1], "ex_")) return ex_child(atoi(argv[2]), atoi(argv[3])); return frame_main(argc, argv, groups, 9, "q1440i386"); }
