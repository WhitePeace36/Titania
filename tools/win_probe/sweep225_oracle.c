/*
 * sweep225_oracle.c - suite "q1440stack": question 295, the stack of a thread and what a program finds after it has wiped it.
 *   Copies of this program with other stack sizes in the header, and with their entry point on my_entry, run as children ("stk295 ...").
 *   place    TLS callback, entry point, main, DllMain and a new thread: distances between StackBase and the stack pointer, what lies between,
 *            the regions of the whole reservation. The DLL is a copy of this program with the DLL bit and my_dllmain as entry point
 *   wipe     the entry point, main or a new thread sets everything from StackBase down to its own stack pointer to zero and goes on:
 *            printf, a file, a thread, exceptions, LoadLibrary, OutputDebugString, an APC; then ExitProcess, a return, or an uncaught exception
 * A child writes its lines as it goes, so the last line shows how far it came. Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#include <intrin.h>
#pragma intrinsic(_AddressOfReturnAddress)
#define ENTRY_SP() ((BYTE *)_AddressOfReturnAddress())
#define NOINL __declspec(noinline)
#pragma section(".CRT$XLB", read)
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:q_tls")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_q_tls")
#endif
#define TLS_SLOT __declspec(allocate(".CRT$XLB"))
#else
#define ENTRY_SP() ((BYTE *)__builtin_dwarf_cfa() - sizeof(void *))
#define NOINL __attribute__((noinline))
#define TLS_SLOT __attribute__((section(".CRT$XLB"), used))
#endif
#define W sizeof(void *)
typedef int (__cdecl *Fmt)(char *, size_t, const char *, ...);
static Fmt s_fmt; static HANDLE s_out; static char s_buf[6000]; static int s_n;
static BYTE *s_base, *s_limit, *s_bottom, *volatile s_sp; static char *s_arg;
#define P(...) do { int k_ = s_fmt(s_buf + s_n, sizeof s_buf - 2 - s_n, __VA_ARGS__); if (k_ > 0) s_n += k_; } while (0)
static NOINL void flush_line(void) { DWORD w; s_buf[s_n++] = '\n'; WriteFile(s_out, s_buf, (DWORD)s_n, &w, NULL); s_n = 0; }
static char *after(const char *hay, const char *nd) { for (; *hay; hay++) { const char *a = hay, *b = nd; while (*b && *a == *b) { a++; b++; } if (!*b) return (char *)a; } return NULL; }
/* 0: not a child of this program */
static NOINL int s_init(void) { if (!s_fmt) { s_arg = after(GetCommandLineA(), " stk295 "); if (!s_arg) return 0; s_fmt = (Fmt)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "_snprintf"); s_out = GetStdHandle(STD_OUTPUT_HANDLE); } return s_fmt != NULL; }
static NOINL void teb(void) { NT_TIB *t = (NT_TIB *)NtCurrentTeb(); s_base = t->StackBase; s_limit = t->StackLimit; s_bottom = *(BYTE **)((BYTE *)t + (W == 8 ? 0x1478 : 0xE0C)); }
static struct { const WCHAR *n; char c; BYTE *a, *e; } s_mod[] = { { L"ntdll.dll", 'N', 0, 0 }, { L"kernel32.dll", 'K', 0, 0 }, { L"kernelbase.dll", 'B', 0, 0 }, { NULL, 'E', 0, 0 } };
static NOINL char kind(ULONG_PTR v) { int i; BYTE *p = (BYTE *)v, *t = (BYTE *)NtCurrentTeb(), *peb = *(BYTE **)(t + (W == 8 ? 0x60 : 0x30)); if (!v) return '.'; if (p >= s_bottom && p < s_base) return 'S'; if (p == s_base) return 'T'; for (i = 0; i < 4; i++) { if (!s_mod[i].a) { HMODULE h = GetModuleHandleW(s_mod[i].n); if (!h) continue; s_mod[i].a = (BYTE *)h; s_mod[i].e = (BYTE *)h + ((IMAGE_NT_HEADERS *)((BYTE *)h + ((IMAGE_DOS_HEADER *)h)->e_lfanew))->OptionalHeader.SizeOfImage; } if (p >= s_mod[i].a && p < s_mod[i].e) return s_mod[i].c; } if (p >= t && p < t + 0x2000) return 'I'; if (p >= peb && p < peb + 0x1000) return 'P'; return 'x'; }
static NOINL void regions(void)
{
    MEMORY_BASIC_INFORMATION m; BYTE *p = s_bottom; int i; P(" regions(from the lowest address up; size:state:protection:type):");
    for (i = 0; i < 12 && p < s_base && VirtualQuery(p, &m, sizeof m) == sizeof m; i++) { P(" %lX:%s:%lX:%s", (unsigned long)m.RegionSize, m.State == MEM_COMMIT ? "COMMIT" : m.State == MEM_RESERVE ? "RESERVE" : "FREE", m.Protect, m.Type == MEM_PRIVATE ? "PRIVATE" : m.Type == MEM_MAPPED ? "MAPPED" : m.Type ? "IMAGE" : "0"); if (m.Protect & PAGE_GUARD) P("(guard, its end %ld from StackLimit)", (long)(p + m.RegionSize - s_limit)); if (i == 0) P("(AllocationBase %s AllocationProtect %lX)", m.AllocationBase == s_bottom ? "is_DeallocationStack" : "differs", m.AllocationProtect); p += m.RegionSize; } if (p != s_base) P(" the last one ends %ld above StackBase", (long)(p - s_base));
}
/* the place of a stack pointer, and a map of the words from StackBase down to it */
static NOINL void measure(const char *place, BYTE *sp)
{
    ULONG_PTR *w; size_t nz = 0; unsigned cnt[128]; BYTE *b; char last = 0; int run = 0, i; teb(); for (i = 0; i < 128; i++) cnt[i] = 0; for (b = sp; b < s_base; b++) nz += *b != 0; for (w = (ULONG_PTR *)s_base - 1; (BYTE *)w >= sp; w--) cnt[(int)kind(*w)]++;
    P("@%s|StackBase-sp=%lX sp_mod_16=%d StackBase-StackLimit=%lX StackBase-DeallocationStack=%lX StackBase_mod_64K=%lX DeallocationStack_mod_64K=%lX; between sp and StackBase: words=%lu bytes_not_zero=%lu into_the_stack=%u StackBase_itself=%u into_ntdll=%u into_kernel32=%u into_kernelbase=%u into_the_program=%u into_PEB_or_TEB=%u;", place, (unsigned long)(s_base - sp), (int)((ULONG_PTR)sp & 15), (unsigned long)(s_base - s_limit), (unsigned long)(s_base - s_bottom), (unsigned long)((ULONG_PTR)s_base & 0xffff), (unsigned long)((ULONG_PTR)s_bottom & 0xffff), (unsigned long)((s_base - sp) / W), (unsigned long)nz, cnt['S'], cnt['T'], cnt['N'], cnt['K'], cnt['B'], cnt['E'], cnt['P'] + cnt['I']);
#ifndef _WIN64
    { ULONG_PTR r = __readfsdword(0); P(" records at fs:[0]:"); for (i = 0; i < 8 && r != 0xffffffffu; i++) { if (r < (ULONG_PTR)s_bottom || r >= (ULONG_PTR)s_base) { P(" outside_the_stack"); break; } P(" StackBase-%lX(handler %c, next %s)", (unsigned long)((ULONG_PTR)s_base - r), kind(((ULONG_PTR *)r)[1]), ((ULONG_PTR *)r)[0] == 0xffffffffu ? "FFFFFFFF" : "another"); r = ((ULONG_PTR *)r)[0]; } P(";"); }
#endif
    regions(); P("; words from StackBase down:"); for (w = (ULONG_PTR *)s_base - 1; (BYTE *)w >= sp - W; w--) { char c = (BYTE *)w >= sp ? kind(*w) : 0; if (c == last) run++; else { if (last && s_n < 4000) P(run > 1 ? " %c*%d" : " %c", last, run); last = c; run = 1; } } flush_line();
}

/* ==== what the program does after the wipe ==== */
static NOINL void wipe(BYTE *from) { volatile BYTE *p; teb(); for (p = from; p < (volatile BYTE *)s_base; p++) *p = 0; }
static DWORD WINAPI s_thread7(void *p) { (void)p; return 7; }
static volatile LONG s_apc, s_veh; static void CALLBACK s_apcf(ULONG_PTR p) { s_apc = (LONG)p; }
static LONG CALLBACK s_vehf(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH; s_veh++; return EXCEPTION_CONTINUE_EXECUTION; }
static LONG WINAPI s_top(EXCEPTION_POINTERS *e) { P("=the top-level filter runs, code %08lX", e->ExceptionRecord->ExceptionCode); flush_line(); ExitProcess(77); }
static NOINL int frames(void)
{
    void *v[62]; int n = RtlCaptureStackBackTrace(0, 62, v, NULL); P(" RtlCaptureStackBackTrace=%d", n);
#ifdef _WIN64
    { CONTEXT c; int k = 0; const char *why = "60"; RtlCaptureContext(&c); teb(); for (; k < 60; k++) { ULONG64 ib, est; void *hd; RUNTIME_FUNCTION *f; if (!c.Rip) { why = "Rip_0"; break; } if (c.Rsp < (ULONG64)s_bottom || c.Rsp >= (ULONG64)s_base) { why = "Rsp_outside"; break; } f = RtlLookupFunctionEntry(c.Rip, &ib, NULL); if (!f) { c.Rip = *(ULONG64 *)c.Rsp; c.Rsp += 8; } else RtlVirtualUnwind(0, ib, c.Rip, f, &c, &hd, &est, NULL); } P(" RtlVirtualUnwind=%d ended_by=%s rest_of_the_stack=%lX", k, why, (unsigned long)((ULONG64)s_base - c.Rsp)); }
#endif
    return n;
}
#ifdef _MSC_VER
static NOINL int caught(int av) { int r = 0; __try { if (av) *(volatile int *)(ULONG_PTR)(av - 1) = 1; else RaiseException(0xE0001441, 0, 0, NULL); } __except (EXCEPTION_EXECUTE_HANDLER) { r = 1; } return r; }
#elif !defined _WIN64
static volatile int s_rec; static EXCEPTION_DISPOSITION __cdecl s_recf(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; (void)r; s_rec++; return ExceptionContinueExecution; }
static NOINL int caught(int av) { ULONG_PTR rec[2]; if (av) return -1; s_rec = 0; rec[0] = __readfsdword(0); rec[1] = (ULONG_PTR)s_recf; __writefsdword(0, (DWORD)(ULONG_PTR)rec); RaiseException(0xE0001441, 0, 0, NULL); __writefsdword(0, (DWORD)rec[0]); return s_rec; }
#else
static NOINL int caught(int av) { (void)av; return -1; }
#endif
static NOINL int deep(int n) { volatile BYTE b[4096]; b[0] = (BYTE)n; b[4095] = 1; return n ? deep(n - 1) + b[4095] : b[0]; }
static NOINL void go_on(void)
{
    WCHAR t[MAX_PATH], f[MAX_PATH]; HANDLE h; DWORD n = 0, c = 0; char b[8] = ""; int (__cdecl *pf)(const char *, ...); int (__cdecl *fl)(void *); HMODULE m;
    P("=frames:"); frames(); flush_line(); pf = GET(GetModuleHandleW(L"msvcrt.dll") ? GetModuleHandleW(L"msvcrt.dll") : LoadLibraryW(L"msvcrt.dll"), "printf"); fl = GET(GetModuleHandleW(L"msvcrt.dll"), "fflush"); if (pf) { pf("=printf %d %s %.1f\n", 1, "text", 1.5); fl(NULL); }
    GetTempPathW(MAX_PATH, t); GetTempFileNameW(t, L"q29", 0, f); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); WriteFile(h, "abc", 3, &n, NULL); SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, b, 3, &n, NULL); CloseHandle(h); P("=file %s", b); flush_line();
    h = CreateThread(NULL, 0, s_thread7, NULL, 0, NULL); WaitForSingleObject(h, 5000); GetExitCodeThread(h, &c); CloseHandle(h); P("=thread %lu", c); flush_line();
    { void *v = AddVectoredExceptionHandler(1, s_vehf); RaiseException(0xE0001440, 0, 0, NULL); RemoveVectoredExceptionHandler(v); P("=vectored %ld", s_veh); flush_line(); } P("=caught %d", caught(0)); flush_line(); P("=caught_access_violation %d", caught(1)); flush_line();
    m = LoadLibraryW(L"winmm.dll"); P("=LoadLibrary %d", m != NULL); flush_line(); FreeLibrary(m); OutputDebugStringA("q295"); P("=OutputDebugString"); flush_line(); QueueUserAPC(s_apcf, GetCurrentThread(), 5); SleepEx(0, TRUE); P("=APC %ld", s_apc); flush_line(); P("=100_pages_deeper %d", deep(100)); flush_line();
}
/* the letters behind stk295: who (e entry, t thread, m main), how (0 no wipe, 1 above the return address, 2 with the return address), end */
static NOINL void finish(int end)
{
    if (end == 'x') { P("=ExitProcess"); flush_line(); ExitProcess(42); } if (end == 'r') { P("=return"); flush_line(); return; } if (end == 'f') SetUnhandledExceptionFilter(s_top); if (end == 'c') { P("=caught_only %d", caught(0)); flush_line(); ExitProcess(42); }
    P("=uncaught"); flush_line(); RaiseException(0xE0001443, 0, 0, NULL); P("=went on behind the uncaught exception"); flush_line(); ExitProcess(43);
}
static NOINL void job(BYTE *sp) { if (s_arg[1] != '0') wipe(s_arg[1] == '2' ? sp : sp + W); if (s_arg[2] == 'R') return; if (s_arg[2] != 'c') go_on(); finish(s_arg[2]); }
static NOINL DWORD WINAPI s_threadw(void *p) { s_sp = ENTRY_SP(); (void)p; job(s_sp); return 43; }
static NOINL DWORD WINAPI s_threadm(void *p) { s_sp = ENTRY_SP(); measure((const char *)p, s_sp); return 0; }
static DWORD my_entry(void)
{
    s_sp = ENTRY_SP(); if (!s_init()) return 1;
    if (s_arg[0] == 'E') { measure("entry_point", s_sp); P("=frames at the entry point:"); frames(); flush_line(); ExitProcess(42); }
    if (s_arg[0] == 'e') { job(s_sp); return 42; }
    return 1;
}
static BOOL WINAPI my_dllmain(HINSTANCE h, DWORD why, void *res)
{
    s_sp = ENTRY_SP(); (void)h; if (!s_init()) return TRUE; if (why == DLL_PROCESS_ATTACH) measure(res ? "DllMain_process_attach_static" : after(GetCommandLineA(), " intls") && !GetEnvironmentVariableA("q295main", NULL, 0) ? "DllMain_process_attach_from_the_TLS_callback" : "DllMain_process_attach_from_main", s_sp); else if (why == DLL_THREAD_ATTACH) measure("DllMain_thread_attach", s_sp); return TRUE;
}
static NOINL void load_dll(void) { WCHAR p[MAX_PATH], *b; GetModuleFileNameW(NULL, p, MAX_PATH); b = p; { WCHAR *q; for (q = p; *q; q++) if (*q == '\\') b = q + 1; } b[0] = 'd'; b[1] = 'l'; b[2] = 'l'; if (!LoadLibraryW(p)) { P("@DllMain_load|error=%lu", GetLastError()); flush_line(); } }
static void WINAPI tls_cb(void *h, DWORD why, void *res)
{
    BYTE *sp = ENTRY_SP(); (void)res; if (h != (void *)GetModuleHandleW(NULL) || !s_init() || s_arg[0] != 'M') return;
    if (why == DLL_PROCESS_ATTACH) { s_sp = sp; measure("TLS_callback_process_attach", s_sp); if (after(s_arg, " intls")) load_dll(); } else if (why == DLL_THREAD_ATTACH) { s_sp = sp; measure("TLS_callback_thread_attach", s_sp); }
}
TLS_SLOT const PIMAGE_TLS_CALLBACK q_tls = tls_cb;
static int child_main(BYTE *sp)
{
    DWORD c = 0; HANDLE h; if (!s_init()) return 1;
    if (s_arg[0] == 'M') { measure("main", sp); P("=frames in main:"); frames(); flush_line(); SetEnvironmentVariableA("q295main", "1"); if (!after(s_arg, " intls")) load_dll(); h = CreateThread(NULL, 0, s_threadm, "thread_CreateThread", 0, NULL); WaitForSingleObject(h, 9000); h = CreateThread(NULL, 0x20000, s_threadm, "thread_CreateThread_commit_128K", 0, NULL); WaitForSingleObject(h, 9000); h = CreateThread(NULL, 0x300000, s_threadm, "thread_CreateThread_reserve_3M", STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); WaitForSingleObject(h, 9000); return 42; }
    if (s_arg[0] == 'm') { job(sp); return 42; }
    h = CreateThread(NULL, 0, s_threadw, NULL, 0, NULL); if (WaitForSingleObject(h, 20000)) { P("=the thread did not end"); flush_line(); } GetExitCodeThread(h, &c); P("=thread_exit_code %lu", c); flush_line(); return 44;
}

/* ==== the parent ==== */
typedef struct { HANDLE p, rd; char key[80]; DWORD err; } Kid;
static Kid kid[96]; static int kids;
static int variant(const WCHAR *to, SIZE_T reserve, SIZE_T commit, void *entry, int dll)
{
    WCHAR own[MAX_PATH]; IMAGE_DOS_HEADER d; IMAGE_NT_HEADERS n; HANDLE h; DWORD k; GetModuleFileNameW(NULL, own, MAX_PATH); if (!CopyFileW(own, to, FALSE)) return 0; h = CreateFileW(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; if (!ReadFile(h, &d, sizeof d, &k, NULL)) return 0; SetFilePointer(h, d.e_lfanew, NULL, FILE_BEGIN); if (!ReadFile(h, &n, sizeof n, &k, NULL)) return 0;
    if (reserve) n.OptionalHeader.SizeOfStackReserve = reserve; if (commit) n.OptionalHeader.SizeOfStackCommit = commit; if (entry) n.OptionalHeader.AddressOfEntryPoint = (DWORD)((BYTE *)entry - (BYTE *)GetModuleHandleW(NULL)); if (dll) n.FileHeader.Characteristics |= IMAGE_FILE_DLL; SetFilePointer(h, d.e_lfanew, NULL, FILE_BEGIN); WriteFile(h, &n, sizeof n, &k, NULL); CloseHandle(h); return 1;
}
static void launch(const WCHAR *exe, const char *arg, const char *key)
{
    WCHAR c[MAX_PATH + 100], a[60]; STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE wr; Kid *k = &kid[kids++]; memset(k, 0, sizeof *k); snprintf(k->key, sizeof k->key, "%s", key); CreatePipe(&k->rd, &wr, &sa, 200000); SetHandleInformation(k->rd, HANDLE_FLAG_INHERIT, 0); MultiByteToWideChar(CP_ACP, 0, arg, -1, a, 60); _snwprintf(c, MAX_PATH + 100, L"\"%ls\" stk295 %ls", exe, a);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = wr; if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { k->p = pi.hProcess; CloseHandle(pi.hThread); } else k->err = GetLastError(); CloseHandle(wr);
}
static const struct { const char *n; SIZE_T r, c; } sv[] = { { "default_stack", 0, 0 }, { "reserve_8M", 8 << 20, 0 }, { "commit_1M", 1 << 20, 1 << 20 }, { "reserve_8M_commit_1M", 8 << 20, 1 << 20 } };
static void files(int v, WCHAR *a, WCHAR *b) { WCHAR n[30]; _snwprintf(n, 30, L"exe_v%d.exe", v); path_in(a, n); _snwprintf(n, 30, L"ent_v%d.exe", v); path_in(b, n); }
static char s_text[60000];
static const char *collect(Kid *k, DWORD *code, double *sec, DWORD end) { DWORD n = 0, got = 0; FILETIME c, e, a, b; s_text[0] = 0; if (!k->p) return "not_started"; { LONG left = (LONG)(end - GetTickCount()); if (WaitForSingleObject(k->p, left > 0 ? (DWORD)left : 0)) { TerminateProcess(k->p, 99); WaitForSingleObject(k->p, 2000); *code = 0; *sec = -1; } else { GetExitCodeProcess(k->p, code); GetProcessTimes(k->p, &c, &e, &a, &b); *sec = (double)((((LONGLONG)e.dwHighDateTime << 32) | e.dwLowDateTime) - (((LONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime)) / 1e7; } }
    while (got < sizeof s_text - 1 && PeekNamedPipe(k->rd, NULL, 0, NULL, &n, NULL) && n) { if (n > sizeof s_text - 1 - got) n = (DWORD)(sizeof s_text - 1 - got); if (!ReadFile(k->rd, s_text + got, n, &n, NULL)) break; got += n; } s_text[got] = 0; { char *p; for (p = s_text; *p; p++) if (*p == '\r' || *p == '\t') *p = ' '; } return "ran"; }
static const char *took(double s) { static char b[40]; if (s < 0) return "still_running_after_the_limit(ended_by_the_parent)"; if (s < 4) return "under_4_s"; sprintf(b, "about_%d_s", (int)(s + 0.5)); return b; }
static void grp_place(int arg)
{
    static const char *const pn[] = { "TLS_callback_process_attach", "entry_point", "main", "DllMain_process_attach_from_the_TLS_callback", "DllMain_process_attach_from_main", "DllMain_thread_attach", "TLS_callback_thread_attach", "thread_CreateThread", "thread_CreateThread_commit_128K", "thread_CreateThread_reserve_3M", "frames" }; static char t[4][3][60000]; static DWORD code[4][3]; static int ran[4][3]; int v, i, k; WCHAR a[MAX_PATH], b[MAX_PATH]; DWORD end; IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleW(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleW(NULL))->e_lfanew); (void)arg; kids = 0;
    INFO("header", "SizeOfStackReserve=%lX SizeOfStackCommit=%lX relocations_stripped=%d dynamic_base=%d", (unsigned long)nh->OptionalHeader.SizeOfStackReserve, (unsigned long)nh->OptionalHeader.SizeOfStackCommit, nh->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED, !!(nh->OptionalHeader.DllCharacteristics & 0x40)); INFO("legend", "map: . zero, S into the stack, T StackBase, N ntdll, K kernel32, B kernelbase, E the program, P PEB, I TEB, x another value; *n so many times");
    path_in(a, L"dll_v0.exe"); k = 1; for (v = 0; v < 4; v++) { WCHAR n[20]; _snwprintf(n, 20, L"dll_v%d.exe", v); path_in(a, n); k &= variant(a, 0, 0, (void *)my_dllmain, 1); files(v, a, b); k &= variant(a, sv[v].r, sv[v].c, NULL, 0) && variant(b, sv[v].r, sv[v].c, (void *)my_entry, 0); launch(a, "M", ""); launch(a, "M intls", ""); launch(b, "E", ""); } if (!k) INFO("copies", "failed");
    end = GetTickCount() + 15000; for (v = 0; v < 4; v++) for (i = 0; i < 3; i++) { double s = 0; ran[v][i] = !strcmp(collect(&kid[v * 3 + i], &code[v][i], &s, end), "ran"); strcpy(t[v][i], s_text); }
    for (v = 0; v < 4; v++) for (i = 0; i < 11; i++) if (CASE("%s.%s", sv[v].n, pn[i])) {
        int from = i == 1 ? 2 : i == 3 ? 1 : 0; char key[80], *p, *e; if (i == 10) { char o[600] = ""; for (from = 0; from < 3; from += 2) { p = strstr(t[v][from], "=frames"); if (p) { e = strchr(p, '\n'); if (e) *e = 0; strncat(o, p + 1, 250); strcat(o, "; "); } } g_ret = code[v][0]; g_exc = 0; g_err = SEED; ROW("exit_code_of_the_entry_point_child=%lu %s", code[v][2], o); continue; }
        snprintf(key, sizeof key, "@%s|", pn[i]); p = strstr(t[v][from], key); g_ret = code[v][from]; g_exc = 0; g_err = SEED; if (!p) { p = strstr(t[v][from], "@DllMain_load|"); if (p) { e = strchr(p, '\n'); if (e) *e = 0; } ROW("NOT_REACHED started=%d %s", ran[v][from], p ? p : "no line from there"); continue; } p += strlen(key); e = strchr(p, '\n'); if (e) *e = 0; ROW("%s", p); if (e) *e = '\n';
    }
}
static void grp_wipe(int arg)
{
    static const struct { const char *who, *how, *ends; int from, to; } j[] = { { "et", "012", "xrufc", 0, 1 }, { "m", "01", "xufc", 0, 1 }, { "et", "01", "xr", 1, 4 } }; static const char *const en[] = { "ExitProcess_42", "return", "uncaught_exception", "uncaught_exception_with_a_top_level_filter", "an_exception_caught_at_once_after_the_wipe" }; int x, v, i, r = 0; const char *w, *h, *e; WCHAR a[MAX_PATH], b[MAX_PATH]; DWORD end; (void)arg; kids = 0; for (v = 0; v < 4; v++) { files(v, a, b); variant(a, sv[v].r, sv[v].c, NULL, 0); variant(b, sv[v].r, sv[v].c, (void *)my_entry, 0); }
    for (r = 0; r < 2; r++) { if (r) { end = GetTickCount() + 45000; } else end = 0; i = 0; for (x = 0; x < 3; x++) for (v = j[x].from; v < j[x].to; v++) for (w = j[x].who; *w; w++) for (h = j[x].how; *h; h++) for (e = j[x].ends; *e; e++, i++) {
        char arg_[8], key[170]; if (!r) { sprintf(arg_, "%c%c%c", *w, *h, *e); files(v, a, b); launch(*w == 'e' ? b : a, arg_, ""); continue; }
        snprintf(key, sizeof key, "%s.%s.%s.%s", sv[v].n, *w == 'e' ? "entry_point" : *w == 't' ? "thread" : "main", *h == '0' ? "no_wipe" : *h == '1' ? "wiped_above_the_return_address" : "wiped_with_the_return_address", en[strchr("xrufc", *e) - "xrufc"]);
        if (CASE("%s", key)) { DWORD c = 0; double s = 0; const char *st = collect(&kid[i], &c, &s, end); char *p, o[4000] = ""; for (p = s_text; *p; p++) if (*p == '\n') *p = ' '; snprintf(o, sizeof o, "%.3900s", s_text); g_ret = c; g_exc = 0; g_err = SEED; if (strcmp(st, "ran")) ROW("not_started error=%lu", kid[i].err); else ROW("exit_code=%08lX ended=%s steps: %s", c, took(s), o); }
    } }
}
static const Group groups[] = { { "stack_env", grp_env, 0, 0, 5000 }, { "place", grp_place, 0, 0, 25000 }, { "wipe", grp_wipe, 0, 0, 55000 } };
int main(int argc, char **argv) { BYTE *sp = ENTRY_SP(); if (argc > 1 && !strcmp(argv[1], "stk295")) return child_main(sp); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440stack"); }
