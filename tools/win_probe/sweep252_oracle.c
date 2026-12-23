/*
 * sweep252_oracle.c - suite "q1440guard": questions 306 and 307: guard pages of a program's own on its stack, and how stacks are laid out.
 *   own     a process for each case ("own WHO PLACE OP"): the stack is grown by about 64 KB, then PAGE_GUARD is put on a committed page of it:
 *           the first page above StackLimit, one in the middle, the one just below the stack pointer. Two accesses, by the thread itself, by
 *           another one, by the kernel (ReadFile). Push 22: pages above the stack pointer, in a live buffer and in the frames of callers.
 *   wave_1366  the calls of test_stack_page_guard of tests/wave_1366_loader_seh_ctx_sibs.c, in their order StackLimit and the pages before, after the VirtualProtect and after each access.
 *   thread  CreateThread with small sizes: the pages at the start, an overflow, _resetstkoflw, a second overflow, SetThreadStackGuarantee
 *   main    copies of this program with other stack sizes in the header: the pages of the main thread and of a CreateThread(0) thread
 * Pages are listed from the lowest address of the stack up: r reserved, g committed with PAGE_GUARD, c committed; limit = page number of StackLimit.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <malloc.h>
#ifdef _MSC_VER
#define NI __declspec(noinline)
#else
#define NI __attribute__((noinline))
#endif
#define TIB ((NT_TIB *)NtCurrentTeb())
#define LOWEST (*(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)))
typedef struct { int n, limit, total; struct { char kind; int pages; DWORD prot; } r[14]; } Snap;
static NI void look(Snap *s)      /* no printf here: the stack pointer stands close above the page */
{
    MEMORY_BASIC_INFORMATION m; BYTE *p = LOWEST, *b = p; char k; s->n = 0; s->limit = (int)(((BYTE *)TIB->StackLimit - b) >> 12); s->total = (int)(((BYTE *)TIB->StackBase - b) >> 12);
    while (p < (BYTE *)TIB->StackBase && s->n < 14 && VirtualQuery(p, &m, sizeof m)) { k = m.State == MEM_RESERVE ? 'r' : m.State == MEM_FREE ? 'f' : m.Protect == PAGE_READWRITE ? 'c' : m.Protect == (PAGE_READWRITE | PAGE_GUARD) ? 'g' : '?'; s->r[s->n].kind = k; s->r[s->n].prot = m.Protect; s->r[s->n].pages = (int)(m.RegionSize >> 12); s->n++; p = (BYTE *)m.BaseAddress + m.RegionSize; }
}
static void tell(char *o, const char *what, const Snap *s, const Snap *base) { int i; sprintf(o + strlen(o), " %s:", what); for (i = 0; i < s->n; i++) { sprintf(o + strlen(o), "%s%c%d", i ? "," : "", s->r[i].kind, s->r[i].pages); if (s->r[i].kind == '?') sprintf(o + strlen(o), "(%lX)", s->r[i].prot); } if (base) sprintf(o + strlen(o), "/limit%+d", s->limit - base->limit); else sprintf(o + strlen(o), "/limit=%d_of_%d", s->limit, s->total); }
static NI int grow(int pages) { volatile char b[3600]; b[0] = 1; b[3599] = 1; if (pages > 0) return grow(pages - 1) + b[0]; return b[3599]; }

/* ---- 306, in the process of the case ---- */
static struct { int who, place, op; ULONG_PTR page, sp, live; DWORD old, err, rf[2], rn[2]; BOOL ok; LONG exc[2]; DWORD code[2], kind[2]; int off[2]; ULONG tid[2]; Snap s[4]; } G;
static volatile LONG v_n; static volatile DWORD v_code, v_kind, v_tid; static volatile ULONG_PTR v_at; static BYTE *volatile o_at; static volatile LONG o_go, o_done; static HANDLE o_file; static volatile BYTE sink;
static LONG CALLBACK g_veh(EXCEPTION_POINTERS *e) { const EXCEPTION_RECORD *r = e->ExceptionRecord; if (r->ExceptionCode != 0x80000001 || v_n > 5) return EXCEPTION_CONTINUE_SEARCH; v_n++; v_code = r->ExceptionCode; v_kind = r->NumberParameters ? (DWORD)r->ExceptionInformation[0] : 99; v_at = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0; v_tid = GetCurrentThreadId(); return EXCEPTION_CONTINUE_EXECUTION; }
static DWORD WINAPI o_thread(void *p) { int i; (void)p; for (i = 0; i < 2; i++) { while (o_go <= i) SwitchToThread(); sink = *o_at; o_done = i + 1; } return 0; }
static NI void own_do(void)
{
    BYTE *a; int i; DWORD n = 0; volatile BYTE here = 0; G.sp = (ULONG_PTR)&here & ~(ULONG_PTR)4095; look(&G.s[0]); G.page = G.place == 0 ? (ULONG_PTR)TIB->StackLimit : G.place == 1 ? (((ULONG_PTR)TIB->StackLimit + G.sp) / 2) & ~(ULONG_PTR)4095 : G.place == 2 ? G.sp - 4096 : G.place == 4 ? G.live : G.place >= 5 ? G.sp + (ULONG_PTR)(G.place - 3) * 4096 : (ULONG_PTR)TIB->StackLimit - 4096;
    a = (BYTE *)G.page + 0x800; o_at = a; if (G.place != 3) { G.ok = VirtualProtect((void *)G.page, 4096, PAGE_READWRITE | PAGE_GUARD, &G.old); G.err = GetLastError(); } look(&G.s[1]);
    for (i = 0; i < 2; i++) { v_n = 0; v_code = v_kind = v_tid = 0; v_at = 0; if (G.op == 0) sink = *(volatile BYTE *)a; else if (G.op == 1) *(volatile BYTE *)a = 0x14; else if (G.op == 2) { o_go = i + 1; while (o_done <= i) YieldProcessor(); } else { SetLastError(0); SetFilePointer(o_file, 0, NULL, FILE_BEGIN); G.rf[i] = ReadFile(o_file, a, 1, &n, NULL) ? 0 : GetLastError(); G.rn[i] = n; } G.exc[i] = v_n; G.code[i] = v_code; G.kind[i] = v_kind; G.off[i] = v_at ? (int)(v_at - G.page) : -1; G.tid[i] = v_tid == GetCurrentThreadId(); look(&G.s[2 + i]); }
}
/* the stack pointer near the top of a page, so that the calls of own_do stay in that page and the one below is left alone */
static NI void own_place(void) { volatile char *x = _alloca(16); ULONG_PTR s = (ULONG_PTR)x; x = _alloca((size_t)(((s - 0xF80) & 4095) + 16)); x[0] = 1; own_do(); sink = (BYTE)x[0]; }
/* the page lies in a live buffer of a caller, as in tests/wave_1366 */
static NI int own_live(void) { volatile BYTE buf[12288]; buf[0] = 1; buf[4096] = 2; buf[8192] = 3; G.live = ((ULONG_PTR)buf + 4095) & ~(ULONG_PTR)4095; own_place(); return buf[0] + buf[8192]; }
static NI int own_deep(int n) { volatile char b[3600]; b[0] = 1; b[3599] = 1; if (n) return own_deep(n - 1) + b[0]; own_place(); return b[3599]; }
static DWORD WINAPI own_run(void *p) { (void)p; grow(32); if (G.place == 4) own_live(); else if (G.place >= 5) own_deep(12); else own_place(); return 0; }
static int own_main(char **v)
{
    static char o[3000]; DWORD n; int i; WCHAR f[MAX_PATH], d[MAX_PATH]; DWORD t; G.who = atoi(v[2]); G.place = atoi(v[3]); G.op = atoi(v[4]); if (G.op == 2) { HANDLE h = CreateThread(NULL, 0, o_thread, NULL, 0, &t); SetThreadPriority(h, THREAD_PRIORITY_NORMAL); CloseHandle(h); } if (G.op == 3) { GetTempPathW(MAX_PATH, d); GetTempFileNameW(d, L"q14", 0, f); o_file = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); WriteFile(o_file, "xyz", 3, &n, NULL); }
    AddVectoredExceptionHandler(1, g_veh); if (G.who) { HANDLE h = CreateThread(NULL, 0, own_run, NULL, 0, &t); WaitForSingleObject(h, 8000); } else own_run(NULL);
    sprintf(o, "the_page_is_%+d_pages_from_the_stack_pointer VirtualProtect=%d/%lu old=%lX", (int)((LONG_PTR)(G.page - G.sp) / 4096), G.ok, G.err, G.old);
    for (i = 0; i < 2; i++) { sprintf(o + strlen(o), " | access%d:", i + 1); if (G.exc[i]) sprintf(o + strlen(o), "exception_%08lX*%ld(kind%lu,offset%X,%s)", G.code[i], G.exc[i], G.kind[i], G.off[i], G.tid[i] ? "in_this_thread" : "in_the_other"); else strcat(o, "no_exception"); if (G.op == 3) sprintf(o + strlen(o), " ReadFile_error=%lu,bytes=%lu", G.rf[i], G.rn[i]); }
    strcat(o, " |"); tell(o, "before", &G.s[0], NULL); tell(o, "guard_set", &G.s[1], &G.s[0]); tell(o, "after1", &G.s[2], &G.s[0]); tell(o, "after2", &G.s[3], &G.s[0]); strcat(o, "\n"); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), o, (DWORD)strlen(o), &n, NULL); return 0;
}
/* test_stack_page_guard of tests/wave_1366_loader_seh_ctx_sibs.c, its calls in its order; WHO as above, GROWN: the stack was 128 KB deep before */
static volatile DWORD g_guard_exc; static char w_o[3000]; static int w_grown;
static LONG CALLBACK stack_guard_veh(EXCEPTION_POINTERS *ep) { if (ep->ExceptionRecord->ExceptionCode == 0x80000001) { g_guard_exc = 0x80000001; return EXCEPTION_CONTINUE_EXECUTION; } return EXCEPTION_CONTINUE_SEARCH; }
static NI void wave_1366(void)
{
    volatile BYTE buf[12288]; ULONG_PTR page, lim_before, lim_set = 0, lim_after = 0, here; BYTE *teb; void *vh; DWORD oldp = 0; BOOL vp_ok; Snap a, b, c; volatile BYTE spot = 0;
    buf[0] = 1; buf[4096] = 2; buf[8192] = 3; page = ((ULONG_PTR)buf + 4095u) & ~(ULONG_PTR)4095u; teb = (BYTE *)NtCurrentTeb(); lim_before = *(ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08)); here = (ULONG_PTR)&spot; look(&a);
    vh = AddVectoredExceptionHandler(1, stack_guard_veh); g_guard_exc = 0; vp_ok = VirtualProtect((void *)page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    if (vp_ok) { volatile BYTE v; lim_set = *(ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08)); v = *(volatile BYTE *)page; (void)v; lim_after = *(ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08)); }
    look(&b); RemoveVectoredExceptionHandler(vh); look(&c); sprintf(w_o, "VirtualProtect=%d exception=%08lX StackLimit_after_VirtualProtect=%+d_pages after_the_read=%+d_pages the_page_is_%+d_pages_from_StackLimit_before,%+d_from_the_page_of_a_local_variable buf=%d,%d", vp_ok, g_guard_exc, (int)((LONG_PTR)(lim_set - lim_before) / 4096), (int)((LONG_PTR)(lim_after - lim_before) / 4096), (int)((LONG_PTR)(page - lim_before) / 4096), (int)((LONG_PTR)(page - (here & ~(ULONG_PTR)4095)) / 4096), buf[0], buf[8192]); tell(w_o, "before", &a, NULL); tell(w_o, "after_the_read", &b, &a); tell(w_o, "at_the_end", &c, &a);
}
static DWORD WINAPI w_run(void *p) { (void)p; if (w_grown) grow(32); wave_1366(); return 0; }
static int wave_main(char **v) { DWORD n; w_grown = atoi(v[3]); if (atoi(v[2])) WaitForSingleObject(CreateThread(NULL, 0, w_run, NULL, 0, NULL), 8000); else w_run(NULL); strcat(w_o, "\n"); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), w_o, (DWORD)strlen(w_o), &n, NULL); return 0; }
/* runs FILE with ARGS; what it printed is in O, its exit code is the result */
static DWORD ask(const WCHAR *file, const char *args, char *o, int max)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r, w; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 80]; DWORD n = 0, code = 0xFFFFFFFF; o[0] = 0; CreatePipe(&r, &w, &sa, 16384); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    _snwprintf(cmd, MAX_PATH + 80, L"\"%ls\" %hs", file, args); if (!CreateProcessW(file, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { sprintf(o, "CreateProcess=%lu", GetLastError()); CloseHandle(w); CloseHandle(r); return code; } CloseHandle(w); if (WaitForSingleObject(pi.hProcess, 9000)) TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 1000); GetExitCodeProcess(pi.hProcess, &code); if (PeekNamedPipe(r, NULL, 0, NULL, &n, NULL) && n) ReadFile(r, o, (DWORD)max - 1, &n, NULL); o[n] = 0; { char *e = strpbrk(o, "\r\n"); if (e) *e = 0; } CloseHandle(r); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return code;
}
static void grp_own(int arg)
{
    static const char *const wn[] = { "main_thread", "CreateThread" }, *const pn[] = { "first_page_above_StackLimit", "middle", "page_below_the_stack_pointer", "Windows_own_guard_page", "live_buffer_above_the_stack_pointer", "2_pages_above_the_stack_pointer", "3_pages_above_the_stack_pointer" }, *const on[] = { "read", "write", "read_by_another_thread", "ReadFile" }; int w, p, op; static char o[3000]; char a[40]; WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (w = 0; w < 2; w++) for (p = 4; p < 7; p++) for (op = 0; op < 4; op++) if (CASE("%s.%s.%s", wn[w], pn[p], on[op])) { sprintf(a, "own %d %d %d", w, p, op); g_ret = (LONG)ask(me, a, o, sizeof o); g_exc = 0; ROWST("%s", o); }
}

/* ---- 307 ---- */
typedef struct { DWORD size, flags; int guarantee; char o[3000]; } T7;
static NI void overflow(char *o, int k) { g_exc = 0; TRY grow(100000); CATCH sprintf(o + strlen(o), " overflow%d=%08lX", k, (unsigned long)g_exc); }
static DWORD WINAPI t7(void *p)
{
    T7 *t = p; Snap s; PF(int, (__cdecl *reset))(void) = GET(LoadLibraryW(L"ucrtbase.dll"), "_resetstkoflw"); ULONG g = 0; look(&s); tell(t->o, "start", &s, NULL); if (t->guarantee) { ULONG old; g = (ULONG)t->guarantee; old = 0; SetLastError(SEED); { BOOL r = SetThreadStackGuarantee(&g); old = g; sprintf(t->o + strlen(t->o), " SetThreadStackGuarantee(%X)=%d/%lu,old=%lX", t->guarantee, r, GetLastError() == SEED ? 0 : GetLastError(), old); } g = 0; SetThreadStackGuarantee(&g); sprintf(t->o + strlen(t->o), ",now=%lX", g); look(&s); tell(t->o, "then", &s, NULL); }
    if (reset) { sprintf(t->o + strlen(t->o), " reset_without_an_overflow=%d", reset()); look(&s); tell(t->o, "then", &s, NULL); }
    overflow(t->o, 1); look(&s); tell(t->o, "then", &s, NULL); if (reset) sprintf(t->o + strlen(t->o), " reset=%d", reset()); look(&s); tell(t->o, "then", &s, NULL); overflow(t->o, 2); look(&s); tell(t->o, "then", &s, NULL); if (reset) sprintf(t->o + strlen(t->o), " reset=%d", reset()); look(&s); tell(t->o, "then", &s, NULL); return 7;
}
static void grp_thread(int arg)
{
    static const DWORD sz[] = { 1, 0x8000, 0x10000, 0x10001, 0x20000, 0x40000, 0x80000, 0x100000 }; static const int gu[] = { 0, 0x1000, 0x4000 }; int i, k, f; static T7 t; (void)arg;
    for (f = 0; f < 2; f++) for (i = 0; i < 8; i++) for (k = 0; k < 3; k++) { HANDLE h; DWORD c = 0; if (f && (k || i < 2 || i == 3)) continue; if (!CASE("%s_%lX%s", f ? "commit" : "reserve", sz[i], k == 1 ? ".guarantee_1000" : k ? ".guarantee_4000" : "")) continue; memset(&t, 0, sizeof t); t.size = sz[i]; t.flags = f ? 0 : 0x10000; t.guarantee = gu[k]; h = CreateThread(NULL, t.size, t7, &t, t.flags, NULL); if (!h) { g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("CreateThread"); continue; } if (WaitForSingleObject(h, 9000)) strcat(t.o, " WAITS"); GetExitCodeThread(h, &c); CloseHandle(h); g_ret = (LONG)c; g_exc = 0; ROWST("%s", t.o); }
}
static char m_out[3000];
static DWORD WINAPI m_thread(void *p) { Snap s; look(&s); tell(m_out, p, &s, NULL); return 0; }
static int main_main(void) { DWORD n; Snap s; look(&s); tell(m_out, "main", &s, NULL); WaitForSingleObject(CreateThread(NULL, 0, m_thread, "CreateThread(0)", 0, NULL), 5000); WaitForSingleObject(CreateThread(NULL, 0x10000, m_thread, "CreateThread(10000)", 0, NULL), 5000); WaitForSingleObject(CreateThread(NULL, 0x200000, m_thread, "CreateThread(200000)", 0, NULL), 5000); strcat(m_out, "\n"); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), m_out, (DWORD)strlen(m_out), &n, NULL); return 0; }
static void grp_main(int arg)
{
    static const DWORD sz[][2] = { { 0x10000, 0x1000 }, { 0x20000, 0x1000 }, { 0x40000, 0x1000 }, { 0x80000, 0x1000 }, { 0x100000, 0x1000 }, { 0x40000, 0x10000 }, { 0x100000, 0x10000 }, { 0x100000, 0x100000 }, { 0x40000, 0x40000 }, { 0x200000, 0x2000 }, { 0x1000, 0x1000 }, { 0x110000, 0x1000 } }; int i; WCHAR me[MAX_PATH], f[MAX_PATH]; static char o[3000]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < 12; i++) if (CASE("reserve_%lX.commit_%lX", sz[i][0], sz[i][1])) { HANDLE h; DWORD off = 0, n, v[4] = { sz[i][0], 0, sz[i][1], 0 }; if (sizeof(void *) == 4) v[1] = sz[i][1]; path_in(f, L"stack.exe"); if (!CopyFileW(me, f, FALSE) || (h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) { SKIPROW("no_copy"); continue; } SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL); SetFilePointer(h, (LONG)off + 24 + 72, NULL, FILE_BEGIN); WriteFile(h, v, sizeof(void *) == 4 ? 8 : 16, &n, NULL); CloseHandle(h); g_ret = (LONG)ask(f, "stk", o, sizeof o); g_exc = 0; ROWST("%s", o); }
}
static void grp_wave(int arg)
{
    int w, g; static char o[3000]; char a[40]; WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (w = 0; w < 2; w++) for (g = 0; g < 2; g++) if (CASE("%s.%s", w ? "CreateThread" : "main_thread", g ? "stack_grown_before" : "as_it_is")) { sprintf(a, "wave %d %d", w, g); g_ret = (LONG)ask(me, a, o, sizeof o); g_exc = 0; ROWST("%s", o); }
}
#ifndef Q252_PART
static const Group groups[] = { { "wave_1366", grp_wave, 0, 0, 10000 }, { "own", grp_own, 0, 0, 30000 } };      /* (push 21 had thread and main too) */
int main(int argc, char **argv) { (void)guarded; (void)grp_thread; (void)grp_main; (void)grp_env; if (argc == 4 && !strcmp(argv[1], "wave")) return wave_main(argv); if (argc == 5 && !strcmp(argv[1], "own")) return own_main(argv); if (argc == 2 && !strcmp(argv[1], "stk")) return main_main(); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440guard"); }
#endif
