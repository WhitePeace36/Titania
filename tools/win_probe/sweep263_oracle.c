/*
 * sweep263_oracle.c - suite "q1440full": question 325: the FIRST overflow of a stack that is committed as a whole, without a _resetstkoflw before.
 *   full   a process for each case, a copy of this program with 1 MB / 4 KB or 1 MB / 1 MB in the header: a thread (or the main thread) goes deeper
 *          and deeper at once. With and without a vectored handler, with and without a __except in the first function, a second time
 *          after _resetstkoflw. The handler writes into memory that the parent reads, so its rows are there when the process ends.
 *   touch  the same stacks, but the program writes into the pages from the lowest ones up to there with the stack pointer far away
 * page = number of the page from the lowest address of the stack; -1 is the page below the stack. Pages as in sweep252_oracle.c.
 * MinGW has no __try: its rows with a __except are made by a vectored handler. Frame and output: see q1440.h.
 */
#define Q252_PART
#include "sweep252_oracle.c"
typedef struct { LONG n, step; struct { DWORD code, kind, tid; int page, sp; } e[8]; DWORD caught[2]; int fell_through; char o[4000]; } Rec;
static Rec *f_r; static int f_mode; static DWORD f_main;
static LONG CALLBACK f_veh(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord; LONG i = f_r->n; if (r->ExceptionCode == 0xE06D7363 || (r->ExceptionCode >> 30) < 2) return EXCEPTION_CONTINUE_SEARCH; f_r->n = i + 1; if (i > 7) return EXCEPTION_CONTINUE_SEARCH;
    f_r->e[i].code = r->ExceptionCode; f_r->e[i].kind = r->NumberParameters ? (DWORD)r->ExceptionInformation[0] : 99; f_r->e[i].tid = GetCurrentThreadId() == f_main; f_r->e[i].page = r->NumberParameters > 1 ? (int)(((LONG_PTR)r->ExceptionInformation[1] - (LONG_PTR)LOWEST) >> 12) : -999;
#ifdef _WIN64
    f_r->e[i].sp = (int)(((LONG_PTR)e->ContextRecord->Rsp - (LONG_PTR)LOWEST) >> 12);
#else
    f_r->e[i].sp = (int)(((LONG_PTR)e->ContextRecord->Esp - (LONG_PTR)LOWEST) >> 12);
#endif
    return EXCEPTION_CONTINUE_SEARCH;
}
static NI void f_once(int k, int frames, int catching) { f_r->step = k * 2 + 1; if (!catching) { grow(frames); f_r->fell_through |= 1 << k; } else { g_exc = 0; TRY grow(frames); f_r->fell_through |= 1 << k; CATCH f_r->caught[k] = g_exc; } f_r->step = k * 2 + 2; }
static void f_below(char *o) { MEMORY_BASIC_INFORMATION m; memset(&m, 0, sizeof m); VirtualQuery(LOWEST - 4096, &m, sizeof m); sprintf(o + strlen(o), " below_the_stack=%s", m.State == MEM_FREE ? "free" : m.State == MEM_RESERVE ? "reserved" : m.State == MEM_COMMIT ? "committed" : "nothing"); }
static DWORD WINAPI f_run(void *p)
{
    Snap s; int frames, i; PF(int, (__cdecl *reset))(void); (void)p; if (f_mode & 8) {                                   /* touch */
        look(&s); tell(f_r->o, "start", &s, NULL); f_below(f_r->o); for (i = 3; i >= -1; i--) { volatile BYTE *a = LOWEST + (LONG_PTR)i * 4096 + 0x100; f_r->step = 10 - i; g_exc = 0; if (f_mode & 2) { TRY *a = 1; CATCH } else *a = 1; sprintf(f_r->o + strlen(f_r->o), " | page_%d=%s%lX", i, g_exc ? "" : "written,", g_exc); look(&s); tell(f_r->o, "then", &s, NULL); } f_r->step = 20; return 7; }
    reset = f_mode & 4 ? GET(LoadLibraryW(L"ucrtbase.dll"), "_resetstkoflw") : NULL; look(&s); tell(f_r->o, "start", &s, NULL); f_below(f_r->o); frames = (s.total + 40) * 4096 / 3648 + 1;
    f_once(0, frames, f_mode & 2); look(&s); tell(f_r->o, "| then", &s, NULL); if (reset) { sprintf(f_r->o + strlen(f_r->o), " _resetstkoflw=%d", reset()); look(&s); tell(f_r->o, "then", &s, NULL); f_once(1, frames, 1); look(&s); tell(f_r->o, "| then", &s, NULL); } f_r->step = 20; return 7;
}
static int f_child(char **v)
{
    int who = atoi(v[2]); static const DWORD sz[] = { 0, 0x100000, 0, 0x200000, 0x10000 }; f_mode = atoi(v[3]); f_r = MapViewOfFile((HANDLE)(ULONG_PTR)strtoul(v[4], NULL, 16), FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Rec)); if (!f_r) return 99; SetErrorMode(3); f_main = GetCurrentThreadId(); if (f_mode & 1) AddVectoredExceptionHandler(1, f_veh);
    if (!who) f_run(NULL); else { HANDLE h = CreateThread(NULL, sz[who], f_run, NULL, 0, NULL); if (WaitForSingleObject(h, 7000)) return 98; } return 0;
}
static int f_copy(const WCHAR *f, DWORD reserve, DWORD commit)
{
    WCHAR me[MAX_PATH]; HANDLE h; DWORD off = 0, n, v[4] = { reserve, 0, commit, 0 }; if (sizeof(void *) == 4) v[1] = commit; GetModuleFileNameW(NULL, me, MAX_PATH); if (!CopyFileW(me, f, FALSE) || (h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) return 0;
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL); SetFilePointer(h, (LONG)off + 24 + 72, NULL, FILE_BEGIN); WriteFile(h, v, sizeof(void *) == 4 ? 8 : 16, &n, NULL); CloseHandle(h); return 1;
}
static void grp_full(int touch)
{
    static const char *const wn[] = { "main_thread.header_100000_100000", "CreateThread(100000).header_100000_1000", "CreateThread(0).header_100000_100000", "CreateThread(200000).header_100000_1000", "CreateThread(10000).header_100000_1000" };
    static const char *const mn[] = { "nothing", "vectored_handler", "__except", "vectored_handler_and___except", "", "", "__except.again_after__resetstkoflw", "vectored_handler_and___except.again_after__resetstkoflw" };
    WCHAR f[2][MAX_PATH]; int made[2] = { 0, 0 }, w, m, i, c; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE sec; char a[60], b[200]; static char out[6000]; path_in(f[0], L"full1.exe"); path_in(f[1], L"full2.exe");
    sec = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(Rec), NULL); f_r = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Rec));
    for (w = 0; w < 5; w++) for (m = 0; m < 8; m++) { if (!*mn[m] || (touch && (m > 3 || !(m & 2)))) continue; if (!CASE("%s.%s", wn[w], mn[m])) continue; c = w == 0 || w == 2; if (!made[c]) made[c] = f_copy(f[c], 0x100000, c ? 0x100000 : 0x1000); if (!made[c]) { SKIPROW("no_copy"); continue; }
        memset(f_r, 0, sizeof *f_r); sprintf(a, "full %d %d %lx", w, m | (touch ? 8 : 0), (unsigned long)(ULONG_PTR)sec); g_ret = (LONG)ask(f[c], a, b, sizeof b); g_exc = 0; sprintf(out, "%s | ends_in_step=%ld", f_r->o, f_r->step); if (m & 1) { sprintf(out + strlen(out), " the_handler_saw(%ld):", f_r->n); for (i = 0; i < f_r->n && i < 8; i++) sprintf(out + strlen(out), " %08lX(kind%lu,page%d,stack_pointer_in_page%d%s)", f_r->e[i].code, f_r->e[i].kind, f_r->e[i].page, f_r->e[i].sp, w && f_r->e[i].tid ? ",main_thread" : ""); } if (!touch) { sprintf(out + strlen(out), " | __except_got=%08lX", f_r->caught[0]); if (m & 4) sprintf(out + strlen(out), ",%08lX", f_r->caught[1]); if (f_r->fell_through) sprintf(out + strlen(out), " went_below_the_stack_without_an_exception(%d)", f_r->fell_through); } ROWST("%s", out); }
}
static const Group groups[] = { { "full", grp_full, 0, 0, 45000 }, { "touch", grp_full, 1, 0, 25000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_wave; (void)grp_own; (void)grp_thread; (void)grp_main; (void)main_main; (void)own_main; (void)wave_main; if (argc == 5 && !strcmp(argv[1], "full")) return f_child(argv); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440full"); }
