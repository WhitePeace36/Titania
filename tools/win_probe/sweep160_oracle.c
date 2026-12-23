/*
 * sweep160_oracle.c - suite "q1440seg": programs that write a segment register (x64 and x86), and system information class 64.
 * Every step runs in a process of its own ("seg FORM STEP VALUE MAP"), which writes what it reads into shared memory without
 * library calls: what it read before it died is in the row. Selector and base are read with single instructions.
 * Frame and output: see q1440.h.
 *
 * Row: <register>.<how>.<step> -> return value = exit code of the process (0: it came to its end), text = the readings:
 *   w=ok or the exception of the write itself (skipped by a vectored handler), sel/base = selector and base,
 *   base: 0, own (the program's buffer), teb, teb32, or a number / "other".
 */
#include "q1440.h"
#include <intrin.h>
#pragma comment(lib, "advapi32.lib")

#define CTXSEG (CONTEXT_FULL | CONTEXT_SEGMENTS)
#ifdef _WIN64
#define CIP(c) ((c)->Rip)
#define CSP(c) ((c)->Rsp)
#else
#define CIP(c) ((c)->Eip)
#define CSP(c) ((c)->Esp)
#endif
typedef struct { volatile LONG n; char t[3000]; } Out;
typedef ULONG_PTR (__fastcall *Fn)(ULONG_PTR);
typedef struct { const char *name; int reg, op; ULONG_PTR v; } Form;    /* reg: 0 fs 1 gs 2 ds 3 es; op: 0 nothing 1 push+pop 2 mov 3 wr?sbase */
enum { FS, GS, DS, ES };
#define OWN ((ULONG_PTR)-2)

static Out *o;
static BYTE *g_code;
static Fn rd[6], wr[4], popf_[2], rbase[2], wbase[2], load[2], av;
static int g_base;                          /* RDFSBASE is allowed */
static volatile ULONG_PTR own[8] = { 0x51AB51AB, 1, 2, 3, 4, 5, 6, 7 };
static ULONG_PTR g_teb, g_teb32;
static const Form *F;
static volatile LONG g_mode, g_seen, g_go, g_stop;      /* g_mode: 1 note the context, 2 skip silently, 3 leave alone */
static volatile DWORD g_code_seen; static volatile ULONG_PTR g_i0, g_i1; static volatile int g_setreg = -1; static volatile WORD g_setval;
static WORD g_live[6]; static WORD g_cs[6];

static void s_(const char *s) { LONG n = o->n; while (*s && n < 2990) o->t[n++] = *s++; o->t[n] = 0; o->n = n; }
static void x_(ULONG_PTR v) { char b[20]; int i = 0; char r[20]; int j = 0; do { b[i++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v); while (i) r[j++] = b[--i]; r[j] = 0; s_(r); }
static void kv(const char *k, ULONG_PTR v) { s_(" "); s_(k); s_("="); x_(v); }
static void base_(ULONG_PTR b)
{
    if (b == (ULONG_PTR)own) s_("own"); else if (b == g_teb) s_("teb"); else if (b == g_teb32) s_("teb32");
    else if (b < 0x10000) x_(b);
    else if (b - g_teb + 0x10000 < 0x20000) { s_(b > g_teb ? "teb+" : "teb-"); x_(b > g_teb ? b - g_teb : g_teb - b); }
    else s_("other");
}
static Fn emit(int *p, int n, ...)
{
    va_list ap; int i; Fn f = (Fn)(void *)(g_code + *p);
    va_start(ap, n); for (i = 0; i < n; i++) g_code[(*p)++] = (BYTE)va_arg(ap, int); va_end(ap);
    g_code[(*p)++] = 0xC3; while (*p & 15) g_code[(*p)++] = 0xCC;
    return f;
}
static void code_init(void)
{
    int p = 0;
    g_code = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    rd[FS] = emit(&p, 2, 0x8C, 0xE0); rd[GS] = emit(&p, 2, 0x8C, 0xE8); rd[DS] = emit(&p, 2, 0x8C, 0xD8); rd[ES] = emit(&p, 2, 0x8C, 0xC0);
    rd[4] = emit(&p, 2, 0x8C, 0xC8); rd[5] = emit(&p, 2, 0x8C, 0xD0);
    wr[FS] = emit(&p, 4, 0x8E, 0xE1, 0x8C, 0xE0); wr[GS] = emit(&p, 4, 0x8E, 0xE9, 0x8C, 0xE8); wr[DS] = emit(&p, 4, 0x8E, 0xD9, 0x8C, 0xD8); wr[ES] = emit(&p, 4, 0x8E, 0xC1, 0x8C, 0xC0);
    popf_[0] = emit(&p, 6, 0x0F, 0xA0, 0x0F, 0xA1, 0x8C, 0xE0); popf_[1] = emit(&p, 6, 0x0F, 0xA8, 0x0F, 0xA9, 0x8C, 0xE8);
#ifdef _WIN64
    rbase[0] = emit(&p, 5, 0xF3, 0x48, 0x0F, 0xAE, 0xC0); rbase[1] = emit(&p, 5, 0xF3, 0x48, 0x0F, 0xAE, 0xC8);
    wbase[0] = emit(&p, 7, 0xF3, 0x48, 0x0F, 0xAE, 0xD1, 0x8C, 0xE0); wbase[1] = emit(&p, 7, 0xF3, 0x48, 0x0F, 0xAE, 0xD9, 0x8C, 0xE8);
    load[0] = emit(&p, 4, 0x64, 0x48, 0x8B, 0x01); load[1] = emit(&p, 4, 0x65, 0x48, 0x8B, 0x01);
    g_base = IsProcessorFeaturePresent(22 /* PF_RDWRFSGSBASE_AVAILABLE */);
#else
    load[0] = emit(&p, 3, 0x64, 0x8B, 0x01); load[1] = emit(&p, 3, 0x65, 0x8B, 0x01);
#endif
    av = emit(&p, 2, 0x8B, 0x01);
    g_teb = (ULONG_PTR)NtCurrentTeb(); g_teb32 = g_teb + 0x2000;
}
static void segs_of(const CONTEXT *c, WORD *s) { s[0] = (WORD)c->SegFs; s[1] = (WORD)c->SegGs; s[2] = (WORD)c->SegDs; s[3] = (WORD)c->SegEs; s[4] = (WORD)c->SegCs; s[5] = (WORD)c->SegSs; }
static void put_segs(const char *k, const WORD *s)
{
    int i;
    s_(" "); s_(k); s_("[fs gs ds es cs ss]=");
    for (i = 0; i < 6; i++) { if (i) s_(","); x_(s[i]); }
}
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord; BYTE *ip = (BYTE *)CIP(c); int i, len;
    if (g_mode != 1 && g_mode != 2) return EXCEPTION_CONTINUE_SEARCH;
    if (ip < g_code || ip >= g_code + 4096) return EXCEPTION_CONTINUE_SEARCH;
    g_code_seen = e->ExceptionRecord->ExceptionCode;
    g_i0 = e->ExceptionRecord->NumberParameters > 0 ? e->ExceptionRecord->ExceptionInformation[0] : 99;
    g_i1 = e->ExceptionRecord->NumberParameters > 1 ? e->ExceptionRecord->ExceptionInformation[1] : 99;
    if (g_mode == 1) { for (i = 0; i < 6; i++) g_live[i] = (WORD)rd[i](0); segs_of(c, g_cs); g_seen = 1; }
    if (g_setreg == FS) c->SegFs = g_setval; else if (g_setreg == GS) c->SegGs = g_setval; else if (g_setreg == DS) c->SegDs = g_setval; else if (g_setreg == ES) c->SegEs = g_setval;
    if (g_setreg >= 0) c->ContextFlags |= CONTEXT_SEGMENTS;
    len = ip[0] == 0xF3 ? 5 : ip[0] == 0x64 || ip[0] == 0x65 ? (ip[1] == 0x48 ? 4 : 3) : 2;
    CIP(c) += len;
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* selector and base of the register under test */
static void look(const char *k)
{
    ULONG_PTR s, b = 0; int r = F->reg;
    s = rd[r](0);
    if (g_base && r < 2) b = rbase[r](0);
    s_(" "); s_(k); s_(":sel="); x_((WORD)s);
    if (g_base && r < 2) { s_(",base="); base_(b); }
}
#ifndef _WIN64
/* x86: which memory the register reaches (the read may fault) */
static void reach(const char *k)
{
    int m = g_mode; ULONG_PTR a, b; DWORD c1, c2;
    if (F->reg > 1) return;
    g_mode = 2;
    g_code_seen = 0; a = load[F->reg]((ULONG_PTR)own); c1 = g_code_seen;
    g_code_seen = 0; b = load[F->reg](0x18); c2 = g_code_seen;
    s_(" "); s_(k); s_(":reaches="); s_(!c1 && a == own[0] ? "flat" : !c2 && b == g_teb ? "teb" : c1 && c2 ? "fault" : "other");
    g_mode = m;
}
#else
static void reach(const char *k) { (void)k; }
#endif
static void do_write(void)
{
    ULONG_PTR s = 0, v = F->v == OWN ? (ULONG_PTR)own : F->v; int m = g_mode;
    g_mode = 2; g_code_seen = 0;
    if (F->op == 1) s = popf_[F->reg](0);
    else if (F->op == 2) s = wr[F->reg](v);
    else if (F->op == 3) s = wbase[F->reg](v);
    else s = rd[F->reg](0);
    { ULONG_PTR b = g_base && F->reg < 2 ? rbase[F->reg](0) : 0; DWORD c = g_code_seen;
      s_("w="); if (c) { x_(c); s_("("); x_(g_i0); s_(","); x_(g_i1); s_(")"); } else s_("ok");
      s_(" at_once:sel="); x_((WORD)s); if (g_base && F->reg < 2) { s_(",base="); base_(b); } }
    g_mode = m;
}
static void spin_ms(DWORD ms)       /* no system call; KUSER_SHARED_DATA.InterruptTime */
{
    volatile ULONG *t = (volatile ULONG *)(ULONG_PTR)0x7FFE0008; ULONG a = *t;
    while (*t - a < ms * 10000) _mm_pause();
}
static DWORD WINAPI spinner(void *p) { (void)p; do_write(); g_go = 1; while (!g_stop) _mm_pause(); look("after"); reach("after"); g_go = 3; return 0; }
static DWORD WINAPI waiter(void *p) { do_write(); g_go = 1; WaitForSingleObject((HANDLE)p, 5000); look("after"); reach("after"); return 0; }
static DWORD WINAPI newthr(void *p) { (void)p; g_teb = (ULONG_PTR)NtCurrentTeb(); g_teb32 = g_teb + 0x2000; look("new_thread"); return 0; }
static void setseg(CONTEXT *c, int r, WORD v) { if (r == FS) c->SegFs = v; else if (r == GS) c->SegGs = v; else if (r == DS) c->SegDs = v; else c->SegEs = v; }

static void landed(void)
{
    WORD s[6]; int i;
    for (i = 0; i < 6; i++) s[i] = (WORD)rd[i](0);
    put_segs("now", s); look("after"); reach("after"); s_(" END");
    TerminateProcess(GetCurrentProcess(), 0);
}

enum { NOW, SYSC, SLEEP, API, MEM, TRYAV, TRYWR, VEH, GETCTX, WAITCTX, NEWTHR, SETVEH, SETCTX, RESTORE, NTCONT, NSTEP };
static const char *const sn[] = { "spin40ms", "syscall", "Sleep50", "api", "memory", "try_av", "try_write", "veh", "GetThreadContext.running", "GetThreadContext.waiting", "new_thread",
    "veh_sets", "SetThreadContext", "RtlRestoreContext", "NtContinue" };

/* seg FORM STEP VALUE MAP */
static int seg_main(char **a, const Form *forms)
{
    int st = atoi(a[3]); WORD val = (WORD)atoi(a[4]); HANDLE th, ev = CreateEventW(NULL, TRUE, FALSE, NULL); int i;
    WORD s[6]; CONTEXT *cp;
    PF(NTS, (NTAPI *ntclose))(HANDLE) = GET(g_nt, "NtClose");
    PF(void, (WINAPI *rst))(CONTEXT *, EXCEPTION_RECORD *) = GET(g_nt, "RtlRestoreContext");
    PF(void, (WINAPI *cap))(CONTEXT *) = GET(g_nt, "RtlCaptureContext");
    PF(NTS, (NTAPI *cont))(CONTEXT *, BOOLEAN) = GET(g_nt, "NtContinue");
    o = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(a[5], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, sizeof *o);
    if (!o) return 77;
    F = &forms[atoi(a[2])];
    code_init();
    seh_init();
    AddVectoredExceptionHandler(1, veh);
    cp = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    switch (st) {
    case NOW: do_write(); spin_ms(40); look("after"); reach("after"); break;
    case SYSC: do_write(); ntclose((HANDLE)(ULONG_PTR)0x7654320); look("after"); ntclose((HANDLE)(ULONG_PTR)0x7654320); look("after2"); reach("after2"); break;
    case SLEEP: do_write(); Sleep(50); look("after"); reach("after"); break;
    case API:
        do_write();
        SetLastError(1234); kv("lasterror_kept", GetLastError() == 1234);
        { void *p = HeapAlloc(GetProcessHeap(), 0, 5000); kv("HeapAlloc", p != NULL); HeapFree(GetProcessHeap(), 0, p); }
        { HANDLE h = CreateFileW(L"NUL", GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); kv("CreateFileW", h != INVALID_HANDLE_VALUE); CloseHandle(h); }
        kv("CreateFileW_missing_error", GetFileAttributesW(L"C:\\q1440\\none") == INVALID_FILE_ATTRIBUTES ? GetLastError() : 0);
        { HMODULE m = LoadLibraryW(L"version.dll"); kv("LoadLibraryW", m != NULL); }
        { char b[40]; snprintf(b, sizeof b, "%d %.2f", 17, 2.5); kv("snprintf", !strcmp(b, "17 2.50")); }
        look("after"); reach("after"); break;
    case MEM:
        do_write(); g_mode = 2;
        if (F->reg > 1) { s_(" -"); break; }
        g_code_seen = 0; { ULONG_PTR v = load[F->reg]((ULONG_PTR)own); DWORD x = g_code_seen; s_(" [&var]="); if (x) x_(x); else s_(v == own[0] ? "the_variable" : "other"); }
        g_code_seen = 0; { ULONG_PTR v = load[F->reg](0); DWORD x = g_code_seen; s_(" [0]="); if (x) x_(x); else s_(v == own[0] ? "own_buffer" : "other"); }
        g_code_seen = 0; { ULONG_PTR v = load[F->reg](sizeof(void *) == 8 ? 0x30 : 0x18); DWORD x = g_code_seen; s_(" [teb.Self]="); if (x) x_(x); else s_(v == g_teb ? "teb" : "other"); }
        look("after"); break;
    case TRYAV:
        do_write(); g_mode = 3; g_exc = 0;
        TRY av(0); CATCH
        kv("caught", g_exc); kv("info0", g_xp[0]); kv("info1", g_xp[1]); look("after"); reach("after"); break;
    case TRYWR:
        g_mode = 3; g_exc = 0;
        TRY if (F->op == 1) popf_[F->reg](0); else if (F->op == 2) wr[F->reg](F->v); else if (F->op == 3) wbase[F->reg](F->v == OWN ? (ULONG_PTR)own : F->v); CATCH
        kv("caught", g_exc); if (g_exc) { kv("params", g_xn); kv("info0", g_xp[0]); kv("info1", g_xp[1]); } look("after"); break;
    case VEH: case SETVEH:
        do_write(); g_mode = 1; if (st == SETVEH) { g_setreg = F->reg; g_setval = val; }
        av(0); for (i = 0; i < 6; i++) s[i] = (WORD)rd[i](0); g_mode = 0; g_setreg = -1;
        kv("code", g_code_seen); put_segs("context", g_cs); put_segs("live_in_handler", g_live); put_segs("continued", s); look("after"); reach("after"); break;
    case GETCTX: case SETCTX:
        g_go = 0; th = CreateThread(NULL, 0, spinner, NULL, 0, NULL); for (i = 0; !g_go && i < 1000; i++) Sleep(1);
        kv("SuspendThread", SuspendThread(th)); memset(cp, 0, sizeof *cp); cp->ContextFlags = CTXSEG; kv("Get", GetThreadContext(th, cp)); segs_of(cp, s); put_segs("context", s);
        if (st == SETCTX) {
            BOOL ok; setseg(cp, F->reg, val); cp->ContextFlags = CTXSEG; SetLastError(0); ok = SetThreadContext(th, cp); kv("Set", ok); kv("error", GetLastError());
            memset(cp, 0, sizeof *cp); cp->ContextFlags = CTXSEG; GetThreadContext(th, cp); segs_of(cp, s); put_segs("then", s);
        }
        kv("ResumeThread", ResumeThread(th)); Sleep(20); g_stop = 1; kv("ended", !WaitForSingleObject(th, 3000)); break;
    case WAITCTX:
        g_go = 0; th = CreateThread(NULL, 0, waiter, ev, 0, NULL); for (i = 0; !g_go && i < 1000; i++) Sleep(1); Sleep(30);
        kv("SuspendThread", SuspendThread(th)); memset(cp, 0, sizeof *cp); cp->ContextFlags = CTXSEG; kv("Get", GetThreadContext(th, cp)); segs_of(cp, s); put_segs("context", s);
        kv("ResumeThread", ResumeThread(th)); SetEvent(ev); kv("ended", !WaitForSingleObject(th, 3000)); break;
    case NEWTHR: do_write(); th = CreateThread(NULL, 0, newthr, NULL, 0, NULL); WaitForSingleObject(th, 3000); g_teb = (ULONG_PTR)NtCurrentTeb(); g_teb32 = g_teb + 0x2000; look("after"); break;
    case RESTORE: case NTCONT:
        if (st == RESTORE && !rst) { s_("no RtlRestoreContext"); break; }
        do_write(); memset(cp, 0, sizeof *cp); cp->ContextFlags = CTXSEG; cap(cp);
        segs_of(cp, s); put_segs("captured", s); setseg(cp, F->reg, val); cp->ContextFlags = CTXSEG;
        CIP(cp) = (ULONG_PTR)landed; CSP(cp) = (((ULONG_PTR)s - 0x4000) & ~(ULONG_PTR)15) - sizeof(void *);     /* as after a call instruction */
        if (st == RESTORE) rst(cp, NULL); else kv("NtContinue_returned", (DWORD)cont(cp, FALSE));
        look("after"); break;
    }
    s_(" END");
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static const Form forms[] = {
    { "nothing", FS, 0, 0 }, { "push_pop", FS, 1, 0 }, { "mov_0", FS, 2, 0 }, { "mov_3", FS, 2, 3 }, { "mov_2b", FS, 2, 0x2b }, { "mov_53", FS, 2, 0x53 }, { "mov_33", FS, 2, 0x33 }, { "mov_23", FS, 2, 0x23 }, { "mov_1234", FS, 2, 0x1234 },
    { "nothing", GS, 0, 0 }, { "push_pop", GS, 1, 0 }, { "mov_0", GS, 2, 0 }, { "mov_3", GS, 2, 3 }, { "mov_2b", GS, 2, 0x2b }, { "mov_53", GS, 2, 0x53 }, { "mov_23", GS, 2, 0x23 }, { "mov_1234", GS, 2, 0x1234 },
#ifdef _WIN64
    { "wrbase_0", FS, 3, 0 }, { "wrbase_own", FS, 3, OWN }, { "wrbase_noncanonical", FS, 3, (ULONG_PTR)0x8000000000000000ull },
    { "wrbase_0", GS, 3, 0 }, { "wrbase_own", GS, 3, OWN },
    { "nothing", DS, 0, 0 }, { "mov_0", DS, 2, 0 }, { "mov_2b", DS, 2, 0x2b }, { "mov_53", DS, 2, 0x53 }, { "mov_1234", DS, 2, 0x1234 },
    { "nothing", ES, 0, 0 }, { "mov_0", ES, 2, 0 }, { "mov_2b", ES, 2, 0x2b }, { "mov_53", ES, 2, 0x53 }, { "mov_1234", ES, 2, 0x1234 },
#endif
};
#define NFORM ((int)(sizeof forms / sizeof *forms))
static WCHAR g_self[MAX_PATH];

static void run_step(int f, int st, WORD val)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 100]; DWORD x = 0; HANDLE m; Out *v; int hung;
    m = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof *v, NULL); v = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *v);
    _snwprintf(cmd, MAX_PATH + 100, L"\"%ls\" seg %d %d %d %llu", g_self, f, st, val, (unsigned long long)(ULONG_PTR)m);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(g_self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { SKIPROW("start"); return; }
    hung = WaitForSingleObject(pi.hProcess, 6000) != 0; if (hung) { TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 3000); }
    GetExitCodeProcess(pi.hProcess, &x); g_ret = x; g_err = SEED; g_exc = 0;
    { char k[3100]; snprintf(k, sizeof k, "%s%s", hung ? "HUNG " : "", v->t); ROWST("%s", k); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); UnmapViewOfFile(v); CloseHandle(m);
}
static void grp_seg(int reg)
{
    static const WORD vals[] = { 0, 3, 0x2b, 0x53, 0x33, 0x1234 }; int f, s, i;
    for (f = 0; f < NFORM; f++) {
        if (forms[f].reg != reg) continue;
        if (forms[f].op == 3 && !IsProcessorFeaturePresent(22)) { if (CASE("%s", forms[f].name)) SKIPROW("no_FSGSBASE"); continue; }
        for (s = 0; s <= NEWTHR; s++) {
            if (reg > 1 && s != NOW && s != SYSC && s != SLEEP && s != VEH && s != API && s != GETCTX && s != TRYWR) continue;
            if (CASE("%s.%s", forms[f].name, sn[s])) run_step(f, s, 0);
        }
        if (forms[f].op && forms[f].v != OWN) continue;
        for (s = SETVEH; s <= NTCONT; s++) for (i = 0; i < 6; i++)
            if (CASE("%s.%s.%x", forms[f].name, sn[s], vals[i])) run_step(f, s, vals[i]);
    }
}
static void grp_cpu(int arg)
{
    int k[4]; char v[13]; DWORD fam; (void)arg;
    __cpuid(k, 0); memcpy(v, &k[1], 4); memcpy(v + 4, &k[3], 4); memcpy(v + 8, &k[2], 4); v[12] = 0;
    __cpuid(k, 1); fam = ((k[0] >> 8) & 15) + ((k[0] >> 20) & 255);
    __cpuid(k, (int)0x80000000); if ((DWORD)k[0] >= 0x80000021) __cpuid(k, (int)0x80000021); else k[0] = 0;
    INFO("cpu", "vendor=%s family=%lx null_selector_clears_base=%d; PF_RDWRFSGSBASE_AVAILABLE=%d", v, fam, (k[0] >> 6) & 1, IsProcessorFeaturePresent(22));
}

/* NtQuerySystemInformation class 64 */
typedef struct { void *Object; ULONG_PTR Pid, Handle; ULONG Access; USHORT Trace, Type; ULONG Attr, Res; } HEx;
typedef struct { ULONG_PTR Count, Res; HEx h[1]; } HInfo;
typedef struct { USHORT Pid, Trace; UCHAR Type, Attr; USHORT Handle; void *Object; ULONG Access; } H16;
typedef PF(NTS, (NTAPI *QSI))(ULONG, void *, ULONG, ULONG *);
static BYTE *query(QSI q, ULONG cls, NTS *st, ULONG *got)
{
    ULONG n = 1 << 20; BYTE *b;
    for (;;) { b = VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); *got = 0; *st = b ? q(cls, b, n, got) : (NTS)0xC0000017; if (*st != (NTS)0xC0000004 || n > 200u << 20) return b; VirtualFree(b, 0, MEM_RELEASE); n = (*got > n ? *got : n) + (1 << 20); }
}
static int priv(const WCHAR *name, int on)
{
    HANDLE t; TOKEN_PRIVILEGES p; BOOL ok; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; p.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
    LookupPrivilegeValueW(NULL, name, &p.Privileges[0].Luid); ok = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && !GetLastError(); CloseHandle(t); return ok;
}
static const char *about(ULONG_PTR a, ULONG_PTR b) { return a == b ? "equal" : a * 10 > b * 9 && a * 9 < b * 10 ? "about_equal" : a < b ? "less" : "more"; }
static void grp_handles(int arg)
{
    static const char *const who[] = { "no_debug_privilege", "debug_privilege", "restricted_token", "low_integrity", "identification" }; int w; QSI q = GET(g_nt, "NtQuerySystemInformation"); (void)arg;
    for (w = 0; w < 5; w++) {
        NTS st, s2, s3; ULONG got, g2, g3; BYTE *b, *b2, *b3; HANDLE t = NULL, r = NULL, mark = CreateEventW(NULL, TRUE, FALSE, NULL); static BYTE seen[1 << 16]; ULONG_PTR i, n = 0, pids = 0, obj = 0, mine = 0, found = 0, sys = 0, nproc = 0, total = 0; DWORD me = GetCurrentProcessId(); int sorted = 1;
        if (!CASE("class64.%s", who[w])) continue;
        priv(L"SeDebugPrivilege", w == 1);
        if (w >= 2) {
            HANDLE p; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p);
            if (w == 2) CreateRestrictedToken(p, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &r); else r = p;
            if (r) DuplicateTokenEx(r, TOKEN_ALL_ACCESS, NULL, w == 4 ? SecurityIdentification : SecurityImpersonation, TokenImpersonation, &t);
            if (w == 3) { static BYTE low[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0 }; TOKEN_MANDATORY_LABEL l; l.Label.Sid = low; l.Label.Attributes = SE_GROUP_INTEGRITY; SetTokenInformation(t, TokenIntegrityLevel, &l, sizeof l + sizeof low); }
            if (!SetThreadToken(NULL, t)) { SKIPROW("token"); continue; }
        }
        b = query(q, 64, &st, &got); b2 = query(q, 16, &s2, &g2); b3 = query(q, 5, &s3, &g3);
        SetThreadToken(NULL, NULL);
        memset(seen, 0, sizeof seen);
        if (!st) { HInfo *h = (HInfo *)b; ULONG_PTR last = 0; n = h->Count; for (i = 0; i < n; i++) { ULONG_PTR p = h->h[i].Pid; if (!seen[(p >> 2) & 0xFFFF]) { seen[(p >> 2) & 0xFFFF] = 1; pids++; } if (h->h[i].Object) obj++; if (p == 4) sys++; if (p == me) { mine++; if (h->h[i].Handle == (ULONG_PTR)mark) found = 1; } if (p < last) sorted = 0; last = p; } }
        if (!s3) { BYTE *p = b3; for (;;) { ULONG nx = *(ULONG *)p; nproc++; total += *(ULONG *)(p + (sizeof(void *) == 8 ? 0x60 : 0x4C)); if (!nx) break; p += nx; } }
        g_ret = (LONG)st; g_err = SEED; g_exc = 0;
        ROWST("processes_in_answer=%s_to_class5 handles=%s_to_the_sum_of_HandleCount class16=%08lX(%s) System_has_handles=%d own_handle_found=%d object_pointers=%s sorted_by_pid=%d length=%s", about(pids, nproc - 1), about(n, total), (unsigned long)s2,
            s2 ? "-" : about(*(ULONG *)b2, n), sys > 0, (int)found, !n ? "-" : obj == n ? "all" : obj ? "some" : "none", sorted, got == offsetof(HInfo, h) + n * sizeof(HEx) ? "exact" : got > n * sizeof(HEx) ? "more" : "less");
        { static char d[200]; snprintf(d, sizeof d, "handles=%llu processes=%llu of %llu, own=%llu, System=%llu", (unsigned long long)n, (unsigned long long)pids, (unsigned long long)nproc, (unsigned long long)mine, (unsigned long long)sys); snprintf(g_key + strlen(g_key), 20, ".numbers"); line(g_key, "INFO", "-", "-", d); }
        CloseHandle(mark);
    }
}
#ifndef Q160_PART
static const Group groups[] = {
    { "cpu", grp_cpu, 0, 0, 3000 },
    { "fs", grp_seg, FS, 0, 60000 },
    { "handles", grp_handles, 0, 0, 15000 },
#ifdef _WIN64
    { "ds", grp_seg, DS, 0, 20000 },
    { "es", grp_seg, ES, 0, 20000 },
#endif
    { "gs", grp_seg, GS, 0, 60000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 6 && !strcmp(argv[1], "seg")) { g_nt = GetModuleHandleW(L"ntdll.dll"); return seg_main(argv, forms); }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440seg");
}
#endif
