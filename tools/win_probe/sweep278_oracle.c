/*
 * sweep278_oracle.c - suite "q1440brk": breakpoints and what the loader says (rows WWA-2, WWA-7, WWD-1, DH-5, DH-8, DH-9, KEXP-4, WW6-2, WWD-4).
 *   brk      DebugBreak and its relatives with a vectored handler, a filter, no handler, a debugger
 *   copy     CopyContext, RtlCopyContext: which bytes they write
 *   reload   the loader entry of a system DLL as an import, by LoadLibrary, released and loaded again
 *   count    LdrQueryProcessModuleInformation
 *   mods     the modules after the first use of some system DLLs
 *   view     AllocationProtect of image views, data of a second view of ntdll and user32
 *   qpc      QueryPerformanceCounter and its relatives with bad pointers
 * Frame and output: see q1440.h.
 */
#include "q1440.h"

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
#ifdef _WIN64
#define PCREG Rip
#define P_LDR 0x18
#define L_LOAD 0x10
#define E_BASE 0x30
#define E_NAME 0x58
#define E_FLAGS 0x68
#define E_OBSOLETE 0x6C
#define E_DDAG 0x98
#define D_COUNT 0x18
#define E_TIME 0x100
#define E_WHY 0x10C
#define E_REF 0x114
#else
#define PCREG Eip
#define P_LDR 0x0C
#define L_LOAD 0x0C
#define E_BASE 0x18
#define E_NAME 0x2C
#define E_FLAGS 0x34
#define E_OBSOLETE 0x38
#define E_DDAG 0x50
#define D_COUNT 0x0C
#define E_TIME 0x88
#define E_WHY 0x94
#define E_REF 0x9C
#endif

/* ==== brk ==== */
static const char *const bn[] = { "kernel32.DebugBreak", "kernelbase.DebugBreak", "ntdll.DbgBreakPoint", "ntdll.DbgUserBreakPoint", "ntdll.DbgBreakPointWithStatus_5", "code_CC", "code_CD03", "code_CD2D.eax_0",
    "code_CD2D.eax_1440", "code_F1", "code_CD01", "code_0F0B", "DebugBreakProcess_self" };
#define NB 13
static BYTE *b_code;
static void b_do(int k)
{
    static const BYTE op[][4] = { { 1, 0xCC }, { 2, 0xCD, 3 }, { 2, 0xCD, 0x2D }, { 2, 0xCD, 0x2D }, { 1, 0xF1 }, { 2, 0xCD, 1 }, { 2, 0x0F, 0x0B } };
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    PF(void, (WINAPI *f))(void) = GET(k == 0 ? g_k32 : k == 1 ? kb : g_nt, k < 2 ? "DebugBreak" : k == 2 ? "DbgBreakPoint" : "DbgUserBreakPoint");
    if (k < 4) { f(); return; }
    if (k == 4) { PF(void, (WINAPI *g))(DWORD) = GET(g_nt, "DbgBreakPointWithStatus"); if (g) g(5); else SAY(" | not exported"); return; }
    if (k == 12) { DebugBreakProcess(GetCurrentProcess()); Sleep(500); return; }
    b_code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memset(b_code, 0x90, 32);
    b_code[0] = 0xB8;       /* mov eax, n */
    *(DWORD UNALIGNED *)(b_code + 1) = k == 8 ? 1440 : 0;
    memcpy(b_code + 8, op[k - 5] + 1, op[k - 5][0]);
    b_code[20] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), b_code, 32);
    ((void (*)(void))(void *)b_code)();
}
/* where an address of this process or of another one of the same programs lies; the system DLLs have the same address in both */
static void b_where(const BYTE *a)
{
    static const char *const fn[] = { "DebugBreak", "DbgBreakPoint", "DbgUserBreakPoint", "DbgBreakPointWithStatus", "DbgUiRemoteBreakin" };
    HMODULE m = NULL, mm[3]; char n[MAX_PATH] = "", *b; int i, j; static const char *const mn[] = { "kernel32", "kernelbase", "ntdll" };
    mm[0] = g_k32; mm[1] = GetModuleHandleW(L"kernelbase.dll"); mm[2] = g_nt;
    if (!GetModuleHandleExW(6, (const WCHAR *)a, &m) || !m) { SAY(" in_no_module"); return; }
    if (m == GetModuleHandleW(NULL)) { SAY(" in_the_program"); return; }
    GetModuleFileNameA(m, n, MAX_PATH); b = strrchr(n, '\\'); SAY(" in_%s", b ? b + 1 : n);
    for (i = 0; i < 3; i++) for (j = 0; j < 5; j++) { const BYTE *f = (const BYTE *)GetProcAddress(mm[i], fn[j]); if (f && a >= f && a - f < 32) SAY(" %s!%s+%d", mn[i], fn[j], (int)(a - f)); }
}
static void b_say(const EXCEPTION_RECORD *r, const CONTEXT *c, const char *who)
{
    DWORD i;
    SAY(" | %s: code=%08lX flags=%lX", who, r->ExceptionCode, r->ExceptionFlags);
    if (b_code && (BYTE *)r->ExceptionAddress >= b_code && (BYTE *)r->ExceptionAddress < b_code + 32) SAY(" code+%d", (int)((BYTE *)r->ExceptionAddress - b_code) - 8); else b_where(r->ExceptionAddress);
    SAY(" pc-address=%d parameters=%lu", (int)(c->PCREG - (ULONG_PTR)r->ExceptionAddress), r->NumberParameters);
    for (i = 0; i < r->NumberParameters && i < 3; i++) if (r->ExceptionInformation[i] < 0x10000 || r->ExceptionInformation[i] == ~(ULONG_PTR)0) SAY(" %lX", (unsigned long)r->ExceptionInformation[i]); else SAY(" other");
}
static int b_seen;
static int b_filter(EXCEPTION_POINTERS *p, const char *who)
{
    b_say(p->ExceptionRecord, p->ContextRecord, who);
    if (b_code) { p->ContextRecord->PCREG = (ULONG_PTR)b_code + 20; return EXCEPTION_CONTINUE_EXECUTION; }
    if (++b_seen > 2) { put_row(); NEXT_PROCESS(); }
    SAY(" byte=%02X", *(BYTE *)p->ExceptionRecord->ExceptionAddress);
    if (*(BYTE *)(ULONG_PTR)p->ContextRecord->PCREG == 0xCC) p->ContextRecord->PCREG++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK b_veh(EXCEPTION_POINTERS *p) { return b_filter(p, "vectored_handler"); }
static void b_seh(int k)
{
#ifdef _MSC_VER
    __try { b_do(k); } __except (b_filter(GetExceptionInformation(), "filter")) { }
#else
    (void)k; SAY(" | MinGW has no __try");
#endif
}
static int b_child(int k) { PF(HRESULT, (WINAPI *wer))(DWORD) = GET(g_k32, "WerSetFlags"); if (wer) wer(0x20); SetErrorMode(3); b_do(k); return 7; }
static void grp_brk(int arg)
{
    static const char *const wn[] = { "vectored_handler", "filter", "no_handler", "debugger_goes_on", "debugger_not_handled" };
    int w, k;
    (void)arg;
    for (w = 0; w < 5; w++) for (k = 0; k < NB; k++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 32]; DEBUG_EVENT e; DWORD code = 0x1440, t0; int first = 1, ex = 0; HANDLE th = NULL;
        if (!CASE("%s.%s", wn[w], bn[k])) continue;
        o_[0] = 0;
        if (w == 0) { AddVectoredExceptionHandler(1, b_veh); b_do(k); SAY(" | goes_on"); put_row(); NEXT_PROCESS(); }
        if (w == 1) { b_seh(k); SAY(" | goes_on"); put_row(); NEXT_PROCESS(); }
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" brk %d", g_exe[0], k);
        if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, w == 2 ? 0 : DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        if (w == 2) { SAY("wait=%lX", WaitForSingleObject(pi.hProcess, 5000)); GetExitCodeProcess(pi.hProcess, &code); SAY(" exit=%lX", code); TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS(); }
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 6000) {
            DWORD how = DBG_CONTINUE;
            if (!WaitForDebugEvent(&e, 3000)) { SAY(" | no event for 3 s"); break; }
            if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile);
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL; th = OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId); GetThreadContext(th, &c); CloseHandle(th);
                b_say(&e.u.Exception.ExceptionRecord, &c, first ? "start" : e.u.Exception.dwFirstChance ? "first_chance" : "second_chance");
                if (!first) { if (w == 4) how = DBG_EXCEPTION_NOT_HANDLED; if (++ex >= 4) { SAY(" | ended after 4"); TerminateProcess(pi.hProcess, 0x1441); } }
                first = 0;
            }
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
        }
        SAY(" | exit=%lX", code); TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
}

/* ==== copy ==== */
static void grp_copy(int arg)
{
    static const DWORD fl[] = { 0x10, 0x1, 0x2, 0x4, 0x8, 0x1F, 0x0 };
#ifdef _WIN64
    const DWORD arch = 0x100000;
#else
    const DWORD arch = 0x10000;
#endif
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    int f, i, s;
    (void)arg;
    for (f = 0; f < 3; f++) for (s = 0; s < 3; s++) for (i = 0; i < 7; i++) {
        static union { CONTEXT c; BYTE b[sizeof(CONTEXT)]; LONGLONG l[2]; } u[3]; CONTEXT *a = (CONTEXT *)(((ULONG_PTR)&u[0] + 15) & ~(ULONG_PTR)15), *d = (CONTEXT *)(((ULONG_PTR)&u[1] + 31) & ~(ULONG_PTR)15); int j, from = -1;
        PF(DWORD, (WINAPI *copy))(CONTEXT *, DWORD, CONTEXT *) = f == 2 ? GET(g_nt, "RtlCopyContext") : GET(f ? kb : g_k32, "CopyContext");
        if (!CASE("%s.flags_%lX.%s", f == 0 ? "kernel32.CopyContext" : f == 1 ? "kernelbase.CopyContext" : "ntdll.RtlCopyContext", (unsigned long)fl[i], s == 0 ? "both_have_the_same_flags" : s == 1 ? "both_have_all_flags" : "the_source_lacks_them")) continue;
        if (!copy) { SKIPROW("no_function"); continue; }
        memset(a, 0x11, sizeof *a); memset(d, 0xCC, sizeof *d); d->ContextFlags = arch | (s == 1 ? 0x1F : fl[i]); a->ContextFlags = arch | (s == 1 ? 0x1F : s == 2 ? 0 : fl[i]);
        o_[0] = 0; CALL(copy(d, arch | fl[i], a)); SAY("ContextFlags=%lX written:", d->ContextFlags); d->ContextFlags = 0xCCCCCCCC;
        for (j = 0; j <= (int)sizeof *d; j++) { int w = j < (int)sizeof *d && ((BYTE *)d)[j] == 0x11; if (w && from < 0) from = j; if (!w && from >= 0) { SAY(" %X-%X", from, j); from = -1; } }
        SAY(" (Dr0 at %X)", (int)offsetof(CONTEXT, Dr0));
#ifdef _WIN64
        SAY(" (DebugControl at %X)", (int)offsetof(CONTEXT, DebugControl));
#endif
        ROW("%s", o_);
    }
}

/* ==== reload, count, mods ==== */
static LIST_ENTRY *ldr_head(void) { BYTE *teb = (BYTE *)NtCurrentTeb(), *peb = *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30)); return (LIST_ENTRY *)(*(BYTE **)(peb + P_LDR) + L_LOAD); }
typedef struct { HMODULE m; WCHAR n[40]; ULONGLONG t; } Mod;
static BYTE *entry_of(HMODULE m) { LIST_ENTRY *h = ldr_head(), *e; for (e = h->Flink; e != h; e = e->Flink) if (*(HMODULE *)((BYTE *)e + E_BASE) == m) return (BYTE *)e; return NULL; }
static int mods(Mod *o, int max) { LIST_ENTRY *h = ldr_head(), *e; int n = 0; for (e = h->Flink; e != h && n < max; e = e->Flink) { BYTE *q = (BYTE *)e; o[n].m = *(HMODULE *)(q + E_BASE); _snwprintf(o[n].n, 39, L"%ls", ((UStr *)(q + E_NAME))->Buffer); o[n].n[39] = 0; memcpy(&o[n].t, q + E_TIME, 8); n++; } return n; }
static void say_mod(HMODULE m, const WCHAR *n, ULONGLONG before)
{
    BYTE *q = entry_of(m), *g; ULONGLONG t;
    if (!q) { SAY(" %ls(not loaded)", n); return; }
    g = *(BYTE **)(q + E_DDAG); memcpy(&t, q + E_TIME, 8);
    SAY(" %ls(reason=%ld count=%ld obsolete=%hd references=%lu flags=%lX%s)", ((UStr *)(q + E_NAME))->Buffer, *(LONG *)(q + E_WHY), *(LONG *)(g + D_COUNT), *(SHORT *)(q + E_OBSOLETE), *(ULONG *)(q + E_REF), *(ULONG *)(q + E_FLAGS), !before ? "" : t == before ? " time_kept" : t > before ? " time_later" : " time_earlier");
}
static Mod m0[200], m1[200], m2[200];
static int in(const Mod *a, int n, HMODULE m) { int i; for (i = 0; i < n; i++) if (a[i].m == m) return 1; return 0; }
static void grp_reload(int arg)
{
    static const WCHAR *const pn[] = { L"wsock32.dll", L"avifil32.dll", L"mswsock.dll", L"msacm32.dll", L"version.dll", L"winhttp.dll", L"dbghelp.dll", L"cabinet.dll", L"wintrust.dll" };
    int p, i, n0, n1, n2, k;
    (void)arg;
    for (p = 0; p < 9; p++) if (CASE("%ls", pn[p])) {
        HMODULE h, d[8]; WCHAR dn_[8][40]; ULONGLONG t[8]; int nd = 0;
        o_[0] = 0; n0 = mods(m0, 200); h = LoadLibraryW(pn[p]); n1 = mods(m1, 200);
        SAY("loaded:"); for (i = 0, k = 0; i < n1; i++) if (!in(m0, n0, m1[i].m)) { if (k++ < 9) say_mod(m1[i].m, m1[i].n, 0); if (m1[i].m != h && nd < 5) { d[nd] = m1[i].m; wcscpy(dn_[nd], m1[i].n); t[nd++] = m1[i].t; } }
        Sleep(40); FreeLibrary(h); n2 = mods(m2, 200); SAY(" | released, still there:"); for (i = 0; i < n1; i++) if (!in(m0, n0, m1[i].m) && in(m2, n2, m1[i].m)) SAY(" %ls", m1[i].n);
        SAY(" | imports by LoadLibrary:"); for (i = 0; i < nd; i++) { d[i] = LoadLibraryW(dn_[i]); say_mod(d[i], dn_[i], t[i]); }
        Sleep(40); h = LoadLibraryW(pn[p]); SAY(" | %ls again:", pn[p]); say_mod(h, pn[p], 0); for (i = 0; i < nd; i++) say_mod(d[i], dn_[i], t[i]);
        for (i = 0; i < nd; i++) FreeLibrary(d[i]);
        SAY(" | the imports released:"); for (i = 0; i < nd; i++) say_mod(d[i], dn_[i], 0);
        FreeLibrary(h); Sleep(40); h = LoadLibraryW(pn[p]); SAY(" | all released, %ls again:", pn[p]); say_mod(h, pn[p], 0); for (i = 0; i < nd; i++) { HMODULE x = GetModuleHandleW(dn_[i]); if (x) say_mod(x, dn_[i], t[i]); }
        put_row(); NEXT_PROCESS();
    }
}
typedef struct { void *section, *mapped, *base; ULONG size, flags; USHORT load, init, count, name; char path[256]; } PMod;
static void grp_count(int arg)
{
    static BYTE b[300000]; ULONG need = 0, n, i; PMod *m; NTS s;
    PF(NTS, (WINAPI *q))(void *, ULONG, ULONG *) = GET(g_nt, "LdrQueryProcessModuleInformation");
    HMODULE v = LoadLibraryW(L"version.dll");
    (void)arg;
    LoadLibraryW(L"version.dll"); LoadLibraryW(L"user32.dll");
    s = q(b, sizeof b, &need); n = *(ULONG *)b; m = (PMod *)(b + sizeof(void *));
    if (CASE("status")) { o_[0] = 0; SAY("%08lX modules=%s version_loaded=%d", s, n ? "some" : "0", v != NULL); put_row(); }
    for (i = 0; s >= 0 && i < n && i < 40; i++) if (CASE("%s", i ? m[i].path + m[i].name : "the_program")) { BYTE *e = entry_of((HMODULE)m[i].base); o_[0] = 0; SAY("LoadCount=%hd Flags=%lX load_index=%u init_index=%u section=%s mapped=%s", (SHORT)m[i].count, m[i].flags, m[i].load, m[i].init, m[i].section ? "set" : "0", m[i].mapped ? "set" : "0"); if (e) SAY(" entry: count=%ld obsolete=%hd flags=%lX", *(LONG *)(*(BYTE **)(e + E_DDAG) + D_COUNT), *(SHORT *)(e + E_OBSOLETE), *(ULONG *)(e + E_FLAGS)); put_row(); }
}
static void grp_mods(int arg)
{
    static const WCHAR *const pn[] = { L"", L"advapi32.dll", L"ws2_32.dll", L"ws2_32.dll", L"user32.dll", L"shell32.dll", L"ole32.dll", L"wintrust.dll", L"crypt32.dll", L"winhttp.dll", L"d3d11.dll" };
    int i, k, n0, n1;
    (void)arg;
    for (i = 0; i < 11; i++) if (CASE("%s%ls", i == 0 ? "at_the_start" : i == 3 ? "after_a_socket_of_" : "", pn[i])) {
        HMODULE h = NULL; o_[0] = 0; n0 = i ? mods(m0, 200) : 0; if (i) h = LoadLibraryW(pn[i]);
        if (i == 3 && h) { WSADATA wd; PF(int, (WINAPI *st))(WORD, WSADATA *) = GET(h, "WSAStartup"); PF(SOCKET, (WINAPI *so))(int, int, int) = GET(h, "socket"); st(0x202, &wd); n0 = mods(m0, 200); so(AF_INET, SOCK_STREAM, 0); }
        n1 = mods(m1, 200); for (k = i ? 0 : 1; k < n1; k++) if (!in(m0, n0, m1[k].m)) SAY("%ls ", m1[k].n);
        put_row(); NEXT_PROCESS();
    }
    for (i = 0; i < 2; i++) if (CASE("file.%s", i ? "System32_drivers_CLFS.SYS" : "System32_CLFS.SYS")) {
        WCHAR w[MAX_PATH]; BOOL wow = FALSE; IsWow64Process(GetCurrentProcess(), &wow); GetWindowsDirectoryW(w, MAX_PATH - 40); wcscat(w, wow ? L"\\Sysnative\\" : L"\\System32\\"); wcscat(w, i ? L"drivers\\CLFS.SYS" : L"CLFS.SYS"); CALL(GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES); ROW("-"); }
}

/* ==== view ==== */
static void grp_view(int arg)
{
    static const char *const fn[] = { "the_program", "a_copy_of_the_program", "version.dll", "ntdll.dll", "user32.dll" };
    static const struct { const char *n; DWORD prot, acc; } k[] = { { "SEC_IMAGE.readonly.map_read", PAGE_READONLY | 0x1000000, FILE_MAP_READ }, { "SEC_IMAGE_NO_EXECUTE.readonly.map_read", PAGE_READONLY | 0x11000000, FILE_MAP_READ },
        { "SEC_IMAGE.readonly.map_read_execute", PAGE_READONLY | 0x1000000, FILE_MAP_READ | FILE_MAP_EXECUTE }, { "SEC_IMAGE.execute_read.map_read_execute", PAGE_EXECUTE_READ | 0x1000000, FILE_MAP_READ | FILE_MAP_EXECUTE } };
    int f, i;
    (void)arg;
    LoadLibraryW(L"user32.dll");
    for (f = 0; f < 5; f++) for (i = 0; i < 4; i++) if (CASE("%s.%s", fn[f], k[i].n)) {
        WCHAR w[MAX_PATH]; HANDLE h, s; BYTE *v; MEMORY_BASIC_INFORMATION m; DWORD e; ULONG_PTR ib;
        o_[0] = 0; if (f == 0) wcscpy(w, g_exe[0]); else if (f == 1) path_in(w, L"nolaa.exe"); else { GetSystemDirectoryW(w, MAX_PATH - 30); wcscat(w, L"\\"); MultiByteToWideChar(CP_ACP, 0, fn[f], -1, w + wcslen(w), 30); }
        h = CreateFileW(w, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL); SetLastError(0); s = CreateFileMappingW(h, NULL, k[i].prot, 0, 0, NULL); e = GetLastError(); SAY("file=%d section=%d/%lu", h != INVALID_HANDLE_VALUE, s != NULL, e);
        SetLastError(0); v = s ? MapViewOfFile(s, k[i].acc, 0, 0, 0) : NULL; SAY(" view=%d/%lu", v != NULL, GetLastError());
        if (v) {
            IMAGE_NT_HEADERS *nt; VirtualQuery(v, &m, sizeof m); SAY(" AllocationProtect=%lX header: Protect=%lX Type=%lX", m.AllocationProtect, m.Protect, m.Type); VirtualQuery(v + 0x1000, &m, sizeof m); SAY(" +1000h: AllocationProtect=%lX Protect=%lX", m.AllocationProtect, m.Protect);
            nt = (IMAGE_NT_HEADERS *)(v + *(LONG *)(v + 0x3C)); ib = (ULONG_PTR)nt->OptionalHeader.ImageBase; { HMODULE mo = f == 0 ? GetModuleHandleW(NULL) : f == 1 ? NULL : GetModuleHandleW(w); SAY(" ImageBase=%s", ib == (ULONG_PTR)v ? "the_view" : mo && ib == (ULONG_PTR)mo ? "the_loaded_module" : "another");
              if (mo && f >= 3) { const char *en = f == 3 ? "LdrSystemDllInitBlock" : "gSharedInfo"; BYTE *x = (BYTE *)GetProcAddress(mo, en); if (x) { BYTE *y = v + (x - (BYTE *)mo); int z, a = 0, b = 0, same = 0; MEMORY_BASIC_INFORMATION q; VirtualQuery(y, &q, sizeof q); if (q.Protect & 0x66 || q.Protect == PAGE_WRITECOPY) { for (z = 0; z < 32; z++) { a += !!x[z]; b += !!y[z]; same += x[z] == y[z]; } SAY(" %s: bytes_that_are_not_0_of_32: module %s, view %d, the_same %s", en, a ? "some" : "0", b, same == 32 ? "all" : "not_all"); } else SAY(" %s: Protect=%lX", en, q.Protect); } } }
        }
        put_row();
    }
}

/* ==== qpc ==== */
static void grp_qpc(int arg)
{
    static const char *const an[] = { "good", "NULL", "1000h", "read_only_page", "PAGE_NOACCESS", "odd_address" };
    static const char *const fn[] = { "kernel32.QueryPerformanceCounter", "kernelbase.QueryPerformanceCounter", "ntdll.RtlQueryPerformanceCounter", "kernel32.QueryPerformanceFrequency", "kernelbase.QueryPerformanceFrequency", "ntdll.RtlQueryPerformanceFrequency" };
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll"); int f, a; BYTE *na, *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY); static BYTE room[32]; static LONGLONG good;
    (void)arg;
    guarded(4096, 4096, &na);
    for (f = 0; f < 6; f++) for (a = 0; a < 6; a++) if (CASE("%s.%s", fn[f], an[a])) {
        PF(BOOL, (WINAPI *q))(void *) = GET(f % 3 == 0 ? g_k32 : f % 3 == 1 ? kb : g_nt, strchr(fn[f], '.') + 1); void *p = a == 0 ? (void *)&good : a == 1 ? NULL : a == 2 ? (void *)0x1000 : a == 3 ? ro : a == 4 ? na : room + 1;
        if (!q) { SKIPROW("no_function"); continue; }
        CALL(q(p)); ROW("%s", a == 0 ? (good ? "written" : "0") : "-");
    }
    for (f = 0; f < 5; f++) for (a = 1; a < 6; a++) if (CASE("ntdll.NtQueryPerformanceCounter.%s.%s", f == 0 ? "counter" : f == 1 ? "frequency" : f == 2 ? "both" : f == 3 ? "counter_and_frequency_NULL" : "frequency_and_counter_NULL", an[a])) {
        PF(NTS, (WINAPI *q))(void *, void *) = GET(g_nt, "NtQueryPerformanceCounter"); void *p = a == 1 ? NULL : a == 2 ? (void *)0x1000 : a == 3 ? ro : a == 4 ? na : room + 1; LONGLONG c = 0;
        CALL(q(f == 1 ? (void *)&c : f == 4 ? NULL : p, f == 0 ? (void *)&good : f == 3 ? NULL : p)); ROWST("counter_written=%d", c != 0);
    }
}

static const Group groups[] = { { "brk", grp_brk, 0, 0, 40000 }, { "copy", grp_copy, 0, 0, 8000 }, { "qpc", grp_qpc, 0, 0, 8000 }, { "reload", grp_reload, 0, 0, 15000 }, { "count", grp_count, 0, 0, 8000 }, { "mods", grp_mods, 0, 0, 15000 }, { "view", grp_view, 0, 0, 10000 } };
int main(int argc, char **argv)
{
    g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll");
    if (argc == 3 && !strcmp(argv[1], "brk")) return b_child(atoi(argv[2]));
    (void)grp_env;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440brk");
}
