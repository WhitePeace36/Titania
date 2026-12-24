/*
 * sweep409_oracle.c - suite "q1440ldr4": run 26, questions 2, 4, 6 and the rows LDR3-4, UNR-3, VWR-4, EXP2-5.
 *   once   an INIT_ONCE whose callback was left by an exception      icu    uloc_getDefault against the user's locale      res   resource names and types of system DLLs
 *   dtlc   DisableThreadLibraryCalls of a DLL with TLS: the flag in the loader's entry, the calls that still come      race  an I/O, timer or wait callback whose DLL is gone
 *   attach a DLL that frees itself in PROCESS_ATTACH      unwind  x64: which jumps end an epilogue      view    a 32-bit process seen from outside      args  bytes of arguments of three ntdll functions (x86)
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <psapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#endif
static void sv_work(int m) { (void)m; }
/* ==== once ==== */
static INIT_ONCE on; static volatile int how_, came; static jmp_buf jb;
static BOOL CALLBACK once_cb(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; if (c) *c = (void *)0x1440; came++; if (how_ == 0) RaiseException(0xE0001440, 0, 0, NULL); if (how_ == 1) *(volatile int *)0 = 1; if (how_ == 2) longjmp(jb, 1); if (how_ == 3) { SetLastError(1234); return FALSE; } return TRUE; }
static ULONG CALLBACK rtl_cb(void *o, void *p, void **c) { return (ULONG)once_cb(o, p, c); }
static volatile LONG nx_done, nx_ret, nx_err; static DWORD WINAPI nx(void *x) { void *c = NULL; SetLastError(SEED); if (x) nx_ret = NT(LONG, "RtlRunOnceExecuteOnce", void *, void *, void *, void *)(&on, (void *)rtl_cb, NULL, &c); else nx_ret = InitOnceExecuteOnce(&on, once_cb, NULL, &c); nx_err = (LONG)GetLastError(); nx_done = 1; return 0; }
static void grp_once(int arg)
{
    static const char *const n[] = { "RaiseException", "access_violation", "longjmp", "returns_FALSE", "returns_TRUE" }; int i, r, v; (void)arg;
    for (r = 0; r < 2; r++) for (i = 0; i < 5; i++) for (v = 0; v < 3; v++) if (CASE("%s.%s.then_%s", r ? "RtlRunOnceExecuteOnce" : "InitOnceExecuteOnce", n[i], v == 0 ? "again" : v == 1 ? "BeginInitialize" : "Complete_and_again")) { HANDLE t; BOOL pend = 7; void *c = NULL; o_[0] = 0; how_ = i; came = 0; InitOnceInitialize(&on);
        if (i == 2) { if (!setjmp(jb)) { if (r) (void)NT(LONG, "RtlRunOnceExecuteOnce", void *, void *, void *, void *)(&on, (void *)rtl_cb, NULL, NULL); else (void)InitOnceExecuteOnce(&on, once_cb, NULL, NULL); SAY("came back"); } else SAY("left by longjmp"); } else if (r) ASK("first", NT(LONG, "RtlRunOnceExecuteOnce", void *, void *, void *, void *)(&on, (void *)rtl_cb, NULL, NULL)); else ASK("first", InitOnceExecuteOnce(&on, once_cb, NULL, NULL));
        SAY(" value=%llX", (unsigned long long)(ULONG_PTR)on.Ptr); ASK("CHECK_ONLY", InitOnceBeginInitialize(&on, INIT_ONCE_CHECK_ONLY, &pend, &c)); SAY(" pending=%d", pend);
        if (v == 1) { pend = 7; ASK("ASYNC", InitOnceBeginInitialize(&on, INIT_ONCE_ASYNC, &pend, &c)); SAY(" pending=%d value=%llX", pend, (unsigned long long)(ULONG_PTR)on.Ptr); }
        if (v == 2) { ASK("Complete(INIT_FAILED)", InitOnceComplete(&on, INIT_ONCE_INIT_FAILED, NULL)); SAY(" value=%llX", (unsigned long long)(ULONG_PTR)on.Ptr); }
        if (v != 1) { how_ = 4; nx_done = 0; t = CreateThread(NULL, 0, nx, r ? (void *)1 : NULL, 0, NULL); if (WaitForSingleObject(t, 500)) SAY(" the next call of another thread WAITS"); else SAY(" the next call=%lX/%ld", (unsigned long)nx_ret, nx_err == (LONG)SEED ? -1 : nx_err); SAY(" callbacks=%d value=%llX", came, (unsigned long long)(ULONG_PTR)on.Ptr); } put_row(); NEXT_PROCESS(); }
}
/* ==== icu ==== */
static int icu_child(const WCHAR *out)
{
    HMODULE m = LoadLibraryW(L"icu.dll"), k = GetModuleHandleW(L"kernel32.dll"); const char *(__cdecl *gd)(void) = GET(m, "uloc_getDefault"); void (__cdecl *sd)(const char *, int *) = GET(m, "uloc_setDefault"); int(__cdecl * wl)(const WCHAR *, WCHAR *, int, int *) = GET(m, "ucal_getDefaultTimeZone"); WCHAR u[90] = L"?", s[90] = L"?"; FILE *f; (void)wl; (void)k; o_[0] = 0;
    GetUserDefaultLocaleName(u, 85); GetSystemDefaultLocaleName(s, 85); SAY("GetUserDefaultLocaleName=%ls GetUserDefaultLCID=%lX system=%ls UI language=%X thread=%lX", u, GetUserDefaultLCID(), s, GetUserDefaultUILanguage(), GetThreadLocale()); SAY("; uloc_getDefault=%s", gd ? gd() : "missing"); if (gd) { SetThreadLocale(0x40C); SAY("; after SetThreadLocale(fr-FR)=%s", gd()); SetThreadUILanguage(0x40C); SAY("; after SetThreadUILanguage(fr-FR)=%s", gd()); if (sd) { int e = 0; sd("ja_JP", &e); SAY("; after uloc_setDefault(ja_JP)=%s", gd()); e = 0; sd(NULL, &e); SAY("; after uloc_setDefault(NULL)=%s error %d", gd(), e); } } f = _wfopen(out, L"wb"); if (f) { fputs(o_, f); fclose(f); } return 0;
}
static HANDLE run_me(const WCHAR *args) { WCHAR me[MAX_PATH], c[3 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" %ls", me, args); if (!CreateProcessW(me, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL; CloseHandle(pi.hThread); return pi.hProcess; }
static void grp_icu(int arg)
{
    static const struct { const char *n; const WCHAR *l; DWORD id; } t[] = { { "as_it_is", NULL, 0 }, { "user_de-DE", L"de-DE", 0x407 }, { "user_tr-TR", L"tr-TR", 0x41F }, { "user_zh-Hant-TW", L"zh-TW", 0x404 }, { "user_sr-Latn-RS", L"sr-Latn-RS", 0x241A }, { "user_de-DE_phoneb", L"de-DE_phoneb", 0x10407 } }; int i; WCHAR old[90] = L"", o[MAX_PATH], a[2 * MAX_PATH]; HKEY k; DWORD n = sizeof old; (void)arg; RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_ALL_ACCESS, &k); RegQueryValueExW(k, L"LocaleName", NULL, NULL, (BYTE *)old, &n);
    for (i = 0; i < 6; i++) if (CASE("%s", t[i].n)) { HANDLE p; FILE *f; path_in(o, L"icu.txt"); DeleteFileW(o); o_[0] = 0; if (t[i].l) RegSetValueExW(k, L"LocaleName", 0, REG_SZ, (const BYTE *)t[i].l, (DWORD)(2 * wcslen(t[i].l) + 2)); _snwprintf(a, 2 * MAX_PATH, L"icuchild \"%ls\"", o); p = run_me(a); if (p && WaitForSingleObject(p, 5000)) TerminateProcess(p, 0); if (old[0]) RegSetValueExW(k, L"LocaleName", 0, REG_SZ, (BYTE *)old, (DWORD)(2 * wcslen(old) + 2)); f = _wfopen(o, L"rb"); if (f) { size_t g = fread(o_, 1, 2000, f); o_[g] = 0; fclose(f); } else SAY("no answer"); put_row(); }
}
/* ==== res ==== */
static int rcount; static BOOL CALLBACK rn(HMODULE m, LPCWSTR ty, LPWSTR n, LONG_PTR p) { (void)m; (void)ty; (void)p; if (++rcount > 12) return TRUE; if (IS_INTRESOURCE(n)) SAY(" #%u", (unsigned)(ULONG_PTR)n); else SAY(" \"%ls\"", n); return TRUE; } static BOOL CALLBACK rt(HMODULE m, LPWSTR n, LONG_PTR p) { return rn(m, NULL, n, p); }
static void grp_res(int arg)
{
    static const WCHAR *const d[] = { L"kernel32.dll", L"kernelbase.dll", L"ntdll.dll", L"user32.dll", L"advapi32.dll", L"msvcrt.dll", L"ucrtbase.dll", L"shell32.dll", L"version.dll", L"d3d11.dll" }; int i; (void)arg;
    for (i = 0; i < 10; i++) if (CASE("%ls", d[i])) { HMODULE m = LoadLibraryW(d[i]); HRSRC r; o_[0] = 0; rcount = 0; YES("EnumResourceNamesW(RT_VERSION)", EnumResourceNamesW(m, (LPCWSTR)RT_VERSION, rn, 0)); rcount = 0; YES("; ExW(LN)", EnumResourceNamesExW(m, (LPCWSTR)RT_VERSION, rn, 0, RESOURCE_ENUM_LN, 0)); rcount = 0; YES("; ExW(MUI)", EnumResourceNamesExW(m, (LPCWSTR)RT_VERSION, rn, 0, RESOURCE_ENUM_MUI, 0)); r = FindResourceW(m, MAKEINTRESOURCEW(1), (LPCWSTR)RT_VERSION); SAY("; FindResource(1,RT_VERSION)=%s", r ? "found" : "NULL"); rcount = 0; YES("; EnumResourceTypesW", EnumResourceTypesW(m, rt, 0)); SAY(" (%d types)", rcount); rcount = 0; YES("; RT_MANIFEST", EnumResourceNamesW(m, (LPCWSTR)RT_MANIFEST, rn, 0)); put_row(); }
}
/* ==== small DLLs with a TLS directory; their code jumps into this program ==== */
static char dsay[2000]; static volatile int dk; static HMODULE dself; static DWORD tmain; static CRITICAL_SECTION dcs;
static void ds(const char *s) { EnterCriticalSection(&dcs); if (strlen(dsay) < 1800) { strcat(dsay, " "); strcat(dsay, s); } LeaveCriticalSection(&dcs); }
static const char *const wy[] = { "PROCESS_DETACH", "PROCESS_ATTACH", "THREAD_ATTACH", "THREAD_DETACH" };
static BOOL WINAPI dllmain_(HINSTANCE h, DWORD why, void *x) { char b[80]; (void)x; snprintf(b, 80, "DllMain:%s", why < 4 ? wy[why] : "?"); ds(b); if (why == 1 && (dk == 10 || dk == 11 || dk == 12)) { int i; for (i = 0; i < (dk == 11 ? 2 : 1); i++) { SetLastError(SEED); i ? (void)0 : (void)0; snprintf(b, 80, "FreeLibrary(self)=%d", FreeLibrary(h)); ds(b); } if (dk == 12) return FALSE; } return TRUE; }
static void NTAPI tls_(void *h, DWORD why, void *x) { char b[60]; (void)h; (void)x; snprintf(b, 60, "TLS:%s", why < 4 ? wy[why] : "?"); ds(b); }
static void jump(BYTE *c, void *to) { ULONG_PTR a = (ULONG_PTR)to; if (sizeof a == 8) { c[0] = 0x48; c[1] = 0xB8; memcpy(c + 2, &a, sizeof a); c[10] = 0xFF; c[11] = 0xE0; } else { c[0] = 0xB8; memcpy(c + 1, &a, sizeof a); c[5] = 0xFF; c[6] = 0xE0; } }
/* tls: 0 none, 1 a directory without callbacks, 2 with one */
static WCHAR *mkdll(const WCHAR *name, int tls)
{
    static WCHAR f[MAX_PATH]; BYTE c[0x400]; ULONG_PTR base = 0x20000000, *t = (ULONG_PTR *)(c + 0x100); int z = sizeof(void *) == 8; memset(c, 0, sizeof c); jump(c, (void *)dllmain_); jump(c + 0x40, (void *)tls_); if (tls) { t[0] = base + 0x1200; t[1] = base + 0x1210; t[2] = base + 0x1220; t[3] = base + 0x1180; *(ULONG_PTR *)(c + 0x180) = tls == 2 ? base + 0x1040 : 0; }
    path_in(f, name); mkpe(f, z, 1, base, c, sizeof c, NULL, NULL, 0, "t.dll", "f", 0x1000); if (tls) { DWORD v[2] = { 0x1100, 0 }, w; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); v[1] = z ? 40 : 24; SetFilePointer(h, 0x58 + (z ? 112 : 96) + 72, NULL, FILE_BEGIN); WriteFile(h, v, 8, &w, NULL); CloseHandle(h); } return f;
}
static ULONG ldr_flags(HMODULE m) { ULONG_PTR *teb = (ULONG_PTR *)NtCurrentTeb(), *peb = (ULONG_PTR *)teb[12], *ldr = (ULONG_PTR *)peb[3]; int z = sizeof(void *) == 8; LIST_ENTRY *h = (LIST_ENTRY *)((BYTE *)ldr + (z ? 0x10 : 0xC)), *e; for (e = h->Flink; e != h; e = e->Flink) if (*(HMODULE *)((BYTE *)e + (z ? 0x30 : 0x18)) == m) return *(ULONG *)((BYTE *)e + (z ? 0x68 : 0x34)); return 0; }
static DWORD WINAPI idle(void *x) { (void)x; return 0; }
static void grp_dtlc(int arg)
{
    static const char *const n[] = { "no_TLS_directory", "TLS_directory_without_callbacks", "TLS_directory_with_a_callback" }; int i, o; (void)arg; InitializeCriticalSection(&dcs);
    for (i = 0; i < 3; i++) for (o = 0; o < 2; o++) if (CASE("%s.%s", n[i], o ? "LdrDisableThreadCalloutsForDll" : "DisableThreadLibraryCalls")) { HMODULE m; HANDLE t; o_[0] = 0; dsay[0] = 0; m = LoadLibraryW(mkdll(i == 0 ? L"n.dll" : i == 1 ? L"t1.dll" : L"t2.dll", i)); if (!m) { SAY("no DLL %lu", GetLastError()); put_row(); NEXT_PROCESS(); } SAY("DONT_CALL_FOR_THREADS before=%d", !!(ldr_flags(m) & 0x40000)); if (o) ASK("call", NT(LONG, "LdrDisableThreadCalloutsForDll", HMODULE)(m)); else YES("call", DisableThreadLibraryCalls(m)); SAY(" after=%d; a thread then:", !!(ldr_flags(m) & 0x40000)); dsay[0] = 0; t = CreateThread(NULL, 0, idle, NULL, 0, NULL); WaitForSingleObject(t, 2000); CloseHandle(t); SAY("%s;", dsay[0] ? dsay : " no call"); dsay[0] = 0; YES("FreeLibrary", FreeLibrary(m)); SAY("%s", dsay); put_row(); NEXT_PROCESS(); }
    for (o = 10; o < 13; o++) if (CASE("%s", o == 10 ? "frees_itself_in_ATTACH" : o == 11 ? "frees_itself_twice_in_ATTACH" : "frees_itself_in_ATTACH_and_returns_FALSE")) { HMODULE m; WCHAR *f; o_[0] = 0; dsay[0] = 0; dk = o; f = mkdll(L"s.dll", 0); PCALL(LoadLibraryW(f)); m = (HMODULE)(ULONG_PTR)g_ret; if (g_exc) SAY("LoadLibrary=EXC:%08lX", g_exc); else { SAY("LoadLibrary=%s", m ? "a handle" : "NULL"); if (!m) SAY("/%lu", g_err); } SAY(":%s; loaded=%d", dsay, GetModuleHandleW(L"s.dll") != NULL); dsay[0] = 0; if (m) { YES("; FreeLibrary", FreeLibrary(m)); SAY(":%s; loaded=%d", dsay, GetModuleHandleW(L"s.dll") != NULL); } put_row(); NEXT_PROCESS(); }
}
/* ==== race ==== */
static volatile LONG hits; static void CALLBACK io_cb(PTP_CALLBACK_INSTANCE i, void *x, void *ov, ULONG r, ULONG_PTR n, PTP_IO io) { (void)i; (void)x; (void)ov; (void)r; (void)n; (void)io; hits++; } static void CALLBACK t_cb(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER t) { (void)i; (void)x; (void)t; hits++; } static void CALLBACK w_cb(PTP_CALLBACK_INSTANCE i, void *x, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)x; (void)w; (void)r; hits++; } static void CALLBACK s_cb(PTP_CALLBACK_INSTANCE i, void *x) { (void)i; (void)x; hits++; }
static void grp_race(int arg)
{
    static const char *const n[] = { "io", "timer", "wait", "TrySubmitThreadpoolCallback" }; int i, g; (void)arg; InitializeCriticalSection(&dcs);
    for (i = 0; i < 4; i++) for (g = 0; g < 2; g++) if (CASE("%s.%s", n[i], g ? "DLL_there" : "DLL_gone")) { HMODULE m = LoadLibraryW(mkdll(L"r.dll", 0)); TP_CALLBACK_ENVIRON e; WCHAR pn[64]; HANDLE s, c; DWORD w; static char b[8]; static OVERLAPPED ov; PTP_IO io = NULL; PTP_TIMER t = NULL; PTP_WAIT wt = NULL; HANDLE ev = CreateEventW(NULL, 1, 0, NULL); FILETIME ft; LONGLONG d = -1000000; o_[0] = 0; dsay[0] = 0; InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackLibrary(&e, m); _snwprintf(pn, 64, L"\\\\.\\pipe\\q1440l_%lu_%d", GetCurrentProcessId(), i * 2 + g); s = CreateNamedPipeW(pn, 3 | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL); c = CreateFileW(pn, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (i == 0) { io = CreateThreadpoolIo(s, io_cb, NULL, &e); SAY("CreateThreadpoolIo=%d", !!io); if (io) { StartThreadpoolIo(io); ReadFile(s, b, 4, NULL, &ov); } } else if (i == 1) { t = CreateThreadpoolTimer(t_cb, NULL, &e); ft.dwLowDateTime = (DWORD)d; ft.dwHighDateTime = (DWORD)(d >> 32); SetThreadpoolTimer(t, &ft, 0, 0); } else if (i == 2) { wt = CreateThreadpoolWait(w_cb, NULL, &e); SetThreadpoolWait(wt, ev, NULL); }
        if (!g) { YES("FreeLibrary", FreeLibrary(m)); SAY(":%s loaded=%d", dsay, GetModuleHandleW(L"r.dll") != NULL); } if (i == 0) WriteFile(c, "abcd", 4, &w, NULL); if (i == 2) SetEvent(ev); if (i == 3) YES("TrySubmit", TrySubmitThreadpoolCallback(s_cb, NULL, &e)); Sleep(250); SAY(" callbacks=%ld", hits); if (i == 0) SAY(" the read is %s", HasOverlappedIoCompleted(&ov) ? "done" : "pending"); put_row(); NEXT_PROCESS(); }
}
/* ==== unwind ==== */
static void grp_unwind(int arg)
{
#ifdef _WIN64
    static const struct { const char *n; BYTE c[8]; int len; } f[] = { { "ret C3", { 0xC3 }, 1 }, { "rep ret F3 C3", { 0xF3, 0xC3 }, 2 }, { "ret 8 C2 08 00", { 0xC2, 8, 0 }, 3 }, { "bnd ret F2 C3", { 0xF2, 0xC3 }, 2 }, { "jmp out E9", { 0xE9, 0, 1, 0, 0 }, 5 }, { "jmp out short EB", { 0xEB, 0x70 }, 2 }, { "jmp rax FF E0", { 0xFF, 0xE0 }, 2 }, { "jmp rax 48 FF E0", { 0x48, 0xFF, 0xE0 }, 3 }, { "jmp r10 41 FF E2", { 0x41, 0xFF, 0xE2 }, 3 }, { "jmp r10 49 FF E2", { 0x49, 0xFF, 0xE2 }, 3 }, { "jmp r15 49 FF E7", { 0x49, 0xFF, 0xE7 }, 3 }, { "jmp rax 4C FF E0", { 0x4C, 0xFF, 0xE0 }, 3 }, { "jmp rax 4A FF E0", { 0x4A, 0xFF, 0xE0 }, 3 }, { "jmp r10 4F FF E2", { 0x4F, 0xFF, 0xE2 }, 3 }, { "jmp rax 40 FF E0", { 0x40, 0xFF, 0xE0 }, 3 }, { "jmp [rax] FF 20", { 0xFF, 0x20 }, 2 }, { "jmp [rax] 48 FF 20", { 0x48, 0xFF, 0x20 }, 3 }, { "jmp [r10] 41 FF 22", { 0x41, 0xFF, 0x22 }, 3 }, { "jmp [r10] 49 FF 22", { 0x49, 0xFF, 0x22 }, 3 }, { "jmp [rip+x] FF 25", { 0xFF, 0x25, 0, 1, 0, 0 }, 6 }, { "jmp [rip+x] 48 FF 25", { 0x48, 0xFF, 0x25, 0, 1, 0, 0 }, 7 }, { "jmp [rip+x] 49 FF 25", { 0x49, 0xFF, 0x25, 0, 1, 0, 0 }, 7 }, { "jmp [rax+8] 48 FF 60 08", { 0x48, 0xFF, 0x60, 8 }, 4 }, { "jmp [rax+8] FF 60 08", { 0xFF, 0x60, 8 }, 3 }, { "notrack jmp rax 3E FF E0", { 0x3E, 0xFF, 0xE0 }, 3 }, { "bnd jmp rax F2 FF E0", { 0xF2, 0xFF, 0xE0 }, 3 }, { "call rax FF D0", { 0xFF, 0xD0 }, 2 }, { "call r10 49 FF D2", { 0x49, 0xFF, 0xD2 }, 3 }, { "jmp r10 49 FF E2 behind int3 filler", { 0x90, 0x49, 0xFF, 0xE2 }, 4 } };
    BYTE *b = VirtualAlloc(NULL, 0x2000, 0x3000, PAGE_EXECUTE_READWRITE); RUNTIME_FUNCTION rf; int i, p; (void)arg;
    for (i = 0; i < 29; i++) for (p = 0; p < 3; p++) if (CASE("%s.at_%s", f[i].n, p == 0 ? "the_jump" : p == 1 ? "pop_rbx" : "add_rsp")) { static ULONG64 st[32]; CONTEXT c; void *hd = NULL; ULONG64 est = 0; int k, at; BYTE *q = b; static const BYTE pro[] = { 0x53, 0x48, 0x83, 0xEC, 0x20, 0x90, 0x90, 0x90, 0x90 }, epi[] = { 0x48, 0x83, 0xC4, 0x20, 0x5B }; o_[0] = 0; memset(b, 0xCC, 0x2000); memcpy(q, pro, 9); memcpy(q + 9, epi, 5); memcpy(q + 14, f[i].c, 8); rf.BeginAddress = 0; rf.EndAddress = 14 + (DWORD)f[i].len; rf.UnwindData = 0x1000; b[0x1000] = 1; b[0x1001] = 5; b[0x1002] = 2; b[0x1003] = 0; b[0x1004] = 5; b[0x1005] = 0x32; b[0x1006] = 1; b[0x1007] = 0x30; for (k = 0; k < 32; k++) st[k] = 0x100 + (ULONG64)k; at = p == 0 ? 14 : p == 1 ? 13 : 9; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL; c.Rip = (ULONG64)(b + at); c.Rsp = (ULONG64)&st[8]; c.Rbx = 0x99;
        CALL((ULONG_PTR)RtlVirtualUnwind(0, (ULONG64)b, c.Rip, &rf, &c, &hd, &est, NULL)); if (g_exc) SAY("EXC:%08lX", g_exc); else SAY("Rsp=+%d words Rip=slot %d Rbx=%s%d: %s", (int)((c.Rsp - (ULONG64)&st[8]) / 8), (int)(c.Rip - 0x108), c.Rbx == 0x99 ? "kept " : "slot ", c.Rbx == 0x99 ? 0 : (int)(c.Rbx - 0x108), (c.Rsp - (ULONG64)&st[8]) / 8 == (ULONG64)(p == 0 ? 1 : p == 1 ? 2 : 6) && p < 2 ? "an epilogue" : p == 2 ? "(the same either way)" : "NOT an epilogue"); put_row(); }
#else
    (void)arg;
#endif
}
/* ==== view ==== */
static const char *addr(ULONG_PTR a) { static char b[4][40]; static int i; i = (i + 1) & 3; if ((unsigned long long)a > 0x100000000ull) snprintf(b[i], 40, "above 4 GB"); else snprintf(b[i], 40, "%llX", (unsigned long long)a); return b[i]; }
static void grp_view(int arg)
{
#ifdef _WIN64
    static const ULONG_PTR at[] = { 0x7FFD0000, 0x7FFE0000, 0x7FFE1000, 0x7FFEF000, 0x7FFF0000, 0x7FFF1000, 0x80000000, 0xFFFE0000, 0xFFFF0000, 0xFFFFF000, 0x100000000 }; int l, i, k; BYTE c[8] = { 0xEB, 0xFE }; WCHAR f[MAX_PATH]; (void)arg;
    for (l = 0; l < 2; l++) { STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; path_in(f, l ? L"w1.exe" : L"w0.exe"); mkpe(f, 0, 0, 0x400000, c, 8, NULL, NULL, 0, NULL, NULL, 0); if (l) { HANDLE h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); WORD v; DWORD w; SetFilePointer(h, 0x44 + 18, NULL, 0); ReadFile(h, &v, 2, &w, NULL); v |= 0x20; SetFilePointer(h, 0x44 + 18, NULL, 0); WriteFile(h, &v, 2, &w, NULL); CloseHandle(h); }
        if (!CreateProcessW(f, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { INFO(l ? "start1" : "start0", "error %lu", GetLastError()); continue; } Sleep(300); { DWORD q = 0; GetExitCodeProcess(pi.hProcess, &q); INFO(l ? "alive1" : "alive0", "exit code=%lX", q); }
        for (i = 0; i < 11; i++) if (CASE("%s.at_%llX", l ? "LARGE_ADDRESS_AWARE" : "2_GB", (unsigned long long)at[i])) { MEMORY_BASIC_INFORMATION m; ULONGLONG b[80]; SIZE_T n; LONG s; WCHAR w[300]; DWORD r; o_[0] = 0; memset(&m, 0, sizeof m); n = VirtualQueryEx(pi.hProcess, (void *)at[i], &m, sizeof m); SAY("VirtualQueryEx=%d", (int)n); if (!n) SAY("/%lu", GetLastError()); else SAY(" base=%s allocation=%s/%lX end=%s state=%lX protect=%lX type=%lX", addr((ULONG_PTR)m.BaseAddress), addr((ULONG_PTR)m.AllocationBase), m.AllocationProtect, addr((ULONG_PTR)m.BaseAddress + m.RegionSize), m.State, m.Protect, m.Type);
            for (k = 1; k < 8; k++) { SIZE_T got = 0; if (k == 1 || k == 5) continue; memset(b, 0, sizeof b); s = NT(LONG, "NtQueryVirtualMemory", HANDLE, const void *, int, void *, SIZE_T, SIZE_T *)(pi.hProcess, (void *)at[i], k, b, k == 3 ? 48 : k == 6 ? 24 : 600, &got); SAY("; class %d=%08lX", k, (unsigned long)s); if (!s && k == 3) SAY(" base=%s protect=%lX type=%lX size=%s", addr((ULONG_PTR)b[0]), (DWORD)b[1], (DWORD)(b[1] >> 32), addr((ULONG_PTR)b[2])); if (!s && k == 6) SAY(" base=%s size=%s flags=%lX", addr((ULONG_PTR)b[0]), addr((ULONG_PTR)b[1]), (DWORD)b[2]); }
            SetLastError(0); r = GetMappedFileNameW(pi.hProcess, (void *)at[i], w, 300); SAY("; GetMappedFileName=%s/%lu", r ? "a name" : "0", GetLastError()); put_row(); }
        TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
#else
    (void)arg; (void)addr;
#endif
}
/* ==== args ==== calls behind a guard: how far the stack pointer moves; the function's own bytes are read only up to its first return */
static void grp_args(int arg)
{
    static const char *const n[] = { "RtlGetFeatureToggleConfiguration", "RtlGetFeatureTogglesChangeToken", "RtlNotifyFeatureToggleUsage", "RtlQueryFeatureConfiguration", "RtlQueryFeatureConfigurationChangeStamp", "RtlNotifyFeatureUsage", "RtlQueryAllFeatureConfigurations" }; int i; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("%s", n[i])) { BYTE *p = GET(g_nt, n[i]); int k; o_[0] = 0; if (!p) { SKIPROW("not exported"); continue; }
#ifndef _WIN64
        for (k = 0; k < 600; k++) if ((p[k] == 0xC2 && !p[k + 2] && p[k + 1] <= 40 && !(p[k + 1] & 3) && (p[k + 3] == 0xCC || p[k + 3] == 0x90 || p[k + 3] == 0x8B)) || (p[k] == 0xC3 && p[k + 1] == 0xCC)) { SAY("first return at +%d: %s %d bytes", k, p[k] == 0xC3 ? "ret," : "ret n,", p[k] == 0xC3 ? 0 : p[k + 1]); break; } if (k == 600) SAY("no return in 600 bytes");
#else
        k = 0; (void)k; SAY("x64: no answer there");
#endif
        if (i == 1) { ULONG64 v[4] = { 0x77, 0x77, 0x77, 0x77 }; ULONG64 r = NT(ULONG64, "RtlGetFeatureTogglesChangeToken", ULONG64 *)(v); SAY("; called with one pointer: result %s, the pointer's place %s", r > 0xFFFF ? "large" : r ? "small" : "0", v[0] == 0x77 ? "untouched" : "written"); } put_row(); if (i == 1) NEXT_PROCESS(); }
}
static const Group groups[] = { { "once", grp_once, 0, 0, 20000 }, { "icu", grp_icu, 0, 0, 12000 }, { "res", grp_res, 0, 0, 6000 }, { "dtlc", grp_dtlc, 0, 0, 8000 }, { "race", grp_race, 0, 0, 10000 }, { "unwind", grp_unwind, 0, 0, 5000 }, { "view", grp_view, 0, 0, 8000 }, { "args", grp_args, 0, 0, 4000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)dself; (void)tmain; if (argc == 3 && !strcmp(argv[1], "icuchild")) { WCHAR o[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, o, MAX_PATH); return icu_child(o); } return frame_main(argc, argv, groups, 8, "q1440ldr4"); }
