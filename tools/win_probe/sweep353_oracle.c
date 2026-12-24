/*
 * sweep353_oracle.c - suite "q1440load2": loading, thread-local storage, callbacks of the thread pool and FLS.
 *   tls      where the block of a TLS directory with an alignment lies     dtl    DisableThreadLibraryCalls of DLLs with TLS     exit   order of TLS callbacks and DllMain at the end
 *   race     SetThreadpoolCallbackLibrary; FreeLibraryWhenCallbackReturns with a finalization callback     fls    FlsFree and FreeLibrary while the callback runs in an ending thread
 *   names    relative names and names without an extension, also as data file and image resource     delay  ResolveDelayLoadedAPI: what the failure hooks are told
 *   missing  a function that one of the program's own DLLs does not export
 * The DLLs and small programs (load_programs.inc) are built with MinGW and print each notification. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include "load_programs.inc"
#include <psapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define B64 (sizeof(void *) == 8)
static WCHAR *in2(WCHAR *o, const WCHAR *a, const WCHAR *b) { _snwprintf(o, MAX_PATH, L"%ls\\%ls", a, b); return o; }
/* writes a program with its TLS directory changed: characteristics, bytes of data; what: 1 no data, 2 no callbacks, 4 no directory */
static int put_tls(const WCHAR *f, const void *src, DWORD n, DWORD ch, DWORD size, int what)
{
    BYTE *b = malloc(n); IMAGE_NT_HEADERS *h; IMAGE_SECTION_HEADER *s; IMAGE_DATA_DIRECTORY *d; int i, ok = 0; memcpy(b, src, n); h = (void *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); s = IMAGE_FIRST_SECTION(h); d = &h->OptionalHeader.DataDirectory[9];
    for (i = 0; i < h->FileHeader.NumberOfSections; i++) if (d->VirtualAddress >= s[i].VirtualAddress && d->VirtualAddress < s[i].VirtualAddress + s[i].SizeOfRawData) { IMAGE_TLS_DIRECTORY *t = (void *)(b + s[i].PointerToRawData + d->VirtualAddress - s[i].VirtualAddress); t->Characteristics = ch; t->EndAddressOfRawData = t->StartAddressOfRawData + (what & 1 ? 0 : size); if (what & 2) *(ULONG_PTR *)(b + s[i].PointerToRawData + (DWORD)(t->AddressOfCallBacks - h->OptionalHeader.ImageBase) - s[i].VirtualAddress) = 0; ok = 1; break; }
    if (what & 2) { /* the callback list may lie in another section than the directory */ for (i = 0; i < h->FileHeader.NumberOfSections; i++) { DWORD rva; IMAGE_TLS_DIRECTORY *t = NULL; int j; for (j = 0; j < h->FileHeader.NumberOfSections; j++) if (d->VirtualAddress >= s[j].VirtualAddress && d->VirtualAddress < s[j].VirtualAddress + s[j].SizeOfRawData) t = (void *)(b + s[j].PointerToRawData + d->VirtualAddress - s[j].VirtualAddress); if (!t) break; rva = (DWORD)(t->AddressOfCallBacks - h->OptionalHeader.ImageBase); if (rva >= s[i].VirtualAddress && rva < s[i].VirtualAddress + s[i].SizeOfRawData) *(ULONG_PTR *)(b + s[i].PointerToRawData + rva - s[i].VirtualAddress) = 0; } }
    if (what & 4) d->VirtualAddress = d->Size = 0; if (!drop(f, b, n)) ok = 0; free(b); return ok;
}
/* what the DLLs of this process write goes into a file, and from there into the row */
static HANDLE lg_, lg_old;
static void log_on(void) { WCHAR o[MAX_PATH]; lg_ = outfile(o, 77); lg_old = GetStdHandle(STD_OUTPUT_HANDLE); SetStdHandle(STD_OUTPUT_HANDLE, lg_); }
static void lg(const char *s) { DWORD w; WriteFile(lg_, s, (DWORD)strlen(s), &w, NULL); }
static void log_off(void) { char *b; SetStdHandle(STD_OUTPUT_HANDLE, lg_old); b = slurp(lg_); SAY("%s", b); free(b); }
static void quiet(int on) { SetEnvironmentVariableA("Q_QUIET", on ? "1" : NULL); }
static void run_prog(const WCHAR *f, const WCHAR *args) { WCHAR o[MAX_PATH]; HANDLE h = outfile(o, 78), p = start(f, args, h); DWORD c = 0; char *b; if (!p) { SAY("not started %lu", GetLastError()); CloseHandle(h); return; } if (WaitForSingleObject(p, 5000)) { TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 1000); } GetExitCodeProcess(p, &c); CloseHandle(p); b = slurp(h); SAY("%s; exit code=%lX", b, c); free(b); }
/* ==== tls ==== */
typedef void *(WINAPI *Blk)(void); static Blk tl_f; static HANDLE tl_go, tl_done;
static DWORD WINAPI tl_early(void *p) { WaitForSingleObject(tl_go, 5000); *(void **)p = tl_f(); SetEvent(tl_done); Sleep(200); return 0; }
static DWORD WINAPI tl_late(void *p) { *(void **)p = tl_f(); return 0; }
static void grp_tls(int arg)
{
    static const struct { DWORD ch, al; } a[] = { { 0, 1 }, { 0x100000, 1 }, { 0x200000, 2 }, { 0x400000, 8 }, { 0x500000, 16 }, { 0x600000, 32 }, { 0x700000, 64 }, { 0x800000, 128 }, { 0x900000, 256 }, { 0xD00000, 4096 }, { 0xE00000, 8192 }, { 0xF00000, 16384 } }; static const DWORD z[] = { 16, 100, 4096 }; int i, k, j; (void)arg; quiet(1); tl_go = CreateEventW(NULL, 1, 0, NULL); tl_done = CreateEventW(NULL, 0, 0, NULL);
    for (i = 0; i < 12; i++) for (k = 0; k < 3; k++) if (CASE("dll.characteristics_%06lX.data_%lu", a[i].ch, z[k])) { WCHAR f[MAX_PATH]; void *early = NULL, *late[8] = { 0 }; HMODULE m; HANDLE t; int n8 = 0, n = 0, n16 = 0; o_[0] = 0; put_tls(path_in(f, L"al.dll"), x_tdll, n_tdll, a[i].ch, z[k], 0); t = CreateThread(NULL, 0, tl_early, &early, 0, NULL); Sleep(10); SetLastError(0); m = LoadLibraryW(f); SAY("load=%d/%lu", m != NULL, m ? 0 : GetLastError()); if (m) { DWORD al = a[i].al; tl_f = (Blk)GetProcAddress(m, "tls_block"); SetEvent(tl_go); WaitForSingleObject(tl_done, 3000); for (j = 0; j < 8; j++) { HANDLE x = CreateThread(NULL, 0, tl_late, &late[j], 0, NULL); WaitForSingleObject(x, 3000); CloseHandle(x); n += !((ULONG_PTR)late[j] % al); n8 += !((ULONG_PTR)late[j] % 8); n16 += !((ULONG_PTR)late[j] % 16); }
            { BYTE *me = tl_f(); SAY(" aligned to %lu: this thread=%d the earlier thread=%d of 8 later ones=%d; of the later ones aligned to 8=%d to 16=%d data=%s", al, !((ULONG_PTR)me % al), !((ULONG_PTR)early % al), n, n8, n16, me && *me == 0x14 ? "right" : "wrong"); } } put_row(); (void)t; NEXT_PROCESS(); }
    for (i = 0; i < 12; i++) if (CASE("program.characteristics_%06lX", a[i].ch)) { WCHAR f[MAX_PATH], c[20], n[20]; o_[0] = 0; _snwprintf(n, 20, L"al%d.exe", i); put_tls(path_in(f, n), x_txexe, n_txexe, a[i].ch, 100, 2); quiet(0); _snwprintf(c, 20, L"%lu", a[i].al); run_prog(f, c); quiet(1); put_row(); }
}
/* ==== dtl ==== */
static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static void grp_dtl(int arg)
{
    static const char *const k[] = { "TLS_data_and_callbacks", "TLS_callbacks_only", "TLS_data_only", "TLS_directory_without_data_and_callbacks", "no_TLS_directory", "MinGW_default" }; int i, d; (void)arg;
    for (i = 0; i < 6; i++) for (d = 0; d < 3; d++) if (CASE("%s.%s", k[i], d == 0 ? "not_called" : d == 1 ? "DisableThreadLibraryCalls" : "LdrDisableThreadCalloutsForDll")) { WCHAR f[MAX_PATH]; HMODULE m; HANDLE t; o_[0] = 0; path_in(f, L"dt.dll"); if (i == 5) drop(f, x_mdll, n_mdll); else put_tls(f, x_tdll, n_tdll, 0, 100, i == 0 ? 0 : i == 1 ? 1 : i == 2 ? 2 : i == 3 ? 3 : 4); log_on(); m = LoadLibraryW(f); lg("| "); if (d) { char b[60]; SetLastError(0); if (d == 1) { BOOL r = DisableThreadLibraryCalls(m); snprintf(b, 60, "result=%d/%lu | ", r, GetLastError()); } else snprintf(b, 60, "status=%08lX | ", NT(LONG, "LdrDisableThreadCalloutsForDll", HMODULE)(m)); lg(b); } t = CreateThread(NULL, 0, nothing, NULL, 0, NULL); WaitForSingleObject(t, 3000); lg("| FreeLibrary | "); FreeLibrary(m); log_off(); put_row(); NEXT_PROCESS(); }
}
/* ==== exit ==== */
static void grp_exit(int arg)
{
    static const char *const h[] = { "ExitProcess", "FreeLibrary_then_ExitProcess", "return_from_the_entry_point", "TerminateProcess" }; static const WCHAR *const c[] = { L"x", L"f", L"r", L"t" }; int i, k; (void)arg;
    for (k = 0; k < 2; k++) for (i = 0; i < 4; i++) if (CASE("%s.%s", k ? "DLL_imported" : "DLL_by_LoadLibrary_only", h[i])) { WCHAR f[MAX_PATH], q[MAX_PATH]; o_[0] = 0; quiet(0); drop(path_in(q, L"qt.dll"), x_tdll, n_tdll); drop(path_in(q, L"t2.dll"), x_tdll, n_tdll); if (k) drop(path_in(f, L"xs.exe"), x_tsexe, n_tsexe); else drop(path_in(f, L"xd.exe"), x_txexe, n_txexe); run_prog(f, c[i]); put_row(); }
}
/* ==== race ==== */
static HMODULE rc_m; static WCHAR rc_f[MAX_PATH]; static HANDLE rc_e;
static void rc_state(const char *n) { char b[80]; snprintf(b, sizeof b, "[%s: %s] ", n, GetModuleHandleW(rc_f) ? "loaded" : "gone"); lg(b); }
static void NTAPI rc_slow(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; lg("work_begins "); Sleep(250); lg("work_ends "); }
static void NTAPI rc_plain(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)w; (void)c; lg("work "); FreeLibraryWhenCallbackReturns(i, rc_m); SetEventWhenCallbackReturns(i, rc_e); }
static void NTAPI rc_final(PTP_CALLBACK_INSTANCE i, void *c) { char b[100]; (void)i; (void)c; snprintf(b, sizeof b, "finalization_in_the_program(dll %s, event %s) ", GetModuleHandleW(rc_f) ? "loaded" : "gone", WaitForSingleObject(rc_e, 0) ? "not set" : "set"); lg(b); }
static void free_it(void) { DWORD t = GetTickCount(); BOOL r = FreeLibrary(rc_m); char b[80]; t = GetTickCount() - t; snprintf(b, sizeof b, "FreeLibrary=%d%s ", r, t > 120 ? " (it waited)" : ""); lg(b); rc_state("then"); }
static void grp_race(int arg)
{
    static const char *const k[] = { "callback_runs", "callback_is_queued", "object_only", "timer_set_for_300_ms", "TrySubmitThreadpoolCallback_runs", "callback_runs.without_the_library_set", "wait_object_set", "object_only.closed_before_FreeLibrary" }; int i; (void)arg; quiet(0); path_in(rc_f, L"race.dll"); drop(rc_f, x_tdll, n_tdll); rc_e = CreateEventW(NULL, 1, 0, NULL);
    for (i = 0; i < 8; i++) if (CASE("library.%s", k[i])) { TP_CALLBACK_ENVIRON e; PTP_WORK w = NULL; PTP_POOL p = CreateThreadpool(NULL); PTP_TIMER tm = NULL; PTP_WAIT wa = NULL; o_[0] = 0; SetThreadpoolThreadMaximum(p, 1); log_on(); rc_m = LoadLibraryW(rc_f); lg("| "); InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p); if (i != 5) SetThreadpoolCallbackLibrary(&e, rc_m);
        if (i == 3) { FILETIME f; LARGE_INTEGER q; q.QuadPart = -3000000; f.dwLowDateTime = q.LowPart; f.dwHighDateTime = (DWORD)q.HighPart; tm = CreateThreadpoolTimer((PTP_TIMER_CALLBACK)(void *)rc_slow, NULL, &e); SetThreadpoolTimer(tm, &f, 0, 0); } else if (i == 4) TrySubmitThreadpoolCallback((PTP_SIMPLE_CALLBACK)(void *)rc_slow, NULL, &e); else if (i == 6) { wa = CreateThreadpoolWait((PTP_WAIT_CALLBACK)(void *)rc_slow, NULL, &e); SetThreadpoolWait(wa, rc_e, NULL); } else { w = CreateThreadpoolWork(rc_slow, NULL, &e); if (i < 2 || i == 5) SubmitThreadpoolWork(w); if (i == 1) SubmitThreadpoolWork(w); }
        Sleep(80); if (i == 7) { CloseThreadpoolWork(w); w = NULL; Sleep(50); } free_it(); if (i == 6) SetEvent(rc_e); Sleep(800); rc_state("800 ms later"); if (w) { WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w); } if (tm) CloseThreadpoolTimer(tm); if (wa) CloseThreadpoolWait(wa); Sleep(80); rc_state("object closed"); lg("| "); log_off(); put_row(); NEXT_PROCESS(); }
    { static const char *const n[] = { "finalization_in_the_program", "finalization_in_the_DLL.reference_held", "finalization_in_the_program.library_set_too", "finalization_in_the_program.library_set_too.TrySubmit", "no_finalization" }; for (i = 0; i < 5; i++) if (CASE("order.%s", n[i])) { TP_CALLBACK_ENVIRON e; PTP_WORK w; void *c[2]; o_[0] = 0; log_on(); rc_m = LoadLibraryW(rc_f); if (i == 1) LoadLibraryW(rc_f); lg("| "); c[0] = rc_m; c[1] = rc_e; InitializeThreadpoolEnvironment(&e); if (i < 4) e.FinalizationCallback = i == 1 ? (PTP_SIMPLE_CALLBACK)(void *)GetProcAddress(rc_m, "final_cb") : rc_final; if (i == 2 || i == 3) SetThreadpoolCallbackLibrary(&e, rc_m); if (i == 3) { TrySubmitThreadpoolCallback((PTP_SIMPLE_CALLBACK)(void *)rc_plain, c, &e); w = NULL; } else { w = CreateThreadpoolWork(i == 1 ? (PTP_WORK_CALLBACK)(void *)GetProcAddress(rc_m, "free_cb") : rc_plain, c, &e); SubmitThreadpoolWork(w); }
        WaitForSingleObject(rc_e, 2000); rc_state("event set"); if (w) { WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w); } Sleep(150); rc_state("at the end"); lg("| "); log_off(); put_row(); NEXT_PROCESS(); } }
}
/* ==== fls ==== */
static DWORD fl_i; static HANDLE fl_up; static volatile LONG fl_running;
static DWORD WINAPI fl_thread(void *p) { FlsSetValue(fl_i, p); SetEvent(fl_up); return 0; }
static void NTAPI fl_slow(void *p) { (void)p; fl_running = 1; lg("fls_begins "); Sleep(300); lg("fls_ends "); fl_running = 0; }
static void grp_fls(int arg)
{
    static const char *const k[] = { "FlsFree", "FlsFree.callback_in_a_DLL", "FreeLibrary", "FlsFree_then_FreeLibrary", "FlsAlloc_gives_the_index_again", "FlsSetValue_by_another_thread", "ExitProcess" }; int i; (void)arg; quiet(0); path_in(rc_f, L"fls.dll"); drop(rc_f, x_tdll, n_tdll);
    for (i = 0; i < 6; i++) if (CASE("while_the_callback_runs.%s", k[i])) { HANDLE t; DWORD t0, d; char b[120]; o_[0] = 0; log_on(); rc_m = LoadLibraryW(rc_f); lg("| "); fl_up = CreateEventW(NULL, 0, 0, NULL); fl_i = FlsAlloc(i >= 1 && i <= 3 ? (PFLS_CALLBACK_FUNCTION)GetProcAddress(rc_m, "slow_fls") : fl_slow); t = CreateThread(NULL, 0, fl_thread, (void *)5, 0, NULL); WaitForSingleObject(fl_up, 2000); Sleep(80); t0 = GetTickCount();
        if (i == 0 || i == 1 || i == 3) { BOOL r = FlsFree(fl_i); d = GetTickCount() - t0; snprintf(b, 120, "FlsFree=%d %s ", r, d > 120 ? "after waiting" : "at once"); lg(b); } if (i == 2 || i == 3) { BOOL r; t0 = GetTickCount(); r = FreeLibrary(rc_m); d = GetTickCount() - t0; snprintf(b, 120, "FreeLibrary=%d %s ", r, d > 120 ? "after waiting" : "at once"); lg(b); rc_state("then"); } if (i == 4) { DWORD j; FlsFree(fl_i); j = FlsAlloc(NULL); snprintf(b, 120, "FlsAlloc gives %s index %s ", j == fl_i ? "the same" : "another", GetTickCount() - t0 > 120 ? "after waiting" : "at once"); lg(b); } if (i == 5) { BOOL r = FlsSetValue(fl_i, (void *)7); d = GetTickCount() - t0; snprintf(b, 120, "FlsSetValue=%d %s ", r, d > 120 ? "after waiting" : "at once"); lg(b); }
        WaitForSingleObject(t, 3000); lg("the thread has ended "); lg("| "); log_off(); put_row(); NEXT_PROCESS(); }
}
/* ==== names ==== */
static void mapped(HMODULE m) { WCHAR p[600] = L"", *s; void *a = (void *)((ULONG_PTR)m & ~(ULONG_PTR)3); BOOL (WINAPI *f)(HANDLE, void *, WCHAR *, DWORD) = NULL; f = (BOOL (WINAPI *)(HANDLE, void *, WCHAR *, DWORD))GET(g_k32, "K32GetMappedFileNameW"); if (f) f(GetCurrentProcess(), a, p, 600); s = wcsstr(p, L"\\nm\\"); SAY(" %ls", s ? s + 4 : *p ? L"a file elsewhere" : L"no name"); }
static int names_child(const char *dir)      /* started with the program in nm\prog and the current folder nm\cur */
{
    static const WCHAR *const n[] = { L"sub\\x.dll", L"sub\\x", L"sub\\onlyp.dll", L"sub\\onlyp", L"sub/x.dll", L"C:x.dll", L"C:onlyp.dll", L"C:sub\\x.dll", L"x.", L"x", L"noext.", L"noext", L"dot.dll.", L".\\x.dll", L".\\x", L".\\onlyp.dll", L"..\\cur\\x.dll", L"x.dll", L"onlyp.dll", L"onlyp", L"onlyc.dll", L"onlyc", L"*cur\\x", L"*cur\\x.", L"*cur\\noext", L"*cur\\noext.", L"*cur\\x.dll", L"\\??\\*cur\\x.dll", L"\\\\?\\*cur\\x.dll", L"\\\\?\\*cur\\x", L"x.dll ", L" x.dll", L"", L".", L"sub" };
    static const struct { const char *n; DWORD f; } fl[] = { { "LoadLibrary", 0 }, { "AS_DATAFILE", 2 }, { "AS_IMAGE_RESOURCE", 0x20 }, { "ALTERED_SEARCH_PATH", 8 }, { "SEARCH_DEFAULT_DIRS", 0x1000 }, { "SearchPath", 99 } }; int i, k; FILE *out = stdout; g_k32 = GetModuleHandleW(L"kernel32.dll"); SetEnvironmentVariableA("Q_QUIET", "1");
    for (i = 0; i < (int)(sizeof n / sizeof *n); i++) for (k = 0; k < 6; k++) { WCHAR p[MAX_PATH], r[MAX_PATH] = L""; HMODULE m; const WCHAR *star = wcschr(n[i], L'*'); wcscpy(p, n[i]); if (star) _snwprintf(p, MAX_PATH, L"%.*ls%hs\\%ls", (int)(star - n[i]), n[i], dir, star + 1); o_[0] = 0; SetLastError(0); if (fl[k].f == 99) { WCHAR *s; DWORD z = SearchPathW(NULL, p, L".dll", MAX_PATH, r, NULL); if (!z) SAY(" error %lu", GetLastError()); else { s = wcsstr(r, L"\\nm\\"); SAY(" %ls", s ? s + 4 : L"a file elsewhere"); } } else { m = fl[k].f ? LoadLibraryExW(p, NULL, fl[k].f) : LoadLibraryW(p); if (!m) SAY(" error %lu", GetLastError()); else { mapped(m); while (FreeLibrary(m) && fl[k].f != 2 && fl[k].f != 0x20 && GetModuleHandleW(L"x.dll")) ; } } fprintf(out, "%ls.%s=%s\n", n[i][0] ? n[i] : L"(empty)", fl[k].n, o_ + 1); } return 0;
}
static void grp_names(int arg)
{
    static const WCHAR *const d[] = { L"nm", L"nm\\cur", L"nm\\prog", L"nm\\cur\\sub", L"nm\\prog\\sub" }, *const f[] = { L"nm\\cur\\sub\\x.dll", L"nm\\prog\\sub\\x.dll", L"nm\\prog\\sub\\onlyp.dll", L"nm\\cur\\x.dll", L"nm\\cur\\noext", L"nm\\cur\\dot.dll", L"nm\\prog\\x.dll", L"nm\\prog\\noext", L"nm\\prog\\onlyp.dll", L"nm\\cur\\onlyc.dll" }; WCHAR p[MAX_PATH], me[MAX_PATH], c[MAX_PATH], a[MAX_PATH + 20], r[MAX_PATH]; int i; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE h; char *b, *s, *w; DWORD e = 0; (void)arg; if (!CASE("run")) return;
    for (i = 0; i < 5; i++) CreateDirectoryW(path_in(p, d[i]), NULL); for (i = 0; i < 10; i++) drop(path_in(p, f[i]), x_tdll, n_tdll); GetModuleFileNameW(NULL, me, MAX_PATH); CopyFileW(me, path_in(p, L"nm\\prog\\prog.exe"), FALSE); path_in(c, L"nm\\cur"); path_in(r, L"nm"); _snwprintf(a, MAX_PATH + 20, L"\"%ls\" names_ \"%ls\"", p, r); { WCHAR o[MAX_PATH]; h = outfile(o, 60); } memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = h; o_[0] = 0; if (!CreateProcessW(p, a, NULL, NULL, TRUE, 0, NULL, c, &si, &pi)) { SAY("not started %lu", GetLastError()); put_row(); return; } if (WaitForSingleObject(pi.hProcess, 9000)) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &e); SAY("exit code=%lX", e); put_row(); b = slurp(h);
    for (s = b; *s; s = w) { char *v; w = strchr(s, '\n'); if (w) *w++ = 0; else w = s + strlen(s); s[strcspn(s, "\r")] = 0; v = strrchr(s, '='); if (!v) continue; *v++ = 0; if (CASE("%s", s)) { o_[0] = 0; SAY("%s", v); put_row(); } }
}
/* ==== delay ==== */
typedef struct { DWORD Attributes, DllName, ModuleHandle, Iat, Int, BoundIat, UnloadInfo, Stamp; } Dld;
typedef struct { ULONG Size; const Dld *Desc; void **Thunk; const char *Dll; struct { ULONG ByName; union { const char *Name; ULONG Ordinal; } u; } Api; void *Base, *Unused; ULONG LastError; } Dinf;
static struct { char dll[40]; struct { WORD hint; char n[40]; } fn; HMODULE mod; ULONG_PTR iat[2], in[2]; Dld d; } dl_; static int dl_give;
static DWORD WINAPI dl_func(void) { return 0x1440; }
static void *WINAPI dl_hook(ULONG reason, Dinf *i) { SAY(" {hook reason=%lu size=%lu(%d expected) descriptor=%s thunk=%s dll=%s %s=", reason, i->Size, (int)sizeof *i, i->Desc == &dl_.d ? "right" : "ANOTHER", i->Thunk == (void **)&dl_.iat[0] ? "right" : "ANOTHER", i->Dll ? i->Dll : "NULL", i->Api.ByName ? "name" : "ordinal"); if (i->Api.ByName) SAY("%s", i->Api.u.Name ? i->Api.u.Name : "NULL"); else SAY("%lu", i->Api.u.Ordinal); SAY(" base=%s error=%lu(%lX)}", i->Base ? "set" : "NULL", i->LastError, i->LastError); return dl_give ? (void *)dl_func : NULL; }
static void grp_delay(int arg)
{
    static const struct { const char *n, *dll, *fn; int ord; } c[] = { { "all_there", "version.dll", "GetFileVersionInfoSizeW", 0 }, { "dll_missing", "q1440missing.dll", "Foo", 0 }, { "function_missing", "version.dll", "Q1440Foo", 0 }, { "ordinal_missing", "version.dll", NULL, 4999 }, { "dll_missing_by_ordinal", "q1440missing.dll", NULL, 7 }, { "dll_is_not_an_image", "q1440bad.dll", "Foo", 0 } }; static const char *const h[] = { "no_hook", "hook_gives_NULL", "hook_gives_a_function", "system_hook_of_kernel32", "own_hook_as_system_hook_too" }; int i, k; BYTE *base = (BYTE *)GetModuleHandleW(NULL); typedef void *(WINAPI *Res)(void *, const Dld *, void *, void *, void **, ULONG); Res res = (Res)GET(g_k32, "ResolveDelayLoadedAPI"); void *sys = GET(g_k32, "DelayLoadFailureHook"); (void)arg;
#define RVA(x) ((DWORD)((BYTE *)(x) - base))
    for (i = 0; i < 6; i++) for (k = 0; k < 5; k++) if (CASE("%s.%s", c[i].n, h[k])) { void *r = NULL; DWORD e = 0; int t; o_[0] = 0; if (!res) { SKIPROW("no ResolveDelayLoadedAPI"); continue; } if (i == 5) { WCHAR f[MAX_PATH]; drop(path_in(f, L"q1440bad.dll"), "not an image", 12); SetDllDirectoryW(g_dir); } memset(&dl_, 0, sizeof dl_); strcpy(dl_.dll, c[i].dll); if (c[i].fn) strcpy(dl_.fn.n, c[i].fn); dl_.in[0] = c[i].fn ? (ULONG_PTR)RVA(&dl_.fn) : (ULONG_PTR)c[i].ord | ((ULONG_PTR)1 << (sizeof(void *) * 8 - 1)); dl_.iat[0] = (ULONG_PTR)0x1440; dl_.d.Attributes = 1; dl_.d.DllName = RVA(dl_.dll); dl_.d.ModuleHandle = RVA(&dl_.mod); dl_.d.Iat = RVA(dl_.iat); dl_.d.Int = RVA(dl_.in); dl_give = k == 2 || k == 4;
        for (t = 0; t < 2; t++) { g_exc = 0; TRY SetLastError(77); r = res(base, &dl_.d, k == 1 || k == 2 ? (void *)dl_hook : NULL, k == 3 ? sys : k == 4 ? (void *)dl_hook : NULL, (void **)&dl_.iat[0], 0); e = GetLastError(); CATCH if (g_exc) { SAY(" exception=%08lX", g_exc); if (g_xn) { DWORD j; SAY(" parameters=%lu", g_xn); (void)j; } g_exc = 0; } else SAY(" result=%s error=%lu", !r ? "NULL" : r == (void *)dl_func ? "the hook's function" : "a function", e); SAY(" table entry=%s module=%s;", dl_.iat[0] == 0x1440 ? "untouched" : dl_.iat[0] == (ULONG_PTR)r ? "the result" : "something else", dl_.mod ? "set" : "NULL"); } put_row(); NEXT_PROCESS(); }
}
/* ==== missing ==== */
static void grp_missing(int arg)
{
    static const BYTE ret1_64[] = { 0xB8, 1, 0, 0, 0, 0xC3 }, ret1_32[] = { 0xB8, 1, 0, 0, 0, 0xC2, 12, 0 }, exit_[] = { 0x31, 0xC0, 0xC3 }; const void *dc = B64 ? (const void *)ret1_64 : (const void *)ret1_32; size_t dn = B64 ? sizeof ret1_64 : sizeof ret1_32; static const char *const yes[] = { "yes" }, *const no[] = { "nofn" }, *const kno[] = { "Q1440NoSuchFunction" }; WCHAR a[MAX_PATH], b[MAX_PATH]; int i, k; static const struct { const char *n, *dll; int which; } c[] = { { "function_there", "qb.dll", 0 }, { "function_not_exported", "qb.dll", 1 }, { "dll_missing", "qnone.dll", 1 }, { "function_not_in_kernel32", "KERNEL32.dll", 2 }, { "dll_without_exports", "qc.dll", 1 } }; (void)arg;
    mkpe(path_in(b, L"qb.dll"), B64, 1, 0x10000000, dc, dn, NULL, NULL, 0, "qb.dll", "yes", 0x1000); mkpe(path_in(b, L"qc.dll"), B64, 1, 0x10000000, dc, dn, NULL, NULL, 0, NULL, NULL, 0); SetDllDirectoryW(g_dir); SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    for (i = 0; i < 5; i++) for (k = 0; k < 4; k++) if (CASE("%s.%s", c[i].n, k == 0 ? "LoadLibrary" : k == 1 ? "LoadLibrary.ALTERED_SEARCH_PATH" : k == 2 ? "DONT_RESOLVE_DLL_REFERENCES" : "program_start")) { const char *const *fn = c[i].which == 0 ? yes : c[i].which == 1 ? no : kno; o_[0] = 0; if (k < 3) { HMODULE m; mkpe(path_in(a, L"qa.dll"), B64, 1, 0x11000000, dc, dn, c[i].dll, fn, 1, "qa.dll", "a", 0x1000); SetLastError(0); m = LoadLibraryExW(a, NULL, k == 1 ? 8 : k == 2 ? 1 : 0); SAY("%s error=%lu; the imported DLL afterwards=%s", m ? "loaded" : "NULL", m ? 0 : GetLastError(), GetModuleHandleA(c[i].dll) ? "loaded" : "not loaded"); if (m) FreeLibrary(m); SetLastError(0); { HANDLE h = NULL; LONG s; UStr u; ustr(&u, a); if (k == 0) { s = NT(LONG, "LdrLoadDll", const WCHAR *, ULONG *, UStr *, HANDLE *)(NULL, NULL, &u, &h); SAY("; LdrLoadDll=%08lX", s); } } }
        else { mkpe(path_in(a, L"qa.exe"), B64, 0, 0x400000, exit_, sizeof exit_, c[i].dll, fn, 1, NULL, NULL, 0); run_prog(a, L""); } put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "missing", grp_missing, 0, 0, 10000 }, { "race", grp_race, 0, 0, 25000 }, { "fls", grp_fls, 0, 0, 10000 }, { "exit", grp_exit, 0, 0, 8000 }, { "delay", grp_delay, 0, 0, 10000 }, { "dtl", grp_dtl, 0, 0, 8000 }, { "tls", grp_tls, 0, 0, 20000 }, { "names", grp_names, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)run_lines; (void)restart_rows; (void)in2; if (argc > 2 && !strcmp(argv[1], "names_")) return names_child(argv[2]); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440load2"); }
