/*
 * sweep444_oracle.c - suite "q1440att28": DebugActiveProcess on a process in which a thread holds the loader lock.
 *   attach   how the lock is held or was left x what the debugger does: time of the call, every event with its time      again  the same after the lock was let go
 */
#include "run28/dog.h"
#include "run27/one.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HANDLE here, letgo; static int how_; static DWORD t_hold; static volatile LONG first = 1;
static const char *const hn[] = { "nobody_holds_it", "DllMain_ATTACH_waits", "DllMain_THREAD_ATTACH_waits", "notification_callback_waits", "LdrLockLoaderLock_held", "TerminateThread_in_DllMain_ATTACH", "TerminateThread_in_the_notification_callback", "TerminateThread_with_LdrLockLoaderLock", "DllMain_ATTACH_waits_and_another_thread_waits_for_the_lock", "DllMain_ATTACH_busy_loop", "DllMain_DETACH_waits" };
static void stand(void) { if (InterlockedExchange(&first, 0)) { t_hold = GetCurrentThreadId(); SetEvent(here); if (how_ == 9) while (WaitForSingleObject(letgo, 0)) { } else WaitForSingleObject(letgo, INFINITE); } }
static BOOL WINAPI dm(HINSTANCE h, DWORD why, void *x) { (void)h; (void)x; if ((why == 1 && (how_ == 1 || how_ == 5 || how_ == 8 || how_ == 9)) || (why == 2 && how_ == 2) || (why == 0 && how_ == 10)) stand(); return TRUE; }
typedef void (CALLBACK *LDRN)(ULONG, const void *, void *); static void CALLBACK note(ULONG r, const void *d, void *c) { (void)d; (void)c; if (r == 1) stand(); }
static HMODULE held(int i) { BYTE c[16] = { 0 }; ULONG_PTR a = (ULONG_PTR)dm; WCHAR f[MAX_PATH], n[30]; _snwprintf(n, 30, L"h%lu_%d.dll", GetCurrentProcessId(), i); path_in(f, n); if (sizeof a == 8) { c[0] = 0x48; c[1] = 0xB8; memcpy(c + 2, &a, sizeof a); c[10] = 0xFF; c[11] = 0xE0; } else { c[0] = 0xB8; memcpy(c + 1, &a, sizeof a); c[5] = 0xFF; c[6] = 0xE0; } mkpe(f, sizeof a == 8, 1, 0x32000000 + i * 0x100000, c, sizeof c, NULL, NULL, 0, "h.dll", "f", 0x1000); return LoadLibraryW(f); }
static DWORD WINAPI holder(void *x) { ULONG d; void *ck; HMODULE m; (void)x; if (how_ == 4 || how_ == 7) { NT(NTS, "LdrLockLoaderLock", ULONG, ULONG *, void **)(0, &d, &ck); stand(); NT(NTS, "LdrUnlockLoaderLock", ULONG, void *)(0, ck); } else { m = held(1); if (how_ == 10 && m) FreeLibrary(m); } return 0; }
static DWORD WINAPI nothing(void *x) { (void)x; return 0; } static DWORD WINAPI waits(void *x) { (void)x; held(2); return 0; }
static int child(char **v)
{
    HANDLE t; void *ck; char n[60]; how_ = atoi(v[2]); GetTempPathW(MAX_PATH - 60, g_dir); snprintf(n, 60, "q28here%s", v[3]); here = OpenEventA(EVENT_ALL_ACCESS, FALSE, n); snprintf(n, 60, "q28go%s", v[3]); letgo = OpenEventA(EVENT_ALL_ACCESS, FALSE, n); if (how_ == 3 || how_ == 6) NT(NTS, "LdrRegisterDllNotification", ULONG, LDRN, void *, void **)(0, note, NULL, &ck);
    if (!how_) SetEvent(here); else if (how_ == 2) { held(1); CreateThread(NULL, 0, nothing, NULL, 0, NULL); } else { t = CreateThread(NULL, 0, holder, NULL, 0, NULL); if (how_ >= 5 && how_ <= 7) { while (first) Sleep(1); Sleep(20); TerminateThread(t, 7); } if (how_ == 8) { while (first) Sleep(1); CreateThread(NULL, 0, waits, NULL, 0, NULL); } } Sleep(8000); TerminateProcess(GetCurrentProcess(), 0x27); return 0;
}
static DWORD at0; static DWORD at(void) { DWORD t = GetTickCount() - at0; return t < 60 ? 0 : t < 300 ? 1 : t < 1000 ? 2 : t < 2500 ? 3 : 4; } static const char *const an[] = { "<60ms", "<300ms", "<1s", "<2.5s", "later" };
static int events(DWORD total, int *brk)
{
    static const char *const n[] = { "?", "EXCEPTION", "CREATE_THREAD", "CREATE_PROCESS", "EXIT_THREAD", "EXIT_PROCESS", "LOAD_DLL", "UNLOAD_DLL", "STRING", "RIP" }; DEBUG_EVENT e; char last[60] = "", b[60]; int k = 0, lt = -1; DWORD t0 = GetTickCount(); if (brk) *brk = 0; while (GetTickCount() - t0 < total) { DWORD how = DBG_CONTINUE; if (!WaitForDebugEvent(&e, 200)) continue; snprintf(b, 60, "%s", n[e.dwDebugEventCode]); if (e.dwDebugEventCode == 1) snprintf(b, 60, "EXCEPTION(%lX)", (unsigned long)e.u.Exception.ExceptionRecord.ExceptionCode); if (strcmp(b, last)) { if (k > 1) SAY("*%d", k); SAY(" %s", b); k = 0; strcpy(last, b); } k++; if ((int)at() != lt) { lt = (int)at(); SAY("[%s]", an[lt]); } if (e.dwDebugEventCode == 2 && t_hold && e.dwThreadId == t_hold) SAY("(holder)");
        if (e.dwDebugEventCode == 1) { if (e.u.Exception.ExceptionRecord.ExceptionCode == 0x80000003 || e.u.Exception.ExceptionRecord.ExceptionCode == 0x4000001F) { if (brk) *brk = 1; } else how = DBG_EXCEPTION_NOT_HANDLED; } if (e.dwDebugEventCode == 3 && e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile); if (e.dwDebugEventCode == 6 && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile); ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); if (e.dwDebugEventCode == 5) { SAY("(code_%lX)", (unsigned long)e.u.ExitProcess.dwExitCode); return 1; } } if (k > 1) SAY("*%d", k); return 0;
}
static void grp_attach(int what)
{
    static const char *const wn[] = { "", ".then_the_lock_is_let_go", ".DebugBreakProcess_behind", ".DebugActiveProcessStop_after_1_s", ".TerminateProcess_after_1_s" }; int h, w; WCHAR me[MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (w = what ? 1 : 0; w < (what ? 5 : 1); w++) for (h = 0; h < 11; h++) { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[500]; char n[60]; HANDLE e1, e2; int brk = 0, over; if (w == 1 && h >= 5 && h <= 7) continue; if (w > 1 && h != 1 && h != 3 && h != 6) continue; if (!CASE("%s%s", hn[h], wn[w])) continue; BEGIN(12000); snprintf(n, 60, "q28here%lu", GetCurrentProcessId()); e1 = CreateEventA(NULL, 1, 0, n); snprintf(n, 60, "q28go%lu", GetCurrentProcessId()); e2 = CreateEventA(NULL, 1, 0, n);
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 500, L"\"%ls\" hold %d %lu", me, h, GetCurrentProcessId()); if (!CreateProcessW(me, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY("start/%lu", GetLastError()); END_ROW(); continue; } if (WaitForSingleObject(e1, 3000)) SAY("the lock is not held "); Sleep(150);
        at0 = GetTickCount(); YES("DebugActiveProcess", DebugActiveProcess(pi.dwProcessId)); SAY("[%s]", an[at()]); at0 = GetTickCount(); over = events(900, &brk); SAY(" | break-in=%s", brk ? "yes" : "no"); if (w == 1) { SetEvent(e2); at0 = GetTickCount(); SAY(" | let_go:"); over = events(600, NULL); } if (w == 2) { at0 = GetTickCount(); YES("| DebugBreakProcess", DebugBreakProcess(pi.hProcess)); SAY("[%s]", an[at()]); over = events(600, NULL); } if (w == 3) { at0 = GetTickCount(); YES("| Stop", DebugActiveProcessStop(pi.dwProcessId)); SAY("[%s] runs=%s", an[at()], WaitForSingleObject(pi.hProcess, 200) ? "yes" : "no"); }
        at0 = GetTickCount(); if (!over) { YES("| TerminateProcess", TerminateProcess(pi.hProcess, 0x99)); if (w != 3) events(600, NULL); } SAY(" ended=%s", WaitForSingleObject(pi.hProcess, 1000) ? "no" : "yes"); SAY("[%s]", an[at()]); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); END_ROW(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "attach", grp_attach, 0, 0, 45000 }, { "again", grp_attach, 1, 0, 80000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)beside; (void)one; if (argc == 4 && !strcmp(argv[1], "hold")) { g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll"); return child(argv); } return frame_main(argc, argv, groups, 2, "q1440att28"); }
