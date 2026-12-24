/*
 * sweep348_oracle.c - suite "q1440core8": open questions about calls into the program and handles.
 *   keep    callbacks that change the registers a function must keep (x86: ebx, esi, edi, also without taking the arguments off the stack; x64: rbx, rsi, rdi, r12-r15, xmm6-xmm15)
 *   vol     x64: what the registers a function may change hold after calls of ntdll.dll
 *   apc     what a hook at the start of KiUserApcDispatcher sees for each kind of APC
 *   ods     debug strings over 511 characters: the events, the first and the second time     susp   a suspended waiter of an event, a semaphore, a timer and a mutex
 *   strict  when NtClose raises under the strict handle policy: the case that raised, one step left out at a time
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "regs_code.inc"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static BYTE *xc_;
static void code_init(void) { if (!xc_) { xc_ = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE); memcpy(xc_, code_, sizeof code_); } }
/* where an address lies: module and, when it is one, the export */
static const char *where(const void *p)
{
    static char b[300]; MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], *s; if (!p) return "NULL"; if (!VirtualQuery(p, &m, sizeof m) || m.State != MEM_COMMIT) return "no memory"; if (m.Type != MEM_IMAGE) return "private memory"; if (!GetModuleFileNameA(m.AllocationBase, f, MAX_PATH)) return "an image without a name"; s = strrchr(f, '\\'); s = s ? s + 1 : f; if (m.AllocationBase == (void *)GetModuleHandleW(NULL)) return "the program"; snprintf(b, sizeof b, "%s", s);
    { BYTE *a = m.AllocationBase; IMAGE_NT_HEADERS *h = (void *)(a + ((IMAGE_DOS_HEADER *)a)->e_lfanew); DWORD ev = h->OptionalHeader.DataDirectory[0].VirtualAddress, i, k; IMAGE_EXPORT_DIRECTORY *e = (void *)(a + ev); if (ev) for (i = 0; i < e->NumberOfFunctions; i++) if (((DWORD *)(a + e->AddressOfFunctions))[i] == (DWORD)((const BYTE *)p - a)) { const char *nm = NULL; for (k = 0; k < e->NumberOfNames; k++) if (((WORD *)(a + e->AddressOfNameOrdinals))[k] == i) nm = (const char *)a + ((DWORD *)(a + e->AddressOfNames))[k]; if (nm) snprintf(b + strlen(b), sizeof b - strlen(b), "!%s", nm); else snprintf(b + strlen(b), sizeof b - strlen(b), "!#%lu", i + e->Base); break; } } return b;
}
/* ==== keep ==== */
static DWORD WINAPI kp_wait(void *p) { return WaitForSingleObject(p, 1000); }
static void grp_keep(int arg)
{
    static const struct { const char *n; int cb, api; } k[] = { { "EnumDisplayMonitors", 4, 4 }, { "FlsFree", 1, 1 }, { "InitOnceExecuteOnce", 3, 4 }, { "window_procedure.SendMessage", 4, 4 }, { "window_procedure.DispatchMessage", 4, 1 }, { "window_procedure.CallWindowProc", 4, 5 }, { "SetTimer.DispatchMessage", 4, 1 }, { "EnumThreadWindows", 2, 3 }, { "EnumWindows", 2, 2 }, { "EnumChildWindows", 2, 3 }, { "WH_GETMESSAGE.PeekMessage", 3, 5 }, { "WH_CALLWNDPROC.SendMessage", 3, 4 }, { "QueueUserAPC.SleepEx", 1, 2 }, { "EnumSystemLocalesEx", 3, 4 }, { "EnumFontFamiliesEx", 4, 5 }, { "EnumProps", 3, 2 }, { "EnumResourceTypes", 3, 3 }, { "thread_function", 1, 1 }, { "threadpool.work", 3, 1 } };
#ifdef _WIN64
    static const char *const how[] = { "changed" }, *const rn[] = { "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15" }; enum { HOW = 1 }; typedef LONGLONG (WINAPI *C)(void *, ULONG_PTR *, ULONGLONG *);
#else
    static const char *const how[] = { "changed", "kept_but_cdecl", "changed_and_cdecl" }, *const rn[] = { "ebx", "esi", "edi" }; enum { HOW = 3 }; typedef DWORD (__cdecl *C)(void *, ULONG_PTR *, DWORD, DWORD *);
#endif
    int i, h, j; (void)arg; code_init();
    for (h = 0; h < HOW; h++) for (i = 0; i < (int)(sizeof k / sizeof *k); i++) if (CASE("%s.%s", k[i].n, how[h])) {
        ULONG_PTR a[6] = { 0 }; void *cb = xc_ + c_clob, *fn = NULL; HWND w = NULL; MSG m; INIT_ONCE once = INIT_ONCE_STATIC_INIT; LOGFONTW lf; long long r; int same = 1; HMODULE u = LoadLibraryW(L"user32.dll"), g = LoadLibraryW(L"gdi32.dll"); HANDLE t = NULL; o_[0] = 0;
#ifndef _WIN64
        *(WORD *)(xc_ + 0x15) = (WORD)(h ? 0 : k[i].cb * 4); if (h == 1) { xc_[0] = 0xB8; xc_[5] = 0xB8; xc_[10] = 0xB8; }
#endif
        if ((i >= 3 && i < 12) || i == 15) { w = CreateWindowExW(0, L"STATIC", L"q", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL); if (i == 9) CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 9, 9, w, NULL, NULL, NULL); if (i < 5) SetWindowLongPtrW(w, GWLP_WNDPROC, (LONG_PTR)cb); }
        switch (i) {
        case 0: fn = GET(u, "EnumDisplayMonitors"); a[2] = (ULONG_PTR)cb; break;
        case 1: { DWORD f = FlsAlloc((PFLS_CALLBACK_FUNCTION)cb); FlsSetValue(f, &m); fn = GET(g_k32, "FlsFree"); a[0] = f; break; }
        case 2: fn = GET(g_k32, "InitOnceExecuteOnce"); a[0] = (ULONG_PTR)&once; a[1] = (ULONG_PTR)cb; break;
        case 3: fn = GET(u, "SendMessageW"); a[0] = (ULONG_PTR)w; a[1] = WM_APP; break;
        case 4: PostMessageW(w, WM_APP, 0, 0); PeekMessageW(&m, w, WM_APP, WM_APP, PM_REMOVE); fn = GET(u, "DispatchMessageW"); a[0] = (ULONG_PTR)&m; break;
        case 5: fn = GET(u, "CallWindowProcW"); a[0] = (ULONG_PTR)cb; a[1] = (ULONG_PTR)w; a[2] = WM_APP; break;
        case 6: SetTimer(NULL, 0, 10, (TIMERPROC)cb); GetMessageW(&m, NULL, WM_TIMER, WM_TIMER); fn = GET(u, "DispatchMessageW"); a[0] = (ULONG_PTR)&m; break;
        case 7: fn = GET(u, "EnumThreadWindows"); a[0] = GetCurrentThreadId(); a[1] = (ULONG_PTR)cb; break;
        case 8: fn = GET(u, "EnumWindows"); a[0] = (ULONG_PTR)cb; break;
        case 9: fn = GET(u, "EnumChildWindows"); a[0] = (ULONG_PTR)w; a[1] = (ULONG_PTR)cb; break;
        case 10: SetWindowsHookExW(WH_GETMESSAGE, (HOOKPROC)cb, NULL, GetCurrentThreadId()); PostMessageW(w, WM_APP, 0, 0); fn = GET(u, "PeekMessageW"); a[0] = (ULONG_PTR)&m; a[4] = PM_REMOVE; break;
        case 11: SetWindowsHookExW(WH_CALLWNDPROC, (HOOKPROC)cb, NULL, GetCurrentThreadId()); fn = GET(u, "SendMessageW"); a[0] = (ULONG_PTR)w; a[1] = WM_APP; break;
        case 12: QueueUserAPC((PAPCFUNC)cb, GetCurrentThread(), 0); fn = GET(g_k32, "SleepEx"); a[1] = 1; break;
        case 13: fn = GET(g_k32, "EnumSystemLocalesEx"); a[0] = (ULONG_PTR)cb; break;
        case 14: memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET; fn = GET(g, "EnumFontFamiliesExW"); a[0] = (ULONG_PTR)GetDC(NULL); a[1] = (ULONG_PTR)&lf; a[2] = (ULONG_PTR)cb; break;
        case 15: SetPropW(w, L"q1440", (HANDLE)1); SetPropW(w, L"q1441", (HANDLE)1); fn = GET(u, "EnumPropsW"); a[0] = (ULONG_PTR)w; a[1] = (ULONG_PTR)cb; break;
        case 16: fn = GET(g_k32, "EnumResourceTypesW"); a[0] = (ULONG_PTR)u; a[1] = (ULONG_PTR)cb; break;
        case 17: t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)cb, NULL, 0, NULL); fn = (void *)kp_wait; a[0] = (ULONG_PTR)t; break;
        default: { PTP_WORK q = CreateThreadpoolWork((PTP_WORK_CALLBACK)cb, NULL, NULL); int z; for (z = 0; z < 20; z++) SubmitThreadpoolWork(q); WaitForThreadpoolWorkCallbacks(q, FALSE); fn = (void *)kp_wait; a[0] = (ULONG_PTR)CreateEventW(NULL, 0, 1, NULL); SAY("20 callbacks done; "); break; } }
        if (!fn) { SKIPROW("no such function"); continue; }
        {
#ifdef _WIN64
            ULONGLONG o[17] = { 0 }; r = ((C)(void *)(xc_ + c_callr))(fn, a, o); SAY("result=%lX changed for the caller:", (DWORD)r); for (j = 0; j < 17; j++) if (o[j] != (j < 7 ? 0x1111111111111111ull * (ULONGLONG)(j > 4 ? j + 2 : j + 1) : 0xA0A0A0A0A0A0A000ull + (ULONGLONG)j - 1)) { SAY(" %s%s", rn[j], o[j] == 0x6666666666666666ull ? "" : "(another value)"); same = 0; } if (same) SAY(" none");
#else
            DWORD o[4] = { 0 }; r = ((C)(void *)(xc_ + c_callr))(fn, a, (DWORD)k[i].api, o); SAY("result=%lX changed for the caller:", (DWORD)r); for (j = 0; j < 3; j++) if (o[j] != 0x11111111u * (DWORD)(j + 1)) { SAY(" %s%s", rn[j], o[j] == 0x66666666 ? "" : "(another value)"); same = 0; } if (same) SAY(" none"); if (o[3]) SAY(" left on the stack=%ld", (long)o[3]);
#endif
        }
        if (t) { DWORD c = 0; GetExitCodeThread(t, &c); SAY(" exit code of the thread=%lX", c); }
        put_row(); NEXT_PROCESS();
    }
}
/* ==== vol ==== */
static void grp_vol(int arg)
{
#ifdef _WIN64
    static const char *const f[] = { "NtClose", "NtQuerySystemTime", "NtYieldExecution", "NtSetEvent", "NtFlushProcessWriteBuffers", "NtTestAlert", "ZwClose" }; static const char *const rn[] = { "rax", "rcx", "rdx", "r8", "r9", "r10", "r11" }; static const ULONGLONG was[] = { 0, 0, 0x2020202020202020ull, 0x8080808080808080ull, 0x9090909090909090ull, 0x1010101010101010ull, 0x1B1B1B1B1B1B1B1Bull }; int i, j; (void)arg; code_init();
    for (i = 0; i < 7; i++) if (CASE("%s", f[i])) { ULONGLONG o[20] = { 0 }; LONGLONG tm = 0; void *fn = GET(g_nt, f[i]); ULONGLONG in = i == 1 ? (ULONGLONG)(ULONG_PTR)&tm : 0; o_[0] = 0; if (!fn) { SKIPROW("no such function"); continue; } SAY("first bytes=%02X%02X%02X%02X;", ((BYTE *)fn)[0], ((BYTE *)fn)[1], ((BYTE *)fn)[2], ((BYTE *)fn)[3]);
        ((void (WINAPI *)(void *, ULONGLONG, ULONGLONG *))(void *)(xc_ + c_volr))(fn, in, o); if (i != 4) SAY(" rax=%llX", o[0]); for (j = 1; j < 7; j++) if (j > 1 && o[j] == was[j]) SAY(" %s=kept", rn[j]); else if (j == 1 && o[j] == in) SAY(" rcx=kept"); else if (!o[j]) SAY(" %s=0", rn[j]); else if (j == 6 && o[j] < 0x10000) SAY(" r11=%llX", o[j]); else SAY(" %s=%s", rn[j], where((void *)(ULONG_PTR)o[j])); for (j = 0; j < 6; j++) { ULONGLONG w = 0xB0B0B0B0B0B0B000ull + (ULONGLONG)j; if (o[7 + 2 * j] == w && o[8 + 2 * j] == w) SAY(" xmm%d=kept", j); else if (!o[7 + 2 * j] && !o[8 + 2 * j]) SAY(" xmm%d=0", j); else SAY(" xmm%d=another", j); } put_row(); }
#else
    (void)arg;
#endif
}
/* ==== apc ==== */
static volatile LONG ap_n; static HANDLE ap_ctx;
static void CALLBACK ap_user(ULONG_PTR a) { (void)a; ap_n++; }
static void NTAPI ap_three(void *a, void *b, void *c) { (void)a; (void)b; (void)c; ap_n++; }
static void CALLBACK ap_io(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; ap_n++; }
static void CALLBACK ap_timer(void *a, DWORD l, DWORD h) { (void)a; (void)l; (void)h; ap_n++; }
static const char *ap_name(ULONG_PTR v) { static char b[60]; if (v == (ULONG_PTR)ap_user || v == (ULONG_PTR)ap_three || v == (ULONG_PTR)ap_io || v == (ULONG_PTR)ap_timer) return "the program's routine"; if (v == (ULONG_PTR)ap_ctx && v) return "the activation context"; if (v < 0x2000 || v == (ULONG_PTR)-1) { snprintf(b, sizeof b, "%lX", (unsigned long)v); return b; } return where((void *)v); }
static void grp_apc(int arg)
{
    static const char *const k[] = { "QueueUserAPC", "QueueUserAPC.with_an_activation_context", "QueueUserAPC2", "QueueUserAPC2.special", "NtQueueApcThread", "NtQueueApcThreadEx", "WriteFileEx", "SetWaitableTimer" }; int i, j; (void)arg; code_init();
    for (i = 0; i < 8; i++) if (CASE("%s", k[i])) { BYTE *t = (BYTE *)GET(g_nt, "KiUserApcDispatcher"), patch[16] = { 0 }; DWORD old, r = 0; ULONG_PTR *b = (ULONG_PTR *)(xc_ + c_h_buf), hook = (ULONG_PTR)(xc_ + c_hook), cookie = 0; const size_t psz = sizeof(void *) == 8 ? 16 : 8; HANDLE f = NULL, tm = NULL; WCHAR p[MAX_PATH]; static OVERLAPPED ov; static char rb[8]; ACTCTXW ac; o_[0] = 0; ap_n = 0; ap_ctx = NULL; if (!t) { SKIPROW("no KiUserApcDispatcher"); continue; }
        if (i == 1) { static const char mt[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"></assembly>"; path_in(p, L"a.manifest"); f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, mt, sizeof mt - 1, &r, NULL); CloseHandle(f); memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = p; ap_ctx = CreateActCtxW(&ac); SAY("context=%s ", ap_ctx != INVALID_HANDLE_VALUE ? "made" : "NOT MADE"); ActivateActCtx(ap_ctx, &cookie); }
        if (i == 6) f = CreateFileW(path_in(p, L"r.bin"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL); if (i == 7) tm = CreateWaitableTimerW(NULL, 1, NULL);
        *(void **)(xc_ + c_h_target) = t; memcpy(xc_ + c_h_saved, t, psz); if (psz == 16) { patch[0] = 0xFF; patch[1] = 0x25; memcpy(patch + 6, &hook, sizeof hook); patch[14] = patch[15] = 0x90; } else { patch[0] = 0x68; memcpy(patch + 1, &hook, 4); patch[5] = 0xC3; patch[6] = patch[7] = 0x90; }
        VirtualProtect(t, 16, PAGE_EXECUTE_READWRITE, &old); memcpy(t, patch, psz); FlushInstructionCache(GetCurrentProcess(), t, 16);
        switch (i) { case 0: case 1: r = QueueUserAPC(ap_user, GetCurrentThread(), 0x1440); break; case 2: case 3: { void *q = GET(GetModuleHandleW(L"kernelbase.dll"), "QueueUserAPC2"); r = q ? (DWORD)((BOOL (WINAPI *)(PAPCFUNC, HANDLE, ULONG_PTR, int))q)(ap_user, GetCurrentThread(), 0x1440, i == 3) : 99; if (!r) SAY("error %lu ", GetLastError()); break; }
        case 4: r = (DWORD)NT(LONG, "NtQueueApcThread", HANDLE, void *, void *, void *, void *)(GetCurrentThread(), (void *)ap_three, (void *)0x1440, (void *)0x1441, (void *)0x1442); break; case 5: r = (DWORD)NT(LONG, "NtQueueApcThreadEx", HANDLE, HANDLE, void *, void *, void *, void *)(GetCurrentThread(), NULL, (void *)ap_three, (void *)0x1440, (void *)0x1441, (void *)0x1442); break; case 6: r = (DWORD)WriteFileEx(f, rb, 4, &ov, ap_io); break; default: { LARGE_INTEGER d; d.QuadPart = -10000; r = (DWORD)SetWaitableTimer(tm, &d, 0, ap_timer, (void *)0x1440, FALSE); break; } }
        SAY("queued=%lX", r); r = SleepEx(300, TRUE); if (!memcmp(t, patch, psz)) { memcpy(t, xc_ + c_h_saved, psz); FlushInstructionCache(GetCurrentProcess(), t, 16); SAY(" THE HOOK WAS NOT REACHED"); }
        SAY(" SleepEx=%lX ran=%ld; the first words of the stack:", r, ap_n); for (j = 0; j < 6; j++) SAY(" [%d]=%s", j, ap_name(b[j])); SAY("; RtlDispatchAPC=%s", GET(g_nt, "RtlDispatchAPC") ? "exported by name" : "no export of that name"); SAY(" ordinal 8=%s", where((void *)GetProcAddress(g_nt, (LPCSTR)8))); if (cookie) DeactivateActCtx(0, cookie); put_row(); NEXT_PROCESS(); }
}
/* ==== ods ==== */
static int child_ods(int k, int n)
{
    static char a[9000]; static WCHAR w[9000]; int i; for (i = 0; i < n; i++) { a[i] = (char)('a' + i % 26); w[i] = (WCHAR)('a' + i % 26); } SetLastError(77);
    if (k == 0) OutputDebugStringA(a); else if (k == 1) OutputDebugStringW(w); else ((ULONG (__cdecl *)(const char *, ...))GET(GetModuleHandleW(L"ntdll.dll"), "DbgPrint"))("%s", a); return (int)GetLastError();
}
static void grp_ods(int arg)
{
    static const int len[] = { 1, 510, 511, 512, 600, 2000, 4096, 8000 }; static const char *const kn[] = { "OutputDebugStringA", "OutputDebugStringW", "DbgPrint" }; int k, i, d; (void)arg;
    for (k = 0; k < 3; k++) for (d = 0; d < 2; d++) for (i = 0; i < 8; i++) if (CASE("%s.%d_characters.the_debugger_%s", kn[k], len[i], d ? "refuses" : "continues")) {
        WCHAR me[MAX_PATH], c[2 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; DEBUG_EVENT e; int run = 1, started = 0, n = 0; GetModuleFileNameW(NULL, me, MAX_PATH); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" child_ods %d %d", me, k, len[i]); o_[0] = 0; if (!CreateProcessW(me, c, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) { SAY("not started %lu", GetLastError()); put_row(); continue; }
        while (run && n++ < 200 && WaitForDebugEvent(&e, 3000)) { DWORD a = DBG_CONTINUE; if (e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) { static BYTE b[20000]; SIZE_T g = 0; OUTPUT_DEBUG_STRING_INFO *s = &e.u.DebugString; DWORD z = s->nDebugStringLength; memset(b, 0, sizeof b); ReadProcessMemory(pi.hProcess, s->lpDebugStringData, b, s->fUnicode ? 2u * z : z, &g); SAY(" [%s length=%lu zero at=%d last=%02X]", s->fUnicode ? "Unicode" : "ANSI", z, s->fUnicode ? (int)wcslen((WCHAR *)b) : (int)strlen((char *)b), z > 1 ? b[(z - 2) * (s->fUnicode ? 2 : 1)] : 0); if (d) a = DBG_EXCEPTION_NOT_HANDLED; }
            else if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { DWORD x = e.u.Exception.ExceptionRecord.ExceptionCode; if (x == 0x80000003 && !started) started = 1; else if (x != 0x4000001F) { SAY(" {%08lX n=%lu %s}", x, e.u.Exception.ExceptionRecord.NumberParameters, e.u.Exception.dwFirstChance ? "first" : "second"); a = DBG_EXCEPTION_NOT_HANDLED; } } else if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { SAY(" exit code=%lX", e.u.ExitProcess.dwExitCode); run = 0; } else if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) CloseHandle(e.u.CreateProcessInfo.hFile); else if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) CloseHandle(e.u.LoadDll.hFile); ContinueDebugEvent(e.dwProcessId, e.dwThreadId, a); }
        if (run) { SAY(" no end"); DebugActiveProcessStop(pi.dwProcessId); TerminateProcess(pi.hProcess, 1); } CloseHandle(pi.hThread); CloseHandle(pi.hProcess); put_row(); }
}
/* ==== susp ==== */
typedef struct { HANDLE h[2]; int kind; volatile DWORD res; volatile LONG up; } Wt;
static DWORD WINAPI su_thread(void *p) { Wt *w = p; w->res = 0x5555; w->up = 1; w->res = w->kind ? WaitForMultipleObjects(2, w->h, FALSE, 5000) : WaitForSingleObject(w->h[0], 5000); w->up = 2; Sleep(3000); return 0; }
static void su_say(const char *n, Wt *w) { if (w->up != 2) SAY(" %s=waits", n); else SAY(" %s=%lX", n, w->res); }
static void grp_susp(int arg)
{
    static const char *const o[] = { "auto_event", "semaphore", "synchronization_timer", "mutex", "manual_event" }; static const char *const how[] = { "alone.then_another_waits", "first_of_two", "alone.the_main_thread_polls", "first_of_two.WaitForMultipleObjects", "first_of_two.PulseEvent" }; int i, k; (void)arg;
    for (i = 0; i < 5; i++) for (k = 0; k < 5; k++) if ((k < 4 || i == 0 || i == 4) && CASE("%s.%s", o[i], how[k])) { static Wt a, b; HANDLE h, ta, tb = NULL, ne = CreateEventW(NULL, 1, 0, NULL); LARGE_INTEGER due; due.QuadPart = -1; o_[0] = 0; h = i == 0 ? CreateEventW(NULL, 0, 0, NULL) : i == 1 ? CreateSemaphoreW(NULL, 0, 9, NULL) : i == 2 ? CreateWaitableTimerW(NULL, FALSE, NULL) : i == 3 ? CreateMutexW(NULL, TRUE, NULL) : CreateEventW(NULL, 1, 0, NULL); a.h[0] = b.h[0] = h; a.h[1] = b.h[1] = ne; a.kind = b.kind = k == 3;
#define SIGNAL (i == 0 || i == 4 ? (k == 4 ? PulseEvent(h) : SetEvent(h)) : i == 1 ? ReleaseSemaphore(h, 1, NULL) : i == 2 ? SetWaitableTimer(h, &due, 0, NULL, NULL, FALSE) : ReleaseMutex(h))
        ta = CreateThread(NULL, 0, su_thread, &a, 0, NULL); Sleep(60); SAY("suspend=%ld", (long)SuspendThread(ta)); Sleep(20); if (k == 1 || k > 2) { tb = CreateThread(NULL, 0, su_thread, &b, 0, NULL); Sleep(60); } SAY(" signal=%d", SIGNAL); Sleep(60); if (k == 0) { tb = CreateThread(NULL, 0, su_thread, &b, 0, NULL); Sleep(100); } if (k == 2) SAY(" poll=%lX", WaitForSingleObject(h, 0)); su_say("suspended", &a); if (tb) su_say("other", &b); SAY("; resume=%ld", (long)ResumeThread(ta)); Sleep(80); su_say("resumed", &a); if (tb) su_say("other", &b); if (i != 3) { SAY("; signal again=%d", SIGNAL); Sleep(60); su_say("resumed", &a); if (tb) su_say("other", &b); } put_row(); NEXT_PROCESS(); }
}
/* ==== strict ==== */
static LONG CALLBACK st_veh(EXCEPTION_POINTERS *x) { SAY(" {%08lX}", x->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_EXECUTION; }
static void grp_strict(int arg)
{
    static const char *const v[] = { "as_it_raised", "without_the_event", "without_GetProcessMitigationPolicy", "without_SetLastError", "without_the_handler", "twice", "after_a_CloseHandle_of_it", "sign_extended", "value_1", "value_FFF0", "value_7FFFFFFC", "closed_before", "handler_added_before_the_policy", "a_file_open", "50_events_open", "after_Sleep_100", "as_in_push_43" }; static const char *const fn[] = { "NtClose", "SetEvent", "WaitForSingleObject", "NtSetEvent", "GetHandleInformation", "NtQueryObject", "ResetEvent", "ReadFile" }; int i, k; (void)arg;
    for (k = 0; k < 8; k++) for (i = 0; i < 17; i++) if ((i < 1 || k < 3) && CASE("%s.%s", fn[k], v[i])) { DWORD p = 3, q = 0; HANDLE bad = (HANDLE)(ULONG_PTR)0xDEADBEEF; int n; o_[0] = 0; if (i != 1 && i != 16) CreateEventW(NULL, 0, 0, NULL); if (i == 7) bad = (HANDLE)(LONG_PTR)(LONG)0xDEADBEEF; if (i == 8) bad = (HANDLE)1; if (i == 9) bad = (HANDLE)0xFFF0; if (i == 10) bad = (HANDLE)0x7FFFFFFC; if (i == 11) { bad = CreateEventW(NULL, 0, 0, NULL); CloseHandle(bad); } if (i == 13) { WCHAR f[MAX_PATH]; CreateFileW(path_in(f, L"s.txt"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); } if (i == 14) for (n = 0; n < 50; n++) CreateEventW(NULL, 0, 0, NULL); if (i == 12) AddVectoredExceptionHandler(1, st_veh);
        if (i != 3 && i != 16) SetLastError(0); SAY("set=%d", SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, 4)); if (i != 2 && i != 16) { GetProcessMitigationPolicy(GetCurrentProcess(), ProcessStrictHandleCheckPolicy, &q, 4); SAY(" policy=%lX", q); } if (i != 4 && i != 12) AddVectoredExceptionHandler(1, st_veh); if (i != 3 && i != 16) SetLastError(0); if (i == 6) SAY(" CloseHandle=%d", CloseHandle(bad)); if (i == 15) Sleep(100);
        for (n = 0; n < (i == 5 ? 2 : 1); n++) { DWORD r = 0, x; ULONG tmp[14]; if (i == 4) { CALL(k == 0 ? (DWORD)NT(LONG, "NtClose", HANDLE)(bad) : k == 1 ? (DWORD)SetEvent(bad) : WaitForSingleObject(bad, 0)); SAY(" result=%lX exception=%lX", (DWORD)g_ret, g_exc); g_exc = 0; continue; }
            switch (k) { case 0: r = (DWORD)NT(LONG, "NtClose", HANDLE)(bad); break; case 1: r = (DWORD)SetEvent(bad); break; case 2: r = WaitForSingleObject(bad, 0); break; case 3: r = (DWORD)NT(LONG, "NtSetEvent", HANDLE, LONG *)(bad, NULL); break; case 4: r = (DWORD)GetHandleInformation(bad, &x); break; case 5: r = (DWORD)NT(LONG, "NtQueryObject", HANDLE, ULONG, void *, ULONG, ULONG *)(bad, 0, tmp, sizeof tmp, NULL); break; case 6: r = (DWORD)ResetEvent(bad); break; default: r = (DWORD)ReadFile(bad, tmp, 4, &x, NULL); break; } SAY(" result=%lX", r); } put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "strict", grp_strict, 0, 0, 15000 }, { "keep", grp_keep, 0, 0, 20000 }, { "vol", grp_vol, 0, 0, 5000 }, { "apc", grp_apc, 0, 0, 10000 }, { "ods", grp_ods, 0, 0, 20000 }, { "susp", grp_susp, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc == 4 && !strcmp(argv[1], "child_ods")) return child_ods(atoi(argv[2]), atoi(argv[3])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440core8"); }
