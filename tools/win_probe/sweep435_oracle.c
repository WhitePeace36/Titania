/*
 * sweep435_oracle.c - suite "q1440icb": question 32 a, b (NTA-1, NTA-2).
 *   cb     the callback of information class 40 (own process): which entries into the program go through it: calls of the kernel, exceptions, APCs, new threads, window procedures; its registers
 *   other  the same class set in another process of the same kind, with and without SeDebugPrivilege and with fewer rights
 *   boot   RtlGetSystemBootStatus and its kind     rtl  functions of ntdll with nothing, and with plain arguments: status, the buffers behind the arguments, on x86 the number of bytes of arguments they take
 */
#include "run28/dog.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define B64 (sizeof(void *) == 8)
typedef struct { volatile LONG n; LONG pad[3]; struct { ULONG_PTR to, ax, sp, tid; } e[4001]; } Log;
static Log *L; static BYTE *stub;
static void make_stub(void)
{
    static const BYTE c86[] = { 0x9c,0x50,0x52,0xba,0x01,0,0,0,0xf0,0x0f,0xc1,0x15,0x11,0x11,0x11,0x11,0x81,0xfa,0xa0,0x0f,0,0,0x73,0x29,0xc1,0xe2,0x04,0x89,0x8a,0x22,0x22,0x22,0x22,0x8b,0x44,0x24,0x04,0x89,0x82,0x33,0x33,0x33,0x33,0x8d,0x44,0x24,0x0c,0x89,0x82,0x44,0x44,0x44,0x44,0x64,0xa1,0x24,0,0,0,0x89,0x82,0x55,0x55,0x55,0x55,0x5a,0x58,0x9d,0xff,0xe1 };
    static const BYTE c64[] = { 0x9c,0x50,0x51,0x52,0x48,0xba,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0xb9,0x01,0,0,0,0xf0,0x0f,0xc1,0x0a,0x81,0xf9,0xa0,0x0f,0,0,0x73,0x29,0xc1,0xe1,0x05,0x48,0x8d,0x54,0x0a,0x10,0x4c,0x89,0x12,0x48,0x8b,0x44,0x24,0x10,0x48,0x89,0x42,0x08,0x48,0x8d,0x44,0x24,0x20,0x48,0x89,0x42,0x10,0x65,0x8b,0x04,0x25,0x48,0,0,0,0x48,0x89,0x42,0x18,0x5a,0x59,0x58,0x9d,0x41,0xff,0xe2 };
    static const int at[] = { 12, 29, 39, 49, 61 }; int i; ULONG_PTR a; L = VirtualAlloc(NULL, sizeof *L, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); stub = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); a = (ULONG_PTR)L;
    if (B64) { memcpy(stub, c64, sizeof c64); memcpy(stub + 6, &a, sizeof a); } else { memcpy(stub, c86, sizeof c86); for (i = 0; i < 5; i++) { DWORD v = (DWORD)a + (i ? 16 + 4 * (DWORD)(i - 1) : 0); memcpy(stub + at[i], &v, 4); } }
}
/* the export of ntdll or win32u that begins at or before the address */
static const char *near_(ULONG_PTR a)
{
    static char r[8][90]; static int k; char *o = r[k++ & 7]; HMODULE m; WCHAR w[MAX_PATH]; const char *best = "?"; DWORD off = 0, rva, i; BYTE *b; IMAGE_EXPORT_DIRECTORY *x; DWORD *fn, *nm; WORD *od;
    if (!a) return "0"; if (!GetModuleHandleExW(6, (WCHAR *)a, &m)) return "no module"; GetModuleFileNameW(m, w, MAX_PATH); b = (BYTE *)m; rva = (DWORD)(a - (ULONG_PTR)b); { IMAGE_NT_HEADERS *h = (void *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); DWORD d = h->OptionalHeader.DataDirectory[0].VirtualAddress; if (!d) { snprintf(o, 90, "%ls", wcsrchr(w, '\\') + 1); return o; } x = (void *)(b + d); }
    fn = (void *)(b + x->AddressOfFunctions); nm = (void *)(b + x->AddressOfNames); od = (void *)(b + x->AddressOfNameOrdinals); for (i = 0; i < x->NumberOfNames; i++) { DWORD v = fn[od[i]]; const char *s = (char *)b + nm[i]; if (v <= rva && (v > off || (v == off && strncmp(s, "Nt", 2) == 0))) { off = v; best = s; } } snprintf(o, 90, "%s%s", best, rva == off ? "" : rva - off < 0x40 ? "+" : "+far"); return o;
}
static void entries(const char *what, LONG from, int max) { LONG i, to = L->n; DWORD me = GetCurrentThreadId(); SAY(" %s:", what); if (to > 4000) to = 4000; for (i = from; i < to && i < from + max; i++) SAY(" %s%s ax=%lX sp%%16=%lX;", L->e[i].tid == me ? "" : "(other thread)", near_(L->e[i].to), (unsigned long)L->e[i].ax & 0xFFFFFFFF, (unsigned long)(L->e[i].sp & 15)); if (to - from > max) SAY(" and %ld more", to - from - max); }
static NTS set40(HANDLE p, void *cb) { struct { ULONG v, r; void *cb; } i; NTS (NTAPI *s)(HANDLE, ULONG, void *, ULONG) = (void *)GET(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationProcess"); if (!B64) return s(p, 40, &cb, 4); i.v = 0; i.r = 0; i.cb = cb; return s(p, 40, &i, sizeof i); }
static volatile LONG seen_x; static LONG CALLBACK takes(EXCEPTION_POINTERS *p) { DWORD c = p->ExceptionRecord->ExceptionCode; if (c == 0xE0001440) { seen_x++; return EXCEPTION_CONTINUE_EXECUTION; } if (c == 0x80000003) { seen_x++;
#ifdef _WIN64
    p->ContextRecord->Rip++;
#else
    p->ContextRecord->Eip++;
#endif
    return EXCEPTION_CONTINUE_EXECUTION; } return EXCEPTION_CONTINUE_SEARCH; }
static volatile LONG seen_a; static VOID CALLBACK apc(ULONG_PTR x) { (void)x; seen_a++; } static DWORD WINAPI thr(void *x) { return (DWORD)(ULONG_PTR)x; } static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void grp_cb(int arg)
{
    static const char *const cn[] = { "NtClose_bad_handle", "RaiseException", "int3", "user_APC", "new_thread", "window_procedure", "Sleep", "set_to_NULL" }; int k; (void)arg;
    for (k = 0; k < 8; k++) if (CASE("%s", cn[k])) { NTS st; LONG a, b; HWND w = NULL; HANDLE t; WNDCLASSW wc; BEGIN(4000); if (k == 5) { memset(&wc, 0, sizeof wc); wc.lpfnWndProc = wp; wc.lpszClassName = L"q28icb"; RegisterClassW(&wc); w = CreateWindowW(L"q28icb", L"x", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL); } LoadLibraryW(L"user32.dll"); AddVectoredExceptionHandler(1, takes); make_stub(); NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574);
        st = set40(GetCurrentProcess(), stub); a = L->n;
        switch (k) { case 0: NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574); break; case 1: RaiseException(0xE0001440, 0, 0, NULL); break; case 2: DebugBreak(); break; case 3: QueueUserAPC(apc, GetCurrentThread(), 0); SleepEx(0, TRUE); break; case 4: t = CreateThread(NULL, 0, thr, NULL, 0, NULL); WaitForSingleObject(t, 2000); break; case 5: SetWindowTextW(w, L"y"); SetWindowPos(w, NULL, 1, 1, 5, 5, SWP_NOZORDER | SWP_NOACTIVATE); break; case 6: Sleep(1); break; case 7: set40(GetCurrentProcess(), NULL); a = L->n; NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574); break; }
        b = L->n; { NTS off = set40(GetCurrentProcess(), NULL); LONG c = L->n; NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574); SAY("set=%08lX off=%08lX after_off=%ld exceptions_seen=%ld APCs=%ld", (unsigned long)st, (unsigned long)off, L->n - c, seen_x, seen_a); } SAY(" entries=%ld", b - a > 12 ? 13 : b - a); { LONG keep = L->n; L->n = b; entries("they", a, 12); L->n = keep; } END_ROW(); NEXT_PROCESS(); }
}
/* ==== other ==== the child: makes its stub, tells the address, works for a while, says what was counted */
static int child_icb(const char *nm) { HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, nm), ev; volatile ULONG64 *s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 64); char e[80]; int i; make_stub(); snprintf(e, 80, "%s_go", nm); ev = OpenEventA(SYNCHRONIZE, FALSE, e); s[0] = (ULONG64)(ULONG_PTR)stub; WaitForSingleObject(ev, 5000); for (i = 0; i < 5; i++) NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574); s[1] = (ULONG64)L->n + 1; return 0x27; }
static void grp_other(int arg)
{
    static const char *const vn[] = { "SeDebugPrivilege_enabled.all_access", "SeDebugPrivilege_disabled.all_access", "SeDebugPrivilege_removed.all_access", "SeDebugPrivilege_enabled.PROCESS_SET_INFORMATION", "SeDebugPrivilege_disabled.PROCESS_SET_INFORMATION", "SeDebugPrivilege_enabled.QUERY_only", "SeDebugPrivilege_disabled.own_process_by_a_real_handle", "SeDebugPrivilege_disabled.NULL_callback" }; int v; (void)arg;
    for (v = 0; v < 8; v++) if (CASE("%s", vn[v])) { char nm[60], me[MAX_PATH], c[MAX_PATH + 100], e[80]; HANDLE m, ev, h; volatile ULONG64 *s; STARTUPINFOA si; PROCESS_INFORMATION pi; int i, p; NTS st; DWORD x = 0, acc = v < 3 || v == 7 ? PROCESS_ALL_ACCESS : v < 5 ? PROCESS_SET_INFORMATION : PROCESS_QUERY_INFORMATION; BEGIN(6000); p = privilege("SeDebugPrivilege", v == 0 || v == 3 || v == 5 ? 0 : v == 2 ? 2 : 1); SAY("privilege_call=%d", p); if (v == 6) { h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()); make_stub(); st = set40(h, stub); for (i = 0; i < 5; i++) NT(NTS, "NtClose", HANDLE)((HANDLE)(ULONG_PTR)0x13574); i = L->n; SAY(" status=%08lX off=%08lX called=%s", (unsigned long)st, (unsigned long)set40(h, NULL), i ? "yes" : "no"); END_ROW(); NEXT_PROCESS(); }
        snprintf(nm, 60, "Local\\q28icb_%lu_%d", GetCurrentProcessId(), v); snprintf(e, 80, "%s_go", nm); m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, nm); s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 64); s[0] = s[1] = 0; ev = CreateEventA(NULL, TRUE, FALSE, e); GetModuleFileNameA(NULL, me, MAX_PATH); snprintf(c, sizeof c, "\"%s\" icb %s", me, nm); memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY(" no child %lu", GetLastError()); END_ROW(); continue; } for (i = 0; i < 300 && !s[0]; i++) Sleep(10);
        h = OpenProcess(acc, FALSE, pi.dwProcessId); SAY(" open=%s", h ? "yes" : "no"); st = set40(h, v == 7 ? NULL : (void *)(ULONG_PTR)s[0]); SAY(" status=%08lX", (unsigned long)st); SetEvent(ev); if (WaitForSingleObject(pi.hProcess, 3000)) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &x); SAY(" child_exit=%lX calls_there=%s", x, !s[1] ? "it did not get there" : s[1] == 1 ? "0" : s[1] < 6 ? "less than 5" : "5 or more"); END_ROW(); NEXT_PROCESS(); }
}
/* ==== exact ==== (x86; tests/ntdll.c:5983, 5984, tests/test_p2_com_notimpl_w6_1440.c:254, 255) the child "x40 NAME A B C LENGTH": plain stores tell how far it came, nothing else is called between */
static int child_x40(char **v)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, v[2]); volatile LONG *s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 64); ULONG in[4]; NTS (NTAPI *sip)(HANDLE, ULONG, void *, ULONG) = (void *)GET(g_nt, "NtSetInformationProcess"); NTS (NTAPI *cl)(HANDLE) = (void *)GET(g_nt, "NtClose"); ULONG len = strtoul(v[6], NULL, 10); in[0] = strtoul(v[3], NULL, 16); in[1] = strtoul(v[4], NULL, 16); in[2] = strtoul(v[5], NULL, 16); in[3] = 0;
    s[0] = 1; s[1] = (LONG)sip((HANDLE)(LONG_PTR)-1, 40, in, len); s[0] = 2; s[2] = (LONG)cl((HANDLE)(ULONG_PTR)0x13574); s[0] = 3; Sleep(1); s[0] = 4; return 0x27;
}
static void grp_exact(int arg)
{
    static const char *const a[] = { "12345678 0 12345678 12", "12345678 0 12345678 4", "0 0 12345678 12", "1 0 12345678 12", "0 0 0 12", "0 0 0 4", "12345678 0 0 8", "0 0 12345678 4", "0 0 12345678 16", "12345678 0 12345678 8" }; int i, w; (void)arg; if (B64) { INFO("x64", "nothing to ask"); return; }
    for (w = 0; w < 2; w++) for (i = 0; i < 10; i++) if (CASE("%s.{%s}", w ? "SeDebugPrivilege_disabled" : "as_started", a[i])) { char nm[60], me[MAX_PATH], c[MAX_PATH + 160]; HANDLE m; volatile LONG *s; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD x = 0; BEGIN(5000); if (w) privilege("SeDebugPrivilege", 1); snprintf(nm, 60, "Local\\q28x40_%lu_%d", GetCurrentProcessId(), w * 100 + i); m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, nm); s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 64); s[0] = 0; s[1] = s[2] = 0x55555555; GetModuleFileNameA(NULL, me, MAX_PATH); snprintf(c, sizeof c, "\"%s\" x40 %s %s", me, nm, a[i]); memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY("no child %lu", GetLastError()); END_ROW(); continue; } if (WaitForSingleObject(pi.hProcess, 3000)) { SAY("ENDED BY FORCE "); TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 1000); } GetExitCodeProcess(pi.hProcess, &x); SAY("%s status=%08lX next_NtClose=%s", s[0] == 0 ? "never called" : s[0] == 1 ? "THE CALL DID NOT RETURN" : "the call returned", (unsigned long)s[1], s[0] < 2 ? "-" : s[0] == 2 ? "DID NOT RETURN" : "returned"); if (s[0] >= 3) SAY("/%08lX end_reached=%s", (unsigned long)s[2], s[0] == 4 ? "yes" : "no"); SAY(" child_exit=%08lX", x); END_ROW(); }
}
/* ==== ten arguments; popped: the bytes that a stdcall function takes away (x86) ==== */
static NTS call10(void *f, ULONG_PTR *a, long *popped)
{
#ifdef _WIN64
    *popped = -1; return ((NTS (NTAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
#else
    static const BYTE c[] = { 0x55,0x89,0xe5,0x56,0x53,0x8b,0x75,0x0c,0xb9,0x0a,0,0,0,0xff,0x74,0x8e,0xfc,0xe2,0xfa,0x89,0xe3,0xff,0x55,0x08,0x89,0xe1,0x29,0xd9,0x8b,0x55,0x10,0x89,0x0a,0x8d,0x65,0xf8,0x5b,0x5e,0x5d,0xc3 }; static BYTE *x; if (!x) { x = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); memcpy(x, c, sizeof c); } *popped = -1; return ((NTS (__cdecl *)(void *, ULONG_PTR *, long *))x)(f, a, popped);
#endif
}
static void grp_boot(int arg)
{
    static const char *const fn[] = { "RtlGetSystemBootStatus", "RtlGetSystemBootStatusEx", "RtlGetSetBootStatusData" }; int i, f, l; HANDLE bf = NULL; (void)arg;
    if (CASE("RtlLockBootStatusData")) { void *p = GET(g_nt, "RtlLockBootStatusData"); BEGIN(3000); if (!p) SAY("not exported"); else SAY("status=%08lX", (unsigned long)((NTS (NTAPI *)(HANDLE *))p)(&bf)); if (bf) { NT(NTS, "RtlUnlockBootStatusData", HANDLE)(bf); } END_ROW(); NEXT_PROCESS(); }
    for (f = 0; f < 3; f++) for (i = 0; i < 24; i++) if (CASE("%s.item_%d", fn[f], i)) { static BYTE b[80]; NTS last = 0x7FFFFFFF; int from = 0; ULONG rl = 77; void *p = GET(g_nt, fn[f]); BEGIN(3000); if (!p) { SAY("not exported"); END_ROW(); continue; } bf = NULL; if (f == 2) { SAY("lock=%08lX ", (unsigned long)NT(NTS, "RtlLockBootStatusData", HANDLE *)(&bf)); }
#define BOOTCALL(buf, len, rp) (f == 0 ? ((NTS (NTAPI *)(ULONG, void *, ULONG, ULONG *))p)((ULONG)i, buf, len, rp) : f == 1 ? ((NTS (NTAPI *)(ULONG, void *, ULONG))p)((ULONG)i, buf, len) : ((NTS (NTAPI *)(HANDLE, BOOLEAN, ULONG, void *, ULONG, ULONG *))p)(bf, TRUE, (ULONG)i, buf, len, rp))
        for (l = 0; l <= 41; l++) { long s = 0; if (l < 41) { memset(b, 0x55, sizeof b); rl = 77; CALL(s = BOOTCALL(b, (ULONG)l, &rl)); if (g_exc) s = (long)g_exc; } if (l == 41 || s != last) { if (l) SAY("%d-%d:%lX ", from, l - 1, (unsigned long)last); last = s; from = l; if (l < 41) { int z, w = 0; for (z = 0; z < 80; z++) if (b[z] != 0x55) w = z + 1; SAY("(returned=%lu written=%d) ", rl, w); } } }
        { long s = 0; for (l = 0; l < 9; l += 4) { rl = 77; CALL(s = BOOTCALL(NULL, (ULONG)l, &rl)); if (g_exc) SAY(" NULL.%d=EXC:%lX", l, (unsigned long)g_exc); else SAY(" NULL.%d=%lX(returned=%lu)", l, (unsigned long)s, rl); } if (f != 1) { CALL(s = BOOTCALL(b, 4, NULL)); if (g_exc) SAY(" no_returned.4=EXC:%lX", (unsigned long)g_exc); else SAY(" no_returned.4=%lX", (unsigned long)s); } } if (bf) NT(NTS, "RtlUnlockBootStatusData", HANDLE)(bf); END_ROW(); }
}
static VOID NTAPI cpus(void *a, void *b, void *c) { (void)a; (void)b; (void)c; }
static void grp_rtl(int arg)
{
    static const char *const fn[] = { "RtlRegisterAvailableCpusChangeNotification", "RtlWaitForWnfMetaNotification", "RtlSetImageMitigationPolicy", "RtlQueryImageMitigationPolicy", "RtlSetFeatureConfigurations", "RtlReportExceptionEx", "RtlReportException", "RtlWerpReportException", "RtlGetSystemBootStatusEx", "RtlReportSilentProcessExit", "RtlQueryFeatureConfiguration" }; int f, v; (void)arg;
    for (f = 0; f < 11; f++) for (v = 0; v < 4; v++) if (CASE("%s.%s", fn[f], v == 0 ? "all_0" : v == 1 ? "plain" : v == 2 ? "plain_2" : "all_addresses_of_buffers")) {
        void *p = GET(g_nt, fn[f]); static BYTE b[10][64]; ULONG_PTR a[10]; int i, j; long pop = 0, st = 0; static UStr nm; static LARGE_INTEGER now; static EXCEPTION_RECORD er; static CONTEXT cx; BEGIN(5000); if (!p) { SAY("not exported"); END_ROW(); continue; } memset(b, 0x55, sizeof b); for (i = 0; i < 10; i++) a[i] = v == 3 ? (ULONG_PTR)b[i] : 0; ustr(&nm, L"q1440none.exe"); er.ExceptionCode = 0xE0001440; er.ExceptionAddress = (void *)grp_rtl; RtlCaptureContext(&cx); now.QuadPart = 0;
        if (v == 1 || v == 2) switch (f) { case 0: a[0] = (ULONG_PTR)GetCurrentProcess(); a[1] = (ULONG_PTR)cpus; a[2] = 0; a[3] = (ULONG_PTR)b[3]; if (v == 2) a[0] = 0x1234; break; case 1: a[0] = (ULONG_PTR)b[0]; a[1] = 0; a[2] = (ULONG_PTR)&now; if (v == 2) { a[0] = 1; } break; case 2: case 3: a[0] = (ULONG_PTR)&nm; a[1] = 0; a[2] = 0; memset(b[3], 0, 64); a[3] = (ULONG_PTR)b[3]; a[4] = v == 1 ? 8 : 16; break; case 4: a[0] = 0; a[1] = 1; a[2] = (ULONG_PTR)b[2]; a[3] = 0; if (v == 2) { a[1] = 0; } break; case 5: a[0] = (ULONG_PTR)&er; a[1] = (ULONG_PTR)&cx; a[2] = 0; a[3] = v == 1 ? 0 : (ULONG_PTR)b[3]; break; case 6: a[0] = (ULONG_PTR)&er; a[1] = (ULONG_PTR)&cx; a[2] = v == 1 ? 0 : 1; break; case 7: a[0] = v == 1 ? GetCurrentProcessId() : 4; a[1] = 0; a[2] = 0; a[3] = (ULONG_PTR)b[3]; break; case 8: a[0] = v == 1 ? 1 : 5; a[1] = (ULONG_PTR)b[1]; a[2] = 4; a[3] = (ULONG_PTR)b[3]; break; case 9: a[0] = (ULONG_PTR)GetCurrentProcess(); a[1] = v == 1 ? 0 : 0xC0000005; break; case 10: a[0] = v == 1 ? 1 : 0x1234567; a[1] = 1; a[2] = (ULONG_PTR)b[2]; a[3] = (ULONG_PTR)b[3]; break; }
        CALL(st = call10(p, a, &pop)); if (g_exc) SAY("EXC:%08lX", (unsigned long)g_exc); else SAY("result=%08lX", (unsigned long)st); if (pop >= 0) SAY(" arguments=%ld_bytes", pop); for (i = 0; i < 10; i++) { int z = -1, y = -1; for (j = 0; j < 64; j++) if (b[i][j] != 0x55) { if (z < 0) z = j; y = j; } if (z >= 0 && !((f == 2 || f == 3) && i == 3 && (v == 1 || v == 2))) SAY(" written[%d]=%d..%d", i, z, y); } if (f == 2 && v) { HKEY k; LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\q1440none.exe", 0, KEY_READ | KEY_WOW64_64KEY, &k); SAY(" key_afterwards=%ld", r); if (!r) { WCHAR vn[60]; DWORD n = 60, ty; if (!RegEnumValueW(k, 0, vn, &n, NULL, &ty, NULL, NULL)) SAY(" value=%ls type=%lu", vn, ty); RegCloseKey(k); RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\q1440none.exe", KEY_WOW64_64KEY, 0); } } END_ROW(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "exact", grp_exact, 0, 0, 25000 }, { "cb", grp_cb, 0, 0, 20000 }, { "other", grp_other, 0, 0, 20000 }, { "boot", grp_boot, 0, 0, 15000 }, { "rtl", grp_rtl, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "icb")) { g_nt = GetModuleHandleW(L"ntdll.dll"); return child_icb(argv[2]); } if (argc == 7 && !strcmp(argv[1], "x40")) { g_nt = GetModuleHandleW(L"ntdll.dll"); return child_x40(argv); } return frame_main(argc, argv, groups, 5, "q1440icb"); }
