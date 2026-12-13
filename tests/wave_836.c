/*
 * Wave 836 regression test:
 *   1. A top-level process's parent (ProcessBasicInformation.InheritedFromUniqueProcessId, Toolhelp
 *      th32ParentProcessID) is 0 or a process OpenProcess opens, never a hidden host pid (THE FINALS, ARC Raiders
 *      walked it up and crashed on the failed open); a child of ours reports us.
 *   2. OutputDebugStringA/W raise DBG_PRINTEXCEPTION_C / DBG_PRINTEXCEPTION_WIDE_C as Windows does (Black Ops 4):
 *      the parameters a vectored handler sees, EXCEPTION_CONTINUE_EXECUTION ending it, NULL and unreadable strings.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL line %d: %s (%s)\n", __LINE__, msg, #c); fails++; } } while (0)

typedef LONG (WINAPI *nqip_t)(HANDLE, int, void *, ULONG, ULONG *);
struct pbi { LONG ExitStatus; void *Peb; ULONG_PTR Affinity; LONG BasePriority; ULONG_PTR Pid, ParentPid; };

/* the parent as NtQueryInformationProcess and a Toolhelp snapshot report it */
static void parents(DWORD *nt, DWORD *th)
{
    nqip_t q = (nqip_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    struct pbi b = { 0 };
    *nt = *th = (DWORD)-1;
    if (q && !q(GetCurrentProcess(), 0, &b, sizeof b, NULL)) *nt = (DWORD)b.ParentPid;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe = { sizeof pe };
    for (BOOL ok = s != INVALID_HANDLE_VALUE && Process32First(s, &pe); ok; ok = Process32Next(s, &pe))
        if (pe.th32ProcessID == GetCurrentProcessId()) *th = pe.th32ParentProcessID;
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
}
static void test_parent(const char *self)
{
    DWORD nt, th;
    parents(&nt, &th);
    CHECK(nt == th, "NtQueryInformationProcess and Toolhelp agree on the parent");
    if (nt) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, nt);
        if (!h) printf("parent %lu: OpenProcess error %lu\n", (unsigned long)nt, (unsigned long)GetLastError());
        CHECK(h != NULL, "a reported parent can be opened");
        if (h) CloseHandle(h);
    }
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child %lu", self, (unsigned long)GetCurrentProcessId());
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess child");
    DWORD code = 1;
    if (pi.hProcess) {
        WaitForSingleObject(pi.hProcess, 30000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(code == 0, "the child reports this process as its parent");
}
static int child(DWORD want)
{
    DWORD nt, th;
    parents(&nt, &th);
    if (nt != want || th != want) printf("child: parent %lu / %lu, want %lu\n", (unsigned long)nt, (unsigned long)th, (unsigned long)want);
    return nt == want && th == want ? 0 : 3;
}

/* ---- 2: OutputDebugString ---- */
struct seen { DWORD code, n; ULONG_PTR info[4]; char a[16]; WCHAR w[16]; };
static struct seen ev[4];
static int nev;
static DWORD continue_code;   /* the code the handler continues (0: none) */
static jmp_buf ods_av_jmp;
static volatile int ods_av_armed;
static volatile DWORD ods_av_code;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (ods_av_armed && r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        ods_av_armed = 0;
        ods_av_code = r->ExceptionCode;
        longjmp(ods_av_jmp, 1);
    }
    if (r->ExceptionCode != 0x40010006 && r->ExceptionCode != 0x4001000A) return EXCEPTION_CONTINUE_SEARCH;
    if (nev < 4) {
        struct seen *s = &ev[nev];
        memset(s, 0, sizeof *s);
        s->code = r->ExceptionCode; s->n = r->NumberParameters;
        for (DWORD i = 0; i < 4 && i < r->NumberParameters; i++) s->info[i] = r->ExceptionInformation[i];
        if (s->code == 0x40010006 && s->n == 2 && s->info[1]) lstrcpynA(s->a, (const char *)s->info[1], sizeof s->a);
        if (s->code == 0x4001000A && s->n == 4) {
            if (s->info[1]) lstrcpynW(s->w, (const WCHAR *)s->info[1], 16);
            if (s->info[3]) lstrcpynA(s->a, (const char *)s->info[3], sizeof s->a);
        }
    }
    nev++;
    return r->ExceptionCode == continue_code ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static void test_ods(void)
{
    CHECK(!IsDebuggerPresent(), "no debugger");
    void *h = AddVectoredExceptionHandler(1, veh);
    static const char hello[] = "hello";
    nev = 0; continue_code = 0;
    OutputDebugStringA(hello);
    CHECK(nev == 1 && ev[0].code == 0x40010006 && ev[0].n == 2, "A: one DBG_PRINTEXCEPTION_C, 2 parameters");
    CHECK(ev[0].info[0] == 6 && ev[0].info[1] == (ULONG_PTR)hello, "A: {strlen + 1, the string}");

    nev = 0;
    OutputDebugStringA("");
    CHECK(nev == 1 && ev[0].code == 0x40010006 && ev[0].n == 2 && ev[0].info[0] == 1, "A(\"\"): {1, \"\"}");

    nev = 0; continue_code = 0x40010006;
    OutputDebugStringA(hello);
    CHECK(nev == 1, "A: a handler that continues it ends it");

    static const WCHAR hi[] = { 'h', 'i', 0 };
    nev = 0; continue_code = 0;
    OutputDebugStringW(hi);
    CHECK(nev == 2, "W: the wide exception, then the ANSI one");
    CHECK(ev[0].code == 0x4001000A && ev[0].n == 4 && ev[0].info[0] == 3 && ev[0].info[1] == (ULONG_PTR)hi && ev[0].info[2] == 3 && ev[0].info[3],
          "W: DBG_PRINTEXCEPTION_WIDE_C {wcslen + 1, the string, ANSI length + 1, the ANSI copy}");
    CHECK(!lstrcmpW(ev[0].w, hi) && !strcmp(ev[0].a, "hi"), "W: both strings");
    CHECK(ev[1].code == 0x40010006 && ev[1].n == 2 && ev[1].info[0] == 3 && !strcmp(ev[1].a, "hi"), "W: then DBG_PRINTEXCEPTION_C with the ANSI copy");

    nev = 0; continue_code = 0x4001000A;
    OutputDebugStringW(hi);
    CHECK(nev == 1 && ev[0].code == 0x4001000A, "W: a handler that continues the wide one ends it (no ANSI one)");

    nev = 0; continue_code = 0;
    OutputDebugStringA(NULL);
    CHECK(nev == 1 && ev[0].code == 0x40010006 && ev[0].info[0] == 1 && !ev[0].a[0], "A(NULL): {1, \"\"}");
    nev = 0;
    OutputDebugStringW(NULL);
    CHECK(nev == 2 && ev[0].code == 0x4001000A && ev[1].code == 0x40010006, "W(NULL): as W(L\"\")");
    /* Win 10.0.26100 (Wave 849): unreadable non-NULL string raises STATUS_ACCESS_VIOLATION */
    nev = 0; ods_av_code = 0;
    if (setjmp(ods_av_jmp) == 0) { ods_av_armed = 1; OutputDebugStringA((LPCSTR)(uintptr_t)1); ods_av_armed = 0; }
    CHECK(nev == 0 && ods_av_code == EXCEPTION_ACCESS_VIOLATION, "A(unreadable): raises 0xC0000005");
    ods_av_code = 0;
    if (setjmp(ods_av_jmp) == 0) { ods_av_armed = 1; OutputDebugStringW((LPCWSTR)(uintptr_t)1); ods_av_armed = 0; }
    CHECK(nev == 0 && ods_av_code == EXCEPTION_ACCESS_VIOLATION, "W(unreadable): raises 0xC0000005");
    RemoveVectoredExceptionHandler(h);
    OutputDebugStringA("no handler");   /* nobody takes it: the function's own frame does */
    OutputDebugStringW(hi);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child((DWORD)strtoul(argv[2], NULL, 10));
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);
    test_parent(self);
    test_ods();
    if (fails) { printf("WAVE_836 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_836 OK\n");
    return 0;
}
