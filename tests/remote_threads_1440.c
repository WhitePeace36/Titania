/* Threads of another process (WM-3): a handle to one works as a handle to a thread of our own does, or the call fails; it
 * never reports success without having done the work (GetThreadDescription gave S_OK and a NULL name, which killed a game's
 * crash reporter). Names: Windows 11 10.0.26100, sweep161, rows q1440.thread.{Get,Set}.* (in brackets below).
 *   (no argument): the child is this program; an argument "Z:...": that program (the other architecture's) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define OK_NT ((HRESULT)0x10000000)      /* HRESULT_FROM_NT(STATUS_SUCCESS) */
#define DENIED_NT ((HRESULT)0xD0000022)
#define NT_DENIED ((NTSTATUS_)0xC0000022)
#define NT_SMALL ((NTSTATUS_)0xC0000023)

enum { T_NAMED, T_PLAIN, T_KEPT, T_CLOSED, T_N };   /* the child's threads; the last two end: its handle stays open, is closed */
enum { LONG_NAME = 32766 };
struct shared {   /* with the child, 32 or 64 bits */
    volatile LONG ready, quit, end, cmd, done, ok;
    volatile DWORD tid[T_N];
    WCHAR name[LONG_NAME + 2];
};
static struct shared *sh;
static HRESULT (WINAPI *pGet)(HANDLE, WCHAR **), (WINAPI *pSet)(HANDLE, const WCHAR *);
static NTSTATUS_ (WINAPI *pQuery)(HANDLE, ULONG, void *, ULONG, ULONG *), (WINAPI *pNtSet)(HANDLE, ULONG, void *, ULONG);
static NTSTATUS_ (WINAPI *pSuspendProcess)(HANDLE), (WINAPI *pResumeProcess)(HANDLE);

/* ------------------------------------------------------------------ the child */
static DWORD WINAPI child_thread(void *arg)
{
    int i = (int)(INT_PTR)arg;
    if (i == T_NAMED) pSet(GetCurrentThread(), L"render worker");
    if (i == T_KEPT) pSet(GetCurrentThread(), L"kept");
    if (i == T_CLOSED) pSet(GetCurrentThread(), L"closed");
    sh->tid[i] = GetCurrentThreadId();
    while (!(i >= T_KEPT ? sh->end : sh->quit)) Sleep(1);
    return 40 + i;
}
static int child(void)
{
    HANDLE t[T_N];
    for (int i = 0; i < T_N; i++) t[i] = CreateThread(NULL, 0, child_thread, (void *)(INT_PTR)i, 0, NULL);
    CloseHandle(t[T_CLOSED]);
    for (int i = 0; i < T_N; i++) while (!sh->tid[i]) Sleep(1);
    pSet(GetCurrentThread(), L"primary");
    sh->ready = 1;
    while (!sh->quit) {
        if (sh->cmd == sh->done) { Sleep(1); continue; }
        WCHAR *p = NULL;   /* is the plain thread's name the one in sh->name? */
        sh->ok = pGet(t[T_PLAIN], &p) == OK_NT && p && !wcscmp(p, sh->name);
        LocalFree(p);
        sh->done = sh->cmd;
    }
    WaitForSingleObject(t[T_NAMED], 5000);
    WaitForSingleObject(t[T_PLAIN], 5000);
    return 7;
}

/* ------------------------------------------------------------------ the parent */
static HANDLE open_thread(DWORD access, int i)
{
    HANDLE h = OpenThread(access, FALSE, sh->tid[i]);
    CHECK(h != NULL);
    return h;
}
static BOOL child_sees(const WCHAR *name)
{
    wcscpy(sh->name, name);
    sh->ok = 0;
    LONG c = InterlockedIncrement(&sh->cmd);
    for (int i = 0; i < 5000 && sh->done != c; i++) Sleep(1);
    return sh->ok;
}
/* a name is always an allocated string, "" when there is none; for a short one the buffer is of one size, the last error is
 * kept [Get.*: LocalSize=146, 138 on x86, last_error=kept] */
static BOOL named(HANDLE h, const WCHAR *want)
{
    WCHAR *p = (WCHAR *)(ULONG_PTR)1;
    SetLastError(0xCAFE);
    HRESULT hr = pGet(h, &p);
    DWORD e = GetLastError();
    if (hr != OK_NT || !p) { printf("  GetThreadDescription: %#lx, %p\n", (long)hr, (void *)p); return FALSE; }
    BOOL ok = !wcscmp(p, want) && e == 0xCAFE && (wcslen(want) > 64 || LocalSize(p) == sizeof(USTR) + 130);
    if (!ok) printf("  GetThreadDescription: \"%.40ls\", LocalSize %lu, error %lu\n", p, (unsigned long)LocalSize(p), e);
    LocalFree(p);
    return ok;
}
static BOOL refused(HANDLE h, HRESULT want)
{
    WCHAR *p = (WCHAR *)(ULONG_PTR)1;
    SetLastError(0xCAFE);
    return pGet(h, &p) == want && !p && GetLastError() == 0xCAFE;
}
static BOOL set(HANDLE h, const WCHAR *name, HRESULT want) { return pSet(h, name) == want; }
static void *jb[5];
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) __builtin_longjmp(jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL null_pointer_faults(HANDLE h)
{
    volatile BOOL caught = FALSE;
    void *v = AddVectoredExceptionHandler(1, on_av);
    if (!__builtin_setjmp(jb)) pGet(h, NULL); else caught = TRUE;
    RemoveVectoredExceptionHandler(v);
    return caught;
}
/* NtQueryInformationThread(ThreadNameInformation): a UNICODE_STRING and the characters behind it */
static void query_name(HANDLE h, const WCHAR *want)
{
    static union { USTR u; uint8_t b[LONG_NAME * 2 + 64]; } q;
    ULONG n = (ULONG)wcslen(want) * 2, len = 0;
    CHECK(pQuery(h, 38, NULL, 0, &len) == NT_SMALL && len == sizeof(USTR) + n);
    len = 0;
    if (n) CHECK(pQuery(h, 38, &q, sizeof(USTR) + n - 2, &len) == NT_SMALL && len == sizeof(USTR) + n);
    memset(&q, 0xCC, sizeof q);
    CHECK(pQuery(h, 38, &q, sizeof(USTR) + n, &len) == 0 && len == sizeof(USTR) + n);
    CHECK(q.u.Length == n && q.u.MaximumLength == n && q.u.Buffer == (WCHAR *)(&q.u + 1) && !memcmp(&q.u + 1, want, n));
}
static BOOL dump_names_thread(HANDLE process, DWORD pid, DWORD tid, const WCHAR *want)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    BOOL (WINAPI *write)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE, void *, void *, void *) = (void *)GetProcAddress(m, "MiniDumpWriteDump");
    BOOL (WINAPI *stream)(void *, ULONG, MINIDUMP_DIRECTORY **, void **, ULONG *) = (void *)GetProcAddress(m, "MiniDumpReadDumpStream");
    char path[MAX_PATH]; GetTempPathA(sizeof path, path); strcat(path, "rt1440.dmp");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(write(process, pid, f, MiniDumpNormal, NULL, NULL, NULL));
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    uint8_t *b = s ? MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0) : NULL;
    struct entry { ULONG32 tid; ULONG64 rva; };
    void *p = NULL; ULONG n = 0; BOOL found = FALSE;
    CHECK(b && stream(b, 24 /* ThreadNamesStream */, NULL, &p, &n) && p);
    if (p) {
        ULONG32 count; memcpy(&count, p, 4);
        for (ULONG32 i = 0; i < count && 4 + (i + 1) * 12 <= n; i++) {   /* MINIDUMP_THREAD_NAME, packed to 4 bytes */
            ULONG32 id, len; ULONG64 rva;
            memcpy(&id, (uint8_t *)p + 4 + i * 12, 4); memcpy(&rva, (uint8_t *)p + 8 + i * 12, 8);
            memcpy(&len, b + rva, 4);
            if (id == tid) found = len == wcslen(want) * 2 && !memcmp(b + rva + 4, want, len);
        }
    }
    if (b) UnmapViewOfFile(b);
    if (s) CloseHandle(s);
    CloseHandle(f);
    return found;
}
static void names(PROCESS_INFORMATION *pi, BOOL same_arch)
{
    static const DWORD can_read[] = { THREAD_ALL_ACCESS, THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_LIMITED_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION },
                       can_set[] = { THREAD_ALL_ACCESS, THREAD_SET_INFORMATION, THREAD_SET_LIMITED_INFORMATION },
                       no_read[] = { SYNCHRONIZE, THREAD_SET_INFORMATION, THREAD_SET_LIMITED_INFORMATION },
                       no_set[] = { SYNCHRONIZE, THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION };
    HANDLE rd = open_thread(THREAD_QUERY_LIMITED_INFORMATION, T_NAMED), plain = open_thread(THREAD_QUERY_INFORMATION, T_PLAIN);
    HANDLE wr = open_thread(THREAD_SET_LIMITED_INFORMATION, T_PLAIN);
    WCHAR *p;
    for (int i = 0; i < 4; i++) {
        HANDLE a = open_thread(can_read[i], T_NAMED), b = open_thread(can_read[i], T_PLAIN);
        CHECK(named(a, L"render worker"));   /* [Get.other.named.OpenThread_*] */
        CHECK(named(b, L""));                /* [Get.other.never_named.OpenThread_*] */
        CloseHandle(a); CloseHandle(b);
    }
    CHECK(named(pi->hThread, L"primary"));   /* [Get.other.main.handle_of_CreateProcess] */
    query_name(rd, L"render worker");
    query_name(plain, L"");
    CHECK(refused(NULL, (HRESULT)0xD0000008) && refused((HANDLE)(ULONG_PTR)0xdead0, (HRESULT)0xD0000008));   /* [Get.NULL_handle, .bad_handle] */
    CHECK(refused(pi->hProcess, (HRESULT)0xD0000024));                                                      /* [Get.process_handle] */
    CHECK(null_pointer_faults(rd) && null_pointer_faults(GetCurrentThread()));                              /* [Get.NULL_pointer] */
    if (same_arch) CHECK(dump_names_thread(pi->hProcess, pi->dwProcessId, sh->tid[T_NAMED], L"render worker"));

    /* set here, seen there [Set.other.named.seen_by_the_other_process]; NULL and "" clear it [Get.other.after_NULL_name, .after_empty_name] */
    CHECK(set(wr, L"set by the parent", OK_NT) && named(plain, L"set by the parent") && child_sees(L"set by the parent"));
    WCHAR two[] = L"set by Nt";
    USTR u = { sizeof two - 2, sizeof two, two };
    CHECK(pNtSet(wr, 38, &u, sizeof u) == 0 && named(plain, L"set by Nt") && child_sees(L"set by Nt"));
    CHECK(set(wr, NULL, OK_NT) && named(plain, L"") && child_sees(L""));
    CHECK(set(wr, L"x", OK_NT) && set(wr, L"", OK_NT) && named(plain, L"") && child_sees(L""));
    static WCHAR big[LONG_NAME + 1];
    for (int i = 0; i < LONG_NAME; i++) big[i] = (WCHAR)(0x20 + i % 0xD000);   /* (no surrogates) */
    CHECK(set(wr, big, OK_NT) && named(plain, big) && child_sees(big));
    query_name(plain, big);
    CHECK(set(pi->hThread, L"first", OK_NT) && named(pi->hThread, L"first"));

    /* each right, for a thread of the other process and for our own: without the right one nothing is read, nothing changed
     * [Get.other.named.OpenThread_{SYNCHRONIZE,SET,SET_LIMITED}, Set.other.never_named.OpenThread_*] */
    for (int own = 0; own < 2; own++) {
        DWORD id = own ? GetCurrentThreadId() : sh->tid[T_PLAIN];
        HANDLE see = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, id);
        ULONG len;
        for (int i = 0; i < 3; i++) {
            HANDLE a = OpenThread(can_set[i], FALSE, id), b = OpenThread(no_read[i], FALSE, id), c = OpenThread(no_set[i], FALSE, id);
            WCHAR n[8] = L"set0"; n[3] = (WCHAR)('0' + i);
            CHECK(set(a, n, OK_NT) && named(see, n));
            CHECK(refused(b, DENIED_NT) && pQuery(b, 38, NULL, 0, &len) == NT_DENIED);
            CHECK(set(c, L"no", DENIED_NT) && pNtSet(c, 38, &u, sizeof u) == NT_DENIED && named(see, n));
            CloseHandle(a); CloseHandle(b); CloseHandle(c);
        }
        CloseHandle(see);
    }

    /* a process that is suspended as a whole does not keep us long, and never gives a success without a name */
    CHECK(pSuspendProcess(pi->hProcess) == 0);
    ULONGLONG t0 = GetTickCount64();
    p = (WCHAR *)(ULONG_PTR)1;
    HRESULT hr = pGet(rd, &p);
    CHECK(GetTickCount64() - t0 < 1000);
    CHECK(hr == OK_NT ? p && !wcscmp(p, L"render worker") : hr < 0 && !p);
    if (hr == OK_NT) LocalFree(p);
    CHECK(pResumeProcess(pi->hProcess) == 0);
    CHECK(named(rd, L"render worker"));

    /* a thread that has ended keeps its name, and can be named [Get.other.ended_thread, Get.own.ended_thread.after_Set] */
    HANDLE kept = open_thread(THREAD_ALL_ACCESS, T_KEPT);
    sh->end = 1;
    CHECK(WaitForSingleObject(kept, 5000) == 0);
    CHECK(named(kept, L"kept"));
    CHECK(set(kept, L"later", OK_NT) && named(kept, L"later"));

    sh->quit = 1;
    CHECK(WaitForSingleObject(pi->hProcess, 5000) == 0);
    HANDLE all[] = { rd, plain, wr, kept };
    for (int i = 0; i < 4; i++) CloseHandle(all[i]);
}
/* a process created suspended has not run anything yet [Get.other.suspended_before_start.handle_of_CreateProcess] */
static void suspended_child(const char *prog, char *cmd)
{
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(prog, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { printf("FAIL CreateProcess %lu\n", GetLastError()); fails++; return; }
    CHECK(named(pi.hThread, L""));
    CHECK(set(pi.hThread, L"early", OK_NT) && named(pi.hThread, L"early"));
    TerminateProcess(pi.hProcess, 3);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == 0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE k = GetModuleHandleA("kernel32.dll"), n = GetModuleHandleA("ntdll.dll");
    *(void **)&pGet = GetProcAddress(k, "GetThreadDescription"); *(void **)&pSet = GetProcAddress(k, "SetThreadDescription");
    *(void **)&pQuery = GetProcAddress(n, "NtQueryInformationThread"); *(void **)&pNtSet = GetProcAddress(n, "NtSetInformationThread");
    *(void **)&pSuspendProcess = GetProcAddress(n, "NtSuspendProcess"); *(void **)&pResumeProcess = GetProcAddress(n, "NtResumeProcess");
    BOOL is_child = argc > 2 && !strcmp(argv[1], "child");
    char map[64], self[MAX_PATH], cmd[2 * MAX_PATH];
    if (is_child) snprintf(map, sizeof map, "%s", argv[2]); else snprintf(map, sizeof map, "Local\\rt1440-%lu", GetCurrentProcessId());
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map);
    sh = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (!sh) { printf("FAIL no shared memory\n"); return 1; }
    if (is_child) return child();
    GetModuleFileNameA(NULL, self, sizeof self);
    const char *prog = argc > 1 && argv[1][1] == ':' ? argv[1] : self;
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", prog, map);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(prog, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL CreateProcess %lu\n", GetLastError()); return 1; }
    for (int i = 0; i < 10000 && !sh->ready && WaitForSingleObject(pi.hProcess, 0); i++) Sleep(1);
    CHECK(sh->ready);
    if (sh->ready) { names(&pi, prog == self); suspended_child(prog, cmd); }
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    printf(fails ? "REMOTE_THREADS_1440 FAILED (%d)\n" : "REMOTE_THREADS_1440 OK\n", fails);
    return fails != 0;
}
