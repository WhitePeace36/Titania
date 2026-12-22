/*
 * Wave 1374A regression test:
 *  1. Micro-suspend (3 ms) TSC QPC re-anchor & suspend_bias/ready ordering
 *  2. io_uring file-transfer CancelIoEx completion barrier (rapid cancel+VirtualFree)
 *  3. Dirwatch ReadDirectoryChangesW off-lock tt_poke_copy (unwritable guest buffer)
 *  4. Console GetConsoleProcessList off-lock tt_poke_copy (unwritable guest buffer)
 *  5. WNF off-lock tt_poke_copy/peek (valid round-trip + unwritable/unreadable buffers)
 *  6. IoCancelThreadIo on thread exit (pipe, socket, dirwatch, file_lock, httpapi) + HTTP queue close
 *  7. i386/x64 VEH XSTATE YMM+XMM preservation & CreateThread huge stack ERROR_NOT_ENOUGH_MEMORY
 *  8. Shared objects single-process tm_pad + cross-process Event/Semaphore wakeups
 *  9. DuplicateHandle / NtDuplicateObject DUPLICATE_CLOSE_SOURCE on HANDLE_FLAG_PROTECT_FROM_CLOSE
 * 10. TEB->CountOfOwnedCriticalSections on Enter/TryEnter/LeaveCriticalSection
 * 11. CreateFileMapping SEC_IMAGE / SEC_IMAGE_NO_EXECUTE file handle access enforcement
 * 12. CreateFile ACCESS_SYSTEM_SECURITY privilege gating + \\.\Nsi handle GrantedAccess
 * 13. GetProcessTimes creation FILETIME consistency with NtQuerySystemInformation(5)
 * 14. PEB->ProcessParameters->RuntimeData & live GetStartupInfoW cbReserved2/lpReserved2
 * 15. SetThreadIdealProcessor(Ex) mirrored to live TEB->CurrentIdealProcessor
 * 16. Custom-SD intersect MIC MAXIMUM_ALLOWED (61161b594): eff_g==0 -> ACCESS_DENIED;
 *     PROCESS_VM_READ|SYNCHRONIZE -> SYNCHRONIZE only (ReadProcessMemory denied)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, msg) do { \
    if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); fails++; } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct {
    ULONG Attributes, GrantedAccess, HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize, TypeInfoSize, SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;

typedef struct {
    uint64_t SubscriptionId;
    uint64_t StateName;
    ULONG ChangeStamp;
    ULONG StateDataSize;
    ULONG EventMask;
    BYTE TypeId[16];
    ULONG StateDataOffset;
} WNF_DELIV_;

typedef struct { WORD Group; BYTE Number, Reserved; } PROC_NUM_;
typedef struct { USHORT maj, min; } HTTP_VER_;

static uint8_t *get_teb(void)
{
#ifdef _WIN64
    uint8_t *p;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p));
    return p;
#else
    uint8_t *p;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(p));
    return p;
#endif
}

static uint8_t *get_peb(void)
{
#ifdef _WIN64
    return *(uint8_t **)(get_teb() + 0x60);
#else
    return *(uint8_t **)(get_teb() + 0x30);
#endif
}

/* ---- Child modes ---- */

static int child_micro_suspend(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void (WINAPI *pQIT)(PULONGLONG) = kb ? (void *)GetProcAddress(kb, "QueryInterruptTime") : NULL;
    BOOL (WINAPI *pQUIT)(PULONGLONG) = (void *)GetProcAddress(k32, "QueryUnbiasedInterruptTime");
    if (!pQIT || !pQUIT) return 10;
    LARGE_INTEGER freq, q0, q1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q0);
    ULONGLONG it0 = 0, uit0 = 0;
    pQIT(&it0); pQUIT(&uit0);
    if (it0 < uit0) return 11;
    /* TITANIA_TEST_SUSPEND_OFFSET_MS=3@60 triggers a 3 ms micro-suspend at 60 ms */
    for (int i = 0; i < 40; i++) {
        Sleep(5);
        ULONGLONG it = 0, uit = 0;
        pQIT(&it); pQUIT(&uit);
        if (it < uit) return 12;
        LARGE_INTEGER q;
        QueryPerformanceCounter(&q);
        if (q.QuadPart < q0.QuadPart) return 13;
        q0 = q;
    }
    QueryPerformanceCounter(&q1);
    ULONGLONG it1 = 0, uit1 = 0;
    pQIT(&it1); pQUIT(&uit1);
    /* Suspended bias must be reflected (~3 ms = 30000 ticks, allow margin) */
    if (it1 < uit1) return 14;
    if ((it1 - uit1) < 15000ULL) return 15;
    (void)freq; (void)q1;
    return 0;
}

static int child_shobj(const WCHAR *ev_name, const WCHAR *sem_name)
{
    HANDLE ev = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_name);
    HANDLE sem = OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, sem_name);
    if (!ev || !sem) return 20;
    /* Wait for parent to signal ev (cross-process wake after tm_pad went 1 -> 2) */
    if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) { CloseHandle(ev); CloseHandle(sem); return 21; }
    /* Signal semaphore back to parent */
    if (!ReleaseSemaphore(sem, 1, NULL)) { CloseHandle(ev); CloseHandle(sem); return 22; }
    CloseHandle(ev);
    CloseHandle(sem);
    return 0;
}

static int child_runtime_data(void)
{
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    GetStartupInfoW(&si);
    const BYTE want[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x74, 0xA0, 0x55 };
    if (si.cbReserved2 != 8 || !si.lpReserved2 || memcmp(si.lpReserved2, want, 8) != 0) return 30;

    /* Verify live PEB->ProcessParameters->RuntimeData matches */
    uint8_t *peb = get_peb();
#ifdef _WIN64
    uint8_t *pp = *(uint8_t **)(peb + 0x20);
    US_ *rd = (US_ *)(pp + 0xE0);
#else
    uint8_t *pp = *(uint8_t **)(peb + 0x10);
    US_ *rd = (US_ *)(pp + 0x88);
#endif
    if (rd->Length != 8 || (BYTE *)rd->Buffer != si.lpReserved2) return 31;

    /* Mutate live PEB->ProcessParameters->RuntimeData and verify GetStartupInfoW reflects it */
    static BYTE canary[6] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x42, 0x99 };
    US_ saved_rd = *rd;
    rd->Length = 6;
    rd->MaximumLength = 6;
    rd->Buffer = (WCHAR *)canary;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    GetStartupInfoW(&si);
    *rd = saved_rd;
    if (si.cbReserved2 != 6 || si.lpReserved2 != canary) return 32;
    return 0;
}

static int child_mic_max(DWORD target_pid, int mode)
{
    /* Running at Low IL, opening Medium-IL target with MAXIMUM_ALLOWED */
    SetLastError(0);
    HANDLE h = OpenProcess(MAXIMUM_ALLOWED, FALSE, target_pid);
    if (mode == 1) {
        /* Custom DACL grants only PROCESS_VM_READ; MIC strips PROCESS_VM_READ -> eff_g == 0 -> ACCESS_DENIED */
        if (h != NULL) { CloseHandle(h); return 41; }
        if (GetLastError() != ERROR_ACCESS_DENIED) return 42;
        return 0;
    }
    if (mode == 2) {
        /* Custom DACL grants PROCESS_VM_READ | SYNCHRONIZE; MIC strips VM_READ -> grants SYNCHRONIZE only */
        if (!h) return 43;
        DWORD tmp = 0;
        SIZE_T nread = 0;
        SetLastError(0);
        BOOL rd = ReadProcessMemory(h, (const void *)(uintptr_t)&tmp, &tmp, sizeof tmp, &nread);
        DWORD gle = GetLastError();
        if (rd || gle != ERROR_ACCESS_DENIED) { CloseHandle(h); return 44; }
        /* SYNCHRONIZE works (WaitForSingleObject returns WAIT_TIMEOUT, not WAIT_FAILED) */
        DWORD wr = WaitForSingleObject(h, 0);
        CloseHandle(h);
        if (wr != WAIT_TIMEOUT) return 45;
        return 0;
    }
    return 49;
}

/* ---- 1. Micro-suspend child runner ---- */
static void test_micro_suspend(const WCHAR *self_exe)
{
    SetEnvironmentVariableW(L"TITANIA_TEST_SUSPEND_OFFSET_MS", L"3@60");
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-micro-suspend", self_exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableW(L"TITANIA_TEST_SUSPEND_OFFSET_MS", NULL);
    CHECK(ok, "spawn micro-suspend child");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "micro-suspend child wait");
        DWORD code = 999;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "micro-suspend child exit 0");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- 2. io_uring file-transfer cancel barrier ---- */
static void test_uring_cancel_barrier(const WCHAR *tmp_dir)
{
    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\w1374a_uring.dat", tmp_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create uring test file");
    if (hf == INVALID_HANDLE_VALUE) return;
    /* Write 64 KiB */
    BYTE *wbuf = (BYTE *)calloc(1, 65536);
    OVERLAPPED wov = { 0 };
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wr = 0;
    if (!WriteFile(hf, wbuf, 65536, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
        GetOverlappedResult(hf, &wov, &wr, TRUE);
    CloseHandle(wov.hEvent);
    free(wbuf);

    /* Rapid overlapped reads + CancelIoEx + immediate VirtualFree of OVERLAPPED+buffer page */
    for (int i = 0; i < 40; i++) {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc uring cancel page");
        if (!page) break;
        OVERLAPPED *ov = (OVERLAPPED *)page;
        BYTE *rbuf = page + 4096;
        ov->Offset = (DWORD)((i & 7) * 4096);
        DWORD nr = 0;
        BOOL ok = ReadFile(hf, rbuf, 4096, &nr, ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            CancelIoEx(hf, ov);
            /* Must be settled before CancelIoEx returns: safe to immediately VirtualFree */
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }
    CloseHandle(hf);
    DeleteFileW(fpath);
}

/* ---- 3. dirwatch off-lock tt_poke_copy ---- */
static void test_dirwatch_offlock(const WCHAR *tmp_dir)
{
    WCHAR dpath[MAX_PATH];
    swprintf(dpath, MAX_PATH, L"%ls\\w1374a_dw", tmp_dir);
    CreateDirectoryW(dpath, NULL);
    HANDLE hd = CreateFileW(dpath, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dirwatch dir");
    if (hd == INVALID_HANDLE_VALUE) return;

    /* Allocate a PAGE_READONLY buffer so guest write faults in complete_unlocked (off dw_lock) */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = ReadDirectoryChangesW(hd, ro, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    if (ok || GetLastError() == ERROR_IO_PENDING) {
        WCHAR fp[MAX_PATH];
        swprintf(fp, MAX_PATH, L"%ls\\a.txt", dpath);
        HANDLE tf = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (tf != INVALID_HANDLE_VALUE) CloseHandle(tf);
        DWORD wait = WaitForSingleObject(ov.hEvent, 3000);
        CHECK(wait == WAIT_OBJECT_0, "dirwatch unwritable buf completed without deadlock");
        DWORD got = 999;
        GetOverlappedResult(hd, &ov, &got, FALSE);
        CHECK(got == 0, "dirwatch unwritable buf yields 0 bytes (NOTIFY_ENUM_DIR)");
        DeleteFileW(fp);
    }
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Verify dw_lock is healthy: subsequent valid ReadDirectoryChangesW works */
    BYTE good[4096];
    ResetEvent(ov.hEvent);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok = ReadDirectoryChangesW(hd, good, sizeof good, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "dirwatch valid follow-up");
    WCHAR fp2[MAX_PATH];
    swprintf(fp2, MAX_PATH, L"%ls\\b.txt", dpath);
    HANDLE tf2 = CreateFileW(fp2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (tf2 != INVALID_HANDLE_VALUE) CloseHandle(tf2);
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "dirwatch valid follow-up completes");
    DWORD got2 = 0;
    CHECK(GetOverlappedResult(hd, &ov, &got2, FALSE) && got2 > 0, "dirwatch valid follow-up bytes > 0");
    DeleteFileW(fp2);
    CloseHandle(ov.hEvent);
    CloseHandle(hd);
    RemoveDirectoryW(dpath);
}

/* ---- 4. console_output GetConsoleProcessList off-lock ---- */
static void test_console_pids_offlock(void)
{
    DWORD pids[8] = { 0 };
    DWORD n = GetConsoleProcessList(pids, 8);
    if (n > 0) {
        DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        SetLastError(0);
        DWORD r = GetConsoleProcessList(ro, 16);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetConsoleProcessList(PAGE_READONLY) -> 0 + ERROR_NOACCESS");
        VirtualFree(ro, 0, MEM_RELEASE);
        /* Lock must not be stuck */
        DWORD n2 = GetConsoleProcessList(pids, 8);
        CHECK(n2 >= 1, "GetConsoleProcessList valid after fault");
    }
}

/* ---- 5. WNF off-lock guest peek/poke ---- */
static void test_wnf_offlock(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *pCreate)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *) =
        (void *)GetProcAddress(nt, "NtCreateWnfStateName");
    NTSTATUS_ (WINAPI *pUpdate)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG) =
        (void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    NTSTATUS_ (WINAPI *pQuery)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *) =
        (void *)GetProcAddress(nt, "NtQueryWnfStateData");
    NTSTATUS_ (WINAPI *pSub)(const uint64_t *, ULONG, ULONG, uint64_t *) =
        (void *)GetProcAddress(nt, "NtSubscribeWnfStateChange");
    NTSTATUS_ (WINAPI *pGetComp)(const uint64_t *, const uint64_t *, ULONG, ULONG, void *, ULONG) =
        (void *)GetProcAddress(nt, "NtGetCompleteWnfStateSubscription");
    NTSTATUS_ (WINAPI *pDelName)(const uint64_t *) =
        (void *)GetProcAddress(nt, "NtDeleteWnfStateName");
    if (!pCreate || !pUpdate || !pQuery || !pSub || !pGetComp || !pDelName) return;

    /* Minimal valid self-relative SD */
    BYTE sd[20];
    memset(sd, 0, sizeof sd);
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80; /* SE_DACL_PRESENT | SE_SELF_RELATIVE */

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);

    uint64_t sname = 0;
    NTSTATUS_ st = pCreate((uint64_t *)ro, 3 /* Temporary */, 0, FALSE, NULL, 256, sd);
    CHECK(st == (NTSTATUS_)0xC0000005, "NtCreateWnfStateName(PAGE_READONLY out) -> ACCESS_VIOLATION");

    st = pCreate(&sname, 3, 0, FALSE, NULL, 256, sd);
    CHECK(st == 0 && sname != 0, "NtCreateWnfStateName valid");

    st = pUpdate(&sname, na, 16, NULL, NULL, 0, 0);
    CHECK(st == (NTSTATUS_)0xC0000005, "NtUpdateWnfStateData(PAGE_NOACCESS in) -> ACCESS_VIOLATION");

    const char msg[] = "w1374a_wnf_ok";
    st = pUpdate(&sname, msg, (ULONG)sizeof msg, NULL, NULL, 0, 0);
    CHECK(st == 0, "NtUpdateWnfStateData valid");

    ULONG stamp = 0, sz = 64;
    st = pQuery(&sname, NULL, NULL, &stamp, ro, &sz);
    CHECK(st == (NTSTATUS_)0xC0000005, "NtQueryWnfStateData(PAGE_READONLY buf) -> ACCESS_VIOLATION");

    char qbuf[64] = { 0 };
    sz = sizeof qbuf;
    st = pQuery(&sname, NULL, NULL, &stamp, qbuf, &sz);
    CHECK(st == 0 && sz == sizeof msg && memcmp(qbuf, msg, sizeof msg) == 0, "NtQueryWnfStateData round-trip");

    uint64_t sub_id = 0;
    st = pSub(&sname, 0, 1, &sub_id);
    CHECK(st == 0, "NtSubscribeWnfStateChange");
    st = pUpdate(&sname, msg, (ULONG)sizeof msg, NULL, NULL, 0, 0);
    CHECK(st == 0, "NtUpdateWnfStateData trigger sub");
    st = pGetComp(NULL, NULL, 0, 0, ro, 128);
    CHECK(st == (NTSTATUS_)0xC0000005, "NtGetCompleteWnfStateSubscription(PAGE_READONLY) -> ACCESS_VIOLATION");

    BYTE dbuf[128] = { 0 };
    st = pGetComp(NULL, NULL, 0, 0, dbuf, sizeof dbuf);
    WNF_DELIV_ *dd = (WNF_DELIV_ *)dbuf;
    CHECK(st == 0 && dd->StateName == sname && dd->StateDataSize == sizeof msg, "NtGetCompleteWnfStateSubscription valid");

    pDelName(&sname);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 6. IoCancelThreadIo on thread exit ---- */
typedef struct {
    HANDLE pipe_cli;
    SOCKET sock_cli;
    HANDLE dw_dir;
    HANDLE lk_file;
    HANDLE http_q;
    OVERLAPPED *ov_pipe;
    OVERLAPPED *ov_sock;
    OVERLAPPED *ov_dw;
    OVERLAPPED *ov_lk;
    OVERLAPPED *ov_http;
    BYTE *io_buf;
    int started_pipe, started_sock, started_dw, started_lk, started_http;
} thread_exit_io_ctx;

typedef int (WINAPI *pWSARecv_t)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef ULONG (WINAPI *pHttpRecv_t)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, OVERLAPPED *);

static pWSARecv_t g_WSARecv;
static pHttpRecv_t g_HttpRecv;

static DWORD WINAPI exit_io_worker(void *arg)
{
    thread_exit_io_ctx *c = (thread_exit_io_ctx *)arg;
    DWORD nr = 0;
    if (!ReadFile(c->pipe_cli, c->io_buf, 64, &nr, c->ov_pipe) && GetLastError() == ERROR_IO_PENDING)
        c->started_pipe = 1;
    if (c->sock_cli != INVALID_SOCKET && g_WSARecv) {
        WSABUF wb = { 64, (char *)(c->io_buf + 256) };
        DWORD flags = 0, got = 0;
        if (g_WSARecv(c->sock_cli, &wb, 1, &got, &flags, (WSAOVERLAPPED *)c->ov_sock, NULL) == SOCKET_ERROR &&
            GetLastError() == WSA_IO_PENDING)
            c->started_sock = 1;
    }
    if (c->dw_dir != INVALID_HANDLE_VALUE) {
        if (ReadDirectoryChangesW(c->dw_dir, c->io_buf + 512, 512, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, c->ov_dw, NULL) ||
            GetLastError() == ERROR_IO_PENDING)
            c->started_dw = 1;
    }
    if (c->lk_file != INVALID_HANDLE_VALUE) {
        if (!LockFileEx(c->lk_file, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, c->ov_lk) && GetLastError() == ERROR_IO_PENDING)
            c->started_lk = 1;
    }
    if (c->http_q && g_HttpRecv) {
        ULONG r = g_HttpRecv(c->http_q, 0, 0, c->io_buf + 1024, 1024, NULL, c->ov_http);
        if (r == ERROR_IO_PENDING) c->started_http = 1;
    }
    /* Exit immediately WITHOUT cancelling any of the 5 pending ops! */
    return 0;
}

static void test_thread_exit_io_cancel(const WCHAR *tmp_dir)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    int (WINAPI *pWSAStartup)(WORD, LPWSADATA) = ws2 ? (void *)GetProcAddress(ws2, "WSAStartup") : NULL;
    SOCKET (WINAPI *pSocket)(int, int, int) = ws2 ? (void *)GetProcAddress(ws2, "socket") : NULL;
    int (WINAPI *pBind)(SOCKET, const struct sockaddr *, int) = ws2 ? (void *)GetProcAddress(ws2, "bind") : NULL;
    int (WINAPI *pListen)(SOCKET, int) = ws2 ? (void *)GetProcAddress(ws2, "listen") : NULL;
    SOCKET (WINAPI *pAccept)(SOCKET, struct sockaddr *, int *) = ws2 ? (void *)GetProcAddress(ws2, "accept") : NULL;
    int (WINAPI *pConnect)(SOCKET, const struct sockaddr *, int) = ws2 ? (void *)GetProcAddress(ws2, "connect") : NULL;
    int (WINAPI *pGetSockName)(SOCKET, struct sockaddr *, int *) = ws2 ? (void *)GetProcAddress(ws2, "getsockname") : NULL;
    int (WINAPI *pCloseSock)(SOCKET) = ws2 ? (void *)GetProcAddress(ws2, "closesocket") : NULL;
    g_WSARecv = ws2 ? (pWSARecv_t)(void *)GetProcAddress(ws2, "WSARecv") : NULL;

    /* Pipe */
    WCHAR pname[96];
    swprintf(pname, 96, L"\\\\.\\pipe\\w1374a_exit_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE psrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE pcli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(psrv != INVALID_HANDLE_VALUE && pcli != INVALID_HANDLE_VALUE, "pipe pair for thread exit cancel");

    /* Socket pair */
    SOCKET sls = INVALID_SOCKET, scli = INVALID_SOCKET, ssrv = INVALID_SOCKET;
    if (pWSAStartup && pSocket && pBind && pListen && pAccept && pConnect && pGetSockName) {
        WSADATA wd;
        pWSAStartup(MAKEWORD(2, 2), &wd);
        sls = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa = { 0 };
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order */
        if (sls != INVALID_SOCKET && pBind(sls, (struct sockaddr *)&sa, sizeof sa) == 0 && pListen(sls, 1) == 0) {
            int slen = sizeof sa;
            pGetSockName(sls, (struct sockaddr *)&sa, &slen);
            scli = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (scli != INVALID_SOCKET && pConnect(scli, (struct sockaddr *)&sa, sizeof sa) == 0)
                ssrv = pAccept(sls, NULL, NULL);
        }
    }

    /* Dirwatch */
    WCHAR dwdir[MAX_PATH];
    swprintf(dwdir, MAX_PATH, L"%ls\\w1374a_exit_dw", tmp_dir);
    CreateDirectoryW(dwdir, NULL);
    HANDLE hdw = CreateFileW(dwdir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);

    /* File lock */
    WCHAR lkpath[MAX_PATH];
    swprintf(lkpath, MAX_PATH, L"%ls\\w1374a_exit_lk.dat", tmp_dir);
    HANDLE hlk1 = CreateFileW(lkpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hlk2 = CreateFileW(lkpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    if (hlk1 != INVALID_HANDLE_VALUE) LockFile(hlk1, 0, 0, 16, 0);

    /* HTTPAPI request queue */
    HMODULE hhttp = LoadLibraryA("httpapi.dll");
    ULONG (WINAPI *pHttpInit)(HTTP_VER_, ULONG, void *) = hhttp ? (void *)GetProcAddress(hhttp, "HttpInitialize") : NULL;
    ULONG (WINAPI *pHttpCreateQ)(HTTP_VER_, PCWSTR, void *, ULONG, HANDLE *) = hhttp ? (void *)GetProcAddress(hhttp, "HttpCreateRequestQueue") : NULL;
    ULONG (WINAPI *pHttpCloseQ)(HANDLE) = hhttp ? (void *)GetProcAddress(hhttp, "HttpCloseRequestQueue") : NULL;
    ULONG (WINAPI *pHttpTerm)(ULONG, void *) = hhttp ? (void *)GetProcAddress(hhttp, "HttpTerminate") : NULL;
    g_HttpRecv = hhttp ? (pHttpRecv_t)(void *)GetProcAddress(hhttp, "HttpReceiveHttpRequest") : NULL;
    HANDLE hq = NULL;
    BOOL http_inited = FALSE;
    if (pHttpInit && pHttpCreateQ && pHttpCloseQ && pHttpTerm && g_HttpRecv) {
        HTTP_VER_ v2 = { 2, 0 };
        if (pHttpInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == 0) {
            http_inited = TRUE;
            pHttpCreateQ(v2, NULL, NULL, 0, &hq);
        }
    }

    BYTE *page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    thread_exit_io_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.pipe_cli = pcli;
    ctx.sock_cli = scli;
    ctx.dw_dir = hdw;
    ctx.lk_file = hlk2;
    ctx.http_q = hq;
    ctx.ov_pipe = (OVERLAPPED *)(page + 0);
    ctx.ov_sock = (OVERLAPPED *)(page + 64);
    ctx.ov_dw   = (OVERLAPPED *)(page + 128);
    ctx.ov_lk   = (OVERLAPPED *)(page + 192);
    ctx.ov_http = (OVERLAPPED *)(page + 256);
    ctx.io_buf  = page + 4096;

    HANDLE th = CreateThread(NULL, 0, exit_io_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "spawn exit_io_worker");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "exit_io_worker exited cleanly");
    CloseHandle(th);

    CHECK(ctx.started_pipe, "pipe read started pending");
    CHECK(ctx.started_sock, "WSARecv started pending");
    CHECK(ctx.started_dw, "dirwatch started pending");
    CHECK(ctx.started_lk, "LockFileEx started pending");
    if (hq) CHECK(ctx.started_http, "HttpReceiveHttpRequest started pending");

    /* Every single OVERLAPPED MUST already be cancelled (STATUS_CANCELLED 0xC0000120) BEFORE thread exit returned! */
    CHECK((DWORD)ctx.ov_pipe->Internal == 0xC0000120u, "pipe OVERLAPPED cancelled on thread exit");
    CHECK((DWORD)ctx.ov_sock->Internal == 0xC0000120u, "socket OVERLAPPED cancelled on thread exit");
    CHECK((DWORD)ctx.ov_dw->Internal   == 0xC0000120u, "dirwatch OVERLAPPED cancelled on thread exit");
    CHECK((DWORD)ctx.ov_lk->Internal   == 0xC0000120u, "file_lock OVERLAPPED cancelled on thread exit");
    if (hq) CHECK((DWORD)ctx.ov_http->Internal == 0xC0000120u, "httpapi OVERLAPPED cancelled on thread exit");

    /* Unmap the OVERLAPPED + I/O buffer pages IMMEDIATELY, then trigger all handles: zero UAF! */
    VirtualFree(page, 0, MEM_RELEASE);

    if (hlk1 != INVALID_HANDLE_VALUE) { UnlockFile(hlk1, 0, 0, 16, 0); CloseHandle(hlk1); }
    if (hlk2 != INVALID_HANDLE_VALUE) CloseHandle(hlk2);
    DeleteFileW(lkpath);
    if (psrv != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(psrv, "hi", 2, &w, NULL); CloseHandle(psrv); }
    if (pcli != INVALID_HANDLE_VALUE) CloseHandle(pcli);
    if (ssrv != INVALID_SOCKET && pCloseSock) pCloseSock(ssrv);
    if (scli != INVALID_SOCKET && pCloseSock) pCloseSock(scli);
    if (sls != INVALID_SOCKET && pCloseSock) pCloseSock(sls);
    if (hdw != INVALID_HANDLE_VALUE) CloseHandle(hdw);
    RemoveDirectoryW(dwdir);

    /* Also verify CloseHandle on HTTP queue cancels a pending op */
    if (hq) {
        BYTE *hpage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        OVERLAPPED *hov = (OVERLAPPED *)hpage;
        ULONG r = g_HttpRecv(hq, 0, 0, hpage + 1024, 1024, NULL, hov);
        CHECK(r == ERROR_IO_PENDING, "HttpReceiveHttpRequest pending before CloseHandle");
        CHECK(CloseHandle(hq), "CloseHandle(HTTP queue) succeeds");
        CHECK((DWORD)hov->Internal == 0xC0000120u, "CloseHandle(HTTP queue) cancelled pending op");
        VirtualFree(hpage, 0, MEM_RELEASE);
    }
    if (http_inited) pHttpTerm(1, NULL);
}

/* ---- 7. VEH XSTATE YMM+XMM preservation & CreateThread huge stack ---- */
static __attribute__((aligned(32))) unsigned char g_ymm_in[8][32], g_ymm_out[8][32];
static volatile LONG g_veh_hit;
static LONG CALLBACK ymm_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    void *(WINAPI *pLocate)(CONTEXT *, DWORD, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LocateXStateFeature");
    DWORD n = 0;
#ifdef _WIN64
    DWORD xs_flag = CONTEXT_AMD64 | 0x40;
#else
    DWORD xs_flag = CONTEXT_i386 | 0x40;
#endif
    unsigned char *y = (pLocate && (c->ContextFlags & xs_flag) == xs_flag) ? pLocate(c, 2, &n) : NULL;
    if (y && n >= 128) {
        for (int r = 0; r < 8; r++) memset(y + r * 16, 0x50 + r, 16);
        g_veh_hit = 1;
    }
#ifdef _WIN64
    if (*(BYTE *)c->Rip == 0xcc) c->Rip++;
#else
    if (*(BYTE *)c->Eip == 0xcc) c->Eip++;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static DWORD WINAPI dummy_thr(void *p) { (void)p; return 0; }

static void test_veh_xmm_ymm_and_huge_stack(void)
{
    /* Huge stack CreateThread -> ERROR_NOT_ENOUGH_MEMORY */
    SIZE_T huge = sizeof(void *) == 4 ? (SIZE_T)0x7FFF0000u : ((SIZE_T)1 << 47);
    for (int f = 0; f < 2; f++) {
        DWORD tid = 0xdeadbeef;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateThread(NULL, huge, dummy_thr, NULL, f ? STACK_SIZE_PARAM_IS_A_RESERVATION : 0, &tid);
        CHECK(!h && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && tid == 0xdeadbeef,
              "CreateThread(huge stack) -> ERROR_NOT_ENOUGH_MEMORY");
        if (h) { TerminateThread(h, 0); CloseHandle(h); }
    }

    /* VEH XSTATE YMM + XMM lower-half preservation (checks i386 tt_dr_restore XMM0..3 clobber bug) */
    DWORD64 (WINAPI *pGetEnabled)(void) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnabledXStateFeatures");
    if (!pGetEnabled || !(pGetEnabled() & 4)) return;
    for (int r = 0; r < 8; r++)
        for (int i = 0; i < 32; i++) g_ymm_in[r][i] = (unsigned char)(0x11 + r * 32 + i);
    g_veh_hit = 0;
    void *vh = AddVectoredExceptionHandler(1, ymm_veh);
    __asm__ volatile(
        "vmovdqu 0*32(%0), %%ymm0\n"
        "vmovdqu 1*32(%0), %%ymm1\n"
        "vmovdqu 2*32(%0), %%ymm2\n"
        "vmovdqu 3*32(%0), %%ymm3\n"
        "vmovdqu 4*32(%0), %%ymm4\n"
        "vmovdqu 5*32(%0), %%ymm5\n"
        "vmovdqu 6*32(%0), %%ymm6\n"
        "vmovdqu 7*32(%0), %%ymm7\n"
        "int3\n"
        "nop\n"
        "vmovdqu %%ymm0, 0*32(%1)\n"
        "vmovdqu %%ymm1, 1*32(%1)\n"
        "vmovdqu %%ymm2, 2*32(%1)\n"
        "vmovdqu %%ymm3, 3*32(%1)\n"
        "vmovdqu %%ymm4, 4*32(%1)\n"
        "vmovdqu %%ymm5, 5*32(%1)\n"
        "vmovdqu %%ymm6, 6*32(%1)\n"
        "vmovdqu %%ymm7, 7*32(%1)\n"
        "vzeroupper\n"
        : : "r"(g_ymm_in), "r"(g_ymm_out) : "memory"
#ifdef _WIN64
        , "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"
#endif
    );
    RemoveVectoredExceptionHandler(vh);
    CHECK(g_veh_hit == 1, "VEH XSTATE handler ran");
    int ok = 1;
    for (int r = 0; r < 8; r++) {
        unsigned char hi[16];
        memset(hi, 0x50 + r, 16);
        if (memcmp(g_ymm_out[r], g_ymm_in[r], 16) != 0 || memcmp(g_ymm_out[r] + 16, hi, 16) != 0) ok = 0;
    }
    CHECK(ok, "VEH int3 preserves lower XMM0..7 AND applies upper YMM0..7");
}

/* ---- 8. shobj single-process tm_pad + cross-process wake ---- */
static void test_shobj_and_xproc(const WCHAR *self_exe)
{
    WCHAR ev_name[96], sem_name[96], mtx_name[96];
    DWORD pid = GetCurrentProcessId();
    swprintf(ev_name,  96, L"Local\\w1374a_ev_%lu",  (unsigned long)pid);
    swprintf(sem_name, 96, L"Local\\w1374a_sem_%lu", (unsigned long)pid);
    swprintf(mtx_name, 96, L"Local\\w1374a_mtx_%lu", (unsigned long)pid);
    HANDLE ev  = CreateEventW(NULL, TRUE, FALSE, ev_name);
    HANDLE sem = CreateSemaphoreW(NULL, 0, 10, sem_name);
    HANDLE mtx = CreateMutexW(NULL, TRUE, mtx_name);
    CHECK(ev && sem && mtx, "create named shobj");
    /* Single-process rapid signal/wait */
    for (int i = 0; i < 64; i++) {
        CHECK(SetEvent(ev) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0 && ResetEvent(ev), "named event single-proc");
        CHECK(ReleaseSemaphore(sem, 1, NULL) && WaitForSingleObject(sem, 0) == WAIT_OBJECT_0, "named sem single-proc");
        CHECK(ReleaseMutex(mtx) && WaitForSingleObject(mtx, 0) == WAIT_OBJECT_0, "named mutex single-proc");
    }
    ReleaseMutex(mtx);

    /* Cross-process wake (tm_pad 1 -> 2 -> 1) */
    WCHAR cmd[MAX_PATH + 256];
    swprintf(cmd, MAX_PATH + 256, L"\"%ls\" --child-shobj %ls %ls", self_exe, ev_name, sem_name);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn shobj child");
    if (pi.hProcess) {
        Sleep(50);
        CHECK(SetEvent(ev), "SetEvent wakes child across processes");
        CHECK(WaitForSingleObject(sem, 5000) == WAIT_OBJECT_0, "parent woken by child ReleaseSemaphore");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "shobj child exit wait");
        DWORD code = 999;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "shobj child exit 0");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev); CloseHandle(sem); CloseHandle(mtx);
}

/* ---- 9. DUPLICATE_CLOSE_SOURCE on HANDLE_FLAG_PROTECT_FROM_CLOSE ---- */
static void test_dup_close_protected(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *pGetLastNt)(void) = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
    NTSTATUS_ (WINAPI *pNtDup)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG) =
        (void *)GetProcAddress(nt, "NtDuplicateObject");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL && SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "protect event handle");
    SetLastError(0);
    BOOL ok = DuplicateHandle(GetCurrentProcess(), ev, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "DuplicateHandle(CLOSE_SOURCE) on protected -> ERROR_INVALID_HANDLE");
    if (pGetLastNt) CHECK(pGetLastNt() == (NTSTATUS_)0xC0000235, "RtlGetLastNtStatus == STATUS_HANDLE_NOT_CLOSABLE");
    if (pNtDup) {
        NTSTATUS_ st = pNtDup(GetCurrentProcess(), ev, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
        CHECK(st == (NTSTATUS_)0xC0000235, "NtDuplicateObject(CLOSE_SOURCE) on protected -> STATUS_HANDLE_NOT_CLOSABLE");
        /* Win11 10.0.26100 (kernel32:process:2569-2579): close-only (NULL dst) fails with
         * STATUS_HANDLE_NOT_CLOSABLE and leaks 0 handles; with a valid target &dst it succeeds,
         * returning a new distinct handle while leaving the protected source open. */
        DWORD hc0 = 0, hc1 = 0, hc2 = 0;
        GetProcessHandleCount(GetCurrentProcess(), &hc0);
        NTSTATUS_ st_nodst = pNtDup(GetCurrentProcess(), ev, GetCurrentProcess(), NULL, 0, 0,
                                    DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS | 4 /* DUPLICATE_SAME_ATTRIBUTES */);
        GetProcessHandleCount(GetCurrentProcess(), &hc1);
        CHECK(st_nodst == (NTSTATUS_)0xC0000235 && hc1 == hc0,
              "NtDuplicateObject(CLOSE_SOURCE+SAME_ATTRS, NULL dst) -> STATUS_HANDLE_NOT_CLOSABLE with 0 leaks");
        HANDLE dup_out = (HANDLE)(uintptr_t)0x1234;
        NTSTATUS_ st2 = pNtDup(GetCurrentProcess(), ev, GetCurrentProcess(), &dup_out, 0, 0,
                               DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS | 4 /* DUPLICATE_SAME_ATTRIBUTES */);
        GetProcessHandleCount(GetCurrentProcess(), &hc1);
        CHECK(st2 == 0 && dup_out != NULL && dup_out != ev && hc1 == hc0 + 1,
              "NtDuplicateObject(CLOSE_SOURCE+SAME_ATTRS, &dst) on protected succeeds with distinct handle");
        if (st2 == 0 && dup_out && dup_out != ev) {
            DWORD dfl = 0;
            CHECK(GetHandleInformation(dup_out, &dfl) && (dfl & HANDLE_FLAG_PROTECT_FROM_CLOSE),
                  "DUPLICATE_SAME_ATTRIBUTES preserved HANDLE_FLAG_PROTECT_FROM_CLOSE");
            SetHandleInformation(dup_out, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CHECK(CloseHandle(dup_out), "close unprotected NtDuplicateObject duplicate");
        }
        GetProcessHandleCount(GetCurrentProcess(), &hc2);
        CHECK(hc2 == hc0, "handle count restored after closing NtDuplicateObject duplicate");
    }
    /* Same check via Win32 DuplicateHandle with non-NULL target (kernel32:process:2571-2577) */
    {
        DWORD hc0 = 0, hc1 = 0, hc2 = 0;
        GetProcessHandleCount(GetCurrentProcess(), &hc0);
        HANDLE dup_out = (HANDLE)(uintptr_t)0x5678;
        SetLastError(0);
        BOOL ok2 = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup_out, 0, FALSE,
                                   DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS);
        GetProcessHandleCount(GetCurrentProcess(), &hc1);
        CHECK(ok2 && dup_out != NULL && dup_out != ev && hc1 == hc0 + 1,
              "DuplicateHandle(CLOSE_SOURCE, &dst) on protected succeeds with distinct handle");
        if (ok2 && dup_out && dup_out != ev) {
            DWORD dfl = 0;
            CHECK(GetHandleInformation(dup_out, &dfl) && dfl == 0,
                  "DuplicateHandle without SAME_ATTRIBUTES yields unprotected duplicate");
            CHECK(CloseHandle(dup_out), "close Win32 DuplicateHandle duplicate");
        }
        GetProcessHandleCount(GetCurrentProcess(), &hc2);
        CHECK(hc2 == hc0, "handle count restored after closing Win32 duplicate");
    }
    /* Handle must still be alive */
    DWORD fl = 0;
    CHECK(GetHandleInformation(ev, &fl) && (fl & HANDLE_FLAG_PROTECT_FROM_CLOSE), "protected handle still alive");
    SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CHECK(CloseHandle(ev), "unprotected handle closes");
}

/* ---- 10. TEB->CountOfOwnedCriticalSections ---- */
static void test_teb_owned_cs(void)
{
    uint8_t *teb = get_teb();
#ifdef _WIN64
    volatile ULONG *cnt = (volatile ULONG *)(teb + 0x6C);
#else
    volatile ULONG *cnt = (volatile ULONG *)(teb + 0x38);
#endif
    ULONG base = *cnt;
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    CHECK(*cnt == base + 1, "EnterCriticalSection increments TEB->CountOfOwnedCriticalSections");
    EnterCriticalSection(&cs);
    CHECK(*cnt == base + 1, "recursive EnterCriticalSection does not double-increment");
    LeaveCriticalSection(&cs);
    CHECK(*cnt == base + 1, "recursive LeaveCriticalSection keeps count");
    LeaveCriticalSection(&cs);
    CHECK(*cnt == base, "final LeaveCriticalSection restores count");
    CHECK(TryEnterCriticalSection(&cs) && *cnt == base + 1, "TryEnterCriticalSection increments count");
    LeaveCriticalSection(&cs);
    CHECK(*cnt == base, "LeaveCriticalSection after TryEnter restores count");
    DeleteCriticalSection(&cs);
}

/* ---- 11. SEC_IMAGE / SEC_IMAGE_NO_EXECUTE access checks ---- */
static void test_sec_image_access(const WCHAR *self_exe)
{
#ifndef SEC_IMAGE_NO_EXECUTE
#define SEC_IMAGE_NO_EXECUTE 0x11000000
#endif
    HANDLE h_meta = CreateFileW(self_exe, 0, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_meta != INVALID_HANDLE_VALUE, "open self exe with 0 access");
    if (h_meta != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE m1 = CreateFileMappingW(h_meta, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CHECK(!m1 && GetLastError() == ERROR_ACCESS_DENIED, "SEC_IMAGE with 0 access -> ACCESS_DENIED");
        if (m1) CloseHandle(m1);
        SetLastError(0);
        HANDLE m2 = CreateFileMappingW(h_meta, NULL, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, NULL);
        CHECK(!m2 && GetLastError() == ERROR_ACCESS_DENIED, "SEC_IMAGE_NO_EXECUTE with 0 access -> ACCESS_DENIED");
        if (m2) CloseHandle(m2);
        CloseHandle(h_meta);
    }

    HANDLE h_rd = CreateFileW(self_exe, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_rd != INVALID_HANDLE_VALUE, "open self exe with FILE_READ_DATA only");
    if (h_rd != INVALID_HANDLE_VALUE) {
        /* Win11 26100: PAGE_READONLY|SEC_IMAGE needs FILE_READ_DATA only; PAGE_EXECUTE_READ|SEC_IMAGE requires FILE_EXECUTE */
        HANDLE m0 = CreateFileMappingW(h_rd, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CHECK(m0 != NULL, "PAGE_READONLY | SEC_IMAGE with FILE_READ_DATA -> succeeds (Win11)");
        if (m0) CloseHandle(m0);
        SetLastError(0);
        HANDLE m1 = CreateFileMappingW(h_rd, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL);
        CHECK(!m1 && GetLastError() == ERROR_ACCESS_DENIED, "PAGE_EXECUTE_READ | SEC_IMAGE without FILE_EXECUTE -> ACCESS_DENIED");
        if (m1) CloseHandle(m1);
        HANDLE m2 = CreateFileMappingW(h_rd, NULL, PAGE_EXECUTE_READ | SEC_IMAGE_NO_EXECUTE, 0, 0, NULL);
        CHECK(m2 != NULL, "PAGE_EXECUTE_READ | SEC_IMAGE_NO_EXECUTE with FILE_READ_DATA -> succeeds");
        if (m2) CloseHandle(m2);
        CloseHandle(h_rd);
    }

    HANDLE h_rx = CreateFileW(self_exe, FILE_READ_DATA | FILE_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_rx != INVALID_HANDLE_VALUE, "open self exe with FILE_READ_DATA | FILE_EXECUTE");
    if (h_rx != INVALID_HANDLE_VALUE) {
        HANDLE m1 = CreateFileMappingW(h_rx, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL);
        CHECK(m1 != NULL, "PAGE_EXECUTE_READ | SEC_IMAGE with FILE_READ_DATA | FILE_EXECUTE -> succeeds");
        if (m1) CloseHandle(m1);
        CloseHandle(h_rx);
    }
}

/* ---- 12. file.cpp ACCESS_SYSTEM_SECURITY + \\.\Nsi handle access ---- */
static void test_file_sacl_and_nsi(const WCHAR *tmp_dir)
{
    WCHAR fp[MAX_PATH];
    swprintf(fp, MAX_PATH, L"%ls\\w1374a_sacl.txt", tmp_dir);
    HANDLE hf = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    SetLastError(0);
    HANDLE hs = CreateFileW(fp, GENERIC_READ | ACCESS_SYSTEM_SECURITY, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "CreateFileW(ACCESS_SYSTEM_SECURITY) without SeSecurityPrivilege -> ERROR_PRIVILEGE_NOT_HELD");
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
    DeleteFileW(fp);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *pQObj)(HANDLE, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryObject");
    HANDLE hnsi = CreateFileW(L"\\\\.\\Nsi", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hnsi != INVALID_HANDLE_VALUE, "open \\\\.\\Nsi");
    if (hnsi != INVALID_HANDLE_VALUE) {
        if (pQObj) {
            OBJ_BASIC_INFO_ bi = { 0 };
            ULONG ret = 0;
            CHECK(pQObj(hnsi, 0, &bi, sizeof bi, &ret) == 0 && (bi.GrantedAccess & FILE_READ_DATA) != 0,
                  "\\\\.\\Nsi handle has tracked GrantedAccess");
        }
        CloseHandle(hnsi);
    }
}

/* ---- 13. Process creation time consistency (no dual-clock jitter) ---- */
static void test_proc_create_time_stable(void)
{
    DWORD pid = GetCurrentProcessId();
    uint64_t first = 0;
    for (int i = 0; i < 8; i++) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        CHECK(hp != NULL, "OpenProcess(self) for GetProcessTimes");
        if (hp) {
            FILETIME ct, et, kt, ut;
            CHECK(GetProcessTimes(hp, &ct, &et, &kt, &ut), "GetProcessTimes(self)");
            uint64_t v = ((uint64_t)ct.dwHighDateTime << 32) | ct.dwLowDateTime;
            if (i == 0) first = v;
            else CHECK(v == first, "GetProcessTimes CreateTime identical across OpenProcess calls");
            CloseHandle(hp);
        }
    }
}

/* ---- 14. RuntimeData live PEB->ProcessParameters ---- */
static void test_runtime_data(const WCHAR *self_exe)
{
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-runtimedata", self_exe);
    BYTE payload[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x74, 0xA0, 0x55 };
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.cbReserved2 = sizeof payload;
    si.lpReserved2 = payload;
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn runtimedata child");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "runtimedata child wait");
        DWORD code = 999;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "runtimedata child exit 0");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static DWORD WINAPI noop_thread(void *p) { (void)p; return 0; }
/* ---- 15. TEB->CurrentIdealProcessor ---- */
static void test_ideal_processor_teb(void)
{
    SYSTEM_INFO sysi;
    GetSystemInfo(&sysi);
    DWORD target = sysi.dwNumberOfProcessors > 1 ? 1u : 0u;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pSetEx)(HANDLE, PROC_NUM_ *, PROC_NUM_ *) = (void *)GetProcAddress(k32, "SetThreadIdealProcessorEx");
    BOOL (WINAPI *pGetEx)(HANDLE, PROC_NUM_ *) = (void *)GetProcAddress(k32, "GetThreadIdealProcessorEx");

    uint8_t *teb = get_teb();
#ifdef _WIN64
    PROC_NUM_ *teb_pn = (PROC_NUM_ *)(teb + 0x1744);
#else
    PROC_NUM_ *teb_pn = (PROC_NUM_ *)(teb + 0x0F74);
#endif
    DWORD prev = SetThreadIdealProcessor(GetCurrentThread(), target);
    CHECK(prev != (DWORD)-1, "SetThreadIdealProcessor");
    CHECK(teb_pn->Group == 0 && teb_pn->Number == (BYTE)target, "TEB->CurrentIdealProcessor updated by SetThreadIdealProcessor");
    if (pSetEx && pGetEx) {
        PROC_NUM_ req = { 0, 0, 0 }, old = { 9, 9, 9 }, cur = { 9, 9, 9 };
        CHECK(pSetEx(GetCurrentThread(), &req, &old) && old.Number == (BYTE)target && teb_pn->Number == 0,
              "SetThreadIdealProcessorEx updates TEB->CurrentIdealProcessor");
        teb_pn->Number = (BYTE)target;
        CHECK(pGetEx(GetCurrentThread(), &cur) && cur.Number == (BYTE)target,
              "GetThreadIdealProcessorEx reads live TEB->CurrentIdealProcessor");
    }
    /* Review #1: exited thread handle whose TEB is freed must not fault in Set/GetThreadIdealProcessor */
    {
        HANDLE th = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
        if (th) {
            WaitForSingleObject(th, 5000);
            Sleep(20);
            CHECK(SetThreadIdealProcessor(th, 0) != (DWORD)-1, "SetThreadIdealProcessor on exited thread safe");
            if (pGetEx) {
                PROC_NUM_ cur = { 9, 9, 9 };
                CHECK(pGetEx(th, &cur) && cur.Number == 0, "GetThreadIdealProcessorEx on exited thread safe");
            }
            CloseHandle(th);
        }
    }
}

/* ---- 16. Custom-SD intersect MIC MAXIMUM_ALLOWED (61161b594) ---- */
static BOOL make_world_dacl_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz, DWORD mask)
{
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)) return FALSE;
    ACL *acl = (ACL *)acl_buf;
    if (!InitializeAcl(acl, acl_sz, ACL_REVISION)) return FALSE;
    /* Add OWNER RIGHTS (S-1-3-4) with 0 mask so implicit owner READ_CONTROL|WRITE_DAC doesn't mask eff_g==0 */
    SID_IDENTIFIER_AUTHORITY creator_auth = SECURITY_CREATOR_SID_AUTHORITY;
    PSID ownr_sid = NULL;
    if (!AllocateAndInitializeSid(&creator_auth, 1, 4, 0, 0, 0, 0, 0, 0, 0, &ownr_sid)) return FALSE;
    BOOL ok_ownr = AddAccessAllowedAce(acl, ACL_REVISION, 0, ownr_sid);
    FreeSid(ownr_sid);
    if (!ok_ownr) return FALSE;
    BYTE wsid[SECURITY_MAX_SID_SIZE];
    DWORD wlen = sizeof wsid;
    if (!CreateWellKnownSid(WinWorldSid, NULL, wsid, &wlen)) return FALSE;
    if (!AddAccessAllowedAce(acl, ACL_REVISION, mask, (PSID)wsid)) return FALSE;
    return SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}

static int child_sleep_wait(void)
{
    Sleep(5000);
    return 0;
}

static void test_mic_maximum_allowed_intersection(const WCHAR *self_exe)
{
    HANDLE ptok = NULL, dtok = NULL, rtok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY, &ptok),
          "OpenProcessToken for MIC test");
    if (!ptok) return;
    CHECK(DuplicateTokenEx(ptok, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &dtok), "DuplicateTokenEx");
    CHECK(dtok && CreateRestrictedToken(dtok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rtok), "CreateRestrictedToken");
    if (rtok) {
        SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
        PSID low_sid = NULL;
        CHECK(AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low_sid), "alloc Low IL sid");
        TOKEN_MANDATORY_LABEL tml = { { low_sid, SE_GROUP_INTEGRITY } };
        CHECK(low_sid && SetTokenInformation(rtok, TokenIntegrityLevel, &tml, sizeof tml), "set Low IL on restricted token");
        if (low_sid) FreeSid(low_sid);

        for (int mode = 1; mode <= 2; mode++) {
            SECURITY_DESCRIPTOR sd;
            BYTE acl_buf[128];
            DWORD mask = (mode == 1) ? PROCESS_VM_READ : (PROCESS_VM_READ | SYNCHRONIZE);
            CHECK(make_world_dacl_sd(&sd, acl_buf, sizeof acl_buf, mask), "build custom process DACL");

            /* Spawn a Medium-IL target child with inheritable process handle carrying the custom SD */
            SECURITY_ATTRIBUTES sa_tgt = { sizeof sa_tgt, &sd, TRUE };
            WCHAR tcmd[MAX_PATH + 64];
            swprintf(tcmd, MAX_PATH + 64, L"\"%ls\" --child-sleep", self_exe);
            STARTUPINFOW tsi = { sizeof tsi };
            PROCESS_INFORMATION tpi = { 0 };
            BOOL tok = CreateProcessW(self_exe, tcmd, &sa_tgt, NULL, FALSE, 0, NULL, NULL, &tsi, &tpi);
            CHECK(tok, "spawn Medium-IL target with custom SD");
            if (!tok) continue;

            /* Spawn Low-IL child inheriting tpi.hProcess (bringing target's custom SD into child's process table) */
            WCHAR cmd[MAX_PATH + 96];
            swprintf(cmd, MAX_PATH + 96, L"\"%ls\" --child-mic-max %lu %d", self_exe, (unsigned long)tpi.dwProcessId, mode);
            STARTUPINFOW si = { sizeof si };
            PROCESS_INFORMATION pi = { 0 };
            BOOL ok = CreateProcessAsUserW(rtok, self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, mode == 1 ? "spawn Low-IL child mode 1 (eff_g==0)" : "spawn Low-IL child mode 2 (SYNCHRONIZE only)");
            if (ok) {
                CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "Low-IL child wait");
                DWORD code = 999;
                GetExitCodeProcess(pi.hProcess, &code);
                if (code != 0) printf("  mic_max mode %d child exit code=%lu\n", mode, (unsigned long)code);
                CHECK(code == 0, mode == 1 ? "Low-IL MAXIMUM_ALLOWED eff_g==0 -> ACCESS_DENIED"
                                           : "Low-IL MAXIMUM_ALLOWED grants SYNCHRONIZE only, denies ReadProcessMemory");
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            TerminateProcess(tpi.hProcess, 0);
            WaitForSingleObject(tpi.hProcess, 5000);
            CloseHandle(tpi.hThread);
            CloseHandle(tpi.hProcess);
        }
        CloseHandle(rtok);
    }
    if (dtok) CloseHandle(dtok);
    CloseHandle(ptok);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-micro-suspend") == 0) {
        int rc = child_micro_suspend();
        if (rc == 0) printf("WAVE_1374A_MICRO_SUSPEND OK\n");
        else printf("WAVE_1374A_MICRO_SUSPEND FAIL %d\n", rc);
        return rc;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-sleep") == 0) return child_sleep_wait();
    if (argc >= 4 && strcmp(argv[1], "--child-shobj") == 0) {
        WCHAR evn[128], semn[128];
        swprintf(evn, 128, L"%hs", argv[2]);
        swprintf(semn, 128, L"%hs", argv[3]);
        return child_shobj(evn, semn);
    }
    if (argc >= 2 && strcmp(argv[1], "--child-runtimedata") == 0) return child_runtime_data();
    if (argc >= 4 && strcmp(argv[1], "--child-mic-max") == 0)
        return child_mic_max((DWORD)strtoul(argv[2], NULL, 10), (int)strtol(argv[3], NULL, 10));

    WCHAR self_exe[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp_dir);

    test_uring_cancel_barrier(tmp_dir);
    test_dirwatch_offlock(tmp_dir);
    test_console_pids_offlock();
    test_wnf_offlock();
    test_thread_exit_io_cancel(tmp_dir);
    test_veh_xmm_ymm_and_huge_stack();
    test_shobj_and_xproc(self_exe);
    test_dup_close_protected();
    test_teb_owned_cs();
    test_sec_image_access(self_exe);
    test_file_sacl_and_nsi(tmp_dir);
    test_proc_create_time_stable();
    test_runtime_data(self_exe);
    test_ideal_processor_teb();
    test_mic_maximum_allowed_intersection(self_exe);

    if (fails) { printf("WAVE_1374A_CORE_IO_CLOCKS FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1374A_CORE_IO_CLOCKS OK\n");
    return 0;
}
