/*
 * End-to-end regression & contract test for Push-188 Non-Graphical Handoffs Wave
 * (Domain 1 + Domain 5 FS/Kernel/Process: NH-01..06, NH-44, NH-53..55).
 * Runs dual-arch (x86-64 + i386) and exercises 32<->64 cross-arch handoffs whenever
 * the peer-arch binary is present beside build/tests/ and build32/tests/.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d] %s: " fmt "\n", __FILE__, __LINE__, #cond, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;
typedef struct {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (NTAPI *NtReadFile_t)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *NtCreateFile_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *NtMapViewOfSection_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, DWORD, ULONG, ULONG);
typedef NTSTATUS (NTAPI *NtUnmapViewOfSection_t)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *NtSetInformationFile_t)(HANDLE, IO_STATUS_BLOCK_ *, PVOID, ULONG, ULONG);
typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} FILE_LINK_INFORMATION_;

typedef DWORD (WINAPI *PssCaptureSnapshot_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *PssDuplicateSnapshot_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
typedef DWORD (WINAPI *PssFreeSnapshot_t)(HANDLE, HANDLE);
typedef DWORD (WINAPI *PssQuerySnapshot_t)(HANDLE, DWORD, void *, DWORD);
typedef DWORD (WINAPI *PssWalkMarkerCreate_t)(const void *, HANDLE *);
typedef DWORD (WINAPI *PssWalkMarkerFree_t)(HANDLE);
typedef DWORD (WINAPI *PssWalkSnapshot_t)(HANDLE, DWORD, HANDLE, void *, DWORD);

typedef HANDLE (WINAPI *OpenFileById_t)(HANDLE, const void *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD);
typedef HANDLE (WINAPI *ReOpenFile_t)(HANDLE, DWORD, DWORD, DWORD);
typedef BOOLEAN (WINAPI *CreateSymbolicLinkW_t)(LPCWSTR, LPCWSTR, DWORD);
typedef BOOL (WINAPI *Wow64DisableWow64FsRedirection_t)(PVOID *);
typedef BOOL (WINAPI *Wow64RevertWow64FsRedirection_t)(PVOID);

typedef struct {
    DWORD ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    DWORD ProcessId, ParentProcessId, Flags;
    FILETIME CreateTime, ExitTime, KernelTime, UserTime;
    DWORD PriorityClass;
    ULONG_PTR PeakVirtualSize, VirtualSize;
    DWORD PageFaultCount;
    ULONG_PTR PeakWorkingSetSize, WorkingSetSize;
    ULONG_PTR QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    ULONG_PTR QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
    ULONG_PTR PagefileUsage, PeakPagefileUsage, PrivateUsage;
    DWORD ExecuteFlags;
    WCHAR ImageFileName[260];
} PSS_PROCESS_INFORMATION_;

typedef struct { HANDLE VaCloneHandle; } PSS_VA_CLONE_INFORMATION_;
typedef struct { DWORD ThreadsCaptured, ContextLength; } PSS_THREAD_INFORMATION_;
typedef struct { DWORD HandlesCaptured; } PSS_HANDLE_INFORMATION_;
typedef struct { DWORD RegionCount; } PSS_VA_SPACE_INFORMATION_;

typedef struct {
    DWORD ExitStatus;
    void *TebBaseAddress;
    DWORD ProcessId, ThreadId;
    ULONG_PTR AffinityMask;
    int Priority, BasePriority;
    void *LastSyscallFirstArgument;
    WORD LastSyscallNumber;
    FILETIME CreateTime, ExitTime, KernelTime, UserTime;
    void *Win32StartAddress;
    FILETIME CaptureTime;
    DWORD Flags;
    WORD SuspendCount, SizeOfContextRecord;
    CONTEXT *ContextRecord;
} PSS_THREAD_ENTRY_;

static char g_self_exe[MAX_PATH];
static char g_peer_exe[MAX_PATH];
static int g_have_peer = 0;

static void init_exe_paths(void)
{
    GetModuleFileNameA(NULL, g_self_exe, MAX_PATH);
    const char *mine = sizeof(void *) == 8 ? "\\build\\tests\\" : "\\build32\\tests\\";
    const char *theirs = sizeof(void *) == 8 ? "\\build32\\tests\\" : "\\build\\tests\\";
    char *hit = strstr(g_self_exe, mine);
    if (!hit) {
        mine = sizeof(void *) == 8 ? "/build/tests/" : "/build32/tests/";
        theirs = sizeof(void *) == 8 ? "/build32/tests/" : "/build/tests/";
        hit = strstr(g_self_exe, mine);
    }
    if (hit) {
        size_t pre = (size_t)(hit - g_self_exe);
        snprintf(g_peer_exe, sizeof g_peer_exe, "%.*s%s%s", (int)pre, g_self_exe, theirs, hit + strlen(mine));
        if (GetFileAttributesA(g_peer_exe) != INVALID_FILE_ATTRIBUTES)
            g_have_peer = 1;
    }
}

static int tcp_pair(SOCKET *a, SOCKET *b, DWORD flags_a)
{
    SOCKET ls = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 4) != 0) { closesocket(ls); return 0; }
    int sl = sizeof sa;
    if (getsockname(ls, (struct sockaddr *)&sa, &sl) != 0) { closesocket(ls); return 0; }
    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags_a);
    if (c == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(c); closesocket(ls); return 0; }
    SOCKET s = accept(ls, NULL, NULL);
    closesocket(ls);
    if (s == INVALID_SOCKET) { closesocket(c); return 0; }
    *a = c; *b = s;
    return 1;
}

static int spawn_child(const char *exe, const char *args, BOOL inherit, DWORD flags, STARTUPINFOA *si, PROCESS_INFORMATION *pi)
{
    char cmd[2048];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    memset(pi, 0, sizeof *pi);
    return CreateProcessA(NULL, cmd, NULL, NULL, inherit, flags, NULL, NULL, si, pi) != 0;
}

/* ================================================================== NH-01 */
static volatile int g_ex_done = 0;
static volatile DWORD g_ex_err = 999, g_ex_bytes = 0;
static void CALLBACK nh01_read_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_ex_err = err;
    g_ex_bytes = bytes;
    g_ex_done = 1;
}

static int child_nh01_no_ws2(int argc, char **argv)
{
    /* CRITICAL: Do NOT call WSAStartup or any ws2_32 API before testing ReadFile/WriteFile/NtReadFile/ReadFileEx! */
    if (argc < 5) return 10;
    HANDLE h_sync = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h_ov = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE h_dup = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
    HANDLE h_ev = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 16);

    /* 1. Sync socket via STARTF_USESTDHANDLES: ReadFile data -> WriteFile reply -> ReadFile FIN == TRUE + 0 */
    char buf[64];
    DWORD got = 0;
    if (!ReadFile(h_sync, buf, 10, &got, NULL) || got != 10 || memcmp(buf, "hello-sync", 10) != 0) {
        fprintf(stderr, "child_nh01: step11 h_sync=%p got=%lu err=%lu\n", h_sync, got, GetLastError());
        return 11;
    }
    DWORD wr = 0;
    if (!WriteFile(h_sync, "reply-sync", 10, &wr, NULL) || wr != 10)
        return 12;
    /* Wait for parent to shutdown(SD_SEND) on sync pair, then ReadFile must return TRUE with 0 bytes (NOT ERROR_BROKEN_PIPE!) */
    got = 99;
    SetLastError(0);
    BOOL ok = ReadFile(h_sync, buf, sizeof buf, &got, NULL);
    if (!ok || got != 0) {
        fprintf(stderr, "child_nh01: sync FIN failed ok=%d got=%lu err=%lu\n", ok, got, GetLastError());
        return 13;
    }
    /* NtReadFile on sync socket at FIN must return STATUS_SUCCESS (0) with Information=0 */
    NtReadFile_t pNtReadFile = (NtReadFile_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtReadFile");
    if (!pNtReadFile) return 14;
    IO_STATUS_BLOCK_ iosb = { { (NTSTATUS)0xDEADBEEF }, 999 };
    NTSTATUS st = pNtReadFile(h_sync, NULL, NULL, NULL, &iosb, buf, sizeof buf, NULL, NULL);
    if (st != 0 || iosb.Information != 0) {
        fprintf(stderr, "child_nh01: NtReadFile FIN st=0x%lx info=%lu\n", (unsigned long)st, (unsigned long)iosb.Information);
        return 15;
    }

    /* 2. Inherited overlapped socket: sync ReadFile (NULL ov) must fail ERROR_INVALID_PARAMETER */
    SetLastError(0);
    if (ReadFile(h_ov, buf, 8, &got, NULL) || GetLastError() != ERROR_INVALID_PARAMETER) {
        fprintf(stderr, "child_nh01: ov sync read did not reject err=%lu\n", GetLastError());
        return 16;
    }
    /* Overlapped ReadFile on h_ov */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    got = 0;
    ok = ReadFile(h_ov, buf, 8, &got, &ov);
    if (!ok) {
        if (GetLastError() != ERROR_IO_PENDING) return 17;
        if (!GetOverlappedResult(h_ov, &ov, &got, TRUE)) return 18;
    }
    if (got != 8 || memcmp(buf, "hello-ov", 8) != 0) return 19;
    CloseHandle(ov.hEvent);

    /* ReadFileEx on h_ov */
    memset(&ov, 0, sizeof ov);
    g_ex_done = 0; g_ex_err = 999; g_ex_bytes = 0;
    if (!ReadFileEx(h_ov, buf, 7, &ov, nh01_read_cb)) return 20;
    for (int i = 0; i < 200 && !g_ex_done; i++) SleepEx(10, TRUE);
    if (!g_ex_done || g_ex_err != 0 || g_ex_bytes != 7 || memcmp(buf, "ex-data", 7) != 0) {
        fprintf(stderr, "child_nh01: ReadFileEx done=%d err=%lu bytes=%lu\n", g_ex_done, g_ex_err, g_ex_bytes);
        return 21;
    }

    /* 3. Duplicated socket with SD_RECEIVE shutdown: ReadFile must fail with rd_shut error (not 0-byte success) */
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    ok = ReadFile(h_dup, buf, 8, &got, &ov);
    if (ok) {
        fprintf(stderr, "child_nh01: rd_shut socket read unexpectedly succeeded got=%lu\n", got);
        return 22;
    }
    DWORD rerr = GetLastError();
    if (rerr == ERROR_IO_PENDING) {
        if (GetOverlappedResult(h_dup, &ov, &got, TRUE)) return 23;
        rerr = GetLastError();
    }
    if (rerr == 0 || rerr == ERROR_BROKEN_PIPE) {
        fprintf(stderr, "child_nh01: rd_shut unexpected err=%lu\n", rerr);
        return 24;
    }
    CloseHandle(ov.hEvent);

    /* Now wait for parent to test WSADuplicateSocketW fault path + WSASocketW WSA_FLAG_OVERLAPPED */
    SetEvent(h_ev);
    /* Read two WSAPROTOCOL_INFOW structs from a pipe passed as argv[5] */
    HANDLE h_pipe = (HANDLE)(uintptr_t)strtoull(argv[5], NULL, 16);
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 25;
    WSAPROTOCOL_INFOW info1, info2;
    DWORD n = 0;
    if (!ReadFile(h_pipe, &info1, sizeof info1, &n, NULL) || n != sizeof info1) return 26;
    if (!ReadFile(h_pipe, &info2, sizeof info2, &n, NULL) || n != sizeof info2) return 27;

    /* info1 is from an OVERLAPPED socket, opened with flags=0 -> must be synchronous! */
    SOCKET ds1 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info1, 0, 0);
    if (ds1 == INVALID_SOCKET) return 28;
    got = 0;
    if (!ReadFile((HANDLE)ds1, buf, 5, &got, NULL) || got != 5 || memcmp(buf, "dup-s", 5) != 0) {
        fprintf(stderr, "child_nh01: WSASocket(flags=0) sync ReadFile failed err=%lu got=%lu\n", GetLastError(), got);
        return 29;
    }
    closesocket(ds1);

    /* info2 is from a SYNC socket, opened with WSA_FLAG_OVERLAPPED -> must be overlapped! */
    SOCKET ds2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info2, 0, WSA_FLAG_OVERLAPPED);
    if (ds2 == INVALID_SOCKET) return 30;
    SetLastError(0);
    if (ReadFile((HANDLE)ds2, buf, 5, &got, NULL) || GetLastError() != ERROR_INVALID_PARAMETER) {
        fprintf(stderr, "child_nh01: WSASocket(OVERLAPPED) did not reject sync ReadFile err=%lu\n", GetLastError());
        return 31;
    }
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ok = ReadFile((HANDLE)ds2, buf, 5, &got, &ov);
    if (!ok) {
        if (GetLastError() != ERROR_IO_PENDING) return 32;
        if (!GetOverlappedResult((HANDLE)ds2, &ov, &got, TRUE)) return 33;
    }
    if (got != 5 || memcmp(buf, "dup-o", 5) != 0) return 34;
    CloseHandle(ov.hEvent);
    closesocket(ds2);
    WSACleanup();
    return 0;
}

static int child_nh01_main(int argc, char **argv)
{
    if (argc < 5) return 10;
    HANDLE h_sync = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h_ov = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE h_ev = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
    HANDLE h_pipe = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 16);
    uint64_t dup_val = 0;
    DWORD n = 0;
    if (!ReadFile(h_pipe, &dup_val, sizeof dup_val, &n, NULL) || n != sizeof dup_val) return 10;
    char dup_hex[32];
    snprintf(dup_hex, sizeof dup_hex, "%llx", (unsigned long long)dup_val);
    char *av[6] = { argv[0], argv[1], argv[2], dup_hex, argv[3], argv[4] };
    return child_nh01_no_ws2(6, av);
}

static void run_nh01(const char *exe, const char *tag)
{
    SOCKET s_sync_a, s_sync_b, s_ov_a, s_ov_b, s_dup_a, s_dup_b;
    SOCKET s_wsa1_a, s_wsa1_b, s_wsa2_a, s_wsa2_b;
    CHECK(tcp_pair(&s_sync_a, &s_sync_b, 0), "%s tcp_pair sync", tag);
    CHECK(tcp_pair(&s_ov_a, &s_ov_b, WSA_FLAG_OVERLAPPED), "%s tcp_pair ov", tag);
    CHECK(tcp_pair(&s_dup_a, &s_dup_b, WSA_FLAG_OVERLAPPED), "%s tcp_pair dup", tag);
    CHECK(tcp_pair(&s_wsa1_a, &s_wsa1_b, WSA_FLAG_OVERLAPPED), "%s tcp_pair wsa1", tag);
    CHECK(tcp_pair(&s_wsa2_a, &s_wsa2_b, 0), "%s tcp_pair wsa2", tag);

    SetHandleInformation((HANDLE)s_sync_a, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetHandleInformation((HANDLE)s_ov_a, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    u_long nb = 1;
    ioctlsocket(s_dup_a, FIONBIO, &nb);
    shutdown(s_dup_a, SD_RECEIVE);

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h_ev = CreateEventA(&sa, TRUE, FALSE, NULL);
    HANDLE p_rd, p_wr;
    CHECK(CreatePipe(&p_rd, &p_wr, &sa, 0), "%s CreatePipe", tag);
    SetHandleInformation(p_wr, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = (HANDLE)s_sync_a;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    char args[256];
    snprintf(args, sizeof args, "nh01 %llx %llx %llx",
             (unsigned long long)(uintptr_t)s_ov_a,
             (unsigned long long)(uintptr_t)h_ev,
             (unsigned long long)(uintptr_t)p_rd);
    PROCESS_INFORMATION pi;
    CHECK(spawn_child(exe, args, TRUE, 0, &si, &pi), "%s spawn", tag);
    CloseHandle(p_rd);
    closesocket(s_sync_a);
    closesocket(s_ov_a);

    /* Cross-process DuplicateHandle of s_dup_a into child */
    HANDLE h_dup_remote = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)s_dup_a, pi.hProcess, &h_dup_remote, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "%s DuplicateHandle(s_dup_a)", tag);
    uint64_t dup_val = (uint64_t)(uintptr_t)h_dup_remote;
    DWORD wr = 0;
    CHECK(WriteFile(p_wr, &dup_val, sizeof dup_val, &wr, NULL) && wr == sizeof dup_val, "%s write dup_val", tag);

    /* Feed sync socket + FIN, then ov socket */
    CHECK(send(s_sync_b, "hello-sync", 10, 0) == 10, "%s send sync", tag);
    char rbuf[32];
    CHECK(recv(s_sync_b, rbuf, 10, 0) == 10 && memcmp(rbuf, "reply-sync", 10) == 0, "%s recv sync reply", tag);
    shutdown(s_sync_b, SD_SEND);

    CHECK(send(s_ov_b, "hello-ov", 8, 0) == 8, "%s send ov", tag);
    CHECK(send(s_ov_b, "ex-data", 7, 0) == 7, "%s send ex", tag);

    CHECK(WaitForSingleObject(h_ev, 5000) == WAIT_OBJECT_0, "%s wait child phase 1", tag);

    /* Test WSADuplicateSocketW fault leak on cross-process target (PAGE_READONLY info) */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "%s VirtualAlloc RO", tag);
    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(pi.hProcess, &hc_before);
    for (int i = 0; i < 4; i++) {
        int rc = WSADuplicateSocketW(s_wsa1_a, pi.dwProcessId, (LPWSAPROTOCOL_INFOW)ro);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "%s WSADup RO rc=%d wsa=%d", tag, rc, WSAGetLastError());
    }
    GetProcessHandleCount(pi.hProcess, &hc_after);
    CHECK(hc_after == hc_before, "%s WSADuplicateSocketW fault leaked remote handles: before=%lu after=%lu", tag, hc_before, hc_after);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Test WSADuplicateSocketW + WSASocketW WSA_FLAG_OVERLAPPED flip */
    WSAPROTOCOL_INFOW info1, info2;
    CHECK(WSADuplicateSocketW(s_wsa1_a, pi.dwProcessId, &info1) == 0, "%s WSADup 1", tag);
    CHECK(WSADuplicateSocketW(s_wsa2_a, pi.dwProcessId, &info2) == 0, "%s WSADup 2", tag);
    CHECK(send(s_wsa1_b, "dup-s", 5, 0) == 5, "%s send dup-s", tag);
    CHECK(send(s_wsa2_b, "dup-o", 5, 0) == 5, "%s send dup-o", tag);
    CHECK(WriteFile(p_wr, &info1, sizeof info1, &wr, NULL) && wr == sizeof info1, "%s write info1", tag);
    CHECK(WriteFile(p_wr, &info2, sizeof info2, &wr, NULL) && wr == sizeof info2, "%s write info2", tag);
    CloseHandle(p_wr);

    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait child exit", tag);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", tag, ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CloseHandle(h_ev);
    closesocket(s_sync_b); closesocket(s_ov_b);
    closesocket(s_dup_a); closesocket(s_dup_b);
    closesocket(s_wsa1_a); closesocket(s_wsa1_b);
    closesocket(s_wsa2_a); closesocket(s_wsa2_b);

    /* Review #6578 #1: same-process WSADuplicateSocketW -> WSASocketW toggling WSA_FLAG_OVERLAPPED both ways */
    SOCKET sp_ov_a, sp_ov_b, sp_sy_a, sp_sy_b;
    CHECK(tcp_pair(&sp_ov_a, &sp_ov_b, WSA_FLAG_OVERLAPPED), "%s same-proc ov pair", tag);
    CHECK(tcp_pair(&sp_sy_a, &sp_sy_b, 0), "%s same-proc sync pair", tag);
    WSAPROTOCOL_INFOW spi1, spi2;
    CHECK(WSADuplicateSocketW(sp_ov_a, GetCurrentProcessId(), &spi1) == 0, "%s same-proc WSADup ov", tag);
    CHECK(WSADuplicateSocketW(sp_sy_a, GetCurrentProcessId(), &spi2) == 0, "%s same-proc WSADup sync", tag);
    /* ov -> sync: new handle supports sync ReadFile(NULL), original stays overlapped */
    SOCKET sp_ov_as_sync = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &spi1, 0, 0);
    CHECK(sp_ov_as_sync != INVALID_SOCKET, "%s same-proc WSASocket ov->sync", tag);
    /* sync -> ov: new handle rejects sync ReadFile(NULL) and supports overlapped ReadFile, original stays sync */
    SOCKET sp_sy_as_ov = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &spi2, 0, WSA_FLAG_OVERLAPPED);
    CHECK(sp_sy_as_ov != INVALID_SOCKET, "%s same-proc WSASocket sync->ov", tag);
    CHECK(send(sp_ov_b, "1234", 4, 0) == 4, "%s same-proc send ov_b", tag);
    char spb[16] = {}; DWORD spg = 0;
    CHECK(ReadFile((HANDLE)sp_ov_as_sync, spb, 4, &spg, NULL) && spg == 4 && memcmp(spb, "1234", 4) == 0,
          "%s same-proc ov->sync ReadFile err=%lu", tag, GetLastError());
    CHECK(send(sp_ov_a, "5678", 4, 0) == 4 && recv(sp_ov_b, spb, 4, 0) == 4 && memcmp(spb, "5678", 4) == 0,
          "%s same-proc orig ov still live", tag);
    SetLastError(0);
    CHECK(!ReadFile((HANDLE)sp_sy_as_ov, spb, 4, &spg, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "%s same-proc sync->ov rejects NULL ov err=%lu", tag, GetLastError());
    CHECK(send(sp_sy_b, "abcd", 4, 0) == 4, "%s same-proc send sy_b", tag);
    OVERLAPPED sov = {}; sov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL sok = ReadFile((HANDLE)sp_sy_as_ov, spb, 4, &spg, &sov);
    if (!sok && GetLastError() == ERROR_IO_PENDING) sok = GetOverlappedResult((HANDLE)sp_sy_as_ov, &sov, &spg, TRUE);
    CHECK(sok && spg == 4 && memcmp(spb, "abcd", 4) == 0, "%s same-proc sync->ov ReadFile err=%lu", tag, GetLastError());
    CloseHandle(sov.hEvent);
    CHECK(send(sp_sy_b, "efgh", 4, 0) == 4 && ReadFile((HANDLE)sp_sy_a, spb, 4, &spg, NULL) && spg == 4 && memcmp(spb, "efgh", 4) == 0,
          "%s same-proc orig sync still live", tag);
    closesocket(sp_ov_as_sync); closesocket(sp_sy_as_ov);
    closesocket(sp_ov_a); closesocket(sp_ov_b);
    closesocket(sp_sy_a); closesocket(sp_sy_b);
}

/* ================================================================== NH-44 */
static int child_nh44_reopen(int argc, char **argv)
{
    if (argc < 3) return 10;
    HANDLE h = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    ReOpenFile_t pReOpenFile = (ReOpenFile_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReOpenFile");
    if (!pReOpenFile) return 11;
    HANDLE hr = pReOpenFile(h, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
    if (hr == INVALID_HANDLE_VALUE) return 12;
    char buf[16]; DWORD got = 0;
    BOOL rok = ReadFile(hr, buf, 4, &got, NULL);
    CloseHandle(hr);
    if (!rok || got != 4 || memcmp(buf, "dacl", 4) != 0) return 13;
    SetLastError(0);
    HANDLE hw = pReOpenFile(h, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
    if (hw != INVALID_HANDLE_VALUE || GetLastError() != ERROR_ACCESS_DENIED) {
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
        return 14;
    }
    return 0;
}

static void run_nh44(void)
{
    OpenFileById_t pOpenFileById = (OpenFileById_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OpenFileById");
    ReOpenFile_t pReOpenFile = (ReOpenFile_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReOpenFile");
    NtCreateFile_t pNtCreateFile = (NtCreateFile_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
    CHECK(pOpenFileById && pReOpenFile && pNtCreateFile, "NH-44 APIs present");
    if (!pOpenFileById || !pReOpenFile || !pNtCreateFile) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], dpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%snh44_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(fpath, MAX_PATH, L"%s\\secret.txt", dir);
    swprintf(dpath, MAX_PATH, L"%s\\sub", dir);
    CreateDirectoryW(dpath, NULL);

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "NH-44 create file");
    DWORD wr = 0;
    CHECK(WriteFile(hf, "dacl-test", 9, &wr, NULL) && wr == 9, "NH-44 write");
    BY_HANDLE_FILE_INFORMATION fi;
    CHECK(GetFileInformationByHandle(hf, &fi), "NH-44 file info");
    ULONGLONG file_id = ((ULONGLONG)fi.nFileIndexHigh << 32) | fi.nFileIndexLow;

    HANDLE hd = CreateFileW(dpath, GENERIC_READ | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "NH-44 open dir");
    BY_HANDLE_FILE_INFORMATION dfi;
    CHECK(GetFileInformationByHandle(hd, &dfi), "NH-44 dir info");
    ULONGLONG dir_id = ((ULONGLONG)dfi.nFileIndexHigh << 32) | dfi.nFileIndexLow;

    /* Apply explicit DACL: allow Everyone FR (0x120089), deny Everyone write+delete (0x010116, NOT SYNCHRONIZE!), protected (P) */
    PSECURITY_DESCRIPTOR psd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(D;;0x010116;;;WD)(A;;0x120089;;;WD)", 1, &psd, NULL), "NH-44 SDDL");
    BOOL dp = FALSE, dd = FALSE;
    PACL dacl = NULL;
    CHECK(GetSecurityDescriptorDacl(psd, &dp, &dacl, &dd) && dp && dacl, "NH-44 get dacl");
    CHECK(SetSecurityInfo(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS, "NH-44 SetSecurityInfo file");
    CHECK(SetSecurityInfo(hd, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS, "NH-44 SetSecurityInfo dir");
    CloseHandle(hf);
    CloseHandle(hd);

    HANDLE hvol = CreateFileW(dir, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hvol != INVALID_HANDLE_VALUE, "NH-44 open root dir");

    struct { DWORD sz, type; ULONGLONG id, pad; } id_desc = { 24, 0, file_id, 0 };
    /* 1. OpenFileById: read OK, write/delete DENIED */
    HANDLE h_r = pOpenFileById(hvol, &id_desc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
    CHECK(h_r != INVALID_HANDLE_VALUE, "NH-44 OpenFileById READ err=%lu", GetLastError());
    SetLastError(0);
    HANDLE h_w = pOpenFileById(hvol, &id_desc, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
    CHECK(h_w == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 OpenFileById WRITE should deny err=%lu", GetLastError());
    if (h_w != INVALID_HANDLE_VALUE) CloseHandle(h_w);
    SetLastError(0);
    HANDLE h_del = pOpenFileById(hvol, &id_desc, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
    CHECK(h_del == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 OpenFileById DELETE should deny err=%lu", GetLastError());
    if (h_del != INVALID_HANDLE_VALUE) CloseHandle(h_del);

    /* OpenFileById MAXIMUM_ALLOWED: read succeeds, write fails ERROR_ACCESS_DENIED */
    HANDLE h_max = pOpenFileById(hvol, &id_desc, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
    CHECK(h_max != INVALID_HANDLE_VALUE, "NH-44 OpenFileById MAXIMUM_ALLOWED err=%lu", GetLastError());
    if (h_max != INVALID_HANDLE_VALUE) {
        char b[16]; DWORD got = 0;
        CHECK(ReadFile(h_max, b, 4, &got, NULL) && got == 4, "NH-44 OpenFileById MAX ReadFile");
        SetLastError(0);
        CHECK(!WriteFile(h_max, "x", 1, &wr, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 OpenFileById MAX WriteFile deny err=%lu", GetLastError());
        CloseHandle(h_max);
    }

    /* 2. NtCreateFile(FILE_OPEN_BY_FILE_ID): write denied, MAXIMUM_ALLOWED narrowed (not clobbered!) */
    UNICODE_STRING_ us = { 8, 8, (PWSTR)&file_id };
    OBJECT_ATTRIBUTES_ oa = { sizeof oa, hvol, &us, 0, NULL, NULL };
    IO_STATUS_BLOCK_ iosb = {};
    HANDLE h_nt = NULL;
    NTSTATUS st = pNtCreateFile(&h_nt, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 1 /* FILE_OPEN */, 0x2020 /* FILE_OPEN_BY_FILE_ID | FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
    CHECK(st == (NTSTATUS)0xC0000022, "NH-44 NtCreateFile(BY_ID, WRITE) st=0x%lx", (unsigned long)st);
    if (st == 0 && h_nt) CloseHandle(h_nt);

    h_nt = NULL;
    st = pNtCreateFile(&h_nt, MAXIMUM_ALLOWED | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 1, 0x2020, NULL, 0);
    CHECK(st == 0 && h_nt != NULL, "NH-44 NtCreateFile(BY_ID, MAX) st=0x%lx", (unsigned long)st);
    if (st == 0 && h_nt) {
        char b[16]; DWORD got = 0;
        CHECK(ReadFile(h_nt, b, 4, &got, NULL) && got == 4, "NH-44 NtCreateFile MAX ReadFile");
        SetLastError(0);
        CHECK(!WriteFile(h_nt, "x", 1, &wr, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 NtCreateFile MAX WriteFile deny err=%lu", GetLastError());
        CloseHandle(h_nt);
    }

    /* Directory OpenFileById DACL check */
    id_desc.id = dir_id;
    HANDLE hd_w = pOpenFileById(hvol, &id_desc, FILE_ADD_FILE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, FILE_FLAG_BACKUP_SEMANTICS);
    CHECK(hd_w == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 OpenFileById dir write/del deny err=%lu", GetLastError());
    if (hd_w != INVALID_HANDLE_VALUE) CloseHandle(hd_w);
    HANDLE hd_r = pOpenFileById(hvol, &id_desc, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, FILE_FLAG_BACKUP_SEMANTICS);
    CHECK(hd_r != INVALID_HANDLE_VALUE, "NH-44 OpenFileById dir read err=%lu", GetLastError());
    if (hd_r != INVALID_HANDLE_VALUE) CloseHandle(hd_r);

    /* 3. ReOpenFile: write/delete denied, MAXIMUM_ALLOWED narrowed, cross-process inherited ReOpenFile denied */
    if (h_r != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE hrw = pReOpenFile(h_r, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
        CHECK(hrw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 ReOpenFile WRITE deny err=%lu", GetLastError());
        if (hrw != INVALID_HANDLE_VALUE) CloseHandle(hrw);

        HANDLE hrm = pReOpenFile(h_r, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
        CHECK(hrm != INVALID_HANDLE_VALUE, "NH-44 ReOpenFile MAX err=%lu", GetLastError());
        if (hrm != INVALID_HANDLE_VALUE) {
            char b[16]; DWORD got = 0;
            CHECK(ReadFile(hrm, b, 4, &got, NULL) && got == 4, "NH-44 ReOpenFile MAX ReadFile");
            SetLastError(0);
            CHECK(!WriteFile(hrm, "x", 1, &wr, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "NH-44 ReOpenFile MAX WriteFile deny err=%lu", GetLastError());
            CloseHandle(hrm);
        }

        /* Cross-process inherited ReOpenFile */
        SetHandleInformation(h_r, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi;
        char args[64];
        snprintf(args, sizeof args, "nh44 %llx", (unsigned long long)(uintptr_t)h_r);
        CHECK(spawn_child(g_self_exe, args, TRUE, 0, &si, &pi), "NH-44 spawn child");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "NH-44 wait child");
        DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "NH-44 child reopen exit=%lu", ec);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CloseHandle(h_r);
    }

    /* Review #6578 #3: append-only DACL (FILE_GENERIC_READ | FILE_APPEND_DATA = 0x12008D, no FILE_WRITE_DATA)
     * with OpenFileById / NtCreateFile(FILE_OPEN_BY_FILE_ID) + MAXIMUM_ALLOWED must open O_RDWR|O_APPEND so WriteFile appends. */
    WCHAR apath[MAX_PATH];
    swprintf(apath, MAX_PATH, L"%s\\append.txt", dir);
    HANDLE ha = CreateFileW(apath, GENERIC_READ | GENERIC_WRITE | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "NH-44 create append file");
    if (ha != INVALID_HANDLE_VALUE) {
        WriteFile(ha, "head:", 5, &wr, NULL);
        BY_HANDLE_FILE_INFORMATION afi = {};
        CHECK(GetFileInformationByHandle(ha, &afi), "NH-44 append file info");
        ULONGLONG app_id = ((ULONGLONG)afi.nFileIndexHigh << 32) | afi.nFileIndexLow;
        PSECURITY_DESCRIPTOR papp = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;0x12008D;;;WD)", 1, &papp, NULL), "NH-44 append SDDL");
        PACL adacl = NULL;
        CHECK(GetSecurityDescriptorDacl(papp, &dp, &adacl, &dd) && dp && adacl, "NH-44 append get dacl");
        CHECK(SetSecurityInfo(ha, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, adacl, NULL) == ERROR_SUCCESS, "NH-44 SetSecurityInfo append");
        CloseHandle(ha);

        id_desc.id = app_id;
        HANDLE ha1 = pOpenFileById(hvol, &id_desc, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
        CHECK(ha1 != INVALID_HANDLE_VALUE, "NH-44 OpenFileById(MAX) append-only err=%lu", GetLastError());
        if (ha1 != INVALID_HANDLE_VALUE) {
            CHECK(WriteFile(ha1, "A1:", 3, &wr, NULL) && wr == 3, "NH-44 OpenFileById(MAX) append WriteFile err=%lu", GetLastError());
            CloseHandle(ha1);
        }
        UNICODE_STRING_ aus = { 8, 8, (PWSTR)&app_id };
        OBJECT_ATTRIBUTES_ aoa = { sizeof aoa, hvol, &aus, 0, NULL, NULL };
        HANDLE ha2 = NULL;
        NTSTATUS ast = pNtCreateFile(&ha2, MAXIMUM_ALLOWED | SYNCHRONIZE, &aoa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 1, 0x2020, NULL, 0);
        CHECK(ast == 0 && ha2 != NULL, "NH-44 NtCreateFile(BY_ID, MAX) append-only st=0x%lx", (unsigned long)ast);
        if (ast == 0 && ha2) {
            CHECK(WriteFile(ha2, "A2", 2, &wr, NULL) && wr == 2, "NH-44 NtCreateFile(BY_ID, MAX) append WriteFile err=%lu", GetLastError());
            SetFilePointer(ha2, 0, NULL, FILE_BEGIN);
            char ab[16] = {}; DWORD got = 0;
            CHECK(ReadFile(ha2, ab, 10, &got, NULL) && got == 10 && memcmp(ab, "head:A1:A2", 10) == 0,
                  "NH-44 append readback got=%lu '%.*s'", got, (int)got, ab);
            CloseHandle(ha2);
        }
        LocalFree(papp);
    }

    /* Restore permissive DACL so cleanup deletes files cleanly */
    PSECURITY_DESCRIPTOR pallow = NULL;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;FA;;;WD)", 1, &pallow, NULL)) {
        PACL ad = NULL;
        if (GetSecurityDescriptorDacl(pallow, &dp, &ad, &dd) && dp && ad) {
            SetNamedSecurityInfoW(fpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, ad, NULL);
            SetNamedSecurityInfoW(dpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, ad, NULL);
            SetNamedSecurityInfoW(apath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, ad, NULL);
        }
        LocalFree(pallow);
    }
    LocalFree(psd);
    CloseHandle(hvol);
    DeleteFileW(apath);
    DeleteFileW(fpath);
    RemoveDirectoryW(dpath);
    RemoveDirectoryW(dir);
}

/* ================================================================== NH-02 */
typedef struct {
    PssQuerySnapshot_t pQuery;
    HANDLE hs;
    DWORD target_pid;
    volatile LONG *go;
    volatile LONG *bad;
} nh02_race_arg;

static DWORD WINAPI nh02_race_thread(LPVOID p)
{
    nh02_race_arg *a = (nh02_race_arg *)p;
    while (!*a->go) Sleep(0);
    PSS_VA_CLONE_INFORMATION_ vc = {};
    if (a->pQuery(a->hs, 1 /* PSS_QUERY_VA_CLONE_INFORMATION */, &vc, sizeof vc) != 0 ||
        !vc.VaCloneHandle || GetProcessId(vc.VaCloneHandle) != a->target_pid)
        InterlockedIncrement(a->bad);
    return 0;
}

static int child_nh02_peer(int argc, char **argv)
{
    if (argc < 4) return 10;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PssCaptureSnapshot_t pCap = (PssCaptureSnapshot_t)GetProcAddress(k32, "PssCaptureSnapshot");
    PssQuerySnapshot_t pQuery = (PssQuerySnapshot_t)GetProcAddress(k32, "PssQuerySnapshot");
    PssFreeSnapshot_t pFree = (PssFreeSnapshot_t)GetProcAddress(k32, "PssFreeSnapshot");
    PssWalkMarkerCreate_t pWMC = (PssWalkMarkerCreate_t)GetProcAddress(k32, "PssWalkMarkerCreate");
    PssWalkMarkerFree_t pWMF = (PssWalkMarkerFree_t)GetProcAddress(k32, "PssWalkMarkerFree");
    PssWalkSnapshot_t pWalk = (PssWalkSnapshot_t)GetProcAddress(k32, "PssWalkSnapshot");
    if (!pCap || !pQuery || !pFree || !pWMC || !pWMF || !pWalk) return 11;

    HANDLE h_rd = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE h_wr = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);

    /* Phase 1: receive parent-pushed snapshot handle + expected target pid; race 4 threads querying VA_CLONE first (Review #6578 #2) */
    struct { uint64_t hsnap; uint32_t target_pid; uint32_t pad; } req = {};
    DWORD got = 0;
    if (!ReadFile(h_rd, &req, sizeof req, &got, NULL) || got != sizeof req) return 12;
    HANDLE hs = (HANDLE)(uintptr_t)req.hsnap;

    volatile LONG go = 0, bad = 0;
    nh02_race_arg ra = { pQuery, hs, req.target_pid, &go, &bad };
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, nh02_race_thread, &ra, 0, NULL);
    InterlockedExchange(&go, 1);
    WaitForMultipleObjects(4, ths, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    if (bad) {
        fprintf(stderr, "child_nh02: concurrent VA_CLONE query race failed bad=%ld\n", bad);
        return 14;
    }

    PSS_PROCESS_INFORMATION_ pi = {};
    DWORD err = pQuery(hs, 0 /* PSS_QUERY_PROCESS_INFORMATION */, &pi, sizeof pi);
    if (err != 0 || pi.ProcessId != req.target_pid) {
        fprintf(stderr, "child_nh02: query proc err=%lu pid=%lu exp=%u\n", err, pi.ProcessId, req.target_pid);
        return 13;
    }
    PSS_VA_CLONE_INFORMATION_ vc = {};
    err = pQuery(hs, 1 /* PSS_QUERY_VA_CLONE_INFORMATION */, &vc, sizeof vc);
    if (err != 0 || !vc.VaCloneHandle || GetProcessId(vc.VaCloneHandle) != req.target_pid) {
        fprintf(stderr, "child_nh02: query va_clone post-race err=%lu h=%p pid=%lu\n", err, vc.VaCloneHandle, vc.VaCloneHandle ? GetProcessId(vc.VaCloneHandle) : 0ul);
        return 14;
    }
    PSS_THREAD_INFORMATION_ ti = {};
    err = pQuery(hs, 5 /* PSS_QUERY_THREAD_INFORMATION */, &ti, sizeof ti);
    if (err != 0 || ti.ThreadsCaptured == 0) return 15;
    HANDLE wm = NULL;
    if (pWMC(NULL, &wm) != 0) return 16;
    PSS_THREAD_ENTRY_ te = {};
    err = pWalk(hs, 3 /* PSS_WALK_THREADS */, wm, &te, sizeof te);
    pWMF(wm);
    if (err != 0 || te.ProcessId != req.target_pid || !te.ContextRecord) {
        fprintf(stderr, "child_nh02: walk threads err=%lu pid=%lu ctx=%p\n", err, te.ProcessId, te.ContextRecord);
        return 17;
    }
    if (pFree(GetCurrentProcess(), hs) != 0) return 18;

    /* Phase 2: capture our own snapshot with VA_CLONE + THREADS + THREAD_CTX + HANDLES + VA_SPACE and let parent pull / remote->remote forward it */
    HANDLE my_snap = NULL;
    err = pCap(GetCurrentProcess(), 0x00000985u /* VA_CLONE|HANDLES|THREADS|THREAD_CTX|VA_SPACE */, CONTEXT_FULL, &my_snap);
    if (err != 0 || !my_snap) return 19;
    uint64_t sh_val = (uint64_t)(uintptr_t)my_snap;
    DWORD wr = 0;
    if (!WriteFile(h_wr, &sh_val, sizeof sh_val, &wr, NULL) || wr != sizeof sh_val) return 20;
    /* Phase 3 (Review #6578 #2): receive a remote->remote duplicated snapshot pushed back to us, verify VA_CLONE & free */
    struct { uint64_t hsnap; uint32_t target_pid; uint32_t pad; } req2 = {};
    if (!ReadFile(h_rd, &req2, sizeof req2, &got, NULL) || got != sizeof req2) return 21;
    if (req2.hsnap) {
        HANDLE hs2 = (HANDLE)(uintptr_t)req2.hsnap;
        PSS_VA_CLONE_INFORMATION_ vc2 = {};
        if (pQuery(hs2, 1, &vc2, sizeof vc2) != 0 || !vc2.VaCloneHandle || GetProcessId(vc2.VaCloneHandle) != req2.target_pid) return 22;
        if (pFree(GetCurrentProcess(), hs2) != 0) return 23;
    }
    return 0;
}

static void run_nh02(const char *exe, const char *tag)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PssCaptureSnapshot_t pCap = (PssCaptureSnapshot_t)GetProcAddress(k32, "PssCaptureSnapshot");
    PssDuplicateSnapshot_t pDup = (PssDuplicateSnapshot_t)GetProcAddress(k32, "PssDuplicateSnapshot");
    PssQuerySnapshot_t pQuery = (PssQuerySnapshot_t)GetProcAddress(k32, "PssQuerySnapshot");
    PssFreeSnapshot_t pFree = (PssFreeSnapshot_t)GetProcAddress(k32, "PssFreeSnapshot");
    PssWalkMarkerCreate_t pWMC = (PssWalkMarkerCreate_t)GetProcAddress(k32, "PssWalkMarkerCreate");
    PssWalkMarkerFree_t pWMF = (PssWalkMarkerFree_t)GetProcAddress(k32, "PssWalkMarkerFree");
    PssWalkSnapshot_t pWalk = (PssWalkSnapshot_t)GetProcAddress(k32, "PssWalkSnapshot");
    CHECK(pCap && pDup && pQuery && pFree, "%s Pss APIs", tag);
    if (!pCap || !pDup || !pQuery || !pFree) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p1_rd, p1_wr, p2_rd, p2_wr;
    CHECK(CreatePipe(&p1_rd, &p1_wr, &sa, 0) && CreatePipe(&p2_rd, &p2_wr, &sa, 0), "%s pipes", tag);
    SetHandleInformation(p1_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(p2_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    char args[128];
    snprintf(args, sizeof args, "nh02 %llx %llx", (unsigned long long)(uintptr_t)p1_rd, (unsigned long long)(uintptr_t)p2_wr);
    CHECK(spawn_child(exe, args, TRUE, 0, &si, &pi), "%s spawn", tag);
    CloseHandle(p1_rd); CloseHandle(p2_wr);

    HANDLE snap = NULL;
    DWORD err = pCap(GetCurrentProcess(), 0x00000985u, CONTEXT_FULL, &snap);
    CHECK(err == 0 && snap != NULL, "%s PssCaptureSnapshot err=%lu", tag, err);

    HANDLE rsnap = NULL;
    err = pDup(GetCurrentProcess(), snap, pi.hProcess, &rsnap, 0);
    CHECK(err == 0 && rsnap != NULL, "%s PssDuplicateSnapshot local->remote err=%lu", tag, err);

    struct { uint64_t hsnap; uint32_t target_pid; uint32_t pad; } req = { (uint64_t)(uintptr_t)rsnap, GetCurrentProcessId(), 0 };
    DWORD wr = 0;
    CHECK(WriteFile(p1_wr, &req, sizeof req, &wr, NULL) && wr == sizeof req, "%s send req", tag);

    /* Phase 2: pull child's snapshot into parent with PSS_DUPLICATE_CLOSE_SOURCE */
    uint64_t child_snap = 0;
    DWORD got = 0;
    CHECK(ReadFile(p2_rd, &child_snap, sizeof child_snap, &got, NULL) && got == sizeof child_snap, "%s recv child snap", tag);

    /* Phase 2a: remote->remote PssDuplicateSnapshot(child -> child) preserving VA_CLONE BEFORE closing source (Review #6578 #2) */
    HANDLE r2r = NULL;
    err = pDup(pi.hProcess, (HANDLE)(uintptr_t)child_snap, pi.hProcess, &r2r, 0);
    CHECK(err == 0 && r2r != NULL, "%s PssDuplicateSnapshot remote->remote err=%lu", tag, err);

    /* Phase 2b: pull child's snapshot into parent with PSS_DUPLICATE_CLOSE_SOURCE */
    HANDLE pulled = NULL;
    err = pDup(pi.hProcess, (HANDLE)(uintptr_t)child_snap, GetCurrentProcess(), &pulled, 1 /* PSS_DUPLICATE_CLOSE_SOURCE */);
    CHECK(err == 0 && pulled != NULL, "%s PssDuplicateSnapshot remote->local err=%lu", tag, err);
    if (pulled) {
        PSS_PROCESS_INFORMATION_ pinfo = {};
        CHECK(pQuery(pulled, 0, &pinfo, sizeof pinfo) == 0 && pinfo.ProcessId == pi.dwProcessId, "%s pulled proc pid=%lu exp=%lu", tag, pinfo.ProcessId, pi.dwProcessId);
        PSS_VA_CLONE_INFORMATION_ vc = {};
        CHECK(pQuery(pulled, 1, &vc, sizeof vc) == 0 && vc.VaCloneHandle && GetProcessId(vc.VaCloneHandle) == pi.dwProcessId, "%s pulled va_clone", tag);
        HANDLE wm = NULL;
        CHECK(pWMC(NULL, &wm) == 0, "%s wm", tag);
        PSS_THREAD_ENTRY_ te = {};
        CHECK(pWalk(pulled, 3, wm, &te, sizeof te) == 0 && te.ProcessId == pi.dwProcessId && te.ContextRecord != NULL, "%s pulled walk thread", tag);
        pWMF(wm);
        CHECK(pFree(GetCurrentProcess(), pulled) == 0, "%s free pulled", tag);
    }
    struct { uint64_t hsnap; uint32_t target_pid; uint32_t pad; } req2 = { (uint64_t)(uintptr_t)r2r, pi.dwProcessId, 0 };
    WriteFile(p1_wr, &req2, sizeof req2, &wr, NULL);
    CloseHandle(p1_wr); CloseHandle(p2_rd);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait child", tag);
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", tag, ec);
    CHECK(pFree(GetCurrentProcess(), snap) == 0, "%s free local snap", tag);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ================================================================== NH-03 */
static int child_nh03_target(void) { return 0; }

static int child_nh03_helper(int argc, char **argv)
{
    if (argc < 6) return 10;
    HANDLE h_dup_t = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    DWORD tid1 = (DWORD)strtoul(argv[3], NULL, 10);
    DWORD tid2 = (DWORD)strtoul(argv[4], NULL, 10);
    HANDLE h_wr = (HANDLE)(uintptr_t)strtoull(argv[5], NULL, 16);

    /* 1. GetThreadContext + SetThreadContext on duplicated CREATE_SUSPENDED child main thread */
    CONTEXT c1;
    memset(&c1, 0, sizeof c1);
    c1.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(h_dup_t, &c1)) {
        fprintf(stderr, "child_nh03: GetThreadContext(dup) failed err=%lu\n", GetLastError());
        return 11;
    }
#ifdef _WIN64
    uint64_t ip1 = c1.Rip;
    c1.Rbx = 0x1122334455667788ULL;
#else
    uint64_t ip1 = c1.Eip;
    c1.Ebx = 0x55667788u;
#endif
    if (!SetThreadContext(h_dup_t, &c1)) {
        fprintf(stderr, "child_nh03: SetThreadContext(dup) failed err=%lu\n", GetLastError());
        return 12;
    }

    /* 2. OpenThread(tid1) on the same CREATE_SUSPENDED main thread: verify SetThreadContext stuck */
    HANDLE h_open1 = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid1);
    if (!h_open1) {
        fprintf(stderr, "child_nh03: OpenThread(tid1=%lu) failed err=%lu\n", tid1, GetLastError());
        return 13;
    }
    CONTEXT c2;
    memset(&c2, 0, sizeof c2);
    c2.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(h_open1, &c2)) return 14;
#ifdef _WIN64
    if (c2.Rip != ip1 || c2.Rbx != 0x1122334455667788ULL) {
        fprintf(stderr, "child_nh03: OpenThread ctx mismatch rip=%llx vs %llx rbx=%llx\n",
                (unsigned long long)c2.Rip, (unsigned long long)ip1, (unsigned long long)c2.Rbx);
        return 15;
    }
#else
    if (c2.Eip != (DWORD)ip1 || c2.Ebx != 0x55667788u) {
        fprintf(stderr, "child_nh03: OpenThread ctx mismatch eip=%lx vs %llx ebx=%lx\n",
                (unsigned long)c2.Eip, (unsigned long long)ip1, (unsigned long)c2.Ebx);
        return 15;
    }
#endif
    /* Send observed IP back to parent to verify against parent's own GetThreadContext */
    DWORD wr = 0;
    if (!WriteFile(h_wr, &ip1, sizeof ip1, &wr, NULL) || wr != sizeof ip1) return 16;

    /* 3. OpenThread(tid2) on second CREATE_SUSPENDED child and TerminateThread BEFORE resume */
    HANDLE h_open2 = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, tid2);
    if (!h_open2) return 17;
    if (!TerminateThread(h_open2, 0x1234)) {
        fprintf(stderr, "child_nh03: TerminateThread failed err=%lu\n", GetLastError());
        return 18;
    }
    CloseHandle(h_open2);
    CloseHandle(h_open1);
    CloseHandle(h_dup_t);
    return 0;
}

static void run_nh03(void)
{
    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION c1, c2;
    CHECK(spawn_child(g_self_exe, "nh03_target", FALSE, CREATE_SUSPENDED, &si, &c1), "NH-03 spawn c1");
    CHECK(spawn_child(g_self_exe, "nh03_target", FALSE, CREATE_SUSPENDED, &si, &c2), "NH-03 spawn c2");

    /* Read parent's authoritative initial context on c1 */
    CONTEXT cp; memset(&cp, 0, sizeof cp); cp.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(c1.hThread, &cp), "NH-03 parent GetThreadContext");
#ifdef _WIN64
    uint64_t expected_ip = cp.Rip;
#else
    uint64_t expected_ip = cp.Eip;
#endif
    CHECK(expected_ip != 0, "NH-03 expected_ip nonzero");

    /* Spawn helper Process B suspended, DuplicateHandle(c1.hThread -> B), or pass via inheritable dup */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p_rd, p_wr;
    CHECK(CreatePipe(&p_rd, &p_wr, &sa, 0), "NH-03 pipe");
    SetHandleInformation(p_rd, HANDLE_FLAG_INHERIT, 0);

    /* Create an inheritable duplicate of c1.hThread so helper gets a duplicated byid handle */
    HANDLE h_inh_t = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), c1.hThread, GetCurrentProcess(), &h_inh_t, 0, TRUE, DUPLICATE_SAME_ACCESS), "NH-03 dup c1.hThread");

    char args[256];
    snprintf(args, sizeof args, "nh03_helper %llx %lu %lu %llx",
             (unsigned long long)(uintptr_t)h_inh_t,
             (unsigned long)c1.dwThreadId,
             (unsigned long)c2.dwThreadId,
             (unsigned long long)(uintptr_t)p_wr);
    PROCESS_INFORMATION bh;
    CHECK(spawn_child(g_self_exe, args, TRUE, 0, &si, &bh), "NH-03 spawn helper");
    CloseHandle(h_inh_t); CloseHandle(p_wr);

    uint64_t helper_ip = 0;
    DWORD got = 0;
    CHECK(ReadFile(p_rd, &helper_ip, sizeof helper_ip, &got, NULL) && got == sizeof helper_ip, "NH-03 read helper_ip");
    CloseHandle(p_rd);
    CHECK(WaitForSingleObject(bh.hProcess, 5000) == WAIT_OBJECT_0, "NH-03 wait helper");
    DWORD bec = 999; GetExitCodeProcess(bh.hProcess, &bec);
    CHECK(bec == 0, "NH-03 helper exit=%lu", bec);
    CHECK(helper_ip == expected_ip, "NH-03 helper IP 0x%llx != parent IP 0x%llx (got host futex ctx?)",
          (unsigned long long)helper_ip, (unsigned long long)expected_ip);

    /* Verify parent sees SetThreadContext mutation from helper before resume! */
    CONTEXT cp2; memset(&cp2, 0, sizeof cp2); cp2.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(c1.hThread, &cp2), "NH-03 parent GetThreadContext post-helper");
#ifdef _WIN64
    CHECK(cp2.Rbx == 0x1122334455667788ULL, "NH-03 parent sees Rbx=0x%llx", (unsigned long long)cp2.Rbx);
#else
    CHECK(cp2.Ebx == 0x55667788u, "NH-03 parent sees Ebx=0x%lx", (unsigned long)cp2.Ebx);
#endif
    CHECK(ResumeThread(c1.hThread) == 1, "NH-03 resume c1");
    CHECK(WaitForSingleObject(c1.hProcess, 5000) == WAIT_OBJECT_0, "NH-03 wait c1");
    DWORD c1ec = 999; GetExitCodeProcess(c1.hProcess, &c1ec);
    CHECK(c1ec == 0, "NH-03 c1 exit=%lu", c1ec);

    CHECK(WaitForSingleObject(c2.hProcess, 5000) == WAIT_OBJECT_0, "NH-03 wait c2 terminated");
    DWORD c2ec = 999; GetExitCodeProcess(c2.hProcess, &c2ec);
    CHECK(c2ec == 0x1234, "NH-03 c2 exit=0x%lx (expected 0x1234)", c2ec);

    CloseHandle(bh.hProcess); CloseHandle(bh.hThread);
    CloseHandle(c1.hProcess); CloseHandle(c1.hThread);
    CloseHandle(c2.hProcess); CloseHandle(c2.hThread);
}

/* ================================================================== NH-04 */
static int child_nh04(int argc, char **argv)
{
    if (argc < 4) return 10;
    HANDLE h_rd = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE h_wr = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
    uint64_t base_u64 = 0;
    DWORD got = 0, wr = 0;
    if (!ReadFile(h_rd, &base_u64, sizeof base_u64, &got, NULL) || got != sizeof base_u64) return 11;
    char *p = (char *)(uintptr_t)base_u64;
    if (!VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE)) return 12;
    memcpy(p, "NH04-COHERENT-1440", 19);
    DWORD sig = 1;
    if (!WriteFile(h_wr, &sig, sizeof sig, &wr, NULL) || wr != sizeof sig) return 13;
    if (!ReadFile(h_rd, &sig, sizeof sig, &got, NULL) || got != sizeof sig) return 14;
    if (memcmp(p + 64, "NH04-PARENT-OK", 15) != 0) return 15;
    return 0;
}

static void run_nh04(const char *exe, const char *tag)
{
    NtMapViewOfSection_t pMap = (NtMapViewOfSection_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
    NtUnmapViewOfSection_t pUnmap = (NtUnmapViewOfSection_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
    CHECK(pMap && pUnmap, "%s NtMapViewOfSection", tag);
    if (!pMap || !pUnmap) return;

    HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    CHECK(hsec != NULL, "%s CreateFileMapping SEC_RESERVE", tag);

    /* Map locally BEFORE remote NtMapViewOfSection so local view starts with rsec */
    char *local_view = (char *)MapViewOfFile(hsec, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
    CHECK(local_view != NULL, "%s local MapViewOfFile", tag);

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p1_rd, p1_wr, p2_rd, p2_wr;
    CHECK(CreatePipe(&p1_rd, &p1_wr, &sa, 0) && CreatePipe(&p2_rd, &p2_wr, &sa, 0), "%s pipes", tag);
    SetHandleInformation(p1_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(p2_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    char args[128];
    snprintf(args, sizeof args, "nh04 %llx %llx", (unsigned long long)(uintptr_t)p1_rd, (unsigned long long)(uintptr_t)p2_wr);
    CHECK(spawn_child(exe, args, TRUE, 0, &si, &pi), "%s spawn", tag);
    CloseHandle(p1_rd); CloseHandle(p2_wr);

    PVOID rbase = NULL;
    SIZE_T rsize = 65536;
    NTSTATUS st = pMap(hsec, pi.hProcess, &rbase, 0, 0, NULL, &rsize, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
    CHECK(st == 0 && rbase != NULL, "%s remote NtMapViewOfSection st=0x%lx", tag, (unsigned long)st);

    uint64_t b64 = (uint64_t)(uintptr_t)rbase;
    DWORD wr = 0, got = 0, sig = 0;
    CHECK(WriteFile(p1_wr, &b64, sizeof b64, &wr, NULL) && wr == sizeof b64, "%s send base", tag);
    CHECK(ReadFile(p2_rd, &sig, sizeof sig, &got, NULL) && got == sizeof sig, "%s wait child write", tag);

    /* Must be readable immediately from local_view without AV! */
    CHECK(memcmp(local_view, "NH04-COHERENT-1440", 19) == 0, "%s local_view mismatch", tag);
    memcpy(local_view + 64, "NH04-PARENT-OK", 15);
    CHECK(WriteFile(p1_wr, &sig, sizeof sig, &wr, NULL) && wr == sizeof sig, "%s signal child", tag);

    CloseHandle(p1_wr); CloseHandle(p2_rd);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait child", tag);
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", tag, ec);
    UnmapViewOfFile(local_view);
    CloseHandle(hsec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ================================================================== NH-05 */
static int child_nh05(int argc, char **argv)
{
    if (argc < 3) return 10;
    HANDLE h_std = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h_pipe = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    uint64_t dup_u64 = 0;
    DWORD got = 0;
    if (!ReadFile(h_pipe, &dup_u64, sizeof dup_u64, &got, NULL) || got != sizeof dup_u64) return 11;
    HANDLE h_dup = (HANDLE)(uintptr_t)dup_u64;

    WCHAR rbuf[32] = {};
    COORD c0 = { 0, 0 };
    DWORD n = 0;
    if (!ReadConsoleOutputCharacterW(h_std, rbuf, 15, c0, &n) || n != 15 || wcsncmp(rbuf, L"NH05-PARENT-TXT", 15) != 0)
        return 12;
    memset(rbuf, 0, sizeof rbuf);
    if (!ReadConsoleOutputCharacterW(h_dup, rbuf, 15, c0, &n) || n != 15 || wcsncmp(rbuf, L"NH05-PARENT-TXT", 15) != 0)
        return 13;

    COORD c1 = { 0, 1 };
    if (!WriteConsoleOutputCharacterW(h_std, L"NH05-CHILD-STD!", 15, c1, &n) || n != 15) return 14;
    COORD c2 = { 0, 2 };
    if (!WriteConsoleOutputCharacterW(h_dup, L"NH05-CHILD-DUP!", 15, c2, &n) || n != 15) return 15;
    /* Review #6578 #4: activate h_dup, update cursor through the distinct h_std handle (same alt_shm),
     * then verify CONOUT$ (TT_CONDRV_OUT_KIND) pulls the updated cursor via shm_pull(b). */
    if (!SetConsoleActiveScreenBuffer(h_dup)) return 17;
    COORD cur = { 7, 3 };
    if (!SetConsoleCursorPosition(h_std, cur)) return 16;
    HANDLE h_conout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h_conout == INVALID_HANDLE_VALUE) return 18;
    CONSOLE_SCREEN_BUFFER_INFO cbi = {};
    if (!GetConsoleScreenBufferInfo(h_conout, &cbi) || cbi.dwCursorPosition.X != 7 || cbi.dwCursorPosition.Y != 3) {
        CloseHandle(h_conout); return 19;
    }
    COORD c3 = { 0, 3 };
    if (!WriteConsoleOutputCharacterW(h_conout, L"NH05-CONOUT-OK!", 15, c3, &n) || n != 15) {
        CloseHandle(h_conout); return 20;
    }
    CloseHandle(h_conout);
    return 0;
}

static void run_nh05(const char *exe, const char *tag)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h_csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(h_csb != INVALID_HANDLE_VALUE, "%s CreateConsoleScreenBuffer err=%lu", tag, GetLastError());
    if (h_csb == INVALID_HANDLE_VALUE) return;

    COORD c0 = { 0, 0 };
    DWORD n = 0;
    CHECK(WriteConsoleOutputCharacterW(h_csb, L"NH05-PARENT-TXT", 15, c0, &n) && n == 15, "%s write parent marker", tag);

    HANDLE p_rd, p_wr;
    CHECK(CreatePipe(&p_rd, &p_wr, &sa, 0), "%s pipe", tag);
    SetHandleInformation(p_wr, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = h_csb;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    char args[64];
    snprintf(args, sizeof args, "nh05 %llx", (unsigned long long)(uintptr_t)p_rd);
    PROCESS_INFORMATION pi;
    CHECK(spawn_child(exe, args, TRUE, 0, &si, &pi), "%s spawn", tag);
    CloseHandle(p_rd);

    HANDLE h_dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h_csb, pi.hProcess, &h_dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s DuplicateHandle CSB", tag);
    uint64_t dup_u64 = (uint64_t)(uintptr_t)h_dup;
    DWORD wr = 0;
    CHECK(WriteFile(p_wr, &dup_u64, sizeof dup_u64, &wr, NULL) && wr == sizeof dup_u64, "%s send dup", tag);
    CloseHandle(p_wr);

    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait child", tag);
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", tag, ec);

    WCHAR r1[32] = {}, r2[32] = {}, r3[32] = {};
    COORD c1 = { 0, 1 }, c2 = { 0, 2 }, c3 = { 0, 3 };
    CHECK(ReadConsoleOutputCharacterW(h_csb, r1, 15, c1, &n) && n == 15 && wcsncmp(r1, L"NH05-CHILD-STD!", 15) == 0, "%s read child std", tag);
    CHECK(ReadConsoleOutputCharacterW(h_csb, r2, 15, c2, &n) && n == 15 && wcsncmp(r2, L"NH05-CHILD-DUP!", 15) == 0, "%s read child dup", tag);
    CHECK(ReadConsoleOutputCharacterW(h_csb, r3, 15, c3, &n) && n == 15 && wcsncmp(r3, L"NH05-CONOUT-OK!", 15) == 0, "%s read child CONOUT$", tag);
    CONSOLE_SCREEN_BUFFER_INFO csbi = {};
    CHECK(GetConsoleScreenBufferInfo(h_csb, &csbi) && csbi.dwCursorPosition.X == 7 && csbi.dwCursorPosition.Y == 3,
          "%s cursor (%d,%d)", tag, csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);
    CloseHandle(h_csb);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ================================================================== NH-06 */
static int child_nh06(void)
{
    intptr_t h3 = _get_osfhandle(3);
    intptr_t h4 = _get_osfhandle(4);
    if (h3 == -1 || h4 == -1) return 11;
    char b3[16] = {}, b4[16] = {};
    int r3 = _read(3, b3, 8);
    int r4 = _read(4, b4, 8);
    if (r3 != 8 || memcmp(b3, "FD3-NH06", 8) != 0) return 12;
    if (r4 != 8 || memcmp(b4, "FD4-NH06", 8) != 0) return 13;
    return 0;
}

static void run_nh06(const char *exe, const char *tag)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p3_rd, p3_wr, p4_rd, p4_wr;
    CHECK(CreatePipe(&p3_rd, &p3_wr, &sa, 0) && CreatePipe(&p4_rd, &p4_wr, &sa, 0), "%s pipes", tag);
    SetHandleInformation(p3_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(p4_wr, HANDLE_FLAG_INHERIT, 0);
    DWORD wr = 0;
    CHECK(WriteFile(p3_wr, "FD3-NH06", 8, &wr, NULL) && wr == 8, "%s write fd3", tag);
    CHECK(WriteFile(p4_wr, "FD4-NH06", 8, &wr, NULL) && wr == 8, "%s write fd4", tag);
    CloseHandle(p3_wr); CloseHandle(p4_wr);

    /* Build parent-native CRT lpReserved2 table with 5 entries (0..4) */
    int count = 5;
    BYTE blob[4 + 5 * (1 + sizeof(HANDLE))];
    memset(blob, 0, sizeof blob);
    memcpy(blob, &count, 4);
    BYTE *fl = blob + 4;
    HANDLE *hs = (HANDLE *)(blob + 4 + count);
    fl[3] = 0x01 | 0x08; /* FOPEN | FPIPE */
    fl[4] = 0x01 | 0x08;
    hs[0] = INVALID_HANDLE_VALUE;
    hs[1] = INVALID_HANDLE_VALUE;
    hs[2] = INVALID_HANDLE_VALUE;
    hs[3] = p3_rd;
    hs[4] = p4_rd;

    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.cbReserved2 = (WORD)sizeof blob;
    si.lpReserved2 = blob;
    PROCESS_INFORMATION pi;
    CHECK(spawn_child(exe, "nh06", TRUE, 0, &si, &pi), "%s spawn", tag);
    CloseHandle(p3_rd); CloseHandle(p4_rd);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait", tag);
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", tag, ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ================================================================== NH-53 & NH-55 */
typedef struct {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    WORD SubstituteNameOffset;
    WORD SubstituteNameLength;
    WORD PrintNameOffset;
    WORD PrintNameLength;
    WCHAR PathBuffer[260];
} MOUNT_REPARSE_BUF_;

static int set_junction(const WCHAR *dir, const WCHAR *nt_target)
{
    CreateDirectoryW(dir, NULL);
    HANDLE h = CreateFileW(dir, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    MOUNT_REPARSE_BUF_ rb;
    memset(&rb, 0, sizeof rb);
    size_t tl = wcslen(nt_target);
    rb.ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rb.SubstituteNameOffset = 0;
    rb.SubstituteNameLength = (WORD)(tl * 2);
    rb.PrintNameOffset = (WORD)((tl + 1) * 2);
    rb.PrintNameLength = 0;
    memcpy(rb.PathBuffer, nt_target, (tl + 1) * 2);
    rb.ReparseDataLength = (WORD)(8 + (tl + 2) * 2);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &rb, 8 + rb.ReparseDataLength, NULL, 0, &ret, NULL);
    CloseHandle(h);
    return ok != 0;
}

static int child_nh53_32(int argc, char **argv)
{
    /* Runs as 32-bit process with WOW64 FS redirection ENABLED */
    if (argc < 6) return 10;
    CreateSymbolicLinkW_t pCSL = (CreateSymbolicLinkW_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkW");
    ReOpenFile_t pReOpen = (ReOpenFile_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReOpenFile");
    Wow64DisableWow64FsRedirection_t pDis = (Wow64DisableWow64FsRedirection_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection");
    Wow64RevertWow64FsRedirection_t pRev = (Wow64RevertWow64FsRedirection_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64RevertWow64FsRedirection");
    if (!pCSL || !pReOpen || !pDis || !pRev) return 11;

    WCHAR sym[MAX_PATH], junc[MAX_PATH], target_file[MAX_PATH], target_dir[MAX_PATH], sys32_link[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, sym, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, junc, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, target_file, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[5], -1, target_dir, MAX_PATH);

    /* 1. CreateSymbolicLinkW targeting C:\Windows\System32\<probe> while WOW64 redir is ON */
    if (!pCSL(sym, target_file, 2 /* ALLOW_UNPRIVILEGED */)) {
        if (!pCSL(sym, target_file, 0)) return 12;
    }
    /* 2. FSCTL_SET_REPARSE_POINT junction targeting \??\C:\Windows\System32\<dir> while WOW64 redir is ON */
    WCHAR nt_dir[MAX_PATH];
    swprintf(nt_dir, MAX_PATH, L"\\??\\%s", target_dir);
    if (!set_junction(junc, nt_dir)) return 13;

    /* 3. ReOpenFile on TT_FILE_LINK inside System32 after reverting WOW64 redirection */
    swprintf(sys32_link, MAX_PATH, L"%s\\s32link.txt", target_dir);
    PVOID old_r = NULL;
    if (!pDis(&old_r)) return 14;
    if (!pCSL(sys32_link, target_file, 2)) {
        if (!pCSL(sys32_link, target_file, 0)) { pRev(old_r); return 15; }
    }
    HANDLE hlink = CreateFileW(sys32_link, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    pRev(old_r);
    if (hlink == INVALID_HANDLE_VALUE) return 16;
    BY_HANDLE_FILE_INFORMATION fi1 = {}, fi2 = {};
    if (!GetFileInformationByHandle(hlink, &fi1)) { CloseHandle(hlink); return 17; }
    HANDLE hre = pReOpen(hlink, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_FLAG_OPEN_REPARSE_POINT);
    if (hre == INVALID_HANDLE_VALUE) { CloseHandle(hlink); return 18; }
    BOOL ok2 = GetFileInformationByHandle(hre, &fi2);
    CloseHandle(hre);
    CloseHandle(hlink);
    pDis(&old_r);
    DeleteFileW(sys32_link);
    pRev(old_r);
    if (!ok2 || fi1.nFileIndexHigh != fi2.nFileIndexHigh || fi1.nFileIndexLow != fi2.nFileIndexLow) return 19;

    /* 4. NH-55: read C:\Windows\System32\Tasks\<probe> with WOW64 redir ENABLED */
    if (argc >= 7) {
        WCHAR task_f[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, argv[6], -1, task_f, MAX_PATH);
        HANDLE ht = CreateFileW(task_f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (ht == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "child_nh53_32: NH-55 open Tasks failed err=%lu\n", GetLastError());
            return 20;
        }
        char tb[32] = {}; DWORD got = 0;
        BOOL trok = ReadFile(ht, tb, 17, &got, NULL);
        CloseHandle(ht);
        if (!trok || got != 17 || memcmp(tb, "TASKS-SHARED-1440", 17) != 0) return 21;
    }
    return 0;
}

static void run_nh53_nh55(void)
{
    CreateSymbolicLinkW_t pCSL = (CreateSymbolicLinkW_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkW");
    CHECK(pCSL != NULL, "NH-53 CreateSymbolicLinkW");
    if (!pCSL) return;

    /* Part A: Cross-directory hardlink of a file symlink (CreateHardLinkW + SetFileInformationByHandle FileLinkInfo) */
    WCHAR tmp[MAX_PATH], base[MAX_PATH], dirA[MAX_PATH], dirB[MAX_PATH], tgt[MAX_PATH], symA[MAX_PATH], hl1[MAX_PATH], hl2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%snh53_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(dirA, MAX_PATH, L"%s\\a", base);
    swprintf(dirB, MAX_PATH, L"%s\\b", base);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(dirA, NULL);
    CreateDirectoryW(dirB, NULL);
    swprintf(tgt, MAX_PATH, L"%s\\target.txt", base);
    swprintf(symA, MAX_PATH, L"%s\\sym.txt", dirA);
    swprintf(hl1, MAX_PATH, L"%s\\hl_k32.txt", dirB);
    swprintf(hl2, MAX_PATH, L"%s\\hl_sfi.txt", dirB);

    HANDLE ht = CreateFileW(tgt, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ht != INVALID_HANDLE_VALUE, "NH-53 create tgt");
    DWORD wr = 0; WriteFile(ht, "SYM-DATA", 8, &wr, NULL); CloseHandle(ht);

    CHECK(pCSL(symA, tgt, 2) || pCSL(symA, tgt, 0), "NH-53 create symA");
    CHECK(CreateHardLinkW(hl1, symA, NULL), "NH-53 CreateHardLinkW cross-dir symlink err=%lu", GetLastError());
    DWORD a1 = GetFileAttributesW(hl1);
    CHECK(a1 != INVALID_FILE_ATTRIBUTES && (a1 & FILE_ATTRIBUTE_REPARSE_POINT), "NH-53 hl1 keeps REPARSE_POINT attrs=0x%lx", a1);

    /* Also test FileLinkInformation (class 11) via NtSetInformationFile on O_PATH symlink handle */
    HANDLE hsym = CreateFileW(symA, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hsym != INVALID_HANDLE_VALUE, "NH-53 open symA reparse");
    if (hsym != INVALID_HANDLE_VALUE) {
        NtSetInformationFile_t pNtSIF = (NtSetInformationFile_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
        WCHAR nt_hl2[MAX_PATH + 8];
        swprintf(nt_hl2, MAX_PATH + 8, L"\\??\\%s", hl2);
        size_t nl = wcslen(nt_hl2);
        size_t fsz = offsetof(FILE_LINK_INFORMATION_, FileName) + (nl + 1) * sizeof(WCHAR);
        FILE_LINK_INFORMATION_ *fli = (FILE_LINK_INFORMATION_ *)calloc(1, fsz);
        fli->ReplaceIfExists = TRUE;
        fli->FileNameLength = (ULONG)(nl * sizeof(WCHAR));
        memcpy(fli->FileName, nt_hl2, (nl + 1) * sizeof(WCHAR));
        IO_STATUS_BLOCK_ iosb = {};
        NTSTATUS lst = pNtSIF ? pNtSIF(hsym, &iosb, fli, (ULONG)fsz, 11 /* FileLinkInformation */) : (NTSTATUS)0xC00000BB;
        CHECK(lst == 0, "NH-53 NtSetInformationFile(FileLinkInformation) st=0x%lx", (unsigned long)lst);
        free(fli);
        CloseHandle(hsym);
        DWORD a2 = GetFileAttributesW(hl2);
        CHECK(a2 != INVALID_FILE_ATTRIBUTES && (a2 & FILE_ATTRIBUTE_REPARSE_POINT), "NH-53 hl2 keeps REPARSE_POINT attrs=0x%lx", a2);
    }
    DeleteFileW(hl1); DeleteFileW(hl2); DeleteFileW(symA); DeleteFileW(tgt);

    /* Part B: 32-bit WOW64 symlink/junction target no-redirect + ReOpenFile + NH-55 System32\Tasks */
#ifdef _WIN64
    if (g_have_peer) {
        WCHAR s32_f[MAX_PATH], wow_f[MAX_PATH], s32_d[MAX_PATH], wow_d[MAX_PATH], s32_df[MAX_PATH], wow_df[MAX_PATH], task_f[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        swprintf(s32_f, MAX_PATH, L"C:\\Windows\\System32\\nh53_probe_%lu.txt", (unsigned long)pid);
        swprintf(wow_f, MAX_PATH, L"C:\\Windows\\SysWOW64\\nh53_probe_%lu.txt", (unsigned long)pid);
        swprintf(s32_d, MAX_PATH, L"C:\\Windows\\System32\\nh53_dir_%lu", (unsigned long)pid);
        swprintf(wow_d, MAX_PATH, L"C:\\Windows\\SysWOW64\\nh53_dir_%lu", (unsigned long)pid);
        swprintf(s32_df, MAX_PATH, L"%s\\p.txt", s32_d);
        swprintf(wow_df, MAX_PATH, L"%s\\p.txt", wow_d);
        CreateDirectoryW(L"C:\\Windows\\System32\\Tasks", NULL);
        swprintf(task_f, MAX_PATH, L"C:\\Windows\\System32\\Tasks\\nh55_%lu.txt", (unsigned long)pid);

        HANDLE h1 = CreateFileW(s32_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) { WriteFile(h1, "SYS32-OK", 8, &wr, NULL); CloseHandle(h1); }
        HANDLE h2 = CreateFileW(wow_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) { WriteFile(h2, "WOW64-NO", 8, &wr, NULL); CloseHandle(h2); }
        CreateDirectoryW(s32_d, NULL);
        CreateDirectoryW(wow_d, NULL);
        HANDLE h3 = CreateFileW(s32_df, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h3 != INVALID_HANDLE_VALUE) { WriteFile(h3, "DIR32-OK", 8, &wr, NULL); CloseHandle(h3); }
        HANDLE h4 = CreateFileW(wow_df, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h4 != INVALID_HANDLE_VALUE) { WriteFile(h4, "DIRWW-NO", 8, &wr, NULL); CloseHandle(h4); }
        HANDLE h5 = CreateFileW(task_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h5 != INVALID_HANDLE_VALUE) { WriteFile(h5, "TASKS-SHARED-1440", 17, &wr, NULL); CloseHandle(h5); }

        WCHAR sym32[MAX_PATH], junc32[MAX_PATH];
        swprintf(sym32, MAX_PATH, L"%s\\sym32.txt", base);
        swprintf(junc32, MAX_PATH, L"%s\\junc32", base);
        char u_sym[MAX_PATH], u_junc[MAX_PATH], u_sf[MAX_PATH], u_sd[MAX_PATH], u_tf[MAX_PATH];
        WideCharToMultiByte(CP_UTF8, 0, sym32, -1, u_sym, sizeof u_sym, NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, junc32, -1, u_junc, sizeof u_junc, NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, s32_f, -1, u_sf, sizeof u_sf, NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, s32_d, -1, u_sd, sizeof u_sd, NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, task_f, -1, u_tf, sizeof u_tf, NULL, NULL);

        STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi;
        char args[2048];
        snprintf(args, sizeof args, "nh53_32 \"%s\" \"%s\" \"%s\" \"%s\" \"%s\"", u_sym, u_junc, u_sf, u_sd, u_tf);
        CHECK(spawn_child(g_peer_exe, args, FALSE, 0, &si, &pi), "NH-53/55 spawn 32-bit child");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "NH-53/55 wait 32-bit child");
        DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "NH-53/55 32-bit child exit=%lu", ec);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);

        /* 64-bit parent traverses BOTH symlink and junction created by 32-bit child -> MUST hit System32! */
        char buf[32] = {}; DWORD got = 0;
        HANDLE hs = CreateFileW(sym32, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE && ReadFile(hs, buf, 8, &got, NULL) && got == 8 && memcmp(buf, "SYS32-OK", 8) == 0,
              "NH-53 64-bit traverse 32-bit symlink got='%.*s' err=%lu", (int)got, buf, GetLastError());
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        WCHAR jfile[MAX_PATH];
        swprintf(jfile, MAX_PATH, L"%s\\p.txt", junc32);
        memset(buf, 0, sizeof buf); got = 0;
        HANDLE hj = CreateFileW(jfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hj != INVALID_HANDLE_VALUE && ReadFile(hj, buf, 8, &got, NULL) && got == 8 && memcmp(buf, "DIR32-OK", 8) == 0,
              "NH-53 64-bit traverse 32-bit junction got='%.*s' err=%lu", (int)got, buf, GetLastError());
        if (hj != INVALID_HANDLE_VALUE) CloseHandle(hj);

        DeleteFileW(sym32); RemoveDirectoryW(junc32);
        DeleteFileW(s32_f); DeleteFileW(wow_f);
        DeleteFileW(s32_df); DeleteFileW(wow_df);
        RemoveDirectoryW(s32_d); RemoveDirectoryW(wow_d);
        DeleteFileW(task_f);
    }
#endif
    RemoveDirectoryW(dirA); RemoveDirectoryW(dirB); RemoveDirectoryW(base);
}

/* ================================================================== NH-54 */
static int child_nh54_grandchild(void)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 11;
    LUID luid = {};
    if (!LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &luid)) { CloseHandle(tok); return 12; }
    BYTE pbuf[4096]; DWORD len = 0;
    if (!GetTokenInformation(tok, TokenPrivileges, pbuf, sizeof pbuf, &len)) { CloseHandle(tok); return 13; }
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)pbuf;
    int enabled = 0;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
        if (tp->Privileges[i].Luid.LowPart == luid.LowPart && tp->Privileges[i].Luid.HighPart == luid.HighPart) {
            if (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) enabled = 1;
        }
    }
    if (!enabled) { CloseHandle(tok); return 14; }

    /* Verify custom TokenDefaultDacl propagated (single ACE with mask 0x120089 for Everyone) */
    BYTE dbuf[4096]; len = 0;
    if (!GetTokenInformation(tok, TokenDefaultDacl, dbuf, sizeof dbuf, &len)) { CloseHandle(tok); return 15; }
    TOKEN_DEFAULT_DACL *td = (TOKEN_DEFAULT_DACL *)dbuf;
    if (!td->DefaultDacl || td->DefaultDacl->AceCount != 1) { CloseHandle(tok); return 16; }
    ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)(td->DefaultDacl + 1);
    if (ace->Mask != 0x00120089u) { CloseHandle(tok); return 17; }
    CloseHandle(tok);
    return 0;
}

static int child_nh54_parent(int argc, char **argv)
{
    if (argc < 3) return 10;
    const char *child_exe = argv[2];
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &tok)) return 21;

    /* Enable SeBackupPrivilege on our primary token (token_restricted() stays FALSE!) */
    LUID luid = {};
    if (!LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &luid)) { CloseHandle(tok); return 22; }
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) || GetLastError() != ERROR_SUCCESS) {
        CloseHandle(tok); return 23;
    }

    /* Set a distinctive custom TokenDefaultDacl (single ACE with mask 0x00120089 for Everyone) */
    PSECURITY_DESCRIPTOR psd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x120089;;;WD)", 1, &psd, NULL)) {
        CloseHandle(tok); return 24;
    }
    BOOL dp = FALSE, dd = FALSE; PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl(psd, &dp, &dacl, &dd) || !dp || !dacl) {
        LocalFree(psd); CloseHandle(tok); return 25;
    }
    TOKEN_DEFAULT_DACL tdd = { dacl };
    if (!SetTokenInformation(tok, TokenDefaultDacl, &tdd, sizeof tdd)) {
        LocalFree(psd); CloseHandle(tok); return 26;
    }
    LocalFree(psd);
    CloseHandle(tok);

    /* Spawn grandchild via plain CreateProcessA (NOT CreateProcessAsUser) */
    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (!spawn_child(child_exe, "nh54_gc", FALSE, 0, &si, &pi)) return 27;
    if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return 28; }
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)ec;
}

static void run_nh54(const char *child_exe, const char *tag)
{
    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    char args[MAX_PATH + 32];
    snprintf(args, sizeof args, "nh54_parent \"%s\"", child_exe);
    CHECK(spawn_child(g_self_exe, args, FALSE, 0, &si, &pi), "%s spawn parent", tag);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s wait parent", tag);
    DWORD ec = 999; GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s exit=%lu", tag, ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

int main(int argc, char **argv)
{
    init_exe_paths();
    if (argc >= 2) {
        if (!strcmp(argv[1], "nh01")) return child_nh01_main(argc, argv);
        if (!strcmp(argv[1], "nh44")) return child_nh44_reopen(argc, argv);
        if (!strcmp(argv[1], "nh02")) return child_nh02_peer(argc, argv);
        if (!strcmp(argv[1], "nh03_target")) return child_nh03_target();
        if (!strcmp(argv[1], "nh03_helper")) return child_nh03_helper(argc, argv);
        if (!strcmp(argv[1], "nh04")) return child_nh04(argc, argv);
        if (!strcmp(argv[1], "nh05")) return child_nh05(argc, argv);
        if (!strcmp(argv[1], "nh06")) return child_nh06();
        if (!strcmp(argv[1], "nh53_32")) return child_nh53_32(argc, argv);
        if (!strcmp(argv[1], "nh54_parent")) return child_nh54_parent(argc, argv);
        if (!strcmp(argv[1], "nh54_gc")) return child_nh54_grandchild();
    }

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    run_nh01(g_self_exe, "NH-01 same");
    if (g_have_peer) run_nh01(g_peer_exe, "NH-01 xarch");

    run_nh44();

    run_nh02(g_self_exe, "NH-02 same");
    if (g_have_peer) run_nh02(g_peer_exe, "NH-02 xarch");

    run_nh03();

    run_nh04(g_self_exe, "NH-04 same");
    if (g_have_peer) run_nh04(g_peer_exe, "NH-04 xarch");

    run_nh05(g_self_exe, "NH-05 same");
    if (g_have_peer) run_nh05(g_peer_exe, "NH-05 xarch");

    run_nh06(g_self_exe, "NH-06 same");
    if (g_have_peer) run_nh06(g_peer_exe, "NH-06 xarch");

    run_nh53_nh55();

    run_nh54(g_self_exe, "NH-54 same");
    if (g_have_peer) run_nh54(g_peer_exe, "NH-54 xarch");

    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "TEST_NH_D1_KERN_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_NH_D1_KERN_1440 OK\n");
    return 0;
}
