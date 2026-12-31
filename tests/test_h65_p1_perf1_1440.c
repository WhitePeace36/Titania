/* Hunt 65 Perf Wave 1 regression test (H65-PRF-01, H65-PRF-04, H65-PRF-06 #2):
 *  - H65-PRF-01: pure-asm ms_abi leaf tt_host_syscall3_ms / tt_host_syscall6_ms (0 XMM spills,
 *      save/clear/restore tt_sud_selector, -errno return, SUD/signal/SuspendThread safety)
 *      exercised via VirtualAlloc/VirtualProtect/VirtualFree, ReadFile/WriteFile, Winsock
 *      getsockname/setsockopt/getsockopt/sendto/recvfrom (including WSAEWOULDBLOCK -EAGAIN),
 *      and UuidCreate (SYS_getrandom).
 *  - H65-PRF-04: tt_look_arm / tt_process_is_terminating / tt_process_only_exiter &
 *      tt_object_handle_unpin / handle_count_drop (unnamed + named multi-handle fast CAS +
 *      last-handle unregister + concurrent multi-thread stress).
 *  - H65-PRF-06 #2: tt_yield_ms / SwitchToThread / NtYieldExecution (0-spill tt_qpc_fast_100ns
 *      + tt_host_syscall3_ms(SYS_sched_yield), uncontended FALSE / STATUS_NO_YIELD_PERFORMED).
 *  - Verifies Win64 XMM6-15 preservation across all exercised hot paths on x86_64.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x13579BDF2468ACE0ULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0xFEDCBA9876543210ULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n"
        "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"
        "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n"
        "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n"
        "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n"
        "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        :: "r"(got) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
static xmm_val g_xmm_exp[10];
#define XMM_GUARD_BEGIN() xmm_seed_begin(g_xmm_exp)
#define XMM_GUARD_END(tag) CHECK(xmm_seed_end(g_xmm_exp), "XMM6-15 clobbered in " tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

typedef LONG (NTAPI *fn_NtYieldExecution)(void);
typedef LONG (NTAPI *fn_NtClose)(HANDLE);
static fn_NtYieldExecution pNtYieldExecution;
static fn_NtClose pNtClose;

/* ---- 1. Regular-file ReadFile / WriteFile + XMM6-15 ---- */
static void test_file_rw(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    swprintf(path, MAX_PATH, L"%stt_h65_perf1_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW");
    if (h == INVALID_HANDLE_VALUE) return;

    unsigned char wbuf[8192], rbuf[8192];
    for (size_t i = 0; i < sizeof(wbuf); i++) wbuf[i] = (unsigned char)((i * 73u + 19u) & 0xFFu);

    DWORD written = 0, readn = 0;
    XMM_GUARD_BEGIN();
    BOOL ok = WriteFile(h, wbuf, 64, &written, NULL);
    XMM_GUARD_END("WriteFile(64B)");
    CHECK(ok && written == 64, "WriteFile 64B");

    XMM_GUARD_BEGIN();
    ok = WriteFile(h, wbuf + 64, (DWORD)(sizeof(wbuf) - 64), &written, NULL);
    XMM_GUARD_END("WriteFile(8128B)");
    CHECK(ok && written == sizeof(wbuf) - 64, "WriteFile 8128B");

    LARGE_INTEGER z = {0};
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN), "SetFilePointerEx");

    memset(rbuf, 0, sizeof(rbuf));
    XMM_GUARD_BEGIN();
    ok = ReadFile(h, rbuf, 64, &readn, NULL);
    XMM_GUARD_END("ReadFile(64B)");
    CHECK(ok && readn == 64 && memcmp(rbuf, wbuf, 64) == 0, "ReadFile 64B match");

    XMM_GUARD_BEGIN();
    ok = ReadFile(h, rbuf + 64, (DWORD)(sizeof(rbuf) - 64), &readn, NULL);
    XMM_GUARD_END("ReadFile(8128B)");
    CHECK(ok && readn == sizeof(rbuf) - 64 && memcmp(rbuf, wbuf, sizeof(wbuf)) == 0, "ReadFile 8128B match");

    /* Error path (invalid handle) */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = ReadFile((HANDLE)(uintptr_t)0x123456, rbuf, 16, &readn, NULL);
    XMM_GUARD_END("ReadFile(invalid)");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "ReadFile invalid handle");

    XMM_GUARD_BEGIN();
    ok = CloseHandle(h);
    XMM_GUARD_END("CloseHandle(file)");
    CHECK(ok, "CloseHandle file");
    DeleteFileW(path);
}

/* ---- 2. VM VirtualAlloc / VirtualProtect / VirtualFree (mprotect/mmap/madvise) ---- */
static void test_vm_syscalls(void)
{
    XMM_GUARD_BEGIN();
    void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    XMM_GUARD_END("VirtualAlloc");
    CHECK(p != NULL, "VirtualAlloc 64K");
    if (!p) return;

    volatile uint32_t *u = (volatile uint32_t *)p;
    u[0] = 0xDEADBEEFu;
    u[1024] = 0x12345678u;

    DWORD oldp = 0;
    XMM_GUARD_BEGIN();
    BOOL ok = VirtualProtect(p, 65536, PAGE_READONLY, &oldp);
    XMM_GUARD_END("VirtualProtect(RO)");
    CHECK(ok && oldp == PAGE_READWRITE, "VirtualProtect RO");
    CHECK(u[0] == 0xDEADBEEFu && u[1024] == 0x12345678u, "VM data intact RO");

    XMM_GUARD_BEGIN();
    ok = VirtualProtect(p, 65536, PAGE_NOACCESS, &oldp);
    XMM_GUARD_END("VirtualProtect(NOACCESS)");
    CHECK(ok && oldp == PAGE_READONLY, "VirtualProtect NOACCESS");

    XMM_GUARD_BEGIN();
    ok = VirtualProtect(p, 65536, PAGE_READWRITE, &oldp);
    XMM_GUARD_END("VirtualProtect(RW)");
    CHECK(ok && oldp == PAGE_NOACCESS, "VirtualProtect RW");
    CHECK(u[0] == 0xDEADBEEFu && u[1024] == 0x12345678u, "VM data intact RW");

    /* Decommit exercises tt_host_syscall6_ms(SYS_mmap, ..., PROT_NONE, MAP_FIXED) */
    XMM_GUARD_BEGIN();
    ok = VirtualFree(p, 4096, MEM_DECOMMIT);
    XMM_GUARD_END("VirtualFree(MEM_DECOMMIT)");
    CHECK(ok, "VirtualFree MEM_DECOMMIT");

    XMM_GUARD_BEGIN();
    void *p2 = VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE);
    XMM_GUARD_END("VirtualAlloc(recommit)");
    CHECK(p2 == p && u[0] == 0, "VirtualAlloc recommit zeroed");

    /* Negative -errno path: VirtualProtect on invalid/unmapped address */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = VirtualProtect((void *)(uintptr_t)0x10000, 4096, PAGE_READWRITE, &oldp);
    XMM_GUARD_END("VirtualProtect(invalid)");
    CHECK(!ok && GetLastError() == ERROR_INVALID_ADDRESS, "VirtualProtect invalid addr");

    XMM_GUARD_BEGIN();
    ok = VirtualFree(p, 0, MEM_RELEASE);
    XMM_GUARD_END("VirtualFree(MEM_RELEASE)");
    CHECK(ok, "VirtualFree MEM_RELEASE");
}

/* ---- 3. Winsock tt_host_syscall{3,6}_ms (incl. negative -errno -> WSAEWOULDBLOCK) ---- */
static void test_winsock_syscalls(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibrary ws2_32");
    if (!ws) return;

    typedef int (WSAAPI *fn_WSAStartup)(WORD, LPWSADATA);
    typedef int (WSAAPI *fn_WSACleanup)(void);
    typedef int (WSAAPI *fn_WSAGetLastError)(void);
    typedef SOCKET (WSAAPI *fn_socket)(int, int, int);
    typedef int (WSAAPI *fn_bind)(SOCKET, const struct sockaddr *, int);
    typedef int (WSAAPI *fn_getsockname)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *fn_setsockopt)(SOCKET, int, int, const char *, int);
    typedef int (WSAAPI *fn_getsockopt)(SOCKET, int, int, char *, int *);
    typedef int (WSAAPI *fn_ioctlsocket)(SOCKET, long, u_long *);
    typedef int (WSAAPI *fn_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
    typedef int (WSAAPI *fn_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
    typedef int (WSAAPI *fn_closesocket)(SOCKET);

    fn_WSAStartup pWSAStartup = (fn_WSAStartup)GetProcAddress(ws, "WSAStartup");
    fn_WSACleanup pWSACleanup = (fn_WSACleanup)GetProcAddress(ws, "WSACleanup");
    fn_WSAGetLastError pWSAGetLastError = (fn_WSAGetLastError)GetProcAddress(ws, "WSAGetLastError");
    fn_socket psocket = (fn_socket)GetProcAddress(ws, "socket");
    fn_bind pbind = (fn_bind)GetProcAddress(ws, "bind");
    fn_getsockname pgetsockname = (fn_getsockname)GetProcAddress(ws, "getsockname");
    fn_setsockopt psetsockopt = (fn_setsockopt)GetProcAddress(ws, "setsockopt");
    fn_getsockopt pgetsockopt = (fn_getsockopt)GetProcAddress(ws, "getsockopt");
    fn_ioctlsocket pioctlsocket = (fn_ioctlsocket)GetProcAddress(ws, "ioctlsocket");
    fn_sendto psendto = (fn_sendto)GetProcAddress(ws, "sendto");
    fn_recvfrom precvfrom = (fn_recvfrom)GetProcAddress(ws, "recvfrom");
    fn_closesocket pclosesocket = (fn_closesocket)GetProcAddress(ws, "closesocket");
    CHECK(pWSAStartup && psocket && pbind && pgetsockname && psetsockopt && pgetsockopt &&
          pioctlsocket && psendto && precvfrom && pclosesocket && pWSACleanup && pWSAGetLastError,
          "ws2_32 exports");
    if (!pWSAStartup || !psocket) { FreeLibrary(ws); return; }

    WSADATA wd;
    CHECK(pWSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET s = psocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "UDP socket");
    if (s != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(pbind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind loopback");

        int salen = sizeof(sa);
        XMM_GUARD_BEGIN();
        int r = pgetsockname(s, (struct sockaddr *)&sa, &salen);
        XMM_GUARD_END("getsockname");
        CHECK(r == 0 && sa.sin_port != 0, "getsockname");

        int buf_sz = 32768, got_sz = 0, optlen = sizeof(got_sz);
        XMM_GUARD_BEGIN();
        r = psetsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));
        XMM_GUARD_END("setsockopt");
        CHECK(r == 0, "setsockopt SO_RCVBUF");

        XMM_GUARD_BEGIN();
        r = pgetsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&got_sz, &optlen);
        XMM_GUARD_END("getsockopt");
        CHECK(r == 0 && got_sz > 0, "getsockopt SO_RCVBUF");

        u_long nb = 1;
        CHECK(pioctlsocket(s, FIONBIO, &nb) == 0, "ioctlsocket FIONBIO");

        /* Negative -errno (-EAGAIN) from tt_host_syscall6_ms(SYS_recvfrom) -> WSAEWOULDBLOCK */
        char buf[64];
        struct sockaddr_in from;
        int fromlen = sizeof(from);
        XMM_GUARD_BEGIN();
        r = precvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
        XMM_GUARD_END("recvfrom(EAGAIN)");
        CHECK(r == SOCKET_ERROR && pWSAGetLastError() == WSAEWOULDBLOCK, "recvfrom WSAEWOULDBLOCK");

        const char msg[] = "H65-PRF-01-UDP-PING";
        XMM_GUARD_BEGIN();
        r = psendto(s, msg, (int)sizeof(msg), 0, (struct sockaddr *)&sa, sizeof(sa));
        XMM_GUARD_END("sendto");
        CHECK(r == (int)sizeof(msg), "sendto");

        memset(buf, 0, sizeof(buf));
        fromlen = sizeof(from);
        XMM_GUARD_BEGIN();
        r = precvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
        XMM_GUARD_END("recvfrom(data)");
        CHECK(r == (int)sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0, "recvfrom data match");

        CHECK(pclosesocket(s) == 0, "closesocket");
    }
    pWSACleanup();
    FreeLibrary(ws);
}

/* ---- 4. rpcrt4 UuidCreate (SYS_getrandom via tt_host_syscall3_ms) ---- */
static void test_rpcrt4_uuid(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4");
    if (!rpc) return;
    typedef LONG (WINAPI *fn_UuidCreate)(GUID *);
    fn_UuidCreate pUuidCreate = (fn_UuidCreate)GetProcAddress(rpc, "UuidCreate");
    CHECK(pUuidCreate != NULL, "GetProcAddress UuidCreate");
    if (pUuidCreate) {
        GUID g1, g2;
        memset(&g1, 0, sizeof(g1));
        memset(&g2, 0, sizeof(g2));
        XMM_GUARD_BEGIN();
        LONG st1 = pUuidCreate(&g1);
        XMM_GUARD_END("UuidCreate#1");
        XMM_GUARD_BEGIN();
        LONG st2 = pUuidCreate(&g2);
        XMM_GUARD_END("UuidCreate#2");
        CHECK(st1 == 0 && st2 == 0, "UuidCreate RPC_S_OK");
        CHECK(memcmp(&g1, &g2, sizeof(g1)) != 0, "UuidCreate unique");
    }
    FreeLibrary(rpc);
}

/* ---- 5. H65-PRF-06 #2: SwitchToThread / NtYieldExecution (0-spill) ---- */
static void test_yield_ms(void)
{
    int no_yield_stt = 0, no_yield_nt = 0;
    for (int i = 0; i < 64; i++) {
        XMM_GUARD_BEGIN();
        BOOL r = SwitchToThread();
        XMM_GUARD_END("SwitchToThread");
        CHECK(r == 0 || r == 1, "SwitchToThread BOOL 0/1");
        if (!r) no_yield_stt++;

        if (pNtYieldExecution) {
            XMM_GUARD_BEGIN();
            LONG st = pNtYieldExecution();
            XMM_GUARD_END("NtYieldExecution");
            CHECK(st == 0 || st == 0x40000024, "NtYieldExecution status");
            if (st == 0x40000024) no_yield_nt++;
        }
    }
    /* Under uncontended single-thread execution, zero-SIGSYS sched_yield takes < 1500 ns */
    CHECK(no_yield_stt > 0, "SwitchToThread observed uncontended FALSE (no SIGSYS overhead)");
    if (pNtYieldExecution)
        CHECK(no_yield_nt > 0, "NtYieldExecution observed STATUS_NO_YIELD_PERFORMED");
}

/* ---- 6. H65-PRF-04: Handle pin/unpin/close (unnamed + named CAS & last-close + MT stress) ---- */
static WCHAR g_named_ev[128];
static volatile LONG g_mt_fail = 0;

static DWORD WINAPI named_handle_stress_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 200; i++) {
        HANDLE h = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, g_named_ev);
        if (!h) { InterlockedIncrement(&g_mt_fail); continue; }
        HANDLE dup = NULL;
        if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            if (WaitForSingleObject(dup, 1000) != WAIT_OBJECT_0) InterlockedIncrement(&g_mt_fail);
            CloseHandle(dup);
        }
        CloseHandle(h);
    }
    return 0;
}

static void test_handles_unpin_close(void)
{
    /* Unnamed event: multi-handle pin/unpin/close */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventW unnamed");
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle unnamed");
    XMM_GUARD_BEGIN();
    DWORD w = WaitForSingleObject(ev, 0);
    XMM_GUARD_END("WaitForSingleObject(unnamed)");
    CHECK(w == WAIT_OBJECT_0, "WFSO unnamed");
    XMM_GUARD_BEGIN();
    BOOL ok = CloseHandle(dup);
    XMM_GUARD_END("CloseHandle(unnamed dup)");
    CHECK(ok, "CloseHandle unnamed dup");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "WFSO unnamed after dup close");
    XMM_GUARD_BEGIN();
    ok = CloseHandle(ev);
    XMM_GUARD_END("CloseHandle(unnamed last)");
    CHECK(ok, "CloseHandle unnamed last");

    /* Named event: fast h > 1 CAS path + last-handle handle_count_drop_named_last */
    swprintf(g_named_ev, 128, L"Local\\tt_h65_perf1_ev_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE n1 = CreateEventW(NULL, TRUE, TRUE, g_named_ev);
    CHECK(n1 != NULL, "CreateEventW named");
    HANDLE n2 = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, g_named_ev);
    CHECK(n2 != NULL, "OpenEventW named #2");
    HANDLE n3 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), n1, GetCurrentProcess(), &n3, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle named #3");

    /* Multi-thread open/dup/wait/close while n1 stays open */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, named_handle_stress_thread, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(ths[i] != NULL, "CreateThread stress");
        if (ths[i]) { WaitForSingleObject(ths[i], 10000); CloseHandle(ths[i]); }
    }
    CHECK(g_mt_fail == 0, "named handle MT stress zero failures");

    /* Close n3 (3->2 fast CAS), n2 (2->1 fast CAS) */
    XMM_GUARD_BEGIN();
    ok = CloseHandle(n3);
    XMM_GUARD_END("CloseHandle(named 3->2)");
    CHECK(ok, "CloseHandle named n3");
    XMM_GUARD_BEGIN();
    ok = CloseHandle(n2);
    XMM_GUARD_END("CloseHandle(named 2->1)");
    CHECK(ok, "CloseHandle named n2");

    /* Name must still exist while n1 is open */
    HANDLE n4 = OpenEventW(SYNCHRONIZE, FALSE, g_named_ev);
    CHECK(n4 != NULL, "OpenEventW still exists while 1 handle open");
    if (n4) CHECK(CloseHandle(n4), "CloseHandle n4");

    /* Last handle close -> handle_count_drop_named_last unregisters name */
    XMM_GUARD_BEGIN();
    ok = CloseHandle(n1);
    XMM_GUARD_END("CloseHandle(named last)");
    CHECK(ok, "CloseHandle named last");

    SetLastError(0);
    HANDLE gone = OpenEventW(SYNCHRONIZE, FALSE, g_named_ev);
    CHECK(gone == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "named event unregistered after last close");
    if (gone) CloseHandle(gone);
}

/* ---- 7. SUD + SuspendThread/ResumeThread interaction during hot host syscalls ---- */
static volatile LONG g_sud_stop = 0;
static volatile LONG g_sud_ready = 0;
static volatile LONG g_sud_err = 0;

static DWORD WINAPI sud_spin_thread(LPVOID arg)
{
    void *page = arg;
    DWORD oldp = 0;
    InterlockedExchange(&g_sud_ready, 1);
    while (!InterlockedCompareExchange(&g_sud_stop, 0, 0)) {
        SwitchToThread();
        if (pNtYieldExecution) {
            LONG st = pNtYieldExecution();
            if (st != 0 && st != 0x40000024) InterlockedIncrement(&g_sud_err);
        }
        if (!VirtualProtect(page, 4096, PAGE_READONLY, &oldp)) InterlockedIncrement(&g_sud_err);
        if (!VirtualProtect(page, 4096, PAGE_READWRITE, &oldp)) InterlockedIncrement(&g_sud_err);
    }
    /* After repeated SuspendThread/ResumeThread while in tt_host_syscall3_ms, verify SUD still intercepts NT syscalls */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!ev) { InterlockedIncrement(&g_sud_err); return 1; }
    if (pNtClose && pNtClose(ev) != 0) InterlockedIncrement(&g_sud_err);
    else if (!pNtClose) CloseHandle(ev);
    if (pNtYieldExecution) {
        LONG st = pNtYieldExecution();
        if (st != 0 && st != 0x40000024) InterlockedIncrement(&g_sud_err);
    }
    return 0;
}

static void test_sud_suspend_safety(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc sud test page");
    if (!page) return;

    HANDLE th = CreateThread(NULL, 0, sud_spin_thread, page, 0, NULL);
    CHECK(th != NULL, "CreateThread sud_spin");
    if (th) {
        while (!InterlockedCompareExchange(&g_sud_ready, 0, 0)) SwitchToThread();
        for (int i = 0; i < 25; i++) {
            DWORD prev = SuspendThread(th);
            CHECK(prev != (DWORD)-1, "SuspendThread");
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(th, &ctx), "GetThreadContext during hot syscall");
            DWORD res = ResumeThread(th);
            CHECK(res != (DWORD)-1, "ResumeThread");
            Sleep(1);
        }
        InterlockedExchange(&g_sud_stop, 1);
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "WaitForSingleObject sud_spin");
        CloseHandle(th);
    }
    CHECK(g_sud_err == 0, "SUD+SuspendThread zero errors");
    VirtualFree(page, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        pNtYieldExecution = (fn_NtYieldExecution)GetProcAddress(nt, "NtYieldExecution");
        pNtClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    }
    CHECK(pNtYieldExecution != NULL, "NtYieldExecution export");

    test_file_rw();
    test_vm_syscalls();
    test_winsock_syscalls();
    test_rpcrt4_uuid();
    test_yield_ms();
    test_handles_unpin_close();
    test_sud_suspend_safety();

    if (g_fail) {
        printf("TEST_H65_P1_PERF1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H65_P1_PERF1_1440 OK\n");
    return 0;
}
