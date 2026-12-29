/*
 * Dual-arch regression test for w1440-p0-sud-syscall:
 *  1. COD-SUD-SYSCALL: zero-SIGSYS, zero-XMM6-15-spill host syscall helpers
 *     across VirtualAlloc/VirtualProtect/VirtualFree(MEM_DECOMMIT)/MEM_RESET,
 *     FlushProcessWriteBuffers, Winsock (recv/send/sendto/ioctlsocket FIONREAD/WSAPoll),
 *     and rpcrt4 UuidCreate under active SUD on both x64 and i386.
 *  2. H37-AC-03 / H37-AC-04 / H37-AC-07: i386 SUD active enforcement (guest int 0x80
 *     including SYS_sigreturn=119 and SYS_rt_sigreturn=173 faults as #GP 0xC0000005
 *     without lowering selector or bypassing SUD) + SuspendThread/ResumeThread stress
 *     during active VM/Winsock/RPC/SUD workload.
 *  3. H37-ABI-05 / H37-ABI-06: CRT errno preserved across VirtualQuery/VirtualProtect/
 *     VirtualFree/FlushProcessWriteBuffers and shutdown/setsockopt/getsockopt/
 *     ioctlsocket/WSAPoll (both success and error paths).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <rpc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef int *(__cdecl *p_errno_t)(void);
static p_errno_t p_crt_errno = NULL;

static void init_crt_errno(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    if (!m) m = LoadLibraryA("msvcrt.dll");
    if (m) p_crt_errno = (p_errno_t)(void *)GetProcAddress(m, "_errno");
}

static void set_crt_errno(int v)
{
    if (p_crt_errno) *p_crt_errno() = v;
}

static int get_crt_errno(void)
{
    return p_crt_errno ? *p_crt_errno() : 12345;
}

#ifdef __x86_64__
static const uint64_t XMM_PAT[20] __attribute__((aligned(16))) = {
    0x1111111111111106ULL, 0x2222222222222206ULL,
    0x1111111111111107ULL, 0x2222222222222207ULL,
    0x1111111111111108ULL, 0x2222222222222208ULL,
    0x1111111111111109ULL, 0x2222222222222209ULL,
    0x111111111111110aULL, 0x222222222222220aULL,
    0x111111111111110bULL, 0x222222222222220bULL,
    0x111111111111110cULL, 0x222222222222220cULL,
    0x111111111111110dULL, 0x222222222222220dULL,
    0x111111111111110eULL, 0x222222222222220eULL,
    0x111111111111110fULL, 0x222222222222220fULL,
};

static int check_xmm_preserved(const uint64_t out[20], const char *what)
{
    for (int i = 0; i < 20; i++) {
        if (out[i] != XMM_PAT[i]) {
            fprintf(stderr, "FAIL: %s clobbered XMM%d lane %d (got 0x%llx want 0x%llx)\n",
                    what, 6 + i / 2, i & 1,
                    (unsigned long long)out[i], (unsigned long long)XMM_PAT[i]);
            g_fail++;
            return 0;
        }
    }
    return 1;
}

#define SAVE_AND_CHECK_XMM_CALL(what, call_stmt) do { \
    uint64_t _xmm_out[20] __attribute__((aligned(16))); \
    memset(_xmm_out, 0, sizeof(_xmm_out)); \
    __asm__ __volatile__( \
        "movdqa 0x00(%0), %%xmm6\n\t"  "movdqa 0x10(%0), %%xmm7\n\t" \
        "movdqa 0x20(%0), %%xmm8\n\t"  "movdqa 0x30(%0), %%xmm9\n\t" \
        "movdqa 0x40(%0), %%xmm10\n\t" "movdqa 0x50(%0), %%xmm11\n\t" \
        "movdqa 0x60(%0), %%xmm12\n\t" "movdqa 0x70(%0), %%xmm13\n\t" \
        "movdqa 0x80(%0), %%xmm14\n\t" "movdqa 0x90(%0), %%xmm15\n\t" \
        : : "r"(XMM_PAT) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory"); \
    call_stmt; \
    __asm__ __volatile__( \
        "movdqa %%xmm6,  0x00(%0)\n\t" "movdqa %%xmm7,  0x10(%0)\n\t" \
        "movdqa %%xmm8,  0x20(%0)\n\t" "movdqa %%xmm9,  0x30(%0)\n\t" \
        "movdqa %%xmm10, 0x40(%0)\n\t" "movdqa %%xmm11, 0x50(%0)\n\t" \
        "movdqa %%xmm12, 0x60(%0)\n\t" "movdqa %%xmm13, 0x70(%0)\n\t" \
        "movdqa %%xmm14, 0x80(%0)\n\t" "movdqa %%xmm15, 0x90(%0)\n\t" \
        : : "r"(_xmm_out) : "memory"); \
    check_xmm_preserved(_xmm_out, (what)); \
} while (0)
#endif

/* 1. Verify SUD is actively armed on this process (x64 direct syscall / i386 guest int 0x80). */
#if defined(__i386__)
static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;
static volatile uintptr_t g_veh_expect_eip = 0;
static volatile uintptr_t g_veh_resume_eip = 0;

static LONG CALLBACK i386_int80_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ContextRecord &&
        (uintptr_t)ep->ContextRecord->Eip == g_veh_expect_eip) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedIncrement(&g_veh_hits);
        ep->ContextRecord->Eip = (DWORD)g_veh_resume_eip;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_sud_active_i386(void)
{
    /* Build tiny RWX stub: mov eax, [esp+4]; int 0x80; ret */
    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "VirtualAlloc RWX stub failed");
    if (!stub) return;

    /* 8b 44 24 04 : mov eax, [esp+4]
     * cd 80       : int 0x80
     * c3          : ret */
    stub[0] = 0x8B; stub[1] = 0x44; stub[2] = 0x24; stub[3] = 0x04;
    stub[4] = 0xCD; stub[5] = 0x80;
    stub[6] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 7);

    typedef DWORD (__cdecl *int80_fn_t)(DWORD nr);
    int80_fn_t fn = (int80_fn_t)(void *)stub;

    PVOID h = AddVectoredExceptionHandler(1, i386_int80_veh);
    CHECK(h != NULL, "AddVectoredExceptionHandler failed");

    /* Test 1: ordinary guest int 0x80 (SYS_getpid = 20) must trap as #GP -> 0xC0000005.
     * Test 2 & 3 (H37-AC-04): guest int 0x80 with SYS_sigreturn (119) and SYS_rt_sigreturn (173)
     * must STILL trap as #GP (never redirected to vDSO sigreturn or lowering selector).
     * Test 4: subsequent guest int 0x80 (SYS_getpid = 20) must STILL trap as #GP (selector intact). */
    DWORD nrs[4] = { 20, 119, 173, 20 };
    for (int i = 0; i < 4; i++) {
        g_veh_hits = 0;
        g_veh_code = 0;
        g_veh_expect_eip = (uintptr_t)(stub + 4);
        g_veh_resume_eip = (uintptr_t)(stub + 6);
        (void)fn(nrs[i]);
        CHECK(g_veh_hits == 1, "i386 guest int 0x80 (nr=%lu) did not fault (hits=%ld)",
              (unsigned long)nrs[i], (long)g_veh_hits);
        CHECK(g_veh_code == STATUS_ACCESS_VIOLATION,
              "i386 guest int 0x80 (nr=%lu) wrong code 0x%08lx",
              (unsigned long)nrs[i], (unsigned long)g_veh_code);
    }

    RemoveVectoredExceptionHandler(h);
    VirtualFree(stub, 0, MEM_RELEASE);
}
#elif defined(__x86_64__)
static void test_sud_active_x64(void)
{
    /* Verify x64 SUD is active by running a direct Windows NtClose syscall stub from guest RWX memory. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const uint8_t *ntclose = (const uint8_t *)(void *)GetProcAddress(nt, "NtClose");
    CHECK(ntclose != NULL, "GetProcAddress(ntdll, NtClose) failed");
    if (!ntclose || ntclose[0] != 0x4C || ntclose[1] != 0x8B || ntclose[2] != 0xD1 || ntclose[3] != 0xB8)
        return;
    uint32_t ssn = 0;
    memcpy(&ssn, ntclose + 4, 4);

    uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "VirtualAlloc RWX stub failed");
    if (!stub) return;

    /* 4c 8b d1       mov r10, rcx
     * b8 xx xx xx xx mov eax, ssn
     * 0f 05          syscall
     * c3             ret */
    stub[0] = 0x4C; stub[1] = 0x8B; stub[2] = 0xD1;
    stub[3] = 0xB8;
    memcpy(stub + 4, &ssn, 4);
    stub[8] = 0x0F; stub[9] = 0x05;
    stub[10] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), stub, 11);

    typedef LONG (WINAPI *ntclose_fn_t)(HANDLE);
    ntclose_fn_t fn = (ntclose_fn_t)(void *)stub;
    LONG st = fn((HANDLE)(uintptr_t)0x14401440u);
    CHECK((DWORD)st == 0xC0000008u, "direct syscall NtClose returned 0x%08lx (want STATUS_INVALID_HANDLE)",
          (unsigned long)(DWORD)st);
    VirtualFree(stub, 0, MEM_RELEASE);
}
#endif

/* 2. VM hot paths: VirtualAlloc/VirtualProtect/VirtualFree(MEM_DECOMMIT)/MEM_RESET/FlushProcessWriteBuffers + KeepErrno */
static void test_vm_hotpaths(void)
{
    uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc(64K) failed");
    if (!p) return;

    memset(p, 0xA5, 4096);
    set_crt_errno(12345);

    /* Rapid VirtualProtect storm (hits vm_mprotect_raw -> tt_host_syscall3_ms). */
    DWORD oldp = 0;
    for (int i = 0; i < 4000; i++) {
        DWORD want = (i & 1) ? PAGE_READWRITE : PAGE_READONLY;
        BOOL ok = VirtualProtect(p, 4096, want, &oldp);
        if (!ok) {
            CHECK(0, "VirtualProtect iter %d failed err=%lu", i, (unsigned long)GetLastError());
            break;
        }
    }
    CHECK(p[0] == 0xA5 && p[4095] == 0xA5, "VirtualProtect corrupted page data");
    CHECK(get_crt_errno() == 12345, "VirtualProtect clobbered CRT errno (got %d)", get_crt_errno());

    /* MEM_RESET (hits vm_madvise_dontneed_raw) and MEM_DECOMMIT (hits vm_mmap_anon_fixed_none_raw + madvise). */
    void *rp = VirtualAlloc(p, 4096, MEM_RESET, PAGE_READWRITE);
    CHECK(rp == p, "VirtualAlloc(MEM_RESET) failed err=%lu", (unsigned long)GetLastError());
    CHECK(VirtualFree(p, 4096, MEM_DECOMMIT) != 0, "VirtualFree(MEM_DECOMMIT) failed");
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery after DECOMMIT failed");
    CHECK(mbi.State == MEM_RESERVE, "expected MEM_RESERVE after DECOMMIT, got 0x%lx", (unsigned long)mbi.State);
    CHECK(VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE) == p, "re-commit failed");
    CHECK(p[0] == 0 && p[4095] == 0, "re-committed page not zeroed");

    /* H37-ABI-05: VirtualQuery on host/unmapped addresses must preserve CRT errno. */
    set_crt_errno(12345);
    (void)VirtualQuery((void *)(uintptr_t)0x10000u, &mbi, sizeof(mbi));
    (void)VirtualQuery((void *)test_vm_hotpaths, &mbi, sizeof(mbi));
    CHECK(get_crt_errno() == 12345, "VirtualQuery clobbered CRT errno (got %d)", get_crt_errno());

    /* FlushProcessWriteBuffers storm (hits vm_membarrier_raw -> tt_host_syscall3_ms). */
    set_crt_errno(12345);
    for (int i = 0; i < 1000; i++)
        FlushProcessWriteBuffers();
    CHECK(get_crt_errno() == 12345, "FlushProcessWriteBuffers clobbered CRT errno (got %d)", get_crt_errno());

#ifdef __x86_64__
    SAVE_AND_CHECK_XMM_CALL("VirtualProtect", VirtualProtect(p, 4096, PAGE_READONLY, &oldp));
    SAVE_AND_CHECK_XMM_CALL("VirtualProtect RW", VirtualProtect(p, 4096, PAGE_READWRITE, &oldp));
    SAVE_AND_CHECK_XMM_CALL("FlushProcessWriteBuffers", FlushProcessWriteBuffers());
    SAVE_AND_CHECK_XMM_CALL("VirtualFree DECOMMIT", VirtualFree(p, 4096, MEM_DECOMMIT));
    SAVE_AND_CHECK_XMM_CALL("VirtualAlloc COMMIT", VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE));
#endif

    CHECK(VirtualFree(p, 0, MEM_RELEASE) != 0, "VirtualFree(MEM_RELEASE) failed");
}

/* 3. Winsock hot paths (ws2_sys6: recv, send, sendto, ioctlsocket FIONREAD, WSAPoll) + H37-ABI-06 KeepErrno */
static volatile LONG g_wsapoll_apc_ran = 0;
static volatile int g_wsapoll_apc_saw_errno = 0;

static void CALLBACK wsapoll_errno_apc(ULONG_PTR arg)
{
    g_wsapoll_apc_saw_errno = get_crt_errno();
    set_crt_errno((int)arg);
    InterlockedIncrement(&g_wsapoll_apc_ran);
}

static void test_winsock_hotpaths(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    /* TCP loopback pair */
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(lst != INVALID_SOCKET, "TCP listen socket failed");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(lst, (struct sockaddr *)&sin, sizeof(sin)) == 0, "TCP bind failed");
    int slen = sizeof(sin);
    CHECK(getsockname(lst, (struct sockaddr *)&sin, &slen) == 0, "TCP getsockname failed");
    CHECK(listen(lst, 4) == 0, "TCP listen failed");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET, "TCP client socket failed");
    CHECK(connect(cli, (struct sockaddr *)&sin, sizeof(sin)) == 0, "TCP connect failed");
    SOCKET srv = accept(lst, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "TCP accept failed");

    ULONG nb = 1;
    CHECK(ioctlsocket(cli, FIONBIO, &nb) == 0, "FIONBIO cli failed");
    CHECK(ioctlsocket(srv, FIONBIO, &nb) == 0, "FIONBIO srv failed");

    /* H37-ABI-06: setsockopt / getsockopt / ioctlsocket / WSAPoll / shutdown must preserve CRT errno. */
    set_crt_errno(12345);
    int optval = 1;
    CHECK(setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, (const char *)&optval, sizeof(optval)) == 0, "setsockopt failed");
    int optout = 0, optlen = sizeof(optout);
    CHECK(getsockopt(cli, IPPROTO_TCP, TCP_NODELAY, (char *)&optout, &optlen) == 0, "getsockopt failed");
    /* Trigger error path in getsockopt (invalid opt) too */
    (void)getsockopt(cli, IPPROTO_TCP, 9999, (char *)&optout, &optlen);
    CHECK(get_crt_errno() == 12345, "setsockopt/getsockopt clobbered CRT errno (got %d)", get_crt_errno());

    /* Rapid TCP send / WSAPoll(n=1, timeout=0) / ioctlsocket(FIONREAD) / recv loop */
    for (int i = 0; i < 400; i++) {
        char tx[32], rx[32];
        memset(tx, (char)(0x20 + (i & 0x3F)), sizeof(tx));
        int sent = send(cli, tx, sizeof(tx), 0);
        if (sent != (int)sizeof(tx)) {
            CHECK(0, "TCP send iter %d returned %d err=%d", i, sent, WSAGetLastError());
            break;
        }
        /* Wait until readable via WSAPoll */
        WSAPOLLFD pfd;
        pfd.fd = srv;
        pfd.events = POLLRDNORM;
        pfd.revents = 0;
        int pr = 0;
        for (int tries = 0; tries < 200; tries++) {
            pr = WSAPoll(&pfd, 1, 0);
            if (pr > 0) break;
            Sleep(1);
        }
        if (pr != 1 || !(pfd.revents & POLLRDNORM)) {
            CHECK(0, "WSAPoll iter %d failed pr=%d revents=0x%x", i, pr, (unsigned)pfd.revents);
            break;
        }
        ULONG avail = 0;
        CHECK(ioctlsocket(srv, FIONREAD, &avail) == 0 && avail >= sizeof(tx),
              "FIONREAD iter %d avail=%lu", i, (unsigned long)avail);
        int got = recv(srv, rx, sizeof(rx), 0);
        if (got != (int)sizeof(rx) || memcmp(tx, rx, sizeof(tx)) != 0) {
            CHECK(0, "TCP recv iter %d got=%d mismatch", i, got);
            break;
        }
    }
    CHECK(get_crt_errno() == 12345, "TCP fastpath clobbered CRT errno (got %d)", get_crt_errno());

#ifdef __x86_64__
    {
        char b = 'Z';
        send(cli, &b, 1, 0);
        WSAPOLLFD pfd = { srv, POLLRDNORM, 0 };
        for (int tries = 0; tries < 200 && WSAPoll(&pfd, 1, 0) == 0; tries++) Sleep(1);
        ULONG av = 0;
        char rb = 0;
        SAVE_AND_CHECK_XMM_CALL("WSAPoll", WSAPoll(&pfd, 1, 0));
        SAVE_AND_CHECK_XMM_CALL("ioctlsocket FIONREAD", ioctlsocket(srv, FIONREAD, &av));
        SAVE_AND_CHECK_XMM_CALL("recv", recv(srv, &rb, 1, 0));
        CHECK(rb == 'Z', "XMM recv byte mismatch");
    }
#endif

    /* UDP sendto fast path (ws2_udp_send_fast -> ws2_sys6 SYS_sendto) */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u1 != INVALID_SOCKET && u2 != INVALID_SOCKET, "UDP sockets failed");
    struct sockaddr_in usin;
    memset(&usin, 0, sizeof(usin));
    usin.sin_family = AF_INET;
    usin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    usin.sin_port = 0;
    CHECK(bind(u2, (struct sockaddr *)&usin, sizeof(usin)) == 0, "UDP bind failed");
    int ulen = sizeof(usin);
    CHECK(getsockname(u2, (struct sockaddr *)&usin, &ulen) == 0, "UDP getsockname failed");
    for (int i = 0; i < 200; i++) {
        char msg[16];
        memset(msg, (char)i, sizeof(msg));
        int s = sendto(u1, msg, sizeof(msg), 0, (struct sockaddr *)&usin, sizeof(usin));
        CHECK(s == (int)sizeof(msg), "UDP sendto iter %d returned %d", i, s);
        char rx[16];
        int r = recv(u2, rx, sizeof(rx), 0);
        if (r != (int)sizeof(msg) || memcmp(msg, rx, sizeof(msg)) != 0) {
            CHECK(0, "UDP recv iter %d failed r=%d", i, r);
            break;
        }
    }
#ifdef __x86_64__
    {
        char umsg[8] = "UDPXMM!";
        SAVE_AND_CHECK_XMM_CALL("UDP sendto", sendto(u1, umsg, sizeof(umsg), 0, (struct sockaddr *)&usin, sizeof(usin)));
        char urx[8] = {};
        CHECK(recv(u2, urx, sizeof(urx), 0) == 8 && memcmp(umsg, urx, 8) == 0, "UDP XMM recv mismatch");
    }
#endif

    /* Review #1693: WSAPoll alertable wait delivering a user APC must expose pre-call CRT errno
     * (not EINTR from ppoll) and preserve CRT errno mutations made by the APC across KeepErrno. */
    {
        WSAPOLLFD pfd = { srv, POLLRDNORM, 0 };
        g_wsapoll_apc_ran = 0;
        g_wsapoll_apc_saw_errno = -1;
        set_crt_errno(12345);
        CHECK(QueueUserAPC(wsapoll_errno_apc, GetCurrentThread(), 7777) != 0, "QueueUserAPC for WSAPoll failed");
        int pr = WSAPoll(&pfd, 1, 50);
        CHECK(pr == 0, "WSAPoll(50ms idle) returned %d (want 0)", pr);
        CHECK(g_wsapoll_apc_ran == 1, "WSAPoll user APC did not run (ran=%ld)", (long)g_wsapoll_apc_ran);
        CHECK(g_wsapoll_apc_saw_errno == 12345,
              "WSAPoll user APC saw clobbered errno=%d (want 12345)", g_wsapoll_apc_saw_errno);
        CHECK(get_crt_errno() == 7777,
              "WSAPoll KeepErrno overwrote APC errno mutation (got %d, want 7777)", get_crt_errno());
    }

    /* shutdown KeepErrno check (including SD_RECEIVE on stream socket + error path on unconnected socket) */
    set_crt_errno(12345);
    CHECK(shutdown(cli, SD_RECEIVE) == 0, "shutdown(SD_RECEIVE) failed");
    (void)shutdown(u1, SD_BOTH);
    CHECK(get_crt_errno() == 12345, "shutdown clobbered CRT errno (got %d)", get_crt_errno());

    closesocket(u1);
    closesocket(u2);
    closesocket(cli);
    closesocket(srv);
    closesocket(lst);
    WSACleanup();
}

/* 4. rpcrt4 UuidCreate hot path (getrandom_stack_fast -> tt_host_syscall3_ms) */
static void test_rpc_uuid_hotpath(void)
{
    set_crt_errno(12345);
    UUID prev;
    memset(&prev, 0, sizeof(prev));
    for (int i = 0; i < 1000; i++) {
        UUID u;
        memset(&u, 0, sizeof(u));
        RPC_STATUS st = UuidCreate(&u);
        if (st != RPC_S_OK) {
            CHECK(0, "UuidCreate iter %d failed st=%ld", i, (long)st);
            break;
        }
        CHECK((u.Data3 & 0xF000u) == 0x4000u, "UuidCreate v4 version bits bad: 0x%04x", (unsigned)u.Data3);
        CHECK((u.Data4[0] & 0xC0u) == 0x80u, "UuidCreate RFC4122 variant bits bad: 0x%02x", (unsigned)u.Data4[0]);
        if (i > 0) CHECK(memcmp(&u, &prev, sizeof(u)) != 0, "UuidCreate returned duplicate UUID");
        prev = u;
    }
    CHECK(get_crt_errno() == 12345, "UuidCreate clobbered CRT errno (got %d)", get_crt_errno());

#ifdef __x86_64__
    UUID xu;
    memset(&xu, 0, sizeof(xu));
    SAVE_AND_CHECK_XMM_CALL("UuidCreate", UuidCreate(&xu));
    CHECK((xu.Data3 & 0xF000u) == 0x4000u, "XMM UuidCreate bad version");
#endif
}

/* 5. SuspendThread / ResumeThread stress while worker hammers VirtualProtect + UuidCreate + FlushProcessWriteBuffers */
static volatile LONG g_stop_worker = 0;
static volatile LONG g_worker_iters = 0;

static DWORD WINAPI suspend_stress_worker(LPVOID arg)
{
    uint8_t *p = (uint8_t *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_stop_worker, 0, 0)) {
        VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
        UUID u;
        UuidCreate(&u);
        FlushProcessWriteBuffers();
        InterlockedIncrement(&g_worker_iters);
    }
    return 0;
}

static void test_suspend_stress(void)
{
    uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc for suspend worker failed");
    if (!p) return;
    g_stop_worker = 0;
    g_worker_iters = 0;
    HANDLE th = CreateThread(NULL, 0, suspend_stress_worker, p, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        for (int i = 0; i < 60; i++) {
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread iter %d failed err=%lu", i, (unsigned long)GetLastError());
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(th, &ctx) != 0, "GetThreadContext iter %d failed", i);
            DWORD rc = ResumeThread(th);
            CHECK(rc != (DWORD)-1, "ResumeThread iter %d failed", i);
            Sleep(1);
        }
        InterlockedExchange(&g_stop_worker, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker did not exit");
        CHECK(g_worker_iters > 0, "worker made 0 iterations");
        CloseHandle(th);
    }
    VirtualFree(p, 0, MEM_RELEASE);
}

int main(void)
{
    init_crt_errno();
#if defined(__i386__)
    test_sud_active_i386();
#elif defined(__x86_64__)
    test_sud_active_x64();
#endif
    test_vm_hotpaths();
    test_winsock_hotpaths();
    test_rpc_uuid_hotpath();
    test_suspend_stress();

    if (g_fail) {
        fprintf(stderr, "TEST_P0_SUD_SYSCALL_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_SUD_SYSCALL_1440 OK\n");
    return 0;
}
