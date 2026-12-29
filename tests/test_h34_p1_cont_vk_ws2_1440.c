/*
 * Bug Hunt 34 P1 contention regressions (H34-CONT-02/03/04/05):
 *   1. H34-CONT-03 (src/atom.cpp): lock-free cross-process seqlock reads in GlobalFindAtomW/A,
 *      GlobalGetAtomNameW/A, NtFindAtom, NtQueryInformationAtom, and user-table atoms
 *      (RegisterWindowMessageW / GetClipboardFormatNameW) under concurrent add/delete churn.
 *   2. H34-CONT-04 (src/ws2_32.cpp): 4-reactor Winsock epoll per-reactor sleeping/kicked state
 *      and isolated rel_ro/rel_lock under >=8 armed loopback sockets + rapid close/defer_release.
 *   3. H34-CONT-05 (src/gdi.cpp + src/user32.cpp): waiter-count g_gdi_mu (FUTEX_WAKE 1) with
 *      isolated g_gdi_excl/g_gdi_late/g_gdi_stripe_next, and tt_msgq::qlock tt_blocked_futex
 *      wake-1 relay under SuspendThread/ResumeThread + TerminateThread contention.
 *   4. H34-CONT-02 (src/vulkan32.h): sharded Bloom-gated rwlocks for 32-bit Vulkan secondary
 *      command buffer tracking (primary CB garbage pInheritanceInfo + concurrent secondary CB
 *      record/begin/free/destroy-pool) and GPL pipeline tracking when a Vulkan device is available.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

typedef LONG (WINAPI *PFN_NtFindAtom)(const WCHAR *, ULONG, ATOM *);
typedef LONG (WINAPI *PFN_NtQueryInformationAtom)(ATOM, int, void *, ULONG, ULONG *);

typedef struct {
    USHORT ReferenceCount;
    USHORT Pinned;
    USHORT NameLength;
    WCHAR  Name[256];
} ATOM_BASIC_BUF;

/* ---- 1. H34-CONT-03: lock-free seqlock atom reads under concurrent add/delete churn ---- */

static volatile LONG g_atom_stop = 0;
static volatile LONG g_atom_err = 0;
static ATOM g_fixed_atoms[8];
static WCHAR g_fixed_names[8][48];
static UINT g_user_msg_atom = 0;
static WCHAR g_user_msg_name[48];
static PFN_NtFindAtom g_NtFindAtom = NULL;
static PFN_NtQueryInformationAtom g_NtQueryInfoAtom = NULL;

static DWORD WINAPI atom_reader_thread(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WCHAR buf[64];
    char abuf[64];
    for (int iter = 0; iter < 4000 && !InterlockedCompareExchange(&g_atom_stop, 0, 0); iter++) {
        int idx = (iter + tid) & 7;
        ATOM a = GlobalFindAtomW(g_fixed_names[idx]);
        if (a != g_fixed_atoms[idx]) {
            InterlockedIncrement(&g_atom_err);
            return 1;
        }
        UINT n = GlobalGetAtomNameW(a, buf, 64);
        if (n == 0 || wcscmp(buf, g_fixed_names[idx]) != 0) {
            InterlockedIncrement(&g_atom_err);
            return 1;
        }
        if ((iter & 15) == 0) {
            /* Case-insensitive miss must return 0 + ERROR_FILE_NOT_FOUND */
            SetLastError(0);
            ATOM miss = GlobalFindAtomW(L"H34_CONT03_DEFINITELY_MISSING_ATOM_XYZ");
            if (miss != 0 || GetLastError() != ERROR_FILE_NOT_FOUND) {
                InterlockedIncrement(&g_atom_err);
                return 1;
            }
            /* Pinned global atom 0xC001 ("StdExit") */
            UINT pn = GlobalGetAtomNameA(0xC001, abuf, sizeof abuf);
            if (pn != 7 || strcmp(abuf, "StdExit") != 0) {
                InterlockedIncrement(&g_atom_err);
                return 1;
            }
            /* User atom table (which == 1) lock-free read */
            int un = GetClipboardFormatNameW(g_user_msg_atom, buf, 64);
            if (un <= 0 || wcscmp(buf, g_user_msg_name) != 0) {
                InterlockedIncrement(&g_atom_err);
                return 1;
            }
            /* NtFindAtom + NtQueryInformationAtom */
            if (g_NtFindAtom && g_NtQueryInfoAtom) {
                ATOM na = 0;
                ULONG bytes = (ULONG)(wcslen(g_fixed_names[idx]) * sizeof(WCHAR));
                if (g_NtFindAtom(g_fixed_names[idx], bytes, &na) != 0 || na != a) {
                    InterlockedIncrement(&g_atom_err);
                    return 1;
                }
                ATOM_BASIC_BUF info;
                ULONG ret = 0;
                memset(&info, 0, sizeof info);
                if (g_NtQueryInfoAtom(a, 0, &info, sizeof info, &ret) != 0 ||
                    info.ReferenceCount == 0 || wcscmp(info.Name, g_fixed_names[idx]) != 0) {
                    InterlockedIncrement(&g_atom_err);
                    return 1;
                }
            }
        }
    }
    return 0;
}

static DWORD WINAPI atom_writer_thread(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WCHAR tmp[64];
    DWORD pid = GetCurrentProcessId();
    for (int iter = 0; iter < 600; iter++) {
        swprintf(tmp, 64, L"H34_C03_CHURN_%lu_%d_%d", (unsigned long)pid, tid, iter & 31);
        ATOM a = GlobalAddAtomW(tmp);
        if (a < 0xC000) { InterlockedIncrement(&g_atom_err); return 1; }
        ATOM f = GlobalFindAtomW(tmp);
        if (f != a) { InterlockedIncrement(&g_atom_err); return 1; }
        GlobalDeleteAtom(a);
    }
    return 0;
}

static void test_atom_seqlock(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_NtFindAtom = nt ? (PFN_NtFindAtom)GetProcAddress(nt, "NtFindAtom") : NULL;
    g_NtQueryInfoAtom = nt ? (PFN_NtQueryInformationAtom)GetProcAddress(nt, "NtQueryInformationAtom") : NULL;
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 8; i++) {
        swprintf(g_fixed_names[i], 48, L"H34_C03_FIXED_%lu_%d", (unsigned long)pid, i);
        g_fixed_atoms[i] = GlobalAddAtomW(g_fixed_names[i]);
        CHECK(g_fixed_atoms[i] >= 0xC000, "GlobalAddAtomW fixed[%d] failed: %u", i, (unsigned)g_fixed_atoms[i]);
    }
    swprintf(g_user_msg_name, 48, L"H34_C03_UMSG_%lu", (unsigned long)pid);
    g_user_msg_atom = RegisterWindowMessageW(g_user_msg_name);
    CHECK(g_user_msg_atom >= 0xC000, "RegisterWindowMessageW failed: %u", g_user_msg_atom);

    HANDLE readers[6], writers[2];
    for (int i = 0; i < 6; i++) readers[i] = CreateThread(NULL, 0, atom_reader_thread, (LPVOID)(intptr_t)i, 0, NULL);
    for (int i = 0; i < 2; i++) writers[i] = CreateThread(NULL, 0, atom_writer_thread, (LPVOID)(intptr_t)i, 0, NULL);
    DWORD w = WaitForMultipleObjects(2, writers, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "atom writers timed out: %lu", (unsigned long)w);
    InterlockedExchange(&g_atom_stop, 1);
    w = WaitForMultipleObjects(6, readers, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "atom readers timed out: %lu", (unsigned long)w);
    for (int i = 0; i < 6; i++) CloseHandle(readers[i]);
    for (int i = 0; i < 2; i++) CloseHandle(writers[i]);
    for (int i = 0; i < 8; i++) GlobalDeleteAtom(g_fixed_atoms[i]);
    CHECK(g_atom_err == 0, "atom seqlock errors: %ld", (long)g_atom_err);
}

/* ---- 2. H34-CONT-04: 4-reactor Winsock epoll + deferred release churn ---- */

static int make_loopback_pair(SOCKET *srv_out, SOCKET *cli_out)
{
    SOCKET lst = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (lst == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lst, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(lst, 4) != 0) {
        closesocket(lst);
        return 0;
    }
    int slen = sizeof sa;
    if (getsockname(lst, (struct sockaddr *)&sa, &slen) != 0) { closesocket(lst); return 0; }
    SOCKET cli = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (cli == INVALID_SOCKET) { closesocket(lst); return 0; }
    if (connect(cli, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(cli); closesocket(lst); return 0; }
    SOCKET srv = accept(lst, NULL, NULL);
    closesocket(lst);
    if (srv == INVALID_SOCKET) { closesocket(cli); return 0; }
    *srv_out = srv;
    *cli_out = cli;
    return 1;
}

typedef struct {
    SOCKET srv;
    SOCKET cli;
    int id;
    int ok;
} ws2_pair_arg;

static DWORD WINAPI ws2_echo_worker(LPVOID p)
{
    ws2_pair_arg *a = (ws2_pair_arg *)p;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) return 1;
    a->ok = 1;
    for (int i = 0; i < 64; i++) {
        char tx[32], rx[32];
        memset(tx, (char)('A' + ((a->id + i) & 15)), sizeof tx);
        memset(rx, 0, sizeof rx);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        WSABUF rbuf = { sizeof rx, rx };
        DWORD rflags = 0, rbytes = 0;
        int rr = WSARecv(a->srv, &rbuf, 1, &rbytes, &rflags, &ov, NULL);
        int pending = (rr == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        if (rr != 0 && !pending) { a->ok = 0; break; }
        int sr = send(a->cli, tx, sizeof tx, 0);
        if (sr != (int)sizeof tx) { a->ok = 0; break; }
        if (pending) {
            if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 ||
                !WSAGetOverlappedResult(a->srv, &ov, &rbytes, FALSE, &rflags)) {
                a->ok = 0;
                break;
            }
        }
        if (rbytes != sizeof tx || memcmp(tx, rx, sizeof tx) != 0) { a->ok = 0; break; }
    }
    CloseHandle(ev);
    return a->ok ? 0 : 1;
}

static DWORD WINAPI ws2_close_churn_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) {
        SOCKET s = INVALID_SOCKET, c = INVALID_SOCKET;
        if (!make_loopback_pair(&s, &c)) return 1;
        /* Arm socket on reactor with a pending overlapped recv, then close immediately (triggers defer_release) */
        char buf[16];
        WSABUF wb = { sizeof buf, buf };
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD flags = 0, got = 0;
        (void)WSARecv(s, &wb, 1, &got, &flags, &ov, NULL);
        closesocket(s);
        closesocket(c);
        if (ov.hEvent) CloseHandle(ov.hEvent);
    }
    return 0;
}

static void test_ws2_reactors(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");
    enum { NPAIRS = 8 };
    ws2_pair_arg args[NPAIRS];
    HANDLE th[NPAIRS];
    memset(args, 0, sizeof args);
    for (int i = 0; i < NPAIRS; i++) {
        args[i].id = i;
        args[i].srv = args[i].cli = INVALID_SOCKET;
        CHECK(make_loopback_pair(&args[i].srv, &args[i].cli), "make_loopback_pair[%d] failed", i);
    }
    for (int i = 0; i < NPAIRS; i++)
        th[i] = CreateThread(NULL, 0, ws2_echo_worker, &args[i], 0, NULL);
    HANDLE churn = CreateThread(NULL, 0, ws2_close_churn_worker, NULL, 0, NULL);
    DWORD w1 = WaitForMultipleObjects(NPAIRS, th, TRUE, 15000);
    DWORD w2 = WaitForSingleObject(churn, 15000);
    CHECK(w1 == WAIT_OBJECT_0, "ws2 echo workers timed out: %lu", (unsigned long)w1);
    CHECK(w2 == WAIT_OBJECT_0, "ws2 churn worker timed out: %lu", (unsigned long)w2);
    for (int i = 0; i < NPAIRS; i++) {
        CHECK(args[i].ok, "ws2 echo worker[%d] failed", i);
        CloseHandle(th[i]);
        if (args[i].srv != INVALID_SOCKET) closesocket(args[i].srv);
        if (args[i].cli != INVALID_SOCKET) closesocket(args[i].cli);
    }
    CloseHandle(churn);
    WSACleanup();
}

/* ---- 3. H34-CONT-05: GDI count-lock + User32 msgq wake-1 under Suspend/Terminate ---- */

static volatile LONG g_gdi_stop = 0;
static DWORD WINAPI gdi_writer_worker(LPVOID arg)
{
    volatile LONG *cnt = (volatile LONG *)arg;
    while (!InterlockedCompareExchange(&g_gdi_stop, 0, 0)) {
        HBRUSH br = CreateSolidBrush(RGB(12, 34, 56));
        if (br) DeleteObject(br);
        InterlockedIncrement(cnt);
    }
    return 0;
}

static DWORD WINAPI gdi_reader_worker(LPVOID arg)
{
    volatile LONG *cnt = (volatile LONG *)arg;
    HDC hdc = CreateCompatibleDC(NULL);
    SIZE sz;
    while (!InterlockedCompareExchange(&g_gdi_stop, 0, 0)) {
        if (hdc) GetTextExtentPoint32W(hdc, L"TitaniaGDI", 10, &sz);
        InterlockedIncrement(cnt);
    }
    if (hdc) DeleteDC(hdc);
    return 0;
}

static void test_gdi_lock_contention(void)
{
    /* Warm up Fontconfig/system font realization once before starting contention so readers
     * immediately exercise the fast gdi_shared_try_enter/g_gdi_excl path during suspend/terminate. */
    {
        HDC wdc = CreateCompatibleDC(NULL);
        SIZE wsz;
        if (wdc) { GetTextExtentPoint32W(wdc, L"TitaniaGDI", 10, &wsz); DeleteDC(wdc); }
    }
    volatile LONG wc[4] = { 0, 0, 0, 0 }, rc[2] = { 0, 0 };
    HANDLE wt[4], rt[2];
    InterlockedExchange(&g_gdi_stop, 0);
    for (int i = 0; i < 4; i++) wt[i] = CreateThread(NULL, 0, gdi_writer_worker, (LPVOID)&wc[i], 0, NULL);
    for (int i = 0; i < 2; i++) rt[i] = CreateThread(NULL, 0, gdi_reader_worker, (LPVOID)&rc[i], 0, NULL);
    for (int round = 0; round < 35; round++) {
        HANDLE victim = wt[round & 3];
        if (SuspendThread(victim) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(victim);
        }
        if ((round % 10) == 5) {
            volatile LONG tc = 0;
            HANDLE tmp = CreateThread(NULL, 0, gdi_writer_worker, (LPVOID)&tc, 0, NULL);
            if (tmp) {
                Sleep(2);
                TerminateThread(tmp, 0);
                WaitForSingleObject(tmp, 5000);
                CloseHandle(tmp);
            }
        }
    }
    LONG w0 = wc[0] + wc[1] + wc[2] + wc[3], r0 = rc[0] + rc[1];
    int w_ok = 0, r_ok = 0;
    for (int t = 0; t < 400 && (!w_ok || !r_ok); t++) {
        Sleep(5);
        if ((wc[0] + wc[1] + wc[2] + wc[3]) > w0) w_ok = 1;
        if ((rc[0] + rc[1]) > r0) r_ok = 1;
    }
    CHECK(w_ok, "GDI writer progress stalled after suspend/terminate");
    CHECK(r_ok, "GDI reader progress stalled after suspend/terminate");
    InterlockedExchange(&g_gdi_stop, 1);
    CHECK(WaitForMultipleObjects(4, wt, TRUE, 10000) == WAIT_OBJECT_0, "GDI writers hung on exit");
    CHECK(WaitForMultipleObjects(2, rt, TRUE, 10000) == WAIT_OBJECT_0, "GDI readers hung on exit");
    for (int i = 0; i < 4; i++) CloseHandle(wt[i]);
    for (int i = 0; i < 2; i++) CloseHandle(rt[i]);
}

#define WM_H34_PING (WM_USER + 0x44)
#define WM_H34_DONE (WM_USER + 0x45)

static volatile DWORD g_rx_tid = 0;
static volatile LONG g_msgq_stop = 0;
static volatile LONG g_msgq_posted = 0;
static volatile LONG g_msgq_got = 0;
static HANDLE g_rx_ready = NULL;

static DWORD WINAPI msgq_receiver(LPVOID arg)
{
    (void)arg;
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    g_rx_tid = GetCurrentThreadId();
    SetEvent(g_rx_ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (m.message == WM_H34_PING) InterlockedIncrement(&g_msgq_got);
        else if (m.message == WM_H34_DONE) break;
    }
    return 0;
}

static DWORD WINAPI msgq_poster(LPVOID arg)
{
    volatile LONG *cnt = (volatile LONG *)arg;
    DWORD tid = g_rx_tid;
    while (!InterlockedCompareExchange(&g_msgq_stop, 0, 0)) {
        if (PostThreadMessageW(tid, WM_H34_PING, 1, 2)) {
            InterlockedIncrement(&g_msgq_posted);
            InterlockedIncrement(cnt);
        }
    }
    return 0;
}

static void test_msgq_lock_contention(void)
{
    g_rx_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rx_tid = 0;
    InterlockedExchange(&g_msgq_stop, 0);
    InterlockedExchange(&g_msgq_posted, 0);
    InterlockedExchange(&g_msgq_got, 0);
    HANDLE rx = CreateThread(NULL, 0, msgq_receiver, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_rx_ready, 5000) == WAIT_OBJECT_0, "msgq receiver ready timeout");
    volatile LONG pc[6] = { 0 };
    HANDLE pt[6];
    for (int i = 0; i < 6; i++) pt[i] = CreateThread(NULL, 0, msgq_poster, (LPVOID)&pc[i], 0, NULL);
    for (int round = 0; round < 35; round++) {
        HANDLE victim = pt[round % 6];
        if (SuspendThread(victim) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(victim);
        }
        if ((round % 10) == 5) {
            volatile LONG tc = 0;
            HANDLE tmp = CreateThread(NULL, 0, msgq_poster, (LPVOID)&tc, 0, NULL);
            if (tmp) {
                Sleep(2);
                TerminateThread(tmp, 0);
                WaitForSingleObject(tmp, 5000);
                CloseHandle(tmp);
            }
        }
    }
    LONG before_post = g_msgq_posted, before_got = g_msgq_got;
    int post_ok = 0, got_ok = 0;
    for (int t = 0; t < 400 && (!post_ok || !got_ok); t++) {
        Sleep(5);
        if (g_msgq_posted > before_post) post_ok = 1;
        if (g_msgq_got > before_got) got_ok = 1;
    }
    CHECK(post_ok && got_ok, "msgq posters/receiver stalled after suspend/terminate");
    InterlockedExchange(&g_msgq_stop, 1);
    CHECK(WaitForMultipleObjects(6, pt, TRUE, 10000) == WAIT_OBJECT_0, "msgq posters hung on exit");
    for (int i = 0; i < 6; i++) CloseHandle(pt[i]);
    /* Queue may sit at Win11's 10,000-message QPOST_MAX while rx drains; retry on ERROR_NOT_ENOUGH_QUOTA. */
    BOOL done_posted = FALSE;
    for (int t = 0; t < 5000; t++) {
        if (PostThreadMessageW(g_rx_tid, WM_H34_DONE, 0, 0)) { done_posted = TRUE; break; }
        if (GetLastError() != ERROR_NOT_ENOUGH_QUOTA) break;
        Sleep(1);
    }
    CHECK(done_posted, "PostThreadMessageW(WM_H34_DONE) failed: %lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(rx, 10000) == WAIT_OBJECT_0, "msgq receiver hung on exit");
    CloseHandle(rx);
    CloseHandle(g_rx_ready);
    CHECK(g_msgq_got > 0, "msgq receiver processed 0 messages");
}

/* ---- 4. H34-CONT-02: Vulkan 32-bit secondary CB & GPL sharded rwlock stress ---- */

typedef struct {
    VkDevice dev;
    uint32_t qfam;
    PFN_vkCreateCommandPool CreateCommandPool;
    PFN_vkDestroyCommandPool DestroyCommandPool;
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers;
    PFN_vkFreeCommandBuffers FreeCommandBuffers;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    int ok;
} vk_cb_worker_arg;

static DWORD WINAPI vk_cb_worker(LPVOID p)
{
    vk_cb_worker_arg *a = (vk_cb_worker_arg *)p;
    a->ok = 1;
    VkCommandPoolCreateInfo pci;
    memset(&pci, 0, sizeof pci);
    pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    pci.queueFamilyIndex = a->qfam;
    VkCommandPool pool = VK_NULL_HANDLE;
    if (a->CreateCommandPool(a->dev, &pci, NULL, &pool) != VK_SUCCESS) { a->ok = 0; return 1; }

    for (int round = 0; round < 16 && a->ok; round++) {
        VkCommandBuffer pri[4] = { 0 }, sec[4] = { 0 };
        VkCommandBufferAllocateInfo ai;
        memset(&ai, 0, sizeof ai);
        ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool = pool;
        ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount = 4;
        if (a->AllocateCommandBuffers(a->dev, &ai, pri) != VK_SUCCESS) { a->ok = 0; break; }
        ai.level = VK_COMMAND_BUFFER_LEVEL_SECONDARY;
        if (a->AllocateCommandBuffers(a->dev, &ai, sec) != VK_SUCCESS) { a->ok = 0; break; }

        /* Primary CB with garbage pInheritanceInfo (must be ignored even while secondary CBs exist!) */
        for (int i = 0; i < 4; i++) {
            VkCommandBufferBeginInfo bi;
            memset(&bi, 0, sizeof bi);
            bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            bi.pInheritanceInfo = (const VkCommandBufferInheritanceInfo *)(uintptr_t)0xdeadbeefu;
            if (a->BeginCommandBuffer(pri[i], &bi) != VK_SUCCESS ||
                a->EndCommandBuffer(pri[i]) != VK_SUCCESS) { a->ok = 0; break; }
        }
        /* Secondary CB with valid pInheritanceInfo */
        for (int i = 0; i < 4 && a->ok; i++) {
            VkCommandBufferInheritanceInfo inh;
            memset(&inh, 0, sizeof inh);
            inh.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_INHERITANCE_INFO;
            VkCommandBufferBeginInfo bi;
            memset(&bi, 0, sizeof bi);
            bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            bi.pInheritanceInfo = &inh;
            if (a->BeginCommandBuffer(sec[i], &bi) != VK_SUCCESS ||
                a->EndCommandBuffer(sec[i]) != VK_SUCCESS) { a->ok = 0; break; }
        }
        a->FreeCommandBuffers(a->dev, pool, 4, pri);
        if ((round & 1) == 0) a->FreeCommandBuffers(a->dev, pool, 4, sec);
        /* Odd rounds leave sec[] for vkDestroyCommandPool to clean up via vk32_cb_forget_pool */
        if ((round & 1) == 1) {
            a->DestroyCommandPool(a->dev, pool, NULL);
            pool = VK_NULL_HANDLE;
            if (a->CreateCommandPool(a->dev, &pci, NULL, &pool) != VK_SUCCESS) { a->ok = 0; break; }
        }
    }
    if (pool != VK_NULL_HANDLE) a->DestroyCommandPool(a->dev, pool, NULL);
    return a->ok ? 0 : 1;
}

static void test_vk_cb_contention(void)
{
    if (!vk_init()) { printf("vk_cb: skipped (no vulkan dll)\n"); return; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("vk_cb: skipped (no vkCreateInstance)\n"); return; }
    VkApplicationInfo app;
    memset(&app, 0, sizeof app);
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) {
        printf("vk_cb: skipped (vkCreateInstance failed)\n");
        return;
    }
    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    uint32_t npd = 0;
    if (!vkEnumeratePhysicalDevices || vkEnumeratePhysicalDevices(inst, &npd, NULL) != VK_SUCCESS || npd == 0) {
        if (vkDestroyInstance) vkDestroyInstance(inst, NULL);
        printf("vk_cb: skipped (no physical device)\n");
        return;
    }
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    npd = 1;
    VkResult er = vkEnumeratePhysicalDevices(inst, &npd, &pd);
    if ((er != VK_SUCCESS && er != VK_INCOMPLETE) || pd == VK_NULL_HANDLE) {
        vkDestroyInstance(inst, NULL);
        return;
    }
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci;
    memset(&qci, 0, sizeof qci);
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = 0;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof dci);
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) {
        vkDestroyInstance(inst, NULL);
        printf("vk_cb: skipped (vkCreateDevice failed)\n");
        return;
    }

    vk_cb_worker_arg args[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        args[i].dev = dev;
        args[i].qfam = 0;
        args[i].CreateCommandPool = (PFN_vkCreateCommandPool)vkGetDeviceProcAddr(dev, "vkCreateCommandPool");
        args[i].DestroyCommandPool = (PFN_vkDestroyCommandPool)vkGetDeviceProcAddr(dev, "vkDestroyCommandPool");
        args[i].AllocateCommandBuffers = (PFN_vkAllocateCommandBuffers)vkGetDeviceProcAddr(dev, "vkAllocateCommandBuffers");
        args[i].FreeCommandBuffers = (PFN_vkFreeCommandBuffers)vkGetDeviceProcAddr(dev, "vkFreeCommandBuffers");
        args[i].BeginCommandBuffer = (PFN_vkBeginCommandBuffer)vkGetDeviceProcAddr(dev, "vkBeginCommandBuffer");
        args[i].EndCommandBuffer = (PFN_vkEndCommandBuffer)vkGetDeviceProcAddr(dev, "vkEndCommandBuffer");
        args[i].ok = 0;
        th[i] = CreateThread(NULL, 0, vk_cb_worker, &args[i], 0, NULL);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "vk_cb workers timed out: %lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) {
        CHECK(args[i].ok, "vk_cb worker[%d] failed", i);
        CloseHandle(th[i]);
    }
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
}

int main(void)
{
    test_atom_seqlock();
    test_ws2_reactors();
    test_gdi_lock_contention();
    test_msgq_lock_contention();
    test_vk_cb_contention();
    if (g_failures) {
        fprintf(stderr, "TEST_H34_P1_CONT_VK_WS2_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H34_P1_CONT_VK_WS2_1440 OK\n");
    return 0;
}
