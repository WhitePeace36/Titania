/* Regression tests for H7-B10-INPUT-RAW-XMM:
 *   HPP-2  (P1): zero-alloc HID controller raw input (post_raw_hid + ms_raw_hid_bytes SBO)
 *   HPP-5  (P2): 0 XMM6-15 spills on GetWindowRect/ClientToScreen/ScreenToClient/GetInputState/GetClipCursor
 *   DLS-8  (P2): placement_map destroy-vs-insert race & off-lock guest write in GetWindowPlacement
 *   DLS-9  (P2): hbroker undo() HANDLE_FLAG_PROTECT_FROM_CLOSE ABA & atomic HB_PUT flags/ref
 *   HPP-10 (P2): HB_KEEP connection reuse on TT_VM_PINFO (!set), VM_TOKEN, TT_VM_GEN
 *   LPF-8  (P2): alive_as /proc I/O off pc_lock & dead-identity caching
 *   HPP-11 (P3): per-thread free cache for tt_sent & sent_frame on cross-thread SendMessage
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "linux_id.h"

#ifndef PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
#define PROC_THREAD_ATTRIBUTE_PARENT_PROCESS 0x00020000
#endif

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

typedef INT_PTR (WINAPI *xmtest_t)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR);

static int count_peer_broker_conns(DWORD peer_lpid)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\net\\unix", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    char *buf = (char *)malloc(262144);
    if (!buf) { CloseHandle(f); return -1; }
    size_t tot = 0;
    DWORD got = 0;
    while (tot + 1 < 262144 && ReadFile(f, buf + tot, (DWORD)(262143 - tot), &got, NULL) && got > 0) tot += got;
    CloseHandle(f);
    buf[tot] = 0;
    char needle[32];
    snprintf(needle, sizeof needle, "-%x-", (unsigned)peer_lpid);
    int cnt = 0;
    for (char *line = buf; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        char *hb = strstr(line, "/hb-");
        if (hb && strstr(hb + 4, needle)) cnt++;
        line = nl ? nl + 1 : NULL;
    }
    free(buf);
    return cnt;
}

static long long read_self_syscr(void)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\io", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    char buf[1024];
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, sizeof buf - 1, &got, NULL);
    CloseHandle(f);
    if (!ok) return -1;
    buf[got] = 0;
    const char *p = strstr(buf, "syscr:");
    if (!p) return -1;
    return _strtoi64(p + 6, NULL, 10);
}

static PROCESS_INFORMATION spawn_self_ex(const char *args, HANDLE parent_proc)
{
    char cmd[1024];
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" ");
    strcat(cmd, args);
    PROCESS_INFORMATION pi = { 0 };
    if (!parent_proc) {
        STARTUPINFOA si = { sizeof si };
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(%s)", args);
        return pi;
    }
    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(sz);
    CHECK(al != NULL, "malloc attr list");
    STARTUPINFOEXA six;
    memset(&six, 0, sizeof six);
    six.StartupInfo.cb = sizeof six;
    six.lpAttributeList = al;
    BOOL ok = al && InitializeProcThreadAttributeList(al, 1, 0, &sz) &&
              UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent_proc, sizeof parent_proc, NULL, NULL) &&
              CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &six.StartupInfo, &pi);
    CHECK(ok, "CreateProcessA parent(%s)", args);
    if (al) { DeleteProcThreadAttributeList(al); free(al); }
    return pi;
}

static PROCESS_INFORMATION spawn_peer(const char *tag, HANDLE *ev_ready, HANDLE *ev_stop)
{
    char rname[64], sname[64], args[192];
    snprintf(rname, sizeof rname, "h7ix-r-%s-%lu", tag, GetCurrentProcessId());
    snprintf(sname, sizeof sname, "h7ix-s-%s-%lu", tag, GetCurrentProcessId());
    *ev_ready = CreateEventA(NULL, TRUE, FALSE, rname);
    *ev_stop = CreateEventA(NULL, TRUE, FALSE, sname);
    snprintf(args, sizeof args, "peer %s %s", rname, sname);
    PROCESS_INFORMATION pi = spawn_self_ex(args, NULL);
    CHECK(WaitForSingleObject(*ev_ready, 5000) == WAIT_OBJECT_0, "peer %s ready", tag);
    return pi;
}

static void stop_peer(PROCESS_INFORMATION *pi, HANDLE ev_ready, HANDLE ev_stop)
{
    SetEvent(ev_stop);
    WaitForSingleObject(pi->hProcess, 5000);
    CloseHandle(pi->hThread);
    CloseHandle(pi->hProcess);
    CloseHandle(ev_ready);
    CloseHandle(ev_stop);
}

static int count_self_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] >= '0' && fd.cFileName[0] <= '9') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* ================================================================== HPP-10 */
static void test_hpp10_hbroker_keep(xmtest_t xt)
{
    (void)xt;
    /* Subtest A: TT_VM_PINFO (!set) via GetProcessAffinityMask keeps broker socket in idle[] (peer holds accepted conn). */
    HANDLE er, es;
    PROCESS_INFORMATION pi = spawn_peer("pinfo", &er, &es);
    DWORD lpid = (DWORD)linux_id(pi.dwProcessId);
    int c0 = count_peer_broker_conns(lpid);
    DWORD_PTR pm = 0, sm = 0;
    CHECK(GetProcessAffinityMask(pi.hProcess, &pm, &sm) && pm != 0 && sm != 0, "hpp10: GetProcessAffinityMask");
    Sleep(20);
    int c1 = count_peer_broker_conns(lpid);
    CHECK(c0 >= 1 && c1 >= c0 + 1, "hpp10 TT_VM_PINFO (!set): expected kept broker conn (before=%d after=%d)", c0, c1);
    for (int i = 0; i < 150; i++) {
        DWORD_PTR a = 0, b = 0;
        CHECK(GetProcessAffinityMask(pi.hProcess, &a, &b) && a == pm && b == sm, "hpp10 pinfo loop %d", i);
    }
    Sleep(20);
    int c2 = count_peer_broker_conns(lpid);
    CHECK(c2 == c1, "hpp10 TT_VM_PINFO reuse: conns changed from %d to %d", c1, c2);
    /* Write path (set=true) still works cleanly. */
    CHECK(SetProcessAffinityMask(pi.hProcess, pm), "hpp10: SetProcessAffinityMask");
    stop_peer(&pi, er, es);

    /* Subtest B: TT_VM_GEN via GetProcessPriorityBoost (tt_proc_page_of -> tt_hbroker_vm_gen) keeps broker socket. */
    pi = spawn_peer("vmgen", &er, &es);
    lpid = (DWORD)linux_id(pi.dwProcessId);
    c0 = count_peer_broker_conns(lpid);
    BOOL boost = FALSE;
    CHECK(GetProcessPriorityBoost(pi.hProcess, &boost), "hpp10: GetProcessPriorityBoost");
    Sleep(20);
    c1 = count_peer_broker_conns(lpid);
    CHECK(c0 >= 1 && c1 >= c0 + 1, "hpp10 TT_VM_GEN: expected kept broker conn (before=%d after=%d)", c0, c1);
    stop_peer(&pi, er, es);

    /* Subtest C: VM_TOKEN via CreateProcessA(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS) keeps broker socket. */
    pi = spawn_peer("vmtok", &er, &es);
    lpid = (DWORD)linux_id(pi.dwProcessId);
    c0 = count_peer_broker_conns(lpid);
    PROCESS_INFORMATION gc = spawn_self_ex("noop", pi.hProcess);
    WaitForSingleObject(gc.hProcess, 5000);
    CloseHandle(gc.hThread);
    CloseHandle(gc.hProcess);
    Sleep(20);
    c1 = count_peer_broker_conns(lpid);
    CHECK(c0 >= 1 && c1 >= c0 + 1, "hpp10 VM_TOKEN: expected kept broker conn (before=%d after=%d)", c0, c1);
    stop_peer(&pi, er, es);
}

/* ================================================================== LPF-8 */
struct lpf8_arg {
    xmtest_t xt;
    DWORD lpid;
    UINT_PTR good_tag;
    UINT_PTR bad_tag;
    LONG errs;
};
static DWORD WINAPI lpf8_worker(void *p)
{
    struct lpf8_arg *a = (struct lpf8_arg *)p;
    for (int i = 0; i < 100; i++) {
        if (a->xt(9, NULL, NULL, 0, NULL, 0, a->lpid, a->good_tag) != 1) InterlockedIncrement(&a->errs);
        if (a->xt(9, NULL, NULL, 0, NULL, 0, a->lpid, a->bad_tag) != 0) InterlockedIncrement(&a->errs);
    }
    return 0;
}
static void test_lpf8_alive_cache(xmtest_t xt)
{
    HANDLE er, es;
    PROCESS_INFORMATION pi = spawn_peer("lpf8", &er, &es);
    DWORD lpid = (DWORD)linux_id(pi.dwProcessId);
    UINT_PTR real_tag = (UINT_PTR)xt(15, NULL, NULL, 0, NULL, 0, lpid, 0);
    UINT_PTR bad_tag = (real_tag ^ 1u) | 0x80000000u;
    CHECK(real_tag != 0 && bad_tag != real_tag, "lpf8: tags");

    /* Warm live entry + check /proc/self/io syscr across 400 dead-identity probes. */
    CHECK(xt(9, NULL, NULL, 0, NULL, 0, lpid, real_tag) == 1, "lpf8: live tag");
    long long s0 = read_self_syscr();
    int alive_cnt = 0;
    for (int i = 0; i < 400; i++) {
        if (xt(9, NULL, NULL, 0, NULL, 0, lpid, bad_tag) != 0) alive_cnt++;
    }
    long long s1 = read_self_syscr();
    CHECK(alive_cnt == 0, "lpf8: bad_tag reported alive %d times", alive_cnt);
    if (s0 >= 0 && s1 >= 0) {
        long long d = s1 - s0;
        CHECK(d < 50, "lpf8: 400 dead-tag alive checks caused %lld syscr reads (expected < 50 with dead cache)", d);
    }

    /* Concurrent multi-thread queries must not race or leak pidfds. */
    int fd0 = count_self_fds();
    struct lpf8_arg arg = { xt, lpid, real_tag, bad_tag, 0 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, lpf8_worker, &arg, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(arg.errs == 0, "lpf8: concurrent errs=%ld", arg.errs);
    int fd1 = count_self_fds();
    CHECK(fd1 <= fd0 + 1, "lpf8: fd leak before=%d after=%d", fd0, fd1);

    /* After child exits, live tag transitions cleanly to dead (0) and stays dead-cached (no /proc storm). */
    stop_peer(&pi, er, es);
    CHECK(xt(9, NULL, NULL, 0, NULL, 0, lpid, real_tag) == 0, "lpf8: exited child still alive");
    s0 = read_self_syscr();
    alive_cnt = 0;
    for (int i = 0; i < 400; i++) {
        if (xt(9, NULL, NULL, 0, NULL, 0, lpid, real_tag) != 0) alive_cnt++;
    }
    s1 = read_self_syscr();
    CHECK(alive_cnt == 0, "lpf8: post-exit real_tag reported alive %d times", alive_cnt);
    if (s0 >= 0 && s1 >= 0) {
        long long d = s1 - s0;
        CHECK(d < 50, "lpf8: 400 post-exit dead-cache checks caused %lld syscr reads (expected < 50)", d);
    }

    /* Concurrent cold live-miss vs process exit: must update existing slot in-place without shadowing dead cache or leaking pidfd. */
    int fd_race0 = count_self_fds();
    for (int r = 0; r < 6; r++) {
        char tagbuf[32];
        snprintf(tagbuf, sizeof tagbuf, "lpf8x%d", r);
        HANDLE er2, es2;
        PROCESS_INFORMATION pi2 = spawn_peer(tagbuf, &er2, &es2);
        DWORD lpid2 = (DWORD)linux_id(pi2.dwProcessId);
        UINT_PTR rtag2 = (UINT_PTR)xt(15, NULL, NULL, 0, NULL, 0, lpid2, 0);
        UINT_PTR btag2 = (rtag2 ^ 1u) | 0x80000000u;
        struct lpf8_arg a2 = { xt, lpid2, rtag2, btag2, 0 };
        HANDLE th2[4];
        for (int i = 0; i < 4; i++) th2[i] = CreateThread(NULL, 0, lpf8_worker, &a2, 0, NULL);
        SetEvent(es2);
        WaitForSingleObject(pi2.hProcess, 5000);
        WaitForMultipleObjects(4, th2, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th2[i]);
        CloseHandle(pi2.hThread);
        CloseHandle(pi2.hProcess);
        CloseHandle(er2);
        CloseHandle(es2);
        CHECK(xt(9, NULL, NULL, 0, NULL, 0, lpid2, rtag2) == 0, "lpf8 race %d: exited child alive", r);
        long long rs0 = read_self_syscr();
        int r_alive = 0;
        for (int i = 0; i < 200; i++) {
            if (xt(9, NULL, NULL, 0, NULL, 0, lpid2, rtag2) != 0) r_alive++;
        }
        long long rs1 = read_self_syscr();
        CHECK(r_alive == 0, "lpf8 race %d: post-exit alive=%d", r, r_alive);
        if (rs0 >= 0 && rs1 >= 0) {
            long long rd = rs1 - rs0;
            CHECK(rd < 50, "lpf8 race %d: post-exit dead cache shadowed (%lld syscr reads)", r, rd);
        }
    }
    int fd_race1 = count_self_fds();
    CHECK(fd_race1 <= fd_race0 + 1, "lpf8 race: pidfd leak before=%d after=%d", fd_race0, fd_race1);
}

/* ================================================================== DLS-9 */
struct dls9_shm {
    volatile LONG phase;
    volatile DWORD warm_handle;
    volatile LONG target_ok;
    volatile LONG abandon_closed;
    volatile DWORD abandon_handle;
};

struct dls9_stripe_ctx {
    DWORD want_stripe;
    HANDLE ev_ready;
    HANDLE ev_go;
    HANDLE ev_done;
    HANDLE ev_cleanup;
    HANDLE target_slot;
    HANDLE got_h;
    volatile LONG found;
};
static DWORD WINAPI dls9_stripe_thread(void *p)
{
    struct dls9_stripe_ctx *c = (struct dls9_stripe_ctx *)p;
    HANDLE probe = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!probe) return 0;
    DWORD st = ((DWORD)(ULONG_PTR)probe / 4u) & 63u;
    if (st != c->want_stripe) { CloseHandle(probe); return 0; }
    if (InterlockedCompareExchange(&c->found, 1, 0) != 0) { CloseHandle(probe); return 0; }
    /* Exhaust next_fresh on want_stripe (up to 65536/64 = 1024 slots) so stripe_pop_slot pops from handle_free_ring! */
    HANDLE held[1040];
    int n_held = 0;
    held[n_held++] = probe;
    while (n_held < 1030) {
        HANDLE h = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (!h) break;
        DWORD idx = (DWORD)(ULONG_PTR)h / 4u;
        held[n_held++] = h;
        /* Stop at the very last slot of want_stripe (< 65536) so we NEVER spill into handle_alloc_elsewhere! */
        if (idx + 64u >= 65536u) break;
    }
    /* Close ONLY the last handle on want_stripe so it is the SOLE entry in handle_free_ring[want_stripe]! */
    c->target_slot = held[--n_held];
    CloseHandle(c->target_slot);
    SetEvent(c->ev_ready);

    WaitForSingleObject(c->ev_go, 5000);
    c->got_h = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (c->got_h) SetHandleInformation(c->got_h, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    SetEvent(c->ev_done);

    WaitForSingleObject(c->ev_cleanup, 5000);
    for (int i = 0; i < n_held; i++) CloseHandle(held[i]);
    return 0;
}

static int run_dls9_target(const char *map_name)
{
    HANDLE fm = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    if (!fm) return 2;
    struct dls9_shm *shm = (struct dls9_shm *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *shm);
    if (!shm) return 3;

    /* Wait for parent's warm-up DuplicateHandle to tell us tt-hbroker's handle stripe. */
    InterlockedExchange(&shm->phase, 1);
    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 2, 2) != 2; t++) Sleep(1);
    HANDLE h_warm = (HANDLE)(ULONG_PTR)shm->warm_handle;
    DWORD want_stripe = ((DWORD)(ULONG_PTR)h_warm / 4u) & 63u;

    /* Pre-spawn a helper thread pinned to tt-hbroker's stripe and exhaust next_fresh so target_slot is sole free slot. */
    struct dls9_stripe_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.want_stripe = want_stripe;
    ctx.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_cleanup = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE matched_th = NULL;
    for (int i = 0; i < 128 && !ctx.found; i++) {
        HANDLE th = CreateThread(NULL, 0, dls9_stripe_thread, &ctx, 0, NULL);
        if (!th) break;
        for (int w = 0; w < 200; w++) {
            if (ctx.found) { matched_th = th; break; }
            if (WaitForSingleObject(th, 1) == WAIT_OBJECT_0) { CloseHandle(th); th = NULL; break; }
        }
        if (th && !matched_th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
    }
    if (!matched_th) return 4;
    WaitForSingleObject(ctx.ev_ready, 5000);
    HANDLE h_slot = ctx.target_slot;
    InterlockedExchange(&shm->phase, 3);

    /* Poll until sender's HB_PUT installs a new handle into h_slot (while tt-hbroker sleeps in work_delay). */
    DWORD fl = 0;
    BOOL appeared = FALSE;
    for (int t = 0; t < 5000; t++) {
        if (GetHandleInformation(h_slot, &fl)) { appeared = TRUE; break; }
        Sleep(1);
    }
    if (!appeared) { SetEvent(ctx.ev_go); SetEvent(ctx.ev_cleanup); WaitForSingleObject(matched_th, 5000); return 5; }
    /* Strip protection if inherited, close h_slot, and immediately reuse slot h_slot with a NEW protected event. */
    if (fl & HANDLE_FLAG_PROTECT_FROM_CLOSE) SetHandleInformation(h_slot, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(h_slot);
    SetEvent(ctx.ev_go);
    WaitForSingleObject(ctx.ev_done, 5000);
    if (ctx.got_h != h_slot) { SetEvent(ctx.ev_cleanup); WaitForSingleObject(matched_th, 5000); return 6; }

    /* Tell parent to kill the sender so tt-hbroker's send_msg fails and undo() runs! */
    InterlockedExchange(&shm->phase, 4);
    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 5, 5) != 5; t++) Sleep(1);

    /* After parent confirmed tt-hbroker processed a follow-up request (so undo() completed),
     * verify h_slot STILL has HANDLE_FLAG_PROTECT_FROM_CLOSE intact! */
    DWORD fl_after = 0;
    BOOL ok = GetHandleInformation(ctx.got_h, &fl_after) && (fl_after & HANDLE_FLAG_PROTECT_FROM_CLOSE) != 0;
    InterlockedExchange(&shm->target_ok, ok ? 1 : -1);

    /* Cleanup our protected handle and release held handles on want_stripe. */
    SetHandleInformation(ctx.got_h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(ctx.got_h);
    SetEvent(ctx.ev_cleanup);
    WaitForSingleObject(matched_th, 5000);
    CloseHandle(matched_th);
    CloseHandle(ctx.ev_ready);
    CloseHandle(ctx.ev_go);
    CloseHandle(ctx.ev_done);
    CloseHandle(ctx.ev_cleanup);
    CloseHandle(h_warm);

    /* Part 2: Verify normal undo() STILL closes an un-reused protected handle when sender dies! */
    InterlockedExchange(&shm->phase, 6);
    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 7, 7) != 7; t++) Sleep(1);
    HANDLE h_ab = (HANDLE)(ULONG_PTR)shm->abandon_handle;
    DWORD fl_ab = 0;
    InterlockedExchange(&shm->abandon_closed, GetHandleInformation(h_ab, &fl_ab) ? -1 : 1);

    UnmapViewOfFile(shm);
    CloseHandle(fm);
    return 0;
}

static int run_dls9_sender(const char *pid_str, const char *prot_str)
{
    DWORD tpid = (DWORD)strtoul(pid_str, NULL, 10);
    int prot = atoi(prot_str);
    HANDLE tp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, tpid);
    if (!tp) return 2;
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (prot) SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    HANDLE dup = NULL;
    DuplicateHandle(GetCurrentProcess(), ev, tp, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS | (prot ? 4 /* DUPLICATE_SAME_ATTRIBUTES */ : 0));
    if (prot) SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(ev);
    CloseHandle(tp);
    return 0;
}

static void test_dls9_undo_protect_aba(void)
{
    char map_name[64], args[160];
    snprintf(map_name, sizeof map_name, "h7ix-dls9-%lu", GetCurrentProcessId());
    HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(struct dls9_shm), map_name);
    CHECK(fm != NULL, "dls9: CreateFileMapping");
    struct dls9_shm *shm = (struct dls9_shm *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *shm);
    CHECK(shm != NULL, "dls9: MapViewOfFile");
    memset(shm, 0, sizeof *shm);

    /* Target inherits TITANIA_TEST_HB_WORK_DELAY=150 from run_tests.sh so HB_PUT pauses after install and before send_msg. */
    snprintf(args, sizeof args, "dls9_target %s", map_name);
    PROCESS_INFORMATION tgt = spawn_self_ex(args, NULL);

    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 1, 1) != 1; t++) Sleep(1);
    CHECK(shm->phase == 1, "dls9: target did not reach phase 1");

    /* Warm-up DuplicateHandle to discover tt-hbroker's handle value. */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE h_warm = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, tgt.hProcess, &h_warm, 0, FALSE, DUPLICATE_SAME_ACCESS) && h_warm != NULL, "dls9: warm dup");
    shm->warm_handle = (DWORD)(ULONG_PTR)h_warm;
    InterlockedExchange(&shm->phase, 2);

    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 3, 3) != 3; t++) Sleep(1);
    CHECK(shm->phase == 3, "dls9: target did not reach phase 3");

    /* Spawn sender which runs HB_PUT on target; target reuses slot h_warm with a protected handle, then we kill sender! */
    snprintf(args, sizeof args, "dls9_sender %lu 1", tgt.dwProcessId);
    PROCESS_INFORMATION snd = spawn_self_ex(args, NULL);

    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 4, 4) != 4; t++) Sleep(1);
    CHECK(shm->phase == 4, "dls9: target did not reach phase 4 (slot reuse)");
    TerminateProcess(snd.hProcess, 9);
    WaitForSingleObject(snd.hProcess, 5000);
    CloseHandle(snd.hThread);
    CloseHandle(snd.hProcess);

    /* Perform a probe DuplicateHandle to ensure tt-hbroker finished work_delay + undo() and served our next request! */
    HANDLE h_probe = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, tgt.hProcess, &h_probe, 0, FALSE, DUPLICATE_SAME_ACCESS) && h_probe != NULL, "dls9: probe dup");
    InterlockedExchange(&shm->phase, 5);

    for (int t = 0; t < 5000 && InterlockedCompareExchange(&shm->phase, 6, 6) != 6; t++) Sleep(1);
    CHECK(shm->target_ok == 1, "dls9: undo() stripped HANDLE_FLAG_PROTECT_FROM_CLOSE from reused slot! (target_ok=%ld)", shm->target_ok);

    /* Part 2: Verify abandoned protected HB_PUT IS closed by undo() when NOT reused!
     * Close h_probe in target (we just do a fresh dup to learn next slot, or close h_probe via DUPLICATE_CLOSE_SOURCE). */
    HANDLE h_discard = NULL;
    DuplicateHandle(tgt.hProcess, h_probe, GetCurrentProcess(), &h_discard, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS);
    if (h_discard) CloseHandle(h_discard);
    shm->abandon_handle = (DWORD)(ULONG_PTR)h_probe;

    snprintf(args, sizeof args, "dls9_sender %lu 1", tgt.dwProcessId);
    PROCESS_INFORMATION snd2 = spawn_self_ex(args, NULL);
    Sleep(40);
    TerminateProcess(snd2.hProcess, 9);
    WaitForSingleObject(snd2.hProcess, 5000);
    CloseHandle(snd2.hThread);
    CloseHandle(snd2.hProcess);

    /* Probe broker again to ensure undo() finished. */
    HANDLE h_probe2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, tgt.hProcess, &h_probe2, 0, FALSE, DUPLICATE_SAME_ACCESS), "dls9: probe2");
    if (h_probe2) {
        /* If undo() closed h_probe, h_probe2 may reuse h_probe! So check BEFORE closing h_probe2:
         * actually if h_probe was NOT closed by undo(), h_probe2 would be a DIFFERENT slot and h_probe would still be valid!
         * Even simpler: close h_probe2 first only if h_probe2 == h_probe! */
        if (h_probe2 == h_probe) {
            HANDLE hd2 = NULL;
            DuplicateHandle(tgt.hProcess, h_probe2, GetCurrentProcess(), &hd2, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS);
            if (hd2) CloseHandle(hd2);
        }
    }
    InterlockedExchange(&shm->phase, 7);

    WaitForSingleObject(tgt.hProcess, 5000);
    DWORD texit = 99;
    GetExitCodeProcess(tgt.hProcess, &texit);
    CHECK(texit == 0, "dls9: target exit=%lu", texit);
    CHECK(shm->abandon_closed == 1, "dls9: abandoned protected handle was NOT closed by undo() (abandon_closed=%ld)", shm->abandon_closed);

    CloseHandle(tgt.hThread);
    CloseHandle(tgt.hProcess);
    CloseHandle(ev);
    UnmapViewOfFile(shm);
    CloseHandle(fm);
}

/* ================================================================== DLS-8 */
static volatile LONG dls8_stop;
static void *dls8_page;
static LONG CALLBACK dls8_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)dls8_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(dls8_page, 4096, PAGE_READWRITE, &old);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI dls8_flipper(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&dls8_stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(dls8_page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(dls8_page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}
static DWORD WINAPI dls8_contender(void *p)
{
    HWND h = (HWND)p;
    WINDOWPLACEMENT wp;
    while (!InterlockedCompareExchange(&dls8_stop, 0, 0)) {
        wp.length = sizeof wp;
        GetWindowPlacement(h, &wp);
    }
    return 0;
}
static volatile HWND dls8_race_hwnd;
static DWORD WINAPI dls8_racer(void *p)
{
    (void)p;
    WINDOWPLACEMENT wp;
    memset(&wp, 0, sizeof wp);
    wp.length = sizeof wp;
    wp.flags = WPF_SETMINPOSITION;
    wp.showCmd = SW_SHOWNORMAL;
    wp.ptMinPosition.x = 1234;
    wp.ptMinPosition.y = 5678;
    wp.rcNormalPosition.left = 10; wp.rcNormalPosition.top = 10;
    wp.rcNormalPosition.right = 110; wp.rcNormalPosition.bottom = 110;
    while (!InterlockedCompareExchange(&dls8_stop, 0, 0)) {
        HWND h = (HWND)dls8_race_hwnd;
        if (h) {
            SetWindowPlacement(h, &wp);
            ShowWindow(h, SW_SHOWMAXIMIZED);
        }
    }
    return 0;
}
static void test_dls8_placement(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "h7ix_dls8_cls";
    RegisterClassA(&wc);

    HWND h1 = CreateWindowExA(0, "h7ix_dls8_cls", "p1", WS_OVERLAPPEDWINDOW, 20, 30, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExA(0, "h7ix_dls8_cls", "p2", WS_OVERLAPPEDWINDOW, 40, 50, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(h1 && h2, "dls8: create windows");

    /* Basic SetWindowPlacement / GetWindowPlacement + bad pointer check */
    WINDOWPLACEMENT wp = { sizeof wp };
    wp.flags = WPF_SETMINPOSITION;
    wp.showCmd = SW_SHOWNORMAL;
    wp.ptMinPosition.x = 77; wp.ptMinPosition.y = 88;
    wp.rcNormalPosition = (RECT){ 50, 60, 250, 210 };
    CHECK(SetWindowPlacement(h1, &wp), "dls8: SetWindowPlacement");
    WINDOWPLACEMENT got = { sizeof got };
    CHECK(GetWindowPlacement(h1, &got) && got.ptMinPosition.x == 77 && got.ptMinPosition.y == 88, "dls8: GetWindowPlacement min (%ld,%ld)", got.ptMinPosition.x, got.ptMinPosition.y);
    SetLastError(0);
    CHECK(!GetWindowPlacement(h1, NULL) && GetLastError() == ERROR_NOACCESS, "dls8: NULL GetWindowPlacement");

    /* Fault-under-placement_lock test: VEH + VirtualProtect flipper + placement_lock contender.
     * On golden (guest write under placement_lock), a fault inside placement_lock aborts via tt_host_fault_fatal! */
    dls8_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(dls8_page != NULL, "dls8: VirtualAlloc");
    PVOID vh = AddVectoredExceptionHandler(1, dls8_veh);
    InterlockedExchange(&dls8_stop, 0);
    HANDLE t_flip = CreateThread(NULL, 0, dls8_flipper, NULL, 0, NULL);
    HANDLE t_cont = CreateThread(NULL, 0, dls8_contender, h2, 0, NULL);
    WINDOWPLACEMENT *gwp = (WINDOWPLACEMENT *)dls8_page;
    for (int i = 0; i < 4000; i++) {
        GetWindowPlacement(h1, gwp);
    }
    InterlockedExchange(&dls8_stop, 1);
    WaitForSingleObject(t_flip, 5000);
    WaitForSingleObject(t_cont, 5000);
    CloseHandle(t_flip);
    CloseHandle(t_cont);
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(dls8_page, 0, MEM_RELEASE);
    dls8_page = NULL;

    /* DestroyWindow vs SetWindowPlacement/ShowWindow race test (no crashes, no zombie state on reuse) */
    InterlockedExchange(&dls8_stop, 0);
    HANDLE t_race = CreateThread(NULL, 0, dls8_racer, NULL, 0, NULL);
    for (int i = 0; i < 150; i++) {
        HWND hw = CreateWindowExA(0, "h7ix_dls8_cls", "r", WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
        dls8_race_hwnd = hw;
        Sleep(0);
        DestroyWindow(hw);
        dls8_race_hwnd = NULL;
    }
    InterlockedExchange(&dls8_stop, 1);
    WaitForSingleObject(t_race, 5000);
    CloseHandle(t_race);
    DestroyWindow(h1);
    DestroyWindow(h2);
}

/* ================================================================== HPP-5 */
#ifdef _WIN64
static int check_xmm6_15_preserved(void (*fn)(void *), void *ctx)
{
    uint64_t want[20], got[20];
    for (int i = 0; i < 20; i++) want[i] = 0x1122334455667788ULL ^ ((uint64_t)(i + 1) * 0x0101010101010101ULL);
    __asm__ __volatile__(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        "movq %2, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *%3\n\t"
        "addq $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%1)\n\t"
        "movdqu %%xmm7,   16(%1)\n\t"
        "movdqu %%xmm8,   32(%1)\n\t"
        "movdqu %%xmm9,   48(%1)\n\t"
        "movdqu %%xmm10,  64(%1)\n\t"
        "movdqu %%xmm11,  80(%1)\n\t"
        "movdqu %%xmm12,  96(%1)\n\t"
        "movdqu %%xmm13, 112(%1)\n\t"
        "movdqu %%xmm14, 128(%1)\n\t"
        "movdqu %%xmm15, 144(%1)\n\t"
        :
        : "r"(want), "r"(got), "r"(ctx), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory"
    );
    return memcmp(want, got, sizeof want) == 0;
}
#endif
struct hpp5_ctx { HWND top, child, rtl; RECT rc; POINT pt; BOOL inp; };
static void hpp5_exercise(void *p)
{
    struct hpp5_ctx *c = (struct hpp5_ctx *)p;
    GetWindowRect(c->top, &c->rc);
    GetWindowRect(c->child, &c->rc);
    c->pt.x = 5; c->pt.y = 7;
    ClientToScreen(c->child, &c->pt);
    ScreenToClient(c->child, &c->pt);
    ClientToScreen(c->rtl, &c->pt);
    ScreenToClient(c->rtl, &c->pt);
    c->inp = GetInputState();
    GetClipCursor(&c->rc);
}
static void test_hpp5_hot_exports(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "h7ix_hpp5_cls";
    RegisterClassA(&wc);

    HWND top = CreateWindowExA(0, "h7ix_hpp5_cls", "t", WS_POPUP, 100, 80, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExA(0, "h7ix_hpp5_cls", "c", WS_CHILD, 20, 30, 100, 80, top, NULL, wc.hInstance, NULL);
    HWND rtl = CreateWindowExA(WS_EX_LAYOUTRTL, "h7ix_hpp5_cls", "r", WS_CHILD, 10, 10, 80, 40, top, NULL, wc.hInstance, NULL);
    CHECK(top && child && rtl, "hpp5: create windows");

    RECT rc = { 0 };
    CHECK(GetWindowRect(top, &rc) && rc.left == 100 && rc.top == 80 && rc.right == 400 && rc.bottom == 280, "hpp5: top rect");
    CHECK(GetWindowRect(child, &rc) && rc.left == 120 && rc.top == 110 && rc.right == 220 && rc.bottom == 190, "hpp5: child rect");
    POINT pt = { 5, 7 };
    CHECK(ClientToScreen(child, &pt) && pt.x == 125 && pt.y == 117, "hpp5: ClientToScreen child (%ld,%ld)", pt.x, pt.y);
    CHECK(ScreenToClient(child, &pt) && pt.x == 5 && pt.y == 7, "hpp5: ScreenToClient child (%ld,%ld)", pt.x, pt.y);
    pt.x = 10; pt.y = 5;
    CHECK(ClientToScreen(rtl, &pt) && pt.x == 180 && pt.y == 95, "hpp5: ClientToScreen rtl (%ld,%ld)", pt.x, pt.y);
    CHECK(ScreenToClient(rtl, &pt) && pt.x == 10 && pt.y == 5, "hpp5: ScreenToClient rtl (%ld,%ld)", pt.x, pt.y);
    CHECK(!GetWindowRect((HWND)(ULONG_PTR)0xDEAD, &rc) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "hpp5: bad hwnd");
    CHECK(!GetWindowRect(top, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "hpp5: NULL rect");

    /* GetInputState: empty -> FALSE, posted WM_USER/WM_KEYDOWN -> FALSE, hardware key/mouse button -> TRUE */
    ShowWindow(top, SW_SHOW);
    SetActiveWindow(top);
    SetFocus(top);
    ValidateRect(top, NULL);
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    CHECK(!GetInputState(), "hpp5: empty GetInputState");
    PostMessageA(top, WM_USER + 1, 0, 0);
    CHECK(!GetInputState(), "hpp5: WM_USER GetInputState");
    PostMessageA(top, WM_KEYDOWN, 'A', 1);
    CHECK(!GetInputState(), "hpp5: posted WM_KEYDOWN GetInputState");
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    INPUT kin[2];
    memset(kin, 0, sizeof kin);
    kin[0].type = INPUT_KEYBOARD; kin[0].ki.wVk = 'A';
    kin[1].type = INPUT_KEYBOARD; kin[1].ki.wVk = 'A'; kin[1].ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(2, kin, sizeof(INPUT)) == 2, "hpp5: SendInput key");
    CHECK(GetInputState(), "hpp5: hardware key GetInputState");
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    CHECK(!GetInputState(), "hpp5: drained key GetInputState");
    SetCursorPos(150, 120);
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    INPUT minp[2];
    memset(minp, 0, sizeof minp);
    minp[0].type = INPUT_MOUSE; minp[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    minp[1].type = INPUT_MOUSE; minp[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(2, minp, sizeof(INPUT)) == 2, "hpp5: SendInput mouse");
    CHECK(GetInputState(), "hpp5: hardware mouse button GetInputState");
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    CHECK(!GetInputState(), "hpp5: drained btn GetInputState");

    /* GetClipCursor: clipped, unclipped, NULL */
    RECT clip = { 10, 20, 110, 120 }, got = { 0 };
    CHECK(ClipCursor(&clip), "hpp5: ClipCursor");
    CHECK(GetClipCursor(&got) && got.left == 10 && got.top == 20 && got.right == 110 && got.bottom == 120, "hpp5: GetClipCursor clipped");
    CHECK(ClipCursor(NULL), "hpp5: ClipCursor NULL");
    CHECK(GetClipCursor(&got) && got.right > got.left && got.bottom > got.top, "hpp5: GetClipCursor unclipped");
    SetLastError(0);
    CHECK(!GetClipCursor(NULL) && GetLastError() == ERROR_NOACCESS, "hpp5: GetClipCursor NULL ptr");

#ifdef _WIN64
    struct hpp5_ctx ctx = { top, child, rtl, { 0 }, { 0 }, FALSE };
    ClipCursor(&clip);
    CHECK(check_xmm6_15_preserved(hpp5_exercise, &ctx), "hpp5: XMM6-15 clobbered (clipped)");
    ClipCursor(NULL);
    CHECK(check_xmm6_15_preserved(hpp5_exercise, &ctx), "hpp5: XMM6-15 clobbered (unclipped)");
#endif

    DestroyWindow(top);
}

/* ================================================================== HPP-11 */
#define WM_HPP11_ECHO   (WM_USER + 10)
#define WM_HPP11_NEST   (WM_USER + 11)
#define WM_HPP11_REPLY  (WM_USER + 12)
#define WM_HPP11_BLOCK  (WM_USER + 13)
#define WM_HPP11_EXIT   (WM_USER + 14)

static HANDLE hpp11_unblock, hpp11_reply_done;
static volatile HWND hpp11_hwnd;
static HANDLE hpp11_ready;
static volatile LONG hpp11_reply_ismex_before, hpp11_reply_ismex_after;

static LRESULT CALLBACK hpp11_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_HPP11_ECHO) return (LRESULT)(wp * 3 + lp);
    if (m == WM_HPP11_NEST) {
        if (wp > 0) return SendMessageW((HWND)lp, WM_HPP11_NEST, wp - 1, (LPARAM)h) + 1;
        return 1;
    }
    if (m == WM_HPP11_REPLY) {
        hpp11_reply_ismex_before = (LONG)InSendMessageEx(NULL);
        ReplyMessage(0x5A5A);
        hpp11_reply_ismex_after = (LONG)InSendMessageEx(NULL);
        SetEvent(hpp11_reply_done);
        return 0x1234;
    }
    if (m == WM_HPP11_BLOCK) {
        WaitForSingleObject(hpp11_unblock, 5000);
        return 77;
    }
    if (m == WM_HPP11_EXIT) {
        ExitThread(0);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static DWORD WINAPI hpp11_recv_thread(void *p)
{
    int exit_mode = (int)(INT_PTR)p;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = hpp11_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = exit_mode ? L"h7ix_hpp11_exit" : L"h7ix_hpp11_cls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"w", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    hpp11_hwnd = h;
    SetEvent(hpp11_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) DispatchMessageW(&msg);
    DestroyWindow(h);
    return 0;
}
static DWORD WINAPI hpp11_short_sender(void *p)
{
    HWND h = (HWND)p;
    for (int i = 0; i < 8; i++) {
        if (SendMessageW(h, WM_HPP11_ECHO, (WPARAM)i, 7) != (LRESULT)(i * 3 + 7)) return 1;
    }
    return 0;
}
static void test_hpp11_send_cache(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = hpp11_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h7ix_hpp11_main";
    RegisterClassW(&wc);
    HWND h_main = CreateWindowExW(0, L"h7ix_hpp11_main", L"m", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);

    hpp11_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    hpp11_unblock = CreateEventA(NULL, TRUE, FALSE, NULL);
    hpp11_reply_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE tr = CreateThread(NULL, 0, hpp11_recv_thread, (void *)0, 0, NULL);
    WaitForSingleObject(hpp11_ready, 5000);
    HWND h_recv = hpp11_hwnd;
    CHECK(h_recv != NULL, "hpp11: recv hwnd");

    /* 1. High-rate burst (cache hit path) */
    for (int i = 0; i < 2000; i++) {
        LRESULT r = SendMessageW(h_recv, WM_HPP11_ECHO, (WPARAM)i, 5);
        if (r != (LRESULT)(i * 3 + 5)) { CHECK(0, "hpp11 burst i=%d r=%Id", i, r); break; }
    }

    /* 2. Nested cross-thread re-entrancy 8 deep (> 4-slot TLS cache -> exercises heap fallback!) */
    LRESULT nr = SendMessageW(h_recv, WM_HPP11_NEST, 8, (LPARAM)h_main);
    CHECK(nr == 9, "hpp11 nested depth 8 got %Id want 9", nr);

    /* 3. ReplyMessage + InSendMessageEx parity */
    LRESULT rr = SendMessageW(h_recv, WM_HPP11_REPLY, 0, 0);
    CHECK(rr == 0x5A5A, "hpp11 ReplyMessage got %Id", rr);
    CHECK(WaitForSingleObject(hpp11_reply_done, 5000) == WAIT_OBJECT_0, "hpp11 reply_done wait");
    CHECK(hpp11_reply_ismex_before == ISMEX_SEND && hpp11_reply_ismex_after == (ISMEX_SEND | ISMEX_REPLIED),
          "hpp11 ISMEX before=%ld after=%ld", hpp11_reply_ismex_before, hpp11_reply_ismex_after);

    /* 4. SendMessageTimeoutW abandonment (receiver frees cached tt_sent cleanly) */
    ResetEvent(hpp11_unblock);
    DWORD_PTR out = 0;
    SetLastError(0);
    LRESULT tr_ok = SendMessageTimeoutW(h_recv, WM_HPP11_BLOCK, 0, 0, SMTO_NORMAL, 25, &out);
    CHECK(!tr_ok && GetLastError() == ERROR_TIMEOUT, "hpp11 timeout ok=%Id err=%lu", tr_ok, GetLastError());
    SetEvent(hpp11_unblock);
    /* Follow-up send confirms receiver survived freeing abandoned cached tt_sent */
    CHECK(SendMessageW(h_recv, WM_HPP11_ECHO, 9, 1) == 28, "hpp11 post-timeout echo");

    /* 5. Short-lived sender threads (verifies TLS cache cleanup on thread exit) */
    for (int b = 0; b < 4; b++) {
        HANDLE st[8];
        for (int i = 0; i < 8; i++) st[i] = CreateThread(NULL, 0, hpp11_short_sender, h_recv, 0, NULL);
        WaitForMultipleObjects(8, st, TRUE, 5000);
        for (int i = 0; i < 8; i++) {
            DWORD ec = 99;
            GetExitCodeThread(st[i], &ec);
            CHECK(ec == 0, "hpp11 short sender %d/%d ec=%lu", b, i, ec);
            CloseHandle(st[i]);
        }
    }

    PostThreadMessageW(GetThreadId(tr), WM_QUIT, 0, 0);
    WaitForSingleObject(tr, 5000);
    CloseHandle(tr);

    /* 6. Receiver calls ExitThread inside WndProc (sent_frames_ended wakes sender cleanly) */
    HANDLE te = CreateThread(NULL, 0, hpp11_recv_thread, (void *)1, 0, NULL);
    WaitForSingleObject(hpp11_ready, 5000);
    HWND h_exit = hpp11_hwnd;
    DWORD_PTR ex_res = 0xDEAD;
    LRESULT ex_ok = SendMessageTimeoutW(h_exit, WM_HPP11_EXIT, 0, 0, SMTO_NORMAL, 3000, &ex_res);
    CHECK(!ex_ok, "hpp11 ExitThread in WndProc unexpectedly succeeded");
    WaitForSingleObject(te, 5000);
    CloseHandle(te);

    CloseHandle(hpp11_reply_done);
    CloseHandle(hpp11_unblock);
    CloseHandle(hpp11_ready);
    DestroyWindow(h_main);
}

/* ================================================================== HPP-2 (HID) */
static const char *hid_dir;
static const char *hid_host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", hid_dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void hid_cmd(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(hid_host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "hid_cmd %s", line);
    CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(hid_host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}
static int hid_conns(int n)
{
    char b[16] = "";
    DWORD got = 0;
    hid_cmd("conns %d", n);
    HANDLE f = CreateFileA(hid_host("/got"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, b, sizeof b - 1, &got, NULL);
    CloseHandle(f);
    return atoi(b);
}
static int hid_got, hid_bad;
static BYTE hid_last_rep[64];
static UINT hid_last_sz;
static BOOL hid_leave_queued;
static LRESULT CALLBACK hid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT && !hid_leave_queued) {
        BYTE buf[256];
        UINT sz = sizeof buf;
        UINT r = GetRawInputData((HRAWINPUT)lp, RID_INPUT, buf, &sz, sizeof(RAWINPUTHEADER));
        if (r == (UINT)-1) {
            hid_bad++;
        } else {
            RAWINPUT *ri = (RAWINPUT *)buf;
            if (ri->header.dwType != RIM_TYPEHID || ri->data.hid.dwSizeHid != 10 || ri->data.hid.dwCount != 1) hid_bad++;
            else {
                memcpy(hid_last_rep, ri->data.hid.bRawData, 10);
                hid_last_sz = ri->data.hid.dwSizeHid;
            }
        }
        hid_got++;
    }
    return DefWindowProcA(h, m, wp, lp);
}
static void test_hpp2_hid(const char *dir)
{
    hid_dir = dir;
    hid_cmd("hidpad 1 sony");
    hid_cmd("plug event1 sony @1");
    HANDLE sony = NULL;
    for (int t = 0; t < 600 && !sony; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        for (UINT i = 0; i < n && n != (UINT)-1; i++)
            if (l[i].dwType == RIM_TYPEHID) { sony = l[i].hDevice; break; }
        if (!sony) Sleep(5);
    }
    CHECK(sony != NULL, "hpp2: sony hidpad not discovered");
    if (!sony) return;

    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = hid_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "h7ix_hpp2_cls";
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "h7ix_hpp2_cls", "h", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    RAWINPUTDEVICE rd = { 1, 5, RIDEV_INPUTSINK, w };
    CHECK(RegisterRawInputDevices(&rd, 1, sizeof rd), "hpp2: RegisterRawInputDevices");
    for (int t = 0; t < 200 && hid_conns(1) < 1; t++) Sleep(5);
    CHECK(hid_conns(1) == 1, "hpp2: hidraw not opened");

    /* 1. High-rate burst of 200 reports read via GetRawInputData (SBO path in post_raw_hid + ms_raw_hid_bytes) */
    hid_got = hid_bad = 0;
    hid_leave_queued = FALSE;
    for (int i = 0; i < 200; i++) {
        char hex[32];
        snprintf(hex, sizeof hex, "01%02x8080800000080000", (unsigned)(i & 0xFF));
        hid_cmd("report 1 %s", hex);
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    }
    for (int t = 0; t < 400 && hid_got < 200; t++) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        if (hid_got < 200) MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }
    CHECK(hid_got == 200 && hid_bad == 0, "hpp2 burst: got=%d bad=%d", hid_got, hid_bad);
    CHECK(hid_last_sz == 10 && hid_last_rep[0] == 1 && hid_last_rep[1] == 199,
          "hpp2 last report: sz=%u b0=%02x b1=%02x", hid_last_sz, hid_last_rep[0], hid_last_rep[1]);

    /* 2. Batched read via GetRawInputBuffer */
    hid_leave_queued = TRUE;
    hid_cmd("report 1 01aa8080800000080000");
    hid_cmd("report 1 01bb8080800000080000");
    int buf_got = 0;
    BYTE last_b1 = 0;
    for (int t = 0; t < 400 && buf_got < 2; t++) {
        BYTE b[1024];
        UINT sz = sizeof b;
        UINT c = GetRawInputBuffer((PRAWINPUT)b, &sz, sizeof(RAWINPUTHEADER));
        if (c != (UINT)-1 && c > 0) {
            BYTE *p = b;
            for (UINT i = 0; i < c; i++) {
                /* GetRawInputBuffer always uses 64-bit header (24 bytes) + 8-byte RAWHID header */
                DWORD dwType = *(DWORD *)p;
                DWORD dwSize = *(DWORD *)(p + 4);
                if (dwType == RIM_TYPEHID && dwSize >= 42) {
                    last_b1 = p[24 + 8 + 1];
                    buf_got++;
                }
                p += (dwSize + 7u) & ~7u;
            }
        } else {
            Sleep(5);
        }
    }
    CHECK(buf_got == 2 && last_b1 == 0xbb, "hpp2 GetRawInputBuffer: got=%d last_b1=%02x", buf_got, last_b1);

    rd.dwFlags = RIDEV_REMOVE; rd.hwndTarget = NULL;
    RegisterRawInputDevices(&rd, 1, sizeof rd);
    DestroyWindow(w);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "noop")) return 0;
    if (argc >= 4 && !strcmp(argv[1], "peer")) {
        HANDLE er = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE es = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (er) { SetEvent(er); CloseHandle(er); }
        if (es) { WaitForSingleObject(es, 15000); CloseHandle(es); }
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "dls9_target")) return run_dls9_target(argv[2]);
    if (argc >= 4 && !strcmp(argv[1], "dls9_sender")) return run_dls9_sender(argv[2], argv[3]);

    if (argc >= 3 && !strcmp(argv[1], "hid")) {
        test_hpp2_hid(argv[2]);
        if (fails) { printf("TEST_H7_INPUT_XMM_1440 hid FAILED (%d)\n", fails); return 1; }
        printf("TEST_H7_INPUT_XMM_1440 hid OK\n");
        return 0;
    }

    xmtest_t xt = (xmtest_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXmTest");
    CHECK(xt != NULL, "TitaniaXmTest missing (need TITANIA_TEST_HOOKS=1)");
    if (xt) {
        test_hpp10_hbroker_keep(xt);
        test_lpf8_alive_cache(xt);
    }
    test_dls9_undo_protect_aba();
    test_dls8_placement();
    test_hpp5_hot_exports();
    test_hpp11_send_cache();

    if (fails) {
        printf("TEST_H7_INPUT_XMM_1440 core FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H7_INPUT_XMM_1440 core OK\n");
    return 0;
}
