/* Hunt 65 P3 #2 regression test (mfplat.cpp / mf_attr.h / mfsession.cpp):
 * tt_mf_attr_lock / tt_mf_attr_unlock + Attributes::lock_ backed by 0-spill recursive tt::CallMutex.
 * Covers:
 *   1. Recursive LockStore/UnlockStore + nested Get/Set/GetCount on IMFAttributes.
 *   2. Unmatched UnlockStore (unlocked & cross-thread non-owner) does not underflow or release lock.
 *   3. Cross-thread mutual exclusion and visibility across LockStore/UnlockStore.
 *   4. XMM6-15 callee-saved preservation across LockStore/UnlockStore on x64.
 *   5. SuspendThread/ResumeThread and TerminateThread while blocked in LockStore.
 *   6. Multi-threaded recursive LockStore stress + derived stores (IMFSample, IMFMediaType,
 *      IMFTopology, IMFTopologyNode). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#ifdef _WIN64
static __attribute__((noinline)) void check_xmm6_15_preserved(void (*fn)(void *), void *arg, const char *label)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0x5A3C000000000001ULL + (uint64_t)i * 0x0102030405060708ULL;
    memset(after, 0, sizeof(after));
    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        "mov %2, %%rcx\n\t"
        "sub $0x28, %%rsp\n\t"
        "call *%3\n\t"
        "add $0x28, %%rsp\n\t"
        "movdqu %%xmm6, 0x00(%1)\n\t"
        "movdqu %%xmm7, 0x10(%1)\n\t"
        "movdqu %%xmm8, 0x20(%1)\n\t"
        "movdqu %%xmm9, 0x30(%1)\n\t"
        "movdqu %%xmm10, 0x40(%1)\n\t"
        "movdqu %%xmm11, 0x50(%1)\n\t"
        "movdqu %%xmm12, 0x60(%1)\n\t"
        "movdqu %%xmm13, 0x70(%1)\n\t"
        "movdqu %%xmm14, 0x80(%1)\n\t"
        "movdqu %%xmm15, 0x90(%1)\n\t"
        :
        : "r"(before), "r"(after), "r"(arg), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc"
    );
    CHECK(memcmp(before, after, sizeof(before)) == 0, "%s corrupted XMM6-15", label);
}

static void mf_lock_unlock_call(void *arg)
{
    IMFAttributes *attr = (IMFAttributes *)arg;
    IMFAttributes_LockStore(attr);
    IMFAttributes_LockStore(attr);
    IMFAttributes_UnlockStore(attr);
    IMFAttributes_UnlockStore(attr);
}
#endif

static const GUID kAttrA = { 0x65a01440, 0x1111, 0x2222, { 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4 } };
static const GUID kAttrB = { 0x65a01440, 0x1111, 0x2222, { 0xaa, 0xbb, 0xcc, 0xdd, 5, 6, 7, 8 } };

struct mf_contend_ctx {
    IMFAttributes *attr;
    HANDLE started;
    HANDLE entered;
    volatile LONG active;
    volatile LONG overlap;
    volatile LONG done;
    UINT32 seen_val;
};

static DWORD WINAPI mf_unmatched_unlock_thread(LPVOID arg)
{
    IMFAttributes *attr = (IMFAttributes *)arg;
    /* UnlockStore on non-owner thread while owner holds LockStore must NOT release owner's lock */
    HRESULT hr = IMFAttributes_UnlockStore(attr);
    return (hr == S_OK) ? 0 : 1;
}

static DWORD WINAPI mf_waiter_thread(LPVOID arg)
{
    struct mf_contend_ctx *c = (struct mf_contend_ctx *)arg;
    SetEvent(c->started);
    HRESULT hr = IMFAttributes_LockStore(c->attr);
    if (hr != S_OK) return 1;
    if (InterlockedIncrement(&c->active) != 1)
        InterlockedIncrement(&c->overlap);
    UINT32 v = 0;
    IMFAttributes_GetUINT32(c->attr, &kAttrA, &v);
    c->seen_val = v;
    if (c->entered) SetEvent(c->entered);
    InterlockedDecrement(&c->active);
    IMFAttributes_UnlockStore(c->attr);
    InterlockedIncrement(&c->done);
    return 0;
}

struct mf_stress_ctx {
    IMFAttributes *attr;
    volatile LONG *active;
    volatile LONG *overlap;
    int id;
};

static DWORD WINAPI mf_stress_thread(LPVOID arg)
{
    struct mf_stress_ctx *c = (struct mf_stress_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        IMFAttributes_LockStore(c->attr);
        IMFAttributes_LockStore(c->attr); /* recursive */
        if (InterlockedIncrement(c->active) != 1)
            InterlockedIncrement(c->overlap);
        IMFAttributes_SetUINT32(c->attr, &kAttrA, (UINT32)(c->id * 1000 + i));
        UINT32 v = 0;
        IMFAttributes_GetUINT32(c->attr, &kAttrA, &v);
        if (v != (UINT32)(c->id * 1000 + i))
            InterlockedIncrement(c->overlap);
        InterlockedDecrement(c->active);
        IMFAttributes_UnlockStore(c->attr);
        IMFAttributes_UnlockStore(c->attr);
    }
    return 0;
}

static void test_mf_attr_lock(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    CHECK(hr == S_OK, "MFStartup failed hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IMFAttributes *attr = NULL;
    hr = MFCreateAttributes(&attr, 4);
    CHECK(hr == S_OK && attr != NULL, "MFCreateAttributes failed hr=0x%08lx", (unsigned long)hr);
    if (!attr) { MFShutdown(); return; }

    /* 1. Recursive LockStore + nested Get/Set/GetCount + UnlockStore */
    CHECK(IMFAttributes_LockStore(attr) == S_OK, "LockStore 1 failed");
    CHECK(IMFAttributes_LockStore(attr) == S_OK, "LockStore 2 (recursive) failed");
    CHECK(IMFAttributes_SetUINT32(attr, &kAttrA, 111) == S_OK, "SetUINT32 under LockStore failed");
    CHECK(IMFAttributes_SetUINT32(attr, &kAttrB, 222) == S_OK, "SetUINT32 B under LockStore failed");
    UINT32 v = 0, cnt = 0;
    CHECK(IMFAttributes_GetUINT32(attr, &kAttrA, &v) == S_OK && v == 111, "GetUINT32 under LockStore v=%u", v);
    CHECK(IMFAttributes_GetCount(attr, &cnt) == S_OK && cnt == 2, "GetCount under LockStore cnt=%u", cnt);
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "UnlockStore 1 failed");
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "UnlockStore 2 failed");

    /* 2. Unmatched UnlockStore when unlocked (must not underflow depth) */
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "unmatched UnlockStore failed");
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "double unmatched UnlockStore failed");
    CHECK(IMFAttributes_LockStore(attr) == S_OK, "LockStore after unmatched unlock failed");
    HANDLE bad_u = CreateThread(NULL, 0, mf_unmatched_unlock_thread, attr, 0, NULL);
    CHECK(WaitForSingleObject(bad_u, 5000) == WAIT_OBJECT_0, "unmatched unlock thread failed");
    CloseHandle(bad_u);

    /* 3. Cross-thread contention: waiter must block until owner unlocks, then observe updated value */
    struct mf_contend_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.attr = attr;
    ctx.started = CreateEventA(NULL, FALSE, FALSE, NULL);
    ctx.entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    ctx.active = 1; /* owner holds lock */

    HANDLE w1 = CreateThread(NULL, 0, mf_waiter_thread, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(ctx.started, 5000) == WAIT_OBJECT_0, "waiter did not start");
    Sleep(30);
    CHECK(InterlockedCompareExchange(&ctx.done, 0, 0) == 0,
          "waiter entered LockStore while owner still held it (or cross-thread UnlockStore broke exclusion)");

    CHECK(IMFAttributes_SetUINT32(attr, &kAttrA, 777) == S_OK, "SetUINT32 777 failed");
    InterlockedDecrement(&ctx.active);
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "owner UnlockStore failed");

    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "waiter did not finish after UnlockStore");
    CHECK(ctx.done == 1 && ctx.overlap == 0 && ctx.seen_val == 777,
          "contention done=%ld overlap=%ld seen=%u", ctx.done, ctx.overlap, ctx.seen_val);
    CloseHandle(w1);

    /* 4. XMM6-15 preservation on x64 */
#ifdef _WIN64
    check_xmm6_15_preserved(mf_lock_unlock_call, attr, "IMFAttributes LockStore/UnlockStore");
#endif

    /* 5. SuspendThread/ResumeThread + TerminateThread while blocked in LockStore */
    CHECK(IMFAttributes_LockStore(attr) == S_OK, "owner LockStore for suspend test failed");
    ctx.done = 0;
    ctx.active = 1;
    ctx.overlap = 0;
    ctx.seen_val = 0;
    HANDLE w_susp = CreateThread(NULL, 0, mf_waiter_thread, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(ctx.started, 5000) == WAIT_OBJECT_0, "w_susp did not start");
    Sleep(25);
    DWORD sc = SuspendThread(w_susp);
    CHECK(sc != (DWORD)-1, "SuspendThread while blocked in LockStore failed err=%lu", GetLastError());
    Sleep(15);
    CHECK(ResumeThread(w_susp) != (DWORD)-1, "ResumeThread failed");

    struct mf_contend_ctx ctx_term;
    memset(&ctx_term, 0, sizeof(ctx_term));
    ctx_term.attr = attr;
    ctx_term.started = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE w_term = CreateThread(NULL, 0, mf_waiter_thread, &ctx_term, 0, NULL);
    CHECK(WaitForSingleObject(ctx_term.started, 5000) == WAIT_OBJECT_0, "w_term did not start");
    Sleep(25);
    CHECK(TerminateThread(w_term, 0), "TerminateThread while blocked in LockStore failed err=%lu", GetLastError());
    CHECK(WaitForSingleObject(w_term, 5000) == WAIT_OBJECT_0, "w_term did not terminate");
    CloseHandle(w_term);
    CloseHandle(ctx_term.started);

    CHECK(IMFAttributes_SetUINT32(attr, &kAttrA, 888) == S_OK, "SetUINT32 888 failed");
    InterlockedDecrement(&ctx.active);
    CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "owner UnlockStore after term/susp failed");
    CHECK(WaitForSingleObject(w_susp, 5000) == WAIT_OBJECT_0, "w_susp did not wake after UnlockStore");
    CHECK(ctx.done == 1 && ctx.overlap == 0 && ctx.seen_val == 888,
          "suspend/term done=%ld overlap=%ld seen=%u", ctx.done, ctx.overlap, ctx.seen_val);
    CloseHandle(w_susp);
    CloseHandle(ctx.started);
    CloseHandle(ctx.entered);

    /* 6. Multi-threaded recursive LockStore stress + derived stores (Sample, MediaType, Topology, TopologyNode) */
    volatile LONG s_active = 0, s_overlap = 0;
    struct mf_stress_ctx sctx[4];
    HANDLE sth[4];
    for (int i = 0; i < 4; i++) {
        sctx[i].attr = attr;
        sctx[i].active = &s_active;
        sctx[i].overlap = &s_overlap;
        sctx[i].id = i + 1;
        sth[i] = CreateThread(NULL, 0, mf_stress_thread, &sctx[i], 0, NULL);
        CHECK(sth[i] != NULL, "stress thread %d failed", i);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(WaitForSingleObject(sth[i], 10000) == WAIT_OBJECT_0, "stress thread %d hung", i);
        CloseHandle(sth[i]);
    }
    CHECK(s_overlap == 0, "stress overlap=%ld", s_overlap);

    IMFSample *sample = NULL;
    IMFMediaType *mt = NULL;
    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    CHECK(MFCreateSample(&sample) == S_OK && sample != NULL, "MFCreateSample failed");
    CHECK(MFCreateMediaType(&mt) == S_OK && mt != NULL, "MFCreateMediaType failed");
    CHECK(MFCreateTopology(&topo) == S_OK && topo != NULL, "MFCreateTopology failed");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &node) == S_OK && node != NULL, "MFCreateTopologyNode failed");
    if (sample) {
        CHECK(IMFSample_LockStore(sample) == S_OK, "IMFSample LockStore failed");
        CHECK(IMFSample_SetSampleTime(sample, 12345) == S_OK, "IMFSample SetSampleTime under LockStore failed");
        LONGLONG st = 0;
        CHECK(IMFSample_GetSampleTime(sample, &st) == S_OK && st == 12345, "IMFSample GetSampleTime=%lld", (long long)st);
        CHECK(IMFSample_UnlockStore(sample) == S_OK, "IMFSample UnlockStore failed");
        IMFSample_Release(sample);
    }
    if (mt) {
        CHECK(IMFMediaType_LockStore(mt) == S_OK, "IMFMediaType LockStore failed");
        CHECK(IMFMediaType_SetUINT32(mt, &kAttrA, 42) == S_OK, "IMFMediaType SetUINT32 under LockStore failed");
        CHECK(IMFMediaType_UnlockStore(mt) == S_OK, "IMFMediaType UnlockStore failed");
        IMFMediaType_Release(mt);
    }
    if (topo && node) {
        CHECK(IMFTopology_LockStore(topo) == S_OK, "IMFTopology LockStore failed");
        CHECK(IMFTopology_AddNode(topo, node) == S_OK, "IMFTopology AddNode under LockStore failed");
        WORD ncnt = 0;
        CHECK(IMFTopology_GetNodeCount(topo, &ncnt) == S_OK && ncnt == 1, "IMFTopology GetNodeCount=%u", ncnt);
        CHECK(IMFTopology_UnlockStore(topo) == S_OK, "IMFTopology UnlockStore failed");
        CHECK(IMFTopologyNode_LockStore(node) == S_OK, "IMFTopologyNode LockStore failed");
        CHECK(IMFTopologyNode_SetUINT32(node, &kAttrB, 99) == S_OK, "IMFTopologyNode SetUINT32 failed");
        CHECK(IMFTopologyNode_UnlockStore(node) == S_OK, "IMFTopologyNode UnlockStore failed");
    }
    if (node) IMFTopologyNode_Release(node);
    if (topo) IMFTopology_Release(topo);

    /* 7. Multi-waiter wake-relay race under SuspendThread/TerminateThread (review #5992 finding 1):
     *    Owner holds LockStore while waiters B and C both sleep in futex wait. Owner unlocks while
     *    racing SuspendThread/TerminateThread on B — even if B consumes FUTEX_WAKE(1) and bails out
     *    on stop-due, C must always wake and never deadlock. */
    for (int round = 0; round < 16; round++) {
        CHECK(IMFAttributes_LockStore(attr) == S_OK, "round %d owner LockStore failed", round);
        struct mf_contend_ctx ctx_b, ctx_c;
        memset(&ctx_b, 0, sizeof(ctx_b));
        memset(&ctx_c, 0, sizeof(ctx_c));
        ctx_b.attr = attr;
        ctx_c.attr = attr;
        ctx_b.started = CreateEventA(NULL, FALSE, FALSE, NULL);
        ctx_c.started = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE tb = CreateThread(NULL, 0, mf_waiter_thread, &ctx_b, 0, NULL);
        HANDLE tc = CreateThread(NULL, 0, mf_waiter_thread, &ctx_c, 0, NULL);
        CHECK(WaitForSingleObject(ctx_b.started, 5000) == WAIT_OBJECT_0, "round %d B did not start", round);
        CHECK(WaitForSingleObject(ctx_c.started, 5000) == WAIT_OBJECT_0, "round %d C did not start", round);
        Sleep(10); /* let both waiters park in FUTEX_WAIT(&state, 2) */

        /* Case 0: SuspendThread(B) then UnlockStore() — B is guaranteed blocked, so C must wake
         *         and finish BEFORE ResumeThread(B) (verifies no lost FUTEX_WAKE(1)).
         * Case 1: TerminateThread(B) immediately followed by UnlockStore() (without waiting for B first)
         *         — races UnlockStore's FUTEX_WAKE(1) directly with SIG_SUSPEND on B; B must not steal
         *         the lock and must relay wake so C always finishes.
         * Case 2: UnlockStore() immediately followed by SuspendThread(B) + brief pause + ResumeThread(B)
         *         — hits the post-FUTEX_WAKE epilogue window; both B and C must finish cleanly. */
        int mode = round % 3;
        if (mode == 0) {
            DWORD sc2 = SuspendThread(tb);
            CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "round %d UnlockStore failed", round);
            CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "round %d C hung while B suspended (lost wake)", round);
            if (sc2 != (DWORD)-1) ResumeThread(tb);
        } else if (mode == 1) {
            TerminateThread(tb, 0);
            CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "round %d UnlockStore failed", round);
            CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "round %d C hung after B terminated (lost wake)", round);
        } else {
            CHECK(IMFAttributes_UnlockStore(attr) == S_OK, "round %d UnlockStore failed", round);
            DWORD sc2 = SuspendThread(tb);
            Sleep(5);
            if (sc2 != (DWORD)-1) ResumeThread(tb);
            CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "round %d C hung after post-unlock suspend", round);
        }
        CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0, "round %d B did not finish", round);
        CHECK(ctx_c.done == 1, "round %d C done=%ld", round, ctx_c.done);
        CloseHandle(tb);
        CloseHandle(tc);
        CloseHandle(ctx_b.started);
        CloseHandle(ctx_c.started);
    }

    IMFAttributes_Release(attr);
    MFShutdown();
}

int main(void)
{
    test_mf_attr_lock();
    if (fails) {
        printf("TEST_H65_P3_SEH_MSG_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H65_P3_SEH_MSG_1440 OK\n");
    return 0;
}
