/*
 * Regression tests for P4 siblings:
 *   - CN14-SIB (src/ntdll_sec_ext.cpp): RtlAbsoluteToSelfRelativeSD, RtlMakeSelfRelativeSD,
 *     and RtlSelfRelativeToAbsoluteSD pre-measure 8-byte SID/ACL headers before full payload
 *     probe on undersized output buffers (while still probing full payload when buffers fit).
 *   - AION2-FT-4b (src/frame_trace.cpp): preserve guest CRT errno across gone() SYS_tgkill
 *     in bucket_owner_dead on the 64-bucket-full reclaim path under TITANIA_FRAME_TRACE=1.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                 ((NTSTATUS)0x00000000L)
#define ST_ACCESS_VIOLATION        ((NTSTATUS)0xC0000005L)
#define ST_BUFFER_TOO_SMALL        ((NTSTATUS)0xC0000023L)
#define ST_INVALID_SECURITY_DESCR  ((NTSTATUS)0xC0000079L)
#define ST_BAD_DESCRIPTOR_FORMAT   ((NTSTATUS)0xC00000E7L)

#ifdef _WIN64
#define IP_FIELD Rip
#else
#define IP_FIELD Eip
#endif

static BYTE *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (p) VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old);
    return p;
}

static jmp_buf g_av_jb;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(g_av_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call, label) do { \
    void *vh_ = AddVectoredExceptionHandler(1, av_veh); \
    if (!setjmp(g_av_jb)) { \
        NTSTATUS st_ = (call); \
        CHECK(0, "%s: returned 0x%08lX instead of raising C0000005", (label), (unsigned long)st_); \
    } \
    RemoveVectoredExceptionHandler(vh_); \
} while (0)

/* ================================================================== 1. CN14-SIB */
static void test_cn14_sib(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pAbs2Rel)(const void *, void *, ULONG *) =
        (void *)GetProcAddress(nt, "RtlAbsoluteToSelfRelativeSD");
    NTSTATUS (WINAPI *pMakeRel)(const void *, void *, DWORD *) =
        (void *)GetProcAddress(nt, "RtlMakeSelfRelativeSD");
    NTSTATUS (WINAPI *pRel2Abs)(const void *, void *, DWORD *, ACL *, DWORD *,
                                ACL *, DWORD *, void *, DWORD *, void *, DWORD *) =
        (void *)GetProcAddress(nt, "RtlSelfRelativeToAbsoluteSD");
    CHECK(pAbs2Rel && pMakeRel && pRel2Abs, "missing Rtl*SD exports");
    if (!pAbs2Rel || !pMakeRel || !pRel2Abs) return;

    BYTE *p_sid = alloc_guard_pair();
    BYTE *p_acl = alloc_guard_pair();
    BYTE *p_rel1 = alloc_guard_pair();
    BYTE *p_rel2 = alloc_guard_pair();
    CHECK(p_sid && p_acl && p_rel1 && p_rel2, "VirtualAlloc failed");
    if (!p_sid || !p_acl || !p_rel1 || !p_rel2) return;

    /* 8-byte header-only SID (rev=1, subauth=3 => 20 bytes) abutting PAGE_NOACCESS */
    BYTE *short_sid = p_sid + 4096 - 8;
    short_sid[0] = 1; short_sid[1] = 3;
    memset(short_sid + 2, 0, 5); short_sid[7] = 5;

    /* 8-byte header-only ACL (rev=2, AclSize=64, AceCount=1) abutting PAGE_NOACCESS */
    ACL *short_acl = (ACL *)(p_acl + 4096 - 8);
    short_acl->AclRevision = 2;
    short_acl->Sbz1 = 0;
    short_acl->AclSize = 64;
    short_acl->AceCount = 1;
    short_acl->Sbz2 = 0;

    SECURITY_DESCRIPTOR abs_sd;
    memset(&abs_sd, 0, sizeof abs_sd);
    abs_sd.Revision = 1;
    abs_sd.Control = SE_DACL_PRESENT;
    abs_sd.Owner = short_sid;
    abs_sd.Group = short_sid;
    abs_sd.Dacl = short_acl;

    BYTE out[256];

    /* 1a. RtlAbsoluteToSelfRelativeSD: NULL and undersized output buffers measure 8-byte headers */
    ULONG len = 0;
    NTSTATUS st = pAbs2Rel(&abs_sd, NULL, &len);
    CHECK(st == ST_BUFFER_TOO_SMALL && len == 124,
          "RtlAbsoluteToSelfRelativeSD NULL: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/124)",
          (unsigned long)st, (unsigned long)len);

    len = 123;
    st = pAbs2Rel(&abs_sd, out, &len);
    CHECK(st == ST_BUFFER_TOO_SMALL && len == 124,
          "RtlAbsoluteToSelfRelativeSD small: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/124)",
          (unsigned long)st, (unsigned long)len);

    /* 1b. RtlAbsoluteToSelfRelativeSD: sufficient buffer still probes full payload and rejects */
    len = 124;
    st = pAbs2Rel(&abs_sd, out, &len);
    CHECK(st == ST_INVALID_SECURITY_DESCR,
          "RtlAbsoluteToSelfRelativeSD fit-short-payload: st=0x%08lX (want INVALID_SECURITY_DESCR)",
          (unsigned long)st);

    /* 1c. RtlAbsoluteToSelfRelativeSD: SD_ANY_PART still counts non-null Dacl even without SE_DACL_PRESENT */
    SECURITY_DESCRIPTOR abs_noflag = abs_sd;
    abs_noflag.Control = 0;
    len = 0;
    st = pAbs2Rel(&abs_noflag, NULL, &len);
    CHECK(st == ST_BUFFER_TOO_SMALL && len == 124,
          "RtlAbsoluteToSelfRelativeSD !SE_DACL_PRESENT: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/124)",
          (unsigned long)st, (unsigned long)len);

    /* 1d. RtlMakeSelfRelativeSD: NULL and undersized output buffers measure 8-byte headers without AV */
    DWORD dlen = 0;
    st = pMakeRel(&abs_sd, NULL, &dlen);
    CHECK(st == ST_BUFFER_TOO_SMALL && dlen == 124,
          "RtlMakeSelfRelativeSD NULL: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/124)",
          (unsigned long)st, (unsigned long)dlen);

    dlen = 123;
    st = pMakeRel(&abs_sd, out, &dlen);
    CHECK(st == ST_BUFFER_TOO_SMALL && dlen == 124,
          "RtlMakeSelfRelativeSD small: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/124)",
          (unsigned long)st, (unsigned long)dlen);

    /* 1e. RtlMakeSelfRelativeSD: non-SD_ANY_PART skips Dacl when SE_DACL_PRESENT is unset */
    abs_noflag.Dacl = (ACL *)(p_acl + 4096 + 16); /* unmapped, must be ignored */
    dlen = 0;
    st = pMakeRel(&abs_noflag, NULL, &dlen);
    CHECK(st == ST_BUFFER_TOO_SMALL && dlen == 60,
          "RtlMakeSelfRelativeSD !SE_DACL_PRESENT: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/60)",
          (unsigned long)st, (unsigned long)dlen);

    /* 1f. RtlMakeSelfRelativeSD: SD_UNCHECKED accepts rev=2 SD and AclSize=4 on undersized buffer */
    ACL small4_acl = { 9, 0, 4, 0, 0 };
    SECURITY_DESCRIPTOR abs_rev2 = abs_sd;
    abs_rev2.Revision = 2;
    abs_rev2.Dacl = &small4_acl;
    dlen = 0;
    st = pMakeRel(&abs_rev2, NULL, &dlen);
    CHECK(st == ST_BUFFER_TOO_SMALL && dlen == 64,
          "RtlMakeSelfRelativeSD SD_UNCHECKED rev2/acl4: st=0x%08lX len=%lu (want BUFFER_TOO_SMALL/64)",
          (unsigned long)st, (unsigned long)dlen);

    /* 1g. RtlMakeSelfRelativeSD: sufficient buffer still probes full payload and raises C0000005 */
    dlen = 124;
    EXPECT_AV(pMakeRel(&abs_sd, out, &dlen), "RtlMakeSelfRelativeSD fit-short-payload");

    /* 1h. RtlSelfRelativeToAbsoluteSD: self-relative SD with header-only Owner SID abutting PAGE_NOACCESS */
    SECURITY_DESCRIPTOR_RELATIVE *rel_sid = (SECURITY_DESCRIPTOR_RELATIVE *)(p_rel1 + 4096 - 28);
    memset(rel_sid, 0, 20);
    rel_sid->Revision = 1;
    rel_sid->Control = SE_SELF_RELATIVE;
    rel_sid->Owner = 20;
    memcpy((BYTE *)rel_sid + 20, short_sid, 8);

    DWORD al = 0, dl = 0, sl = 0, ol = 0, gl = 0;
    st = pRel2Abs(rel_sid, NULL, &al, NULL, &dl, NULL, &sl, NULL, &ol, NULL, &gl);
    CHECK(st == ST_BUFFER_TOO_SMALL && al == sizeof(SECURITY_DESCRIPTOR) &&
          ol == 20 && gl == 0 && sl == 0 && dl == 0,
          "RtlSelfRelativeToAbsoluteSD short-SID: st=0x%08lX al=%lu ol=%lu gl=%lu sl=%lu dl=%lu",
          (unsigned long)st, (unsigned long)al, (unsigned long)ol, (unsigned long)gl,
          (unsigned long)sl, (unsigned long)dl);

    /* 1i. RtlSelfRelativeToAbsoluteSD: self-relative SD with header-only DACL abutting PAGE_NOACCESS */
    SECURITY_DESCRIPTOR_RELATIVE *rel_acl = (SECURITY_DESCRIPTOR_RELATIVE *)(p_rel2 + 4096 - 28);
    memset(rel_acl, 0, 20);
    rel_acl->Revision = 1;
    rel_acl->Control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
    rel_acl->Dacl = 20;
    memcpy((BYTE *)rel_acl + 20, short_acl, 8);

    al = sizeof(SECURITY_DESCRIPTOR); dl = 63; sl = 0; ol = 0; gl = 0;
    SECURITY_DESCRIPTOR abs_out;
    BYTE dacl_out[64];
    st = pRel2Abs(rel_acl, &abs_out, &al, (ACL *)dacl_out, &dl, NULL, &sl, NULL, &ol, NULL, &gl);
    CHECK(st == ST_BUFFER_TOO_SMALL && al == sizeof(SECURITY_DESCRIPTOR) &&
          dl == 64 && sl == 0 && ol == 0 && gl == 0,
          "RtlSelfRelativeToAbsoluteSD short-DACL small: st=0x%08lX al=%lu dl=%lu",
          (unsigned long)st, (unsigned long)al, (unsigned long)dl);

    /* 1j. RtlSelfRelativeToAbsoluteSD: sufficient buffers still probe full payload and reject */
    al = sizeof(SECURITY_DESCRIPTOR); dl = 64; sl = 0; ol = 0; gl = 0;
    st = pRel2Abs(rel_acl, &abs_out, &al, (ACL *)dacl_out, &dl, NULL, &sl, NULL, &ol, NULL, &gl);
    CHECK(st == ST_INVALID_SECURITY_DESCR,
          "RtlSelfRelativeToAbsoluteSD fit-short-DACL: st=0x%08lX (want INVALID_SECURITY_DESCR)",
          (unsigned long)st);

    /* 1k. RtlSelfRelativeToAbsoluteSD: non-self-relative input still returns BAD_DESCRIPTOR_FORMAT before len probe */
    SECURITY_DESCRIPTOR valid_abs;
    memset(&valid_abs, 0, sizeof valid_abs);
    valid_abs.Revision = 1;
    st = pRel2Abs(&valid_abs, NULL, (DWORD *)(p_sid + 4096 + 16), NULL, &dl, NULL, &sl, NULL, &ol, NULL, &gl);
    CHECK(st == ST_BAD_DESCRIPTOR_FORMAT,
          "RtlSelfRelativeToAbsoluteSD non-rel precedence: st=0x%08lX (want BAD_DESCRIPTOR_FORMAT)",
          (unsigned long)st);

    /* 1l. RtlSelfRelativeToAbsoluteSD: bad owner_len pointer on valid short-header SD returns STATUS_ACCESS_VIOLATION */
    al = 0; dl = 0; sl = 0; gl = 0;
    st = pRel2Abs(rel_sid, NULL, &al, NULL, &dl, NULL, &sl, NULL, (DWORD *)(p_sid + 4096 + 16), NULL, &gl);
    CHECK(st == ST_ACCESS_VIOLATION,
          "RtlSelfRelativeToAbsoluteSD bad owner_len: st=0x%08lX (want ACCESS_VIOLATION)",
          (unsigned long)st);

    VirtualFree(p_sid, 0, MEM_RELEASE);
    VirtualFree(p_acl, 0, MEM_RELEASE);
    VirtualFree(p_rel1, 0, MEM_RELEASE);
    VirtualFree(p_rel2, 0, MEM_RELEASE);
}

/* ================================================================== 2. AION2-FT-4b */
#define FT4B_EXC_CODE 0xE0001440u
static volatile LONG g_bp_hits;
static LONG CALLBACK bp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT) {
        InterlockedIncrement(&g_bp_hits);
        ep->ContextRecord->IP_FIELD = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress + 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ep->ExceptionRecord->ExceptionCode == FT4B_EXC_CODE) {
        InterlockedIncrement(&g_bp_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;

/* Raised during FLS teardown (after tt_seh_thread_exit) so the exiting thread acquires an exc_bucket
 * whose Linux TID truly exits (SYS_tgkill -> ESRCH), exercising gone() in bucket_owner_dead(). */
static VOID WINAPI ft4b_fls_cb(PVOID data)
{
    (void)data;
    RaiseException(FT4B_EXC_CODE, 0, 0, NULL);
}

static DWORD WINAPI ft4b_exiter_worker(void *arg)
{
    (void)arg;
    FlsSetValue(g_fls_slot, (PVOID)1);
    return 0;
}

struct reclaim_arg {
    int want_errno;
    int got_errno;
    HANDLE done;
    HANDLE release;
};

static DWORD WINAPI ft4b_reclaim_worker(void *arg)
{
    struct reclaim_arg *a = (struct reclaim_arg *)arg;
    errno = a->want_errno;
    RaiseException(FT4B_EXC_CODE, 0, 0, NULL);
    a->got_errno = errno;
    SetEvent(a->done);
    WaitForSingleObject(a->release, INFINITE);
    return 0;
}

static void test_aion2_ft4b_child(void)
{
    void *vh = AddVectoredExceptionHandler(1, bp_veh);
    g_bp_hits = 0;
    g_fls_slot = FlsAlloc(ft4b_fls_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc failed (%lu)", GetLastError());
    if (g_fls_slot == FLS_OUT_OF_INDEXES) {
        RemoveVectoredExceptionHandler(vh);
        return;
    }

    /* Fill all 64 exc_buckets with truly exited Linux TIDs so the 65th thread hits gone() -> SYS_tgkill ESRCH */
    HANDLE thr[8];
    for (int batch = 0; batch < 8; batch++) {
        for (int i = 0; i < 8; i++) {
            thr[i] = CreateThread(NULL, 0, ft4b_exiter_worker, NULL, 0, NULL);
            CHECK(thr[i] != NULL, "CreateThread failed batch %d/%d", batch, i);
        }
        CHECK(WaitForMultipleObjects(8, thr, TRUE, 5000) == WAIT_OBJECT_0,
              "FT-4b exiter wait batch %d timeout", batch);
        for (int i = 0; i < 8; i++) CloseHandle(thr[i]);
    }
    /* Brief yield so kernel finishes reaping the last batch's exiting Linux tasks before tgkill */
    Sleep(20);

    /* Fresh threads hitting the 64-bucket-full reclaim path must keep their CRT errno intact.
     * Keep each thread alive until all 4 have reclaimed so none frees a bucket back to owner=0. */
    static const int sentinels[] = { EACCES, 42, 0, EINVAL };
    HANDLE rel_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE rthr[4] = {};
    struct reclaim_arg ra[4];
    for (unsigned i = 0; i < 4; i++) {
        ra[i].want_errno = sentinels[i];
        ra[i].got_errno = -1;
        ra[i].done = CreateEventA(NULL, FALSE, FALSE, NULL);
        ra[i].release = rel_ev;
        rthr[i] = CreateThread(NULL, 0, ft4b_reclaim_worker, &ra[i], 0, NULL);
        CHECK(rthr[i] != NULL, "reclaim CreateThread %u failed", i);
        if (rthr[i])
            CHECK(WaitForSingleObject(ra[i].done, 5000) == WAIT_OBJECT_0, "reclaim thread %u timeout", i);
    }
    SetEvent(rel_ev);
    for (unsigned i = 0; i < 4; i++) {
        if (rthr[i]) {
            CHECK(WaitForSingleObject(rthr[i], 5000) == WAIT_OBJECT_0, "reclaim join %u timeout", i);
            CloseHandle(rthr[i]);
            CHECK(ra[i].got_errno == ra[i].want_errno,
                  "FT-4b errno clobbered on reclaim[%u]: got=%d want=%d (ESRCH=%d)",
                  i, ra[i].got_errno, ra[i].want_errno, ESRCH);
        }
        CloseHandle(ra[i].done);
    }
    CloseHandle(rel_ev);
    FlsFree(g_fls_slot);
    g_fls_slot = FLS_OUT_OF_INDEXES;

    CHECK(g_bp_hits == 64 + (LONG)(sizeof(sentinels) / sizeof(sentinels[0])),
          "FT-4b exc hits=%ld", g_bp_hits);
    RemoveVectoredExceptionHandler(vh);
}

static void test_aion2_ft4b_parent(void)
{
    /* Always run the FT-4b check in a child process with TITANIA_FRAME_TRACE=1 so standalone runs test it too */
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    CHECK(GetModuleFileNameA(NULL, exe, sizeof exe) > 0, "GetModuleFileNameA failed");
    snprintf(cmd, sizeof cmd, "\"%s\" ft4b", exe);
    SetEnvironmentVariableA("TITANIA_FRAME_TRACE", "1");
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA ft4b child failed (%lu)", GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "ft4b child timeout");
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0,
              "ft4b child failed (exit=%lu)", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "ft4b")) {
        test_aion2_ft4b_child();
        return g_fails != 0;
    }
    test_cn14_sib();
    test_aion2_ft4b_parent();
    if (!g_fails) printf("TEST_P4_SIBLINGS_1440 OK\n");
    else printf("TEST_P4_SIBLINGS_1440 FAIL (%d)\n", g_fails);
    return g_fails != 0;
}
