/* Wave 1285 regression test: Batch 2 NtQuery* sibling probe/access/OBJ_PROTECT_CLOSE parity
 *  1. NtQueryInformationProcess(ProcessExecuteFlags, cls=34): requires PROCESS_QUERY_INFORMATION (0x0400)
 *     on non-pseudo handles (rejecting PROCESS_QUERY_LIMITED_INFORMATION 0x1000 with STATUS_ACCESS_DENIED).
 *  2. NtQueryInformationThread (general classes + i386 cls=6 ThreadDescriptorTableEntry): NULL buf defers
 *     STATUS_ACCESS_VIOLATION until after handle + access validation (NULL handle + NULL buf ->
 *     STATUS_INVALID_HANDLE; valid handle + NULL buf -> STATUS_ACCESS_VIOLATION; NULL handle + bad non-NULL
 *     buf -> STATUS_ACCESS_VIOLATION).
 *  3. NtQueryObject: NULL buf defers STATUS_ACCESS_VIOLATION until after handle validation (preserving
 *     cls=3 ObjectTypesInformation handle-less probe and x86 WoW64 vs x64 class distinctions).
 *  4. NtQueryObject(ObjectBasicInformation): reflects HANDLE_FLAG_PROTECT_FROM_CLOSE as OBJ_PROTECT_CLOSE (0x1)
 *     alongside OBJ_INHERIT (0x2).
 *  5. NtQueryEvent / NtQueryMutant / NtQueryTimer: NULL buf defers STATUS_ACCESS_VIOLATION until after
 *     handle + access validation (keeping unaligned/bad non-NULL buf pre-handle probes), while NtQuerySemaphore
 *     preserves Win11 26100 unconditional pre-probe parity (Sweep 2 / wave_935).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_ACCESS_DENIED        ((NTSTATUS_)0xC0000022)

typedef NTSTATUS_ (WINAPI *fn_NtQuery5)(HANDLE, int, void *, ULONG, ULONG *);

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll missing");
    if (!nt) return 1;

    fn_NtQuery5 pQIP  = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtQuery5 pQIT  = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    fn_NtQuery5 pQO   = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryObject");
    fn_NtQuery5 pQEv  = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryEvent");
    fn_NtQuery5 pQMut = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryMutant");
    fn_NtQuery5 pQSem = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQuerySemaphore");
    fn_NtQuery5 pQTmr = (fn_NtQuery5)(void *)GetProcAddress(nt, "NtQueryTimer");
    CHECK(pQIP && pQIT && pQO && pQEv && pQMut && pQSem && pQTmr, "missing NtQuery* exports");
    if (!pQIP || !pQIT || !pQO || !pQEv || !pQMut || !pQSem || !pQTmr) return 1;

    void *badp = (void *)(uintptr_t)0x1000u;
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc failed");

    /* 1. NtQueryInformationProcess(ProcessExecuteFlags, cls=34) */
    {
        DWORD pid = GetCurrentProcessId();
        ULONG flags = 0, rl = 0;
        NTSTATUS_ st = pQIP(GetCurrentProcess(), 34, &flags, sizeof flags, &rl);
        CHECK(st == ST_SUCCESS && flags != 0, "QIP(34) self st=%#lx flags=%#lx", (unsigned long)st, (unsigned long)flags);

        HANDLE h_qinfo = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        HANDLE h_qlim  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        HANDLE h_sync  = OpenProcess(SYNCHRONIZE, FALSE, pid);
        CHECK(h_qinfo && h_qlim && h_sync, "OpenProcess handles failed");
        if (h_qinfo && h_qlim && h_sync) {
            flags = 0;
            st = pQIP(h_qinfo, 34, &flags, sizeof flags, NULL);
            CHECK(st == ST_SUCCESS && flags != 0, "QIP(34) QUERY_INFO st=%#lx", (unsigned long)st);
            st = pQIP(h_qlim, 34, &flags, sizeof flags, NULL);
            CHECK(st == ST_ACCESS_DENIED, "QIP(34) QUERY_LIMITED expected DENIED got %#lx", (unsigned long)st);
            st = pQIP(h_sync, 34, &flags, sizeof flags, NULL);
            CHECK(st == ST_ACCESS_DENIED, "QIP(34) SYNCHRONIZE expected DENIED got %#lx", (unsigned long)st);

            CHECK(pQIP(NULL, 34, NULL, 4, NULL) == ST_INVALID_HANDLE, "QIP(34) NULL,NULL");
            CHECK(pQIP(h_qinfo, 34, NULL, 4, NULL) == ST_ACCESS_VIOLATION, "QIP(34) valid,NULL");
            CHECK(pQIP(h_qlim, 34, NULL, 4, NULL) == ST_ACCESS_DENIED, "QIP(34) qlim,NULL");
            CHECK(pQIP(NULL, 34, badp, 4, NULL) == ST_INVALID_HANDLE, "QIP(34) NULL,badp");   /* the handle first (Win11 26100) */
        }
        if (h_qinfo) CloseHandle(h_qinfo);
        if (h_qlim)  CloseHandle(h_qlim);
        if (h_sync)  CloseHandle(h_sync);
    }

    /* 2. NtQueryInformationThread: NULL buf after handle+access check (+ i386 cls=6) */
    {
        DWORD tid = GetCurrentThreadId();
        HANDLE h_tinfo = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
        HANDLE h_tsync = OpenThread(SYNCHRONIZE, FALSE, tid);
        CHECK(h_tinfo && h_tsync, "OpenThread failed");

        const ULONG tbi_sz = (ULONG)(sizeof(void *) == 8 ? 48 : 28);
        const struct { int cls; ULONG len; } qit_cases[] = {
            { 0,  tbi_sz },
            { 9,  (ULONG)sizeof(void *) },
            { 17, 1u },
        };
        for (size_t i = 0; i < sizeof(qit_cases) / sizeof(qit_cases[0]); i++) {
            int cls = qit_cases[i].cls;
            ULONG len = qit_cases[i].len;
            NTSTATUS_ st;
            st = pQIT(NULL, cls, NULL, len, NULL);
            CHECK(st == ST_INVALID_HANDLE, "QIT(%d) NULL,NULL got %#lx", cls, (unsigned long)st);
            st = pQIT(GetCurrentThread(), cls, NULL, len, NULL);
            CHECK(st == ST_ACCESS_VIOLATION, "QIT(%d) self,NULL got %#lx", cls, (unsigned long)st);
            if (h_tinfo) {
                st = pQIT(h_tinfo, cls, NULL, len, NULL);
                CHECK(st == ST_ACCESS_VIOLATION, "QIT(%d) valid,NULL got %#lx", cls, (unsigned long)st);
            }
            if (h_tsync) {
                st = pQIT(h_tsync, cls, NULL, len, NULL);
                CHECK(st == ST_ACCESS_DENIED, "QIT(%d) sync,NULL got %#lx", cls, (unsigned long)st);
            }
            st = pQIT(NULL, cls, badp, len, NULL);
            /* class 17: the handle before the buffer (recorded on Windows 26100: RUN20 DT 3) */
            CHECK(st == (cls == 17 ? ST_INVALID_HANDLE : ST_ACCESS_VIOLATION), "QIT(%d) NULL,badp got %#lx", cls, (unsigned long)st);
        }
#ifndef _WIN64
        /* i386 ThreadDescriptorTableEntry (cls=6, len=12) */
        CHECK(pQIT(NULL, 6, NULL, 12, NULL) == ST_INVALID_HANDLE, "QIT(6) NULL,NULL");
        CHECK(pQIT(GetCurrentThread(), 6, NULL, 12, NULL) == ST_ACCESS_VIOLATION, "QIT(6) self,NULL");
        if (h_tsync)
            CHECK(pQIT(h_tsync, 6, NULL, 12, NULL) == ST_ACCESS_DENIED, "QIT(6) sync,NULL");
        CHECK(pQIT(NULL, 6, badp, 12, NULL) == ST_ACCESS_VIOLATION, "QIT(6) NULL,badp");
        {
            ULONG sel_buf[3] = { 0x3Bu, 0, 0 };
            ULONG rl = 0;
            NTSTATUS_ st = pQIT(GetCurrentThread(), 6, sel_buf, sizeof sel_buf, &rl);
            CHECK(st == ST_SUCCESS && rl == 8, "QIT(6) valid FS sel st=%#lx rl=%lu", (unsigned long)st, (unsigned long)rl);
        }
#endif
        if (h_tinfo) CloseHandle(h_tinfo);
        if (h_tsync) CloseHandle(h_tsync);
    }

    /* 3 & 4. NtQueryObject: NULL buf after handle check + OBJ_PROTECT_CLOSE (0x1) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW failed");
        if (ev) {
            /* cls=0 ObjectBasicInformation */
            CHECK(pQO(NULL, 0, NULL, 56, NULL) == ST_INVALID_HANDLE, "QO(0) NULL,NULL");
            CHECK(pQO(ev, 0, NULL, 56, NULL) == ST_ACCESS_VIOLATION, "QO(0) valid,NULL");
#ifdef _WIN64
            CHECK(pQO(NULL, 0, badp, 56, NULL) == ST_ACCESS_VIOLATION, "QO(0) NULL,badp x64");
#else
            CHECK(pQO(NULL, 0, badp, 56, NULL) == ST_INVALID_HANDLE, "QO(0) NULL,badp i386");
#endif
            /* cls=1 ObjectNameInformation & cls=2 ObjectTypeInformation */
            CHECK(pQO(NULL, 1, NULL, 256, NULL) == ST_INVALID_HANDLE, "QO(1) NULL,NULL");
            CHECK(pQO(ev, 1, NULL, 256, NULL) == ST_ACCESS_VIOLATION, "QO(1) valid,NULL");
            CHECK(pQO(NULL, 2, NULL, 256, NULL) == ST_INVALID_HANDLE, "QO(2) NULL,NULL");
            CHECK(pQO(ev, 2, NULL, 256, NULL) == ST_ACCESS_VIOLATION, "QO(2) valid,NULL");

            /* cls=3 ObjectTypesInformation (no handle lookup) */
            ULONG need = 0;
            CHECK(pQO(NULL, 3, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH && need > 64, "QO(3) NULL,0");
            CHECK(pQO(NULL, 3, NULL, 64, &need) == ST_ACCESS_VIOLATION, "QO(3) NULL,64");
            CHECK(pQO(NULL, 3, badp, 64, &need) == ST_ACCESS_VIOLATION, "QO(3) badp,64");

            /* cls=4 ObjectHandleFlagInformation */
            CHECK(pQO(NULL, 4, NULL, 2, NULL) == ST_INVALID_HANDLE, "QO(4) NULL,NULL");
            CHECK(pQO(ev, 4, NULL, 2, NULL) == ST_ACCESS_VIOLATION, "QO(4) valid,NULL");
            CHECK(pQO(NULL, 4, badp, 2, NULL) == ST_ACCESS_VIOLATION, "QO(4) NULL,badp");

            /* Bug 4: HANDLE_FLAG_PROTECT_FROM_CLOSE -> OBJ_PROTECT_CLOSE (0x1) alongside OBJ_INHERIT (0x2) */
            ULONG obi[14] = { 0 };
            BYTE hfi[2] = { 0, 0 };
            CHECK(pQO(ev, 0, obi, sizeof obi, NULL) == ST_SUCCESS && (obi[0] & 3u) == 0u,
                  "OBI default attr=%#lx", (unsigned long)obi[0]);

            CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
                  "SetHandleInformation PROTECT");
            memset(obi, 0, sizeof obi);
            CHECK(pQO(ev, 0, obi, sizeof obi, NULL) == ST_SUCCESS && (obi[0] & 3u) == 1u,
                  "OBI PROTECT attr=%#lx expected 1", (unsigned long)obi[0]);
            CHECK(pQO(ev, 4, hfi, sizeof hfi, NULL) == ST_SUCCESS && hfi[0] == 0 && hfi[1] == 1,
                  "HFI PROTECT got {%u,%u}", (unsigned)hfi[0], (unsigned)hfi[1]);

            CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
                  "SetHandleInformation INHERIT");
            memset(obi, 0, sizeof obi);
            CHECK(pQO(ev, 0, obi, sizeof obi, NULL) == ST_SUCCESS && (obi[0] & 3u) == 3u,
                  "OBI PROTECT|INHERIT attr=%#lx expected 3", (unsigned long)obi[0]);

            CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0),
                  "SetHandleInformation clear PROTECT");
            memset(obi, 0, sizeof obi);
            CHECK(pQO(ev, 0, obi, sizeof obi, NULL) == ST_SUCCESS && (obi[0] & 3u) == 2u,
                  "OBI INHERIT-only attr=%#lx expected 2", (unsigned long)obi[0]);

            CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT, 0),
                  "SetHandleInformation clear INHERIT");
            memset(obi, 0, sizeof obi);
            CHECK(pQO(ev, 0, obi, sizeof obi, NULL) == ST_SUCCESS && (obi[0] & 3u) == 0u,
                  "OBI cleared attr=%#lx expected 0", (unsigned long)obi[0]);

            CloseHandle(ev);
        }
    }

    /* 5. NtQueryEvent / NtQueryMutant / NtQueryTimer NULL-buf after handle+access check,
     *    and NtQuerySemaphore Win11 26100 unconditional pre-probe parity */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_sync = NULL;
        HANDLE mut = CreateMutexW(NULL, TRUE, NULL);
        HANDLE mut_sync = NULL;
        HANDLE tmr = CreateWaitableTimerW(NULL, TRUE, NULL);
        HANDLE tmr_sync = NULL;
        HANDLE sem = CreateSemaphoreW(NULL, 1, 2, NULL);
        CHECK(ev && mut && tmr && sem, "sync object creation failed");

        if (ev)  DuplicateHandle(GetCurrentProcess(), ev,  GetCurrentProcess(), &ev_sync,  SYNCHRONIZE, FALSE, 0);
        if (mut) DuplicateHandle(GetCurrentProcess(), mut, GetCurrentProcess(), &mut_sync, SYNCHRONIZE, FALSE, 0);
        if (tmr) DuplicateHandle(GetCurrentProcess(), tmr, GetCurrentProcess(), &tmr_sync, SYNCHRONIZE, FALSE, 0);

        /* NtQueryEvent */
        CHECK(pQEv(NULL, 0, NULL, 8, NULL) == ST_INVALID_HANDLE, "NtQueryEvent NULL,NULL");
        CHECK(pQEv(ev, 0, NULL, 8, NULL) == ST_ACCESS_VIOLATION, "NtQueryEvent valid,NULL");
        if (ev_sync) CHECK(pQEv(ev_sync, 0, NULL, 8, NULL) == ST_ACCESS_DENIED, "NtQueryEvent sync,NULL");
        CHECK(pQEv(NULL, 0, badp, 8, NULL) == ST_ACCESS_VIOLATION, "NtQueryEvent NULL,badp");
        if (pg) CHECK(pQEv(NULL, 0, pg + 1, 8, NULL) == ST_DATATYPE_MISALIGN, "NtQueryEvent NULL,unaligned");

        /* NtQueryMutant (cls=0 and cls=1) */
        CHECK(pQMut(NULL, 0, NULL, 8, NULL) == ST_INVALID_HANDLE, "NtQueryMutant(0) NULL,NULL");
        CHECK(pQMut(mut, 0, NULL, 8, NULL) == ST_ACCESS_VIOLATION, "NtQueryMutant(0) valid,NULL");
        if (mut_sync) CHECK(pQMut(mut_sync, 0, NULL, 8, NULL) == ST_ACCESS_DENIED, "NtQueryMutant(0) sync,NULL");
        CHECK(pQMut(NULL, 0, badp, 8, NULL) == ST_ACCESS_VIOLATION, "NtQueryMutant(0) NULL,badp");
        if (pg) CHECK(pQMut(NULL, 0, pg + 1, 8, NULL) == ST_DATATYPE_MISALIGN, "NtQueryMutant(0) NULL,unaligned");

        const ULONG mut1_sz = (ULONG)(2 * sizeof(void *));
        CHECK(pQMut(NULL, 1, NULL, mut1_sz, NULL) == ST_INVALID_HANDLE, "NtQueryMutant(1) NULL,NULL");
        CHECK(pQMut(mut, 1, NULL, mut1_sz, NULL) == ST_ACCESS_VIOLATION, "NtQueryMutant(1) valid,NULL");
        CHECK(pQMut(NULL, 1, badp, mut1_sz, NULL) == ST_ACCESS_VIOLATION, "NtQueryMutant(1) NULL,badp");

        /* NtQueryTimer */
        CHECK(pQTmr(NULL, 0, NULL, 16, NULL) == ST_INVALID_HANDLE, "NtQueryTimer NULL,NULL");
        CHECK(pQTmr(tmr, 0, NULL, 16, NULL) == ST_ACCESS_VIOLATION, "NtQueryTimer valid,NULL");
        if (tmr_sync) CHECK(pQTmr(tmr_sync, 0, NULL, 16, NULL) == ST_ACCESS_DENIED, "NtQueryTimer sync,NULL");
        CHECK(pQTmr(NULL, 0, badp, 16, NULL) == ST_ACCESS_VIOLATION, "NtQueryTimer NULL,badp");
        if (pg) CHECK(pQTmr(NULL, 0, pg + 1, 16, NULL) == ST_DATATYPE_MISALIGN, "NtQueryTimer NULL,unaligned");

        /* NtQuerySemaphore: Win11 26100 probes 8B buf unconditionally before class/len/handle (Sweep 2) */
        ULONG rl = 0;
        LONG sbuf[2] = { 0, 0 };
        CHECK(pQSem(NULL, 0, NULL, 8, NULL) == ST_ACCESS_VIOLATION, "NtQuerySemaphore NULL,NULL");
        CHECK(pQSem(sem, 0, NULL, 0, &rl) == ST_ACCESS_VIOLATION, "NtQuerySemaphore valid,NULL,0");
        CHECK(pQSem(NULL, 0, badp, 8, NULL) == ST_ACCESS_VIOLATION, "NtQuerySemaphore NULL,badp");
        CHECK(pQSem(sem, 0, sbuf, sizeof sbuf, &rl) == ST_SUCCESS && sbuf[0] == 1 && sbuf[1] == 2 && rl == 8,
              "NtQuerySemaphore valid");

        if (ev_sync)  CloseHandle(ev_sync);
        if (mut_sync) CloseHandle(mut_sync);
        if (tmr_sync) CloseHandle(tmr_sync);
        if (ev)  CloseHandle(ev);
        if (mut) { ReleaseMutex(mut); CloseHandle(mut); }
        if (tmr) CloseHandle(tmr);
        if (sem) CloseHandle(sem);
    }

    if (pg) VirtualFree(pg, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_1285_SIB_NTQUERY_PROBE FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1285_SIB_NTQUERY_PROBE OK\n");
    return 0;
}
