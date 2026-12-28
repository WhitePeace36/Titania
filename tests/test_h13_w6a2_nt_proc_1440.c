/*
 * Regression test for Hunt-13 Wave 6A-2 (8 bugs: 6 P1, 1 P2, 1 P3):
 *   1. H13K-4  (ntdll_obj.cpp): NtCreateDirectoryObject & NtCreateSymbolicLinkObject
 *              SeCreatePermanentPrivilege check + obj_probe_sd (AV / PAGE_GUARD)
 *   2. H13K-5  (ntdll_proc_rtl.cpp): RtlPublishWnfStateData & RtlTestAndPublishWnfStateData
 *              off-lock staging of guest buf (no fault under g_wnf_mu)
 *   3. H13K-6  (ntdll_proc_rtl.cpp): RtlQueryModuleInformation retry loop, bounds checks,
 *              ULONG overflow check, fallible allocation, hooked NtQuerySystemInformation
 *   4. H13K-7  (process_thread.cpp): handle access-rights checks on local thread handles
 *              across 8 Win32 thread APIs
 *   5. H13K-8  (ntdll_sysinfo.cpp): handle access-rights checks on all 4 CPU-set APIs +
 *              real self-process handle support in Set/GetProcessDefaultCpuSets
 *   6. H13K-10 (kernel32_sysinfo.cpp): GetProcessIoCounters preserves ERROR_ACCESS_DENIED
 *              and guards exited child handles against /proc/<pid>/io PID reuse
 *   7. H13K-11 (ntdll_sysadmin_syscalls.cpp): RootDirectory validation, PROCESS/THREAD_SUSPEND_RESUME
 *              checks, OBJ_CASE_INSENSITIVE on CpuPartition, OBJ_INHERIT on all 4 create/open calls
 *   8. H13K-16 (process_suspend.cpp): GetThreadPriorityBoost returns ERROR_NOACCESS (not
 *              ERROR_INVALID_HANDLE) on valid handle with NULL/bad disabled ptr, and
 *              checks handle/rights before disabled ptr
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_UNSUCCESSFUL         ((NTSTATUS)0xC0000001L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#define ST_NO_MEMORY            ((NTSTATUS)0xC0000017L)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022L)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#define ST_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#define ST_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#define ST_PRIVILEGE_NOT_HELD   ((NTSTATUS)0xC0000061L)
#define ST_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001L)

#define OBJ_INHERIT_          0x00000002UL
#define OBJ_PERMANENT_        0x00000010UL
#define OBJ_CASE_INSENSITIVE_ 0x00000040UL

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

static void init_us(USTR_ *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void init_oa(OA_ *oa, HANDLE root, USTR_ *name, ULONG attrs, void *sd)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

/* ---- H13K-4: NtCreateDirectoryObject & NtCreateSymbolicLinkObject ---- */
static void test_h13k4(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *cdir_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *odir_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *csym_t)(HANDLE *, ACCESS_MASK, const OA_ *, const USTR_ *);
    typedef NTSTATUS (WINAPI *osym_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *mtemp_t)(HANDLE);
    cdir_t pCDir = (cdir_t)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    odir_t pODir = (odir_t)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    csym_t pCSym = (csym_t)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    osym_t pOSym = (osym_t)(void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    mtemp_t pMTemp = (mtemp_t)(void *)GetProcAddress(nt, "NtMakeTemporaryObject");
    CHECK(pCDir && pODir && pCSym && pOSym && pMTemp, "H13K-4 exports missing");
    if (!pCDir || !pODir || !pCSym || !pOSym || !pMTemp) return;

    WCHAR tgt_buf[] = L"\\Device\\Null";
    USTR_ tgt;
    init_us(&tgt, tgt_buf);

    /* 1. OBJ_PERMANENT without SeCreatePermanentPrivilege -> STATUS_PRIVILEGE_NOT_HELD
     *    Win11 26100 (p34_sweep305): *out kept on x64, zeroed on i386 */
    OA_ oa;
    HANDLE dead = (HANDLE)(uintptr_t)0xDEADBEEF;
    HANDLE want_out = (sizeof(void *) == 8) ? dead : NULL;
    HANDLE h = dead;
    init_oa(&oa, NULL, NULL, OBJ_PERMANENT_, NULL);
    NTSTATUS st = pCDir(&h, 0xF000F, &oa);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out,
          "H13K-4 NtCreateDirectoryObject(OBJ_PERMANENT) st=0x%08lx h=%p", (unsigned long)st, h);
    if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);

    h = dead;
    init_oa(&oa, NULL, NULL, OBJ_PERMANENT_, NULL);
    st = pCSym(&h, 0xF0001, &oa, &tgt);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out,
          "H13K-4 NtCreateSymbolicLinkObject(OBJ_PERMANENT) st=0x%08lx h=%p", (unsigned long)st, h);
    if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);

    /* Named OBJ_PERMANENT without privilege */
    WCHAR dname[96], sname[96];
    swprintf(dname, 96, L"\\BaseNamedObjects\\H13K4_PermDir_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(sname, 96, L"\\BaseNamedObjects\\H13K4_PermSym_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us_d, us_s;
    init_us(&us_d, dname);
    init_us(&us_s, sname);

    h = dead;
    init_oa(&oa, NULL, &us_d, OBJ_PERMANENT_, NULL);
    st = pCDir(&h, 0xF000F, &oa);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out, "H13K-4 named dir OBJ_PERMANENT st=0x%08lx h=%p", (unsigned long)st, h);
    if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);

    h = dead;
    init_oa(&oa, NULL, &us_s, OBJ_PERMANENT_, NULL);
    st = pCSym(&h, 0xF0001, &oa, &tgt);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out, "H13K-4 named sym OBJ_PERMANENT st=0x%08lx h=%p", (unsigned long)st, h);
    if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);

    /* 2. Unmapped SecurityDescriptor -> STATUS_ACCESS_VIOLATION */
    h = NULL;
    init_oa(&oa, NULL, NULL, 0, (void *)(uintptr_t)0x1000);
    st = pCDir(&h, 0xF000F, &oa);
    CHECK(st == ST_ACCESS_VIOLATION, "H13K-4 dir bad SD st=0x%08lx (want C0000005)", (unsigned long)st);

    h = NULL;
    init_oa(&oa, NULL, NULL, 0, (void *)(uintptr_t)0x1000);
    st = pCSym(&h, 0xF0001, &oa, &tgt);
    CHECK(st == ST_ACCESS_VIOLATION, "H13K-4 sym bad SD st=0x%08lx (want C0000005)", (unsigned long)st);

    /* 3. PAGE_GUARD SecurityDescriptor -> STATUS_GUARD_PAGE_VIOLATION (0x80000001) */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "H13K-4 VirtualAlloc");
    if (pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "H13K-4 arm guard 1");
        h = NULL;
        init_oa(&oa, NULL, NULL, 0, pg);
        st = pCDir(&h, 0xF000F, &oa);
        CHECK(st == ST_GUARD_PAGE_VIOLATION, "H13K-4 dir PAGE_GUARD SD st=0x%08lx (want 80000001)", (unsigned long)st);

        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "H13K-4 arm guard 2");
        h = NULL;
        init_oa(&oa, NULL, NULL, 0, pg);
        st = pCSym(&h, 0xF0001, &oa, &tgt);
        CHECK(st == ST_GUARD_PAGE_VIOLATION, "H13K-4 sym PAGE_GUARD SD st=0x%08lx (want 80000001)", (unsigned long)st);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 4. Normal creation still succeeds */
    h = NULL;
    init_oa(&oa, NULL, NULL, 0, NULL);
    st = pCDir(&h, 0xF000F, &oa);
    CHECK(st == ST_SUCCESS && h != NULL, "H13K-4 normal dir st=0x%08lx", (unsigned long)st);
    if (h) CloseHandle(h);

    h = NULL;
    st = pCSym(&h, 0xF0001, &oa, &tgt);
    CHECK(st == ST_SUCCESS && h != NULL, "H13K-4 normal sym st=0x%08lx", (unsigned long)st);
    if (h) CloseHandle(h);

    /* 5. Positive SYSTEM impersonation (SeCreatePermanentPrivilege enabled):
     *    OBJ_PERMANENT succeeds, survives CloseHandle, removed after NtMakeTemporaryObject;
     *    disabling SeCreatePermanentPrivilege on the SYSTEM token returns STATUS_PRIVILEGE_NOT_HELD. */
    HANDLE sys_tok = NULL;
    CHECK(LogonUserA("System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_tok) && sys_tok,
          "H13K-4 LogonUserA System");
    if (sys_tok) {
        CHECK(ImpersonateLoggedOnUser(sys_tok), "H13K-4 ImpersonateLoggedOnUser System");
        HANDLE hdir = NULL, hdir2 = NULL, hsym = NULL, hsym2 = NULL;
        OA_ oa_d, oa_s, oa_open;
        init_oa(&oa_d, NULL, &us_d, OBJ_CASE_INSENSITIVE_ | OBJ_PERMANENT_, NULL);
        st = pCDir(&hdir, 0xF000F, &oa_d);
        CHECK(st == ST_SUCCESS && hdir != NULL, "H13K-4 SYSTEM perm dir st=0x%08lx", (unsigned long)st);
        if (hdir) CloseHandle(hdir);
        init_oa(&oa_open, NULL, &us_d, OBJ_CASE_INSENSITIVE_, NULL);
        st = pODir(&hdir2, 0x00010001, &oa_open);
        CHECK(st == ST_SUCCESS && hdir2 != NULL, "H13K-4 SYSTEM perm dir survived close st=0x%08lx", (unsigned long)st);
        if (hdir2) {
            CHECK(pMTemp(hdir2) == ST_SUCCESS, "H13K-4 perm dir MakeTemporary");
            CloseHandle(hdir2);
            hdir2 = NULL;
            st = pODir(&hdir2, 1, &oa_open);
            CHECK(st == (NTSTATUS)0xC0000034L, "H13K-4 perm dir removed st=0x%08lx", (unsigned long)st);
            if (hdir2) CloseHandle(hdir2);
        }

        init_oa(&oa_s, NULL, &us_s, OBJ_CASE_INSENSITIVE_ | OBJ_PERMANENT_, NULL);
        st = pCSym(&hsym, 0xF0001, &oa_s, &tgt);
        CHECK(st == ST_SUCCESS && hsym != NULL, "H13K-4 SYSTEM perm sym st=0x%08lx", (unsigned long)st);
        if (hsym) CloseHandle(hsym);
        init_oa(&oa_open, NULL, &us_s, OBJ_CASE_INSENSITIVE_, NULL);
        st = pOSym(&hsym2, 0x00010001, &oa_open);
        CHECK(st == ST_SUCCESS && hsym2 != NULL, "H13K-4 SYSTEM perm sym survived close st=0x%08lx", (unsigned long)st);
        if (hsym2) {
            CHECK(pMTemp(hsym2) == ST_SUCCESS, "H13K-4 perm sym MakeTemporary");
            CloseHandle(hsym2);
            hsym2 = NULL;
            st = pOSym(&hsym2, 1, &oa_open);
            CHECK(st == (NTSTATUS)0xC0000034L, "H13K-4 perm sym removed st=0x%08lx", (unsigned long)st);
            if (hsym2) CloseHandle(hsym2);
        }

        /* Disable SeCreatePermanentPrivilege on impersonated SYSTEM token -> STATUS_PRIVILEGE_NOT_HELD */
        HANDLE imp_tok = NULL;
        LUID perm_luid = { 0, 0 };
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &imp_tok) && imp_tok,
              "H13K-4 OpenThreadToken");
        CHECK(LookupPrivilegeValueA(NULL, "SeCreatePermanentPrivilege", &perm_luid), "H13K-4 LookupPrivilegeValueA");
        if (imp_tok) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = perm_luid;
            tp.Privileges[0].Attributes = 0;
            CHECK(AdjustTokenPrivileges(imp_tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
                  "H13K-4 disable SeCreatePermanentPrivilege");
            CloseHandle(imp_tok);

            h = dead;
            st = pCDir(&h, 0xF000F, &oa_d);
            CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out,
                  "H13K-4 SYSTEM priv-disabled dir st=0x%08lx h=%p", (unsigned long)st, h);
            if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);

            h = dead;
            st = pCSym(&h, 0xF0001, &oa_s, &tgt);
            CHECK(st == ST_PRIVILEGE_NOT_HELD && h == want_out,
                  "H13K-4 SYSTEM priv-disabled sym st=0x%08lx h=%p", (unsigned long)st, h);
            if (st == ST_SUCCESS && h && h != dead) CloseHandle(h);
        }
        CHECK(RevertToSelf(), "H13K-4 RevertToSelf");
        CloseHandle(sys_tok);
    }
}

/* ---- H13K-6: RtlQueryModuleInformation with hooked NtQuerySystemInformation ---- */
typedef struct {
    void *Section;
    void *MappedBase;
    void *ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char FullPathName[256];
} MOD_INFO_;

typedef struct {
    void *ImageBase;
    ULONG ImageSize;
    USHORT FileNameOffset;
    char FullPathName[256];
} EXT_MOD_INFO_;

static volatile int g_qsi_mode = 0;
static volatile int g_qsi_calls = 0;

static NTSTATUS WINAPI hook_qsi(int cls, void *buf, ULONG len, ULONG *ret)
{
    if (cls != 11) return ST_INFO_LENGTH_MISMATCH;
    int call = ++g_qsi_calls;
    const ULONG hdr = (ULONG)sizeof(void *);
    if (g_qsi_mode == 1) {
        /* Grow between probe (call 1) and first fetch (call 2), then succeed on call 3 with 2 modules */
        ULONG need1 = hdr + (ULONG)sizeof(MOD_INFO_);
        ULONG need2 = hdr + 2u * (ULONG)sizeof(MOD_INFO_);
        if (call == 1) {
            if (ret) *ret = need1;
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (call == 2 || !buf || len < need2) {
            if (ret) *ret = need2;
            return ST_INFO_LENGTH_MISMATCH;
        }
        memset(buf, 0, need2);
        ULONG cnt = 2;
        memcpy(buf, &cnt, sizeof cnt);
        MOD_INFO_ m[2];
        memset(m, 0, sizeof m);
        m[0].ImageBase = (void *)(uintptr_t)0x11110000u;
        m[0].ImageSize = 0x2000;
        strcpy(m[0].FullPathName, "\\SystemRoot\\mod0.sys");
        m[1].ImageBase = (void *)(uintptr_t)0x22220000u;
        m[1].ImageSize = 0x3000;
        strcpy(m[1].FullPathName, "\\SystemRoot\\mod1.sys");
        memcpy((uint8_t *)buf + hdr, m, sizeof m);
        if (ret) *ret = need2;
        return ST_SUCCESS;
    }
    if (g_qsi_mode == 2) {
        /* Return ST_SUCCESS with a truncated ReturnLength (< head) */
        if (!buf) {
            if (ret) *ret = hdr + (ULONG)sizeof(MOD_INFO_);
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (ret) *ret = 2u;
        return ST_SUCCESS;
    }
    if (g_qsi_mode == 3) {
        /* Return ST_SUCCESS with 1-module buffer size, but inflated count n=0x10000000 */
        ULONG need = hdr + (ULONG)sizeof(MOD_INFO_);
        if (!buf || len < need) {
            if (ret) *ret = need;
            return ST_INFO_LENGTH_MISMATCH;
        }
        memset(buf, 0, need);
        ULONG bad_n = 0x10000000u;
        memcpy(buf, &bad_n, sizeof bad_n);
        if (ret) *ret = need;
        return ST_SUCCESS;
    }
    if (g_qsi_mode == 4) {
#ifdef _WIN64
        /* Artificial 64 MiB MAX_MOD_BUF removed in b50c67e5d; test bounded retry exhaustion with small need */
        if (ret) *ret = 0x10000u;
#else
        /* On 32-bit, 1.75 GiB need exceeds VA space and tests fallible OOM handling */
        if (ret) *ret = 0x70000000u;
#endif
        return ST_INFO_LENGTH_MISMATCH;
    }
    return ST_INFO_LENGTH_MISMATCH;
}

static void test_h13k6(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *rqmi_t)(ULONG *, ULONG, void *);
    rqmi_t pRqmi = (rqmi_t)(void *)GetProcAddress(nt, "RtlQueryModuleInformation");
    BYTE *pQsi = (BYTE *)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pRqmi && pQsi, "H13K-6 exports missing");
    if (!pRqmi || !pQsi) return;

    /* Baseline unhooked call */
    ULONG sz = 0;
    NTSTATUS st = pRqmi(&sz, (ULONG)sizeof(void *), NULL);
    CHECK(st == ST_SUCCESS && sz >= sizeof(void *), "H13K-6 baseline size st=0x%08lx sz=%lu", (unsigned long)st, (unsigned long)sz);

    /* Patch NtQuerySystemInformation with inline jump to hook_qsi */
    BYTE saved[16];
    memcpy(saved, pQsi, sizeof saved);
    DWORD oldp = 0, tmpp = 0;
    CHECK(VirtualProtect(pQsi, 16, PAGE_EXECUTE_READWRITE, &oldp), "H13K-6 VirtualProtect RWX");
    if (!VirtualProtect(pQsi, 16, PAGE_EXECUTE_READWRITE, &tmpp)) return;

#ifdef _WIN64
    BYTE patch[12];
    uintptr_t dst = (uintptr_t)(void *)hook_qsi;
    patch[0] = 0x48; patch[1] = 0xB8;
    memcpy(patch + 2, &dst, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;
    memcpy(pQsi, patch, sizeof patch);
#else
    BYTE patch[7];
    uintptr_t dst = (uintptr_t)(void *)hook_qsi;
    patch[0] = 0xB8;
    memcpy(patch + 1, &dst, 4);
    patch[5] = 0xFF; patch[6] = 0xE0;
    memcpy(pQsi, patch, sizeof patch);
#endif
    FlushInstructionCache(GetCurrentProcess(), pQsi, 16);

    /* Case A: retry on STATUS_INFO_LENGTH_MISMATCH */
    g_qsi_mode = 1; g_qsi_calls = 0;
    void *bases[4] = { NULL, NULL, NULL, NULL };
    ULONG len = sizeof bases;
    st = pRqmi(&len, (ULONG)sizeof(void *), bases);
    CHECK(st == ST_SUCCESS && g_qsi_calls >= 3 && len == 2u * (ULONG)sizeof(void *) &&
          bases[0] == (void *)(uintptr_t)0x11110000u && bases[1] == (void *)(uintptr_t)0x22220000u,
          "H13K-6 retry st=0x%08lx calls=%d len=%lu b0=%p b1=%p",
          (unsigned long)st, (int)g_qsi_calls, (unsigned long)len, bases[0], bases[1]);

    /* Case B: short ReturnLength */
    g_qsi_mode = 2; g_qsi_calls = 0;
    len = sizeof bases;
    st = pRqmi(&len, (ULONG)sizeof(void *), bases);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && g_qsi_calls >= 2,
          "H13K-6 short got st=0x%08lx calls=%d", (unsigned long)st, (int)g_qsi_calls);

    /* Case C: inflated n > buffer capacity (OOB / overflow guard) */
    g_qsi_mode = 3; g_qsi_calls = 0;
    len = sizeof bases;
    st = pRqmi(&len, (ULONG)sizeof(EXT_MOD_INFO_), NULL);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && g_qsi_calls >= 2,
          "H13K-6 inflated n st=0x%08lx calls=%d", (unsigned long)st, (int)g_qsi_calls);

    /* Case D: 32-bit huge need -> clean STATUS_NO_MEMORY (no SIGABRT); 64-bit bounded retry exhaustion (1 probe + 8 retries) */
    g_qsi_mode = 4; g_qsi_calls = 0;
    len = 0;
    st = pRqmi(&len, (ULONG)sizeof(void *), NULL);
#ifdef _WIN64
    CHECK(st == ST_INFO_LENGTH_MISMATCH && g_qsi_calls == 9,
          "H13K-6 retry exhaustion st=0x%08lx calls=%d", (unsigned long)st, (int)g_qsi_calls);
#else
    CHECK(st == ST_NO_MEMORY && g_qsi_calls == 1,
          "H13K-6 huge need st=0x%08lx calls=%d", (unsigned long)st, (int)g_qsi_calls);
#endif

    /* Restore original NtQuerySystemInformation prologue */
    memcpy(pQsi, saved, sizeof saved);
    FlushInstructionCache(GetCurrentProcess(), pQsi, 16);
    VirtualProtect(pQsi, 16, oldp, &tmpp);

    /* Verify normal unhooked call still works */
    sz = 0;
    st = pRqmi(&sz, (ULONG)sizeof(void *), NULL);
    CHECK(st == ST_SUCCESS && sz >= sizeof(void *), "H13K-6 post-restore st=0x%08lx", (unsigned long)st);
}

/* ---- H13K-7: 8 Win32 thread APIs access checks on local handles ---- */
static void test_h13k7(HMODULE k32)
{
    typedef BOOL (WINAPI *gtga_t)(HANDLE, PGROUP_AFFINITY);
    typedef BOOL (WINAPI *stga_t)(HANDLE, const GROUP_AFFINITY *, PGROUP_AFFINITY);
    typedef BOOL (WINAPI *sipx_t)(HANDLE, PPROCESSOR_NUMBER, PPROCESSOR_NUMBER);
    typedef BOOL (WINAPI *gipx_t)(HANDLE, PPROCESSOR_NUMBER);
    typedef BOOL (WINAPI *giop_t)(HANDLE, PBOOL);
    typedef BOOL (WINAPI *sti_t)(HANDLE, int, void *, DWORD);
    typedef BOOL (WINAPI *gti_t)(HANDLE, int, void *, DWORD);

    gtga_t pGTGA = (gtga_t)(void *)GetProcAddress(k32, "GetThreadGroupAffinity");
    stga_t pSTGA = (stga_t)(void *)GetProcAddress(k32, "SetThreadGroupAffinity");
    sipx_t pSIPX = (sipx_t)(void *)GetProcAddress(k32, "SetThreadIdealProcessorEx");
    gipx_t pGIPX = (gipx_t)(void *)GetProcAddress(k32, "GetThreadIdealProcessorEx");
    giop_t pGIOP = (giop_t)(void *)GetProcAddress(k32, "GetThreadIOPendingFlag");
    sti_t  pSTI  = (sti_t)(void *)GetProcAddress(k32, "SetThreadInformation");
    gti_t  pGTI  = (gti_t)(void *)GetProcAddress(k32, "GetThreadInformation");
    CHECK(pGTGA && pSTGA && pSIPX && pGIPX && pGIOP && pSTI && pGTI, "H13K-7 exports missing");
    if (!pGTGA || !pSTGA || !pSIPX || !pGIPX || !pGIOP || !pSTI || !pGTI) return;

    DWORD tid = GetCurrentThreadId();
    HANDLE hSync = OpenThread(SYNCHRONIZE, FALSE, tid);
    HANDLE hQLim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    HANDLE hQ    = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    HANDLE hSet  = OpenThread(THREAD_SET_INFORMATION, FALSE, tid);
    CHECK(hSync && hQLim && hQ && hSet, "H13K-7 OpenThread handles");
    if (!hSync || !hQLim || !hQ || !hSet) goto out;

    GROUP_AFFINITY orig_ga, ga;
    memset(&orig_ga, 0, sizeof orig_ga);
    CHECK(pGTGA(GetCurrentThread(), &orig_ga) && orig_ga.Mask != 0, "H13K-7 query orig_ga");

    PROCESSOR_NUMBER orig_pn, pn;
    memset(&orig_pn, 0, sizeof orig_pn);
    CHECK(pGIPX(GetCurrentThread(), &orig_pn), "H13K-7 query orig_pn");
    pn = orig_pn;

    BOOL pend = TRUE;
    ULONG mp = 5;

    /* All 8 APIs MUST fail with ERROR_ACCESS_DENIED on SYNCHRONIZE-only local thread handle */
    SetLastError(0);
    CHECK(!pGTGA(hSync, &ga) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 GetThreadGroupAffinity(hSync) err=%lu", (unsigned long)GetLastError());

    ga = orig_ga;
    SetLastError(0);
    CHECK(!pSTGA(hSync, &ga, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 SetThreadGroupAffinity(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(SetThreadIdealProcessor(hSync, 0) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 SetThreadIdealProcessor(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSIPX(hSync, &pn, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 SetThreadIdealProcessorEx(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pGIPX(hSync, &pn) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 GetThreadIdealProcessorEx(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pGIOP(hSync, &pend) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 GetThreadIOPendingFlag(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSTI(hSync, 0 /* ThreadMemoryPriority */, &mp, sizeof mp) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 SetThreadInformation(hSync) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pGTI(hSync, 0 /* ThreadMemoryPriority */, &mp, sizeof mp) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 GetThreadInformation(hSync) err=%lu", (unsigned long)GetLastError());

    /* GetThreadIOPendingFlag requires full THREAD_QUERY_INFORMATION (not just LIMITED) */
    SetLastError(0);
    CHECK(!pGIOP(hQLim, &pend) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-7 GetThreadIOPendingFlag(hQLim) err=%lu", (unsigned long)GetLastError());

    /* Positive checks with required rights */
    CHECK(pGTGA(hQLim, &ga) && ga.Mask == orig_ga.Mask, "H13K-7 GetThreadGroupAffinity(hQLim)");
    CHECK(pSTGA(hSet, &orig_ga, NULL), "H13K-7 SetThreadGroupAffinity(hSet)");
    CHECK(SetThreadIdealProcessor(hSet, orig_pn.Number) != (DWORD)-1, "H13K-7 SetThreadIdealProcessor(hSet)");
    CHECK(pSIPX(hSet, &orig_pn, NULL), "H13K-7 SetThreadIdealProcessorEx(hSet)");
    CHECK(pGIPX(hQLim, &pn) && pn.Number == orig_pn.Number, "H13K-7 GetThreadIdealProcessorEx(hQLim)");
    CHECK(pGIOP(hQ, &pend) && pend == FALSE, "H13K-7 GetThreadIOPendingFlag(hQ)");
    mp = 5;
    CHECK(pSTI(hSet, 0, &mp, sizeof mp), "H13K-7 SetThreadInformation(hSet)");
    mp = 0;
    CHECK(pGTI(hQLim, 0, &mp, sizeof mp) && mp == 5, "H13K-7 GetThreadInformation(hQLim) mp=%lu", (unsigned long)mp);

out:
    if (hSync) CloseHandle(hSync);
    if (hQLim) CloseHandle(hQLim);
    if (hQ)    CloseHandle(hQ);
    if (hSet)  CloseHandle(hSet);
}

/* ---- H13K-8: 4 CPU-set APIs access checks + real self-process handle ---- */
static void test_h13k8(HMODULE k32)
{
    typedef BOOL (WINAPI *spcs_t)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *gpcs_t)(HANDLE, ULONG *, ULONG, ULONG *);
    typedef BOOL (WINAPI *stcs_t)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *gtcs_t)(HANDLE, ULONG *, ULONG, ULONG *);

    spcs_t pSPCS = (spcs_t)(void *)GetProcAddress(k32, "SetProcessDefaultCpuSets");
    gpcs_t pGPCS = (gpcs_t)(void *)GetProcAddress(k32, "GetProcessDefaultCpuSets");
    stcs_t pSTCS = (stcs_t)(void *)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    gtcs_t pGTCS = (gtcs_t)(void *)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    CHECK(pSPCS && pGPCS && pSTCS && pGTCS, "H13K-8 exports missing");
    if (!pSPCS || !pGPCS || !pSTCS || !pGTCS) return;

    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    HANDLE hPSync = OpenProcess(SYNCHRONIZE, FALSE, pid);
    HANDLE hPSet  = OpenProcess(0x2000 /* PROCESS_SET_LIMITED_INFORMATION */, FALSE, pid);
    HANDLE hPQry  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    HANDLE hTSync = OpenThread(SYNCHRONIZE, FALSE, tid);
    HANDLE hTSet  = OpenThread(THREAD_SET_LIMITED_INFORMATION, FALSE, tid);
    HANDLE hTQry  = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    CHECK(hPSync && hPSet && hPQry && hTSync && hTSet && hTQry, "H13K-8 handles");
    if (!hPSync || !hPSet || !hPQry || !hTSync || !hTSet || !hTQry) goto out;

    ULONG cpu0 = 0x100, ids[4] = { 0 }, req = 99;

    /* Denied on SYNCHRONIZE-only and wrong-direction limited handles */
    SetLastError(0);
    CHECK(!pSPCS(hPSync, &cpu0, 1) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 SPCS(hPSync) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSPCS(hPQry, &cpu0, 1) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 SPCS(hPQry) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGPCS(hPSync, ids, 4, &req) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 GPCS(hPSync) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGPCS(hPSet, ids, 4, &req) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 GPCS(hPSet) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSTCS(hTSync, &cpu0, 1) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 STCS(hTSync) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSTCS(hTQry, &cpu0, 1) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 STCS(hTQry) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGTCS(hTSync, ids, 4, &req) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 GTCS(hTSync) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGTCS(hTSet, ids, 4, &req) && GetLastError() == ERROR_ACCESS_DENIED, "H13K-8 GTCS(hTSet) err=%lu", (unsigned long)GetLastError());

    /* Real self-process handle round-trip */
    CHECK(pSPCS(hPSet, &cpu0, 1), "H13K-8 SPCS(hPSet) failed err=%lu", (unsigned long)GetLastError());
    req = 0; ids[0] = 0;
    CHECK(pGPCS(hPQry, ids, 4, &req) && req == 1 && ids[0] == cpu0,
          "H13K-8 GPCS(hPQry) req=%lu id0=0x%lx err=%lu", (unsigned long)req, (unsigned long)ids[0], (unsigned long)GetLastError());
    CHECK(pSPCS(hPSet, NULL, 0), "H13K-8 SPCS(hPSet clear)");
    req = 99;
    CHECK(pGPCS(hPQry, ids, 4, &req) && req == 0, "H13K-8 GPCS(hPQry after clear) req=%lu", (unsigned long)req);

    /* Real thread handle with limited rights round-trip */
    CHECK(pSTCS(hTSet, &cpu0, 1), "H13K-8 STCS(hTSet) failed err=%lu", (unsigned long)GetLastError());
    req = 0; ids[0] = 0;
    CHECK(pGTCS(hTQry, ids, 4, &req) && req == 1 && ids[0] == cpu0, "H13K-8 GTCS(hTQry) req=%lu", (unsigned long)req);
    CHECK(pSTCS(hTSet, NULL, 0), "H13K-8 STCS(hTSet clear)");

out:
    if (hPSync) CloseHandle(hPSync);
    if (hPSet)  CloseHandle(hPSet);
    if (hPQry)  CloseHandle(hPQry);
    if (hTSync) CloseHandle(hTSync);
    if (hTSet)  CloseHandle(hTSet);
    if (hTQry)  CloseHandle(hTQry);
}

/* ---- H13K-10: GetProcessIoCounters access error + exited child guard ---- */
static void test_h13k10(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE hSync = OpenProcess(SYNCHRONIZE, FALSE, pid);
    HANDLE hQLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(hSync && hQLim, "H13K-10 OpenProcess");

    IO_COUNTERS io;
    memset(&io, 0xAA, sizeof io);
    if (hSync) {
        SetLastError(0);
        CHECK(!GetProcessIoCounters(hSync, &io) && GetLastError() == ERROR_ACCESS_DENIED,
              "H13K-10 GetProcessIoCounters(hSync) err=%lu (want 5)", (unsigned long)GetLastError());
        CloseHandle(hSync);
    }
    if (hQLim) {
        memset(&io, 0, sizeof io);
        CHECK(GetProcessIoCounters(hQLim, &io), "H13K-10 GetProcessIoCounters(hQLim) err=%lu", (unsigned long)GetLastError());
        CloseHandle(hQLim);
    }
    SetLastError(0);
    CHECK(!GetProcessIoCounters(GetCurrentProcess(), NULL) && GetLastError() == ERROR_NOACCESS,
          "H13K-10 GetProcessIoCounters(self, NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetProcessIoCounters(GetCurrentProcess(), (IO_COUNTERS *)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
          "H13K-10 GetProcessIoCounters(self, bad) err=%lu", (unsigned long)GetLastError());

    /* Spawn child that exits immediately, wait for exit, then query IoCounters */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    if (GetModuleFileNameW(NULL, exe, MAX_PATH)) {
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-exit", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "H13K-10 child wait");
            memset(&io, 0x55, sizeof io);
            CHECK(GetProcessIoCounters(pi.hProcess, &io) &&
                  io.ReadOperationCount == 0 && io.WriteOperationCount == 0 &&
                  io.ReadTransferCount == 0 && io.WriteTransferCount == 0,
                  "H13K-10 exited child GetProcessIoCounters err=%lu r=%llu",
                  (unsigned long)GetLastError(), (unsigned long long)io.ReadOperationCount);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            CHECK(0, "H13K-10 CreateProcessW failed err=%lu", (unsigned long)GetLastError());
        }
    }
}

/* ---- H13K-11: Wave-7 sysadmin syscalls ---- */
static void test_h13k11(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *cpsc_t)(HANDLE *, DWORD, const OA_ *, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *cps_t)(HANDLE, HANDLE, ULONG, void *, SIZE_T, ULONG);
    typedef NTSTATUS (WINAPI *ctsc_t)(HANDLE *, DWORD, const OA_ *, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *cts_t)(HANDLE, HANDLE, ULONG, void *, SIZE_T, ULONG);
#ifdef _WIN64
    typedef NTSTATUS (WINAPI *ccpu_t)(HANDLE *, DWORD, const OA_ *, ULONG);
#else
    typedef NTSTATUS (WINAPI *ccpu_t)(HANDLE *, DWORD, const OA_ *, ULONG, ULONG);
#endif
    typedef NTSTATUS (WINAPI *ocpu_t)(HANDLE *, DWORD, const OA_ *);

    cpsc_t pCPSC = (cpsc_t)(void *)GetProcAddress(nt, "NtCreateProcessStateChange");
    cps_t  pCPS  = (cps_t)(void *)GetProcAddress(nt, "NtChangeProcessState");
    ctsc_t pCTSC = (ctsc_t)(void *)GetProcAddress(nt, "NtCreateThreadStateChange");
    cts_t  pCTS  = (cts_t)(void *)GetProcAddress(nt, "NtChangeThreadState");
    ccpu_t pCCPU = (ccpu_t)(void *)GetProcAddress(nt, "NtCreateCpuPartition");
    ocpu_t pOCPU = (ocpu_t)(void *)GetProcAddress(nt, "NtOpenCpuPartition");
    CHECK(pCPSC && pCPS && pCTSC && pCTS && pCCPU && pOCPU, "H13K-11 exports missing");
    if (!pCPSC || !pCPS || !pCTSC || !pCTS || !pCCPU || !pOCPU) return;

    /* 1. Invalid / non-directory RootDirectory */
    WCHAR rel_buf[] = L"H13K11_TestObj";
    USTR_ rel;
    init_us(&rel, rel_buf);
    HANDLE hEv = CreateEventW(NULL, FALSE, FALSE, NULL);
    OA_ oa_bad_h, oa_ev_root;
    init_oa(&oa_bad_h, (HANDLE)(uintptr_t)0x1234, &rel, 0, NULL);
    init_oa(&oa_ev_root, hEv, &rel, 0, NULL);

    HANDLE h = NULL;
    NTSTATUS st = pCPSC(&h, 0x001F0003u, &oa_bad_h, GetCurrentProcess(), 0);
    CHECK(st == ST_INVALID_HANDLE, "H13K-11 CPSC bad RootDir st=0x%08lx", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    h = NULL;
    st = pCPSC(&h, 0x001F0003u, &oa_ev_root, GetCurrentProcess(), 0);
    CHECK(st == ST_OBJECT_TYPE_MISMATCH, "H13K-11 CPSC event RootDir st=0x%08lx", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    h = NULL;
    st = pCTSC(&h, 0x001F0003u, &oa_bad_h, GetCurrentThread(), 0);
    CHECK(st == ST_INVALID_HANDLE, "H13K-11 CTSC bad RootDir st=0x%08lx", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    h = NULL;
#ifdef _WIN64
    st = pCCPU(&h, 0x001F0003u, &oa_bad_h, 0);
#else
    st = pCCPU(&h, 0x001F0003u, &oa_bad_h, 0, 0);
#endif
    CHECK(st == ST_INVALID_HANDLE, "H13K-11 CCPU bad RootDir st=0x%08lx", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    h = NULL;
    st = pOCPU(&h, 0x0001u, &oa_ev_root);
    CHECK(st == ST_OBJECT_TYPE_MISMATCH, "H13K-11 OCPU event RootDir st=0x%08lx", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    if (hEv) CloseHandle(hEv);

    /* 2. PROCESS_SUSPEND_RESUME / THREAD_SUSPEND_RESUME access checks */
    HANDLE hPSync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    HANDLE hPSusp = OpenProcess(0x0800 /* PROCESS_SUSPEND_RESUME */, FALSE, GetCurrentProcessId());
    HANDLE hTSync = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    HANDLE hTSusp = OpenThread(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
    CHECK(hPSync && hPSusp && hTSync && hTSusp, "H13K-11 suspend handles");

    h = NULL;
    st = pCPSC(&h, 0x001F0003u, NULL, hPSync, 0);
    CHECK(st == ST_ACCESS_DENIED, "H13K-11 CPSC(hPSync) st=0x%08lx (want C0000022)", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    HANDLE hPSC = NULL;
    st = pCPSC(&hPSC, 0x001F0003u, NULL, hPSusp, 0);
    CHECK(st == ST_SUCCESS && hPSC != NULL, "H13K-11 CPSC(hPSusp) st=0x%08lx", (unsigned long)st);
    if (hPSC) {
        st = pCPS(hPSC, hPSync, 0, NULL, 0, 0);
        CHECK(st == ST_ACCESS_DENIED, "H13K-11 CPS(hPSync) st=0x%08lx", (unsigned long)st);
        st = pCPS(hPSC, hPSusp, 0, NULL, 0, 0);
        CHECK(st == ST_SUCCESS, "H13K-11 CPS(hPSusp) st=0x%08lx", (unsigned long)st);
        CloseHandle(hPSC);
    }

    h = NULL;
    st = pCTSC(&h, 0x001F0003u, NULL, hTSync, 0);
    CHECK(st == ST_ACCESS_DENIED, "H13K-11 CTSC(hTSync) st=0x%08lx (want C0000022)", (unsigned long)st);
    if (st == ST_SUCCESS && h) CloseHandle(h);

    HANDLE hTSC = NULL;
    st = pCTSC(&hTSC, 0x001F0003u, NULL, hTSusp, 0);
    CHECK(st == ST_SUCCESS && hTSC != NULL, "H13K-11 CTSC(hTSusp) st=0x%08lx", (unsigned long)st);
    if (hTSC) {
        st = pCTS(hTSC, hTSync, 0, NULL, 0, 0);
        CHECK(st == ST_ACCESS_DENIED, "H13K-11 CTS(hTSync) st=0x%08lx", (unsigned long)st);
        st = pCTS(hTSC, hTSusp, 0, NULL, 0, 0);
        CHECK(st == ST_SUCCESS, "H13K-11 CTS(hTSusp) st=0x%08lx", (unsigned long)st);
        CloseHandle(hTSC);
    }

    if (hPSync) CloseHandle(hPSync);
    if (hPSusp) CloseHandle(hPSusp);
    if (hTSync) CloseHandle(hTSync);
    if (hTSusp) CloseHandle(hTSusp);

    /* 3. OBJ_CASE_INSENSITIVE & OBJ_INHERIT on CpuPartition + StateChange */
    WCHAR mix_buf[96], low_buf[96];
    DWORD pid = GetCurrentProcessId();
    swprintf(mix_buf, 96, L"\\BaseNamedObjects\\H13K11_CpuPart_%lu", (unsigned long)pid);
    swprintf(low_buf, 96, L"\\basenamedobjects\\h13k11_cpupart_%lu", (unsigned long)pid);
    USTR_ us_mix, us_low;
    init_us(&us_mix, mix_buf);
    init_us(&us_low, low_buf);

    OA_ oa_create, oa_open_cs, oa_open_ci, oa_inh;
    init_oa(&oa_create, NULL, &us_mix, OBJ_INHERIT_, NULL);
    init_oa(&oa_open_cs, NULL, &us_low, 0, NULL);
    init_oa(&oa_open_ci, NULL, &us_low, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_, NULL);
    init_oa(&oa_inh, NULL, NULL, OBJ_INHERIT_, NULL);

    HANDLE hCP = NULL;
#ifdef _WIN64
    st = pCCPU(&hCP, 0x001F0003u, &oa_create, 0);
#else
    st = pCCPU(&hCP, 0x001F0003u, &oa_create, 0, 0);
#endif
    CHECK(st == ST_SUCCESS && hCP != NULL, "H13K-11 create CpuPart st=0x%08lx", (unsigned long)st);
    if (hCP) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(hCP, &fl) && (fl & HANDLE_FLAG_INHERIT),
              "H13K-11 CCPU OBJ_INHERIT fl=0x%lx", (unsigned long)fl);

        /* Case-sensitive open with lowercase must fail */
        HANDLE hO = NULL;
        st = pOCPU(&hO, 0x0001u, &oa_open_cs);
        CHECK(st == ST_OBJECT_PATH_NOT_FOUND, "H13K-11 OCPU case-sensitive st=0x%08lx", (unsigned long)st);
        if (st == ST_SUCCESS && hO) CloseHandle(hO);

        /* Case-insensitive open with OBJ_INHERIT must succeed and inherit */
        hO = NULL;
        st = pOCPU(&hO, 0x0001u, &oa_open_ci);
        CHECK(st == ST_SUCCESS && hO != NULL, "H13K-11 OCPU case-insensitive st=0x%08lx", (unsigned long)st);
        if (hO) {
            fl = 0;
            CHECK(GetHandleInformation(hO, &fl) && (fl & HANDLE_FLAG_INHERIT),
                  "H13K-11 OCPU OBJ_INHERIT fl=0x%lx", (unsigned long)fl);
            CloseHandle(hO);
        }

        /* Case-insensitive duplicate create must collide */
        hO = NULL;
#ifdef _WIN64
        st = pCCPU(&hO, 0x001F0003u, &oa_open_ci, 0);
#else
        st = pCCPU(&hO, 0x001F0003u, &oa_open_ci, 0, 0);
#endif
        CHECK(st == ST_OBJECT_NAME_COLLISION, "H13K-11 CCPU ci collision st=0x%08lx", (unsigned long)st);
        if (st == ST_SUCCESS && hO) CloseHandle(hO);

        CloseHandle(hCP);
    }

    /* OBJ_INHERIT on NtCreateProcessStateChange & NtCreateThreadStateChange */
    HANDLE hI1 = NULL, hI2 = NULL;
    DWORD fl = 0;
    st = pCPSC(&hI1, 0x001F0003u, &oa_inh, GetCurrentProcess(), 0);
    CHECK(st == ST_SUCCESS && hI1 && GetHandleInformation(hI1, &fl) && (fl & HANDLE_FLAG_INHERIT),
          "H13K-11 CPSC OBJ_INHERIT st=0x%08lx fl=0x%lx", (unsigned long)st, (unsigned long)fl);
    if (hI1) CloseHandle(hI1);

    fl = 0;
    st = pCTSC(&hI2, 0x001F0003u, &oa_inh, GetCurrentThread(), 0);
    CHECK(st == ST_SUCCESS && hI2 && GetHandleInformation(hI2, &fl) && (fl & HANDLE_FLAG_INHERIT),
          "H13K-11 CTSC OBJ_INHERIT st=0x%08lx fl=0x%lx", (unsigned long)st, (unsigned long)fl);
    if (hI2) CloseHandle(hI2);
}

/* ---- H13K-16: GetThreadPriorityBoost ---- */
static void test_h13k16(void)
{
    HANDLE hSync = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    CHECK(hSync != NULL, "H13K-16 OpenThread");

    SetLastError(0);
    CHECK(!GetThreadPriorityBoost(GetCurrentThread(), NULL) && GetLastError() == ERROR_NOACCESS,
          "H13K-16 valid handle + NULL disabled err=%lu (want 998)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!GetThreadPriorityBoost(GetCurrentThread(), (BOOL *)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
          "H13K-16 valid handle + bad disabled err=%lu (want 998)", (unsigned long)GetLastError());

    if (hSync) {
        SetLastError(0);
        CHECK(!GetThreadPriorityBoost(hSync, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "H13K-16 sync handle + NULL disabled err=%lu (want 5)", (unsigned long)GetLastError());
        CloseHandle(hSync);
    }

    SetLastError(0);
    CHECK(!GetThreadPriorityBoost((HANDLE)(uintptr_t)0x1234, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "H13K-16 invalid handle + NULL disabled err=%lu (want 6)", (unsigned long)GetLastError());

    BOOL dis = 7;
    CHECK(GetThreadPriorityBoost(GetCurrentThread(), &dis), "H13K-16 valid call");
}

/* ---- H13K-5: RtlPublishWnfStateData & RtlTestAndPublishWnfStateData ---- */
static volatile LONG g_wnf_stop = 0;
static void *g_wnf_page = NULL;

static DWORD WINAPI wnf_flip_thread(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_wnf_stop, 0, 0)) {
        VirtualProtect(g_wnf_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_wnf_page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(g_wnf_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h13k5(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *pub_t)(ULONG64, const void *, const void *, ULONG, const void *);
    typedef NTSTATUS (WINAPI *tpub_t)(ULONG64, const void *, const void *, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qw_t)(ULONG *, ULONG64, void *, void *, const void *);

    pub_t  pPub  = (pub_t)(void *)GetProcAddress(nt, "RtlPublishWnfStateData");
    tpub_t pTPub = (tpub_t)(void *)GetProcAddress(nt, "RtlTestAndPublishWnfStateData");
    qw_t   pQry  = (qw_t)(void *)GetProcAddress(nt, "RtlQueryWnfStateData");
    CHECK(pPub && pTPub && pQry, "H13K-5 exports missing");
    if (!pPub || !pTPub || !pQry) return;

    const ULONG64 sname = 0x41C6043BA3BC0875ULL;

    /* Unmapped buf -> STATUS_ACCESS_VIOLATION */
    NTSTATUS st = pPub(sname, NULL, (void *)(uintptr_t)0x1000, 16, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "H13K-5 pub unmapped st=0x%08lx", (unsigned long)st);
    st = pTPub(sname, NULL, (void *)(uintptr_t)0x1000, 16, NULL, 0);
    CHECK(st == ST_ACCESS_VIOLATION, "H13K-5 tpub unmapped st=0x%08lx", (unsigned long)st);

    /* Concurrent VirtualProtect race: must NEVER fault under g_wnf_mu (tt_host_fault_fatal) */
    g_wnf_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_wnf_page != NULL, "H13K-5 VirtualAlloc");
    if (g_wnf_page) {
        memset(g_wnf_page, 0x42, 4096);
        g_wnf_stop = 0;
        HANDLE th = CreateThread(NULL, 0, wnf_flip_thread, NULL, 0, NULL);
        CHECK(th != NULL, "H13K-5 CreateThread");
        if (th) {
            int ok_cnt = 0, av_cnt = 0;
            for (int i = 0; i < 4000; i++) {
                st = pPub(sname, NULL, g_wnf_page, 1024, NULL);
                if (st == ST_SUCCESS) ok_cnt++;
                else if (st == ST_ACCESS_VIOLATION) av_cnt++;
                else CHECK(0, "H13K-5 pub race unexpected st=0x%08lx", (unsigned long)st);

                ULONG stamp = 0;
                pQry(&stamp, sname, NULL, NULL, NULL);
                st = pTPub(sname, NULL, g_wnf_page, 1024, NULL, stamp);
                if (st == ST_SUCCESS) ok_cnt++;
                else if (st == ST_ACCESS_VIOLATION) av_cnt++;
                else if (st != ST_UNSUCCESSFUL)
                    CHECK(0, "H13K-5 tpub race unexpected st=0x%08lx", (unsigned long)st);
            }
            InterlockedExchange(&g_wnf_stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(ok_cnt > 0 && av_cnt > 0, "H13K-5 race observed both ok=%d av=%d", ok_cnt, av_cnt);
        }
        VirtualFree(g_wnf_page, 0, MEM_RELEASE);
        g_wnf_page = NULL;
    }

    /* Verify g_wnf_mu is healthy after race */
    BYTE payload[16] = { 1, 2, 3, 4 };
    ULONG before = 0, after = 0;
    CHECK(pQry(&before, sname, NULL, NULL, NULL) == ST_SUCCESS, "H13K-5 post-race query 1");
    CHECK(pTPub(sname, NULL, payload, sizeof payload, NULL, before) == ST_SUCCESS, "H13K-5 post-race tpub");
    CHECK(pQry(&after, sname, NULL, NULL, NULL) == ST_SUCCESS && after == before + 1, "H13K-5 post-race stamp++");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-exit") == 0)
        return 0;

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(nt && k32, "module handles");

    test_h13k4(nt);
    test_h13k6(nt);
    test_h13k7(k32);
    test_h13k8(k32);
    test_h13k10();
    test_h13k11(nt);
    test_h13k16();
    test_h13k5(nt);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W6A2_NT_PROC_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6A2_NT_PROC_1440 OK\n");
    return 0;
}
