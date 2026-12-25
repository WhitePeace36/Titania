/*
 * Wave 935 regression test:
 * Win11 10.0.26100 NT syscall parity across Sweep Packs 1, 2, and 3:
 *  - NtQuerySystemInformationEx (x64 NULL/0 -> STATUS_INVALID_PARAMETER, WoW64 class allowlist)
 *  - NtQueryDirectoryObject (x64 vs WoW64 buffer mutation & bad-handle ReturnLength)
 *  - RtlNtStatusToDosError(0x000000FF) -> 0
 *  - NtQueryInformationJobObject / NtSetInformationJobObject (length-before-handle, classes 5..41, WoW64)
 *  - NtSetInformationFile (Win11 IopSetOperationLength table + access-before-probe on cls 13)
 *  - NtQuerySecurityObject (bad handle -> INVALID_HANDLE; SACL without ACCESS_SYSTEM_SECURITY -> ACCESS_DENIED)
 *  - NtQueryKey / NtQueryValueKey / NtEnumerateKey / NtEnumerateValueKey / NtSetInformationKey
 *  - NtQuerySection (cls 2/3, x86 WoW64 retlen), NtQuerySemaphore, NtQueryMutant(1), NtQueryIoCompletion, NtOpenThread(0)
 *  - Sweep 1 residuals: QIP(0 64B, 30, 89, 97), QSI(1, 58, 63, 76, 105, 145), QVM(1, 4), SIP(39), SIT(24, 25)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; } u; ULONG_PTR Information; } IOSB_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;

#define ST_OK               ((NTSTATUS)0x00000000)
#define ST_NOT_IMPL         ((NTSTATUS)0xC0000002)
#define ST_BAD_CLASS        ((NTSTATUS)0xC0000003)
#define ST_LEN_MISMATCH     ((NTSTATUS)0xC0000004)
#define ST_AV               ((NTSTATUS)0xC0000005)
#define ST_BAD_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_BAD_CID          ((NTSTATUS)0xC000000B)
#define ST_BAD_PARAM        ((NTSTATUS)0xC000000D)
#define ST_NO_MEM           ((NTSTATUS)0xC0000017)
#define ST_ACCESS_DENIED    ((NTSTATUS)0xC0000022)
#define ST_BUF_SMALL        ((NTSTATUS)0xC0000023)
#define ST_NOT_IMAGE        ((NTSTATUS)0xC0000049)
#define ST_PORT_NOT_SET     ((NTSTATUS)0xC0000353)
#define SENTINEL            0xDEADBEEFu

static void *ntp(const char *name)
{
    return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static void test_sweep3_nt(void)
{
    typedef NTSTATUS (WINAPI *qsiex_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *odo_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef NTSTATUS (WINAPI *qdo_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    typedef ULONG (WINAPI *nt2dos_t)(NTSTATUS);

    qsiex_t pQSIEx = (qsiex_t)ntp("NtQuerySystemInformationEx");
    odo_t pODO = (odo_t)ntp("NtOpenDirectoryObject");
    qdo_t pQDO = (qdo_t)ntp("NtQueryDirectoryObject");
    nt2dos_t pNt2Dos = (nt2dos_t)ntp("RtlNtStatusToDosError");
    nt2dos_t pNt2DosNoTeb = (nt2dos_t)ntp("RtlNtStatusToDosErrorNoTeb");
    CHECK(pQSIEx && pODO && pQDO && pNt2Dos && pNt2DosNoTeb);

    /* RtlNtStatusToDosError(0x000000FF) -> 0 */
    CHECK(pNt2Dos(0x000000FF) == 0);
    CHECK(pNt2DosNoTeb(0x000000FF) == 0);

    /* NtQuerySystemInformationEx with NULL/0 input */
    BYTE buf[64];
    ULONG rl = SENTINEL;
    NTSTATUS st = pQSIEx(0, NULL, 0, buf, 4, &rl);
#ifdef _WIN64
    CHECK(st == ST_BAD_PARAM && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(149, NULL, 0, buf, 4, &rl) == ST_BAD_PARAM && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(175, NULL, 0, buf, 4, &rl) == ST_BAD_PARAM && rl == SENTINEL);
#else
    CHECK(st == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(149, NULL, 0, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(175, NULL, 0, buf, 4, &rl) == ST_BAD_PARAM && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(164, NULL, 0, NULL, 0, &rl) == ST_BAD_CLASS && rl == 0);
    rl = SENTINEL;
    CHECK(pQSIEx(8, NULL, 0, NULL, 0, &rl) == ST_BAD_PARAM && rl == 0);
    rl = SENTINEL;
    CHECK(pQSIEx(42, NULL, 0, buf, 4, &rl) == ST_NO_MEM && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(211, NULL, 0, NULL, 0, &rl) == ST_BAD_PARAM && rl != SENTINEL && rl > 0);
#endif
    ULONG in4 = 0;
    rl = SENTINEL;
    CHECK(pQSIEx(148, &in4, sizeof in4, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(201, &in4, sizeof in4, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSIEx(107, &in4, sizeof in4, buf, 4, &rl) == ST_LEN_MISMATCH && rl != SENTINEL && rl > 0);

    /* NtQueryDirectoryObject */
    WCHAR dev[] = L"\\Device";
    US_ u = { sizeof dev - 2, sizeof dev, dev };
    OA_ oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
    HANDLE dir = NULL;
    CHECK(pODO(&dir, 1 /* DIRECTORY_QUERY */, &oa) == ST_OK && dir);
    if (dir) {
        ULONG ctx = 0;
        memset(buf, 0xA5, 16);
        rl = SENTINEL;
        CHECK(pQDO(dir, buf, 16, TRUE, TRUE, &ctx, &rl) == ST_BUF_SMALL && rl != SENTINEL && rl > 0);
#ifdef _WIN64
        CHECK(buf[0] == 0);
#else
        CHECK(buf[0] == 0xA5);
#endif
        CloseHandle(dir);
    }
    ULONG ctx = 0;
    rl = SENTINEL;
    CHECK(pQDO((HANDLE)(uintptr_t)0xDEAD0u, buf, 16, TRUE, TRUE, &ctx, &rl) == ST_BAD_HANDLE);
#ifdef _WIN64
    CHECK(rl == SENTINEL);
#else
    CHECK(rl == 0);
#endif
}

static void test_sweep2_nt(void)
{
    typedef NTSTATUS (WINAPI *qjo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sjo_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *sif_t)(HANDLE, IOSB_ *, void *, ULONG, int);
    typedef NTSTATUS (WINAPI *qso_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *qk_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *qvk_t)(HANDLE, US_ *, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *ek_t)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sik_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qsec_t)(HANDLE, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *q5_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *ot_t)(HANDLE *, ACCESS_MASK, OA_ *, CID_ *);

    qjo_t pQJO = (qjo_t)ntp("NtQueryInformationJobObject");
    sjo_t pSJO = (sjo_t)ntp("NtSetInformationJobObject");
    sif_t pSIF = (sif_t)ntp("NtSetInformationFile");
    qso_t pQSO = (qso_t)ntp("NtQuerySecurityObject");
    qk_t pQK = (qk_t)ntp("NtQueryKey");
    qvk_t pQVK = (qvk_t)ntp("NtQueryValueKey");
    ek_t pEK = (ek_t)ntp("NtEnumerateKey");
    ek_t pEVK = (ek_t)ntp("NtEnumerateValueKey");
    sik_t pSIK = (sik_t)ntp("NtSetInformationKey");
    qsec_t pQSec = (qsec_t)ntp("NtQuerySection");
    q5_t pQSem = (q5_t)ntp("NtQuerySemaphore");
    q5_t pQMut = (q5_t)ntp("NtQueryMutant");
    q5_t pQIocp = (q5_t)ntp("NtQueryIoCompletion");
    ot_t pOT = (ot_t)ntp("NtOpenThread");
    CHECK(pQJO && pSJO && pSIF && pQSO && pQK && pQVK && pEK && pEVK && pSIK && pQSec && pQSem && pQMut && pQIocp && pOT);

    HANDLE bad = (HANDLE)(uintptr_t)0xDEAD0u;
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(unmapped != NULL);
    if (!unmapped) return;
    BYTE buf[256];
    ULONG rl = 0;

    /* Job Object: length-before-handle + classes 5, 6, 10, 11, 14, 16, 20, 21..23 */
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL);
    if (job) {
        rl = SENTINEL;
        CHECK(pQJO(bad, 1, NULL, 0, &rl) == ST_LEN_MISMATCH);
        rl = SENTINEL;
        memset(buf, 0xA5, 64);
        CHECK(pQJO(job, 6, buf, 4, &rl) == ST_OK && rl == 4);
        CHECK(pQJO(job, 10, buf, 4, &rl) == ST_OK && rl == 4);
        CHECK(pQJO(job, 16, buf, 4, &rl) == ST_OK && rl == 4);
        CHECK(pQJO(job, 20, buf, 64, &rl) == ST_OK && rl == 64);
        memset(buf, 0xA5, 64);
        rl = SENTINEL;
        CHECK(pQJO(job, 11, buf, 64, &rl) == ST_OK && rl == 0 && buf[0] == 0xA5);
        rl = SENTINEL;
        CHECK(pQJO(job, 5, buf, 64, &rl) == ST_OK && rl == (sizeof(void *) == 8 ? 64u : 20u));
        CHECK(pQJO(bad, 14, NULL, 0, &rl) == ST_BAD_HANDLE);
        CHECK(pQJO(job, 14, NULL, 0, &rl) == ST_BUF_SMALL);
        CHECK(pQJO(job, 14, buf, 64, &rl) == ST_OK);
        CHECK(pSJO(bad, 2, buf, 4) == ST_LEN_MISMATCH);
        CHECK(pSJO(job, 2, unmapped, 1) == ST_LEN_MISMATCH);
        CHECK(pSJO(job, 21, unmapped, 1) == ST_AV);
        CHECK(pSJO(job, 25, NULL, 0) == ST_OK);
        CHECK(pSJO(job, 35, NULL, 0) == ST_BAD_PARAM);
        { DWORD cpu_rate[2] = { 1, 5000 }; CHECK(pSJO(job, 15, cpu_rate, sizeof cpu_rate) == ST_OK); }
#ifndef _WIN64
        CHECK(pQJO(job, 7, NULL, 0, &rl) == ST_BAD_CLASS);
        CHECK(pSJO(job, 1, NULL, 0) == ST_BAD_CLASS);
#endif
        CloseHandle(job);
    }

    /* NtSetInformationFile: expanded Win11 class table + access-before-probe on cls 13 */
    WCHAR tpath[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tpath);
    GetTempFileNameW(tpath, L"w93", 0, tfile);
    HANDLE hf = CreateFileW(tfile, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        IOSB_ io = {};
        CHECK(pSIF(hf, &io, unmapped, 1, 13) == ST_ACCESS_DENIED);
        CHECK(pSIF(hf, &io, NULL, 0, 16) == ST_LEN_MISMATCH);
        CHECK(pSIF(bad, &io, buf, 4, 16) == ST_BAD_HANDLE);
        CHECK(pSIF(hf, &io, NULL, 0, 71) == ST_LEN_MISMATCH);
        CHECK(pSIF(bad, &io, buf, 4, 71) == ST_BAD_HANDLE);
#ifdef _WIN64
        CHECK(pSIF(bad, &io, buf, 4, 75) == ST_BAD_HANDLE);
#else
        CHECK(pSIF(bad, &io, buf, 4, 75) == ST_BAD_CLASS);
#endif
        CloseHandle(hf);
    }
    DeleteFileW(tfile);

    /* NtQuerySecurityObject: bad handle -> INVALID_HANDLE; SACL on normal handle -> ACCESS_DENIED */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    rl = SENTINEL;
    CHECK(pQSO(bad, SACL_SECURITY_INFORMATION, buf, sizeof buf, &rl) == ST_BAD_HANDLE && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(pQSO(ev, SACL_SECURITY_INFORMATION, buf, sizeof buf, &rl) == ST_ACCESS_DENIED && rl == SENTINEL);
    CloseHandle(ev);

    /* Registry syscalls: invalid class checked before handle + NtQueryKey 5..8 + NtSetInformationKey 2..4 */
    HKEY hk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &hk) == 0 && hk);
    if (hk) {
        rl = SENTINEL;
        CHECK(pQK(bad, 9, buf, sizeof buf, &rl) == ST_BAD_PARAM && rl == SENTINEL);
        CHECK(pQK(hk, 5, buf, sizeof buf, &rl) == ST_OK && rl == 12);
        CHECK(pQK(hk, 6, buf, sizeof buf, &rl) == ST_OK && rl == 4);
        CHECK(pQK(hk, 7, buf, sizeof buf, &rl) == ST_OK && rl == 4);
        CHECK(pQK(hk, 8, buf, sizeof buf, &rl) == ST_OK && rl == 4);
        WCHAR vn[] = L"Val"; US_ uv = { 6, 8, vn };
        CHECK(pQVK(bad, &uv, 5, buf, sizeof buf, &rl) == ST_BAD_PARAM);
        CHECK(pEK(bad, 0, 3, buf, sizeof buf, &rl) == ST_BAD_PARAM);
        CHECK(pEK(hk, 0, 3, buf, sizeof buf, &rl) == ST_BAD_PARAM);
        CHECK(pEVK(bad, 0, 3, buf, sizeof buf, &rl) == ST_BAD_PARAM);
        CHECK(pEVK(hk, 0, 3, buf, sizeof buf, &rl) == ST_BAD_PARAM);
        CHECK(pSIK(hk, 2, NULL, 0) == ST_LEN_MISMATCH);
        CHECK(pSIK(bad, 2, buf, 4) == ST_BAD_HANDLE);
        CHECK(pSIK(bad, 3, buf, 4) == ST_BAD_HANDLE);
        CHECK(pSIK(bad, 4, buf, 4) == ST_BAD_HANDLE);
        RegCloseKey(hk);
    }

    /* NtQuerySection: cls 2 and cls 3 */
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hmap != NULL);
    if (hmap) {
        SIZE_T srl = SENTINEL;
        CHECK(pQSec(hmap, 2, buf, 128, &srl) == ST_NOT_IMAGE);
        srl = SENTINEL;
        CHECK(pQSec(bad, 2, buf, 128, &srl) == ST_BAD_HANDLE);
#ifdef _WIN64
        CHECK(pQSec(hmap, 3, buf, 128, &srl) == ST_NOT_IMAGE);
        CHECK(pQSec(bad, 3, buf, 128, &srl) == ST_BAD_HANDLE);
#else
        srl = SENTINEL;
        CHECK(pQSec(hmap, 3, buf, 128, &srl) == ST_BAD_CLASS && srl == SENTINEL);
#endif
        CloseHandle(hmap);
    }

    /* NtQuerySemaphore, NtQueryMutant(1), NtQueryIoCompletion, NtOpenThread(0) */
    HANDLE sem = CreateSemaphoreW(NULL, 1, 2, NULL);
    CHECK(sem != NULL);
    rl = SENTINEL;
    CHECK(pQSem(sem, 0, NULL, 0, &rl) == ST_AV);
#ifdef _WIN64
    CHECK(pQSem(sem, 1, NULL, 0, &rl) == ST_AV);
#else
    CHECK(pQSem(sem, 1, NULL, 0, &rl) == ST_BAD_CLASS);
#endif
    CloseHandle(sem);

    HANDLE mut = CreateMutexW(NULL, TRUE, NULL);
    CHECK(mut != NULL);
    rl = SENTINEL;
    CHECK(pQMut(mut, 1, buf, 4, &rl) == ST_LEN_MISMATCH);
    ULONG_PTR owner[2] = { 0, 0 };
    CHECK(pQMut(mut, 1, owner, sizeof owner, &rl) == ST_OK && rl == sizeof owner && owner[1] == (ULONG_PTR)GetCurrentThreadId());
    CloseHandle(mut);

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL);
    CHECK(pQIocp(bad, 0, NULL, 0, &rl) == ST_LEN_MISMATCH);
    CHECK(pQIocp(bad, 0, buf, 64, &rl) == ST_LEN_MISMATCH);
    CHECK(pQIocp(bad, 0, buf, 4, &rl) == ST_BAD_HANDLE);
    CHECK(pQIocp(iocp, 0, buf, 4, &rl) == ST_OK && rl == 4);
    CloseHandle(iocp);

    HANDLE th = NULL;
    OA_ toa = { sizeof toa, NULL, NULL, 0, NULL, NULL };
    CID_ cid = { (HANDLE)(uintptr_t)GetCurrentProcessId(), (HANDLE)(uintptr_t)GetCurrentThreadId() };
    CHECK(pOT(&th, 0, &toa, &cid) == ST_ACCESS_DENIED);
    CID_ badcid = { NULL, (HANDLE)(uintptr_t)0x7FFFFFF0u };
    CHECK(pOT(&th, 0, &toa, &badcid) == ST_BAD_CID);
    VirtualFree(unmapped, 0, MEM_RELEASE);
}

static void test_sweep1_residuals(void)
{
    typedef NTSTATUS (WINAPI *qip_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sip_t)(HANDLE, int, void *, ULONG);
    typedef NTSTATUS (WINAPI *sit_t)(HANDLE, int, void *, ULONG);
    typedef NTSTATUS (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *qvm_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);

    qip_t pQIP = (qip_t)ntp("NtQueryInformationProcess");
    sip_t pSIP = (sip_t)ntp("NtSetInformationProcess");
    sit_t pSIT = (sit_t)ntp("NtSetInformationThread");
    qsi_t pQSI = (qsi_t)ntp("NtQuerySystemInformation");
    qvm_t pQVM = (qvm_t)ntp("NtQueryVirtualMemory");
    CHECK(pQIP && pSIP && pSIT && pQSI && pQVM);

    HANDLE bad = (HANDLE)(uintptr_t)0xDEAD0u;
    BYTE buf[128];
    ULONG rl = 0;

    /* QIP(0) 64B PROCESS_EXTENDED_BASIC_INFORMATION on x64 */
#ifdef _WIN64
    memset(buf, 0xA5, 64);
    rl = SENTINEL;
    CHECK(pQIP(GetCurrentProcess(), 0, buf, 64, &rl) == ST_OK && rl == 64);
    memset(buf, 0xA5, 64);
    rl = SENTINEL;
    CHECK(pQIP(bad, 0, buf, 64, &rl) == ST_BAD_HANDLE && rl == SENTINEL && buf[0] == 64);
#else
    /* QIP(30) x86 non-mutating on STATUS_PORT_NOT_SET */
    memset(buf, 0xA5, 4);
    rl = SENTINEL;
    CHECK(pQIP(GetCurrentProcess(), 30, buf, 4, &rl) == ST_PORT_NOT_SET && rl == 4 && buf[0] == 0xA5);
#endif

    /* QIP(97) writes retlen=8 on mismatch */
    rl = SENTINEL;
    CHECK(pQIP(bad, 97, NULL, 0, &rl) == ST_LEN_MISMATCH && rl == 8);

    /* SIP(39) and SIT(24, 25): value 0 rejected BEFORE handle check */
    ULONG zero = 0;
    CHECK(pSIP(bad, 39, &zero, sizeof zero) == ST_BAD_PARAM);
    CHECK(pSIT(bad, 24, &zero, sizeof zero) == ST_BAD_PARAM);
    CHECK(pSIT(bad, 25, &zero, sizeof zero) == ST_BAD_PARAM);

    /* QSI(1, 58, 63, 145) accept oversized buffer; QSI(76) unknown provider -> NOT_IMPLEMENTED + retlen=0 */
    rl = SENTINEL;
    CHECK(pQSI(1, buf, 64, &rl) == ST_OK && rl == 12);
    rl = SENTINEL;
    CHECK(pQSI(58, buf, 64, &rl) == ST_OK && rl == 4);
    rl = SENTINEL;
    CHECK(pQSI(63, buf, 64, &rl) == ST_OK && rl == 12);
    rl = SENTINEL;
    CHECK(pQSI(145, buf, 64, &rl) == ST_OK && rl == 2);
    memset(buf, 0xA5, 64);
    rl = SENTINEL;
    CHECK(pQSI(76, buf, 64, &rl) == ST_NOT_IMPL && rl == 0);
#ifndef _WIN64
    rl = SENTINEL;
    CHECK(pQSI(105, buf, 64, &rl) == ST_OK && rl == 49);
#endif

    /* QVM(1) leaves ReturnLength unchanged on STATUS_INFO_LENGTH_MISMATCH */
    SIZE_T srl = SENTINEL;
    ULONG_PTR small_ws[2] = { 0, 0 };
    CHECK(pQVM(GetCurrentProcess(), NULL, 1, small_ws, sizeof small_ws, &srl) == ST_LEN_MISMATCH && srl == SENTINEL && small_ws[0] > 0);
}

int main(void)
{
    test_sweep3_nt();
    test_sweep2_nt();
    test_sweep1_residuals();
    if (!fails) printf("WAVE_935 OK\n");
    return fails != 0;
}
