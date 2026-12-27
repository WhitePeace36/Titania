/* Bug Hunt 20 Slice 1 Batch A (12 core/NT files) regression tests:
 *   H20-S1-01: process.cpp       - tt_log single buffer < 4 KiB + clamped snprintf
 *   H20-S1-02: pipe.cpp          - tt_ConnectNamedPipe accept4 EINTR + NoSuspend fd_inflight
 *   H20-S1-03: kernel32_p3_ext   - mailslot_read_core timeout tt_ov_wake_if_needed
 *   H20-S1-04: kernel32_p3_ext   - mailslot compaction (< 4 KiB stack) + OOM-safe buffers
 *   H20-S1-05: ntdll_alpc_ext / ntdll_syscalls_ext - ALPC section views VM-registered + TOCTOU rollback
 *   H20-S1-06: ntdll_alpc_ext    - no artificial 256 MiB section / 16 MiB reserve caps
 *   H20-S1-09: ntdll_rtl_range   - probed Ethernet/CorrelationVector, no partial clobber, strict decimal
 *   H20-S1-17: nls.cpp           - LCMapStringEx checked mul/add + OOM-safe allocs
 *   H20-S1-18: nls.cpp           - no artificial MAX_TRANSIENT=256 locale cap
 *   H20-S1-21: unixlib/seh/seh32 - KiUserCallbackDispatcher live tt_current_peb() + NtCallbackReturn
 *   H20-S1-22: fiber.cpp         - ConvertFiberToThread CreateFiber stack lifecycle + room==NULL guard
 *   H20-S1-23: writewatch.cpp    - tt_write_watch_on_partial_release + ww_pretouch_stack
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); fails++; } } while (0)
#define CHECKX(got, want, msg) do { \
    ULONG_PTR g_ = (ULONG_PTR)(got), w_ = (ULONG_PTR)(want); \
    if (g_ != w_) { printf("FAIL line %d: %s: got %#lx want %#lx\n", __LINE__, msg, (unsigned long)g_, (unsigned long)w_); fails++; } \
} while (0)

typedef LONG NTSTATUS;
#define ST_OK                    ((NTSTATUS)0x00000000)
#define ST_BUFFER_OVERFLOW       ((NTSTATUS)0x80000005)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_NO_CALLBACK_ACTIVE    ((NTSTATUS)0xC0000258)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;

typedef struct {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE QosContextTrackingMode;
    BYTE QosEffectiveOnly;
    WORD QosPad;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PORT_ATTR_;

typedef struct {
    ULONG Flags;
    HANDLE SectionHandle;
    void *ViewBase;
    SIZE_T ViewSize;
} ALPC_VIEW_ATTR_;

typedef struct {
    char Version;
    char Vector[129];
} CORR_VEC_;

typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);
typedef NTSTATUS (WINAPI *pNtAlpcCreatePort)(HANDLE *, const OA_ *, const ALPC_PORT_ATTR_ *);
typedef NTSTATUS (WINAPI *pNtAlpcCreatePortSection)(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtAlpcDeletePortSection)(HANDLE, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtAlpcCreateSectionView)(HANDLE, ULONG, ALPC_VIEW_ATTR_ *);
typedef NTSTATUS (WINAPI *pNtAlpcDeleteSectionView)(HANDLE, ULONG, void *);
typedef NTSTATUS (WINAPI *pNtAlpcCreateResourceReserve)(HANDLE, ULONG, SIZE_T, HANDLE *);
typedef NTSTATUS (WINAPI *pNtAlpcDeleteResourceReserve)(HANDLE, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pRtlEthernetStringToAddressA)(const char *, const char **, BYTE *);
typedef NTSTATUS (WINAPI *pRtlEthernetStringToAddressW)(const WCHAR *, const WCHAR **, BYTE *);
typedef NTSTATUS (WINAPI *pRtlInitializeCorrelationVector)(CORR_VEC_ *, int, const void *);
typedef NTSTATUS (WINAPI *pRtlValidateCorrelationVector)(const CORR_VEC_ *);
typedef NTSTATUS (WINAPI *pRtlIncrementCorrelationVector)(CORR_VEC_ *);
typedef NTSTATUS (WINAPI *pRtlExtendCorrelationVector)(CORR_VEC_ *);
typedef NTSTATUS (WINAPI *pKiUserCallbackDispatcher)(ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtCallbackReturn)(void *, ULONG, NTSTATUS);
typedef NTSTATUS (WINAPI *pNtFreeVirtualMemory)(HANDLE, void **, SIZE_T *, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, void *);

static HMODULE nt;

/* ---- H20-S1-05 & H20-S1-06: ALPC section view VM registration + no artificial caps ---- */
static void test_alpc(void)
{
    pNtClose fnClose = (pNtClose)(void *)GetProcAddress(nt, "NtClose");
    pNtAlpcCreatePort fnCreatePort = (pNtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcCreatePortSection fnCreateSec = (pNtAlpcCreatePortSection)(void *)GetProcAddress(nt, "NtAlpcCreatePortSection");
    pNtAlpcDeletePortSection fnDelSec = (pNtAlpcDeletePortSection)(void *)GetProcAddress(nt, "NtAlpcDeletePortSection");
    pNtAlpcCreateSectionView fnCreateView = (pNtAlpcCreateSectionView)(void *)GetProcAddress(nt, "NtAlpcCreateSectionView");
    pNtAlpcDeleteSectionView fnDelView = (pNtAlpcDeleteSectionView)(void *)GetProcAddress(nt, "NtAlpcDeleteSectionView");
    pNtAlpcCreateResourceReserve fnCreateRes = (pNtAlpcCreateResourceReserve)(void *)GetProcAddress(nt, "NtAlpcCreateResourceReserve");
    pNtAlpcDeleteResourceReserve fnDelRes = (pNtAlpcDeleteResourceReserve)(void *)GetProcAddress(nt, "NtAlpcDeleteResourceReserve");

    CHECK(fnCreatePort && fnCreateSec && fnCreateView && fnDelView && fnCreateRes, "ALPC exports present");
    if (!fnCreatePort || !fnCreateSec || !fnCreateView || !fnDelView || !fnCreateRes) return;

    ALPC_PORT_ATTR_ pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 4096;
    HANDLE port = NULL;
    CHECKX(fnCreatePort(&port, NULL, &pa), ST_OK, "NtAlpcCreatePort");
    if (!port) return;

    /* H20-S1-05: section view must be registered in VM table (MEM_COMMIT / MEM_MAPPED / PAGE_READWRITE) */
    HANDLE sec = NULL;
    SIZE_T actual = 0;
    CHECKX(fnCreateSec(port, 0, NULL, 65536, &sec, &actual), ST_OK, "NtAlpcCreatePortSection 64K");
    CHECK(sec != NULL && actual >= 65536, "ALPC section handle + size");

    ALPC_VIEW_ATTR_ va;
    memset(&va, 0, sizeof(va));
    va.SectionHandle = sec;
    va.ViewSize = 65536;
    CHECKX(fnCreateView(port, 0, &va), ST_OK, "NtAlpcCreateSectionView");
    CHECK(va.ViewBase != NULL && va.ViewSize == 65536, "ALPC view base + size");

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(va.ViewBase, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery ALPC view");
    CHECKX(mbi.State, MEM_COMMIT, "ALPC view State == MEM_COMMIT");
    CHECKX(mbi.Type, MEM_MAPPED, "ALPC view Type == MEM_MAPPED");
    CHECKX(mbi.Protect, PAGE_READWRITE, "ALPC view Protect == PAGE_READWRITE");
    CHECK(mbi.AllocationBase == va.ViewBase, "ALPC view AllocationBase == ViewBase");
    CHECK(mbi.RegionSize >= 65536, "ALPC view RegionSize >= 64K");

    /* Write and read back through view */
    ((volatile DWORD *)va.ViewBase)[0] = 0xCAFEBABEu;
    CHECKX(((volatile DWORD *)va.ViewBase)[0], 0xCAFEBABEu, "ALPC view RW");

    /* Review finding #1: UnmapViewOfFile / NtUnmapViewOfSection must NOT unmap ALPC section view */
    pNtUnmapViewOfSection fnUnmapSec = (pNtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(!UnmapViewOfFile(va.ViewBase), "UnmapViewOfFile refuses ALPC view");
    if (fnUnmapSec) CHECK(fnUnmapSec(GetCurrentProcess(), va.ViewBase) != ST_OK, "NtUnmapViewOfSection refuses ALPC view");
    CHECKX(((volatile DWORD *)va.ViewBase)[0], 0xCAFEBABEu, "ALPC view still mapped/readable after refused UnmapViewOfFile");

    /* Delete view -> must unregister from VM table (MEM_FREE) */
    void *old_base = va.ViewBase;
    CHECKX(fnDelView(port, 0, old_base), ST_OK, "NtAlpcDeleteSectionView");
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(old_base, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery after DeleteSectionView");
    CHECKX(mbi.State, MEM_FREE, "ALPC deleted view State == MEM_FREE");

    /* H20-S1-06: no artificial 16 MiB resource reserve cap */
    HANDLE res_id = NULL;
    CHECKX(fnCreateRes(port, 0, (SIZE_T)(32u * 1024u * 1024u), &res_id), ST_OK, "NtAlpcCreateResourceReserve 32 MiB (>16 MiB cap)");
    if (res_id) CHECKX(fnDelRes(port, 0, res_id), ST_OK, "NtAlpcDeleteResourceReserve");

    /* H20-S1-06: no artificial 256 MiB section cap (demand-zero sparse memfd via ftruncate) */
    HANDLE big_sec = NULL;
    SIZE_T big_actual = 0;
    SIZE_T big_req = (SIZE_T)(260u * 1024u * 1024u);
    CHECKX(fnCreateSec(port, 0, NULL, big_req, &big_sec, &big_actual), ST_OK, "NtAlpcCreatePortSection 260 MiB (>256 MiB cap)");
    CHECK(big_sec != NULL && big_actual == big_req, "ALPC 260 MiB actual size");
    if (big_sec) CHECKX(fnDelSec(port, 0, big_sec), ST_OK, "NtAlpcDeletePortSection 260 MiB");

    /* H20-S1-05: PortChannel::~PortChannel() must unregister remaining section views on close */
    memset(&va, 0, sizeof(va));
    va.SectionHandle = sec;
    va.ViewSize = 4096;
    CHECKX(fnCreateView(port, 0, &va), ST_OK, "NtAlpcCreateSectionView #2 for close-dtor");
    void *dtor_base = va.ViewBase;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(dtor_base, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery view #2");
    CHECKX(mbi.State, MEM_COMMIT, "ALPC view #2 State == MEM_COMMIT");

    CHECKX(fnClose(port), ST_OK, "NtClose ALPC port");
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(dtor_base, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery after port close");
    CHECKX(mbi.State, MEM_FREE, "ALPC view #2 unregistered on PortChannel dtor");
}

/* ---- H20-S1-09: ntdll_rtl_range Ethernet + CorrelationVector probing & strict decimal ---- */
static void test_rtl_range(void)
{
    pRtlEthernetStringToAddressA fnEthA = (pRtlEthernetStringToAddressA)(void *)GetProcAddress(nt, "RtlEthernetStringToAddressA");
    pRtlEthernetStringToAddressW fnEthW = (pRtlEthernetStringToAddressW)(void *)GetProcAddress(nt, "RtlEthernetStringToAddressW");
    pRtlInitializeCorrelationVector fnInit = (pRtlInitializeCorrelationVector)(void *)GetProcAddress(nt, "RtlInitializeCorrelationVector");
    pRtlValidateCorrelationVector fnVal = (pRtlValidateCorrelationVector)(void *)GetProcAddress(nt, "RtlValidateCorrelationVector");
    pRtlIncrementCorrelationVector fnInc = (pRtlIncrementCorrelationVector)(void *)GetProcAddress(nt, "RtlIncrementCorrelationVector");
    pRtlExtendCorrelationVector fnExt = (pRtlExtendCorrelationVector)(void *)GetProcAddress(nt, "RtlExtendCorrelationVector");
    CHECK(fnEthA && fnEthW && fnInit && fnVal && fnInc && fnExt, "Rtl range exports present");
    if (!fnEthA || !fnEthW || !fnInit || !fnVal || !fnInc || !fnExt) return;

    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(noacc && ro, "alloc probe pages");
    if (!noacc || !ro) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    /* Partial clobber test: RtlInitializeCorrelationVector(&cv, 2, noacc) must NOT zero cv */
    CORR_VEC_ cv;
    memset(&cv, 0xA5, sizeof(cv));
    CHECKX(fnInit(&cv, 2, noacc), ST_ACCESS_VIOLATION, "RtlInitializeCorrelationVector bad guid -> AV");
    int intact = 1;
    for (size_t i = 0; i < sizeof(cv); i++) {
        if (((const BYTE *)&cv)[i] != 0xA5) { intact = 0; break; }
    }
    CHECK(intact, "RtlInitializeCorrelationVector did not partially clobber cv on bad guid");

    /* Unprobed cv pointers */
    CHECKX(fnInit((CORR_VEC_ *)ro, 2, NULL), ST_ACCESS_VIOLATION, "RtlInitializeCorrelationVector RO cv -> AV");
    CHECKX(fnVal((const CORR_VEC_ *)noacc), ST_ACCESS_VIOLATION, "RtlValidateCorrelationVector noacc -> AV");
    CHECKX(fnInc((CORR_VEC_ *)noacc), ST_ACCESS_VIOLATION, "RtlIncrementCorrelationVector noacc -> AV");
    CHECKX(fnExt((CORR_VEC_ *)noacc), ST_ACCESS_VIOLATION, "RtlExtendCorrelationVector noacc -> AV");
    CHECKX(fnInc((CORR_VEC_ *)ro), ST_ACCESS_VIOLATION, "RtlIncrementCorrelationVector RO -> AV");
    CHECKX(fnExt((CORR_VEC_ *)ro), ST_ACCESS_VIOLATION, "RtlExtendCorrelationVector RO -> AV");

    /* Strict decimal parsing in RtlIncrementCorrelationVector */
    static const char *const bad_vecs[] = {
        "AAAAAAAAAAAAAAAAAAAAAA.-1",
        "AAAAAAAAAAAAAAAAAAAAAA.+1",
        "AAAAAAAAAAAAAAAAAAAAAA. 5",
        "AAAAAAAAAAAAAAAAAAAAAA.1abc",
        "AAAAAAAAAAAAAAAAAAAAAA.",
    };
    for (size_t i = 0; i < sizeof(bad_vecs) / sizeof(bad_vecs[0]); i++) {
        memset(&cv, 0, sizeof(cv));
        cv.Version = 2;
        strcpy(cv.Vector, bad_vecs[i]);
        CHECKX(fnInc(&cv), ST_INVALID_PARAMETER, "RtlIncrementCorrelationVector rejects malformed counter");
        CHECK(strcmp(cv.Vector, bad_vecs[i]) == 0, "malformed cv left unchanged");
    }

    /* Overflow check */
    memset(&cv, 0, sizeof(cv));
    cv.Version = 2;
    strcpy(cv.Vector, "AAAAAAAAAAAAAAAAAAAAAA.18446744073709551615");
    CHECKX(fnInc(&cv), ST_BUFFER_OVERFLOW, "RtlIncrementCorrelationVector uint64 max -> BUFFER_OVERFLOW");

    /* Valid lifecycle */
    BYTE guid[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    CHECKX(fnInit(&cv, 2, guid), ST_OK, "RtlInitializeCorrelationVector valid");
    CHECKX(fnVal(&cv), ST_OK, "RtlValidateCorrelationVector valid");
    CHECK(strstr(cv.Vector, ".0") != NULL, "init ends with .0");
    CHECKX(fnInc(&cv), ST_OK, "RtlIncrementCorrelationVector .0 -> .1");
    CHECK(strstr(cv.Vector, ".1") != NULL, "inc produces .1");
    CHECKX(fnExt(&cv), ST_OK, "RtlExtendCorrelationVector .1 -> .1.0");
    CHECK(strstr(cv.Vector, ".1.0") != NULL, "ext produces .1.0");

    /* EthernetStringToAddressA/W probing + valid parse */
    BYTE mac[6] = { 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC };
    const char *termA = NULL;
    const WCHAR *termW = NULL;
    CHECKX(fnEthA((const char *)noacc, &termA, mac), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressA bad s -> AV");
    CHECKX(fnEthA("01-23-45-67-89-AB", &termA, ro), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressA RO addr -> AV");
    CHECKX(fnEthA("01-23-45-67-89-AB", (const char **)ro, mac), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressA RO term -> AV");
    CHECKX(fnEthW((const WCHAR *)noacc, &termW, mac), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressW bad s -> AV");
    CHECKX(fnEthW(L"AA:BB:CC:DD:EE:FF", &termW, ro), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressW RO addr -> AV");
    CHECKX(fnEthW(L"AA:BB:CC:DD:EE:FF", (const WCHAR **)ro, mac), ST_ACCESS_VIOLATION, "RtlEthernetStringToAddressW RO term -> AV");

    CHECKX(fnEthA("01-23-45-67-89-AB", &termA, mac), ST_OK, "RtlEthernetStringToAddressA valid");
    CHECK(mac[0] == 0x01 && mac[5] == 0xAB && *termA == '\0', "EthernetA bytes + term");
    CHECKX(fnEthW(L"AA:BB:CC:DD:EE:FF", &termW, mac), ST_OK, "RtlEthernetStringToAddressW valid");
    CHECK(mac[0] == 0xAA && mac[5] == 0xFF && *termW == 0, "EthernetW bytes + term");

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- H20-S1-03 & H20-S1-04: Mailslot timeout tt_ov_wake_if_needed + compaction ---- */
typedef struct {
    HANDLE hSlot;
    OVERLAPPED *ov;
    HANDLE started;
    BOOL res;
    DWORD gle;
} ms_wait_ctx;

static DWORD WINAPI ms_wait_thread(void *arg)
{
    ms_wait_ctx *c = (ms_wait_ctx *)arg;
    DWORD xfer = 0;
    SetLastError(0);
    SetEvent(c->started);
    c->res = GetOverlappedResult(c->hSlot, c->ov, &xfer, TRUE);
    c->gle = GetLastError();
    return 0;
}

static void test_mailslot(void)
{
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\mailslot\\h20_s1_core_p1_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSlot = CreateMailslotW(name, 0, 0, NULL);
    CHECK(hSlot != INVALID_HANDLE_VALUE, "CreateMailslotW(0ms timeout)");
    if (hSlot == INVALID_HANDLE_VALUE) return;

    /* H20-S1-03: ReadFile with 0ms timeout leaves ov.Internal == STATUS_PENDING (0x103); then
     * ReadFile with non-zero timeout overwrites ov.Internal = STATUS_IO_TIMEOUT (0xC00000B5) and
     * MUST call tt_ov_wake_if_needed so a concurrent GetOverlappedResult(..., TRUE) wakes up. */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    BYTE buf[64];
    DWORD got = 0;
    SetLastError(0);
    BOOL r0 = ReadFile(hSlot, buf, sizeof(buf), &got, &ov);
    CHECK(!r0 && GetLastError() == ERROR_SEM_TIMEOUT, "ReadFile(0ms) -> ERROR_SEM_TIMEOUT");
    CHECKX(ov.Internal, 0x103, "ReadFile(0ms) left ov.Internal == STATUS_PENDING");

    CHECK(SetMailslotInfo(hSlot, 120), "SetMailslotInfo(120ms)");
    HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
    ms_wait_ctx ctx = { hSlot, &ov, started, TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, ms_wait_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread ms_wait_thread");
    WaitForSingleObject(started, 2000);
    Sleep(20); /* let ms_wait_thread enter GetOverlappedResult futex wait */

    SetLastError(0);
    BOOL r = ReadFile(hSlot, buf, sizeof(buf), &got, &ov);
    DWORD gle = GetLastError();
    CHECK(!r && gle == ERROR_SEM_TIMEOUT, "ReadFile mailslot times out with ERROR_SEM_TIMEOUT");

    /* Wait at most 2s for GetOverlappedResult thread (hangs forever without tt_ov_wake_if_needed!) */
    DWORD wr = WaitForSingleObject(th, 2000);
    CHECKX(wr, WAIT_OBJECT_0, "GetOverlappedResult woke up on mailslot timeout (H20-S1-03)");
    if (wr == WAIT_OBJECT_0) {
        CHECK(!ctx.res && ctx.gle == ERROR_SEM_TIMEOUT, "GetOverlappedResult returned FALSE/ERROR_SEM_TIMEOUT");
    } else {
        TerminateThread(th, 1);
    }
    CloseHandle(th);
    CloseHandle(started);

    /* H20-S1-04: exercise mailslot compaction (> 1 MiB dead prefix + live tail) with shrunk stack tmp[2048] */
    HANDLE hCli = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hCli != INVALID_HANDLE_VALUE, "CreateFileW mailslot client");
    if (hCli != INVALID_HANDLE_VALUE) {
        BYTE *chunk = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 32768);
        BYTE *rbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 32768);
        CHECK(chunk && rbuf, "alloc mailslot compaction buffers");
        if (chunk && rbuf) {
            memset(chunk, 0x5A, 32768);
            /* Push 35 x 32 KiB (> 1 MiB) + 1 final sentinel message */
            for (int i = 0; i < 35; i++) {
                DWORD wrn = 0;
                chunk[0] = (BYTE)i;
                CHECK(WriteFile(hCli, chunk, 32768, &wrn, NULL) && wrn == 32768, "mailslot write 32K");
            }
            const char *tail = "TAIL_SENTINEL_1440";
            DWORD wrn = 0;
            CHECK(WriteFile(hCli, tail, (DWORD)strlen(tail), &wrn, NULL) && wrn == (DWORD)strlen(tail), "mailslot write tail");
            for (int i = 0; i < 35; i++) {
                DWORD rdn = 0;
                CHECK(ReadFile(hSlot, rbuf, 32768, &rdn, NULL) && rdn == 32768 && rbuf[0] == (BYTE)i, "mailslot pop 32K");
            }
            DWORD rdn = 0;
            memset(rbuf, 0, 64);
            CHECK(ReadFile(hSlot, rbuf, 64, &rdn, NULL) && rdn == (DWORD)strlen(tail) && memcmp(rbuf, tail, rdn) == 0,
                  "mailslot tail intact after compaction");
        }
        HeapFree(GetProcessHeap(), 0, chunk);
        HeapFree(GetProcessHeap(), 0, rbuf);
        CloseHandle(hCli);
    }
    CloseHandle(hSlot);
}

/* ---- H20-S1-17 & H20-S1-18: NLS transient locales > 256 + LCMapStringEx ---- */
static void test_nls(void)
{
    /* H20-S1-18: > 256 distinct transient BCP-47 tags must all succeed */
    int ok_count = 0;
    for (int i = 0; i < 270; i++) {
        WCHAR tag[16];
        tag[0] = (WCHAR)('x');
        tag[1] = (WCHAR)('a' + (i / 26));
        tag[2] = L'-';
        tag[3] = (WCHAR)('A' + (i % 26));
        tag[4] = (WCHAR)('A' + ((i / 26) % 26));
        tag[5] = 0;
        WCHAR out[32];
        int n = GetLocaleInfoEx(tag, LOCALE_SNAME, out, 32);
        if (n > 0) ok_count++;
    }
    CHECK(ok_count == 270, "270 transient BCP-47 locales succeed (> MAX_TRANSIENT=256)");

    /* H20-S1-17: LCMapStringEx SORTKEY short buffer, IGNORENONSPACE, TITLECASE, GetStringTypeExW */
    BYTE sk[128];
    int need = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_SORTKEY, L"Hello World", -1, NULL, 0, NULL, NULL, 0);
    CHECK(need > 4 && need < (int)sizeof(sk), "LCMapStringEx SORTKEY size query");
    SetLastError(0);
    int short_r = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_SORTKEY, L"Hello World", -1, (LPWSTR)sk, 3, NULL, NULL, 0);
    CHECK(short_r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sk[2] == 0x01,
          "LCMapStringEx SORTKEY short buffer sentinel 0x01");
    int full_r = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_SORTKEY, L"Hello World", -1, (LPWSTR)sk, need, NULL, NULL, 0);
    CHECK(full_r == need, "LCMapStringEx SORTKEY full");

    WCHAR outw[64];
    int n2 = LCMapStringEx(LOCALE_NAME_INVARIANT, NORM_IGNORENONSPACE, L"caf\x00E9", 4, outw, 64, NULL, NULL, 0);
    CHECK(n2 == 4 && memcmp(outw, L"cafe", 4 * sizeof(WCHAR)) == 0, "LCMapStringEx NORM_IGNORENONSPACE");
    int n3 = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_TITLECASE, L"hello world", 11, outw, 64, NULL, NULL, 0);
    CHECK(n3 == 11 && memcmp(outw, L"Hello World", 11 * sizeof(WCHAR)) == 0, "LCMapStringEx LCMAP_TITLECASE");

    WORD ctype[4] = {};
    CHECK(GetStringTypeExW(LOCALE_INVARIANT, CT_CTYPE1, L"A1 !", 4, ctype), "GetStringTypeExW");
    CHECK((ctype[0] & C1_UPPER) && (ctype[1] & C1_DIGIT) && (ctype[2] & C1_SPACE) && (ctype[3] & C1_PUNCT),
          "GetStringTypeExW flags intact");
}

/* ---- H20-S1-21: KiUserCallbackDispatcher live tt_current_peb() + NtCallbackReturn ---- */
static volatile DWORD kcb_called;
static NTSTATUS WINAPI custom_kcb(void *args, ULONG len)
{
    if (args && len == sizeof(DWORD)) kcb_called = *(DWORD *)args;
    return (NTSTATUS)0x12345678;
}

static DWORD WINAPI kcb_peb_thread(void *arg)
{
    (void)arg;
    pKiUserCallbackDispatcher fnKcb = (pKiUserCallbackDispatcher)(void *)GetProcAddress(nt, "KiUserCallbackDispatcher");
    pNtCallbackReturn fnRet = (pNtCallbackReturn)(void *)GetProcAddress(nt, "NtCallbackReturn");
    CHECK(fnKcb && fnRet, "KiUserCallbackDispatcher / NtCallbackReturn exports present");
    if (!fnKcb || !fnRet) return 0;

    CHECKX(fnRet(NULL, 0, 0), ST_NO_CALLBACK_ACTIVE, "NtCallbackReturn outside callback -> ST_NO_CALLBACK_ACTIVE");

    /* Read live TEB->ProcessEnvironmentBlock (offset 0x60 on x64, 0x30 on i386) */
    BYTE *teb = (BYTE *)NtCurrentTeb();
#ifdef _WIN64
    const size_t teb_peb_off = 0x60;
    const size_t peb_kcb_off = 0x58;
#else
    const size_t teb_peb_off = 0x30;
    const size_t peb_kcb_off = 0x2C;
#endif
    BYTE *orig_peb = *(BYTE **)(teb + teb_peb_off);
    BYTE *fake_peb = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(orig_peb && fake_peb, "alloc fake PEB");
    if (!orig_peb || !fake_peb) return 0;

    memcpy(fake_peb, orig_peb, 1024);
    void *custom_tbl[2] = { (void *)custom_kcb, NULL };
    *(void **)(fake_peb + peb_kcb_off) = (void *)custom_tbl;

    kcb_called = 0;
    DWORD payload = 0xBEEF1440u;
    *(BYTE **)(teb + teb_peb_off) = fake_peb;
    NTSTATUS st = fnKcb(0, &payload, sizeof(payload));
    *(BYTE **)(teb + teb_peb_off) = orig_peb;

    CHECKX(st, 0x12345678, "KiUserCallbackDispatcher used live TEB->PEB->KernelCallbackTable (H20-S1-21)");
    CHECKX(kcb_called, 0xBEEF1440u, "custom_kcb received payload");

    VirtualFree(fake_peb, 0, MEM_RELEASE);
    return 0;
}

static void test_kcb(void)
{
    HANDLE th = CreateThread(NULL, 0, kcb_peb_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread kcb_peb_thread");
    if (th) {
        CHECKX(WaitForSingleObject(th, 5000), WAIT_OBJECT_0, "kcb_peb_thread joined");
        CloseHandle(th);
    }
}

/* ---- H20-S1-02: Named pipe ConnectNamedPipe fast path (already connected) ---- */
static void test_pipe(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\h20_s1_core_p1_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW named pipe client");
    if (cli != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL cr = ConnectNamedPipe(srv, NULL);
        CHECK(!cr && GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe fast path ERROR_PIPE_CONNECTED");
        const char *msg = "H20_PIPE_OK";
        DWORD wn = 0, rn = 0;
        char rb[32] = {};
        CHECK(WriteFile(cli, msg, (DWORD)strlen(msg), &wn, NULL) && wn == (DWORD)strlen(msg), "pipe write");
        CHECK(ReadFile(srv, rb, sizeof(rb), &rn, NULL) && rn == wn && memcmp(rb, msg, rn) == 0, "pipe read");
        CloseHandle(cli);
        CHECK(DisconnectNamedPipe(srv), "DisconnectNamedPipe");
    }
    CloseHandle(srv);
}

/* ---- H20-S1-22: Fiber ConvertFiberToThread on CreateFiber stack ---- */
static void *g_main_fiber;
static volatile int g_fiber_converted;

static void WINAPI created_fiber_proc(void *param)
{
    (void)param;
    /* Convert this CreateFiber stack directly back to a thread and exit cleanly */
    BOOL ok = ConvertFiberToThread();
    CHECK(ok, "ConvertFiberToThread on CreateFiber stack");
    CHECK(!IsThreadAFiber(), "IsThreadAFiber == FALSE after ConvertFiberToThread");
    g_fiber_converted = 1;
    ExitThread(0);
}

static DWORD WINAPI fiber_worker(void *arg)
{
    (void)arg;
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber");
    if (!g_main_fiber) return 1;
    void *f2 = CreateFiber(0, created_fiber_proc, NULL);
    CHECK(f2 != NULL, "CreateFiber");
    if (!f2) { ConvertFiberToThread(); return 1; }
    SwitchToFiber(f2);
    return 0;
}

static void test_fiber(void)
{
    g_fiber_converted = 0;
    HANDLE th = CreateThread(NULL, 0, fiber_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread fiber_worker");
    if (th) {
        CHECKX(WaitForSingleObject(th, 5000), WAIT_OBJECT_0, "fiber_worker exited cleanly");
        CloseHandle(th);
    }
    CHECK(g_fiber_converted == 1, "created_fiber_proc converted and exited");
}

/* ---- H20-S1-23: WriteWatch partial release preserves low + high halves ---- */
static void test_writewatch(void)
{
    pNtFreeVirtualMemory fnFreeVm = (pNtFreeVirtualMemory)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 192 * 1024, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc MEM_WRITE_WATCH 192K");
    if (!base) return;

    /* Dirty page 0 (low third), page 16 (middle third), and page 32 (high third) */
    base[0] = 1;
    base[64 * 1024] = 2;
    base[128 * 1024] = 3;

    /* Partial release middle 64 KiB via NtFreeVirtualMemory if supported */
    if (fnFreeVm) {
        void *mid = base + 64 * 1024;
        SIZE_T msz = 64 * 1024;
        fnFreeVm(GetCurrentProcess(), &mid, &msz, MEM_RELEASE);
    }

    void *addrs[64];
    ULONG_PTR count = 64;
    DWORD gran = 0;
    UINT r1 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, 64 * 1024, addrs, &count, &gran);
    CHECK(r1 == 0 && count >= 1 && addrs[0] == base, "GetWriteWatch low third preserved");

    count = 64;
    UINT r2 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, base + 128 * 1024, 64 * 1024, addrs, &count, &gran);
    CHECK(r2 == 0 && count >= 1 && addrs[0] == base + 128 * 1024, "GetWriteWatch high third preserved");

    /* Re-dirty high third after reset and verify tracking still works */
    base[128 * 1024 + 4096] = 4;
    count = 64;
    UINT r3 = GetWriteWatch(0, base + 128 * 1024, 64 * 1024, addrs, &count, &gran);
    CHECK(r3 == 0 && count >= 1 && addrs[0] == base + 128 * 1024 + 4096, "GetWriteWatch high third tracks new writes");

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- H20-S1-01: Long debug string / log path safety ---- */
static void test_long_log(void)
{
    char big[2600];
    memset(big, 'L', sizeof(big) - 2);
    big[sizeof(big) - 2] = '\n';
    big[sizeof(big) - 1] = '\0';
    OutputDebugStringA(big);
    CHECK(1, "OutputDebugStringA 2600B survived");
}

int main(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (nt) {
        test_alpc();
        test_rtl_range();
        test_mailslot();
        test_nls();
        test_kcb();
        test_pipe();
        test_fiber();
        test_writewatch();
        test_long_log();
    }
    if (fails) {
        printf("TEST_H20_S1_CORE_P1_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H20_S1_CORE_P1_1440 OK\n");
    return 0;
}
