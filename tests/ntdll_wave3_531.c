/* Wave 3 ntdll syscalls (37 paired Nt/Zw syscalls + NtWorkerFactoryWorkerReady):
 *   1. WNF completion (7): NtCreateWnfStateName, NtDeleteWnfStateData, NtDeleteWnfStateName,
 *      NtGetCompleteWnfStateSubscription, NtSetWnfProcessNotificationEvent,
 *      NtSubscribeWnfStateChange, NtUnsubscribeWnfStateChange
 *   2. WorkerFactory (6 + WorkerReady): NtCreateWorkerFactory, NtQueryInformationWorkerFactory,
 *      NtReleaseWorkerFactoryWorker, NtSetInformationWorkerFactory, NtShutdownWorkerFactory,
 *      NtWaitForWorkViaWorkerFactory, NtWorkerFactoryWorkerReady
 *   3. VM / AWE / Partition / PSS (11): NtAllocateUserPhysicalPages, NtAllocateUserPhysicalPagesEx,
 *      NtFreeUserPhysicalPages, NtMapUserPhysicalPages, NtMapUserPhysicalPagesScatter (0x0003),
 *      NtCreatePartition, NtOpenPartition, NtManagePartition, NtReplacePartitionUnit,
 *      NtPssCaptureVaSpaceBulk, NtMapCMFModule
 *   4. Security / Token / Audit / Signing (13): NtAccessCheckByTypeResultList,
 *      NtAccessCheckByTypeResultListAndAuditAlarm, NtAccessCheckByTypeResultListAndAuditAlarmByHandle,
 *      NtAdjustTokenClaimsAndDeviceGroups, NtCreateTokenEx, NtFilterTokenEx, NtImpersonateThread,
 *      NtRevertContainerImpersonation, NtSetCachedSigningLevel2, NtDeleteObjectAuditAlarm,
 *      NtOpenObjectAuditAlarm, NtPrivilegeObjectAuditAlarm, NtPrivilegedServiceAuditAlarm
 *
 * Built for x64 and i386; tests Nt*, Zw*, raw syscalls, PAGE_GUARD preservation, bad pointers,
 * pseudo-handle mismatches, handle access checks, and ABI struct sizes. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_TIMEOUT                ((NTSTATUS)0x00000102)
#define ST_OBJECT_NAME_EXISTS     ((NTSTATUS)0x40000000)
#define ST_GUARD                  ((NTSTATUS)0x80000001)
#define ST_NO_MORE_ENTRIES        ((NTSTATUS)0x8000001A)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH   ((NTSTATUS)0xC0000004)
#define ST_AV                     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION  ((NTSTATUS)0xC0000035)
#define ST_NO_IMPERSONATION_TOK   ((NTSTATUS)0xC000005C)
#define ST_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061)
#define ST_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079)
#define ST_BAD_IMPERSONATION_LVL  ((NTSTATUS)0xC00000A5)
#define ST_NOT_SUPPORTED          ((NTSTATUS)0xC00000BB)
#define ST_INVALID_ADDRESS        ((NTSTATUS)0xC0000141)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { ULONG_PTR KeyContext; ULONG_PTR ApcContext; IOSB_ IoStatusBlock; } FIOCI_;
typedef struct { USHORT Version, Reserved; ULONG AttributeCount; void *pAttributeV1; } TSAI_;

typedef struct {
    ULONG64 SubscriptionId;
    ULONG64 StateName;
    ULONG ChangeStamp;
    ULONG StateDataSize;
    ULONG EventMask;
    BYTE TypeId[16];
    ULONG StateDataOffset;
} WNF_DELIV_;

typedef struct {
    LONGLONG Timeout;
    LONGLONG RetryTimeout;
    LONGLONG IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    LONGLONG InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    NTSTATUS LastThreadCreationStatus;
} WF_BASIC_;

typedef struct {
    ULONG Flags;
    ULONG NumaNode;
    ULONG Channel;
    ULONG NumberOfNumaNodes;
    SIZE_T ResidentAvailablePages;
    SIZE_T CommittedPages;
    SIZE_T CommitLimit;
    SIZE_T PeakCommitment;
    SIZE_T TotalNumberOfPages;
    SIZE_T AvailablePages;
    SIZE_T ZeroPages;
    SIZE_T FreePages;
    SIZE_T StandbyPages;
    SIZE_T StandbyPageCountByPriority[8];
    SIZE_T RepurposedPagesByPriority[8];
    SIZE_T MaximumCommitLimit;
    SIZE_T DonatedPagesToPartitions;
    ULONG PartitionId;
} PART_CFG_;

typedef struct {
    ULONG QueryFlags;
    ULONG NumberOfEntries;
    void *NextValidAddress;
} PSS_BULK_HDR_;

typedef struct {
    ULONG64 Type;
    union { ULONG64 ULong64; void *Pointer; SIZE_T Size; HANDLE Handle; ULONG ULong; };
} EXT_PARAM_;

typedef struct {
    ULONG Size;
    void *Claim;
} SE_CLAIM_INFO_;

typedef struct {
    ULONG Size;
    US_ CatalogDirectoryPath;
    SE_CLAIM_INFO_ OriginClaimInfo;
} SE_CACHE_INFO_;

#define INIT_US(us, s) do { (us).Buffer = (WCHAR *)(s); (us).Length = (USHORT)(wcslen(s) * 2); (us).MaximumLength = (us).Length + 2; } while (0)
#define INIT_OA(oa) do { memset(&(oa), 0, sizeof (oa)); (oa).Length = sizeof (oa); } while (0)

static const struct { const char *name; DWORD num; int nargs; } table[] = {
    /* WNF (7) */
    { "CreateWnfStateName", 0x00d4, 7 },
    { "DeleteWnfStateData", 0x00e0, 2 },
    { "DeleteWnfStateName", 0x00e1, 1 },
    { "GetCompleteWnfStateSubscription", 0x00fa, 6 },
    { "SetWnfProcessNotificationEvent", 0x01c5, 1 },
    { "SubscribeWnfStateChange", 0x01cd, 4 },
    { "UnsubscribeWnfStateChange", 0x01e0, 1 },
    /* WorkerFactory (6 + WorkerReady) */
    { "WorkerFactoryWorkerReady", 0x0001, 1 },
    { "CreateWorkerFactory", 0x00d5, 10 },
    { "QueryInformationWorkerFactory", 0x015b, 5 },
    { "ReleaseWorkerFactoryWorker", 0x017e, 1 },
    { "SetInformationWorkerFactory", 0x01b1, 4 },
    { "ShutdownWorkerFactory", 0x01c7, 2 },
    { "WaitForWorkViaWorkerFactory", 0x01e6, 5 },
    /* VM / AWE / Partition / PSS (11) */
    { "MapUserPhysicalPagesScatter", 0x0003, 3 },
    { "AllocateUserPhysicalPages", 0x0075, 3 },
    { "AllocateUserPhysicalPagesEx", 0x0076, 5 },
    { "FreeUserPhysicalPages", 0x00f6, 3 },
    { "MapUserPhysicalPages", 0x011d, 3 },
#ifdef _WIN64
    { "CreatePartition", 0x00bd, 5 },
#else
    { "CreatePartition", 0x00bd, 4 },   /* Windows 11 26100 x86: `ntdll.dll NtCreatePartition stub 16` (run29 p71_sweep447_pops_x86.tsv) */
#endif
    { "OpenPartition", 0x0131, 3 },
    { "ManagePartition", 0x011b, 5 },
    { "ReplacePartitionUnit", 0x0184, 3 },
    { "PssCaptureVaSpaceBulk", 0x0147, 5 },
    { "MapCMFModule", 0x011c, 6 },
    /* Security / Token / Audit / Signing (13) */
    { "AccessCheckByTypeResultList", 0x0064, 11 },
    { "AccessCheckByTypeResultListAndAuditAlarm", 0x0065, 16 },
    { "AccessCheckByTypeResultListAndAuditAlarmByHandle", 0x0066, 17 },
    { "AdjustTokenClaimsAndDeviceGroups", 0x006d, 16 },
    { "CreateTokenEx", 0x00ce, 17 },
    { "DeleteObjectAuditAlarm", 0x00dd, 3 },
    { "FilterTokenEx", 0x00ee, 14 },
    { "ImpersonateThread", 0x0106, 3 },
    { "OpenObjectAuditAlarm", 0x0130, 12 },
    { "PrivilegeObjectAuditAlarm", 0x0143, 6 },
    { "PrivilegedServiceAuditAlarm", 0x0144, 5 },
    { "RevertContainerImpersonation", 0x018b, 0 },
    { "SetCachedSigningLevel2", 0x0199, 6 },
};

static HMODULE nt;
static void *ntn(const char *name) { char b[96]; snprintf(b, sizeof b, "Nt%s", name); return (void *)GetProcAddress(nt, b); }
static void *zwn(const char *name) { char b[96]; snprintf(b, sizeof b, "Zw%s", name); return (void *)GetProcAddress(nt, b); }

static unsigned char *stub_mem, *guard_page;
static void arm_guard(void *p) { DWORD o; CHECK(VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &o)); }

static void *emit_raw(size_t slot, DWORD num, int nargs)
{
#ifdef _WIN64
    (void)nargs;
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &num, 4);
#else
    unsigned char b[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    memcpy(b + 1, &num, 4);
    USHORT pop = (USHORT)(4 * nargs);
    memcpy(b + 13, &pop, 2);
#endif
    memcpy(stub_mem + slot * 32, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), stub_mem + slot * 32, sizeof b);
    return stub_mem + slot * 32;
}

#ifndef _WIN64
static unsigned stdcall_popped(void *fn, unsigned nargs)
{
    unsigned left;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %2, %%ecx\n\t"
        "1: jecxz 2f\n\t"
        "pushl $0\n\t"
        "decl %%ecx\n\t"
        "jmp 1b\n\t"
        "2: call *%1\n\t"
        "movl %%esi, %%eax\n\t"
        "subl %%esp, %%eax\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(left) : "b"(fn), "D"(nargs) : "ecx", "edx", "esi", "memory", "cc");
    return nargs * 4 - left;
}
#endif

static void test_abi_and_table(void)
{
    CHECKX(sizeof(WNF_DELIV_), 48);
#ifdef _WIN64
    CHECKX(sizeof(WF_BASIC_), 120);
    CHECKX(sizeof(PART_CFG_), 240);
    CHECKX(sizeof(PSS_BULK_HDR_), 16);
    CHECKX(sizeof(SE_CACHE_INFO_), 40);
#else
    CHECKX(sizeof(WF_BASIC_), 96);
    CHECKX(sizeof(PART_CFG_), 128);
    CHECKX(sizeof(PSS_BULK_HDR_), 12);
    CHECKX(sizeof(SE_CACHE_INFO_), 20);
#endif

    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++) {
        unsigned char *pn = (unsigned char *)ntn(table[i].name);
        unsigned char *pz = (unsigned char *)zwn(table[i].name);
        if (!pn || !pz) {
            printf("FAIL: Nt/Zw%s missing (pn=%p pz=%p)\n", table[i].name, pn, pz);
            fails++;
            continue;
        }
#ifdef _WIN64
        static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 };
        DWORD n1 = 0, n2 = 0;
        CHECK(memcmp(pn, head, 4) == 0 && memcmp(pz, head, 4) == 0);
        memcpy(&n1, pn + 4, 4); memcpy(&n2, pz + 4, 4);
        if (n1 != table[i].num || n2 != table[i].num) {
            printf("FAIL: %s stub num %#lx/%#lx want %#lx\n", table[i].name, n1, n2, table[i].num);
            fails++;
        }
#else
        unsigned a = stdcall_popped(pn, (unsigned)table[i].nargs);
        unsigned b = stdcall_popped(pz, (unsigned)table[i].nargs);
        if (a != 4u * table[i].nargs || b != 4u * table[i].nargs) {
            printf("FAIL: %s pops %u/%u want %d\n", table[i].name, a, b, 4 * table[i].nargs);
            fails++;
        }
#endif
    }
}

/* ================================================================== 1. WNF */
static void test_wnf(void)
{
    typedef NTSTATUS (WINAPI *create_t)(ULONG64 *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef NTSTATUS (WINAPI *del_data_t)(const ULONG64 *, const void *);
    typedef NTSTATUS (WINAPI *del_name_t)(const ULONG64 *);
    typedef NTSTATUS (WINAPI *sub_t)(const ULONG64 *, ULONG, ULONG, ULONG64 *);
    typedef NTSTATUS (WINAPI *unsub_t)(const ULONG64 *);
    typedef NTSTATUS (WINAPI *getcomp_t)(const ULONG64 *, const ULONG64 *, ULONG, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *setev_t)(HANDLE);
    typedef NTSTATUS (WINAPI *upd_t)(const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *qry_t)(const ULONG64 *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS (WINAPI *qni_t)(const ULONG64 *, ULONG, const void *, void *, ULONG);

    create_t  f_create   = (create_t)ntn("CreateWnfStateName");
    create_t  z_create   = (create_t)zwn("CreateWnfStateName");
    create_t  r_create   = (create_t)emit_raw(0, 0x00d4, 7);
    del_data_t f_deldata = (del_data_t)ntn("DeleteWnfStateData");
    del_name_t f_delname = (del_name_t)ntn("DeleteWnfStateName");
    del_name_t r_delname = (del_name_t)emit_raw(1, 0x00e1, 1);
    sub_t     f_sub      = (sub_t)ntn("SubscribeWnfStateChange");
    unsub_t   f_unsub    = (unsub_t)ntn("UnsubscribeWnfStateChange");
    getcomp_t f_getcomp  = (getcomp_t)ntn("GetCompleteWnfStateSubscription");
    setev_t   f_setev    = (setev_t)ntn("SetWnfProcessNotificationEvent");
    setev_t   r_setev    = (setev_t)emit_raw(2, 0x01c5, 1);
    upd_t     f_upd      = (upd_t)ntn("UpdateWnfStateData");
    qry_t     f_qry      = (qry_t)ntn("QueryWnfStateData");
    qni_t     f_qni      = (qni_t)ntn("QueryWnfStateNameInformation");

    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE));

    /* Bad pointers & guard page */
    ULONG64 sname = 0;
    CHECKX(f_create(NULL, 3, 3, FALSE, NULL, 64, &sd), ST_AV);
    arm_guard(guard_page);
    CHECKX(f_create((ULONG64 *)guard_page, 3, 3, FALSE, NULL, 64, &sd), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(f_create(&sname, 3, 3, FALSE, NULL, 64, guard_page), ST_GUARD);
    CHECKX(f_create(&sname, 3, 3, FALSE, NULL, 64, NULL), ST_INVALID_PARAMETER);
    CHECKX(f_create(&sname, 0 /* WellKnown */, 3, FALSE, NULL, 64, &sd), ST_INVALID_PARAMETER);
    CHECKX(f_create(&sname, 3, 3, FALSE, NULL, 64, &sd), ST_INVALID_PARAMETER); /* Temp + Process rejected on Win11 */
    CHECKX(f_create(&sname, 3, 0, TRUE /* Temp+Persist */, NULL, 64, &sd), ST_INVALID_PARAMETER);
    CHECKX(f_create(&sname, 3, 0, FALSE, NULL, 8192, &sd), ST_INVALID_PARAMETER);

    /* Create temporary state name via Nt, Zw, and raw syscall */
    CHECKX(f_create(&sname, 3, 0, FALSE, NULL, 128, &sd), ST_SUCCESS);
    CHECK(sname != 0);
    ULONG exists = 0;
    CHECKX(f_qni(&sname, 0, NULL, &exists, sizeof exists), ST_SUCCESS);
    CHECKX(exists, 1);

    /* SetWnfProcessNotificationEvent: pseudo-handles, invalid, wrong type, access denied, valid */
    CHECKX(f_setev((HANDLE)(LONG_PTR)-1), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_setev((HANDLE)(LONG_PTR)-2), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_setev((HANDLE)(LONG_PTR)-5), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_setev((HANDLE)0x7FF0), ST_INVALID_HANDLE);
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    CHECKX(f_setev(mtx), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(mtx);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_ro, SYNCHRONIZE, FALSE, 0));
    CHECKX(f_setev(ev_ro), ST_ACCESS_DENIED);
    CloseHandle(ev_ro);
    CHECKX(r_setev(ev), ST_SUCCESS);

    /* Subscribe, update, verify event signaled and GetCompleteWnfStateSubscription delivers data */
    ULONG64 sub_id = 0;
    CHECKX(f_sub(&sname, 0, 1, &sub_id), ST_SUCCESS);
    CHECK(sub_id != 0);
    ULONG has_sub = 0;
    CHECKX(f_qni(&sname, 1, NULL, &has_sub, sizeof has_sub), ST_SUCCESS);
    CHECKX(has_sub, 1);

    const char payload[] = "Wave3WnfPayload";
    CHECKX(f_upd(&sname, payload, (ULONG)sizeof payload, NULL, NULL, 0, 0), ST_SUCCESS);
    CHECKX(WaitForSingleObject(ev, 0), WAIT_OBJECT_0);

    ULONG stamp = 0, qsz = 64;
    char qbuf[64] = {};
    CHECKX(f_qry(&sname, NULL, NULL, &stamp, qbuf, &qsz), ST_SUCCESS);
    CHECK(stamp >= 1);
    CHECKX(qsz, sizeof payload);
    CHECK(memcmp(qbuf, payload, sizeof payload) == 0);

    BYTE deliv_buf[128] = {};
    CHECKX(f_getcomp(NULL, NULL, 0, 0, deliv_buf, 16), ST_BUFFER_TOO_SMALL);
    arm_guard(guard_page);
    CHECKX(f_getcomp(NULL, NULL, 0, 0, guard_page, 128), ST_GUARD);
    CHECKX(f_getcomp(NULL, NULL, 0, 0, deliv_buf, sizeof deliv_buf), ST_SUCCESS);
    WNF_DELIV_ *dd = (WNF_DELIV_ *)deliv_buf;
    CHECKX(dd->SubscriptionId, sub_id);
    CHECKX(dd->StateName, sname);
    CHECKX(dd->StateDataSize, sizeof payload);
    CHECKX(dd->StateDataOffset, sizeof(WNF_DELIV_));
    CHECK(memcmp(deliv_buf + dd->StateDataOffset, payload, sizeof payload) == 0);
    CHECKX(f_getcomp(NULL, NULL, 0, 0, deliv_buf, sizeof deliv_buf), ST_NO_MORE_ENTRIES);

    /* DeleteWnfStateData also notifies subscribers and signals the notification event */
    ResetEvent(ev);
    CHECKX(f_deldata(&sname, NULL), ST_SUCCESS);
    CHECKX(WaitForSingleObject(ev, 0), WAIT_OBJECT_0);
    CHECKX(f_getcomp(NULL, NULL, 0, 0, deliv_buf, sizeof deliv_buf), ST_SUCCESS);
    CHECKX(((WNF_DELIV_ *)deliv_buf)->StateDataSize, 0);
    CHECKX(f_getcomp(NULL, NULL, 0, 0, deliv_buf, sizeof deliv_buf), ST_NO_MORE_ENTRIES);

    /* Unsubscribe, DeleteWnfStateData, DeleteWnfStateName */
    CHECKX(f_unsub(&sname), ST_SUCCESS);
    CHECKX(f_unsub(&sname), ST_OBJECT_NAME_NOT_FOUND);
    arm_guard(guard_page);
    CHECKX(f_unsub((const ULONG64 *)guard_page), ST_GUARD);

    CHECKX(f_deldata(&sname, NULL), ST_SUCCESS);
    qsz = sizeof qbuf;
    CHECKX(f_qry(&sname, NULL, NULL, &stamp, qbuf, &qsz), ST_SUCCESS);
    CHECKX(qsz, 0);
    ULONG64 fg_state = 0x0D83063EA3BC7875ULL;
    CHECKX(f_deldata(&fg_state, NULL), ST_ACCESS_DENIED);
    CHECKX(f_delname(&fg_state), ST_ACCESS_DENIED);

    CHECKX(r_delname(&sname), ST_SUCCESS);
    CHECKX(f_delname(&sname), ST_OBJECT_NAME_NOT_FOUND);
    exists = 99;
    CHECKX(f_qni(&sname, 0, NULL, &exists, sizeof exists), ST_SUCCESS);
    CHECKX(exists, 0);

    /* Create & delete via Zw / raw */
    ULONG64 s2 = 0, s3 = 0;
    CHECKX(z_create(&s2, 2, 3, FALSE, NULL, 64, &sd), ST_SUCCESS);
    CHECKX(r_create(&s3, 3, 0, FALSE, NULL, 64, &sd), ST_SUCCESS);
    CHECK(s2 != s3);
    CHECKX(f_delname(&s2), ST_SUCCESS);
    CHECKX(f_delname(&s3), ST_SUCCESS);
    CloseHandle(ev);
}

struct wf_wait_ctx {
    HANDLE wf;
    NTSTATUS (WINAPI *wait_fn)(HANDLE, void *, ULONG, ULONG *, void *);
    HANDLE started;
    NTSTATUS st;
    ULONG got;
};
static DWORD WINAPI wf_wait_thread(void *arg)
{
    struct wf_wait_ctx *c = (struct wf_wait_ctx *)arg;
    FIOCI_ pk[2];
    memset(pk, 0, sizeof pk);
    c->got = 99;
    SetEvent(c->started);
    c->st = c->wait_fn(c->wf, pk, 2, &c->got, NULL);
    return 0;
}

/* ================================================================== 2. WorkerFactory */
static void test_workerfactory(void)
{
    typedef NTSTATUS (WINAPI *cwf_t)(HANDLE *, ACCESS_MASK, const void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
    typedef NTSTATUS (WINAPI *qwf_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *swf_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *rwf_t)(HANDLE);
    typedef NTSTATUS (WINAPI *shwf_t)(HANDLE, LONG *);
    typedef NTSTATUS (WINAPI *wwf_t)(HANDLE, void *, ULONG, ULONG *, void *);

    cwf_t  f_create  = (cwf_t)ntn("CreateWorkerFactory");
    cwf_t  r_create  = (cwf_t)emit_raw(3, 0x00d5, 10);
    qwf_t  f_query   = (qwf_t)ntn("QueryInformationWorkerFactory");
    qwf_t  r_query   = (qwf_t)emit_raw(4, 0x015b, 5);
    swf_t  f_set     = (swf_t)ntn("SetInformationWorkerFactory");
    rwf_t  f_release = (rwf_t)ntn("ReleaseWorkerFactoryWorker");
    rwf_t  f_ready   = (rwf_t)ntn("WorkerFactoryWorkerReady");
    shwf_t f_shut    = (shwf_t)ntn("ShutdownWorkerFactory");
    wwf_t  f_wait    = (wwf_t)ntn("WaitForWorkViaWorkerFactory");
    wwf_t  r_wait    = (wwf_t)emit_raw(5, 0x01e6, 5);

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wf = NULL;

    /* Bad pointers, guard page, handle mismatches, process access checks */
    CHECKX(f_create(NULL, 0xF003F, NULL, iocp, GetCurrentProcess(), (void *)0x1000, NULL, 4, 0, 0), ST_AV);
    arm_guard(guard_page);
    CHECKX(f_create((HANDLE *)guard_page, 0xF003F, NULL, iocp, GetCurrentProcess(), (void *)0x1000, NULL, 4, 0, 0), ST_GUARD);
    CHECKX(f_create(&wf, 0xF003F, NULL, (HANDLE)(LONG_PTR)-1, GetCurrentProcess(), (void *)0x1000, NULL, 4, 0, 0), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_create(&wf, 0xF003F, NULL, ev, GetCurrentProcess(), (void *)0x1000, NULL, 4, 0, 0), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_create(&wf, 0xF003F, NULL, (HANDLE)0x7FF0, GetCurrentProcess(), (void *)0x1000, NULL, 4, 0, 0), ST_INVALID_HANDLE);
    CHECKX(f_create(&wf, 0xF003F, NULL, iocp, (HANDLE)(LONG_PTR)-2, (void *)0x1000, NULL, 4, 0, 0), ST_OBJECT_TYPE_MISMATCH);
    HANDLE proc_ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(proc_ro != NULL);
    CHECKX(f_create(&wf, 0xF003F, NULL, iocp, proc_ro, (void *)0x1000, NULL, 4, 0, 0), ST_ACCESS_DENIED);
    CloseHandle(proc_ro);

    /* Create real worker factory via raw syscall */
    CHECKX(r_create(&wf, 0xF003F, NULL, iocp, GetCurrentProcess(), (void *)(uintptr_t)0x12345600,
                    (void *)(uintptr_t)0xCAFE0000, 8, 65536, 4096), ST_SUCCESS);
    CHECK(wf != NULL);

    /* Query BasicInformation via raw syscall */
    WF_BASIC_ bi;
    memset(&bi, 0, sizeof bi);
    ULONG rlen = 0;
    CHECKX(r_query(wf, 7, &bi, sizeof bi, &rlen), ST_SUCCESS);
    CHECKX(rlen, sizeof bi);
    CHECKX((uintptr_t)bi.StartRoutine, 0x12345600);
    CHECKX((uintptr_t)bi.StartParameter, 0xCAFE0000);
    CHECKX(bi.ThreadMaximum, 8);
    CHECKX(bi.StackReserve, 65536);
    CHECKX(bi.StackCommit, 4096);
    CHECKX((DWORD)(uintptr_t)bi.ProcessId, GetCurrentProcessId());
    CHECKX(bi.Paused, FALSE);
    CHECKX(bi.Shutdown, FALSE);

    CHECKX(f_query(wf, 7, &bi, 8, &rlen), ST_INFO_LENGTH_MISMATCH);
    CHECKX(f_query(wf, 99, &bi, sizeof bi, &rlen), ST_INVALID_INFO_CLASS);
    CHECKX(f_query((HANDLE)(LONG_PTR)-1, 7, &bi, sizeof bi, &rlen), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_query(wf, 7, guard_page, sizeof bi, &rlen), ST_GUARD);

    /* SetInformation: Timeout (-10000 = 1ms), ThreadMinimum, Paused */
    LONGLONG to = -10000;
    ULONG tmin = 2, paused = 1;
    CHECKX(f_set(wf, 0 /* Timeout */, &to, sizeof to), ST_SUCCESS);
    CHECKX(f_set(wf, 4 /* ThreadMinimum */, &tmin, sizeof tmin), ST_SUCCESS);
    CHECKX(f_set(wf, 6 /* Paused */, &paused, sizeof paused), ST_SUCCESS);
    CHECKX(f_set(wf, 7 /* BasicInfo read-only */, &bi, sizeof bi), ST_INVALID_INFO_CLASS);
    CHECKX(f_query(wf, 7, &bi, sizeof bi, NULL), ST_SUCCESS);
    CHECKX(bi.ThreadMinimum, 2);
    CHECKX(bi.Paused, TRUE);
    CHECK(bi.Timeout == -10000);

    /* ReleaseWorker & WorkerReady */
    CHECKX(f_release(wf), ST_SUCCESS);
    CHECKX(f_ready(wf), ST_SUCCESS);
    CHECKX(f_query(wf, 7, &bi, sizeof bi, NULL), ST_SUCCESS);
    CHECKX(bi.ReleaseCount, 1);
    CHECKX(bi.TotalWorkerCount, 1);

    /* WaitForWorkViaWorkerFactory: real packet delivery + timeout */
    CHECK(PostQueuedCompletionStatus(iocp, 0x42, (ULONG_PTR)0xBEEF, (LPOVERLAPPED)(uintptr_t)0x1122));
    FIOCI_ pkt[2];
    memset(pkt, 0, sizeof pkt);
    ULONG got = 0;
    CHECKX(r_wait(wf, pkt, 2, &got, NULL), ST_SUCCESS);
    CHECKX(got, 1);
    CHECKX(pkt[0].KeyContext, 0xBEEF);
    CHECKX(pkt[0].ApcContext, 0x1122);
    CHECKX(pkt[0].IoStatusBlock.Information, 0x42);

    /* Empty queue with 1ms timeout -> ST_TIMEOUT */
    got = 99;
    CHECKX(f_wait(wf, pkt, 2, &got, NULL), ST_TIMEOUT);
    CHECKX(got, 0);
    CHECKX(f_wait(wf, pkt, 0, &got, NULL), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(f_wait(wf, guard_page, 1, &got, NULL), ST_GUARD);

    /* Restricted handle (query-only) enforces access rights */
    HANDLE wf_q = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), wf, GetCurrentProcess(), &wf_q, 0x0008 /* QUERY */, FALSE, 0));
    CHECKX(f_query(wf_q, 7, &bi, sizeof bi, NULL), ST_SUCCESS);
    CHECKX(f_set(wf_q, 4, &tmin, sizeof tmin), ST_ACCESS_DENIED);
    CHECKX(f_release(wf_q), ST_ACCESS_DENIED);
    CHECKX(f_ready(wf_q), ST_ACCESS_DENIED);
    CHECKX(f_wait(wf_q, pkt, 1, &got, NULL), ST_ACCESS_DENIED);
    LONG pend = -1;
    CHECKX(f_shut(wf_q, &pend), ST_ACCESS_DENIED);
    CloseHandle(wf_q);

    /* Shutdown */
    arm_guard(guard_page);
    CHECKX(f_shut(wf, (LONG *)guard_page), ST_GUARD);
    CHECKX(f_shut(wf, &pend), ST_SUCCESS);
    CHECKX(pend, 0);
    CHECKX(f_query(wf, 7, &bi, sizeof bi, NULL), ST_SUCCESS);
    CHECKX(bi.Shutdown, TRUE);
    CHECKX(f_wait(wf, pkt, 1, &got, NULL), ST_TIMEOUT);

    /* Concurrent shutdown wakes a thread already blocked in NtWaitForWorkViaWorkerFactory (infinite timeout)
     * without closing/breaking the shared IOCP. */
    HANDLE wf_inf = NULL;
    CHECKX(f_create(&wf_inf, 0xF003F, NULL, iocp, GetCurrentProcess(), (void *)0x1000, NULL, 2, 0, 0), ST_SUCCESS);
    struct wf_wait_ctx wctx = { wf_inf, f_wait, CreateEventW(NULL, TRUE, FALSE, NULL), -1, 99 };
    HANDLE wt = CreateThread(NULL, 0, wf_wait_thread, &wctx, 0, NULL);
    CHECK(wt != NULL);
    CHECKX(WaitForSingleObject(wctx.started, 2000), WAIT_OBJECT_0);
    Sleep(30);
    LONG pend2 = -1;
    CHECKX(f_shut(wf_inf, &pend2), ST_SUCCESS);
    CHECKX(WaitForSingleObject(wt, 3000), WAIT_OBJECT_0);
    CHECKX(wctx.st, ST_TIMEOUT);
    CHECKX(wctx.got, 0);
    CloseHandle(wt);
    CloseHandle(wctx.started);
    CloseHandle(wf_inf);
    /* Shared IOCP is still open and delivers packets normally */
    CHECK(PostQueuedCompletionStatus(iocp, 0x77, 0x3333, (LPOVERLAPPED)(uintptr_t)0x4444));
    DWORD cb = 0; ULONG_PTR ck = 0; LPOVERLAPPED cov = NULL;
    CHECK(GetQueuedCompletionStatus(iocp, &cb, &ck, &cov, 500));
    CHECKX(cb, 0x77); CHECKX(ck, 0x3333);

    CloseHandle(wf);
    CloseHandle(iocp);
    CloseHandle(ev);
}

/* ================================================================== 3. VM / AWE / Partition / PSS */
static void test_vm_awe_partition_pss(void)
{
    typedef NTSTATUS (WINAPI *alloc_awe_t)(HANDLE, ULONG_PTR *, ULONG_PTR *);
    typedef NTSTATUS (WINAPI *alloc_awe_ex_t)(HANDLE, ULONG_PTR *, ULONG_PTR *, const EXT_PARAM_ *, ULONG);
    typedef NTSTATUS (WINAPI *free_awe_t)(HANDLE, ULONG_PTR *, const ULONG_PTR *);
    typedef NTSTATUS (WINAPI *map_awe_t)(void *, ULONG_PTR, const ULONG_PTR *);
    typedef NTSTATUS (WINAPI *map_scat_t)(void *const *, ULONG_PTR, const ULONG_PTR *);
#ifdef _WIN64
    typedef NTSTATUS (WINAPI *cpart_t)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
#define CPART_NODE , 0
#else
    typedef NTSTATUS (WINAPI *cpart_t)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *);   /* (16 bytes, as in the table) */
#define CPART_NODE
#endif
    typedef NTSTATUS (WINAPI *opart_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *mpart_t)(HANDLE, HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *rpart_t)(const US_ *, const US_ *, ULONG);
    typedef NTSTATUS (WINAPI *pss_bulk_t)(HANDLE, void *, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *cmf_t)(ULONG, ULONG, ULONG *, ULONG *, ULONG *, void **);

    alloc_awe_t    f_aalloc = (alloc_awe_t)ntn("AllocateUserPhysicalPages");
    alloc_awe_ex_t f_aex    = (alloc_awe_ex_t)ntn("AllocateUserPhysicalPagesEx");
    free_awe_t     f_afree  = (free_awe_t)ntn("FreeUserPhysicalPages");
    map_awe_t      f_amap   = (map_awe_t)ntn("MapUserPhysicalPages");
    map_scat_t     f_ascat  = (map_scat_t)ntn("MapUserPhysicalPagesScatter");
    map_scat_t     r_ascat  = (map_scat_t)emit_raw(6, 0x0003, 3);
    cpart_t        f_cpart  = (cpart_t)ntn("CreatePartition");
    opart_t        f_opart  = (opart_t)ntn("OpenPartition");
    mpart_t        f_mpart  = (mpart_t)ntn("ManagePartition");
    mpart_t        r_mpart  = (mpart_t)emit_raw(7, 0x011b, 5);
    rpart_t        f_rpart  = (rpart_t)ntn("ReplacePartitionUnit");
    pss_bulk_t     f_pss    = (pss_bulk_t)ntn("PssCaptureVaSpaceBulk");
    pss_bulk_t     r_pss    = (pss_bulk_t)emit_raw(8, 0x0147, 5);
    cmf_t          f_cmf    = (cmf_t)ntn("MapCMFModule");

    /* AWE round-trip: allocate 2 + 1 pages, map, write, scatter-remap reversed, verify, free */
    BYTE *awe_win = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(awe_win != NULL);
    ULONG_PTR np = 2, pfns[3] = {};
    CHECKX(f_aalloc(GetCurrentProcess(), &np, pfns), ST_SUCCESS);
    CHECKX(np, 2);
    EXT_PARAM_ ep = {};
    ep.Type = 2 /* MemExtendedParameterNumaNode */;
    ep.ULong = 0;
    ULONG_PTR np1 = 1;
    CHECKX(f_aex(GetCurrentProcess(), &np1, &pfns[2], &ep, 1), ST_SUCCESS);
    CHECKX(np1, 1);

    CHECKX(f_amap(awe_win, 3, pfns), ST_SUCCESS);
    awe_win[0] = 0xA1;
    awe_win[4096] = 0xB2;
    awe_win[8192] = 0xC3;

    /* Scatter remap via raw syscall 0x0003 in reversed order */
    void *vas[3] = { awe_win + 8192, awe_win + 4096, awe_win };
    CHECKX(r_ascat(vas, 3, pfns), ST_SUCCESS);
    CHECKX(awe_win[8192], 0xA1);
    CHECKX(awe_win[4096], 0xB2);
    CHECKX(awe_win[0], 0xC3);

    /* Unmap via scatter NULL PFN array and free */
    CHECKX(f_ascat(vas, 3, NULL), ST_SUCCESS);
    ULONG_PTR nf = 3;
    CHECKX(f_afree(GetCurrentProcess(), &nf, pfns), ST_SUCCESS);
    CHECKX(nf, 3);
    VirtualFree(awe_win, 0, MEM_RELEASE);

    /* AWE error cases: guard page, bad pointer, pseudo-handle, restricted process */
    arm_guard(guard_page);
    CHECKX(f_aalloc(GetCurrentProcess(), (ULONG_PTR *)guard_page, pfns), ST_GUARD);
    np = 1;
    CHECKX(f_aalloc((HANDLE)(LONG_PTR)-2, &np, pfns), ST_OBJECT_TYPE_MISMATCH);
    HANDLE proc_ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECKX(f_aalloc(proc_ro, &np, pfns), ST_ACCESS_DENIED);
    CloseHandle(proc_ro);

    /* Memory Partitions */
    HANDLE hp1 = NULL, hp2 = NULL, hp_sys = NULL;
    US_ pname;
    INIT_US(pname, L"\\BaseNamedObjects\\Wave3TestPart");
    OA_ poa;
    INIT_OA(poa);
    poa.ObjectName = &pname;
    poa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
    CHECKX(f_cpart(NULL, &hp1, 0xF0003, &poa CPART_NODE), ST_SUCCESS);
    CHECK(hp1 != NULL);
    CHECKX(f_cpart(NULL, &hp2, 0xF0003, &poa CPART_NODE), ST_OBJECT_NAME_COLLISION);
    poa.Attributes |= 0x80 /* OBJ_OPENIF */;
    CHECKX(f_cpart(NULL, &hp2, 0xF0003, &poa CPART_NODE), ST_OBJECT_NAME_EXISTS);
    CloseHandle(hp2);

    OA_ open_oa;
    INIT_OA(open_oa);
    open_oa.ObjectName = &pname;
    open_oa.Attributes = 0x40;
    CHECKX(f_opart(&hp2, 0x0001 /* QUERY */, &open_oa), ST_SUCCESS);
    CHECK(hp2 != NULL);

    PART_CFG_ cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.NumaNode = 0xFFFFFFFFu;
    CHECKX(r_mpart(hp2, NULL, 0, &cfg, sizeof cfg), ST_SUCCESS);
    CHECK(cfg.TotalNumberOfPages > 0);
    CHECKX(cfg.NumberOfNumaNodes, 1);

    /* Query-only handle denied for SetAttributes (class 6) */
    ULONG attr = 1;
    CHECKX(f_mpart(hp2, NULL, 6, &attr, sizeof attr), ST_ACCESS_DENIED);
    CHECKX(f_mpart(hp1, NULL, 6, &attr, sizeof attr), ST_SUCCESS);
    CHECKX(f_mpart(hp1, NULL, 12, &attr, sizeof attr), ST_SUCCESS);
    CHECKX(f_mpart(hp1, NULL, 99, &attr, sizeof attr), ST_INVALID_INFO_CLASS);
    CHECKX(f_mpart((HANDLE)(LONG_PTR)-1, NULL, 0, &cfg, sizeof cfg), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_mpart(hp1, NULL, 0, guard_page, sizeof cfg), ST_GUARD);

    US_ sys_pname;
    INIT_US(sys_pname, L"\\KernelObjects\\MemoryPartition0");
    open_oa.ObjectName = &sys_pname;
    CHECKX(f_opart(&hp_sys, 0x0001, &open_oa), ST_SUCCESS);
    memset(&cfg, 0, sizeof cfg);
    cfg.NumaNode = 0xFFFFFFFFu;
    CHECKX(f_mpart(hp_sys, NULL, 0, &cfg, sizeof cfg), ST_SUCCESS);
    CHECKX(cfg.PartitionId, 0);
    CloseHandle(hp_sys);
    CloseHandle(hp2);
    CloseHandle(hp1);

    /* ReplacePartitionUnit */
    US_ u1, u2;
    INIT_US(u1, L"STORAGE\\Volume\\0");
    INIT_US(u2, L"STORAGE\\Volume\\1");
    CHECKX(f_rpart(&u1, &u2, 0), ST_NOT_SUPPORTED);
    CHECKX(f_rpart(&u1, &u2, 1), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(f_rpart((const US_ *)guard_page, &u2, 0), ST_GUARD);

    /* NtPssCaptureVaSpaceBulk */
    void *probe_va = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(probe_va != NULL);
    BYTE bulk_buf[sizeof(PSS_BULK_HDR_) + 4 * sizeof(MEMORY_BASIC_INFORMATION)];
    memset(bulk_buf, 0, sizeof bulk_buf);
    ((PSS_BULK_HDR_ *)bulk_buf)->QueryFlags = 1;
    SIZE_T bret = 0;
    CHECKX(r_pss(GetCurrentProcess(), probe_va, bulk_buf, sizeof bulk_buf, &bret), ST_SUCCESS);
    PSS_BULK_HDR_ *bh = (PSS_BULK_HDR_ *)bulk_buf;
    CHECK(bh->NumberOfEntries >= 1);
    CHECK(bret == sizeof(PSS_BULK_HDR_) + bh->NumberOfEntries * sizeof(MEMORY_BASIC_INFORMATION));
    MEMORY_BASIC_INFORMATION *mbi0 = (MEMORY_BASIC_INFORMATION *)(bulk_buf + sizeof(PSS_BULK_HDR_));
    CHECKX((uintptr_t)mbi0->BaseAddress, (uintptr_t)probe_va);
    CHECKX(mbi0->State, MEM_COMMIT);
    CHECKX(f_pss(GetCurrentProcess(), probe_va, bulk_buf, 4, &bret), ST_INFO_LENGTH_MISMATCH);
    CHECKX(f_pss(GetCurrentProcess(), probe_va, bulk_buf, sizeof(PSS_BULK_HDR_), &bret), ST_BUFFER_TOO_SMALL);
    CHECKX(f_pss((HANDLE)(LONG_PTR)-2, probe_va, bulk_buf, sizeof bulk_buf, &bret), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_pss(GetCurrentProcess(), probe_va, guard_page, sizeof bulk_buf, &bret), ST_GUARD);
    VirtualFree(probe_va, 0, MEM_RELEASE);

    /* NtMapCMFModule */
    ULONG ci = 0, cf = 0, vsz = 0;
    void *cbase = NULL;
    CHECKX(f_cmf(0, 0, &ci, &cf, &vsz, &cbase), ST_OBJECT_NAME_NOT_FOUND);
    CHECKX(f_cmf(9, 0, &ci, &cf, &vsz, &cbase), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(f_cmf(0, 0, (ULONG *)guard_page, &cf, &vsz, &cbase), ST_GUARD);
}

/* ================================================================== 4. Security / Token / Audit / Signing */
static void test_security(void)
{
    typedef NTSTATUS (WINAPI *acrl_t)(void *, void *, HANDLE, ACCESS_MASK, OBJECT_TYPE_LIST *, ULONG, const GENERIC_MAPPING *, void *, ULONG *, ACCESS_MASK *, NTSTATUS *);
    typedef NTSTATUS (WINAPI *acrla_t)(const US_ *, HANDLE, const US_ *, const US_ *, void *, void *, ACCESS_MASK, ULONG, ULONG, OBJECT_TYPE_LIST *, ULONG, const GENERIC_MAPPING *, BOOLEAN, ACCESS_MASK *, NTSTATUS *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *acrlah_t)(const US_ *, HANDLE, HANDLE, const US_ *, const US_ *, void *, void *, ACCESS_MASK, ULONG, ULONG, OBJECT_TYPE_LIST *, ULONG, const GENERIC_MAPPING *, BOOLEAN, ACCESS_MASK *, NTSTATUS *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *adjc_t)(HANDLE, BOOLEAN, BOOLEAN, BOOLEAN, const void *, const void *, const void *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *ctex_t)(HANDLE *, ACCESS_MASK, const void *, int, const LUID *, const LONGLONG *, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    typedef NTSTATUS (WINAPI *ftex_t)(HANDLE, ULONG, const void *, const void *, const void *, ULONG, const US_ *, ULONG, const US_ *, const void *, const void *, const void *, const void *, HANDLE *);
    typedef NTSTATUS (WINAPI *impt_t)(HANDLE, HANDLE, const void *);
    typedef NTSTATUS (WINAPI *revc_t)(void);
    typedef NTSTATUS (WINAPI *scsl2_t)(ULONG, BYTE, const HANDLE *, ULONG, HANDLE, const void *);
    typedef NTSTATUS (WINAPI *delaud_t)(const US_ *, HANDLE, BOOLEAN);
    typedef NTSTATUS (WINAPI *opnaud_t)(const US_ *, void *, const US_ *, const US_ *, void *, HANDLE, ACCESS_MASK, ACCESS_MASK, const void *, BOOLEAN, BOOLEAN, BOOLEAN *);
    typedef NTSTATUS (WINAPI *pobj_t)(const US_ *, HANDLE, HANDLE, ACCESS_MASK, const void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *psvc_t)(const US_ *, const US_ *, HANDLE, const void *, BOOLEAN);

    acrl_t   f_acrl   = (acrl_t)ntn("AccessCheckByTypeResultList");
    acrl_t   r_acrl   = (acrl_t)emit_raw(9, 0x0064, 11);
    acrla_t  f_acrla  = (acrla_t)ntn("AccessCheckByTypeResultListAndAuditAlarm");
    acrlah_t f_acrlah = (acrlah_t)ntn("AccessCheckByTypeResultListAndAuditAlarmByHandle");
    adjc_t   f_adjc   = (adjc_t)ntn("AdjustTokenClaimsAndDeviceGroups");
    ctex_t   f_ctex   = (ctex_t)ntn("CreateTokenEx");
    ftex_t   f_ftex   = (ftex_t)ntn("FilterTokenEx");
    impt_t   f_impt   = (impt_t)ntn("ImpersonateThread");
    revc_t   f_revc   = (revc_t)ntn("RevertContainerImpersonation");
    revc_t   r_revc   = (revc_t)emit_raw(10, 0x018b, 0);
    scsl2_t  f_scsl2  = (scsl2_t)ntn("SetCachedSigningLevel2");
    delaud_t f_delaud = (delaud_t)ntn("DeleteObjectAuditAlarm");
    opnaud_t f_opnaud = (opnaud_t)ntn("OpenObjectAuditAlarm");
    pobj_t   f_pobj   = (pobj_t)ntn("PrivilegeObjectAuditAlarm");
    psvc_t   f_psvc   = (psvc_t)ntn("PrivilegedServiceAuditAlarm");

    /* Build a valid absolute SD with Owner, Group, and DACL granting 0x3 to Everyone */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid));
    BYTE acl_buf[128] = {};
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof acl_buf, ACL_REVISION));
    CHECK(AddAccessAllowedAce(dacl, ACL_REVISION, 0x3, world_sid));
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorOwner(&sd, world_sid, FALSE));
    CHECK(SetSecurityDescriptorGroup(&sd, world_sid, FALSE));
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE));

    HANDLE ptok = NULL, itok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok));
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &itok));

    GUID g0 = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
    GUID g1 = { 0x44444444, 0x5555, 0x6666, { 8,7,6,5,4,3,2,1 } };
    OBJECT_TYPE_LIST otl[2] = { { 0, 0, &g0 }, { 1, 0, &g1 } };
    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0x7 };
    BYTE pbuf[64] = {};
    ULONG plen = sizeof pbuf;
    ACCESS_MASK granted[2] = {};
    NTSTATUS ast[2] = { -1, -1 };

    /* 1. NtAccessCheckByTypeResultList (raw syscall + errors) */
    CHECKX(r_acrl(&sd, NULL, itok, 0x1, otl, 2, &gm, pbuf, &plen, granted, ast), ST_SUCCESS);
    CHECKX(ast[0], ST_SUCCESS); CHECKX(granted[0], 0x1);
    CHECKX(ast[1], ST_SUCCESS); CHECKX(granted[1], 0x1);
    CHECKX(f_acrl(&sd, NULL, itok, 0x1, otl, 0, &gm, pbuf, &plen, granted, ast), ST_INVALID_PARAMETER);
    CHECKX(f_acrl(&sd, NULL, (HANDLE)(LONG_PTR)-1, 0x1, otl, 2, &gm, pbuf, &plen, granted, ast), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_acrl(&sd, NULL, itok, 0x1, otl, 2, &gm, pbuf, &plen, (ACCESS_MASK *)guard_page, ast), ST_GUARD);

    /* 2 & 3. ResultListAndAuditAlarm (+ ByHandle) & NtImpersonateThread */
    US_ subsys, tname, oname;
    INIT_US(subsys, L"Wave3Sub");
    INIT_US(tname, L"Wave3Type");
    INIT_US(oname, L"Wave3Obj");
    BOOLEAN on_close = TRUE;

    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_NO_IMPERSONATION_TOK);
    /* Probe-before-impersonation check: bad ptr / PAGE_GUARD must beat ST_NO_IMPERSONATION_TOK */
    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, NULL, ast, &on_close), ST_AV);
    arm_guard(guard_page);
    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, (ACCESS_MASK *)guard_page, ast, &on_close), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, guard_page, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_GUARD);
    CHECKX(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_PRIVILEGE_NOT_HELD);
    CHECKX(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 1 /* AUDIT_ALLOW_NO_PRIVILEGE */, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_SUCCESS);
    CHECKX(on_close, FALSE);
    CHECKX(ast[0], ST_SUCCESS);
    arm_guard(guard_page);
    CHECKX(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 1, otl, 2, &gm, FALSE, granted, ast, (BOOLEAN *)guard_page), ST_GUARD);

    /* NtImpersonateThread */
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof sqos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    CHECKX(f_impt((HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, &sqos), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, NULL), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, guard_page), ST_GUARD);
    SECURITY_QUALITY_OF_SERVICE bad_sqos = { sizeof bad_sqos, (SECURITY_IMPERSONATION_LEVEL)9, 0, FALSE };
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &bad_sqos), ST_BAD_IMPERSONATION_LVL);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos), ST_SUCCESS);

    /* Now thread is impersonating: flags=0 requires SeAuditPrivilege, flags=AUDIT_ALLOW_NO_PRIVILEGE succeeds */
    on_close = TRUE;
    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_PRIVILEGE_NOT_HELD);
    CHECKX(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 1 /* AUDIT_ALLOW_NO_PRIVILEGE */, otl, 2, &gm, FALSE, granted, ast, &on_close), ST_SUCCESS);
    CHECKX(on_close, FALSE);
    CHECK(RevertToSelf());

    /* NtImpersonateThread: reject elevation from Identification -> Impersonation, and preserve SecurityAnonymous */
    SECURITY_QUALITY_OF_SERVICE sqos_id = { sizeof sqos_id, SecurityIdentification, SECURITY_DYNAMIC_TRACKING, FALSE };
    SECURITY_QUALITY_OF_SERVICE sqos_anon = { sizeof sqos_anon, SecurityAnonymous, SECURITY_DYNAMIC_TRACKING, FALSE };
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos_id), ST_SUCCESS);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos), ST_BAD_IMPERSONATION_LVL);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos_anon), ST_SUCCESS);
    CHECKX(f_impt((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos_id), ST_BAD_IMPERSONATION_LVL);
    CHECK(RevertToSelf());

    /* NtRevertContainerImpersonation */
    CHECKX(f_revc(), ST_SUCCESS);
    CHECKX(r_revc(), ST_SUCCESS);

    /* NtAdjustTokenClaimsAndDeviceGroups */
    TSAI_ prev_u = {};
    ULONG ret_u = 0;
    CHECKX(f_adjc(ptok, TRUE, TRUE, TRUE, NULL, NULL, NULL, 4, &prev_u, 0, NULL, 0, NULL, &ret_u, NULL, NULL), ST_BUFFER_TOO_SMALL);
    CHECKX(ret_u, sizeof(TSAI_));
    CHECKX(f_adjc(ptok, TRUE, TRUE, TRUE, NULL, NULL, NULL, sizeof prev_u, &prev_u, 0, NULL, 0, NULL, &ret_u, NULL, NULL), ST_SUCCESS);
    CHECKX(prev_u.Version, 1);
    CHECKX(prev_u.AttributeCount, 0);
    CHECKX(f_adjc((HANDLE)(LONG_PTR)-1, TRUE, TRUE, TRUE, NULL, NULL, NULL, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_adjc(ptok, TRUE, TRUE, TRUE, NULL, NULL, NULL, sizeof prev_u, guard_page, 0, NULL, 0, NULL, &ret_u, NULL, NULL), ST_GUARD);

    /* NtCreateTokenEx */
    TOKEN_USER tuser = { { world_sid, 0 } };
    TOKEN_PRIMARY_GROUP tpg = { world_sid };
    LUID auth_id = { 0x3e7, 0 };
    LONGLONG exp_time = 0x7FFFFFFFFFFFFFFFLL;
    TOKEN_SOURCE tsrc = { "Wave3Src", { 1, 0 } };
    ULONG mpol = 1;
    HANDLE new_tok = NULL;
    /* STATUS_PRIVILEGE_NOT_HELD, whatever the policy is (own-tests, Windows 11: no SeCreateTokenPrivilege) */
    CHECKX(f_ctex(&new_tok, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth_id, &exp_time, &tuser,
                  NULL, NULL, NULL, NULL, NULL, &mpol, NULL, &tpg, NULL, &tsrc), ST_PRIVILEGE_NOT_HELD);
    CHECK(new_tok == NULL);
    ULONG bad_mpol = 0x4; /* bit 2 is outside TOKEN_MANDATORY_POLICY_VALID_MASK (0x3) */
    CHECKX(f_ctex(&new_tok, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth_id, &exp_time, &tuser,
                  NULL, NULL, NULL, NULL, NULL, &bad_mpol, NULL, &tpg, NULL, &tsrc), ST_PRIVILEGE_NOT_HELD);
    arm_guard(guard_page);
    CHECKX(f_ctex(&new_tok, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth_id, &exp_time, &tuser,
                  NULL, NULL, NULL, NULL, NULL, guard_page, NULL, &tpg, NULL, &tsrc), ST_PRIVILEGE_NOT_HELD);

    /* NtFilterTokenEx */
    HANDLE ftok = NULL;
    CHECKX(f_ftex(ptok, 1 /* DISABLE_MAX_PRIVILEGE */, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL, &ftok), ST_SUCCESS);
    CHECK(ftok != NULL);
    CloseHandle(ftok);
    CHECKX(f_ftex((HANDLE)(LONG_PTR)-2, 0, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL, &ftok), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_ftex(ptok, 0, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL, (HANDLE *)guard_page), ST_GUARD);

    /* NtSetCachedSigningLevel2 */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameW(tmp_dir, L"w3s", 0, tmp_file) != 0);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    SE_CACHE_INFO_ sci = {};
    sci.Size = sizeof sci;
    CHECKX(f_scsl2(0, 8, &hf, 1, hf, &sci), ST_NOT_SUPPORTED);
    CHECKX(f_scsl2(0, 0xFF, &hf, 1, hf, &sci), ST_INVALID_PARAMETER);
    CHECKX(f_scsl2(0, 8, NULL, 0, NULL, NULL), ST_INVALID_PARAMETER);
    CHECKX(f_scsl2(0, 8, NULL, 0, (HANDLE)(LONG_PTR)-1, NULL), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(f_scsl2(0, 8, &hf, 1, hf, guard_page), ST_GUARD);
    CloseHandle(hf);
    HANDLE hf_wo = CreateFileW(tmp_file, FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf_wo != INVALID_HANDLE_VALUE);
    CHECKX(f_scsl2(0, 8, NULL, 0, hf_wo, NULL), ST_ACCESS_DENIED);
    CloseHandle(hf_wo);
    DeleteFileW(tmp_file);

    /* Audit Alarm syscalls (4): unprivileged caller lacks SeAuditPrivilege -> ST_PRIVILEGE_NOT_HELD */
    PRIVILEGE_SET pset = {};
    pset.PrivilegeCount = 0;
    on_close = TRUE;
    CHECKX(f_delaud(&subsys, NULL, FALSE), ST_SUCCESS);
    CHECKX(f_delaud(&subsys, NULL, TRUE), ST_PRIVILEGE_NOT_HELD);
    CHECKX(f_opnaud(&subsys, NULL, &tname, &oname, &sd, ptok, 1, 1, &pset, FALSE, TRUE, &on_close), ST_PRIVILEGE_NOT_HELD);
    CHECKX(on_close, TRUE);
    CHECKX(f_pobj(&subsys, NULL, ptok, 1, &pset, TRUE), ST_PRIVILEGE_NOT_HELD);
    CHECKX(f_psvc(&subsys, &tname, ptok, &pset, TRUE), ST_PRIVILEGE_NOT_HELD);
    arm_guard(guard_page);
    CHECKX(f_psvc(&subsys, &tname, ptok, guard_page, TRUE), ST_GUARD);

    CloseHandle(itok);
    CloseHandle(ptok);
    FreeSid(world_sid);
}

int main(void)
{
    nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL);
    stub_mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    guard_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(stub_mem && guard_page);

    test_abi_and_table();
    test_wnf();
    test_workerfactory();
    test_vm_awe_partition_pss();
    test_security();

    if (fails) {
        printf("NTDLL_WAVE3_531 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("NTDLL_WAVE3_531 OK\n");
    return 0;
}
