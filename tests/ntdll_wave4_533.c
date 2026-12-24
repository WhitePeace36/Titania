/* Wave 4 ntdll syscalls (Topic 533, 56 paired Nt/Zw syscalls):
 *   1. ALPC / LPC (21): NtAlpcCancelMessage, NtAlpcConnectPortEx, NtAlpcCreatePortSection,
 *      NtAlpcCreateResourceReserve, NtAlpcCreateSectionView, NtAlpcCreateSecurityContext,
 *      NtAlpcDeletePortSection, NtAlpcDeleteResourceReserve, NtAlpcDeleteSectionView,
 *      NtAlpcDeleteSecurityContext, NtAlpcImpersonateClientContainerOfPort,
 *      NtAlpcOpenSenderProcess, NtAlpcOpenSenderThread, NtAlpcQueryInformation,
 *      NtAlpcQueryInformationMessage, NtAlpcRevokeSecurityContext, NtAlpcSetInformation,
 *      NtCreateWaitablePort, NtQueryInformationPort, NtReplyWaitReplyPort, NtRequestPort
 *   2. EventPair (8): NtCreateEventPair, NtOpenEventPair, NtSetHighEventPair, NtSetLowEventPair,
 *      NtWaitHighEventPair, NtWaitLowEventPair, NtSetHighWaitLowEventPair, NtSetLowWaitHighEventPair
 *   3. Enclave (5): NtCreateEnclave, NtLoadEnclaveData, NtInitializeEnclave, NtCallEnclave,
 *      NtTerminateEnclave
 *   4. Profiling & AuxCounter (5): NtCreateProfile, NtCreateProfileEx, NtStartProfile,
 *      NtStopProfile, NtQueryAuxiliaryCounterFrequency
 *   5. File / Quota / Copy (6): NtCopyFileChunk, NtNotifyChangeDirectoryFileEx,
 *      NtQueryDirectoryFileEx, NtQueryInformationByName, NtQueryQuotaInformationFile,
 *      NtSetQuotaInformationFile
 *   6. Proc / Obj / Session / CrossVm / UMS (11): NtAcquireCrossVmMutant,
 *      NtAcquireProcessActivityReference, NtCreateCrossVmEvent, NtCreateCrossVmMutant,
 *      NtCreateDirectoryObjectEx, NtCreateJobSet, NtCreateProcess, NtNotifyChangeSession,
 *      NtOpenSession, NtSetInformationSymbolicLink, NtUmsThreadYield
 *
 * Built for x64 and i386; tests Nt*, Zw*, raw direct syscalls, PAGE_GUARD preservation,
 * bad pointers, pseudo-handle mismatches, handle access checks, and ABI struct sizes. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_OBJECT_NAME_EXISTS     ((NTSTATUS)0x40000000)
#define ST_GUARD                  ((NTSTATUS)0x80000001)
#define ST_NO_MORE_ENTRIES        ((NTSTATUS)0x8000001A)
#define ST_NOT_IMPLEMENTED        ((NTSTATUS)0xC0000002)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH   ((NTSTATUS)0xC0000004)
#define ST_AV                     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_CID            ((NTSTATUS)0xC000000B)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_END_OF_FILE            ((NTSTATUS)0xC0000011)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION  ((NTSTATUS)0xC0000035)
#define ST_PORT_DISCONNECTED      ((NTSTATUS)0xC0000037)
#define ST_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061)
#define ST_INVALID_SID            ((NTSTATUS)0xC0000078)
#define ST_PROFILING_NOT_STARTED  ((NTSTATUS)0xC00000B7)   /* CONST-57: sweep261, q1440.nt.NtStartProfile.* */
#define ST_PROFILING_NOT_STOPPED  ((NTSTATUS)0xC00000B8)
#define ST_NOT_SUPPORTED          ((NTSTATUS)0xC00000BB)
#define ST_NOT_FOUND              ((NTSTATUS)0xC0000225)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;

typedef struct {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    CID_ ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;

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
    ULONG Length;
    ULONG ImpersonationLevel;
    BYTE ContextTrackingMode;
    BYTE EffectiveOnly;
    WORD Pad;
} ALPC_SQOS_;

typedef struct {
    ULONG Flags;
    ALPC_SQOS_ *SecurityQos;
    HANDLE ContextHandle;
} ALPC_SEC_ATTR_;

typedef struct {
    void *PortContext;
    void *MessageContext;
    ULONG Sequence;
    ULONG MessageId;
    ULONG CallbackId;
} ALPC_CTX_ATTR_;

typedef struct {
    ULONG Flags;
    ULONG SequenceNo;
    void *PortContext;
} ALPC_BASIC_INFO_;

typedef struct {
    void *CompletionKey;
    HANDLE CompletionPort;
} ALPC_ASSOC_IOCP_;

typedef struct {
    union {
        struct { HANDLE ThreadHandle; } In;
        struct { BOOLEAN ThreadBlocked; HANDLE ConnectedProcessId; US_ ConnectionPortName; } Out;
    };
} ALPC_SERVER_INFO_;

typedef struct {
    ULONG SessionId;
    ULONG ProcessId;
} ALPC_SERVER_SESS_INFO_;

typedef struct {
    ULONG_PTR Mask;
    USHORT Group;
    USHORT Reserved[3];
} GRP_AFF_;

typedef struct {
    HANDLE JobHandle;
    ULONG MemberLevel;
    ULONG Flags;
} JOB_SET_ARR_;

typedef struct {
    LONGLONG FileId, CreationTime, LastAccessTime, LastWriteTime, ChangeTime, AllocationSize, EndOfFile;
    ULONG FileAttributes, ReparseTag, NumberOfLinks, EffectiveAccess;
} FILE_STAT_INFO_;

typedef struct {
    FILE_STAT_INFO_ Base;
    ULONG LxFlags, LxUid, LxGid, LxMode, LxDeviceIdMajor, LxDeviceIdMinor;
} FILE_STAT_LX_INFO_;

#define INIT_US(us, s) do { (us).Buffer = (WCHAR *)(s); (us).Length = (USHORT)(wcslen(s) * 2); (us).MaximumLength = (us).Length + 2; } while (0)
#define INIT_OA(oa) do { memset(&(oa), 0, sizeof (oa)); (oa).Length = sizeof (oa); } while (0)

#ifndef _WIN64
/* the bytes an stdcall function pops when called with nargs zero arguments */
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

static const struct { const char *name; DWORD num; int nargs; } table[] = {
    /* ALPC / LPC (21) */
    { "AlpcCancelMessage", 0x007a, 3 },
    { "AlpcConnectPortEx", 0x007c, 11 },
    { "AlpcCreatePortSection", 0x007e, 6 },
    { "AlpcCreateResourceReserve", 0x007f, 4 },
    { "AlpcCreateSectionView", 0x0080, 3 },
    { "AlpcCreateSecurityContext", 0x0081, 3 },
    { "AlpcDeletePortSection", 0x0082, 3 },
    { "AlpcDeleteResourceReserve", 0x0083, 3 },
    { "AlpcDeleteSectionView", 0x0084, 3 },
    { "AlpcDeleteSecurityContext", 0x0085, 3 },
    { "AlpcImpersonateClientContainerOfPort", 0x0087, 3 },
    { "AlpcOpenSenderProcess", 0x0089, 6 },
    { "AlpcOpenSenderThread", 0x008a, 6 },
    { "AlpcQueryInformation", 0x008b, 5 },
    { "AlpcQueryInformationMessage", 0x008c, 6 },
    { "AlpcRevokeSecurityContext", 0x008d, 3 },
    { "AlpcSetInformation", 0x008f, 4 },
    { "CreateWaitablePort", 0x00d3, 5 },
    { "QueryInformationPort", 0x0157, 5 },
    { "ReplyWaitReplyPort", 0x0185, 2 },
    { "RequestPort", 0x0186, 2 },
    /* EventPair (8) */
    { "CreateEventPair", 0x00b0, 3 },
    { "OpenEventPair", 0x0128, 3 },
    { "SetHighEventPair", 0x01a2, 1 },
    { "SetHighWaitLowEventPair", 0x01a3, 1 },
    { "SetLowEventPair", 0x01b6, 1 },
    { "SetLowWaitHighEventPair", 0x01b7, 1 },
    { "WaitHighEventPair", 0x01e7, 1 },
    { "WaitLowEventPair", 0x01e8, 1 },
    /* Enclave (5) */
    { "CallEnclave", 0x0093, 4 },
    { "CreateEnclave", 0x00ae, 9 },
    { "InitializeEnclave", 0x0107, 5 },
    { "LoadEnclaveData", 0x010f, 9 },
    { "TerminateEnclave", 0x01d1, 2 },
    /* Profiling & AuxCounter (5) */
    { "CreateProfile", 0x00c2, 9 },
    { "CreateProfileEx", 0x00c3, 10 },
    { "QueryAuxiliaryCounterFrequency", 0x0149, 1 },
    { "StartProfile", 0x01ca, 1 },
    { "StopProfile", 0x01cb, 1 },
    /* File / Quota / Copy (6) */
    { "CopyFileChunk", 0x00a7, 10 },
    { "NotifyChangeDirectoryFileEx", 0x0122, 10 },
    { "QueryDirectoryFileEx", 0x014d, 10 },
    { "QueryInformationByName", 0x0153, 5 },
    { "QueryQuotaInformationFile", 0x0166, 9 },
    { "SetQuotaInformationFile", 0x01b8, 4 },
    /* Proc / Obj / Session / CrossVm / UMS (11) */
    { "AcquireCrossVmMutant", 0x0067, 2 },
    { "AcquireProcessActivityReference", 0x0068, 3 },
    { "CreateCrossVmEvent", 0x00a9, 6 },
    { "CreateCrossVmMutant", 0x00aa, 6 },
    { "CreateDirectoryObjectEx", 0x00ad, 5 },
    { "CreateJobSet", 0x00b5, 3 },
    { "CreateProcess", 0x00c0, 8 },
    { "NotifyChangeSession", 0x0125, 8 },
    { "OpenSession", 0x0137, 3 },
    { "SetInformationSymbolicLink", 0x01ac, 4 },
    { "UmsThreadYield", 0x01d8, 1 },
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

static void check_obj_type(HANDLE h, const WCHAR *want_type)
{
    typedef NTSTATUS (WINAPI *qo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    qo_t pQO = (qo_t)ntn("QueryObject");
    BYTE buf[256];
    ULONG rl = 0;
    CHECKX(pQO(h, 2 /* ObjectTypeInformation */, buf, sizeof buf, &rl), ST_SUCCESS);
    US_ *tname = (US_ *)buf;
    CHECK(tname->Length == wcslen(want_type) * 2 && memcmp(tname->Buffer, want_type, tname->Length) == 0);
}

static void check_granted_access(HANDLE h, DWORD want_access)
{
    typedef NTSTATUS (WINAPI *qo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    qo_t pQO = (qo_t)ntn("QueryObject");
    struct { ULONG Attributes; DWORD GrantedAccess; ULONG HandleCount; ULONG PointerCount; ULONG Pad[10]; } bi;
    memset(&bi, 0, sizeof bi);
    ULONG rl = 0;
    CHECKX(pQO(h, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &rl), ST_SUCCESS);
    CHECKX(bi.GrantedAccess, want_access);
}

/* ---- 0. Verify all 56 paired Nt/Zw exports & syscall stub numbers ---- */
static void test_exports_and_stubs(void)
{
    CHECK(sizeof(PORT_MSG_) == (sizeof(void *) == 8 ? 40 : 24));
    CHECK(sizeof(ALPC_PORT_ATTR_) == (sizeof(void *) == 8 ? 72 : 44));
    CHECK(sizeof(ALPC_VIEW_ATTR_) == (sizeof(void *) == 8 ? 32 : 16));
    CHECK(sizeof(ALPC_SEC_ATTR_) == (sizeof(void *) == 8 ? 24 : 12));
    CHECK(sizeof(ALPC_CTX_ATTR_) == (sizeof(void *) == 8 ? 32 : 20));
    CHECK(sizeof(ALPC_BASIC_INFO_) == (sizeof(void *) == 8 ? 16 : 12));
    CHECK(sizeof(ALPC_ASSOC_IOCP_) == (sizeof(void *) == 8 ? 16 : 8));
    CHECK(sizeof(ALPC_SERVER_INFO_) == (sizeof(void *) == 8 ? 32 : 16));
    CHECK(sizeof(GRP_AFF_) == (sizeof(void *) == 8 ? 16 : 12));
    CHECK(sizeof(JOB_SET_ARR_) == (sizeof(void *) == 8 ? 16 : 12));
    CHECK(sizeof(FILE_STAT_INFO_) == 72);
    CHECK(sizeof(FILE_STAT_LX_INFO_) == 96);

    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        unsigned char *pn = (unsigned char *)ntn(table[i].name);
        unsigned char *pz = (unsigned char *)zwn(table[i].name);
        CHECK(pn != NULL);
        CHECK(pz != NULL);
        if (!pn || !pz) continue;
#ifdef _WIN64
        /* mov r10, rcx; mov eax, imm32 */
        CHECK(pn[0] == 0x4C && pn[1] == 0x8B && pn[2] == 0xD1 && pn[3] == 0xB8);
        DWORD sn = 0;
        memcpy(&sn, pn + 4, 4);
        CHECKX(sn, table[i].num);
        CHECK(pz[0] == 0x4C && pz[1] == 0x8B && pz[2] == 0xD1 && pz[3] == 0xB8);
        DWORD sz = 0;
        memcpy(&sz, pz + 4, 4);
        CHECKX(sz, table[i].num);
#else
        /* i386 exports are the functions themselves (no number to read): each pops its stdcall arguments.
         * Every one of these takes all-zero arguments without harm (NULL pointers, NULL handles, zero counts). */
        CHECKX(stdcall_popped(pn, (unsigned)table[i].nargs), 4u * table[i].nargs);
        CHECKX(stdcall_popped(pz, (unsigned)table[i].nargs), 4u * table[i].nargs);
#endif
    }
}

/* ---- 1. ALPC / LPC (21 syscalls) ---- */
typedef struct {
    HANDLE listen_port;
    HANDLE server_comm;
    PORT_MSG_ last_recv;
    BYTE last_payload[64];
    int ok;
} ALPC_SRV_CTX_;

static DWORD WINAPI alpc_server_thread(void *arg)
{
    ALPC_SRV_CTX_ *c = (ALPC_SRV_CTX_ *)arg;
    typedef NTSTATUS (WINAPI *swr_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LONGLONG *);
    typedef NTSTATUS (WINAPI *acc_t)(HANDLE *, HANDLE, DWORD, const OA_ *, const ALPC_PORT_ATTR_ *, void *, PORT_MSG_ *, void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *rwr_t)(HANDLE, PORT_MSG_ *);
    swr_t pSWR = (swr_t)ntn("AlpcSendWaitReceivePort");
    acc_t pAcc = (acc_t)ntn("AlpcAcceptConnectPort");
    rwr_t pRWR = (rwr_t)ntn("ReplyWaitReplyPort");

    BYTE rbuf[256];
    SIZE_T rsz = sizeof rbuf;
    if (pSWR(c->listen_port, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL) != ST_SUCCESS) return 1;
    PORT_MSG_ *conn = (PORT_MSG_ *)rbuf;

    /* Accept with reply payload "ACK" */
    BYTE abuf[128];
    memset(abuf, 0, sizeof abuf);
    PORT_MSG_ *amsg = (PORT_MSG_ *)abuf;
    amsg->MessageId = conn->MessageId;
    amsg->u1.s1.DataLength = 3;
    amsg->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 3);
    memcpy(abuf + sizeof(PORT_MSG_), "ACK", 3);
    if (pAcc(&c->server_comm, c->listen_port, 0, NULL, NULL, (void *)(ULONG_PTR)0x1234, amsg, NULL, TRUE) != ST_SUCCESS)
        return 2;

    /* Receive 1-way datagram from NtRequestPort */
    rsz = sizeof rbuf;
    if (pSWR(c->listen_port, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL) != ST_SUCCESS) return 3;
    PORT_MSG_ *dg = (PORT_MSG_ *)rbuf;
    memcpy(&c->last_recv, dg, sizeof(PORT_MSG_));
    if (dg->u1.s1.DataLength == 4 && memcmp(rbuf + sizeof(PORT_MSG_), "PING", 4) == 0)
        c->ok = 1;

    /* Receive a sync request and answer with NtReplyWaitReplyPort while client sends follow-up reply */
    rsz = sizeof rbuf;
    if (pSWR(c->listen_port, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL) != ST_SUCCESS) return 4;
    PORT_MSG_ *req = (PORT_MSG_ *)rbuf;
    BYTE repbuf[128];
    memset(repbuf, 0, sizeof repbuf);
    PORT_MSG_ *rep = (PORT_MSG_ *)repbuf;
    rep->MessageId = req->MessageId;
    rep->u1.s1.DataLength = 4;
    rep->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(repbuf + sizeof(PORT_MSG_), "RPLY", 4);
    /* Reply to client and wait for client's second-stage reply */
    if (pRWR(c->listen_port, rep) != ST_SUCCESS) return 5;
    if (rep->u1.s1.DataLength == 4 && memcmp(repbuf + sizeof(PORT_MSG_), "DONE", 4) == 0)
        c->ok = 2;
    return 0;
}

typedef struct { HANDLE listen_port; HANDLE server_comm; NTSTATUS rwr_st; } ALPC_DISC_CTX_;
static DWORD WINAPI alpc_disconnect_server(void *arg)
{
    ALPC_DISC_CTX_ *c = (ALPC_DISC_CTX_ *)arg;
    typedef NTSTATUS (WINAPI *swr_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LONGLONG *);
    typedef NTSTATUS (WINAPI *acc_t)(HANDLE *, HANDLE, DWORD, const OA_ *, const ALPC_PORT_ATTR_ *, void *, PORT_MSG_ *, void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *rwr_t)(HANDLE, PORT_MSG_ *);
    swr_t pSWR = (swr_t)ntn("AlpcSendWaitReceivePort");
    acc_t pAcc = (acc_t)ntn("AlpcAcceptConnectPort");
    rwr_t pRWR = (rwr_t)ntn("ReplyWaitReplyPort");

    BYTE rbuf[256];
    SIZE_T rsz = sizeof rbuf;
    if (pSWR(c->listen_port, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL) != ST_SUCCESS) return 1;
    PORT_MSG_ *conn = (PORT_MSG_ *)rbuf;
    BYTE abuf[128]; memset(abuf, 0, sizeof abuf);
    PORT_MSG_ *amsg = (PORT_MSG_ *)abuf;
    amsg->MessageId = conn->MessageId;
    amsg->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
    if (pAcc(&c->server_comm, c->listen_port, 0, NULL, NULL, NULL, amsg, NULL, TRUE) != ST_SUCCESS) return 2;

    /* Receive sync request, then call NtReplyWaitReplyPort on listen_port; client closes without replying! */
    rsz = sizeof rbuf;
    if (pSWR(c->listen_port, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL) != ST_SUCCESS) return 3;
    PORT_MSG_ *req = (PORT_MSG_ *)rbuf;
    BYTE repbuf[128]; memset(repbuf, 0, sizeof repbuf);
    PORT_MSG_ *rep = (PORT_MSG_ *)repbuf;
    rep->MessageId = req->MessageId;
    rep->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
    c->rwr_st = pRWR(c->listen_port, rep);
    return 0;
}

static void test_alpc_lpc(void)
{
    typedef NTSTATUS (WINAPI *cwp_t)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *acp_t)(HANDLE *, const OA_ *, const ALPC_PORT_ATTR_ *);
    typedef NTSTATUS (WINAPI *acex_t)(HANDLE *, const OA_ *, const OA_ *, const ALPC_PORT_ATTR_ *, ULONG, const void *, PORT_MSG_ *, SIZE_T *, void *, void *, const LONGLONG *);
    typedef NTSTATUS (WINAPI *reqp_t)(HANDLE, PORT_MSG_ *);
    typedef NTSTATUS (WINAPI *rply_t)(HANDLE, PORT_MSG_ *);
    typedef NTSTATUS (WINAPI *swr_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LONGLONG *);
    typedef NTSTATUS (WINAPI *cps_t)(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
    typedef NTSTATUS (WINAPI *dps_t)(HANDLE, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *csv_t)(HANDLE, ULONG, ALPC_VIEW_ATTR_ *);
    typedef NTSTATUS (WINAPI *dsv_t)(HANDLE, ULONG, void *);
    typedef NTSTATUS (WINAPI *crr_t)(HANDLE, ULONG, SIZE_T, HANDLE *);
    typedef NTSTATUS (WINAPI *drr_t)(HANDLE, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *csc_t)(HANDLE, ULONG, ALPC_SEC_ATTR_ *);
    typedef NTSTATUS (WINAPI *rsc_t)(HANDLE, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *dsc_t)(HANDLE, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *aqi_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *asi_t)(HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *aqim_t)(HANDLE, PORT_MSG_ *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *osp_t)(HANDLE *, HANDLE, PORT_MSG_ *, ULONG, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *ost_t)(HANDLE *, HANDLE, PORT_MSG_ *, ULONG, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *can_t)(HANDLE, ULONG, ALPC_CTX_ATTR_ *);
    typedef NTSTATUS (WINAPI *icc_t)(HANDLE, PORT_MSG_ *, ULONG);

    cwp_t pCWP = (cwp_t)ntn("CreateWaitablePort");
    qip_t pQIP = (qip_t)ntn("QueryInformationPort");
    acp_t pACP = (acp_t)ntn("AlpcCreatePort");
    acex_t pACEx = (acex_t)ntn("AlpcConnectPortEx");
    reqp_t pReqP = (reqp_t)ntn("RequestPort");
    rply_t pReply = (rply_t)ntn("ReplyPort");
    swr_t pSWR = (swr_t)ntn("AlpcSendWaitReceivePort");
    cps_t pCPS = (cps_t)ntn("AlpcCreatePortSection");
    dps_t pDPS = (dps_t)ntn("AlpcDeletePortSection");
    csv_t pCSV = (csv_t)ntn("AlpcCreateSectionView");
    dsv_t pDSV = (dsv_t)ntn("AlpcDeleteSectionView");
    crr_t pCRR = (crr_t)ntn("AlpcCreateResourceReserve");
    drr_t pDRR = (drr_t)ntn("AlpcDeleteResourceReserve");
    csc_t pCSC = (csc_t)ntn("AlpcCreateSecurityContext");
    rsc_t pRSC = (rsc_t)ntn("AlpcRevokeSecurityContext");
    dsc_t pDSC = (dsc_t)ntn("AlpcDeleteSecurityContext");
    aqi_t pAQI = (aqi_t)ntn("AlpcQueryInformation");
    asi_t pASI = (asi_t)ntn("AlpcSetInformation");
    aqim_t pAQIM = (aqim_t)ntn("AlpcQueryInformationMessage");
    osp_t pOSP = (osp_t)ntn("AlpcOpenSenderProcess");
    ost_t pOST = (ost_t)ntn("AlpcOpenSenderThread");
    can_t pCan = (can_t)ntn("AlpcCancelMessage");
    icc_t pICC = (icc_t)ntn("AlpcImpersonateClientContainerOfPort");

    /* NtCreateWaitablePort + waitability + NtQueryInformationPort */
    HANDLE wp = NULL;
    US_ wname; INIT_US(wname, L"\\RPC Control\\Wave4WaitPort");
    OA_ woa; INIT_OA(woa); woa.ObjectName = &wname;
    CHECKX(pCWP(&wp, &woa, 128, 256, 0), ST_SUCCESS);
    CHECK(wp != NULL);
    check_obj_type(wp, L"ALPC Port");
    CHECK(WaitForSingleObject(wp, 0) == WAIT_OBJECT_0);
    ULONG rl = 99;
    CHECKX(pQIP(wp, 0, NULL, 0, &rl), ST_SUCCESS);
    CHECKX(rl, 0);
    CHECKX(pQIP(wp, 99, NULL, 0, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQIP((HANDLE)(LONG_PTR)-1, 0, NULL, 0, &rl), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pQIP(wp, 0, NULL, 0, (ULONG *)guard_page), ST_GUARD);
    CloseHandle(wp);

    /* Create ALPC server port + connect via NtAlpcConnectPortEx */
    US_ pname; INIT_US(pname, L"\\RPC Control\\Wave4AlpcPort");
    OA_ poa; INIT_OA(poa); poa.ObjectName = &pname;
    ALPC_PORT_ATTR_ pattr;
    memset(&pattr, 0, sizeof pattr);
    pattr.Flags = 0x20000;
    pattr.MaxMessageLength = 512;

    ALPC_SRV_CTX_ sctx;
    memset(&sctx, 0, sizeof sctx);
    CHECKX(pACP(&sctx.listen_port, &poa, &pattr), ST_SUCCESS);
    HANDLE th = CreateThread(NULL, 0, alpc_server_thread, &sctx, 0, NULL);
    CHECK(th != NULL);

    HANDLE cli_port = NULL;
    BYTE cbuf[128];
    memset(cbuf, 0, sizeof cbuf);
    PORT_MSG_ *cmsg = (PORT_MSG_ *)cbuf;
    cmsg->u1.s1.DataLength = 2;
    cmsg->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 2);
    memcpy(cbuf + sizeof(PORT_MSG_), "HI", 2);
    SIZE_T csz = sizeof cbuf;
    CHECKX(pACEx(&cli_port, &poa, NULL, NULL, 0, NULL, cmsg, &csz, NULL, NULL, NULL), ST_SUCCESS);
    CHECK(cli_port != NULL);
    CHECK(cmsg->u1.s1.DataLength == 3 && memcmp(cbuf + sizeof(PORT_MSG_), "ACK", 3) == 0);

    /* Send 1-way datagram via NtRequestPort */
    BYTE dgbuf[128];
    memset(dgbuf, 0, sizeof dgbuf);
    PORT_MSG_ *dg = (PORT_MSG_ *)dgbuf;
    dg->u1.s1.DataLength = 4;
    dg->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(dgbuf + sizeof(PORT_MSG_), "PING", 4);
    CHECKX(pReqP(cli_port, dg), ST_SUCCESS);

    /* Send sync request via AlpcSendWaitReceivePort, receive server's ReplyWaitReplyPort, reply "DONE" */
    BYTE sbuf[128], rbuf[128];
    memset(sbuf, 0, sizeof sbuf);
    PORT_MSG_ *sm = (PORT_MSG_ *)sbuf;
    sm->u1.s1.DataLength = 3;
    sm->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 3);
    memcpy(sbuf + sizeof(PORT_MSG_), "REQ", 3);
    SIZE_T rsz = sizeof rbuf;
    CHECKX(pSWR(cli_port, 0x20000 /* SYNC_REQUEST */, sm, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL), ST_SUCCESS);
    PORT_MSG_ *got = (PORT_MSG_ *)rbuf;
    CHECK(got->u1.s1.DataLength == 4 && memcmp(rbuf + sizeof(PORT_MSG_), "RPLY", 4) == 0);

    BYTE dnbuf[128];
    memset(dnbuf, 0, sizeof dnbuf);
    PORT_MSG_ *dn = (PORT_MSG_ *)dnbuf;
    dn->MessageId = got->MessageId;
    dn->u1.s1.DataLength = 4;
    dn->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(dnbuf + sizeof(PORT_MSG_), "DONE", 4);
    CHECKX(pReply(cli_port, dn), ST_SUCCESS);

    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECKX(sctx.ok, 2);

    /* Port Section + Section View (real shared memory read/write + i386 user-VA limit!) */
    HANDLE alpc_sec = NULL;
    SIZE_T actual_sz = 0;
    CHECKX(pCPS(cli_port, 0, NULL, 8192, &alpc_sec, &actual_sz), ST_SUCCESS);
    CHECK(alpc_sec != NULL && actual_sz == 8192);
    ALPC_VIEW_ATTR_ va;
    memset(&va, 0, sizeof va);
    va.SectionHandle = alpc_sec;
    va.ViewSize = 4096;
    CHECKX(pCSV(cli_port, 0, &va), ST_SUCCESS);
    CHECK(va.ViewBase != NULL && va.ViewSize == 4096);
#ifndef _WIN64
    CHECK((ULONG_PTR)va.ViewBase < 0x80000000u);
#endif
    strcpy((char *)va.ViewBase, "ALPC_VIEW_OK");
    CHECK(strcmp((char *)va.ViewBase, "ALPC_VIEW_OK") == 0);
    CHECKX(pDSV(cli_port, 0, va.ViewBase), ST_SUCCESS);
    CHECKX(pDSV(cli_port, 0, va.ViewBase), ST_NOT_FOUND);
    CHECKX(pDPS(cli_port, 0, alpc_sec), ST_SUCCESS);
    CHECKX(pDPS(cli_port, 0, alpc_sec), ST_NOT_FOUND);

    /* Port Section backed by real CreateFileMapping handle + read-only access check */
    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(fm != NULL);
    CHECKX(pCPS(cli_port, 0, fm, 4096, &alpc_sec, &actual_sz), ST_SUCCESS);
    CHECKX(actual_sz, 4096);
    CHECKX(pDPS(cli_port, 0, alpc_sec), ST_SUCCESS);
    HANDLE fm_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), fm, GetCurrentProcess(), &fm_ro, FILE_MAP_READ, FALSE, 0));
    CHECKX(pCPS(cli_port, 0, fm_ro, 4096, &alpc_sec, &actual_sz), ST_ACCESS_DENIED);
    CloseHandle(fm_ro);
    CloseHandle(fm);

    /* Resource Reserve */
    HANDLE res_id = NULL;
    CHECKX(pCRR(cli_port, 0, 256, &res_id), ST_SUCCESS);
    CHECK(res_id != NULL);
    CHECKX(pDRR(cli_port, 0, res_id), ST_SUCCESS);
    CHECKX(pDRR(cli_port, 0, res_id), ST_NOT_FOUND);
    CHECKX(pCRR(cli_port, 1, 256, &res_id), ST_INVALID_PARAMETER);

    /* Security Context */
    ALPC_SQOS_ qos = { sizeof(ALPC_SQOS_), 2 /* SecurityImpersonation */, 1, 1, 0 };
    ALPC_SEC_ATTR_ sa;
    memset(&sa, 0, sizeof sa);
    sa.SecurityQos = &qos;
    CHECKX(pCSC(cli_port, 0, &sa), ST_SUCCESS);
    CHECK(sa.ContextHandle != NULL);
    CHECKX(pRSC(cli_port, 0, sa.ContextHandle), ST_SUCCESS);
    CHECKX(pDSC(cli_port, 0, sa.ContextHandle), ST_SUCCESS);
    CHECKX(pDSC(cli_port, 0, sa.ContextHandle), ST_NOT_FOUND);
    arm_guard(guard_page);
    sa.SecurityQos = (ALPC_SQOS_ *)guard_page;
    CHECKX(pCSC(cli_port, 0, &sa), ST_GUARD);

    /* NtAlpcQueryInformation + NtAlpcSetInformation */
    ALPC_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof bi);
    rl = 0;
    CHECKX(pAQI(sctx.server_comm, 0 /* AlpcBasicInformation */, &bi, sizeof bi, &rl), ST_SUCCESS);
    CHECKX(rl, sizeof bi);
    CHECKX(bi.PortContext, 0x1234);
    CHECKX(pAQI(sctx.server_comm, 0, &bi, 4, &rl), ST_INFO_LENGTH_MISMATCH);
    ALPC_SERVER_SESS_INFO_ ssi;
    memset(&ssi, 0, sizeof ssi);
    CHECKX(pAQI(sctx.server_comm, 11, &ssi, sizeof ssi, &rl), ST_SUCCESS);
    CHECKX(ssi.ProcessId, GetCurrentProcessId());
    ALPC_SERVER_INFO_ sinfo;
    memset(&sinfo, 0, sizeof sinfo);
    sinfo.In.ThreadHandle = GetCurrentThread();
    CHECKX(pAQI(NULL, 4 /* AlpcServerInformation */, &sinfo, sizeof sinfo, &rl), ST_SUCCESS);
    CHECKX(sinfo.Out.ConnectedProcessId, (ULONG_PTR)GetCurrentProcessId());
    memset(&sinfo, 0, sizeof sinfo);
    sinfo.In.ThreadHandle = (HANDLE)(ULONG_PTR)0xDEAD1234;
    CHECKX(pAQI(NULL, 4, &sinfo, sizeof sinfo, &rl), ST_INVALID_HANDLE);
    memset(&sinfo, 0, sizeof sinfo);
    sinfo.In.ThreadHandle = (HANDLE)(LONG_PTR)-1;
    CHECKX(pAQI(NULL, 4, &sinfo, sizeof sinfo, &rl), ST_OBJECT_TYPE_MISMATCH);

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    ALPC_ASSOC_IOCP_ assoc = { (void *)(ULONG_PTR)0x77, iocp };
    /* Win11 26100 (x64, own-tests/classified.tsv 21134, 21135): class 1 is not the association, 16 bytes are the wrong length for it.
     * Recorded on an unconnected connection port. Not recorded: a communication port as here, x86 (8 bytes), and the answers of class 2 */
    CHECKX(pASI(sctx.server_comm, 1 /* AlpcPortInformation */, &assoc, sizeof assoc), (NTSTATUS)0xC0000004);
    CHECKX(pASI(sctx.server_comm, 2 /* AlpcAssociateCompletionPortInformation */, &assoc, sizeof assoc), ST_SUCCESS);
    assoc.CompletionPort = NULL;
    CHECKX(pASI(sctx.server_comm, 1, &assoc, sizeof assoc), (NTSTATUS)0xC0000004);
    CHECKX(pASI(sctx.server_comm, 2, &assoc, sizeof assoc), ST_SUCCESS);
    ULONG conc = 4;
    CHECKX(pASI(sctx.server_comm, 8 /* AdjustConcurrency */, &conc, sizeof conc), ST_SUCCESS);
    CHECKX(pASI(sctx.server_comm, 99, &conc, sizeof conc), ST_INVALID_INFO_CLASS);
    CloseHandle(iocp);

    /* NtAlpcQueryInformationMessage */
    BYTE sidbuf[64];
    rl = 0;
    CHECKX(pAQIM(sctx.listen_port, &sctx.last_recv, 1 /* SidInfo */, sidbuf, sizeof sidbuf, &rl), ST_SUCCESS);
    CHECK(rl == 28 && sidbuf[0] == 1);
    CHECKX(pAQIM(sctx.listen_port, &sctx.last_recv, 1, sidbuf, 4, &rl), ST_BUFFER_TOO_SMALL);
    ULONGLONG mod_luid = 0;
    CHECKX(pAQIM(sctx.listen_port, &sctx.last_recv, 2 /* TokenModifiedId */, &mod_luid, sizeof mod_luid, &rl), ST_SUCCESS);
    CHECK(mod_luid != 0);
    CHECKX(pAQIM(sctx.listen_port, &sctx.last_recv, 3 /* DirectStatus */, NULL, 0, &rl), ST_SUCCESS);

    /* NtAlpcOpenSenderProcess + NtAlpcOpenSenderThread */
    HANDLE sp = NULL, st = NULL;
    OA_ oa0; INIT_OA(oa0);
    CHECKX(pOSP(&sp, sctx.listen_port, &sctx.last_recv, 0, PROCESS_QUERY_LIMITED_INFORMATION, &oa0), ST_SUCCESS);
    CHECK(sp != NULL && GetProcessId(sp) == GetCurrentProcessId());
    CloseHandle(sp);
    CHECKX(pOST(&st, sctx.listen_port, &sctx.last_recv, 0, THREAD_QUERY_LIMITED_INFORMATION, &oa0), ST_SUCCESS);
    CHECK(st != NULL && GetThreadId(st) == GetCurrentThreadId());
    CloseHandle(st);
    PORT_MSG_ zero_cid;
    memset(&zero_cid, 0, sizeof zero_cid);
    CHECKX(pOSP(&sp, sctx.listen_port, &zero_cid, 0, PROCESS_QUERY_LIMITED_INFORMATION, &oa0), ST_INVALID_CID);
    CHECKX(pOST(&st, sctx.listen_port, &zero_cid, 0, THREAD_QUERY_LIMITED_INFORMATION, &oa0), ST_INVALID_CID);

    /* NtAlpcCancelMessage + NtAlpcImpersonateClientContainerOfPort */
    ALPC_CTX_ATTR_ cxa;
    memset(&cxa, 0, sizeof cxa);
    cxa.MessageId = 999999;
    CHECKX(pCan(cli_port, 0, &cxa), ST_NOT_FOUND);
    CHECKX(pCan((HANDLE)(LONG_PTR)-2, 0, &cxa), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pICC(cli_port, &sctx.last_recv, 0), ST_NOT_SUPPORTED);
    CHECKX(pICC(cli_port, &sctx.last_recv, 1), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pICC(cli_port, (PORT_MSG_ *)guard_page, 0), ST_GUARD);

    /* Raw syscall + reduced/zero access DuplicateHandle check (TT_ACCESS_NONE, no 0x80000000 leak!) */
    HANDLE ro_port = NULL, z_port = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), cli_port, GetCurrentProcess(), &ro_port, READ_CONTROL, FALSE, 0));
    CHECKX(pCRR(ro_port, 0, 64, &res_id), ST_ACCESS_DENIED);
    CloseHandle(ro_port);
    CHECK(DuplicateHandle(GetCurrentProcess(), cli_port, GetCurrentProcess(), &z_port, 0, FALSE, 0));
    check_granted_access(z_port, 0);
    CHECKX(pCRR(z_port, 0, 64, &res_id), ST_ACCESS_DENIED);
    CloseHandle(z_port);

    /* NtAlpcConnectPortEx out_attr/in_attr PAGE_GUARD probing */
    HANDLE dummy_cli = NULL;
    arm_guard(guard_page);
    CHECKX(pACEx(&dummy_cli, &poa, NULL, NULL, 0, NULL, NULL, NULL, guard_page, NULL, NULL), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(pACEx(&dummy_cli, &poa, NULL, NULL, 0, NULL, NULL, NULL, NULL, guard_page, NULL), ST_GUARD);

    aqi_t rawAQI = (aqi_t)emit_raw(0, 0x008b, 5);
    CHECKX(rawAQI(sctx.server_comm, 0, &bi, sizeof bi, &rl), ST_SUCCESS);

    CloseHandle(cli_port);
    CloseHandle(sctx.server_comm);
    CloseHandle(sctx.listen_port);

    /* R1 #6: NtReplyWaitReplyPort on listening port wakes cleanly when client disconnects */
    US_ dname; INIT_US(dname, L"\\RPC Control\\Wave4DiscPort");
    OA_ doa; INIT_OA(doa); doa.ObjectName = &dname;
    ALPC_DISC_CTX_ dctx; memset(&dctx, 0, sizeof dctx);
    CHECKX(pACP(&dctx.listen_port, &doa, &pattr), ST_SUCCESS);
    HANDLE dth = CreateThread(NULL, 0, alpc_disconnect_server, &dctx, 0, NULL);
    CHECK(dth != NULL);
    HANDLE dcli = NULL;
    CHECKX(pACEx(&dcli, &doa, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL), ST_SUCCESS);
    memset(sbuf, 0, sizeof sbuf);
    sm->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
    rsz = sizeof rbuf;
    CHECKX(pSWR(dcli, 0x20000, sm, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL), ST_SUCCESS);
    /* Close client port WITHOUT replying: server's NtReplyWaitReplyPort must wake with ST_PORT_DISCONNECTED */
    CloseHandle(dcli);
    CHECK(WaitForSingleObject(dth, 5000) == WAIT_OBJECT_0);
    CloseHandle(dth);
    CHECKX(dctx.rwr_st, ST_PORT_DISCONNECTED);
    if (dctx.server_comm) CloseHandle(dctx.server_comm);
    CloseHandle(dctx.listen_port);
}

/* ---- 2. EventPair (8 syscalls) ----
 * Windows 11 26100 makes no event pair: C0000002 for every descriptor, name and access (sweep190 q1440.ntmore.NtCreateEventPair.*,
 * x64 and x86; own-tests wave_1340:736, wave_1381:680 and 690). So every check that had a pair now has the answer without one.
 * The answers of the other seven calls (C0000008, C0000024, C0000034) are those Titania always gave;
 * Windows is not recorded there. */
typedef struct { HANDLE ep; int rounds; int ok; } EP_CTX_;
static DWORD WINAPI ep_worker(void *arg)
{
    EP_CTX_ *c = (EP_CTX_ *)arg;
    typedef NTSTATUS (WINAPI *ep1_t)(HANDLE);
    ep1_t pWaitHigh = (ep1_t)ntn("WaitHighEventPair");
    ep1_t pSetLowWaitHigh = (ep1_t)ntn("SetLowWaitHighEventPair");
    ep1_t pSetLow = (ep1_t)ntn("SetLowEventPair");
    if (pWaitHigh(c->ep) != ST_INVALID_HANDLE) return 1;
    for (int i = 0; i < c->rounds - 1; i++) {
        if (pSetLowWaitHigh(c->ep) != ST_INVALID_HANDLE) return 2;
    }
    if (pSetLow(c->ep) != ST_INVALID_HANDLE) return 3;
    c->ok = 1;
    return 0;
}

static void test_eventpair(void)
{
    typedef NTSTATUS (WINAPI *ep_c_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *ep1_t)(HANDLE);
    ep_c_t pCre = (ep_c_t)ntn("CreateEventPair");
    ep_c_t pOpn = (ep_c_t)ntn("OpenEventPair");
    ep1_t pSH = (ep1_t)ntn("SetHighEventPair");
    ep1_t pSL = (ep1_t)ntn("SetLowEventPair");
    ep1_t pWH = (ep1_t)ntn("WaitHighEventPair");
    ep1_t pWL = (ep1_t)ntn("WaitLowEventPair");
    ep1_t pSHWL = (ep1_t)ntn("SetHighWaitLowEventPair");
    ep1_t pSLWH = (ep1_t)zwn("SetLowWaitHighEventPair");

    /* Anonymous create + single-thread set/wait */
    HANDLE ep = NULL;
    CHECKX(pCre(&ep, 0x001F0000 /* EVENT_PAIR_ALL_ACCESS */, NULL), ST_NOT_IMPLEMENTED);
    CHECK(ep == NULL);
    CHECK(!CloseHandle(ep) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECKX(pSH(ep), ST_INVALID_HANDLE);
    CHECKX(pWH(ep), ST_INVALID_HANDLE);
    CHECKX(pSL(ep), ST_INVALID_HANDLE);
    CHECKX(pWL(ep), ST_INVALID_HANDLE);

    /* Multi-round 2-thread ping-pong with SetHighWaitLow / SetLowWaitHigh */
    EP_CTX_ ctx = { ep, 8, 0 };
    HANDLE th = CreateThread(NULL, 0, ep_worker, &ctx, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < ctx.rounds; i++) {
        CHECKX(pSHWL(ep), ST_INVALID_HANDLE);
    }
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECKX(ctx.ok, 1);

    /* Named EventPair: collision, OBJ_OPENIF, OpenEventPair */
    US_ nm; INIT_US(nm, L"\\BaseNamedObjects\\Wave4EventPairTest");
    OA_ oa; INIT_OA(oa); oa.ObjectName = &nm;
    HANDLE ep2 = NULL, ep3 = NULL, ep4 = NULL;
    CHECKX(pCre(&ep2, 0x001F0000, &oa), ST_NOT_IMPLEMENTED);
    CHECKX(pCre(&ep3, 0x001F0000, &oa), ST_NOT_IMPLEMENTED);
    oa.Attributes = 0x80 /* OBJ_OPENIF */;
    CHECKX(pCre(&ep3, 0x001F0000, &oa), ST_NOT_IMPLEMENTED);
    CHECKX(pOpn(&ep4, SYNCHRONIZE, &oa), ST_OBJECT_NAME_NOT_FOUND);
    CHECK(!ep2 && !ep3 && !ep4);
    CHECKX(pSH(ep2), ST_INVALID_HANDLE);
    CHECKX(pWH(ep4), ST_INVALID_HANDLE);
    CHECKX(pSL(ep4), ST_INVALID_HANDLE);
    CHECKX(pWL(ep2), ST_INVALID_HANDLE);

    /* There is nothing to duplicate */
    HANDLE ro = NULL, zr = NULL;
    CHECK(!DuplicateHandle(GetCurrentProcess(), ep, GetCurrentProcess(), &ro, READ_CONTROL, FALSE, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECKX(pSH(ro), ST_INVALID_HANDLE);
    CHECKX(pWL(ro), ST_INVALID_HANDLE);
    CHECKX(pSLWH(ro), ST_INVALID_HANDLE);
    CHECK(!DuplicateHandle(GetCurrentProcess(), ep, GetCurrentProcess(), &zr, 0, FALSE, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(zr == NULL);
    CHECKX(pSH(zr), ST_INVALID_HANDLE);

    /* Errors: pseudo-handles, wrong handle type, PAGE_GUARD, NULL */
    CHECKX(pSH((HANDLE)(LONG_PTR)-1), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pWL((HANDLE)(LONG_PTR)-2), ST_OBJECT_TYPE_MISMATCH);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECKX(pSH(ev), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(ev);
    CHECKX(pCre(NULL, 0x001F0000, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pCre((HANDLE *)guard_page, 0x001F0000, NULL), ST_GUARD);
    US_ missing; INIT_US(missing, L"\\BaseNamedObjects\\Wave4NoSuchEventPair");
    OA_ moa; INIT_OA(moa); moa.ObjectName = &missing;
    CHECKX(pOpn(&ep3, SYNCHRONIZE, &moa), ST_OBJECT_NAME_NOT_FOUND);

    /* Raw direct syscalls */
    ep1_t rawSH = (ep1_t)emit_raw(1, 0x01a2, 1);
    ep1_t rawWH = (ep1_t)emit_raw(2, 0x01e7, 1);
    CHECKX(rawSH(ep), ST_INVALID_HANDLE);
    CHECKX(rawWH(ep), ST_INVALID_HANDLE);

}

/* ---- 3. Enclave (5 syscalls) ---- */
static void test_enclave(void)
{
    typedef NTSTATUS (WINAPI *ce_t)(HANDLE, void **, ULONG_PTR, SIZE_T, SIZE_T, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *led_t)(HANDLE, void *, void *, SIZE_T, ULONG, void *, ULONG, SIZE_T *, ULONG *);
    typedef NTSTATUS (WINAPI *ie_t)(HANDLE, void *, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *call_t)(void *, void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *te_t)(void *, ULONG);

    ce_t pCE = (ce_t)ntn("CreateEnclave");
    led_t pLED = (led_t)ntn("LoadEnclaveData");
    ie_t pIE = (ie_t)ntn("InitializeEnclave");
    call_t pCall = (call_t)ntn("CallEnclave");
    te_t pTE = (te_t)ntn("TerminateEnclave");

    void *base = NULL;
    BYTE info[64] = {0};
    ULONG eerr = 99;
    CHECKX(pCE(GetCurrentProcess(), &base, 0, 0x10000, 0x1000, 0x10 /* VBS */, info, sizeof info, &eerr), ST_NOT_SUPPORTED);
    CHECKX(eerr, 0);
    CHECKX(pCE(GetCurrentProcess(), &base, 0, 0x10000, 0x1000, 0x999 /* bad type */, info, sizeof info, &eerr), ST_INVALID_PARAMETER);
    CHECKX(pCE((HANDLE)(LONG_PTR)-2, &base, 0, 0x10000, 0x1000, 0x10, info, sizeof info, &eerr), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCE(GetCurrentProcess(), NULL, 0, 0x10000, 0x1000, 0x10, info, sizeof info, &eerr), ST_AV);
    arm_guard(guard_page);
    CHECKX(pCE(GetCurrentProcess(), (void **)guard_page, 0, 0x10000, 0x1000, 0x10, info, sizeof info, &eerr), ST_GUARD);

    SIZE_T written = 123;
    CHECKX(pLED(GetCurrentProcess(), (void *)0x10000, info, sizeof info, PAGE_READWRITE, info, 16, &written, &eerr), ST_NOT_SUPPORTED);
    CHECKX(written, 0);
    CHECKX(pLED((HANDLE)(LONG_PTR)-2, (void *)0x10000, info, sizeof info, PAGE_READWRITE, info, 16, &written, &eerr), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pLED(GetCurrentProcess(), (void *)0x10000, guard_page, 16, PAGE_READWRITE, info, 16, &written, &eerr), ST_GUARD);

    CHECKX(pIE(GetCurrentProcess(), (void *)0x10000, info, sizeof info, &eerr), ST_NOT_SUPPORTED);
    CHECKX(pIE(GetCurrentProcess(), NULL, info, sizeof info, &eerr), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pIE(GetCurrentProcess(), (void *)0x10000, info, sizeof info, (ULONG *)guard_page), ST_GUARD);

    void *retv = NULL;
    CHECKX(pCall((void *)0x10000, NULL, 0, &retv), ST_NOT_SUPPORTED);
    /* R1 #3: BOOLEAN WaitForThread ignores dirty upper 24 bits */
    CHECKX(pCall((void *)0x10000, NULL, 0xABCD0001u, &retv), ST_NOT_SUPPORTED);
    CHECKX(pCall(NULL, NULL, 0, &retv), ST_INVALID_PARAMETER);
    CHECKX(pCall((void *)0x10000, NULL, 0, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pCall((void *)0x10000, NULL, 0, (void **)guard_page), ST_GUARD);

    CHECKX(pTE((void *)0x10000, 0), ST_NOT_SUPPORTED);
    CHECKX(pTE(NULL, 0), ST_INVALID_PARAMETER);
    CHECKX(pTE((void *)0x10000, 0xDEAD0000u), ST_NOT_SUPPORTED);

    te_t rawTE = (te_t)emit_raw(3, 0x01d1, 2);
    CHECKX(rawTE((void *)0x10000, 1), ST_NOT_SUPPORTED);
}

/* ---- 4. Profiling & AuxCounter (5 syscalls) ---- */
static void test_profile_aux(void)
{
    typedef NTSTATUS (WINAPI *cp_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, ULONG_PTR);
    typedef NTSTATUS (WINAPI *cpex_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, USHORT, GRP_AFF_ *);
    typedef NTSTATUS (WINAPI *p1_t)(HANDLE);
    typedef NTSTATUS (WINAPI *auxf_t)(ULONGLONG *);

    cp_t pCP = (cp_t)ntn("CreateProfile");
    cpex_t pCPEx = (cpex_t)ntn("CreateProfileEx");
    p1_t pStart = (p1_t)ntn("StartProfile");
    p1_t pStop = (p1_t)ntn("StopProfile");
    auxf_t pAuxF = (auxf_t)ntn("QueryAuxiliaryCounterFrequency");

    ULONG buckets[64];
    memset(buckets, 0, sizeof buckets);
    HANDLE ph = NULL;
    /* ProfileSize=4096, BucketSize=6 (2^6=64B -> 64 buckets = 256B) */
    CHECKX(pCP(&ph, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1), ST_SUCCESS);
    CHECK(ph != NULL);
    check_obj_type(ph, L"Profile");
    CHECKX(pStop(ph), ST_PROFILING_NOT_STARTED);
    CHECKX(pStart(ph), ST_SUCCESS);
    CHECKX(pStart(ph), ST_PROFILING_NOT_STOPPED);
    CHECKX(pStop(ph), ST_SUCCESS);
    CHECKX(pStop(ph), ST_PROFILING_NOT_STARTED);

    /* Reduced & zero access check (no 0x80000000 leak!) */
    HANDLE ro = NULL, zr = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ph, GetCurrentProcess(), &ro, READ_CONTROL, FALSE, 0));
    CHECKX(pStart(ro), ST_ACCESS_DENIED);
    CHECKX(pStop(ro), ST_ACCESS_DENIED);
    CloseHandle(ro);
    CHECK(DuplicateHandle(GetCurrentProcess(), ph, GetCurrentProcess(), &zr, 0, FALSE, 0));
    check_granted_access(zr, 0);
    CHECKX(pStart(zr), ST_ACCESS_DENIED);
    CloseHandle(zr);
    CloseHandle(ph);

    /* NtCreateProfileEx */
    GRP_AFF_ ga = { 1, 0, { 0, 0, 0 } };
    HANDLE ph2 = NULL;
    CHECKX(pCPEx(&ph2, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1, &ga), ST_SUCCESS);
    CHECK(ph2 != NULL);
    CloseHandle(ph2);
    CHECKX(pCPEx(&ph2, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 0, &ga), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pCPEx(&ph2, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1, (GRP_AFF_ *)guard_page), ST_GUARD);

    /* Validation errors */
    CHECKX(pCP(&ph, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, 16, 0, 1), ST_BUFFER_TOO_SMALL);
    CHECKX(pCP(&ph, GetCurrentProcess(), (void *)0x10000, 4096, 1, buckets, sizeof buckets, 0, 1), ST_INVALID_PARAMETER);
    CHECKX(pCP(&ph, NULL, (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pCP(&ph, (HANDLE)(LONG_PTR)-2, (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pStart((HANDLE)(LONG_PTR)-1), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pCP((HANDLE *)guard_page, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 1), ST_GUARD);

    /* NtQueryAuxiliaryCounterFrequency + raw syscall */
    ULONGLONG freq = 0;
    CHECKX(pAuxF(&freq), ST_SUCCESS);
    CHECKX(freq, 10000000ULL);
    CHECKX(pAuxF(NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pAuxF((ULONGLONG *)guard_page), ST_GUARD);
    auxf_t rawAux = (auxf_t)emit_raw(4, 0x0149, 1);
    freq = 0;
    CHECKX(rawAux(&freq), ST_SUCCESS);
    CHECKX(freq, 10000000ULL);
}

/* ---- 5. File / Quota / Copy (6 syscalls) ---- */
static void test_file_quota_copy(void)
{
    typedef NTSTATUS (WINAPI *cfc_t)(HANDLE, HANDLE, HANDLE, IOSB_ *, ULONG, const LONGLONG *, const LONGLONG *, const ULONG *, const ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *qq_t)(HANDLE, IOSB_ *, void *, ULONG, BOOLEAN, const void *, ULONG, const void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *sq_t)(HANDLE, IOSB_ *, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qdfx_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, ULONG, US_ *);
    typedef NTSTATUS (WINAPI *ncdx_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN, ULONG);
    typedef NTSTATUS (WINAPI *qibn_t)(OA_ *, IOSB_ *, void *, ULONG, int);

    cfc_t pCFC = (cfc_t)ntn("CopyFileChunk");
    qq_t pQQ = (qq_t)ntn("QueryQuotaInformationFile");
    sq_t pSQ = (sq_t)ntn("SetQuotaInformationFile");
    qdfx_t pQDFx = (qdfx_t)ntn("QueryDirectoryFileEx");
    ncdx_t pNCDx = (ncdx_t)ntn("NotifyChangeDirectoryFileEx");
    qibn_t pQIBN = (qibn_t)ntn("QueryInformationByName");

    WCHAR tdir[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"w4s", 0, src_path);
    GetTempFileNameW(tdir, L"w4d", 0, dst_path);

    HANDLE hf_src = CreateFileW(src_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hf_dst = CreateFileW(dst_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf_src != INVALID_HANDLE_VALUE && hf_dst != INVALID_HANDLE_VALUE);

    const char *payload = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    DWORD wr = 0;
    CHECK(WriteFile(hf_src, payload, (DWORD)strlen(payload), &wr, NULL) && wr == strlen(payload));
    const char *init_dst = "____________________";
    CHECK(WriteFile(hf_dst, init_dst, 20, &wr, NULL) && wr == 20);

    /* Real NtCopyFileChunk: copy 10 bytes from offset 10 ("ABCDEFGHIJ") to dst offset 4 */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IOSB_ io = { { -1 }, 0 };
    LONGLONG soff = 10, doff = 4;
    CHECKX(pCFC(hf_src, hf_dst, ev, &io, 10, &soff, &doff, NULL, NULL, 0), ST_SUCCESS);
    CHECKX(io.Status, ST_SUCCESS);
    CHECKX(io.Information, 10);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);

    char verify[21] = {0};
    SetFilePointer(hf_dst, 0, NULL, FILE_BEGIN);
    DWORD rd = 0;
    CHECK(ReadFile(hf_dst, verify, 20, &rd, NULL) && rd == 20);
    CHECK(memcmp(verify, "____ABCDEFGHIJ______", 20) == 0);

    /* EOF, signed offset overflow, bad flags, pseudo-handle, PAGE_GUARD, access check */
    soff = 999;
    CHECKX(pCFC(hf_src, hf_dst, NULL, &io, 10, &soff, &doff, NULL, NULL, 0), ST_END_OF_FILE);
    soff = 0x7FFFFFFFFFFFFFFDLL;
    CHECKX(pCFC(hf_src, hf_dst, NULL, &io, 10, &soff, &doff, NULL, NULL, 0), ST_INVALID_PARAMETER);
    soff = 0; doff = 0x7FFFFFFFFFFFFFFDLL;
    CHECKX(pCFC(hf_src, hf_dst, NULL, &io, 10, &soff, &doff, NULL, NULL, 0), ST_INVALID_PARAMETER);
    soff = 0; doff = 4;
    CHECKX(pCFC(hf_src, hf_dst, NULL, &io, 10, &soff, &doff, NULL, NULL, 1), ST_INVALID_PARAMETER);
    CHECKX(pCFC((HANDLE)(LONG_PTR)-1, hf_dst, NULL, &io, 10, &soff, &doff, NULL, NULL, 0), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pCFC(hf_src, hf_dst, NULL, (IOSB_ *)guard_page, 10, &soff, &doff, NULL, NULL, 0), ST_GUARD);
    HANDLE hf_ro = CreateFileW(dst_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf_ro != INVALID_HANDLE_VALUE);
    CHECKX(pCFC(hf_src, hf_ro, NULL, &io, 4, &soff, &doff, NULL, NULL, 0), ST_ACCESS_DENIED);

    /* Quota syscalls (+ full SID probing!) */
    BYTE qbuf[64] = {0};
    CHECKX(pQQ(hf_src, &io, qbuf, sizeof qbuf, TRUE, NULL, 0, NULL, TRUE), ST_NO_MORE_ENTRIES);
    CHECKX(pQQ(hf_src, &io, NULL, 0, TRUE, NULL, 0, NULL, TRUE), ST_INVALID_PARAMETER);
    CHECKX(pQQ((HANDLE)(LONG_PTR)-1, &io, qbuf, sizeof qbuf, TRUE, NULL, 0, NULL, TRUE), ST_OBJECT_TYPE_MISMATCH);
    BYTE bad_sid[8] = { 2, 1, 0, 0, 0, 0, 0, 5 };
    CHECKX(pQQ(hf_src, &io, qbuf, sizeof qbuf, TRUE, NULL, 0, bad_sid, TRUE), ST_INVALID_SID);
    unsigned char *sid_two = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sid_two != NULL);
    unsigned char *straddle = sid_two + 4096 - 8; /* 8-byte header in page 0, subauthorities in page 1 */
    memset(straddle, 0, 8);
    straddle[0] = 1; straddle[1] = 2; /* rev=1, SubAuthorityCount=2 -> total 16B */
    arm_guard(sid_two + 4096);
    CHECKX(pQQ(hf_src, &io, qbuf, sizeof qbuf, TRUE, NULL, 0, straddle, TRUE), ST_GUARD);
    VirtualFree(sid_two, 0, MEM_RELEASE);
    arm_guard(guard_page);
    CHECKX(pQQ(hf_src, &io, guard_page, 16, TRUE, NULL, 0, NULL, TRUE), ST_GUARD);

    CHECKX(pSQ(hf_src, &io, qbuf, sizeof qbuf), ST_NOT_SUPPORTED);
    CHECKX(pSQ(hf_ro, &io, qbuf, sizeof qbuf), ST_ACCESS_DENIED);
    CHECKX(pSQ((HANDLE)(LONG_PTR)-2, &io, qbuf, sizeof qbuf), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pSQ(hf_src, (IOSB_ *)guard_page, qbuf, sizeof qbuf), ST_GUARD);

    /* NtQueryDirectoryFileEx + NtNotifyChangeDirectoryFileEx */
    HANDLE hdir = CreateFileW(tdir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE);
    BYTE dbuf[1024];
    CHECKX(pQDFx(hdir, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12 /* FileNamesInformation */, 0x03 /* RESTART | SINGLE */, NULL), ST_SUCCESS);
    CHECK(io.Information > 0);
    /* Win11 26100 ignores unknown high QueryFlags bits */
    CHECKX(pQDFx(hdir, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12, 0x8000 /* high flag */, NULL), ST_SUCCESS);
    CHECKX(pQDFx((HANDLE)(LONG_PTR)-1, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12, 0x03, NULL), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pQDFx(hdir, NULL, NULL, NULL, (IOSB_ *)guard_page, dbuf, sizeof dbuf, 12, 0x03, NULL), ST_GUARD);

    CHECKX(pNCDx(hdir, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE, 99), ST_INVALID_INFO_CLASS);
    CHECKX(pNCDx((HANDLE)(LONG_PTR)-1, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE, 99), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pNCDx(hdir, NULL, NULL, NULL, (IOSB_ *)guard_page, dbuf, sizeof dbuf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE, 99), ST_GUARD);
    CloseHandle(hdir);

    /* NtQueryInformationByName (FileStatInformation=68, FileStatLxInformation=70, CaseSensitive=71) */
    WCHAR nt_src[MAX_PATH + 16];
    swprintf(nt_src, MAX_PATH + 16, L"\\??\\%s", src_path);
    US_ sus; INIT_US(sus, nt_src);
    OA_ soa; INIT_OA(soa); soa.ObjectName = &sus;
    FILE_STAT_INFO_ fstat;
    memset(&fstat, 0, sizeof fstat);
    CHECKX(pQIBN(&soa, &io, &fstat, sizeof fstat, 68), ST_SUCCESS);
    CHECKX(io.Information, sizeof fstat);
    CHECKX(fstat.EndOfFile, (LONGLONG)strlen(payload));
    CHECK(fstat.FileId != 0 && fstat.NumberOfLinks >= 1);

    FILE_STAT_LX_INFO_ flx;
    memset(&flx, 0, sizeof flx);
    CHECKX(pQIBN(&soa, &io, &flx, sizeof flx, 70), ST_SUCCESS);
    CHECKX(io.Information, sizeof flx);
    CHECK((flx.LxFlags & 0x7) == 0x7);
    ULONG cs_flags = 0xDEAD;
    CHECKX(pQIBN(&soa, &io, &cs_flags, sizeof cs_flags, 71), ST_SUCCESS);
    CHECKX(cs_flags, 0);
    CHECKX(pQIBN(&soa, &io, &fstat, 8, 68), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pQIBN(&soa, &io, &fstat, sizeof fstat, 74), ST_INVALID_INFO_CLASS);
    CHECKX(pQIBN(&soa, &io, &fstat, sizeof fstat, 999), ST_INVALID_INFO_CLASS);
    arm_guard(guard_page);
    CHECKX(pQIBN(&soa, (IOSB_ *)guard_page, &fstat, sizeof fstat, 68), ST_GUARD);

    /* Raw syscall test for NtQueryInformationByName */
    qibn_t rawQIBN = (qibn_t)emit_raw(5, 0x0153, 5);
    memset(&fstat, 0, sizeof fstat);
    CHECKX(rawQIBN(&soa, &io, &fstat, sizeof fstat, 68), ST_SUCCESS);
    CHECKX(fstat.EndOfFile, (LONGLONG)strlen(payload));

    CloseHandle(ev);
    CloseHandle(hf_ro);
    CloseHandle(hf_src);
    CloseHandle(hf_dst);
    DeleteFileW(src_path);
    DeleteFileW(dst_path);
}

/* ---- 6. Proc / Obj / Session / CrossVm / UMS (11 syscalls) ---- */
static void test_proc_obj_session(void)
{
    typedef NTSTATUS (WINAPI *cdox_t)(HANDLE *, ACCESS_MASK, const OA_ *, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *csl_t)(HANDLE *, ACCESS_MASK, const OA_ *, const US_ *);
    typedef NTSTATUS (WINAPI *sisl_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *osess_t)(HANDLE *, ACCESS_MASK, const OA_ *);
    typedef NTSTATUS (WINAPI *ncsess_t)(HANDLE, ULONG, const LONGLONG *, ULONG, ULONG, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *cjs_t)(ULONG, const JOB_SET_ARR_ *, ULONG);
    typedef NTSTATUS (WINAPI *apar_t)(HANDLE *, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *cproc_t)(HANDLE *, ACCESS_MASK, const OA_ *, HANDLE, BOOLEAN, HANDLE, HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *ccve_t)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG, void *, const GUID *);
    typedef NTSTATUS (WINAPI *ccvm_t)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG, const GUID *, const GUID *);
    typedef NTSTATUS (WINAPI *acvm_t)(HANDLE, const LONGLONG *);
    typedef NTSTATUS (WINAPI *ums_t)(void *);

    cdox_t pCDOx = (cdox_t)ntn("CreateDirectoryObjectEx");
    csl_t pCSL = (csl_t)ntn("CreateSymbolicLinkObject");
    sisl_t pSISL = (sisl_t)ntn("SetInformationSymbolicLink");
    osess_t pOSess = (osess_t)ntn("OpenSession");
    ncsess_t pNCSess = (ncsess_t)ntn("NotifyChangeSession");
    cjs_t pCJS = (cjs_t)ntn("CreateJobSet");
    apar_t pAPAR = (apar_t)ntn("AcquireProcessActivityReference");
    cproc_t pCProc = (cproc_t)ntn("CreateProcess");
    ccve_t pCCVE = (ccve_t)ntn("CreateCrossVmEvent");
    ccvm_t pCCVM = (ccvm_t)ntn("CreateCrossVmMutant");
    acvm_t pACVM = (acvm_t)ntn("AcquireCrossVmMutant");
    ums_t pUMS = (ums_t)ntn("UmsThreadYield");

    /* NtCreateDirectoryObjectEx */
    HANDLE d1 = NULL, d2 = NULL;
    US_ d1n; INIT_US(d1n, L"\\BaseNamedObjects\\Wave4Dir1");
    OA_ d1oa; INIT_OA(d1oa); d1oa.ObjectName = &d1n;
    CHECKX(pCDOx(&d1, 0x000F000F, &d1oa, NULL, 0), ST_SUCCESS);
    US_ d2n; INIT_US(d2n, L"\\BaseNamedObjects\\Wave4Dir2");
    OA_ d2oa; INIT_OA(d2oa); d2oa.ObjectName = &d2n;
    CHECKX(pCDOx(&d2, 0x000F000F, &d2oa, d1, 1), ST_SUCCESS);
    CHECKX(pCDOx(&d2, 0x000F000F, &d2oa, d1, 0x80), (NTSTATUS)0xC00000F3u /* STATUS_INVALID_PARAMETER_5 */);
    CHECKX(pCDOx(&d2, 0x000F000F, &d2oa, (HANDLE)(LONG_PTR)-1, 0), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pCDOx((HANDLE *)guard_page, 0x000F000F, &d2oa, NULL, 0), ST_GUARD);
    CloseHandle(d2);
    CloseHandle(d1);

    /* NtSetInformationSymbolicLink */
    HANDLE sl = NULL;
    US_ sln, slt;
    INIT_US(sln, L"\\BaseNamedObjects\\Wave4SymLink");
    INIT_US(slt, L"\\BaseNamedObjects");
    OA_ sloa; INIT_OA(sloa); sloa.ObjectName = &sln;
    CHECKX(pCSL(&sl, 0x000F0003 /* ALL incl SYMBOLIC_LINK_SET=2 */, &sloa, &slt), ST_SUCCESS);
    ULONG ginfo = 1;
    CHECKX(pSISL(sl, 1 /* SymbolicLinkGlobalInformation */, &ginfo, sizeof ginfo), ST_SUCCESS);
    CHECKX(pSISL(sl, 2 /* SymbolicLinkAccessMask */, &ginfo, sizeof ginfo), ST_SUCCESS);
    CHECKX(pSISL(sl, 1, &ginfo, 2), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSISL(sl, 99, &ginfo, sizeof ginfo), ST_INVALID_INFO_CLASS);
    HANDLE sl_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), sl, GetCurrentProcess(), &sl_ro, 1 /* QUERY only */, FALSE, 0));
    CHECKX(pSISL(sl_ro, 1, &ginfo, sizeof ginfo), ST_ACCESS_DENIED);
    CloseHandle(sl_ro);
    arm_guard(guard_page);
    CHECKX(pSISL(sl, 1, guard_page, 4), ST_GUARD);
    CloseHandle(sl);

    /* NtOpenSession + NtNotifyChangeSession */
    HANDLE sh = NULL, sh_ro = NULL;
    US_ sn; INIT_US(sn, L"\\KernelObjects\\Session1");
    OA_ soa; INIT_OA(soa); soa.ObjectName = &sn;
    CHECKX(pOSess(&sh, 0x000F0003 /* SESSION_ALL_ACCESS */, &soa), ST_SUCCESS);
    check_obj_type(sh, L"Session");
    LONGLONG ts = 123456789LL;
    CHECKX(pNCSess(sh, 1, &ts, 1, 2, 1, NULL, 0), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pNCSess(sh, 1, &ts, 99, 2, 1, NULL, 0), ST_INVALID_PARAMETER);
    CHECK(DuplicateHandle(GetCurrentProcess(), sh, GetCurrentProcess(), &sh_ro, 1 /* QUERY only */, FALSE, 0));
    CHECKX(pNCSess(sh_ro, 1, &ts, 1, 2, 1, NULL, 0), ST_ACCESS_DENIED);
    CloseHandle(sh_ro);
    HANDLE sh_z = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), sh, GetCurrentProcess(), &sh_z, 0, FALSE, 0));
    check_granted_access(sh_z, 0);
    CHECKX(pNCSess(sh_z, 1, &ts, 1, 2, 1, NULL, 0), ST_ACCESS_DENIED);
    CloseHandle(sh_z);
    CHECKX(pNCSess((HANDLE)(LONG_PTR)-1, 1, &ts, 1, 2, 1, NULL, 0), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pNCSess(sh, 1, (const LONGLONG *)guard_page, 1, 2, 1, NULL, 0), ST_GUARD);
    CloseHandle(sh);

    /* NtCreateJobSet */
    HANDLE j1 = CreateJobObjectW(NULL, NULL);
    HANDLE j2 = CreateJobObjectW(NULL, NULL);
    CHECK(j1 != NULL && j2 != NULL);
    JOB_SET_ARR_ jsa[2] = { { j1, 1, 0 }, { j2, 2, 0 } };
    CHECKX(pCJS(2, jsa, 0), ST_SUCCESS);
    CHECKX(pCJS(0, jsa, 0), ST_INVALID_PARAMETER);
    CHECKX(pCJS(2, jsa, 1), ST_INVALID_PARAMETER);
    jsa[1].MemberLevel = 0;
    CHECKX(pCJS(2, jsa, 0), ST_INVALID_PARAMETER);
    jsa[1].MemberLevel = 2;
    jsa[1].JobHandle = (HANDLE)(LONG_PTR)-1;
    CHECKX(pCJS(2, jsa, 0), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pCJS(1, (const JOB_SET_ARR_ *)guard_page, 0), ST_GUARD);
    CloseHandle(j2);
    CloseHandle(j1);

    /* NtAcquireProcessActivityReference */
    HANDLE act = NULL, act_z = NULL;
    CHECKX(pAPAR(&act, GetCurrentProcess(), 0), ST_SUCCESS);
    CHECK(act != NULL);
    check_obj_type(act, L"ActivityReference");
    CHECK(DuplicateHandle(GetCurrentProcess(), act, GetCurrentProcess(), &act_z, 0, FALSE, 0));
    check_granted_access(act_z, 0);
    CloseHandle(act_z);
    CloseHandle(act);
    CHECKX(pAPAR(&act, GetCurrentProcess(), 9), ST_INVALID_PARAMETER);
    CHECKX(pAPAR(&act, (HANDLE)(LONG_PTR)-2, 0), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pAPAR((HANDLE *)guard_page, GetCurrentProcess(), 0), ST_GUARD);

    /* NtCreateProcess */
    HANDLE np = NULL;
    CHECKX(pCProc(&np, PROCESS_ALL_ACCESS, NULL, GetCurrentProcess(), FALSE, NULL, NULL, NULL), ST_NOT_SUPPORTED);
    CHECKX(pCProc(&np, PROCESS_ALL_ACCESS, NULL, (HANDLE)(LONG_PTR)-2, FALSE, NULL, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCProc(&np, PROCESS_ALL_ACCESS, NULL, GetCurrentProcess(), FALSE, (HANDLE)(LONG_PTR)-1, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pCProc((HANDLE *)guard_page, PROCESS_ALL_ACCESS, NULL, GetCurrentProcess(), FALSE, NULL, NULL, NULL), ST_GUARD);

    /* CrossVm Event / Mutant / AcquireCrossVmMutant (handle-before-timeout precedence + VMID probe!) */
    GUID g1 = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE cxh = NULL;
    CHECKX(pCCVE(&cxh, EVENT_ALL_ACCESS, NULL, 0, &g1, &g1), ST_NOT_SUPPORTED);
    CHECKX(pCCVE(&cxh, EVENT_ALL_ACCESS, NULL, 0, NULL, NULL), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pCCVE(&cxh, EVENT_ALL_ACCESS, NULL, 0, (void *)guard_page, &g1), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(pCCVE(&cxh, EVENT_ALL_ACCESS, NULL, 0, NULL, (const GUID *)guard_page), ST_GUARD);

    CHECKX(pCCVM(&cxh, MUTEX_ALL_ACCESS, NULL, 0, &g1, &g1), ST_NOT_SUPPORTED);
    CHECKX(pCCVM(&cxh, MUTEX_ALL_ACCESS, NULL, 0, NULL, NULL), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pCCVM(&cxh, MUTEX_ALL_ACCESS, NULL, 0, &g1, (const GUID *)guard_page), ST_GUARD);

    HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
    LONGLONG to = -10000LL;
    CHECKX(pACVM(mx, &to), ST_NOT_SUPPORTED);
    /* Handle validated BEFORE optional timeout! */
    CHECKX(pACVM((HANDLE)(ULONG_PTR)0xDEAD1234, (const LONGLONG *)(ULONG_PTR)0x10), ST_INVALID_HANDLE);
    CHECKX(pACVM((HANDLE)(LONG_PTR)-1, (const LONGLONG *)(ULONG_PTR)0x10), ST_OBJECT_TYPE_MISMATCH);
    arm_guard(guard_page);
    CHECKX(pACVM(mx, (const LONGLONG *)guard_page), ST_GUARD);
    CloseHandle(mx);

    /* NtUmsThreadYield + raw syscall */
    CHECKX(pUMS(NULL), ST_NOT_SUPPORTED);
    ums_t rawUMS = (ums_t)emit_raw(6, 0x01d8, 1);
    CHECKX(rawUMS(NULL), ST_NOT_SUPPORTED);
}

int main(void)
{
    nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL);
    stub_mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    guard_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(stub_mem != NULL && guard_page != NULL);

    test_exports_and_stubs();
    test_alpc_lpc();
    test_eventpair();
    test_enclave();
    test_profile_aux();
    test_file_quota_copy();
    test_proc_obj_session();

    VirtualFree(stub_mem, 0, MEM_RELEASE);
    VirtualFree(guard_page, 0, MEM_RELEASE);

    if (fails) {
        printf("NTDLL_WAVE4_533 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("NTDLL_WAVE4_533 OK\n");
    return 0;
}
