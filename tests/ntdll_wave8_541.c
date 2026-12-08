/*
 * ntdll.dll Wave 8 (Topic 541): final 41 KTM & RegistryTransaction paired Nt* / Zw* syscalls
 * closing ntdll.dll syscall table to 474/474 (100.0%).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA;

#define ST_OK                             ((NTSTATUS)0x00000000)
#define ST_TIMEOUT                        ((NTSTATUS)0x00000102)
#define ST_PENDING                        ((NTSTATUS)0x00000103)
#define ST_OBJECT_NAME_EXISTS             ((NTSTATUS)0x40000000)
#define ST_GUARD_PAGE_VIOLATION           ((NTSTATUS)0x80000001)
#define ST_DATATYPE_MISALIGNMENT          ((NTSTATUS)0x80000002)
#define ST_NO_MORE_ENTRIES                ((NTSTATUS)0x8000001A)
#define ST_INVALID_INFO_CLASS             ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH           ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION               ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE                 ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER              ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED                  ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL               ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH           ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND          ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION          ((NTSTATUS)0xC0000035)
#define ST_HANDLES_CLOSED                 ((NTSTATUS)0xC000012C)
#define ST_TRANSACTION_NOT_ACTIVE         ((NTSTATUS)0xC0190003)
#define ST_TRANSACTION_SUPERIOR_EXISTS    ((NTSTATUS)0xC0190012)
#define ST_TRANSACTION_REQUEST_NOT_VALID  ((NTSTATUS)0xC0190013)
#define ST_TRANSACTION_ALREADY_ABORTED    ((NTSTATUS)0xC0190015)
#define ST_TRANSACTION_ALREADY_COMMITTED  ((NTSTATUS)0xC0190016)
#define ST_ENLISTMENT_NOT_SUPERIOR        ((NTSTATUS)0xC0190033)
#define ST_TRANSACTIONS_NOT_FROZEN        ((NTSTATUS)0xC0190045)
#define ST_TRANSACTION_FREEZE_IN_PROGRESS ((NTSTATUS)0xC0190046)
#define ST_TM_IDENTITY_MISMATCH           ((NTSTATUS)0xC019004A)
#define ST_TRANSACTION_NOT_FOUND          ((NTSTATUS)0xC019004E)
#define ST_ENLISTMENT_NOT_FOUND           ((NTSTATUS)0xC0190050)
#define ST_TRANSACTIONMANAGER_NOT_FOUND   ((NTSTATUS)0xC0190051)
#define ST_TM_RECOVERY_NAME_COLLISION     ((NTSTATUS)0xC0190053)

#define OBJ_INHERIT_          0x00000002u
#define OBJ_CASE_INSENSITIVE_ 0x00000040u
#define OBJ_OPENIF_           0x00000080u

static int fails;
static int checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define CHECKX(v, want, msg) do { checks++; ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d (%s): got %#lx, want %#lx\n", __LINE__, msg, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

static void init_us(USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}
static void init_oa(OA *oa, USTR *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

typedef NTSTATUS (WINAPI *pNtCreateTM)(HANDLE *, ACCESS_MASK, const OA *, const USTR *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenTM)(HANDLE *, ACCESS_MASK, const OA *, const USTR *, const GUID *, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryTM)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetTM)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtRecoverTM)(HANDLE);
typedef NTSTATUS (WINAPI *pNtRenameTM)(const USTR *, const GUID *);
typedef NTSTATUS (WINAPI *pNtRollfwdTM)(HANDLE, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtEnumTxObj)(HANDLE, ULONG, void *, ULONG, ULONG *);

typedef NTSTATUS (WINAPI *pNtCreateRM)(HANDLE *, ACCESS_MASK, HANDLE, const GUID *, const OA *, ULONG, const USTR *);
typedef NTSTATUS (WINAPI *pNtOpenRM)(HANDLE *, ACCESS_MASK, HANDLE, const GUID *, const OA *);
typedef NTSTATUS (WINAPI *pNtQueryRM)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetRM)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtRecoverRM)(HANDLE);
typedef NTSTATUS (WINAPI *pNtGetNotifRM)(HANDLE, void *, ULONG, const LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);
typedef NTSTATUS (WINAPI *pNtRegProto)(HANDLE, const GUID *, ULONG, const void *, ULONG);

typedef NTSTATUS (WINAPI *pNtCreateTx)(HANDLE *, ACCESS_MASK, const OA *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const USTR *);
typedef NTSTATUS (WINAPI *pNtOpenTx)(HANDLE *, ACCESS_MASK, const OA *, const GUID *, HANDLE);
typedef NTSTATUS (WINAPI *pNtCommitTx)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtRollbackTx)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtQueryTx)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetTx)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtFreezeTx)(const LARGE_INTEGER *, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtThawTx)(void);
typedef NTSTATUS (WINAPI *pNtPropComplete)(HANDLE, ULONG, ULONG, const void *);
typedef NTSTATUS (WINAPI *pNtPropFailed)(HANDLE, ULONG, NTSTATUS);

typedef NTSTATUS (WINAPI *pNtCreateEn)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, const OA *, ULONG, ULONG, void *);
typedef NTSTATUS (WINAPI *pNtOpenEn)(HANDLE *, ACCESS_MASK, HANDLE, const GUID *, const OA *);
typedef NTSTATUS (WINAPI *pNtQueryEn)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetEn)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtRecoverEn)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtEnPhase)(HANDLE, const LARGE_INTEGER *);

typedef NTSTATUS (WINAPI *pNtCreateRegTx)(HANDLE *, ACCESS_MASK, const OA *, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenRegTx)(HANDLE *, ACCESS_MASK, const OA *);
typedef NTSTATUS (WINAPI *pNtCommitRegTx)(HANDLE, ULONG);
typedef NTSTATUS (WINAPI *pNtRollbackRegTx)(HANDLE, ULONG);

typedef NTSTATUS (WINAPI *pNtQueryObj)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtCreateKeyTx)(HANDLE *, ACCESS_MASK, const OA *, ULONG, USTR *, ULONG, HANDLE, ULONG *);
typedef NTSTATUS (WINAPI *pNtOpenKeyTx)(HANDLE *, ACCESS_MASK, const OA *, HANDLE);
typedef NTSTATUS (WINAPI *pNtOpenKeyTxEx)(HANDLE *, ACCESS_MASK, const OA *, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtDeleteKey)(HANDLE);

static HMODULE g_nt;
static pNtCreateTM fCreateTM; static pNtOpenTM fOpenTM; static pNtQueryTM fQueryTM; static pNtSetTM fSetTM;
static pNtRecoverTM fRecoverTM; static pNtRenameTM fRenameTM; static pNtRollfwdTM fRollfwdTM; static pNtEnumTxObj fEnumTxObj;
static pNtCreateRM fCreateRM; static pNtOpenRM fOpenRM; static pNtQueryRM fQueryRM; static pNtSetRM fSetRM;
static pNtRecoverRM fRecoverRM; static pNtGetNotifRM fGetNotifRM; static pNtRegProto fRegProto;
static pNtCreateTx fCreateTx; static pNtOpenTx fOpenTx; static pNtCommitTx fCommitTx; static pNtRollbackTx fRollbackTx;
static pNtQueryTx fQueryTx; static pNtSetTx fSetTx; static pNtFreezeTx fFreezeTx; static pNtThawTx fThawTx;
static pNtPropComplete fPropComplete; static pNtPropFailed fPropFailed;
static pNtCreateEn fCreateEn; static pNtOpenEn fOpenEn; static pNtQueryEn fQueryEn; static pNtSetEn fSetEn;
static pNtRecoverEn fRecoverEn;
static pNtEnPhase fPrePrepEn, fPrepEn, fCommitEn, fRollEn, fPrePrepCmp, fPrepCmp, fCommitCmp, fRollCmp, fReadOnlyEn, fSingleReject;
static pNtCreateRegTx fCreateRegTx; static pNtOpenRegTx fOpenRegTx; static pNtCommitRegTx fCommitRegTx; static pNtRollbackRegTx fRollbackRegTx;
static pNtQueryObj fQueryObj;
static pNtCreateKeyTx fCreateKeyTx; static pNtOpenKeyTx fOpenKeyTx; static pNtOpenKeyTxEx fOpenKeyTxEx; static pNtDeleteKey fDeleteKey;

typedef struct {
    const char *base;
    DWORD ssn;
    int argc;
} W8Syscall;

static const W8Syscall W8_ALL[41] = {
    { "CommitComplete", 0x0096, 2 },
    { "CommitEnlistment", 0x0097, 2 },
    { "CommitRegistryTransaction", 0x0098, 2 },
    { "CreateEnlistment", 0x00aa, 8 },
    { "CreateRegistryTransaction", 0x00bd, 4 },
    { "CreateResourceManager", 0x00be, 7 },
    { "CreateTransactionManager", 0x00c8, 6 },
    { "EnumerateTransactionObject", 0x00e2, 5 },
    { "FreezeTransactions", 0x00f0, 2 },
    { "GetNotificationResourceManager", 0x00fb, 7 },
    { "OpenEnlistment", 0x011d, 5 },
    { "OpenRegistryTransaction", 0x012a, 3 },
    { "OpenResourceManager", 0x012b, 5 },
    { "OpenTransaction", 0x0131, 5 },
    { "OpenTransactionManager", 0x0132, 6 },
    { "PrePrepareComplete", 0x0134, 2 },
    { "PrePrepareEnlistment", 0x0135, 2 },
    { "PrepareComplete", 0x0136, 2 },
    { "PrepareEnlistment", 0x0137, 2 },
    { "PropagationComplete", 0x013b, 4 },
    { "PropagationFailed", 0x013c, 3 },
    { "QueryInformationEnlistment", 0x014a, 5 },
    { "QueryInformationResourceManager", 0x014d, 5 },
    { "QueryInformationTransaction", 0x014e, 5 },
    { "QueryInformationTransactionManager", 0x014f, 5 },
    { "ReadOnlyEnlistment", 0x016a, 2 },
    { "RecoverEnlistment", 0x016b, 2 },
    { "RecoverResourceManager", 0x016c, 1 },
    { "RecoverTransactionManager", 0x016d, 1 },
    { "RegisterProtocolAddressInformation", 0x016e, 5 },
    { "RenameTransactionManager", 0x0175, 2 },
    { "RollbackComplete", 0x017f, 2 },
    { "RollbackEnlistment", 0x0180, 2 },
    { "RollbackRegistryTransaction", 0x0181, 2 },
    { "RollforwardTransactionManager", 0x0183, 2 },
    { "SetInformationEnlistment", 0x0198, 4 },
    { "SetInformationResourceManager", 0x019b, 4 },
    { "SetInformationTransaction", 0x019e, 4 },
    { "SetInformationTransactionManager", 0x019f, 4 },
    { "SinglePhaseReject", 0x01b9, 2 },
    { "ThawTransactions", 0x01c4, 0 },
};

static void load_all(void)
{
    g_nt = GetModuleHandleA("ntdll.dll");
    CHECK(g_nt != NULL, "ntdll handle");
#define LD(var, name) var = (typeof(var))GetProcAddress(g_nt, #name); CHECK(var != NULL, "GetProcAddress(%s)", #name)
    LD(fCreateTM, NtCreateTransactionManager);
    LD(fOpenTM, NtOpenTransactionManager);
    LD(fQueryTM, NtQueryInformationTransactionManager);
    LD(fSetTM, NtSetInformationTransactionManager);
    LD(fRecoverTM, NtRecoverTransactionManager);
    LD(fRenameTM, NtRenameTransactionManager);
    LD(fRollfwdTM, NtRollforwardTransactionManager);
    LD(fEnumTxObj, NtEnumerateTransactionObject);

    LD(fCreateRM, NtCreateResourceManager);
    LD(fOpenRM, NtOpenResourceManager);
    LD(fQueryRM, NtQueryInformationResourceManager);
    LD(fSetRM, NtSetInformationResourceManager);
    LD(fRecoverRM, NtRecoverResourceManager);
    LD(fGetNotifRM, NtGetNotificationResourceManager);
    LD(fRegProto, NtRegisterProtocolAddressInformation);

    LD(fCreateTx, NtCreateTransaction);
    LD(fOpenTx, NtOpenTransaction);
    LD(fCommitTx, NtCommitTransaction);
    LD(fRollbackTx, NtRollbackTransaction);
    LD(fQueryTx, NtQueryInformationTransaction);
    LD(fSetTx, NtSetInformationTransaction);
    LD(fFreezeTx, NtFreezeTransactions);
    LD(fThawTx, NtThawTransactions);
    LD(fPropComplete, NtPropagationComplete);
    LD(fPropFailed, NtPropagationFailed);

    LD(fCreateEn, NtCreateEnlistment);
    LD(fOpenEn, NtOpenEnlistment);
    LD(fQueryEn, NtQueryInformationEnlistment);
    LD(fSetEn, NtSetInformationEnlistment);
    LD(fRecoverEn, NtRecoverEnlistment);
    LD(fPrePrepEn, NtPrePrepareEnlistment);
    LD(fPrepEn, NtPrepareEnlistment);
    LD(fCommitEn, NtCommitEnlistment);
    LD(fRollEn, NtRollbackEnlistment);
    LD(fPrePrepCmp, NtPrePrepareComplete);
    LD(fPrepCmp, NtPrepareComplete);
    LD(fCommitCmp, NtCommitComplete);
    LD(fRollCmp, NtRollbackComplete);
    LD(fReadOnlyEn, NtReadOnlyEnlistment);
    LD(fSingleReject, NtSinglePhaseReject);

    LD(fCreateRegTx, NtCreateRegistryTransaction);
    LD(fOpenRegTx, NtOpenRegistryTransaction);
    LD(fCommitRegTx, NtCommitRegistryTransaction);
    LD(fRollbackRegTx, NtRollbackRegistryTransaction);

    LD(fQueryObj, NtQueryObject);
    LD(fCreateKeyTx, NtCreateKeyTransacted);
    LD(fOpenKeyTx, NtOpenKeyTransacted);
    LD(fOpenKeyTxEx, NtOpenKeyTransactedEx);
    LD(fDeleteKey, NtDeleteKey);
#undef LD
}

static void check_obj_type(HANDLE h, const WCHAR *want_type)
{
    BYTE buf[256];
    memset(buf, 0, sizeof buf);
    ULONG rlen = 0;
    NTSTATUS st = fQueryObj(h, 2 /* ObjectTypeInformation */, buf, sizeof buf, &rlen);
    CHECKX(st, ST_OK, "NtQueryObject(ObjectTypeInformation)");
    USTR *us = (USTR *)buf;
    CHECK(us->Buffer != NULL && us->Length == wcslen(want_type) * 2 &&
          memcmp(us->Buffer, want_type, us->Length) == 0, "ObjectTypeName matches %ls", want_type);
}

#ifndef _WIN64
/* i386 stdcall ESP-pop verifier: calls fn(a[0]..a[argc-1]) and verifies ESP advanced by exactly 4*argc bytes */
static NTSTATUS call_stdcall_check_esp(void *fn, int argc, const ULONG *args, int *esp_ok)
{
    ULONG ret = 0;
    int delta = 0;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %[argc], %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%[args], %%ecx, 4)\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%[fn]\n\t"
        "movl %%esp, %%edx\n\t"
        "subl %%esi, %%edx\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(ret), "=&d"(delta)
        : [fn]"r"(fn), [argc]"m"(argc), [args]"r"(args)
        : "ecx", "esi", "memory", "cc"
    );
    *esp_ok = (delta == 0);
    return (NTSTATUS)ret;
}
#endif

static void test_exports_and_stubs(void)
{
    for (int i = 0; i < 41; i++) {
        char ntname[64], zwname[64];
        snprintf(ntname, sizeof ntname, "Nt%s", W8_ALL[i].base);
        snprintf(zwname, sizeof zwname, "Zw%s", W8_ALL[i].base);
        unsigned char *pn = (unsigned char *)GetProcAddress(g_nt, ntname);
        unsigned char *pz = (unsigned char *)GetProcAddress(g_nt, zwname);
        CHECK(pn != NULL && pz != NULL, "pair %s/%s present", ntname, zwname);
#ifdef _WIN64
        CHECK(pn == pz, "%s == %s stub", ntname, zwname);
        if (pn) {
            CHECK(pn[0] == 0x4C && pn[1] == 0x8B && pn[2] == 0xD1 && pn[3] == 0xB8, "%s x64 stub prologue", ntname);
            DWORD ssn = 0; memcpy(&ssn, pn + 4, 4);
            CHECKX(ssn, W8_ALL[i].ssn, ntname);
        }
#else
        /* Verify exact i386 stdcall ESP-pop arity on every single one of the 41 syscalls */
        if (pn) {
            ULONG z[8] = {0, 0, 0, 0, 0, 0, 0, 0};
            /* Avoid calling NtFreezeTransactions(NULL,NULL) leaving frozen state: thaw after if needed */
            int ok = 0;
            NTSTATUS st = call_stdcall_check_esp((void *)pn, W8_ALL[i].argc, z, &ok);
            CHECK(ok, "i386 stdcall ESP-pop for %s (argc=%d)", ntname, W8_ALL[i].argc);
            if (W8_ALL[i].ssn == 0x00f0 && st == ST_OK) fThawTx();
        }
        if (pz) {
            ULONG z[8] = {0, 0, 0, 0, 0, 0, 0, 0};
            int ok = 0;
            NTSTATUS st = call_stdcall_check_esp((void *)pz, W8_ALL[i].argc, z, &ok);
            CHECK(ok, "i386 stdcall ESP-pop for %s (argc=%d)", zwname, W8_ALL[i].argc);
            if (W8_ALL[i].ssn == 0x00f0 && st == ST_OK) fThawTx();
        }
#endif
    }
}

/* Cross-thread wakeup test data */
typedef struct {
    HANDLE tx;
} CommitThreadCtx;

static DWORD WINAPI commit_worker(void *arg)
{
    CommitThreadCtx *c = (CommitThreadCtx *)arg;
    Sleep(30);
    return (DWORD)fCommitTx(c->tx, TRUE);
}

typedef struct {
    HANDLE rm;
    volatile NTSTATUS status;
} CloseWaitCtx;

static DWORD WINAPI close_wait_worker(void *arg)
{
    CloseWaitCtx *c = (CloseWaitCtx *)arg;
    struct { void *key; ULONG notif; LARGE_INTEGER vc; ULONG arglen; } tn;
    ULONG rlen = 0;
    c->status = fGetNotifRM(c->rm, &tn, sizeof tn, NULL, &rlen, 0, 0);
    return 0;
}

static void test_ktm_lifecycle(void)
{
    SetLastError(0x13572468u);

    /* ---- 1. TransactionManager (TM) ---- */
    USTR log_us; init_us(&log_us, L"C:\\ktm_wave8_log1.blf");
    USTR tm_name; init_us(&tm_name, L"\\BaseNamedObjects\\TitaniaW8_TM1");
    OA tm_oa; init_oa(&tm_oa, &tm_name, OBJ_CASE_INSENSITIVE_);

    HANDLE hTM = NULL;
    CHECKX(fCreateTM(&hTM, TRANSACTIONMANAGER_ALL_ACCESS, &tm_oa, &log_us, 0, 0), ST_OK, "NtCreateTransactionManager");
    CHECK(hTM != NULL, "hTM non-NULL");
    check_obj_type(hTM, L"TmTm");

    /* Duplicate log path rejected */
    HANDLE hDup = NULL;
    CHECKX(fCreateTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, NULL, &log_us, 0, 0), ST_TM_RECOVERY_NAME_COLLISION, "dup TM log path");
    /* Volatile + non-empty log path rejected */
    CHECKX(fCreateTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, NULL, &log_us, TRANSACTION_MANAGER_VOLATILE, 0), ST_INVALID_PARAMETER, "volatile + log");
    /* Invalid option bit rejected */
    CHECKX(fCreateTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, NULL, NULL, 0x8000u, 0), ST_INVALID_PARAMETER, "invalid TM opts");
    /* Named collision without OBJ_OPENIF, success with OBJ_OPENIF */
    CHECKX(fCreateTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, &tm_oa, NULL, TRANSACTION_MANAGER_VOLATILE, 0), ST_OBJECT_NAME_COLLISION, "TM name collision");
    tm_oa.Attributes |= OBJ_OPENIF_;
    CHECKX(fCreateTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, &tm_oa, NULL, TRANSACTION_MANAGER_VOLATILE, 0), ST_OBJECT_NAME_EXISTS, "TM OBJ_OPENIF");
    if (hDup) CloseHandle(hDup);

    /* Query TM: all 6 classes (0..5) */
    struct { GUID id; LARGE_INTEGER vclock; } tm_basic;
    ULONG rlen = 0;
    CHECKX(fQueryTM(hTM, 0, NULL, 0, &rlen), ST_BUFFER_TOO_SMALL, "TM Basic size query");
    CHECKX(rlen, sizeof tm_basic, "TM Basic size");
    CHECKX(fQueryTM(hTM, 0, &tm_basic, sizeof tm_basic, &rlen), ST_OK, "TM Basic query");
    CHECK(tm_basic.vclock.QuadPart >= 1, "TM vclock >= 1");

    GUID log_id = {0};
    CHECKX(fQueryTM(hTM, 1, &log_id, sizeof log_id, &rlen), ST_OK, "TM LogInfo");
    CHECKX(rlen, 16, "TM LogInfo len");

    BYTE path_buf[256]; memset(path_buf, 0, sizeof path_buf);
    CHECKX(fQueryTM(hTM, 2, path_buf, 4, &rlen), ST_BUFFER_TOO_SMALL, "TM LogPath size query");
    CHECKX(fQueryTM(hTM, 2, path_buf, sizeof path_buf, &rlen), ST_OK, "TM LogPath query");
    ULONG plen = 0; memcpy(&plen, path_buf, 4);
    CHECKX(plen, log_us.Length, "TM LogPath length");
    CHECK(memcmp(path_buf + 4, log_us.Buffer, plen) == 0, "TM LogPath contents");

    CHECKX(fQueryTM(hTM, 3, NULL, 0, &rlen), ST_OK, "TM OnlineProbe query");

    ULONGLONG lsn = 0x123456789ABCDEF0ull, lsn_out = 0;
    CHECKX(fSetTM(hTM, 4, &lsn, sizeof lsn), ST_OK, "TM SetRecoveryInfo");
    CHECKX(fQueryTM(hTM, 4, &lsn_out, sizeof lsn_out, &rlen), ST_OK, "TM QueryRecoveryInfo");
    CHECK(lsn_out == lsn, "TM LastRecoveredLsn roundtrip");
    CHECKX(fSetTM(hTM, 3, NULL, 0), ST_OK, "TM SetOnlineProbe");
    CHECKX(fSetTM(hTM, 99, &lsn, sizeof lsn), ST_INVALID_INFO_CLASS, "TM Set invalid class");
    CHECKX(fQueryTM(hTM, 99, &lsn_out, sizeof lsn_out, &rlen), ST_INVALID_INFO_CLASS, "TM Query invalid class");

    /* Recover, Rollforward, Rename, OpenTM */
    CHECKX(fRecoverTM(hTM), ST_OK, "NtRecoverTransactionManager");
    LARGE_INTEGER vc = { .QuadPart = 100 };
    CHECKX(fRollfwdTM(hTM, &vc), ST_OK, "NtRollforwardTransactionManager");
    CHECKX(fQueryTM(hTM, 0, &tm_basic, sizeof tm_basic, &rlen), ST_OK, "TM Basic after rollforward");
    CHECK(tm_basic.vclock.QuadPart == 100, "TM vclock rolled forward to 100");

    USTR log2_us; init_us(&log2_us, L"C:\\ktm_wave8_log1_renamed.blf");
    CHECKX(fRenameTM(&log2_us, &tm_basic.id), ST_OK, "NtRenameTransactionManager");
    GUID bogus_guid = { 0xDEADBEEF, 1, 2, {3,4,5,6,7,8,9,10} };
    CHECKX(fRenameTM(&log2_us, &bogus_guid), ST_TRANSACTIONMANAGER_NOT_FOUND, "NtRenameTM unknown GUID");

    HANDLE hTMById = NULL, hTMByLog = NULL, hTMByName = NULL;
    CHECKX(fOpenTM(&hTMById, TRANSACTIONMANAGER_QUERY_INFORMATION, NULL, NULL, &tm_basic.id, 0), ST_OK, "OpenTM by ID");
    CHECKX(fOpenTM(&hTMByLog, TRANSACTIONMANAGER_ALL_ACCESS, NULL, &log2_us, NULL, 0), ST_OK, "OpenTM by renamed log");
    tm_oa.Attributes = OBJ_CASE_INSENSITIVE_;
    CHECKX(fOpenTM(&hTMByName, TRANSACTIONMANAGER_ALL_ACCESS, &tm_oa, NULL, NULL, 0), ST_OK, "OpenTM by NT name");
    /* Identity + mismatched log path rejected */
    CHECKX(fOpenTM(&hDup, TRANSACTIONMANAGER_ALL_ACCESS, NULL, &log_us, &tm_basic.id, 0), ST_TM_IDENTITY_MISMATCH, "OpenTM mismatched log");
    /* Access check on read-only TM handle */
    CHECKX(fRecoverTM(hTMById), ST_ACCESS_DENIED, "RecoverTM denied on query-only handle");
    CHECKX(fSetTM(hTMById, 4, &lsn, sizeof lsn), ST_ACCESS_DENIED, "SetTM denied on query-only handle");
    CloseHandle(hTMById); CloseHandle(hTMByLog); CloseHandle(hTMByName);

    /* ---- 2. ResourceManager (RM) ---- */
    GUID rm_guid = { 0x22334455, 0x6677, 0x8899, {0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x08} };
    USTR rm_desc; init_us(&rm_desc, L"Wave8TestRM");
    HANDLE hRM = NULL, hRM2 = NULL;
    CHECKX(fCreateRM(&hRM, RESOURCEMANAGER_ALL_ACCESS, hTM, &rm_guid, NULL, 0, &rm_desc), ST_OK, "NtCreateResourceManager");
    check_obj_type(hRM, L"TmRm");
    CHECKX(fCreateRM(&hDup, RESOURCEMANAGER_ALL_ACCESS, hTM, &rm_guid, NULL, 0, NULL), ST_OBJECT_NAME_COLLISION, "dup RM GUID");
    CHECKX(fOpenRM(&hRM2, RESOURCEMANAGER_QUERY_INFORMATION, hTM, &rm_guid, NULL), ST_OK, "NtOpenResourceManager");
    CHECKX(fRecoverRM(hRM2), ST_ACCESS_DENIED, "RecoverRM denied on query-only handle");
    CloseHandle(hRM2);

    BYTE rmbuf[256]; memset(rmbuf, 0, sizeof rmbuf);
    CHECKX(fQueryRM(hRM, 0, NULL, 0, &rlen), ST_BUFFER_TOO_SMALL, "RM Basic size query");
    CHECKX(fQueryRM(hRM, 0, rmbuf, sizeof rmbuf, &rlen), ST_OK, "RM Basic query");
    CHECK(memcmp(rmbuf, &rm_guid, 16) == 0, "RM Basic GUID matches");
    ULONG rmdlen = 0; memcpy(&rmdlen, rmbuf + 16, 4);
    CHECKX(rmdlen, rm_desc.Length, "RM Basic desc length");
    CHECK(memcmp(rmbuf + 20, rm_desc.Buffer, rmdlen) == 0, "RM Basic desc text");
    CHECKX(fQueryRM(hRM, 1, rmbuf, sizeof rmbuf, &rlen), ST_INVALID_INFO_CLASS, "RM Query class 1 invalid");

    CHECKX(fRecoverRM(hRM), ST_OK, "NtRecoverResourceManager");

    /* RegisterProtocolAddressInformation + PropagationComplete/Failed */
    GUID proto_id = { 0xCAFEBABE, 1, 2, {9,8,7,6,5,4,3,2} };
    const BYTE proto_info[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CHECKX(fRegProto(hRM, &proto_id, sizeof proto_info, proto_info, 1), ST_OK, "NtRegisterProtocolAddressInformation");
    CHECKX(fRegProto(hRM, &proto_id, sizeof proto_info, proto_info, 0xFF), ST_INVALID_PARAMETER, "RegProto invalid opts");
    CHECKX(fPropComplete(hRM, 42, sizeof proto_info, proto_info), ST_OK, "NtPropagationComplete");
    CHECKX(fPropFailed(hRM, 43, ST_ACCESS_DENIED), ST_OK, "NtPropagationFailed");

    /* ---- 3. Transaction (TX) + Freeze/Thaw ---- */
    USTR tx_desc; init_us(&tx_desc, L"Wave8TxInitial");
    USTR tx_name; init_us(&tx_name, L"\\Transaction\\Wave8NamedTx1");
    OA tx_oa; init_oa(&tx_oa, &tx_name, OBJ_CASE_INSENSITIVE_);
    LARGE_INTEGER tx_to = { .QuadPart = -50000000LL }; /* 5s */
    HANDLE hTx = NULL;
    CHECKX(fCreateTx(&hTx, TRANSACTION_ALL_ACCESS, &tx_oa, NULL, hTM, 0, 2, 1, &tx_to, &tx_desc), ST_OK, "NtCreateTransaction");
    check_obj_type(hTx, L"TmTx");

    /* Oldest transaction on hTM should be hTx */
    struct { GUID id; ULONG state; ULONG outcome; } tx_basic;
    CHECKX(fQueryTx(hTx, 0, &tx_basic, sizeof tx_basic, &rlen), ST_OK, "TX Basic query");
    CHECKX(tx_basic.state, 1, "TX State Normal");
    CHECKX(tx_basic.outcome, 1, "TX Outcome Undetermined");
    GUID oldest = {0};
    CHECKX(fQueryTM(hTM, 5, &oldest, sizeof oldest, &rlen), ST_OK, "TM OldestTransaction");
    CHECK(memcmp(&oldest, &tx_basic.id, 16) == 0, "TM OldestTransaction matches hTx");

    /* OpenTransaction by UOW and by \Transaction\... name */
    HANDLE hTxByUow = NULL, hTxByName = NULL;
    CHECKX(fOpenTx(&hTxByUow, TRANSACTION_QUERY_INFORMATION, NULL, &tx_basic.id, hTM), ST_OK, "NtOpenTransaction by UOW");
    CHECKX(fOpenTx(&hTxByName, TRANSACTION_ALL_ACCESS, &tx_oa, NULL, NULL), ST_OK, "NtOpenTransaction by name");
    CHECKX(fCommitTx(hTxByUow, TRUE), ST_ACCESS_DENIED, "CommitTx denied on query-only handle");
    CloseHandle(hTxByUow); CloseHandle(hTxByName);
    CHECKX(fOpenTx(&hDup, TRANSACTION_ALL_ACCESS, NULL, &bogus_guid, NULL), ST_TRANSACTION_NOT_FOUND, "OpenTx unknown UOW");

    /* SetTransactionInformation (Properties + Bind) & QueryTransactionInformation (Properties) */
    BYTE props_in[128]; memset(props_in, 0, sizeof props_in);
    const WCHAR *new_desc = L"Wave8TxUpdated";
    ULONG new_dlen = (ULONG)(wcslen(new_desc) * 2);
    *(ULONG *)(props_in + 0) = 9;
    *(ULONG *)(props_in + 4) = 5;
    *(int64_t *)(props_in + 8) = -90000000LL;
    *(ULONG *)(props_in + 20) = new_dlen;
    memcpy(props_in + 24, new_desc, new_dlen);
    CHECKX(fSetTx(hTx, 1, props_in, 24 + new_dlen), ST_OK, "NtSetInformationTransaction(Properties)");
    CHECKX(fSetTx(hTx, 4, &hTM, sizeof hTM), ST_OK, "NtSetInformationTransaction(Bind)");

    BYTE props_out[128]; memset(props_out, 0, sizeof props_out);
    CHECKX(fQueryTx(hTx, 1, props_out, sizeof props_out, &rlen), ST_OK, "TX Properties query");
    CHECKX(*(ULONG *)(props_out + 0), 9, "TX iso");
    CHECKX(*(ULONG *)(props_out + 4), 5, "TX iso flags");
    CHECK(*(int64_t *)(props_out + 8) == -90000000LL, "TX timeout 100ns");
    CHECKX(*(ULONG *)(props_out + 20), new_dlen, "TX desc len");
    CHECK(memcmp(props_out + 24, new_desc, new_dlen) == 0, "TX desc text");

    /* Freeze / Thaw state machine */
    CHECKX(fThawTx(), ST_TRANSACTIONS_NOT_FROZEN, "Thaw before Freeze");
    LARGE_INTEGER ft = { .QuadPart = -10000000LL };
    CHECKX(fFreezeTx(&ft, &ft), ST_OK, "NtFreezeTransactions");
    CHECKX(fFreezeTx(NULL, NULL), ST_TRANSACTION_FREEZE_IN_PROGRESS, "double Freeze");
    CHECKX(fThawTx(), ST_OK, "NtThawTransactions");
    CHECKX(fThawTx(), ST_TRANSACTIONS_NOT_FROZEN, "double Thaw");

    /* ---- 4. Enlistments (Superior + Subordinate) + Notifications ---- */
    HANDLE hRM_sup = NULL;
    CHECKX(fCreateRM(&hRM_sup, RESOURCEMANAGER_ALL_ACCESS, hTM, NULL, NULL, 0, NULL), ST_OK, "CreateRM superior");

    HANDLE hEnSup = NULL, hEnSub = NULL;
    void *sup_key = (void *)(ULONG_PTR)0x11112222u;
    void *sub_key = (void *)(ULONG_PTR)0x33334444u;
    CHECKX(fCreateEn(&hEnSup, ENLISTMENT_ALL_ACCESS, hRM_sup, hTx, NULL, ENLISTMENT_SUPERIOR, 0xFFu, sup_key), ST_OK, "CreateEnlistment superior");
    check_obj_type(hEnSup, L"TmEn");
    /* Second superior enlistment on same TX rejected */
    CHECKX(fCreateEn(&hDup, ENLISTMENT_ALL_ACCESS, hRM, hTx, NULL, ENLISTMENT_SUPERIOR, 0xFFu, NULL), ST_TRANSACTION_SUPERIOR_EXISTS, "dup superior enlistment");
    CHECKX(fCreateEn(&hEnSub, ENLISTMENT_ALL_ACCESS, hRM, hTx, NULL, 0, 0xFFu, sub_key), ST_OK, "CreateEnlistment subordinate");

    /* Query TX Enlistments (class 2) and SuperiorEnlistment (class 3) */
    BYTE tx_en_buf[256]; memset(tx_en_buf, 0, sizeof tx_en_buf);
    CHECKX(fQueryTx(hTx, 2, tx_en_buf, sizeof tx_en_buf, &rlen), ST_OK, "TX Enlistments query");
    CHECKX(*(ULONG *)tx_en_buf, 2, "TX has 2 enlistments");

    struct { GUID en_id; GUID rm_id; } sup_pair;
    CHECKX(fQueryTx(hTx, 3, &sup_pair, sizeof sup_pair, &rlen), ST_OK, "TX SuperiorEnlistment query");

    /* Query & Open Enlistment + RecoveryInfo + CRM info + RecoverEnlistment */
    struct { GUID en_id; GUID tx_id; GUID rm_id; } en_basic;
    CHECKX(fQueryEn(hEnSub, 0, &en_basic, sizeof en_basic, &rlen), ST_OK, "EN Basic query");
    CHECK(memcmp(&en_basic.tx_id, &tx_basic.id, 16) == 0 && memcmp(&en_basic.rm_id, &rm_guid, 16) == 0, "EN Basic GUIDs");

    struct { GUID crm_tm; GUID crm_rm; GUID crm_en; } en_crm;
    CHECKX(fQueryEn(hEnSub, 2, &en_crm, sizeof en_crm, &rlen), ST_OK, "EN CRM query");
    CHECK(memcmp(&en_crm.crm_tm, &tm_basic.id, 16) == 0 && memcmp(&en_crm.crm_en, &en_basic.en_id, 16) == 0, "EN CRM GUIDs");

    HANDLE hEnOpen = NULL;
    CHECKX(fOpenEn(&hEnOpen, ENLISTMENT_QUERY_INFORMATION, hRM, &en_basic.en_id, NULL), ST_OK, "NtOpenEnlistment");
    CHECKX(fOpenEn(&hDup, ENLISTMENT_ALL_ACCESS, hRM_sup, &en_basic.en_id, NULL), ST_ENLISTMENT_NOT_FOUND, "OpenEn wrong RM");
    const BYTE rec_blob[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    CHECKX(fSetEn(hEnOpen, 1, rec_blob, sizeof rec_blob), ST_ACCESS_DENIED, "SetEn denied on query-only handle");
    CloseHandle(hEnOpen);

    CHECKX(fSetEn(hEnSub, 1, rec_blob, sizeof rec_blob), ST_OK, "NtSetInformationEnlistment(Recovery)");
    BYTE rec_out[16]; memset(rec_out, 0, sizeof rec_out);
    CHECKX(fQueryEn(hEnSub, 1, NULL, 0, &rlen), ST_BUFFER_TOO_SMALL, "EN Recovery size query");
    CHECKX(rlen, sizeof rec_blob, "EN Recovery size");
    CHECKX(fQueryEn(hEnSub, 1, rec_out, sizeof rec_out, &rlen), ST_OK, "EN Recovery query");
    CHECK(rlen == sizeof rec_blob && memcmp(rec_out, rec_blob, sizeof rec_blob) == 0, "EN Recovery roundtrip");

    void *sub_key2 = (void *)(ULONG_PTR)0x55556666u;
    CHECKX(fRecoverEn(hEnSub, sub_key2), ST_OK, "NtRecoverEnlistment");

    /* Subordinate cannot call superior-only ops */
    CHECKX(fPrePrepEn(hEnSub, NULL), ST_ENLISTMENT_NOT_SUPERIOR, "sub PrePrepareEnlistment rejected");
    CHECKX(fPrepEn(hEnSub, NULL), ST_ENLISTMENT_NOT_SUPERIOR, "sub PrepareEnlistment rejected");
    CHECKX(fCommitEn(hEnSub, NULL), ST_ENLISTMENT_NOT_SUPERIOR, "sub CommitEnlistment rejected");

    /* Full 2PC superior -> subordinate -> complete notification flow! */
    LARGE_INTEGER vc2 = { .QuadPart = 200 };
    CHECKX(fPrePrepEn(hEnSup, &vc2), ST_OK, "NtPrePrepareEnlistment");
    CHECKX(fPrepEn(hEnSup, NULL), ST_OK, "NtPrepareEnlistment");
    CHECKX(fCommitEn(hEnSup, NULL), ST_OK, "NtCommitEnlistment");
    /* Terminal state rejects further ops */
    CHECKX(fCommitEn(hEnSup, NULL), ST_TRANSACTION_REQUEST_NOT_VALID, "double CommitEnlistment rejected");

    /* Dequeue notifications from hRM (should receive PREPREPARE, PREPARE, COMMIT with sub_key2!) */
    struct { void *key; ULONG notif; LARGE_INTEGER vc; ULONG arglen; } tn;
    LARGE_INTEGER zero_to = { .QuadPart = 0 };
    /* Small buffer does NOT pop notification */
    CHECKX(fGetNotifRM(hRM, &tn, 8, &zero_to, &rlen, 0, 0), ST_BUFFER_TOO_SMALL, "GetNotif small buf");
    CHECKX(rlen, sizeof tn, "GetNotif min size");

    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rlen, 0, 0), ST_OK, "GetNotif PREPREPARE");
    CHECK(tn.key == sub_key2 && tn.notif == TRANSACTION_NOTIFY_PREPREPARE && tn.vc.QuadPart == 200, "PREPREPARE payload");

    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rlen, 0, 0), ST_OK, "GetNotif PREPARE");
    CHECK(tn.key == sub_key2 && tn.notif == TRANSACTION_NOTIFY_PREPARE && tn.vc.QuadPart == 201, "PREPARE payload");

    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rlen, 0, 0), ST_OK, "GetNotif COMMIT");
    CHECK(tn.key == sub_key2 && tn.notif == TRANSACTION_NOTIFY_COMMIT && tn.vc.QuadPart == 202, "COMMIT payload");

    /* Queue now empty -> STATUS_TIMEOUT (both zero and short relative timeout) */
    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rlen, 0, 0), ST_TIMEOUT, "GetNotif empty zero timeout");
    LARGE_INTEGER short_to = { .QuadPart = -50000LL }; /* 5 ms */
    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &short_to, &rlen, 0, 0), ST_TIMEOUT, "GetNotif empty 5ms timeout");

    /* Subordinate completions: PrePrepareComplete -> PrepareComplete -> CommitComplete */
    CHECKX(fPrePrepCmp(hEnSub, NULL), ST_OK, "NtPrePrepareComplete");
    CHECKX(fSingleReject(hEnSub, NULL), ST_OK, "NtSinglePhaseReject");
    CHECKX(fPrepCmp(hEnSub, NULL), ST_OK, "NtPrepareComplete");
    CHECKX(fCommitCmp(hEnSub, NULL), ST_OK, "NtCommitComplete");
    CHECKX(fCommitCmp(hEnSub, NULL), ST_TRANSACTION_REQUEST_NOT_VALID, "CommitComplete on committed EN");
    /* Verify superior RM received *_COMPLETE notifications */
    ULONG seen_complete = 0;
    while (fGetNotifRM(hRM_sup, &tn, sizeof tn, &zero_to, &rlen, 0, 0) == ST_OK)
        seen_complete |= tn.notif;
    CHECK((seen_complete & (TRANSACTION_NOTIFY_PREPREPARE_COMPLETE | TRANSACTION_NOTIFY_PREPARE_COMPLETE | TRANSACTION_NOTIFY_COMMIT_COMPLETE)) ==
          (TRANSACTION_NOTIFY_PREPREPARE_COMPLETE | TRANSACTION_NOTIFY_PREPARE_COMPLETE | TRANSACTION_NOTIFY_COMMIT_COMPLETE),
          "superior RM received PrePrepare/Prepare/CommitComplete notifications (got %#lx)", (unsigned long)seen_complete);

    /* Rollback + ReadOnlyEnlistment + Cross-thread wakeup + Async IOCP delivery */
    HANDLE hTx2 = NULL, hEnRoll = NULL, hEnRO = NULL;
    CHECKX(fCreateTx(&hTx2, TRANSACTION_ALL_ACCESS, NULL, NULL, hTM, 0, 0, 0, NULL, NULL), ST_OK, "CreateTx2");
    CHECKX(fCreateEn(&hEnRoll, ENLISTMENT_ALL_ACCESS, hRM, hTx2, NULL, 0, TRANSACTION_NOTIFY_ROLLBACK, (void *)(ULONG_PTR)0x7777u), ST_OK, "CreateEnRoll");
    CHECKX(fCreateEn(&hEnRO, ENLISTMENT_ALL_ACCESS, hRM, hTx2, NULL, 0, TRANSACTION_NOTIFY_ROLLBACK, (void *)(ULONG_PTR)0x8888u), ST_OK, "CreateEnRO");
    CHECKX(fReadOnlyEn(hEnRO, NULL), ST_OK, "NtReadOnlyEnlistment");
    CHECKX(fReadOnlyEn(hEnRO, NULL), ST_TRANSACTION_REQUEST_NOT_VALID, "double ReadOnlyEnlistment");
    CHECKX(fRollEn(hEnRoll, NULL), ST_OK, "NtRollbackEnlistment");
    /* Enlistment already rolled back -> terminal; create another for RollbackComplete */
    HANDLE hTx3 = NULL, hEnRC = NULL;
    CHECKX(fCreateTx(&hTx3, TRANSACTION_ALL_ACCESS, NULL, NULL, hTM, 0, 0, 0, NULL, NULL), ST_OK, "CreateTx3");
    CHECKX(fCreateEn(&hEnRC, ENLISTMENT_ALL_ACCESS, hRM, hTx3, NULL, 0, TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, (void *)(ULONG_PTR)0x9999u), ST_OK, "CreateEnRC");
    CHECKX(fRollCmp(hEnRC, NULL), ST_OK, "NtRollbackComplete");
    CHECKX(fRollCmp(hEnRC, NULL), ST_TRANSACTION_REQUEST_NOT_VALID, "double RollbackComplete");

    /* Drain hRM queue */
    while (fGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rlen, 0, 0) == ST_OK) {}

    /* Cross-thread timed wait wakeup on hRM when worker commits hTx4 */
    HANDLE hTx4 = NULL, hEnWake = NULL;
    CHECKX(fCreateTx(&hTx4, TRANSACTION_ALL_ACCESS, NULL, NULL, hTM, 0, 0, 0, NULL, NULL), ST_OK, "CreateTx4");
    CHECKX(fCreateEn(&hEnWake, ENLISTMENT_ALL_ACCESS, hRM, hTx4, NULL, 0, TRANSACTION_NOTIFY_COMMIT, (void *)(ULONG_PTR)0xABCDu), ST_OK, "CreateEnWake");
    CommitThreadCtx wctx = { hTx4 };
    HANDLE wt = CreateThread(NULL, 0, commit_worker, &wctx, 0, NULL);
    CHECK(wt != NULL, "worker thread created");
    LARGE_INTEGER wait_to = { .QuadPart = -50000000LL }; /* 5s */
    memset(&tn, 0, sizeof tn);
    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, &wait_to, &rlen, 0, 0), ST_OK, "cross-thread GetNotif woke");
    CHECK(tn.key == (void *)(ULONG_PTR)0xABCDu && tn.notif == TRANSACTION_NOTIFY_COMMIT, "cross-thread COMMIT notif");
    if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }

    /* Async IOCP delivery via NtSetInformationResourceManager(ResourceManagerCompletionInformation) */
    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, NULL, &rlen, 1, 0x5555u), ST_INVALID_PARAMETER, "async GetNotif without IOCP");
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "IOCP created");
    struct { HANDLE port; ULONG_PTR key; } rm_comp = { iocp, (ULONG_PTR)0xBEEFu };
    CHECKX(fSetRM(hRM, 1, &rm_comp, sizeof rm_comp), ST_OK, "NtSetInformationResourceManager(CompletionInfo)");
    HANDLE hTx5 = NULL, hEnAsync = NULL;
    CHECKX(fCreateTx(&hTx5, TRANSACTION_ALL_ACCESS, NULL, NULL, hTM, 0, 0, 0, NULL, NULL), ST_OK, "CreateTx5");
    CHECKX(fCreateEn(&hEnAsync, ENLISTMENT_ALL_ACCESS, hRM, hTx5, NULL, 0, TRANSACTION_NOTIFY_COMMIT, (void *)(ULONG_PTR)0xDEADu), ST_OK, "CreateEnAsync");
    memset(&tn, 0, sizeof tn);
    ULONG async_rlen = 0;
    CHECKX(fGetNotifRM(hRM, &tn, sizeof tn, NULL, &async_rlen, 1, (ULONG_PTR)0x7788u), ST_PENDING, "async GetNotif pending");
    CHECKX(fCommitTx(hTx5, TRUE), ST_OK, "CommitTx5 triggers async IOCP");
    DWORD iocp_bytes = 0; ULONG_PTR iocp_key = 0; OVERLAPPED *iocp_ov = NULL;
    CHECK(GetQueuedCompletionStatus(iocp, &iocp_bytes, &iocp_key, &iocp_ov, 2000), "IOCP dequeued RM notification");
    CHECK(iocp_key == (ULONG_PTR)0xBEEFu && iocp_ov == (OVERLAPPED *)(ULONG_PTR)0x7788u &&
          iocp_bytes == sizeof tn && tn.key == (void *)(ULONG_PTR)0xDEADu && tn.notif == TRANSACTION_NOTIFY_COMMIT,
          "IOCP async notification payload matches");
    CloseHandle(iocp);

    /* ---- 5. NtEnumerateTransactionObject (pagination across all 4 types) ---- */
    struct { GUID last; ULONG count; GUID ids[1]; } cur1; /* capacity = 1 GUID -> forces multi-page pagination! */
    memset(&cur1, 0, sizeof cur1);
    int tx_seen = 0;
    for (;;) {
        NTSTATUS est = fEnumTxObj(hTM, 0 /* KTMOBJECT_TRANSACTION */, &cur1, sizeof cur1, &rlen);
        if (est == ST_NO_MORE_ENTRIES) break;
        CHECKX(est, ST_OK, "EnumTxObj TX page");
        CHECKX(cur1.count, 1, "EnumTxObj page count=1");
        tx_seen++;
        if (tx_seen > 50) break;
    }
    CHECK(tx_seen >= 5, "EnumTxObj enumerated >= 5 transactions on hTM (got %d)", tx_seen);

    /* Enumerate TMs (root must be NULL) */
    memset(&cur1, 0, sizeof cur1);
    CHECKX(fEnumTxObj(hTM, 1 /* KTMOBJECT_TRANSACTION_MANAGER */, &cur1, sizeof cur1, &rlen), ST_INVALID_PARAMETER, "EnumTM with non-NULL root");
    int tm_seen = 0;
    while (fEnumTxObj(NULL, 1, &cur1, sizeof cur1, &rlen) == ST_OK) { tm_seen++; if (tm_seen > 50) break; }
    CHECK(tm_seen >= 1, "EnumTM found >= 1 TM");

    /* Enumerate RMs on hTM */
    memset(&cur1, 0, sizeof cur1);
    int rm_seen = 0;
    while (fEnumTxObj(hTM, 2 /* KTMOBJECT_RESOURCE_MANAGER */, &cur1, sizeof cur1, &rlen) == ST_OK) { rm_seen++; if (rm_seen > 50) break; }
    CHECK(rm_seen == 2, "EnumRM found 2 RMs on hTM (got %d)", rm_seen);

    /* Enumerate Enlistments on hTx */
    memset(&cur1, 0, sizeof cur1);
    int en_seen = 0;
    while (fEnumTxObj(hTx, 3 /* KTMOBJECT_ENLISTMENT */, &cur1, sizeof cur1, &rlen) == ST_OK) { en_seen++; if (en_seen > 50) break; }
    CHECK(en_seen == 2, "EnumEn found 2 enlistments on hTx (got %d)", en_seen);

    /* Invalid QueryType & small buffer */
    CHECKX(fEnumTxObj(NULL, 4, &cur1, sizeof cur1, &rlen), ST_INVALID_PARAMETER, "EnumTxObj invalid type");
    CHECKX(fEnumTxObj(NULL, 0, &cur1, 16, &rlen), ST_BUFFER_TOO_SMALL, "EnumTxObj small buf");

    /* M1: closing last RM handle unblocks thread blocked in untimed NtGetNotificationResourceManager
     * AND cancels queued async waiters on the bound IOCP with STATUS_HANDLES_CLOSED */
    {
        HANDLE hRMClose = NULL;
        CHECKX(fCreateRM(&hRMClose, RESOURCEMANAGER_ALL_ACCESS, hTM, NULL, NULL, 0, NULL), ST_OK, "M1 CreateRM");
        CloseWaitCtx cw = { hRMClose, 0x77777777 };
        HANDLE wt2 = CreateThread(NULL, 0, close_wait_worker, &cw, 0, NULL);
        CHECK(wt2 != NULL, "M1 waiter thread");
        Sleep(30);
        CHECK(CloseHandle(hRMClose), "M1 CloseHandle(hRMClose)");
        CHECK(WaitForSingleObject(wt2, 3000) == WAIT_OBJECT_0, "M1 waiter thread unblocked on RM close");
        CHECKX(cw.status, ST_HANDLES_CLOSED, "M1 blocked GetNotif returned STATUS_HANDLES_CLOSED");
        if (wt2) CloseHandle(wt2);

        /* Async waiter cancelled on RM close */
        HANDLE hRMAsync = NULL;
        HANDLE iocp2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECKX(fCreateRM(&hRMAsync, RESOURCEMANAGER_ALL_ACCESS, hTM, NULL, NULL, 0, NULL), ST_OK, "M1 async CreateRM");
        struct { HANDLE port; ULONG_PTR key; } rc2 = { iocp2, (ULONG_PTR)0x4321u };
        CHECKX(fSetRM(hRMAsync, 1, &rc2, sizeof rc2), ST_OK, "M1 async SetRM IOCP");
        ULONG ar = 0;
        CHECKX(fGetNotifRM(hRMAsync, &tn, sizeof tn, NULL, &ar, 1, (ULONG_PTR)0x9876u), ST_PENDING, "M1 async pending");
        CHECK(CloseHandle(hRMAsync), "M1 CloseHandle(hRMAsync)");
        DWORD abytes = 0; ULONG_PTR akey = 0; OVERLAPPED *aov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp2, &abytes, &akey, &aov, 2000);
        CHECK(!gq && akey == (ULONG_PTR)0x4321u && aov == (OVERLAPPED *)(ULONG_PTR)0x9876u, "M1 async waiter cancelled via IOCP");
        CloseHandle(iocp2);
    }

    /* M3 & m4: ktmw32!SetResourceManagerCompletionPort validates IOCP & binds r->iocp_obj;
     * ktmw32!SetTransactionInformation syncs timeout_100ns for NtQueryInformationTransaction */
    {
        HMODULE ktm = LoadLibraryA("ktmw32.dll");
        CHECK(ktm != NULL, "load ktmw32.dll");
        if (ktm) {
            typedef BOOL (WINAPI *srmcp_t)(HANDLE, HANDLE, ULONG_PTR);
            typedef BOOL (WINAPI *stxi_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
            srmcp_t pSetRMCP = (srmcp_t)GetProcAddress(ktm, "SetResourceManagerCompletionPort");
            stxi_t pSetTxI = (stxi_t)GetProcAddress(ktm, "SetTransactionInformation");
            CHECK(pSetRMCP && pSetTxI, "ktmw32 exports");
            if (pSetRMCP && pSetTxI) {
                HANDLE hRM3 = NULL, iocp3 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
                HANDLE badEv = CreateEventA(NULL, FALSE, FALSE, NULL);
                CHECKX(fCreateRM(&hRM3, RESOURCEMANAGER_ALL_ACCESS, hTM, NULL, NULL, 0, NULL), ST_OK, "M3 CreateRM");
                CHECK(!pSetRMCP(hRM3, badEv, 0x11u) && GetLastError() == ERROR_INVALID_HANDLE, "M3 SetRMCP rejects Event");
                CHECK(pSetRMCP(hRM3, iocp3, (ULONG_PTR)0xCAFEu), "M3 SetRMCP accepts IOCP");
                HANDLE hTx6 = NULL, hEn6 = NULL;
                CHECKX(fCreateTx(&hTx6, TRANSACTION_ALL_ACCESS, NULL, NULL, hTM, 0, 0, 0, NULL, NULL), ST_OK, "M3 CreateTx6");
                CHECK(pSetTxI(hTx6, 3, 4, 2500, (LPWSTR)L"KtmWin32Sync"), "m4 ktmw32 SetTransactionInformation");
                BYTE p6[128]; memset(p6, 0, sizeof p6);
                CHECKX(fQueryTx(hTx6, 1, p6, sizeof p6, &rlen), ST_OK, "m4 NtQueryTx after ktmw32 SetTxInfo");
                CHECK(*(int64_t *)(p6 + 8) == -25000000LL, "m4 timeout_100ns synced to -25000000");
                CHECKX(fCreateEn(&hEn6, ENLISTMENT_ALL_ACCESS, hRM3, hTx6, NULL, 0, TRANSACTION_NOTIFY_COMMIT, (void *)(ULONG_PTR)0x4242u), ST_OK, "M3 CreateEn6");
                ULONG ar3 = 0;
                memset(&tn, 0, sizeof tn);
                CHECKX(fGetNotifRM(hRM3, &tn, sizeof tn, NULL, &ar3, 1, (ULONG_PTR)0x3131u), ST_PENDING, "M3 async pending after ktmw32 SetRMCP");
                CHECKX(fCommitTx(hTx6, TRUE), ST_OK, "M3 CommitTx6");
                DWORD b3 = 0; ULONG_PTR k3 = 0; OVERLAPPED *ov3 = NULL;
                CHECK(GetQueuedCompletionStatus(iocp3, &b3, &k3, &ov3, 2000) && k3 == (ULONG_PTR)0xCAFEu &&
                      ov3 == (OVERLAPPED *)(ULONG_PTR)0x3131u && tn.key == (void *)(ULONG_PTR)0x4242u, "M3 IOCP delivery via ktmw32 SetRMCP");
                CloseHandle(hEn6); CloseHandle(hTx6); CloseHandle(hRM3); CloseHandle(badEv); CloseHandle(iocp3);
                SetLastError(0x13572468u); /* restore sentinel after Win32 ktmw32 calls */
            }
        }
    }

    /* m5: case-insensitive KTM directory name match + non-dir RootDirectory without ObjectName rejected */
    {
        HANDLE ev_root = CreateEventA(NULL, FALSE, FALSE, NULL);
        SetLastError(0x13572468u);
        USTR tx_lower; init_us(&tx_lower, L"\\transaction\\wave8namedtx1");
        OA tx_lower_oa; init_oa(&tx_lower_oa, &tx_lower, OBJ_CASE_INSENSITIVE_);
        HANDLE hTxCI = NULL;
        CHECKX(fOpenTx(&hTxCI, TRANSACTION_QUERY_INFORMATION, &tx_lower_oa, NULL, NULL), ST_OK, "m5 case-insensitive \\Transaction\\ open");
        if (hTxCI) CloseHandle(hTxCI);
        OA bad_root_oa; init_oa(&bad_root_oa, NULL, 0);
        bad_root_oa.RootDirectory = ev_root;
        HANDLE hBad = NULL;
        CHECKX(fCreateTM(&hBad, TRANSACTIONMANAGER_ALL_ACCESS, &bad_root_oa, NULL, TRANSACTION_MANAGER_VOLATILE, 0), ST_OBJECT_TYPE_MISMATCH, "m5 non-dir RootDirectory without ObjectName");
        CHECKX(GetLastError(), 0x13572468u, "LastError preserved across KTM Nt* syscalls");
        CloseHandle(ev_root);
    }

    CloseHandle(hEnAsync); CloseHandle(hTx5);
    CloseHandle(hEnWake); CloseHandle(hTx4);
    CloseHandle(hEnRC); CloseHandle(hTx3);
    CloseHandle(hEnRO); CloseHandle(hEnRoll); CloseHandle(hTx2);
    CloseHandle(hEnSub); CloseHandle(hEnSup); CloseHandle(hTx);
    CloseHandle(hRM_sup); CloseHandle(hRM); CloseHandle(hTM);
}

static void test_registry_transactions(void)
{
    SetLastError(0x24681357u);

    USTR rtx_name; init_us(&rtx_name, L"\\BaseNamedObjects\\TitaniaW8_RegTx1");
    OA rtx_oa; init_oa(&rtx_oa, &rtx_name, OBJ_CASE_INSENSITIVE_);

    HANDLE hRtx = NULL, hRtx2 = NULL, hDup = NULL;
    CHECKX(fCreateRegTx(&hRtx, TRANSACTION_ALL_ACCESS, &rtx_oa, 1), ST_INVALID_PARAMETER, "CreateRegTx nonzero opts");
    CHECKX(fCreateRegTx(&hRtx, TRANSACTION_ALL_ACCESS, &rtx_oa, 0), ST_OK, "NtCreateRegistryTransaction");
    CHECK(hRtx != NULL, "hRtx non-NULL");
    check_obj_type(hRtx, L"RegistryTransaction");

    /* Collision without OBJ_OPENIF, exists with OBJ_OPENIF */
    CHECKX(fCreateRegTx(&hDup, TRANSACTION_ALL_ACCESS, &rtx_oa, 0), ST_OBJECT_NAME_COLLISION, "RegTx collision");
    rtx_oa.Attributes |= OBJ_OPENIF_;
    CHECKX(fCreateRegTx(&hDup, TRANSACTION_ALL_ACCESS, &rtx_oa, 0), ST_OBJECT_NAME_EXISTS, "RegTx OBJ_OPENIF");
    if (hDup) CloseHandle(hDup);

    /* OpenRegistryTransaction */
    rtx_oa.Attributes = OBJ_CASE_INSENSITIVE_;
    CHECKX(fOpenRegTx(&hRtx2, TRANSACTION_QUERY_INFORMATION, &rtx_oa), ST_OK, "NtOpenRegistryTransaction");
    CHECKX(fCommitRegTx(hRtx2, 0), ST_ACCESS_DENIED, "CommitRegTx denied on query-only handle");
    CHECKX(fRollbackRegTx(hRtx2, 0), ST_ACCESS_DENIED, "RollbackRegTx denied on query-only handle");
    CloseHandle(hRtx2);

    USTR missing_us; init_us(&missing_us, L"\\BaseNamedObjects\\TitaniaW8_NoSuchRegTx");
    OA missing_oa; init_oa(&missing_oa, &missing_us, OBJ_CASE_INSENSITIVE_);
    CHECKX(fOpenRegTx(&hDup, TRANSACTION_ALL_ACCESS, &missing_oa), ST_OBJECT_NAME_NOT_FOUND, "OpenRegTx missing");

    /* Cross-type mismatch: RegistryTransaction != KTM Transaction */
    CHECKX(fCommitTx(hRtx, TRUE), ST_OBJECT_TYPE_MISMATCH, "NtCommitTransaction rejects RegistryTransaction");
    HANDLE hKtmTx = NULL;
    CHECKX(fCreateTx(&hKtmTx, TRANSACTION_ALL_ACCESS, NULL, NULL, NULL, 0, 0, 0, NULL, NULL), ST_OK, "CreateTx for cross-type");
    CHECKX(fCommitRegTx(hKtmTx, 0), ST_OBJECT_TYPE_MISMATCH, "NtCommitRegistryTransaction rejects KTM TX");
    CHECKX(fRollbackRegTx(hKtmTx, 0), ST_OBJECT_TYPE_MISMATCH, "NtRollbackRegistryTransaction rejects KTM TX");

    /* Transacted Registry Keys work with BOTH RegistryTransaction AND KTM Transaction */
    USTR key_us; init_us(&key_us, L"\\Registry\\User\\.Default\\Software\\TitaniaW8TxKey");
    /* Use HKEY_CURRENT_USER via open handle as RootDirectory so it's isolated to HKCU */
    HKEY hkcu = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &hkcu) == ERROR_SUCCESS, "open HKCU\\Software");
    if (hkcu) {
        USTR sub_us; init_us(&sub_us, L"TitaniaWave8TransactedKey");
        OA koa; init_oa(&koa, &sub_us, OBJ_CASE_INSENSITIVE_);
        koa.RootDirectory = hkcu;
        HANDLE hk1 = NULL, hk2 = NULL, hk3 = NULL;
        ULONG disp = 0;
        CHECKX(fCreateKeyTx(&hk1, KEY_ALL_ACCESS, &koa, 0, NULL, REG_OPTION_VOLATILE, hRtx, &disp), ST_OK, "NtCreateKeyTransacted with RegistryTransaction");
        CHECKX(fOpenKeyTx(&hk2, KEY_READ, &koa, hRtx), ST_OK, "NtOpenKeyTransacted with RegistryTransaction");
        CHECKX(fOpenKeyTxEx(&hk3, KEY_READ, &koa, 0, hKtmTx), ST_OK, "NtOpenKeyTransactedEx with KTM TX");
        /* M2: committed/rolled-back KTM TX and RegistryTransaction rejected with STATUS_TRANSACTION_NOT_ACTIVE */
        HANDLE hKtmDone = NULL, hRtxDone = NULL, hkBad = NULL;
        CHECKX(fCreateTx(&hKtmDone, TRANSACTION_ALL_ACCESS, NULL, NULL, NULL, 0, 0, 0, NULL, NULL), ST_OK, "M2 CreateTx");
        CHECKX(fCommitTx(hKtmDone, TRUE), ST_OK, "M2 CommitTx");
        CHECKX(fCreateKeyTx(&hkBad, KEY_ALL_ACCESS, &koa, 0, NULL, REG_OPTION_VOLATILE, hKtmDone, &disp), ST_TRANSACTION_NOT_ACTIVE, "M2 CreateKeyTx rejects committed KTM TX");
        CHECKX(fOpenKeyTx(&hkBad, KEY_READ, &koa, hKtmDone), ST_TRANSACTION_NOT_ACTIVE, "M2 OpenKeyTx rejects committed KTM TX");
        CHECKX(fOpenKeyTxEx(&hkBad, KEY_READ, &koa, 0, hKtmDone), ST_TRANSACTION_NOT_ACTIVE, "M2 OpenKeyTxEx rejects committed KTM TX");
        CloseHandle(hKtmDone);
        CHECKX(fCreateRegTx(&hRtxDone, TRANSACTION_ALL_ACCESS, NULL, 0), ST_OK, "M2 CreateRegTx");
        CHECKX(fRollbackRegTx(hRtxDone, 0), ST_OK, "M2 RollbackRegTx");
        CHECKX(fCreateKeyTx(&hkBad, KEY_ALL_ACCESS, &koa, 0, NULL, REG_OPTION_VOLATILE, hRtxDone, &disp), ST_TRANSACTION_NOT_ACTIVE, "M2 CreateKeyTx rejects aborted RegTx");
        CHECKX(fOpenKeyTx(&hkBad, KEY_READ, &koa, hRtxDone), ST_TRANSACTION_NOT_ACTIVE, "M2 OpenKeyTx rejects aborted RegTx");
        CloseHandle(hRtxDone);
        if (hk3) CloseHandle(hk3);
        if (hk2) CloseHandle(hk2);
        if (hk1) { fDeleteKey(hk1); CloseHandle(hk1); }
        RegCloseKey(hkcu);
    }
    CloseHandle(hKtmTx);

    /* Commit & Rollback RegistryTransaction state machine */
    CHECKX(fCommitRegTx(hRtx, 1), ST_INVALID_PARAMETER, "CommitRegTx nonzero flags");
    CHECKX(fCommitRegTx(hRtx, 0), ST_OK, "NtCommitRegistryTransaction");
    CHECKX(fCommitRegTx(hRtx, 0), ST_TRANSACTION_ALREADY_COMMITTED, "CommitRegTx twice");
    CHECKX(fRollbackRegTx(hRtx, 0), ST_TRANSACTION_ALREADY_COMMITTED, "RollbackRegTx after commit");
    CloseHandle(hRtx);

    HANDLE hRtxRoll = NULL;
    CHECKX(fCreateRegTx(&hRtxRoll, TRANSACTION_ALL_ACCESS, NULL, 0), ST_OK, "CreateRegTx unnamed");
    CHECKX(fRollbackRegTx(hRtxRoll, 1), ST_INVALID_PARAMETER, "RollbackRegTx nonzero flags");
    CHECKX(fRollbackRegTx(hRtxRoll, 0), ST_OK, "NtRollbackRegistryTransaction");
    CHECKX(fRollbackRegTx(hRtxRoll, 0), ST_TRANSACTION_ALREADY_ABORTED, "RollbackRegTx twice");
    CHECKX(fCommitRegTx(hRtxRoll, 0), ST_TRANSACTION_ALREADY_ABORTED, "CommitRegTx after rollback");
    CloseHandle(hRtxRoll);

    CHECKX(GetLastError(), 0x24681357u, "LastError preserved across RegistryTransaction syscalls");
}

static void test_probes_and_handles(void)
{
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE bad = (HANDLE)(ULONG_PTR)0x7FFFFFF0u;
    HANDLE pseudo = GetCurrentProcess();

    /* Invalid, pseudo, and wrong-type handles */
    CHECKX(fRecoverTM(bad), ST_INVALID_HANDLE, "RecoverTM invalid handle");
    CHECKX(fRecoverTM(pseudo), ST_OBJECT_TYPE_MISMATCH, "RecoverTM pseudo handle");
    CHECKX(fRecoverTM(ev), ST_OBJECT_TYPE_MISMATCH, "RecoverTM Event handle");
    CHECKX(fRecoverRM(ev), ST_OBJECT_TYPE_MISMATCH, "RecoverRM Event handle");
    CHECKX(fRecoverEn(ev, NULL), ST_OBJECT_TYPE_MISMATCH, "RecoverEn Event handle");
    CHECKX(fCommitCmp(bad, NULL), ST_INVALID_HANDLE, "CommitComplete invalid handle");
    CHECKX(fCommitCmp(ev, NULL), ST_OBJECT_TYPE_MISMATCH, "CommitComplete Event handle");
    CHECKX(fCommitRegTx(bad, 0), ST_INVALID_HANDLE, "CommitRegTx invalid handle");
    CHECKX(fCommitRegTx(pseudo, 0), ST_OBJECT_TYPE_MISMATCH, "CommitRegTx pseudo handle");
    CHECKX(fCommitRegTx(ev, 0), ST_OBJECT_TYPE_MISMATCH, "CommitRegTx Event handle");

    /* Alignment, PAGE_NOACCESS, PAGE_GUARD, odd UNICODE_STRING length */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(pages + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);

        /* Misaligned pointers -> STATUS_DATATYPE_MISALIGNMENT (checked BEFORE PAGE_GUARD!) */
        CHECKX(fCreateTM((HANDLE *)(pages + 1), TRANSACTIONMANAGER_ALL_ACCESS, NULL, NULL, 0, 0), ST_DATATYPE_MISALIGNMENT, "CreateTM misaligned out");
        CHECKX(fCreateRegTx((HANDLE *)(pages + 8193), TRANSACTION_ALL_ACCESS, NULL, 0), ST_DATATYPE_MISALIGNMENT, "CreateRegTx misaligned on guard");
        CHECKX(fFreezeTx((LARGE_INTEGER *)(pages + 1), NULL), ST_DATATYPE_MISALIGNMENT, "FreezeTx misaligned timeout");
        CHECKX(fRollfwdTM(ev, (LARGE_INTEGER *)(pages + 1)), ST_DATATYPE_MISALIGNMENT, "RollfwdTM misaligned vclock before handle");
        CHECKX(fCommitCmp(ev, (LARGE_INTEGER *)(pages + 2)), ST_DATATYPE_MISALIGNMENT, "CommitComplete misaligned vclock");

        /* PAGE_NOACCESS -> STATUS_ACCESS_VIOLATION */
        CHECKX(fCreateTM((HANDLE *)(pages + 4096), TRANSACTIONMANAGER_ALL_ACCESS, NULL, NULL, 0, 0), ST_ACCESS_VIOLATION, "CreateTM PAGE_NOACCESS");
        CHECKX(fFreezeTx((LARGE_INTEGER *)(pages + 4096), NULL), ST_ACCESS_VIOLATION, "FreezeTx PAGE_NOACCESS");
        CHECKX(fRenameTM((USTR *)(pages + 4096), (GUID *)pages), ST_ACCESS_VIOLATION, "RenameTM PAGE_NOACCESS");

        /* PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION (consumes guard bit once) */
        CHECKX(fFreezeTx((LARGE_INTEGER *)(pages + 8192), NULL), ST_GUARD_PAGE_VIOLATION, "FreezeTx PAGE_GUARD");
        /* Re-arm guard page and test output handle write probe */
        VirtualProtect(pages + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        CHECKX(fCreateRegTx((HANDLE *)(pages + 8192), TRANSACTION_ALL_ACCESS, NULL, 0), ST_GUARD_PAGE_VIOLATION, "CreateRegTx PAGE_GUARD");

        /* Odd UNICODE_STRING.Length -> STATUS_INVALID_PARAMETER */
        WCHAR buf[8] = L"abc";
        USTR odd_us = { 3, 16, buf };
        HANDLE hTM = NULL;
        CHECKX(fCreateTM(&hTM, TRANSACTIONMANAGER_ALL_ACCESS, NULL, &odd_us, 0, 0), ST_INVALID_PARAMETER, "CreateTM odd Length");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    CloseHandle(ev);
}

static void test_direct_syscalls(void)
{
    unsigned char *code = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL, "RWX scratch alloc");
    if (!code) return;

#ifdef _WIN64
    /* Raw x64 syscall stub: mov r10, rcx; mov eax, SSN; syscall; ret */
    unsigned char tmpl[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    DWORD ssn_crtx = 0x00bd, ssn_cmrtx = 0x0098, ssn_frz = 0x00f0, ssn_thaw = 0x01c4;
    memcpy(code + 0, tmpl, sizeof tmpl); memcpy(code + 4, &ssn_crtx, 4);
    memcpy(code + 32, tmpl, sizeof tmpl); memcpy(code + 36, &ssn_cmrtx, 4);
    memcpy(code + 64, tmpl, sizeof tmpl); memcpy(code + 68, &ssn_frz, 4);
    memcpy(code + 96, tmpl, sizeof tmpl); memcpy(code + 100, &ssn_thaw, 4);
    FlushInstructionCache(GetCurrentProcess(), code, 128);

    HANDLE rtx = NULL;
    CHECKX(((pNtCreateRegTx)(code + 0))(&rtx, TRANSACTION_ALL_ACCESS, NULL, 0), ST_OK, "raw x64 syscall NtCreateRegistryTransaction");
    CHECKX(((pNtCommitRegTx)(code + 32))(rtx, 0), ST_OK, "raw x64 syscall NtCommitRegistryTransaction");
    if (rtx) CloseHandle(rtx);
    CHECKX(((pNtFreezeTx)(code + 64))(NULL, NULL), ST_OK, "raw x64 syscall NtFreezeTransactions");
    CHECKX(((pNtThawTx)(code + 96))(), ST_OK, "raw x64 syscall NtThawTransactions");
#else
    /* Raw i386 WOW64 stub: mov eax, SSN; call dword ptr fs:[0xC0]; ret 4*argc */
    unsigned char tmpl[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    DWORD ssn_crtx = 0x00bd, ssn_cmrtx = 0x0098, ssn_frz = 0x00f0, ssn_thaw = 0x01c4;
    memcpy(code + 0, tmpl, sizeof tmpl); memcpy(code + 1, &ssn_crtx, 4); code[13] = 16;
    memcpy(code + 32, tmpl, sizeof tmpl); memcpy(code + 33, &ssn_cmrtx, 4); code[45] = 8;
    memcpy(code + 64, tmpl, sizeof tmpl); memcpy(code + 65, &ssn_frz, 4); code[77] = 8;
    memcpy(code + 96, tmpl, sizeof tmpl); memcpy(code + 97, &ssn_thaw, 4); code[109] = 0;
    FlushInstructionCache(GetCurrentProcess(), code, 128);

    HANDLE rtx = NULL;
    CHECKX(((pNtCreateRegTx)(code + 0))(&rtx, TRANSACTION_ALL_ACCESS, NULL, 0), ST_OK, "raw i386 WOW64 NtCreateRegistryTransaction");
    CHECKX(((pNtCommitRegTx)(code + 32))(rtx, 0), ST_OK, "raw i386 WOW64 NtCommitRegistryTransaction");
    if (rtx) CloseHandle(rtx);
    CHECKX(((pNtFreezeTx)(code + 64))(NULL, NULL), ST_OK, "raw i386 WOW64 NtFreezeTransactions");
    CHECKX(((pNtThawTx)(code + 96))(), ST_OK, "raw i386 WOW64 NtThawTransactions");
#endif
    VirtualFree(code, 0, MEM_RELEASE);
}

int main(void)
{
    load_all();
    test_exports_and_stubs();
    test_ktm_lifecycle();
    test_registry_transactions();
    test_probes_and_handles();
    test_direct_syscalls();
    if (fails) {
        printf("NTDLL_WAVE8_541 FAILED (%d/%d checks failed)\n", fails, checks);
        return 1;
    }
    printf("NTDLL_WAVE8_541 OK (%d checks)\n", checks);
    return 0;
}
