/*
 * Bug Hunt 48 P0/P1 ValidAccessMask, GENERIC_MAPPING, unlabeled-SD, SACL, & remote token MIC parity:
 *   - H48-VA-02: Unlabeled-SD early-return bypasses removed on Session (NtOpenSession),
 *                Partition (NtOpenPartition / NtCreatePartition OBJ_OPENIF + MemoryPartition0),
 *                CpuPartition (NtOpenCpuPartition), and WNF (wnf_check_access).
 *   - H48-VA-03: TpWorkerFactory GR/GW/GX/GA/ValidAccessMask, ALPC Port tt_port_rights GW/GX,
 *                Directory/SymbolicLink/Session SYNCHRONIZE rejection & SymbolicLink 0xF0003,
 *                Reserve & Partition 0x0F0003 (no SYNCHRONIZE), KTM SACL preservation & SeSecurityPrivilege.
 *   - H48-VA-04: WindowStation/Desktop SACL NO_WRITE_UP, pure-SACL opens, unlabeled SYNCHRONIZE /
 *                restricted / anonymous validation; OpenProcessToken remote MIC (<2 imp, IMP_ANONYMOUS, SACL).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_OK_             ((NTSTATUS_)0x00000000L)
#define ST_NAME_EXISTS_    ((NTSTATUS_)0x40000000L)
#define ST_ACCESS_DENIED_  ((NTSTATUS_)0xC0000022L)
#define ST_PRIV_NOT_HELD_  ((NTSTATUS_)0xC0000061L)
#define ST_INFO_MISMATCH_  ((NTSTATUS_)0xC0000004L)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef struct {
    ULONG Flags, MaxMessageLength, MemoryBandwidth, MaxPoolUsage, MaxSectionSize, MaxViewSize, MaxTotalSectionSize, DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PA_;

typedef struct {
    USTR_ TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} OTI_;

typedef NTSTATUS_ (WINAPI *pNtOpenSession)(HANDLE *, ACCESS_MASK, const OA_ *);
#ifdef _WIN64
typedef NTSTATUS_ (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateCpuPartition)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
#else
typedef NTSTATUS_ (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateCpuPartition)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG, ULONG);
#endif
typedef NTSTATUS_ (WINAPI *pNtOpenPartition)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenCpuPartition)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *, const USTR_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtAlpcCreatePort)(HANDLE *, const OA_ *, const ALPC_PA_ *);
typedef NTSTATUS_ (WINAPI *pNtAllocateReserveObject)(HANDLE *, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateTransaction)(HANDLE *, ACCESS_MASK, const OA_ *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const USTR_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenTransaction)(HANDLE *, ACCESS_MASK, const OA_ *, const GUID *, HANDLE);
typedef NTSTATUS_ (WINAPI *pNtCreateTransactionManager)(HANDLE *, ACCESS_MASK, const OA_ *, const USTR_ *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateRegistryTransaction)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateWnfStateName)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
typedef NTSTATUS_ (WINAPI *pNtQueryWnfStateData)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtUpdateWnfStateData)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtDeleteWnfStateName)(const uint64_t *);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void init_us(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs, void *sd)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

static NTSTATUS_ call_create_partition(pNtCreatePartition fn, HANDLE parent, HANDLE *out, ACCESS_MASK acc, const OA_ *oa)
{
#ifdef _WIN64
    return fn(parent, out, acc, oa, 0);
#else
    return fn(parent, out, acc, oa);
#endif
}

static NTSTATUS_ call_create_cpu_partition(pNtCreateCpuPartition fn, HANDLE *out, ACCESS_MASK acc, const OA_ *oa)
{
#ifdef _WIN64
    return fn(out, acc, oa, 0);
#else
    return fn(out, acc, oa, 0, 0);
#endif
}

static BOOL set_tok_il(HANDLE tok, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY auth = { { 0, 0, 0, 0, 0, 16 } };
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&auth, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(sid));
    DWORD e = GetLastError();
    FreeSid(sid);
    SetLastError(e);
    return ok;
}

static BOOL set_tok_priv(HANDLE tok, DWORD luid_low, BOOL enable)
{
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = luid_low;
    tp.Privileges[0].Luid.HighPart = 0;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    SetLastError(0);
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    return ok && GetLastError() == ERROR_SUCCESS;
}

static DWORD query_granted(pNtQueryObject fQry, HANDLE h)
{
    ULONG ob[14] = { 0 };
    ULONG rl = 0;
    if (fQry(h, 0 /* ObjectBasicInformation */, ob, sizeof ob, &rl) != ST_OK_) return 0xFFFFFFFFu;
    return ob[1];
}

static HANDLE make_low_imp_token(BOOL enable_sec_priv)
{
    HANDLE pt = NULL, lt = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &pt) || !pt) return NULL;
    if (!DuplicateTokenEx(pt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &lt)) {
        CloseHandle(pt);
        return NULL;
    }
    CloseHandle(pt);
    if (!set_tok_il(lt, 0x1000 /* Low IL */)) {
        CloseHandle(lt);
        return NULL;
    }
    if (enable_sec_priv) (void)set_tok_priv(lt, 8 /* SeSecurityPrivilege */, TRUE);
    return lt;
}

/* ================================================================== 1. ObjectTypesInformation */
static void test_object_type_masks(HMODULE nt)
{
    pNtQueryObject fQry = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(fQry != NULL, "NtQueryObject export");
    if (!fQry) return;

    ULONG need = 0;
    NTSTATUS_ st = fQry(NULL, 3 /* ObjectTypesInformation */, NULL, 0, &need);
    CHECK(st == ST_INFO_MISMATCH_ && need > 64, "ObjectTypesInformation size query st=0x%08lx need=%lu", (unsigned long)st, (unsigned long)need);
    BYTE *buf = (BYTE *)calloc(1, need + 256);
    CHECK(buf != NULL, "alloc OTI buf");
    if (!buf) return;
    st = fQry(NULL, 3, buf, need + 256, &need);
    CHECK(st == ST_OK_, "ObjectTypesInformation st=0x%08lx", (unsigned long)st);

    if (st == ST_OK_) {
        ULONG count = *(const ULONG *)buf;
        size_t off = sizeof(void *);
        int seen_wf = 0, seen_sym = 0, seen_part = 0, seen_io_res = 0, seen_apc_res = 0, seen_alpc = 0;
        for (ULONG i = 0; i < count && off + sizeof(OTI_) <= need; i++) {
            const OTI_ *t = (const OTI_ *)(buf + off);
            if (t->TypeName.Buffer && t->TypeName.Length) {
                WCHAR nm[64] = { 0 };
                size_t ch = t->TypeName.Length / sizeof(WCHAR);
                if (ch >= 64) ch = 63;
                memcpy(nm, t->TypeName.Buffer, ch * sizeof(WCHAR));
                if (wcscmp(nm, L"TpWorkerFactory") == 0) {
                    seen_wf = 1;
                    CHECK(t->GenericMapping.GenericRead == 0x00020008u &&
                          t->GenericMapping.GenericWrite == 0x00020037u &&
                          t->GenericMapping.GenericExecute == 0x00020000u &&
                          t->GenericMapping.GenericAll == 0x000F003Fu &&
                          t->ValidAccessMask == 0x000F003Fu,
                          "TpWorkerFactory GR=0x%lx GW=0x%lx GX=0x%lx GA=0x%lx V=0x%lx",
                          (unsigned long)t->GenericMapping.GenericRead, (unsigned long)t->GenericMapping.GenericWrite,
                          (unsigned long)t->GenericMapping.GenericExecute, (unsigned long)t->GenericMapping.GenericAll,
                          (unsigned long)t->ValidAccessMask);
                } else if (wcscmp(nm, L"SymbolicLink") == 0) {
                    seen_sym = 1;
                    CHECK(t->GenericMapping.GenericRead == 0x00020001u &&
                          t->GenericMapping.GenericWrite == 0x00020002u &&
                          t->GenericMapping.GenericExecute == 0x00020001u &&
                          t->GenericMapping.GenericAll == 0x000F0003u &&
                          t->ValidAccessMask == 0x000F0003u,
                          "SymbolicLink GR=0x%lx GW=0x%lx GX=0x%lx GA=0x%lx V=0x%lx",
                          (unsigned long)t->GenericMapping.GenericRead, (unsigned long)t->GenericMapping.GenericWrite,
                          (unsigned long)t->GenericMapping.GenericExecute, (unsigned long)t->GenericMapping.GenericAll,
                          (unsigned long)t->ValidAccessMask);
                } else if (wcscmp(nm, L"Partition") == 0) {
                    seen_part = 1;
                    CHECK(t->GenericMapping.GenericAll == 0x000F0003u && t->ValidAccessMask == 0x000F0003u,
                          "Partition GA=0x%lx V=0x%lx", (unsigned long)t->GenericMapping.GenericAll, (unsigned long)t->ValidAccessMask);
                } else if (wcscmp(nm, L"IoCompletionReserve") == 0) {
                    seen_io_res = 1;
                    CHECK(t->GenericMapping.GenericAll == 0x000F0003u && t->ValidAccessMask == 0x000F0003u,
                          "IoCompletionReserve GA=0x%lx V=0x%lx", (unsigned long)t->GenericMapping.GenericAll, (unsigned long)t->ValidAccessMask);
                } else if (wcscmp(nm, L"UserApcReserve") == 0) {
                    seen_apc_res = 1;
                    CHECK(t->GenericMapping.GenericAll == 0x000F0003u && t->ValidAccessMask == 0x000F0003u,
                          "UserApcReserve GA=0x%lx V=0x%lx", (unsigned long)t->GenericMapping.GenericAll, (unsigned long)t->ValidAccessMask);
                } else if (wcscmp(nm, L"ALPC Port") == 0) {
                    seen_alpc = 1;
                    CHECK(t->GenericMapping.GenericRead == 0x00020001u &&
                          t->GenericMapping.GenericWrite == 0x00010001u &&
                          t->GenericMapping.GenericExecute == 0x00000000u &&
                          t->GenericMapping.GenericAll == 0x001F0001u &&
                          t->ValidAccessMask == 0x001F0001u,
                          "ALPC Port GR=0x%lx GW=0x%lx GX=0x%lx GA=0x%lx V=0x%lx",
                          (unsigned long)t->GenericMapping.GenericRead, (unsigned long)t->GenericMapping.GenericWrite,
                          (unsigned long)t->GenericMapping.GenericExecute, (unsigned long)t->GenericMapping.GenericAll,
                          (unsigned long)t->ValidAccessMask);
                }
            }
            size_t step = sizeof(OTI_) + t->TypeName.MaximumLength;
            step = (step + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
            off += step;
        }
        CHECK(seen_wf && seen_sym && seen_part && seen_io_res && seen_apc_res && seen_alpc,
              "seen types wf=%d sym=%d part=%d iores=%d apcres=%d alpc=%d",
              seen_wf, seen_sym, seen_part, seen_io_res, seen_apc_res, seen_alpc);
    }
    free(buf);
}

/* ================================================================== 2. Unlabeled-SD & SYNCHRONIZE (Session/Partition/CpuPartition/Dir/Sym/ALPC/Reserve) */
static void test_unlabeled_and_sync(HMODULE nt)
{
    pNtOpenSession fOpenSess = (pNtOpenSession)(void *)GetProcAddress(nt, "NtOpenSession");
    pNtCreatePartition fCreatePart = (pNtCreatePartition)(void *)GetProcAddress(nt, "NtCreatePartition");
    pNtOpenPartition fOpenPart = (pNtOpenPartition)(void *)GetProcAddress(nt, "NtOpenPartition");
    pNtCreateCpuPartition fCreateCpu = (pNtCreateCpuPartition)(void *)GetProcAddress(nt, "NtCreateCpuPartition");
    pNtOpenCpuPartition fOpenCpu = (pNtOpenCpuPartition)(void *)GetProcAddress(nt, "NtOpenCpuPartition");
    pNtCreateDirectoryObject fCreateDir = (pNtCreateDirectoryObject)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject fOpenDir = (pNtOpenDirectoryObject)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtCreateSymbolicLinkObject fCreateSym = (pNtCreateSymbolicLinkObject)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtOpenSymbolicLinkObject fOpenSym = (pNtOpenSymbolicLinkObject)(void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    pNtAlpcCreatePort fAlpcCreate = (pNtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAllocateReserveObject fAllocRes = (pNtAllocateReserveObject)(void *)GetProcAddress(nt, "NtAllocateReserveObject");
    pNtQueryObject fQry = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(fOpenSess && fCreatePart && fOpenPart && fCreateCpu && fOpenCpu &&
          fCreateDir && fOpenDir && fCreateSym && fOpenSym && fAlpcCreate && fAllocRes && fQry, "ntdll exports");
    if (!fOpenSess || !fCreatePart || !fOpenPart || !fCreateCpu || !fOpenCpu ||
        !fCreateDir || !fOpenDir || !fCreateSym || !fOpenSym || !fAlpcCreate || !fAllocRes || !fQry) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR part_buf[96], cpu_buf[96];
    _snwprintf(part_buf, 96, L"\\BaseNamedObjects\\H48Part_%lu", (unsigned long)pid);
    _snwprintf(cpu_buf, 96, L"\\BaseNamedObjects\\H48CpuPart_%lu", (unsigned long)pid);

    USTR_ us_sess, us_syspart, us_part, us_cpu, us_bno, us_sym, us_tgt;
    init_us(&us_sess, L"\\KernelObjects\\Session1");
    init_us(&us_syspart, L"\\KernelObjects\\MemoryPartition0");
    init_us(&us_part, part_buf);
    init_us(&us_cpu, cpu_buf);
    init_us(&us_bno, L"\\BaseNamedObjects");
    init_us(&us_sym, L"\\??\\C:");
    init_us(&us_tgt, L"\\BaseNamedObjects");

    OA_ oa_sess, oa_syspart, oa_part, oa_part_openif, oa_cpu, oa_bno, oa_sym, oa_anon;
    init_oa(&oa_sess, &us_sess, 0x40, NULL);
    init_oa(&oa_syspart, &us_syspart, 0x40, NULL);
    init_oa(&oa_part, &us_part, 0x40, NULL);
    init_oa(&oa_part_openif, &us_part, 0x40 | 0x80 /* OBJ_OPENIF */, NULL);
    init_oa(&oa_cpu, &us_cpu, 0x40, NULL);
    init_oa(&oa_bno, &us_bno, 0x40, NULL);
    init_oa(&oa_sym, &us_sym, 0x40, NULL);
    init_oa(&oa_anon, NULL, 0, NULL);

    /* Create unlabeled named Partition and CpuPartition */
    HANDLE hPartOwner = NULL, hCpuOwner = NULL;
    CHECK(call_create_partition(fCreatePart, NULL, &hPartOwner, 0x000F0003u, &oa_part) == ST_OK_ && hPartOwner, "create unlabeled Partition");
    CHECK(call_create_cpu_partition(fCreateCpu, &hCpuOwner, 0x001F0003u, &oa_cpu) == ST_OK_ && hCpuOwner, "create unlabeled CpuPartition");

    /* SYNCHRONIZE rejection on Directory / SymbolicLink / Session / Partition opens */
    HANDLE h = NULL;
    CHECK(fOpenDir(&h, 1 | SYNCHRONIZE, &oa_bno) == ST_ACCESS_DENIED_ && !h, "NtOpenDirectoryObject rejects SYNCHRONIZE");
    CHECK(fOpenSym(&h, 1 | SYNCHRONIZE, &oa_sym) == ST_ACCESS_DENIED_ && !h, "NtOpenSymbolicLinkObject rejects SYNCHRONIZE");
    CHECK(fOpenSess(&h, 1 | SYNCHRONIZE, &oa_sess) == ST_ACCESS_DENIED_ && !h, "NtOpenSession rejects SYNCHRONIZE");
    CHECK(fOpenPart(&h, 1 | SYNCHRONIZE, &oa_syspart) == ST_ACCESS_DENIED_ && !h, "NtOpenPartition(sys) rejects SYNCHRONIZE");
    CHECK(fOpenPart(&h, 1 | SYNCHRONIZE, &oa_part) == ST_ACCESS_DENIED_ && !h, "NtOpenPartition(named) rejects SYNCHRONIZE");
    CHECK(fOpenPart(&h, 0, &oa_part) == ST_ACCESS_DENIED_ && !h, "NtOpenPartition(0) denied");

    /* Create Dir/Sym with QUERY|SYNCHRONIZE succeeds and strips SYNCHRONIZE from GrantedAccess */
    CHECK(fCreateDir(&h, 1 | SYNCHRONIZE, &oa_anon) == ST_OK_ && h, "NtCreateDirectoryObject(QUERY|SYNC)");
    if (h) {
        DWORD ga = query_granted(fQry, h);
        CHECK((ga & SYNCHRONIZE) == 0 && (ga & 1) == 1, "Dir create stripped SYNC ga=0x%08lx", (unsigned long)ga);
        CloseHandle(h); h = NULL;
    }
    CHECK(fCreateSym(&h, 1 | SYNCHRONIZE, &oa_anon, &us_tgt) == ST_OK_ && h, "NtCreateSymbolicLinkObject(QUERY|SYNC)");
    if (h) {
        DWORD ga = query_granted(fQry, h);
        CHECK((ga & SYNCHRONIZE) == 0 && (ga & 1) == 1, "Sym create stripped SYNC ga=0x%08lx", (unsigned long)ga);
        CloseHandle(h); h = NULL;
    }

    /* Partition ACCESS_SYSTEM_SECURITY without privilege -> STATUS_PRIVILEGE_NOT_HELD (not swallowed!) */
    CHECK(fOpenPart(&h, ACCESS_SYSTEM_SECURITY | 1, &oa_part) == ST_PRIV_NOT_HELD_ && !h, "OpenPartition SACL no priv");
    CHECK(call_create_partition(fCreatePart, NULL, &h, ACCESS_SYSTEM_SECURITY | 1, &oa_part_openif) == ST_PRIV_NOT_HELD_ && !h,
          "CreatePartition(OPENIF) SACL no priv");

    /* < 2 impersonation must be denied on unlabeled Session / Partition / CpuPartition */
    SECURITY_IMPERSONATION_LEVEL lvls[2] = { SecurityIdentification, SecurityAnonymous };
    for (int i = 0; i < 2; i++) {
        CHECK(ImpersonateSelf(lvls[i]), "ImpersonateSelf(%d)", (int)lvls[i]);
        CHECK(fOpenSess(&h, 1, &oa_sess) == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenSession denied", (int)lvls[i]);
        CHECK(fOpenPart(&h, 1, &oa_syspart) == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenPartition(sys) denied", (int)lvls[i]);
        CHECK(fOpenPart(&h, 1, &oa_part) == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenPartition(named) denied", (int)lvls[i]);
        CHECK(call_create_partition(fCreatePart, NULL, &h, 1, &oa_part_openif) == ST_ACCESS_DENIED_ && !h,
              "lvl=%d CreatePartition(OPENIF) denied", (int)lvls[i]);
        CHECK(fOpenCpu(&h, 1, &oa_cpu) == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenCpuPartition denied", (int)lvls[i]);
        CHECK(RevertToSelf(), "RevertToSelf");
    }

    /* Low-IL impersonation must enforce default Medium-IL NO_WRITE_UP on unlabeled Session / Partition / CpuPartition */
    HANDLE low = make_low_imp_token(FALSE);
    CHECK(low != NULL, "make_low_imp_token");
    if (low) {
        CHECK(ImpersonateLoggedOnUser(low), "Impersonate Low-IL");

        /* Session */
        CHECK(fOpenSess(&h, 1, &oa_sess) == ST_OK_ && h, "Low-IL OpenSession(QUERY) allowed");
        if (h) { CloseHandle(h); h = NULL; }
        CHECK(fOpenSess(&h, 2, &oa_sess) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenSession(MODIFY) denied");
        CHECK(fOpenSess(&h, GENERIC_WRITE, &oa_sess) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenSession(GW) denied");
        CHECK(fOpenSess(&h, 0x000F0003u, &oa_sess) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenSession(ALL) denied");
        CHECK(fOpenSess(&h, MAXIMUM_ALLOWED, &oa_sess) == ST_OK_ && h, "Low-IL OpenSession(MAX) allowed");
        if (h) {
            DWORD ga = query_granted(fQry, h);
            CHECK((ga & (DELETE | WRITE_DAC | WRITE_OWNER | 2 | SYNCHRONIZE)) == 0 && (ga & 1) == 1,
                  "Low-IL Session MAX ga=0x%08lx", (unsigned long)ga);
            CloseHandle(h); h = NULL;
        }

        /* Partition (MemoryPartition0 + named + OPENIF) */
        CHECK(fOpenPart(&h, 1, &oa_syspart) == ST_OK_ && h, "Low-IL OpenPartition(sys, QUERY) allowed");
        if (h) { CloseHandle(h); h = NULL; }
        CHECK(fOpenPart(&h, 2, &oa_syspart) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenPartition(sys, MODIFY) denied");
        CHECK(fOpenPart(&h, 2, &oa_part) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenPartition(named, MODIFY) denied");
        CHECK(call_create_partition(fCreatePart, NULL, &h, 2, &oa_part_openif) == ST_ACCESS_DENIED_ && !h,
              "Low-IL CreatePartition(OPENIF, MODIFY) denied");
        CHECK(fOpenPart(&h, MAXIMUM_ALLOWED, &oa_part) == ST_OK_ && h, "Low-IL OpenPartition(MAX) allowed");
        if (h) {
            DWORD ga = query_granted(fQry, h);
            CHECK((ga & (DELETE | WRITE_DAC | WRITE_OWNER | 2 | SYNCHRONIZE)) == 0 && (ga & 1) == 1,
                  "Low-IL Partition MAX ga=0x%08lx", (unsigned long)ga);
            CloseHandle(h); h = NULL;
        }

        /* CpuPartition */
        CHECK(fOpenCpu(&h, 1, &oa_cpu) == ST_OK_ && h, "Low-IL OpenCpuPartition(QUERY) allowed");
        if (h) { CloseHandle(h); h = NULL; }
        CHECK(fOpenCpu(&h, 2, &oa_cpu) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenCpuPartition(MODIFY) denied");
        CHECK(fOpenCpu(&h, GENERIC_WRITE, &oa_cpu) == ST_ACCESS_DENIED_ && !h, "Low-IL OpenCpuPartition(GW) denied");

        CHECK(RevertToSelf(), "RevertToSelf low");
        CloseHandle(low);
    }

    /* Reserve objects: GrantedAccess = 0x000F0003 (no SYNCHRONIZE) */
    for (ULONG rtype = 0; rtype <= 1; rtype++) {
        HANDLE hr = NULL;
        CHECK(fAllocRes(&hr, NULL, rtype) == ST_OK_ && hr, "NtAllocateReserveObject(%lu)", (unsigned long)rtype);
        if (hr) {
            DWORD ga = query_granted(fQry, hr);
            CHECK(ga == 0x000F0003u, "Reserve(%lu) ga=0x%08lx (want 0x000F0003)", (unsigned long)rtype, (unsigned long)ga);
            CloseHandle(hr);
        }
    }

    /* ALPC Port tt_port_rights: GW=0x00010001 (DELETE|PORT_CONNECT), GX=0 */
    ALPC_PA_ pa;
    memset(&pa, 0, sizeof pa);
    pa.MaxMessageLength = 256;
    HANDLE hp = NULL;
    CHECK(fAlpcCreate(&hp, NULL, &pa) == ST_OK_ && hp, "NtAlpcCreatePort anon");
    if (hp) {
        HANDLE hw = NULL, hx = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hp, GetCurrentProcess(), &hw, GENERIC_WRITE, FALSE, 0) && hw, "Dup ALPC GW");
        if (hw) {
            DWORD ga = query_granted(fQry, hw);
            CHECK(ga == 0x00010001u, "ALPC GW ga=0x%08lx (want 0x00010001)", (unsigned long)ga);
            CloseHandle(hw);
        }
        CHECK(DuplicateHandle(GetCurrentProcess(), hp, GetCurrentProcess(), &hx, GENERIC_EXECUTE, FALSE, 0) && hx, "Dup ALPC GX");
        if (hx) {
            DWORD ga = query_granted(fQry, hx);
            CHECK(ga == 0x00000000u, "ALPC GX ga=0x%08lx (want 0)", (unsigned long)ga);
            CloseHandle(hx);
        }
        CloseHandle(hp);
    }

    if (hCpuOwner) CloseHandle(hCpuOwner);
    if (hPartOwner) CloseHandle(hPartOwner);
}

/* ================================================================== 3. KTM SACL & SeSecurityPrivilege */
static void test_ktm_sacl(HMODULE nt)
{
    pNtCreateTransaction fCrTx = (pNtCreateTransaction)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pNtOpenTransaction fOpTx = (pNtOpenTransaction)(void *)GetProcAddress(nt, "NtOpenTransaction");
    pNtCreateTransactionManager fCrTm = (pNtCreateTransactionManager)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pNtCreateRegistryTransaction fCrRtx = (pNtCreateRegistryTransaction)(void *)GetProcAddress(nt, "NtCreateRegistryTransaction");
    pNtQueryObject fQry = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(fCrTx && fOpTx && fCrTm && fCrRtx && fQry, "KTM exports");
    if (!fCrTx || !fOpTx || !fCrTm || !fCrRtx || !fQry) return;

    HANDLE h = NULL;
    /* Without SeSecurityPrivilege enabled: create with ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD */
    CHECK(fCrTx(&h, 0x001F003Fu | ACCESS_SYSTEM_SECURITY, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == ST_PRIV_NOT_HELD_ && !h,
          "NtCreateTransaction SACL without priv");
    CHECK(fCrTm(&h, 0x000F003Fu | ACCESS_SYSTEM_SECURITY, NULL, NULL, 1, 0) == ST_PRIV_NOT_HELD_ && !h,
          "NtCreateTransactionManager SACL without priv");
    CHECK(fCrRtx(&h, 0x001F003Fu | ACCESS_SYSTEM_SECURITY, NULL, 0) == ST_PRIV_NOT_HELD_ && !h,
          "NtCreateRegistryTransaction SACL without priv");

    /* Enable SeSecurityPrivilege on process token and verify SACL preservation on create & open */
    HANDLE pt = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &pt) && pt, "OpenProcessToken priv");
    if (pt) {
        BOOL enabled = set_tok_priv(pt, 8 /* SeSecurityPrivilege */, TRUE);
        CHECK(enabled, "enable SeSecurityPrivilege");
        if (enabled) {
            WCHAR tx_name[96];
            _snwprintf(tx_name, 96, L"\\BaseNamedObjects\\H48TxSacl_%lu", (unsigned long)GetCurrentProcessId());
            USTR_ us_tx; init_us(&us_tx, tx_name);
            OA_ oa_tx; init_oa(&oa_tx, &us_tx, 0x40, NULL);

            HANDLE hTx = NULL;
            CHECK(fCrTx(&hTx, 0x001F003Fu | ACCESS_SYSTEM_SECURITY, &oa_tx, NULL, NULL, 0, 0, 0, NULL, NULL) == ST_OK_ && hTx,
                  "NtCreateTransaction with SACL");
            if (hTx) {
                DWORD ga = query_granted(fQry, hTx);
                CHECK((ga & ACCESS_SYSTEM_SECURITY) != 0, "CreateTransaction preserved SACL ga=0x%08lx", (unsigned long)ga);

                HANDLE hOp = NULL;
                CHECK(fOpTx(&hOp, 0x0001u | ACCESS_SYSTEM_SECURITY, &oa_tx, NULL, NULL) == ST_OK_ && hOp,
                      "NtOpenTransaction with SACL");
                if (hOp) {
                    DWORD oga = query_granted(fQry, hOp);
                    CHECK((oga & (ACCESS_SYSTEM_SECURITY | 0x0001u)) == (ACCESS_SYSTEM_SECURITY | 0x0001u),
                          "OpenTransaction preserved SACL ga=0x%08lx", (unsigned long)oga);
                    CloseHandle(hOp);
                }
                CloseHandle(hTx);
            }

            HANDLE hPure = NULL;
            CHECK(fCrTx(&hPure, ACCESS_SYSTEM_SECURITY, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == ST_OK_ && hPure,
                  "NtCreateTransaction pure SACL");
            if (hPure) {
                DWORD ga = query_granted(fQry, hPure);
                CHECK(ga == ACCESS_SYSTEM_SECURITY, "CreateTransaction pure SACL ga=0x%08lx", (unsigned long)ga);
                CloseHandle(hPure);
            }

            HANDLE hRtx = NULL;
            CHECK(fCrRtx(&hRtx, 0x001F003Fu | ACCESS_SYSTEM_SECURITY, NULL, 0) == ST_OK_ && hRtx,
                  "NtCreateRegistryTransaction with SACL");
            if (hRtx) {
                DWORD ga = query_granted(fQry, hRtx);
                CHECK((ga & ACCESS_SYSTEM_SECURITY) != 0, "CreateRegistryTransaction preserved SACL ga=0x%08lx", (unsigned long)ga);
                CloseHandle(hRtx);
            }

            set_tok_priv(pt, 8, FALSE);
        }
        CloseHandle(pt);
    }
}

/* ================================================================== 4. WindowStation / Desktop SACL & Unlabeled */
static void test_user32_winsta_desk(void)
{
    /* Unlabeled SYNCHRONIZE must be rejected */
    SetLastError(0);
    HWINSTA ws = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS | SYNCHRONIZE);
    CHECK(!ws && GetLastError() == ERROR_ACCESS_DENIED, "OpenWindowStation(SYNCHRONIZE) gle=%lu", (unsigned long)GetLastError());
    if (ws) CloseWindowStation(ws);

    SetLastError(0);
    HDESK dk = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS | SYNCHRONIZE);
    CHECK(!dk && GetLastError() == ERROR_ACCESS_DENIED, "OpenDesktop(SYNCHRONIZE) gle=%lu", (unsigned long)GetLastError());
    if (dk) CloseDesktop(dk);

    /* Unlabeled anonymous & restricted impersonation must be denied by default DACL */
    CHECK(ImpersonateAnonymousToken(GetCurrentThread()), "ImpersonateAnonymousToken");
    SetLastError(0);
    dk = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS);
    CHECK(!dk && GetLastError() == ERROR_ACCESS_DENIED, "Anonymous OpenDesktop denied gle=%lu", (unsigned long)GetLastError());
    if (dk) CloseDesktop(dk);
    SetLastError(0);
    ws = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS);
    CHECK(!ws && GetLastError() == ERROR_ACCESS_DENIED, "Anonymous OpenWindowStation denied gle=%lu", (unsigned long)GetLastError());
    if (ws) CloseWindowStation(ws);
    CHECK(RevertToSelf(), "RevertToSelf anon");

    HANDLE pt = NULL, rt = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &pt) && pt) {
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID restr_sid = NULL;
        if (AllocateAndInitializeSid(&nt_auth, 1, SECURITY_RESTRICTED_CODE_RID, 0, 0, 0, 0, 0, 0, 0, &restr_sid)) {
            SID_AND_ATTRIBUTES saa = { restr_sid, 0 };
            HANDLE r_prim = NULL;
            if (CreateRestrictedToken(pt, 0, 0, NULL, 0, NULL, 1, &saa, &r_prim) && r_prim) {
                if (DuplicateTokenEx(r_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &rt) && rt) {
                    CHECK(ImpersonateLoggedOnUser(rt), "Impersonate restricted");
                    SetLastError(0);
                    dk = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS);
                    CHECK(!dk && GetLastError() == ERROR_ACCESS_DENIED, "Restricted OpenDesktop denied gle=%lu", (unsigned long)GetLastError());
                    if (dk) CloseDesktop(dk);
                    CHECK(RevertToSelf(), "RevertToSelf restricted");
                    CloseHandle(rt);
                }
                CloseHandle(r_prim);
            }
            FreeSid(restr_sid);
        }

        /* Labeled desktop: pure ACCESS_SYSTEM_SECURITY succeeds at Medium IL with SeSecurityPrivilege,
         * and fails NO_WRITE_UP at Low IL even WITH SeSecurityPrivilege (both OpenDesktop and DuplicateHandle)! */
        PSECURITY_DESCRIPTOR sd_med = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"D:(A;;GA;;;WD)S:(ML;;NW;;;ME)", SDDL_REVISION_1, &sd_med, NULL) && sd_med, "SDDL desktop ME");
        if (sd_med) {
            SECURITY_ATTRIBUTES sa = { sizeof sa, sd_med, FALSE };
            WCHAR dname[64];
            _snwprintf(dname, 64, L"H48Desk_%lu", (unsigned long)GetCurrentProcessId());
            HDESK hOrig = CreateDesktopW(dname, NULL, NULL, 0, GENERIC_ALL, &sa);
            CHECK(hOrig != NULL, "CreateDesktopW labeled gle=%lu", (unsigned long)GetLastError());
            if (hOrig) {
                BOOL priv_ok = set_tok_priv(pt, 8 /* SeSecurityPrivilege */, TRUE);
                CHECK(priv_ok, "enable SeSecurityPrivilege for desktop");
                if (priv_ok) {
                    /* Medium/High IL: pure ACCESS_SYSTEM_SECURITY MUST succeed */
                    SetLastError(0);
                    HDESK hSacl = OpenDesktopW(dname, 0, FALSE, ACCESS_SYSTEM_SECURITY);
                    CHECK(hSacl != NULL, "Labeled Desktop pure ACCESS_SYSTEM_SECURITY gle=%lu", (unsigned long)GetLastError());
                    if (hSacl) CloseDesktop(hSacl);

                    /* Low IL WITH SeSecurityPrivilege: ACCESS_SYSTEM_SECURITY MUST fail NO_WRITE_UP */
                    HANDLE low_priv = make_low_imp_token(TRUE);
                    CHECK(low_priv != NULL, "make_low_imp_token(priv)");
                    if (low_priv) {
                        CHECK(ImpersonateLoggedOnUser(low_priv), "Impersonate low_priv");
                        SetLastError(0);
                        HDESK hLowSacl = OpenDesktopW(dname, 0, FALSE, ACCESS_SYSTEM_SECURITY);
                        CHECK(!hLowSacl && GetLastError() == ERROR_ACCESS_DENIED,
                              "Low-IL+SeSecPriv OpenDesktop(SACL) blocked gle=%lu", (unsigned long)GetLastError());
                        if (hLowSacl) CloseDesktop(hLowSacl);

                        SetLastError(0);
                        HDESK hLowReadSacl = OpenDesktopW(dname, 0, FALSE, DESKTOP_READOBJECTS | ACCESS_SYSTEM_SECURITY);
                        CHECK(!hLowReadSacl && GetLastError() == ERROR_ACCESS_DENIED,
                              "Low-IL+SeSecPriv OpenDesktop(READ|SACL) blocked gle=%lu", (unsigned long)GetLastError());
                        if (hLowReadSacl) CloseDesktop(hLowReadSacl);

                        HDESK hRo = OpenDesktopW(dname, 0, FALSE, DESKTOP_READOBJECTS);
                        CHECK(hRo != NULL, "Low-IL OpenDesktop(READ) ok gle=%lu", (unsigned long)GetLastError());
                        if (hRo) {
                            HANDLE hWiden = NULL;
                            SetLastError(0);
                            CHECK(!DuplicateHandle(GetCurrentProcess(), hRo, GetCurrentProcess(), &hWiden,
                                                   DESKTOP_READOBJECTS | ACCESS_SYSTEM_SECURITY, FALSE, 0) &&
                                  GetLastError() == ERROR_ACCESS_DENIED,
                                  "Low-IL+SeSecPriv Dup Desktop widen SACL blocked gle=%lu", (unsigned long)GetLastError());
                            if (hWiden) CloseDesktop((HDESK)hWiden);
                            CloseDesktop(hRo);
                        }

                        CHECK(RevertToSelf(), "RevertToSelf low_priv");
                        CloseHandle(low_priv);
                    }
                    set_tok_priv(pt, 8, FALSE);
                }
                CloseDesktop(hOrig);
            }
            LocalFree(sd_med);
        }
        CloseHandle(pt);
    }
}

/* ================================================================== 5. OpenProcessToken remote MIC */
static void test_remote_open_process_token(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" child_sleep", exe);

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcessW child_sleep gle=%lu", (unsigned long)GetLastError());
    if (!pi.hProcess) return;

    /* 1. < 2 impersonation tokens must be denied */
    SECURITY_IMPERSONATION_LEVEL lvls[2] = { SecurityIdentification, SecurityAnonymous };
    for (int i = 0; i < 2; i++) {
        CHECK(ImpersonateSelf(lvls[i]), "ImpersonateSelf(%d) remote tok", (int)lvls[i]);
        HANDLE th = NULL;
        SetLastError(0);
        CHECK(!OpenProcessToken(pi.hProcess, TOKEN_QUERY, &th) && GetLastError() == ERROR_ACCESS_DENIED,
              "lvl=%d OpenProcessToken(remote) denied gle=%lu", (int)lvls[i], (unsigned long)GetLastError());
        if (th) CloseHandle(th);
        CHECK(RevertToSelf(), "RevertToSelf");
    }

    /* 2. IMP_ANONYMOUS maps caller_il=0 -> TOKEN_ALL_ACCESS denied, TOKEN_QUERY allowed */
    CHECK(ImpersonateAnonymousToken(GetCurrentThread()), "ImpersonateAnonymousToken remote tok");
    {
        HANDLE th = NULL;
        SetLastError(0);
        CHECK(!OpenProcessToken(pi.hProcess, TOKEN_ALL_ACCESS, &th) && GetLastError() == ERROR_ACCESS_DENIED,
              "IMP_ANONYMOUS OpenProcessToken(remote, ALL) denied gle=%lu", (unsigned long)GetLastError());
        if (th) CloseHandle(th);

        CHECK(OpenProcessToken(pi.hProcess, TOKEN_QUERY, &th) && th,
              "IMP_ANONYMOUS OpenProcessToken(remote, QUERY) allowed gle=%lu", (unsigned long)GetLastError());
        if (th) CloseHandle(th);
    }
    CHECK(RevertToSelf(), "RevertToSelf anon remote tok");

    /* 3. Low-IL + SeSecurityPrivilege: ACCESS_SYSTEM_SECURITY (alone or with MAXIMUM_ALLOWED) denied under NO_WRITE_UP */
    HANDLE pt = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &pt) && pt) {
        if (set_tok_priv(pt, 8 /* SeSecurityPrivilege */, TRUE)) {
            HANDLE low_priv = make_low_imp_token(TRUE);
            CHECK(low_priv != NULL, "make_low_imp_token remote tok");
            if (low_priv) {
                CHECK(ImpersonateLoggedOnUser(low_priv), "Impersonate low_priv remote tok");
                HANDLE th = NULL;
                SetLastError(0);
                CHECK(!OpenProcessToken(pi.hProcess, ACCESS_SYSTEM_SECURITY, &th) && GetLastError() == ERROR_ACCESS_DENIED,
                      "Low-IL+SeSecPriv OpenProcessToken(remote, SACL) denied gle=%lu", (unsigned long)GetLastError());
                if (th) CloseHandle(th);

                SetLastError(0);
                CHECK(!OpenProcessToken(pi.hProcess, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY, &th) && GetLastError() == ERROR_ACCESS_DENIED,
                      "Low-IL+SeSecPriv OpenProcessToken(remote, MAX|SACL) denied gle=%lu", (unsigned long)GetLastError());
                if (th) CloseHandle(th);

                CHECK(RevertToSelf(), "RevertToSelf low_priv remote tok");
                CloseHandle(low_priv);
            }
            set_tok_priv(pt, 8, FALSE);
        }
        CloseHandle(pt);
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ================================================================== 6. WNF < 2 imp & Low-IL check */
static void test_wnf_checks(HMODULE nt)
{
    pNtCreateWnfStateName fCr = (pNtCreateWnfStateName)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    pNtQueryWnfStateData fQr = (pNtQueryWnfStateData)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    pNtUpdateWnfStateData fUp = (pNtUpdateWnfStateData)(void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    pNtDeleteWnfStateName fDn = (pNtDeleteWnfStateName)(void *)GetProcAddress(nt, "NtDeleteWnfStateName");
    if (!fCr || !fQr || !fUp || !fDn) return;

    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL) && sd, "WNF SDDL");
    if (!sd) return;
    uint64_t sn = 0;
    CHECK(fCr(&sn, 3, 0, FALSE, NULL, 64, sd) == ST_OK_ && sn, "NtCreateWnfStateName");
    LocalFree(sd);
    if (!sn) return;

    CHECK(ImpersonateSelf(SecurityIdentification), "ImpersonateSelf(Identification) WNF");
    ULONG stamp = 0, sz = 16;
    BYTE buf[16] = { 0 };
    CHECK(fQr(&sn, NULL, NULL, &stamp, buf, &sz) == ST_ACCESS_DENIED_, "Identification WNF Query denied");
    CHECK(fUp(&sn, "x", 1, NULL, NULL, 0, 0) == ST_ACCESS_DENIED_, "Identification WNF Update denied");
    CHECK(RevertToSelf(), "RevertToSelf WNF");

    CHECK(fDn(&sn) == ST_OK_, "NtDeleteWnfStateName");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child_sleep") == 0) {
        Sleep(15000);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    test_object_type_masks(nt);
    test_unlabeled_and_sync(nt);
    test_ktm_sacl(nt);
    test_user32_winsta_desk();
    test_remote_open_process_token();
    test_wnf_checks(nt);

    if (g_fails) {
        printf("TEST_H48_P0_VALID_ACCESS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H48_P0_VALID_ACCESS_1440 OK\n");
    return 0;
}
