/*
 * Regression test for Hunt 57 P0/P1 core NT syscall TOCTOU, parity & limit fixes:
 *   - H57-PAR-01: NtSubmitIoRing & NtSetSecurityObject (x64 console) probe-before-handle precedence
 *   - H57-PAR-02: NtEnumerateTransactionObject RootObjectHandle *_QUERY_INFORMATION access checks
 *   - H57-AV-01:  fault-safe peek/poke across affected Nt* syscalls (unmapped/RO pages + EA round-trip)
 *   - H57-LIM-01: NtCreateUserProcess >1 MiB / >4 MiB environment preservation &
 *                 OsThunkDdCreateSurface overflow rejection + >64 MiB non-clamped allocation
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTSTATUS_;

#define ST_SUCCESS              ((NTSTATUS_)0x00000000L)
#define ST_NO_MORE_ENTRIES      ((NTSTATUS_)0x8000001AL)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002L)
#define ST_INFO_LEN_MISMATCH    ((NTSTATUS_)0xC0000004L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008L)
#define ST_ACCESS_DENIED        ((NTSTATUS_)0xC0000022L)
#define ST_BUFFER_TOO_SMALL     ((NTSTATUS_)0xC0000023L)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024L)
#define ST_NOT_FOUND            ((NTSTATUS_)0xC0000225L)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ---- 1. H57-PAR-01: NtSubmitIoRing & NtSetSecurityObject probe-before-handle ---- */
static void test_par01(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pfn_SubmitIoRing)(HANDLE, ULONG, ULONG, const int64_t *);
    typedef NTSTATUS_ (WINAPI *pfn_SetSecObj)(HANDLE, DWORD, void *);

    pfn_SubmitIoRing pSubmit = (pfn_SubmitIoRing)(void *)GetProcAddress(nt, "NtSubmitIoRing");
    pfn_SetSecObj pSetSec = (pfn_SetSecObj)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    CHECK(pSubmit != NULL, "NtSubmitIoRing present");
    CHECK(pSetSec != NULL, "NtSetSecurityObject present");

    void *na = alloc_noaccess_page();
    CHECK(na != NULL, "alloc noaccess page");
    if (!na) return;

    if (pSubmit) {
        NTSTATUS_ st1 = pSubmit((HANDLE)(ULONG_PTR)0xDEADu, 0, 0, (const int64_t *)na);
        CHECK(st1 == ST_ACCESS_VIOLATION, "NtSubmitIoRing(invalid, noaccess timeout) -> %#x", (unsigned)st1);

        NTSTATUS_ st2 = pSubmit((HANDLE)(LONG_PTR)-1, 0, 0, (const int64_t *)na);
        CHECK(st2 == ST_ACCESS_VIOLATION, "NtSubmitIoRing(pseudo, noaccess timeout) -> %#x", (unsigned)st2);

        /* Misaligned timeout must fail with STATUS_DATATYPE_MISALIGNMENT before handle lookup */
        BYTE buf[32] = {0};
        NTSTATUS_ st3 = pSubmit((HANDLE)(ULONG_PTR)0xDEADu, 0, 0, (const int64_t *)(buf + 1));
        CHECK(st3 == ST_DATATYPE_MISALIGN, "NtSubmitIoRing(invalid, misaligned timeout) -> %#x", (unsigned)st3);
    }

    if (pSetSec) {
        HANDLE hCon = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE target = (hCon != INVALID_HANDLE_VALUE) ? hCon : GetStdHandle(STD_OUTPUT_HANDLE);
        if (target && target != INVALID_HANDLE_VALUE) {
            NTSTATUS_ st = pSetSec(target, DACL_SECURITY_INFORMATION, na);
            CHECK(st == ST_ACCESS_VIOLATION, "NtSetSecurityObject(console, noaccess sd) -> %#x", (unsigned)st);
        }
        if (hCon != INVALID_HANDLE_VALUE) CloseHandle(hCon);
    }

    VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 2. H57-PAR-02: NtEnumerateTransactionObject handle access check ---- */
static void test_par02(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pfn_CreateTM)(HANDLE *, ACCESS_MASK, OA_ *, US_ *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pfn_RecoverTM)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pfn_CreateRM)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OA_ *, ULONG, US_ *);
    typedef NTSTATUS_ (WINAPI *pfn_CreateTx)(HANDLE *, ACCESS_MASK, OA_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, US_ *);
    typedef NTSTATUS_ (WINAPI *pfn_EnumTxObj)(HANDLE, ULONG, void *, ULONG, ULONG *);

    pfn_CreateTM pCreateTM = (pfn_CreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pfn_RecoverTM pRecoverTM = (pfn_RecoverTM)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    pfn_CreateRM pCreateRM = (pfn_CreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    pfn_CreateTx pCreateTx = (pfn_CreateTx)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pfn_EnumTxObj pEnum = (pfn_EnumTxObj)(void *)GetProcAddress(nt, "NtEnumerateTransactionObject");
    CHECK(pCreateTM && pRecoverTM && pCreateRM && pCreateTx && pEnum, "KTM syscalls present");
    if (!pCreateTM || !pRecoverTM || !pCreateRM || !pCreateTx || !pEnum) return;

    HANDLE hTm = NULL, hRm = NULL, hTx = NULL;
    OA_ oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
    /* Volatile TM (TRANSACTION_MANAGER_VOLATILE = 0x1) */
    NTSTATUS_ st = pCreateTM(&hTm, 0x001F003Fu, &oa, NULL, 0x1u, 0);
    CHECK(st == ST_SUCCESS && hTm != NULL, "NtCreateTransactionManager -> %#x", (unsigned)st);
    if (st != ST_SUCCESS || !hTm) return;
    st = pRecoverTM(hTm);
    CHECK(st == ST_SUCCESS, "NtRecoverTransactionManager -> %#x", (unsigned)st);

    GUID rm_guid = { 0x57575757u, 0x1440u, 0x4000u, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    st = pCreateRM(&hRm, 0x001F007Fu, hTm, &rm_guid, &oa, 0x1u /* RESOURCE_MANAGER_VOLATILE */, NULL);
    CHECK(st == ST_SUCCESS && hRm != NULL, "NtCreateResourceManager -> %#x", (unsigned)st);

    st = pCreateTx(&hTx, 0x001F003Fu, &oa, NULL, hTm, 0, 0, 0, NULL, NULL);
    CHECK(st == ST_SUCCESS && hTx != NULL, "NtCreateTransaction -> %#x", (unsigned)st);

    BYTE cursor[64];
    ULONG ret_len = 0;

    /* Duplicate TM with SYNCHRONIZE only (missing TRANSACTIONMANAGER_QUERY_INFORMATION = 0x0001) */
    HANDLE hTmNoQ = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), hTm, GetCurrentProcess(), &hTmNoQ, SYNCHRONIZE, FALSE, 0),
          "dup TM SYNCHRONIZE");
    if (hTmNoQ) {
        memset(cursor, 0, sizeof cursor);
        st = pEnum(hTmNoQ, 0 /* KTMOBJECT_TRANSACTION */, cursor, sizeof cursor, &ret_len);
        CHECK(st == ST_ACCESS_DENIED, "Enum(TM no-query, TX) -> %#x", (unsigned)st);

        memset(cursor, 0, sizeof cursor);
        st = pEnum(hTmNoQ, 2 /* KTMOBJECT_RESOURCE_MANAGER */, cursor, sizeof cursor, &ret_len);
        CHECK(st == ST_ACCESS_DENIED, "Enum(TM no-query, RM) -> %#x", (unsigned)st);
        CloseHandle(hTmNoQ);
    }
    memset(cursor, 0, sizeof cursor);
    st = pEnum(hTm, 0, cursor, sizeof cursor, &ret_len);
    CHECK(st == ST_SUCCESS || st == ST_NO_MORE_ENTRIES, "Enum(TM full, TX) -> %#x", (unsigned)st);

    /* Duplicate RM with SYNCHRONIZE only (missing RESOURCEMANAGER_QUERY_INFORMATION = 0x0001) */
    if (hRm) {
        HANDLE hRmNoQ = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hRm, GetCurrentProcess(), &hRmNoQ, SYNCHRONIZE, FALSE, 0),
              "dup RM SYNCHRONIZE");
        if (hRmNoQ) {
            memset(cursor, 0, sizeof cursor);
            st = pEnum(hRmNoQ, 3 /* KTMOBJECT_ENLISTMENT */, cursor, sizeof cursor, &ret_len);
            CHECK(st == ST_ACCESS_DENIED, "Enum(RM no-query, EN) -> %#x", (unsigned)st);
            CloseHandle(hRmNoQ);
        }
        memset(cursor, 0, sizeof cursor);
        st = pEnum(hRm, 3, cursor, sizeof cursor, &ret_len);
        CHECK(st == ST_SUCCESS || st == ST_NO_MORE_ENTRIES, "Enum(RM full, EN) -> %#x", (unsigned)st);
    }

    /* Duplicate TX with SYNCHRONIZE only (missing TRANSACTION_QUERY_INFORMATION = 0x0001) */
    if (hTx) {
        HANDLE hTxNoQ = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hTx, GetCurrentProcess(), &hTxNoQ, SYNCHRONIZE, FALSE, 0),
              "dup TX SYNCHRONIZE");
        if (hTxNoQ) {
            memset(cursor, 0, sizeof cursor);
            st = pEnum(hTxNoQ, 3 /* KTMOBJECT_ENLISTMENT */, cursor, sizeof cursor, &ret_len);
            CHECK(st == ST_ACCESS_DENIED, "Enum(TX no-query, EN) -> %#x", (unsigned)st);
            CloseHandle(hTxNoQ);
        }
        memset(cursor, 0, sizeof cursor);
        st = pEnum(hTx, 3, cursor, sizeof cursor, &ret_len);
        CHECK(st == ST_SUCCESS || st == ST_NO_MORE_ENTRIES, "Enum(TX full, EN) -> %#x", (unsigned)st);
    }

    if (hTx) CloseHandle(hTx);
    if (hRm) CloseHandle(hRm);
    CloseHandle(hTm);
}

/* ---- 3. H57-AV-01: Fault tests & behavioral round-trips across affected Nt* syscalls ---- */
static void test_av01(HMODULE nt)
{
    void *ro = alloc_ro_page();
    void *na = alloc_noaccess_page();
    CHECK(ro != NULL && na != NULL, "alloc RO/NOACCESS pages");
    if (!ro || !na) return;

    /* LdrFindResource_U */
    {
        typedef NTSTATUS_ (WINAPI *pfn_LdrFindRes)(HMODULE, const void *, ULONG, void **);
        pfn_LdrFindRes pFind = (pfn_LdrFindRes)(void *)GetProcAddress(nt, "LdrFindResource_U");
        CHECK(pFind != NULL, "LdrFindResource_U present");
        if (pFind) {
            void *entry = NULL;
            NTSTATUS_ st = pFind(GetModuleHandleA(NULL), na, 3, &entry);
            CHECK(st == ST_ACCESS_VIOLATION, "LdrFindResource_U(noaccess info) -> %#x", (unsigned)st);
            ULONG_PTR path[3] = { 16, 1, 0 };
            st = pFind(GetModuleHandleA(NULL), path, 3, (void **)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "LdrFindResource_U(RO out) -> %#x", (unsigned)st);
        }
    }

    /* NtCancelSynchronousIoFile */
    {
        typedef NTSTATUS_ (WINAPI *pfn_CancelSync)(HANDLE, void *, IOSB_ *);
        pfn_CancelSync pCancel = (pfn_CancelSync)(void *)GetProcAddress(nt, "NtCancelSynchronousIoFile");
        CHECK(pCancel != NULL, "NtCancelSynchronousIoFile present");
        if (pCancel) {
            NTSTATUS_ st = pCancel(GetCurrentThread(), NULL, (IOSB_ *)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtCancelSynchronousIoFile(RO status) -> %#x", (unsigned)st);
            IOSB_ iosb = { { 0 }, 0 };
            st = pCancel(GetCurrentThread(), NULL, &iosb);
            CHECK(st == ST_NOT_FOUND && iosb.Status == ST_NOT_FOUND, "NtCancelSynchronousIoFile(self) -> %#x", (unsigned)st);
        }
    }

    /* NtQueryVolumeInformationFile & NtSetVolumeInformationFile & NtSetEaFile & NtQueryEaFile */
    {
        typedef NTSTATUS_ (WINAPI *pfn_QVol)(HANDLE, IOSB_ *, void *, ULONG, int);
        typedef NTSTATUS_ (WINAPI *pfn_SVol)(HANDLE, IOSB_ *, const void *, ULONG, ULONG);
        typedef NTSTATUS_ (WINAPI *pfn_SetEa)(HANDLE, IOSB_ *, void *, ULONG);
        typedef NTSTATUS_ (WINAPI *pfn_QryEa)(HANDLE, IOSB_ *, void *, ULONG, BOOLEAN, const void *, ULONG, const ULONG *, BOOLEAN);
        pfn_QVol pQVol = (pfn_QVol)(void *)GetProcAddress(nt, "NtQueryVolumeInformationFile");
        pfn_SVol pSVol = (pfn_SVol)(void *)GetProcAddress(nt, "NtSetVolumeInformationFile");
        pfn_SetEa pSetEa = (pfn_SetEa)(void *)GetProcAddress(nt, "NtSetEaFile");
        pfn_QryEa pQryEa = (pfn_QryEa)(void *)GetProcAddress(nt, "NtQueryEaFile");
        CHECK(pQVol && pSVol && pSetEa && pQryEa, "File/EA syscalls present");

        WCHAR td[MAX_PATH], tf[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, td) && GetTempFileNameW(td, L"h57", 0, tf), "temp file");
        HANDLE hf = CreateFileW(tf, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            IOSB_ iosb = { { 0 }, 0 };
            ULONG dev[2] = { 0, 0 };
            if (pQVol) {
                NTSTATUS_ st = pQVol(hf, (IOSB_ *)ro, dev, sizeof dev, 4);
                CHECK(st == ST_ACCESS_VIOLATION, "NtQueryVolumeInformationFile(RO iosb) -> %#x", (unsigned)st);
                st = pQVol(hf, &iosb, ro, 64, 4);
                CHECK(st == ST_ACCESS_VIOLATION, "NtQueryVolumeInformationFile(RO buf) -> %#x", (unsigned)st);
                st = pQVol(hf, &iosb, dev, sizeof dev, 4);
                CHECK(st == ST_SUCCESS && iosb.Status == ST_SUCCESS && iosb.Information == 8,
                      "NtQueryVolumeInformationFile(cls=4) -> %#x", (unsigned)st);
                BYTE attr_buf[64] = {0};
                st = pQVol(hf, &iosb, attr_buf, sizeof attr_buf, 5);
                CHECK(st == ST_SUCCESS && iosb.Information > 12, "NtQueryVolumeInformationFile(cls=5) -> %#x", (unsigned)st);
            }
            if (pSVol) {
                ULONG dummy = 0;
                NTSTATUS_ st = pSVol(hf, (IOSB_ *)ro, &dummy, sizeof dummy, 2);
                CHECK(st == ST_ACCESS_VIOLATION, "NtSetVolumeInformationFile(RO iosb) -> %#x", (unsigned)st);
                st = pSVol(hf, &iosb, &dummy, sizeof dummy, 2);
                CHECK(st == ST_SUCCESS && iosb.Status == ST_SUCCESS, "NtSetVolumeInformationFile(cls=2) -> %#x", (unsigned)st);
            }
            if (pSetEa && pQryEa) {
                NTSTATUS_ st = pSetEa(hf, (IOSB_ *)ro, (void *)na, 16);
                CHECK(st == ST_ACCESS_VIOLATION, "NtSetEaFile(RO iosb) -> %#x", (unsigned)st);
                st = pSetEa(hf, &iosb, na, 16);
                CHECK(st == ST_ACCESS_VIOLATION, "NtSetEaFile(noaccess buf) -> %#x", (unsigned)st);

                /* Valid EA set + query round-trip */
                BYTE ea_in[32] = {0};
                ea_in[4] = 0; /* Flags */
                ea_in[5] = 4; /* EaNameLength */
                ea_in[6] = 3; ea_in[7] = 0; /* EaValueLength = 3 */
                memcpy(ea_in + 8, "TEST\0VAL", 8);
                st = pSetEa(hf, &iosb, ea_in, 16);
                CHECK(st == ST_SUCCESS && iosb.Status == ST_SUCCESS, "NtSetEaFile valid -> %#x", (unsigned)st);

                st = pQryEa(hf, &iosb, ro, 64, FALSE, NULL, 0, NULL, TRUE);
                CHECK(st == ST_ACCESS_VIOLATION, "NtQueryEaFile(RO buf) -> %#x", (unsigned)st);

                BYTE ea_out[64] = {0};
                st = pQryEa(hf, &iosb, ea_out, sizeof ea_out, FALSE, NULL, 0, NULL, TRUE);
                CHECK(st == ST_SUCCESS && iosb.Information >= 16 &&
                      ea_out[5] == 4 && memcmp(ea_out + 8, "TEST\0VAL", 8) == 0,
                      "NtQueryEaFile round-trip -> %#x info=%lu", (unsigned)st, (unsigned long)iosb.Information);
            }
            CloseHandle(hf);
        }
    }

    /* NtOpenProcessTokenEx, NtOpenThreadTokenEx, NtGetCurrentProcessorNumberEx */
    {
        typedef NTSTATUS_ (WINAPI *pfn_OpenProcTokEx)(HANDLE, DWORD, ULONG, HANDLE *);
        typedef NTSTATUS_ (WINAPI *pfn_OpenThrTokEx)(HANDLE, DWORD, BOOLEAN, ULONG, HANDLE *);
        typedef NTSTATUS_ (WINAPI *pfn_GetCpuEx)(void *);
        pfn_OpenProcTokEx pPT = (pfn_OpenProcTokEx)(void *)GetProcAddress(nt, "NtOpenProcessTokenEx");
        pfn_OpenThrTokEx pTT = (pfn_OpenThrTokEx)(void *)GetProcAddress(nt, "NtOpenThreadTokenEx");
        pfn_GetCpuEx pCpu = (pfn_GetCpuEx)(void *)GetProcAddress(nt, "NtGetCurrentProcessorNumberEx");
        if (pPT) {
            NTSTATUS_ st = pPT(GetCurrentProcess(), TOKEN_QUERY, 0, (HANDLE *)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtOpenProcessTokenEx(RO out) -> %#x", (unsigned)st);
        }
        if (pTT) {
            NTSTATUS_ st = pTT(GetCurrentThread(), TOKEN_QUERY, TRUE, 0, (HANDLE *)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtOpenThreadTokenEx(RO out) -> %#x", (unsigned)st);
        }
        if (pCpu) {
            NTSTATUS_ st = pCpu(ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtGetCurrentProcessorNumberEx(RO out) -> %#x", (unsigned)st);
        }
    }

    /* NtVdmControl, NtQueryIoRingCapabilities, NtCreateIoRing, NtSetInformationIoRing, NtQueryIntervalProfile */
    {
        typedef NTSTATUS_ (WINAPI *pfn_Vdm)(ULONG, void *);
        typedef NTSTATUS_ (WINAPI *pfn_QIoCaps)(SIZE_T, void *);
        typedef NTSTATUS_ (WINAPI *pfn_CreateIo)(HANDLE *, ULONG, const void *, ULONG, void *);
        typedef NTSTATUS_ (WINAPI *pfn_SetIo)(HANDLE, ULONG, ULONG, void *);
        typedef NTSTATUS_ (WINAPI *pfn_QProf)(ULONG, ULONG *);
        pfn_Vdm pVdm = (pfn_Vdm)(void *)GetProcAddress(nt, "NtVdmControl");
        pfn_QIoCaps pQIo = (pfn_QIoCaps)(void *)GetProcAddress(nt, "NtQueryIoRingCapabilities");
        pfn_CreateIo pCIo = (pfn_CreateIo)(void *)GetProcAddress(nt, "NtCreateIoRing");
        pfn_SetIo pSIo = (pfn_SetIo)(void *)GetProcAddress(nt, "NtSetInformationIoRing");
        pfn_QProf pQProf = (pfn_QProf)(void *)GetProcAddress(nt, "NtQueryIntervalProfile");
        if (pVdm) {
            NTSTATUS_ st = pVdm(14, ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtVdmControl(RO) -> %#x", (unsigned)st);
            struct { HANDLE h; BOOLEAN is_vdm; } vd = { GetCurrentProcess(), TRUE };
            st = pVdm(14, &vd);
            CHECK(st == ST_SUCCESS && vd.is_vdm == FALSE, "NtVdmControl(valid) -> %#x", (unsigned)st);
        }
        if (pQIo) {
            NTSTATUS_ st = pQIo(16, ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtQueryIoRingCapabilities(RO) -> %#x", (unsigned)st);
        }
        if (pCIo && pSIo) {
            HANDLE hIo = NULL;
            NTSTATUS_ st = pCIo(&hIo, 0, NULL, 0, NULL);
            CHECK(st == ST_SUCCESS && hIo != NULL, "NtCreateIoRing -> %#x", (unsigned)st);
            if (hIo) {
                st = pSIo(hIo, 1, sizeof(ULONG), na);
                CHECK(st == ST_ACCESS_VIOLATION, "NtSetInformationIoRing(noaccess) -> %#x", (unsigned)st);
                ULONG cnt = 4;
                st = pSIo(hIo, 1, sizeof(cnt), &cnt);
                CHECK(st == ST_SUCCESS, "NtSetInformationIoRing(valid) -> %#x", (unsigned)st);
                CloseHandle(hIo);
            }
        }
        if (pQProf) {
            NTSTATUS_ st = pQProf(0, (ULONG *)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtQueryIntervalProfile(RO) -> %#x", (unsigned)st);
        }
    }

    /* NtAlpcQueryInformation / NtAlpcSetInformation */
    {
        typedef NTSTATUS_ (WINAPI *pfn_AlpcCreate)(HANDLE *, OA_ *, void *);
        typedef NTSTATUS_ (WINAPI *pfn_AlpcQ)(HANDLE, ULONG, void *, ULONG, ULONG *);
        typedef NTSTATUS_ (WINAPI *pfn_AlpcS)(HANDLE, ULONG, void *, ULONG);
        pfn_AlpcCreate pAC = (pfn_AlpcCreate)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
        pfn_AlpcQ pAQ = (pfn_AlpcQ)(void *)GetProcAddress(nt, "NtAlpcQueryInformation");
        pfn_AlpcS pAS = (pfn_AlpcS)(void *)GetProcAddress(nt, "NtAlpcSetInformation");
        if (pAC && pAQ && pAS) {
            HANDLE hp = NULL;
            NTSTATUS_ st = pAC(&hp, NULL, NULL);
            CHECK(st == ST_SUCCESS && hp != NULL, "NtAlpcCreatePort -> %#x", (unsigned)st);
            if (hp) {
                ULONG rlen = 0;
                st = pAQ(hp, 0 /* Basic */, ro, 64, &rlen);
                CHECK(st == ST_ACCESS_VIOLATION, "NtAlpcQueryInformation(RO info) -> %#x", (unsigned)st);
                st = pAS(hp, 6 /* AdjustConcurrency */, na, sizeof(ULONG));
                CHECK(st == ST_ACCESS_VIOLATION, "NtAlpcSetInformation(noaccess) -> %#x", (unsigned)st);
                CloseHandle(hp);
            }
        }
    }

    /* RtlLoadString */
    {
        typedef NTSTATUS_ (WINAPI *pfn_LoadStr)(HMODULE, ULONG, const WCHAR *, ULONG, const WCHAR **, USHORT *, WCHAR *, ULONG *);
        pfn_LoadStr pLS = (pfn_LoadStr)(void *)GetProcAddress(nt, "RtlLoadString");
        if (pLS) {
            NTSTATUS_ st = pLS(GetModuleHandleA(NULL), 1, NULL, 0, (const WCHAR **)ro, NULL, NULL, NULL);
            CHECK(st == ST_ACCESS_VIOLATION, "RtlLoadString(RO str_out) -> %#x", (unsigned)st);
        }
    }

#if !defined(_WIN64)
    /* i386 WoW64 syscalls */
    {
        typedef NTSTATUS_ (WINAPI *pfn_Qip64)(HANDLE, ULONG, void *, ULONG, ULONG *);
        typedef NTSTATUS_ (WINAPI *pfn_Rvm64)(HANDLE, ULONGLONG, void *, ULONGLONG, ULONGLONG *);
        pfn_Qip64 pQ64 = (pfn_Qip64)(void *)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
        pfn_Rvm64 pR64 = (pfn_Rvm64)(void *)GetProcAddress(nt, "NtWow64ReadVirtualMemory64");
        if (pQ64) {
            BYTE pbi[48] = {0};
            NTSTATUS_ st = pQ64(GetCurrentProcess(), 0, ro, sizeof pbi, NULL);
            CHECK(st == ST_ACCESS_VIOLATION, "NtWow64QueryInformationProcess64(RO buf) -> %#x", (unsigned)st);
            ULONG r = 0;
            st = pQ64(GetCurrentProcess(), 0, pbi, sizeof pbi, &r);
            CHECK(st == ST_SUCCESS && r == sizeof pbi, "NtWow64QueryInformationProcess64(valid) -> %#x", (unsigned)st);
        }
        if (pR64) {
            DWORD src = 0x12345678u, dst = 0;
            NTSTATUS_ st = pR64(GetCurrentProcess(), (ULONGLONG)(uintptr_t)&src, &dst, sizeof dst, (ULONGLONG *)ro);
            CHECK(st == ST_ACCESS_VIOLATION, "NtWow64ReadVirtualMemory64(RO done) -> %#x", (unsigned)st);
        }
    }
#endif

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 4. H57-LIM-01a: NtCreateUserProcess >1 MiB environment preservation ---- */
static void test_lim01_env(HMODULE nt)
{
    typedef struct {
        ULONG MaximumLength, Length, Flags, DebugFlags;
        HANDLE ConsoleHandle; ULONG ConsoleFlags;
        HANDLE StandardInput, StandardOutput, StandardError;
        US_ CurDirDosPath; HANDLE CurDirHandle;
        US_ DllPath, ImagePathName, CommandLine;
        PVOID Environment;
        ULONG StartingX, StartingY, CountX, CountY, CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
        US_ WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    } RUPP_;
    typedef struct {
        SIZE_T Size;
        ULONG State;
        union {
            struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
            BYTE raw[80];
        };
    } PS_CI_;
    typedef struct { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; void *ValuePtr; }; SIZE_T *ReturnLength; } PS_ATTR_;
    typedef struct { SIZE_T TotalLength; PS_ATTR_ Attributes[2]; } PS_AL_;

    typedef NTSTATUS_ (WINAPI *pfn_Rcpp)(void **, const US_ *, const US_ *, const US_ *, const US_ *,
                                         void *, const US_ *, const US_ *, const US_ *, const US_ *, ULONG);
    typedef NTSTATUS_ (WINAPI *pfn_Rdpp)(void *);
    typedef NTSTATUS_ (WINAPI *pfn_Cup)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, const OA_ *, const OA_ *,
                                        ULONG, ULONG, void *, PS_CI_ *, void *);

    pfn_Rcpp pCreateParams = (pfn_Rcpp)(void *)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    pfn_Rdpp pDestroyParams = (pfn_Rdpp)(void *)GetProcAddress(nt, "RtlDestroyProcessParameters");
    pfn_Cup pCup = (pfn_Cup)(void *)GetProcAddress(nt, "NtCreateUserProcess");
    CHECK(pCreateParams && pDestroyParams && pCup, "NtCreateUserProcess exports present");
    if (!pCreateParams || !pDestroyParams || !pCup) return;

    WCHAR self[MAX_PATH];
    DWORD nself = GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(nself > 0 && nself < MAX_PATH, "GetModuleFileNameW");
    if (!nself) return;

    /* Build a >1.2 MiB UTF-16 environment block (over the old 1 MiB env_size==0 cap) */
    const size_t pad_chars = 640u * 1024u; /* 1.28 MiB of filler before sentinel */
    const size_t total_chars = pad_chars + 128u;
    WCHAR *env = (WCHAR *)VirtualAlloc(NULL, total_chars * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(env != NULL, "alloc >1.2 MiB env block");
    if (!env) return;

    size_t pos = 0;
    int idx = 0;
    while (pos + 128 < pad_chars) {
        int n = swprintf(env + pos, 128, L"H57_PAD_%06d=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", idx++);
        pos += (size_t)n + 1u; /* include NUL */
    }
    const WCHAR *sentinel = L"H57_TAIL_ENV=SURVIVED_OVER_1MIB";
    size_t slen = wcslen(sentinel);
    memcpy(env + pos, sentinel, (slen + 1u) * sizeof(WCHAR));
    pos += slen + 1u;
    env[pos++] = 0; /* double-NUL terminator */

    WCHAR nt_self[MAX_PATH + 8];
    swprintf(nt_self, MAX_PATH + 8, L"\\??\\%ls", self);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" child_env", self);
    US_ u_self = { (USHORT)(wcslen(self) * 2), (USHORT)((wcslen(self) + 1) * 2), self };
    US_ u_cmd  = { (USHORT)(wcslen(cmd) * 2),  (USHORT)((wcslen(cmd) + 1) * 2),  cmd };

    void *params = NULL;
    NTSTATUS_ st = pCreateParams(&params, &u_self, NULL, NULL, &u_cmd, env, NULL, NULL, NULL, NULL, 1);
    CHECK(st == ST_SUCCESS && params != NULL, "RtlCreateProcessParametersEx -> %#x", (unsigned)st);
    if (params) {
        /* Force EnvironmentSize == 0 path (if present) by passing the minimal RUPP length or keeping env intact */
        PS_CI_ ci;
        memset(&ci, 0, sizeof ci);
        ci.Size = sizeof(void *) == 8 ? 88 : 72;
        PS_AL_ al;
        memset(&al, 0, sizeof al);
        al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_);
        al.Attributes[0].Attribute = 0x20005u; /* PS_ATTRIBUTE_IMAGE_NAME */
        al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
        al.Attributes[0].ValuePtr = nt_self;

        HANDLE hp = NULL, ht = NULL;
        st = pCup(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al);
        CHECK(st == ST_SUCCESS && hp && ht, "NtCreateUserProcess(>1.2MiB env) -> %#x", (unsigned)st);
        if (hp && ht) {
            CHECK(WaitForSingleObject(hp, 15000) == WAIT_OBJECT_0, "child exited in time");
            DWORD code = 0;
            CHECK(GetExitCodeProcess(hp, &code) && code == 42u, "child preserved >1 MiB env (exit=%lu)", (unsigned long)code);
            CloseHandle(ht);
            CloseHandle(hp);
        }
        pDestroyParams(params);
    }

    /* High invalid Environment pointer ((void*)-1 / (void*)-2) with env_size==0 must return STATUS_ACCESS_VIOLATION */
    {
        RUPP_ bad_pp;
        memset(&bad_pp, 0, sizeof bad_pp);
        bad_pp.MaximumLength = sizeof(bad_pp);
        bad_pp.Length = sizeof(bad_pp);
        bad_pp.Flags = 1; /* RTL_USER_PROC_PARAMS_NORMALIZED */
        bad_pp.ImagePathName = u_self;
        bad_pp.CommandLine = u_cmd;
        bad_pp.Environment = (PVOID)(intptr_t)-1;

        PS_CI_ ci;
        memset(&ci, 0, sizeof ci);
        ci.Size = sizeof(void *) == 8 ? 88 : 72;
        PS_AL_ al;
        memset(&al, 0, sizeof al);
        al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_);
        al.Attributes[0].Attribute = 0x20005u; /* PS_ATTRIBUTE_IMAGE_NAME */
        al.Attributes[0].Size = wcslen(nt_self) * sizeof(WCHAR);
        al.Attributes[0].ValuePtr = nt_self;

        HANDLE hp = NULL, ht = NULL;
        st = pCup(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, &bad_pp, &ci, &al);
        CHECK(st == ST_ACCESS_VIOLATION && !hp && !ht, "NtCreateUserProcess(env=(void*)-1) -> %#x", (unsigned)st);

        bad_pp.Environment = (PVOID)(intptr_t)-2;
        st = pCup(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, &bad_pp, &ci, &al);
        CHECK(st == ST_ACCESS_VIOLATION && !hp && !ht, "NtCreateUserProcess(env=(void*)-2) -> %#x", (unsigned)st);
    }

    VirtualFree(env, 0, MEM_RELEASE);
}

/* ---- 5. H57-LIM-01b: OsThunkDdCreateSurface overflow & >64 MiB non-clamped allocation ---- */
static void test_lim01_ddsurf(void)
{
    typedef struct {
        void *lpDD, *lpDDSurface;
        DWORD bHasRect;
        RECT rArea;
        void *lpSurfData;
        HRESULT ddRVal;
        void *Lock;
        DWORD dwFlags;
    } DD_LOCK_;
    typedef struct {
        void *lpDD, *lpDDSurface;
        HRESULT ddRVal;
        void *Unlock;
    } DD_UNLOCK_;
    typedef struct {
        void *lpDD, *lpDDSurfaceDesc, **lplpSList;
        DWORD dwSCnt;
        HRESULT ddRVal;
        void *CreateSurface;
    } DD_CS_;

    HMODULE h = LoadLibraryA("d3d8thk.dll");
    CHECK(h != NULL, "LoadLibraryA(d3d8thk.dll)");
    if (!h) return;

    HANDLE (WINAPI *pCreateDD)(HDC) = (HANDLE (WINAPI *)(HDC))(void *)GetProcAddress(h, "OsThunkDdCreateDirectDrawObject");
    BOOL (WINAPI *pDeleteDD)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(h, "OsThunkDdDeleteDirectDrawObject");
    DWORD (WINAPI *pCreateSurf)(HANDLE, HANDLE *, void *, void *, void *, void *, DD_CS_ *, HANDLE *) =
        (DWORD (WINAPI *)(HANDLE, HANDLE *, void *, void *, void *, void *, DD_CS_ *, HANDLE *))(void *)GetProcAddress(h, "OsThunkDdCreateSurface");
    DWORD (WINAPI *pDestroySurf)(HANDLE, BOOL) = (DWORD (WINAPI *)(HANDLE, BOOL))(void *)GetProcAddress(h, "OsThunkDdDestroySurface");
    DWORD (WINAPI *pLock)(HANDLE, DD_LOCK_ *, HDC) = (DWORD (WINAPI *)(HANDLE, DD_LOCK_ *, HDC))(void *)GetProcAddress(h, "OsThunkDdLock");
    DWORD (WINAPI *pUnlock)(HANDLE, DD_UNLOCK_ *) = (DWORD (WINAPI *)(HANDLE, DD_UNLOCK_ *))(void *)GetProcAddress(h, "OsThunkDdUnlock");
    CHECK(pCreateDD && pDeleteDD && pCreateSurf && pDestroySurf && pLock && pUnlock, "d3d8thk exports present");
    if (!pCreateDD || !pDeleteDD || !pCreateSurf || !pDestroySurf || !pLock || !pUnlock) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HANDLE hDD = pCreateDD(hdc);
    CHECK(hDD != NULL, "OsThunkDdCreateDirectDrawObject");
    if (!hDD) { if (hdc) DeleteDC(hdc); return; }

    /* Overflow dimensions must return DDERR_OUTOFMEMORY (0x8007000E), never silently clamp */
    {
        DWORD desc[4] = { 108, 6 /* DDSD_HEIGHT|DDSD_WIDTH */, 4u, 0x40000000u };
        DD_CS_ csd;
        memset(&csd, 0, sizeof csd);
        HANDLE sh = NULL;
        DWORD r = pCreateSurf(hDD, &sh, desc, NULL, NULL, NULL, &csd, NULL);
        CHECK(r == 1 && csd.ddRVal == (HRESULT)0x8007000EL && sh == NULL,
              "DdCreateSurface pitch overflow -> r=%lu ddRVal=%#lx", (unsigned long)r, (unsigned long)csd.ddRVal);
    }
    {
        DWORD desc[4] = { 108, 6, 0x100000u, 0x100000u };
        DD_CS_ csd;
        memset(&csd, 0, sizeof csd);
        HANDLE sh = NULL;
        DWORD r = pCreateSurf(hDD, &sh, desc, NULL, NULL, NULL, &csd, NULL);
        CHECK(r == 1 && csd.ddRVal == (HRESULT)0x8007000EL && sh == NULL,
              "DdCreateSurface bytes overflow -> r=%lu ddRVal=%#lx", (unsigned long)r, (unsigned long)csd.ddRVal);
    }

    /* >64 MiB surface (4096 x 4100 x 4 = 67,174,400 B > 64 MiB): full allocation, tail pixel writable */
    {
        const DWORD W = 4096u, H = 4100u;
        DWORD desc[4] = { 108, 6, H, W };
        DD_CS_ csd;
        memset(&csd, 0, sizeof csd);
        HANDLE sh = NULL;
        DWORD r = pCreateSurf(hDD, &sh, desc, NULL, NULL, NULL, &csd, NULL);
        CHECK(r == 1 && csd.ddRVal == 0 && sh != NULL,
              "DdCreateSurface(>64MiB) -> r=%lu ddRVal=%#lx sh=%p", (unsigned long)r, (unsigned long)csd.ddRVal, sh);
        if (sh) {
            DD_LOCK_ ld;
            memset(&ld, 0, sizeof ld);
            r = pLock(sh, &ld, NULL);
            CHECK(r == 1 && ld.ddRVal == 0 && ld.lpSurfData != NULL, "DdLock(>64MiB)");
            if (ld.lpSurfData) {
                volatile DWORD *px = (volatile DWORD *)ld.lpSurfData;
                size_t last = (size_t)W * (size_t)H - 1u;
                px[0] = 0x11223344u;
                px[last] = 0xA55A5757u;
                CHECK(px[0] == 0x11223344u && px[last] == 0xA55A5757u, "DdCreateSurface >64MiB tail pixel intact");
            }
            DD_UNLOCK_ ud;
            memset(&ud, 0, sizeof ud);
            pUnlock(sh, &ud);
            pDestroySurf(sh, TRUE);
        }
    }

    /* Unwritable puhSurface must fail upfront without clobbering *hSurface */
    {
        void *ro = alloc_ro_page();
        if (ro) {
            DWORD desc[4] = { 108, 6, 16u, 16u };
            DD_CS_ csd;
            memset(&csd, 0, sizeof csd);
            HANDLE sh = (HANDLE)(ULONG_PTR)0x1234u;
            DWORD r = pCreateSurf(hDD, &sh, desc, NULL, NULL, NULL, &csd, (HANDLE *)ro);
            CHECK(r == 0 && sh == (HANDLE)(ULONG_PTR)0x1234u,
                  "DdCreateSurface(RO puhSurface) -> r=%lu sh=%p", (unsigned long)r, sh);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    pDeleteDD(hDD);
    if (hdc) DeleteDC(hdc);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child_env") == 0) {
        WCHAR val[128] = {0};
        DWORD n = GetEnvironmentVariableW(L"H57_TAIL_ENV", val, 128);
        return (n > 0 && wcscmp(val, L"SURVIVED_OVER_1MIB") == 0) ? 42 : 7;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (nt) {
        test_par01(nt);
        test_par02(nt);
        test_av01(nt);
        test_lim01_env(nt);
    }
    test_lim01_ddsurf();

    if (g_failures == 0) {
        printf("TEST_H57_P0_AV_PAR_1440 OK\n");
        return 0;
    }
    printf("TEST_H57_P0_AV_PAR_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
