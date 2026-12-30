/*
 * Regression test for Bug Hunt 49 Wave 3:
 *   - H49-ABI-04: NtCreateWorkerFactory SeSecurityPrivilege/OBJ_PERMANENT checks,
 *     NtOpen{DirectoryObject,SymbolicLinkObject} & OBJ_OPENIF invalid-mask vs
 *     SeSecurityPrivilege precedence, Nt{Create,Open}PrivateNamespace Directory
 *     ValidAccessMask & access==0 validation.
 *   - H49-ABI-05: live PEB.SessionId reflected by ProcessIdToSessionId,
 *     NtQueryInformationProcess(ProcessSessionInformation), and
 *     NtQuerySystemInformation(SystemProcessInformation).
 *   - H49-UNI-08 + H49-DLK-01 + H48-DLK-09 + H48-TER-08 #67: msvfw32 >64 KiB
 *     BITMAPINFOHEADER + DrawDibState::op_mtx UnwindLock smoke.
 *   - H49-PRF-08 + H49-AV-02: wininet per-site cookie decision enumeration
 *     cursor consistency + AppCacheGetGroupList smoke.
 *   - H49-DLK-07 + H49-DLK-01 + H49-COM-02: msasn1, fwpuclnt, winspool,
 *     dsound_fx, and qedit smoke.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

static void init_us(TT_UNICODE_STRING *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(TT_OBJECT_ATTRIBUTES *oa, HANDLE root, TT_UNICODE_STRING *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attr;
}

#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define STATUS_ACCESS_DENIED      ((NTSTATUS)0xC0000022L)
#define STATUS_PRIVILEGE_NOT_HELD ((NTSTATUS)0xC0000061L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define OBJ_PERMANENT             0x00000010UL
#define OBJ_CASE_INSENSITIVE      0x00000040UL
#define OBJ_OPENIF                0x00000080UL
#define ACCESS_SYSTEM_SECURITY_   0x01000000UL
#define DIR_ALL_ACCESS_           0x000F000FUL
#define SYMLINK_ALL_ACCESS_       0x000F0001UL

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

#define CHECK_NT(got, want, msg) do { \
    NTSTATUS _g = (got), _w = (want); \
    if (_g != _w) { \
        fprintf(stderr, "FAIL line %d: %s (got 0x%08lx want 0x%08lx)\n", \
                __LINE__, (msg), (unsigned long)(ULONG)_g, (unsigned long)(ULONG)_w); \
        g_fail++; \
    } \
} while (0)

typedef NTSTATUS (NTAPI *fn_NtCreateWorkerFactory)(
    HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (NTAPI *fn_NtCreateDirectoryObject)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtOpenDirectoryObject)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtCreateSymbolicLinkObject)(
    HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, const TT_UNICODE_STRING *);
typedef NTSTATUS (NTAPI *fn_NtOpenSymbolicLinkObject)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtCreateKeyedEvent)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreatePrivateNamespace)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, const void *);
typedef NTSTATUS (NTAPI *fn_NtOpenPrivateNamespace)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, const void *);
typedef NTSTATUS (NTAPI *fn_NtDeletePrivateNamespace)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

static void test_abi04_nt_security(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    fn_NtCreateWorkerFactory pCreateWF = (fn_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    fn_NtCreateDirectoryObject pCreateDir = (fn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject");
    fn_NtOpenDirectoryObject pOpenDir = (fn_NtOpenDirectoryObject)GetProcAddress(nt, "NtOpenDirectoryObject");
    fn_NtCreateSymbolicLinkObject pCreateSym = (fn_NtCreateSymbolicLinkObject)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    fn_NtOpenSymbolicLinkObject pOpenSym = (fn_NtOpenSymbolicLinkObject)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    fn_NtCreateKeyedEvent pCreateKE = (fn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    fn_NtCreatePrivateNamespace pCreatePns = (fn_NtCreatePrivateNamespace)GetProcAddress(nt, "NtCreatePrivateNamespace");
    fn_NtOpenPrivateNamespace pOpenPns = (fn_NtOpenPrivateNamespace)GetProcAddress(nt, "NtOpenPrivateNamespace");
    fn_NtDeletePrivateNamespace pDeletePns = (fn_NtDeletePrivateNamespace)GetProcAddress(nt, "NtDeletePrivateNamespace");

    CHECK(pCreateWF && pCreateDir && pOpenDir && pCreateSym && pOpenSym && pCreateKE && pCreatePns && pOpenPns && pDeletePns,
          "ntdll exports resolved");
    if (!pCreateWF || !pCreateDir || !pOpenDir || !pCreateSym || !pOpenSym || !pCreateKE || !pCreatePns || !pOpenPns || !pDeletePns)
        return;

    /* 1. NtCreateWorkerFactory: OBJ_PERMANENT & ACCESS_SYSTEM_SECURITY checks */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (iocp) {
        TT_OBJECT_ATTRIBUTES oa;
        HANDLE wf = NULL;
        init_oa(&oa, NULL, NULL, OBJ_PERMANENT);
        CHECK_NT(pCreateWF(&wf, 0x000F003Fu, &oa, iocp, GetCurrentProcess(), NULL, NULL, 1, 0, 0),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateWorkerFactory OBJ_PERMANENT requires SeCreatePermanentPrivilege");

        init_oa(&oa, NULL, NULL, 0);
        CHECK_NT(pCreateWF(&wf, ACCESS_SYSTEM_SECURITY_ | 0x000F003Fu, &oa, iocp, GetCurrentProcess(), NULL, NULL, 1, 0, 0),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateWorkerFactory ACCESS_SYSTEM_SECURITY requires SeSecurityPrivilege");

        CHECK_NT(pCreateWF(&wf, 0x000F003Fu, &oa, iocp, GetCurrentProcess(), NULL, NULL, 1, 0, 0),
                 STATUS_SUCCESS, "NtCreateWorkerFactory normal create");
        if (wf) CloseHandle(wf);
        CloseHandle(iocp);
    }

    /* 2. NtOpenDirectoryObject & NtCreateDirectoryObject OBJ_OPENIF precedence */
    {
        TT_UNICODE_STRING us;
        TT_OBJECT_ATTRIBUTES oa;
        HANDLE h = NULL;
        init_us(&us, L"\\BaseNamedObjects");
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        CHECK_NT(pOpenDir(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa),
                 STATUS_ACCESS_DENIED, "NtOpenDirectoryObject reserved bit beats SeSecurityPrivilege");
        CHECK_NT(pOpenDir(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa),
                 STATUS_ACCESS_DENIED, "NtOpenDirectoryObject SYNCHRONIZE beats SeSecurityPrivilege");
        CHECK_NT(pOpenDir(&h, ACCESS_SYSTEM_SECURITY_, &oa),
                 STATUS_PRIVILEGE_NOT_HELD, "NtOpenDirectoryObject pure ACCESS_SYSTEM_SECURITY -> PRIV_NOT_HELD");

        init_us(&us, L"\\");
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
        CHECK_NT(pCreateDir(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa),
                 STATUS_ACCESS_DENIED, "NtCreateDirectoryObject root OBJ_OPENIF reserved bit beats SeSecurityPrivilege");
        CHECK_NT(pCreateDir(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa),
                 STATUS_ACCESS_DENIED, "NtCreateDirectoryObject root OBJ_OPENIF SYNCHRONIZE beats SeSecurityPrivilege");
        CHECK_NT(pCreateDir(&h, ACCESS_SYSTEM_SECURITY_, &oa),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateDirectoryObject root OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");

        /* Dynamic directory + symlink */
        WCHAR dname[96];
        swprintf(dname, 96, L"\\BaseNamedObjects\\H49Dir_%lu", (unsigned long)GetCurrentProcessId());
        init_us(&us, dname);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        HANDLE dir = NULL;
        CHECK_NT(pCreateDir(&dir, DIR_ALL_ACCESS_, &oa), STATUS_SUCCESS, "NtCreateDirectoryObject dynamic");
        if (dir) {
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
            CHECK_NT(pCreateDir(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa),
                     STATUS_ACCESS_DENIED, "NtCreateDirectoryObject dyn OBJ_OPENIF SYNCHRONIZE beats SeSecurityPrivilege");
            CHECK_NT(pCreateDir(&h, ACCESS_SYSTEM_SECURITY_, &oa),
                     STATUS_PRIVILEGE_NOT_HELD, "NtCreateDirectoryObject dyn OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");

            TT_UNICODE_STRING sname, starget;
            init_us(&sname, L"Link1");
            init_us(&starget, L"\\BaseNamedObjects");
            init_oa(&oa, dir, &sname, OBJ_CASE_INSENSITIVE);
            HANDLE sym = NULL;
            CHECK_NT(pCreateSym(&sym, SYMLINK_ALL_ACCESS_, &oa, &starget),
                     STATUS_SUCCESS, "NtCreateSymbolicLinkObject");
            if (sym) {
                CHECK_NT(pOpenSym(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa),
                         STATUS_ACCESS_DENIED, "NtOpenSymbolicLinkObject reserved bit beats SeSecurityPrivilege");
                CHECK_NT(pOpenSym(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa),
                         STATUS_ACCESS_DENIED, "NtOpenSymbolicLinkObject SYNCHRONIZE beats SeSecurityPrivilege");
                CHECK_NT(pOpenSym(&h, ACCESS_SYSTEM_SECURITY_, &oa),
                         STATUS_PRIVILEGE_NOT_HELD, "NtOpenSymbolicLinkObject pure ACCESS_SYSTEM_SECURITY");

                init_oa(&oa, dir, &sname, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
                CHECK_NT(pCreateSym(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa, &starget),
                         STATUS_ACCESS_DENIED, "NtCreateSymbolicLinkObject OBJ_OPENIF SYNCHRONIZE beats SeSecurityPrivilege");
                CHECK_NT(pCreateSym(&h, ACCESS_SYSTEM_SECURITY_, &oa, &starget),
                         STATUS_PRIVILEGE_NOT_HELD, "NtCreateSymbolicLinkObject OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");
                CloseHandle(sym);
            }
            CloseHandle(dir);
        }
    }

    /* 3. NtCreateKeyedEvent OBJ_OPENIF precedence */
    {
        WCHAR kname[96];
        swprintf(kname, 96, L"\\BaseNamedObjects\\H49KE_%lu", (unsigned long)GetCurrentProcessId());
        TT_UNICODE_STRING us;
        TT_OBJECT_ATTRIBUTES oa;
        init_us(&us, kname);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        HANDLE ke = NULL, h = NULL;
        CHECK_NT(pCreateKE(&ke, 0x000F0003u, &oa, 0), STATUS_SUCCESS, "NtCreateKeyedEvent");
        if (ke) {
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
            CHECK_NT(pCreateKE(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa, 0),
                     STATUS_ACCESS_DENIED, "NtCreateKeyedEvent OBJ_OPENIF reserved bit beats SeSecurityPrivilege");
            CHECK_NT(pCreateKE(&h, ACCESS_SYSTEM_SECURITY_, &oa, 0),
                     STATUS_PRIVILEGE_NOT_HELD, "NtCreateKeyedEvent OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");
            CloseHandle(ke);
        }
    }

    /* 4. NtCreatePrivateNamespace / NtOpenPrivateNamespace Directory ValidAccessMask & access==0 */
    {
        WCHAR bdname[64];
        swprintf(bdname, 64, L"H49BD_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE bd = CreateBoundaryDescriptorW(bdname, 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW");
        if (bd) {
            SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
            PSID world_sid = NULL;
            CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
                  "AllocateAndInitializeSid");
            if (world_sid) {
                CHECK(AddSIDToBoundaryDescriptor(&bd, world_sid), "AddSIDToBoundaryDescriptor");
                TT_OBJECT_ATTRIBUTES oa;
                HANDLE ns = NULL, ns2 = NULL;
                init_oa(&oa, NULL, NULL, 0);

                CHECK_NT(pCreatePns(&ns, 0x04000000u, &oa, bd),
                         STATUS_ACCESS_DENIED, "NtCreatePrivateNamespace rejects reserved bit");
                CHECK_NT(pCreatePns(&ns, SYNCHRONIZE, &oa, bd),
                         STATUS_ACCESS_DENIED, "NtCreatePrivateNamespace rejects SYNCHRONIZE");
                CHECK_NT(pCreatePns(&ns, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa, bd),
                         STATUS_ACCESS_DENIED, "NtCreatePrivateNamespace reserved bit beats SeSecurityPrivilege");
                CHECK_NT(pCreatePns(&ns, ACCESS_SYSTEM_SECURITY_, &oa, bd),
                         STATUS_PRIVILEGE_NOT_HELD, "NtCreatePrivateNamespace pure ACCESS_SYSTEM_SECURITY");
                CHECK_NT(pCreatePns(&ns, DIR_ALL_ACCESS_, &oa, bd),
                         STATUS_SUCCESS, "NtCreatePrivateNamespace valid");

                if (ns) {
                    CHECK_NT(pOpenPns(&ns2, 0, &oa, bd),
                             STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace rejects access==0");
                    CHECK_NT(pOpenPns(&ns2, 0x04000000u, &oa, bd),
                             STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace rejects reserved bit");
                    CHECK_NT(pOpenPns(&ns2, SYNCHRONIZE, &oa, bd),
                             STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace rejects SYNCHRONIZE");
                    CHECK_NT(pOpenPns(&ns2, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa, bd),
                             STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace reserved bit beats SeSecurityPrivilege");
                    CHECK_NT(pOpenPns(&ns2, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa, bd),
                             STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace SYNCHRONIZE beats SeSecurityPrivilege");
                    CHECK_NT(pOpenPns(&ns2, ACCESS_SYSTEM_SECURITY_, &oa, bd),
                             STATUS_PRIVILEGE_NOT_HELD, "NtOpenPrivateNamespace pure ACCESS_SYSTEM_SECURITY");
                    CHECK_NT(pOpenPns(&ns2, DIR_ALL_ACCESS_, &oa, bd),
                             STATUS_SUCCESS, "NtOpenPrivateNamespace valid");
                    if (ns2) CloseHandle(ns2);
                    pDeletePns(ns);
                    CloseHandle(ns);
                }

                /* Also verify access==0 fails with STATUS_ACCESS_DENIED when namespace has a custom SD */
                SECURITY_DESCRIPTOR sd;
                if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
                    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE)) {
                    WCHAR bdname2[64];
                    swprintf(bdname2, 64, L"H49BDSD_%lu", (unsigned long)GetCurrentProcessId());
                    HANDLE bd2 = CreateBoundaryDescriptorW(bdname2, 0);
                    CHECK(bd2 != NULL, "CreateBoundaryDescriptorW custom-SD");
                    if (bd2) {
                        CHECK(AddSIDToBoundaryDescriptor(&bd2, world_sid), "AddSIDToBoundaryDescriptor custom-SD");
                        TT_OBJECT_ATTRIBUTES oa_sd;
                        HANDLE ns_sd = NULL, ns_sd2 = NULL;
                        init_oa(&oa_sd, NULL, NULL, 0);
                        oa_sd.SecurityDescriptor = &sd;
                        CHECK_NT(pCreatePns(&ns_sd, DIR_ALL_ACCESS_, &oa_sd, bd2),
                                 STATUS_SUCCESS, "NtCreatePrivateNamespace custom-SD");
                        if (ns_sd) {
                            init_oa(&oa_sd, NULL, NULL, 0);
                            CHECK_NT(pOpenPns(&ns_sd2, 0, &oa_sd, bd2),
                                     STATUS_ACCESS_DENIED, "NtOpenPrivateNamespace custom-SD rejects access==0");
                            if (ns_sd2) CloseHandle(ns_sd2);
                            pDeletePns(ns_sd);
                            CloseHandle(ns_sd);
                        }
                        DeleteBoundaryDescriptor(bd2);
                    }
                }
                FreeSid(world_sid);
            }
            DeleteBoundaryDescriptor(bd);
        }
    }
}

static volatile DWORD *peb_session_id_ptr(void)
{
    uint8_t *peb = NULL;
#if defined(_WIN64)
    __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
    return (volatile DWORD *)(peb + 0x2C0);
#else
    __asm__ __volatile__("mov %%fs:0x30, %0" : "=r"(peb));
    return (volatile DWORD *)(peb + 0x1D4);
#endif
}

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    TT_UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} TT_SYSTEM_PROCESS_INFORMATION;

static void test_abi05_live_peb_session_id(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtQueryInformationProcess pQIP = (fn_NtQueryInformationProcess)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pQIP && pQSI, "NtQueryInformationProcess / NtQuerySystemInformation");
    if (!pQIP || !pQSI) return;

    volatile DWORD *psid = peb_session_id_ptr();
    DWORD orig = *psid;
    DWORD canary = (orig == 0x1337u) ? 0x2448u : 0x1337u;
    DWORD pid = GetCurrentProcessId();

    *psid = canary;

    DWORD got = 0;
    CHECK(ProcessIdToSessionId(pid, &got) && got == canary, "ProcessIdToSessionId reflects live PEB.SessionId");

    ULONG psi = 0, rl = 0;
    CHECK_NT(pQIP(GetCurrentProcess(), 24 /* ProcessSessionInformation */, &psi, sizeof(psi), &rl),
             STATUS_SUCCESS, "NtQueryInformationProcess(ProcessSessionInformation)");
    CHECK(psi == canary, "ProcessSessionInformation reflects live PEB.SessionId");

    /* ProcessTelemetryIdInformation (class 64) also queries tt_process_session(pid) */
    {
        struct {
            ULONG HeaderSize;
            ULONG ProcessId;
            ULONGLONG ProcessStartKey;
            ULONGLONG CreateTime;
            ULONGLONG CreateInterruptTime;
            ULONGLONG CreateUnbiasedInterruptTime;
            ULONGLONG ProcessSequenceNumber;
            ULONGLONG SessionCreateTime;
            ULONG SessionId;
            ULONG BootId;
            ULONG ImageChecksum;
            ULONG ImageTimeDateStamp;
            GUID UserSidOffset;
            GUID ImagePathOffset;
            GUID PackageNameOffset;
        } pti;
        memset(&pti, 0, sizeof(pti));
        pti.HeaderSize = sizeof(pti);
        rl = 0;
        NTSTATUS st = pQIP(GetCurrentProcess(), 64 /* ProcessTelemetryIdInformation */, &pti, sizeof(pti), &rl);
        CHECK_NT(st, STATUS_SUCCESS, "NtQueryInformationProcess(ProcessTelemetryIdInformation)");
        if (st == STATUS_SUCCESS)
            CHECK(pti.SessionId == canary, "ProcessTelemetryIdInformation reflects live PEB.SessionId");
    }

    /* Smoke NtQuerySystemInformation(SystemProcessInformation) */
    ULONG buf_sz = 64 * 1024;
    BYTE *buf = (BYTE *)malloc(buf_sz);
    CHECK(buf != NULL, "alloc QSI buf");
    if (buf) {
        NTSTATUS st = pQSI(5 /* SystemProcessInformation */, buf, buf_sz, &rl);
        if (st == STATUS_INFO_LENGTH_MISMATCH && rl > buf_sz) {
            buf_sz = rl + 8192;
            BYTE *nb = (BYTE *)realloc(buf, buf_sz);
            if (nb) { buf = nb; st = pQSI(5, buf, buf_sz, &rl); }
        }
        CHECK_NT(st, STATUS_SUCCESS, "NtQuerySystemInformation(SystemProcessInformation)");
        int found = 0;
        if (st == STATUS_SUCCESS) {
            size_t off = 0;
            for (;;) {
                const TT_SYSTEM_PROCESS_INFORMATION *sp = (const TT_SYSTEM_PROCESS_INFORMATION *)(buf + off);
                if ((DWORD)(ULONG_PTR)sp->UniqueProcessId == pid) {
                    found = 1;
                    break;
                }
                if (!sp->NextEntryOffset) break;
                off += sp->NextEntryOffset;
            }
        }
        CHECK(found, "self process found in SystemProcessInformation");
        free(buf);
    }

    *psid = orig;
    got = ~orig;
    CHECK(ProcessIdToSessionId(pid, &got) && got == orig, "ProcessIdToSessionId reflects restored PEB.SessionId");
}

static void test_msvfw32_big_bih_and_drawdib(void)
{
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "load msvfw32.dll");
    if (!vfw) return;

    typedef LRESULT (WINAPI *fn_DrawDibProfileDisplay)(BITMAPINFOHEADER *);
    typedef HANDLE (WINAPI *fn_DrawDibOpen)(void);
    typedef BOOL (WINAPI *fn_DrawDibStart)(HANDLE, DWORD);
    typedef BOOL (WINAPI *fn_DrawDibStop)(HANDLE);
    typedef BOOL (WINAPI *fn_DrawDibEnd)(HANDLE);
    typedef BOOL (WINAPI *fn_DrawDibClose)(HANDLE);

    fn_DrawDibProfileDisplay pProf = (fn_DrawDibProfileDisplay)GetProcAddress(vfw, "DrawDibProfileDisplay");
    fn_DrawDibOpen pOpen = (fn_DrawDibOpen)GetProcAddress(vfw, "DrawDibOpen");
    fn_DrawDibStart pStart = (fn_DrawDibStart)GetProcAddress(vfw, "DrawDibStart");
    fn_DrawDibStop pStop = (fn_DrawDibStop)GetProcAddress(vfw, "DrawDibStop");
    fn_DrawDibEnd pEnd = (fn_DrawDibEnd)GetProcAddress(vfw, "DrawDibEnd");
    fn_DrawDibClose pClose = (fn_DrawDibClose)GetProcAddress(vfw, "DrawDibClose");
    CHECK(pProf && pOpen && pStart && pStop && pEnd && pClose, "msvfw32 exports");
    if (!pProf || !pOpen || !pStart || !pStop || !pEnd || !pClose) { FreeLibrary(vfw); return; }

    /* H49-UNI-08: >64 KiB BITMAPINFOHEADER must not be artificially rejected */
    const DWORD big_sz = 70000u;
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)calloc(1, big_sz);
    CHECK(bih != NULL, "alloc >64KiB BIH");
    if (bih) {
        bih->biSize = big_sz;
        bih->biWidth = 16;
        bih->biHeight = 16;
        bih->biPlanes = 1;
        bih->biBitCount = 24;
        bih->biCompression = BI_RGB;
        LRESULT pr = pProf(bih);
        CHECK(pr != (LRESULT)-1 && pr > 0, "DrawDibProfileDisplay accepts >64KiB biSize");
        free(bih);
    }

    HANDLE hdd = pOpen();
    CHECK(hdd != NULL, "DrawDibOpen");
    if (hdd) {
        CHECK(pStart(hdd, 33), "DrawDibStart");
        CHECK(pStop(hdd), "DrawDibStop");
        CHECK(pEnd(hdd), "DrawDibEnd");
        CHECK(pClose(hdd), "DrawDibClose");
    }
    FreeLibrary(vfw);
}

static void test_wininet_persite_and_appcache(void)
{
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "load wininet.dll");
    if (!wi) return;

    typedef BOOL (WINAPI *fn_Clear)(void);
    typedef BOOL (WINAPI *fn_SetW)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_EnumW)(LPWSTR, ULONG *, ULONG *, ULONG);
    typedef struct { DWORD count; void *groups; } AC_LIST;
    typedef DWORD (WINAPI *fn_AcGet)(AC_LIST *);
    typedef void (WINAPI *fn_AcFree)(AC_LIST *);

    fn_Clear pClear = (fn_Clear)GetProcAddress(wi, "InternetClearAllPerSiteCookieDecisions");
    fn_SetW pSetW = (fn_SetW)GetProcAddress(wi, "InternetSetPerSiteCookieDecisionW");
    fn_EnumW pEnumW = (fn_EnumW)GetProcAddress(wi, "InternetEnumPerSiteCookieDecisionW");
    fn_AcGet pAcGet = (fn_AcGet)GetProcAddress(wi, "AppCacheGetGroupList");
    fn_AcFree pAcFree = (fn_AcFree)GetProcAddress(wi, "AppCacheFreeGroupList");

    CHECK(pClear && pSetW && pEnumW && pAcGet && pAcFree, "wininet exports");
    if (pClear && pSetW && pEnumW) {
        CHECK(pClear(), "InternetClearAllPerSiteCookieDecisions");
        const int N = 128;
        for (int i = 0; i < N; i++) {
            WCHAR host[64];
            swprintf(host, 64, L"site%03d.example.test", i);
            CHECK(pSetW(host, (DWORD)(1 + (i % 4))), "InternetSetPerSiteCookieDecisionW");
        }
        /* Forward sequential enum + same-index size-query probe */
        for (int i = 0; i < N; i++) {
            WCHAR want[64], got[64];
            swprintf(want, 64, L"site%03d.example.test", i);
            ULONG sz = 0, dec = 0;
            BOOL r0 = pEnumW(NULL, &sz, &dec, (ULONG)i);
            CHECK(!r0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == wcslen(want) + 1,
                  "enum size probe");
            sz = 64;
            CHECK(pEnumW(got, &sz, &dec, (ULONG)i) && wcscmp(got, want) == 0 && dec == (ULONG)(1 + (i % 4)),
                  "enum forward sequential match");
        }
        /* Backward sequential enum */
        for (int i = N - 1; i >= 0; i--) {
            WCHAR want[64], got[64];
            swprintf(want, 64, L"site%03d.example.test", i);
            ULONG sz = 64, dec = 0;
            CHECK(pEnumW(got, &sz, &dec, (ULONG)i) && wcscmp(got, want) == 0, "enum backward match");
        }
        /* Mutate mid-map (delete site064) and verify cursor invalidation */
        CHECK(pSetW(L"site064.example.test", 0), "delete mid site");
        {
            WCHAR got[64];
            ULONG sz = 64, dec = 0;
            CHECK(pEnumW(got, &sz, &dec, 64) && wcscmp(got, L"site065.example.test") == 0,
                  "enum after delete reflects mutation");
            sz = 64;
            CHECK(!pEnumW(got, &sz, &dec, (ULONG)(N - 1)) && GetLastError() == ERROR_NO_MORE_ITEMS,
                  "enum past end after delete");
        }
        CHECK(pClear(), "clear persite cookies");
    }
    if (pAcGet && pAcFree) {
        AC_LIST list;
        list.count = 0xDEADBEEFu;
        list.groups = (void *)(uintptr_t)0x1234;
        CHECK(pAcGet(&list) == 0 && list.count == 0 && list.groups == NULL, "AppCacheGetGroupList empty");
        pAcFree(&list);
    }
    FreeLibrary(wi);
}

static void test_subsystems_smoke(void)
{
    /* msasn1 smoke */
    HMODULE asn = LoadLibraryA("msasn1.dll");
    if (asn) {
        typedef void *(WINAPI *fn_CreateMod)(DWORD, DWORD, DWORD, DWORD, const void *, const void *, const void *, const void *, const void *);
        typedef void (WINAPI *fn_CloseMod)(void *);
        fn_CreateMod pCM = (fn_CreateMod)GetProcAddress(asn, "ASN1_CreateModule");
        fn_CloseMod pXM = (fn_CloseMod)GetProcAddress(asn, "ASN1_CloseModule");
        CHECK(pCM && pXM, "msasn1 exports");
        if (pCM && pXM) {
            void *m = pCM(0, 0 /* BER */, 0, 0, NULL, NULL, NULL, NULL, NULL);
            if (m) pXM(m);
        }
        FreeLibrary(asn);
    }

    /* fwpuclnt smoke */
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    if (fwp) {
        typedef DWORD (WINAPI *fn_Open)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *fn_Close)(HANDLE);
        fn_Open pO = (fn_Open)GetProcAddress(fwp, "FwpmEngineOpen0");
        fn_Close pC = (fn_Close)GetProcAddress(fwp, "FwpmEngineClose0");
        CHECK(pO && pC, "fwpuclnt exports");
        if (pO && pC) {
            HANDLE eng = NULL;
            DWORD err = pO(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
            CHECK(err == 0 && eng != NULL, "FwpmEngineOpen0");
            if (eng) CHECK(pC(eng) == 0, "FwpmEngineClose0");
        }
        FreeLibrary(fwp);
    }

    /* winspool smoke (prn_handle::mu UnwindLock in ClosePrinter) */
    HMODULE wsp = LoadLibraryA("winspool.drv");
    if (wsp) {
        typedef BOOL (WINAPI *fn_OpenW)(LPWSTR, LPHANDLE, void *);
        typedef BOOL (WINAPI *fn_Close)(HANDLE);
        fn_OpenW pO = (fn_OpenW)GetProcAddress(wsp, "OpenPrinterW");
        fn_Close pC = (fn_Close)GetProcAddress(wsp, "ClosePrinter");
        CHECK(pO && pC, "winspool exports");
        if (pO && pC) {
            HANDLE h = NULL;
            if (pO(NULL, &h, NULL) && h) CHECK(pC(h), "ClosePrinter");
        }
        FreeLibrary(wsp);
    }

    /* qedit & dsound_fx COM smoke */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        static const CLSID CLSID_SampleGrabber_ = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
        static const IID IID_ISampleGrabber_ = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };
        IUnknown *sg = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_, NULL, CLSCTX_INPROC_SERVER, &IID_ISampleGrabber_, (void **)&sg);
        CHECK(SUCCEEDED(hr) && sg != NULL, "CoCreateInstance CLSID_SampleGrabber");
        if (sg) {
            typedef HRESULT (WINAPI *fn_SetOneShot)(IUnknown *, BOOL);
            typedef HRESULT (WINAPI *fn_SetBuf)(IUnknown *, BOOL);
            void **vt = *(void ***)sg;
            CHECK(((fn_SetOneShot)vt[3])(sg, TRUE) == S_OK, "ISampleGrabber::SetOneShot");
            CHECK(((fn_SetBuf)vt[6])(sg, TRUE) == S_OK, "ISampleGrabber::SetBufferSamples");
            sg->lpVtbl->Release(sg);
        }

        static const CLSID CLSID_DSFXEcho_ = { 0xef3e932c, 0xd40b, 0x4f51, { 0x8c, 0xcf, 0x3f, 0x98, 0xf1, 0xb2, 0x9d, 0x5d } };
        static const IID IID_IMediaObject_ = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
        IUnknown *dmo = NULL;
        hr = CoCreateInstance(&CLSID_DSFXEcho_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&dmo);
        CHECK(SUCCEEDED(hr) && dmo != NULL, "CoCreateInstance CLSID_DSFXEcho");
        if (dmo) {
            typedef HRESULT (WINAPI *fn_Flush)(IUnknown *);
            void **vt = *(void ***)dmo;
            CHECK(((fn_Flush)vt[16])(dmo) == S_OK, "DMO IMediaObject::Flush");
            dmo->lpVtbl->Release(dmo);
        }
        CoUninitialize();
    }
}

int main(void)
{
    test_abi04_nt_security();
    test_abi05_live_peb_session_id();
    test_msvfw32_big_bih_and_drawdib();
    test_wininet_persite_and_appcache();
    test_subsystems_smoke();

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_ABI4_DLK1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H49_P1_ABI4_DLK1_1440 OK\n");
    return 0;
}
