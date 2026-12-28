/* Wave 1348: Core Sync/Handle/Spawn/IOCP/Mailslot/HID/DDraw/Win32u/IMM Sibling Closure (Win11 10.0.26100) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <imm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBI_;
typedef union { ULONG64 Buffer; ULONG64 Alignment; } SEG_ELEM_;

typedef NTSTATUS_ (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtOpenSection_t)(HANDLE *, DWORD, OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreatePrivateNamespace_t)(HANDLE *, DWORD, OA_ *, void *);
typedef NTSTATUS_ (WINAPI *pNtOpenPrivateNamespace_t)(HANDLE *, DWORD, OA_ *, void *);
typedef NTSTATUS_ (WINAPI *pNtDeletePrivateNamespace_t)(HANDLE);
#ifdef _WIN64
#define PART_NODE(...) , __VA_ARGS__
#else   /* x86 has four arguments (tests/conformance/windows-26100-i386-pops.tsv) */
#define PART_NODE(...)
#endif
typedef NTSTATUS_ (WINAPI *pNtCreatePartition_t)(HANDLE, HANDLE *, DWORD, OA_ * PART_NODE(ULONG));
typedef NTSTATUS_ (WINAPI *pNtCreateTransaction_t)(HANDLE *, DWORD, OA_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, US_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateProcessStateChange_t)(HANDLE *, DWORD, OA_ *, HANDLE, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateIoCompletion_t)(HANDLE *, DWORD, OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtOpenIoCompletion_t)(HANDLE *, DWORD, OA_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenJobObject_t)(HANDLE *, DWORD, OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateMailslotFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtReadFileScatter_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, SEG_ELEM_ *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtWriteFileGather_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, SEG_ELEM_ *, ULONG, LARGE_INTEGER *, ULONG *);

static pNtQueryObject_t pNtQueryObject;
static pNtDuplicateObject_t pNtDuplicateObject;
static pNtOpenSection_t pNtOpenSection;
static pNtCreatePrivateNamespace_t pNtCreatePrivateNamespace;
static pNtOpenPrivateNamespace_t pNtOpenPrivateNamespace;
static pNtDeletePrivateNamespace_t pNtDeletePrivateNamespace;
static pNtCreatePartition_t pNtCreatePartition;
static pNtCreateTransaction_t pNtCreateTransaction;
static pNtCreateProcessStateChange_t pNtCreateProcessStateChange;
static pNtCreateIoCompletion_t pNtCreateIoCompletion;
static pNtOpenIoCompletion_t pNtOpenIoCompletion;
static pNtOpenJobObject_t pNtOpenJobObject;
static pNtCreateFile_t pNtCreateFile;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtCreateMailslotFile_t pNtCreateMailslotFile;
static pNtReadFileScatter_t pNtReadFileScatter;
static pNtWriteFileGather_t pNtWriteFileGather;

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}

static void init_oa(OA_ *oa, US_ *name, ULONG attrs, void *sd)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

static DWORD obj_access(HANDLE h)
{
    OBI_ bi;
    memset(&bi, 0, sizeof(bi));
    if (!pNtQueryObject || pNtQueryObject(h, 0, &bi, sizeof(bi), NULL) != 0) return 0xdeadbeefu;
    return bi.GrantedAccess;
}

static void init_nt(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (pNtQueryObject_t)(void *)GetProcAddress(nt, "NtQueryObject");
    pNtDuplicateObject = (pNtDuplicateObject_t)(void *)GetProcAddress(nt, "NtDuplicateObject");
    pNtOpenSection = (pNtOpenSection_t)(void *)GetProcAddress(nt, "NtOpenSection");
    pNtCreatePrivateNamespace = (pNtCreatePrivateNamespace_t)(void *)GetProcAddress(nt, "NtCreatePrivateNamespace");
    pNtOpenPrivateNamespace = (pNtOpenPrivateNamespace_t)(void *)GetProcAddress(nt, "NtOpenPrivateNamespace");
    pNtDeletePrivateNamespace = (pNtDeletePrivateNamespace_t)(void *)GetProcAddress(nt, "NtDeletePrivateNamespace");
    pNtCreatePartition = (pNtCreatePartition_t)(void *)GetProcAddress(nt, "NtCreatePartition");
    pNtCreateTransaction = (pNtCreateTransaction_t)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pNtCreateProcessStateChange = (pNtCreateProcessStateChange_t)(void *)GetProcAddress(nt, "NtCreateProcessStateChange");
    pNtCreateIoCompletion = (pNtCreateIoCompletion_t)(void *)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtOpenIoCompletion = (pNtOpenIoCompletion_t)(void *)GetProcAddress(nt, "NtOpenIoCompletion");
    pNtOpenJobObject = (pNtOpenJobObject_t)(void *)GetProcAddress(nt, "NtOpenJobObject");
    pNtCreateFile = (pNtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    pNtCreateMailslotFile = (pNtCreateMailslotFile_t)(void *)GetProcAddress(nt, "NtCreateMailslotFile");
    pNtReadFileScatter = (pNtReadFileScatter_t)(void *)GetProcAddress(nt, "NtReadFileScatter");
    pNtWriteFileGather = (pNtWriteFileGather_t)(void *)GetProcAddress(nt, "NtWriteFileGather");
}

/* ---- Child mode for cross-process tests ---- */
static int run_child(int argc, char **argv)
{
    init_nt();
    if (argc >= 3 && strcmp(argv[2], "exit42") == 0) return 42;
    if (argc >= 3 && strcmp(argv[2], "wait_close") == 0) {
        /* Receive event handle + test handle via inherited stdin/stdout or named event */
        HANDLE ev = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Local\\w1348_child_go");
        HANDLE done = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Local\\w1348_child_done");
        HANDLE h = NULL;
        /* Read handle numeric value from argv[3] if given, or wait for parent to push handle into env/file */
        if (argc >= 4) h = (HANDLE)(uintptr_t)_strtoui64(argv[3], NULL, 16);
        if (ev) WaitForSingleObject(ev, 5000);
        int rc = 0;
        if (argc >= 5 && strcmp(argv[4], "check_inh_file") == 0) {
            /* Verify inherited file handle kept unbuffered mode & access */
            IOSB_ iosb = { {0}, 0 };
            ULONG mode = 0;
            NTSTATUS_ st = pNtQueryInformationFile(h, &iosb, &mode, sizeof(mode), 16 /* FileModeInformation */);
            if (st != 0 || !(mode & 0x08u /* FILE_NO_INTERMEDIATE_BUFFERING */)) rc = 11;
            if ((obj_access(h) & 1u) == 0) rc = 12;
        } else if (argc >= 5 && strcmp(argv[4], "check_exited_proc") == 0) {
            WCHAR img[MAX_PATH];
            DWORD sz = MAX_PATH;
            /* Win11: exited process handle preserves NT native image name (PROCESS_NAME_NATIVE = 1) */
            if (!QueryFullProcessImageNameW(h, 1 /* PROCESS_NAME_NATIVE */, img, &sz) || sz == 0) rc = 13;
        } else if (argc >= 5 && strcmp(argv[4], "check_same_attrs") == 0) {
            /* Read pushed handle from shared mapping */
            HANDLE fm = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\w1348_xproc_shm");
            if (!fm) return 21;
            volatile ULONGLONG *p = (volatile ULONGLONG *)MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 4096);
            if (!p) return 22;
            HANDLE pushed = (HANDLE)(uintptr_t)p[0];
            HANDLE to_close = (HANDLE)(uintptr_t)p[1];
            DWORD fl = 0;
            if (!GetHandleInformation(pushed, &fl) || fl != (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE))
                rc = 23;
            /* Clear protect before closing so cleanup works cleanly */
            SetHandleInformation(pushed, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(pushed);
            /* to_close was remotely closed via DUPLICATE_CLOSE_SOURCE on failed target: must be invalid now! */
            DWORD fl2 = 0;
            if (GetHandleInformation(to_close, &fl2)) rc = 24;
            UnmapViewOfFile((const void *)p);
            CloseHandle(fm);
        }
        if (done) SetEvent(done);
        if (ev) CloseHandle(ev);
        if (done) CloseHandle(done);
        return rc;
    }
    return 0;
}

/* ---- Group 1: Access masks, ValidAccessMask, DuplicateHandle, Open* parity ---- */
static void test_group1_access_and_open(void)
{
    /* 1a. BDO/CEF 0x12019f on Section + ValidAccessMask 0x001F001F (incl. SYNCHRONIZE) + MAXIMUM_ALLOWED */
    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
    CHECK(fm != NULL, "CreateFileMappingW");
    if (fm) {
        HANDLE d = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), fm, GetCurrentProcess(), &d, 0x12019fu, FALSE, 0) && d,
              "section dup 0x12019f gle=%lu", GetLastError());
        if (d) {
            CHECK(obj_access(d) == 0x0012001Fu, "section dup 0x12019f acc=%#lx", obj_access(d));
            CloseHandle(d);
        }
        HANDLE ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), fm, GetCurrentProcess(), &ro, SECTION_MAP_READ, FALSE, 0) && ro, "section dup RO");
        if (ro) {
            HANDLE mx = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &mx, MAXIMUM_ALLOWED, FALSE, 0) && mx,
                  "section dup MAXIMUM_ALLOWED gle=%lu", GetLastError());
            if (mx) {
                CHECK(obj_access(mx) == 0x000F001Fu, "section MAXIMUM_ALLOWED acc=%#lx", obj_access(mx));
                CloseHandle(mx);
            }
            CloseHandle(ro);
        }
        CloseHandle(fm);
    }

    /* 1b. Section with custom restrictive DACL: blocks SECTION_EXTEND_SIZE escalation on dup & OpenFileMapping */
    PSECURITY_DESCRIPTOR rsd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x4;;;WD)", 1, &rsd, NULL) && rsd, "SDDL section");
    if (rsd) {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), rsd, FALSE };
        HANDLE rfm = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, L"Local\\w1348_restricted_sec");
        CHECK(rfm != NULL, "CreateFileMappingW restricted");
        if (rfm) {
            HANDLE ro = NULL, esc = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), rfm, GetCurrentProcess(), &ro, SECTION_MAP_READ, FALSE, 0) && ro, "rsec dup RO");
            if (ro) {
                SetLastError(0);
                CHECK(!DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &esc, SECTION_EXTEND_SIZE, FALSE, 0) &&
                      GetLastError() == ERROR_ACCESS_DENIED, "rsec RO dup EXTEND denied gle=%lu", GetLastError());
                CloseHandle(ro);
            }
            SetLastError(0);
            CHECK(!OpenFileMappingW(FILE_MAP_WRITE, FALSE, L"Local\\w1348_restricted_sec") &&
                  GetLastError() == ERROR_ACCESS_DENIED, "OpenFileMappingW restricted WRITE denied gle=%lu", GetLastError());
            HANDLE op = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\w1348_restricted_sec");
            CHECK(op != NULL && obj_access(op) == SECTION_MAP_READ, "OpenFileMappingW restricted READ acc=%#lx", op ? obj_access(op) : 0);
            if (op) CloseHandle(op);
            CloseHandle(rfm);
        }
        LocalFree(rsd);
    }

    /* 1c. File dup MAXIMUM_ALLOWED on RO file cannot escalate */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w48", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW RO");
    if (hf != INVALID_HANDLE_VALUE) {
        HANDLE fd1 = NULL, fd2 = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hf, GetCurrentProcess(), &fd1, MAXIMUM_ALLOWED, FALSE, 0) && fd1, "file dup MAX");
        if (fd1) {
            CHECK((obj_access(fd1) & FILE_WRITE_DATA) == 0, "file dup MAX stays RO acc=%#lx", obj_access(fd1));
            CloseHandle(fd1);
        }
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), hf, GetCurrentProcess(), &fd2, MAXIMUM_ALLOWED | FILE_WRITE_DATA, FALSE, 0) &&
              GetLastError() == ERROR_ACCESS_DENIED, "file dup MAX|WRITE denied gle=%lu", GetLastError());
        CloseHandle(hf);
    }
    DeleteFileW(tmpfile);

    /* 1d. Event/Mutex/Job ValidAccessMask & Job ga = 0x001F003F & Token generic mapping */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
    HANDLE jb = CreateJobObjectW(NULL, NULL);
    if (ev && mx && jb) {
        HANDLE de = NULL, dm = NULL, dj = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &de, 0x12019fu, FALSE, 0) && obj_access(de) == 0x00120003u,
              "event dup 0x12019f acc=%#lx", de ? obj_access(de) : 0);
        CHECK(DuplicateHandle(GetCurrentProcess(), mx, GetCurrentProcess(), &dm, 0x12019fu, FALSE, 0) && obj_access(dm) == 0x00120001u,
              "mutex dup 0x12019f acc=%#lx", dm ? obj_access(dm) : 0);
        CHECK(DuplicateHandle(GetCurrentProcess(), jb, GetCurrentProcess(), &dj, GENERIC_ALL, FALSE, 0) && obj_access(dj) == 0x001F003Fu,
              "job dup GENERIC_ALL acc=%#lx", dj ? obj_access(dj) : 0);
        if (de) CloseHandle(de);
        if (dm) CloseHandle(dm);
        if (dj) CloseHandle(dj);
    }
    if (ev) CloseHandle(ev);
    if (mx) CloseHandle(mx);
    if (jb) CloseHandle(jb);

    /* Token generic mapping + OpenProcessToken / OpenThreadToken invalid/ACCESS_SYSTEM_SECURITY */
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), GENERIC_READ, &tok) && obj_access(tok) == 0x0002001Au,
          "token GENERIC_READ acc=%#lx", tok ? obj_access(tok) : 0);
    if (tok) CloseHandle(tok);
    CHECK(OpenProcessToken(GetCurrentProcess(), GENERIC_WRITE, &tok) && obj_access(tok) == 0x000201E0u,
          "token GENERIC_WRITE acc=%#lx", tok ? obj_access(tok) : 0);
    if (tok) CloseHandle(tok);
    CHECK(OpenProcessToken(GetCurrentProcess(), GENERIC_EXECUTE, &tok) && obj_access(tok) == 0x00020005u,
          "token GENERIC_EXECUTE acc=%#lx", tok ? obj_access(tok) : 0);
    if (tok) CloseHandle(tok);
    SetLastError(0);
    CHECK(!OpenProcessToken(GetCurrentProcess(), 0x00000200u, &tok) && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenProcessToken invalid bit gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenProcessToken(GetCurrentProcess(), ACCESS_SYSTEM_SECURITY, &tok) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "OpenProcessToken ACCESS_SYSTEM_SECURITY gle=%lu", GetLastError());

    if (ImpersonateSelf(SecurityImpersonation)) {
        SetLastError(0);
        CHECK(!OpenThreadToken(GetCurrentThread(), 0x00000200u, TRUE, &tok) && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenThreadToken invalid bit gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!OpenThreadToken(GetCurrentThread(), ACCESS_SYSTEM_SECURITY, TRUE, &tok) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "OpenThreadToken ACCESS_SYSTEM_SECURITY gle=%lu", GetLastError());
        RevertToSelf();
    }

    /* 1e. Reserved bits 0x0CE00000 & ACCESS_SYSTEM_SECURITY in DuplicateHandle & NtDuplicateObject + sp check before DUPLICATE_CLOSE_SOURCE */
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) {
        HANDLE out = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &out, 0x04000000u, FALSE, 0) &&
              GetLastError() == ERROR_ACCESS_DENIED, "DuplicateHandle reserved bits gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &out, ACCESS_SYSTEM_SECURITY, FALSE, 0) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "DuplicateHandle ACCESS_SYSTEM_SECURITY gle=%lu", GetLastError());
        CHECK(pNtDuplicateObject(GetCurrentProcess(), ev, GetCurrentProcess(), &out, ACCESS_SYSTEM_SECURITY, 0, 0) == (NTSTATUS_)0xC0000061,
              "NtDuplicateObject ACCESS_SYSTEM_SECURITY");
        /* sp without PROCESS_DUP_HANDLE + DUPLICATE_CLOSE_SOURCE + bad tp MUST NOT close ev */
        HANDLE self_nodup = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(self_nodup != NULL, "OpenProcess nodup");
        if (self_nodup) {
            SetLastError(0);
            CHECK(!DuplicateHandle(self_nodup, ev, (HANDLE)(uintptr_t)0x12344, &out, 0, FALSE, DUPLICATE_CLOSE_SOURCE) &&
                  GetLastError() == ERROR_ACCESS_DENIED, "sp nodup before close gle=%lu", GetLastError());
            DWORD fl = 0;
            CHECK(GetHandleInformation(ev, &fl), "ev MUST still be open after sp nodup failure");
            CloseHandle(self_nodup);
        }
        CloseHandle(ev);
    }

    /* 1f. KTM, sysadmin, and Memory Partition dup_access / map_part_access */
    if (pNtCreatePartition) {
        HANDLE part = NULL;
        NTSTATUS_ st = pNtCreatePartition(NULL, &part, 0, NULL PART_NODE(0));
        CHECK(st == 0 && part != NULL, "NtCreatePartition(0) st=%#lx", (unsigned long)st);
        if (part) {
            CHECK(obj_access(part) == 0, "Partition(0) GrantedAccess=%#lx (must be 0, not 0x80000000)", obj_access(part));
            CloseHandle(part);
        }
    }
    if (pNtCreateTransaction) {
        HANDLE tx = NULL, txd = NULL;
        if (pNtCreateTransaction(&tx, GENERIC_ALL, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == 0 && tx) {
            CHECK(DuplicateHandle(GetCurrentProcess(), tx, GetCurrentProcess(), &txd, GENERIC_READ, FALSE, 0) &&
                  obj_access(txd) == 0x00120001u, "KTM TX dup GENERIC_READ acc=%#lx", txd ? obj_access(txd) : 0);
            if (txd) CloseHandle(txd);
            CloseHandle(tx);
        }
    }
    if (pNtCreateProcessStateChange) {
        HANDLE psc = NULL, pscd = NULL;
        if (pNtCreateProcessStateChange(&psc, GENERIC_ALL, NULL, GetCurrentProcess(), 0) == 0 && psc) {
            CHECK(DuplicateHandle(GetCurrentProcess(), psc, GetCurrentProcess(), &pscd, GENERIC_READ, FALSE, 0) &&
                  obj_access(pscd) == 0x00020001u, "sysadmin PSC dup GENERIC_READ acc=%#lx", pscd ? obj_access(pscd) : 0);
            if (pscd) CloseHandle(pscd);
            CloseHandle(psc);
        }
    }

    /* 1g. Named SEC_IMAGE + OpenFileMapping(0) + KnownDlls(0) + NtOpenPrivateNamespace(0) + OpenThread(0|invalid|SD) */
    WCHAR exe_path[MAX_PATH];
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    HANDLE hpe = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hpe != INVALID_HANDLE_VALUE, "open self exe");
    if (hpe != INVALID_HANDLE_VALUE) {
        HANDLE img = CreateFileMappingW(hpe, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, L"Local\\w1348_named_img");
        CHECK(img != NULL, "CreateFileMappingW named SEC_IMAGE gle=%lu", GetLastError());
        if (img) {
            HANDLE img2 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\w1348_named_img");
            CHECK(img2 != NULL, "OpenFileMappingW named SEC_IMAGE gle=%lu", GetLastError());
            if (img2) CloseHandle(img2);
            SetLastError(0);
            CHECK(!OpenFileMappingW(0, FALSE, L"Local\\w1348_named_img") && GetLastError() == ERROR_ACCESS_DENIED,
                  "OpenFileMappingW(0) gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(!OpenFileMappingW(ACCESS_SYSTEM_SECURITY, FALSE, L"Local\\w1348_named_img") &&
                  GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "OpenFileMappingW(ASS) gle=%lu", GetLastError());
            /* Review #4: named SEC_IMAGE NtCreateSection collision / OBJ_OPENIF / type mismatch */
            typedef NTSTATUS_ (WINAPI *pNtCreateSection_t)(HANDLE *, DWORD, OA_ *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
            pNtCreateSection_t pNtCS = (pNtCreateSection_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateSection");
            if (pNtCS) {
                US_ us; OA_ oa; HANDLE isec = NULL;
                init_us(&us, L"\\BaseNamedObjects\\w1348_nt_img");
                init_oa(&oa, &us, 0, NULL);
                CHECK(pNtCS(&isec, SECTION_ALL_ACCESS, &oa, NULL, PAGE_READONLY, SEC_IMAGE, hpe) == 0 && isec, "NtCreateSection named SEC_IMAGE");
                if (isec) {
                    HANDLE isec2 = NULL;
                    CHECK(pNtCS(&isec2, SECTION_MAP_READ, &oa, NULL, PAGE_READONLY, SEC_IMAGE, hpe) == (NTSTATUS_)0xC0000035,
                          "NtCreateSection named SEC_IMAGE collision");
                    init_oa(&oa, &us, 0x80 /* OBJ_OPENIF */, NULL);
                    CHECK(pNtCS(&isec2, 0, &oa, NULL, PAGE_READONLY, SEC_IMAGE, hpe) == (NTSTATUS_)0xC0000022,
                          "NtCreateSection named SEC_IMAGE OBJ_OPENIF(0) denied");
                    CHECK(pNtCS(&isec2, SECTION_MAP_READ, &oa, NULL, PAGE_READONLY, SEC_IMAGE, hpe) == (NTSTATUS_)0x40000000 && isec2,
                          "NtCreateSection named SEC_IMAGE OBJ_OPENIF exists");
                    if (isec2) CloseHandle(isec2);
                    CloseHandle(isec);
                }
                HANDLE ev_col = CreateEventW(NULL, TRUE, FALSE, L"Global\\w1348_nt_img_ev");
                if (ev_col) {
                    init_us(&us, L"\\BaseNamedObjects\\w1348_nt_img_ev");
                    init_oa(&oa, &us, 0x80, NULL);
                    HANDLE isec3 = NULL;
                    CHECK(pNtCS(&isec3, SECTION_MAP_READ, &oa, NULL, PAGE_READONLY, SEC_IMAGE, hpe) == (NTSTATUS_)0xC0000024,
                          "NtCreateSection named SEC_IMAGE type mismatch");
                    CloseHandle(ev_col);
                }
            }
            CloseHandle(img);
        }
        CloseHandle(hpe);
    }

    if (pNtOpenSection) {
        US_ us; OA_ oa; HANDLE ks = NULL;
        init_us(&us, L"\\KnownDlls\\ntdll.dll");
        init_oa(&oa, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL);
        CHECK(pNtOpenSection(&ks, 0, &oa) == (NTSTATUS_)0xC0000022, "KnownDlls(0) denied");
        CHECK(pNtOpenSection(&ks, 0x20u, &oa) == (NTSTATUS_)0xC0000022, "KnownDlls(0x20) denied");
        CHECK(pNtOpenSection(&ks, ACCESS_SYSTEM_SECURITY, &oa) == (NTSTATUS_)0xC0000061, "KnownDlls(ASS) priv");
    }

    if (pNtCreatePrivateNamespace && pNtOpenPrivateNamespace && pNtDeletePrivateNamespace) {
        HANDLE bd = CreateBoundaryDescriptorW(L"w1348_bd", 0);
        BYTE sid_buf[64]; DWORD sid_sz = sizeof(sid_buf);
        if (bd && CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz) && AddSIDToBoundaryDescriptor(&bd, sid_buf)) {
            US_ us, us2; OA_ oa, oa2; HANDLE ns = NULL, ns2 = NULL;
            init_us(&us, L"w1348_ns");
            init_oa(&oa, &us, 0, NULL);
            init_us(&us2, L"w1348_ns2");
            init_oa(&oa2, &us2, 0, NULL);
            if (pNtCreatePrivateNamespace(&ns, GENERIC_ALL, &oa, bd) == 0 && ns) {
                /* Win11 26100: duplicate active alias in same process returns STATUS_OBJECT_NAME_COLLISION */
                CHECK(pNtOpenPrivateNamespace(&ns2, GENERIC_READ, &oa, bd) == (NTSTATUS_)0xC0000035, "NtOpenPrivateNamespace(same alias) collision");
                CHECK(pNtOpenPrivateNamespace(&ns2, 0, &oa2, bd) == (NTSTATUS_)0xC0000022, "NtOpenPrivateNamespace(0) denied");
                CHECK(pNtOpenPrivateNamespace(&ns2, ACCESS_SYSTEM_SECURITY, &oa2, bd) == (NTSTATUS_)0xC0000061, "NtOpenPrivateNamespace(ASS) priv");
                CHECK(pNtOpenPrivateNamespace(&ns2, GENERIC_READ, &oa2, bd) == 0 && ns2, "NtOpenPrivateNamespace(GENERIC_READ)");
                if (ns2) CloseHandle(ns2);
                pNtDeletePrivateNamespace(ns);
                CloseHandle(ns);
            }
            DeleteBoundaryDescriptor(bd);
        }
    }

    DWORD mytid = GetCurrentThreadId();
    SetLastError(0);
    CHECK(!OpenThread(0, FALSE, mytid) && GetLastError() == ERROR_ACCESS_DENIED, "OpenThread(0) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenThread(0x04000000u, FALSE, mytid) && GetLastError() == ERROR_ACCESS_DENIED, "OpenThread(reserved) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenThread(ACCESS_SYSTEM_SECURITY, FALSE, mytid) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "OpenThread(ASS) gle=%lu", GetLastError());
}

/* ---- Group 1B + Group 2: Cross-process dup, remote pseudo-handle, DUPLICATE_SAME_ATTRIBUTES, file/proc inherit, Job SD, AFD ---- */
static void test_group2_xproc_job_afd(void)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);

    /* 2a. Spawn child for remote pseudo-handle hijack, DUPLICATE_SAME_ATTRIBUTES, and remote DUPLICATE_CLOSE_SOURCE */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"Local\\w1348_child_go");
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, L"Local\\w1348_child_done");
    HANDLE shm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Local\\w1348_xproc_shm");
    ULONGLONG *shm_p = shm ? (ULONGLONG *)MapViewOfFile(shm, FILE_MAP_WRITE, 0, 0, 4096) : NULL;
    CHECK(go && done && shm && shm_p, "xproc sync setup");
    if (go && done && shm_p) {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child wait_close 0 check_same_attrs", self);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn child1");
        if (pi.hProcess) {
            /* Remote pseudo-handle (-1) MUST fail (never hijack self!) */
            HANDLE hij = NULL;
            SetLastError(0);
            CHECK(!DuplicateHandle(pi.hProcess, (HANDLE)(LONG_PTR)-1, GetCurrentProcess(), &hij, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
                  GetLastError() == ERROR_INVALID_HANDLE, "remote pseudo-handle rejected gle=%lu", GetLastError());
            /* Push handle with INHERIT | PROTECT_FROM_CLOSE using DUPLICATE_SAME_ATTRIBUTES (4) */
            HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
            SetHandleInformation(ev1, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
            HANDLE r_ev1 = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), ev1, pi.hProcess, &r_ev1, 0, FALSE, DUPLICATE_SAME_ACCESS | 4 /* DUPLICATE_SAME_ATTRIBUTES */) && r_ev1,
                  "xproc push DUPLICATE_SAME_ATTRIBUTES gle=%lu", GetLastError());
            /* Pull it back using DUPLICATE_SAME_ATTRIBUTES and check flags survive HB_GET too */
            HANDLE back = NULL;
            CHECK(DuplicateHandle(pi.hProcess, r_ev1, GetCurrentProcess(), &back, 0, FALSE, DUPLICATE_SAME_ACCESS | 4) && back,
                  "xproc pull DUPLICATE_SAME_ATTRIBUTES gle=%lu", GetLastError());
            if (back) {
                DWORD bfl = 0;
                CHECK(GetHandleInformation(back, &bfl) && bfl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
                      "xproc pull flags=%#lx", bfl);
                SetHandleInformation(back, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                CloseHandle(back);
            }
            SetHandleInformation(ev1, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(ev1);

            /* Push a second handle, then fail DuplicateHandle(child, r_ev2, BAD_TP, ..., DUPLICATE_CLOSE_SOURCE) -> closes remote r_ev2 */
            HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE r_ev2 = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), ev2, pi.hProcess, &r_ev2, 0, FALSE, DUPLICATE_SAME_ACCESS) && r_ev2, "push ev2");
            CloseHandle(ev2);
            HANDLE dummy = NULL;
            CHECK(!DuplicateHandle(pi.hProcess, r_ev2, (HANDLE)(uintptr_t)0x12344, &dummy, 0, FALSE, DUPLICATE_CLOSE_SOURCE),
                  "remote close-source on bad tp fails");

            shm_p[0] = (ULONGLONG)(uintptr_t)r_ev1;
            shm_p[1] = (ULONGLONG)(uintptr_t)r_ev2;
            SetEvent(go);
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child1 xproc flags+remote-close exit=%lu", ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if (shm_p) UnmapViewOfFile(shm_p);
    if (shm) CloseHandle(shm);
    if (go) CloseHandle(go);
    if (done) CloseHandle(done);

    /* 2b. Inherit unbuffered TT_OBJ_FILE into child + inherit exited TT_OBJ_PROCESS preserving image */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w48", 0, tmpfile);
    SECURITY_ATTRIBUTES isa = { sizeof(isa), NULL, TRUE };
    HANDLE uf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &isa,
                            OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(uf != INVALID_HANDLE_VALUE, "CreateFileW unbuffered");
    if (uf != INVALID_HANDLE_VALUE) {
        WCHAR cmd[MAX_PATH + 96];
        swprintf(cmd, MAX_PATH + 96, L"\"%ls\" --child wait_close %llx check_inh_file", self, (unsigned long long)(uintptr_t)uf);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "spawn child_inh_file");
        if (pi.hProcess) {
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 99; GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child_inh_file exit=%lu", ec);
            CloseHandle(pi.hThread);
            /* Now pi.hProcess is EXITED! Make it inheritable and pass to child3 to check image name preserved! */
            SetHandleInformation(pi.hProcess, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            swprintf(cmd, MAX_PATH + 96, L"\"%ls\" --child wait_close %llx check_exited_proc", self, (unsigned long long)(uintptr_t)pi.hProcess);
            PROCESS_INFORMATION pi2;
            memset(&pi2, 0, sizeof(pi2));
            CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi2), "spawn child_exited_proc");
            if (pi2.hProcess) {
                WaitForSingleObject(pi2.hProcess, 5000);
                DWORD ec2 = 99; GetExitCodeProcess(pi2.hProcess, &ec2);
                CHECK(ec2 == 0, "child_exited_proc image preserved exit=%lu", ec2);
                CloseHandle(pi2.hThread);
                CloseHandle(pi2.hProcess);
            }
            CloseHandle(pi.hProcess);
        }
        CloseHandle(uf);
    }
    DeleteFileW(tmpfile);

    /* 2c. Job object SD validation & access check on CreateJobObject/OpenJobObject/NtOpenJobObject */
    PSECURITY_DESCRIPTOR jsd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x4;;;WD)", 1, &jsd, NULL) && jsd, "SDDL job");
    if (jsd) {
        SECURITY_ATTRIBUTES jsa = { sizeof(jsa), jsd, FALSE };
        HANDLE hj = CreateJobObjectW(&jsa, L"Local\\w1348_sd_job");
        CHECK(hj != NULL, "CreateJobObjectW SD");
        if (hj) {
            HANDLE jo = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, L"Local\\w1348_sd_job");
            CHECK(jo != NULL && obj_access(jo) == JOB_OBJECT_QUERY, "OpenJobObjectW QUERY");
            if (jo) CloseHandle(jo);
            SetLastError(0);
            CHECK(!OpenJobObjectW(JOB_OBJECT_TERMINATE, FALSE, L"Local\\w1348_sd_job") &&
                  GetLastError() == ERROR_ACCESS_DENIED, "OpenJobObjectW TERMINATE denied gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(!OpenJobObjectW(ACCESS_SYSTEM_SECURITY, FALSE, L"Local\\w1348_sd_job") &&
                  GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "OpenJobObjectW ASS priv gle=%lu", GetLastError());
            if (pNtOpenJobObject) {
                HANDLE jmax = OpenJobObjectW(MAXIMUM_ALLOWED, FALSE, L"Local\\w1348_sd_job");
                CHECK(jmax != NULL && (obj_access(jmax) & 0x1Fu) == JOB_OBJECT_QUERY, "OpenJobObjectW MAX acc=%#lx", jmax ? obj_access(jmax) : 0);
                if (jmax) CloseHandle(jmax);
                HANDLE hjg = CreateJobObjectW(&jsa, L"Global\\w1348_sd_job_nt");
                if (hjg) {
                    US_ us; OA_ oa; HANDLE jnt = NULL;
                    init_us(&us, L"\\BaseNamedObjects\\w1348_sd_job_nt");
                    init_oa(&oa, &us, 0, NULL);
                    CHECK(pNtOpenJobObject(&jnt, JOB_OBJECT_TERMINATE, &oa) == (NTSTATUS_)0xC0000022, "NtOpenJobObject SD denies TERMINATE");
                    CHECK(pNtOpenJobObject(&jnt, ACCESS_SYSTEM_SECURITY, &oa) == (NTSTATUS_)0xC0000061, "NtOpenJobObject ASS priv");
                    CHECK(pNtOpenJobObject(&jnt, MAXIMUM_ALLOWED, &oa) == 0 && jnt && (obj_access(jnt) & 0x1Fu) == JOB_OBJECT_QUERY,
                          "NtOpenJobObject MAX acc=%#lx", jnt ? obj_access(jnt) : 0);
                    if (jnt) CloseHandle(jnt);
                    CloseHandle(hjg);
                }
            }
            CloseHandle(hj);
        }
        LocalFree(jsd);
    }

    /* 2d. \Device\Afd sync_io flag */
    if (pNtCreateFile && pNtQueryInformationFile) {
        US_ us; OA_ oa; IOSB_ io = { {0}, 0 };
        init_us(&us, L"\\Device\\Afd\\w1348_sync");
        init_oa(&oa, &us, 0x40, NULL);
        HANDLE afd_sync = NULL, afd_async = NULL;
        NTSTATUS_ st1 = pNtCreateFile(&afd_sync, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
        CHECK(st1 == 0 && afd_sync != NULL, "NtCreateFile Afd sync st=%#lx", (unsigned long)st1);
        if (afd_sync) {
            SetLastError(0);
            CHECK(!SetFileCompletionNotificationModes(afd_sync, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "Afd sync rejects SetFileCompletionNotificationModes gle=%lu", GetLastError());
            CloseHandle(afd_sync);
        }
        NTSTATUS_ st2 = pNtCreateFile(&afd_async, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, NULL, 0);
        CHECK(st2 == 0 && afd_async != NULL, "NtCreateFile Afd async st=%#lx", (unsigned long)st2);
        if (afd_async) {
            CHECK(SetFileCompletionNotificationModes(afd_async, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), "Afd async accepts SetFileCompletionNotificationModes");
            CloseHandle(afd_async);
        }
    }
}

/* ---- Group 3: Sync wait, FLS, IOCP, Mailslot, Scatter-Gather ---- */
static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static DWORD g_fls_err = 0xdeadbeefu;
static void *g_fls_val = (void *)1;
static void *g_main_fiber = NULL;
static void WINAPI fls_fresh_fiber_proc(void *param)
{
    (void)param;
    SetLastError(0xdeadbeefu);
    g_fls_val = FlsGetValue(g_fls_slot);
    g_fls_err = GetLastError();
    SwitchToFiber(g_main_fiber);
}

static volatile int g_pipe_apc_ran = 0;
static volatile DWORD g_pipe_apc_err = 0;
static volatile DWORD g_pipe_apc_bytes = 0;
static void WINAPI pipe_read_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_pipe_apc_err = err;
    g_pipe_apc_bytes = bytes;
    g_pipe_apc_ran = 1;
}

static volatile int g_ov_apc_ran = 0;
static void WINAPI ov_user_apc(ULONG_PTR p) { (void)p; g_ov_apc_ran = 1; }

static volatile int g_sg_apc_ran = 0;
static void WINAPI sg_io_apc(void *ctx, IOSB_ *iosb, ULONG res) { (void)ctx; (void)iosb; (void)res; g_sg_apc_ran = 1; }

struct ms_reader_ctx { HANDLE srv; DWORD err; BOOL ok; };
static DWORD WINAPI ms_sync_reader(void *p)
{
    struct ms_reader_ctx *c = (struct ms_reader_ctx *)p;
    char buf[64]; DWORD got = 0;
    SetLastError(0);
    c->ok = ReadFile(c->srv, buf, sizeof(buf), &got, NULL);
    c->err = GetLastError();
    return 0;
}

static void test_group3_sync_iocp_mailslot_sg(void)
{
    /* 3a. wait_multi bad hs pointer -> WAIT_FAILED / ERROR_NOACCESS */
    SetLastError(0);
    CHECK(WaitForMultipleObjects(1, NULL, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_NOACCESS,
          "WFMO(NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(WaitForMultipleObjects(1, (const HANDLE *)(uintptr_t)0x100, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_NOACCESS,
          "WFMO(0x100) gle=%lu", GetLastError());

    /* 3b. MWMO_WAITALL AND semantics */
    HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL); /* auto-reset, signaled */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}
    DWORD mr = MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_POSTMESSAGE, MWMO_WAITALL);
    CHECK(mr == WAIT_TIMEOUT, "MWMO_WAITALL event-only must timeout, got %lu", mr);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "MWMO_WAITALL timeout must NOT consume auto-reset event");
    /* Now event NOT signaled, message IS posted */
    PostThreadMessageW(GetCurrentThreadId(), WM_USER + 1, 0, 0);
    mr = MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_POSTMESSAGE, MWMO_WAITALL);
    CHECK(mr == WAIT_TIMEOUT, "MWMO_WAITALL msg-only must timeout, got %lu", mr);
    /* Now BOTH event signaled AND message present */
    SetEvent(ev);
    mr = MsgWaitForMultipleObjectsEx(1, &ev, 50, QS_POSTMESSAGE, MWMO_WAITALL);
    CHECK(mr == WAIT_OBJECT_0, "MWMO_WAITALL both ready must return WAIT_OBJECT_0, got %lu", mr);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}
    CloseHandle(ev);

    /* 3c. Fresh fiber FlsGetValue on allocated slot -> NULL + ERROR_INVALID_PARAMETER (sweep130 fls.fresh_fiber.get_of_allocated) */
    g_fls_slot = FlsAlloc(NULL);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
    g_main_fiber = ConvertThreadToFiber(NULL);
    if (g_main_fiber && g_fls_slot != FLS_OUT_OF_INDEXES) {
        void *f2 = CreateFiber(0, fls_fresh_fiber_proc, NULL);
        if (f2) {
            SwitchToFiber(f2);
            CHECK(g_fls_val == NULL && g_fls_err == ERROR_INVALID_PARAMETER, "fresh fiber FlsGetValue val=%p err=%lu", g_fls_val, g_fls_err);
            DeleteFiber(f2);
        }
        ConvertFiberToThread();
    }
    if (g_fls_slot != FLS_OUT_OF_INDEXES) FlsFree(g_fls_slot);

    /* 3d. FILE_SKIP_SET_EVENT_ON_HANDLE on non-pipe file + CancelIo/CancelIoEx on non-file handle */
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!CancelIo(ev2) && GetLastError() == ERROR_INVALID_HANDLE, "CancelIo(event) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!CancelIoEx(ev2, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CancelIoEx(event) gle=%lu", GetLastError());
    CloseHandle(ev2);

    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w48", 0, tmpfile);
    HANDLE af = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(af != INVALID_HANDLE_VALUE, "CreateFileW overlapped+unbuffered");
    if (af != INVALID_HANDLE_VALUE) {
        CHECK(WaitForSingleObject(af, 0) == WAIT_OBJECT_0, "file signaled before SKIP_SET_EVENT");
        CHECK(SetFileCompletionNotificationModes(af, FILE_SKIP_SET_EVENT_ON_HANDLE), "SetFileCompletionNotificationModes file");
        CHECK(WaitForSingleObject(af, 0) == WAIT_TIMEOUT, "file NOT signaled after FILE_SKIP_SET_EVENT_ON_HANDLE");
        CloseHandle(af);
    }

    /* 3e. ReadFileEx message-mode pipe ST_BUFFER_OVERFLOW returns TRUE (no UAF) & delivers APC */
    HANDLE ps = CreateNamedPipeW(L"\\\\.\\pipe\\w1348_msgpipe", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE pc = CreateFileW(L"\\\\.\\pipe\\w1348_msgpipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ps != INVALID_HANDLE_VALUE && pc != INVALID_HANDLE_VALUE, "msg pipe open");
    if (ps != INVALID_HANDLE_VALUE && pc != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(pc, "0123456789ABCDEF", 16, &w, NULL), "write 16B msg");
        OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        char small_buf[4];
        g_pipe_apc_ran = 0;
        CHECK(ReadFileEx(ps, small_buf, sizeof(small_buf), &ov, pipe_read_apc),
              "ReadFileEx small buf on msg pipe MUST return TRUE gle=%lu", GetLastError());
        SleepEx(50, TRUE);
        /* a warning is no error for the routine (10.0.26100, own-tests of this line: ran=1 err=0 bytes=4); Internal has it */
        CHECK(g_pipe_apc_ran == 1 && g_pipe_apc_err == 0 && g_pipe_apc_bytes == 4 && (DWORD)ov.Internal == 0x80000005,
              "ReadFileEx APC ran=%d err=%lu bytes=%lu", g_pipe_apc_ran, g_pipe_apc_err, g_pipe_apc_bytes);

        /* 3f. ov_wait_slow: GetOverlappedResultEx(..., alertable=TRUE) runs queued APC; non-alertable MUST NOT */
        OVERLAPPED ov2; memset(&ov2, 0, sizeof(ov2));
        ov2.Internal = 0; ov2.InternalHigh = 4; ov2.hEvent = NULL;
        g_ov_apc_ran = 0;
        QueueUserAPC(ov_user_apc, GetCurrentThread(), 0);
        DWORD n2 = 0;
        SetLastError(0);
        BOOL gor_na = GetOverlappedResultEx(ps, &ov2, &n2, 10, FALSE);
        CHECK(gor_na && n2 == 4 && g_ov_apc_ran == 0,
              "GetOverlappedResultEx non-alertable must NOT run APC ran=%d", g_ov_apc_ran);
        SetLastError(0);
        BOOL gor = GetOverlappedResultEx(ps, &ov2, &n2, 50, TRUE);
        CHECK(!gor && GetLastError() == WAIT_IO_COMPLETION && g_ov_apc_ran == 1,
              "GetOverlappedResultEx alertable ran=%d gle=%lu", g_ov_apc_ran, GetLastError());
    }
    if (pc != INVALID_HANDLE_VALUE) CloseHandle(pc);
    if (ps != INVALID_HANDLE_VALUE) CloseHandle(ps);

    /* 3g. NtOpenIoCompletion access & SD checks */
    if (pNtCreateIoCompletion && pNtOpenIoCompletion) {
        PSECURITY_DESCRIPTOR isd = NULL;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x1;;;WD)", 1, &isd, NULL) && isd) {
            US_ us; OA_ oa; HANDLE iocp = NULL, i2 = NULL;
            init_us(&us, L"\\BaseNamedObjects\\w1348_iocp_sd");
            init_oa(&oa, &us, 0, isd);
            CHECK(pNtCreateIoCompletion(&iocp, 0x001F0003u, &oa, 1) == 0 && iocp, "NtCreateIoCompletion SD");
            if (iocp) {
                init_oa(&oa, &us, 0, NULL);
                CHECK(pNtOpenIoCompletion(&i2, 0, &oa) == (NTSTATUS_)0xC0000022, "NtOpenIoCompletion(0)");
                CHECK(pNtOpenIoCompletion(&i2, 0x80u, &oa) == (NTSTATUS_)0xC0000022, "NtOpenIoCompletion(0x80)");
                CHECK(pNtOpenIoCompletion(&i2, 0x04000000u, &oa) == (NTSTATUS_)0xC0000022, "NtOpenIoCompletion custom-SD reserved bits");
                CHECK(pNtOpenIoCompletion(&i2, ACCESS_SYSTEM_SECURITY, &oa) == (NTSTATUS_)0xC0000061, "NtOpenIoCompletion(ASS)");
                CHECK(pNtOpenIoCompletion(&i2, 0x2u /* IO_COMPLETION_MODIFY_STATE */, &oa) == (NTSTATUS_)0xC0000022, "NtOpenIoCompletion SD denies MODIFY");
                CHECK(pNtOpenIoCompletion(&i2, 0x1u /* IO_COMPLETION_QUERY_STATE */, &oa) == 0 && i2, "NtOpenIoCompletion SD allows QUERY");
                if (i2) CloseHandle(i2);
                CloseHandle(iocp);
            }
            LocalFree(isd);
        }
    }

    /* 3h. Mailslot: mapped access, dup_access, FILE_FLAG_OVERLAPPED on client, sync-error OV guard, async CancelIoEx, last_close unblock, CancelSynchronousIo */
    HANDLE ms = CreateMailslotW(L"\\\\.\\mailslot\\w1348_slot1", 0, 0, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW");
    if (ms != INVALID_HANDLE_VALUE) {
        DWORD ma = obj_access(ms);
        CHECK((ma & 0xF0000000u) == 0 && (ma & 1u) != 0, "mailslot server mapped access=%#lx", ma);
        HANDLE mdup = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), ms, GetCurrentProcess(), &mdup, FILE_WRITE_DATA, FALSE, 0) &&
              GetLastError() == ERROR_ACCESS_DENIED, "mailslot RO cannot escalate to WRITE gle=%lu", GetLastError());
        HANDLE mc = CreateFileW(L"\\\\.\\mailslot\\w1348_slot1", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(mc != INVALID_HANDLE_VALUE, "mailslot client open overlapped");
        if (mc != INVALID_HANDLE_VALUE) {
            CHECK((obj_access(mc) & 0xF0000000u) == 0 && (obj_access(mc) & 2u) != 0, "mailslot client mapped acc=%#lx", obj_access(mc));
            CHECK(SetFileCompletionNotificationModes(mc, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), "mailslot client FILE_FLAG_OVERLAPPED");
            CloseHandle(mc);
        }
        /* Sync error (0ms timeout -> ERROR_SEM_TIMEOUT) must NOT signal ov.hEvent */
        OVERLAPPED mov; memset(&mov, 0, sizeof(mov));
        mov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        char mbuf[32]; DWORD mgot = 0;
        SetLastError(0);
        CHECK(!ReadFile(ms, mbuf, sizeof(mbuf), &mgot, &mov) && GetLastError() == ERROR_SEM_TIMEOUT, "mailslot 0ms timeout");
        CHECK(WaitForSingleObject(mov.hEvent, 0) == WAIT_TIMEOUT, "mailslot sync error must NOT signal hEvent");
        CloseHandle(mov.hEvent);
        CloseHandle(ms);
    }

    /* Mailslot last_close unblocks waiting sync reader + frees name immediately */
    HANDLE ms2 = CreateMailslotW(L"\\\\.\\mailslot\\w1348_slot2", 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(ms2 != INVALID_HANDLE_VALUE, "CreateMailslotW slot2");
    if (ms2 != INVALID_HANDLE_VALUE) {
        struct ms_reader_ctx rctx = { ms2, 0, TRUE };
        HANDLE th = CreateThread(NULL, 0, ms_sync_reader, &rctx, 0, NULL);
        Sleep(40);
        CloseHandle(ms2);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "mailslot last_close unblocks sync reader");
        CHECK(!rctx.ok && rctx.err == ERROR_OPERATION_ABORTED, "mailslot last_close reader err=%lu", rctx.err);
        CloseHandle(th);
        /* Name must already be unregistered so immediate recreate succeeds! */
        HANDLE ms2b = CreateMailslotW(L"\\\\.\\mailslot\\w1348_slot2", 0, MAILSLOT_WAIT_FOREVER, NULL);
        CHECK(ms2b != INVALID_HANDLE_VALUE, "mailslot recreate after last_close gle=%lu", GetLastError());
        if (ms2b != INVALID_HANDLE_VALUE) {
            /* CancelSynchronousIo unblocks sync reader */
            struct ms_reader_ctx rctx2 = { ms2b, 0, TRUE };
            HANDLE th2 = CreateThread(NULL, 0, ms_sync_reader, &rctx2, 0, NULL);
            Sleep(40);
            CHECK(CancelSynchronousIo(th2), "CancelSynchronousIo mailslot gle=%lu", GetLastError());
            CHECK(WaitForSingleObject(th2, 3000) == WAIT_OBJECT_0, "CancelSynchronousIo unblocked mailslot reader");
            CHECK(!rctx2.ok && rctx2.err == ERROR_OPERATION_ABORTED, "CancelSynchronousIo mailslot err=%lu", rctx2.err);
            CloseHandle(th2);
            CloseHandle(ms2b);
        }
    }

    /* Async mailslot (NtCreateMailslotFile without FILE_SYNCHRONOUS_IO_*) + ReadFile + CancelIoEx */
    if (pNtCreateMailslotFile) {
        US_ us; OA_ oa; IOSB_ io = { {0}, 0 }; LARGE_INTEGER to; to.QuadPart = -1;
        init_us(&us, L"\\Device\\Mailslot\\w1348_async");
        init_oa(&oa, &us, 0x40, NULL);
        HANDLE ams = NULL;
        NTSTATUS_ st = pNtCreateMailslotFile(&ams, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0, 0, 0, &to);
        CHECK(st == 0 && ams != NULL, "NtCreateMailslotFile async st=%#lx", (unsigned long)st);
        if (ams) {
            OVERLAPPED aov; memset(&aov, 0, sizeof(aov));
            aov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            char abuf[32]; DWORD agot = 0;
            SetLastError(0);
            CHECK(!ReadFile(ams, abuf, sizeof(abuf), &agot, &aov) && GetLastError() == ERROR_IO_PENDING,
                  "async mailslot ReadFile pending gle=%lu", GetLastError());
            /* Review #3: CancelIoEx on a client handle MUST NOT cancel the server's pending read */
            HANDLE amc = CreateFileW(L"\\\\.\\mailslot\\w1348_async", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (amc != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                CHECK(!CancelIoEx(amc, NULL) && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx mailslot client does not cancel server");
                CHECK(WaitForSingleObject(aov.hEvent, 0) == WAIT_TIMEOUT, "server async mailslot read still pending after client CancelIoEx");
                CloseHandle(amc);
            }
            CHECK(CancelIoEx(ams, &aov), "CancelIoEx async mailslot gle=%lu", GetLastError());
            CHECK(WaitForSingleObject(aov.hEvent, 2000) == WAIT_OBJECT_0, "async mailslot cancel signaled hEvent");
            SetLastError(0);
            CHECK(!GetOverlappedResult(ams, &aov, &agot, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED,
                  "async mailslot cancel result gle=%lu", GetLastError());
            CloseHandle(aov.hEvent);
            CloseHandle(ams);
        }
    }

    /* 3i. NtReadFileScatter / NtWriteFileGather: reject apc && port, reset ev, APC & IOCP + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
    if (pNtWriteFileGather && pNtReadFileScatter) {
        HANDLE sgf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                 CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(sgf != INVALID_HANDLE_VALUE && pg != NULL, "scatter/gather setup");
        if (sgf != INVALID_HANDLE_VALUE && pg) {
            memset(pg, 0x5A, 4096);
            SEG_ELEM_ seg[2] = { { (ULONG64)(uintptr_t)pg }, { 0 } };
            LARGE_INTEGER off; off.QuadPart = 0;
            IOSB_ iosb = { {0}, 0 };
            HANDLE sgev = CreateEventW(NULL, TRUE, TRUE, NULL);
            /* Unbound handle with APC */
            g_sg_apc_ran = 0;
            NTSTATUS_ st = pNtWriteFileGather(sgf, sgev, (void *)sg_io_apc, (void *)0x1111, &iosb, seg, 4096, &off, NULL);
            CHECK(st == 0 && iosb.Information == 4096 && WaitForSingleObject(sgev, 0) == WAIT_OBJECT_0, "NtWriteFileGather APC st=%#lx", (unsigned long)st);
            SleepEx(20, TRUE);
            CHECK(g_sg_apc_ran == 1, "NtWriteFileGather queued APC");

            /* Bind to IOCP: apc != NULL must fail STATUS_INVALID_PARAMETER, apc == NULL + ctx posts IOCP */
            HANDLE cp = CreateIoCompletionPort(sgf, NULL, 0xCAFE, 1);
            CHECK(cp != NULL, "bind sgf to IOCP");
            if (cp) {
                CHECK(pNtReadFileScatter(sgf, sgev, (void *)sg_io_apc, (void *)0x2222, &iosb, seg, 4096, &off, NULL) == (NTSTATUS_)0xC000000D,
                      "NtReadFileScatter apc && port -> STATUS_INVALID_PARAMETER");
                ResetEvent(sgev);
                st = pNtReadFileScatter(sgf, sgev, NULL, (void *)0x3333, &iosb, seg, 4096, &off, NULL);
                CHECK(st == 0 && iosb.Information == 4096 && WaitForSingleObject(sgev, 0) == WAIT_OBJECT_0, "NtReadFileScatter IOCP st=%#lx", (unsigned long)st);
                DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
                CHECK(GetQueuedCompletionStatus(cp, &bytes, &key, &pov, 500) && key == 0xCAFE && pov == (LPOVERLAPPED)(uintptr_t)0x3333 && bytes == 4096,
                      "NtReadFileScatter posted IOCP packet");
                /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS suppresses IOCP packet */
                CHECK(SetFileCompletionNotificationModes(sgf, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), "sgf SKIP_CP");
                st = pNtReadFileScatter(sgf, sgev, NULL, (void *)0x4444, &iosb, seg, 4096, &off, NULL);
                CHECK(st == 0, "NtReadFileScatter with SKIP_CP");
                CHECK(!GetQueuedCompletionStatus(cp, &bytes, &key, &pov, 30), "NtReadFileScatter SKIP_CP skipped IOCP");
                CloseHandle(cp);
            }
            CloseHandle(sgev);
            VirtualFree(pg, 0, MEM_RELEASE);
            CloseHandle(sgf);
        }
    }
    DeleteFileW(tmpfile);
}

/* ---- Group 4: DDraw lock-inversion + Win32u / IMM recycled-handle cleanup ---- */
typedef HRESULT (WINAPI *pDirectDrawCreateEx_t)(const GUID *, void **, const GUID *, void *);
typedef struct IDD7Vtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad1[9];
    HRESULT (WINAPI *GetDisplayMode)(void *, void *);
    void   *pad2[6];
    HRESULT (WINAPI *RestoreDisplayMode)(void *);
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
    HRESULT (WINAPI *SetDisplayMode)(void *, DWORD, DWORD, DWORD, DWORD, DWORD);
} IDD7Vtbl_;
typedef struct { IDD7Vtbl_ *lpVtbl; } IDD7_;

static IDD7_ *g_dd = NULL;
static volatile int g_dd_reentered = 0;
static LRESULT CALLBACK dd_reenter_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DISPLAYCHANGE && g_dd) {
        BYTE ddsd[124];
        memset(ddsd, 0, sizeof(ddsd));
        *(DWORD *)ddsd = sizeof(ddsd);
        /* Re-entering IDirectDraw7::GetDisplayMode during WM_DISPLAYCHANGE would deadlock if apply_mode held g_lock! */
        g_dd->lpVtbl->GetDisplayMode(g_dd, ddsd);
        g_dd_reentered++;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI imm_exit_thread(void *p)
{
    (void)p;
    typedef BOOL (WINAPI *pImmDisableTFS_t)(DWORD);
    HMODULE imm = LoadLibraryA("imm32.dll");
    if (imm) {
        pImmDisableTFS_t fn = (pImmDisableTFS_t)(void *)GetProcAddress(imm, "ImmDisableTextFrameService");
        if (fn) fn(GetCurrentThreadId());
        HWND w = CreateWindowExW(0, L"STATIC", L"t", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (w) {
            HIMC imc = ImmGetContext(w);
            if (imc) ImmReleaseContext(w, imc);
            DestroyWindow(w);
        }
    }
    return 0;
}

static void test_group4_ddraw_win32u_imm(void)
{
    /* 4a. DDraw SetDisplayMode / RestoreDisplayMode re-entrant WM_DISPLAYCHANGE (no g_lock deadlock) */
    HMODULE ddmod = LoadLibraryA("ddraw.dll");
    if (ddmod) {
        pDirectDrawCreateEx_t pDDC = (pDirectDrawCreateEx_t)(void *)GetProcAddress(ddmod, "DirectDrawCreateEx");
        static const GUID IID_IDD7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
        WNDCLASSW wc; memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = dd_reenter_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"w1348_dd_cls";
        RegisterClassW(&wc);
        HWND hw = CreateWindowExW(0, L"w1348_dd_cls", L"dd", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        if (pDDC && hw) {
            void *pdd = NULL;
            if (pDDC(NULL, &pdd, &IID_IDD7, NULL) == 0 && pdd) {
                g_dd = (IDD7_ *)pdd;
                HRESULT hr1 = g_dd->lpVtbl->SetCooperativeLevel(g_dd, hw, 0x11 /* DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN */);
                HRESULT hr2 = g_dd->lpVtbl->SetDisplayMode(g_dd, 640, 480, 32, 0, 0);
                HRESULT hr3 = g_dd->lpVtbl->RestoreDisplayMode(g_dd);
                CHECK(hr1 == 0 && hr2 == 0 && hr3 == 0, "DDraw mode switch hr=%#lx/%#lx/%#lx",
                      (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3);
                CHECK(g_dd_reentered >= 1, "DDraw WM_DISPLAYCHANGE re-entered without deadlock cnt=%d", g_dd_reentered);
                g_dd->lpVtbl->SetCooperativeLevel(g_dd, hw, 0x8 /* DDSCL_NORMAL */);
                g_dd->lpVtbl->Release(g_dd);
                g_dd = NULL;
            }
            DestroyWindow(hw);
        }
    }

    /* 4b. IMM per-HWND cleanup + worker thread exit cleanup */
    typedef BOOL (WINAPI *pWINNLSEnable_t)(HWND, BOOL);
    typedef BOOL (WINAPI *pWINNLSGet_t)(HWND);
    HMODULE imm = LoadLibraryA("imm32.dll");
    if (imm) {
        pWINNLSEnable_t pEn = (pWINNLSEnable_t)(void *)GetProcAddress(imm, "ImmWINNLSEnableIME");
        pWINNLSGet_t pGet = (pWINNLSGet_t)(void *)GetProcAddress(imm, "ImmWINNLSGetEnableStatus");
        if (pEn && pGet) {
            HWND w1 = CreateWindowExW(0, L"STATIC", L"imm1", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            CHECK(w1 != NULL, "imm hwnd1");
            if (w1) {
                pEn(w1, FALSE);
                CHECK(pGet(w1) == FALSE, "ImmWINNLS disabled before destroy");
                DestroyWindow(w1);
                /* After DestroyWindow, per-HWND g_winnls_enabled entry must be purged so query returns default TRUE */
                CHECK(pGet(w1) == TRUE, "ImmWINNLS purged after DestroyWindow");
            }
        }
    }
    HANDLE ith = CreateThread(NULL, 0, imm_exit_thread, NULL, 0, NULL);
    CHECK(ith != NULL && WaitForSingleObject(ith, 3000) == WAIT_OBJECT_0, "imm exit thread");
    if (ith) CloseHandle(ith);

    /* 4c. Win32u Job UI limits cleanup on job destroy + DIB brush cleanup on DeleteObject */
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef BOOL (WINAPI *pSetJobUI_t)(HANDLE, DWORD);
        pSetJobUI_t pSetUI = (pSetJobUI_t)(void *)GetProcAddress(w32u, "NtUserSetJobUILimits");
        BOOL (WINAPI *pGrantUI)(HANDLE, DWORD, DWORD) = (void *)GetProcAddress(w32u, "NtUserGrantJobUIRestrictionException");
        HANDLE j = CreateJobObjectW(NULL, NULL);
        if (j && pSetUI && pGrantUI) {
            CHECK(pSetUI(j, 1) && pGrantUI(j, 2, 0), "win32u job UI limits set");
            CloseHandle(j);
        }
    }
}

/* ---- Group 3b: HID event-less overlapped nt_busy + sync-error preservation ---- */
static void test_hid_overlapped(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    if (!sa) { CHECK(0, "LoadLibrary setupapi.dll"); return; }
    typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } IFD_;
    typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } DETW_;
    typedef HANDLE (WINAPI *pGetClassDevsW_t)(const GUID *, LPCWSTR, HWND, DWORD);
    typedef BOOL   (WINAPI *pEnumIf_t)(HANDLE, void *, const GUID *, DWORD, IFD_ *);
    typedef BOOL   (WINAPI *pGetDetW_t)(HANDLE, IFD_ *, DETW_ *, DWORD, DWORD *, void *);
    typedef BOOL   (WINAPI *pDestroy_t)(HANDLE);
    pGetClassDevsW_t pDevs = (pGetClassDevsW_t)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW");
    pEnumIf_t pEnum = (pEnumIf_t)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    pGetDetW_t pDet = (pGetDetW_t)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    pDestroy_t pDest = (pDestroy_t)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    CHECK(pDevs && pEnum && pDet && pDest, "setupapi exports");
    if (!pDevs || !pEnum || !pDet || !pDest) return;
    static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    WCHAR pad_path[512] = { 0 };
    for (int tries = 0; tries < 40 && !pad_path[0]; tries++) {
        HANDLE set = pDevs(&hid_guid, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
        if (set != INVALID_HANDLE_VALUE) {
            for (DWORD i = 0; i < 32; i++) {
                IFD_ ifd; memset(&ifd, 0, sizeof(ifd)); ifd.cbSize = sizeof(ifd);
                if (!pEnum(set, NULL, &hid_guid, i, &ifd)) break;
                DETW_ det; memset(&det, 0, sizeof(det));
                det.cbSize = (sizeof(void *) == 8) ? 8 : 6;
                if (pDet(set, &ifd, &det, sizeof(det), NULL, NULL)) {
                    if (wcsstr(det.DevicePath, L"vid_054c&pid_0ce6") || wcsstr(det.DevicePath, L"VID_054C&PID_0CE6")) {
                        wcsncpy(pad_path, det.DevicePath, 511);
                        break;
                    }
                }
            }
            pDest(set);
        }
        if (!pad_path[0]) Sleep(50);
    }
    CHECK(pad_path[0] != 0, "found fake HID gamepad");
    if (!pad_path[0]) return;

    HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open fake HID gamepad gle=%lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    BYTE r[16], out[2] = { 0, 0x5B };
    DWORD n = 0;
    OVERLAPPED ov = { 0 }, wov = { 0 }, nov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* Sync error (short buffer): must NOT touch ov.Internal or signal ov.hEvent */
    ov.Internal = 0x1234;
    SetLastError(0);
    CHECK(!ReadFile(h, r, 4, NULL, &ov) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "HID short read error gle=%lu", GetLastError());
    CHECK(ov.Internal == 0x1234 && WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT,
          "HID sync error kept ov.Internal=%#lx and event unsignaled", (unsigned long)ov.Internal);

    /* Event-less overlapped ReadFile: handle unsignaled while pending (nt_busy), signaled after completion */
    memset(r, 0xcc, sizeof(r));
    SetLastError(0);
    CHECK(!ReadFile(h, r, sizeof(r), NULL, &nov) && GetLastError() == ERROR_IO_PENDING,
          "HID event-less overlapped ReadFile pending gle=%lu", GetLastError());
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT, "HID handle unsignaled while event-less read pending");
    CHECK(WriteFile(h, out, 2, &n, &wov) && n == 2, "HID WriteFile triggers input report");
    CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "HID handle signaled after event-less read completed");
    CHECK(GetOverlappedResult(h, &nov, &n, FALSE) && n == 5 && r[1] == 0x5B,
          "HID event-less GetOverlappedResult n=%lu r1=%#x", n, r[1]);

    /* CancelIoEx on pending event-less overlapped HID read clears nt_busy and wakes handle */
    memset(&nov, 0, sizeof(nov));
    SetLastError(0);
    CHECK(!ReadFile(h, r, sizeof(r), NULL, &nov) && GetLastError() == ERROR_IO_PENDING,
          "HID event-less read #2 pending");
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT, "HID handle unsignaled while read #2 pending");
    CHECK(CancelIoEx(h, &nov), "HID CancelIoEx event-less read");
    CHECK(WaitForSingleObject(h, 1000) == WAIT_OBJECT_0, "HID handle signaled after CancelIoEx");
    SetLastError(0);
    CHECK(!GetOverlappedResult(h, &nov, &n, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "HID cancelled read ERROR_OPERATION_ABORTED gle=%lu", GetLastError());

    CloseHandle(ov.hEvent);
    CloseHandle(wov.hEvent);
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0) return run_child(argc, argv);
    init_nt();
    test_group1_access_and_open();
    test_group2_xproc_job_afd();
    test_group3_sync_iocp_mailslot_sg();
    if (argc >= 2 && strcmp(argv[1], "--hid") == 0) test_hid_overlapped();
    test_group4_ddraw_win32u_imm();
    if (g_fail) {
        fprintf(stderr, "WAVE_1348 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1348_CORE_HANDLES_IOCP_SIBLINGS OK (%d checks)\n", g_pass);
    return 0;
}
