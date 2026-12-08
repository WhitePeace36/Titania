/* Topic 526: Anti-Cheat P1 NT syscall parity regression tests:
 *  1. NtClose / CloseHandle on HANDLE_FLAG_PROTECT_FROM_CLOSE -> STATUS_HANDLE_NOT_CLOSABLE (0xC0000235)
 *  2. NtReadVirtualMemory / NtWriteVirtualMemory caller buffer probing (PAGE_GUARD -> 0x80000001) & kernel-space rejection
 *  3. NtSetInformationFile (FileRenameInformation / Ex) 32-bit FileNameLength overflow (0xFFFFFFF0)
 *  4. File & directory handle access rights (CreateFileW / NtOpenFile, FileAccessInformation / FileAllInformation,
 *     ReadFile / NtReadFile, NtQuery/SetInformationFile, NtQueryDirectoryFile, NtNotifyChangeDirectoryFile,
 *     ReadDirectoryChangesW, NtLockFile, and EVENT_MODIFY_STATE on optional Event handles)
 *  5. NtSetInformationThread unknown / query-only ThreadInformationClass -> STATUS_INVALID_INFO_CLASS (0xC0000003)
 *  6. NtWaitForSingleObject / NtWaitForMultipleObjects / WaitForSingleObject on non-waitable object types & SYNCHRONIZE
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s", __LINE__, #cond); \
        printf(" " __VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_GUARD_PAGE           ((NTSTATUS)0x80000001)
#define ST_PARTIAL_COPY         ((NTSTATUS)0x8000000D)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define ST_HANDLE_NOT_CLOSABLE  ((NTSTATUS)0xC0000235)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

static void init_us(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}

static void make_nt_path(WCHAR *dst, size_t cap, const WCHAR *rel)
{
    WCHAR full[512];
    GetFullPathNameW(rel, 512, full, NULL);
    _snwprintf(dst, cap, L"\\??\\%ls", full);
}

typedef NTSTATUS (WINAPI *NtClose_t)(HANDLE);
typedef NTSTATUS (WINAPI *NtReadVirtualMemory_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *NtWriteVirtualMemory_t)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *NtOpenFile_t)(HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *NtReadFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *NtWriteFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *NtQueryInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, int);
typedef NTSTATUS (WINAPI *NtSetInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, int);
typedef NTSTATUS (WINAPI *NtQueryDirectoryFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, BOOLEAN, USTR_ *, BOOLEAN);
typedef NTSTATUS (WINAPI *NtNotifyChangeDirectoryFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *NtLockFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS (WINAPI *NtSetInformationThread_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *NtWaitForMultipleObjects_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *NtCreateDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *NtCreateSymbolicLinkObject_t)(HANDLE *, ACCESS_MASK, OA_ *, USTR_ *);
typedef NTSTATUS (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (WINAPI *NtCreateWaitCompletionPacket_t)(HANDLE *, ACCESS_MASK, OA_ *);

static NtClose_t pNtClose;
static NtReadVirtualMemory_t pNtReadVirtualMemory;
static NtWriteVirtualMemory_t pNtWriteVirtualMemory;
static NtOpenFile_t pNtOpenFile;
static NtReadFile_t pNtReadFile;
static NtWriteFile_t pNtWriteFile;
static NtQueryInformationFile_t pNtQueryInformationFile;
static NtSetInformationFile_t pNtSetInformationFile;
static NtQueryDirectoryFile_t pNtQueryDirectoryFile;
static NtNotifyChangeDirectoryFile_t pNtNotifyChangeDirectoryFile;
static NtLockFile_t pNtLockFile;
static NtSetInformationThread_t pNtSetInformationThread;
static NtWaitForSingleObject_t pNtWaitForSingleObject;
static NtWaitForMultipleObjects_t pNtWaitForMultipleObjects;
static NtCreateDirectoryObject_t pNtCreateDirectoryObject;
static NtCreateSymbolicLinkObject_t pNtCreateSymbolicLinkObject;
static NtCreateKeyedEvent_t pNtCreateKeyedEvent;
static NtCreateWaitCompletionPacket_t pNtCreateWaitCompletionPacket;

/* ---- 1. NtClose / CloseHandle on HANDLE_FLAG_PROTECT_FROM_CLOSE ---- */
static void test_protect_from_close(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "SetHandleInformation");

    SetLastError(0x13572468u);
    NTSTATUS st = pNtClose(ev);
    CHECK(st == ST_HANDLE_NOT_CLOSABLE, "NtClose(protected) got %#lx", (unsigned long)st);
    CHECK(GetLastError() == 0x13572468u, "NtClose clobbered LastError=%lu", GetLastError());

    /* Tagged handle must hit the same slot and return STATUS_HANDLE_NOT_CLOSABLE */
    st = pNtClose((HANDLE)((ULONG_PTR)ev | 3));
    CHECK(st == ST_HANDLE_NOT_CLOSABLE, "NtClose(protected|3) got %#lx", (unsigned long)st);

    /* CloseHandle returns FALSE + ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!CloseHandle(ev) && GetLastError() == ERROR_INVALID_HANDLE, "CloseHandle(protected) le=%lu", GetLastError());

    /* Handle is still live */
    CHECK(SetEvent(ev) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "protected handle still usable");

    /* Clear flag -> NtClose succeeds; second NtClose -> STATUS_INVALID_HANDLE */
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear protect");
    CHECK(pNtClose(ev) == ST_SUCCESS, "NtClose(unprotected)");
    CHECK(pNtClose(ev) == ST_INVALID_HANDLE, "NtClose(already closed)");

    /* Pseudo handles return STATUS_SUCCESS */
    static const LONG_PTR pseudos[] = { -1, -2, -4, -5, -6 };
    for (size_t i = 0; i < sizeof pseudos / sizeof pseudos[0]; i++) {
        st = pNtClose((HANDLE)pseudos[i]);
        CHECK(st == ST_SUCCESS, "NtClose(%ld) got %#lx", (long)pseudos[i], (unsigned long)st);
    }

    /* Protected directory handle preserves NtQueryDirectoryFile cursor when NtClose fails */
    CreateDirectoryW(L"pfc_dir_526", NULL);
    CloseHandle(CreateFileW(L"pfc_dir_526\\a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CloseHandle(CreateFileW(L"pfc_dir_526\\b.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    HANDLE d = CreateFileW(L"pfc_dir_526", FILE_LIST_DIRECTORY | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(d != INVALID_HANDLE_VALUE, "open pfc_dir_526");
    if (d != INVALID_HANDLE_VALUE) {
        BYTE dbuf[1024]; IOSB_ io; WCHAR first[64] = { 0 }, second[64] = { 0 };
        CHECK(SetHandleInformation(d, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "protect dir");
        CHECK(pNtQueryDirectoryFile(d, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12 /* Names */, TRUE, NULL, TRUE) == ST_SUCCESS, "qdf 1");
        ULONG nl1 = *(ULONG *)(dbuf + 8);
        if (nl1 < sizeof first - 2) memcpy(first, dbuf + 12, nl1);
        CHECK(pNtClose(d) == ST_HANDLE_NOT_CLOSABLE, "NtClose(protected dir)");
        CHECK(pNtQueryDirectoryFile(d, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12 /* Names */, TRUE, NULL, FALSE) == ST_SUCCESS, "qdf 2");
        ULONG nl2 = *(ULONG *)(dbuf + 8);
        if (nl2 < sizeof second - 2) memcpy(second, dbuf + 12, nl2);
        CHECK(wcscmp(first, second) != 0, "protected dir cursor preserved");
        SetHandleInformation(d, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CHECK(pNtClose(d) == ST_SUCCESS, "close dir");
    }
    DeleteFileW(L"pfc_dir_526\\a.txt");
    DeleteFileW(L"pfc_dir_526\\b.txt");
    RemoveDirectoryW(L"pfc_dir_526");
}

/* ---- 2. NtReadVirtualMemory / NtWriteVirtualMemory probing & kernel-space rejection ---- */
static void test_vm_rw_probing(void)
{
    HANDLE me = (HANDLE)(LONG_PTR)-1;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc");
    if (!pages) return;
    DWORD oldp = 0;
    BYTE *rw = pages;
    BYTE *ro = pages + 0x1000;
    BYTE *noacc = pages + 0x2000;
    BYTE *guard = pages + 0x3000;
    memcpy(rw, "hello_526_vm", 12);
    CHECK(VirtualProtect(ro, 0x1000, PAGE_READONLY, &oldp), "ro");
    CHECK(VirtualProtect(noacc, 0x1000, PAGE_NOACCESS, &oldp), "noacc");

    SIZE_T done = 0xdead;
    BYTE tmp[32] = { 0 };

    /* Normal read / write */
    CHECK(pNtReadVirtualMemory(me, rw, tmp, 12, &done) == ST_SUCCESS && done == 12 && !memcmp(tmp, "hello_526_vm", 12), "normal read");
    CHECK(pNtWriteVirtualMemory(me, rw + 16, tmp, 12, &done) == ST_SUCCESS && done == 12 && !memcmp(rw + 16, "hello_526_vm", 12), "normal write");

    /* len == 0 with NULL user addresses succeeds with done == 0 */
    done = 0xdead;
    CHECK(pNtReadVirtualMemory(me, NULL, NULL, 0, &done) == ST_SUCCESS && done == 0, "read len=0");
    done = 0xdead;
    CHECK(pNtWriteVirtualMemory(me, NULL, NULL, 0, &done) == ST_SUCCESS && done == 0, "write len=0");

    /* Kernel-space addresses & wrap-around -> STATUS_ACCESS_VIOLATION */
#ifdef _WIN64
    void *kern = (void *)(ULONG_PTR)0xFFFF800000000000ULL;
    void *near_max = (void *)(ULONG_PTR)0x7FFFFFFEFFF8ULL;
#else
    void *kern = (void *)(ULONG_PTR)0xFFFF0000UL;
    void *near_max = (void *)(ULONG_PTR)0xFFFFFFF8UL;
#endif
    void *wrap = (void *)(ULONG_PTR)(~(ULONG_PTR)7);
    CHECK(pNtReadVirtualMemory(me, kern, tmp, 8, &done) == ST_ACCESS_VIOLATION, "read kern addr");
    CHECK(pNtReadVirtualMemory(me, kern, tmp, 0, &done) == ST_ACCESS_VIOLATION, "read kern addr len=0");
    CHECK(pNtReadVirtualMemory(me, rw, kern, 8, &done) == ST_ACCESS_VIOLATION, "read kern buf");
    CHECK(pNtReadVirtualMemory(me, near_max, tmp, 32, &done) == ST_ACCESS_VIOLATION, "read cross user max");
    CHECK(pNtReadVirtualMemory(me, wrap, tmp, 16, &done) == ST_ACCESS_VIOLATION, "read wrap addr");
    CHECK(pNtWriteVirtualMemory(me, kern, tmp, 8, &done) == ST_ACCESS_VIOLATION, "write kern addr");
    CHECK(pNtWriteVirtualMemory(me, kern, tmp, 0, &done) == ST_ACCESS_VIOLATION, "write kern addr len=0");
    CHECK(pNtWriteVirtualMemory(me, rw, kern, 8, &done) == ST_ACCESS_VIOLATION, "write kern buf");
    CHECK(pNtWriteVirtualMemory(me, near_max, tmp, 32, &done) == ST_ACCESS_VIOLATION, "write cross user max");
    CHECK(pNtWriteVirtualMemory(me, wrap, tmp, 16, &done) == ST_ACCESS_VIOLATION, "write wrap addr");

    /* Unmapped user addr (n > 0) -> STATUS_PARTIAL_COPY */
    CHECK(pNtReadVirtualMemory(me, NULL, tmp, 8, &done) == ST_PARTIAL_COPY, "read NULL user addr");
    CHECK(pNtWriteVirtualMemory(me, NULL, tmp, 8, &done) == ST_PARTIAL_COPY, "write NULL user addr");

    /* NtReadVirtualMemory with unwritable caller buf -> STATUS_ACCESS_VIOLATION */
    CHECK(pNtReadVirtualMemory(me, rw, ro, 8, &done) == ST_ACCESS_VIOLATION, "read into RO buf");
    CHECK(pNtReadVirtualMemory(me, rw, noacc, 8, &done) == ST_ACCESS_VIOLATION, "read into NOACCESS buf");
    CHECK(pNtReadVirtualMemory(me, rw, NULL, 8, &done) == ST_ACCESS_VIOLATION, "read into NULL buf");

    /* NtReadVirtualMemory with PAGE_GUARD caller buf -> STATUS_GUARD_PAGE_VIOLATION, consumes guard */
    CHECK(VirtualProtect(guard, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 1");
    NTSTATUS st = pNtReadVirtualMemory(me, rw, guard, 12, &done);
    CHECK(st == ST_GUARD_PAGE, "read into PAGE_GUARD buf got %#lx", (unsigned long)st);
    st = pNtReadVirtualMemory(me, rw, guard, 12, &done);
    CHECK(st == ST_SUCCESS && done == 12 && !memcmp(guard, "hello_526_vm", 12), "read after guard consumed");

    /* NtWriteVirtualMemory with PAGE_GUARD caller buf -> STATUS_GUARD_PAGE_VIOLATION, consumes guard */
    memcpy(guard, "guard_src_52", 12);
    CHECK(VirtualProtect(guard, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 2");
    st = pNtWriteVirtualMemory(me, rw + 32, guard, 12, &done);
    CHECK(st == ST_GUARD_PAGE, "write from PAGE_GUARD buf got %#lx", (unsigned long)st);
    st = pNtWriteVirtualMemory(me, rw + 32, guard, 12, &done);
    CHECK(st == ST_SUCCESS && done == 12 && !memcmp(rw + 32, "guard_src_52", 12), "write after guard consumed");

    /* NtReadVirtualMemory / NtWriteVirtualMemory with PAGE_GUARD done -> STATUS_GUARD_PAGE_VIOLATION */
    CHECK(VirtualProtect(guard, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 3");
    st = pNtReadVirtualMemory(me, rw, tmp, 4, (SIZE_T *)guard);
    CHECK(st == ST_GUARD_PAGE, "read PAGE_GUARD done got %#lx", (unsigned long)st);
    CHECK(VirtualProtect(guard, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 4");
    st = pNtWriteVirtualMemory(me, rw + 48, tmp, 4, (SIZE_T *)guard);
    CHECK(st == ST_GUARD_PAGE, "write PAGE_GUARD done got %#lx", (unsigned long)st);

    /* NtWriteVirtualMemory with PAGE_NOACCESS user source buf -> STATUS_PARTIAL_COPY & done=0 */
    done = 0xdead;
    st = pNtWriteVirtualMemory(me, rw + 64, noacc, 16, &done);
    CHECK(st == ST_PARTIAL_COPY && done == 0, "write from NOACCESS user buf got %#lx done=%lu", (unsigned long)st, (unsigned long)done);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ---- 3. NtSetInformationFile FileRenameInformation(Ex) 32-bit overflow ---- */
static void test_rename_overflow(void)
{
    HANDLE f = CreateFileW(L"ren_ovf_526.tmp", GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create ren_ovf_526.tmp");
    if (f == INVALID_HANDLE_VALUE) return;

    struct {
        ULONG Flags;
        HANDLE RootDirectory;
        ULONG FileNameLength;
        WCHAR FileName[64];
    } ren;
    memset(&ren, 0, sizeof ren);
    wcscpy(ren.FileName, L"ren_ovf_526_dst.tmp");

    IOSB_ io;
    static const ULONG bad_lens[] = { 0xFFFFFFF0u, 0xFFFFFFF4u, 0xFFFFFFF8u, 0xFFFFFFFCu, 0xFFFFFFFFu, 0x80000000u };
    for (size_t i = 0; i < sizeof bad_lens / sizeof bad_lens[0]; i++) {
        ren.FileNameLength = bad_lens[i];
        NTSTATUS s1 = pNtSetInformationFile(f, &io, &ren, sizeof ren, 10 /* FileRenameInformation */);
        NTSTATUS s2 = pNtSetInformationFile(f, &io, &ren, sizeof ren, 65 /* FileRenameInformationEx */);
        CHECK(s1 == ST_INFO_LENGTH_MISMATCH, "cls=10 nl=%#lx got %#lx", (unsigned long)bad_lens[i], (unsigned long)s1);
        CHECK(s2 == ST_INFO_LENGTH_MISMATCH, "cls=65 nl=%#lx got %#lx", (unsigned long)bad_lens[i], (unsigned long)s2);
    }
    /* Odd byte length -> STATUS_INVALID_PARAMETER */
    ren.FileNameLength = 3;
    CHECK(pNtSetInformationFile(f, &io, &ren, sizeof ren, 10) == ST_INVALID_PARAMETER, "odd nl");

    /* Valid relative rename still works */
    ren.Flags = 1;
    ren.FileNameLength = (ULONG)(wcslen(ren.FileName) * 2);
    CHECK(pNtSetInformationFile(f, &io, &ren, sizeof ren, 10) == ST_SUCCESS, "valid rename");
    CloseHandle(f);
    CHECK(GetFileAttributesW(L"ren_ovf_526_dst.tmp") != INVALID_FILE_ATTRIBUTES, "renamed exists");
    DeleteFileW(L"ren_ovf_526_dst.tmp");
    DeleteFileW(L"ren_ovf_526.tmp");
}

/* ---- 4. File & directory handle access rights + EVENT_MODIFY_STATE ---- */
static void test_file_dir_access(void)
{
    /* Prepare test file with initial data */
    HANDLE init = CreateFileW(L"acc_526.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(init != INVALID_HANDLE_VALUE, "create acc_526.bin");
    DWORD wr = 0;
    CHECK(WriteFile(init, "abcdefghij", 10, &wr, NULL) && wr == 10, "seed file");
    CloseHandle(init);

    /* Prepare an event WITHOUT EVENT_MODIFY_STATE (SYNCHRONIZE only) */
    HANDLE ev_full = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_nomod = NULL;
    CHECK(ev_full && DuplicateHandle(GetCurrentProcess(), ev_full, GetCurrentProcess(), &ev_nomod, SYNCHRONIZE, FALSE, 0), "dup ev_nomod");

    IOSB_ io;
    BYTE buf[1024];   /* FileAllInformation has the path in it: 256 was too small in a long folder */
    ULONG acc_info = 0;
    LARGE_INTEGER zero; zero.QuadPart = 0;
    LARGE_INTEGER one; one.QuadPart = 1;

    /* 4a. CreateFileW(..., 0, ...) metadata-only open: SYNCHRONIZE | FILE_READ_ATTRIBUTES (0x00100080) */
    HANDLE h0 = CreateFileW(L"acc_526.bin", 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h0 != INVALID_HANDLE_VALUE, "open metadata-only");
    if (h0 != INVALID_HANDLE_VALUE) {
        CHECK(pNtQueryInformationFile(h0, &io, &acc_info, 4, 8 /* FileAccessInformation */) == ST_SUCCESS && acc_info == 0x00100080u,
              "meta FileAccessInfo=%#lx", (unsigned long)acc_info);
        memset(buf, 0, sizeof buf);
        CHECK(pNtQueryInformationFile(h0, &io, buf, sizeof buf, 18 /* FileAllInformation */) == ST_SUCCESS && *(ULONG *)(buf + 76) == 0x00100080u,
              "meta FileAllInfo access=%#lx", (unsigned long)*(ULONG *)(buf + 76));
        CHECK(pNtQueryInformationFile(h0, &io, buf, 40, 4 /* FileBasicInformation */) == ST_SUCCESS, "meta FileBasicInfo");
        DWORD rd = 0;
        SetLastError(0);
        CHECK(!ReadFile(h0, buf, 4, &rd, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "meta ReadFile denied");
        CHECK(pNtReadFile(h0, NULL, NULL, NULL, &io, buf, 4, NULL, NULL) == ST_ACCESS_DENIED, "meta NtReadFile denied");
        SetLastError(0);
        CHECK(!WriteFile(h0, "xy", 2, &wr, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "meta WriteFile denied");
        CHECK(pNtWriteFile(h0, NULL, NULL, NULL, &io, "xy", 2, NULL, NULL) == ST_ACCESS_DENIED, "meta NtWriteFile denied");
        CHECK(pNtSetInformationFile(h0, &io, buf, 40, 4 /* Basic */) == ST_ACCESS_DENIED, "meta set Basic denied");
        CHECK(pNtSetInformationFile(h0, &io, &zero, 8, 20 /* EOF */) == ST_ACCESS_DENIED, "meta set EOF denied");
        CHECK(pNtSetInformationFile(h0, &io, &zero, 8, 19 /* Alloc */) == ST_ACCESS_DENIED, "meta set Alloc denied");
        BOOLEAN del = TRUE;
        CHECK(pNtSetInformationFile(h0, &io, &del, 1, 13 /* Disp */) == ST_ACCESS_DENIED, "meta set Disp denied");
        CHECK(pNtSetInformationFile(h0, &io, buf, 64, 10 /* Rename */) == ST_ACCESS_DENIED, "meta set Rename denied");
        CHECK(pNtLockFile(h0, NULL, NULL, NULL, &io, &zero, &one, 0, TRUE, TRUE) == ST_ACCESS_DENIED, "meta NtLockFile denied");
        CloseHandle(h0);
    }

    /* 4b. NtOpenFile with ONLY FILE_READ_DATA (0x1): no FILE_READ_ATTRIBUTES, no SYNCHRONIZE */
    WCHAR ntpath[600]; make_nt_path(ntpath, 600, L"acc_526.bin");
    USTR_ us; init_us(&us, ntpath);
    OA_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE h_rd = NULL;
    CHECK(pNtOpenFile(&h_rd, FILE_READ_DATA, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0) == ST_SUCCESS && h_rd, "NtOpenFile(FILE_READ_DATA)");
    if (h_rd) {
        CHECK(pNtQueryInformationFile(h_rd, &io, &acc_info, 4, 8) == ST_SUCCESS && acc_info == FILE_READ_DATA,
              "NtOpenFile FileAccessInfo=%#lx", (unsigned long)acc_info);
        CHECK(pNtReadFile(h_rd, NULL, NULL, NULL, &io, buf, 4, NULL, NULL) == ST_SUCCESS && io.Information == 4 && !memcmp(buf, "abcd", 4), "NtReadFile ok");
        CHECK(pNtQueryInformationFile(h_rd, &io, buf, 24, 5 /* Standard */) == ST_SUCCESS, "FileStandardInfo ok without FILE_READ_ATTRIBUTES");
        CHECK(pNtQueryInformationFile(h_rd, &io, buf, 40, 4 /* Basic */) == ST_ACCESS_DENIED, "FileBasicInfo denied without FILE_READ_ATTRIBUTES");
        CHECK(pNtWaitForSingleObject(h_rd, FALSE, &zero) == ST_ACCESS_DENIED, "wait on file without SYNCHRONIZE");
        /* Optional event without EVENT_MODIFY_STATE -> STATUS_ACCESS_DENIED */
        CHECK(pNtReadFile(h_rd, ev_nomod, NULL, NULL, &io, buf, 4, NULL, NULL) == ST_ACCESS_DENIED, "NtReadFile ev_nomod");
        CHECK(pNtLockFile(h_rd, ev_nomod, NULL, NULL, &io, &zero, &one, 0, TRUE, TRUE) == ST_ACCESS_DENIED, "NtLockFile ev_nomod");
        pNtClose(h_rd);
    }

    /* 4c. CreateFileW(GENERIC_WRITE): write/EOF/Basic ok, ReadFile & DELETE denied */
    HANDLE h_wr = CreateFileW(L"acc_526.bin", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_wr != INVALID_HANDLE_VALUE, "open GENERIC_WRITE");
    if (h_wr != INVALID_HANDLE_VALUE) {
        CHECK(pNtQueryInformationFile(h_wr, &io, &acc_info, 4, 8) == ST_SUCCESS && acc_info == 0x00120196u,
              "GENERIC_WRITE+CREATEFILE FileAccessInfo=%#lx", (unsigned long)acc_info);
        DWORD rd = 0;
        CHECK(!ReadFile(h_wr, buf, 4, &rd, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "wr-only ReadFile denied");
        CHECK(pNtWriteFile(h_wr, ev_nomod, NULL, NULL, &io, "zz", 2, NULL, NULL) == ST_ACCESS_DENIED, "NtWriteFile ev_nomod");
        LARGE_INTEGER eof; eof.QuadPart = 8;
        CHECK(pNtSetInformationFile(h_wr, &io, &eof, 8, 20 /* EOF */) == ST_SUCCESS, "wr-only set EOF ok");
        BOOLEAN del = TRUE;
        CHECK(pNtSetInformationFile(h_wr, &io, &del, 1, 13 /* Disp */) == ST_ACCESS_DENIED, "wr-only set Disp denied");
        CloseHandle(h_wr);
    }

    /* 4d. Directory access rights: FILE_LIST_DIRECTORY & EVENT_MODIFY_STATE */
    CreateDirectoryW(L"acc_dir_526", NULL);
    HANDLE d_no_list = CreateFileW(L"acc_dir_526", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(d_no_list != INVALID_HANDLE_VALUE, "open dir FILE_READ_ATTRIBUTES");
    if (d_no_list != INVALID_HANDLE_VALUE) {
        CHECK(pNtQueryDirectoryFile(d_no_list, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, NULL, TRUE) == ST_ACCESS_DENIED, "qdf denied without FILE_LIST_DIRECTORY");
        if (pNtNotifyChangeDirectoryFile)
            CHECK(pNtNotifyChangeDirectoryFile(d_no_list, NULL, NULL, NULL, &io, buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE) == ST_ACCESS_DENIED, "notify denied without FILE_LIST_DIRECTORY");
        DWORD dummy_ret = 0;
        SetLastError(0);
        CHECK(!ReadDirectoryChangesW(d_no_list, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &dummy_ret, NULL, NULL) &&
              GetLastError() == ERROR_ACCESS_DENIED, "ReadDirectoryChangesW denied without FILE_LIST_DIRECTORY");
        CloseHandle(d_no_list);
    }

    HANDLE d_list = CreateFileW(L"acc_dir_526", FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(d_list != INVALID_HANDLE_VALUE, "open dir FILE_LIST_DIRECTORY");
    if (d_list != INVALID_HANDLE_VALUE) {
        CHECK(pNtQueryDirectoryFile(d_list, ev_nomod, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, NULL, TRUE) == ST_ACCESS_DENIED, "qdf ev_nomod denied");
        if (pNtNotifyChangeDirectoryFile)
            CHECK(pNtNotifyChangeDirectoryFile(d_list, ev_nomod, NULL, NULL, &io, buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE) == ST_ACCESS_DENIED, "notify ev_nomod denied");
        CHECK(pNtQueryDirectoryFile(d_list, ev_full, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, NULL, TRUE) == ST_SUCCESS, "qdf ok with FILE_LIST_DIRECTORY + ev_full");
        CHECK(WaitForSingleObject(ev_full, 0) == WAIT_OBJECT_0, "qdf signaled ev_full");
        CloseHandle(d_list);
    }

    RemoveDirectoryW(L"acc_dir_526");
    DeleteFileW(L"acc_526.bin");
    if (ev_nomod) CloseHandle(ev_nomod);
    if (ev_full) CloseHandle(ev_full);
}

/* ---- 5. NtSetInformationThread unknown / query-only classes ---- */
static void test_set_info_thread(void)
{
    HANDLE cur = (HANDLE)(LONG_PTR)-2;
    ULONG v4 = 0;
    ULONG_PTR aff = 1;

    /* Valid settable classes */
    CHECK(pNtSetInformationThread(cur, 2 /* ThreadPriority */, &v4, 4) == ST_SUCCESS, "cls 2 ok");
    CHECK(pNtSetInformationThread(cur, 4 /* ThreadAffinityMask */, &aff, sizeof aff) == ST_SUCCESS, "cls 4 ok");
    CHECK(pNtSetInformationThread(cur, 13 /* ThreadIdealProcessor */, &v4, 4) == ST_SUCCESS, "cls 13 ok");
    CHECK(pNtSetInformationThread(cur, 22 /* ThreadIoPriority */, &v4, 4) == ST_SUCCESS, "cls 22 ok");
    CHECK(pNtSetInformationThread(cur, 2, &v4, 2) == ST_INFO_LENGTH_MISMATCH, "cls 2 bad len");

    /* Query-only and unknown/out-of-range classes -> STATUS_INVALID_INFO_CLASS */
    static const int bad_cls[] = { -1, 0, 1, 6, 11, 12, 16, 20, 21, 23, 35, 40, 60, 99, 0x1234 };
    for (size_t i = 0; i < sizeof bad_cls / sizeof bad_cls[0]; i++) {
        NTSTATUS st = pNtSetInformationThread(cur, bad_cls[i], &v4, 4);
        CHECK(st == ST_INVALID_INFO_CLASS, "NtSetInformationThread(cls=%d) got %#lx", bad_cls[i], (unsigned long)st);
    }
}

/* ---- 6. NtWaitForSingleObject / NtWaitForMultipleObjects non-waitable object parity ---- */
static void test_non_waitable_objects(void)
{
    LARGE_INTEGER z; z.QuadPart = 0;
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "ev");

    /* 6a. Section (CreateFileMappingW) */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(sec != NULL, "sec");
    if (sec) {
        CHECK(pNtWaitForSingleObject(sec, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait section single");
        HANDLE hs[2] = { ev, sec };
        CHECK(pNtWaitForMultipleObjects(2, hs, 1 /* WaitAny */, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait section multi");
        SetLastError(0);
        CHECK(WaitForSingleObject(sec, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE, "WFSO section");
        CloseHandle(sec);
    }

    /* 6b. Registry key: without SYNCHRONIZE -> ACCESS_DENIED; with SYNCHRONIZE -> OBJECT_TYPE_MISMATCH */
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest526");
    HKEY k1 = NULL, k2 = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest526", 0, NULL, 0, KEY_ALL_ACCESS | SYNCHRONIZE, NULL, &k2, NULL) == ERROR_SUCCESS, "create key with SYNC");
    if (k2) {
        CHECK(pNtWaitForSingleObject(k2, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait key with SYNC");
        HANDLE hs[2] = { ev, k2 };
        CHECK(pNtWaitForMultipleObjects(2, hs, 1, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait multi key with SYNC");
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest526", 0, KEY_READ, &k1) == ERROR_SUCCESS, "open key1");
        if (k1) {
            CHECK(pNtWaitForSingleObject(k1, FALSE, &z) == ST_ACCESS_DENIED, "wait key without SYNC");
            RegCloseKey(k1);
        }
        RegCloseKey(k2);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest526");
    }

    /* 6c. Token: without SYNCHRONIZE -> ACCESS_DENIED; with SYNCHRONIZE -> OBJECT_TYPE_MISMATCH */
    HANDLE tok = NULL, tok_sync = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok), "OpenProcessToken");
    if (tok) {
        CHECK(pNtWaitForSingleObject(tok, FALSE, &z) == ST_ACCESS_DENIED, "wait tok without SYNC");
        if (DuplicateHandle(GetCurrentProcess(), tok, GetCurrentProcess(), &tok_sync, TOKEN_QUERY | SYNCHRONIZE, FALSE, 0)) {
            CHECK(pNtWaitForSingleObject(tok_sync, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait tok with SYNC");
            CloseHandle(tok_sync);
        }
        CloseHandle(tok);
    }
    CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-4, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait pseudo token");

    /* 6d. Directory & SymbolicLink objects */
    if (pNtCreateDirectoryObject && pNtCreateSymbolicLinkObject) {
        OA_ oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
        HANDLE dir_h = NULL, sym_h = NULL;
        CHECK(pNtCreateDirectoryObject(&dir_h, 1 /* DIRECTORY_QUERY */ | SYNCHRONIZE, &oa) == ST_SUCCESS && dir_h, "create dir obj");
        if (dir_h) {
            CHECK(pNtWaitForSingleObject(dir_h, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait dir obj");
            CloseHandle(dir_h);
        }
        USTR_ tgt; init_us(&tgt, L"\\BaseNamedObjects");
        CHECK(pNtCreateSymbolicLinkObject(&sym_h, 1 /* SYMBOLIC_LINK_QUERY */ | SYNCHRONIZE, &oa, &tgt) == ST_SUCCESS && sym_h, "create sym obj");
        if (sym_h) {
            CHECK(pNtWaitForSingleObject(sym_h, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "wait sym obj");
            CloseHandle(sym_h);
        }
    }

    /* 6e. WaitCompletionPacket */
    if (pNtCreateWaitCompletionPacket) {
        HANDLE wcp = NULL;
        if (pNtCreateWaitCompletionPacket(&wcp, MAXIMUM_ALLOWED | SYNCHRONIZE, NULL) == ST_SUCCESS && wcp) {
            NTSTATUS st = pNtWaitForSingleObject(wcp, FALSE, &z);
            CHECK(st == ST_OBJECT_TYPE_MISMATCH || st == ST_ACCESS_DENIED, "wait WCP got %#lx", (unsigned long)st);
            CloseHandle(wcp);
        }
    }

    /* 6f. FindFirstFile handle -> STATUS_INVALID_HANDLE / ERROR_INVALID_HANDLE */
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(L"*", &fd);
    CHECK(fh != INVALID_HANDLE_VALUE, "FindFirstFileW");
    if (fh != INVALID_HANDLE_VALUE) {
        CHECK(pNtWaitForSingleObject(fh, FALSE, &z) == ST_INVALID_HANDLE, "wait find handle");
        SetLastError(0);
        CHECK(WaitForSingleObject(fh, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE, "WFSO find handle");
        FindClose(fh);
    }

    /* 6g. Waitable objects still work (Event, KeyedEvent with SYNCHRONIZE, Job) */
    CHECK(pNtWaitForSingleObject(ev, FALSE, &z) == ST_SUCCESS, "wait signaled event");
    HANDLE ev_nosync = NULL;
    if (DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_nosync, EVENT_MODIFY_STATE, FALSE, 0)) {
        CHECK(pNtWaitForSingleObject(ev_nosync, FALSE, &z) == ST_ACCESS_DENIED, "wait event without SYNC");
        CloseHandle(ev_nosync);
    }
    if (pNtCreateKeyedEvent) {
        HANDLE ke = NULL;
        if (pNtCreateKeyedEvent(&ke, SYNCHRONIZE, NULL, 0) == ST_SUCCESS && ke) {
            CHECK(pNtWaitForSingleObject(ke, FALSE, &z) == ST_SUCCESS, "wait keyed event with SYNC");
            CloseHandle(ke);
        }
    }
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (job) {
        NTSTATUS st = pNtWaitForSingleObject(job, FALSE, &z);
        CHECK(st == ST_SUCCESS || st == (NTSTATUS)0x102 /* STATUS_TIMEOUT */, "wait job got %#lx", (unsigned long)st);
        CloseHandle(job);
    }
    CloseHandle(ev);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtClose = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");
    pNtReadVirtualMemory = (NtReadVirtualMemory_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    pNtWriteVirtualMemory = (NtWriteVirtualMemory_t)(void *)GetProcAddress(nt, "NtWriteVirtualMemory");
    pNtOpenFile = (NtOpenFile_t)(void *)GetProcAddress(nt, "NtOpenFile");
    pNtReadFile = (NtReadFile_t)(void *)GetProcAddress(nt, "NtReadFile");
    pNtWriteFile = (NtWriteFile_t)(void *)GetProcAddress(nt, "NtWriteFile");
    pNtQueryInformationFile = (NtQueryInformationFile_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    pNtSetInformationFile = (NtSetInformationFile_t)(void *)GetProcAddress(nt, "NtSetInformationFile");
    pNtQueryDirectoryFile = (NtQueryDirectoryFile_t)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
    pNtNotifyChangeDirectoryFile = (NtNotifyChangeDirectoryFile_t)(void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    pNtLockFile = (NtLockFile_t)(void *)GetProcAddress(nt, "NtLockFile");
    pNtSetInformationThread = (NtSetInformationThread_t)(void *)GetProcAddress(nt, "NtSetInformationThread");
    pNtWaitForSingleObject = (NtWaitForSingleObject_t)(void *)GetProcAddress(nt, "NtWaitForSingleObject");
    pNtWaitForMultipleObjects = (NtWaitForMultipleObjects_t)(void *)GetProcAddress(nt, "NtWaitForMultipleObjects");
    pNtCreateDirectoryObject = (NtCreateDirectoryObject_t)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtCreateSymbolicLinkObject = (NtCreateSymbolicLinkObject_t)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtCreateKeyedEvent = (NtCreateKeyedEvent_t)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtCreateWaitCompletionPacket = (NtCreateWaitCompletionPacket_t)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");

    CHECK(pNtClose && pNtReadVirtualMemory && pNtWriteVirtualMemory && pNtOpenFile &&
          pNtReadFile && pNtWriteFile && pNtQueryInformationFile && pNtSetInformationFile &&
          pNtQueryDirectoryFile && pNtLockFile && pNtSetInformationThread &&
          pNtWaitForSingleObject && pNtWaitForMultipleObjects, "resolve ntdll exports");

    if (!fails) {
        test_protect_from_close();
        test_vm_rw_probing();
        test_rename_overflow();
        test_file_dir_access();
        test_set_info_thread();
        test_non_waitable_objects();
    }

    printf(fails ? "AC_NT_PARITY_526 FAIL (%d)\n" : "AC_NT_PARITY_526 OK\n", fails);
    return fails ? 1 : 0;
}
