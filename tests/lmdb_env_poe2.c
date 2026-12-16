/* LMDB's Windows environment open, call by call (PoE2's PSO caches: "Failed to open LMDB environment ... Error:
 * Access is denied", cache disabled). Two variants of liblmdb's mdb.c:
 *   0.9 (mdb.RE/0.9): lock.mdb (LockFile, grow, CreateFileMapping RW view, NULL-DACL Global\ mutexes), data.mdb
 *       grown to the map size, CreateFileMapping(PAGE_READONLY) + MapViewOfFileEx(FILE_MAP_READ), the write-through
 *       meta handle, LockFileEx(shared) + UnlockFile (drops the exclusive lock).
 *   master: NtCreateSection(SECTION_MAP_READ, no size, PAGE_READWRITE, SEC_RESERVE, data.mdb) and
 *       NtMapViewOfSection(MEM_RESERVE) of the whole map size, far past the file; each new page committed with
 *       VirtualAlloc(MEM_COMMIT), which extends the file (bug: the view failed, STATUS_INVALID_VIEW_SIZE ->
 *       ERROR_ACCESS_DENIED, later STATUS_INVALID_PARAMETER), then written through the overlapped handle and read
 *       through the view (and a second such view, at its first touch); MDB_WRITEMAP writes through the view.
 * Failures: a CreateFileMapping view past the section (ERROR_ACCESS_DENIED), an NtMapViewOfSection view past the
 * section without MEM_RESERVE (STATUS_INVALID_VIEW_SIZE), MEM_RESERVE on a read-only section
 * (STATUS_SECTION_PROTECTION). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", GetLastError()); fails++; } } while (0)

typedef NTSTATUS (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);
static pNtCreateSection NtCS;
static pNtMapViewOfSection NtMVS;
static pNtUnmapViewOfSection NtUVS;
static pNtClose NtCl;

#define PSZ 4096
static WCHAR dir[MAX_PATH], lockp[MAX_PATH], datap[MAX_PATH];

static HANDLE open_file(const WCHAR *p, DWORD acc, DWORD disp, DWORD attrs)
{
    return CreateFileW(p, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, attrs, NULL);
}
static BOOL pwrite_ov(HANDLE h, const void *b, DWORD n, DWORD off)
{
    OVERLAPPED ov = {0};
    DWORD w = 0;
    ov.Offset = off;
    return WriteFile(h, b, n, &w, &ov) && w == n;
}

/* mdb_env_setup_locks + mdb_env_excl_lock (both versions) */
static HANDLE setup_locks(HANDLE *rm, HANDLE *wm)
{
    HANDLE lfd = open_file(lockp, GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL);
    CHECK(lfd != INVALID_HANDLE_VALUE, "CreateFileW(lock.mdb)");
    if (lfd == INVALID_HANDLE_VALUE) return lfd;
    CHECK(LockFile(lfd, 0, 0, 1, 0), "LockFile excl");
    DWORD rsize = 126 * 64 + 128;   /* maxreaders 126 */
    CHECK(GetFileSize(lfd, NULL) < rsize, "lock.mdb size");
    CHECK(SetFilePointer(lfd, rsize, NULL, FILE_BEGIN) == rsize && SetEndOfFile(lfd), "grow lock.mdb");
    HANDLE mh = CreateFileMappingW(lfd, NULL, PAGE_READWRITE, 0, 0, NULL);
    CHECK(mh != NULL, "CreateFileMapping(lock.mdb)");
    char *txns = mh ? (char *)MapViewOfFileEx(mh, FILE_MAP_WRITE, 0, 0, rsize, NULL) : NULL;
    if (mh) CloseHandle(mh);
    CHECK(txns != NULL, "MapViewOfFileEx(lock.mdb, FILE_MAP_WRITE)");
    BY_HANDLE_FILE_INFORMATION fi;
    CHECK(GetFileInformationByHandle(lfd, &fi), "GetFileInformationByHandle");
    static SECURITY_DESCRIPTOR sd;   /* mdb_null_sd: a NULL DACL */
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetSecurityDescriptorDacl(NULL)");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    char rn[64], wn[64];
    snprintf(rn, sizeof rn, "Global\\MDBr%08lx%08lx%lu", fi.nFileIndexHigh, fi.nFileIndexLow, GetCurrentProcessId());
    snprintf(wn, sizeof wn, "Global\\MDBw%08lx%08lx%lu", fi.nFileIndexHigh, fi.nFileIndexLow, GetCurrentProcessId());
    if (txns) { memcpy(txns + 64, rn, strlen(rn) + 1); UnmapViewOfFile(txns); }
    SetLastError(0xdead);
    *rm = CreateMutexA(&sa, FALSE, rn);
    CHECK(*rm && GetLastError() == 0, "CreateMutexA(%s, NULL DACL)", rn);
    *wm = CreateMutexA(&sa, FALSE, wn);
    CHECK(*wm && GetLastError() == 0, "CreateMutexA(%s, NULL DACL)", wn);
    HANDLE again = CreateMutexA(&sa, FALSE, rn);
    CHECK(again && GetLastError() == ERROR_ALREADY_EXISTS, "CreateMutexA again");
    if (again) CloseHandle(again);
    HANDLE om = OpenMutexA(SYNCHRONIZE, FALSE, wn);   /* another process's mdb_env_setup_locks */
    CHECK(om != NULL, "OpenMutexA(SYNCHRONIZE)");
    if (om) CloseHandle(om);
    CHECK(*wm && WaitForSingleObject(*wm, 0) == WAIT_OBJECT_0 && ReleaseMutex(*wm), "LOCK_MUTEX/UNLOCK_MUTEX");
    return lfd;
}
/* mdb_env_share_locks: a shared lock over the own exclusive one, then UnlockFile drops the exclusive one */
static void share_locks(HANDLE lfd)
{
    OVERLAPPED ov = {0};
    CHECK(LockFileEx(lfd, 0, 0, 1, 0, &ov), "LockFileEx shared over own exclusive");
    CHECK(UnlockFile(lfd, 0, 0, 1, 0), "UnlockFile");
    HANDLE l2 = open_file(lockp, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
    CHECK(l2 != INVALID_HANDLE_VALUE, "second lock.mdb handle");
    if (l2 == INVALID_HANDLE_VALUE) return;
    OVERLAPPED o2 = {0};
    CHECK(LockFileEx(l2, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o2), "another handle shares (the exclusive lock went)");
    CHECK(UnlockFileEx(l2, 0, 1, 0, &o2), "UnlockFileEx");
    SetLastError(0);
    CHECK(!LockFile(l2, 0, 0, 1, 0) && GetLastError() == ERROR_LOCK_VIOLATION, "exclusive refused while shared held");
    CloseHandle(l2);
}

static void env_09(void)
{
    HANDLE rm = NULL, wm = NULL, lfd = setup_locks(&rm, &wm);
    if (lfd == INVALID_HANDLE_VALUE) return;
    HANDLE fd = open_file(datap, GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL);
    CHECK(fd != INVALID_HANDLE_VALUE, "CreateFileW(data.mdb)");
    if (fd == INVALID_HANDLE_VALUE) { CloseHandle(lfd); return; }
    char buf[2 * PSZ];
    DWORD got = 1;
    OVERLAPPED ov = {0};
    SetLastError(0);
    CHECK(!ReadFile(fd, buf, PSZ, &got, &ov) && GetLastError() == ERROR_HANDLE_EOF, "header read of a new file: EOF");
    memset(buf, 'M', sizeof buf);
    CHECK(pwrite_ov(fd, buf, sizeof buf, 0), "init meta");
    /* mdb_env_map: grow to the map size, a read-only section and view of all of it */
    size_t msize = (size_t)16 << 20;
    LONG lo = (LONG)msize, hi = 0;
    CHECK(SetFilePointer(fd, lo, &hi, FILE_BEGIN) == (DWORD)lo && SetEndOfFile(fd) && SetFilePointer(fd, 0, NULL, FILE_BEGIN) == 0, "grow data.mdb");
    HANDLE mh = CreateFileMappingW(fd, NULL, PAGE_READONLY, (DWORD)hi, (DWORD)lo, NULL);
    CHECK(mh != NULL, "CreateFileMapping(data.mdb, PAGE_READONLY, map size)");
    const char *map = mh ? (const char *)MapViewOfFileEx(mh, FILE_MAP_READ, 0, 0, msize, NULL) : NULL;
    CHECK(map != NULL, "MapViewOfFileEx(FILE_MAP_READ, map size)");
    SetLastError(0);
    CHECK(mh && !MapViewOfFileEx(mh, FILE_MAP_READ, 0, 0, msize + 0x10000, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "view past the section");
    if (mh) CloseHandle(mh);
    HANDLE mfd = open_file(datap, GENERIC_WRITE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH);
    CHECK(mfd != INVALID_HANDLE_VALUE, "CreateFileW(data.mdb, meta)");
    share_locks(lfd);
    if (map) CHECK(map[0] == 'M' && map[2 * PSZ - 1] == 'M' && map[msize - 1] == 0, "meta through the view");
    memset(buf, 'P', PSZ);
    CHECK(pwrite_ov(fd, buf, PSZ, 5 * PSZ), "page write");
    CHECK(mfd != INVALID_HANDLE_VALUE && pwrite_ov(mfd, "T", 1, 0), "meta write");
    if (map) CHECK(map[5 * PSZ] == 'P' && map[0] == 'T', "writes through the view");
    if (map) UnmapViewOfFile(map);
    if (mfd != INVALID_HANDLE_VALUE) CloseHandle(mfd);
    CloseHandle(fd); CloseHandle(lfd); CloseHandle(rm); CloseHandle(wm);
}

static void env_master(BOOL writemap)
{
    HANDLE rm = NULL, wm = NULL, lfd = setup_locks(&rm, &wm);
    if (lfd == INVALID_HANDLE_VALUE) return;
    HANDLE fd = open_file(datap, GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL);
    HANDLE ovfd = open_file(datap, GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_WRITE_THROUGH);
    CHECK(fd != INVALID_HANDLE_VALUE && ovfd != INVALID_HANDLE_VALUE, "CreateFileW(data.mdb), overlapped");
    if (fd == INVALID_HANDLE_VALUE || ovfd == INVALID_HANDLE_VALUE) { CloseHandle(lfd); return; }
    char buf[2 * PSZ];
    memset(buf, 'M', sizeof buf);
    CHECK(pwrite_ov(fd, buf, sizeof buf, 0), "init meta");
    DWORD dw = 0;
    CHECK(WriteFile(fd, "", 1, &dw, NULL), "dummy byte");
    HANDLE mh = NULL;
    NTSTATUS st = NtCS(&mh, SECTION_MAP_READ | (writemap ? SECTION_MAP_WRITE : 0), NULL, NULL, PAGE_READWRITE, SEC_RESERVE, fd);
    CHECK(st == 0 && mh, "NtCreateSection(SEC_RESERVE, data.mdb) %#lx", st);
    if (!mh) { CloseHandle(fd); CloseHandle(ovfd); CloseHandle(lfd); return; }
    SIZE_T big = (SIZE_T)64 << 20, sz = big;
    void *b = NULL;
    st = NtMVS(mh, GetCurrentProcess(), &b, 0, 0, NULL, &sz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
    CHECK(st == (NTSTATUS)0xC000001F && !b, "past the section without MEM_RESERVE: STATUS_INVALID_VIEW_SIZE %#lx", st);
    char *map = NULL;
    sz = big;
    st = NtMVS(mh, GetCurrentProcess(), (void **)&map, 0, 0, NULL, &sz, 2, MEM_RESERVE, writemap ? PAGE_READWRITE : PAGE_READONLY);
    CHECK(st == 0 && map && sz >= big, "NtMapViewOfSection(MEM_RESERVE, 64 MiB over a 8 KiB file) %#lx", st);
    char *map2 = NULL;   /* another reader's view of the file: sees the growth at its first touch */
    SIZE_T sz2 = big;
    st = NtMVS(mh, GetCurrentProcess(), (void **)&map2, 0, 0, NULL, &sz2, 2, MEM_RESERVE, PAGE_READONLY);
    CHECK(st == 0 && map2, "second MEM_RESERVE view %#lx", st);
    NtCl(mh);
    HANDLE mfd = writemap ? INVALID_HANDLE_VALUE : open_file(datap, GENERIC_WRITE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH);
    share_locks(lfd);
    if (map) {
        MEMORY_BASIC_INFORMATION mi;
        CHECK(map[0] == 'M' && map[2 * PSZ - 1] == 'M', "meta through the view");
        CHECK(VirtualQuery(map, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Type == MEM_MAPPED, "file pages committed");
        CHECK(VirtualQuery(map + 4 * PSZ, &mi, sizeof mi) && mi.State == MEM_RESERVE && mi.Type == MEM_MAPPED &&
              mi.AllocationBase == map, "pages past the file reserved (state %#lx)", mi.State);
        /* mdb_page_alloc: commit the new pages, which grows the file */
        char *pg = map + 4 * PSZ;
        CHECK(VirtualAlloc(pg, 2 * PSZ, MEM_COMMIT, writemap ? PAGE_READWRITE : PAGE_READONLY) == pg, "VirtualAlloc(MEM_COMMIT) past the file");
        LARGE_INTEGER fsz = {0};
        CHECK(GetFileSizeEx(fd, &fsz) && fsz.QuadPart >= 6 * PSZ, "file extended to %lld", (long long)fsz.QuadPart);
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.RegionSize >= 2 * PSZ, "committed");
        CHECK(VirtualQuery(pg + 2 * PSZ, &mi, sizeof mi) && mi.State == MEM_RESERVE, "the rest stays reserved");
        if (writemap) {
            memset(pg, 'W', 2 * PSZ);   /* MDB_WRITEMAP */
            DWORD got = 0;
            OVERLAPPED ov = {0};
            ov.Offset = 4 * PSZ;
            char rb[PSZ];
            CHECK(ReadFile(fd, rb, PSZ, &got, &ov) && got == PSZ && rb[0] == 'W' && rb[PSZ - 1] == 'W', "view write reaches the file");
        } else {
            /* mdb_page_flush: overlapped write-through of the page, then read through the view */
            OVERLAPPED ov = {0};
            ov.Offset = 4 * PSZ;
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            memset(buf, 'P', 2 * PSZ);
            DWORD w = 0;
            BOOL ok = WriteFile(ovfd, buf, 2 * PSZ, NULL, &ov) || GetLastError() == ERROR_IO_PENDING;
            CHECK(ok && GetOverlappedResult(ovfd, &ov, &w, TRUE) && w == 2 * PSZ, "overlapped page write");
            CloseHandle(ov.hEvent);
            CHECK(pg[0] == 'P' && pg[2 * PSZ - 1] == 'P', "written page through the view");
            CHECK(map2 && map2[4 * PSZ] == 'P' && map2[6 * PSZ - 1] == 'P', "the file's growth through the other view");
            CHECK(mfd != INVALID_HANDLE_VALUE && pwrite_ov(mfd, "T", 1, 0) && map[0] == 'T', "meta write");
        }
        CHECK(NtUVS(GetCurrentProcess(), map) == 0, "NtUnmapViewOfSection");
    }
    if (map2) CHECK(NtUVS(GetCurrentProcess(), map2) == 0, "NtUnmapViewOfSection (second view)");
    if (mfd != INVALID_HANDLE_VALUE) CloseHandle(mfd);
    /* MEM_RESERVE needs a section that can grow */
    HANDLE ro = NULL;
    st = NtCS(&ro, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, SEC_COMMIT, fd);
    CHECK(st == 0 && ro, "NtCreateSection(PAGE_READONLY) %#lx", st);
    if (ro) {
        void *rb = NULL;
        sz = big;
        st = NtMVS(ro, GetCurrentProcess(), &rb, 0, 0, NULL, &sz, 2, MEM_RESERVE, PAGE_READONLY);
        CHECK(st == (NTSTATUS)0xC000004E && !rb, "MEM_RESERVE on a read-only section: STATUS_SECTION_PROTECTION %#lx", st);
        NtCl(ro);
    }
    CloseHandle(ovfd); CloseHandle(fd); CloseHandle(lfd); CloseHandle(rm); CloseHandle(wm);
}

static void reset_env(void)
{
    SetLastError(0);
    CHECK(DeleteFileW(datap) && DeleteFileW(lockp), "DeleteFileW(data.mdb, lock.mdb)");
    CHECK(GetFileAttributesW(dir) & FILE_ATTRIBUTE_DIRECTORY, "the environment's directory stays");
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtCS = (pNtCreateSection)GetProcAddress(nt, "NtCreateSection");
    NtMVS = (pNtMapViewOfSection)GetProcAddress(nt, "NtMapViewOfSection");
    NtUVS = (pNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    NtCl = (pNtClose)GetProcAddress(nt, "NtClose");
    if (!NtCS || !NtMVS || !NtUVS || !NtCl) { printf("FAIL ntdll exports\n"); return 1; }
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsPath of Exile 2 lmdb %lu", tmp, GetCurrentProcessId());
    swprintf(lockp, MAX_PATH, L"%ls/lock.mdb", dir);   /* liblmdb's suffix: a forward slash */
    swprintf(datap, MAX_PATH, L"%ls/data.mdb", dir);
    SetLastError(0);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW");
    CHECK(!CreateDirectoryW(dir, NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW again");
    env_09(); reset_env();
    env_master(FALSE); reset_env();
    env_master(TRUE); reset_env();
    CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW");
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("LMDB_ENV_POE2 OK\n");
    return 0;
}
