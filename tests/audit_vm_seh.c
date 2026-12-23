/*
 * VM core audit fixes (audit vm-seh 3-5; the SEH items are in tests/seh.c, longjmp_finally):
 * - a MEM_RESERVE view of a file committed page by page from four threads at once (the file grows with mem_lock
 *   dropped), while a fifth changes protections across two regions of one allocation and commits over committed and
 *   reserved pages (the walks that replaced the lists allocated under mem_lock), a sixth takes guard-page faults on a
 *   heap block (the handler takes mem_lock) and a seventh churns the heap: no deadlock, no crash, every page
 *   committed and written once, the file as long as the pages.
 * - a view unmapped while another thread commits past the end of its file: the commit works or fails with
 *   ERROR_INVALID_ADDRESS, the process lives.
 * - NtExtendSection and CreateFileMapping past the end of a file allocate the new tail (AllocationSize, bug: a hole,
 *   a SIGBUS at a write through a view on a full disk); a write through a view there reaches the file; a size the
 *   disk cannot hold: STATUS_DISK_FULL / ERROR_DISK_FULL (bug: STATUS_NO_MEMORY), the file as it was; more than the
 *   disk has free: the same with nothing allocated (bug: ext4 filled the disk and grew the file first).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", GetLastError()); fails++; } } while (0)

typedef NTSTATUS (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtExtendSection)(HANDLE, LARGE_INTEGER *);
static pNtCreateSection NtCS;
static pNtMapViewOfSection NtMVS;
static pNtUnmapViewOfSection NtUVS;
static pNtExtendSection NtES;

#define PSZ 4096
#define NPAGES 2048   /* an 8 MiB view */
static WCHAR tmpdir[MAX_PATH];

static HANDLE new_file(const WCHAR *name, WCHAR *path, DWORD bytes)
{
    swprintf(path, MAX_PATH, L"%lsaudit_vm_seh_%lu_%ls", tmpdir, GetCurrentProcessId(), name);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW");
    if (f == INVALID_HANDLE_VALUE) return f;
    static char buf[PSZ];
    memset(buf, 'M', sizeof buf);
    DWORD w = 0;
    if (bytes) CHECK(WriteFile(f, buf, bytes, &w, NULL) && w == bytes, "WriteFile");
    return f;
}
static LONGLONG file_size(HANDLE f) { LARGE_INTEGER s = {0}; return GetFileSizeEx(f, &s) ? s.QuadPart : -1; }
static LONGLONG alloc_size(HANDLE f) { FILE_STANDARD_INFO i = {0}; return GetFileInformationByHandleEx(f, FileStandardInfo, &i, sizeof i) ? i.AllocationSize.QuadPart : -1; }
static char read_at(HANDLE f, LONGLONG off)
{
    OVERLAPPED ov = {0};
    ov.Offset = (DWORD)off; ov.OffsetHigh = (DWORD)(off >> 32);
    char c = 0; DWORD got = 0;
    return ReadFile(f, &c, 1, &got, &ov) && got == 1 ? c : 0;
}

/* ---- the stress ---- */
static char *g_map;
static volatile LONG g_stop, g_commit_fail, g_protect_fail, g_guard_hits, g_guard_sets;
static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_guard_hits);
    return EXCEPTION_CONTINUE_EXECUTION;   /* the guard is gone: the access is retried */
}
static DWORD WINAPI committer(void *p)
{
    int t = (int)(INT_PTR)p;
    for (int i = 1 + t; i < NPAGES; i += 4) {
        char *pg = g_map + (SIZE_T)i * PSZ;
        if (VirtualAlloc(pg, PSZ, MEM_COMMIT, PAGE_READWRITE) != pg) { InterlockedIncrement(&g_commit_fail); continue; }
        pg[0] = pg[PSZ - 1] = (char)('a' + t);
    }
    return 0;
}
static DWORD WINAPI protector(void *p)
{
    (void)p;
    BYTE *r = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    if (!r) { InterlockedIncrement(&g_protect_fail); return 0; }
    DWORD old;
    while (!g_stop) {
        if (VirtualAlloc(r, 0x8000, MEM_COMMIT, PAGE_READWRITE) != r) InterlockedIncrement(&g_protect_fail);
        if (!VirtualProtect(r, 0x4000, PAGE_READONLY, &old)) InterlockedIncrement(&g_protect_fail);   /* two regions */
        if (!VirtualProtect(r, 0x8000, PAGE_READWRITE, &old) || old != PAGE_READONLY) InterlockedIncrement(&g_protect_fail);
        if (!VirtualProtect(r + 0x2000, 0x4000, PAGE_EXECUTE_READ, &old)) InterlockedIncrement(&g_protect_fail);
        /* committed (two protections) and reserved pages in one commit */
        if (VirtualAlloc(r, 0x10000, MEM_COMMIT, PAGE_READWRITE) != r) InterlockedIncrement(&g_protect_fail);
        r[0x9000] = 1; r[0x3000] = 2;
        if (!VirtualFree(r + 0x8000, 0x8000, MEM_DECOMMIT)) InterlockedIncrement(&g_protect_fail);
    }
    MEMORY_BASIC_INFORMATION mi;
    if (!VirtualQuery(r, &mi, sizeof mi) || mi.Protect != PAGE_READWRITE || mi.RegionSize != 0x8000) InterlockedIncrement(&g_protect_fail);
    VirtualFree(r, 0, MEM_RELEASE);
    return 0;
}
static DWORD WINAPI guarder(void *p)
{
    (void)p;
    BYTE *blk = HeapAlloc(GetProcessHeap(), 0, 0x4000);
    if (!blk) return 0;
    volatile BYTE *pg = (volatile BYTE *)(((ULONG_PTR)blk + 0x1FFF) & ~(ULONG_PTR)0xFFF);   /* a whole page inside the block */
    DWORD old;
    for (unsigned n = 0; !g_stop; n++) {
        if (!VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old)) break;
        InterlockedIncrement(&g_guard_sets);
        pg[n & 0xFFF] = (BYTE)n;   /* one STATUS_GUARD_PAGE_VIOLATION */
    }
    HeapFree(GetProcessHeap(), 0, blk);
    return 0;
}
static DWORD WINAPI churner(void *p)
{
    (void)p;
    void *keep[64] = {0};
    for (unsigned n = 0; !g_stop; n++) {
        unsigned k = (n * 2654435761u) >> 26;
        HeapFree(GetProcessHeap(), 0, keep[k]);
        keep[k] = HeapAlloc(GetProcessHeap(), 0, 16 + (n % 4096));
    }
    for (int k = 0; k < 64; k++) HeapFree(GetProcessHeap(), 0, keep[k]);
    return 0;
}
static void stress_reserve_view(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"stress.dat", path, PSZ);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE mh = NULL;
    NTSTATUS st = NtCS(&mh, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL, NULL, PAGE_READWRITE, SEC_RESERVE, f);
    CHECK(st == 0 && mh, "NtCreateSection(SEC_RESERVE) %#lx", st);
    SIZE_T sz = (SIZE_T)NPAGES * PSZ;
    g_map = NULL;
    if (mh) st = NtMVS(mh, GetCurrentProcess(), (void **)&g_map, 0, 0, NULL, &sz, 2, MEM_RESERVE, PAGE_READWRITE);
    CHECK(st == 0 && g_map, "NtMapViewOfSection(MEM_RESERVE) %#lx", st);
    if (mh) CloseHandle(mh);
    if (!g_map) { CloseHandle(f); DeleteFileW(path); return; }
    void *veh = AddVectoredExceptionHandler(1, guard_veh);
    HANDLE side[3] = { CreateThread(NULL, 0, protector, NULL, 0, NULL), CreateThread(NULL, 0, guarder, NULL, 0, NULL),
                       CreateThread(NULL, 0, churner, NULL, 0, NULL) };
    HANDLE com[4];
    for (int t = 0; t < 4; t++) com[t] = CreateThread(NULL, 0, committer, (void *)(INT_PTR)t, 0, NULL);
    DWORD w = WaitForMultipleObjects(4, com, TRUE, 120000);
    CHECK(w == WAIT_OBJECT_0, "committers finished (no deadlock): %lu", w);
    g_stop = 1;
    w = WaitForMultipleObjects(3, side, TRUE, 60000);
    CHECK(w == WAIT_OBJECT_0, "protect, guard and heap threads finished (no deadlock): %lu", w);
    if (fails) { printf("%d failures\n", fails); ExitProcess(1); }   /* (threads may still hold the locks) */
    for (int t = 0; t < 4; t++) CloseHandle(com[t]);
    for (int t = 0; t < 3; t++) CloseHandle(side[t]);
    RemoveVectoredExceptionHandler(veh);
    CHECK(!g_commit_fail, "every commit worked: %ld failed", g_commit_fail);
    CHECK(!g_protect_fail, "every VirtualProtect/VirtualAlloc/VirtualFree worked: %ld failed", g_protect_fail);
    CHECK(g_guard_hits == g_guard_sets && g_guard_sets > 0, "one guard fault per guard: %ld hits, %ld guards", g_guard_hits, g_guard_sets);
    int bad = 0;
    for (int i = 1; i < NPAGES; i++) {
        char want = (char)('a' + (i - 1) % 4), *pg = g_map + (SIZE_T)i * PSZ;
        if (pg[0] != want || pg[PSZ - 1] != want) bad++;
    }
    CHECK(!bad, "every page written through the view: %d wrong", bad);
    CHECK(g_map[0] == 'M', "the file's first page");
    CHECK(file_size(f) >= (LONGLONG)NPAGES * PSZ, "the file grew to the last page: %lld", file_size(f));
    CHECK(read_at(f, (LONGLONG)(NPAGES - 1) * PSZ) == (char)('a' + (NPAGES - 2) % 4), "the last page reached the file");
    CHECK(NtUVS(GetCurrentProcess(), g_map) == 0, "NtUnmapViewOfSection");
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

/* ---- a view unmapped while a commit grows its file ---- */
static volatile LONG g_unmap_bad;
struct commit_arg { char *at; SIZE_T len; };
static DWORD WINAPI late_committer(void *p)
{
    struct commit_arg *a = p;
    SetLastError(0);
    void *r = VirtualAlloc(a->at, a->len, MEM_COMMIT, PAGE_READWRITE);
    if (!r && GetLastError() != ERROR_INVALID_ADDRESS) InterlockedIncrement(&g_unmap_bad);
    if (r && r != a->at) InterlockedIncrement(&g_unmap_bad);
    return 0;
}
static void unmap_while_growing(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"unmap.dat", path, PSZ);
    if (f == INVALID_HANDLE_VALUE) return;
    for (int round = 0; round < 32; round++) {
        HANDLE mh = NULL;
        NTSTATUS st = NtCS(&mh, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL, NULL, PAGE_READWRITE, SEC_RESERVE, f);
        char *map = NULL;
        SIZE_T sz = (SIZE_T)64 << 20;
        if (!st) st = NtMVS(mh, GetCurrentProcess(), (void **)&map, 0, 0, NULL, &sz, 2, MEM_RESERVE, PAGE_READWRITE);
        if (mh) CloseHandle(mh);
        CHECK(st == 0 && map, "round %d: NtMapViewOfSection(MEM_RESERVE) %#lx", round, st);
        if (!map) break;
        struct commit_arg a = { map + ((SIZE_T)(round + 1) << 20), (SIZE_T)1 << 20 };   /* past the file: it grows */
        HANDLE th = CreateThread(NULL, 0, late_committer, &a, 0, NULL);
        if (round & 1) Sleep(0);
        CHECK(NtUVS(GetCurrentProcess(), map) == 0, "round %d: NtUnmapViewOfSection", round);
        CHECK(WaitForSingleObject(th, 60000) == WAIT_OBJECT_0, "round %d: the commit returned", round);
        CloseHandle(th);
    }
    CHECK(!g_unmap_bad, "a commit racing the unmap worked or failed with ERROR_INVALID_ADDRESS: %ld otherwise", g_unmap_bad);
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

/* ---- the file's new tail is allocated ---- */
#define BIG (1ll << 50)   /* 1 PiB: more than the disk holds */
/* 1 GiB more than the disk has free (under ext4's 16 TiB file limit, so not EFBIG): NTFS checks the space first, ext4
 * would fill the disk and grow the file before its ENOSPC (bug); 0 when the free space is unknown */
static LONGLONG beyond_free(void)
{
    ULARGE_INTEGER avail;
    return GetDiskFreeSpaceExW(tmpdir, &avail, NULL, NULL) && avail.QuadPart ? (LONGLONG)avail.QuadPart + (1ll << 30) : 0;
}
static void extend_section(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"extend.dat", path, PSZ);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE s = NULL;
    NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == 0 && s, "NtCreateSection(file) %#lx", st);
    if (!s) { CloseHandle(f); DeleteFileW(path); return; }
    LARGE_INTEGER ns; ns.QuadPart = 1 << 20;
    st = NtES(s, &ns);
    CHECK(st == 0 && ns.QuadPart == 1 << 20, "NtExtendSection(1 MiB) %#lx %lld", st, ns.QuadPart);
    CHECK(file_size(f) == 1 << 20, "the file is 1 MiB: %lld", file_size(f));
    CHECK(alloc_size(f) >= 1 << 20, "its space allocated (no hole): AllocationSize %lld", alloc_size(f));
    char *v = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 1 << 20);
    CHECK(v != NULL, "MapViewOfFile(the extended section)");
    if (v) {
        v[(1 << 20) - 1] = 'Z'; v[PSZ] = 'Y';
        CHECK(v[0] == 'M', "the old data");
        CHECK(UnmapViewOfFile(v), "UnmapViewOfFile");
        CHECK(read_at(f, (1 << 20) - 1) == 'Z' && read_at(f, PSZ) == 'Y', "the writes in the new tail reached the file");
    }
    LONGLONG had = alloc_size(f);
    CHECK(had <= 2 << 20, "no more than its tail allocated: %lld", had);   /* (2 MiB: a huge page of tmpfs) */
    ns.QuadPart = BIG;
    st = NtES(s, &ns);
    CHECK(st == (NTSTATUS)0xC000007F, "NtExtendSection(1 PiB): STATUS_DISK_FULL %#lx", st);
    CHECK(file_size(f) == 1 << 20, "the file as it was: %lld", file_size(f));
    if ((ns.QuadPart = beyond_free())) {
        st = NtES(s, &ns);
        CHECK(st == (NTSTATUS)0xC000007F, "NtExtendSection(free + 1 GiB): STATUS_DISK_FULL %#lx", st);
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) <= had, "nothing allocated: %lld %lld, had %lld", file_size(f), alloc_size(f), had);
    }
    ns.QuadPart = 4096;   /* smaller: nothing to do, the section's size back */
    CHECK(NtES(s, &ns) == 0 && ns.QuadPart == 1 << 20, "NtExtendSection(smaller): %lld", ns.QuadPart);
    CloseHandle(s);
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}
static void create_mapping_grows(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"cfm.dat", path, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 1 << 20, NULL);
    CHECK(m != NULL, "CreateFileMapping(1 MiB over an empty file)");
    CHECK(file_size(f) == 1 << 20, "the file is 1 MiB: %lld", file_size(f));
    CHECK(alloc_size(f) >= 1 << 20, "its space allocated (no hole): AllocationSize %lld", alloc_size(f));
    char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(v != NULL, "MapViewOfFile");
    if (v) { v[(1 << 20) - 1] = 'Q'; CHECK(UnmapViewOfFile(v), "UnmapViewOfFile"); CHECK(read_at(f, (1 << 20) - 1) == 'Q', "the write reached the file"); }
    if (m) CloseHandle(m);
    LONGLONG had = alloc_size(f);
    CHECK(had <= 2 << 20, "no more than its tail allocated: %lld", had);
    SetLastError(0);
    m = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)(BIG >> 32), 0, NULL);
    CHECK(m == NULL && GetLastError() == ERROR_DISK_FULL, "CreateFileMapping(1 PiB): ERROR_DISK_FULL");
    if (m) CloseHandle(m);
    HANDLE s = NULL;   /* (bug: STATUS_NO_MEMORY) */
    LARGE_INTEGER big; big.QuadPart = BIG;
    NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, &big, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == (NTSTATUS)0xC000007F && !s, "NtCreateSection(1 PiB): STATUS_DISK_FULL %#lx", st);
    if (s) CloseHandle(s);
    /* more than any section holds: not the disk's error (Win11 26100, kernel32:file test_MapFile) */
    SetLastError(0);
    m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0x8000000, 0x10000, NULL);
    CHECK(m == NULL && (GetLastError() == ERROR_NOT_ENOUGH_MEMORY || GetLastError() == ERROR_INVALID_PARAMETER), "CreateFileMapping(512 PiB) %lu", GetLastError());
    if (m) CloseHandle(m);
    CHECK(file_size(f) == 1 << 20, "the file as it was: %lld", file_size(f));
    LONGLONG over = beyond_free();
    if (over) {
        SetLastError(0);
        m = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)(over >> 32), (DWORD)over, NULL);
        CHECK(m == NULL && GetLastError() == ERROR_DISK_FULL, "CreateFileMapping(free + 1 GiB): ERROR_DISK_FULL %lu", GetLastError());
        if (m) CloseHandle(m);
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) <= had, "nothing allocated: %lld %lld, had %lld", file_size(f), alloc_size(f), had);
    }
    /* a read-only handle cannot grow the file: ERROR_ACCESS_DENIED, as before */
    HANDLE ro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ro != INVALID_HANDLE_VALUE, "CreateFileW(read-only)");
    if (ro != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        m = CreateFileMappingW(ro, NULL, PAGE_READONLY, 0, 2 << 20, NULL);
        CHECK(m == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "read-only section past the file: ERROR_NOT_ENOUGH_MEMORY");
        if (m) CloseHandle(m);
        CloseHandle(ro);
    }
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

/* a sparse file takes disk space only where it holds data ("Sparse Files", FSCTL_SET_SPARSE): a section larger than the
 * free space is made and extended without allocating any (bug: ERROR_DISK_FULL) */
static void sparse_section(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"sparse.dat", path, PSZ);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD got;
    CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &got, NULL), "FSCTL_SET_SPARSE");
    LONGLONG over = (beyond_free() + 0xFFFF) & ~0xFFFFll, had = alloc_size(f);
    if (over && (GetFileAttributesW(path) & FILE_ATTRIBUTE_SPARSE_FILE)) {
        SetLastError(0);
        HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)(over >> 32), (DWORD)over, NULL);
        CHECK(m != NULL, "CreateFileMapping(sparse, free + 1 GiB)");
        CHECK(file_size(f) == over && alloc_size(f) <= had, "sparse: grown, nothing allocated: %lld %lld, had %lld", file_size(f), alloc_size(f), had);
        if (m) {
            LONGLONG at = over - 0x10000;
            char *v = MapViewOfFile(m, FILE_MAP_WRITE, (DWORD)(at >> 32), (DWORD)at, 0x10000);
            CHECK(v != NULL, "MapViewOfFile(the sparse file's end)");
            if (v) {
                CHECK(v[0] == 0, "a hole reads as zeros");
                v[0xFFFF] = 'S';
                CHECK(UnmapViewOfFile(v), "UnmapViewOfFile");
                CHECK(read_at(f, over - 1) == 'S', "the write reached the file");
            }
            CloseHandle(m);
        }
        HANDLE s = NULL;   /* (a handle of CreateFileMapping has no SECTION_EXTEND_SIZE) */
        LARGE_INTEGER ns; ns.QuadPart = over + (1 << 20);
        NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, f);
        CHECK(st == 0 && s, "NtCreateSection(sparse) %#lx", st);
        had = alloc_size(f);
        st = NtES(s, &ns);
        CHECK(st == 0 && file_size(f) == over + (1 << 20) && alloc_size(f) <= had, "NtExtendSection(sparse) %#lx, file %lld", st, file_size(f));
        if (s) CloseHandle(s);
    } else printf("sparse file: no verdict (free space unknown or no user attributes on this file system)\n");
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}
/* a size past the file system's or the process' file size limit (EFBIG; the run sets RLIMIT_FSIZE to 1 GiB) is a full
 * disk to all three calls, as Microsoft's FAT driver answers past 4 GiB (bug: STATUS_NO_MEMORY, ERROR_NOT_ENOUGH_MEMORY) */
static void file_limit(void)
{
    ULARGE_INTEGER avail;
    if (!GetDiskFreeSpaceExW(tmpdir, &avail, NULL, NULL) || avail.QuadPart < 3ull << 30) { printf("SKIP: no verdict, less than 3 GiB free\n"); return; }
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"efbig.dat", path, PSZ), s = NULL;
    if (f == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz; sz.QuadPart = 2ll << 30;
    NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == (NTSTATUS)0xC000007F && !s, "NtCreateSection past the file size limit: STATUS_DISK_FULL %#lx", st);
    SetLastError(0);
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 2u << 30, NULL);
    CHECK(m == NULL && GetLastError() == ERROR_DISK_FULL, "CreateFileMapping past the file size limit: ERROR_DISK_FULL");
    st = NtCS(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == 0 && s, "NtCreateSection(file) %#lx", st);
    st = NtES(s, &sz);
    CHECK(st == (NTSTATUS)0xC000007F, "NtExtendSection past the file size limit: STATUS_DISK_FULL %#lx", st);
    CHECK(file_size(f) == PSZ, "the file as it was: %lld", file_size(f));
    CloseHandle(s);
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtCS = (pNtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    NtMVS = (pNtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    NtUVS = (pNtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    NtES = (pNtExtendSection)(void *)GetProcAddress(nt, "NtExtendSection");
    if (!NtCS || !NtMVS || !NtUVS || !NtES) { printf("FAIL ntdll exports\n"); return 1; }
    GetTempPathW(MAX_PATH, tmpdir);
    if (argc > 1 && !strcmp(argv[1], "filelimit")) file_limit();
    else {
        stress_reserve_view();
        unmap_while_growing();
        extend_section();
        create_mapping_grows();
        sparse_section();
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("AUDIT_VM_SEH OK\n");
    return 0;
}
