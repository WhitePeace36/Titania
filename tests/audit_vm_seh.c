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
 * - a file growing through a section never loses what another thread or process adds at the same time (bug: a sparse one
 *   was cut back to the section's size).
 * audit_vm_seh.exe [filelimit | grow | alloc | growchild FILE] [dir PATH\]; PATH on a file system without huge pages (tmpfs may
 * have them: 2 MiB for the first byte, which the checks of the allocated size refuse)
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
/* 1 GiB more than the disk has free (under ext4's 16 TiB file limit, so not EFBIG): NTFS checks the space first, ext4
 * would fill the disk and grow the file before its ENOSPC (bug); 0 when the free space is unknown */
static LONGLONG beyond_free(void)
{
    ULARGE_INTEGER avail;
    return GetDiskFreeSpaceExW(tmpdir, &avail, NULL, NULL) && avail.QuadPart ? (LONGLONG)avail.QuadPart + (1ll << 30) : 0;
}
/* Win11 26100.34034, NTFS, 4 KiB clusters, 24 GiB free (sweep111_win26100_x64.tsv and _x86.tsv, q1440.section.small.
 * {CreateFileMapping,NtCreateSection}.{commit,reserve}.{16T-64K,16T,1P,16P,16P+4K,512P}): below 16 TiB the disk decides,
 * from there on a file is too large, above 16 PiB the section. The file and its allocation stay as they were. */
static const struct { LONGLONG size; DWORD err; NTSTATUS st; } limits[] = {
    { (1ll << 44) - 0x10000, ERROR_DISK_FULL, (NTSTATUS)0xC000007F },
    { 1ll << 44, ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D }, { 1ll << 50, ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D },
    { 1ll << 54, ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D }, { (1ll << 54) + 4096, ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000040 },
    { 1ll << 59, ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000040 },
};
#define NLIMITS (int)(sizeof limits / sizeof limits[0])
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
    LONGLONG before = alloc_size(f);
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
    CHECK(had <= before + (1 << 20), "no more than its tail allocated: %lld", had);
    for (int i = 0; i < NLIMITS; i++) {   /* sweep116_win26100_{x64,x86}.tsv q1440.extend.NtExtendSection.{16T-64K,16T,1P,1E} */
        ns.QuadPart = limits[i].size;
        st = NtES(s, &ns);
        CHECK(st == limits[i].st && ns.QuadPart == limits[i].size, "NtExtendSection(%#llx): %#lx %#lx", limits[i].size, limits[i].st, st);
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) <= had, "the file as it was: %lld %lld", file_size(f), alloc_size(f));
    }
    if ((ns.QuadPart = beyond_free())) {
        st = NtES(s, &ns);
        CHECK(st == (NTSTATUS)0xC000007F, "NtExtendSection(free + 1 GiB): STATUS_DISK_FULL %#lx", st);
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) < 2 << 20, "nothing allocated: %lld %lld", file_size(f), alloc_size(f));
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) <= had, "nothing allocated: %lld %lld, had %lld", file_size(f), alloc_size(f), had);
    }
    ns.QuadPart = -1;   /* q1440.extend.NtExtendSection.minus1 (bug: STATUS_INVALID_PARAMETER) */
    st = NtES(s, &ns);
    CHECK(st == (NTSTATUS)0xC0000040 && ns.QuadPart == -1 && file_size(f) == 1 << 20, "NtExtendSection(-1): %#lx", st);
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
    LONGLONG before = alloc_size(f);
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 1 << 20, NULL);
    CHECK(m != NULL, "CreateFileMapping(1 MiB over an empty file)");
    CHECK(file_size(f) == 1 << 20, "the file is 1 MiB: %lld", file_size(f));
    CHECK(alloc_size(f) >= 1 << 20, "its space allocated (no hole): AllocationSize %lld", alloc_size(f));
    char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(v != NULL, "MapViewOfFile");
    if (v) { v[(1 << 20) - 1] = 'Q'; CHECK(UnmapViewOfFile(v), "UnmapViewOfFile"); CHECK(read_at(f, (1 << 20) - 1) == 'Q', "the write reached the file"); }
    if (m) CloseHandle(m);
    LONGLONG had = alloc_size(f);
    CHECK(had <= before + (1 << 20), "no more than its tail allocated: %lld", had);
    for (int i = 0; i < NLIMITS; i++) {
        LARGE_INTEGER z; z.QuadPart = limits[i].size;
        for (int k = 0; k < 2; k++) {
            DWORD sec = k ? SEC_RESERVE : SEC_COMMIT;
            SetLastError(0);
            m = CreateFileMappingW(f, NULL, PAGE_READWRITE | sec, (DWORD)z.HighPart, z.LowPart, NULL);
            CHECK(m == NULL && GetLastError() == limits[i].err, "CreateFileMapping(%#llx, %#lx): %lu", z.QuadPart, sec, limits[i].err);
            if (m) CloseHandle(m);
            HANDLE s = NULL;
            NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, sec, f);
            CHECK(st == limits[i].st && !s, "NtCreateSection(%#llx, %#lx): %#lx %#lx", z.QuadPart, sec, limits[i].st, st);
            if (s) CloseHandle(s);
        }
        SetLastError(0);
        m = CreateFileMappingW(f, NULL, PAGE_READONLY, (DWORD)z.HighPart, z.LowPart, NULL);
        CHECK(m == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreateFileMapping(%#llx, PAGE_READONLY)", z.QuadPart);
        if (m) CloseHandle(m);
    }
    CHECK(file_size(f) == 1 << 20 && alloc_size(f) <= had, "the file as it was: %lld %lld", file_size(f), alloc_size(f));
    LONGLONG over = beyond_free();
    if (over) {
        SetLastError(0);
        m = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)(over >> 32), (DWORD)over, NULL);
        CHECK(m == NULL && GetLastError() == ERROR_DISK_FULL, "CreateFileMapping(free + 1 GiB): ERROR_DISK_FULL %lu", GetLastError());
        if (m) CloseHandle(m);
        CHECK(file_size(f) == 1 << 20 && alloc_size(f) < 2 << 20, "nothing allocated: %lld %lld", file_size(f), alloc_size(f));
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
        /* a sparse file has the same largest size (sweep111_win26100_x64.tsv q1440.section.sparse.*.16T, .16P+4K) */
        for (int i = 1; i < NLIMITS; i++) {
            ns.QuadPart = limits[i].size;
            SetLastError(0);
            m = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)ns.HighPart, ns.LowPart, NULL);
            CHECK(m == NULL && GetLastError() == limits[i].err, "CreateFileMapping(sparse, %#llx): %lu", ns.QuadPart, limits[i].err);
            if (m) CloseHandle(m);
            st = NtES(s, &ns);
            CHECK(st == limits[i].st && file_size(f) == over + (1 << 20), "NtExtendSection(sparse, %#llx): %#lx %#lx, file %lld", limits[i].size, limits[i].st, st, file_size(f));
        }
        if (s) CloseHandle(s);
    } else printf("sparse file: no verdict (free space unknown or no user attributes on this file system)\n");
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}
/* AllocationSize of a sparse file counts what holds data, not the block the runtime needs at the end to grow it; asking
 * for it never moves the file position another thread reads at */
static HANDLE g_seq; static volatile LONG g_seq_stop, g_seq_bad, g_seq_reads;
static DWORD WINAPI seq_reader(void *p)
{
    (void)p;
    while (!g_seq_stop) {
        LARGE_INTEGER z = {0};
        SetFilePointerEx(g_seq, z, NULL, FILE_BEGIN);
        for (DWORD i = 0; i < 64 && !g_seq_stop; i++) {   /* 64 records of 1 KiB, each with its number */
            DWORD rec[256], r = 0;
            LARGE_INTEGER at = {0};
            if (!ReadFile(g_seq, rec, sizeof rec, &r, NULL) || r != sizeof rec || rec[0] != i || rec[255] != i) { g_seq_bad++; break; }
            if (!SetFilePointerEx(g_seq, z, &at, FILE_CURRENT) || at.QuadPart != (i + 1) * 1024) { g_seq_bad++; break; }
            g_seq_reads++;
        }
    }
    return 0;
}
static LONGLONG nt_alloc(HANDLE f, int cls)
{
    NTSTATUS (WINAPI *q)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
    LONGLONG b[7] = {0}; IO_STATUS_BLOCK io;
    return q(f, &io, b, cls == 5 ? 24 : 56, cls) == 0 ? b[cls == 5 ? 0 : 4] : -1;   /* FileStandardInformation, FileNetworkOpenInformation (34) */
}
static void sparse_allocation(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"salloc.dat", path, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w, rec[256];
    CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &w, NULL), "FSCTL_SET_SPARSE");
    for (DWORD i = 0; i < 64; i++) {
        for (int k = 0; k < 256; k++) rec[k] = i;
        CHECK(WriteFile(f, rec, sizeof rec, &w, NULL), "WriteFile");
    }
    FlushFileBuffers(f);
    const LONGLONG had = alloc_size(f);
    CHECK(had > 0, "the data is allocated: %lld", had);
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 1, 0, NULL);
    CHECK(m != NULL && file_size(f) == 1ll << 32, "CreateFileMapping(sparse, 4 GiB)");
    if (m) CloseHandle(m);
    CHECK(alloc_size(f) == had && nt_alloc(f, 5) == had && nt_alloc(f, 34) == had, "nothing allocated: %lld %lld %lld, had %lld", alloc_size(f), nt_alloc(f, 5), nt_alloc(f, 34), had);
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    g_seq = f; g_seq_stop = g_seq_bad = g_seq_reads = 0;
    HANDLE t = CreateThread(NULL, 0, seq_reader, NULL, 0, NULL);
    int wrong = 0;
    for (DWORD end = GetTickCount() + 200; (LONG)(end - GetTickCount()) > 0;)
        wrong += alloc_size(f) != had || alloc_size(dup) != had || nt_alloc(f, 5) != had || nt_alloc(dup, 34) != had;
    g_seq_stop = 1;
    WaitForSingleObject(t, 60000); CloseHandle(t);
    CHECK(!wrong && !g_seq_bad && g_seq_reads > 100, "queries while another thread reads: %d wrong, %ld of %ld reads at another position", wrong, g_seq_bad, g_seq_reads);
    /* many ranges: the result, and what a query costs */
    for (LONGLONG i = 1; i <= 10000; i++) {
        OVERLAPPED ov = {0}; ov.Offset = (DWORD)(i << 17); ov.OffsetHigh = (DWORD)(i << 17 >> 32);
        if (!WriteFile(f, rec, sizeof rec, &w, &ov)) { CHECK(0, "WriteFile(range %lld)", i); break; }
    }
    LARGE_INTEGER a, b, hz; QueryPerformanceFrequency(&hz);
    LONGLONG n = 0;
    QueryPerformanceCounter(&a);
    for (int i = 0; i < 20; i++) n = alloc_size(f);
    QueryPerformanceCounter(&b);
    CHECK(n >= had + 10000 * 1024 && n < 1ll << 32, "10000 ranges: %lld", n);
    printf("AllocationSize with 10000 ranges: %lld, %.1f us a query\n", n, (b.QuadPart - a.QuadPart) * 1e6 / hz.QuadPart / 20);
    CloseHandle(dup); CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

/* a size past the file system's or the process' file size limit (EFBIG; the run sets RLIMIT_FSIZE to 64 MiB) is a full
 * disk: ERROR_DISK_FULL, STATUS_DISK_FULL (Win11 26100, sweep113_win26100_{x64,x86}.tsv q1440.volume.full.WriteFile.append.1,
 * .NtWriteFile.append, .FileEndOfFileInfo, .NtSetInformationFile.20, .CreateFileMapping.extend, .NtCreateSection.extend; past
 * a file size limit of its own Microsoft's FAT driver answers the same, fastfat write.c and fileinfo.c; bugs:
 * STATUS_NO_MEMORY, ERROR_NOT_ENOUGH_MEMORY, ERROR_GEN_FAILURE), and never the end of the process (SIGXFSZ killed it) */
#define FLIMIT (64ll << 20)
typedef struct { NTSTATUS Status; ULONG_PTR Information; } IOSB_;
static DWORD WINAPI past_limit(void *p)
{
    HANDLE f = p;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NTSTATUS (WINAPI *NtWF)(HANDLE, HANDLE, void *, void *, IOSB_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *) = (void *)GetProcAddress(nt, "NtWriteFile");
    NTSTATUS (WINAPI *NtSIF)(HANDLE, IOSB_ *, void *, ULONG, ULONG) = (void *)GetProcAddress(nt, "NtSetInformationFile");
    LARGE_INTEGER at; at.QuadPart = FLIMIT;
    LARGE_INTEGER big; big.QuadPart = 2 * FLIMIT;
    DWORD w = 1;
    CHECK(SetFilePointerEx(f, at, NULL, FILE_BEGIN), "SetFilePointerEx");
    SetLastError(0);
    CHECK(!WriteFile(f, "x", 1, &w, NULL) && GetLastError() == ERROR_DISK_FULL && !w, "WriteFile past the limit: ERROR_DISK_FULL, wrote %lu", w);
    OVERLAPPED ov = {0}; ov.Offset = (DWORD)FLIMIT;
    SetLastError(0);
    CHECK(!WriteFile(f, "x", 1, &w, &ov) && GetLastError() == ERROR_DISK_FULL, "WriteFile(OVERLAPPED) past the limit");
    IOSB_ io = {0};
    NTSTATUS st = NtWF(f, NULL, NULL, NULL, &io, "x", 1, &at, NULL);
    CHECK(st == (NTSTATUS)0xC000007F, "NtWriteFile past the limit: %#lx", st);
    CHECK(SetFilePointerEx(f, big, NULL, FILE_BEGIN), "SetFilePointerEx");
    SetLastError(0);
    CHECK(!SetEndOfFile(f) && GetLastError() == ERROR_DISK_FULL, "SetEndOfFile past the limit");
    FILE_END_OF_FILE_INFO eof; eof.EndOfFile = big;
    SetLastError(0);
    CHECK(!SetFileInformationByHandle(f, FileEndOfFileInfo, &eof, sizeof eof) && GetLastError() == ERROR_DISK_FULL, "FileEndOfFileInfo past the limit");
    st = NtSIF(f, &io, &big, sizeof big, 20);
    CHECK(st == (NTSTATUS)0xC000007F, "NtSetInformationFile(FileEndOfFileInformation) past the limit: %#lx", st);
    CHECK(file_size(f) == PSZ, "the file as it was: %lld", file_size(f));
    return 0;
}
static void file_limit(void)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"efbig.dat", path, PSZ), s = NULL;
    if (f == INVALID_HANDLE_VALUE) return;
    past_limit(f);
    HANDLE t = CreateThread(NULL, 0, past_limit, f, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 60000) == WAIT_OBJECT_0, "a second thread past the limit");
    CloseHandle(t);
    HANDLE a = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    OVERLAPPED ov = {0}; ov.Offset = (DWORD)FLIMIT; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD w;
    SetLastError(0);
    BOOL ok = WriteFile(a, "x", 1, NULL, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(a, &ov, &w, TRUE);
    CHECK(!ok && GetLastError() == ERROR_DISK_FULL, "WriteFile on an overlapped handle past the limit");
    CloseHandle(ov.hEvent); CloseHandle(a);

    LONGLONG had = alloc_size(f);
    LARGE_INTEGER sz; sz.QuadPart = 2 * FLIMIT;
    NTSTATUS st = NtCS(&s, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == (NTSTATUS)0xC000007F && !s, "NtCreateSection past the file size limit: STATUS_DISK_FULL %#lx", st);
    SetLastError(0);
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, (DWORD)(2 * FLIMIT), NULL);
    CHECK(m == NULL && GetLastError() == ERROR_DISK_FULL, "CreateFileMapping past the file size limit: ERROR_DISK_FULL");
    st = NtCS(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, f);
    CHECK(st == 0 && s, "NtCreateSection(file) %#lx", st);
    st = NtES(s, &sz);
    CHECK(st == (NTSTATUS)0xC000007F, "NtExtendSection past the file size limit: STATUS_DISK_FULL %#lx", st);
    /* a MEM_RESERVE view that reaches past the limit: the commit there grows the file */
    char *v = NULL;
    SIZE_T vs = (SIZE_T)(2 * FLIMIT);
    st = NtMVS(s, GetCurrentProcess(), (void **)&v, 0, 0, NULL, &vs, 2, MEM_RESERVE, PAGE_READWRITE);
    CHECK(st == 0 && v, "NtMapViewOfSection(MEM_RESERVE) %#lx", st);
    if (v) {
        SetLastError(0);
        CHECK(!VirtualAlloc(v + FLIMIT, PSZ, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_DISK_FULL, "a view's commit past the file size limit: ERROR_DISK_FULL");
        CHECK(NtUVS(GetCurrentProcess(), v) == 0, "NtUnmapViewOfSection");
    }
    CHECK(file_size(f) == PSZ && alloc_size(f) <= had, "the file as it was: %lld %lld, had %lld", file_size(f), alloc_size(f), had);
    CloseHandle(s);
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}

/* ---- a file that others grow while a section grows it (review H1: CreateFileMapping(64 KiB) on a sparse file cut off
 * what another thread's WriteFile or another process' CreateFileMapping had just added; no call reported an error) ---- */
#define SMALLSEC 0x10000
#define FARSEC (1 << 20)
static volatile LONG g_round, g_done[2], g_grow_stop;
static HANDLE g_grow_file[2];
static void await(volatile LONG *v, LONG want) { while (*v != want && !g_grow_stop) YieldProcessor(); }
static DWORD WINAPI far_writer(void *p)
{
    (void)p;
    for (LONG r = 1;; r++) {
        await(&g_round, r);
        if (g_grow_stop) return 0;
        OVERLAPPED ov = {0}; ov.Offset = FARSEC - 1;
        DWORD w;
        for (volatile int i = 0; i < (r & 63) * 8; i++) {}
        if (!WriteFile(g_grow_file[1], "W", 1, &w, &ov)) printf("WriteFile %lu\n", GetLastError());
        InterlockedExchange(&g_done[1], r);
    }
}
static void sparse_file(HANDLE f, int sparse)
{
    DWORD got;
    if (sparse) CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &got, NULL), "FSCTL_SET_SPARSE");
}
static void truncate_to(HANDLE f, LONGLONG n)
{
    LARGE_INTEGER z; z.QuadPart = n;
    CHECK(SetFilePointerEx(f, z, NULL, FILE_BEGIN) && SetEndOfFile(f), "SetEndOfFile(%lld)", n);
}
static void grow_threads(int sparse)
{
    WCHAR path[MAX_PATH];
    HANDLE f = new_file(L"growt.dat", path, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    sparse_file(f, sparse);
    g_grow_file[1] = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    g_round = g_done[1] = 0; g_grow_stop = 0;
    HANDLE t = CreateThread(NULL, 0, far_writer, NULL, 0, NULL);
    int lost = 0, failed = 0; LONG r = 0;
    for (DWORD end = GetTickCount() + 400; r < 300 || (LONG)(end - GetTickCount()) > 0;) {
        truncate_to(f, 0);
        InterlockedExchange(&g_round, ++r);
        HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, SMALLSEC, NULL);
        if (!m) failed++; else CloseHandle(m);
        await(&g_done[1], r);
        if (file_size(f) != FARSEC || read_at(f, FARSEC - 1) != 'W') lost++;
    }
    g_grow_stop = 1;
    WaitForSingleObject(t, 60000);
    CloseHandle(t); CloseHandle(g_grow_file[1]);
    CHECK(r >= 300 && !lost && !failed, "WriteFile against CreateFileMapping (sparse %d): %d of %ld writes lost, %d calls failed", sparse, lost, r, failed);
    printf("grow, two threads, sparse %d: %ld rounds, %d lost\n", sparse, r, lost);
    CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}
/* the other process maps the first page of the same file for the rounds: { stop, round, done } */
static int grow_child(const char *name)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, "audit_vm_seh_grow");
    volatile LONG *sh = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (!sh || f == INVALID_HANDLE_VALUE) return 1;
    InterlockedExchange(&sh[2], -1);
    for (LONG r = 1;; r++) {
        while (sh[1] != r && !sh[0]) YieldProcessor();
        if (sh[0]) return 0;
        for (volatile int i = 0; i < (r & 63) * 8; i++) {}
        HANDLE s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, FARSEC, NULL);
        if (!s) return 2;
        CloseHandle(s);
        InterlockedExchange(&sh[2], r);
    }
}
static void grow_processes(int sparse)
{
    WCHAR path[MAX_PATH], self[MAX_PATH], cmd[3 * MAX_PATH];
    HANDLE f = new_file(L"growp.dat", path, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    sparse_file(f, sparse);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, PSZ, "audit_vm_seh_grow");
    volatile LONG *sh = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    sh[0] = sh[1] = sh[2] = 0;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" growchild \"%ls\"", self, path);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    while (sh[2] != -1 && WaitForSingleObject(pi.hProcess, 1) == WAIT_TIMEOUT) {}
    CHECK(sh[2] == -1, "the second process is ready");
    int cut = 0, failed = 0; LONG r = 0;
    if (sh[2] == -1) for (DWORD end = GetTickCount() + 400; r < 300 || (LONG)(end - GetTickCount()) > 0;) {
        truncate_to(f, 0);
        InterlockedExchange(&sh[1], ++r);
        HANDLE s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, SMALLSEC, NULL);
        if (!s) failed++; else CloseHandle(s);
        while (sh[2] != r) if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) break;
        if (file_size(f) != FARSEC) cut++;
    }
    InterlockedExchange(&sh[0], 1);
    CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0, "the second process ends");
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "the second process: %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(r >= 300 && !cut && !failed, "two processes grow one file (sparse %d): %d of %ld times cut back, %d calls failed", sparse, cut, r, failed);
    printf("grow, two processes, sparse %d: %ld rounds, %d cut back\n", sparse, r, cut);
    UnmapViewOfFile((void *)sh); CloseHandle(m); CloseHandle(f);
    CHECK(DeleteFileW(path), "DeleteFileW");
}
static void grow_races(void)
{
    for (int sparse = 0; sparse < 2; sparse++) { grow_threads(sparse); grow_processes(sparse); }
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
    if (argc > 2 && !strcmp(argv[argc - 2], "dir")) { MultiByteToWideChar(CP_ACP, 0, argv[argc - 1], -1, tmpdir, MAX_PATH); argc -= 2; }
    if (argc > 2 && !strcmp(argv[1], "growchild")) return grow_child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "filelimit")) file_limit();
    else if (argc > 1 && !strcmp(argv[1], "grow")) grow_races();
    else if (argc > 1 && !strcmp(argv[1], "alloc")) sparse_allocation();
    else {
        stress_reserve_view();
        unmap_while_growing();
        extend_section();
        create_mapping_grows();
        sparse_section();
        sparse_allocation();
        grow_races();
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("AUDIT_VM_SEH OK\n");
    return 0;
}
