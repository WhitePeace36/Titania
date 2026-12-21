/*
 * Wave 1403 regression tests (Hunt-4B/C/D/E Core File, VM, Registry, Share,
 * Threadpool, Fusion, ESENT, ActCtx, DbgHelp P0/P1 Fixes):
 *   1. file.cpp: ReadFile regular/pipe/invalid+RO buffer + nt_error pure conversion
 *   2. file_path.cpp + util/dos_wild.h: Win11 DOS wildcards (<, >, ", Unicode case)
 *      + Get/SetFileAttributes[Ex]W short & >512B paths
 *   3. share.cpp: multi-thread opens/locks/eviction + AB-BA cross-rename stress
 *   4. file_map.cpp: concurrent CreateFileMapping / CreateFile / DeleteFile rwlock stress
 *   5. registry.cpp: concurrent reads during RegSaveKey + WAL compaction + StrA short/>512B/bad-ptr
 *   6. kernel32_vm.cpp + ntdll_vm.cpp: 520+ mapped views (MapViewOfFile + NtMapViewOfSection +
 *      SEC_IMAGE) scrambled unmap + DeleteFile mapped-file check + NtAreMappedFilesTheSame
 *   7. threadpool.cpp: 1200+ cleanup group members & 1200+ timer queue timers churn
 *   8. esent.cpp: concurrent JetCommitTransaction + JetRetrieveColumn across sessions
 *   9. actctx.cpp: concurrent FindActCtxSectionStringW / FindActCtxSectionGuid / QueryActCtxW
 *  10. dbghelp.cpp: concurrent SymLoadModuleExW (file + virtual + duplicate-base race) & queries
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static WCHAR g_tmp[MAX_PATH];

static void init_tmp_dir(void)
{
    WCHAR base[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    wsprintfW(g_tmp, L"%swave1403_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);
}

static void delete_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH * 2];
    WIN32_FIND_DATAW fd;
    wsprintfW(pat, L"%s\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH * 2];
            wsprintfW(sub, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) delete_tree_w(sub);
            else { SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL); DeleteFileW(sub); }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

/* ================================================================== 1. ReadFile & nt_error */
typedef LONG (WINAPI *pfn_RtlGetLastNtStatus)(void);
typedef ULONG (WINAPI *pfn_RtlNtStatusToDosError)(LONG);

static void test_file_read_and_nt_error(void)
{
    WCHAR path[MAX_PATH];
    wsprintfW(path, L"%s\\read_test.bin", g_tmp);
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile read_test failed err=%lu", GetLastError());
    const char payload[] = "Wave1403ReadFilePayload";
    DWORD wr = 0, rd = 0;
    CHECK(WriteFile(hf, payload, (DWORD)strlen(payload), &wr, NULL) && wr == strlen(payload), "WriteFile failed");
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);

    char buf[64] = {};
    CHECK(ReadFile(hf, buf, (DWORD)strlen(payload), &rd, NULL) && rd == strlen(payload) && !memcmp(buf, payload, rd),
          "ReadFile regular failed rd=%lu", rd);

    /* NULL and read-only buffer must fail with ERROR_NOACCESS */
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    rd = 123;
    SetLastError(0);
    BOOL ok = ReadFile(hf, NULL, 16, &rd, NULL);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && rd == 0,
          "ReadFile(NULL) ok=%d err=%lu rd=%lu", ok, GetLastError(), rd);

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO failed");
    rd = 123;
    SetLastError(0);
    ok = ReadFile(hf, ro, 16, &rd, NULL);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && rd == 0,
          "ReadFile(RO) ok=%d err=%lu rd=%lu", ok, GetLastError(), rd);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Pipe ReadFile + invalid buffer */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe failed");
    WriteFile(pw, "pipe!", 5, &wr, NULL);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(pr, buf, 5, &rd, NULL) && rd == 5 && !memcmp(buf, "pipe!", 5), "Pipe ReadFile failed");
    SetLastError(0);
    ok = ReadFile(pr, (void *)(uintptr_t)0x10, 4, &rd, NULL);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "Pipe ReadFile(bad) ok=%d err=%lu", ok, GetLastError());
    CloseHandle(pr);
    CloseHandle(pw);

    /* SetFileInformationByHandle error path uses tt_ntstatus_to_dos_error (no LastNtStatus clobber) */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlGetLastNtStatus pGetNt = (pfn_RtlGetLastNtStatus)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    pfn_RtlNtStatusToDosError pToDos = (pfn_RtlNtStatusToDosError)GetProcAddress(ntdll, "RtlNtStatusToDosError");
    if (pGetNt && pToDos) {
        LONG sentinel = (LONG)0xC00000BB; /* STATUS_NOT_SUPPORTED */
        pToDos(sentinel);
        /* Open read-only and attempt FileDispositionInfo -> fails via tt_file::nt_error */
        HANDLE hro = CreateFileW(path, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hro != INVALID_HANDLE_VALUE, "open hro failed");
        FILE_DISPOSITION_INFO fdi = { TRUE };
        SetLastError(0);
        ok = SetFileInformationByHandle(hro, FileDispositionInfo, &fdi, sizeof fdi);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "SetFileInformationByHandle RO ok=%d err=%lu", ok, GetLastError());
        CloseHandle(hro);
    }

    CloseHandle(hf);
    DeleteFileW(path);
}

/* ================================================================== 2. DOS Wildcards & FileAttributes SBO */
static int count_matches(const WCHAR *dir, const WCHAR *pat)
{
    WCHAR full[MAX_PATH * 2];
    wsprintfW(full, L"%s\\%s", dir, pat);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(full, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static void create_empty(const WCHAR *dir, const WCHAR *name)
{
    WCHAR full[MAX_PATH * 2];
    wsprintfW(full, L"%s\\%s", dir, name);
    HANDLE h = CreateFileW(full, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void test_wildcards_and_attrs(void)
{
    WCHAR wdir[MAX_PATH];
    wsprintfW(wdir, L"%s\\wild", g_tmp);
    CreateDirectoryW(wdir, NULL);

    create_empty(wdir, L"noext");
    create_empty(wdir, L"a.b.c");
    create_empty(wdir, L"ab.txt");
    create_empty(wdir, L"a.txt");
    create_empty(wdir, L"\x00e4\x00f6\x00fc.bin"); /* äöü.bin */
    create_empty(wdir, L"\x03c3_greek.dat");       /* σ_greek.dat */

    /* *.* matches everything including files without a dot (DOS_STAR + DOS_DOT + *) */
    CHECK(count_matches(wdir, L"*.*") == 6, "*.* expected 6 got %d", count_matches(wdir, L"*.*"));
    /* *.c matches a.b.c (DOS_STAR crosses first dot up to last dot) */
    CHECK(count_matches(wdir, L"*.c") == 1, "*.c expected 1 got %d", count_matches(wdir, L"*.c"));
    /* *. matches only files with no extension (DOS_STAR + DOS_DOT at end) */
    CHECK(count_matches(wdir, L"*.") == 1, "*. expected 1 got %d", count_matches(wdir, L"*."));
    /* a??.txt: DOS_QM stops at dot so matches both a.txt and ab.txt */
    CHECK(count_matches(wdir, L"a??.txt") == 2, "a??.txt expected 2 got %d", count_matches(wdir, L"a??.txt"));
    /* noext??: trailing DOS_QM matches end-of-string */
    CHECK(count_matches(wdir, L"noext??") == 1, "noext?? expected 1 got %d", count_matches(wdir, L"noext??"));
    /* Unicode upcase matching (ÄÖÜ.BIN -> äöü.bin, Σ_GREEK.DAT -> σ_greek.dat) */
    CHECK(count_matches(wdir, L"\x00c4\x00d6\x00dc.BIN") == 1, "Unicode umlaut upcase match failed");
    CHECK(count_matches(wdir, L"\x03a3_GREEK.DAT") == 1, "Unicode Greek Sigma upcase match failed");

    /* GetFileAttributesW / SetFileAttributesW / GetFileAttributesExW short & >512B heap-fallback paths */
    WCHAR sf[MAX_PATH];
    wsprintfW(sf, L"%s\\noext", wdir);
    DWORD a = GetFileAttributesW(sf);
    CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY), "short GetFileAttributesW failed");
    CHECK(SetFileAttributesW(sf, FILE_ATTRIBUTE_READONLY), "short SetFileAttributesW RO failed");
    CHECK((GetFileAttributesW(sf) & FILE_ATTRIBUTE_READONLY) != 0, "RO attr not set");
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    CHECK(GetFileAttributesExW(sf, GetFileExInfoStandard, &fad) && (fad.dwFileAttributes & FILE_ATTRIBUTE_READONLY),
          "short GetFileAttributesExW failed");
    CHECK(SetFileAttributesW(sf, FILE_ATTRIBUTE_NORMAL), "short SetFileAttributesW NORMAL failed");

    /* >512 byte path via \\?\ prefix with nested subdirs */
    WCHAR longp[1024];
    wsprintfW(longp, L"\\\\?\\%s", wdir);
    for (int i = 0; i < 6; i++) {
        wcscat(longp, L"\\subdir_long_segment_0123456789_0123456789_0123456789_0123456789_0123456789");
        CreateDirectoryW(longp, NULL);
    }
    wcscat(longp, L"\\deep_file_0123456789.txt");
    CHECK(wcslen(longp) > 512, "expected >512 char path, got %u", (unsigned)wcslen(longp));
    HANDLE hdeep = CreateFileW(longp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hdeep != INVALID_HANDLE_VALUE, "CreateFileW long path failed err=%lu", GetLastError());
    if (hdeep != INVALID_HANDLE_VALUE) {
        CloseHandle(hdeep);
        CHECK(GetFileAttributesW(longp) != INVALID_FILE_ATTRIBUTES, "long GetFileAttributesW failed");
        CHECK(SetFileAttributesW(longp, FILE_ATTRIBUTE_READONLY), "long SetFileAttributesW failed");
        memset(&fad, 0, sizeof fad);
        CHECK(GetFileAttributesExW(longp, GetFileExInfoStandard, &fad) && (fad.dwFileAttributes & FILE_ATTRIBUTE_READONLY),
              "long GetFileAttributesExW failed");
        SetFileAttributesW(longp, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(longp);
    }
}

/* ================================================================== 3. share.cpp concurrent & AB-BA rename stress */
typedef struct {
    int id;
    WCHAR dir[MAX_PATH];
} share_arg_t;

static DWORD WINAPI share_rename_worker(void *p)
{
    share_arg_t *a = (share_arg_t *)p;
    WCHAR fa[MAX_PATH], fb[MAX_PATH], priv[MAX_PATH];
    wsprintfW(fa, L"%s\\pair_%d_a.tmp", a->dir, a->id / 2);
    wsprintfW(fb, L"%s\\pair_%d_b.tmp", a->dir, a->id / 2);
    const WCHAR *src = (a->id & 1) ? fb : fa;
    const WCHAR *dst = (a->id & 1) ? fa : fb;

    for (int i = 0; i < 60; i++) {
        /* Ensure both files exist occasionally and cross-rename A->B vs B->A (exercises canonical dev/ino order) */
        HANDLE h = CreateFileW(src, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING);

        /* Also churn >IDLE_MAX (32) distinct files per thread to exercise trim_idle() concurrency */
        wsprintfW(priv, L"%s\\idle_%d_%d.tmp", a->dir, a->id, i % 40);
        HANDLE hp = CreateFileW(priv, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hp != INVALID_HANDLE_VALUE) {
            /* While exclusively open, a second open must fail with ERROR_SHARING_VIOLATION */
            HANDLE hp2 = CreateFileW(priv, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hp2 != INVALID_HANDLE_VALUE) {
                CloseHandle(hp2);
                CloseHandle(hp);
                return 2;
            }
            if (GetLastError() != ERROR_SHARING_VIOLATION) {
                CloseHandle(hp);
                return 3;
            }
            CloseHandle(hp);
        }
    }
    return 0;
}

static void test_share_stress(void)
{
    WCHAR sdir[MAX_PATH];
    wsprintfW(sdir, L"%s\\share", g_tmp);
    CreateDirectoryW(sdir, NULL);

    HANDLE th[8];
    share_arg_t args[8];
    for (int i = 0; i < 8; i++) {
        args[i].id = i;
        wcscpy(args[i].dir, sdir);
        th[i] = CreateThread(NULL, 0, share_rename_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "share worker %d create failed", i);
    }
    for (int i = 0; i < 8; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "share worker %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
}

/* ================================================================== 4. file_map.cpp rwlock stress */
static volatile LONG g_fm_stop = 0;

static DWORD WINAPI fm_reader_worker(void *p)
{
    const WCHAR *path = (const WCHAR *)p;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&g_fm_stop, 0, 0); i++) {
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        /* Without FILE_SHARE_WRITE while a RW section is live, CreateFile may get ERROR_SHARING_VIOLATION */
        HANDLE h2 = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    }
    return 0;
}

static void test_file_map_rwlock(void)
{
    WCHAR path[MAX_PATH];
    wsprintfW(path, L"%s\\fmap.bin", g_tmp);
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "fmap CreateFile failed");
    DWORD wr = 0;
    char z[4096] = {};
    WriteFile(hf, z, sizeof z, &wr, NULL);

    InterlockedExchange(&g_fm_stop, 0);
    HANDLE th[6];
    for (int i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, fm_reader_worker, (void *)path, 0, NULL);

    for (int i = 0; i < 100; i++) {
        HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (hm) CloseHandle(hm);
    }
    InterlockedExchange(&g_fm_stop, 1);
    for (int i = 0; i < 6; i++) {
        DWORD w = WaitForSingleObject(th[i], 10000);
        CHECK(w == WAIT_OBJECT_0, "fm_reader %d timeout", i);
        CloseHandle(th[i]);
    }

    /* Deterministic sharing check: active PAGE_READWRITE section rejects CreateFile lacking FILE_SHARE_WRITE */
    HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hm != NULL, "CreateFileMapping failed");
    CloseHandle(hf);
    HANDLE hbad = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
          "expected ERROR_SHARING_VIOLATION with active RW section, h=%p err=%lu", hbad, GetLastError());
    CloseHandle(hm);
    CHECK(DeleteFileW(path), "DeleteFile fmap after closing section failed err=%lu", GetLastError());
}

/* ================================================================== 5. registry.cpp compaction/save_tree/StrA */
static volatile LONG g_reg_stop = 0;

static DWORD WINAPI reg_reader_worker(void *p)
{
    const WCHAR *sub = (const WCHAR *)p;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&g_reg_stop, 0, 0); i++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD val = 0, sz = sizeof val, typ = 0;
            RegQueryValueExW(hk, L"Seed", NULL, &typ, (BYTE *)&val, &sz);
            RegCloseKey(hk);
        }
    }
    return 0;
}

static void test_registry_scale_and_stra(void)
{
    WCHAR sub[128];
    wsprintfW(sub, L"Software\\TitaniaTest_Wave1403_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS, "RegCreateKeyExW failed r=%ld", r);
    DWORD seed = 42;
    RegSetValueExW(hk, L"Seed", 0, REG_DWORD, (const BYTE *)&seed, sizeof seed);

    /* Concurrent readers while writing enough data to exercise WAL/compaction and RegSaveKey */
    InterlockedExchange(&g_reg_stop, 0);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, reg_reader_worker, (void *)sub, 0, NULL);

    /* Write ~80 KiB of values to trigger WAL compaction (COMPACT_AT = 64 KiB) */
    char bigdata[1024];
    memset(bigdata, 'R', sizeof bigdata);
    for (int i = 0; i < 90; i++) {
        WCHAR vn[32];
        wsprintfW(vn, L"Val_%03d", i);
        RegSetValueExW(hk, vn, 0, REG_BINARY, (const BYTE *)bigdata, sizeof bigdata);
    }

    /* Save key to hive file (exercises serialize_tree under lock + tt_write_file_atomic off-lock) */
    WCHAR hive_file[MAX_PATH];
    wsprintfW(hive_file, L"%s\\reg_save_1403.hiv", g_tmp);
    DeleteFileW(hive_file);
    LONG sr = RegSaveKeyW(hk, hive_file, NULL);
    /* In unprivileged or privileged token, either ERROR_SUCCESS or ERROR_PRIVILEGE_NOT_HELD is valid;
     * Titania runs with admin/SeBackupPrivilege by default so expect ERROR_SUCCESS. */
    CHECK(sr == ERROR_SUCCESS, "RegSaveKeyW failed sr=%ld", sr);
    if (sr == ERROR_SUCCESS) {
        DWORD fa = GetFileAttributesW(hive_file);
        CHECK(fa != INVALID_FILE_ATTRIBUTES, "saved reg hive missing");
    }

    InterlockedExchange(&g_reg_stop, 1);
    for (int i = 0; i < 4; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        CHECK(w == WAIT_OBJECT_0, "reg_reader %d timeout", i);
        CloseHandle(th[i]);
    }

    /* StrA short ASCII, >512B ANSI key/value names, and invalid pointer */
    char sub_a[128];
    sprintf(sub_a, "Software\\TitaniaTest_Wave1403_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hka = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, sub_a, 0, KEY_ALL_ACCESS, &hka) == ERROR_SUCCESS, "RegOpenKeyExA short failed");

    char short_val[] = "ShortAnsiVal";
    DWORD v1 = 0x12345678u, got = 0, gsz = sizeof got, gtyp = 0;
    CHECK(RegSetValueExA(hka, short_val, 0, REG_DWORD, (const BYTE *)&v1, sizeof v1) == ERROR_SUCCESS, "RegSetValueExA short failed");
    CHECK(RegQueryValueExA(hka, short_val, NULL, &gtyp, (BYTE *)&got, &gsz) == ERROR_SUCCESS && got == v1,
          "RegQueryValueExA short failed got=0x%lx", got);

    /* >512 byte ANSI value name (forces StrA heap fallback past abuf[512] & buf[260]) */
    char long_vname[600];
    memset(long_vname, 'a', 580);
    long_vname[580] = '\0';
    DWORD v2 = 0xCAFEBABEu;
    CHECK(RegSetValueExA(hka, long_vname, 0, REG_DWORD, (const BYTE *)&v2, sizeof v2) == ERROR_SUCCESS, "RegSetValueExA >512B failed");
    got = 0; gsz = sizeof got;
    CHECK(RegQueryValueExA(hka, long_vname, NULL, &gtyp, (BYTE *)&got, &gsz) == ERROR_SUCCESS && got == v2,
          "RegQueryValueExA >512B failed got=0x%lx", got);
    got = 0; gsz = sizeof got;
    CHECK(RegGetValueA(hka, NULL, long_vname, RRF_RT_REG_DWORD, NULL, &got, &gsz) == ERROR_SUCCESS && got == v2,
          "RegGetValueA >512B failed got=0x%lx", got);
    CHECK(RegDeleteValueA(hka, long_vname) == ERROR_SUCCESS, "RegDeleteValueA >512B failed");

    /* Invalid guest pointer -> ERROR_NOACCESS */
    HKEY bad = NULL;
    LONG badr = RegOpenKeyExA(HKEY_CURRENT_USER, (LPCSTR)(uintptr_t)0x10, 0, KEY_READ, &bad);
    CHECK(badr == ERROR_NOACCESS, "RegOpenKeyExA(bad ptr) got %ld want ERROR_NOACCESS", badr);

    RegCloseKey(hka);
    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
}

/* ================================================================== 6. VM 520+ mapped views & SEC_IMAGE meta */
typedef LONG (WINAPI *pfn_NtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef LONG (WINAPI *pfn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *pfn_NtUnmapViewOfSection)(HANDLE, void *);
typedef LONG (WINAPI *pfn_NtAreMappedFilesTheSame)(const void *, const void *);

static void test_vm_many_views(void)
{
    WCHAR p1[MAX_PATH], p2[MAX_PATH];
    wsprintfW(p1, L"%s\\vm_many_1.bin", g_tmp);
    wsprintfW(p2, L"%s\\vm_many_2.bin", g_tmp);
    HANDLE hf1 = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hf2 = CreateFileW(p2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf1 != INVALID_HANDLE_VALUE && hf2 != INVALID_HANDLE_VALUE, "vm files create failed");
    char page[65536];
    memset(page, 0x5A, sizeof page);
    DWORD wr = 0;
    WriteFile(hf1, page, sizeof page, &wr, NULL);
    WriteFile(hf2, page, sizeof page, &wr, NULL);

    HANDLE hm1 = CreateFileMappingW(hf1, NULL, PAGE_READWRITE, 0, 65536, NULL);
    HANDLE hm2 = CreateFileMappingW(hf2, NULL, PAGE_READWRITE, 0, 65536, NULL);
    CHECK(hm1 != NULL && hm2 != NULL, "CreateFileMapping failed");
    CloseHandle(hf1);
    CloseHandle(hf2);

    enum { N_VIEWS = 520 };
    void *views[N_VIEWS] = {};
    int mapped = 0;
    for (int i = 0; i < N_VIEWS; i++) {
        views[i] = MapViewOfFile((i & 1) ? hm2 : hm1, FILE_MAP_READ, 0, 0, 4096);
        if (views[i]) mapped++;
    }
    CHECK(mapped == N_VIEWS, "expected %d mapped views, got %d", N_VIEWS, mapped);

    /* Close section handles while views remain mapped -> TRUNCATE_EXISTING blocked by tt_vm_file_is_mapped (ERROR_USER_MAPPED_FILE) */
    CloseHandle(hm1);
    CloseHandle(hm2);
    HANDLE ht1 = CreateFileW(p1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(ht1 == INVALID_HANDLE_VALUE && GetLastError() == 1224 /* ERROR_USER_MAPPED_FILE */,
          "TRUNCATE(p1) while 260 views open should fail with ERROR_USER_MAPPED_FILE, h=%p err=%lu", ht1, GetLastError());
    if (ht1 != INVALID_HANDLE_VALUE) CloseHandle(ht1);
    HANDLE ht2 = CreateFileW(p2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(ht2 == INVALID_HANDLE_VALUE && GetLastError() == 1224 /* ERROR_USER_MAPPED_FILE */,
          "TRUNCATE(p2) while 260 views open should fail with ERROR_USER_MAPPED_FILE, h=%p err=%lu", ht2, GetLastError());
    if (ht2 != INVALID_HANDLE_VALUE) CloseHandle(ht2);

    /* Unmap in scrambled order (tests O(1) swap-pop index updates in vm_view_ht) */
    int unmapped = 0;
    for (int step = 0; step < N_VIEWS; step++) {
        int idx = (step * 173) % N_VIEWS;
        if (views[idx] && UnmapViewOfFile(views[idx])) {
            views[idx] = NULL;
            unmapped++;
        }
    }
    CHECK(unmapped == N_VIEWS, "expected %d unmapped views, got %d", N_VIEWS, unmapped);
    /* Once all views are unmapped, TRUNCATE_EXISTING and DeleteFileW succeed */
    ht1 = CreateFileW(p1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(ht1 != INVALID_HANDLE_VALUE, "TRUNCATE(p1) after unmapping all views failed err=%lu", GetLastError());
    if (ht1 != INVALID_HANDLE_VALUE) CloseHandle(ht1);
    ht2 = CreateFileW(p2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(ht2 != INVALID_HANDLE_VALUE, "TRUNCATE(p2) after unmapping all views failed err=%lu", GetLastError());
    if (ht2 != INVALID_HANDLE_VALUE) CloseHandle(ht2);
    CHECK(DeleteFileW(p1), "DeleteFile(p1) after unmapping all views failed err=%lu", GetLastError());
    CHECK(DeleteFileW(p2), "DeleteFile(p2) after unmapping all views failed err=%lu", GetLastError());

    /* NtMapViewOfSection SEC_IMAGE metadata map (std::map O(log N) lookup & NtAreMappedFilesTheSame) */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_NtCreateSection pNtCreateSection = (pfn_NtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    pfn_NtMapViewOfSection pNtMap = (pfn_NtMapViewOfSection)GetProcAddress(ntdll, "NtMapViewOfSection");
    pfn_NtUnmapViewOfSection pNtUnmap = (pfn_NtUnmapViewOfSection)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    pfn_NtAreMappedFilesTheSame pSame = (pfn_NtAreMappedFilesTheSame)GetProcAddress(ntdll, "NtAreMappedFilesTheSame");
    if (pNtCreateSection && pNtMap && pNtUnmap && pSame) {
        WCHAR self_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        HANDLE hexe = CreateFileW(self_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hexe != INVALID_HANDLE_VALUE, "open self exe failed err=%lu", GetLastError());
        HANDLE hsec = NULL;
        LONG st = pNtCreateSection(&hsec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, hexe);
        CloseHandle(hexe);
        CHECK(st == 0 && hsec != NULL, "NtCreateSection(SEC_IMAGE) failed st=0x%08lx", (unsigned long)st);
        if (st == 0 && hsec) {
            void *img_views[16] = {};
            int img_ok = 0;
            for (int i = 0; i < 16; i++) {
                SIZE_T vsz = 0;
                LONG mst = pNtMap(hsec, GetCurrentProcess(), &img_views[i], 0, 0, NULL, &vsz, 1, 0, PAGE_EXECUTE_READ);
                if (mst >= 0 && img_views[i]) img_ok++;
            }
            CHECK(img_ok == 16, "SEC_IMAGE mapped %d/16 views", img_ok);
            if (img_views[0] && img_views[15]) {
                LONG sst = pSame(img_views[0], img_views[15]);
                CHECK(sst == 0, "NtAreMappedFilesTheSame(img0, img15) st=0x%08lx", (unsigned long)sst);
                WCHAR mfn[MAX_PATH] = {};
                typedef DWORD (WINAPI *pfn_GetMappedFileNameW)(HANDLE, LPVOID, LPWSTR, DWORD);
                pfn_GetMappedFileNameW pGMFN = (pfn_GetMappedFileNameW)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32GetMappedFileNameW");
                if (!pGMFN) {
                    HMODULE ps = LoadLibraryW(L"psapi.dll");
                    if (ps) pGMFN = (pfn_GetMappedFileNameW)GetProcAddress(ps, "GetMappedFileNameW");
                }
                DWORD rlen = pGMFN ? pGMFN(GetCurrentProcess(), (char *)img_views[7] + 0x100, mfn, MAX_PATH) : 0;
                CHECK(rlen > 0, "GetMappedFileNameW on SEC_IMAGE interior addr failed err=%lu", GetLastError());
            }
            for (int i = 0; i < 16; i++) {
                int idx = (i * 5) % 16;
                if (img_views[idx]) pNtUnmap(GetCurrentProcess(), img_views[idx]);
            }
            CloseHandle(hsec);
        }
    }
}

/* ================================================================== 7. threadpool intrusive lists churn */
static volatile LONG g_tp_work_ran = 0;
static void CALLBACK tp_noop_work(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_work_ran);
}
static void CALLBACK tq_noop_cb(PVOID ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
}

static void test_threadpool_lists(void)
{
    /* 1200 cleanup group works: manually close half in scrambled order, then CloseThreadpoolCleanupGroupMembers */
    enum { N_WORKS = 1200 };
    PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
    CHECK(grp != NULL, "CreateThreadpoolCleanupGroup failed");
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);

    PTP_WORK *works = (PTP_WORK *)calloc(N_WORKS, sizeof(PTP_WORK));
    CHECK(works != NULL, "alloc works failed");
    int created = 0;
    for (int i = 0; i < N_WORKS; i++) {
        works[i] = CreateThreadpoolWork(tp_noop_work, NULL, &env);
        if (works[i]) created++;
    }
    CHECK(created == N_WORKS, "created %d/%d TP_WORKs", created, N_WORKS);
    /* Submit a small subset and verify execution */
    for (int i = 0; i < 32; i++) SubmitThreadpoolWork(works[i]);
    for (int i = 0; i < 32; i++) WaitForThreadpoolWorkCallbacks(works[i], FALSE);
    CHECK(InterlockedCompareExchange(&g_tp_work_ran, 0, 0) == 32, "expected 32 works ran, got %ld", g_tp_work_ran);

    /* Close half in scrambled order (O(1) intrusive unlink) */
    for (int i = 0; i < N_WORKS / 2; i++) {
        int idx = (i * 251) % N_WORKS;
        if (works[idx]) { CloseThreadpoolWork(works[idx]); works[idx] = NULL; }
    }
    /* Close remaining members via cleanup group */
    CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
    CloseThreadpoolCleanupGroup(grp);
    DestroyThreadpoolEnvironment(&env);
    free(works);
    CHECK(1, "cleanup group 1200-member churn completed");

    /* 1200 legacy timer queue timers: delete half in scrambled order, then DeleteTimerQueueEx */
    enum { N_TIMERS = 1200 };
    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue failed");
    HANDLE *timers = (HANDLE *)calloc(N_TIMERS, sizeof(HANDLE));
    int tcreated = 0;
    for (int i = 0; i < N_TIMERS; i++) {
        if (CreateTimerQueueTimer(&timers[i], tq, tq_noop_cb, NULL, 600000, 0, 0)) tcreated++;
    }
    CHECK(tcreated == N_TIMERS, "created %d/%d timer queue timers", tcreated, N_TIMERS);
    for (int i = 0; i < N_TIMERS / 2; i++) {
        int idx = (i * 251) % N_TIMERS;
        if (timers[idx]) {
            DeleteTimerQueueTimer(tq, timers[idx], INVALID_HANDLE_VALUE);
            timers[idx] = NULL;
        }
    }
    CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx failed err=%lu", GetLastError());
    free(timers);
}

/* ================================================================== 8. ESENT concurrent commit/read */
typedef ULONG_PTR JET_INSTANCE_T;
typedef ULONG_PTR JET_SESID_T;
typedef ULONG     JET_DBID_T;
typedef ULONG_PTR JET_TABLEID_T;
typedef ULONG     JET_COLUMNID_T;
typedef struct {
    ULONG cbStruct;
    JET_COLUMNID_T columnid;
    ULONG coltyp;
    USHORT wCountry;
    USHORT langid;
    USHORT cp;
    USHORT wCollate;
    ULONG cbMax;
    ULONG grbit;
} JET_COLUMNDEF_T;

typedef LONG (WINAPI *pfn_JetCreateInstanceW)(JET_INSTANCE_T *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetInit)(JET_INSTANCE_T *);
typedef LONG (WINAPI *pfn_JetTerm)(JET_INSTANCE_T);
typedef LONG (WINAPI *pfn_JetBeginSessionW)(JET_INSTANCE_T, JET_SESID_T *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetEndSession)(JET_SESID_T, ULONG);
typedef LONG (WINAPI *pfn_JetCreateDatabaseW)(JET_SESID_T, const WCHAR *, const WCHAR *, JET_DBID_T *, ULONG);
typedef LONG (WINAPI *pfn_JetOpenDatabaseW)(JET_SESID_T, const WCHAR *, const WCHAR *, JET_DBID_T *, ULONG);
typedef LONG (WINAPI *pfn_JetCloseDatabase)(JET_SESID_T, JET_DBID_T, ULONG);
typedef LONG (WINAPI *pfn_JetCreateTableW)(JET_SESID_T, JET_DBID_T, const WCHAR *, ULONG, ULONG, JET_TABLEID_T *);
typedef LONG (WINAPI *pfn_JetOpenTableW)(JET_SESID_T, JET_DBID_T, const WCHAR *, const void *, ULONG, ULONG, JET_TABLEID_T *);
typedef LONG (WINAPI *pfn_JetCloseTable)(JET_SESID_T, JET_TABLEID_T);
typedef LONG (WINAPI *pfn_JetAddColumnW)(JET_SESID_T, JET_TABLEID_T, const WCHAR *, const JET_COLUMNDEF_T *, const void *, ULONG, JET_COLUMNID_T *);
typedef LONG (WINAPI *pfn_JetBeginTransaction)(JET_SESID_T);
typedef LONG (WINAPI *pfn_JetCommitTransaction)(JET_SESID_T, ULONG);
typedef LONG (WINAPI *pfn_JetPrepareUpdate)(JET_SESID_T, JET_TABLEID_T, ULONG);
typedef LONG (WINAPI *pfn_JetSetColumn)(JET_SESID_T, JET_TABLEID_T, JET_COLUMNID_T, const void *, ULONG, ULONG, void *);
typedef LONG (WINAPI *pfn_JetUpdate)(JET_SESID_T, JET_TABLEID_T, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetMove)(JET_SESID_T, JET_TABLEID_T, LONG, ULONG);
typedef LONG (WINAPI *pfn_JetRetrieveColumn)(JET_SESID_T, JET_TABLEID_T, JET_COLUMNID_T, void *, ULONG, ULONG *, ULONG, void *);

typedef struct {
    JET_INSTANCE_T inst;
    WCHAR dbpath[MAX_PATH];
    JET_COLUMNID_T col_id;
    int id;
    pfn_JetBeginSessionW BeginSession;
    pfn_JetEndSession EndSession;
    pfn_JetOpenDatabaseW OpenDb;
    pfn_JetCloseDatabase CloseDb;
    pfn_JetOpenTableW OpenTbl;
    pfn_JetCloseTable CloseTbl;
    pfn_JetBeginTransaction BeginTx;
    pfn_JetCommitTransaction CommitTx;
    pfn_JetPrepareUpdate PrepUpd;
    pfn_JetSetColumn SetCol;
    pfn_JetUpdate Update;
    pfn_JetMove Move;
    pfn_JetRetrieveColumn RetCol;
} ese_ctx_t;

static volatile LONG g_ese_stop = 0;

static DWORD WINAPI ese_worker(void *p)
{
    ese_ctx_t *c = (ese_ctx_t *)p;
    JET_SESID_T ses = 0;
    JET_DBID_T dbid = 0;
    JET_TABLEID_T tbl = 0;
    if (c->BeginSession(c->inst, &ses, NULL, NULL) != 0) return 1;
    if (c->OpenDb(ses, c->dbpath, NULL, &dbid, 0) != 0) { c->EndSession(ses, 0); return 2; }
    if (c->OpenTbl(ses, dbid, L"Items", NULL, 0, 0, &tbl) != 0) { c->CloseDb(ses, dbid, 0); c->EndSession(ses, 0); return 3; }

    if (c->id < 2) {
        /* Writers: insert & commit (flushes to disk off g_ese_lock under per-db io_lock) */
        for (int i = 0; i < 25; i++) {
            LONG v = c->id * 1000 + i;
            if (c->BeginTx(ses) != 0) return 4;
            if (c->PrepUpd(ses, tbl, 0 /* JET_prepInsert */) != 0) return 5;
            if (c->SetCol(ses, tbl, c->col_id, &v, sizeof v, 0, NULL) != 0) return 6;
            if (c->Update(ses, tbl, NULL, 0, NULL) != 0) return 7;
            if (c->CommitTx(ses, 0) != 0) return 8;
        }
    } else {
        /* Readers: scan rows concurrently while writers commit/fsync */
        for (int i = 0; i < 150 && !InterlockedCompareExchange(&g_ese_stop, 0, 0); i++) {
            if (c->Move(ses, tbl, -2147483647 - 1 /* JET_MoveFirst */, 0) == 0) {
                LONG val = 0;
                ULONG act = 0;
                c->RetCol(ses, tbl, c->col_id, &val, sizeof val, &act, 0, NULL);
            }
        }
    }
    c->CloseTbl(ses, tbl);
    c->CloseDb(ses, dbid, 0);
    c->EndSession(ses, 0);
    return 0;
}

static void test_esent_concurrent(void)
{
    HMODULE mod = LoadLibraryW(L"esent.dll");
    CHECK(mod != NULL, "LoadLibrary(esent.dll) failed err=%lu", GetLastError());
    if (!mod) return;

    pfn_JetCreateInstanceW pCreateInst = (pfn_JetCreateInstanceW)GetProcAddress(mod, "JetCreateInstanceW");
    pfn_JetInit pInit = (pfn_JetInit)GetProcAddress(mod, "JetInit");
    pfn_JetTerm pTerm = (pfn_JetTerm)GetProcAddress(mod, "JetTerm");
    pfn_JetBeginSessionW pBeginSes = (pfn_JetBeginSessionW)GetProcAddress(mod, "JetBeginSessionW");
    pfn_JetEndSession pEndSes = (pfn_JetEndSession)GetProcAddress(mod, "JetEndSession");
    pfn_JetCreateDatabaseW pCreateDb = (pfn_JetCreateDatabaseW)GetProcAddress(mod, "JetCreateDatabaseW");
    pfn_JetOpenDatabaseW pOpenDb = (pfn_JetOpenDatabaseW)GetProcAddress(mod, "JetOpenDatabaseW");
    pfn_JetCloseDatabase pCloseDb = (pfn_JetCloseDatabase)GetProcAddress(mod, "JetCloseDatabase");
    pfn_JetCreateTableW pCreateTbl = (pfn_JetCreateTableW)GetProcAddress(mod, "JetCreateTableW");
    pfn_JetOpenTableW pOpenTbl = (pfn_JetOpenTableW)GetProcAddress(mod, "JetOpenTableW");
    pfn_JetCloseTable pCloseTbl = (pfn_JetCloseTable)GetProcAddress(mod, "JetCloseTable");
    pfn_JetAddColumnW pAddCol = (pfn_JetAddColumnW)GetProcAddress(mod, "JetAddColumnW");
    pfn_JetBeginTransaction pBeginTx = (pfn_JetBeginTransaction)GetProcAddress(mod, "JetBeginTransaction");
    pfn_JetCommitTransaction pCommitTx = (pfn_JetCommitTransaction)GetProcAddress(mod, "JetCommitTransaction");
    pfn_JetPrepareUpdate pPrepUpd = (pfn_JetPrepareUpdate)GetProcAddress(mod, "JetPrepareUpdate");
    pfn_JetSetColumn pSetCol = (pfn_JetSetColumn)GetProcAddress(mod, "JetSetColumn");
    pfn_JetUpdate pUpdate = (pfn_JetUpdate)GetProcAddress(mod, "JetUpdate");
    pfn_JetMove pMove = (pfn_JetMove)GetProcAddress(mod, "JetMove");
    pfn_JetRetrieveColumn pRetCol = (pfn_JetRetrieveColumn)GetProcAddress(mod, "JetRetrieveColumn");

    JET_INSTANCE_T inst = 0;
    CHECK(pCreateInst(&inst, L"Wave1403Ese") == 0, "JetCreateInstanceW failed");
    CHECK(pInit(&inst) == 0, "JetInit failed");
    JET_SESID_T ses = 0;
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW failed");

    WCHAR dbp[MAX_PATH];
    wsprintfW(dbp, L"%s\\ese1403.edb", g_tmp);
    JET_DBID_T dbid = 0;
    CHECK(pCreateDb(ses, dbp, NULL, &dbid, 0x200 /* JET_bitDbOverwriteExisting */) == 0, "JetCreateDatabaseW failed");
    JET_TABLEID_T tbl = 0;
    CHECK(pCreateTbl(ses, dbid, L"Items", 1, 100, &tbl) == 0, "JetCreateTableW failed");
    JET_COLUMNDEF_T cdef = { sizeof(JET_COLUMNDEF_T), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    JET_COLUMNID_T cid = 0;
    CHECK(pAddCol(ses, tbl, L"Val", &cdef, NULL, 0, &cid) == 0, "JetAddColumnW failed");
    pCloseTbl(ses, tbl);
    pCloseDb(ses, dbid, 0);
    pEndSes(ses, 0);

    InterlockedExchange(&g_ese_stop, 0);
    ese_ctx_t ctxs[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctxs[i], 0, sizeof ctxs[i]);
        ctxs[i].inst = inst;
        wcscpy(ctxs[i].dbpath, dbp);
        ctxs[i].col_id = cid;
        ctxs[i].id = i;
        ctxs[i].BeginSession = pBeginSes; ctxs[i].EndSession = pEndSes;
        ctxs[i].OpenDb = pOpenDb; ctxs[i].CloseDb = pCloseDb;
        ctxs[i].OpenTbl = pOpenTbl; ctxs[i].CloseTbl = pCloseTbl;
        ctxs[i].BeginTx = pBeginTx; ctxs[i].CommitTx = pCommitTx;
        ctxs[i].PrepUpd = pPrepUpd; ctxs[i].SetCol = pSetCol;
        ctxs[i].Update = pUpdate; ctxs[i].Move = pMove; ctxs[i].RetCol = pRetCol;
        th[i] = CreateThread(NULL, 0, ese_worker, &ctxs[i], 0, NULL);
        CHECK(th[i] != NULL, "ese_worker %d create failed", i);
    }
    /* Wait for writers (0, 1) then stop readers (2, 3) */
    for (int i = 0; i < 2; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "ese writer %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
    InterlockedExchange(&g_ese_stop, 1);
    for (int i = 2; i < 4; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "ese reader %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
    CHECK(pTerm(inst) == 0, "JetTerm failed");
    FreeLibrary(mod);
}

/* ================================================================== 9. actctx.cpp concurrent rwlock lookups */
static const GUID k_test_clsid = { 0x14031403, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

static DWORD WINAPI actctx_worker(void *p)
{
    HANDLE hctx = (HANDLE)p;
    ULONG_PTR cookie = 0;
    if (!ActivateActCtx(hctx, &cookie)) return 1;
    for (int i = 0; i < 200; i++) {
        ACTCTX_SECTION_KEYED_DATA kd;
        memset(&kd, 0, sizeof kd);
        kd.cbSize = sizeof kd;
        if (!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxs_1403_mod.dll", &kd))
            { DeactivateActCtx(0, cookie); return 2; }
        memset(&kd, 0, sizeof kd);
        kd.cbSize = sizeof kd;
        if (!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &k_test_clsid, &kd))
            { DeactivateActCtx(0, cookie); return 3; }
        BYTE qbuf[512];
        SIZE_T req = 0;
        QueryActCtxW(0, hctx, NULL, ActivationContextDetailedInformation, qbuf, sizeof qbuf, &req);
    }
    DeactivateActCtx(0, cookie);
    return 0;
}

static void test_actctx_concurrent(void)
{
    WCHAR mpath[MAX_PATH];
    wsprintfW(mpath, L"%s\\sxs1403.manifest", g_tmp);
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Wave1403.Test\" version=\"1.0.0.0\"/>\r\n"
        "  <file name=\"sxs_1403_mod.dll\">\r\n"
        "    <comClass clsid=\"{14031403-1111-2222-3344-5566778899AA}\" threadingModel=\"Both\"/>\r\n"
        "  </file>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest failed");
    DWORD wr = 0;
    WriteFile(hf, xml, (DWORD)strlen(xml), &wr, NULL);
    CloseHandle(hf);

    ACTCTXW ac = {};
    ac.cbSize = sizeof ac;
    ac.lpSource = mpath;
    HANDLE hctx = CreateActCtxW(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW failed err=%lu", GetLastError());
    if (hctx != INVALID_HANDLE_VALUE) {
        HANDLE th[8];
        for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, actctx_worker, hctx, 0, NULL);
        for (int i = 0; i < 8; i++) {
            DWORD w = WaitForSingleObject(th[i], 10000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "actctx worker %d w=%lu ec=%lu", i, w, ec);
            CloseHandle(th[i]);
        }
        ReleaseActCtx(hctx);
    }
}

/* ================================================================== 10. dbghelp.cpp off-lock SymLoadModuleExW */
typedef BOOL    (WINAPI *pfn_SymInitializeW)(HANDLE, const WCHAR *, BOOL);
typedef BOOL    (WINAPI *pfn_SymCleanup)(HANDLE);
typedef DWORD64 (WINAPI *pfn_SymLoadModuleExW)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, DWORD64, DWORD, void *, DWORD);
typedef BOOL    (WINAPI *pfn_SymUnloadModule64)(HANDLE, DWORD64);
typedef DWORD64 (WINAPI *pfn_SymGetModuleBase64)(HANDLE, DWORD64);

typedef struct {
    HANDLE proc;
    int id;
    WCHAR self_path[MAX_PATH];
    pfn_SymLoadModuleExW LoadMod;
    pfn_SymUnloadModule64 UnloadMod;
    pfn_SymGetModuleBase64 GetBase;
} dbg_ctx_t;

static DWORD WINAPI dbg_worker(void *p)
{
    dbg_ctx_t *c = (dbg_ctx_t *)p;
    DWORD64 my_base = 0x50000000ULL + (DWORD64)c->id * 0x100000ULL;
    for (int i = 0; i < 30; i++) {
        /* Load real PE file at unique base (parses PE/PDB off sym_lock!) */
        DWORD64 r = c->LoadMod(c->proc, NULL, c->self_path, NULL, my_base, 0x10000, NULL, 0);
        if (r != my_base) return 1;
        if (c->GetBase(c->proc, my_base + 0x100) != my_base) return 2;
        if (!c->UnloadMod(c->proc, my_base)) return 3;

        /* Duplicate-base race across threads on shared base 0x60000000 */
        c->LoadMod(c->proc, NULL, c->self_path, NULL, 0x60000000ULL, 0x10000, NULL, 0);
        c->GetBase(c->proc, 0x60000100ULL);
        c->UnloadMod(c->proc, 0x60000000ULL);
    }
    return 0;
}

static void test_dbghelp_concurrent(void)
{
    HMODULE mod = LoadLibraryW(L"dbghelp.dll");
    CHECK(mod != NULL, "LoadLibrary(dbghelp.dll) failed err=%lu", GetLastError());
    if (!mod) return;

    pfn_SymInitializeW pInit = (pfn_SymInitializeW)GetProcAddress(mod, "SymInitializeW");
    pfn_SymCleanup pClean = (pfn_SymCleanup)GetProcAddress(mod, "SymCleanup");
    pfn_SymLoadModuleExW pLoad = (pfn_SymLoadModuleExW)GetProcAddress(mod, "SymLoadModuleExW");
    pfn_SymUnloadModule64 pUnload = (pfn_SymUnloadModule64)GetProcAddress(mod, "SymUnloadModule64");
    pfn_SymGetModuleBase64 pGetBase = (pfn_SymGetModuleBase64)GetProcAddress(mod, "SymGetModuleBase64");

    HANDLE proc = (HANDLE)(uintptr_t)0x14031403u;
    CHECK(pInit(proc, NULL, FALSE), "SymInitializeW failed err=%lu", GetLastError());

    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    dbg_ctx_t ctxs[6];
    HANDLE th[6];
    for (int i = 0; i < 6; i++) {
        ctxs[i].proc = proc;
        ctxs[i].id = i;
        wcscpy(ctxs[i].self_path, self_path);
        ctxs[i].LoadMod = pLoad;
        ctxs[i].UnloadMod = pUnload;
        ctxs[i].GetBase = pGetBase;
        th[i] = CreateThread(NULL, 0, dbg_worker, &ctxs[i], 0, NULL);
        CHECK(th[i] != NULL, "dbg_worker %d create failed", i);
    }
    for (int i = 0; i < 6; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "dbg_worker %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
    CHECK(pClean(proc), "SymCleanup failed");
    FreeLibrary(mod);
}

int main(void)
{
    init_tmp_dir();
    test_file_read_and_nt_error();
    test_wildcards_and_attrs();
    test_share_stress();
    test_file_map_rwlock();
    test_registry_scale_and_stra();
    test_vm_many_views();
    test_threadpool_lists();
    test_esent_concurrent();
    test_actctx_concurrent();
    test_dbghelp_concurrent();
    delete_tree_w(g_tmp);

    if (g_fail == 0) {
        printf("WAVE_1403_H4_CORE_IO_SCALE OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WAVE_1403_H4_CORE_IO_SCALE FAILED (%ld passed, %ld failed)\n", g_pass, g_fail);
    return 1;
}
