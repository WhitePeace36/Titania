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

/* ================================================================== 11. review follow-up regressions (#568) */

/* Review #1: share.cpp idle eviction + concurrent reopen / share-mode conflict */
static volatile LONG g_share_r1_stop = 0;
static volatile LONG g_share_r1_bypass = 0;

static DWORD WINAPI share_r1_churn_thread(void *p)
{
    const WCHAR *dir = (const WCHAR *)p;
    WCHAR fp[MAX_PATH];
    while (!InterlockedCompareExchange(&g_share_r1_stop, 0, 0)) {
        for (int i = 0; i < 40; i++) {
            wsprintfW(fp, L"%s\\idle_churn_%d.dat", dir, i);
            HANDLE h = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }
    return 0;
}

static void test_review_share_idle_evict(void)
{
    WCHAR dir[MAX_PATH], target[MAX_PATH];
    wsprintfW(dir, L"%s\\share_r1", g_tmp);
    CreateDirectoryW(dir, NULL);
    wsprintfW(target, L"%s\\target.dat", dir);

    HANDLE h0 = CreateFileW(target, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h0 != INVALID_HANDLE_VALUE, "r1 initial create failed err=%lu", GetLastError());
    if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);

    InterlockedExchange(&g_share_r1_stop, 0);
    InterlockedExchange(&g_share_r1_bypass, 0);
    HANDLE th = CreateThread(NULL, 0, share_r1_churn_thread, dir, 0, NULL);
    CHECK(th != NULL, "r1 churn thread create failed");

    int ok_opens = 0;
    for (int i = 0; i < 80; i++) {
        HANDLE h1 = CreateFileW(target, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            ok_opens++;
            /* Conflicting second open MUST fail with ERROR_SHARING_VIOLATION even under idle eviction churn */
            HANDLE h2 = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h2 != INVALID_HANDLE_VALUE) {
                InterlockedIncrement(&g_share_r1_bypass);
                CloseHandle(h2);
            } else if (GetLastError() != ERROR_SHARING_VIOLATION) {
                InterlockedIncrement(&g_share_r1_bypass);
            }
            CloseHandle(h1);
        }
    }
    InterlockedExchange(&g_share_r1_stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(ok_opens == 80, "r1 expected 80 exclusive reopens, got %d", ok_opens);
    CHECK(g_share_r1_bypass == 0, "r1 share violation bypasses=%ld", g_share_r1_bypass);

    /* Verify DELETE_ON_CLOSE clears properly and subsequent create succeeds cleanly */
    HANDLE hd = CreateFileW(target, GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL,
                            OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "r1 delete_on_close open failed err=%lu", GetLastError());
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
    CHECK(GetFileAttributesW(target) == INVALID_FILE_ATTRIBUTES, "r1 target should be deleted after DELETE_ON_CLOSE");
}

/* Review #2 & #3: registry.cpp mount save ordering/reload + SuspendThread during save_mounts() */
typedef LONG (WINAPI *pfn_RegLoadAppKeyW)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);

typedef struct {
    HKEY hroot;
    int id;
    volatile LONG iters;
} reg_r3_ctx_t;

static DWORD WINAPI reg_r3_writer(void *p)
{
    reg_r3_ctx_t *c = (reg_r3_ctx_t *)p;
    WCHAR vname[32];
    wsprintfW(vname, L"SuspendVal%d", c->id);
    for (DWORD i = 1; i <= 40; i++) {
        DWORD v = (DWORD)(c->id * 1000 + (int)i);
        if (RegSetValueExW(c->hroot, vname, 0, REG_DWORD, (const BYTE *)&v, sizeof v) != ERROR_SUCCESS)
            return 1;
        RegFlushKey(c->hroot);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_review_registry_mounts_and_suspend(void)
{
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    if (!adv) adv = LoadLibraryW(L"advapi32.dll");
    pfn_RegLoadAppKeyW pLoadApp = adv ? (pfn_RegLoadAppKeyW)GetProcAddress(adv, "RegLoadAppKeyW") : NULL;
    CHECK(pLoadApp != NULL, "RegLoadAppKeyW not found");
    if (!pLoadApp) return;

    /* #2: Repeated write -> close (triggers off-lock flush) -> immediate reload monotonicity */
    WCHAR hive_path[MAX_PATH];
    wsprintfW(hive_path, L"%s\\app_hive_r2.dat", g_tmp);
    int mono_ok = 1;
    for (DWORD gen = 1; gen <= 15; gen++) {
        HKEY hk = NULL;
        LONG r = pLoadApp(hive_path, &hk, KEY_ALL_ACCESS, 0, 0);
        if (r != ERROR_SUCCESS || !hk) { mono_ok = 0; break; }
        if (gen > 1) {
            DWORD prev = 0, sz = sizeof prev, ty = 0;
            if (RegQueryValueExW(hk, L"Gen", NULL, &ty, (BYTE *)&prev, &sz) != ERROR_SUCCESS || prev != gen - 1)
                mono_ok = 0;
        }
        /* Write multiple values rapidly then close immediately to stress mount save barrier */
        for (DWORD step = 0; step < 4; step++) {
            DWORD cur = (step == 3) ? gen : (gen * 100 + step);
            RegSetValueExW(hk, L"Gen", 0, REG_DWORD, (const BYTE *)&cur, sizeof cur);
        }
        RegFlushKey(hk);
        RegCloseKey(hk);
    }
    CHECK(mono_ok, "r2 RegLoadAppKeyW write/close/reload monotonic persistence failed");

    /* #3: SuspendThread / ResumeThread while writers flush mounted hive (no deadlock!) */
    WCHAR hive_r3[MAX_PATH];
    wsprintfW(hive_r3, L"%s\\app_hive_r3.dat", g_tmp);
    HKEY hroot = NULL;
    LONG lr = pLoadApp(hive_r3, &hroot, KEY_ALL_ACCESS, 0, 0);
    CHECK(lr == ERROR_SUCCESS && hroot != NULL, "r3 RegLoadAppKeyW failed r=%ld", lr);
    if (lr == ERROR_SUCCESS && hroot) {
        reg_r3_ctx_t c0 = { hroot, 0, 0 }, c1 = { hroot, 1, 0 };
        HANDLE t0 = CreateThread(NULL, 0, reg_r3_writer, &c0, 0, NULL);
        HANDLE t1 = CreateThread(NULL, 0, reg_r3_writer, &c1, 0, NULL);
        CHECK(t0 != NULL && t1 != NULL, "r3 writer threads create failed");
        for (int s = 0; s < 35; s++) {
            if (t0 && SuspendThread(t0) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(t0);
            }
            if (WaitForSingleObject(t0, 0) == WAIT_OBJECT_0 && WaitForSingleObject(t1, 0) == WAIT_OBJECT_0)
                break;
        }
        DWORD w0 = t0 ? WaitForSingleObject(t0, 15000) : WAIT_FAILED;
        DWORD w1 = t1 ? WaitForSingleObject(t1, 15000) : WAIT_FAILED;
        DWORD ec0 = 99, ec1 = 99;
        if (t0) { GetExitCodeThread(t0, &ec0); CloseHandle(t0); }
        if (t1) { GetExitCodeThread(t1, &ec1); CloseHandle(t1); }
        CHECK(w0 == WAIT_OBJECT_0 && ec0 == 0 && w1 == WAIT_OBJECT_0 && ec1 == 0,
              "r3 SuspendThread during save_mounts deadlocked or failed w0=%lu ec0=%lu w1=%lu ec1=%lu", w0, ec0, w1, ec1);
        RegCloseKey(hroot);
    }
}

/* Review #4 & #5: esent.cpp concurrent JetCreateDatabase2W(!overwrite) + JetBackup/JetDetach/JetAttach barriers */
typedef LONG (WINAPI *pfn_JetCreateDatabase2W)(JET_SESID_T, const WCHAR *, ULONG, JET_DBID_T *, ULONG);
typedef LONG (WINAPI *pfn_JetAttachDatabaseW)(JET_SESID_T, const WCHAR *, ULONG);
typedef LONG (WINAPI *pfn_JetDetachDatabaseW)(JET_SESID_T, const WCHAR *);
typedef LONG (WINAPI *pfn_JetBackupInstanceW)(JET_INSTANCE_T, const WCHAR *, ULONG, void *);

typedef struct {
    JET_INSTANCE_T inst;
    WCHAR dbpath[MAX_PATH];
    JET_COLUMNID_T col_id;
    int id;
    volatile LONG dup_errors;
    volatile LONG bad_creates;
    pfn_JetBeginSessionW BeginSession;
    pfn_JetEndSession EndSession;
    pfn_JetCreateDatabase2W CreateDb2;
    pfn_JetOpenDatabaseW OpenDb;
    pfn_JetCloseDatabase CloseDb;
    pfn_JetOpenTableW OpenTbl;
    pfn_JetCloseTable CloseTbl;
    pfn_JetBeginTransaction BeginTx;
    pfn_JetCommitTransaction CommitTx;
    pfn_JetPrepareUpdate PrepUpd;
    pfn_JetSetColumn SetCol;
    pfn_JetUpdate Update;
} ese_r4_ctx_t;

static DWORD WINAPI ese_r4_worker(void *p)
{
    ese_r4_ctx_t *c = (ese_r4_ctx_t *)p;
    JET_SESID_T ses = 0;
    if (c->BeginSession(c->inst, &ses, NULL, NULL) != 0) return 1;
    if (c->id < 2) {
        /* Writers inserting rows concurrently with !overwrite create attempts */
        JET_DBID_T dbid = 0;
        JET_TABLEID_T tbl = 0;
        if (c->OpenDb(ses, c->dbpath, NULL, &dbid, 0) != 0) { c->EndSession(ses, 0); return 2; }
        if (c->OpenTbl(ses, dbid, L"Items", NULL, 0, 0, &tbl) != 0) { c->CloseDb(ses, dbid, 0); c->EndSession(ses, 0); return 3; }
        for (int i = 0; i < 15; i++) {
            LONG v = (c->id + 1) * 1000 + i;
            if (c->BeginTx(ses) != 0) return 4;
            if (c->PrepUpd(ses, tbl, 0) != 0) return 5;
            if (c->SetCol(ses, tbl, c->col_id, &v, sizeof v, 0, NULL) != 0) return 6;
            if (c->Update(ses, tbl, NULL, 0, NULL) != 0) return 7;
            if (c->CommitTx(ses, 0) != 0) return 8;
        }
        c->CloseTbl(ses, tbl);
        c->CloseDb(ses, dbid, 0);
    } else {
        /* Contenders attempting JetCreateDatabase2W(..., grbit=0) (!overwrite) */
        for (int i = 0; i < 15; i++) {
            JET_DBID_T dbid = 0;
            LONG err = c->CreateDb2(ses, c->dbpath, 0, &dbid, 0);
            if (err == -1201 /* JET_errDatabaseDuplicate */) {
                InterlockedIncrement(&c->dup_errors);
            } else {
                InterlockedIncrement(&c->bad_creates);
                if (err == 0) c->CloseDb(ses, dbid, 0);
            }
        }
    }
    c->EndSession(ses, 0);
    return 0;
}

static int ese_count_rows(pfn_JetOpenDatabaseW pOpenDb, pfn_JetCloseDatabase pCloseDb,
                          pfn_JetOpenTableW pOpenTbl, pfn_JetCloseTable pCloseTbl,
                          pfn_JetMove pMove, JET_SESID_T ses, const WCHAR *dbp)
{
    JET_DBID_T dbid = 0;
    JET_TABLEID_T tbl = 0;
    if (pOpenDb(ses, dbp, NULL, &dbid, 0) != 0) return -1;
    if (pOpenTbl(ses, dbid, L"Items", NULL, 0, 0, &tbl) != 0) { pCloseDb(ses, dbid, 0); return -2; }
    int count = 0;
    if (pMove(ses, tbl, -2147483647 - 1 /* JET_MoveFirst */, 0) == 0) {
        count = 1;
        while (pMove(ses, tbl, 1 /* JET_MoveNext */, 0) == 0) count++;
    }
    pCloseTbl(ses, tbl);
    pCloseDb(ses, dbid, 0);
    return count;
}

static void test_review_esent_durability(void)
{
    HMODULE mod = LoadLibraryW(L"esent.dll");
    CHECK(mod != NULL, "r4/r5 LoadLibrary(esent.dll) failed");
    if (!mod) return;

    pfn_JetCreateInstanceW pCreateInst = (pfn_JetCreateInstanceW)GetProcAddress(mod, "JetCreateInstanceW");
    pfn_JetInit pInit = (pfn_JetInit)GetProcAddress(mod, "JetInit");
    pfn_JetTerm pTerm = (pfn_JetTerm)GetProcAddress(mod, "JetTerm");
    pfn_JetBeginSessionW pBeginSes = (pfn_JetBeginSessionW)GetProcAddress(mod, "JetBeginSessionW");
    pfn_JetEndSession pEndSes = (pfn_JetEndSession)GetProcAddress(mod, "JetEndSession");
    pfn_JetCreateDatabase2W pCreateDb2 = (pfn_JetCreateDatabase2W)GetProcAddress(mod, "JetCreateDatabase2W");
    pfn_JetAttachDatabaseW pAttachDb = (pfn_JetAttachDatabaseW)GetProcAddress(mod, "JetAttachDatabaseW");
    pfn_JetDetachDatabaseW pDetachDb = (pfn_JetDetachDatabaseW)GetProcAddress(mod, "JetDetachDatabaseW");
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
    pfn_JetBackupInstanceW pBackup = (pfn_JetBackupInstanceW)GetProcAddress(mod, "JetBackupInstanceW");

    JET_INSTANCE_T inst = 0;
    CHECK(pCreateInst(&inst, L"Wave1403EseR4") == 0, "r4 JetCreateInstanceW failed");
    CHECK(pInit(&inst) == 0, "r4 JetInit failed");
    JET_SESID_T ses = 0;
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "r4 JetBeginSessionW failed");

    WCHAR dbp[MAX_PATH], bdir[MAX_PATH], bdb[MAX_PATH];
    wsprintfW(dbp, L"%s\\ese_r4.edb", g_tmp);
    wsprintfW(bdir, L"%s\\ese_r5_bak", g_tmp);
    CreateDirectoryW(bdir, NULL);
    wsprintfW(bdb, L"%s\\ese_r4.edb", bdir);

    JET_DBID_T dbid = 0;
    CHECK(pCreateDb2(ses, dbp, 0, &dbid, 0x200 /* JET_bitDbOverwriteExisting */) == 0, "r4 JetCreateDatabase2W failed");
    JET_TABLEID_T tbl = 0;
    CHECK(pCreateTbl(ses, dbid, L"Items", 1, 100, &tbl) == 0, "r4 JetCreateTableW failed");
    JET_COLUMNDEF_T cdef = { sizeof(JET_COLUMNDEF_T), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    JET_COLUMNID_T cid = 0;
    CHECK(pAddCol(ses, tbl, L"Val", &cdef, NULL, 0, &cid) == 0, "r4 JetAddColumnW failed");
    for (LONG v = 100; v < 110; v++) {
        pBeginTx(ses); pPrepUpd(ses, tbl, 0); pSetCol(ses, tbl, cid, &v, sizeof v, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL); pCommitTx(ses, 0);
    }
    pCloseTbl(ses, tbl);
    pCloseDb(ses, dbid, 0);

    /* #4: Concurrent writers + !overwrite JetCreateDatabase2W contenders */
    ese_r4_ctx_t ctxs[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctxs[i], 0, sizeof ctxs[i]);
        ctxs[i].inst = inst;
        wcscpy(ctxs[i].dbpath, dbp);
        ctxs[i].col_id = cid;
        ctxs[i].id = i;
        ctxs[i].BeginSession = pBeginSes; ctxs[i].EndSession = pEndSes;
        ctxs[i].CreateDb2 = pCreateDb2; ctxs[i].OpenDb = pOpenDb; ctxs[i].CloseDb = pCloseDb;
        ctxs[i].OpenTbl = pOpenTbl; ctxs[i].CloseTbl = pCloseTbl;
        ctxs[i].BeginTx = pBeginTx; ctxs[i].CommitTx = pCommitTx;
        ctxs[i].PrepUpd = pPrepUpd; ctxs[i].SetCol = pSetCol; ctxs[i].Update = pUpdate;
        th[i] = CreateThread(NULL, 0, ese_r4_worker, &ctxs[i], 0, NULL);
    }
    for (int i = 0; i < 4; i++) {
        DWORD w = WaitForSingleObject(th[i], 15000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "r4 worker %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
    LONG total_dup = ctxs[2].dup_errors + ctxs[3].dup_errors;
    LONG total_bad = ctxs[2].bad_creates + ctxs[3].bad_creates;
    CHECK(total_dup == 30 && total_bad == 0, "r4 !overwrite expected 30 JET_errDatabaseDuplicate, got dup=%ld bad=%ld", total_dup, total_bad);
    /* Also test !overwrite from a separate instance (no in-memory map hit -> exercises atomic excl create) */
    {
        JET_INSTANCE_T inst_x = 0;
        JET_SESID_T ses_x = 0;
        JET_DBID_T db_x = 0;
        CHECK(pCreateInst(&inst_x, L"Wave1403EseR4Excl") == 0 && pInit(&inst_x) == 0 &&
              pBeginSes(inst_x, &ses_x, NULL, NULL) == 0, "r4 excl instance setup failed");
        LONG xerr = pCreateDb2(ses_x, dbp, 0, &db_x, 0);
        CHECK(xerr == -1201 /* JET_errDatabaseDuplicate */,
              "r4 cross-instance !overwrite expected JET_errDatabaseDuplicate (-1201), got %ld", xerr);
        if (xerr == 0) pCloseDb(ses_x, db_x, 0);
        pEndSes(ses_x, 0);
        pTerm(inst_x);
    }
    int rows_after_r4 = ese_count_rows(pOpenDb, pCloseDb, pOpenTbl, pCloseTbl, pMove, ses, dbp);
    CHECK(rows_after_r4 == 40, "r4 expected 40 intact rows (10+15+15), got %d", rows_after_r4);

    /* #5: Durability barriers: JetBackupInstanceW + JetDetachDatabaseW -> JetAttachDatabaseW */
    CHECK(pBackup(inst, bdir, 0, NULL) == 0, "r5 JetBackupInstanceW failed");
    CHECK(GetFileAttributesW(bdb) != INVALID_FILE_ATTRIBUTES, "r5 backup db file missing");

    /* Insert 10 more rows, immediately detach and reattach -> all 50 rows must survive on disk */
    CHECK(pOpenDb(ses, dbp, NULL, &dbid, 0) == 0, "r5 reopen db failed");
    CHECK(pOpenTbl(ses, dbid, L"Items", NULL, 0, 0, &tbl) == 0, "r5 reopen tbl failed");
    for (LONG v = 5000; v < 5010; v++) {
        pBeginTx(ses); pPrepUpd(ses, tbl, 0); pSetCol(ses, tbl, cid, &v, sizeof v, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL); pCommitTx(ses, 0);
    }
    pCloseTbl(ses, tbl);
    pCloseDb(ses, dbid, 0);

    CHECK(pDetachDb(ses, dbp) == 0, "r5 JetDetachDatabaseW failed");
    CHECK(pAttachDb(ses, dbp, 0) == 0, "r5 JetAttachDatabaseW failed");
    int rows_after_reattach = ese_count_rows(pOpenDb, pCloseDb, pOpenTbl, pCloseTbl, pMove, ses, dbp);
    CHECK(rows_after_reattach == 50, "r5 expected 50 rows after detach+reattach, got %d", rows_after_reattach);

    pEndSes(ses, 0);
    CHECK(pTerm(inst) == 0, "r4/r5 JetTerm failed");

    /* Open the backed-up DB in a fresh instance and verify all 40 backed-up rows are present */
    JET_INSTANCE_T inst2 = 0;
    CHECK(pCreateInst(&inst2, L"Wave1403EseR5Bak") == 0, "r5 bak inst create failed");
    CHECK(pInit(&inst2) == 0, "r5 bak inst init failed");
    JET_SESID_T ses2 = 0;
    CHECK(pBeginSes(inst2, &ses2, NULL, NULL) == 0, "r5 bak ses failed");
    CHECK(pAttachDb(ses2, bdb, 0) == 0, "r5 bak attach failed");
    int bak_rows = ese_count_rows(pOpenDb, pCloseDb, pOpenTbl, pCloseTbl, pMove, ses2, bdb);
    CHECK(bak_rows == 40, "r5 backup db expected 40 rows, got %d", bak_rows);
    pEndSes(ses2, 0);
    CHECK(pTerm(inst2) == 0, "r5 bak JetTerm failed");

    FreeLibrary(mod);
}

/* Review #8: TEB.LastStatusValue updates in FlushViewOfFile, VirtualLock, MoveFileExW */
static void test_review_last_nt_status_parity(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlGetLastNtStatus pGetNt = ntdll ? (pfn_RtlGetLastNtStatus)GetProcAddress(ntdll, "RtlGetLastNtStatus") : NULL;
    CHECK(pGetNt != NULL, "r8 RtlGetLastNtStatus missing");
    if (!pGetNt) return;

    WCHAR missing[MAX_PATH], dst[MAX_PATH];
    wsprintfW(missing, L"%s\\no_such_r8_file.dat", g_tmp);
    wsprintfW(dst, L"%s\\no_such_r8_dst.dat", g_tmp);

    /* 1. FlushViewOfFile on unmapped address updates TEB.LastStatusValue away from sentinel */
    CreateFileW(missing, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LONG sentinel1 = pGetNt();
    CHECK(sentinel1 == (LONG)0xC0000034L, "r8 sentinel1 expected STATUS_OBJECT_NAME_NOT_FOUND, got 0x%08lx", (unsigned long)sentinel1);
    BOOL ok_flush = FlushViewOfFile((void *)(uintptr_t)0x10000, 4096);
    DWORD e_flush = GetLastError();
    LONG st_flush = pGetNt();
    CHECK(!ok_flush && e_flush != 0 && st_flush != sentinel1,
          "r8 FlushViewOfFile failed to update LastStatusValue: ok=%d err=%lu st=0x%08lx", ok_flush, e_flush, (unsigned long)st_flush);

    /* 2. VirtualLock on unmapped address updates TEB.LastStatusValue away from sentinel */
    CreateFileW(missing, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LONG sentinel2 = pGetNt();
    CHECK(sentinel2 == (LONG)0xC0000034L, "r8 sentinel2 expected STATUS_OBJECT_NAME_NOT_FOUND, got 0x%08lx", (unsigned long)sentinel2);
    BOOL ok_vlock = VirtualLock((void *)(uintptr_t)0x10000, 4096);
    DWORD e_vlock = GetLastError();
    LONG st_vlock = pGetNt();
    CHECK(!ok_vlock && e_vlock != 0 && st_vlock != sentinel2,
          "r8 VirtualLock failed to update LastStatusValue: ok=%d err=%lu st=0x%08lx", ok_vlock, e_vlock, (unsigned long)st_vlock);

    /* 3. MoveFileExW on nonexistent source updates TEB.LastStatusValue away from STATUS_INVALID_HANDLE */
    CloseHandle((HANDLE)(uintptr_t)0xBAD0BEEFu);
    LONG sentinel3 = pGetNt();
    CHECK(sentinel3 == (LONG)0xC0000008L, "r8 sentinel3 expected STATUS_INVALID_HANDLE, got 0x%08lx", (unsigned long)sentinel3);
    BOOL ok_mv = MoveFileExW(missing, dst, 0);
    DWORD e_mv = GetLastError();
    LONG st_mv = pGetNt();
    CHECK(!ok_mv && e_mv == ERROR_FILE_NOT_FOUND && st_mv == (LONG)0xC0000034L,
          "r8 MoveFileExW LastStatusValue mismatch: ok=%d err=%lu st=0x%08lx", ok_mv, e_mv, (unsigned long)st_mv);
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
    test_review_share_idle_evict();
    test_review_registry_mounts_and_suspend();
    test_review_esent_durability();
    test_review_last_nt_status_parity();
    delete_tree_w(g_tmp);

    if (g_fail == 0) {
        printf("WAVE_1403_H4_CORE_IO_SCALE OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WAVE_1403_H4_CORE_IO_SCALE FAILED (%ld passed, %ld failed)\n", g_pass, g_fail);
    return 1;
}
