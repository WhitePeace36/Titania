/*
 * Regression test for Where Winds Meet Perf & Trace-Budget Wave (#4175, #4187):
 *  1. dosdev_gen 0-syscall dosdev_sync_if_needed() + cross-process DefineDosDevice
 *     sync + KeepErrno + has_dos_drive() via tt_dos_device_drive_mask().
 *  2. Coherent <prefix>/dosdevices cache (0 ms in-process invalidation for both
 *     drive_present() and tt_unix_to_win() dosdev_cache).
 *  3. wininet URL cache index sync throttle + instant local write coherence.
 *  4. LFH scatter_min / lfh_trim tuning (low lock count on multi-slab scattered frees
 *     across ci<16, ci 16..31, ci>=32 + B4 RSS reclamation <= 60 regions).
 *  5. u8_LoadLibraryEx flags==0 / bare_loaded parity + hot TT_TRACE budgets
 *     (including !in_mod shellcode GetProcAddress + LoadLibraryEx + CreateFile +
 *     FindResourceExW log bounds under TITANIA_DEBUG=2 TITANIA_TRACE_SYSCALLS=1).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int run_child_self(const WCHAR *args, HANDLE hStderr)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH * 2];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return -1;
    _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    BOOL inherit = FALSE;
    if (hStderr && hStderr != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = hStderr;
        inherit = TRUE;
    }
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, inherit, 0, NULL, NULL, &si, &pi)) return -2;
    DWORD wr = WaitForSingleObject(pi.hProcess, 20000);
    DWORD code = 99;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 98);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static WCHAR find_free_drive(WCHAR skip_letter)
{
    DWORD mask = GetLogicalDrives();
    for (WCHAR c = L'W'; c >= L'K'; c--) {
        if (c == skip_letter) continue;
        if (mask & (1u << (c - L'A'))) continue;
        WCHAR d[4] = { c, L':', 0 }, qb[64];
        if (!QueryDosDeviceW(d, qb, 64)) return c;
    }
    return 0;
}

static void unix_to_z_win(const char *u, WCHAR *out, size_t cap)
{
    size_t j = 0;
    if (j + 2 < cap) { out[j++] = L'Z'; out[j++] = L':'; }
    for (size_t i = 0; u[i] && j + 1 < cap; i++)
        out[j++] = (u[i] == '/') ? L'\\' : (WCHAR)(unsigned char)u[i];
    out[j] = 0;
}

/* ---- 1. dosdev_gen cross-process sync, KeepErrno, has_dos_drive ---- */

static int child_dosdev_flip(WCHAR letter, const WCHAR *dir2)
{
    WCHAR dev[4] = { letter, L':', 0 };
    WCHAR probe[32];
    _snwprintf(probe, 32, L"%lc:\\p1.txt", letter);
    HANDLE h = CreateFileW(probe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "child_dosdev_flip: failed open %ls gle=%lu\n", probe, (unsigned long)GetLastError());
        return 10;
    }
    CloseHandle(h);
    if (!DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL)) return 11;
    if (!DefineDosDeviceW(0, dev, dir2)) return 12;
    return 0;
}

static int child_dosdev_remove(WCHAR letter)
{
    WCHAR dev[4] = { letter, L':', 0 };
    if (!DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL)) return 20;
    return 0;
}

static void test_dosdev_gen_and_has_drive(void)
{
    /* Hot path KeepErrno across repeated path translations when .tt_dosdevices is absent/unchanged */
    errno = ENOENT;
    for (int i = 0; i < 500; i++) {
        DWORD a = GetFileAttributesW(L"C:\\wwm_no_such_probe_1440.tmp");
        if (a != INVALID_FILE_ATTRIBUTES) { CHECK(0, "unexpected probe hit"); break; }
    }
    CHECK(errno == ENOENT, "dosdev_sync_if_needed clobbered errno=%d", errno);

    WCHAR letter = find_free_drive(0);
    CHECK(letter != 0, "no free drive letter for dosdev_gen test");
    if (!letter) return;

    /* Unmapped drive fails ERROR_PATH_NOT_FOUND cleanly (has_dos_drive via tt_dos_device_drive_mask) */
    WCHAR unmapped_file[32];
    _snwprintf(unmapped_file, 32, L"%lc:\\nope.txt", letter);
    SetLastError(0);
    HANDLE hu = CreateFileW(unmapped_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hu == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "unmapped %ls: h=%p gle=%lu", unmapped_file, (void *)hu, (unsigned long)GetLastError());

    WCHAR tmp[MAX_PATH] = { 0 }, d1[MAX_PATH], d2[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 48, "GetTempPathW");
    if (!tn) return;
    const WCHAR *sep = (tmp[tn - 1] == L'\\') ? L"" : L"\\";
    _snwprintf(d1, MAX_PATH, L"%ls%lstt_wwm_dg1_%lu", tmp, sep, (unsigned long)GetCurrentProcessId());
    _snwprintf(d2, MAX_PATH, L"%ls%lstt_wwm_dg2_%lu", tmp, sep, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(d1, NULL);
    CreateDirectoryW(d2, NULL);
    _snwprintf(f1, MAX_PATH, L"%ls\\p1.txt", d1);
    _snwprintf(f2, MAX_PATH, L"%ls\\p2.txt", d2);
    HANDLE hf = CreateFileW(f1, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "D1", 2, &nw, NULL); CloseHandle(hf); }
    hf = CreateFileW(f2, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "D2", 2, &nw, NULL); CloseHandle(hf); }

    WCHAR dev[4] = { letter, L':', 0 };
    CHECK(DefineDosDeviceW(0, dev, d1), "DefineDosDeviceW d1 gle=%lu", (unsigned long)GetLastError());

    /* Warm parent cache on d1 */
    WCHAR p1[32], p2[32];
    _snwprintf(p1, 32, L"%lc:\\p1.txt", letter);
    _snwprintf(p2, 32, L"%lc:\\p2.txt", letter);
    HANDLE h1 = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "open %ls via DefineDosDevice gle=%lu", p1, (unsigned long)GetLastError());
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);

    /* Child retargets drive -> parent must see new target at 0 ms via dosdev_gen */
    WCHAR args[MAX_PATH + 64];
    _snwprintf(args, sizeof args / sizeof args[0], L"--dosdev-flip %lc %ls", letter, d2);
    CHECK(run_child_self(args, NULL) == 0, "child --dosdev-flip failed");

    HANDLE h2 = CreateFileW(p2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "parent missed cross-process dosdev_gen retarget gle=%lu", (unsigned long)GetLastError());
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    /* Child removes drive -> parent must immediately see drive gone */
    _snwprintf(args, sizeof args / sizeof args[0], L"--dosdev-rm %lc", letter);
    CHECK(run_child_self(args, NULL) == 0, "child --dosdev-rm failed");
    CHECK((GetLogicalDrives() & (1u << (letter - L'A'))) == 0, "parent still sees removed drive %lc:", letter);
    SetLastError(0);
    HANDLE h3 = CreateFileW(p2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "parent opened removed drive %ls: h=%p gle=%lu", p2, (void *)h3, (unsigned long)GetLastError());
    if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);

    DeleteFileW(f1); DeleteFileW(f2);
    RemoveDirectoryW(d1); RemoveDirectoryW(d2);
}

/* ---- 2. Coherent <prefix>/dosdevices cache (drive_present + tt_unix_to_win) ---- */

static void test_dosdevices_dir_coherence(void)
{
    char pfx[MAX_PATH] = { 0 };
    if (!GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx) || !pfx[0]) {
        printf("skipping dosdevices coherence (TITANIA_PREFIX unset)\n");
        return;
    }
    WCHAR letter = find_free_drive(0);
    CHECK(letter != 0, "no free drive letter for dosdevices coherence");
    if (!letter) return;

    char ext_u[MAX_PATH], dd_u[MAX_PATH * 2], link_u[MAX_PATH * 2], probe_u[MAX_PATH * 2];
    snprintf(ext_u, sizeof ext_u, "/tmp/tt_wwm_dd_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(dd_u, sizeof dd_u, "%s/dosdevices", pfx);
    snprintf(link_u, sizeof link_u, "%s/dosdevices/%c:", pfx, (char)(letter - L'A' + 'a'));
    snprintf(probe_u, sizeof probe_u, "%s/probe.txt", ext_u);

    WCHAR ext_w[MAX_PATH * 2], dd_w[MAX_PATH * 2], link_w[MAX_PATH * 2], probe_w[MAX_PATH * 2];
    unix_to_z_win(ext_u, ext_w, MAX_PATH * 2);
    unix_to_z_win(dd_u, dd_w, MAX_PATH * 2);
    unix_to_z_win(link_u, link_w, MAX_PATH * 2);
    unix_to_z_win(probe_u, probe_w, MAX_PATH * 2);

    CreateDirectoryW(dd_w, NULL);
    CreateDirectoryW(ext_w, NULL);
    HANDLE hp = CreateFileW(probe_w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "create dosdevices probe gle=%lu", (unsigned long)GetLastError());
    if (hp != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hp, "DD", 2, &nw, NULL); CloseHandle(hp); }

    WCHAR root[4] = { letter, L':', L'\\', 0 };
    WCHAR dprobe[32];
    _snwprintf(dprobe, 32, L"%lc:\\probe.txt", letter);

    /* Prime negative drive_present cache + tt_unix_to_win dosdev_cache */
    CHECK(GetDriveTypeW(root) == DRIVE_NO_ROOT_DIR, "expected %ls absent initially", root);
    HANDLE hf = CreateFileW(probe_w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open probe_w");
    if (hf == INVALID_HANDLE_VALUE) goto cleanup;

    WCHAR fin[MAX_PATH * 2] = { 0 };
    DWORD n1 = GetFinalPathNameByHandleW(hf, fin, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n1 > 0 && _wcsnicmp(fin, L"\\\\?\\Z:\\", 7) == 0, "initial final path '%ls'", fin);

    /* Add <prefix>/dosdevices/<letter>: -> ext_u in-process: 0 ms coherence for BOTH caches! */
    CHECK(CreateSymbolicLinkW(link_w, ext_w, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0,
          "CreateSymbolicLinkW %ls gle=%lu", link_w, (unsigned long)GetLastError());
    CHECK(GetDriveTypeW(root) != DRIVE_NO_ROOT_DIR, "drive_present cache stale after symlink create for %ls", root);
    HANDLE hd = CreateFileW(dprobe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW(%ls) after symlink create gle=%lu", dprobe, (unsigned long)GetLastError());
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

    WCHAR want_fin[64];
    _snwprintf(want_fin, 64, L"\\\\?\\%lc:\\probe.txt", letter);
    memset(fin, 0, sizeof fin);
    DWORD n2 = GetFinalPathNameByHandleW(hf, fin, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n2 > 0 && _wcsicmp(fin, want_fin) == 0, "tt_unix_to_win stale after add: got '%ls' want '%ls'", fin, want_fin);

    /* Remove <prefix>/dosdevices/<letter>: in-process: 0 ms coherence for BOTH caches! */
    CHECK(RemoveDirectoryW(link_w) != 0, "RemoveDirectoryW %ls gle=%lu", link_w, (unsigned long)GetLastError());
    CHECK(GetDriveTypeW(root) == DRIVE_NO_ROOT_DIR, "drive_present cache stale after symlink remove for %ls", root);
    SetLastError(0);
    HANDLE hd2 = CreateFileW(dprobe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateFileW(%ls) succeeded after symlink remove gle=%lu", dprobe, (unsigned long)GetLastError());
    if (hd2 != INVALID_HANDLE_VALUE) CloseHandle(hd2);

    memset(fin, 0, sizeof fin);
    DWORD n3 = GetFinalPathNameByHandleW(hf, fin, MAX_PATH * 2, FILE_NAME_NORMALIZED);
    CHECK(n3 > 0 && _wcsnicmp(fin, L"\\\\?\\Z:\\", 7) == 0, "tt_unix_to_win stale after remove: got '%ls'", fin);

    CloseHandle(hf);
cleanup:
    DeleteFileW(probe_w);
    RemoveDirectoryW(ext_w);
}

/* ---- 3. wininet URL cache index sync throttle + local write coherence ---- */

static void test_wininet_cache_coherence(void)
{
    HMODULE hInet = LoadLibraryA("wininet.dll");
    CHECK(hInet != NULL, "LoadLibraryA(wininet.dll)");
    if (!hInet) return;

    typedef BOOL (WINAPI *pCreate_t)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *pCommit_t)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPWSTR, DWORD, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pGetInfo_t)(LPCWSTR, void *, LPDWORD);
    typedef BOOL (WINAPI *pDel_t)(LPCWSTR);

    pCreate_t pCreate = (pCreate_t)(void *)GetProcAddress(hInet, "CreateUrlCacheEntryW");
    pCommit_t pCommit = (pCommit_t)(void *)GetProcAddress(hInet, "CommitUrlCacheEntryW");
    pGetInfo_t pGetInfo = (pGetInfo_t)(void *)GetProcAddress(hInet, "GetUrlCacheEntryInfoW");
    pDel_t pDel = (pDel_t)(void *)GetProcAddress(hInet, "DeleteUrlCacheEntryW");
    CHECK(pCreate && pCommit && pGetInfo && pDel, "wininet exports");
    if (!pCreate || !pCommit || !pGetInfo || !pDel) { FreeLibrary(hInet); return; }

    WCHAR url[128], local[MAX_PATH] = { 0 };
    _snwprintf(url, 128, L"http://wwm-1440-cache.test/item_%lu", (unsigned long)GetCurrentProcessId());
    pDel(url);

    /* Prime 100 ms stat throttle with repeated misses */
    for (int i = 0; i < 64; i++) {
        DWORD sz = 0;
        SetLastError(0);
        BOOL ok = pGetInfo(url, NULL, &sz);
        CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND, "miss %d ok=%d gle=%lu", i, ok, (unsigned long)GetLastError());
    }

    /* Local write must be visible immediately (0 ms) */
    CHECK(pCreate(url, 8, L"txt", local, 0) && local[0], "CreateUrlCacheEntryW gle=%lu", (unsigned long)GetLastError());
    HANDLE hf = CreateFileW(local, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "WWM1440!", 8, &nw, NULL); CloseHandle(hf); }
    FILETIME ft0 = { 0, 0 };
    CHECK(pCommit(url, local, ft0, ft0, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, L"txt", NULL),
          "CommitUrlCacheEntryW gle=%lu", (unsigned long)GetLastError());

    DWORD sz = 0;
    SetLastError(0);
    BOOL ok = pGetInfo(url, NULL, &sz);
    CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 0,
          "GetUrlCacheEntryInfoW after commit: ok=%d gle=%lu sz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)sz);

    /* Local delete must be visible immediately (0 ms) */
    CHECK(pDel(url), "DeleteUrlCacheEntryW gle=%lu", (unsigned long)GetLastError());
    sz = 0;
    SetLastError(0);
    ok = pGetInfo(url, NULL, &sz);
    CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND,
          "GetUrlCacheEntryInfoW after delete: ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    FreeLibrary(hInet);
}

/* ---- 4. LFH scatter/trim tuning across ci<16, ci 16..31, ci>=32 + B4 RSS ---- */

static LONGLONG (WINAPI *p_heap_test)(HANDLE, int);

static void shuffle_ptrs(void **p, int n)
{
    unsigned r = 0x2468ACE1u;
    for (int i = n - 1; i > 0; i--) {
        r = r * 1664525u + 1013904223u;
        int j = (int)(((ULONGLONG)r * (unsigned)(i + 1)) >> 32);
        void *tmp = p[i]; p[i] = p[j]; p[j] = tmp;
    }
}

static int heap_regions(HANDLE h)
{
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    int n = 0;
    while (HeapWalk(h, &e)) n += (e.wFlags & PROCESS_HEAP_REGION) != 0;
    return n;
}

static void test_lfh_scatter_and_rss(void)
{
    CHECK(p_heap_test != NULL, "TitaniaHeapTest missing (need TITANIA_TEST_HOOKS=1)");
    if (!p_heap_test) return;

    /* Scattered frees across ci<16 (128B), ci 16..31 (512B), ci>=32 (2048B) */
    const SIZE_T sizes[3] = { 128, 512, 2048 };
    const int counts[3] = { 3072, 1024, 256 };
    const LONGLONG max_locks[3] = { 320, 220, 140 };
    for (int s = 0; s < 3; s++) {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "HeapCreate[%d]", s);
        if (!h) continue;
        /* Activate LFH */
        void *w[20];
        for (int i = 0; i < 20; i++) w[i] = HeapAlloc(h, 0, sizes[s]);
        for (int i = 0; i < 20; i++) HeapFree(h, 0, w[i]);

        int n = counts[s];
        void **p = (void **)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)n * sizeof(void *));
        for (int i = 0; i < n; i++) p[i] = HeapAlloc(h, 0, sizes[s]);
        shuffle_ptrs(p, n);
        LONGLONG before = p_heap_test(h, 0);
        for (int i = 0; i < n; i++) HeapFree(h, 0, p[i]);
        LONGLONG locks = p_heap_test(h, 0) - before;
        printf("lfh scattered %zuB x %d: %lld locks (limit %lld)\n",
               (size_t)sizes[s], n, locks, max_locks[s]);
        CHECK(locks <= max_locks[s], "scattered %zuB lock regression: %lld > %lld",
              (size_t)sizes[s], locks, max_locks[s]);
        HeapFree(GetProcessHeap(), 0, p);
        CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "cleanup[%d]", s);
    }

    /* B4 RSS check across 30 scattered sizes */
    HANDLE h = HeapCreate(0, 0, 0);
    if (h) {
        void *w[20];
        for (int i = 0; i < 20; i++) w[i] = HeapAlloc(h, 0, 48);
        for (int i = 0; i < 20; i++) HeapFree(h, 0, w[i]);
        static void *r[100000];
        for (int k = 1; k <= 30; k++) {
            int n = 20 * 65000 / (k * 100 + 16);
            if (n > 100000) n = 100000;
            for (int i = 0; i < n; i++) r[i] = HeapAlloc(h, 0, (SIZE_T)(k * 100));
            shuffle_ptrs(r, n);
            for (int i = 0; i < n; i++) HeapFree(h, 0, r[i]);
        }
        int left = heap_regions(h);
        printf("lfh 30-size scattered regions left: %d\n", left);
        CHECK(left <= 60, "LFH RSS regression: %d regions left", left);
        CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "B4 cleanup");
    }
}

/* ---- 5. LoadLibraryEx flags parity + hot TT_TRACE budgets (incl. !in_mod GPA) ---- */

static int child_trace_storm(void)
{
    /* Dynamic RWX stub (!in_mod) calling GetProcAddress 2500x (reproduces WWM AC storm) */
    unsigned char *code = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return 30;
#if defined(__x86_64__)
    static const unsigned char stub[] = {
        0x48, 0x83, 0xEC, 0x28,   /* sub rsp, 0x28 */
        0x41, 0xFF, 0xD0,         /* call r8       */
        0x48, 0x83, 0xC4, 0x28,   /* add rsp, 0x28 */
        0xC3                      /* ret           */
    };
    typedef FARPROC (*stub_t)(HMODULE, LPCSTR, void *);
#else
    static const unsigned char stub[] = {
        0xFF, 0x74, 0x24, 0x08,   /* push dword ptr [esp+8]  (name) */
        0xFF, 0x74, 0x24, 0x08,   /* push dword ptr [esp+8]  (h)    */
        0xFF, 0x54, 0x24, 0x14,   /* call dword ptr [esp+20] (gpa)  */
        0xC3                      /* ret                            */
    };
    typedef FARPROC (__cdecl *stub_t)(HMODULE, LPCSTR, void *);
#endif
    memcpy(code, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), code, sizeof stub);
    stub_t call_gpa = (stub_t)(void *)code;

    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    void *gpa = (void *)GetProcAddress(hk32, "GetProcAddress");
    if (!hk32 || !gpa) return 31;

    for (int i = 0; i < 2500; i++) {
        HMODULE h = LoadLibraryExW(L"kernel32.dll", NULL, 0);
        if (h) FreeLibrary(h);
        if (!call_gpa(hk32, "GetTickCount", gpa)) return 32;
        if (i < 600) {
            (void)call_gpa(hk32, "WwmNoSuchExport1440", gpa);
            HANDLE hf = CreateFileW(L"C:\\wwm_trace_miss_1440.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            (void)FindResourceExW(hk32, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(0x7EEF), 0);
        }
    }
    VirtualFree(code, 0, MEM_RELEASE);
    return 0;
}

static void test_loader_flags_parity(void)
{
    /* LoadLibraryEx flags==0 and bare_loaded parity */
    HMODULE h1 = LoadLibraryExW(L"kernel32.dll", NULL, 0);
    CHECK(h1 != NULL, "LoadLibraryExW(kernel32, 0) gle=%lu", (unsigned long)GetLastError());
    if (h1) FreeLibrary(h1);

    /* Unloaded bare name + LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    HMODULE h2 = LoadLibraryExW(L"wwm_unloaded_bare_1440.dll", NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR);
    CHECK(!h2 && GetLastError() == ERROR_INVALID_PARAMETER,
          "unloaded bare + DLL_LOAD_DIR: h=%p gle=%lu", (void *)h2, (unsigned long)GetLastError());

    /* Already-loaded bare name + LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR -> succeeds (Win11 parity) */
    HMODULE h3 = LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR);
    CHECK(h3 != NULL, "loaded bare + DLL_LOAD_DIR gle=%lu", (unsigned long)GetLastError());
    if (h3) FreeLibrary(h3);

    /* Unloaded bare name + ALTERED | SEARCH_SYSTEM32 -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    HMODULE h4 = LoadLibraryExW(L"wwm_unloaded_bare_1440.dll", NULL,
                                LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(!h4 && GetLastError() == ERROR_INVALID_PARAMETER,
          "unloaded bare + ALTERED|SEARCH_SYSTEM32: h=%p gle=%lu", (void *)h4, (unsigned long)GetLastError());
}

static void test_trace_budgets(void)
{
    /* Run under TITANIA_DEBUG=2 TITANIA_TRACE_SYSCALLS=1 from run_tests.sh and verify log budgets */
    WCHAR tmp[MAX_PATH] = { 0 }, logp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 48, "GetTempPathW for trace log");
    if (!tn) return;
    const WCHAR *sep = (tmp[tn - 1] == L'\\') ? L"" : L"\\";
    _snwprintf(logp, MAX_PATH, L"%ls%lstt_wwm_trace_%lu.log", tmp, sep, (unsigned long)GetCurrentProcessId());

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hlog = CreateFileW(logp, GENERIC_WRITE | GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hlog != INVALID_HANDLE_VALUE, "create trace log gle=%lu", (unsigned long)GetLastError());
    if (hlog == INVALID_HANDLE_VALUE) return;

    int rc = run_child_self(L"--trace-storm", hlog);
    CHECK(rc == 0, "child --trace-storm rc=%d", rc);

    DWORD fsz = GetFileSize(hlog, NULL);
    SetFilePointer(hlog, 0, NULL, FILE_BEGIN);
    char *buf = (char *)malloc((size_t)fsz + 1);
    DWORD nr = 0;
    if (buf && ReadFile(hlog, buf, fsz, &nr, NULL)) {
        buf[nr] = '\0';
        int lle_lines = 0, gpa_found = 0, gpa_null = 0, cf_lines = 0, fr_lines = 0;
        for (char *p = buf; *p; ) {
            char *nl = strchr(p, '\n');
            if (nl) *nl = '\0';
            if (strstr(p, "LoadLibraryEx(")) lle_lines++;
            if (strstr(p, "GetProcAddress(") && strstr(p, "GetTickCount")) gpa_found++;
            if (strstr(p, "GetProcAddress(") && strstr(p, "WwmNoSuchExport1440")) gpa_null++;
            if (strstr(p, "CreateFile(") && strstr(p, "wwm_trace_miss_1440")) cf_lines++;
            if (strstr(p, "FindResourceExW(")) fr_lines++;
            if (!nl) break;
            p = nl + 1;
        }
        printf("trace storm lines: lle=%d gpa_found=%d gpa_null=%d cf=%d fr=%d\n",
               lle_lines, gpa_found, gpa_null, cf_lines, fr_lines);
        CHECK(lle_lines > 0 && lle_lines <= 210, "LoadLibraryEx unbudgeted: %d lines (2500 calls)", lle_lines);
        CHECK(gpa_found > 0 && gpa_found <= 2005, "!in_mod GetProcAddress unbudgeted: %d lines (2500 calls)", gpa_found);
        CHECK(gpa_null > 0 && gpa_null <= 420, "GetProcAddress NULL unbudgeted: %d lines (600 calls)", gpa_null);
        CHECK(cf_lines > 0 && cf_lines <= 210, "CreateFile fail unbudgeted: %d lines (600 calls)", cf_lines);
        CHECK(fr_lines > 0 && fr_lines <= 210, "FindResourceExW fail unbudgeted: %d lines (600 calls)", fr_lines);
    } else {
        CHECK(0, "read trace log failed fsz=%lu", (unsigned long)fsz);
    }
    free(buf);
    CloseHandle(hlog);
    DeleteFileW(logp);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 4 && strcmp(argv[1], "--dosdev-flip") == 0) {
        WCHAR dir2[MAX_PATH] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, dir2, MAX_PATH);
        return child_dosdev_flip((WCHAR)(unsigned char)argv[2][0], dir2);
    }
    if (argc >= 3 && strcmp(argv[1], "--dosdev-rm") == 0)
        return child_dosdev_remove((WCHAR)(unsigned char)argv[2][0]);
    if (argc >= 2 && strcmp(argv[1], "--trace-storm") == 0)
        return child_trace_storm();
    if (argc >= 2 && strcmp(argv[1], "tracebudget") == 0) {
        test_trace_budgets();
        if (g_fail) {
            fprintf(stderr, "TEST_WWM_TRACE_BUDGET FAILED (%d)\n", g_fail);
            return 1;
        }
        printf("TEST_WWM_TRACE_BUDGET OK\n");
        return 0;
    }

    p_heap_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(
        GetModuleHandleA("kernel32"), "TitaniaHeapTest");

    test_dosdev_gen_and_has_drive();
    test_dosdevices_dir_coherence();
    test_wininet_cache_coherence();
    test_lfh_scatter_and_rss();
    test_loader_flags_parity();

    if (g_fail) {
        fprintf(stderr, "TEST_WWM_DOSDEV_LFH_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WWM_DOSDEV_LFH_1440 OK\n");
    return 0;
}
