/*
 * Hunt-15 P3A Core Loader/Kernel32 regression test:
 *   - H15E-6: LdrResFindResourceDirectory arg5 (PWSTR CultureName) / arg6 (PULONG CultureNameLength)
 *             signature & no OOB 8-byte write
 *   - H15E-7: CompareStringOrdinal len == 0 must not dereference non-NULL unreadable pointer (RTD-8)
 *   - H15E-8: LdrUnlockLoaderLock atomic OwningThread check & nested cookie stack across DllMain
 *   - H15E-9: tls_register backfill_oom zero-alloc stack-batched rollback across >64 threads
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_PARAMETER_2
#define STATUS_INVALID_PARAMETER_2 ((NTSTATUS)0xC00000F0L)
#endif

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static BOOL write_all(const char *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* ------------------------------------------------------------------ H15E-6: LdrResFindResourceDirectory */

typedef NTSTATUS (WINAPI *LdrResFindResourceDirectory_t)(
    HMODULE dll, ULONG_PTR type, ULONG_PTR name,
    void **res_dir, WCHAR *culture, ULONG *culture_len, ULONG flags);

static BOOL write_rsrc_pe(const char *path)
{
    uint8_t img[0x400];
    memset(img, 0, sizeof img);

    img[0] = 'M'; img[1] = 'Z';
    put32(img + 0x3C, 0x80);

    uint8_t *nt = img + 0x80;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    const uint16_t mach = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B, chars = 0x2022;
#else
    const uint16_t mach = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B, chars = 0x2102;
#endif
    put16(nt + 4, mach);
    put16(nt + 6, 1);
    put16(nt + 20, opt_sz);
    put16(nt + 22, chars);

    uint8_t *opt = nt + 24;
    put16(opt + 0, opt_magic);
    put32(opt + 32, 0x1000);
    put32(opt + 36, 0x200);
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x2000);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3);
#ifdef _WIN64
    put64(opt + 24, 0x180000000ULL);
    put32(opt + 108, 16);
    uint8_t *dd = opt + 112;
#else
    put32(opt + 28, 0x10000000U);
    put32(opt + 92, 16);
    uint8_t *dd = opt + 96;
#endif
    put32(dd + 16, 0x1000);
    put32(dd + 20, 0x200);

    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".rsrc\0\0\0", 8);
    put32(sh + 8, 0x200);
    put32(sh + 12, 0x1000);
    put32(sh + 16, 0x200);
    put32(sh + 20, 0x200);
    put32(sh + 36, 0x40000040u);

    uint8_t *r = img + 0x200;
    put16(r + 0x00 + 14, 1);
    put32(r + 0x10, 10); put32(r + 0x14, 0x80000018u);
    put16(r + 0x18 + 14, 1);
    put32(r + 0x28, 42); put32(r + 0x2C, 0x80000030u);
    put16(r + 0x30 + 14, 1);
    put32(r + 0x40, 0x0409); put32(r + 0x44, 0x00000048u);
    put32(r + 0x48, 0x1060); put32(r + 0x4C, 4);
    memcpy(r + 0x60, "TEST", 4);

    return write_all(path, img, sizeof img);
}

static void test_h15e_6_res_dir(const char *dir_path)
{
    char pe_path[MAX_PATH];
    snprintf(pe_path, sizeof pe_path, "%s\\h15e_rsrc.dll", dir_path);
    CHECK(write_rsrc_pe(pe_path), "H15E-6: failed to write synthetic rsrc PE");

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LdrResFindResourceDirectory_t pResDir =
        (LdrResFindResourceDirectory_t)(void *)GetProcAddress(ntdll, "LdrResFindResourceDirectory");
    CHECK(pResDir != NULL, "H15E-6: missing LdrResFindResourceDirectory");
    if (!pResDir) { DeleteFileA(pe_path); return; }

    HMODULE hres = LoadLibraryExA(pe_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hres != NULL, "H15E-6: LoadLibraryExA(DATAFILE) failed err=%lu", GetLastError());
    if (!hres) { DeleteFileA(pe_path); return; }

    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H15E-6: VirtualAlloc failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H15E-6: VirtualProtect failed");

    /* 6a: 2-WCHAR (4-byte) CultureName buffer right before PAGE_NOACCESS page.
     * Buggy code treated arg5 as SIZE_T* (8 bytes on x64 -> AV; 4 bytes on i386 -> clobbers tail[1] & ignores clen). */
    WCHAR *tail = (WCHAR *)(pages + 0x1000 - 4);
    tail[0] = 0x1111;
    tail[1] = 0x2222;
    ULONG clen = 2;
    void *dir = NULL;
    NTSTATUS st = pResDir(hres, 10, 0, &dir, tail, &clen, 0);
    CHECK(st == STATUS_SUCCESS && dir != NULL,
          "H15E-6a: tail WCHAR[2] failed st=0x%08lx dir=%p", (unsigned long)st, dir);
    CHECK(tail[0] == 0 && tail[1] == 0x2222,
          "H15E-6a: CultureName write wrong tail[0]=0x%04x tail[1]=0x%04x", tail[0], tail[1]);
    CHECK(clen == 0, "H15E-6a: CultureNameLength not zeroed (%lu)", (unsigned long)clen);

    /* 6b: culture != NULL pointing to PAGE_NOACCESS with *culture_len == 0 -> must not touch culture. */
    dir = NULL;
    clen = 0;
    st = pResDir(hres, 10, 0, &dir, (WCHAR *)(pages + 0x1000), &clen, 0);
    CHECK(st == STATUS_SUCCESS && dir != NULL && clen == 0,
          "H15E-6b: cap=0 touched PAGE_NOACCESS st=0x%08lx dir=%p clen=%lu",
          (unsigned long)st, dir, (unsigned long)clen);

    /* 6c: bad culture_len pointer -> must probe arg6 and return STATUS_ACCESS_VIOLATION. */
    dir = (void *)(uintptr_t)0x1234;
    st = pResDir(hres, 10, 0, &dir, NULL, (ULONG *)(pages + 0x1000), 0);
    CHECK(st == STATUS_ACCESS_VIOLATION && dir == (void *)(uintptr_t)0x1234,
          "H15E-6c: bad culture_len st=0x%08lx dir=%p", (unsigned long)st, dir);

    /* 6d: bad culture pointer with *culture_len > 0 -> STATUS_ACCESS_VIOLATION without clobbering dir/clen. */
    dir = (void *)(uintptr_t)0x5678;
    clen = 4;
    st = pResDir(hres, 10, 0, &dir, (WCHAR *)(pages + 0x1000), &clen, 0);
    CHECK(st == STATUS_ACCESS_VIOLATION && dir == (void *)(uintptr_t)0x5678 && clen == 4,
          "H15E-6d: bad culture st=0x%08lx dir=%p clen=%lu", (unsigned long)st, dir, (unsigned long)clen);

    /* 6e: culture != NULL with culture_len == NULL -> succeeds without touching culture. */
    WCHAR cbuf[2] = { 0x1111, 0x2222 };
    dir = NULL;
    st = pResDir(hres, 10, 0, &dir, cbuf, NULL, 0);
    CHECK(st == STATUS_SUCCESS && dir != NULL && cbuf[0] == 0x1111 && cbuf[1] == 0x2222,
          "H15E-6e: NULL culture_len st=0x%08lx dir=%p cbuf={0x%04x,0x%04x}",
          (unsigned long)st, dir, cbuf[0], cbuf[1]);

    /* 6f: dll == NULL -> STATUS_INVALID_PARAMETER, zeroes valid outputs. */
    cbuf[0] = 0x1111; cbuf[1] = 0x2222;
    dir = (void *)(uintptr_t)0x9ABC;
    clen = 2;
    st = pResDir(NULL, 10, 0, &dir, cbuf, &clen, 0);
    CHECK(st == STATUS_INVALID_PARAMETER && dir == NULL && clen == 0 && cbuf[0] == 0 && cbuf[1] == 0x2222,
          "H15E-6f: NULL dll st=0x%08lx dir=%p clen=%lu cbuf={0x%04x,0x%04x}",
          (unsigned long)st, dir, (unsigned long)clen, cbuf[0], cbuf[1]);

    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(hres);
    DeleteFileA(pe_path);
}

/* ------------------------------------------------------------------ H15E-7: CompareStringOrdinal len == 0 */

static void test_h15e_7_compare_ordinal(void)
{
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H15E-7: VirtualAlloc failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H15E-7: VirtualProtect failed");
    const WCHAR *closed = (const WCHAR *)(pages + 0x1000);
    const WCHAR *x = L"x";

    /* Recorded Win11 26100 (RTD-8 / run24 sweep371): len == 0 never touches non-NULL pointer & keeps LastError. */
    SetLastError(0x12345);
    int r = CompareStringOrdinal(x, 1, closed, 0, FALSE);
    CHECK(r == CSTR_GREATER_THAN && GetLastError() == 0x12345,
          "H15E-7a: (x,1,closed,0) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0x12345);
    r = CompareStringOrdinal(closed, 0, x, 1, FALSE);
    CHECK(r == CSTR_LESS_THAN && GetLastError() == 0x12345,
          "H15E-7b: (closed,0,x,1) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0x12345);
    r = CompareStringOrdinal(closed, 0, closed, 0, FALSE);
    CHECK(r == CSTR_EQUAL && GetLastError() == 0x12345,
          "H15E-7c: (closed,0,closed,0) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0x12345);
    r = CompareStringOrdinal(L"", 0, closed, 0, TRUE);
    CHECK(r == CSTR_EQUAL && GetLastError() == 0x12345,
          "H15E-7d: (empty,0,closed,0,TRUE) got r=%d gle=%lu", r, GetLastError());

    /* NULL is still rejected even when len == 0. */
    SetLastError(0);
    r = CompareStringOrdinal(NULL, 0, x, 1, FALSE);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7e: (NULL,0,x,1) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0);
    r = CompareStringOrdinal(x, 1, NULL, 0, FALSE);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7f: (x,1,NULL,0) got r=%d gle=%lu", r, GetLastError());

    /* Non-zero or -1 length on unreadable pointer must still fail safely. */
    SetLastError(0);
    r = CompareStringOrdinal(x, 1, closed, 1, FALSE);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7g: (x,1,closed,1) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0);
    r = CompareStringOrdinal(x, 1, closed, -1, FALSE);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7h: (x,1,closed,-1) got r=%d gle=%lu", r, GetLastError());

    SetLastError(0);
    r = CompareStringOrdinal(L"abc", -2, L"abc", 3, FALSE);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7i: len=-2 got r=%d gle=%lu", r, GetLastError());

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ H15E-8: LdrUnlockLoaderLock */

typedef NTSTATUS (WINAPI *LdrLockLoaderLock_t)(ULONG flags, ULONG *disp, ULONG_PTR *cookie);
typedef NTSTATUS (WINAPI *LdrUnlockLoaderLock_t)(ULONG flags, ULONG_PTR cookie);

static LdrLockLoaderLock_t g_pLdrLock;
static LdrUnlockLoaderLock_t g_pLdrUnlock;
static ULONG_PTR g_outer_cookie;
static ULONG_PTR g_leaked_cookie;
static int g_attach_seen;
static int g_detach_seen;
static int g_leak_mode;

static BOOL WINAPI h15e8_dllmain_cb(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_attach_seen++;
        if (g_leak_mode) {
            ULONG disp = 0;
            NTSTATUS st = g_pLdrLock(0, &disp, &g_leaked_cookie);
            CHECK(st == STATUS_SUCCESS && disp == 1 && g_leaked_cookie != 0 && g_leaked_cookie != g_outer_cookie,
                  "H15E-8(leak): inner LdrLockLoaderLock failed st=0x%08lx disp=%lu k=%p",
                  (unsigned long)st, (unsigned long)disp, (void *)g_leaked_cookie);
            return TRUE;
        }
        /* Attempting to unlock the caller's outer cookie inside DllMain must fail. */
        NTSTATUS st = g_pLdrUnlock(0, g_outer_cookie);
        CHECK(st == STATUS_INVALID_PARAMETER_2,
              "H15E-8(attach): unlocking outer cookie returned 0x%08lx expected 0xC00000F0",
              (unsigned long)st);

        /* Nested LdrLockLoaderLock inside DllMain must work and unlock in LIFO order only. */
        ULONG disp = 0;
        ULONG_PTR k_inner = 0;
        st = g_pLdrLock(0, &disp, &k_inner);
        CHECK(st == STATUS_SUCCESS && disp == 1 && k_inner != 0 && k_inner != g_outer_cookie,
              "H15E-8(attach): inner LdrLockLoaderLock failed st=0x%08lx disp=%lu",
              (unsigned long)st, (unsigned long)disp);
        CHECK(g_pLdrUnlock(0, g_outer_cookie) == STATUS_INVALID_PARAMETER_2,
              "H15E-8(attach): outer cookie unlocked while inner held");
        CHECK(g_pLdrUnlock(0, k_inner) == STATUS_SUCCESS,
              "H15E-8(attach): inner cookie unlock failed");
        CHECK(g_pLdrUnlock(0, g_outer_cookie) == STATUS_INVALID_PARAMETER_2,
              "H15E-8(attach): outer cookie unlocked after inner release");
        CHECK(g_pLdrUnlock(0, 0) == STATUS_SUCCESS,
              "H15E-8(attach): zero cookie unlock failed");
    } else if (reason == DLL_PROCESS_DETACH) {
        g_detach_seen++;
        if (!g_leak_mode && g_outer_cookie) {
            NTSTATUS st = g_pLdrUnlock(0, g_outer_cookie);
            CHECK(st == STATUS_INVALID_PARAMETER_2,
                  "H15E-8(detach): unlocking outer cookie returned 0x%08lx expected 0xC00000F0",
                  (unsigned long)st);
        }
    }
    return TRUE;
}

static BOOL write_dllmain_pe(const char *path, void *cb_addr)
{
    uint8_t img[0x400];
    memset(img, 0, sizeof img);

    img[0] = 'M'; img[1] = 'Z';
    put32(img + 0x3C, 0x80);

    uint8_t *nt = img + 0x80;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    const uint16_t mach = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B, chars = 0x2022;
#else
    const uint16_t mach = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B, chars = 0x2102;
#endif
    put16(nt + 4, mach);
    put16(nt + 6, 1);
    put16(nt + 20, opt_sz);
    put16(nt + 22, chars);

    uint8_t *opt = nt + 24;
    put16(opt + 0, opt_magic);
    put32(opt + 16, 0x1000); /* AddressOfEntryPoint */
    put32(opt + 32, 0x1000);
    put32(opt + 36, 0x200);
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x2000);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3);
    put16(opt + 70, 0x0140);
#ifdef _WIN64
    put64(opt + 24, 0x180000000ULL);
    put32(opt + 108, 16);
#else
    put32(opt + 28, 0x10000000U);
    put32(opt + 92, 16);
#endif

    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".text\0\0\0", 8);
    put32(sh + 8, 0x100);
    put32(sh + 12, 0x1000);
    put32(sh + 16, 0x200);
    put32(sh + 20, 0x200);
    put32(sh + 36, 0x60000020u); /* CNT_CODE | MEM_EXECUTE | MEM_READ */

    uint8_t *code = img + 0x200;
#ifdef _WIN64
    /* movabs rax, cb_addr; jmp rax */
    code[0] = 0x48; code[1] = 0xB8;
    put64(code + 2, (uint64_t)(uintptr_t)cb_addr);
    code[10] = 0xFF; code[11] = 0xE0;
#else
    /* mov eax, cb_addr; jmp eax */
    code[0] = 0xB8;
    put32(code + 1, (uint32_t)(uintptr_t)cb_addr);
    code[5] = 0xFF; code[6] = 0xE0;
#endif
    return write_all(path, img, sizeof img);
}

static volatile LONG g_race_stop;
static volatile LONG g_race_bad;
static volatile ULONG_PTR g_race_cookie;

static DWORD WINAPI h15e8_race_worker(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        ULONG_PTR ck = g_race_cookie;
        if (ck) {
            NTSTATUS st = g_pLdrUnlock(0, ck);
            if (st != STATUS_INVALID_PARAMETER_2)
                InterlockedIncrement(&g_race_bad);
        }
        SwitchToThread();
    }
    return 0;
}

static void test_h15e_8_loader_lock(const char *dir_path)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_pLdrLock = (LdrLockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    g_pLdrUnlock = (LdrUnlockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    CHECK(g_pLdrLock && g_pLdrUnlock, "H15E-8: missing LdrLock/UnlockLoaderLock");
    if (!g_pLdrLock || !g_pLdrUnlock) return;

    char dll1[MAX_PATH], dll2[MAX_PATH];
    snprintf(dll1, sizeof dll1, "%s\\h15e_dm1.dll", dir_path);
    snprintf(dll2, sizeof dll2, "%s\\h15e_dm2.dll", dir_path);
    CHECK(write_dllmain_pe(dll1, (void *)(uintptr_t)h15e8_dllmain_cb), "H15E-8: write dll1 failed");
    CHECK(write_dllmain_pe(dll2, (void *)(uintptr_t)h15e8_dllmain_cb), "H15E-8: write dll2 failed");

    /* Part A: outer cookie held across LoadLibrary + FreeLibrary */
    g_leak_mode = 0;
    g_attach_seen = 0;
    g_detach_seen = 0;
    ULONG disp = 0;
    g_outer_cookie = 0;
    NTSTATUS st = g_pLdrLock(0, &disp, &g_outer_cookie);
    CHECK(st == STATUS_SUCCESS && disp == 1 && g_outer_cookie != 0,
          "H15E-8: outer LdrLockLoaderLock failed st=0x%08lx", (unsigned long)st);

    HMODULE h1 = LoadLibraryA(dll1);
    CHECK(h1 != NULL && g_attach_seen == 1,
          "H15E-8: LoadLibraryA(dll1) failed h=%p attach=%d gle=%lu", (void *)h1, g_attach_seen, GetLastError());
    if (h1) {
        CHECK(FreeLibrary(h1) && g_detach_seen == 1,
              "H15E-8: FreeLibrary(dll1) failed detach=%d gle=%lu", g_detach_seen, GetLastError());
    }
    st = g_pLdrUnlock(0, g_outer_cookie);
    CHECK(st == STATUS_SUCCESS, "H15E-8: outer unlock after Load/Free failed st=0x%08lx", (unsigned long)st);
    st = g_pLdrUnlock(0, g_outer_cookie);
    CHECK(st == STATUS_INVALID_PARAMETER_2,
          "H15E-8: double outer unlock returned 0x%08lx", (unsigned long)st);

    /* Part B: DllMain acquires a cookie and leaves it held across return */
    g_leak_mode = 1;
    g_leaked_cookie = 0;
    g_attach_seen = 0;
    g_outer_cookie = 0;
    st = g_pLdrLock(0, &disp, &g_outer_cookie);
    CHECK(st == STATUS_SUCCESS && g_outer_cookie != 0, "H15E-8(leak): outer lock failed");
    HMODULE h2 = LoadLibraryA(dll2);
    CHECK(h2 != NULL && g_attach_seen == 1 && g_leaked_cookie != 0,
          "H15E-8(leak): LoadLibraryA(dll2) failed h=%p attach=%d", (void *)h2, g_attach_seen);
    CHECK(g_pLdrUnlock(0, g_outer_cookie) == STATUS_INVALID_PARAMETER_2,
          "H15E-8(leak): outer unlocked before leaked inner");
    CHECK(g_pLdrUnlock(0, g_leaked_cookie) == STATUS_SUCCESS,
          "H15E-8(leak): leaked inner unlock failed");
    CHECK(g_pLdrUnlock(0, g_outer_cookie) == STATUS_SUCCESS,
          "H15E-8(leak): outer unlock after leaked inner failed");
    g_outer_cookie = 0;
    if (h2) CHECK(FreeLibrary(h2), "H15E-8(leak): FreeLibrary(dll2) failed");

    /* Part C: concurrent cross-thread LdrUnlockLoaderLock stress */
    g_race_stop = 0;
    g_race_bad = 0;
    g_race_cookie = 1;
    HANDLE wt = CreateThread(NULL, 0, h15e8_race_worker, NULL, 0, NULL);
    CHECK(wt != NULL, "H15E-8(race): CreateThread failed");
    if (wt) {
        for (int i = 0; i < 200; i++) {
            ULONG_PTR k = 0;
            if (g_pLdrLock(0, &disp, &k) == STATUS_SUCCESS) {
                g_race_cookie = k;
                if ((i & 7) == 0) SwitchToThread();
                CHECK(g_pLdrUnlock(0, k) == STATUS_SUCCESS, "H15E-8(race): owner unlock failed at %d", i);
            }
        }
        InterlockedExchange(&g_race_stop, 1);
        WaitForSingleObject(wt, 5000);
        CloseHandle(wt);
        CHECK(g_race_bad == 0, "H15E-8(race): non-owner unlock succeeded %ld times", g_race_bad);
    }

    DeleteFileA(dll1);
    DeleteFileA(dll2);
}

/* ------------------------------------------------------------------ H15E-9: tls_register backfill_oom */

static BOOL write_tls_pe(const char *path, uint32_t id, uint32_t zero_fill)
{
    uint8_t buf[0x800];
    memset(buf, 0, sizeof buf);
#ifdef _WIN64
    const int is64 = 1;
    const uint16_t mach = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B;
    const uint32_t dd_off = 0x70, tls_sz = 40;
    const uint64_t img_base = 0x181000000ULL + ((uint64_t)id << 16);
    const uint16_t rel_type = 10 << 12; /* IMAGE_REL_BASED_DIR64 */
#else
    const int is64 = 0;
    const uint16_t mach = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B;
    const uint32_t dd_off = 0x60, tls_sz = 24;
    const uint64_t img_base = 0x22000000ULL + ((uint64_t)id << 16);
    const uint16_t rel_type = 3 << 12; /* IMAGE_REL_BASED_HIGHLOW */
#endif
    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3C, 0x80);
    uint8_t *nt = buf + 0x80;
    memcpy(nt, "PE\0\0", 4);
    put16(nt + 4, mach);
    put16(nt + 6, 3);
    put16(nt + 20, opt_sz);
    put16(nt + 22, 0x2022);

    uint8_t *opt = nt + 24;
    put16(opt + 0, opt_magic);
    if (is64) put64(opt + 24, img_base);
    else put32(opt + 28, (uint32_t)img_base);
    put32(opt + 32, 0x1000);
    put32(opt + 36, 0x200);
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x4000);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3);
    put16(opt + 70, 0x0140);
    put32(opt + (is64 ? 108 : 92), 16);

    put32(opt + dd_off + 0, 0x1040); put32(opt + dd_off + 4, 0x80);   /* Export */
    put32(opt + dd_off + 40, 0x3000); put32(opt + dd_off + 44, 16);   /* Reloc */
    put32(opt + dd_off + 72, 0x1000); put32(opt + dd_off + 76, tls_sz); /* TLS */

    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".rdata", 6);
    put32(sh + 8, 0x100); put32(sh + 12, 0x1000); put32(sh + 16, 0x200); put32(sh + 20, 0x200);
    put32(sh + 36, 0x40000040u);
    sh += 40;
    memcpy(sh, ".data", 5);
    put32(sh + 8, 0x100); put32(sh + 12, 0x2000); put32(sh + 16, 0x200); put32(sh + 20, 0x400);
    put32(sh + 36, 0xC0000040u);
    sh += 40;
    memcpy(sh, ".reloc", 6);
    put32(sh + 8, 0x100); put32(sh + 12, 0x3000); put32(sh + 16, 0x200); put32(sh + 20, 0x600);
    put32(sh + 36, 0x42000040u);

    uint8_t *td = buf + 0x200;
    if (is64) {
        put64(td + 0, img_base + 0x2000);
        put64(td + 8, img_base + 0x2010);
        put64(td + 16, img_base + 0x2020);
        put64(td + 24, 0);
        put32(td + 32, zero_fill);
    } else {
        put32(td + 0, (uint32_t)(img_base + 0x2000));
        put32(td + 4, (uint32_t)(img_base + 0x2010));
        put32(td + 8, (uint32_t)(img_base + 0x2020));
        put32(td + 12, 0);
        put32(td + 16, zero_fill);
    }

    uint8_t *ed = buf + 0x240;
    put32(ed + 12, 0x1090);
    put32(ed + 16, 1);
    put32(ed + 20, 1);
    put32(ed + 24, 1);
    put32(ed + 28, 0x1070);
    put32(ed + 32, 0x1078);
    put32(ed + 36, 0x1080);
    put32(ed + 0x30, 0x2020);
    put32(ed + 0x38, 0x10A0);
    put16(ed + 0x40, 0);
    strcpy((char *)(ed + 0x50), "h15e_tls.dll");
    strcpy((char *)(ed + 0x60), "TlsIndex");

    uint8_t *dt = buf + 0x400;
    put32(dt + 0x00, 0x77000000u + id);
    put32(dt + 0x04, 0xDEADBEEFu);
    put32(dt + 0x20, 0xFFFFFFFFu);

    uint8_t *rl = buf + 0x600;
    put32(rl + 0, 0x1000);
    put32(rl + 4, 16);
    put16(rl + 8, rel_type | 0);
    put16(rl + 10, rel_type | (is64 ? 8 : 4));
    put16(rl + 12, rel_type | (is64 ? 16 : 8));
    put16(rl + 14, 0);

    return write_all(path, buf, sizeof buf);
}

static HANDLE g_tls_ready_sem;
static HANDLE g_tls_exit_ev;

static DWORD WINAPI h15e9_parked_thread(LPVOID arg)
{
    (void)arg;
    ReleaseSemaphore(g_tls_ready_sem, 1, NULL);
    WaitForSingleObject(g_tls_exit_ev, 10000);
    return 0;
}

static void **read_teb_tls_array(void)
{
#ifdef _WIN64
    void **arr;
    __asm__ volatile ("mov %%gs:0x58, %0" : "=r"(arr));
    return arr;
#else
    void **arr;
    __asm__ volatile ("mov %%fs:0x2c, %0" : "=r"(arr));
    return arr;
#endif
}

static void test_h15e_9_tls_backfill_oom(const char *dir_path)
{
    enum { NTHR = 70 }; /* > 64 stack batch size so rollback exercises multiple batches */
    HANDLE thr[NTHR];
    g_tls_ready_sem = CreateSemaphoreA(NULL, 0, NTHR, NULL);
    g_tls_exit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    int created = 0;
    for (int i = 0; i < NTHR; i++) {
        thr[i] = CreateThread(NULL, 65536, h15e9_parked_thread, NULL, 0, NULL);
        if (thr[i]) created++;
    }
    CHECK(created == NTHR, "H15E-9: created only %d/%d threads", created, NTHR);
    for (int i = 0; i < created; i++) WaitForSingleObject(g_tls_ready_sem, 5000);

    char p_ok[MAX_PATH], p_oom[MAX_PATH], p_after[MAX_PATH];
    snprintf(p_ok, sizeof p_ok, "%s\\h15e_tls_ok.dll", dir_path);
    snprintf(p_oom, sizeof p_oom, "%s\\h15e_tls_oom.dll", dir_path);
    snprintf(p_after, sizeof p_after, "%s\\h15e_tls_after.dll", dir_path);
    CHECK(write_tls_pe(p_ok, 1, 32), "H15E-9: write ok dll failed");
    CHECK(write_tls_pe(p_oom, 2, 32), "H15E-9: write oom dll failed");
    CHECK(write_tls_pe(p_after, 3, 32), "H15E-9: write after dll failed");

    HMODULE h_ok = LoadLibraryA(p_ok);
    CHECK(h_ok != NULL, "H15E-9: LoadLibraryA(ok) failed gle=%lu", GetLastError());
    DWORD idx_ok = 0xFFFFFFFFu;
    if (h_ok) {
        DWORD *pi = (DWORD *)(void *)GetProcAddress(h_ok, "TlsIndex");
        CHECK(pi != NULL, "H15E-9: missing TlsIndex in ok dll");
        if (pi) idx_ok = *pi;
        CHECK(idx_ok >= 1 && idx_ok < 1024, "H15E-9: bad idx_ok=%lu", (unsigned long)idx_ok);
    }

    /* Triggers backfill_oom after all >=71 live threads receive blocks for this slot. */
    SetLastError(0);
    HMODULE h_oom = LoadLibraryA(p_oom);
    DWORD oom_err = GetLastError();
    CHECK(h_oom == NULL && oom_err == ERROR_NOT_ENOUGH_MEMORY,
          "H15E-9: LoadLibraryA(oom) expected NULL/ERROR_NOT_ENOUGH_MEMORY got h=%p gle=%lu",
          (void *)h_oom, (unsigned long)oom_err);
    if (h_oom) FreeLibrary(h_oom);

    /* Rolled-back slot must be NULL on this thread and reused cleanly by the next TLS DLL. */
    HMODULE h_after = LoadLibraryA(p_after);
    CHECK(h_after != NULL, "H15E-9: LoadLibraryA(after) failed gle=%lu", GetLastError());
    if (h_after) {
        DWORD *pi = (DWORD *)(void *)GetProcAddress(h_after, "TlsIndex");
        DWORD idx_after = pi ? *pi : 0xFFFFFFFFu;
        CHECK(idx_after == idx_ok + 1,
              "H15E-9: expected rolled-back slot %lu to be reused, got %lu",
              (unsigned long)(idx_ok + 1), (unsigned long)idx_after);
        void **arr = read_teb_tls_array();
        CHECK(arr && arr[idx_ok] && *(uint32_t *)arr[idx_ok] == 0x77000001u,
              "H15E-9: ok TLS block corrupted after rollback");
        CHECK(arr && arr[idx_after] && *(uint32_t *)arr[idx_after] == 0x77000003u,
              "H15E-9: after TLS block wrong");
    }

#ifndef _WIN64
    /* Natural i386 overflow OOM without hook (want > SIZE_MAX). */
    char p_big[MAX_PATH];
    snprintf(p_big, sizeof p_big, "%s\\h15e_tls_big.dll", dir_path);
    CHECK(write_tls_pe(p_big, 4, 0xFFFFFFF0u), "H15E-9: write big dll failed");
    SetLastError(0);
    HMODULE h_big = LoadLibraryA(p_big);
    CHECK(h_big == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "H15E-9(i386 natural OOM): got h=%p gle=%lu", (void *)h_big, GetLastError());
    if (h_big) FreeLibrary(h_big);
    DeleteFileA(p_big);
#endif

    SetEvent(g_tls_exit_ev);
    for (int i = 0; i < created; i++) {
        WaitForSingleObject(thr[i], 5000);
        CloseHandle(thr[i]);
    }
    CloseHandle(g_tls_ready_sem);
    CloseHandle(g_tls_exit_ev);

    if (h_after) FreeLibrary(h_after);
    if (h_ok) FreeLibrary(h_ok);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "H15E-9: process heap damaged after TLS rollback");

    DeleteFileA(p_ok);
    DeleteFileA(p_oom);
    DeleteFileA(p_after);
}

int main(void)
{
    char tmp_dir[MAX_PATH], sub_dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp_dir, tmp_dir);
    CHECK(n > 0 && n < sizeof tmp_dir - 32, "GetTempPathA failed");
    snprintf(sub_dir, sizeof sub_dir, "%sh15e_ldr_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(sub_dir, NULL);

    test_h15e_6_res_dir(sub_dir);
    test_h15e_7_compare_ordinal();
    test_h15e_8_loader_lock(sub_dir);
    test_h15e_9_tls_backfill_oom(sub_dir);

    RemoveDirectoryA(sub_dir);

    if (g_fail) {
        fprintf(stderr, "TEST_H15E_LDR_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H15E_LDR_1440 OK\n");
    return 0;
}
