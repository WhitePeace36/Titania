/*
 * Focused dual-arch regression test for Bug Hunt 89 P2 perf3 (w-h89-p2-perf3):
 *   - H89-PRF-08 (src/file.cpp): CreateFileW/A/2, GetFileInformationByHandle, GetFileTime
 *   - H89-PRF-08 (src/file_path.cpp): FindNextFileW/A, GetFileAttributesW/A, GetFileAttributesExA
 *   - H89-PRF-09 (src/ntdll.cpp): NtQueryObject, NtDuplicateObject
 *   - H89-PRF-09 (src/ws2_32_sock.cpp): closesocket
 * Verifies x64 XMM6-15 callee-saved register preservation + Win11 behavioral/error parity.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

typedef struct {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} MY_CREATEFILE2_EP;
typedef HANDLE (WINAPI *pfn_CreateFile2)(LPCWSTR, DWORD, DWORD, DWORD, MY_CREATEFILE2_EP *);

typedef LONG (WINAPI *pfn_NtQueryObject)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);

typedef UINT_PTR MY_SOCKET;
#define MY_INVALID_SOCKET ((MY_SOCKET)(~0))
#define MY_SOCKET_ERROR (-1)
typedef int (WINAPI *pfn_WSAStartup)(WORD, void *);
typedef int (WINAPI *pfn_WSACleanup)(void);
typedef int (WINAPI *pfn_WSAGetLastError)(void);
typedef MY_SOCKET (WINAPI *pfn_socket)(int, int, int);
typedef int (WINAPI *pfn_closesocket)(MY_SOCKET);

static void test_file_and_path(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateFile2 pCreateFile2 = (pfn_CreateFile2)GetProcAddress(k32, "CreateFile2");
    CHECK(pCreateFile2 != NULL, "GetProcAddress(CreateFile2)");

    char dir_a[MAX_PATH];
    WCHAR dir_w[MAX_PATH];
    DWORD tlen = GetTempPathA(MAX_PATH - 40, dir_a);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathA");
    snprintf(dir_a + tlen, sizeof(dir_a) - tlen, "h89_p2_perf3_%lu", (unsigned long)GetCurrentProcessId());
    MultiByteToWideChar(CP_ACP, 0, dir_a, -1, dir_w, MAX_PATH);
    CreateDirectoryW(dir_w, NULL);

    char f1_a[MAX_PATH], f2_a[MAX_PATH], f3_a[MAX_PATH];
    WCHAR f1_w[MAX_PATH], f2_w[MAX_PATH], f3_w[MAX_PATH];
    snprintf(f1_a, sizeof(f1_a), "%s\\alpha.txt", dir_a);
    snprintf(f2_a, sizeof(f2_a), "%s\\beta.txt", dir_a);
    snprintf(f3_a, sizeof(f3_a), "%s\\gamma.txt", dir_a);
    MultiByteToWideChar(CP_ACP, 0, f1_a, -1, f1_w, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, f2_a, -1, f2_w, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, f3_a, -1, f3_w, MAX_PATH);

    /* CreateFileW/A/2 fast-path invalid parameter & empty/NULL path checks */
    HANDLE h;
    XMM_GUARD_BEGIN();
    h = CreateFileW(f1_w, GENERIC_READ, FILE_SHARE_READ, NULL, 0, 0, NULL);
    XMM_GUARD_END("CreateFileW bad disp");
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateFileW disp=0");

    XMM_GUARD_BEGIN();
    h = CreateFileW(L"", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    XMM_GUARD_END("CreateFileW empty");
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFileW empty");

    XMM_GUARD_BEGIN();
    h = CreateFileA(f1_a, GENERIC_READ, FILE_SHARE_READ, NULL, 6, 0, NULL);
    XMM_GUARD_END("CreateFileA bad disp");
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateFileA disp=6");

    XMM_GUARD_BEGIN();
    h = CreateFileA(NULL, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    XMM_GUARD_END("CreateFileA NULL");
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFileA NULL");

    if (pCreateFile2) {
        XMM_GUARD_BEGIN();
        h = pCreateFile2(f3_w, GENERIC_READ, FILE_SHARE_READ, 0, NULL);
        XMM_GUARD_END("CreateFile2 bad disp");
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateFile2 disp=0");

        XMM_GUARD_BEGIN();
        h = pCreateFile2(L"", GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, NULL);
        XMM_GUARD_END("CreateFile2 empty");
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFile2 empty");

        MY_CREATEFILE2_EP bad_ep;
        memset(&bad_ep, 0, sizeof(bad_ep));
        bad_ep.dwSize = 4;
        XMM_GUARD_BEGIN();
        h = pCreateFile2(f3_w, GENERIC_WRITE, FILE_SHARE_READ, CREATE_ALWAYS, &bad_ep);
        XMM_GUARD_END("CreateFile2 bad ep size");
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateFile2 bad ep");
    }

    /* Create 3 files via CreateFileW, CreateFileA, CreateFile2 */
    HANDLE h1 = INVALID_HANDLE_VALUE, h2 = INVALID_HANDLE_VALUE, h3 = INVALID_HANDLE_VALUE;
    XMM_GUARD_BEGIN();
    h1 = CreateFileW(f1_w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    XMM_GUARD_END("CreateFileW valid");
    CHECK(h1 != INVALID_HANDLE_VALUE, "CreateFileW valid");
    DWORD wr = 0;
    const char payload[] = "hello-h89-perf3";
    CHECK(WriteFile(h1, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL) && wr == sizeof(payload) - 1, "WriteFile h1");

    XMM_GUARD_BEGIN();
    h2 = CreateFileA(f2_a, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    XMM_GUARD_END("CreateFileA valid");
    CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFileA valid");
    CloseHandle(h2);

    if (pCreateFile2) {
        MY_CREATEFILE2_EP ep;
        memset(&ep, 0, sizeof(ep));
        ep.dwSize = sizeof(ep);
        ep.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
        XMM_GUARD_BEGIN();
        h3 = pCreateFile2(f3_w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_ALWAYS, &ep);
        XMM_GUARD_END("CreateFile2 valid");
        CHECK(h3 != INVALID_HANDLE_VALUE, "CreateFile2 valid");
        CloseHandle(h3);
    }

    /* GetFileTime: fast path (c == NULL) vs slow path (c != NULL) + invalid/RO output checks */
    FILETIME ft_c = { 0, 0 }, ft_a_slow = { 0, 0 }, ft_w_slow = { 0, 0 };
    FILETIME ft_a_fast = { 0, 0 }, ft_w_fast = { 0, 0 };
    BOOL ok;
    XMM_GUARD_BEGIN();
    ok = GetFileTime(h1, &ft_c, &ft_a_slow, &ft_w_slow);
    XMM_GUARD_END("GetFileTime slow");
    CHECK(ok && (ft_c.dwLowDateTime || ft_c.dwHighDateTime) && (ft_w_slow.dwLowDateTime || ft_w_slow.dwHighDateTime), "GetFileTime slow");

    XMM_GUARD_BEGIN();
    ok = GetFileTime(h1, NULL, &ft_a_fast, &ft_w_fast);
    XMM_GUARD_END("GetFileTime fast");
    CHECK(ok && memcmp(&ft_a_fast, &ft_a_slow, sizeof(FILETIME)) == 0 && memcmp(&ft_w_fast, &ft_w_slow, sizeof(FILETIME)) == 0,
          "GetFileTime fast matches slow");

    XMM_GUARD_BEGIN();
    ok = GetFileTime(h1, NULL, NULL, NULL);
    XMM_GUARD_END("GetFileTime all-NULL");
    CHECK(ok, "GetFileTime all-NULL");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO");
    if (ro_page) {
        FILETIME sentinel = { 0x12345678u, 0x9abcdef0u };
        XMM_GUARD_BEGIN();
        ok = GetFileTime(h1, NULL, &sentinel, (FILETIME *)ro_page);
        XMM_GUARD_END("GetFileTime fast RO w");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetFileTime fast RO w fails NOACCESS");
        CHECK(sentinel.dwLowDateTime == 0x12345678u && sentinel.dwHighDateTime == 0x9abcdef0u,
              "GetFileTime fast RO w does not clobber a");
    }

    XMM_GUARD_BEGIN();
    ok = GetFileTime(INVALID_HANDLE_VALUE, NULL, &ft_a_fast, &ft_w_fast);
    XMM_GUARD_END("GetFileTime invalid handle");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "GetFileTime invalid handle");

    /* GetFileInformationByHandle */
    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0, sizeof(fi));
    XMM_GUARD_BEGIN();
    ok = GetFileInformationByHandle(h1, &fi);
    XMM_GUARD_END("GetFileInformationByHandle valid");
    CHECK(ok && fi.nFileSizeLow == sizeof(payload) - 1 && fi.nFileSizeHigh == 0 &&
          memcmp(&fi.ftLastWriteTime, &ft_w_fast, sizeof(FILETIME)) == 0,
          "GetFileInformationByHandle parity");

    XMM_GUARD_BEGIN();
    ok = GetFileInformationByHandle(INVALID_HANDLE_VALUE, &fi);
    XMM_GUARD_END("GetFileInformationByHandle invalid handle");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "GetFileInformationByHandle invalid handle");

    XMM_GUARD_BEGIN();
    ok = GetFileInformationByHandle(h1, NULL);
    XMM_GUARD_END("GetFileInformationByHandle NULL fi");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetFileInformationByHandle NULL fi");

    CloseHandle(h1);

    /* GetFileAttributesW/A + GetFileAttributesExA */
    DWORD attr_w, attr_a;
    XMM_GUARD_BEGIN();
    attr_w = GetFileAttributesW(NULL);
    XMM_GUARD_END("GetFileAttributesW NULL");
    CHECK(attr_w == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "GetFileAttributesW NULL");

    XMM_GUARD_BEGIN();
    attr_w = GetFileAttributesW(L"");
    XMM_GUARD_END("GetFileAttributesW empty");
    CHECK(attr_w == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "GetFileAttributesW empty");

    XMM_GUARD_BEGIN();
    attr_w = GetFileAttributesW(f1_w);
    XMM_GUARD_END("GetFileAttributesW valid");
    CHECK(attr_w != INVALID_FILE_ATTRIBUTES && !(attr_w & FILE_ATTRIBUTE_DIRECTORY), "GetFileAttributesW valid");

    XMM_GUARD_BEGIN();
    attr_a = GetFileAttributesA(NULL);
    XMM_GUARD_END("GetFileAttributesA NULL");
    CHECK(attr_a == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "GetFileAttributesA NULL");

    XMM_GUARD_BEGIN();
    attr_a = GetFileAttributesA("");
    XMM_GUARD_END("GetFileAttributesA empty");
    CHECK(attr_a == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "GetFileAttributesA empty");

    XMM_GUARD_BEGIN();
    attr_a = GetFileAttributesA(f1_a);
    XMM_GUARD_END("GetFileAttributesA valid");
    CHECK(attr_a == attr_w, "GetFileAttributesA matches W");

    WIN32_FILE_ATTRIBUTE_DATA fad;
    memset(&fad, 0, sizeof(fad));
    XMM_GUARD_BEGIN();
    ok = GetFileAttributesExA(f1_a, 1, &fad);
    XMM_GUARD_END("GetFileAttributesExA bad lvl");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetFileAttributesExA bad lvl");

    XMM_GUARD_BEGIN();
    ok = GetFileAttributesExA("", GetFileExInfoStandard, &fad);
    XMM_GUARD_END("GetFileAttributesExA empty");
    CHECK(!ok && GetLastError() == ERROR_PATH_NOT_FOUND, "GetFileAttributesExA empty");

    XMM_GUARD_BEGIN();
    ok = GetFileAttributesExA(f1_a, GetFileExInfoStandard, &fad);
    XMM_GUARD_END("GetFileAttributesExA valid");
    CHECK(ok && fad.dwFileAttributes == attr_a && fad.nFileSizeLow == sizeof(payload) - 1, "GetFileAttributesExA valid");

    /* FindNextFileW & FindNextFileA directory scan loops + error paths */
    WCHAR pat_w[MAX_PATH];
    char pat_a[MAX_PATH];
    swprintf(pat_w, MAX_PATH, L"%ls\\*.txt", dir_w);
    snprintf(pat_a, sizeof(pat_a), "%s\\*.txt", dir_a);

    WIN32_FIND_DATAW fdw;
    HANDLE hf = FindFirstFileW(pat_w, &fdw);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW");
    if (hf != INVALID_HANDLE_VALUE) {
        int count_w = 1;
        XMM_GUARD_BEGIN();
        ok = FindNextFileW(hf, NULL);
        XMM_GUARD_END("FindNextFileW NULL fd");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "FindNextFileW NULL fd");

        for (;;) {
            XMM_GUARD_BEGIN();
            ok = FindNextFileW(hf, &fdw);
            XMM_GUARD_END("FindNextFileW loop");
            if (!ok) {
                CHECK(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileW EOF");
                break;
            }
            count_w++;
        }
        CHECK(count_w == (pCreateFile2 ? 3 : 2), "FindNextFileW count=%d", count_w);
        FindClose(hf);
    }

    XMM_GUARD_BEGIN();
    ok = FindNextFileW(INVALID_HANDLE_VALUE, &fdw);
    XMM_GUARD_END("FindNextFileW invalid handle");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "FindNextFileW invalid handle");

    WIN32_FIND_DATAA fda;
    hf = FindFirstFileA(pat_a, &fda);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileA");
    if (hf != INVALID_HANDLE_VALUE) {
        int count_a = 1;
        XMM_GUARD_BEGIN();
        ok = FindNextFileA(hf, NULL);
        XMM_GUARD_END("FindNextFileA NULL fd");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "FindNextFileA NULL fd");

        for (;;) {
            XMM_GUARD_BEGIN();
            ok = FindNextFileA(hf, &fda);
            XMM_GUARD_END("FindNextFileA loop");
            if (!ok) {
                CHECK(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileA EOF");
                break;
            }
            count_a++;
        }
        CHECK(count_a == (pCreateFile2 ? 3 : 2), "FindNextFileA count=%d", count_a);
        FindClose(hf);
    }

    XMM_GUARD_BEGIN();
    ok = FindNextFileA(INVALID_HANDLE_VALUE, &fda);
    XMM_GUARD_END("FindNextFileA invalid handle");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "FindNextFileA invalid handle");

    /* Device find handle (FIND_DEVICE_HANDLE) fast path */
    hf = FindFirstFileW(L"NUL", &fdw);
    if (hf != INVALID_HANDLE_VALUE) {
        XMM_GUARD_BEGIN();
        ok = FindNextFileW(hf, &fdw);
        XMM_GUARD_END("FindNextFileW NUL");
        CHECK(!ok && GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileW NUL EOF");
        FindClose(hf);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    DeleteFileW(f1_w);
    DeleteFileW(f2_w);
    DeleteFileW(f3_w);
    RemoveDirectoryW(dir_w);
}

static void test_ntdll_object_apis(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtQueryObject pNtQueryObject = (pfn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    pfn_NtDuplicateObject pNtDuplicateObject = (pfn_NtDuplicateObject)GetProcAddress(nt, "NtDuplicateObject");
    CHECK(pNtQueryObject != NULL && pNtDuplicateObject != NULL, "ntdll exports");
    if (!pNtQueryObject || !pNtDuplicateObject) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO ntdll");

    /* NtQueryObject fast path: pseudo-handles (-1, -2), cls=0 (ObjectBasicInformation) & cls=4 (ObjectHandleFlagInformation) */
    ULONG bi[14];
    ULONG ret = 0;
    LONG st;
    HANDLE pseudos[2] = { GetCurrentProcess(), GetCurrentThread() };
    for (int i = 0; i < 2; i++) {
        memset(bi, 0xCC, sizeof(bi));
        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(pseudos[i], 0, bi, sizeof(bi), &ret);
        XMM_GUARD_END("NtQueryObject pseudo cls=0");
        CHECK(st == 0 && ret == 56 && bi[0] == 0 && bi[1] == 0x1FFFFFu && bi[2] == 1u && bi[3] == 1u,
              "NtQueryObject pseudo[%d] cls=0 st=0x%lx ret=%lu", i, (unsigned long)st, (unsigned long)ret);

        ret = 0xDEADBEEFu;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(pseudos[i], 0, bi, 16, &ret);
        XMM_GUARD_END("NtQueryObject pseudo cls=0 short");
        CHECK(st == (LONG)0xC0000004L /* STATUS_INFO_LENGTH_MISMATCH */, "NtQueryObject pseudo cls=0 short st=0x%lx", (unsigned long)st);

        BYTE hfl[2] = { 0xAA, 0xBB };
        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(pseudos[i], 4, hfl, sizeof(hfl), &ret);
        XMM_GUARD_END("NtQueryObject pseudo cls=4");
        CHECK(st == 0 && ret == 2 && hfl[0] == 0 && hfl[1] == 0,
              "NtQueryObject pseudo[%d] cls=4 st=0x%lx ret=%lu", i, (unsigned long)st, (unsigned long)ret);

        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(pseudos[i], 4, hfl, 1, &ret);
        XMM_GUARD_END("NtQueryObject pseudo cls=4 short");
        CHECK(st == (LONG)0xC0000004L && ret == 2, "NtQueryObject pseudo cls=4 short st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    }

    if (ro_page) {
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(GetCurrentProcess(), 0, ro_page, 56, &ret);
        XMM_GUARD_END("NtQueryObject pseudo cls=0 RO buf");
        CHECK(st == (LONG)0xC0000005L /* STATUS_ACCESS_VIOLATION */, "NtQueryObject RO buf st=0x%lx", (unsigned long)st);

        XMM_GUARD_BEGIN();
        st = pNtQueryObject(GetCurrentProcess(), 4, bi, 2, (ULONG *)ro_page);
        XMM_GUARD_END("NtQueryObject pseudo cls=4 RO ret");
        CHECK(st == (LONG)0xC0000005L, "NtQueryObject RO ret st=0x%lx", (unsigned long)st);
    }

    /* NtQueryObject slow path on real Event handle (cls=0, 2, 4) */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA");
    if (ev) {
        memset(bi, 0, sizeof(bi));
        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(ev, 0, bi, sizeof(bi), &ret);
        XMM_GUARD_END("NtQueryObject event cls=0");
        CHECK(st == 0 && ret == 56 && bi[2] >= 1u, "NtQueryObject event cls=0 st=0x%lx", (unsigned long)st);

        BYTE tbuf[256];
        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(ev, 2, tbuf, sizeof(tbuf), &ret);
        XMM_GUARD_END("NtQueryObject event cls=2");
        CHECK(st == 0 && ret > 0, "NtQueryObject event cls=2 st=0x%lx", (unsigned long)st);

        BYTE hfl[2] = { 9, 9 };
        ret = 0;
        XMM_GUARD_BEGIN();
        st = pNtQueryObject(ev, 4, hfl, sizeof(hfl), &ret);
        XMM_GUARD_END("NtQueryObject event cls=4");
        CHECK(st == 0 && ret == 2 && hfl[0] == 0 && hfl[1] == 0, "NtQueryObject event cls=4");

        /* NtDuplicateObject: valid dup, GLE preservation, *dst zero-on-entry, invalid params, RO dst */
        SetLastError(0x13579u);
        HANDLE dup = (HANDLE)(uintptr_t)0xDEAD;
        XMM_GUARD_BEGIN();
        st = pNtDuplicateObject(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, 0, 2 /* DUPLICATE_SAME_ACCESS */);
        XMM_GUARD_END("NtDuplicateObject valid");
        CHECK(st == 0 && dup != NULL && dup != ev && GetLastError() == 0x13579u,
              "NtDuplicateObject valid st=0x%lx gle=0x%lx", (unsigned long)st, (unsigned long)GetLastError());
        if (dup) {
            SetEvent(dup);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "duplicated event signals original");
            CloseHandle(dup);
        }

        dup = (HANDLE)(uintptr_t)0xBEEF;
        XMM_GUARD_BEGIN();
        st = pNtDuplicateObject(GetCurrentProcess(), (HANDLE)(uintptr_t)0x123456, GetCurrentProcess(), &dup, 0, 0, 2);
        XMM_GUARD_END("NtDuplicateObject invalid src");
        CHECK(st == (LONG)0xC0000008L /* STATUS_INVALID_HANDLE */ && dup == NULL,
              "NtDuplicateObject invalid src zeroes *dst st=0x%lx dst=%p", (unsigned long)st, dup);

        dup = (HANDLE)(uintptr_t)0xCAFE;
        XMM_GUARD_BEGIN();
        st = pNtDuplicateObject(GetCurrentProcess(), ev, NULL, &dup, 0, 0, 0);
        XMM_GUARD_END("NtDuplicateObject NULL tp");
        CHECK(st == (LONG)0xC000000DL /* STATUS_INVALID_PARAMETER */ && dup == NULL,
              "NtDuplicateObject NULL tp st=0x%lx dst=%p", (unsigned long)st, dup);

        if (ro_page) {
            XMM_GUARD_BEGIN();
            st = pNtDuplicateObject(GetCurrentProcess(), ev, GetCurrentProcess(), (HANDLE *)ro_page, 0, 0, 2);
            XMM_GUARD_END("NtDuplicateObject RO dst");
            CHECK(st == (LONG)0xC0000005L, "NtDuplicateObject RO dst st=0x%lx", (unsigned long)st);
        }
        CloseHandle(ev);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

static void test_closesocket(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibrary(ws2_32.dll)");
    if (!ws2) return;
    pfn_WSAStartup pWSAStartup = (pfn_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    pfn_WSACleanup pWSACleanup = (pfn_WSACleanup)GetProcAddress(ws2, "WSACleanup");
    pfn_WSAGetLastError pWSAGetLastError = (pfn_WSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    pfn_socket pSocket = (pfn_socket)GetProcAddress(ws2, "socket");
    pfn_closesocket pClosesocket = (pfn_closesocket)GetProcAddress(ws2, "closesocket");
    CHECK(pWSAStartup && pWSACleanup && pWSAGetLastError && pSocket && pClosesocket, "ws2_32 exports");
    if (!pWSAStartup || !pWSACleanup || !pWSAGetLastError || !pSocket || !pClosesocket) return;

    int rc;
    /* Before WSAStartup: INVALID_SOCKET -> WSAENOTSOCK */
    XMM_GUARD_BEGIN();
    rc = pClosesocket(MY_INVALID_SOCKET);
    XMM_GUARD_END("closesocket INVALID_SOCKET pre-startup");
    CHECK(rc == MY_SOCKET_ERROR && pWSAGetLastError() == 10038 /* WSAENOTSOCK */, "closesocket INVALID_SOCKET pre-startup");

    BYTE wsa_data[512];
    memset(wsa_data, 0, sizeof(wsa_data));
    CHECK(pWSAStartup(0x0202, wsa_data) == 0, "WSAStartup");

    /* Normal TCP & UDP fast-path closesocket + double-close */
    MY_SOCKET s_tcp = pSocket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
    CHECK(s_tcp != MY_INVALID_SOCKET, "socket TCP");
    if (s_tcp != MY_INVALID_SOCKET) {
        XMM_GUARD_BEGIN();
        rc = pClosesocket(s_tcp);
        XMM_GUARD_END("closesocket TCP");
        CHECK(rc == 0 && pWSAGetLastError() == 0, "closesocket TCP ok");

        XMM_GUARD_BEGIN();
        rc = pClosesocket(s_tcp);
        XMM_GUARD_END("closesocket TCP double");
        CHECK(rc == MY_SOCKET_ERROR && pWSAGetLastError() == 10038, "closesocket TCP double -> WSAENOTSOCK");
    }

    MY_SOCKET s_udp = pSocket(2, 2 /* SOCK_DGRAM */, 17 /* IPPROTO_UDP */);
    CHECK(s_udp != MY_INVALID_SOCKET, "socket UDP");
    if (s_udp != MY_INVALID_SOCKET) {
        HANDLE dup_s = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)s_udp, GetCurrentProcess(), &dup_s, 0, FALSE, DUPLICATE_SAME_ACCESS),
              "DuplicateHandle socket");
        XMM_GUARD_BEGIN();
        rc = pClosesocket(s_udp);
        XMM_GUARD_END("closesocket UDP orig");
        CHECK(rc == 0 && pWSAGetLastError() == 0, "closesocket UDP orig");
        if (dup_s) {
            XMM_GUARD_BEGIN();
            rc = pClosesocket((MY_SOCKET)dup_s);
            XMM_GUARD_END("closesocket UDP dup");
            CHECK(rc == 0 && pWSAGetLastError() == 0, "closesocket UDP dup");
        }
    }

    /* Non-socket handle -> WSAENOTSOCK */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (ev) {
        XMM_GUARD_BEGIN();
        rc = pClosesocket((MY_SOCKET)ev);
        XMM_GUARD_END("closesocket event handle");
        CHECK(rc == MY_SOCKET_ERROR && pWSAGetLastError() == 10038, "closesocket event -> WSAENOTSOCK");
        CloseHandle(ev);
    }

    pWSACleanup();
    FreeLibrary(ws2);
}

int main(void)
{
    test_file_and_path();
    test_ntdll_object_apis();
    test_closesocket();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H89_P2_PERF3_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H89_P2_PERF3_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
