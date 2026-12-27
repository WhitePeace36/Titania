/* Sweep-124 Wave 3 regression tests (S124-OPEN-14, 15, 16, 17, 37) against Win11 26100. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [test_s124_w3_psapi_1440.c:%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SENTINEL_ERR 0x13572468u

/* S124-OPEN-14 (S124-CSR-30): Toolhelp32 oversized dwSize & invalid snapshot handle error code */
static void test_s124_open_14_toolhelp32(void)
{
    HANDLE h0 = CreateToolhelp32Snapshot(0, 0);
    CHECK(h0 != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot(0,0) failed err=%lu", GetLastError());
    if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);

    HANDLE hp = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(hp != INVALID_HANDLE_VALUE, "SNAPPROCESS failed err=%lu", GetLastError());
    if (hp != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        memset(&pe, 0, sizeof pe);
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32FirstW(hp, &pe) && GetLastError() == ERROR_BAD_LENGTH,
              "Process32FirstW dwSize=0 err=%lu", GetLastError());

        pe.dwSize = sizeof pe - 4;
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32FirstW(hp, &pe) && GetLastError() == ERROR_BAD_LENGTH,
              "Process32FirstW dwSize=sizeof-4 err=%lu", GetLastError());

        pe.dwSize = sizeof pe + 4;
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32FirstW(hp, &pe) && GetLastError() == ERROR_BAD_LENGTH,
              "Process32FirstW dwSize=sizeof+4 err=%lu", GetLastError());

        pe.dwSize = sizeof pe;
        BOOL ok = Process32FirstW(hp, &pe);
        CHECK(ok, "Process32FirstW valid failed err=%lu", GetLastError());
        if (ok) {
            pe.dwSize = sizeof pe + 4;
            SetLastError(SENTINEL_ERR);
            CHECK(!Process32NextW(hp, &pe) && GetLastError() == ERROR_BAD_LENGTH,
                  "Process32NextW dwSize=sizeof+4 err=%lu", GetLastError());
        }

        /* Walk to end and verify self PID + ERROR_NO_MORE_FILES */
        pe.dwSize = sizeof pe;
        int found_self = 0;
        DWORD self_pid = GetCurrentProcessId();
        for (ok = Process32FirstW(hp, &pe); ok; ok = Process32NextW(hp, &pe)) {
            if (pe.th32ProcessID == self_pid) found_self = 1;
        }
        CHECK(found_self && GetLastError() == ERROR_NO_MORE_FILES,
              "Process32 walk found=%d end_err=%lu", found_self, GetLastError());

        /* ANSI Process32First/Next oversized dwSize */
        PROCESSENTRY32 pea;
        memset(&pea, 0, sizeof pea);
        pea.dwSize = sizeof pea + 4;
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32First(hp, &pea) && GetLastError() == ERROR_BAD_LENGTH,
              "Process32First(A) dwSize=sizeof+4 err=%lu", GetLastError());
        pea.dwSize = sizeof pea;
        CHECK(Process32First(hp, &pea), "Process32First(A) valid failed err=%lu", GetLastError());
        pea.dwSize = sizeof pea + 4;
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32Next(hp, &pea) && GetLastError() == ERROR_BAD_LENGTH,
              "Process32Next(A) dwSize=sizeof+4 err=%lu", GetLastError());

        CloseHandle(hp);
    }

    /* Invalid snapshot handles must return ERROR_INVALID_HANDLE (6), not 87 */
    HANDLE bad_handles[2] = { INVALID_HANDLE_VALUE, NULL };
    for (int i = 0; i < 2; i++) {
        HANDLE bh = bad_handles[i];
        PROCESSENTRY32W pew; memset(&pew, 0, sizeof pew); pew.dwSize = sizeof pew;
        PROCESSENTRY32  pea; memset(&pea, 0, sizeof pea); pea.dwSize = sizeof pea;
        MODULEENTRY32W  mew; memset(&mew, 0, sizeof mew); mew.dwSize = sizeof mew;
        MODULEENTRY32   mea; memset(&mea, 0, sizeof mea); mea.dwSize = sizeof mea;
        THREADENTRY32   te;  memset(&te,  0, sizeof te);  te.dwSize  = sizeof te;
        HEAPLIST32      hl;  memset(&hl,  0, sizeof hl);  hl.dwSize  = sizeof hl;

        SetLastError(SENTINEL_ERR);
        CHECK(!Process32FirstW(bh, &pew) && GetLastError() == ERROR_INVALID_HANDLE,
              "Process32FirstW(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32NextW(bh, &pew) && GetLastError() == ERROR_INVALID_HANDLE,
              "Process32NextW(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32First(bh, &pea) && GetLastError() == ERROR_INVALID_HANDLE,
              "Process32First(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Process32Next(bh, &pea) && GetLastError() == ERROR_INVALID_HANDLE,
              "Process32Next(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Module32FirstW(bh, &mew) && GetLastError() == ERROR_INVALID_HANDLE,
              "Module32FirstW(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Module32NextW(bh, &mew) && GetLastError() == ERROR_INVALID_HANDLE,
              "Module32NextW(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Module32First(bh, &mea) && GetLastError() == ERROR_INVALID_HANDLE,
              "Module32First(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Module32Next(bh, &mea) && GetLastError() == ERROR_INVALID_HANDLE,
              "Module32Next(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Thread32First(bh, &te) && GetLastError() == ERROR_INVALID_HANDLE,
              "Thread32First(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Thread32Next(bh, &te) && GetLastError() == ERROR_INVALID_HANDLE,
              "Thread32Next(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Heap32ListFirst(bh, &hl) && GetLastError() == ERROR_INVALID_HANDLE,
              "Heap32ListFirst(bad[%d]) err=%lu", i, GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!Heap32ListNext(bh, &hl) && GetLastError() == ERROR_INVALID_HANDLE,
              "Heap32ListNext(bad[%d]) err=%lu", i, GetLastError());
    }
}

/* S124-OPEN-15 (S124-CSR-33): GetModuleInformation(self, NULL, ...) */
static void test_s124_open_15_get_module_info(void)
{
    HANDLE self = GetCurrentProcess();
    HMODULE hExe = GetModuleHandleW(NULL);
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    MODULEINFO mi_exe, mi_k32, mi_null;

    memset(&mi_exe, 0, sizeof mi_exe);
    CHECK(GetModuleInformation(self, hExe, &mi_exe, sizeof mi_exe) &&
          mi_exe.lpBaseOfDll == hExe && mi_exe.SizeOfImage > 0,
          "GetModuleInformation(exe) base=%p sz=%lu", mi_exe.lpBaseOfDll, mi_exe.SizeOfImage);

    memset(&mi_k32, 0, sizeof mi_k32);
    CHECK(GetModuleInformation(self, hK32, &mi_k32, sizeof mi_k32) &&
          mi_k32.lpBaseOfDll == hK32 && mi_k32.SizeOfImage > 0,
          "GetModuleInformation(k32) base=%p sz=%lu", mi_k32.lpBaseOfDll, mi_k32.SizeOfImage);

    /* Win11 26100: hModule==NULL returns TRUE, keeps LastError, sets lpBaseOfDll=NULL,
     * and still fills main exe SizeOfImage & EntryPoint from live LDR. */
    memset(&mi_null, 0xCC, sizeof mi_null);
    SetLastError(SENTINEL_ERR);
    BOOL ok = GetModuleInformation(self, NULL, &mi_null, sizeof mi_null);
    CHECK(ok && GetLastError() == SENTINEL_ERR &&
          mi_null.lpBaseOfDll == NULL &&
          mi_null.SizeOfImage == mi_exe.SizeOfImage &&
          mi_null.EntryPoint == mi_exe.EntryPoint,
          "GetModuleInformation(NULL) ok=%d err=%#lx base=%p sz=%lu(exp %lu) ep=%p(exp %p)",
          ok, GetLastError(), mi_null.lpBaseOfDll, mi_null.SizeOfImage, mi_exe.SizeOfImage,
          mi_null.EntryPoint, mi_exe.EntryPoint);

    SetLastError(SENTINEL_ERR);
    CHECK(!GetModuleInformation(self, hK32, &mi_k32, sizeof mi_k32 - 4) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleInformation small cb err=%lu", GetLastError());
    CHECK(GetModuleInformation(self, hK32, &mi_k32, sizeof mi_k32 + 8),
          "GetModuleInformation oversized cb err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!GetModuleInformation(self, (HMODULE)(uintptr_t)0x12340000u, &mi_k32, sizeof mi_k32) &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "GetModuleInformation bad hModule err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!GetModuleInformation(NULL, hK32, &mi_k32, 4) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleInformation NULL proc + small cb err=%lu", GetLastError());
}

/* S124-OPEN-16 (S124-CSR-35): GetModuleFileNameExW/A truncation return count & len==1 NUL */
static void test_s124_open_16_get_module_filename_ex(void)
{
    HANDLE self = GetCurrentProcess();
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");

    WCHAR fullw[MAX_PATH] = { 0 };
    SetLastError(SENTINEL_ERR);
    DWORD nfw = GetModuleFileNameExW(self, hK32, fullw, MAX_PATH);
    CHECK(nfw > 12 && GetLastError() == SENTINEL_ERR && wcslen(fullw) == nfw,
          "GetModuleFileNameExW full n=%lu err=%#lx", nfw, GetLastError());

    /* Truncated W len=5 -> returns 5 (len), buf[4]==0, LastError kept */
    WCHAR wbuf[16];
    memset(wbuf, 0x55, sizeof wbuf);
    SetLastError(SENTINEL_ERR);
    DWORD nw5 = GetModuleFileNameExW(self, hK32, wbuf, 5);
    CHECK(nw5 == 5 && wbuf[4] == 0 && wcsncmp(wbuf, fullw, 4) == 0 &&
          wbuf[5] == 0x5555 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExW(5) n=%lu b4=%u err=%#lx", nw5, (unsigned)wbuf[4], GetLastError());

    /* Truncated W len=1 -> returns 1, buf[0]==0, LastError kept */
    memset(wbuf, 0x55, sizeof wbuf);
    SetLastError(SENTINEL_ERR);
    DWORD nw1 = GetModuleFileNameExW(self, hK32, wbuf, 1);
    CHECK(nw1 == 1 && wbuf[0] == 0 && wbuf[1] == 0x5555 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExW(1) n=%lu b0=%u err=%#lx", nw1, (unsigned)wbuf[0], GetLastError());

    /* Boundary W len=nfw (truncates 1 char -> returns nfw) and len=nfw+1 (exact fit -> returns nfw) */
    WCHAR wex[MAX_PATH];
    memset(wex, 0x55, sizeof wex);
    SetLastError(SENTINEL_ERR);
    DWORD nweq = GetModuleFileNameExW(self, hK32, wex, nfw);
    CHECK(nweq == nfw && wex[nfw - 1] == 0 && wcsncmp(wex, fullw, nfw - 1) == 0 &&
          GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExW(nfw) n=%lu exp=%lu", nweq, nfw);

    memset(wex, 0x55, sizeof wex);
    SetLastError(SENTINEL_ERR);
    DWORD nwfit = GetModuleFileNameExW(self, hK32, wex, nfw + 1);
    CHECK(nwfit == nfw && wcscmp(wex, fullw) == 0 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExW(nfw+1) n=%lu exp=%lu", nwfit, nfw);

    /* len=0 and bad hModule */
    SetLastError(SENTINEL_ERR);
    CHECK(GetModuleFileNameExW(NULL, hK32, wbuf, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameExW(NULL,0) err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(GetModuleFileNameExW(self, hK32, wbuf, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameExW(self,0) err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(GetModuleFileNameExW(self, (HMODULE)(uintptr_t)0x12340000u, wbuf, 16) == 0 &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "GetModuleFileNameExW(bad mod) err=%lu", GetLastError());

    /* ANSI full + truncated len=5 + len=1 + boundary */
    char fulla[MAX_PATH] = { 0 };
    SetLastError(SENTINEL_ERR);
    DWORD nfa = GetModuleFileNameExA(self, hK32, fulla, MAX_PATH);
    CHECK(nfa > 12 && GetLastError() == SENTINEL_ERR && strlen(fulla) == nfa,
          "GetModuleFileNameExA full n=%lu err=%#lx", nfa, GetLastError());

    char abuf[16];
    memset(abuf, 0x55, sizeof abuf);
    SetLastError(SENTINEL_ERR);
    DWORD na5 = GetModuleFileNameExA(self, hK32, abuf, 5);
    CHECK(na5 == 5 && abuf[4] == 0 && strncmp(abuf, fulla, 4) == 0 &&
          (unsigned char)abuf[5] == 0x55 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExA(5) n=%lu b4=%u err=%#lx", na5, (unsigned char)abuf[4], GetLastError());

    memset(abuf, 0x55, sizeof abuf);
    SetLastError(SENTINEL_ERR);
    DWORD na1 = GetModuleFileNameExA(self, hK32, abuf, 1);
    CHECK(na1 == 1 && abuf[0] == 0 && (unsigned char)abuf[1] == 0x55 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExA(1) n=%lu b0=%u err=%#lx", na1, (unsigned char)abuf[0], GetLastError());

    char aex[MAX_PATH];
    memset(aex, 0x55, sizeof aex);
    SetLastError(SENTINEL_ERR);
    DWORD naeq = GetModuleFileNameExA(self, hK32, aex, nfa);
    CHECK(naeq == nfa && aex[nfa - 1] == 0 && strncmp(aex, fulla, nfa - 1) == 0 &&
          GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExA(nfa) n=%lu exp=%lu", naeq, nfa);

    memset(aex, 0x55, sizeof aex);
    SetLastError(SENTINEL_ERR);
    DWORD nafit = GetModuleFileNameExA(self, hK32, aex, nfa + 1);
    CHECK(nafit == nfa && strcmp(aex, fulla) == 0 && GetLastError() == SENTINEL_ERR,
          "GetModuleFileNameExA(nfa+1) n=%lu exp=%lu", nafit, nfa);
}

/* S124-OPEN-17 (S124-CSR-37): GetProcessMemoryInfo PMC_EX2 & complete-struct cb clamping */
typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
    SIZE_T PrivateWorkingSetSize;
    ULONG64 SharedCommitUsage;
} PMC_EX2_;

static int all_bytes(const unsigned char *p, size_t n, unsigned char v)
{
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

static void test_s124_open_17_get_process_memory_info(void)
{
    HANDLE self = GetCurrentProcess();
    const DWORD sz_pmc = (DWORD)sizeof(PROCESS_MEMORY_COUNTERS);
    const DWORD sz_ex  = (DWORD)sizeof(PROCESS_MEMORY_COUNTERS_EX);
    const DWORD sz_ex2 = (DWORD)sizeof(PMC_EX2_);

    CHECK(sz_pmc == (sizeof(void *) == 8 ? 72u : 40u), "sz_pmc=%lu", sz_pmc);
    CHECK(sz_ex  == (sizeof(void *) == 8 ? 80u : 44u), "sz_ex=%lu", sz_ex);
    CHECK(sz_ex2 == (sizeof(void *) == 8 ? 96u : 56u), "sz_ex2=%lu", sz_ex2);

    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof pmc);
    CHECK(GetProcessMemoryInfo(self, &pmc, sz_pmc) && pmc.cb == sz_pmc && pmc.WorkingSetSize > 0,
          "PMC ok/cb=%lu ws=%zu", pmc.cb, (size_t)pmc.WorkingSetSize);

    PROCESS_MEMORY_COUNTERS_EX pmx;
    memset(&pmx, 0, sizeof pmx);
    CHECK(GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)&pmx, sz_ex) &&
          pmx.cb == sz_ex && pmx.PrivateUsage > 0,
          "PMC_EX ok/cb=%lu priv=%zu", pmx.cb, (size_t)pmx.PrivateUsage);

    PMC_EX2_ pm2;
    memset(&pm2, 0xA5, sizeof pm2);
    CHECK(GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)&pm2, sz_ex2) &&
          pm2.cb == sz_ex2 && pm2.WorkingSetSize > 0 &&
          pm2.PrivateWorkingSetSize > 0 && pm2.PrivateWorkingSetSize <= pm2.WorkingSetSize &&
          pm2.PrivateUsage >= pm2.PrivateWorkingSetSize &&
          pm2.SharedCommitUsage != 0xA5A5A5A5A5A5A5A5ULL,
          "PMC_EX2 cb=%lu ws=%zu pws=%zu priv=%zu sh=%llu",
          pm2.cb, (size_t)pm2.WorkingSetSize, (size_t)pm2.PrivateWorkingSetSize,
          (size_t)pm2.PrivateUsage, (unsigned long long)pm2.SharedCommitUsage);

    /* Touching a pagefile-backed mapping (memfd/RssShmem) must be reflected in SharedCommitUsage */
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 256 * 1024, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW failed err=%lu", GetLastError());
    if (hmap) {
        unsigned char *mv = (unsigned char *)MapViewOfFile(hmap, FILE_MAP_WRITE, 0, 0, 256 * 1024);
        CHECK(mv != NULL, "MapViewOfFile failed err=%lu", GetLastError());
        if (mv) {
            for (size_t off = 0; off < 256 * 1024; off += 4096) mv[off] = (unsigned char)(off >> 12);
            PMC_EX2_ pm2_after;
            memset(&pm2_after, 0xA5, sizeof pm2_after);
            CHECK(GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)&pm2_after, sz_ex2) &&
                  pm2_after.SharedCommitUsage > pm2.SharedCommitUsage &&
                  pm2_after.PrivateUsage >= pm2_after.PrivateWorkingSetSize,
                  "PMC_EX2 shmem before=%llu after=%llu priv=%zu pws=%zu",
                  (unsigned long long)pm2.SharedCommitUsage, (unsigned long long)pm2_after.SharedCommitUsage,
                  (size_t)pm2_after.PrivateUsage, (size_t)pm2_after.PrivateWorkingSetSize);
            UnmapViewOfFile(mv);
        }
        CloseHandle(hmap);
    }

    /* Intermediate cb = sz_pmc + 4: clamps to sz_pmc on x64 (72), equals sz_ex on x86 (44) */
    unsigned char raw[128];
    memset(raw, 0xA5, sizeof raw);
    SetLastError(SENTINEL_ERR);
    BOOL ok_mid = GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)raw, sz_pmc + 4);
    DWORD mid_cb = 0;
    memcpy(&mid_cb, raw, sizeof mid_cb);
    DWORD exp_mid = (sizeof(void *) == 8) ? sz_pmc : sz_ex;
    CHECK(ok_mid && GetLastError() == SENTINEL_ERR && mid_cb == exp_mid &&
          all_bytes(raw + exp_mid, sizeof raw - exp_mid, 0xA5),
          "mid cb=%lu exp=%lu tail_clean=%d err=%#lx",
          mid_cb, exp_mid, all_bytes(raw + exp_mid, sizeof raw - exp_mid, 0xA5), GetLastError());

    /* Intermediate cb = sz_ex + 4: clamps to sz_ex on BOTH arches, bytes beyond sz_ex untouched */
    memset(raw, 0xA5, sizeof raw);
    SetLastError(SENTINEL_ERR);
    BOOL ok_mid2 = GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)raw, sz_ex + 4);
    DWORD mid2_cb = 0;
    memcpy(&mid2_cb, raw, sizeof mid2_cb);
    CHECK(ok_mid2 && GetLastError() == SENTINEL_ERR && mid2_cb == sz_ex &&
          all_bytes(raw + sz_ex, sizeof raw - sz_ex, 0xA5),
          "mid2 cb=%lu exp=%lu tail_clean=%d err=%#lx",
          mid2_cb, sz_ex, all_bytes(raw + sz_ex, sizeof raw - sz_ex, 0xA5), GetLastError());

    /* Oversized cb = 128: clamps to sz_ex2 (96 x64 / 56 x86), tail bytes untouched */
    memset(raw, 0xA5, sizeof raw);
    BOOL ok_big = GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)raw, sizeof raw);
    DWORD big_cb = 0;
    memcpy(&big_cb, raw, sizeof big_cb);
    CHECK(ok_big && big_cb == sz_ex2 && all_bytes(raw + sz_ex2, sizeof raw - sz_ex2, 0xA5),
          "big cb=%lu exp=%lu tail_clean=%d",
          big_cb, sz_ex2, all_bytes(raw + sz_ex2, sizeof raw - sz_ex2, 0xA5));

    /* Undersized & NULL */
    SetLastError(SENTINEL_ERR);
    CHECK(!GetProcessMemoryInfo(self, (PROCESS_MEMORY_COUNTERS *)raw, sz_pmc - 4) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "small cb err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!GetProcessMemoryInfo(self, NULL, sz_pmc) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "NULL ptr err=%lu", GetLastError());
}

/* S124-OPEN-37 (S124-GHD-50): GetUserProfileDirectoryA / GetAllUsersProfileDirectoryA raw byte-count return */
static void test_s124_open_37_userenv_profile_dir(void)
{
    HMODULE uenv = LoadLibraryW(L"userenv.dll");
    CHECK(uenv != NULL, "LoadLibrary(userenv.dll) failed err=%lu", GetLastError());
    if (!uenv) return;

    typedef BOOL (WINAPI *gupw_t)(HANDLE, LPWSTR, LPDWORD);
    typedef BOOL (WINAPI *gupa_t)(HANDLE, LPSTR, LPDWORD);
    typedef BOOL (WINAPI *gaupa_t)(LPSTR, LPDWORD);
    gupw_t pW = (gupw_t)(void *)GetProcAddress(uenv, "GetUserProfileDirectoryW");
    gupa_t pA = (gupa_t)(void *)GetProcAddress(uenv, "GetUserProfileDirectoryA");
    gaupa_t pAllA = (gaupa_t)(void *)GetProcAddress(uenv, "GetAllUsersProfileDirectoryA");
    gaupa_t pDefA = (gaupa_t)(void *)GetProcAddress(uenv, "GetDefaultUserProfileDirectoryA");
    CHECK(pW && pA && pAllA && pDefA, "userenv exports missing");
    if (!pW || !pA || !pAllA || !pDefA) { FreeLibrary(uenv); return; }

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok, "OpenProcessToken failed");
    if (tok) {
        DWORD sz = 0;
        SetLastError(SENTINEL_ERR);
        CHECK(!pA(tok, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER && sz == 0,
              "GetUserProfileDirectoryA(NULL,0) err=%lu sz=%lu", GetLastError(), sz);

        sz = 300;
        SetLastError(SENTINEL_ERR);
        CHECK(!pA(tok, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER && sz == 300,
              "GetUserProfileDirectoryA(NULL,300) err=%lu sz=%lu", GetLastError(), sz);

        char abuf[MAX_PATH] = { 0 };
        sz = 3;
        SetLastError(SENTINEL_ERR);
        CHECK(!pA(tok, abuf, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 3,
              "GetUserProfileDirectoryA(small) err=%lu sz=%lu", GetLastError(), sz);

        DWORD cap = sizeof abuf;
        BOOL ra = pA(tok, abuf, &cap);
        CHECK(ra == (BOOL)cap && cap == sz && strlen(abuf) + 1 == cap && ra > 3,
              "GetUserProfileDirectoryA ret=%d cap=%lu sz=%lu len+1=%zu",
              ra, cap, sz, strlen(abuf) + 1);

        /* W still returns TRUE (1) */
        WCHAR wbuf[MAX_PATH] = { 0 };
        DWORD wcap = MAX_PATH;
        BOOL rw = pW(tok, wbuf, &wcap);
        CHECK(rw == TRUE && wcslen(wbuf) + 1 == wcap, "GetUserProfileDirectoryW ret=%d wcap=%lu", rw, wcap);

        CloseHandle(tok);
    }

    /* Sibling GetAllUsersProfileDirectoryA (recorded in p38_sweep323 Win11 26100) */
    DWORD asz = 0;
    SetLastError(SENTINEL_ERR);
    CHECK(!pAllA(NULL, &asz) && GetLastError() == ERROR_INVALID_PARAMETER && asz == 0,
          "GetAllUsersProfileDirectoryA(NULL,0) err=%lu asz=%lu", GetLastError(), asz);

    char allbuf[MAX_PATH] = { 0 };
    asz = 2;
    SetLastError(SENTINEL_ERR);
    CHECK(!pAllA(allbuf, &asz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && asz > 2,
          "GetAllUsersProfileDirectoryA(small) err=%lu asz=%lu", GetLastError(), asz);

    DWORD acap = sizeof allbuf;
    BOOL rall = pAllA(allbuf, &acap);
    CHECK(rall == (BOOL)acap && acap == asz && strlen(allbuf) + 1 == acap && rall > 3,
          "GetAllUsersProfileDirectoryA ret=%d acap=%lu asz=%lu len+1=%zu",
          rall, acap, asz, strlen(allbuf) + 1);

    /* Sibling GetDefaultUserProfileDirectoryA */
    DWORD dsz = 42;
    SetLastError(SENTINEL_ERR);
    CHECK(!pDefA(NULL, &dsz) && GetLastError() == ERROR_INVALID_PARAMETER && dsz == 42,
          "GetDefaultUserProfileDirectoryA(NULL,42) err=%lu dsz=%lu", GetLastError(), dsz);

    char defbuf[MAX_PATH] = { 0 };
    dsz = 2;
    SetLastError(SENTINEL_ERR);
    CHECK(!pDefA(defbuf, &dsz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dsz > 2,
          "GetDefaultUserProfileDirectoryA(small) err=%lu dsz=%lu", GetLastError(), dsz);

    DWORD dcap = sizeof defbuf;
    BOOL rdef = pDefA(defbuf, &dcap);
    CHECK(rdef == (BOOL)dcap && dcap == dsz && strlen(defbuf) + 1 == dcap && rdef > 3,
          "GetDefaultUserProfileDirectoryA ret=%d dcap=%lu dsz=%lu len+1=%zu",
          rdef, dcap, dsz, strlen(defbuf) + 1);

    FreeLibrary(uenv);
}

int main(void)
{
    test_s124_open_14_toolhelp32();
    test_s124_open_15_get_module_info();
    test_s124_open_16_get_module_filename_ex();
    test_s124_open_17_get_process_memory_info();
    test_s124_open_37_userenv_profile_dir();
    if (g_fail) {
        printf("TEST_S124_W3_PSAPI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S124_W3_PSAPI_1440 OK\n");
    return 0;
}
