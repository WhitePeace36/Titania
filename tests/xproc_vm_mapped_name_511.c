/* Topic 511: Cross-process NtQueryVirtualMemory(MemoryMappedFilenameInformation [2] &
 * MemoryRegionInformation [3]) + K32GetMappedFileNameW/A & psapi!GetMappedFileNameW/A
 * + sibling handle validation (K32QueryWorkingSetEx, PrefetchVirtualMemory, K32GetProcessMemoryInfo). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } MRI;
typedef struct { void *VirtualAddress; SIZE_T NumberOfBytes; } MEM_RANGE;
typedef struct { void *VirtualAddress; ULONG_PTR VirtualAttributes; } WS_EX;
typedef struct {
    DWORD cb, PageFaultCount;
    SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage, PrivateUsage;
} PMC_EX;

typedef NTSTATUS (WINAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef DWORD (WINAPI *GetMappedFileNameW_t)(HANDLE, void *, WCHAR *, DWORD);
typedef DWORD (WINAPI *GetMappedFileNameA_t)(HANDLE, void *, char *, DWORD);
typedef BOOL (WINAPI *QueryWorkingSetEx_t)(HANDLE, void *, DWORD);
typedef BOOL (WINAPI *PrefetchVirtualMemory_t)(HANDLE, ULONG_PTR, MEM_RANGE *, ULONG);
typedef BOOL (WINAPI *GetProcessMemoryInfo_t)(HANDLE, PMC_EX *, DWORD);

#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_FILE_INVALID         ((NTSTATUS)0xC0000098)
#define ST_INVALID_ADDRESS      ((NTSTATUS)0xC0000141)
#define ST_BUFFER_OVERFLOW      ((NTSTATUS)0x80000005)

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static int wends_with_ci(const WCHAR *s, size_t n, const char *tail)
{
    size_t tl = strlen(tail);
    if (n < tl) return 0;
    for (size_t i = 0; i < tl; i++) {
        WCHAR a = s[n - tl + i];
        unsigned char b = (unsigned char)tail[i];
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

static int aends_with_ci(const char *s, size_t n, const char *tail)
{
    size_t tl = strlen(tail);
    if (n < tl) return 0;
    for (size_t i = 0; i < tl; i++) {
        unsigned char a = (unsigned char)s[n - tl + i];
        unsigned char b = (unsigned char)tail[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

static int run_child(const char *ev_hex)
{
    HANDLE done_ev = (HANDLE)(ULONG_PTR)strtoull(ev_hex, NULL, 16);

    HMODULE exe = GetModuleHandleW(NULL);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    /* 1. File-backed mapped view */
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) return 2;
    _snwprintf(fpath, MAX_PATH, L"%sxproc511_%lu.dat", tmp, (unsigned long)GetCurrentProcessId());
    fpath[MAX_PATH - 1] = 0;
    HANDLE fh = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return 3;
    char page[4096];
    memset(page, 'Z', sizeof page);
    DWORD wr = 0;
    if (!WriteFile(fh, page, sizeof page, &wr, NULL) || wr != sizeof page) { CloseHandle(fh); DeleteFileW(fpath); return 4; }
    HANDLE fmap = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
    void *fview = fmap ? MapViewOfFile(fmap, FILE_MAP_READ, 0, 0, 0) : NULL;
    if (!fview) { if (fmap) CloseHandle(fmap); CloseHandle(fh); DeleteFileW(fpath); return 5; }

    /* 2. Pagefile-backed mapped view */
    HANDLE pfmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    void *pfview = pfmap ? MapViewOfFile(pfmap, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (!pfview) return 6;
    ((BYTE *)pfview)[0] = 0x5A;

    /* 3. Private VirtualAlloc region (0x30000 reserved, 0x3000 committed) */
    BYTE *priv = (BYTE *)VirtualAlloc(NULL, 0x30000, MEM_RESERVE, PAGE_READWRITE);
    if (!priv || !VirtualAlloc(priv + 0x4000, 0x3000, MEM_COMMIT, PAGE_READWRITE)) return 7;
    priv[0x4000] = 0xAB;

    /* 4. Guaranteed MEM_FREE address */
    void *free_addr = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    if (!free_addr || !VirtualFree(free_addr, 0, MEM_RELEASE)) return 8;

    char line[512];
    int len = snprintf(line, sizeof line, "ADDRS %llx %llx %llx %llx %llx %llx xproc511_%lu.dat\n",
                       (unsigned long long)(ULONG_PTR)exe,
                       (unsigned long long)(ULONG_PTR)ntdll,
                       (unsigned long long)(ULONG_PTR)fview,
                       (unsigned long long)(ULONG_PTR)pfview,
                       (unsigned long long)(ULONG_PTR)priv,
                       (unsigned long long)(ULONG_PTR)free_addr,
                       (unsigned long)GetCurrentProcessId());
    DWORD out_w = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)len, &out_w, NULL);

    WaitForSingleObject(done_ev, 20000);

    VirtualFree(priv, 0, MEM_RELEASE);
    UnmapViewOfFile(pfview);
    CloseHandle(pfmap);
    UnmapViewOfFile(fview);
    CloseHandle(fmap);
    CloseHandle(fh);
    DeleteFileW(fpath);
    CloseHandle(done_ev);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--child"))
        return run_child(argv[2]);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE psapi = LoadLibraryA("psapi.dll");

    NtQueryVirtualMemory_t pQVM = (NtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    GetMappedFileNameW_t pK32GMFW = (GetMappedFileNameW_t)(void *)GetProcAddress(k32, "K32GetMappedFileNameW");
    GetMappedFileNameA_t pK32GMFA = (GetMappedFileNameA_t)(void *)GetProcAddress(k32, "K32GetMappedFileNameA");
    GetMappedFileNameW_t pPsapiGMFW = psapi ? (GetMappedFileNameW_t)(void *)GetProcAddress(psapi, "GetMappedFileNameW") : NULL;
    GetMappedFileNameA_t pPsapiGMFA = psapi ? (GetMappedFileNameA_t)(void *)GetProcAddress(psapi, "GetMappedFileNameA") : NULL;
    QueryWorkingSetEx_t pK32QWSE = (QueryWorkingSetEx_t)(void *)GetProcAddress(k32, "K32QueryWorkingSetEx");
    PrefetchVirtualMemory_t pPrefetch = (PrefetchVirtualMemory_t)(void *)GetProcAddress(k32, "PrefetchVirtualMemory");
    GetProcessMemoryInfo_t pGPMI = (GetProcessMemoryInfo_t)(void *)GetProcAddress(k32, "K32GetProcessMemoryInfo");

    CHECK(pQVM && pK32GMFW && pK32GMFA && pPsapiGMFW && pPsapiGMFA && pK32QWSE && pPrefetch && pGPMI,
          "resolve required exports");
    if (!pQVM || !pK32GMFW || !pK32GMFA) return 1;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE done_ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    HANDLE pipe_r = NULL, pipe_w = NULL;
    CHECK(done_ev && CreatePipe(&pipe_r, &pipe_w, &sa, 0), "create event and pipe");
    SetHandleInformation(pipe_r, HANDLE_FLAG_INHERIT, 0);

    WCHAR self_exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 128, L"\"%s\" --child %llx", self_exe, (unsigned long long)(ULONG_PTR)done_ev);
    cmd[MAX_PATH + 127] = 0;

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = pipe_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(pipe_w);
    CHECK(spawned, "spawn child process (err=%lu)", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(pipe_r); CloseHandle(done_ev); return 1; }

    char buf[512];
    DWORD got = 0, total = 0;
    while (total < sizeof buf - 1 && ReadFile(pipe_r, buf + total, sizeof buf - 1 - total, &got, NULL) && got > 0) {
        total += got;
        if (memchr(buf, '\n', total)) break;
    }
    buf[total] = 0;
    CloseHandle(pipe_r);

    unsigned long long a_exe = 0, a_ntdll = 0, a_fview = 0, a_pfview = 0, a_priv = 0, a_free = 0;
    char fname_tail[128] = "";
    int parsed = sscanf(buf, "ADDRS %llx %llx %llx %llx %llx %llx %127s",
                        &a_exe, &a_ntdll, &a_fview, &a_pfview, &a_priv, &a_free, fname_tail);
    CHECK(parsed == 7, "parsed child addresses (got=%d line='%s')", parsed, buf);

    void *c_exe = (void *)(ULONG_PTR)a_exe;
    void *c_ntdll = (void *)(ULONG_PTR)a_ntdll;
    void *c_fview = (void *)(ULONG_PTR)a_fview;
    void *c_pfview = (void *)(ULONG_PTR)a_pfview;
    void *c_priv = (void *)(ULONG_PTR)a_priv;
    void *c_free = (void *)(ULONG_PTR)a_free;

    HANDLE hChild = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
    HANDLE hSync = OpenProcess(SYNCHRONIZE, FALSE, pi.dwProcessId);
    HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(hChild && hSync && hLim, "OpenProcess handles");

    if (parsed == 7 && hChild && hSync && hLim) {
        union { USTR us; BYTE raw[4096]; } name;
        SIZE_T ret = 0, ret2 = 0, need = 0;

        /* 1. Remote cls=2 on child's main PE image: size probes + full query */
        ret = 0;
        CHECK(pQVM(hChild, c_exe, 2, NULL, 0, &ret) == ST_INFO_LENGTH_MISMATCH && ret > sizeof(USTR),
              "remote cls=2 NULL/0 size probe (ret=%zu)", (size_t)ret);
        need = ret;

        USTR tiny;
        memset(&tiny, 0xCC, sizeof tiny);
        ret2 = 0;
        CHECK(pQVM(hChild, c_exe, 2, &tiny, sizeof tiny - 1, &ret2) == ST_INFO_LENGTH_MISMATCH && ret2 == need,
              "remote cls=2 sizeof(US)-1 probe (ret2=%zu need=%zu)", (size_t)ret2, (size_t)need);
        ret2 = 0;
        CHECK(pQVM(hChild, c_exe, 2, &tiny, sizeof tiny, &ret2) == ST_BUFFER_OVERFLOW && ret2 == need,
              "remote cls=2 sizeof(US) overflow probe (ret2=%zu need=%zu)", (size_t)ret2, (size_t)need);

        memset(&name, 0xCC, sizeof name);
        ret = 0;
        NTSTATUS st = pQVM(hChild, c_exe, 2, &name, sizeof name, &ret);
        CHECK(st == 0, "remote cls=2 child exe st=0x%lx", (unsigned long)st);
        if (st == 0) {
            CHECK(ret == need, "remote cls=2 ret (%zu) == probed need (%zu)", (size_t)ret, (size_t)need);
            CHECK(name.us.Buffer == (WCHAR *)(&name.us + 1), "remote cls=2 us.Buffer layout");
            CHECK(name.us.MaximumLength == name.us.Length + sizeof(WCHAR), "remote cls=2 MaximumLength");
            CHECK(name.us.Length >= 16 && !memcmp(name.us.Buffer, L"\\Device\\", 16), "remote cls=2 \\Device\\ prefix");
            CHECK(name.us.Buffer[name.us.Length / 2] == 0, "remote cls=2 NUL-terminated");
            CHECK(wends_with_ci(name.us.Buffer, name.us.Length / 2, "xproc_vm_mapped_name_511.exe"),
                  "remote cls=2 child exe basename");
        }

        /* Interior address inside child's .exe and child's builtin ntdll.dll */
        memset(&name, 0xCC, sizeof name);
        st = pQVM(hChild, (BYTE *)c_exe + 0x1000, 2, &name, sizeof name, &ret);
        CHECK(st == 0 && wends_with_ci(name.us.Buffer, name.us.Length / 2, "xproc_vm_mapped_name_511.exe"),
              "remote cls=2 child exe interior page st=0x%lx", (unsigned long)st);

        memset(&name, 0xCC, sizeof name);
        st = pQVM(hChild, c_ntdll, 2, &name, sizeof name, &ret);
        CHECK(st == 0 && !memcmp(name.us.Buffer, L"\\Device\\", 16) &&
              wends_with_ci(name.us.Buffer, name.us.Length / 2, "ntdll.dll"),
              "remote cls=2 child ntdll.dll st=0x%lx", (unsigned long)st);

        /* 2. Remote cls=2 on child's file-backed section view */
        memset(&name, 0xCC, sizeof name);
        ret = 0;
        st = pQVM(hChild, c_fview, 2, &name, sizeof name, &ret);
        CHECK(st == 0, "remote cls=2 child file view st=0x%lx", (unsigned long)st);
        WCHAR expected_fview[2048];
        expected_fview[0] = 0;
        if (st == 0) {
            CHECK(!memcmp(name.us.Buffer, L"\\Device\\", 16), "remote file view \\Device\\ prefix");
            CHECK(wends_with_ci(name.us.Buffer, name.us.Length / 2, fname_tail),
                  "remote file view ends with '%s'", fname_tail);
            size_t wl = name.us.Length / 2;
            if (wl >= 2048) wl = 2047;
            memcpy(expected_fview, name.us.Buffer, wl * sizeof(WCHAR));
            expected_fview[wl] = 0;
        }

        /* 3. Remote cls=2 on child's pagefile-backed section view -> STATUS_FILE_INVALID */
        st = pQVM(hChild, c_pfview, 2, &name, sizeof name, &ret);
        CHECK(st == ST_FILE_INVALID, "remote cls=2 pagefile view -> STATUS_FILE_INVALID (got 0x%lx)", (unsigned long)st);

        /* 4. Remote cls=2 on child's MEM_PRIVATE -> STATUS_INVALID_ADDRESS */
        st = pQVM(hChild, c_priv, 2, &name, sizeof name, &ret);
        CHECK(st == ST_INVALID_ADDRESS, "remote cls=2 MEM_PRIVATE -> STATUS_INVALID_ADDRESS (got 0x%lx)", (unsigned long)st);

        /* 5. Remote cls=2 on child's MEM_FREE -> STATUS_INVALID_ADDRESS */
        st = pQVM(hChild, c_free, 2, &name, sizeof name, &ret);
        CHECK(st == ST_INVALID_ADDRESS, "remote cls=2 MEM_FREE -> STATUS_INVALID_ADDRESS (got 0x%lx)", (unsigned long)st);

        /* Bad address beyond user space -> STATUS_INVALID_PARAMETER */
        st = pQVM(hChild, (void *)~(ULONG_PTR)0xFFFF, 2, &name, sizeof name, &ret);
        CHECK(st == ST_INVALID_PARAMETER, "remote cls=2 kernel addr -> STATUS_INVALID_PARAMETER (got 0x%lx)", (unsigned long)st);

        /* 6. Remote cls=3 (MemoryRegionInformation) */
        MRI mri;
        memset(&mri, 0xCC, sizeof mri);
        st = pQVM(hChild, (BYTE *)c_priv + 0x5000, 3, &mri, sizeof(void *) == 8 ? 0x17 : sizeof mri - 1, &ret);   /* (x64: from RegionSize on) */
        CHECK(st == ST_INFO_LENGTH_MISMATCH, "remote cls=3 short buf -> STATUS_INFO_LENGTH_MISMATCH (got 0x%lx)", (unsigned long)st);

        ret = 0;
        st = pQVM(hChild, (BYTE *)c_priv + 0x5000, 3, &mri, sizeof mri, &ret);
        CHECK(st == 0 && ret == sizeof mri, "remote cls=3 priv st=0x%lx ret=%zu", (unsigned long)st, (size_t)ret);
        CHECK(mri.AllocationBase == c_priv && mri.AllocationProtect == PAGE_READWRITE &&
              mri.RegionType == 0 && mri.RegionSize == 0x30000 && mri.CommitSize == 0x3000,
              "remote cls=3 priv fields (base=%p prot=0x%lx type=%lu size=0x%zx commit=0x%zx)",
              mri.AllocationBase, (unsigned long)mri.AllocationProtect, (unsigned long)mri.RegionType,
              (size_t)mri.RegionSize, (size_t)mri.CommitSize);

        memset(&mri, 0xCC, sizeof mri);
        ret = 0;
        st = pQVM(hChild, c_exe, 3, &mri, sizeof mri, &ret);
        CHECK(st == 0 && ret == sizeof mri && mri.AllocationBase == c_exe && mri.RegionType == 0 &&
              mri.RegionSize > 0 && mri.CommitSize > 0,
              "remote cls=3 child exe (st=0x%lx base=%p type=%lu size=0x%zx commit=0x%zx)",
              (unsigned long)st, mri.AllocationBase, (unsigned long)mri.RegionType,
              (size_t)mri.RegionSize, (size_t)mri.CommitSize);

        memset(&mri, 0xCC, sizeof mri);
        ret = 0;
        st = pQVM(hChild, c_fview, 3, &mri, sizeof mri, &ret);
        CHECK(st == 0 && ret == sizeof mri && mri.AllocationBase == c_fview && mri.RegionType == 0 &&
              mri.RegionSize >= 4096,
              "remote cls=3 child file view (st=0x%lx base=%p type=%lu size=0x%zx)",
              (unsigned long)st, mri.AllocationBase, (unsigned long)mri.RegionType, (size_t)mri.RegionSize);

        st = pQVM(hChild, c_free, 3, &mri, sizeof mri, &ret);
        CHECK(st == ST_INVALID_ADDRESS, "remote cls=3 MEM_FREE -> STATUS_INVALID_ADDRESS (got 0x%lx)", (unsigned long)st);

        /* 7. K32GetMappedFileNameW/A & psapi!GetMappedFileNameW/A on remote process */
        WCHAR wbuf[2048];
        DWORD wn = pK32GMFW(hChild, c_fview, wbuf, 2048);
        CHECK(wn > 0 && !wcscmp(wbuf, expected_fview), "K32GetMappedFileNameW remote file view (n=%lu)", (unsigned long)wn);

        WCHAR wbuf_p[2048];
        DWORD wnp = pPsapiGMFW(hChild, c_fview, wbuf_p, 2048);
        CHECK(wnp == wn && !wcscmp(wbuf_p, expected_fview), "psapi!GetMappedFileNameW remote file view");

        char abuf[2048];
        DWORD an = pK32GMFA(hChild, c_fview, abuf, 2048);
        CHECK(an > 0 && !strncmp(abuf, "\\Device\\", 8) && aends_with_ci(abuf, an, fname_tail),
              "K32GetMappedFileNameA remote file view (n=%lu '%s')", (unsigned long)an, abuf);

        char abuf_p[2048];
        DWORD anp = pPsapiGMFA(hChild, c_fview, abuf_p, 2048);
        CHECK(anp == an && !strcmp(abuf_p, abuf), "psapi!GetMappedFileNameA remote file view");

        /* Truncation semantics */
        WCHAR tbuf[10];
        SetLastError(0);
        DWORD tn = pK32GMFW(hChild, c_fview, tbuf, 10);
        CHECK(tn == 10 && tbuf[9] == 0 && !wcsncmp(tbuf, expected_fview, 9) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "K32GetMappedFileNameW truncation (n=%lu err=%lu)", (unsigned long)tn, (unsigned long)GetLastError());

        /* Pagefile-backed & private error mapping via K32GetMappedFileNameW */
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW(hChild, c_pfview, wbuf, 2048) == 0 && GetLastError() == ERROR_FILE_INVALID,
              "K32GetMappedFileNameW remote pagefile -> ERROR_FILE_INVALID (err=%lu)", (unsigned long)GetLastError());
        /* private memory: STATUS_INVALID_ADDRESS (Wine ntdll/tests/info.c:3218), which Windows reports as
         * ERROR_UNEXP_NET_ERR (Windows-run psapi/tests/psapi_main.c:885) */
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW(hChild, c_priv, wbuf, 2048) == 0 && GetLastError() == ERROR_UNEXP_NET_ERR,
              "K32GetMappedFileNameW remote private -> ERROR_UNEXP_NET_ERR (err=%lu)", (unsigned long)GetLastError());

        /* Invalid handle MUST NOT ignore p and return caller's own module! */
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW((HANDLE)(ULONG_PTR)0xdead, GetModuleHandleW(NULL), wbuf, 2048) == 0 &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "K32GetMappedFileNameW bad handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFA((HANDLE)(ULONG_PTR)0xdead, GetModuleHandleW(NULL), abuf, 2048) == 0 &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "K32GetMappedFileNameA bad handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW(GetCurrentThread(), GetModuleHandleW(NULL), wbuf, 2048) == 0 &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "K32GetMappedFileNameW thread handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());

        /* 8. Access-denied tests (SYNCHRONIZE only and PROCESS_QUERY_LIMITED_INFORMATION) */
        CHECK(pQVM(hSync, c_exe, 2, &name, sizeof name, &ret) == ST_ACCESS_DENIED,
              "cls=2 SYNCHRONIZE -> STATUS_ACCESS_DENIED");
        CHECK(pQVM(hSync, c_priv, 3, &mri, sizeof mri, &ret) == ST_ACCESS_DENIED,
              "cls=3 SYNCHRONIZE -> STATUS_ACCESS_DENIED");
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW(hSync, c_fview, wbuf, 2048) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "K32GetMappedFileNameW SYNCHRONIZE -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFA(hSync, c_fview, abuf, 2048) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "K32GetMappedFileNameA SYNCHRONIZE -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());

        CHECK(pQVM(hLim, c_exe, 2, &name, sizeof name, &ret) == ST_ACCESS_DENIED,
              "cls=2 QUERY_LIMITED -> STATUS_ACCESS_DENIED");
        CHECK(pQVM(hLim, c_priv, 3, &mri, sizeof mri, &ret) == ST_ACCESS_DENIED,
              "cls=3 QUERY_LIMITED -> STATUS_ACCESS_DENIED");
        SetLastError(0xdeadbeef);
        CHECK(pK32GMFW(hLim, c_fview, wbuf, 2048) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "K32GetMappedFileNameW QUERY_LIMITED -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());

        /* 9. Sibling handle-validation checks */
        WS_EX ws = { GetModuleHandleW(NULL), 0 };
        SetLastError(0xdeadbeef);
        CHECK(!pK32QWSE((HANDLE)(ULONG_PTR)0xdead, &ws, sizeof ws) && GetLastError() == ERROR_INVALID_HANDLE,
              "K32QueryWorkingSetEx bad handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!pK32QWSE(hSync, &ws, sizeof ws) && GetLastError() == ERROR_ACCESS_DENIED,
              "K32QueryWorkingSetEx SYNCHRONIZE -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        ws.VirtualAddress = (BYTE *)c_priv + 0x4000;   /* committed page inside c_priv (c_priv+0 is MEM_RESERVE) */
        ws.VirtualAttributes = 0;
        CHECK(pK32QWSE(hChild, &ws, sizeof ws) && (ws.VirtualAttributes & 1) &&
              (((ws.VirtualAttributes >> 4) & 0x7FF) == PAGE_READWRITE) &&
              !((ws.VirtualAttributes >> 1) & 7) && !((ws.VirtualAttributes >> 15) & 1),
              "K32QueryWorkingSetEx remote -> valid private RW (attrs=%#llx err=%lu)",
              (unsigned long long)ws.VirtualAttributes, (unsigned long)GetLastError());
        ws.VirtualAddress = c_priv;   /* uncommitted MEM_RESERVE page -> VirtualAttributes 0 */
        ws.VirtualAttributes = 0x55;
        CHECK(pK32QWSE(hChild, &ws, sizeof ws) && ws.VirtualAttributes == 0,
              "K32QueryWorkingSetEx remote reserved -> attrs=0 (got %#llx)",
              (unsigned long long)ws.VirtualAttributes);

        MEM_RANGE mr = { GetModuleHandleW(NULL), 4096 };
        SetLastError(0xdeadbeef);
        CHECK(!pPrefetch((HANDLE)(ULONG_PTR)0xdead, 1, &mr, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "PrefetchVirtualMemory bad handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!pPrefetch(hSync, 1, &mr, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "PrefetchVirtualMemory SYNCHRONIZE -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());

        PMC_EX pmc;
        memset(&pmc, 0, sizeof pmc);
        SetLastError(0xdeadbeef);
        CHECK(!pGPMI((HANDLE)(ULONG_PTR)0xdead, &pmc, sizeof pmc) && GetLastError() == ERROR_INVALID_HANDLE,
              "K32GetProcessMemoryInfo bad handle -> ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!pGPMI(hSync, &pmc, sizeof pmc) && GetLastError() == ERROR_ACCESS_DENIED,
              "K32GetProcessMemoryInfo SYNCHRONIZE -> ERROR_ACCESS_DENIED (err=%lu)", (unsigned long)GetLastError());
        CHECK(pGPMI(hChild, &pmc, sizeof pmc) && pmc.WorkingSetSize > 0,
              "K32GetProcessMemoryInfo remote child (wss=%zu)", (size_t)pmc.WorkingSetSize);
    }

    SetEvent(done_ev);
    WaitForSingleObject(pi.hProcess, 20000);
    DWORD exit_code = 99;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CHECK(exit_code == 0, "child exited cleanly (code=%lu)", (unsigned long)exit_code);

    if (hChild) CloseHandle(hChild);
    if (hSync) CloseHandle(hSync);
    if (hLim) CloseHandle(hLim);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(done_ev);
    if (psapi) FreeLibrary(psapi);

    printf("xproc_vm_mapped_name_511: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("XPROC_VM_MAPPED_NAME_511 OK\n");
    return g_fail ? 1 : 0;
}
