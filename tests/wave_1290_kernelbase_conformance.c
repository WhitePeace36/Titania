/* Wave 1290: Win11 26100 kernelbase:process + kernelbase:path conformance parity.
 *
 * Pins:
 *  - MapViewOfFile3(MEM_REPLACE_PLACEHOLDER) 4 KiB page-aligned base/offset + unmap + alignment errors
 *  - VirtualProtectFromApp (desktop PAGE_EXECUTE_READWRITE allowed; overflowing size sets *old_prot = PAGE_NOACCESS)
 *  - CreateFileMappingFromApp (desktop PAGE_EXECUTE_READWRITE allowed with SECTION_MAP_EXECUTE)
 *  - PathCch* / PathAlloc* (FORCE_ENABLE/DISABLE_LONG_NAME_PROCESS, Combine/Append X:\ + C:,
 *    rootless MAX_PATH-4 E_RANGE vs rooted E_INSUFFICIENT, RemoveBackslash(Ex) on "\\" / "\\?\UNC\",
 *    SkipRoot/StripToRoot UNC & Volume GUID validation, StripPrefix/StripToRoot stripped-size cch checks)
 *  - shlwapi/kernelbase PathIsRootA/W, PathStripToRootA/W, PathRemoveFileSpecA/W A/W parity & edge cases
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER 0x00040000
#endif
#ifndef MEM_REPLACE_PLACEHOLDER
#define MEM_REPLACE_PLACEHOLDER 0x00004000
#endif
#ifndef MEM_PRESERVE_PLACEHOLDER
#define MEM_PRESERVE_PLACEHOLDER 0x00000002
#endif
#ifndef ERROR_MAPPED_ALIGNMENT
#define ERROR_MAPPED_ALIGNMENT 1132
#endif
#ifndef PATHCCH_MAX_CCH
#define PATHCCH_MAX_CCH 0x8000
#endif
#ifndef PATHCCH_ALLOW_LONG_PATHS
#define PATHCCH_ALLOW_LONG_PATHS 0x00000001
#define PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS 0x00000002
#define PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS 0x00000004
#endif
#ifndef STRSAFE_E_INSUFFICIENT_BUFFER
#define STRSAFE_E_INSUFFICIENT_BUFFER ((HRESULT)0x8007007A)
#endif
#define E_EXCED_RANGE ((HRESULT)0x800700CE)

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolUsage;
    ULONG NonPagedPoolUsage;
    ULONG Reserved[3];
    ULONG NameInformationLength;
    ULONG TypeInformationLength;
    ULONG SecurityDescriptorLength;
    LARGE_INTEGER CreateTime;
} OBJ_BASIC_INFO_;

static void test_process_vm(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(kb && nt, "kernelbase/ntdll handles");
    if (!kb || !nt) return;

    typedef void *(WINAPI *va2_t)(HANDLE, void *, SIZE_T, ULONG, ULONG, void *, ULONG);
    typedef void *(WINAPI *mv3_t)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
    typedef void *(WINAPI *vafa_t)(void *, SIZE_T, ULONG, ULONG);
    typedef BOOL (WINAPI *vpfa_t)(void *, SIZE_T, ULONG, ULONG *);
    typedef HANDLE (WINAPI *cfmfa_t)(HANDLE, SECURITY_ATTRIBUTES *, ULONG, ULONG64, const WCHAR *);
    typedef LONG (WINAPI *ntqo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

    va2_t pVA2 = (va2_t)GetProcAddress(kb, "VirtualAlloc2");
    mv3_t pMV3 = (mv3_t)GetProcAddress(kb, "MapViewOfFile3");
    vafa_t pVAFA = (vafa_t)GetProcAddress(kb, "VirtualAllocFromApp");
    vpfa_t pVPFA = (vpfa_t)GetProcAddress(kb, "VirtualProtectFromApp");
    cfmfa_t pCFMFA = (cfmfa_t)GetProcAddress(kb, "CreateFileMappingFromApp");
    ntqo_t pNtQO = (ntqo_t)GetProcAddress(nt, "NtQueryObject");
    CHECK(pVA2 && pMV3 && pVAFA && pVPFA && pCFMFA && pNtQO, "VM/FromApp exports");
    if (!pVA2 || !pMV3 || !pVAFA || !pVPFA || !pCFMFA || !pNtQO) return;

    /* 1. MapViewOfFile3(MEM_REPLACE_PLACEHOLDER) relaxes alignment to dwPageSize (4 KiB) */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T pg = si.dwPageSize;
    SIZE_T fsz = si.dwAllocationGranularity;

    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)fsz, NULL);
    CHECK(map != NULL, "CreateFileMapping err=%lu", GetLastError());
    void *alloc = pVA2(GetCurrentProcess(), NULL, fsz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    CHECK(alloc != NULL, "VirtualAlloc2 placeholder err=%lu", GetLastError());
    if (map && alloc) {
        BYTE *map_start = (BYTE *)alloc + pg;
        BYTE *map_end = map_start + pg;
        CHECK(VirtualFree(map_start, pg, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), "split placeholder err=%lu", GetLastError());

        SetLastError(0xdeadbeef);
        void *view = pMV3(map, GetCurrentProcess(), map_start, pg, pg, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
        CHECK(view == map_start, "MapViewOfFile3 4K placeholder got=%p err=%lu", view, GetLastError());
        if (view) {
            ((volatile BYTE *)view)[0] = 0x5A;
            CHECK(((volatile BYTE *)view)[0] == 0x5A, "placeholder view rw");
            CHECK(UnmapViewOfFile(view), "UnmapViewOfFile 4K placeholder err=%lu", GetLastError());
        }

        SetLastError(0xdeadbeef);
        view = pMV3(map, GetCurrentProcess(), map_start - 1, pg, pg, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
        CHECK(!view && GetLastError() == ERROR_MAPPED_ALIGNMENT, "unaligned base got=%p err=%lu", view, GetLastError());

        SetLastError(0xdeadbeef);
        view = pMV3(map, GetCurrentProcess(), map_start, pg - 1, pg, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
        CHECK(!view && GetLastError() == ERROR_MAPPED_ALIGNMENT, "unaligned offset got=%p err=%lu", view, GetLastError());

        CHECK(VirtualFree(alloc, 0, MEM_RELEASE), "free first split");
        CHECK(VirtualFree(map_end, 0, MEM_RELEASE), "free tail split");

        SetLastError(0xdeadbeef);
        view = pMV3(map, GetCurrentProcess(), map_end, pg, 0, 0, PAGE_READWRITE, NULL, 0);
        CHECK(!view && GetLastError() == ERROR_MAPPED_ALIGNMENT, "non-placeholder 4K base err=%lu", GetLastError());

        SetLastError(0xdeadbeef);
        view = pMV3(map, GetCurrentProcess(), NULL, pg, pg, 0, PAGE_READWRITE, NULL, 0);
        CHECK(!view && GetLastError() == ERROR_MAPPED_ALIGNMENT, "non-placeholder 4K offset err=%lu", GetLastError());
    }
    if (map) CloseHandle(map);

    /* 2. VirtualProtectFromApp: overflowing size reports PAGE_NOACCESS; desktop allows PAGE_EXECUTE_READWRITE */
    /* (with 2 MiB of address space behind it: a range past the last address is another case, C000000D) */
    void *room = VirtualAlloc(NULL, 0x200000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(room && VirtualFree(room, 0, MEM_RELEASE), "address space");
    void *p = VirtualAlloc(room, pg, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc");
    if (p) {
        ULONG oldp = 0;
        CHECK(pVPFA(p, pg, PAGE_READONLY, &oldp) && oldp == PAGE_READWRITE, "VPFA RW->RO old=%lu", oldp);
        CHECK(!pVPFA(p, 0x100000, PAGE_READWRITE, &oldp), "VPFA overflow must fail");
        CHECK(oldp == PAGE_NOACCESS, "VPFA overflow old_prot=%lu expected PAGE_NOACCESS", oldp);
        CHECK(!pVPFA(p, pg, PAGE_EXECUTE_READ, NULL), "VPFA NULL old_prot");
        CHECK(!pVPFA(p, pg, PAGE_GUARD, &oldp), "VPFA PAGE_GUARD alone");
        CHECK(pVPFA(p, pg, PAGE_EXECUTE_READWRITE, &oldp) && oldp == PAGE_READONLY, "VPFA desktop RWX old=%lu err=%lu", oldp, GetLastError());
        VirtualFree(p, 0, MEM_RELEASE);
    }

    /* VirtualAllocFromApp must still reject execute protections */
    SetLastError(0xdeadbeef);
    CHECK(!pVAFA(NULL, pg, MEM_RESERVE, PAGE_EXECUTE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "VirtualAllocFromApp still rejects RWX err=%lu", GetLastError());

    /* 3. CreateFileMappingFromApp: desktop allows PAGE_EXECUTE_READWRITE */
    SetLastError(0xdeadbeef);
    HANDLE fm = pCFMFA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 1024, L"wave_1290_rwx_map");
    CHECK(fm != NULL, "CreateFileMappingFromApp RWX err=%lu", GetLastError());
    if (fm) {
        OBJ_BASIC_INFO_ bi;
        ULONG len = 0;
        memset(&bi, 0, sizeof bi);
        LONG st = pNtQO(fm, 0, &bi, sizeof bi, &len);
        CHECK(st == 0 && (bi.GrantedAccess & SECTION_MAP_EXECUTE), "CFMFA access st=%#lx mask=%#lx", st, bi.GrantedAccess);
        CloseHandle(fm);
    }
}

static void test_pathcch_and_shlwapi(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase handle");
    if (!kb) return;

    typedef HRESULT (WINAPI *alloc_canon_t)(const WCHAR *, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *cch_canon_t)(WCHAR *, SIZE_T, const WCHAR *);
    typedef HRESULT (WINAPI *cch_canon_ex_t)(WCHAR *, SIZE_T, const WCHAR *, ULONG);
    typedef HRESULT (WINAPI *alloc_comb_t)(const WCHAR *, const WCHAR *, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *cch_comb_t)(WCHAR *, SIZE_T, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *cch_app_t)(WCHAR *, SIZE_T, const WCHAR *);
    typedef HRESULT (WINAPI *cch_rmbs_ex_t)(WCHAR *, SIZE_T, WCHAR **, SIZE_T *);
    typedef HRESULT (WINAPI *cch_skip_t)(const WCHAR *, const WCHAR **);
    typedef HRESULT (WINAPI *cch_strip_pfx_t)(WCHAR *, SIZE_T);
    typedef HRESULT (WINAPI *cch_strip_root_t)(WCHAR *, SIZE_T);
    typedef BOOL (WINAPI *cch_is_root_t)(const WCHAR *);
    typedef BOOL (WINAPI *is_root_a_t)(const char *);
    typedef BOOL (WINAPI *is_root_w_t)(const WCHAR *);
    typedef BOOL (WINAPI *strip_a_t)(char *);
    typedef BOOL (WINAPI *strip_w_t)(WCHAR *);
    typedef BOOL (WINAPI *rmfs_a_t)(char *);
    typedef BOOL (WINAPI *rmfs_w_t)(WCHAR *);

    alloc_canon_t pAllocCanon = (alloc_canon_t)GetProcAddress(kb, "PathAllocCanonicalize");
    cch_canon_t pCanon = (cch_canon_t)GetProcAddress(kb, "PathCchCanonicalize");
    cch_canon_ex_t pCanonEx = (cch_canon_ex_t)GetProcAddress(kb, "PathCchCanonicalizeEx");
    alloc_comb_t pAllocComb = (alloc_comb_t)GetProcAddress(kb, "PathAllocCombine");
    cch_comb_t pComb = (cch_comb_t)GetProcAddress(kb, "PathCchCombine");
    cch_app_t pApp = (cch_app_t)GetProcAddress(kb, "PathCchAppend");
    cch_rmbs_ex_t pRmBsEx = (cch_rmbs_ex_t)GetProcAddress(kb, "PathCchRemoveBackslashEx");
    cch_skip_t pSkip = (cch_skip_t)GetProcAddress(kb, "PathCchSkipRoot");
    cch_strip_pfx_t pStripPfx = (cch_strip_pfx_t)GetProcAddress(kb, "PathCchStripPrefix");
    cch_strip_root_t pStripRoot = (cch_strip_root_t)GetProcAddress(kb, "PathCchStripToRoot");
    cch_is_root_t pCchIsRoot = (cch_is_root_t)GetProcAddress(kb, "PathCchIsRoot");
    is_root_a_t pIsRootA = (is_root_a_t)GetProcAddress(kb, "PathIsRootA");
    is_root_w_t pIsRootW = (is_root_w_t)GetProcAddress(kb, "PathIsRootW");
    strip_a_t pStripA = (strip_a_t)GetProcAddress(kb, "PathStripToRootA");
    strip_w_t pStripW = (strip_w_t)GetProcAddress(kb, "PathStripToRootW");
    rmfs_a_t pRmfsA = (rmfs_a_t)GetProcAddress(kb, "PathRemoveFileSpecA");
    rmfs_w_t pRmfsW = (rmfs_w_t)GetProcAddress(kb, "PathRemoveFileSpecW");

    CHECK(pAllocCanon && pCanon && pCanonEx && pAllocComb && pComb && pApp && pRmBsEx &&
          pSkip && pStripPfx && pStripRoot && pCchIsRoot &&
          pIsRootA && pIsRootW && pStripA && pStripW && pRmfsA && pRmfsW, "Path* exports");
    if (!pAllocCanon || !pCanon || !pCanonEx || !pAllocComb || !pComb || !pApp || !pRmBsEx ||
        !pSkip || !pStripPfx || !pStripRoot || !pCchIsRoot ||
        !pIsRootA || !pIsRootW || !pStripA || !pStripW || !pRmfsA || !pRmfsW) return;

    /* 1. FORCE_ENABLE_LONG_NAME_PROCESS vs FORCE_DISABLE_LONG_NAME_PROCESS at 260 chars */
    static WCHAR long_in[PATHCCH_MAX_CCH + 2], outW[PATHCCH_MAX_CCH];
    long_in[0] = L'C'; long_in[1] = L':'; long_in[2] = L'\\';
    for (int i = 3; i < 260; i++) long_in[i] = L'a';
    long_in[260] = 0;

    WCHAR *alloc_out = NULL;
    HRESULT hr = pAllocCanon(long_in, PATHCCH_ALLOW_LONG_PATHS | PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS, &alloc_out);
    CHECK(hr == S_OK && alloc_out && wcslen(alloc_out) == 260 && wcsncmp(alloc_out, L"C:\\", 3) == 0,
          "FORCE_ENABLE_LONG should not prepend \\\\?\\ hr=%#lx", hr);
    if (alloc_out) LocalFree(alloc_out);

    alloc_out = NULL;
    hr = pAllocCanon(long_in, PATHCCH_ALLOW_LONG_PATHS | PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS, &alloc_out);
    CHECK(hr == S_OK && alloc_out && wcslen(alloc_out) == 264 && wcsncmp(alloc_out, L"\\\\?\\C:\\", 7) == 0,
          "FORCE_DISABLE_LONG should prepend \\\\?\\ hr=%#lx", hr);
    if (alloc_out) LocalFree(alloc_out);

    hr = pCanonEx(outW, PATHCCH_MAX_CCH, long_in, PATHCCH_ALLOW_LONG_PATHS | PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS);
    CHECK(hr == S_OK && wcslen(outW) == 260 && wcsncmp(outW, L"C:\\", 3) == 0, "CanonEx FORCE_ENABLE_LONG");
    hr = pCanonEx(outW, PATHCCH_MAX_CCH, long_in, PATHCCH_ALLOW_LONG_PATHS | PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS);
    CHECK(hr == S_OK && wcslen(outW) == 264 && wcsncmp(outW, L"\\\\?\\C:\\", 7) == 0, "CanonEx FORCE_DISABLE_LONG");

    /* 2. Combine/Append "X:\" + "C:" -> "C:\" */
    alloc_out = NULL;
    CHECK(pAllocComb(L"X:\\", L"C:", 0, &alloc_out) == S_OK && alloc_out && wcscmp(alloc_out, L"C:\\") == 0, "AllocCombine X:\\+C:");
    if (alloc_out) LocalFree(alloc_out);
    CHECK(pComb(outW, MAX_PATH, L"X:\\", L"C:") == S_OK && wcscmp(outW, L"C:\\") == 0, "CchCombine X:\\+C:");
    wcscpy(outW, L"X:\\");
    CHECK(pApp(outW, MAX_PATH, L"C:") == S_OK && wcscmp(outW, L"C:\\") == 0, "CchAppend X:\\+C:");

    /* 3. Rootless MAX_PATH - 4 E_RANGE vs rooted E_INSUFFICIENT */
    for (int i = 0; i < PATHCCH_MAX_CCH - 1; i++) long_in[i] = L'a';
    long_in[PATHCCH_MAX_CCH - 1] = 0;
    CHECK(pCanonEx(outW, 1, long_in, PATHCCH_ALLOW_LONG_PATHS) == E_EXCED_RANGE, "32767 rootless cch=1 ALLOW_LONG");

    long_in[MAX_PATH - 3] = 0; /* 257 'a's */
    outW[0] = L'#';
    CHECK(pCanon(outW, MAX_PATH, long_in) == E_EXCED_RANGE && outW[0] == 0, "257 rootless cch=MAX_PATH");
    CHECK(pCanonEx(outW, 1, long_in, 0) == E_EXCED_RANGE && outW[0] == 0, "257 rootless cch=1");

    long_in[0] = L'C'; long_in[1] = L':'; long_in[2] = L'\\';
    CHECK(pCanonEx(outW, 1, long_in, 0) == STRSAFE_E_INSUFFICIENT_BUFFER, "257 C:\\ cch=1");
    long_in[0] = L'\\'; long_in[1] = L'a'; long_in[2] = L'a';
    CHECK(pCanonEx(outW, 1, long_in, 0) == STRSAFE_E_INSUFFICIENT_BUFFER, "257 \\a cch=1");
    long_in[0] = L'a'; long_in[MAX_PATH - 4] = 0; /* 256 'a's */
    CHECK(pCanonEx(outW, 1, long_in, 0) == STRSAFE_E_INSUFFICIENT_BUFFER, "256 rootless cch=1");

    /* 4. PathCchRemoveBackslashEx keeps "\\" and "\\?\UNC\" */
    WCHAR *end = NULL;
    SIZE_T rem = 0;
    wcscpy(outW, L"\\\\");
    CHECK(pRmBsEx(outW, 3, &end, &rem) == S_FALSE && wcscmp(outW, L"\\\\") == 0 && end == outW + 1 && rem == 2,
          "RmBsEx \\\\");
    wcscpy(outW, L"\\\\?\\UNC\\");
    CHECK(pRmBsEx(outW, 9, &end, &rem) == S_FALSE && wcscmp(outW, L"\\\\?\\UNC\\") == 0 && end == outW + 7 && rem == 2,
          "RmBsEx \\\\?\\UNC\\");

    /* 5. PathCchSkipRoot UNC offsets */
    static const struct { const WCHAR *p; ptrdiff_t off; } skip_cases[] = {
        { L"\\\\.\\\\", 4 },
        { L"\\\\.\\\\a", 4 },
        { L"\\\\\\\\", 3 },
        { L"\\\\a\\\\b\\c\\", 4 },
        { L"\\\\?\\UNC\\\\", 9 },
        { L"\\\\?\\UNC\\\\a", 10 },
        { L"\\\\\\a", 4 },
        { L"\\\\\\.", 4 },
    };
    for (size_t i = 0; i < sizeof(skip_cases) / sizeof(skip_cases[0]); i++) {
        const WCHAR *e = NULL;
        hr = pSkip(skip_cases[i].p, &e);
        CHECK(hr == S_OK && e - skip_cases[i].p == skip_cases[i].off,
              "SkipRoot[%zu] hr=%#lx off=%td exp=%td", i, hr, e ? e - skip_cases[i].p : -1, skip_cases[i].off);
    }

    /* 6. PathCchStripPrefix / PathCchStripToRoot stripped-size cch + Volume GUID validation */
    wcscpy(outW, L"\\\\?\\C:\\");
    CHECK(pStripPfx(outW, 7) == S_OK && wcscmp(outW, L"C:\\") == 0, "StripPrefix cch=7");
    wcscpy(outW, L"\\\\?\\C:\\");
    CHECK(pStripPfx(outW, 3) == E_INVALIDARG, "StripPrefix cch=3");
    wcscpy(outW, L"\\\\?\\UNC\\");
    CHECK(pStripPfx(outW, 2) == E_INVALIDARG, "StripPrefix UNC cch=2");

    wcscpy(outW, L"C:\\a");
    CHECK(pStripRoot(outW, 4) == S_OK && wcscmp(outW, L"C:\\") == 0, "StripToRoot cch=4");
    wcscpy(outW, L"C:\\a");
    CHECK(pStripRoot(outW, 3) == E_INVALIDARG && outW[0] == 0, "StripToRoot cch=3");

    const WCHAR *bad_vol = L"\\\\?\\Volume{zaaaaaaa-bbbb-cccc-dddd-ffffffffffff}\\";
    const WCHAR *good_vol = L"\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-ffffffffffff}\\";
    CHECK(!pCchIsRoot(bad_vol) && pCchIsRoot(good_vol), "Volume GUID IsRoot");
    const WCHAR *e = NULL;
    CHECK(pSkip(bad_vol, &e) == E_INVALIDARG && pSkip(good_vol, &e) == S_OK && e == good_vol + 49, "Volume GUID SkipRoot");
    wcscpy(outW, bad_vol);
    CHECK(pStripRoot(outW, MAX_PATH) == E_INVALIDARG && outW[0] == 0, "Volume bad GUID StripToRoot");

    /* 7. shlwapi/kernelbase PathIsRoot/PathStripToRoot/PathRemoveFileSpec A vs W */
    char bufA[MAX_PATH];
    strcpy(bufA, "Q:/"); CHECK(pStripA(bufA) && strcmp(bufA, "Q:") == 0, "StripA Q:/");
    strcpy(bufA, "Q:"); CHECK(pStripA(bufA) && strcmp(bufA, "Q:") == 0, "StripA Q:");
    strcpy(bufA, "|:"); CHECK(!pStripA(bufA) && bufA[0] == 0, "StripA |:");
    strcpy(bufA, "|:"); CHECK(pRmfsA(bufA) && bufA[0] == 0, "RmfsA |:");
    strcpy(bufA, "0:/test1/test2"); CHECK(!pStripA(bufA) && bufA[0] == 0, "StripA 0:/...");
    strcpy(bufA, "Q:\\test1\\\\test2"); CHECK(pRmfsA(bufA) && strcmp(bufA, "Q:\\test1") == 0, "RmfsA double slash");
    strcpy(bufA, "Q:\\test1\\\\\\test2"); CHECK(pRmfsA(bufA) && strcmp(bufA, "Q:\\test1\\") == 0, "RmfsA triple slash");
    strcpy(bufA, "Q:\\test1\\test2\\\\"); CHECK(pRmfsA(bufA) && strcmp(bufA, "Q:\\test1\\test2") == 0, "RmfsA trailing double");
    strcpy(bufA, "\\\\?"); CHECK(!pIsRootA(bufA) && pRmfsA(bufA) && strcmp(bufA, "\\") == 0, "RmfsA \\\\?");
    strcpy(bufA, "\\\\\\."); CHECK(pIsRootA(bufA) && pRmfsA(bufA) && strcmp(bufA, "\\\\\\") == 0, "RmfsA \\\\\\.");
    strcpy(bufA, "\\\\\\\\."); CHECK(!pIsRootA(bufA) && pRmfsA(bufA) && strcmp(bufA, "\\\\") == 0, "RmfsA \\\\\\\\.");
    strcpy(bufA, "\\\\Q:"); CHECK(pIsRootA(bufA) && !pRmfsA(bufA) && strcmp(bufA, "\\\\Q:") == 0, "RmfsA \\\\Q:");
    strcpy(bufA, "\\\\a\\Q:"); CHECK(pIsRootA(bufA) && pRmfsA(bufA) && strcmp(bufA, "\\\\a") == 0, "RmfsA \\\\a\\Q:");
    strcpy(bufA, "\\\\?\\Q:\\"); CHECK(!pIsRootA(bufA) && !pStripA(bufA) && bufA[0] == 0, "A rejects \\\\?\\Q:\\");
    strcpy(bufA, "\\\\?\\Q:\\"); CHECK(pRmfsA(bufA) && strcmp(bufA, "\\\\?\\Q:") == 0, "RmfsA \\\\?\\Q:\\");

    wcscpy(outW, L"\\\\?\\Q:\\"); CHECK(pIsRootW(outW) && pStripW(outW) && wcscmp(outW, L"\\\\?\\Q:\\") == 0, "W accepts \\\\?\\Q:\\");
    wcscpy(outW, L"\\\\?\\Q:\\"); CHECK(!pRmfsW(outW) && wcscmp(outW, L"\\\\?\\Q:\\") == 0, "RmfsW \\\\?\\Q:\\");
    wcscpy(outW, good_vol); CHECK(pIsRootW(outW) && pStripW(outW) && wcscmp(outW, good_vol) == 0, "W accepts Volume GUID");
    wcscpy(outW, good_vol); CHECK(!pRmfsW(outW) && wcscmp(outW, good_vol) == 0, "RmfsW Volume GUID");
    wcscpy(outW, L"\\\\?\\UNC\\Q:\\"); CHECK(pStripW(outW) && wcscmp(outW, L"\\\\?\\UNC\\Q:") == 0, "StripW \\\\?\\UNC\\Q:\\");

    /* 8. Guard-page safety: short NUL-terminated "\\?\Volume{" right before PAGE_NOACCESS must not overread */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
            const WCHAR short_vol[] = L"\\\\?\\Volume{";
            const size_t n = sizeof(short_vol) / sizeof(short_vol[0]); /* includes NUL (12 WCHARs) */
            WCHAR *edge = (WCHAR *)(pages + 4096 - n * sizeof(WCHAR));
            memcpy(edge, short_vol, sizeof(short_vol));
            CHECK(!pCchIsRoot(edge), "guard PathCchIsRoot");
            CHECK(!pIsRootW(edge), "guard PathIsRootW");
            const WCHAR *re = NULL;
            CHECK(pSkip(edge, &re) == E_INVALIDARG, "guard PathCchSkipRoot");
            CHECK(pCanon(outW, MAX_PATH, edge) == S_OK && wcscmp(outW, short_vol) == 0, "guard PathCchCanonicalize");
            CHECK(pRmfsW(edge) && wcscmp(edge, L"\\\\?") == 0, "guard PathRemoveFileSpecW");
            memcpy(edge, short_vol, sizeof(short_vol));
            CHECK(!pStripW(edge) && edge[0] == 0, "guard PathStripToRootW");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    test_process_vm();
    test_pathcch_and_shlwapi();
    if (g_fails) {
        fprintf(stderr, "WAVE_1290_KERNELBASE_CONFORMANCE FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1290_KERNELBASE_CONFORMANCE OK\n");
    return 0;
}
