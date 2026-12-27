/*
 * Focused dual-arch regression test for Sweep 131 W2+W3, Sweep 132 W3,
 * Push 165 golden-red Groups S2/S3/S4, and Hunt 21 H21-S2-21:
 *   1. S131-OPEN-1 (file.cpp): SetFileInformationByHandle(FileRenameInfo/Ex)
 *      checks size < sizeof(FILE_RENAME_INFO) (3*sizeof(void*)) -> ERROR_BAD_LENGTH (24),
 *      while size >= sizeof(FILE_RENAME_INFO) with empty name keeps ERROR_INVALID_NAME (123).
 *   2. S132-OPEN-3 (file.cpp): GetVolumeInformationByHandleW with all-NULL output
 *      pointers fast-returns TRUE preserving LastError even for INVALID_HANDLE_VALUE/pipes.
 *   3. S131-OPEN-5 (registry.cpp): RegSaveKeyExW/A validates target parent directory
 *      before Flags -> ERROR_PATH_NOT_FOUND (3) on missing parent dir even with bad flags,
 *      while existing parent dir + bad flags still returns ERROR_INVALID_PARAMETER (87).
 *   4. S132-OPEN-14 (registry.cpp): RegLoadAppKeyW/A initializes an existing 0-byte file
 *      cleanly (ERROR_SUCCESS) while still rejecting non-empty corrupt files (ERROR_BADDB).
 *   5. Group S4 (registry.cpp): RegSetValueExA/from_ansi_try enforces genuine Win32 DWORD
 *      UTF-16 byte bound (<= UINT32_MAX) instantly without 4 GiB snap alloc/hang, plus
 *      multi-chunk (>256 KiB) ANSI->UTF-16 round-trip and 2-page guard wraparound check.
 *   6. S131-OPEN-8 (gdi_text.cpp): GetOutlineTextMetricsW/A writes full required size
 *      into otmSize even when cbData is partial (sizeof(OUTLINETEXTMETRICW/A)).
 *   7. S132-OPEN-6 (gdi_text.cpp): AddFontMemResourceEx rejects non-NULL pReserved
 *      returning NULL while leaving LastError and *pcFonts untouched.
 *   8. S131-OPEN-6 (nls.cpp): LCMapStringEx with LCMAP_TITLECASE clears LastError to 0
 *      on success while preserving ERROR_INSUFFICIENT_BUFFER on failure.
 *   9. Group S3 & H21-S2-21 (try_alloc.h, d3drm.cpp): ReserveSpace/AddGroup reject
 *      impossible multi-tens-of-GiB requests via tt::can_alloc_hw (-> E_OUTOFMEMORY),
 *      SetSearchPath/AddSearchPath accept >4096-byte paths, and .x mesh loader accepts
 *      counts >0x10000 without artificial caps.
 *  10. Group S2 (d2d1_target.cpp, d2d1_list.cpp): Direct RT & CommandList DrawGlyphRun
 *      uncapped beyond 1<<24 and probe guest arrays before allocating (-> E_INVALIDARG
 *      on short/overflowing glyph arrays, including 32-bit wraparound counts).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <d3drm.h>
#define CINTERFACE
#define D3DCOLORVALUE_DEFINED
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); } \
} while (0)

#define SENTINEL_ERR 0x13572468u

/* ================================================================== 1 & 2. file.cpp */
typedef struct {
    union {
        BOOLEAN ReplaceIfExists;
        DWORD Flags;
    };
    HANDLE RootDirectory;
    DWORD FileNameLength;
    WCHAR FileName[64];
} TEST_FILE_RENAME;

static void test_file_s131_s132(const WCHAR *dir)
{
    WCHAR p[MAX_PATH];
    _snwprintf(p, MAX_PATH, L"%ls\\ren_s131.txt", dir);
    HANDLE h = CreateFileW(p, DELETE | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW ren_s131");
    if (h != INVALID_HANDLE_VALUE) {
        TEST_FILE_RENAME ri;
        memset(&ri, 0, sizeof(ri));
        /* S131-OPEN-1: offsetof(FileName)+2 is 22 (x64) / 14 (x86) < sizeof(FILE_RENAME_INFO) (24 / 16) */
        DWORD short_sz = (DWORD)(offsetof(TEST_FILE_RENAME, FileName) + sizeof(WCHAR));
        DWORD min_full = (DWORD)(2 * sizeof(void *) + 8);

        SetLastError(SENTINEL_ERR);
        BOOL r1 = SetFileInformationByHandle(h, FileRenameInfo, &ri, short_sz);
        DWORD e1 = GetLastError();
        CHECK(!r1 && e1 == ERROR_BAD_LENGTH,
              "S131-OPEN-1 FileRenameInfo short_sz=%lu want 24 got r=%d err=%lu",
              (unsigned long)short_sz, r1, (unsigned long)e1);

        SetLastError(SENTINEL_ERR);
        BOOL r2 = SetFileInformationByHandle(h, 22 /* FileRenameInfoEx */, &ri, short_sz);
        DWORD e2 = GetLastError();
        CHECK(!r2 && e2 == ERROR_BAD_LENGTH,
              "S131-OPEN-1 FileRenameInfoEx short_sz=%lu want 24 got r=%d err=%lu",
              (unsigned long)short_sz, r2, (unsigned long)e2);

        /* Full sizeof(FILE_RENAME_INFO) with empty NUL filename still returns ERROR_INVALID_NAME (123) */
        SetLastError(SENTINEL_ERR);
        BOOL r3 = SetFileInformationByHandle(h, FileRenameInfo, &ri, min_full);
        DWORD e3 = GetLastError();
        CHECK(!r3 && e3 == ERROR_INVALID_NAME,
              "S131-OPEN-1 FileRenameInfo min_full=%lu empty want 123 got r=%d err=%lu",
              (unsigned long)min_full, r3, (unsigned long)e3);

        CloseHandle(h);
        DeleteFileW(p);
    }

    /* S132-OPEN-3: GetVolumeInformationByHandleW with all-NULL out ptrs fast-returns TRUE */
    SetLastError(SENTINEL_ERR);
    BOOL vinv = GetVolumeInformationByHandleW(INVALID_HANDLE_VALUE, NULL, 0, NULL, NULL, NULL, NULL, 0);
    DWORD einv = GetLastError();
    CHECK(vinv && einv == SENTINEL_ERR,
          "S132-OPEN-3 GetVolInfo(INVALID, all-NULL) want 1/kept got %d/%#lx",
          vinv, (unsigned long)einv);

    HANDLE pr = NULL, pw = NULL;
    if (CreatePipe(&pr, &pw, NULL, 0)) {
        SetLastError(SENTINEL_ERR);
        BOOL vpip = GetVolumeInformationByHandleW(pr, NULL, 0, NULL, NULL, NULL, NULL, 0);
        DWORD epip = GetLastError();
        CHECK(vpip && epip == SENTINEL_ERR,
              "S132-OPEN-3 GetVolInfo(pipe, all-NULL) want 1/kept got %d/%#lx",
              vpip, (unsigned long)epip);
        CloseHandle(pr);
        CloseHandle(pw);
    }

    DWORD serial = 0;
    SetLastError(SENTINEL_ERR);
    BOOL vbad = GetVolumeInformationByHandleW(INVALID_HANDLE_VALUE, NULL, 0, &serial, NULL, NULL, NULL, 0);
    DWORD ebad = GetLastError();
    CHECK(!vbad && ebad == ERROR_INVALID_HANDLE,
          "S132-OPEN-3 GetVolInfo(INVALID, &serial) want 0/6 got %d/%lu",
          vbad, (unsigned long)ebad);
}

/* ================================================================== 3, 4, 5. registry.cpp */
static void test_registry_s131_s132_s4(const WCHAR *dir)
{
    WCHAR sub[96];
    _snwprintf(sub, 96, L"Software\\TitaniaS131S132Golden_%lu", (unsigned long)GetCurrentProcessId());
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (!hk) return;

    /* S131-OPEN-5: RegSaveKeyExW/A path parent checked before Flags */
    LONG r_n = RegSaveKeyExW(hk, NULL, NULL, REG_STANDARD_FORMAT);
    CHECK(r_n == ERROR_INVALID_PARAMETER, "S131-OPEN-5 RegSaveKeyExW(NULL) want 87 got %ld", r_n);

    LONG r_w = RegSaveKeyExW(hk, L"C:\\s131_nosuchdir_golden_999\\hive.dat", NULL, 0x9999u);
    CHECK(r_w == ERROR_PATH_NOT_FOUND, "S131-OPEN-5 RegSaveKeyExW missing dir + bad flags want 3 got %ld", r_w);

    LONG r_a = RegSaveKeyExA(hk, "C:\\s131_nosuchdir_golden_999\\hive.dat", NULL, 0x9999u);
    CHECK(r_a == ERROR_PATH_NOT_FOUND, "S131-OPEN-5 RegSaveKeyExA missing dir + bad flags want 3 got %ld", r_a);

    WCHAR bad_fl_path[MAX_PATH];
    _snwprintf(bad_fl_path, MAX_PATH, L"%ls\\bad_flags_s131.hiv", dir);
    DeleteFileW(bad_fl_path);
    LONG r_bf = RegSaveKeyExW(hk, bad_fl_path, NULL, 0x9999u);
    CHECK(r_bf == ERROR_INVALID_PARAMETER && GetFileAttributesW(bad_fl_path) == INVALID_FILE_ATTRIBUTES,
          "S131-OPEN-5 RegSaveKeyExW existing dir + bad flags want 87 & no file got %ld", r_bf);

    /* S132-OPEN-14: RegLoadAppKeyW/A initializes existing 0-byte file */
    typedef LONG (WINAPI *fn_rlakW)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
    typedef LONG (WINAPI *fn_rlakA)(LPCSTR, PHKEY, REGSAM, DWORD, DWORD);
    HMODULE hadv = GetModuleHandleW(L"advapi32.dll");
    fn_rlakW p_rlakW = hadv ? (fn_rlakW)GetProcAddress(hadv, "RegLoadAppKeyW") : NULL;
    fn_rlakA p_rlakA = hadv ? (fn_rlakA)GetProcAddress(hadv, "RegLoadAppKeyA") : NULL;
    CHECK(p_rlakW != NULL && p_rlakA != NULL, "GetProcAddress RegLoadAppKeyW/A");
    if (p_rlakW && p_rlakA) {
        WCHAR empW[MAX_PATH], empA_w[MAX_PATH], junkW[MAX_PATH];
        _snwprintf(empW, MAX_PATH, L"%ls\\empty_w.hiv", dir);
        _snwprintf(empA_w, MAX_PATH, L"%ls\\empty_a.hiv", dir);
        _snwprintf(junkW, MAX_PATH, L"%ls\\junk.hiv", dir);

        HANDLE hf = CreateFileW(empW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        HKEY ah = NULL;
        LONG r0 = p_rlakW(empW, &ah, KEY_ALL_ACCESS, 0, 0);
        CHECK(r0 == ERROR_SUCCESS && ah != NULL, "S132-OPEN-14 RegLoadAppKeyW(0-byte) want 0 got %ld", r0);
        if (ah) {
            DWORD val = 0x12345678u;
            CHECK(RegSetValueExW(ah, L"Marker", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS,
                  "S132-OPEN-14 write into initialized 0-byte app hive");
            RegCloseKey(ah);
            ah = NULL;
            /* Reopen and verify persistence */
            LONG r0b = p_rlakW(empW, &ah, KEY_READ, 0, 0);
            DWORD outv = 0, outsz = sizeof(outv);
            CHECK(r0b == ERROR_SUCCESS && ah != NULL &&
                  RegQueryValueExW(ah, L"Marker", NULL, NULL, (BYTE *)&outv, &outsz) == ERROR_SUCCESS &&
                  outv == 0x12345678u,
                  "S132-OPEN-14 reopen initialized app hive r=%ld val=%#lx", r0b, (unsigned long)outv);
            if (ah) RegCloseKey(ah);
        }
        DeleteFileW(empW);

        /* ANSI sibling */
        hf = CreateFileW(empA_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        char empA[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, empA_w, -1, empA, MAX_PATH, NULL, NULL);
        ah = NULL;
        LONG ra = p_rlakA(empA, &ah, KEY_READ, 0, 0);
        CHECK(ra == ERROR_SUCCESS && ah != NULL, "S132-OPEN-14 RegLoadAppKeyA(0-byte) want 0 got %ld", ra);
        if (ah) RegCloseKey(ah);
        DeleteFileW(empA_w);

        /* Non-empty corrupt file still fails with ERROR_BADDB (1009) */
        hf = CreateFileW(junkW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hf, "JUNKDATA", 8, &nw, NULL);
            CloseHandle(hf);
        }
        ah = NULL;
        LONG rj = p_rlakW(junkW, &ah, KEY_READ, 0, 0);
        CHECK(rj == ERROR_BADDB && ah == NULL, "S132-OPEN-14 corrupt hive want 1009 got %ld", rj);
        if (ah) RegCloseKey(ah);
        DeleteFileW(junkW);
    }

    /* Group S4: chunked multi-block ANSI->UTF-16 (>256 KiB) + guard-page wrap + >UINT32_MAX bound */
    {
        const DWORD big_len = 300u * 1024u;
        char *abuf = (char *)malloc(big_len + 1);
        CHECK(abuf != NULL, "malloc 300KiB ansi");
        if (abuf) {
            for (DWORD i = 0; i < big_len; i++) abuf[i] = (char)('A' + (i % 26));
            abuf[big_len] = '\0';
            LONG rset = RegSetValueExA(hk, "chunk300k", 0, REG_SZ, (const BYTE *)abuf, big_len + 1);
            CHECK(rset == ERROR_SUCCESS, "S4 chunked 300KiB RegSetValueExA r=%ld", rset);
            DWORD qsz = 0, qty = 0;
            LONG rq = RegQueryValueExW(hk, L"chunk300k", NULL, &qty, NULL, &qsz);
            CHECK(rq == ERROR_SUCCESS && qty == REG_SZ && qsz == (big_len + 1) * 2,
                  "S4 chunked 300KiB QueryW size r=%ld sz=%lu", rq, (unsigned long)qsz);
            WCHAR *wbuf = (WCHAR *)malloc(qsz ? qsz : 2);
            if (wbuf && qsz == (big_len + 1) * 2) {
                rq = RegQueryValueExW(hk, L"chunk300k", NULL, &qty, (BYTE *)wbuf, &qsz);
                CHECK(rq == ERROR_SUCCESS && wbuf[0] == L'A' && wbuf[262143] == (WCHAR)('A' + (262143 % 26)) &&
                      wbuf[262144] == (WCHAR)('A' + (262144 % 26)) && wbuf[big_len - 1] == (WCHAR)('A' + ((big_len - 1) % 26)) &&
                      wbuf[big_len] == 0,
                      "S4 chunked 300KiB boundary chars");
            }
            free(wbuf);
            free(abuf);
        }

        /* 2-page guard wraparound check (both arches, <1ms) */
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (gp) {
            DWORD oldp = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            gp[4094] = 'X'; gp[4095] = 'Y';
            LONG rw_a = RegSetValueExA(hk, "gwrap_a", 0, REG_SZ, gp + 4094, 0xFFFFFFFFu);
            LONG rw_w = RegSetValueExW(hk, L"gwrap_w", 0, REG_SZ, gp + 4094, 0xFFFFFFFEu);
            DWORD qsz = 0;
            CHECK(rw_a == ERROR_NOACCESS && RegQueryValueExA(hk, "gwrap_a", NULL, NULL, NULL, &qsz) == ERROR_FILE_NOT_FOUND,
                  "S4 guard wrap ANSI want 998+notfound got %ld", rw_a);
            CHECK(rw_w == ERROR_NOACCESS && RegQueryValueExW(hk, L"gwrap_w", NULL, NULL, NULL, &qsz) == ERROR_FILE_NOT_FOUND,
                  "S4 guard wrap UTF-16 want 998+notfound got %ld", rw_w);
            VirtualFree(gp, 0, MEM_RELEASE);
        }

#if defined(_WIN64) || defined(__x86_64__)
        /* Genuine DWORD UTF-16 byte bound (> UINT32_MAX): must reject instantly without 4 GiB snap/hang */
        BYTE *huge = (BYTE *)VirtualAlloc(NULL, (SIZE_T)0x100001000ULL, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(huge != NULL, "VirtualAlloc 4GiB+4KiB lazy");
        if (huge) {
            DWORD t0 = GetTickCount();
            LONG r_ovf1 = RegSetValueExA(hk, "ovf_4g", 0, REG_SZ, huge, 0xFFFFFFFFu);
            LONG r_ovf2 = RegSetValueExA(hk, "ovf_2g", 0, REG_SZ, huge, 0x80000000u);
            DWORD dt = GetTickCount() - t0;
            DWORD qsz = 0;
            CHECK(r_ovf1 == ERROR_NO_SYSTEM_RESOURCES && r_ovf2 == ERROR_NO_SYSTEM_RESOURCES && dt < 2000,
                  "S4 >UINT32_MAX UTF-16 bound r1=%ld r2=%ld dt=%lums", r_ovf1, r_ovf2, (unsigned long)dt);
            CHECK(RegQueryValueExA(hk, "ovf_4g", NULL, NULL, NULL, &qsz) == ERROR_FILE_NOT_FOUND,
                  "S4 ovf_4g must not be stored");
            VirtualFree(huge, 0, MEM_RELEASE);
        }
#endif
    }

    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
}

/* ================================================================== 6 & 7. gdi_text.cpp */
static void test_gdi_text_s131_s132(void)
{
    /* S131-OPEN-8: GetOutlineTextMetricsW/A otmSize == full required size even on partial cbData */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc) {
        HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                               OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY,
                               DEFAULT_PITCH | FF_DONTCARE, L"Arial");
        HGDIOBJ oldf = hf ? SelectObject(dc, hf) : NULL;

        UINT szW = GetOutlineTextMetricsW(dc, 0, NULL);
        CHECK(szW > sizeof(OUTLINETEXTMETRICW), "GetOutlineTextMetricsW(0) szW=%u", szW);
        OUTLINETEXTMETRICW otmW;
        memset(&otmW, 0, sizeof(otmW));
        UINT rW = GetOutlineTextMetricsW(dc, sizeof(otmW), &otmW);
        CHECK(rW == sizeof(otmW) && otmW.otmSize == szW,
              "S131-OPEN-8 OTMW partial rW=%u otmSize=%u want szW=%u", rW, otmW.otmSize, szW);

        UINT szA = GetOutlineTextMetricsA(dc, 0, NULL);
        CHECK(szA > sizeof(OUTLINETEXTMETRICA), "GetOutlineTextMetricsA(0) szA=%u", szA);
        OUTLINETEXTMETRICA otmA;
        memset(&otmA, 0, sizeof(otmA));
        UINT rA = GetOutlineTextMetricsA(dc, sizeof(otmA), &otmA);
        CHECK(rA == sizeof(otmA) && otmA.otmSize == szA,
              "S131-OPEN-8 OTMA partial rA=%u otmSize=%u want szA=%u", rA, otmA.otmSize, szA);

        if (oldf) SelectObject(dc, oldf);
        if (hf) DeleteObject(hf);
        DeleteDC(dc);
    }

    /* S132-OPEN-6: AddFontMemResourceEx non-NULL pReserved -> NULL, LastError & *pcFonts untouched */
    BYTE junk[16] = { 0 };
    DWORD nf = 99;
    SetLastError(SENTINEL_ERR);
    HANDLE fm = AddFontMemResourceEx(junk, sizeof(junk), (PVOID)(uintptr_t)1, &nf);
    DWORD efm = GetLastError();
    CHECK(fm == NULL && efm == SENTINEL_ERR && nf == 99,
          "S132-OPEN-6 AddFontMemResourceEx(pReserved=1) want NULL/kept/99 got %p/%#lx/%lu",
          fm, (unsigned long)efm, (unsigned long)nf);
}

/* ================================================================== 8. nls.cpp */
static void test_nls_s131(void)
{
    typedef int (WINAPI *fn_lcmap_ex)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    fn_lcmap_ex p_lcmap = hk32 ? (fn_lcmap_ex)GetProcAddress(hk32, "LCMapStringEx") : NULL;
    CHECK(p_lcmap != NULL, "GetProcAddress LCMapStringEx");
    if (!p_lcmap) return;

    WCHAR out[16] = { 0 };
    SetLastError(SENTINEL_ERR);
    int n = p_lcmap(L"" /* LOCALE_NAME_INVARIANT */, LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"a", -1, out, 16, NULL, NULL, 0);
    DWORD e = GetLastError();
    CHECK(n == 2 && out[0] == L'A' && e == 0,
          "S131-OPEN-6 LCMapStringEx(TITLECASE) want n=2/'A'/err=0 got n=%d/0x%04x/err=%#lx",
          n, (unsigned)out[0], (unsigned long)e);

    /* Undersized buffer must still fail with ERROR_INSUFFICIENT_BUFFER (122) */
    SetLastError(SENTINEL_ERR);
    int n2 = p_lcmap(L"", LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"abc", -1, out, 1, NULL, NULL, 0);
    DWORD e2 = GetLastError();
    CHECK(n2 == 0 && e2 == ERROR_INSUFFICIENT_BUFFER,
          "S131-OPEN-6 LCMapStringEx(TITLECASE small) want 0/122 got %d/%lu", n2, (unsigned long)e2);
}

/* ================================================================== 9. d3drm.cpp (S3 + H21-S2-21) */
static void test_d3drm_s3_h21(void)
{
    typedef HRESULT (WINAPI *pfn_Direct3DRMCreate)(IDirect3DRM **);
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibraryA(d3drm.dll)");
    if (!h) return;
    pfn_Direct3DRMCreate pCreate = (pfn_Direct3DRMCreate)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress(Direct3DRMCreate)");
    if (!pCreate) return;

    IDirect3DRM *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(hr == D3DRM_OK && drm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!drm) return;

    /* Group S3: ReserveSpace hardware-RAM guard against Linux overcommit */
    IDirect3DRMMeshBuilder *mb = NULL;
    hr = IDirect3DRM_CreateMeshBuilder(drm, &mb);
    CHECK(hr == D3DRM_OK && mb != NULL, "CreateMeshBuilder hr=%#lx", (unsigned long)hr);
    if (mb) {
        hr = IDirect3DRMMeshBuilder_ReserveSpace(mb, 0x7FFFFFFFu, 0, 0);
        CHECK(hr == E_OUTOFMEMORY, "S3 ReserveSpace(0x7FFFFFFF,0,0) want E_OUTOFMEMORY got %#lx", (unsigned long)hr);
        hr = IDirect3DRMMeshBuilder_ReserveSpace(mb, 0x40000000u, 0x40000000u, 0x40000000u);
        CHECK(hr == E_OUTOFMEMORY, "S3 ReserveSpace(0x40000000*3) want E_OUTOFMEMORY got %#lx", (unsigned long)hr);

        /* H21-S2-21: .x mesh loader uncapped (>0x10000 material count declared in MeshMaterialList) */
        static const char x_mesh[] =
            "xof 0302txt 0064\n"
            "Mesh M {\n"
            "  3; 0.0;0.0;0.0;, 1.0;0.0;0.0;, 0.0;1.0;0.0;;\n"
            "  1; 3;0,1,2;;\n"
            "  MeshMaterialList {\n"
            "    70000;\n"
            "    1;\n"
            "    0;;\n"
            "    Material {\n"
            "      1.0;0.0;0.0;1.0;;\n"
            "      1.0;\n"
            "      0.0;0.0;0.0;;\n"
            "      0.0;0.0;0.0;;\n"
            "    }\n"
            "  }\n"
            "}\n";
        D3DRMLOADMEMORY mem = { (void *)x_mesh, (DWORD)(sizeof(x_mesh) - 1) };
        hr = IDirect3DRMMeshBuilder_Load(mb, &mem, NULL, D3DRMLOAD_FROMMEMORY, NULL, NULL);
        CHECK(hr == D3DRM_OK && IDirect3DRMMeshBuilder_GetFaceCount(mb) == 1,
              "H21-S2-21 Load .x MeshMaterialList(70000) hr=%#lx faces=%d",
              (unsigned long)hr, IDirect3DRMMeshBuilder_GetFaceCount(mb));
        IDirect3DRMMeshBuilder_Release(mb);
    }

    /* Group S3: AddGroup hardware-RAM guard without artificial 0x1000000u cap */
    IDirect3DRMMesh *mesh = NULL;
    hr = IDirect3DRM_CreateMesh(drm, &mesh);
    if (SUCCEEDED(hr) && mesh) {
        D3DRMGROUPINDEX gid = 0;
        hr = IDirect3DRMMesh_AddGroup(mesh, 0x7FFFFFFFu, 0, 3, NULL, &gid);
        CHECK(hr == E_OUTOFMEMORY, "S3 AddGroup(0x7FFFFFFF) want E_OUTOFMEMORY got %#lx", (unsigned long)hr);
        unsigned fd[3] = { 0, 1, 2 };
        hr = IDirect3DRMMesh_AddGroup(mesh, 3, 1, 3, fd, &gid);
        CHECK(hr == D3DRM_OK && gid == 0, "S3 AddGroup valid hr=%#lx", (unsigned long)hr);
        IDirect3DRMMesh_Release(mesh);
    }

    /* H21-S2-21: SetSearchPath / AddSearchPath > 4096 bytes */
    {
        char *bigp = (char *)malloc(5001);
        char *got = (char *)malloc(10100);
        CHECK(bigp && got, "malloc 5000B search path");
        if (bigp && got) {
            memset(bigp, 'a', 5000);
            bigp[5000] = '\0';
            hr = IDirect3DRM_SetSearchPath(drm, bigp);
            CHECK(hr == D3DRM_OK, "H21-S2-21 SetSearchPath(5000B) want D3DRM_OK got %#lx", (unsigned long)hr);
            DWORD sz = 10100;
            hr = IDirect3DRM_GetSearchPath(drm, &sz, got);
            CHECK(hr == D3DRM_OK && sz == 5001 && memcmp(got, bigp, 5001) == 0,
                  "H21-S2-21 GetSearchPath(5000B) hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

            hr = IDirect3DRM_AddSearchPath(drm, bigp);
            CHECK(hr == D3DRM_OK, "H21-S2-21 AddSearchPath(5000B) want D3DRM_OK got %#lx", (unsigned long)hr);
            sz = 10100;
            hr = IDirect3DRM_GetSearchPath(drm, &sz, got);
            CHECK(hr == D3DRM_OK && sz == 10002 && got[5000] == ';',
                  "H21-S2-21 GetSearchPath after Add hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
        }
        free(bigp);
        free(got);
    }

    IDirect3DRM_Release(drm);
}

/* ================================================================== 10. d2d1 (Group S2) */
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

typedef struct { void **vtbl; } StubObj;
static ULONG WINAPI s_ref(void *self) { (void)self; return 1; }
static HRESULT WINAPI s_unk_qi(void *self, REFIID riid, void **out) { (void)self; (void)riid; *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI s_dev_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDXGIDevice) || IsEqualGUID(riid, &IID_ID3D11Device)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *s_unk_vtbl[3] = { (void *)s_unk_qi, (void *)s_ref, (void *)s_ref };
static StubObj s_obj = { s_unk_vtbl };
static void *s_ctx_vtbl[120];
static StubObj s_ctx = { s_ctx_vtbl };
static void WINAPI s_nop(void *self) { (void)self; }
static HRESULT WINAPI s_cbuf(void *self, const void *a, const void *b, void **out) { (void)self; (void)a; (void)b; *out = &s_obj; return S_OK; }
static HRESULT WINAPI s_cvs(void *self, const void *a, SIZE_T b, void *c, void **out) { (void)self; (void)a; (void)b; (void)c; *out = &s_obj; return S_OK; }
static HRESULT WINAPI s_cst(void *self, const void *a, void **out) { (void)self; (void)a; *out = &s_obj; return S_OK; }
static UINT WINAPI s_fl(void *self) { (void)self; return D3D_FEATURE_LEVEL_11_0; }
static HRESULT WINAPI s_ok(void *self) { (void)self; return S_OK; }
static void WINAPI s_getctx(void *self, void **out) { (void)self; *out = &s_ctx; }
static void *s_dev_vtbl[44];
static StubObj s_dev = { s_dev_vtbl };

static void test_d2d1_s2(void)
{
    for (int i = 0; i < 120; i++) s_ctx_vtbl[i] = (void *)s_nop;
    s_ctx_vtbl[0] = (void *)s_unk_qi; s_ctx_vtbl[1] = (void *)s_ref; s_ctx_vtbl[2] = (void *)s_ref;
    memset(s_dev_vtbl, 0, sizeof(s_dev_vtbl));
    s_dev_vtbl[0] = (void *)s_dev_qi; s_dev_vtbl[1] = (void *)s_ref; s_dev_vtbl[2] = (void *)s_ref;
    s_dev_vtbl[3] = (void *)s_cbuf; s_dev_vtbl[5] = (void *)s_cbuf; s_dev_vtbl[7] = (void *)s_cbuf; s_dev_vtbl[9] = (void *)s_cbuf;
    s_dev_vtbl[12] = (void *)s_cvs; s_dev_vtbl[15] = (void *)s_cvs;
    s_dev_vtbl[20] = (void *)s_cst; s_dev_vtbl[22] = (void *)s_cst; s_dev_vtbl[23] = (void *)s_cst;
    s_dev_vtbl[37] = (void *)s_fl; s_dev_vtbl[39] = (void *)s_ok; s_dev_vtbl[40] = (void *)s_getctx;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hd2d && hdw, "LoadLibrary d2d1/dwrite");
    if (!hd2d || !hdw) return;

    pfn_D2D1CreateFactory pD2D = (pfn_D2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
    pfn_DWriteCreateFactory pDW = (pfn_DWriteCreateFactory)GetProcAddress(hdw, "DWriteCreateFactory");
    if (!pD2D || !pDW) return;

    ID2D1Factory1 *fac1 = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (FAILED(pD2D(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac1)) || !fac1) return;
    if (FAILED(ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&s_dev, &dev)) || !dev) { IUnknown_Release((IUnknown *)fac1); return; }
    if (FAILED(ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) || !dc) {
        IUnknown_Release((IUnknown *)dev); IUnknown_Release((IUnknown *)fac1); return;
    }

    ID2D1SolidColorBrush *br = NULL;
    ID2D1CommandList *cl = NULL;
    ID2D1Bitmap1 *bmp = NULL;
    D2D1_COLOR_F black = { 0, 0, 0, 1 };
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    rt->lpVtbl->CreateSolidColorBrush(rt, &black, NULL, &br);
    ID2D1DeviceContext_CreateCommandList(dc, &cl);
    D2D1_BITMAP_PROPERTIES1 bp;
    memset(&bp, 0, sizeof(bp));
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f; bp.dpiY = 96.0f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_SIZE_U bsz = { 16, 16 };
    dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);

    IDWriteFactory *dwf = NULL;
    IDWriteFontCollection *fc = NULL;
    IDWriteFontFamily *ff = NULL;
    IDWriteFont *fnt = NULL;
    IDWriteFontFace *face = NULL;
    if (SUCCEEDED(pDW(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dwf)) && dwf &&
        SUCCEEDED(IDWriteFactory_GetSystemFontCollection(dwf, &fc, FALSE)) && fc &&
        IDWriteFontCollection_GetFontFamilyCount(fc) > 0 &&
        SUCCEEDED(IDWriteFontCollection_GetFontFamily(fc, 0, &ff)) && ff &&
        SUCCEEDED(IDWriteFontFamily_GetFont(ff, 0, &fnt)) && fnt) {
        IDWriteFont_CreateFontFace(fnt, &face);
    }

    CHECK(br && cl && bmp && face, "D2D1/DWrite setup");
    if (br && cl && bmp && face) {
        UINT16 gid = 1;
        DWRITE_GLYPH_RUN run;
        memset(&run, 0, sizeof(run));
        run.fontFace = face;
        run.fontEmSize = 12.0f;
        run.glyphIndices = &gid;
        D2D1_POINT_2F org = { 0, 0 };

        /* Direct RT: uncapped beyond 1<<24 -> short buffer fails tt_mem_readable -> E_INVALIDARG (was E_OUTOFMEMORY) */
        ID2D1DeviceContext_SetTarget(dc, (void *)bmp);
        ID2D1RenderTarget_BeginDraw(rt);
        run.glyphCount = (1u << 24) + 1u;
        ID2D1RenderTarget_DrawGlyphRun(rt, org, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        HRESULT hr1 = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr1 == E_INVALIDARG, "S2 Direct RT DrawGlyphRun (1<<24)+1 short buf want E_INVALIDARG got %#lx", (unsigned long)hr1);

        /* Direct RT: 32-bit checked_mul overflow count (0x80000001u * 2 wraps on i386) -> E_INVALIDARG */
        ID2D1RenderTarget_BeginDraw(rt);
        run.glyphCount = 0x80000001u;
        ID2D1RenderTarget_DrawGlyphRun(rt, org, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        HRESULT hr2 = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr2 == E_INVALIDARG, "S2 Direct RT DrawGlyphRun 0x80000001 want E_INVALIDARG got %#lx", (unsigned long)hr2);

        /* CommandList: probes guest arrays BEFORE malloc(size_total) -> fast E_INVALIDARG */
        ID2D1DeviceContext_SetTarget(dc, (void *)cl);
        DWORD t0 = GetTickCount();
        ID2D1RenderTarget_BeginDraw(rt);
        run.glyphCount = (1u << 24) + 1u;
        dc->lpVtbl->DrawGlyphRun(dc, org, &run, NULL, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        HRESULT hr3 = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        DWORD dt = GetTickCount() - t0;
        CHECK(hr3 == E_INVALIDARG && dt < 1000,
              "S2 CommandList DrawGlyphRun (1<<24)+1 short buf want E_INVALIDARG got %#lx dt=%lums",
              (unsigned long)hr3, (unsigned long)dt);

        ID2D1RenderTarget_BeginDraw(rt);
        run.glyphCount = 0x80000001u;
        dc->lpVtbl->DrawGlyphRun(dc, org, &run, NULL, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        HRESULT hr4 = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr4 == E_INVALIDARG, "S2 CommandList DrawGlyphRun 0x80000001 want E_INVALIDARG got %#lx", (unsigned long)hr4);

        ID2D1DeviceContext_SetTarget(dc, NULL);
    }

    if (face) IDWriteFontFace_Release(face);
    if (fnt) IDWriteFont_Release(fnt);
    if (ff) IDWriteFontFamily_Release(ff);
    if (fc) IDWriteFontCollection_Release(fc);
    if (dwf) IDWriteFactory_Release(dwf);
    if (bmp) IUnknown_Release((IUnknown *)bmp);
    if (cl) IUnknown_Release((IUnknown *)cl);
    if (br) ID2D1SolidColorBrush_Release(br);
    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)fac1);
}

int main(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(dir, MAX_PATH, L"%ls\\s131_s132_golden_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    test_file_s131_s132(dir);
    test_registry_s131_s132_s4(dir);
    test_gdi_text_s131_s132();
    test_nls_s131();
    test_d3drm_s3_h21();
    test_d2d1_s2();

    RemoveDirectoryW(dir);
    if (g_fail) {
        fprintf(stderr, "TEST_S131_S132_GOLDEN_1440 FAILED (%d fails, %d pass)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_S131_S132_GOLDEN_1440 OK (%d checks)\n", g_pass);
    return 0;
}
