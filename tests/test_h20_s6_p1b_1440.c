/* Regression test for Bug Hunt 20 Slice 6 (H20-S6-28, 29, 30, 34, 35, 36, 37). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal PE builder helpers ---- */
static void wr16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void wr32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void wr64(BYTE *p, UINT64 v) { memcpy(p, &v, 8); }

/* Write a minimal valid native-arch DLL with 70 debug directory entries where entry #69
 * is IMAGE_DEBUG_TYPE_CODEVIEW with a 5000-byte (> 4096) RSDS record. */
static BOOL build_cv_test_dll(const WCHAR *path, const BYTE *cv_data, DWORD cv_size)
{
    /* File layout:
     * 0x0000..0x0200: DOS + NT headers + 1 section header (.rdata)
     * 0x0200..0x4200: .rdata (RVA 0x1000, VirtualSize/RawSize 0x4000):
     *   +0x0000 (RVA 0x1000): 70 * IMAGE_DEBUG_DIRECTORY (1960 bytes)
     *   +0x1000 (RVA 0x2000): cv_data (5000 bytes)
     */
    const DWORD file_size = 0x4200;
    BYTE *img = (BYTE *)calloc(1, file_size);
    if (!img) return FALSE;

    /* DOS header */
    wr16(img + 0x00, 0x5A4D);
    wr32(img + 0x3C, 0x80);

    /* NT headers at 0x80 */
    BYTE *nt = img + 0x80;
    wr32(nt + 0x00, 0x00004550);
#ifdef _WIN64
    const WORD opt_size = 240;
    wr16(nt + 0x04, 0x8664); /* AMD64 */
    wr16(nt + 0x06, 1);      /* NumberOfSections */
    wr32(nt + 0x08, 0x65432100); /* TimeDateStamp */
    wr16(nt + 0x14, opt_size);
    wr16(nt + 0x16, 0x2022); /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
    BYTE *opt = nt + 0x18;
    wr16(opt + 0x00, 0x020B); /* PE32+ */
    wr64(opt + 0x18, 0x180000000ULL);
    wr32(opt + 0x20, 0x1000); /* SectionAlignment */
    wr32(opt + 0x24, 0x0200); /* FileAlignment */
    wr16(opt + 0x28, 6);
    wr16(opt + 0x30, 6);
    wr32(opt + 0x38, 0x5000); /* SizeOfImage */
    wr32(opt + 0x3C, 0x0200); /* SizeOfHeaders */
    wr32(opt + 0x40, 0x12345678); /* CheckSum */
    wr16(opt + 0x44, 3);      /* CUI */
    wr16(opt + 0x46, 0x0140); /* DYNAMIC_BASE | NX_COMPAT */
    wr32(opt + 0x6C, 16);     /* NumberOfRvaAndSizes */
    /* DataDirectory[6] = DEBUG at opt + 112 + 6*8 = opt + 160 */
    wr32(opt + 160, 0x1000);
    wr32(opt + 164, 70u * (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY));
#else
    const WORD opt_size = 224;
    wr16(nt + 0x04, 0x014C); /* I386 */
    wr16(nt + 0x06, 1);
    wr32(nt + 0x08, 0x65432100);
    wr16(nt + 0x14, opt_size);
    wr16(nt + 0x16, 0x2102); /* EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL */
    BYTE *opt = nt + 0x18;
    wr16(opt + 0x00, 0x010B); /* PE32 */
    wr32(opt + 0x1C, 0x10000000U);
    wr32(opt + 0x20, 0x1000);
    wr32(opt + 0x24, 0x0200);
    wr16(opt + 0x28, 6);
    wr16(opt + 0x30, 6);
    wr32(opt + 0x38, 0x5000);
    wr32(opt + 0x3C, 0x0200);
    wr32(opt + 0x40, 0x12345678);
    wr16(opt + 0x44, 3);
    wr16(opt + 0x46, 0x0140);
    wr32(opt + 0x5C, 16);
    /* DataDirectory[6] = DEBUG at opt + 96 + 6*8 = opt + 144 */
    wr32(opt + 144, 0x1000);
    wr32(opt + 148, 70u * (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY));
#endif

    /* Section header 0: .rdata */
    BYTE *sec = opt + opt_size;
    memcpy(sec, ".rdata", 6);
    wr32(sec + 0x08, 0x4000); /* VirtualSize */
    wr32(sec + 0x0C, 0x1000); /* VirtualAddress */
    wr32(sec + 0x10, 0x4000); /* SizeOfRawData */
    wr32(sec + 0x14, 0x0200); /* PointerToRawData */
    wr32(sec + 0x24, 0x40000040); /* CNT_INITIALIZED_DATA | MEM_READ */

    /* 70 IMAGE_DEBUG_DIRECTORY entries at file offset 0x0200 (RVA 0x1000) */
    IMAGE_DEBUG_DIRECTORY *dds = (IMAGE_DEBUG_DIRECTORY *)(img + 0x0200);
    for (DWORD i = 0; i < 69; i++) {
        dds[i].Type = 4; /* IMAGE_DEBUG_TYPE_MISC */
        dds[i].SizeOfData = 16;
        dds[i].AddressOfRawData = 0x1F00;
        dds[i].PointerToRawData = 0x1100;
    }
    dds[69].Type = 2; /* IMAGE_DEBUG_TYPE_CODEVIEW */
    dds[69].SizeOfData = cv_size;
    dds[69].AddressOfRawData = 0x2000;
    dds[69].PointerToRawData = 0x1200;

    memcpy(img + 0x1200, cv_data, cv_size);

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, file_size, &wr, NULL) && wr == file_size;
    CloseHandle(h);
    free(img);
    return ok;
}

#pragma pack(push, 4)
typedef struct {
    ULONG32 DataSize;
    ULONG32 Rva;
} MD_LOC_;
typedef struct {
    ULONG32 StreamType;
    MD_LOC_ Location;
} MD_DIR_;
typedef struct {
    ULONG64 BaseOfImage;
    ULONG32 SizeOfImage;
    ULONG32 CheckSum;
    ULONG32 TimeDateStamp;
    ULONG32 ModuleNameRva;
    VS_FIXEDFILEINFO VersionInfo;
    MD_LOC_ CvRecord;
    MD_LOC_ MiscRecord;
    ULONG64 Reserved0;
    ULONG64 Reserved1;
} MD_MOD_;
#pragma pack(pop)

typedef BOOL (WINAPI *pMiniDumpWriteDump)(HANDLE, DWORD, HANDLE, ULONG, void *, void *, void *);
typedef BOOL (WINAPI *pMiniDumpReadDumpStream)(void *, ULONG, MD_DIR_ **, void **, ULONG *);

static BOOL check_dump_has_cv(pMiniDumpReadDumpStream pRead, const WCHAR *dump_path,
                              const WCHAR *needle_lower, ULONG64 expected_base,
                              const BYTE *expected_cv, DWORD expected_sz)
{
    HANDLE h = CreateFileW(dump_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD fsz = GetFileSize(h, NULL);
    BYTE *buf = (BYTE *)malloc(fsz ? fsz : 1);
    DWORD rd = 0;
    BOOL ok = buf && fsz > 0 && ReadFile(h, buf, fsz, &rd, NULL) && rd == fsz;
    CloseHandle(h);
    if (!ok) { free(buf); return FALSE; }

    MD_DIR_ *dir = NULL;
    void *stream = NULL;
    ULONG stream_sz = 0;
    BOOL found = FALSE;
    if (pRead(buf, 4 /* ModuleListStream */, &dir, &stream, &stream_sz) && stream && stream_sz >= 4) {
        ULONG32 count = 0;
        memcpy(&count, stream, 4);
        const MD_MOD_ *mods = (const MD_MOD_ *)((const BYTE *)stream + 4);
        for (ULONG32 i = 0; i < count && (4 + (i + 1) * sizeof(MD_MOD_) <= stream_sz); i++) {
            BOOL match = FALSE;
            if (expected_base && mods[i].BaseOfImage == expected_base) {
                match = TRUE;
            } else if (needle_lower && mods[i].ModuleNameRva + 4 <= fsz) {
                ULONG32 nbytes = 0;
                memcpy(&nbytes, buf + mods[i].ModuleNameRva, 4);
                if (mods[i].ModuleNameRva + 4 + nbytes <= fsz) {
                    const WCHAR *ws = (const WCHAR *)(buf + mods[i].ModuleNameRva + 4);
                    DWORD nch = nbytes / 2;
                    DWORD nlen = (DWORD)wcslen(needle_lower);
                    if (nch >= nlen) {
                        BOOL eq = TRUE;
                        for (DWORD j = 0; j < nlen; j++) {
                            WCHAR c = ws[nch - nlen + j];
                            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c - L'A' + L'a');
                            if (c != needle_lower[j]) { eq = FALSE; break; }
                        }
                        match = eq;
                    }
                }
            }
            if (match) {
                found = (mods[i].CvRecord.DataSize == expected_sz &&
                         mods[i].CvRecord.Rva + expected_sz <= fsz &&
                         memcmp(buf + mods[i].CvRecord.Rva, expected_cv, expected_sz) == 0);
                break;
            }
        }
    }
    free(buf);
    return found;
}

static void test_dbghelp_minidump_cv(const WCHAR *tmp_dir)
{
    HMODULE hDbg = LoadLibraryW(L"dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibrary(dbghelp.dll) failed");
    if (!hDbg) return;
    pMiniDumpWriteDump pWrite = (pMiniDumpWriteDump)GetProcAddress(hDbg, "MiniDumpWriteDump");
    pMiniDumpReadDumpStream pRead = (pMiniDumpReadDumpStream)GetProcAddress(hDbg, "MiniDumpReadDumpStream");
    CHECK(pWrite && pRead, "MiniDump* exports missing");
    if (!pWrite || !pRead) return;

    const DWORD cv_sz = 5000;
    BYTE *cv = (BYTE *)calloc(1, cv_sz);
    memcpy(cv, "RSDS", 4);
    for (DWORD i = 4; i < 24; i++) cv[i] = (BYTE)(i + 1);
    const char *pfx = "C:\\pdb\\h20_s6_p1b_";
    memcpy(cv + 24, pfx, strlen(pfx));
    memset(cv + 24 + strlen(pfx), 'P', cv_sz - 24 - strlen(pfx) - 5);
    memcpy(cv + cv_sz - 5, ".pdb", 5);

    WCHAR dll_path[MAX_PATH], dump1[MAX_PATH], dump2[MAX_PATH];
    swprintf(dll_path, MAX_PATH, L"%ls\\h20_s6_cv_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(dump1, MAX_PATH, L"%ls\\h20_s6_local_%lu.dmp", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(dump2, MAX_PATH, L"%ls\\h20_s6_remote_%lu.dmp", tmp_dir, (unsigned long)GetCurrentProcessId());

    CHECK(build_cv_test_dll(dll_path, cv, cv_sz), "build_cv_test_dll failed");

    /* 1a. Local MiniDumpWriteDump (>64 debug dirs + 5000-byte CV record) */
    HMODULE hMod = LoadLibraryExW(dll_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(hMod != NULL, "LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES) failed err=%lu", (unsigned long)GetLastError());
    if (hMod) {
        HANDLE hf = CreateFileW(dump1, GENERIC_WRITE | GENERIC_READ, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create local dump failed");
        if (hf != INVALID_HANDLE_VALUE) {
            BOOL ok = pWrite(GetCurrentProcess(), GetCurrentProcessId(), hf, 0, NULL, NULL, NULL);
            CloseHandle(hf);
            CHECK(ok, "local MiniDumpWriteDump failed err=%lu", (unsigned long)GetLastError());
            CHECK(check_dump_has_cv(pRead, dump1, NULL, (ULONG64)(uintptr_t)hMod, cv, cv_sz),
                  "local minidump missing 5000B CodeView at debug dir #69");
        }
        FreeLibrary(hMod);
    }

    /* 1b. Remote MiniDumpWriteDump (>16 debug dirs + 5000-byte CV record + PE32/PE64 magic) */
    WCHAR ev_ready_name[64], ev_done_name[64];
    swprintf(ev_ready_name, 64, L"Local\\h20_s6_rdy_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(ev_done_name, 64, L"Local\\h20_s6_done_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, ev_done_name);

    WCHAR self_exe[MAX_PATH], cmd[MAX_PATH * 3];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    swprintf(cmd, MAX_PATH * 3, L"\"%ls\" --child-dump \"%ls\" \"%ls\" \"%ls\"",
             self_exe, dll_path, ev_ready_name, ev_done_name);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawn child for remote minidump failed err=%lu", (unsigned long)GetLastError());
    if (spawned) {
        DWORD wr = WaitForSingleObject(ev_ready, 10000);
        CHECK(wr == WAIT_OBJECT_0, "child ready event wait failed (%lu)", (unsigned long)wr);
        if (wr == WAIT_OBJECT_0) {
            HANDLE hf = CreateFileW(dump2, GENERIC_WRITE | GENERIC_READ, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                BOOL ok = pWrite(pi.hProcess, pi.dwProcessId, hf, 0, NULL, NULL, NULL);
                CloseHandle(hf);
                CHECK(ok, "remote MiniDumpWriteDump failed err=%lu", (unsigned long)GetLastError());
                WCHAR needle[64];
                swprintf(needle, 64, L"h20_s6_cv_%lu.dll", (unsigned long)GetCurrentProcessId());
                CHECK(check_dump_has_cv(pRead, dump2, needle, 0, cv, cv_sz),
                      "remote minidump missing 5000B CodeView at debug dir #69");
            }
        }
        SetEvent(ev_done);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    DeleteFileW(dump1);
    DeleteFileW(dump2);
    DeleteFileW(dll_path);
    free(cv);
}

/* ---- H20-S6-29: version.cpp > 16 MiB RT_VERSION + GetFileVersionInfoByHandle ---- */
static void test_version_over_16mb(const WCHAR *tmp_dir)
{
    WCHAR pe_path[MAX_PATH];
    swprintf(pe_path, MAX_PATH, L"%ls\\h20_s6_ver17m_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());

    const DWORD res_size = 17u * 1024u * 1024u;
    const DWORD hdr_area = 0x2000; /* 0x0000..0x0200 headers, 0x0200..0x1200 rsrc dir, 0x1200.. RT_VERSION */
    BYTE *hdr = (BYTE *)calloc(1, hdr_area);
    CHECK(hdr != NULL, "alloc hdr");
    if (!hdr) return;

    /* DOS + PE32 headers (valid for both x64 and i386 GetFileVersionInfo) */
    wr16(hdr + 0x00, 0x5A4D);
    wr32(hdr + 0x3C, 0x80);
    BYTE *nt = hdr + 0x80;
    wr32(nt + 0x00, 0x00004550);
    wr16(nt + 0x04, 0x014C);
    wr16(nt + 0x06, 1);
    wr16(nt + 0x14, 224);
    wr16(nt + 0x16, 0x2102);
    BYTE *opt = nt + 0x18;
    wr16(opt + 0x00, 0x010B);
    wr32(opt + 0x20, 0x1000);
    wr32(opt + 0x24, 0x0200);
    wr32(opt + 0x38, 0x1000 + 0x1000 + res_size);
    wr32(opt + 0x3C, 0x0200);
    wr32(opt + 0x5C, 16);
    /* DataDirectory[2] = RESOURCE at opt + 96 + 2*8 = opt + 112 */
    wr32(opt + 112, 0x1000);
    wr32(opt + 116, 0x1000 + res_size);

    BYTE *sec = opt + 224;
    memcpy(sec, ".rsrc", 5);
    wr32(sec + 0x08, 0x1000 + res_size);
    wr32(sec + 0x0C, 0x1000);
    wr32(sec + 0x10, 0x1000 + res_size);
    wr32(sec + 0x14, 0x0200);
    wr32(sec + 0x24, 0x40000040);

    /* Resource directory at file offset 0x0200 (RVA 0x1000):
     * +0x00: root dir (1 id entry: type 16 -> subdir at +0x20)
     * +0x20: type dir (1 id entry: name 1  -> subdir at +0x40)
     * +0x40: lang dir (1 id entry: 0x0409  -> data entry at +0x60)
     * +0x60: IMAGE_RESOURCE_DATA_ENTRY { RVA 0x2000, Size = 17 MiB }
     */
    BYTE *rsrc = hdr + 0x0200;
    wr16(rsrc + 0x00 + 14, 1);
    wr32(rsrc + 0x00 + 16, 16);
    wr32(rsrc + 0x00 + 20, 0x80000020u);

    wr16(rsrc + 0x20 + 14, 1);
    wr32(rsrc + 0x20 + 16, 1);
    wr32(rsrc + 0x20 + 20, 0x80000040u);

    wr16(rsrc + 0x40 + 14, 1);
    wr32(rsrc + 0x40 + 16, 0x0409);
    wr32(rsrc + 0x40 + 20, 0x00000060u);

    wr32(rsrc + 0x60 + 0, 0x2000);
    wr32(rsrc + 0x60 + 4, res_size);

    /* VS_VERSIONINFO at file offset 0x1200 (RVA 0x2000): 92 bytes */
    BYTE *vi = hdr + 0x1200;
    wr16(vi + 0, 92); /* wLength */
    wr16(vi + 2, 52); /* wValueLength */
    wr16(vi + 4, 0);  /* wType */
    static const WCHAR key[] = L"VS_VERSION_INFO";
    memcpy(vi + 6, key, sizeof(key)); /* 32 bytes -> offset 38, aligned to 40 */
    VS_FIXEDFILEINFO ffi = { 0 };
    ffi.dwSignature = 0xFEEF04BDu;
    ffi.dwStrucVersion = 0x00010000u;
    ffi.dwFileVersionMS = 0x00010002u;
    ffi.dwFileVersionLS = 0x00030004u;
    ffi.dwProductVersionMS = 0x00010002u;
    ffi.dwProductVersionLS = 0x00030004u;
    memcpy(vi + 40, &ffi, sizeof(ffi));

    HANDLE h = CreateFileW(pe_path, GENERIC_WRITE | GENERIC_READ, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create 17MB version PE failed");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, hdr, hdr_area, &wr, NULL);
        LARGE_INTEGER end_pos;
        end_pos.QuadPart = (LONGLONG)(0x1200u + res_size);
        SetFilePointerEx(h, end_pos, NULL, FILE_BEGIN);
        SetEndOfFile(h);
        CloseHandle(h);
    }
    free(hdr);

    HMODULE hVer = LoadLibraryW(L"version.dll");
    CHECK(hVer != NULL, "LoadLibrary(version.dll)");
    if (hVer) {
        typedef DWORD (WINAPI *pGetSizeW)(LPCWSTR, DWORD *);
        typedef BOOL (WINAPI *pGetInfoW)(LPCWSTR, DWORD, DWORD, void *);
        typedef BOOL (WINAPI *pQueryW)(const void *, LPCWSTR, void **, UINT *);
        typedef BOOL (WINAPI *pByHandle)(DWORD, HANDLE, void **, DWORD *);
        pGetSizeW pSize = (pGetSizeW)GetProcAddress(hVer, "GetFileVersionInfoSizeW");
        pGetInfoW pInfo = (pGetInfoW)GetProcAddress(hVer, "GetFileVersionInfoW");
        pQueryW pQuery = (pQueryW)GetProcAddress(hVer, "VerQueryValueW");
        pByHandle pBH = (pByHandle)GetProcAddress(hVer, "GetFileVersionInfoByHandle");

        DWORD dummy = 123;
        DWORD sz = pSize ? pSize(pe_path, &dummy) : 0;
        CHECK(sz >= 92 && dummy == 0, "GetFileVersionInfoSizeW(>16MB RT_VERSION) failed: sz=%lu err=%lu",
              (unsigned long)sz, (unsigned long)GetLastError());
        if (sz >= 92 && pInfo && pQuery) {
            void *vbuf = calloc(1, sz);
            CHECK(pInfo(pe_path, 0, sz, vbuf), "GetFileVersionInfoW(>16MB) failed err=%lu", (unsigned long)GetLastError());
            VS_FIXEDFILEINFO *qffi = NULL;
            UINT qlen = 0;
            CHECK(pQuery(vbuf, L"\\", (void **)&qffi, &qlen) && qffi && qlen >= sizeof(*qffi) &&
                  qffi->dwFileVersionMS == 0x00010002u && qffi->dwFileVersionLS == 0x00030004u,
                  "VerQueryValueW on >16MB RT_VERSION mismatch");
            free(vbuf);
        }
        if (pBH && pQuery) {
            HANDLE hf = CreateFileW(pe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                void *blk = NULL;
                DWORD blen = 0;
                CHECK(pBH(0, hf, &blk, &blen) && blk && blen >= 92,
                      "GetFileVersionInfoByHandle failed err=%lu", (unsigned long)GetLastError());
                if (blk) {
                    VS_FIXEDFILEINFO *qffi = NULL;
                    UINT qlen = 0;
                    CHECK(pQuery(blk, L"\\", (void **)&qffi, &qlen) && qffi &&
                          qffi->dwFileVersionMS == 0x00010002u,
                          "GetFileVersionInfoByHandle VerQueryValueW mismatch");
                    LocalFree(blk);
                }
                CloseHandle(hf);
            }
        }
    }
    DeleteFileW(pe_path);
}

/* ---- H20-S6-30: session.cpp >16 MiB WTSSendMessageW/A & >65536 WTS/LSA handles ---- */
static void test_session_caps(void)
{
    HMODULE hWts = LoadLibraryW(L"wtsapi32.dll");
    HMODULE hSec = LoadLibraryW(L"secur32.dll");
    CHECK(hWts && hSec, "load wtsapi32/secur32");
    if (!hWts || !hSec) return;

    typedef BOOL (WINAPI *pWtsSendW)(HANDLE, DWORD, LPWSTR, DWORD, LPWSTR, DWORD, DWORD, DWORD, DWORD *, BOOL);
    typedef BOOL (WINAPI *pWtsSendA)(HANDLE, DWORD, LPSTR, DWORD, LPSTR, DWORD, DWORD, DWORD, DWORD *, BOOL);
    typedef HANDLE (WINAPI *pWtsOpenW)(LPWSTR);
    typedef void (WINAPI *pWtsClose)(HANDLE);
    typedef LONG (WINAPI *pLsaConn)(HANDLE *);
    typedef LONG (WINAPI *pLsaDereg)(HANDLE);

    pWtsSendW pSendW = (pWtsSendW)GetProcAddress(hWts, "WTSSendMessageW");
    pWtsSendA pSendA = (pWtsSendA)GetProcAddress(hWts, "WTSSendMessageA");
    pWtsOpenW pOpenW = (pWtsOpenW)GetProcAddress(hWts, "WTSOpenServerW");
    pWtsClose pCloseW = (pWtsClose)GetProcAddress(hWts, "WTSCloseServer");
    pLsaConn pLsaC = (pLsaConn)GetProcAddress(hSec, "LsaConnectUntrusted");
    pLsaDereg pLsaD = (pLsaDereg)GetProcAddress(hSec, "LsaDeregisterLogonProcess");

    /* 17 MiB message to session 0 (async -> immediate IDASYNC, proves 16 MiB cap removed) */
    const DWORD big_len = 17u * 1024u * 1024u;
    void *big = VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 17MB");
    if (big && pSendW && pSendA) {
        WCHAR title_w[] = L"T";
        char title_a[] = "T";
        DWORD resp = 0;
        BOOL okw = pSendW(NULL, 0, title_w, 2, (LPWSTR)big, big_len, 0, 0, &resp, FALSE);
        CHECK(okw && resp == 32001u, "WTSSendMessageW(17MB) failed: ok=%d resp=%lu err=%lu",
              (int)okw, (unsigned long)resp, (unsigned long)GetLastError());
        resp = 0;
        BOOL oka = pSendA(NULL, 0, title_a, 1, (LPSTR)big, big_len, 0, 0, &resp, FALSE);
        CHECK(oka && resp == 32001u, "WTSSendMessageA(17MB) failed: ok=%d resp=%lu err=%lu",
              (int)oka, (unsigned long)resp, (unsigned long)GetLastError());
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* > 65536 WTS server handles */
    const DWORD n_hdl = 65540;
    if (pOpenW && pCloseW) {
        HANDLE *hs = (HANDLE *)calloc(n_hdl, sizeof(HANDLE));
        DWORD opened = 0;
        for (DWORD i = 0; i < n_hdl; i++) {
            hs[i] = pOpenW(NULL);
            if (!hs[i]) break;
            opened++;
        }
        CHECK(opened == n_hdl, "WTSOpenServerW capped at %lu (expected %lu, err=%lu)",
              (unsigned long)opened, (unsigned long)n_hdl, (unsigned long)GetLastError());
        for (DWORD i = 0; i < opened; i++) pCloseW(hs[i]);
        free(hs);
    }

    /* > 65536 LSA handles */
    if (pLsaC && pLsaD) {
        HANDLE *hs = (HANDLE *)calloc(n_hdl, sizeof(HANDLE));
        DWORD opened = 0;
        LONG last_st = 0;
        for (DWORD i = 0; i < n_hdl; i++) {
            last_st = pLsaC(&hs[i]);
            if (last_st != 0 || !hs[i]) break;
            opened++;
        }
        CHECK(opened == n_hdl, "LsaConnectUntrusted capped at %lu (expected %lu, st=0x%08lx)",
              (unsigned long)opened, (unsigned long)n_hdl, (unsigned long)last_st);
        for (DWORD i = 0; i < opened; i++) pLsaD(hs[i]);
        free(hs);
    }
}

/* ---- H20-S6-35: mf_dxva_ifaces.cpp stack-staged GUIDs in guest COM AppCalls ---- */
typedef struct FakeAttrs FakeAttrs;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeAttrs *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeAttrs *);
    ULONG   (WINAPI *Release)(FakeAttrs *);
    HRESULT (WINAPI *pad[14])(FakeAttrs *);
    HRESULT (WINAPI *GetUnknown)(FakeAttrs *, const GUID *, const GUID *, void **);
} FakeAttrsVtbl;

struct FakeAttrs {
    const FakeAttrsVtbl *vtbl;
    LONG refs;
    int get_unk_called;
    int key_on_stack;
    int iid_on_stack;
};

static int ptr_on_current_stack(const void *p)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)tib->StackLimit;
    uintptr_t hi = (uintptr_t)tib->StackBase;
    return a >= lo && a < hi;
}

static HRESULT WINAPI fa_qi(FakeAttrs *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI fa_addref(FakeAttrs *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fa_release(FakeAttrs *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI fa_stub(FakeAttrs *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI fa_get_unknown(FakeAttrs *self, const GUID *key, const GUID *iid, void **out)
{
    self->get_unk_called++;
    self->key_on_stack = ptr_on_current_stack(key);
    self->iid_on_stack = ptr_on_current_stack(iid);
    if (out) *out = NULL;
    return (HRESULT)0xC00D36E6; /* MF_E_ATTRIBUTENOTFOUND */
}

static const FakeAttrsVtbl g_fa_vtbl = {
    fa_qi, fa_addref, fa_release,
    { fa_stub, fa_stub, fa_stub, fa_stub, fa_stub, fa_stub, fa_stub,
      fa_stub, fa_stub, fa_stub, fa_stub, fa_stub, fa_stub, fa_stub },
    fa_get_unknown
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, DWORD, void *, void **);
    HRESULT (WINAPI *CreateTimeRange)(void *, void **);
    HRESULT (WINAPI *CreateError)(void *, void **);
    HRESULT (WINAPI *CreateMediaSourceExtension)(void *, DWORD, void *, void **);
} IMfFactoryExVtbl;
typedef struct { const IMfFactoryExVtbl *vtbl; } IMfFactoryEx;

static void test_mf_dxva_stack_guid(void)
{
    static const GUID CLSID_MFMediaEngineClassFactory_ =
        { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
    static const GUID IID_IMFMediaEngineClassFactoryEx_ =
        { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e } };

    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    typedef HRESULT (WINAPI *pCoInitEx)(void *, DWORD);
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void (WINAPI *pCoUninit)(void);
    pCoInitEx pInit = hOle ? (pCoInitEx)GetProcAddress(hOle, "CoInitializeEx") : NULL;
    pCoCreate pCreate = hOle ? (pCoCreate)GetProcAddress(hOle, "CoCreateInstance") : NULL;
    pCoUninit pUninit = hOle ? (pCoUninit)GetProcAddress(hOle, "CoUninitialize") : NULL;
    CHECK(pInit && pCreate && pUninit, "load ole32 exports");
    if (!pInit || !pCreate || !pUninit) return;
    pInit(NULL, COINIT_MULTITHREADED);
    HMODULE hMfp = LoadLibraryW(L"mfplat.dll");
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    pMFStartup pStart = hMfp ? (pMFStartup)GetProcAddress(hMfp, "MFStartup") : NULL;
    pMFShutdown pShut = hMfp ? (pMFShutdown)GetProcAddress(hMfp, "MFShutdown") : NULL;
    if (pStart) pStart(0x00020070, 0);

    IMfFactoryEx *cf = NULL;
    HRESULT hr = pCreate(&CLSID_MFMediaEngineClassFactory_, NULL, CLSCTX_INPROC_SERVER,
                         &IID_IMFMediaEngineClassFactoryEx_, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance(MFMediaEngineClassFactory) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cf) {
        FakeAttrs fa = { &g_fa_vtbl, 1, 0, 0, 0 };
        IUnknown *mse = NULL;
        hr = cf->vtbl->CreateMediaSourceExtension(cf, 0, &fa, (void **)&mse);
        CHECK(SUCCEEDED(hr) && mse != NULL, "CreateMediaSourceExtension hr=0x%08lx", (unsigned long)hr);
        CHECK(fa.get_unk_called == 1, "GetUnknown called %d times", fa.get_unk_called);
        CHECK(fa.key_on_stack, "MF_MEDIA_ENGINE_CALLBACK key was NOT stack-staged");
        CHECK(fa.iid_on_stack, "IID_IMFMediaSourceExtensionNotify was NOT stack-staged");
        if (mse) mse->lpVtbl->Release(mse);
        cf->vtbl->Release(cf);
    }
    if (pShut) pShut();
    pUninit();
}

/* ---- H20-S6-37: netsh long comment line (> 4096 bytes), cmd more, rstrtmgr ---- */
static void test_cli_and_rstrtmgr(const WCHAR *tmp_dir)
{
    /* netsh -f with a 6000-byte # comment line (fgets(4096) split it into an invalid command!) */
    WCHAR script_path[MAX_PATH];
    swprintf(script_path, MAX_PATH, L"%ls\\h20_s6_netsh_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(script_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create netsh script");
    if (hf != INVALID_HANDLE_VALUE) {
        char *buf = (char *)malloc(6200);
        memcpy(buf, "help\r\n# ", 8);
        memset(buf + 8, 'x', 5998);
        memcpy(buf + 6006, "\r\n", 2);
        DWORD wr = 0;
        WriteFile(hf, buf, 6008, &wr, NULL);
        CloseHandle(hf);
        free(buf);

        WCHAR cmd[MAX_PATH * 2];
        swprintf(cmd, MAX_PATH * 2, L"netsh.exe -f \"%ls\"", script_path);
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn netsh.exe -f failed err=%lu", (unsigned long)GetLastError());
        if (ok) {
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "netsh.exe -f 6000B comment line failed: exit=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* cmd.exe /c echo ok | more (exercises cmd_exe.cpp more + open_temp_file) */
    {
        WCHAR cmd[] = L"cmd.exe /c echo h20_more_ok | more";
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn cmd.exe | more failed");
        if (ok) {
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "cmd.exe | more exit=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* rstrtmgr.dll RmStartSession + RmRegisterResources + RmGetList (exercises read_all_eintr & discover_affected_apps) */
    HMODULE hRm = LoadLibraryW(L"rstrtmgr.dll");
    if (hRm) {
        typedef DWORD (WINAPI *pStart)(DWORD *, DWORD, WCHAR *);
        typedef DWORD (WINAPI *pReg)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
        typedef DWORD (WINAPI *pList)(DWORD, UINT *, UINT *, void *, DWORD *);
        typedef DWORD (WINAPI *pEnd)(DWORD);
        pStart pS = (pStart)GetProcAddress(hRm, "RmStartSession");
        pReg pR = (pReg)GetProcAddress(hRm, "RmRegisterResources");
        pList pL = (pList)GetProcAddress(hRm, "RmGetList");
        pEnd pE = (pEnd)GetProcAddress(hRm, "RmEndSession");
        if (pS && pR && pL && pE) {
            DWORD sess = 0;
            WCHAR key[64] = { 0 };
            DWORD rc = pS(&sess, 0, key);
            CHECK(rc == 0, "RmStartSession rc=%lu", (unsigned long)rc);
            if (rc == 0) {
                LPCWSTR files[1] = { script_path };
                CHECK(pR(sess, 1, files, 0, NULL, 0, NULL) == 0, "RmRegisterResources");
                UINT needed = 0, count = 0;
                DWORD reasons = 0;
                DWORD lrc = pL(sess, &needed, &count, NULL, &reasons);
                CHECK(lrc == 0 || lrc == ERROR_MORE_DATA, "RmGetList rc=%lu", (unsigned long)lrc);
                pE(sess);
            }
        }
    }
    DeleteFileW(script_path);
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--child-dump") == 0) {
        WCHAR wdll[MAX_PATH], wrdy[64], wdone[64];
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, wdll, MAX_PATH);
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, wrdy, 64);
        MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, wdone, 64);
        HMODULE hMod = LoadLibraryExW(wdll, NULL, DONT_RESOLVE_DLL_REFERENCES);
        HANDLE ev_rdy = OpenEventW(EVENT_MODIFY_STATE, FALSE, wrdy);
        HANDLE ev_done = OpenEventW(SYNCHRONIZE, FALSE, wdone);
        if (ev_rdy) { SetEvent(ev_rdy); CloseHandle(ev_rdy); }
        if (ev_done) { WaitForSingleObject(ev_done, 10000); CloseHandle(ev_done); }
        if (hMod) FreeLibrary(hMod);
        return hMod ? 0 : 1;
    }

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);

    test_dbghelp_minidump_cv(tmp_dir);
    test_version_over_16mb(tmp_dir);
    test_session_caps();
    test_mf_dxva_stack_guid();
    test_cli_and_rstrtmgr(tmp_dir);

    if (g_fail) {
        fprintf(stderr, "TEST_H20_S6_P1B_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H20_S6_P1B_1440 OK\n");
    return 0;
}
