/* Regression tests for Hunt-7 H7-B9-SIGBUS-OOM-PARSERS:
 *   H7P-1:  shlwapi!SHGetIniStringW len==0xFFFFFFFF wrap & huge-len OOM abort
 *   H7P-5:  msi Storage::open >=4 GiB i386 size_t truncation & live file mmap SIGBUS
 *   H7P-9:  msi MSIDBOPEN_CREATEDIRECT >=4 GiB sparse file truncation / RAM OOM resize
 *   H7P-6:  dbghelp file-backed mmap SIGBUS under concurrent truncation + checksum/PDB parity
 *   H7P-15: wic WicStream::InitializeFromFilename file-backed mmap SIGBUS on truncation
 *   H7P-14: lzms tt_lzms_compress fallible allocations on OOM + compress/decompress parity
 *   H7P-16: regf tt_regf_read big-data db amplification & duplicate-segment rejection
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <wincodec.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static void wr16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}
static void wr64_le(BYTE *p, uint64_t v) { wr32_le(p, (uint32_t)v); wr32_le(p + 4, (uint32_t)(v >> 32)); }

static BOOL write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (len == 0) || (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok;
}

static BOOL proc_maps_contains_ascii(const char *needle)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char *buf = (char *)malloc(2 * 1024 * 1024);
    if (!buf) { CloseHandle(h); return FALSE; }
    size_t total = 0;
    for (;;) {
        DWORD got = 0;
        size_t cap = (2 * 1024 * 1024) - 1 - total;
        if (cap == 0) break;
        if (!ReadFile(h, buf + total, (DWORD)(cap > 65536 ? 65536 : cap), &got, NULL) || got == 0)
            break;
        total += got;
    }
    CloseHandle(h);
    buf[total] = '\0';
    BOOL found = strstr(buf, needle) != NULL;
    free(buf);
    return found;
}

/* ================================================================ H7P-1 */
static void test_h7p1_shlwapi_ini(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL);
    if (!shl) return;
    typedef DWORD (WINAPI *SHGetIniStringW_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *);
    typedef BOOL  (WINAPI *SHSetIniStringW_t)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    SHGetIniStringW_t pGet = (SHGetIniStringW_t)(void *)GetProcAddress(shl, "SHGetIniStringW");
    SHSetIniStringW_t pSet = (SHSetIniStringW_t)(void *)GetProcAddress(shl, "SHSetIniStringW");
    CHECK(pGet && pSet);
    if (!pGet || !pSet) return;

    WCHAR tmp[MAX_PATH], ini[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(ini, MAX_PATH, L"%sh7p1_%lu.ini", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(ini);

    CHECK(pSet(L"App", L"AKey", L"1", ini));
    CHECK(pSet(L"App", L"Another", L"asdf", ini));

    WCHAR out[64];
    /* 1. len == 0xFFFFFFFF: previously wrapped len+1 -> 0 and failed! */
    memset(out, 0xCC, sizeof out);
    CHECK(pGet(L"App", L"Another", out, 0xFFFFFFFFu, ini) == 4 && wcscmp(out, L"asdf") == 0);

    /* 2. Huge len (0x7FFFFFFEu): previously aborted with std::bad_alloc! */
    memset(out, 0xCC, sizeof out);
    CHECK(pGet(L"App", L"Another", out, 0x7FFFFFFEu, ini) == 4 && wcscmp(out, L"asdf") == 0);

    /* 3. key == NULL (key list first name) with 0xFFFFFFFFu and 0x7FFFFFFEu */
    memset(out, 0xCC, sizeof out);
    CHECK(pGet(L"App", NULL, out, 0xFFFFFFFFu, ini) == 4 && wcscmp(out, L"AKey") == 0);
    memset(out, 0xCC, sizeof out);
    CHECK(pGet(L"App", NULL, out, 0x7FFFFFFEu, ini) == 4 && wcscmp(out, L"AKey") == 0);

    /* 4. Missing key with huge len clears out[0] and returns 0 */
    out[0] = L'X';
    CHECK(pGet(L"App", L"NoSuchKey", out, 0xFFFFFFFFu, ini) == 0 && out[0] == 0);

    /* 5. Edge cases: truncation, len == 0, out == NULL, read-only out */
    CHECK(pGet(L"App", L"Another", out, 3, ini) == 2 && wcscmp(out, L"as") == 0);
    CHECK(pGet(L"App", L"Another", out, 0, ini) == 0);
    CHECK(pGet(L"App", L"Another", NULL, 64, ini) == 0);

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        CHECK(pGet(L"App", L"Another", (WCHAR *)ro, 64, ini) == 0);
        CHECK(pGet(L"App", NULL, (WCHAR *)ro, 64, ini) == 0);
        CHECK(pGet(L"App", L"NoSuchKey", (WCHAR *)ro, 64, ini) == 0);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    DeleteFileW(ini);
}

/* ================================================================ H7P-5 & H7P-9 */
typedef unsigned long MSIHANDLE_;
typedef UINT (WINAPI *MsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *MsiDatabaseOpenViewW_t)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *MsiViewExecute_t)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *MsiViewFetch_t)(MSIHANDLE_, MSIHANDLE_ *);
typedef UINT (WINAPI *MsiRecordGetStringW_t)(MSIHANDLE_, UINT, LPWSTR, LPDWORD);
typedef UINT (WINAPI *MsiDatabaseCommit_t)(MSIHANDLE_);
typedef UINT (WINAPI *MsiCloseHandle_t)(MSIHANDLE_);

#define MSIDBOPEN_READONLY_     ((LPCWSTR)(ULONG_PTR)0)
#define MSIDBOPEN_CREATE_       ((LPCWSTR)(ULONG_PTR)3)
#define MSIDBOPEN_CREATEDIRECT_ ((LPCWSTR)(ULONG_PTR)4)

static void test_h7p5_9_msi(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL);
    if (!msi) return;
    MsiOpenDatabaseW_t     pOpen   = (MsiOpenDatabaseW_t)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
    MsiDatabaseOpenViewW_t pView   = (MsiDatabaseOpenViewW_t)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    MsiViewExecute_t       pExec   = (MsiViewExecute_t)(void *)GetProcAddress(msi, "MsiViewExecute");
    MsiViewFetch_t         pFetch  = (MsiViewFetch_t)(void *)GetProcAddress(msi, "MsiViewFetch");
    MsiRecordGetStringW_t  pGetStr = (MsiRecordGetStringW_t)(void *)GetProcAddress(msi, "MsiRecordGetStringW");
    MsiDatabaseCommit_t    pCommit = (MsiDatabaseCommit_t)(void *)GetProcAddress(msi, "MsiDatabaseCommit");
    MsiCloseHandle_t       pClose  = (MsiCloseHandle_t)(void *)GetProcAddress(msi, "MsiCloseHandle");
    CHECK(pOpen && pView && pExec && pFetch && pGetStr && pCommit && pClose);
    if (!pOpen || !pView || !pExec || !pFetch || !pGetStr || !pCommit || !pClose) return;

    WCHAR tmp[MAX_PATH], valid_p[MAX_PATH], huge_p[MAX_PATH], cdir_p[MAX_PATH], norm_p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(valid_p, MAX_PATH, L"%sh7p5_valid_%lu.msi", tmp, (unsigned long)pid);
    swprintf(huge_p,  MAX_PATH, L"%sh7p5_huge4g_%lu.msi", tmp, (unsigned long)pid);
    swprintf(cdir_p,  MAX_PATH, L"%sh7p9_cdir4g_%lu.msi", tmp, (unsigned long)pid);
    swprintf(norm_p,  MAX_PATH, L"%sh7p9_cdir16k_%lu.msi", tmp, (unsigned long)pid);
    DeleteFileW(valid_p); DeleteFileW(huge_p); DeleteFileW(cdir_p); DeleteFileW(norm_p);

    /* Create a valid minimal MSI database with one table and row */
    MSIHANDLE_ db = 0, vw = 0, rec = 0;
    CHECK(pOpen(valid_p, MSIDBOPEN_CREATE_, &db) == ERROR_SUCCESS);
    CHECK(pView(db, L"CREATE TABLE `Items` (`Id` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Id`)", &vw) == ERROR_SUCCESS);
    CHECK(pExec(vw, 0) == ERROR_SUCCESS);
    pClose(vw); vw = 0;
    CHECK(pView(db, L"INSERT INTO `Items` (`Id`, `Val`) VALUES ('k1', 'hello_h7p5')", &vw) == ERROR_SUCCESS);
    CHECK(pExec(vw, 0) == ERROR_SUCCESS);
    pClose(vw); vw = 0;
    CHECK(pCommit(db) == ERROR_SUCCESS);
    CHECK(pClose(db) == ERROR_SUCCESS);
    db = 0;

    /* 1. H7P-5: Opening valid.msi must NOT hold a live file-backed mmap in /proc/self/maps */
    CHECK(pOpen(valid_p, MSIDBOPEN_READONLY_, &db) == ERROR_SUCCESS);
    char needle[64];
    snprintf(needle, sizeof needle, "h7p5_valid_%lu.msi", (unsigned long)pid);
    CHECK(!proc_maps_contains_ascii(needle));
    CHECK(pView(db, L"SELECT `Val` FROM `Items` WHERE `Id`='k1'", &vw) == ERROR_SUCCESS);
    CHECK(pExec(vw, 0) == ERROR_SUCCESS);
    CHECK(pFetch(vw, &rec) == ERROR_SUCCESS);
    WCHAR vbuf[64] = { 0 }; DWORD vlen = 64;
    CHECK(pGetStr(rec, 1, vbuf, &vlen) == ERROR_SUCCESS && wcscmp(vbuf, L"hello_h7p5") == 0);
    pClose(rec); pClose(vw); pClose(db); db = 0;

    /* 2. H7P-5: >=4 GiB sparse copy of valid.msi (4 GiB + original size) must be rejected cleanly
     * (on i386 before fix, (size_t)st.st_size wrapped mod 2^32 back to original size and succeeded!). */
    CHECK(CopyFileW(valid_p, huge_p, FALSE));
    HANDLE hf = CreateFileW(huge_p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER orig_sz = { 0 }, target_sz = { 0 };
        CHECK(GetFileSizeEx(hf, &orig_sz) && orig_sz.QuadPart >= 512);
        target_sz.QuadPart = (1LL << 32) + orig_sz.QuadPart;
        CHECK(SetFilePointerEx(hf, target_sz, NULL, FILE_BEGIN));
        CHECK(SetEndOfFile(hf));
        CloseHandle(hf);
    }
    UINT r_huge = pOpen(huge_p, MSIDBOPEN_READONLY_, &db);
    CHECK(r_huge != ERROR_SUCCESS);
    if (r_huge == ERROR_SUCCESS) { pClose(db); db = 0; }

    /* 3. H7P-9: MSIDBOPEN_CREATEDIRECT on existing large sparse file must keep file size via
     * ftruncate (not truncate to 512 on i386 or OOM-abort / fail resize on x64) and write valid CFB header! */
    const int64_t sparse_sz = (sizeof(void *) == 8)
        ? ((16LL << 30) + 512LL)   /* 16 GiB + 512 on x64: cannot be materialized in RAM */
        : ((4LL  << 30) + 512LL);  /* 4 GiB + 512 on i386: wraps (size_t) to 512 before fix */
    hf = CreateFileW(cdir_p, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER li; li.QuadPart = sparse_sz;
        CHECK(SetFilePointerEx(hf, li, NULL, FILE_BEGIN));
        CHECK(SetEndOfFile(hf));
        CloseHandle(hf);
    }
    CHECK(pOpen(cdir_p, MSIDBOPEN_CREATEDIRECT_, &db) == ERROR_SUCCESS);
    if (db) {
        /* While open, file keeps its original sparse size and has a valid CFB signature at offset 0 */
        HANDLE rh = CreateFileW(cdir_p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(rh != INVALID_HANDLE_VALUE);
        if (rh != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER cur_sz = { 0 };
            BYTE hdr[8] = { 0 }; DWORD rd = 0;
            CHECK(GetFileSizeEx(rh, &cur_sz) && cur_sz.QuadPart == sparse_sz);
            CHECK(ReadFile(rh, hdr, 8, &rd, NULL) && rd == 8);
            static const BYTE cfb_sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
            CHECK(memcmp(hdr, cfb_sig, 8) == 0);
            CloseHandle(rh);
        }
        CHECK(pCommit(db) == ERROR_SUCCESS);
        CHECK(pClose(db) == ERROR_SUCCESS);
        db = 0;
    }

    /* 4. H7P-9 normal size: existing 16 KiB file keeps 16 KiB size while open */
    BYTE z16k[16384];
    memset(z16k, 0x55, sizeof z16k);
    CHECK(write_file_bytes_w(norm_p, z16k, sizeof z16k));
    CHECK(pOpen(norm_p, MSIDBOPEN_CREATEDIRECT_, &db) == ERROR_SUCCESS);
    if (db) {
        HANDLE rh = CreateFileW(norm_p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(rh != INVALID_HANDLE_VALUE);
        if (rh != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER cur_sz = { 0 };
            CHECK(GetFileSizeEx(rh, &cur_sz) && cur_sz.QuadPart == 16384);
            CloseHandle(rh);
        }
        CHECK(pClose(db) == ERROR_SUCCESS);
        db = 0;
    }

    DeleteFileW(valid_p); DeleteFileW(huge_p); DeleteFileW(cdir_p); DeleteFileW(norm_p);
}

/* ================================================================ H7P-6 */
static void build_min_pe(BYTE *buf, size_t len, DWORD stored_sum)
{
    memset(buf, 0x37, len);
    buf[0] = 'M'; buf[1] = 'Z';
    wr32_le(buf + 0x3C, 0x80);
    memcpy(buf + 0x80, "PE\0\0", 4);
    wr16_le(buf + 0x84, 0x8664);       /* Machine */
    wr16_le(buf + 0x86, 1);            /* NumberOfSections */
    wr32_le(buf + 0x88, 0x65001234u);  /* TimeDateStamp */
    wr16_le(buf + 0x94, 0xF0);         /* SizeOfOptionalHeader */
    wr16_le(buf + 0x96, 0x0022);       /* Characteristics */
    wr16_le(buf + 0x98, 0x020B);       /* PE32+ Magic */
    wr32_le(buf + 0x98 + 56, 0x10000); /* SizeOfImage */
    wr32_le(buf + 0x98 + 64, stored_sum); /* CheckSum */
    wr32_le(buf + 0x98 + 108, 16);     /* NumberOfRvaAndSizes */
    /* DataDirectory[6] (DEBUG): RVA 0x1000, Size 28 */
    wr32_le(buf + 0x98 + 112 + 6 * 8, 0x1000);
    wr32_le(buf + 0x98 + 112 + 6 * 8 + 4, 28);
    /* Section 0 at 0x98 + 0xF0 = 0x188: VA 0x1000, RawSize 0x200, RawPtr 0x200 */
    BYTE *sec = buf + 0x188;
    memset(sec, 0, 40);
    memcpy(sec, ".rdata\0\0", 8);
    wr32_le(sec + 8, 0x200);
    wr32_le(sec + 12, 0x1000);
    wr32_le(sec + 16, 0x200);
    wr32_le(sec + 20, 0x200);
    /* IMAGE_DEBUG_DIRECTORY at file offset 0x200 (28 bytes) -> RSDS at 0x220 */
    BYTE *dd = buf + 0x200;
    memset(dd, 0, 28);
    wr32_le(dd + 12, 2);               /* IMAGE_DEBUG_TYPE_CODEVIEW */
    wr32_le(dd + 16, 36);              /* SizeOfData */
    wr32_le(dd + 24, 0x220);           /* PointerToRawData */
    BYTE *cv = buf + 0x220;
    memcpy(cv, "RSDS", 4);
    for (int i = 0; i < 16; i++) cv[4 + i] = (BYTE)(0xB0 + i);
    wr32_le(cv + 20, 3);               /* age */
    memcpy(cv + 24, "test.pdb\0", 9);
}

static void build_min_pdb(BYTE *img, size_t nblocks)
{
    memset(img, 0, nblocks * 4096);
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    wr32_le(img + 32, 4096);
    wr32_le(img + 36, 1);
    wr32_le(img + 40, (uint32_t)nblocks);
    /* Directory in block 3: 4 streams (0, 1, 2, 3), stream 1 in block 4 */
    BYTE *dir = img + 3 * 4096;
    wr32_le(dir + 0, 4);    /* nstreams */
    wr32_le(dir + 4, 0);    /* stream 0 size */
    wr32_le(dir + 8, 28);   /* stream 1 size */
    wr32_le(dir + 12, 0);   /* stream 2 size */
    wr32_le(dir + 16, 0);   /* stream 3 size */
    wr32_le(dir + 20, 4);   /* stream 1 block id */
    wr32_le(img + 44, 24);  /* dir_bytes */
    wr32_le(img + 48, 0);
    wr32_le(img + 52, 2);   /* blk_map in block 2 */
    wr32_le(img + 2 * 4096, 3);
    /* Stream 1 (block 4): version, sig, age, guid */
    BYTE *s1 = img + 4 * 4096;
    wr32_le(s1 + 0, 20000404u);
    wr32_le(s1 + 4, 0x12345678u);
    wr32_le(s1 + 8, 7u);
    for (int i = 0; i < 16; i++) s1[12 + i] = (BYTE)(0xA0 + i);
}

struct TruncCtx {
    WCHAR path[MAX_PATH];
    const BYTE *data;
    DWORD len;
    volatile LONG stop;
};

static DWORD WINAPI trunc_thread(void *arg)
{
    struct TruncCtx *c = (struct TruncCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = CreateFileW(c->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            SetEndOfFile(h);
            CloseHandle(h);
        }
        Sleep(0);
        h = CreateFileW(c->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(h, c->data, c->len, &wr, NULL);
            CloseHandle(h);
        }
    }
    return 0;
}

typedef struct {
    DWORD sizeofstruct;
    char  file[MAX_PATH + 1];
    BOOL  stripped;
    DWORD timestamp;
    DWORD size;
    char  dbgfile[MAX_PATH + 1];
    char  pdbfile[MAX_PATH + 1];
    GUID  guid;
    DWORD sig;
    DWORD age;
} SYMSRV_INDEX_INFO_;

static void test_h7p6_dbghelp(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(dh != NULL && ih != NULL);
    if (!dh || !ih) return;

    typedef void *(WINAPI *CheckSumMappedFile_t)(void *, DWORD, DWORD *, DWORD *);
    typedef DWORD (WINAPI *MapFileAndCheckSumW_t)(const WCHAR *, DWORD *, DWORD *);
    typedef BOOL  (WINAPI *SymSrvGetFileIndexInfo_t)(const char *, SYMSRV_INDEX_INFO_ *, DWORD);
    typedef BOOL  (WINAPI *SymInitialize_t)(HANDLE, const char *, BOOL);
    typedef BOOL  (WINAPI *SymCleanup_t)(HANDLE);
    typedef DWORD64 (WINAPI *SymLoadModule64_t)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD);
    typedef BOOL  (WINAPI *SymUnloadModule64_t)(HANDLE, DWORD64);
    CheckSumMappedFile_t     pCSMF = (CheckSumMappedFile_t)(void *)GetProcAddress(ih, "CheckSumMappedFile");
    MapFileAndCheckSumW_t    pMFCS = (MapFileAndCheckSumW_t)(void *)GetProcAddress(ih, "MapFileAndCheckSumW");
    SymSrvGetFileIndexInfo_t pIdx  = (SymSrvGetFileIndexInfo_t)(void *)GetProcAddress(dh, "SymSrvGetFileIndexInfo");
    SymInitialize_t          pInit = (SymInitialize_t)(void *)GetProcAddress(dh, "SymInitialize");
    SymCleanup_t             pClean = (SymCleanup_t)(void *)GetProcAddress(dh, "SymCleanup");
    SymLoadModule64_t        pLoad = (SymLoadModule64_t)(void *)GetProcAddress(dh, "SymLoadModule64");
    SymUnloadModule64_t      pUnload = (SymUnloadModule64_t)(void *)GetProcAddress(dh, "SymUnloadModule64");
    CHECK(pCSMF && pMFCS && pIdx && pInit && pClean && pLoad && pUnload);
    if (!pCSMF || !pMFCS || !pIdx || !pInit || !pClean || !pLoad || !pUnload) return;

    WCHAR tmp[MAX_PATH], pe_even[MAX_PATH], pe_odd[MAX_PATH], pe_empty[MAX_PATH], pdb_w[MAX_PATH], dbg_w[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(pe_even,  MAX_PATH, L"%sh7p6_even_%lu.exe", tmp, (unsigned long)pid);
    swprintf(pe_odd,   MAX_PATH, L"%sh7p6_odd_%lu.exe",  tmp, (unsigned long)pid);
    swprintf(pe_empty, MAX_PATH, L"%sh7p6_emp_%lu.bin",  tmp, (unsigned long)pid);
    swprintf(pdb_w,    MAX_PATH, L"%sh7p6_test_%lu.pdb", tmp, (unsigned long)pid);
    swprintf(dbg_w,    MAX_PATH, L"%sh7p6_test_%lu.dbg", tmp, (unsigned long)pid);

    /* 1. Streaming MapFileAndCheckSumW must match CheckSumMappedFile bit-for-bit on even, odd, non-PE, empty */
    const DWORD pe_sz = 128 * 1024;
    BYTE *pe = (BYTE *)malloc(pe_sz + 1);
    CHECK(pe != NULL);
    if (!pe) return;
    build_min_pe(pe, pe_sz, 0xCAFEBABEu);
    CHECK(write_file_bytes_w(pe_even, pe, pe_sz));
    DWORD hs1 = 0, cs1 = 0, hs2 = 0, cs2 = 0;
    CHECK(pCSMF(pe, pe_sz, &hs1, &cs1) != NULL);
    CHECK(pMFCS(pe_even, &hs2, &cs2) == 0 && hs2 == hs1 && cs2 == cs1 && hs2 == 0xCAFEBABEu);

    /* Odd-length PE spanning multiple 16 KiB chunks */
    build_min_pe(pe, pe_sz + 1, 0x13579BDFu);
    pe[pe_sz] = 0xAB;
    CHECK(write_file_bytes_w(pe_odd, pe, pe_sz + 1));
    CHECK(pCSMF(pe, pe_sz + 1, &hs1, &cs1) != NULL);
    CHECK(pMFCS(pe_odd, &hs2, &cs2) == 0 && hs2 == hs1 && cs2 == cs1);

    /* Empty file */
    CHECK(write_file_bytes_w(pe_empty, "", 0));
    hs2 = 9; cs2 = 9;
    CHECK(pMFCS(pe_empty, &hs2, &cs2) == 0 && hs2 == 0 && cs2 == 0);

    /* 2. Synthetic PDB + DBG file index info parity */
    const DWORD pdb_sz = 128 * 4096; /* 512 KiB */
    BYTE *pdb = (BYTE *)malloc(pdb_sz);
    CHECK(pdb != NULL);
    if (!pdb) { free(pe); return; }
    build_min_pdb(pdb, 128);
    CHECK(write_file_bytes_w(pdb_w, pdb, pdb_sz));

    char pdb_a[MAX_PATH], pe_a[MAX_PATH], dbg_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, pdb_w, -1, pdb_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, pe_even, -1, pe_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dbg_w, -1, dbg_a, MAX_PATH, NULL, NULL);

    SYMSRV_INDEX_INFO_ ii;
    memset(&ii, 0, sizeof ii); ii.sizeofstruct = sizeof ii;
    CHECK(pIdx(pdb_a, &ii, 0) && ii.age == 7u && ((const BYTE *)&ii.guid)[0] == 0xA0u);
    memset(&ii, 0, sizeof ii); ii.sizeofstruct = sizeof ii;
    CHECK(pIdx(pe_a, &ii, 0) && ii.timestamp == 0x65001234u && ii.size == 0x10000u && ii.age == 3u);

    /* Minimal separate .dbg file ("DI" header = 48 bytes + 28-byte debug dir) */
    BYTE dbgbuf[96];
    memset(dbgbuf, 0, sizeof dbgbuf);
    wr16_le(dbgbuf + 0, 0x4944u);
    wr32_le(dbgbuf + 8, 0x55667788u);
    wr32_le(dbgbuf + 20, 0x20000u);
    wr32_le(dbgbuf + 32, 28u);         /* DebugDirectorySize */
    CHECK(write_file_bytes_w(dbg_w, dbgbuf, sizeof dbgbuf));
    memset(&ii, 0, sizeof ii); ii.sizeofstruct = sizeof ii;
    CHECK(pIdx(dbg_a, &ii, 0) && ii.timestamp == 0x55667788u && ii.size == 0x20000u);

    /* 3. Concurrent truncation race on 512 KiB PE and PDB files: MUST NEVER SIGBUS! */
    struct TruncCtx tc;
    memset(&tc, 0, sizeof tc);
    wcscpy(tc.path, pdb_w);
    tc.data = pdb;
    tc.len = pdb_sz;
    tc.stop = 0;

    HANDLE sym_h = (HANDLE)(ULONG_PTR)0x77001440;
    CHECK(pInit(sym_h, NULL, FALSE));
    HANDLE th = CreateThread(NULL, 0, trunc_thread, &tc, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        for (int i = 0; i < 80; i++) {
            DWORD hsum = 0, csum = 0;
            pMFCS(pdb_w, &hsum, &csum);
            memset(&ii, 0, sizeof ii); ii.sizeofstruct = sizeof ii;
            pIdx(pdb_a, &ii, 0);
            DWORD64 base = 0x52000000ULL + (DWORD64)i * 0x10000ULL;
            if (pLoad(sym_h, NULL, pdb_a, "h7p6_race", base, 0x10000))
                pUnload(sym_h, base);
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    pClean(sym_h);

    free(pdb);
    free(pe);
    DeleteFileW(pe_even); DeleteFileW(pe_odd); DeleteFileW(pe_empty); DeleteFileW(pdb_w); DeleteFileW(dbg_w);
}

/* ================================================================ H7P-15 */
static void test_h7p15_wic(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    if (FAILED(hr) || !fac) { CoUninitialize(); return; }

    WCHAR tmp[MAX_PATH], img_p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(img_p, MAX_PATH, L"%sh7p15_wic_%lu.bin", tmp, (unsigned long)pid);
    DeleteFileW(img_p);

    const DWORD fsz = 65536;
    BYTE *pat = (BYTE *)malloc(fsz);
    CHECK(pat != NULL);
    if (!pat) { IWICImagingFactory_Release(fac); CoUninitialize(); return; }
    for (DWORD i = 0; i < fsz; i++) pat[i] = (BYTE)((i * 31u + 7u) & 0xFFu);
    CHECK(write_file_bytes_w(img_p, pat, fsz));

    IWICStream *ws = NULL;
    CHECK(IWICImagingFactory_CreateStream(fac, &ws) == S_OK && ws != NULL);
    if (ws) {
        CHECK(IWICStream_InitializeFromFilename(ws, img_p, GENERIC_READ) == S_OK);
        /* Must NOT be a live file-backed mmap in /proc/self/maps */
        char needle[64];
        snprintf(needle, sizeof needle, "h7p15_wic_%lu.bin", (unsigned long)pid);
        CHECK(!proc_maps_contains_ascii(needle));

        /* Verify streaming FILEFD reads exact bytes at offset 32768 before truncation */
        LARGE_INTEGER off; off.QuadPart = 32768;
        ULARGE_INTEGER np = { 0 };
        CHECK(IWICStream_Seek(ws, off, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 32768);
        BYTE rbuf[16384];
        memset(rbuf, 0, sizeof rbuf);
        ULONG got = 0;
        CHECK(IWICStream_Read(ws, rbuf, sizeof rbuf, &got) == S_OK && got == sizeof rbuf);
        CHECK(memcmp(rbuf, pat + 32768, sizeof rbuf) == 0);

        /* Truncate file to 0 bytes on disk:
         * before H7P-15 fix, Read() at offset 32768 triggered SIGBUS -> fatal host fault!
         * With uncapped streaming FILEFD (587e2dec0+70bb630d6), Read() past EOF must succeed
         * cleanly with got == 0 and leave the caller buffer untouched. */
        HANDLE hf = CreateFileW(img_p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0);
            CHECK(SetEndOfFile(hf));
            CloseHandle(hf);
        }

        np.QuadPart = 0;
        CHECK(IWICStream_Seek(ws, off, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 32768);
        memset(rbuf, 0xA5, sizeof rbuf);
        got = 0xDEADBEEFu;
        CHECK(IWICStream_Read(ws, rbuf, sizeof rbuf, &got) == S_OK && got == 0);
        int sentinel_ok = 1;
        for (size_t si = 0; si < sizeof rbuf; si++) {
            if (rbuf[si] != 0xA5) { sentinel_ok = 0; break; }
        }
        CHECK(sentinel_ok == 1);

        /* Read-only file stream must still refuse Write with E_ACCESSDENIED / STG_E_ACCESSDENIED */
        ULONG wr = 0;
        HRESULT whr = IWICStream_Write(ws, "x", 1, &wr);
        CHECK(FAILED(whr));
        IWICStream_Release(ws);
    }

    free(pat);
    DeleteFileW(img_p);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
}

/* ================================================================ H7P-14 */
#define COMPRESS_ALGORITHM_LZMS_ 5u
#define COMPRESS_RAW_            (1u << 29)

static void test_h7p14_lzms(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL);
    if (!cab) return;
    typedef BOOL (WINAPI *CreateCompressor_t)(DWORD, void *, void **);
    typedef BOOL (WINAPI *CreateDecompressor_t)(DWORD, void *, void **);
    typedef BOOL (WINAPI *Compress_t)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *Decompress_t)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *CloseCompressor_t)(void *);
    typedef BOOL (WINAPI *CloseDecompressor_t)(void *);
    typedef BOOL (WINAPI *SetCompInfo_t)(void *, int, const void *, SIZE_T);
    CreateCompressor_t   pCreateC = (CreateCompressor_t)(void *)GetProcAddress(cab, "CreateCompressor");
    CreateDecompressor_t pCreateD = (CreateDecompressor_t)(void *)GetProcAddress(cab, "CreateDecompressor");
    Compress_t           pComp    = (Compress_t)(void *)GetProcAddress(cab, "Compress");
    Decompress_t         pDecomp  = (Decompress_t)(void *)GetProcAddress(cab, "Decompress");
    CloseCompressor_t    pCloseC  = (CloseCompressor_t)(void *)GetProcAddress(cab, "CloseCompressor");
    CloseDecompressor_t  pCloseD  = (CloseDecompressor_t)(void *)GetProcAddress(cab, "CloseDecompressor");
    SetCompInfo_t        pSetInfo = (SetCompInfo_t)(void *)GetProcAddress(cab, "SetCompressorInformation");
    CHECK(pCreateC && pCreateD && pComp && pDecomp && pCloseC && pCloseD && pSetInfo);
    if (!pCreateC || !pCreateD || !pComp || !pDecomp || !pCloseC || !pCloseD || !pSetInfo) return;

    void *hc = NULL, *hd = NULL;
    CHECK(pCreateC(COMPRESS_ALGORITHM_LZMS_ | COMPRESS_RAW_, NULL, &hc) && hc);
    CHECK(pCreateD(COMPRESS_ALGORITHM_LZMS_ | COMPRESS_RAW_, NULL, &hd) && hd);
    if (!hc || !hd) return;

    /* 1. Round-trip parity on 64 KiB patterned + x86-like data; Win11 26100 LZMS rejects LEVEL with ERROR_UNSUPPORTED_TYPE (1630) */
    const size_t n = 65536;
    BYTE *src = (BYTE *)malloc(n), *cmp = (BYTE *)malloc(n * 2), *dst = (BYTE *)malloc(n);
    CHECK(src && cmp && dst);
    if (src && cmp && dst) {
        for (size_t i = 0; i < n; i++) {
            src[i] = (i % 64 == 0) ? 0xE8 : (BYTE)((i / 3 + (i & 15)) & 0xFF);
        }
        for (DWORD lvl = 0; lvl <= 1; lvl++) {
            SetLastError(0);
            CHECK(!pSetInfo(hc, 2 /* COMPRESS_INFORMATION_CLASS_LEVEL */, &lvl, sizeof lvl) &&
                  GetLastError() == 1630 /* ERROR_UNSUPPORTED_TYPE */);
            SIZE_T csz = 0, dsz = 0;
            CHECK(pComp(hc, src, n, cmp, n * 2, &csz) && csz > 0 && csz < n);
            memset(dst, 0, n);
            CHECK(pDecomp(hd, cmp, csz, dst, n, &dsz) && dsz == n && memcmp(src, dst, n) == 0);
        }
        /* Buffer-mode LZMS round-trip (exercises compress_raw_algo -> tt::TryBuf bridge) */
        void *hcb = NULL, *hdb = NULL;
        CHECK(pCreateC(COMPRESS_ALGORITHM_LZMS_, NULL, &hcb) && hcb);
        CHECK(pCreateD(COMPRESS_ALGORITHM_LZMS_, NULL, &hdb) && hdb);
        if (hcb && hdb) {
            SIZE_T csz = 0, dsz = 0;
            CHECK(pComp(hcb, src, n, cmp, n * 2, &csz) && csz > 0);
            memset(dst, 0, n);
            CHECK(pDecomp(hdb, cmp, csz, dst, n, &dsz) && dsz == n && memcmp(src, dst, n) == 0);
            pCloseC(hcb); pCloseD(hdb);
        }
    }
    free(src); free(cmp); free(dst);

    /* 2. Unmapped-range check (tiny[16] with 256 MiB + 16 size) fails guest probing with ERROR_NOACCESS */
    SIZE_T dummy_out = 0;
    BYTE tiny[16] = { 0 };
    SetLastError(0);
    CHECK(!pComp(hc, tiny, (SIZE_T)(256u * 1024u * 1024u + 16u), NULL, 0, &dummy_out) &&
          GetLastError() == ERROR_NOACCESS);

#ifndef _WIN64
    /* 3. i386 VA-pressure OOM test: reserve remaining VA so tt_lzms_compress's 32 MiB internal
     * copy allocation fails. Before fix, std::vector<uint8_t> buf(in, in + n) aborted with SIGABRT! */
    {
        const size_t big_n = 32u * 1024u * 1024u;
        BYTE *in_big = (BYTE *)VirtualAlloc(NULL, big_n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(in_big != NULL);
        if (in_big) {
            void *held[512];
            int nheld = 0;
            size_t chunk = 128u * 1024u * 1024u;
            while (chunk >= 8u * 1024u * 1024u && nheld < 512) {
                void *p = VirtualAlloc(NULL, chunk, MEM_RESERVE, PAGE_NOACCESS);
                if (p) held[nheld++] = p;
                else chunk >>= 1;
            }
            SIZE_T csz = 0;
            SetLastError(0);
            BOOL ok = pComp(hc, in_big, big_n, NULL, 0, &csz);
            DWORD gle = GetLastError();
            for (int i = 0; i < nheld; i++) VirtualFree(held[i], 0, MEM_RELEASE);
            VirtualFree(in_big, 0, MEM_RELEASE);
            CHECK(!ok && gle == ERROR_NOT_ENOUGH_MEMORY);
        }
    }
#endif

    pCloseC(hc);
    pCloseD(hd);
}

/* ================================================================ H7P-16 */
static uint32_t regf_checksum(const BYTE *hdr)
{
    uint32_t x = 0;
    for (int i = 0; i < 127; i++) {
        uint32_t w = (uint32_t)hdr[i * 4] | ((uint32_t)hdr[i * 4 + 1] << 8) |
                     ((uint32_t)hdr[i * 4 + 2] << 16) | ((uint32_t)hdr[i * 4 + 3] << 24);
        x ^= w;
    }
    if (x == 0xFFFFFFFFu) x = 0xFFFFFFFEu;
    else if (x == 0u) x = 1u;
    return x;
}

static uint32_t alloc_cell(BYTE *bins, uint32_t *pos, uint32_t payload_sz)
{
    uint32_t csz = (4u + payload_sz + 7u) & ~7u;
    uint32_t off = *pos;
    wr32_le(bins + off, (uint32_t)(-(int32_t)csz));
    *pos = off + csz;
    return off;
}

/* Build a regf v1.5 hive with a single root key and one db big-data value whose nseg segments
 * all point to the SAME 16344-byte data cell (amplification / duplicate segment attack). */
static BOOL write_crafted_db_hive(const WCHAR *path, uint32_t bins_size, uint16_t nseg, uint32_t raw_dsz)
{
    size_t total = 0x1000u + bins_size;
    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return FALSE;

    memcpy(buf, "regf", 4);
    wr32_le(buf + 0x04, 1);
    wr32_le(buf + 0x08, 1);
    wr64_le(buf + 0x0C, 0x01D0000000000000ULL);
    wr32_le(buf + 0x14, 1); /* major */
    wr32_le(buf + 0x18, 5); /* minor (v1.5 -> db enabled) */
    wr32_le(buf + 0x20, 1);
    wr32_le(buf + 0x24, 0x20u); /* root_off */
    wr32_le(buf + 0x28, bins_size);
    wr32_le(buf + 0x2C, 1);
    wr32_le(buf + 0x1FC, regf_checksum(buf));

    BYTE *bins = buf + 0x1000u;
    memcpy(bins, "hbin", 4);
    wr32_le(bins + 4, 0);
    wr32_le(bins + 8, bins_size);

    uint32_t pos = 0x20u;
    /* 1. Root nk cell at 0x20 */
    uint32_t nk_off = alloc_cell(bins, &pos, 0x4Cu + 4u);
    /* 2. Value list cell (1 vk) */
    uint32_t vl_off = alloc_cell(bins, &pos, 4u);
    /* 3. vk cell (name "Big") */
    uint32_t vk_off = alloc_cell(bins, &pos, 0x14u + 3u);
    /* 4. db cell (8 bytes) */
    uint32_t db_off = alloc_cell(bins, &pos, 8u);
    /* 5. Segment list cell (nseg * 4 bytes) */
    uint32_t sl_off = alloc_cell(bins, &pos, (uint32_t)nseg * 4u);
    /* 6. Single 16344-byte data cell reused nseg times */
    uint32_t seg_off = alloc_cell(bins, &pos, 16344u);
    if (pos > bins_size) { free(buf); return FALSE; }
    memset(bins + seg_off + 4u, 0x41, 16344u);

    /* Fill nk */
    BYTE *nk = bins + nk_off + 4u;
    nk[0] = 'n'; nk[1] = 'k';
    wr16_le(nk + 0x02, 0x0024u); /* ROOT | COMP_NAME */
    wr32_le(nk + 0x14, 0);
    wr32_le(nk + 0x1C, 0xFFFFFFFFu);
    wr32_le(nk + 0x24, 1);       /* num_vals */
    wr32_le(nk + 0x28, vl_off);
    wr32_le(nk + 0x2C, 0xFFFFFFFFu);
    wr32_le(nk + 0x30, 0xFFFFFFFFu);
    wr16_le(nk + 0x48, 4);
    memcpy(nk + 0x4C, "ROOT", 4);

    /* Fill value list */
    wr32_le(bins + vl_off + 4u, vk_off);

    /* Fill vk */
    BYTE *vk = bins + vk_off + 4u;
    vk[0] = 'v'; vk[1] = 'k';
    wr16_le(vk + 0x02, 3);
    wr32_le(vk + 0x04, raw_dsz);
    wr32_le(vk + 0x08, db_off);
    wr32_le(vk + 0x0C, REG_BINARY);
    wr16_le(vk + 0x10, 0x0001u); /* COMP_NAME */
    memcpy(vk + 0x14, "Big", 3);

    /* Fill db */
    BYTE *db = bins + db_off + 4u;
    db[0] = 'd'; db[1] = 'b';
    wr16_le(db + 2, nseg);
    wr32_le(db + 4, sl_off);

    /* Fill segment list: all pointing to the SAME seg_off */
    BYTE *sl = bins + sl_off + 4u;
    for (uint16_t i = 0; i < nseg; i++) wr32_le(sl + (size_t)i * 4u, seg_off);

    BOOL ok = write_file_bytes_w(path, buf, (DWORD)total);
    free(buf);
    return ok;
}

static void test_h7p16_regf(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL);
    if (!adv) return;
    typedef LONG (WINAPI *RegLoadAppKeyW_t)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
    typedef LONG (WINAPI *RegSaveKeyExW_t)(HKEY, LPCWSTR, LPSECURITY_ATTRIBUTES, DWORD);
    RegLoadAppKeyW_t pLoadApp = (RegLoadAppKeyW_t)(void *)GetProcAddress(adv, "RegLoadAppKeyW");
    RegSaveKeyExW_t  pSaveEx  = (RegSaveKeyExW_t)(void *)GetProcAddress(adv, "RegSaveKeyExW");
    CHECK(pLoadApp && pSaveEx);
    if (!pLoadApp || !pSaveEx) return;

    WCHAR tmp[MAX_PATH], amp_p[MAX_PATH], dup_p[MAX_PATH], legit_p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(amp_p,   MAX_PATH, L"%sh7p16_amp_%lu.hiv",   tmp, (unsigned long)pid);
    swprintf(dup_p,   MAX_PATH, L"%sh7p16_dup_%lu.hiv",   tmp, (unsigned long)pid);
    swprintf(legit_p, MAX_PATH, L"%sh7p16_legit_%lu.hiv", tmp, (unsigned long)pid);
    DeleteFileW(amp_p); DeleteFileW(dup_p); DeleteFileW(legit_p);

    /* 1. Crafted 24 KiB hive (bins_size=20 KiB) amplifying 100x to ~1.6 MiB via db cell reuse */
    CHECK(write_crafted_db_hive(amp_p, 0x5000u, 100u, 16344u * 100u));
    HKEY hk = NULL;
    LONG r1 = pLoadApp(amp_p, &hk, KEY_READ, 0, 0);
    CHECK(r1 == ERROR_BADDB);
    if (r1 == ERROR_SUCCESS && hk) { RegCloseKey(hk); hk = NULL; }

    /* 2. Crafted 68 KiB hive (bins_size=64 KiB) staying under bins_size*4, reusing SAME segment twice */
    CHECK(write_crafted_db_hive(dup_p, 0x10000u, 2u, 16344u * 2u));
    LONG r2 = pLoadApp(dup_p, &hk, KEY_READ, 0, 0);
    CHECK(r2 == ERROR_BADDB);
    if (r2 == ERROR_SUCCESS && hk) { RegCloseKey(hk); hk = NULL; }

    /* 2b. Review #2: nseg=1 with oversize raw_dsz > nseg * 16344 (must reject before db allocation) */
    CHECK(write_crafted_db_hive(dup_p, 0x10000u, 1u, 16344u * 2u));
    LONG r2b = pLoadApp(dup_p, &hk, KEY_READ, 0, 0);
    CHECK(r2b == ERROR_BADDB);
    if (r2b == ERROR_SUCCESS && hk) { RegCloseKey(hk); hk = NULL; }

    /* 2c. Review #2: 4 distinct vk entries sharing one 16 KiB data cell on a 20 KiB hbin (64 KiB > bins_size*2 = 40 KiB) */
    {
        uint32_t bins_size = 0x5000u;
        size_t total = 0x1000u + bins_size;
        BYTE *buf = (BYTE *)calloc(1, total);
        CHECK(buf != NULL);
        if (buf) {
            memcpy(buf, "regf", 4);
            wr32_le(buf + 0x04, 1); wr32_le(buf + 0x08, 1);
            wr64_le(buf + 0x0C, 0x01D0000000000000ULL);
            wr32_le(buf + 0x14, 1); wr32_le(buf + 0x18, 5);
            wr32_le(buf + 0x20, 1); wr32_le(buf + 0x24, 0x20u);
            wr32_le(buf + 0x28, bins_size); wr32_le(buf + 0x2C, 1);
            wr32_le(buf + 0x1FC, regf_checksum(buf));
            BYTE *bins = buf + 0x1000u;
            memcpy(bins, "hbin", 4); wr32_le(bins + 4, 0); wr32_le(bins + 8, bins_size);
            uint32_t pos = 0x20u;
            uint32_t nk_off = alloc_cell(bins, &pos, 0x4Cu + 4u);
            uint32_t vl_off = alloc_cell(bins, &pos, 4u * 4u);
            uint32_t vk_off[4];
            for (int i = 0; i < 4; i++) vk_off[i] = alloc_cell(bins, &pos, 0x14u + 2u);
            uint32_t dat_off = alloc_cell(bins, &pos, 16000u);
            CHECK(pos <= bins_size);
            memset(bins + dat_off + 4u, 0x42, 16000u);
            BYTE *nk = bins + nk_off + 4u;
            nk[0] = 'n'; nk[1] = 'k';
            wr16_le(nk + 0x02, 0x0024u);
            wr32_le(nk + 0x1C, 0xFFFFFFFFu);
            wr32_le(nk + 0x24, 4u); wr32_le(nk + 0x28, vl_off);
            wr32_le(nk + 0x2C, 0xFFFFFFFFu); wr32_le(nk + 0x30, 0xFFFFFFFFu);
            wr16_le(nk + 0x48, 4u); memcpy(nk + 0x4C, "ROOT", 4);
            for (int i = 0; i < 4; i++) {
                wr32_le(bins + vl_off + 4u + (size_t)i * 4u, vk_off[i]);
                BYTE *vk = bins + vk_off[i] + 4u;
                vk[0] = 'v'; vk[1] = 'k';
                wr16_le(vk + 0x02, 2u);
                wr32_le(vk + 0x04, 16000u);
                wr32_le(vk + 0x08, dat_off);
                wr32_le(vk + 0x0C, REG_BINARY);
                wr16_le(vk + 0x10, 0x0001u);
                vk[0x14] = 'V'; vk[0x15] = (BYTE)('0' + i);
            }
            CHECK(write_file_bytes_w(dup_p, buf, (DWORD)total));
            free(buf);
            LONG r2c = pLoadApp(dup_p, &hk, KEY_READ, 0, 0);
            CHECK(r2c == ERROR_BADDB);
            if (r2c == ERROR_SUCCESS && hk) { RegCloseKey(hk); hk = NULL; }
        }
    }

    /* 3. Legitimate big-data (40 KiB = 3 distinct db segments) round-trip via RegSaveKeyExW + RegLoadAppKeyW */
    WCHAR subkey[64];
    swprintf(subkey, 64, L"Software\\TitaniaH7P16_%lu", (unsigned long)pid);
    HKEY src_k = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src_k, NULL) == ERROR_SUCCESS);
    if (src_k) {
        const DWORD big_sz = 40000;
        BYTE *orig = (BYTE *)malloc(big_sz), *got = (BYTE *)malloc(big_sz);
        CHECK(orig && got);
        if (orig && got) {
            for (DWORD i = 0; i < big_sz; i++) orig[i] = (BYTE)((i * 13u + 5u) & 0xFFu);
            CHECK(RegSetValueExW(src_k, L"LegitBig", 0, REG_BINARY, orig, big_sz) == ERROR_SUCCESS);
            CHECK(pSaveEx(src_k, legit_p, NULL, 2 /* REG_LATEST_FORMAT */) == ERROR_SUCCESS);
            LONG r3 = pLoadApp(legit_p, &hk, KEY_READ, 0, 0);
            CHECK(r3 == ERROR_SUCCESS && hk != NULL);
            if (r3 == ERROR_SUCCESS && hk) {
                DWORD ty = 0, cb = big_sz;
                memset(got, 0, big_sz);
                CHECK(RegQueryValueExW(hk, L"LegitBig", NULL, &ty, got, &cb) == ERROR_SUCCESS &&
                      ty == REG_BINARY && cb == big_sz && memcmp(orig, got, big_sz) == 0);
                RegCloseKey(hk);
            }
        }
        free(orig); free(got);
        RegCloseKey(src_k);
        RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
    }

    DeleteFileW(amp_p); DeleteFileW(dup_p); DeleteFileW(legit_p);
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "all";
    if (!strcmp(which, "all") || !strcmp(which, "h7p1"))   test_h7p1_shlwapi_ini();
    if (!strcmp(which, "all") || !strcmp(which, "h7p5_9")) test_h7p5_9_msi();
    if (!strcmp(which, "all") || !strcmp(which, "h7p6"))   test_h7p6_dbghelp();
    if (!strcmp(which, "all") || !strcmp(which, "h7p15"))  test_h7p15_wic();
    if (!strcmp(which, "all") || !strcmp(which, "h7p14"))  test_h7p14_lzms();
    if (!strcmp(which, "all") || !strcmp(which, "h7p16"))  test_h7p16_regf();

    if (g_fails) {
        printf("TEST_H7_SIGBUS_OOM_1440 %s FAILED (%d failures)\n", which, g_fails);
        return 1;
    }
    printf("TEST_H7_SIGBUS_OOM_1440 %s OK\n", which);
    return 0;
}
