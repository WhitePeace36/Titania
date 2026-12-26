/*
 * Regression test for whole-codebase file-size cap siblings (SIB-FCAP-4/6/7/9/10/12):
 *   1. SIB-FCAP-4 (dbghelp.cpp): 260 MiB sparse PDB (SymSrvGetFileIndexInfoW + SymLoadModuleExW/SymFromName),
 *      260 MiB sparse PE64 with RSDS past 256 MiB, 260 MiB sparse .dbg with RSDS past 256 MiB.
 *   2. SIB-FCAP-6 (msisip.cpp, msi_db.cpp, msi_api.cpp): 1030 MiB sparse CFB v4 MSI in
 *      MsiSIPIsMyTypeOfFile, MsiSIPGetSignedDataMsg (path & handle), MsiOpenDatabaseW;
 *      520 MiB sparse stream in MsiRecordSetStreamW + MsiRecordDataSize + MsiRecordReadStream + reset.
 *   3. SIB-FCAP-7 (cryptui.cpp): 68 MiB sparse file in CryptUIWizDigitalSign (CRYPTUI_WIZ_DS_FILE),
 *      plus CryptVerifyDetachedMessageSignature verification on file-backed signature.
 *   4. SIB-FCAP-9 (actctx.cpp): 68 MiB .rsrc section private assembly DLL manifest via CreateActCtxW.
 *   5. SIB-FCAP-10 (file_map.cpp): SEC_IMAGE with SizeOfImage = 0x50000000 & 0x7FFF0000 succeeds,
 *      and 0x80000000 fails with ERROR_BAD_EXE_FORMAT.
 *   6. SIB-FCAP-12 (win32u_ext.cpp, esent.cpp, shortcuts.cpp):
 *      - 68 MiB sparse TTF in NtGdiMakeFontDir reads real SFNT family name (not filename fallback).
 *      - 1030 MiB sparse file in JetRestoreInstanceW (copy_host_file_atomic) preserves size & head/tail.
 *      - Optional FCAP_TEST_LNK=1 creates a Start Menu .lnk with a 2.1 GiB sparse .ico for shortcuts.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static BOOL write_at(HANDLE h, uint64_t off, const void *buf, DWORD len)
{
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) return FALSE;
    DWORD wr = 0;
    return WriteFile(h, buf, len, &wr, NULL) && wr == len;
}

static BOOL set_file_size64(HANDLE h, uint64_t sz)
{
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)sz;
    return SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
}

static HANDLE create_temp_file(const WCHAR *path)
{
    return CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

/* ---------------- 1. SIB-FCAP-4: dbghelp.cpp ---------------- */

typedef struct {
    DWORD sizeofstruct;
    WCHAR file[MAX_PATH + 1];
    BOOL  stripped;
    DWORD timestamp;
    DWORD size;
    WCHAR dbgfile[MAX_PATH + 1];
    WCHAR pdbfile[MAX_PATH + 1];
    GUID  guid;
    DWORD sig;
    DWORD age;
} T_SYMSRV_INDEX_INFOW;

typedef struct {
    ULONG   SizeOfStruct;
    ULONG   TypeIndex;
    ULONG64 Reserved[2];
    ULONG   Index;
    ULONG   Size;
    ULONG64 ModBase;
    ULONG   Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG   Register;
    ULONG   Scope;
    ULONG   Tag;
    ULONG   NameLen;
    ULONG   MaxNameLen;
    CHAR    Name[1];
} T_SYMBOL_INFO;

static void test_s1_dbghelp(const WCHAR *tmp_dir)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!hDbg) return;

    typedef BOOL (WINAPI *pSymSrvGetFileIndexInfoW)(LPCWSTR, T_SYMSRV_INDEX_INFOW *, DWORD);
    typedef BOOL (WINAPI *pSymInitialize)(HANDLE, LPCSTR, BOOL);
    typedef DWORD64 (WINAPI *pSymLoadModuleExW)(HANDLE, HANDLE, LPCWSTR, LPCWSTR, DWORD64, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *pSymFromName)(HANDLE, LPCSTR, T_SYMBOL_INFO *);
    typedef BOOL (WINAPI *pSymCleanup)(HANDLE);

    pSymSrvGetFileIndexInfoW fnIdx = (pSymSrvGetFileIndexInfoW)(void *)GetProcAddress(hDbg, "SymSrvGetFileIndexInfoW");
    pSymInitialize fnInit = (pSymInitialize)(void *)GetProcAddress(hDbg, "SymInitialize");
    pSymLoadModuleExW fnLoadW = (pSymLoadModuleExW)(void *)GetProcAddress(hDbg, "SymLoadModuleExW");
    pSymFromName fnFromName = (pSymFromName)(void *)GetProcAddress(hDbg, "SymFromName");
    pSymCleanup fnCleanup = (pSymCleanup)(void *)GetProcAddress(hDbg, "SymCleanup");
    CHECK(fnIdx && fnInit && fnLoadW && fnFromName && fnCleanup, "dbghelp exports");
    if (!fnIdx || !fnInit || !fnLoadW || !fnFromName || !fnCleanup) return;

    /* 1a & 1b: 260 MiB sparse MSF 7.00 PDB with SymRec stream at block 66500 (~259.7 MiB) */
    WCHAR pdb_path[MAX_PATH];
    swprintf(pdb_path, MAX_PATH, L"%sfcap_big_260m.pdb", tmp_dir);
    static const uint8_t pdb_guid[16] = {
        0xD4, 0xC3, 0xB2, 0xA1, 0x22, 0x11, 0x44, 0x33,
        0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C
    };
    HANDLE h = create_temp_file(pdb_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 260m pdb");
    if (h != INVALID_HANDLE_VALUE) {
        const uint32_t bs = 4096u;
        const uint32_t nblks = 66560u; /* 260 MiB */
        const uint32_t sym_blk = 66500u; /* past 256 MiB */
        uint8_t blk[4096];

        /* Stream 4: S_PUB32 ("BigPdbFunc" at seg=1, off=0x120) */
        uint8_t s4[64];
        memset(s4, 0, sizeof s4);
        const char *sname = "BigPdbFunc";
        uint16_t rlen = (uint16_t)(2 + 10 + strlen(sname) + 1);
        wr16(s4 + 0, rlen);
        wr16(s4 + 2, 0x110Eu); /* S_PUB32 */
        wr32(s4 + 4, 2u);      /* cvpsfFunction */
        wr32(s4 + 8, 0x120u);  /* offset */
        wr16(s4 + 12, 1u);     /* segment */
        memcpy(s4 + 14, sname, strlen(sname) + 1);
        uint32_t s4_sz = (uint32_t)(2u + rlen);

        /* Stream Directory (block 2): 6 streams */
        uint8_t dir[128];
        memset(dir, 0, sizeof dir);
        wr32(dir + 0, 6u);      /* nstreams */
        wr32(dir + 4, 0u);      /* s0 */
        wr32(dir + 8, 32u);     /* s1: PDB info */
        wr32(dir + 12, 0u);     /* s2: TPI */
        wr32(dir + 16, 76u);    /* s3: DBI + 12B opt dbg hdr */
        wr32(dir + 20, s4_sz);  /* s4: SymRec */
        wr32(dir + 24, 40u);    /* s5: section header */
        wr32(dir + 28, 3u);     /* s1 block */
        wr32(dir + 32, 4u);     /* s3 block */
        wr32(dir + 36, sym_blk);/* s4 block (past 256 MiB!) */
        wr32(dir + 40, 6u);     /* s5 block */
        uint32_t dir_sz = 44u;

        /* Block 0: superblock */
        memset(blk, 0, sizeof blk);
        memcpy(blk, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0", 32);
        wr32(blk + 32, bs);
        wr32(blk + 36, 1u);
        wr32(blk + 40, nblks);
        wr32(blk + 44, dir_sz);
        wr32(blk + 48, 0u);
        wr32(blk + 52, 1u); /* blk_map = block 1 */
        CHECK(write_at(h, 0, blk, 56), "write pdb superblock");

        /* Block 1: directory block map -> block 2 */
        uint32_t bm = 2u;
        CHECK(write_at(h, bs, &bm, 4), "write pdb blk_map");

        /* Block 2: stream directory */
        CHECK(write_at(h, 2ULL * bs, dir, dir_sz), "write pdb dir");

        /* Block 3: Stream 1 (PDB info: ver, sig, age=3, guid, names_sz=0) */
        uint8_t s1[32];
        memset(s1, 0, sizeof s1);
        wr32(s1 + 0, 20000404u);
        wr32(s1 + 4, 0x11223344u);
        wr32(s1 + 8, 3u);
        memcpy(s1 + 12, pdb_guid, 16);
        wr32(s1 + 28, 0u);
        CHECK(write_at(h, 3ULL * bs, s1, sizeof s1), "write pdb s1");

        /* Block 4: Stream 3 (DBI: sig=-1, ver=19990903, age=7, symrec_stream=4, opt_dbg_sz=12, sec_stream=5) */
        uint8_t s3[76];
        memset(s3, 0, sizeof s3);
        wr32(s3 + 0, 0xFFFFFFFFu);
        wr32(s3 + 4, 19990903u);
        wr32(s3 + 8, 7u);          /* DBI age overrides Stream 1 age */
        wr16(s3 + 12, 0xFFFFu);
        wr16(s3 + 16, 0xFFFFu);
        wr16(s3 + 20, 4u);         /* symrec_stream = 4 */
        wr32(s3 + 48, 12u);        /* opt_dbg_sz = 12 */
        wr16(s3 + 58, 0x8664u);
        wr16(s3 + 64 + 10, 5u);    /* section header stream = 5 */
        CHECK(write_at(h, 4ULL * bs, s3, sizeof s3), "write pdb s3");

        /* Block 6: Stream 5 (1 IMAGE_SECTION_HEADER with VirtualAddress = 0x1000) */
        uint8_t sh[40];
        memset(sh, 0, sizeof sh);
        memcpy(sh, ".text", 5);
        wr32(sh + 8, 0x1000u);
        wr32(sh + 12, 0x1000u);
        CHECK(write_at(h, 6ULL * bs, sh, sizeof sh), "write pdb s5");

        /* Block 66500: Stream 4 (past 256 MiB!) */
        CHECK(write_at(h, (uint64_t)sym_blk * bs, s4, s4_sz), "write pdb s4");

        CHECK(set_file_size64(h, (uint64_t)nblks * bs), "set 260m pdb size");
        CloseHandle(h);

        T_SYMSRV_INDEX_INFOW ii;
        memset(&ii, 0, sizeof ii);
        ii.sizeofstruct = sizeof ii;
        BOOL ok = fnIdx(pdb_path, &ii, 0);
        CHECK(ok, "SIB-FCAP-4: SymSrvGetFileIndexInfoW on 260 MiB PDB failed (gle=%lu)", GetLastError());
        if (ok) {
            CHECK(ii.age == 7u, "260m pdb age=%lu (expected 7)", (unsigned long)ii.age);
            CHECK(memcmp(&ii.guid, pdb_guid, 16) == 0, "260m pdb guid mismatch");
        }

        HANDLE hp = (HANDLE)(uintptr_t)0x51B40001u;
        CHECK(fnInit(hp, NULL, FALSE), "SymInitialize for 260m pdb");
        DWORD64 base = fnLoadW(hp, NULL, pdb_path, L"bigpdb", 0x10000000ULL, 0x10000u, NULL, 0);
        CHECK(base == 0x10000000ULL, "SIB-FCAP-4: SymLoadModuleExW 260 MiB PDB returned 0x%llx (gle=%lu)",
              (unsigned long long)base, GetLastError());
        if (base) {
            uint8_t sbuf[sizeof(T_SYMBOL_INFO) + 64];
            memset(sbuf, 0, sizeof sbuf);
            T_SYMBOL_INFO *si = (T_SYMBOL_INFO *)sbuf;
            si->SizeOfStruct = sizeof(T_SYMBOL_INFO);
            si->MaxNameLen = 64;
            BOOL sok = fnFromName(hp, "BigPdbFunc", si);
            CHECK(sok && si->Address == 0x10001120ULL,
                  "SIB-FCAP-4: SymFromName BigPdbFunc ok=%d addr=0x%llx", (int)sok, (unsigned long long)si->Address);
        }
        fnCleanup(hp);
        DeleteFileW(pdb_path);
    }

    /* 1c & 1e: 260 MiB sparse PE64 with RSDS record at 258 MiB */
    WCHAR pe_path[MAX_PATH];
    swprintf(pe_path, MAX_PATH, L"%sfcap_big_260m.dll", tmp_dir);
    static const uint8_t pe_guid[16] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x08
    };
    h = create_temp_file(pe_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 260m pe");
    if (h != INVALID_HANDLE_VALUE) {
        uint8_t hdr[0x600];
        memset(hdr, 0, sizeof hdr);
        hdr[0] = 'M'; hdr[1] = 'Z';
        wr32(hdr + 0x3C, 0x80u);
        memcpy(hdr + 0x80, "PE\0\0", 4);
        wr16(hdr + 0x84, 0x8664u);          /* Machine */
        wr16(hdr + 0x86, 1u);               /* NumberOfSections */
        wr32(hdr + 0x88, 0x65001234u);      /* TimeDateStamp */
        wr16(hdr + 0x94, 0xF0u);            /* SizeOfOptionalHeader */
        wr16(hdr + 0x96, 0x2022u);          /* Characteristics (DLL) */
        uint8_t *opt = hdr + 0x98;
        wr16(opt + 0, 0x20Bu);              /* PE32+ */
        wr64(opt + 24, 0x180000000ULL);     /* ImageBase */
        wr32(opt + 32, 0x1000u);            /* SectionAlignment */
        wr32(opt + 36, 0x200u);             /* FileAlignment */
        wr32(opt + 56, 0x20000u);           /* SizeOfImage */
        wr32(opt + 60, 0x400u);             /* SizeOfHeaders */
        wr32(opt + 108, 16u);               /* NumberOfRvaAndSizes */
        wr32(opt + 112 + 6 * 8, 0x1000u);   /* Debug Dir RVA */
        wr32(opt + 112 + 6 * 8 + 4, 28u);   /* Debug Dir Size */
        uint8_t *sh = opt + 0xF0;
        memcpy(sh, ".rdata", 6);
        wr32(sh + 8, 0x1000u);              /* VirtualSize */
        wr32(sh + 12, 0x1000u);             /* VirtualAddress */
        wr32(sh + 16, 0x200u);              /* SizeOfRawData */
        wr32(sh + 20, 0x400u);              /* PointerToRawData */
        wr32(sh + 36, 0x40000040u);         /* Characteristics */
        /* Debug directory entry at 0x400 */
        const uint32_t rsds_off = 258u * 1024u * 1024u;
        uint8_t *dd = hdr + 0x400;
        wr32(dd + 12, 2u);                  /* IMAGE_DEBUG_TYPE_CODEVIEW */
        wr32(dd + 16, 36u);                 /* SizeOfData = 24 + 12 */
        wr32(dd + 24, rsds_off);            /* PointerToRawData past 256 MiB */
        uint8_t cv[36];
        memcpy(cv, "RSDS", 4);
        memcpy(cv + 4, pe_guid, 16);
        wr32(cv + 20, 5u);                  /* age = 5 */
        memcpy(cv + 24, "biggame.pdb", 12);

        CHECK(write_at(h, 0, hdr, sizeof hdr), "write 260m pe hdr");
        CHECK(write_at(h, rsds_off, cv, sizeof cv), "write 260m pe rsds");
        CHECK(set_file_size64(h, 260ULL * 1024ULL * 1024ULL), "set 260m pe size");
        CloseHandle(h);

        T_SYMSRV_INDEX_INFOW ii;
        memset(&ii, 0, sizeof ii);
        ii.sizeofstruct = sizeof ii;
        BOOL ok = fnIdx(pe_path, &ii, 0);
        CHECK(ok, "SIB-FCAP-4: SymSrvGetFileIndexInfoW on 260 MiB PE failed (gle=%lu)", GetLastError());
        if (ok) {
            CHECK(ii.timestamp == 0x65001234u, "260m pe ts=0x%lx", (unsigned long)ii.timestamp);
            CHECK(ii.size == 0x20000u, "260m pe imgsz=0x%lx", (unsigned long)ii.size);
            CHECK(ii.age == 5u, "260m pe age=%lu", (unsigned long)ii.age);
            CHECK(memcmp(&ii.guid, pe_guid, 16) == 0, "260m pe guid mismatch");
            CHECK(wcsstr(ii.pdbfile, L"biggame.pdb") != NULL, "260m pe pdbfile");
        }
        DeleteFileW(pe_path);
    }

    /* 1d: 260 MiB sparse .dbg file with RSDS record at 258 MiB */
    WCHAR dbg_path[MAX_PATH];
    swprintf(dbg_path, MAX_PATH, L"%sfcap_big_260m.dbg", tmp_dir);
    h = create_temp_file(dbg_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 260m dbg");
    if (h != INVALID_HANDLE_VALUE) {
        const uint32_t rsds_off = 258u * 1024u * 1024u;
        uint8_t hdr[48 + 28];
        memset(hdr, 0, sizeof hdr);
        wr16(hdr + 0, 0x4944u);             /* "DI" */
        wr32(hdr + 8, 0x65005678u);         /* TimeDateStamp */
        wr32(hdr + 20, 0x30000u);           /* SizeOfImage */
        wr32(hdr + 24, 0u);                 /* NumberOfSections */
        wr32(hdr + 28, 0u);                 /* ExportedNamesSize */
        wr32(hdr + 32, 28u);                /* DebugDirectorySize */
        wr32(hdr + 48 + 12, 2u);            /* CODEVIEW */
        wr32(hdr + 48 + 16, 35u);           /* 24 + 11 */
        wr32(hdr + 48 + 24, rsds_off);
        uint8_t cv[35];
        memcpy(cv, "RSDS", 4);
        memcpy(cv + 4, pe_guid, 16);
        wr32(cv + 20, 9u);
        memcpy(cv + 24, "bigdbg.pdb", 11);

        CHECK(write_at(h, 0, hdr, sizeof hdr), "write 260m dbg hdr");
        CHECK(write_at(h, rsds_off, cv, sizeof cv), "write 260m dbg rsds");
        CHECK(set_file_size64(h, 260ULL * 1024ULL * 1024ULL), "set 260m dbg size");
        CloseHandle(h);

        T_SYMSRV_INDEX_INFOW ii;
        memset(&ii, 0, sizeof ii);
        ii.sizeofstruct = sizeof ii;
        BOOL ok = fnIdx(dbg_path, &ii, 0);
        CHECK(ok, "SIB-FCAP-4: SymSrvGetFileIndexInfoW on 260 MiB .dbg failed (gle=%lu)", GetLastError());
        if (ok) {
            CHECK(ii.timestamp == 0x65005678u, "260m dbg ts=0x%lx", (unsigned long)ii.timestamp);
            CHECK(ii.size == 0x30000u, "260m dbg imgsz=0x%lx", (unsigned long)ii.size);
            CHECK(ii.age == 9u, "260m dbg age=%lu", (unsigned long)ii.age);
            CHECK(wcsstr(ii.pdbfile, L"bigdbg.pdb") != NULL, "260m dbg pdbfile");
        }
        DeleteFileW(dbg_path);
    }
}

/* ---------------- 2. SIB-FCAP-6: msisip.cpp, msi_db.cpp, msi_api.cpp ---------------- */

#pragma pack(push, 8)
typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    LPCWSTR pwsFileName;
    LPCWSTR pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    CRYPT_ALGORITHM_IDENTIFIER DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} T_SIP_SUBJECTINFO;
#pragma pack(pop)

static void write_u16_name(uint8_t *dst, const char *ascii)
{
    size_t i = 0;
    for (; ascii[i]; i++) { dst[i * 2] = (uint8_t)ascii[i]; dst[i * 2 + 1] = 0; }
    dst[i * 2] = 0; dst[i * 2 + 1] = 0;
    wr16(dst + 64, (uint16_t)((i + 1) * 2));
}

static void test_s2_msi(const WCHAR *tmp_dir)
{
    HMODULE hSip = LoadLibraryA("msisip.dll");
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hSip != NULL && hMsi != NULL, "LoadLibrary msisip/msi");
    if (!hSip || !hMsi) return;

    typedef BOOL (WINAPI *pIsMyType)(WCHAR *, GUID *);
    typedef BOOL (WINAPI *pGetSig)(T_SIP_SUBJECTINFO *, DWORD *, DWORD, DWORD *, BYTE *);
    typedef UINT (WINAPI *pOpenDbW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pCloseHandle)(DWORD);
    typedef DWORD (WINAPI *pCreateRec)(UINT);
    typedef UINT (WINAPI *pSetStreamW)(DWORD, UINT, LPCWSTR);
    typedef UINT (WINAPI *pDataSize)(DWORD, UINT);
    typedef UINT (WINAPI *pReadStream)(DWORD, UINT, char *, DWORD *);

    pIsMyType fnIsMy = (pIsMyType)(void *)GetProcAddress(hSip, "MsiSIPIsMyTypeOfFile");
    pGetSig fnGetSig = (pGetSig)(void *)GetProcAddress(hSip, "MsiSIPGetSignedDataMsg");
    pOpenDbW fnOpenDb = (pOpenDbW)(void *)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    pCloseHandle fnClose = (pCloseHandle)(void *)GetProcAddress(hMsi, "MsiCloseHandle");
    pCreateRec fnCreateRec = (pCreateRec)(void *)GetProcAddress(hMsi, "MsiCreateRecord");
    pSetStreamW fnSetStream = (pSetStreamW)(void *)GetProcAddress(hMsi, "MsiRecordSetStreamW");
    pDataSize fnDataSize = (pDataSize)(void *)GetProcAddress(hMsi, "MsiRecordDataSize");
    pReadStream fnReadStream = (pReadStream)(void *)GetProcAddress(hMsi, "MsiRecordReadStream");
    CHECK(fnIsMy && fnGetSig && fnOpenDb && fnClose && fnCreateRec && fnSetStream && fnDataSize && fnReadStream,
          "msi/msisip exports");
    if (!fnIsMy || !fnGetSig || !fnOpenDb || !fnClose || !fnCreateRec || !fnSetStream || !fnDataSize || !fnReadStream)
        return;

    /* 2a & 2b: 1030 MiB sparse CFB v4 MSI (exceeds 512 MiB msisip & 1 GiB/512 MiB msi_db) */
    WCHAR msi_path[MAX_PATH];
    swprintf(msi_path, MAX_PATH, L"%sfcap_big_1030m.msi", tmp_dir);
    static const uint8_t cfb_sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    static const uint8_t clsid_msi[16] = {
        0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    static const GUID guid_msi_sip = { 0x000C10F1u, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const uint8_t fake_der[8] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02 };

    HANDLE h = create_temp_file(msi_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 1030m msi");
    if (h != INVALID_HANDLE_VALUE) {
        uint8_t sec[4096];
        /* Header (sector -1, offset 0) */
        memset(sec, 0, sizeof sec);
        memcpy(sec, cfb_sig, 8);
        wr16(sec + 0x18, 0x003Eu);      /* minor */
        wr16(sec + 0x1A, 4u);           /* major v4 (4096B sectors) */
        wr16(sec + 0x1C, 0xFFFEu);      /* little-endian */
        wr16(sec + 0x1E, 12u);          /* shift = 12 (4096) */
        wr16(sec + 0x20, 6u);           /* mini shift = 6 */
        wr32(sec + 0x2C, 1u);           /* nfat = 1 */
        wr32(sec + 0x30, 1u);           /* dir_start = sector 1 */
        wr32(sec + 0x38, 4096u);        /* mini_cutoff = 4096 */
        wr32(sec + 0x3C, 0xFFFFFFFEu);  /* minifat_start = ENDOFCHAIN */
        wr32(sec + 0x44, 0xFFFFFFFEu);  /* difat_start = ENDOFCHAIN */
        wr32(sec + 0x4C, 0u);           /* DIFAT[0] = sector 0 */
        for (int i = 1; i < 109; i++) wr32(sec + 0x4C + i * 4, 0xFFFFFFFFu);
        CHECK(write_at(h, 0, sec, 4096), "write msi cfb hdr");

        /* Sector 0 (offset 4096): FAT */
        memset(sec, 0xFF, sizeof sec);
        wr32(sec + 0, 0xFFFFFFFDu);     /* FATSECT */
        wr32(sec + 4, 0xFFFFFFFEu);     /* dir sector 1 -> ENDOFCHAIN */
        wr32(sec + 8, 0xFFFFFFFEu);     /* DigitalSignature sector 2 -> ENDOFCHAIN */
        CHECK(write_at(h, 4096, sec, 4096), "write msi fat");

        /* Sector 1 (offset 8192): Directory */
        memset(sec, 0, sizeof sec);
        uint8_t *e0 = sec;
        write_u16_name(e0, "Root Entry");
        e0[66] = 5; e0[67] = 1;
        wr32(e0 + 68, 0xFFFFFFFFu); wr32(e0 + 72, 0xFFFFFFFFu); wr32(e0 + 76, 1u); /* child = 1 */
        memcpy(e0 + 80, clsid_msi, 16);
        wr32(e0 + 116, 0xFFFFFFFEu); wr64(e0 + 120, 0);

        uint8_t *e1 = sec + 128;
        write_u16_name(e1, "\x05""DigitalSignature");
        e1[66] = 2; e1[67] = 1;
        wr32(e1 + 68, 0xFFFFFFFFu); wr32(e1 + 72, 0xFFFFFFFFu); wr32(e1 + 76, 0xFFFFFFFFu);
        wr32(e1 + 116, 2u); wr64(e1 + 120, 4096u); /* >= mini_cutoff so regular stream */
        CHECK(write_at(h, 8192, sec, 4096), "write msi dir");

        /* Sector 2 (offset 12288): DigitalSignature DER blob */
        memset(sec, 0, sizeof sec);
        memcpy(sec, fake_der, sizeof fake_der);
        CHECK(write_at(h, 12288, sec, 4096), "write msi sig stream");

        CHECK(set_file_size64(h, 1030ULL * 1024ULL * 1024ULL), "set 1030m msi size");
        CloseHandle(h);

        GUID got_guid;
        memset(&got_guid, 0, sizeof got_guid);
        BOOL is_ok = fnIsMy(msi_path, &got_guid);
        CHECK(is_ok && memcmp(&got_guid, &guid_msi_sip, 16) == 0,
              "SIB-FCAP-6: MsiSIPIsMyTypeOfFile 1030 MiB MSI failed (ok=%d gle=%lu)", (int)is_ok, GetLastError());

        /* MsiSIPGetSignedDataMsg by path and by hFile */
        for (int mode = 0; mode < 2; mode++) {
            HANDLE hf = INVALID_HANDLE_VALUE;
            if (mode == 1) {
                hf = CreateFileW(msi_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "open 1030m msi handle");
            }
            T_SIP_SUBJECTINFO si;
            memset(&si, 0, sizeof si);
            si.cbSize = sizeof si;
            si.hFile = (mode == 1) ? hf : NULL;
            si.pwsFileName = (mode == 0) ? msi_path : NULL;
            DWORD enc = 0, cb = 0;
            BOOL ok1 = fnGetSig(&si, &enc, 0, &cb, NULL);
            CHECK(ok1 && cb == sizeof fake_der,
                  "SIB-FCAP-6: MsiSIPGetSignedDataMsg(mode=%d) size query ok=%d cb=%lu gle=%lu",
                  mode, (int)ok1, (unsigned long)cb, GetLastError());
            BYTE sig_out[32];
            memset(sig_out, 0, sizeof sig_out);
            DWORD cb2 = sizeof sig_out;
            BOOL ok2 = fnGetSig(&si, &enc, 0, &cb2, sig_out);
            CHECK(ok2 && cb2 == sizeof fake_der && memcmp(sig_out, fake_der, sizeof fake_der) == 0,
                  "SIB-FCAP-6: MsiSIPGetSignedDataMsg(mode=%d) read ok=%d cb=%lu", mode, (int)ok2, (unsigned long)cb2);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        }

        DeleteFileW(msi_path);
    }

    /* 2b: Real MSI database created via MSIDBOPEN_CREATE, extended sparse to 1030 MiB (> 1 GiB/512 MiB cap) */
    WCHAR db_path[MAX_PATH];
    swprintf(db_path, MAX_PATH, L"%sfcap_db_1030m.msi", tmp_dir);
    typedef UINT (WINAPI *pDbCommit)(DWORD);
    pDbCommit fnCommit = (pDbCommit)(void *)GetProcAddress(hMsi, "MsiDatabaseCommit");
    CHECK(fnCommit != NULL, "MsiDatabaseCommit export");
    if (fnCommit) {
        DWORD hDb = 0;
        UINT rc = fnOpenDb(db_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hDb);
        CHECK(rc == ERROR_SUCCESS && hDb != 0, "create baseline msi db rc=%u", rc);
        if (hDb) {
            CHECK(fnCommit(hDb) == ERROR_SUCCESS, "commit baseline msi db");
            fnClose(hDb);
            HANDLE hf = CreateFileW(db_path, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "reopen msi db to extend");
            if (hf != INVALID_HANDLE_VALUE) {
                CHECK(set_file_size64(hf, 1030ULL * 1024ULL * 1024ULL), "extend msi db to 1030m");
                CloseHandle(hf);
                DWORD hDb2 = 0;
                UINT rc2 = fnOpenDb(db_path, (LPCWSTR)(uintptr_t)0 /* MSIDBOPEN_READONLY */, &hDb2);
                CHECK(rc2 == ERROR_SUCCESS && hDb2 != 0,
                      "SIB-FCAP-6: MsiOpenDatabaseW 1030 MiB MSI failed (rc=%u)", rc2);
                if (hDb2) fnClose(hDb2);
            }
        }
        DeleteFileW(db_path);
    }

    /* 2c: 520 MiB sparse file in MsiRecordSetStreamW */
    WCHAR strm_path[MAX_PATH];
    swprintf(strm_path, MAX_PATH, L"%sfcap_stream_520m.bin", tmp_dir);
    const uint64_t ssz = 520ULL * 1024ULL * 1024ULL;
    h = create_temp_file(strm_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 520m stream file");
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(write_at(h, 0, "HEAD520M", 8), "write stream head");
        CHECK(write_at(h, ssz - 8, "TAIL520M", 8), "write stream tail");
        CloseHandle(h);

        DWORD hRec = fnCreateRec(1);
        CHECK(hRec != 0, "MsiCreateRecord");
        if (hRec) {
            UINT rc = fnSetStream(hRec, 1, strm_path);
            CHECK(rc == ERROR_SUCCESS, "SIB-FCAP-6: MsiRecordSetStreamW 520 MiB failed (rc=%u)", rc);
            if (rc == ERROR_SUCCESS) {
                UINT dsz = fnDataSize(hRec, 1);
                CHECK(dsz == (UINT)ssz, "MsiRecordDataSize expected %u got %u", (UINT)ssz, dsz);
                DWORD rem = 0;
                CHECK(fnReadStream(hRec, 1, NULL, &rem) == ERROR_SUCCESS && rem == (DWORD)ssz,
                      "MsiRecordReadStream query rem=%lu", (unsigned long)rem);
                char buf[16];
                memset(buf, 0, sizeof buf);
                DWORD rd = 8;
                CHECK(fnReadStream(hRec, 1, buf, &rd) == ERROR_SUCCESS && rd == 8 && memcmp(buf, "HEAD520M", 8) == 0,
                      "MsiRecordReadStream head rd=%lu", (unsigned long)rd);
                DWORD rem2 = 0;
                CHECK(fnReadStream(hRec, 1, NULL, &rem2) == ERROR_SUCCESS && rem2 == (DWORD)(ssz - 8),
                      "MsiRecordReadStream rem after read=%lu", (unsigned long)rem2);
                /* Reset position with NULL path and re-read */
                CHECK(fnSetStream(hRec, 1, NULL) == ERROR_SUCCESS, "MsiRecordSetStreamW reset");
                memset(buf, 0, sizeof buf);
                rd = 8;
                CHECK(fnReadStream(hRec, 1, buf, &rd) == ERROR_SUCCESS && rd == 8 && memcmp(buf, "HEAD520M", 8) == 0,
                      "MsiRecordReadStream after reset");
            }
            fnClose(hRec);
        }
        DeleteFileW(strm_path);
    }

    /* 2d: Review R1 Finding #2 regression: commit a >64 MiB fd-backed stream into _Streams and read it back */
    typedef UINT (WINAPI *pOpenViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
    typedef UINT (WINAPI *pViewFetch)(DWORD, DWORD *);
    typedef UINT (WINAPI *pRecSetStrW)(DWORD, UINT, LPCWSTR);
    pOpenViewW fnOpenView = (pOpenViewW)(void *)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    pViewExec fnExec = (pViewExec)(void *)GetProcAddress(hMsi, "MsiViewExecute");
    pViewFetch fnFetch = (pViewFetch)(void *)GetProcAddress(hMsi, "MsiViewFetch");
    pRecSetStrW fnSetStr = (pRecSetStrW)(void *)GetProcAddress(hMsi, "MsiRecordSetStringW");
    CHECK(fnOpenView && fnExec && fnFetch && fnSetStr && fnCommit, "msi view exports for R1 #2");
    if (fnOpenView && fnExec && fnFetch && fnSetStr && fnCommit) {
        WCHAR s65_path[MAX_PATH], cdb_path[MAX_PATH];
        swprintf(s65_path, MAX_PATH, L"%sfcap_s65.bin", tmp_dir);
        swprintf(cdb_path, MAX_PATH, L"%sfcap_s65_commit.msi", tmp_dir);
        const uint64_t sz65 = 65ULL * 1024ULL * 1024ULL;
        HANDLE hf = create_temp_file(s65_path);
        CHECK(hf != INVALID_HANDLE_VALUE, "create 65m stream file");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(write_at(hf, 0, "STHEAD65", 8), "write 65m head");
            CHECK(write_at(hf, sz65 - 8, "STTAIL65", 8), "write 65m tail");
            CloseHandle(hf);
            DWORD hDb = 0, hView = 0, hRec = fnCreateRec(2);
            CHECK(fnOpenDb(cdb_path, (LPCWSTR)(uintptr_t)3 /* CREATE */, &hDb) == ERROR_SUCCESS && hDb && hRec,
                  "R1#2 create db");
            if (hDb && hRec) {
                CHECK(fnSetStr(hRec, 1, L"Big65") == ERROR_SUCCESS, "R1#2 set name");
                CHECK(fnSetStream(hRec, 2, s65_path) == ERROR_SUCCESS, "R1#2 set 65m stream");
                CHECK(fnOpenView(hDb, L"INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)", &hView) == ERROR_SUCCESS,
                      "R1#2 open insert view");
                if (hView) {
                    CHECK(fnExec(hView, hRec) == ERROR_SUCCESS, "R1#2 exec insert");
                    fnClose(hView);
                }
                CHECK(fnCommit(hDb) == ERROR_SUCCESS, "R1#2 commit 65m fd-backed stream");
                fnClose(hDb);
                fnClose(hRec);

                /* Reopen read-only and verify committed stream size + head */
                DWORD hDb2 = 0, hView2 = 0, hOut = 0;
                CHECK(fnOpenDb(cdb_path, (LPCWSTR)(uintptr_t)0 /* READONLY */, &hDb2) == ERROR_SUCCESS && hDb2,
                      "R1#2 reopen committed db");
                if (hDb2) {
                    if (fnOpenView(hDb2, L"SELECT `Data` FROM `_Streams` WHERE `Name`='Big65'", &hView2) == ERROR_SUCCESS) {
                        if (fnExec(hView2, 0) == ERROR_SUCCESS && fnFetch(hView2, &hOut) == ERROR_SUCCESS && hOut) {
                            UINT got_sz = fnDataSize(hOut, 1);
                            CHECK(got_sz == (UINT)sz65, "R1#2 committed stream size=%u (expected %u)", got_sz, (UINT)sz65);
                            char hb[16] = { 0 };
                            DWORD hr = 8;
                            CHECK(fnReadStream(hOut, 1, hb, &hr) == ERROR_SUCCESS && hr == 8 && memcmp(hb, "STHEAD65", 8) == 0,
                                  "R1#2 committed stream head");
                            fnClose(hOut);
                        } else {
                            CHECK(0, "R1#2 fetch Big65 failed");
                        }
                        fnClose(hView2);
                    }
                    fnClose(hDb2);
                }
            }
            DeleteFileW(cdb_path);
            DeleteFileW(s65_path);
        }
    }
}

/* ---------------- 3. SIB-FCAP-7: cryptui.cpp ---------------- */

typedef struct {
    DWORD   dwSize;
    DWORD   dwSubjectChoice;
    union {
        LPCWSTR pwszFileName_u;
        void   *pSignBlobInfo;
    };
    DWORD   dwSigningCertChoice;
    union {
        PCCERT_CONTEXT pSigningCertContext;
        void          *pSigningCertStore;
        void          *pSigningCertPvkInfo;
    };
    LPCWSTR pwszTimestampURL;
    DWORD   dwAdditionalCertChoice;
    void   *pSignExtInfo;
} T_CRYPTUI_DS_INFO;

typedef struct {
    DWORD dwSize;
    DWORD cbBlob;
    BYTE *pbBlob;
} T_CRYPTUI_DS_CTX;

static void test_s3_cryptui(const WCHAR *tmp_dir)
{
    HMODULE hUi = LoadLibraryA("cryptui.dll");
    CHECK(hUi != NULL, "LoadLibraryA(cryptui.dll)");
    if (!hUi) return;

    typedef BOOL (WINAPI *pSign)(DWORD, HWND, LPCWSTR, const void *, T_CRYPTUI_DS_CTX **);
    typedef BOOL (WINAPI *pFree)(T_CRYPTUI_DS_CTX *);
    pSign fnSign = (pSign)(void *)GetProcAddress(hUi, "CryptUIWizDigitalSign");
    pFree fnFree = (pFree)(void *)GetProcAddress(hUi, "CryptUIWizFreeDigitalSignContext");
    CHECK(fnSign && fnFree, "cryptui exports");
    if (!fnSign || !fnFree) return;

    BYTE nameBuf[256];
    DWORD nameLen = sizeof nameBuf;
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaFcap1440", CERT_X500_NAME_STR, NULL, nameBuf, &nameLen, NULL),
          "CertStrToNameA");
    CERT_NAME_BLOB subj = { nameLen, nameBuf };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (!cert) return;

    /* 3a: Small file signature verifies cryptographically via CryptVerifyDetachedMessageSignature */
    WCHAR small_path[MAX_PATH];
    swprintf(small_path, MAX_PATH, L"%sfcap_sign_small.bin", tmp_dir);
    static const BYTE small_msg[] = "Titania streaming CryptUIWizDigitalSign test payload 1440";
    HANDLE h = create_temp_file(small_path);
    if (h != INVALID_HANDLE_VALUE) {
        write_at(h, 0, small_msg, sizeof small_msg - 1);
        CloseHandle(h);
        T_CRYPTUI_DS_INFO dsi;
        memset(&dsi, 0, sizeof dsi);
        dsi.dwSize = sizeof dsi;
        dsi.dwSubjectChoice = 1; /* CRYPTUI_WIZ_DIGITAL_SIGN_SUBJECT_FILE */
        dsi.pwszFileName_u = small_path;
        dsi.dwSigningCertChoice = 1; /* CRYPTUI_WIZ_DIGITAL_SIGN_CERT */
        dsi.pSigningCertContext = cert;
        T_CRYPTUI_DS_CTX *ctx = NULL;
        BOOL ok = fnSign(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &dsi, &ctx);
        CHECK(ok && ctx && ctx->cbBlob > 64 && ctx->pbBlob && ctx->pbBlob[0] == 0x30,
              "SIB-FCAP-7: CryptUIWizDigitalSign small file failed (ok=%d gle=%lu)", (int)ok, GetLastError());
        if (ctx) {
            CRYPT_VERIFY_MESSAGE_PARA vp;
            memset(&vp, 0, sizeof vp);
            vp.cbSize = sizeof vp;
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            const BYTE *arr[1] = { small_msg };
            DWORD lens[1] = { sizeof small_msg - 1 };
            PCCERT_CONTEXT vcert = NULL;
            BOOL vok = CryptVerifyDetachedMessageSignature(&vp, 0, ctx->pbBlob, ctx->cbBlob, 1, arr, lens, &vcert);
            CHECK(vok && vcert != NULL, "SIB-FCAP-7: detached file signature verify failed (gle=%lu)", GetLastError());
            if (vcert) CertFreeCertificateContext(vcert);
            CHECK(fnFree(ctx), "CryptUIWizFreeDigitalSignContext small");
        }
        DeleteFileW(small_path);
    }

    /* 3b: 68 MiB sparse file (> 64 MiB cap) */
    WCHAR big_path[MAX_PATH];
    swprintf(big_path, MAX_PATH, L"%sfcap_sign_68m.bin", tmp_dir);
    const uint64_t fsz = 68ULL * 1024ULL * 1024ULL;
    h = create_temp_file(big_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create 68m sign file");
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(write_at(h, 0, "BIGSIGN_HEAD", 12), "write 68m sign head");
        CHECK(write_at(h, fsz - 12, "BIGSIGN_TAIL", 12), "write 68m sign tail");
        CloseHandle(h);

        T_CRYPTUI_DS_INFO dsi;
        memset(&dsi, 0, sizeof dsi);
        dsi.dwSize = sizeof dsi;
        dsi.dwSubjectChoice = 1; /* FILE */
        dsi.pwszFileName_u = big_path;
        dsi.dwSigningCertChoice = 1; /* CERT */
        dsi.pSigningCertContext = cert;
        T_CRYPTUI_DS_CTX *ctx = NULL;
        BOOL ok = fnSign(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &dsi, &ctx);
        CHECK(ok && ctx && ctx->cbBlob > 64 && ctx->pbBlob && ctx->pbBlob[0] == 0x30,
              "SIB-FCAP-7: CryptUIWizDigitalSign 68 MiB file failed (ok=%d gle=%lu)", (int)ok, GetLastError());
        if (ctx) CHECK(fnFree(ctx), "CryptUIWizFreeDigitalSignContext 68m");
        DeleteFileW(big_path);
    }
    CertFreeCertificateContext(cert);
}

/* ---------------- 4. SIB-FCAP-9: actctx.cpp ---------------- */

static void test_s4_actctx(const WCHAR *tmp_dir)
{
    WCHAR sxs_dir[MAX_PATH], dll_path[MAX_PATH], app_man[MAX_PATH];
    swprintf(sxs_dir, MAX_PATH, L"%sfcap_sxs_dir", tmp_dir);
    CreateDirectoryW(sxs_dir, NULL);
    swprintf(dll_path, MAX_PATH, L"%ls\\BigRsrcAsm.dll", sxs_dir);
    swprintf(app_man, MAX_PATH, L"%ls\\app.manifest", sxs_dir);

    static const char asm_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"BigRsrcAsm\" version=\"1.0.0.0\" />\r\n"
        "  <file name=\"BigRsrcAsm.dll\" />\r\n"
        "</assembly>\r\n";
    static const char app_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"FcapApp\" version=\"1.0.0.0\" />\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"BigRsrcAsm\" version=\"1.0.0.0\" />\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";

    /* Build PE64 DLL with 68 MiB .rsrc section and manifest leaf past 64 MiB */
    const uint32_t rsrc_va = 0x1000u;
    const uint32_t rsrc_raw = 0x400u;
    const uint32_t rsrc_sz = 68u * 1024u * 1024u;
    const uint32_t xml_rel = 67u * 1024u * 1024u; /* past 64 MiB! */
    const uint32_t xml_len = (uint32_t)(sizeof asm_xml - 1);

    HANDLE h = create_temp_file(dll_path);
    CHECK(h != INVALID_HANDLE_VALUE, "create BigRsrcAsm.dll");
    if (h != INVALID_HANDLE_VALUE) {
        uint8_t buf[0x600];
        memset(buf, 0, sizeof buf);
        buf[0] = 'M'; buf[1] = 'Z';
        wr32(buf + 0x3C, 0x80u);
        memcpy(buf + 0x80, "PE\0\0", 4);
        wr16(buf + 0x84, 0x8664u);
        wr16(buf + 0x86, 1u);
        wr16(buf + 0x94, 0xF0u);
        wr16(buf + 0x96, 0x2022u);
        uint8_t *opt = buf + 0x98;
        wr16(opt + 0, 0x20Bu);
        wr64(opt + 24, 0x180000000ULL);
        wr32(opt + 32, 0x1000u);
        wr32(opt + 36, 0x200u);
        wr32(opt + 56, rsrc_va + rsrc_sz);
        wr32(opt + 60, 0x400u);
        wr32(opt + 108, 16u);
        wr32(opt + 112 + 2 * 8, rsrc_va);     /* Resource Dir RVA */
        wr32(opt + 112 + 2 * 8 + 4, rsrc_sz); /* Resource Dir Size = 68 MiB */
        uint8_t *sh = opt + 0xF0;
        memcpy(sh, ".rsrc", 5);
        wr32(sh + 8, rsrc_sz);
        wr32(sh + 12, rsrc_va);
        wr32(sh + 16, rsrc_sz);
        wr32(sh + 20, rsrc_raw);
        wr32(sh + 36, 0x40000040u);

        /* 3-level resource directory at offset 0x400 (rsrc rel 0) */
        uint8_t *r = buf + rsrc_raw;
        /* L1 (rel 0x00): 1 ID entry -> Type 24 (RT_MANIFEST) -> subdir 0x18 */
        wr16(r + 0x00 + 14, 1u);
        wr32(r + 0x00 + 16, 24u);
        wr32(r + 0x00 + 20, 0x80000018u);
        /* L2 (rel 0x18): 1 ID entry -> ID 1 -> subdir 0x30 */
        wr16(r + 0x18 + 14, 1u);
        wr32(r + 0x18 + 16, 1u);
        wr32(r + 0x18 + 20, 0x80000030u);
        /* L3 (rel 0x30): 1 ID entry -> Lang 0x0409 -> data entry 0x48 */
        wr16(r + 0x30 + 14, 1u);
        wr32(r + 0x30 + 16, 0x0409u);
        wr32(r + 0x30 + 20, 0x00000048u);
        /* DataEntry (rel 0x48): RVA = rsrc_va + xml_rel, Size = xml_len */
        wr32(r + 0x48 + 0, rsrc_va + xml_rel);
        wr32(r + 0x48 + 4, xml_len);

        CHECK(write_at(h, 0, buf, sizeof buf), "write BigRsrcAsm.dll hdr");
        CHECK(write_at(h, (uint64_t)rsrc_raw + xml_rel, asm_xml, xml_len), "write manifest past 64m");
        CHECK(set_file_size64(h, (uint64_t)rsrc_raw + rsrc_sz), "set 68m dll size");
        CloseHandle(h);
    }

    h = create_temp_file(app_man);
    if (h != INVALID_HANDLE_VALUE) {
        write_at(h, 0, app_xml, sizeof app_xml - 1);
        CloseHandle(h);
    }

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ac.lpSource = app_man;
    ac.lpAssemblyDirectory = sxs_dir;
    HANDLE hCtx = CreateActCtxW(&ac);
    CHECK(hCtx != INVALID_HANDLE_VALUE,
          "SIB-FCAP-9: CreateActCtxW on 68 MiB .rsrc private assembly DLL failed (gle=%lu)", GetLastError());
    if (hCtx != INVALID_HANDLE_VALUE) {
        ACTCTX_SECTION_KEYED_DATA kd;
        memset(&kd, 0, sizeof kd);
        kd.cbSize = sizeof kd;
        BOOL fok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION,
                                            L"BigRsrcAsm.dll", &kd);
        /* Activate first so FindActCtxSectionStringW searches our context */
        ULONG_PTR cookie = 0;
        if (ActivateActCtx(hCtx, &cookie)) {
            memset(&kd, 0, sizeof kd);
            kd.cbSize = sizeof kd;
            fok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION,
                                           L"BigRsrcAsm.dll", &kd);
            CHECK(fok, "SIB-FCAP-9: FindActCtxSectionStringW BigRsrcAsm.dll failed (gle=%lu)", GetLastError());
            DeactivateActCtx(0, cookie);
        }
        ReleaseActCtx(hCtx);
    }
    DeleteFileW(app_man);
    DeleteFileW(dll_path);
    RemoveDirectoryW(sxs_dir);
}

/* ---------------- 5. SIB-FCAP-10: file_map.cpp ---------------- */

static void test_s5_file_map(const WCHAR *tmp_dir)
{
    WCHAR pe_path[MAX_PATH];
    swprintf(pe_path, MAX_PATH, L"%sfcap_sec_image.dll", tmp_dir);

    struct { uint32_t imgsz; BOOL expect_ok; const char *label; } cases[] = {
        { 0x50000000u, TRUE,  "1.25 GiB (> 1 GiB)" },
        { 0x7FFF0000u, TRUE,  "0x7FFF0000 (Win11 max)" },
        { 0x80000000u, FALSE, "0x80000000 (> Win11 max)" },
    };
    for (int i = 0; i < 3; i++) {
        HANDLE h = create_temp_file(pe_path);
        CHECK(h != INVALID_HANDLE_VALUE, "create sec_image pe (%s)", cases[i].label);
        if (h == INVALID_HANDLE_VALUE) continue;
        uint8_t hdr[0x400];
        memset(hdr, 0, sizeof hdr);
        hdr[0] = 'M'; hdr[1] = 'Z';
        wr32(hdr + 0x3C, 0x80u);
        memcpy(hdr + 0x80, "PE\0\0", 4);
        wr16(hdr + 0x84, 0x8664u);
        wr16(hdr + 0x86, 1u);
        wr16(hdr + 0x94, 0xF0u);
        wr16(hdr + 0x96, 0x2022u);
        uint8_t *opt = hdr + 0x98;
        wr16(opt + 0, 0x20Bu);
        wr64(opt + 24, 0x180000000ULL);
        wr32(opt + 32, 0x1000u);
        wr32(opt + 36, 0x200u);
        wr32(opt + 56, cases[i].imgsz);
        wr32(opt + 60, 0x400u);
        wr32(opt + 108, 16u);
        uint8_t *sh = opt + 0xF0;
        memcpy(sh, ".text", 5);
        wr32(sh + 8, 0x1000u);
        wr32(sh + 12, 0x1000u);
        wr32(sh + 16, 0x200u);
        wr32(sh + 20, 0x200u);
        wr32(sh + 36, 0x60000020u);
        write_at(h, 0, hdr, sizeof hdr);
        CloseHandle(h);

        HANDLE hf = CreateFileW(pe_path, GENERIC_READ | GENERIC_EXECUTE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open sec_image pe (%s)", cases[i].label);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
            DWORD gle = GetLastError();
            if (cases[i].expect_ok) {
                CHECK(hm != NULL, "SIB-FCAP-10: SEC_IMAGE %s failed (gle=%lu)", cases[i].label, (unsigned long)gle);
            } else {
                CHECK(hm == NULL && gle == ERROR_BAD_EXE_FORMAT,
                      "SIB-FCAP-10: SEC_IMAGE %s expected ERROR_BAD_EXE_FORMAT, got hm=%p gle=%lu",
                      cases[i].label, (void *)hm, (unsigned long)gle);
            }
            if (hm) CloseHandle(hm);
            CloseHandle(hf);
        }
        DeleteFileW(pe_path);
    }
}

/* ---------------- 6. SIB-FCAP-12: win32u_ext.cpp, esent.cpp, shortcuts.cpp ---------------- */

static void test_s6_win32u_esent(const WCHAR *tmp_dir)
{
    /* 6a: win32u_ext.cpp NtGdiMakeFontDir on 68 MiB sparse TTF */
    HMODULE hW32 = LoadLibraryA("win32u.dll");
    CHECK(hW32 != NULL, "LoadLibraryA(win32u.dll)");
    if (hW32) {
        typedef ULONG (WINAPI *pMfd)(DWORD, BYTE *, UINT, const WCHAR *, UINT);
        pMfd fnMfd = (pMfd)(void *)GetProcAddress(hW32, "NtGdiMakeFontDir");
        CHECK(fnMfd != NULL, "GetProcAddress(NtGdiMakeFontDir)");
        if (fnMfd) {
            WCHAR src_font[MAX_PATH] = { 0 };
            WIN32_FIND_DATAW fd;
            HANDLE hf = FindFirstFileW(L"C:\\windows\\fonts\\*.ttf", &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                swprintf(src_font, MAX_PATH, L"C:\\windows\\fonts\\%ls", fd.cFileName);
                FindClose(hf);
            }
            CHECK(src_font[0] != 0, "found baseline TTF in C:\\windows\\fonts");
            if (src_font[0]) {
                BYTE base_dir[512], big_dir[512];
                memset(base_dir, 0, sizeof base_dir);
                memset(big_dir, 0, sizeof big_dir);
                ULONG r0 = fnMfd(0, base_dir, sizeof base_dir, src_font,
                                 (UINT)((wcslen(src_font) + 1) * sizeof(WCHAR)));
                CHECK(r0 > 0x71u, "baseline NtGdiMakeFontDir r0=%lu", (unsigned long)r0);

                WCHAR big_font[MAX_PATH];
                swprintf(big_font, MAX_PATH, L"%szzz_fcap_68m.ttf", tmp_dir);
                CHECK(CopyFileW(src_font, big_font, FALSE), "CopyFileW baseline font");
                HANDLE h = CreateFileW(big_font, GENERIC_READ | GENERIC_WRITE,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(h != INVALID_HANDLE_VALUE, "open copied font");
                if (h != INVALID_HANDLE_VALUE) {
                    CHECK(set_file_size64(h, 68ULL * 1024ULL * 1024ULL), "extend font to 68m");
                    CloseHandle(h);
                    ULONG r1 = fnMfd(0, big_dir, sizeof big_dir, big_font,
                                     (UINT)((wcslen(big_font) + 1) * sizeof(WCHAR)));
                    CHECK(r1 > 0x71u, "68m NtGdiMakeFontDir r1=%lu", (unsigned long)r1);
                    DWORD off0 = 0, off1 = 0;
                    memcpy(&off0, base_dir + 109, 4); /* offsetof(W32_FONTDIR, dfFace) */
                    memcpy(&off1, big_dir + 109, 4);
                    /* Locate szFaceName via dfFace (109 = 2+2+4+60+2+2+2+2+2+2+2+1+1+1+2+2+2+2+1+1+1+1+4+4+4 -> read from struct directly) */
                    /* Compare full returned FONTDIR bytes: identical SFNT family/full/style names! */
                    CHECK(r0 == r1 && memcmp(base_dir, big_dir, r0) == 0,
                          "SIB-FCAP-12: 68 MiB TTF NtGdiMakeFontDir fell back to filename (r0=%lu r1=%lu)",
                          (unsigned long)r0, (unsigned long)r1);
                }
                DeleteFileW(big_font);
            }
        }
    }

    /* 6b: esent.cpp JetRestoreInstanceW (copy_host_file_atomic) on 1030 MiB sparse file */
    HMODULE hEse = LoadLibraryA("esent.dll");
    CHECK(hEse != NULL, "LoadLibraryA(esent.dll)");
    if (hEse) {
        typedef LONG (WINAPI *pCreateInstW)(ULONG_PTR *, LPCWSTR);
        typedef LONG (WINAPI *pTerm)(ULONG_PTR);
        typedef LONG (WINAPI *pRestoreW)(ULONG_PTR, LPCWSTR, LPCWSTR, void *);
        pCreateInstW fnCreateInst = (pCreateInstW)(void *)GetProcAddress(hEse, "JetCreateInstanceW");
        pTerm fnTerm = (pTerm)(void *)GetProcAddress(hEse, "JetTerm");
        pRestoreW fnRestore = (pRestoreW)(void *)GetProcAddress(hEse, "JetRestoreInstanceW");
        CHECK(fnCreateInst && fnTerm && fnRestore, "esent exports");
        if (fnCreateInst && fnTerm && fnRestore) {
            ULONG_PTR inst = 0;
            CHECK(fnCreateInst(&inst, L"fcap1440") == 0 && inst != 0, "JetCreateInstanceW");
            WCHAR src_dir[MAX_PATH], dst_dir[MAX_PATH], src_file[MAX_PATH], dst_file[MAX_PATH];
            swprintf(src_dir, MAX_PATH, L"%sfcap_ese_src", tmp_dir);
            swprintf(dst_dir, MAX_PATH, L"%sfcap_ese_dst", tmp_dir);
            CreateDirectoryW(src_dir, NULL);
            CreateDirectoryW(dst_dir, NULL);
            swprintf(src_file, MAX_PATH, L"%ls\\big.edb", src_dir);
            swprintf(dst_file, MAX_PATH, L"%ls\\big.edb", dst_dir);

            const uint64_t esz = 1030ULL * 1024ULL * 1024ULL;
            HANDLE h = create_temp_file(src_file);
            CHECK(h != INVALID_HANDLE_VALUE, "create 1030m esent file");
            if (h != INVALID_HANDLE_VALUE) {
                CHECK(write_at(h, 0, "ESE_HEAD_1440", 13), "write ese head");
                CHECK(write_at(h, esz - 13, "ESE_TAIL_1440", 13), "write ese tail");
                CloseHandle(h);

                LONG jrc = fnRestore(inst, src_dir, dst_dir, NULL);
                CHECK(jrc == 0, "SIB-FCAP-12: JetRestoreInstanceW 1030 MiB failed (jrc=%ld)", (long)jrc);
                if (jrc == 0) {
                    HANDLE hd = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    CHECK(hd != INVALID_HANDLE_VALUE, "open restored 1030m file");
                    if (hd != INVALID_HANDLE_VALUE) {
                        LARGE_INTEGER fsz_out;
                        CHECK(GetFileSizeEx(hd, &fsz_out) && (uint64_t)fsz_out.QuadPart == esz,
                              "restored file size=%llu", (unsigned long long)fsz_out.QuadPart);
                        char head[14] = { 0 }, tail[14] = { 0 };
                        DWORD nr = 0;
                        CHECK(ReadFile(hd, head, 13, &nr, NULL) && nr == 13 && memcmp(head, "ESE_HEAD_1440", 13) == 0,
                              "restored file head");
                        LARGE_INTEGER tpos; tpos.QuadPart = (LONGLONG)(esz - 13);
                        CHECK(SetFilePointerEx(hd, tpos, NULL, FILE_BEGIN) &&
                              ReadFile(hd, tail, 13, &nr, NULL) && nr == 13 && memcmp(tail, "ESE_TAIL_1440", 13) == 0,
                              "restored file tail");
                        CloseHandle(hd);
                    }
                }
                DeleteFileW(dst_file);
                DeleteFileW(src_file);
            }
            RemoveDirectoryW(dst_dir);
            RemoveDirectoryW(src_dir);
            if (inst) fnTerm(inst);
        }
    }

    /* 6c: optional shortcuts.cpp 2.1 GiB sparse .ico test when FCAP_TEST_LNK=1 */
    char lnk_env[8] = { 0 };
    if (GetEnvironmentVariableA("FCAP_TEST_LNK", lnk_env, sizeof lnk_env) > 0 && lnk_env[0] == '1') {
        /* Minimal valid 1x1 RGBA PNG inside a 2.1 GiB sparse .ico */
        static const uint8_t png_1x1[] = {
            0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,
            0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x10,0x08,0x06,0x00,0x00,0x00,0x1F,0xF3,0xFF,0x61,
            0x00,0x00,0x00,0x12,0x49,0x44,0x41,0x54,0x78,0x9C,0x63,0x64,0x60,0xF8,0xCF,0xC0,0xC0,0x00,0xC4,0x8C,0x80,0x00,0x03,0xF0,0x04,0x01,0x1A,0x51,0xA8,0xDC,
            0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82
        };
        WCHAR ico_path[MAX_PATH];
        swprintf(ico_path, MAX_PATH, L"%sfcap_big_2g.ico", tmp_dir);
        HANDLE h = create_temp_file(ico_path);
        CHECK(h != INVALID_HANDLE_VALUE, "create 2.1G ico");
        if (h != INVALID_HANDLE_VALUE) {
            uint8_t ihdr[22];
            memset(ihdr, 0, sizeof ihdr);
            wr16(ihdr + 0, 0u); wr16(ihdr + 2, 1u); wr16(ihdr + 4, 1u);
            ihdr[6] = 16; ihdr[7] = 16; wr16(ihdr + 10, 1u); wr16(ihdr + 12, 32u);
            wr32(ihdr + 14, (uint32_t)sizeof png_1x1);
            wr32(ihdr + 18, 22u);
            CHECK(write_at(h, 0, ihdr, sizeof ihdr), "write ico hdr");
            CHECK(write_at(h, 22, png_1x1, sizeof png_1x1), "write ico png");
            CHECK(set_file_size64(h, 0x84000000ULL), "set 2.1G ico size");
            CloseHandle(h);
        }
        WCHAR exe_path[MAX_PATH], menu_dir[MAX_PATH], lnk_path[MAX_PATH];
        GetModuleFileNameW(NULL, exe_path, MAX_PATH);
        WCHAR prof[MAX_PATH];
        GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
        swprintf(menu_dir, MAX_PATH, L"%ls\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs", prof);
        SHCreateDirectoryExW(NULL, menu_dir, NULL);
        swprintf(lnk_path, MAX_PATH, L"%ls\\FcapBigIcon.lnk", menu_dir);
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            IShellLinkW *sl = NULL;
            if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl))) {
                IShellLinkW_SetPath(sl, exe_path);
                IShellLinkW_SetIconLocation(sl, ico_path, 0);
                IPersistFile *pf = NULL;
                if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf))) {
                    CHECK(SUCCEEDED(IPersistFile_Save(pf, lnk_path, TRUE)), "save FcapBigIcon.lnk");
                    IPersistFile_Release(pf);
                }
                IShellLinkW_Release(sl);
            }
            CoUninitialize();
        }
    }
}

int main(void)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    if (n == 0) return 1;

    test_s1_dbghelp(tmp_dir);
    test_s2_msi(tmp_dir);
    test_s3_cryptui(tmp_dir);
    test_s4_actctx(tmp_dir);
    test_s5_file_map(tmp_dir);
    test_s6_win32u_esent(tmp_dir);

    if (g_fail == 0) {
        printf("TEST_FCAP_PEPDB_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_FCAP_PEPDB_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
