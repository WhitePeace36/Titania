/*
 * Dual-arch regression test for SIB-UNCAP-OOM Batch C (12 clean P2 files):
 *  1. advpack.cpp      (probe_wstr via TranslateInfStringW)
 *  2. esent.cpp        (fread_str via JetAttachDatabaseW / JetOpenDatabaseW + corrupt db)
 *  3. msctf.cpp        (TF_CUASAppFix + ITfCategoryMgr::RegisterGUIDDescription)
 *  4. ntdll_ldr.cpp    (walk_pe_imports_fd via RtlComputeImportTableHash)
 *  5. webservices_xml  (resolve_dict_id + read_bin_str via WsCreateReader binary XML)
 *  6. mftransform.cpp  (registry_mfts + enumerate via MFTRegister / MFTEnumEx / MFTUnregister)
 *  7. crypt32_ext.cpp  (lru_extract_key via I_Crypt*Lru* + CertVerifyCTLUsage per-OID probe)
 *  8. cli_wscript_exe  (read_guest_bstr via cscript.exe echoing >4 KiB string)
 *  9. p3_nobuiltin_b   (read_guest_astr/wstr via slbcsp/sccbase CPAcquireContext[W])
 * 10. p3_nobuiltin_c   (read_guest_wstr_len via chakra JsPointerToString + npptools blob)
 * 11. p4_doc_satellites (tt_read_guest_wstr via msdrm DRMInitEnvironment)
 * 12. p4_tail_w2       (probe_read_wstr/astr via cryptext CryptExtOpenCAT[W])
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Allocate 2 adjacent pages: page 0 is RW, page 1 is PAGE_NOACCESS. */
static BYTE *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* --------------------------------------------------------------------------
 * 1. advpack.cpp: probe_wstr via TranslateInfStringW
 * -------------------------------------------------------------------------- */
static void test_advpack(BYTE *guard)
{
    HMODULE h = LoadLibraryA("advpack.dll");
    CHECK(h != NULL, "LoadLibraryA(advpack)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPDWORD, LPVOID);
    fn_t fn = (fn_t)(void *)GetProcAddress(h, "TranslateInfStringW");
    CHECK(fn != NULL, "GetProcAddress(TranslateInfStringW)");
    if (!fn) { FreeLibrary(h); return; }

    /* 64 KiB wide string exercises heap allocation > old chunk & SSO */
    size_t nch = 65536;
    WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (nch + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "HeapAlloc big");
    if (big) {
        for (size_t i = 0; i < nch; i++) big[i] = L'A';
        big[nch] = 0;
        WCHAR out[16];
        DWORD need = 16;
        HRESULT hr = fn(big, NULL, L"Sec", L"Key", out, 16, &need, NULL);
        CHECK(FAILED(hr), "nonexistent 64 KiB INF path should fail cleanly, hr=0x%08lx", (unsigned long)hr);
        HeapFree(GetProcessHeap(), 0, big);
    }

    /* Invalid pointer and straddling guard page -> E_INVALIDARG without crash */
    WCHAR out[16];
    DWORD need = 16;
    HRESULT hr_bad = fn((LPCWSTR)(ULONG_PTR)0x1234, NULL, L"Sec", L"Key", out, 16, &need, NULL);
    CHECK(hr_bad == E_INVALIDARG, "bad ptr hr=0x%08lx", (unsigned long)hr_bad);

    WCHAR *straddle = (WCHAR *)(guard + 4096 - 16);
    for (int i = 0; i < 8; i++) straddle[i] = L'X';
    HRESULT hr_grd = fn(straddle, NULL, L"Sec", L"Key", out, 16, &need, NULL);
    CHECK(hr_grd == E_INVALIDARG, "guard straddle hr=0x%08lx", (unsigned long)hr_grd);

    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 2. esent.cpp: fread_str via JetCreateDatabaseW + reopen + corrupt db
 * -------------------------------------------------------------------------- */
typedef ULONG_PTR JET_INSTANCE_;
typedef ULONG_PTR JET_SESID_;
typedef DWORD     JET_DBID_;
typedef ULONG_PTR JET_TABLEID_;
typedef DWORD     JET_COLUMNID_;
typedef struct {
    DWORD cbStruct;
    JET_COLUMNID_ columnid;
    DWORD coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    DWORD cbMax;
    DWORD grbit;
} JET_COLUMNDEF_;

static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibraryA(esent)");
    if (!h) return;

    typedef LONG (WINAPI *pCreateInstW)(JET_INSTANCE_ *, LPCWSTR);
    typedef LONG (WINAPI *pInit)(JET_INSTANCE_ *);
    typedef LONG (WINAPI *pTerm)(JET_INSTANCE_);
    typedef LONG (WINAPI *pBeginSesW)(JET_INSTANCE_, JET_SESID_ *, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *pEndSes)(JET_SESID_, DWORD);
    typedef LONG (WINAPI *pCreateDbW)(JET_SESID_, LPCWSTR, LPCWSTR, JET_DBID_ *, DWORD);
    typedef LONG (WINAPI *pCreateTblW)(JET_SESID_, JET_DBID_, LPCWSTR, DWORD, DWORD, JET_TABLEID_ *);
    typedef LONG (WINAPI *pAddColW)(JET_SESID_, JET_TABLEID_, LPCWSTR, const JET_COLUMNDEF_ *, const void *, DWORD, JET_COLUMNID_ *);
    typedef LONG (WINAPI *pCloseTbl)(JET_SESID_, JET_TABLEID_);
    typedef LONG (WINAPI *pCloseDb)(JET_SESID_, JET_DBID_, DWORD);
    typedef LONG (WINAPI *pDetachDbW)(JET_SESID_, LPCWSTR);
    typedef LONG (WINAPI *pAttachDbW)(JET_SESID_, LPCWSTR, DWORD);
    typedef LONG (WINAPI *pOpenDbW)(JET_SESID_, LPCWSTR, LPCWSTR, JET_DBID_ *, DWORD);

    pCreateInstW fCreateInst = (pCreateInstW)(void *)GetProcAddress(h, "JetCreateInstanceW");
    pInit        fInit       = (pInit)(void *)GetProcAddress(h, "JetInit");
    pTerm        fTerm       = (pTerm)(void *)GetProcAddress(h, "JetTerm");
    pBeginSesW   fBeginSes   = (pBeginSesW)(void *)GetProcAddress(h, "JetBeginSessionW");
    pEndSes      fEndSes     = (pEndSes)(void *)GetProcAddress(h, "JetEndSession");
    pCreateDbW   fCreateDb   = (pCreateDbW)(void *)GetProcAddress(h, "JetCreateDatabaseW");
    pCreateTblW  fCreateTbl  = (pCreateTblW)(void *)GetProcAddress(h, "JetCreateTableW");
    pAddColW     fAddCol     = (pAddColW)(void *)GetProcAddress(h, "JetAddColumnW");
    pCloseTbl    fCloseTbl   = (pCloseTbl)(void *)GetProcAddress(h, "JetCloseTable");
    pCloseDb     fCloseDb    = (pCloseDb)(void *)GetProcAddress(h, "JetCloseDatabase");
    pDetachDbW   fDetachDb   = (pDetachDbW)(void *)GetProcAddress(h, "JetDetachDatabaseW");
    pAttachDbW   fAttachDb   = (pAttachDbW)(void *)GetProcAddress(h, "JetAttachDatabaseW");
    pOpenDbW     fOpenDb     = (pOpenDbW)(void *)GetProcAddress(h, "JetOpenDatabaseW");
    CHECK(fCreateInst && fInit && fTerm && fBeginSes && fEndSes && fCreateDb && fCreateTbl &&
          fAddCol && fCloseTbl && fCloseDb && fDetachDb && fAttachDb && fOpenDb, "esent procs");
    if (!(fCreateInst && fInit && fTerm && fBeginSes && fEndSes && fCreateDb && fCreateTbl &&
          fAddCol && fCloseTbl && fCloseDb && fDetachDb && fAttachDb && fOpenDb)) {
        FreeLibrary(h);
        return;
    }

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH], badpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dbpath, L"%ssib_oom_c_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(badpath, L"%ssib_oom_c_bad_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);
    DeleteFileW(badpath);

    JET_INSTANCE_ inst = 0;
    JET_SESID_ ses = 0;
    JET_DBID_ dbid = 0;
    JET_TABLEID_ tbl = 0;
    LONG err = fCreateInst(&inst, L"sib_oom_c_inst");
    CHECK(err == 0, "JetCreateInstanceW err=%ld", err);
    if (err == 0) err = fInit(&inst);
    CHECK(err == 0, "JetInit err=%ld", err);
    if (err == 0) err = fBeginSes(inst, &ses, NULL, NULL);
    CHECK(err == 0, "JetBeginSessionW err=%ld", err);
    if (err == 0) {
        err = fCreateDb(ses, dbpath, NULL, &dbid, 0);
        CHECK(err == 0, "JetCreateDatabaseW err=%ld", err);
        if (err == 0) {
            WCHAR tname[80];
            for (int i = 0; i < 60; i++) tname[i] = (WCHAR)(L'A' + (i % 26));
            tname[60] = 0;
            err = fCreateTbl(ses, dbid, tname, 0, 100, &tbl);
            CHECK(err == 0, "JetCreateTableW err=%ld", err);
            if (err == 0) {
                JET_COLUMNDEF_ cd;
                memset(&cd, 0, sizeof(cd));
                cd.cbStruct = sizeof(cd);
                cd.coltyp = 4; /* JET_coltypLong */
                JET_COLUMNID_ cid = 0;
                err = fAddCol(ses, tbl, L"LongColumnNameForFreadStrTest_1234567890", &cd, NULL, 0, &cid);
                CHECK(err == 0, "JetAddColumnW err=%ld", err);
                fCloseTbl(ses, tbl);
            }
            fCloseDb(ses, dbid, 0);
            fDetachDb(ses, dbpath);
        }
        /* Reopen database from disk -> exercises fread_str on table & column names */
        err = fAttachDb(ses, dbpath, 0);
        CHECK(err == 0, "JetAttachDatabaseW reopen err=%ld", err);
        if (err == 0) {
            err = fOpenDb(ses, dbpath, NULL, &dbid, 0);
            CHECK(err == 0, "JetOpenDatabaseW reopen err=%ld", err);
            if (err == 0) fCloseDb(ses, dbid, 0);
            fDetachDb(ses, dbpath);
        }

        /* Corrupt DB with bogus huge string length -> JET_errDatabaseCorrupted (-1206) cleanly */
        HANDLE fh = CreateFileW(badpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            BYTE hdr[16] = { 'T','T','E','S','E','0','1',0, 1,0,0,0, 0xFF,0xFF,0xFF,0x7F };
            DWORD wr = 0;
            WriteFile(fh, hdr, sizeof(hdr), &wr, NULL);
            CloseHandle(fh);
            LONG berr = fAttachDb(ses, badpath, 0);
            CHECK(berr < 0, "corrupt db must fail cleanly, err=%ld", berr);
        }
        fEndSes(ses, 0);
    }
    if (inst) fTerm(inst);
    DeleteFileW(dbpath);
    DeleteFileW(badpath);
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 3. msctf.cpp: TF_CUASAppFix + ITfCategoryMgr::RegisterGUIDDescription
 * -------------------------------------------------------------------------- */
typedef struct ITfCategoryMgr_T ITfCategoryMgr_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfCategoryMgr_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfCategoryMgr_T *);
    ULONG   (WINAPI *Release)(ITfCategoryMgr_T *);
    HRESULT (WINAPI *RegisterCategory)(ITfCategoryMgr_T *, const GUID *, const GUID *, const GUID *);
    HRESULT (WINAPI *UnregisterCategory)(ITfCategoryMgr_T *, const GUID *, const GUID *, const GUID *);
    HRESULT (WINAPI *EnumCategoriesInItem)(ITfCategoryMgr_T *, const GUID *, void **);
    HRESULT (WINAPI *EnumItemsInCategory)(ITfCategoryMgr_T *, const GUID *, void **);
    HRESULT (WINAPI *FindClosestCategory)(ITfCategoryMgr_T *, const GUID *, GUID *, const GUID **, ULONG);
    HRESULT (WINAPI *RegisterGUIDDescription)(ITfCategoryMgr_T *, const GUID *, const GUID *, const WCHAR *, ULONG);
    HRESULT (WINAPI *UnregisterGUIDDescription)(ITfCategoryMgr_T *, const GUID *, const GUID *);
    HRESULT (WINAPI *GetGUIDDescription)(ITfCategoryMgr_T *, const GUID *, BSTR *);
} ITfCategoryMgrVtbl_T;
struct ITfCategoryMgr_T { const ITfCategoryMgrVtbl_T *lpVtbl; };

static void test_msctf(BYTE *guard)
{
    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL, "LoadLibraryA(msctf)");
    if (!h) return;

    typedef BOOL    (WINAPI *pCUAS)(LPCSTR);
    typedef HRESULT (WINAPI *pCreateCat)(ITfCategoryMgr_T **);
    pCUAS fCUAS = (pCUAS)(void *)GetProcAddress(h, "TF_CUASAppFix");
    pCreateCat fCat = (pCreateCat)(void *)GetProcAddress(h, "TF_CreateCategoryMgr");
    CHECK(fCUAS && fCat, "msctf procs");

    if (fCUAS) {
        size_t len = 65536;
        char *big = (char *)HeapAlloc(GetProcessHeap(), 0, len + 1);
        CHECK(big != NULL, "HeapAlloc big ansi");
        if (big) {
            memset(big, 'Z', len);
            big[len] = 0;
            CHECK(fCUAS(big) == FALSE, "TF_CUASAppFix(64KiB) should return FALSE");
            HeapFree(GetProcessHeap(), 0, big);
        }
        CHECK(fCUAS((LPCSTR)(ULONG_PTR)0x1234) == FALSE, "TF_CUASAppFix(bad ptr)");
        char *straddle = (char *)(guard + 4096 - 16);
        memset(straddle, 'A', 16);
        CHECK(fCUAS(straddle) == FALSE, "TF_CUASAppFix(guard straddle)");
        CHECK(fCUAS("disablecuas") == TRUE, "TF_CUASAppFix(disablecuas)");
        CHECK(fCUAS("enablecuas") == TRUE, "TF_CUASAppFix(enablecuas)");
    }

    if (fCat) {
        ITfCategoryMgr_T *mgr = NULL;
        HRESULT hr = fCat(&mgr);
        CHECK(SUCCEEDED(hr) && mgr != NULL, "TF_CreateCategoryMgr hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mgr) {
            GUID clsid = { 0x14401111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
            GUID item  = { 0x1440AAAA, 0xBBBB, 0xCCCC, { 9,8,7,6,5,4,3,2 } };
            size_t nch = 65536;
            WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, nch * sizeof(WCHAR));
            CHECK(big != NULL, "HeapAlloc ctf big");
            if (big) {
                for (size_t i = 0; i < nch; i++) big[i] = (WCHAR)(L'A' + (i % 26));
                hr = mgr->lpVtbl->RegisterGUIDDescription(mgr, &clsid, &item, big, (ULONG)nch);
                CHECK(hr == S_OK, "RegisterGUIDDescription(64KiB) hr=0x%08lx", (unsigned long)hr);
                BSTR got = NULL;
                hr = mgr->lpVtbl->GetGUIDDescription(mgr, &item, &got);
                CHECK(hr == S_OK && got && SysStringLen(got) == nch && got[0] == L'A' && got[nch - 1] == (WCHAR)(L'A' + ((nch - 1) % 26)),
                      "GetGUIDDescription roundtrip hr=0x%08lx len=%u", (unsigned long)hr, got ? SysStringLen(got) : 0u);
                if (got) SysFreeString(got);
                HeapFree(GetProcessHeap(), 0, big);
            }
            /* Straddling guard page -> E_INVALIDARG cleanly */
            WCHAR *straddle = (WCHAR *)(guard + 4096 - 16);
            hr = mgr->lpVtbl->RegisterGUIDDescription(mgr, &clsid, &item, straddle, 32);
            CHECK(hr == E_INVALIDARG, "RegisterGUIDDescription(guard) hr=0x%08lx", (unsigned long)hr);
            mgr->lpVtbl->UnregisterGUIDDescription(mgr, &clsid, &item);
            mgr->lpVtbl->Release(mgr);
        }
    }
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 4. ntdll_ldr.cpp: walk_pe_imports_fd via RtlComputeImportTableHash
 * -------------------------------------------------------------------------- */
static void wr16(BYTE *p, WORD v)  { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_ntdll_ldr(void)
{
    HMODULE h = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *pHash)(HANDLE, char *, ULONG);
    pHash fHash = h ? (pHash)(void *)GetProcAddress(h, "RtlComputeImportTableHash") : NULL;
    CHECK(fHash != NULL, "GetProcAddress(RtlComputeImportTableHash)");
    if (!fHash) return;

    /* Build a minimal valid PE32 image with 1 section (.rdata at RVA 0x1000, RawOff 0x200, Size 0x400)
     * containing an import table with a >15-char DLL name, >15-char function name, and ordinal #42. */
    BYTE img[0x600];
    memset(img, 0, sizeof(img));
    img[0] = 'M'; img[1] = 'Z';
    wr32(img + 0x3C, 0x80); /* e_lfanew */
    BYTE *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    wr16(pe + 4, 0x014C);   /* IMAGE_FILE_MACHINE_I386 */
    wr16(pe + 6, 1);        /* NumberOfSections */
    wr16(pe + 20, 0xE0);    /* SizeOfOptionalHeader (PE32) */
    wr16(pe + 22, 0x0102);  /* Characteristics */
    BYTE *opt = pe + 24;
    wr16(opt + 0, 0x010B);  /* PE32 magic */
    wr32(opt + 28, 0x10000000); /* ImageBase */
    wr32(opt + 32, 0x1000); /* SectionAlignment */
    wr32(opt + 36, 0x0200); /* FileAlignment */
    wr32(opt + 56, 0x2000); /* SizeOfImage */
    wr32(opt + 60, 0x0200); /* SizeOfHeaders */
    wr32(opt + 92, 16);     /* NumberOfRvaAndSizes */
    wr32(opt + 96 + 8, 0x1000); /* Import Dir RVA */
    wr32(opt + 96 + 12, 40);    /* Import Dir Size */
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".rdata\0\0", 8);
    wr32(sec + 8, 0x400);   /* VirtualSize */
    wr32(sec + 12, 0x1000); /* VirtualAddress */
    wr32(sec + 16, 0x400);  /* SizeOfRawData */
    wr32(sec + 20, 0x0200); /* PointerToRawData */
    wr32(sec + 36, 0x40000040);

    BYTE *rd = img + 0x200;
    /* IMAGE_IMPORT_DESCRIPTOR[0]: OFT=0x1040, Name=0x1080, FT=0x1040 */
    wr32(rd + 0, 0x1040);
    wr32(rd + 12, 0x1080);
    wr32(rd + 16, 0x1040);
    /* Thunks at +0x40 (RVA 0x1040): named import at 0x1100, ordinal #42, terminator 0 */
    wr32(rd + 0x40, 0x1100);
    wr32(rd + 0x44, 0x8000002Au);
    wr32(rd + 0x48, 0);
    /* >15 char DLL name at +0x80 (RVA 0x1080) */
    const char *dllname = "LongSyntheticTestLibraryName_1440.DLL";
    memcpy(rd + 0x80, dllname, strlen(dllname) + 1);
    /* IMAGE_IMPORT_BY_NAME at +0x100 (RVA 0x1100): 2-byte Hint + >15 char function name */
    wr16(rd + 0x100, 1);
    const char *fnname = "LongSyntheticExportedFunctionName_1440_Test";
    memcpy(rd + 0x102, fnname, strlen(fnname) + 1);

    WCHAR tmpdir[MAX_PATH], pepath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(pepath, L"%ssib_oom_c_pe_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(pepath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW synthetic PE");
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(fh, img, sizeof(img), &wr, NULL);
        char h1[16], h2[16];
        memset(h1, 0, sizeof(h1));
        memset(h2, 0, sizeof(h2));
        LONG st1 = fHash(fh, h1, 1);
        LONG st2 = fHash(fh, h2, 1);
        int nz = 0;
        for (int i = 0; i < 16; i++) if (h1[i]) nz = 1;
        CHECK(st1 == 0 && st2 == 0 && nz && memcmp(h1, h2, 16) == 0,
              "RtlComputeImportTableHash st1=0x%08lx st2=0x%08lx nz=%d", (unsigned long)st1, (unsigned long)st2, nz);
        CloseHandle(fh);
        DeleteFileW(pepath);
    }
}

/* --------------------------------------------------------------------------
 * 5. webservices_xml.cpp: resolve_dict_id + read_bin_str via binary XML reader
 * -------------------------------------------------------------------------- */
typedef struct {
    ULONG length;
    BYTE *bytes;
    void *dictionary;
    ULONG id;
} WS_XML_STRING_T;
typedef struct {
    GUID guid;
    WS_XML_STRING_T *strings;
    ULONG stringCount;
    BOOL isConst;
} WS_XML_DICTIONARY_T;
typedef struct {
    ULONG encodingType;
    WS_XML_DICTIONARY_T *staticDictionary;
    WS_XML_DICTIONARY_T *dynamicDictionary;
} WS_XML_READER_BINARY_ENCODING_T;
typedef struct {
    ULONG inputType;
    void *encodedData;
    ULONG encodedDataSize;
} WS_XML_READER_BUFFER_INPUT_T;

static void test_webservices_xml(BYTE *guard)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "LoadLibraryA(webservices)");
    if (!h) return;

    typedef HRESULT (WINAPI *pCreateRdr)(void *, ULONG, void **, void *);
    typedef void    (WINAPI *pFreeRdr)(void *);
    typedef HRESULT (WINAPI *pSetInput)(void *, void *, void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pReadNode)(void *, void *);
    pCreateRdr fCreate = (pCreateRdr)(void *)GetProcAddress(h, "WsCreateReader");
    pFreeRdr   fFree   = (pFreeRdr)(void *)GetProcAddress(h, "WsFreeReader");
    pSetInput  fInput  = (pSetInput)(void *)GetProcAddress(h, "WsSetInput");
    pReadNode  fRead   = (pReadNode)(void *)GetProcAddress(h, "WsReadNode");
    CHECK(fCreate && fFree && fInput && fRead, "webservices procs");
    if (!(fCreate && fFree && fInput && fRead)) { FreeLibrary(h); return; }

    void *rdr = NULL;
    HRESULT hr = fCreate(NULL, 0, &rdr, NULL);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "WsCreateReader hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rdr) {
        size_t biglen = 65536;
        BYTE *big = (BYTE *)HeapAlloc(GetProcessHeap(), 0, biglen);
        CHECK(big != NULL, "HeapAlloc ws big");
        if (big) {
            memset(big, 'x', biglen);
            WS_XML_STRING_T strs[2];
            memset(strs, 0, sizeof(strs));
            strs[0].length = (ULONG)biglen;
            strs[0].bytes = big;
            strs[0].id = 0;
            strs[1].length = 32;
            strs[1].bytes = guard + 4096 - 8; /* straddles PAGE_NOACCESS */
            strs[1].id = 2;

            WS_XML_DICTIONARY_T dict;
            memset(&dict, 0, sizeof(dict));
            dict.strings = strs;
            dict.stringCount = 2;
            dict.isConst = TRUE;

            WS_XML_READER_BINARY_ENCODING_T enc;
            enc.encodingType = 2; /* WS_XML_READER_ENCODING_TYPE_BINARY */
            enc.staticDictionary = &dict;
            enc.dynamicDictionary = NULL;

            /* Binary XML: 0x42 0x00 (ShortDictElem id=0 -> 64KiB name), 0x02 0x05 "hello" (Comment -> read_bin_str), 0x01 (EndElem) */
            BYTE bin_ok[] = { 0x42, 0x00, 0x02, 0x05, 'h','e','l','l','o', 0x01 };
            WS_XML_READER_BUFFER_INPUT_T inp;
            inp.inputType = 1; /* WS_XML_READER_INPUT_TYPE_BUFFER */
            inp.encodedData = bin_ok;
            inp.encodedDataSize = sizeof(bin_ok);

            hr = fInput(rdr, &enc, &inp, NULL, 0, NULL);
            CHECK(SUCCEEDED(hr), "WsSetInput ok hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                hr = fRead(rdr, NULL); /* StartElement using 64KiB dict string */
                CHECK(SUCCEEDED(hr), "WsReadNode elem hr=0x%08lx", (unsigned long)hr);
                hr = fRead(rdr, NULL); /* Comment using read_bin_str */
                CHECK(SUCCEEDED(hr), "WsReadNode comment hr=0x%08lx", (unsigned long)hr);
            }

            /* Dict entry 1 (rawId=2 -> idx 1, staticDict) straddles PAGE_NOACCESS -> must fail cleanly */
            BYTE bin_bad[] = { 0x42, 0x02, 0x01 };
            inp.encodedData = bin_bad;
            inp.encodedDataSize = sizeof(bin_bad);
            hr = fInput(rdr, &enc, &inp, NULL, 0, NULL);
            if (SUCCEEDED(hr)) {
                HRESULT hr_bad = fRead(rdr, NULL);
                CHECK(FAILED(hr_bad), "unreadable dict string must fail cleanly, hr=0x%08lx", (unsigned long)hr_bad);
            } else {
                CHECK(FAILED(hr), "WsSetInput bad rejected upfront");
            }
            HeapFree(GetProcessHeap(), 0, big);
        }
        fFree(rdr);
    }
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 6. mftransform.cpp: registry_mfts + enumerate (std::move(c) path)
 * -------------------------------------------------------------------------- */
typedef struct { GUID guidMajorType; GUID guidSubtype; } MFT_REG_TYPE_T;
typedef struct IMFAttributes_T IMFAttributes_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_T *);
    ULONG   (WINAPI *Release)(IMFAttributes_T *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_T *, const GUID *, void *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_T *, const GUID *, UINT32 *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_T *, const GUID *, void *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_T *, IMFAttributes_T *, UINT32, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_T *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_T *, const GUID *, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_T *, const GUID *, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_T *, const GUID *, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_T *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_T *, const GUID *, LPWSTR, UINT32, UINT32 *);
} IMFAttributesVtbl_T;
struct IMFAttributes_T { const IMFAttributesVtbl_T *lpVtbl; };

static void test_mftransform(void)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    CHECK(h != NULL, "LoadLibraryA(mfplat)");
    if (!h) return;

    typedef HRESULT (WINAPI *pMftEnumEx)(GUID, UINT32, const MFT_REG_TYPE_T *, const MFT_REG_TYPE_T *, IMFAttributes_T ***, UINT32 *);
    pMftEnumEx fEnum = (pMftEnumEx)(void *)GetProcAddress(h, "MFTEnumEx");
    CHECK(fEnum != NULL, "GetProcAddress(MFTEnumEx)");
    if (!fEnum) { FreeLibrary(h); return; }

    /* Register a temporary MFT directly in HKLM\Software\Classes\MediaFoundation\Transforms
     * so registry_mfts() + enumerate() exercise std::move(c) with non-empty name, in, and out. */
    static const GUID cat  = { 0x1440C001, 0x1111, 0x2222, { 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x44 } };
    static const GUID cls  = { 0x1440C002, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC } };
    static const GUID maj  = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    static const GUID sub  = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    static const GUID kFriendlyName = { 0x314ffbae, 0x5b41, 0x4c95, { 0x9c,0x19,0x4e,0x7d,0x58,0x6f,0xac,0xe3 } };

    const WCHAR *cat_key = L"Software\\Classes\\MediaFoundation\\Transforms\\Categories\\{1440C001-1111-2222-AABB-CCDD11223344}\\{1440C002-3333-4444-5566-778899AABBCC}";
    const WCHAR *tr_key  = L"Software\\Classes\\MediaFoundation\\Transforms\\{1440C002-3333-4444-5566-778899AABBCC}";
    HKEY hk1 = NULL, hk2 = NULL;
    LONG r1 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, cat_key, 0, NULL, 0, KEY_WRITE, NULL, &hk1, NULL);
    LONG r2 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, tr_key, 0, NULL, 0, KEY_WRITE, NULL, &hk2, NULL);
    CHECK(r1 == 0 && r2 == 0, "RegCreateKeyExW mft r1=%ld r2=%ld", r1, r2);
    if (r1 == 0 && r2 == 0) {
        const WCHAR *fname = L"SibOomC_TestRegistryMFT_FriendlyName_LongerThanSSO_1440";
        MFT_REG_TYPE_T types[2] = { { maj, sub }, { maj, sub } };
        DWORD flags = 1;
        RegSetValueExW(hk2, NULL, 0, REG_SZ, (const BYTE *)fname, (DWORD)((wcslen(fname) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk2, L"InputTypes", 0, REG_BINARY, (const BYTE *)types, sizeof(types));
        RegSetValueExW(hk2, L"OutputTypes", 0, REG_BINARY, (const BYTE *)types, sizeof(types));
        RegSetValueExW(hk2, L"MFTFlags", 0, REG_DWORD, (const BYTE *)&flags, sizeof(flags));
        RegCloseKey(hk1);
        RegCloseKey(hk2);

        IMFAttributes_T **acts = NULL;
        UINT32 cnt = 0;
        HRESULT hr = fEnum(cat, 1 /* MFT_ENUM_FLAG_SYNCMFT */, &types[0], &types[0], &acts, &cnt);
        CHECK(hr == S_OK && cnt == 1 && acts != NULL, "MFTEnumEx hr=0x%08lx cnt=%u", (unsigned long)hr, cnt);
        if (hr == S_OK && acts) {
            if (cnt >= 1 && acts[0]) {
                WCHAR got[128];
                UINT32 glen = 0;
                HRESULT ghr = acts[0]->lpVtbl->GetString(acts[0], &kFriendlyName, got, 128, &glen);
                CHECK(ghr == S_OK && wcscmp(got, fname) == 0, "MFTEnumEx friendly name ghr=0x%08lx", (unsigned long)ghr);
            }
            for (UINT32 i = 0; i < cnt; i++) if (acts[i]) acts[i]->lpVtbl->Release(acts[i]);
            CoTaskMemFree(acts);
        }
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, cat_key);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\MediaFoundation\\Transforms\\Categories\\{1440C001-1111-2222-AABB-CCDD11223344}");
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, tr_key);
    } else {
        if (hk1) RegCloseKey(hk1);
        if (hk2) RegCloseKey(hk2);
    }
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 7. crypt32_ext.cpp: lru_extract_key + CertVerifyCTLUsage per-OID probe
 * -------------------------------------------------------------------------- */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CONFIG_T;

static void test_crypt32_ext(BYTE *guard)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "LoadLibraryA(crypt32)");
    if (!h) return;

    typedef BOOL  (WINAPI *pCreateCache)(void *, void **);
    typedef BOOL  (WINAPI *pCreateEntry)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL  (WINAPI *pInsertEntry)(void *, void *);
    typedef void *(WINAPI *pFindData)(void *, const CRYPT_DATA_BLOB *, void **);
    typedef void *(WINAPI *pFreeCache)(void *, DWORD, void *);
    pCreateCache fCreate = (pCreateCache)(void *)GetProcAddress(h, "I_CryptCreateLruCache");
    pCreateEntry fEntry  = (pCreateEntry)(void *)GetProcAddress(h, "I_CryptCreateLruEntry");
    pInsertEntry fInsert = (pInsertEntry)(void *)GetProcAddress(h, "I_CryptInsertLruEntry");
    pFindData    fFind   = (pFindData)(void *)GetProcAddress(h, "I_CryptFindLruEntryData");
    pFreeCache   fFree   = (pFreeCache)(void *)GetProcAddress(h, "I_CryptFreeLruCache");
    CHECK(fCreate && fEntry && fInsert && fFind && fFree, "crypt32 LRU procs");

    if (fCreate && fEntry && fInsert && fFind && fFree) {
        LRU_CONFIG_T cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cBuckets = 16;
        cfg.cMaxEntries = 8;
        void *cache = NULL;
        CHECK(fCreate(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
        if (cache) {
            DWORD klen = 65536;
            BYTE *kbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, klen);
            CHECK(kbuf != NULL, "HeapAlloc lru key");
            if (kbuf) {
                for (DWORD i = 0; i < klen; i++) kbuf[i] = (BYTE)(i * 31u + 7u);
                CRYPT_DATA_BLOB blob = { klen, kbuf };
                void *ent = NULL;
                int sentinel = 0x1440;
                CHECK(fEntry(cache, &blob, &sentinel, &ent) && ent != NULL, "I_CryptCreateLruEntry(64KiB)");
                if (ent) {
                    CHECK(fInsert(ent, NULL), "I_CryptInsertLruEntry");
                    void *found = fFind(cache, &blob, NULL);
                    CHECK(found == &sentinel, "I_CryptFindLruEntryData match");
                }
                HeapFree(GetProcessHeap(), 0, kbuf);
            }
            /* Guard-straddling key blob -> must fail cleanly */
            CRYPT_DATA_BLOB bad = { 64, guard + 4096 - 16 };
            void *bad_ent = NULL;
            CHECK(!fEntry(cache, &bad, NULL, &bad_ent) && bad_ent == NULL, "I_CryptCreateLruEntry(guard)");
            fFree(cache, 0, NULL);
        }
    }

    /* CertVerifyCTLUsage with 64 long OIDs (>15 SSO) + guard-straddling OID */
    typedef BOOL (WINAPI *pVerifyCTL)(DWORD, DWORD, void *, PCTL_USAGE, DWORD, PCTL_VERIFY_USAGE_PARA, PCTL_VERIFY_USAGE_STATUS);
    pVerifyCTL fVerify = (pVerifyCTL)(void *)GetProcAddress(h, "CertVerifyCTLUsage");
    CHECK(fVerify != NULL, "GetProcAddress(CertVerifyCTLUsage)");
    if (fVerify) {
        char oid_buf[64][96];
        LPSTR oid_ptrs[64];
        for (int i = 0; i < 64; i++) {
            snprintf(oid_buf[i], sizeof(oid_buf[i]), "1.3.6.1.4.1.99999.1440.1234567890.1234567890.1234567890.%d", i);
            oid_ptrs[i] = oid_buf[i];
        }
        CTL_USAGE usage = { 64, oid_ptrs };
        CTL_VERIFY_USAGE_STATUS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        CTL_ANY_SUBJECT_INFO any_subj;
        memset(&any_subj, 0, sizeof(any_subj));
        BYTE sid[4] = { 1, 2, 3, 4 };
        any_subj.SubjectIdentifier.cbData = sizeof(sid);
        any_subj.SubjectIdentifier.pbData = sid;
        SetLastError(0);
        BOOL ok = fVerify(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any_subj, &usage, 0, NULL, &st);
        CHECK(!ok && GetLastError() != ERROR_NOT_ENOUGH_MEMORY, "CertVerifyCTLUsage 64 long OIDs processed without OOM, gle=%lu", GetLastError());

        /* Replace one OID with guard-straddling string -> E_INVALIDARG */
        memset(guard + 4096 - 16, '1', 16);
        oid_ptrs[32] = (LPSTR)(guard + 4096 - 16);
        SetLastError(0);
        ok = fVerify(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any_subj, &usage, 0, NULL, &st);
        CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG, "CertVerifyCTLUsage guard OID gle=0x%08lx", GetLastError());
    }
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 8. cli_wscript_exe.cpp: read_guest_bstr via cscript.exe echoing 5000 chars
 * -------------------------------------------------------------------------- */
static void test_cli_wscript(void)
{
    WCHAR tmpdir[MAX_PATH], vbspath[MAX_PATH], cmdline[MAX_PATH * 2];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(vbspath, L"%ssib_oom_c_%lu.vbs", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(vbspath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW vbs");
    if (fh == INVALID_HANDLE_VALUE) return;
    const char *src = "WScript.Echo String(5000, \"A\")\r\n";
    DWORD wr = 0;
    WriteFile(fh, src, (DWORD)strlen(src), &wr, NULL);
    CloseHandle(fh);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wrp = NULL;
    CHECK(CreatePipe(&rd, &wrp, &sa, 65536), "CreatePipe cscript");
    if (rd && wrp) {
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wrp;
        si.hStdError = wrp;
        wsprintfW(cmdline, L"cscript.exe //Nologo \"%s\"", vbspath);
        BOOL spawned = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wrp);
        CHECK(spawned, "CreateProcessW cscript gle=%lu", GetLastError());
        if (spawned) {
            size_t total = 0, acnt = 0;
            char buf[1024];
            DWORD got = 0;
            while (ReadFile(rd, buf, sizeof(buf), &got, NULL) && got > 0) {
                for (DWORD i = 0; i < got; i++) if (buf[i] == 'A') acnt++;
                total += got;
            }
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0 && acnt == 5000, "cscript ec=%lu acnt=%u total=%u", ec, (unsigned)acnt, (unsigned)total);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(rd);
    }
    DeleteFileW(vbspath);
}

/* --------------------------------------------------------------------------
 * 9. p3_nobuiltin_b.cpp: read_guest_astr/wstr via slbcsp + sccbase
 * -------------------------------------------------------------------------- */
static void test_p3_b(BYTE *guard)
{
    typedef BOOL (WINAPI *pAcqA)(ULONG_PTR *, const char *, DWORD, const void *);
    typedef BOOL (WINAPI *pAcqW)(ULONG_PTR *, const WCHAR *, DWORD, const void *);
    typedef BOOL (WINAPI *pRel)(ULONG_PTR, DWORD);

    HMODULE hs = LoadLibraryA("slbcsp.dll");
    CHECK(hs != NULL, "LoadLibraryA(slbcsp)");
    if (hs) {
        pAcqA fAcq = (pAcqA)(void *)GetProcAddress(hs, "CPAcquireContext");
        pRel  fRel = (pRel)(void *)GetProcAddress(hs, "CPReleaseContext");
        CHECK(fAcq && fRel, "slbcsp procs");
        if (fAcq && fRel) {
            size_t len = 65536;
            char *big = (char *)HeapAlloc(GetProcessHeap(), 0, len + 1);
            if (big) {
                memset(big, 'K', len);
                big[len] = 0;
                ULONG_PTR prov = 0;
                BOOL ok = fAcq(&prov, big, CRYPT_NEWKEYSET, NULL);
                CHECK(ok && prov != 0, "slbcsp CPAcquireContext(64KiB) ok=%d gle=%lu", ok, GetLastError());
                if (ok && prov) fRel(prov, 0);
                fAcq(&prov, big, CRYPT_DELETEKEYSET, NULL);
                HeapFree(GetProcessHeap(), 0, big);
            }
            ULONG_PTR prov = 0;
            char *straddle = (char *)(guard + 4096 - 16);
            memset(straddle, 'B', 16);
            SetLastError(0);
            CHECK(!fAcq(&prov, straddle, CRYPT_VERIFYCONTEXT, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "slbcsp guard straddle gle=%lu", GetLastError());
        }
        FreeLibrary(hs);
    }

    HMODULE hc = LoadLibraryA("sccbase.dll");
    CHECK(hc != NULL, "LoadLibraryA(sccbase)");
    if (hc) {
        pAcqW fAcqW = (pAcqW)(void *)GetProcAddress(hc, "CPAcquireContextW");
        pRel  fRel  = (pRel)(void *)GetProcAddress(hc, "CPReleaseContext");
        CHECK(fAcqW && fRel, "sccbase procs");
        if (fAcqW && fRel) {
            size_t len = 65536;
            WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
            if (big) {
                for (size_t i = 0; i < len; i++) big[i] = L'W';
                big[len] = 0;
                ULONG_PTR prov = 0;
                BOOL ok = fAcqW(&prov, big, CRYPT_NEWKEYSET, NULL);
                CHECK(ok && prov != 0, "sccbase CPAcquireContextW(64KiB) ok=%d gle=%lu", ok, GetLastError());
                if (ok && prov) fRel(prov, 0);
                fAcqW(&prov, big, CRYPT_DELETEKEYSET, NULL);
                HeapFree(GetProcessHeap(), 0, big);
            }
            ULONG_PTR prov = 0;
            WCHAR *straddle = (WCHAR *)(guard + 4096 - 16);
            for (int i = 0; i < 8; i++) straddle[i] = L'Q';
            SetLastError(0);
            CHECK(!fAcqW(&prov, straddle, CRYPT_VERIFYCONTEXT, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "sccbase guard straddle gle=%lu", GetLastError());
        }
        FreeLibrary(hc);
    }
}

/* --------------------------------------------------------------------------
 * 10. p3_nobuiltin_c.cpp: chakra JsPointerToString + npptools SetStringInBlob
 * -------------------------------------------------------------------------- */
static void test_p3_c(BYTE *guard)
{
    HMODULE h = LoadLibraryA("chakra.dll");
    CHECK(h != NULL, "LoadLibraryA(chakra)");
    if (h) {
        typedef UINT32 (WINAPI *pCreateRt)(UINT32, void *, void **);
        typedef UINT32 (WINAPI *pCreateCtx)(void *, void **);
        typedef UINT32 (WINAPI *pSetCtx)(void *);
        typedef UINT32 (WINAPI *pDisposeRt)(void *);
        typedef UINT32 (WINAPI *pPtrToStr)(const WCHAR *, size_t, void **);
        typedef UINT32 (WINAPI *pStrToPtr)(void *, const WCHAR **, size_t *);
        pCreateRt  fCreateRt  = (pCreateRt)(void *)GetProcAddress(h, "JsCreateRuntime");
        pCreateCtx fCreateCtx = (pCreateCtx)(void *)GetProcAddress(h, "JsCreateContext");
        pSetCtx    fSetCtx    = (pSetCtx)(void *)GetProcAddress(h, "JsSetCurrentContext");
        pDisposeRt fDisposeRt = (pDisposeRt)(void *)GetProcAddress(h, "JsDisposeRuntime");
        pPtrToStr  fPtrToStr  = (pPtrToStr)(void *)GetProcAddress(h, "JsPointerToString");
        pStrToPtr  fStrToPtr  = (pStrToPtr)(void *)GetProcAddress(h, "JsStringToPointer");
        CHECK(fCreateRt && fCreateCtx && fSetCtx && fDisposeRt && fPtrToStr && fStrToPtr, "chakra procs");
        if (fCreateRt && fCreateCtx && fSetCtx && fDisposeRt && fPtrToStr && fStrToPtr) {
            void *rt = NULL, *ctx = NULL;
            CHECK(fCreateRt(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
            if (rt && fCreateCtx(rt, &ctx) == 0 && ctx) {
                CHECK(fSetCtx(ctx) == 0, "JsSetCurrentContext");
                size_t nch = 65536;
                WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, nch * sizeof(WCHAR));
                if (big) {
                    for (size_t i = 0; i < nch; i++) big[i] = (WCHAR)(L'a' + (i % 26));
                    void *val = NULL;
                    CHECK(fPtrToStr(big, nch, &val) == 0 && val != NULL, "JsPointerToString(64KiB)");
                    if (val) {
                        const WCHAR *sp = NULL;
                        size_t slen = 0;
                        CHECK(fStrToPtr(val, &sp, &slen) == 0 && slen == nch && sp[0] == L'a' && sp[nch - 1] == (WCHAR)(L'a' + ((nch - 1) % 26)),
                              "JsStringToPointer roundtrip slen=%u", (unsigned)slen);
                    }
                    HeapFree(GetProcessHeap(), 0, big);
                }
                /* Huge unreadable length on 1-page buffer must fail fast via tt_mem_readable without allocating 1 GiB */
                void *vbad = NULL;
                UINT32 err_huge = fPtrToStr((const WCHAR *)guard, (size_t)0x20000000u, &vbad);
                CHECK(err_huge == 0x10001u && vbad == NULL, "JsPointerToString(huge unreadable) err=0x%x", err_huge);
                UINT32 err_grd = fPtrToStr((const WCHAR *)(guard + 4096 - 16), 32, &vbad);
                CHECK(err_grd == 0x10001u && vbad == NULL, "JsPointerToString(guard) err=0x%x", err_grd);
                fSetCtx(NULL);
            }
            if (rt) fDisposeRt(rt);
        }
        FreeLibrary(h);
    }

    HMODULE hn = LoadLibraryA("npptools.dll");
    CHECK(hn != NULL, "LoadLibraryA(npptools)");
    if (hn) {
        typedef DWORD (WINAPI *pCreateBlob)(void **);
        typedef DWORD (WINAPI *pDestroyBlob)(void *);
        typedef DWORD (WINAPI *pSetStr)(void *, const char *, const char *, const char *, const char *);
        typedef DWORD (WINAPI *pGetStr)(void *, const char *, const char *, const char *, const char **);
        pCreateBlob  fCr  = (pCreateBlob)(void *)GetProcAddress(hn, "CreateBlob");
        pDestroyBlob fDes = (pDestroyBlob)(void *)GetProcAddress(hn, "DestroyBlob");
        pSetStr      fSet = (pSetStr)(void *)GetProcAddress(hn, "SetStringInBlob");
        pGetStr      fGet = (pGetStr)(void *)GetProcAddress(hn, "GetStringFromBlob");
        CHECK(fCr && fDes && fSet && fGet, "npptools procs");
        if (fCr && fDes && fSet && fGet) {
            void *blob = NULL;
            CHECK(fCr(&blob) == 0 && blob != NULL, "CreateBlob");
            if (blob) {
                size_t len = 65536;
                char *big = (char *)HeapAlloc(GetProcessHeap(), 0, len + 1);
                if (big) {
                    memset(big, 'N', len);
                    big[len] = 0;
                    CHECK(fSet(blob, "Own", "Cat", "Tag", big) == 0, "SetStringInBlob(64KiB)");
                    const char *got = NULL;
                    CHECK(fGet(blob, "Own", "Cat", "Tag", &got) == 0 && got != NULL && strlen(got) == len && got[0] == 'N',
                          "GetStringFromBlob roundtrip");
                    if (got) HeapFree(GetProcessHeap(), 0, (void *)got);
                    HeapFree(GetProcessHeap(), 0, big);
                }
                char *straddle = (char *)(guard + 4096 - 16);
                memset(straddle, 'M', 16);
                CHECK(fSet(blob, "Own", "Cat", "Tag", straddle) != 0, "SetStringInBlob(guard)");
                fDes(blob);
            }
        }
        FreeLibrary(hn);
    }
}

/* --------------------------------------------------------------------------
 * 11. p4_doc_satellites.cpp: tt_read_guest_wstr via msdrm DRMInitEnvironment
 * -------------------------------------------------------------------------- */
static void test_p4_doc_satellites(BYTE *guard)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibraryA(msdrm)");
    if (!h) return;

    typedef HRESULT (WINAPI *pInitEnv)(UINT, UINT, LPWSTR, LPWSTR, LPWSTR, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *pCloseEnv)(DWORD);
    typedef HRESULT (WINAPI *pCloseH)(DWORD);
    pInitEnv  fInit  = (pInitEnv)(void *)GetProcAddress(h, "DRMInitEnvironment");
    pCloseEnv fClEnv = (pCloseEnv)(void *)GetProcAddress(h, "DRMCloseEnvironmentHandle");
    pCloseH   fClH   = (pCloseH)(void *)GetProcAddress(h, "DRMCloseHandle");
    CHECK(fInit && fClEnv && fClH, "msdrm procs");
    if (fInit && fClEnv && fClH) {
        size_t len = 65536;
        WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
        if (big) {
            for (size_t i = 0; i < len; i++) big[i] = L'D';
            big[len] = 0;
            DWORD env = 0, lib = 0;
            HRESULT hr = fInit(0, 0, NULL, big, NULL, &env, &lib);
            CHECK(SUCCEEDED(hr) && env != 0 && lib != 0, "DRMInitEnvironment(64KiB) hr=0x%08lx", (unsigned long)hr);
            if (lib) fClH(lib);
            if (env) fClEnv(env);
            HeapFree(GetProcessHeap(), 0, big);
        }
        DWORD env = 0, lib = 0;
        WCHAR *straddle = (WCHAR *)(guard + 4096 - 16);
        for (int i = 0; i < 8; i++) straddle[i] = L'E';
        HRESULT hr_bad = fInit(0, 0, NULL, straddle, NULL, &env, &lib);
        CHECK(hr_bad == E_INVALIDARG, "DRMInitEnvironment(guard) hr=0x%08lx", (unsigned long)hr_bad);
    }
    FreeLibrary(h);
}

/* --------------------------------------------------------------------------
 * 12. p4_tail_w2.cpp: probe_read_wstr/astr via cryptext CryptExtOpenCAT[W]
 * -------------------------------------------------------------------------- */
static void test_p4_tail_w2(BYTE *guard)
{
    HMODULE h = LoadLibraryA("cryptext.dll");
    CHECK(h != NULL, "LoadLibraryA(cryptext)");
    if (!h) return;

    typedef HRESULT (WINAPI *pOpenW)(HWND, HINSTANCE, LPCWSTR, int);
    typedef HRESULT (WINAPI *pOpenA)(HWND, HINSTANCE, LPCSTR, int);
    pOpenW fW = (pOpenW)(void *)GetProcAddress(h, "CryptExtOpenCATW");
    pOpenA fA = (pOpenA)(void *)GetProcAddress(h, "CryptExtOpenCAT");
    CHECK(fW && fA, "cryptext procs");
    if (fW) {
        size_t len = 65536;
        WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
        if (big) {
            for (size_t i = 0; i < len; i++) big[i] = L'P';
            big[len] = 0;
            HRESULT hr = fW(NULL, NULL, big, 0);
            CHECK(FAILED(hr), "CryptExtOpenCATW(64KiB nonexistent) hr=0x%08lx", (unsigned long)hr);
            HeapFree(GetProcessHeap(), 0, big);
        }
        WCHAR *straddle = (WCHAR *)(guard + 4096 - 16);
        for (int i = 0; i < 8; i++) straddle[i] = L'R';
        CHECK(fW(NULL, NULL, straddle, 0) == E_INVALIDARG, "CryptExtOpenCATW(guard)");
    }
    if (fA) {
        size_t len = 65536;
        char *big = (char *)HeapAlloc(GetProcessHeap(), 0, len + 1);
        if (big) {
            memset(big, 'Q', len);
            big[len] = 0;
            HRESULT hr = fA(NULL, NULL, big, 0);
            CHECK(FAILED(hr), "CryptExtOpenCAT(64KiB nonexistent) hr=0x%08lx", (unsigned long)hr);
            HeapFree(GetProcessHeap(), 0, big);
        }
        char *straddle = (char *)(guard + 4096 - 16);
        memset(straddle, 'S', 16);
        CHECK(fA(NULL, NULL, straddle, 0) == E_INVALIDARG, "CryptExtOpenCAT(guard)");
    }
    FreeLibrary(h);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BYTE *guard = alloc_guard_pair();
    CHECK(guard != NULL, "alloc_guard_pair");
    if (guard) {
        test_advpack(guard);
        test_esent();
        test_msctf(guard);
        test_ntdll_ldr();
        test_webservices_xml(guard);
        test_mftransform();
        test_crypt32_ext(guard);
        test_cli_wscript();
        test_p3_b(guard);
        test_p3_c(guard);
        test_p4_doc_satellites(guard);
        test_p4_tail_w2(guard);
        VirtualFree(guard, 0, MEM_RELEASE);
    }
    CoUninitialize();
    if (g_fails) {
        printf("TEST_SIB_OOM_C_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_OOM_C_1440 OK\n");
    return 0;
}
