#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;

typedef BOOL (WINAPI *PFN_MiniDumpWriteDump)(HANDLE, DWORD, HANDLE, int, void *, void *, void *);
typedef BOOL (WINAPI *PFN_MiniDumpReadDumpStream)(void *, ULONG, void **, void **, ULONG *);
typedef HRESULT (WINAPI *PFN_DllGetClassObject)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_DllCanUnloadNow)(void);
typedef HRESULT (WINAPI *PFN_GetCatalogObject)(const GUID *, void **);
typedef BOOL (WINAPI *PFN_CryptProtectMemory)(void *, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptUpdateProtectedState)(void *, const WCHAR *, DWORD, DWORD *, DWORD *);
typedef void *(WINAPI *PFN_RangeMapCreate)(void);
typedef void (WINAPI *PFN_RangeMapFree)(void *);
typedef BOOL (WINAPI *PFN_RangeMapWrite)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
typedef BOOL (WINAPI *PFN_RangeMapRead)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
typedef BOOL (WINAPI *PFN_SymInitialize)(HANDLE, const char *, BOOL);
typedef BOOL (WINAPI *PFN_SymCleanup)(HANDLE);
typedef DWORD64 (WINAPI *PFN_SymLoadModuleEx)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
typedef BOOL (WINAPI *PFN_SymAddSourceStream)(HANDLE, ULONG64, const char *, BYTE *, size_t);
typedef BOOL (WINAPI *PFN_SymGetSourceFileToken)(HANDLE, ULONG64, const char *, void **, DWORD *);
typedef BOOL (WINAPI *PFN_SymSrvGetFileIndexInfo)(const char *, void *, DWORD);
typedef NTSTATUS_T (WINAPI *PFN_LdrVerifyImageMatchesChecksum)(HANDLE, void (WINAPI *)(void *, const char *), void *, USHORT *);
typedef NTSTATUS_T (WINAPI *PFN_LdrVerifyImageMatchesChecksumEx)(HANDLE, void *);
typedef NTSTATUS_T (WINAPI *PFN_RtlComputeImportTableHash)(HANDLE, char *, ULONG);

typedef struct {
    DWORD size_of_struct;
    char file[MAX_PATH + 1];
    BOOL stripped;
    DWORD timestamp;
    DWORD size;
    char dbgfile[MAX_PATH + 1];
    char pdbfile[MAX_PATH + 1];
    GUID guid;
    DWORD sig;
    DWORD age;
} SYMSRV_INDEX_INFO_;

#pragma pack(push, 4)
typedef struct {
    ULONG32 DataSize;
    ULONG32 Rva;
} MD_LOC_;
typedef struct {
    ULONG64 Start;
    MD_LOC_ Memory;
} MD_MEM_;
typedef struct {
    ULONG32 ThreadId, SuspendCount, PriorityClass, Priority;
    ULONG64 Teb;
    MD_MEM_ Stack;
    MD_LOC_ ThreadContext;
} MD_THREAD_;
#pragma pack(pop)

typedef struct {
    void (WINAPI *ImportCallbackRoutine)(void *, const char *);
    void *ImportCallbackParameter;
} LDR_IMPORT_CB_;
typedef struct {
    HANDLE SectionHandle;
    DWORD DesiredAccess;
    void *ObjA;
    ULONG SectionPageProtection;
    ULONG AllocationAttributes;
} LDR_SEC_INFO_;
typedef struct {
    ULONG Size;
    ULONG Flags;
    LDR_IMPORT_CB_ CallbackInfo;
    LDR_SEC_INFO_ SectionInfo;
    USHORT ImageCharacteristics;
} LDR_VERIFY_INFO_;

static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static uint32_t calc_pe_checksum(const uint8_t *buf, size_t len, uint32_t total_file_len)
{
    uint64_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        uint16_t w = 0;
        memcpy(&w, buf + i, 2);
        sum += w;
    }
    if (i < len) sum += buf[i];
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint32_t)(sum & 0xFFFFu) + total_file_len;
}

static void init_minimal_pe(uint8_t *img, uint32_t dir_idx, uint32_t dir_rva, uint32_t dir_sz,
                            uint16_t chars, uint32_t raw_sz)
{
    memset(img, 0, 0x1000);
    wr16(img + 0x00, 0x5A4Du);
    wr32(img + 0x3C, 0x80u);
    uint8_t *nt = img + 0x80;
    wr32(nt + 0x00, 0x00004550u);
#ifdef __x86_64__
    wr16(nt + 0x04, 0x8664u);
    wr16(nt + 0x14, 0xF0u);
    uint8_t *opt = nt + 0x18;
    wr16(opt + 0x00, 0x020Bu);
    wr64(opt + 0x18, 0x180000000ULL);
    uint8_t *dd = opt + 0x70;
    wr32(opt + 0x6C, 16u);
    uint8_t *sec = opt + 0xF0;
#else
    wr16(nt + 0x04, 0x014Cu);
    wr16(nt + 0x14, 0xE0u);
    uint8_t *opt = nt + 0x18;
    wr16(opt + 0x00, 0x010Bu);
    wr32(opt + 0x1C, 0x10000000u);
    uint8_t *dd = opt + 0x60;
    wr32(opt + 0x5C, 16u);
    uint8_t *sec = opt + 0xE0;
#endif
    wr16(nt + 0x06, 1u);
    wr16(nt + 0x16, chars);
    wr32(opt + 0x20, 0x1000u); /* SectionAlignment */
    wr32(opt + 0x24, 0x200u);  /* FileAlignment */
    wr16(opt + 0x28, 6u);
    wr16(opt + 0x30, 6u);
    wr32(opt + 0x38, 0x2000u); /* SizeOfImage */
    wr32(opt + 0x3C, 0x200u);  /* SizeOfHeaders */
    wr16(opt + 0x44, 3u);      /* CUI */
    wr32(dd + dir_idx * 8u, dir_rva);
    wr32(dd + dir_idx * 8u + 4u, dir_sz);

    memcpy(sec, ".rdata\0", 7);
    wr32(sec + 0x08, raw_sz);
    wr32(sec + 0x0C, 0x1000u);
    wr32(sec + 0x10, raw_sz);
    wr32(sec + 0x14, 0x200u);
    wr32(sec + 0x24, 0x40000040u);
}

static BOOL write_all_file(const char *path, const void *buf, DWORD len)
{
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok;
}

static void test_dbgcore_and_forwarder(const char *tmp)
{
    HMODULE hcore = LoadLibraryA("dbgcore.dll");
    CHECK(hcore != NULL, "SIB-DLL-1: LoadLibraryA(dbgcore.dll)");
    PFN_MiniDumpWriteDump pWrite = hcore ? (PFN_MiniDumpWriteDump)GetProcAddress(hcore, "MiniDumpWriteDump") : NULL;
    PFN_MiniDumpReadDumpStream pRead = hcore ? (PFN_MiniDumpReadDumpStream)GetProcAddress(hcore, "MiniDumpReadDumpStream") : NULL;
    CHECK(pWrite != NULL, "SIB-DLL-1: dbgcore!MiniDumpWriteDump by name");
    CHECK(pRead != NULL, "SIB-DLL-1: dbgcore!MiniDumpReadDumpStream by name");
    if (hcore) {
        FARPROC o1 = GetProcAddress(hcore, (LPCSTR)(uintptr_t)1);
        FARPROC o2 = GetProcAddress(hcore, (LPCSTR)(uintptr_t)2);
        CHECK(o1 != NULL && o1 == (FARPROC)pRead, "SIB-DLL-1: dbgcore ordinal #1 == MiniDumpReadDumpStream");
        CHECK(o2 != NULL && o2 == (FARPROC)pWrite, "SIB-DLL-1: dbgcore ordinal #2 == MiniDumpWriteDump");
    }

    HMODULE hapi = LoadLibraryA("api-ms-win-core-debug-minidump-l1-1-0.dll");
    CHECK(hapi != NULL, "SIB-DLL-1: LoadLibraryA(api-ms-win-core-debug-minidump-l1-1-0.dll)");
    if (hapi) {
        CHECK(GetProcAddress(hapi, "MiniDumpWriteDump") != NULL, "SIB-DLL-1: apiset MiniDumpWriteDump");
        CHECK(GetProcAddress(hapi, "MiniDumpReadDumpStream") != NULL, "SIB-DLL-1: apiset MiniDumpReadDumpStream");
    }

    /* Native PE with EAT forwarder to dbgcore.MiniDumpWriteDump (exact Aion 2 UE5 dbghelp.dll crash path) */
    uint8_t img[0x1000];
    init_minimal_pe(img, 0, 0x1000u, 0x200u, 0x2002u, 0xE00u);
    uint8_t *exp = img + 0x200; /* RVA 0x1000 */
    wr32(exp + 0x0C, 0x1080u); /* Name */
    wr32(exp + 0x10, 1u);      /* Base */
    wr32(exp + 0x14, 2u);      /* NumberOfFunctions */
    wr32(exp + 0x18, 2u);      /* NumberOfNames */
    wr32(exp + 0x1C, 0x1040u); /* AddressOfFunctions */
    wr32(exp + 0x20, 0x1050u); /* AddressOfNames */
    wr32(exp + 0x24, 0x1060u); /* AddressOfNameOrdinals */
    wr32(exp + 0x40, 0x10A0u); /* func[0] forwarder RVA */
    wr32(exp + 0x44, 0x10D0u); /* func[1] forwarder RVA */
    wr32(exp + 0x50, 0x1100u); /* name[0] */
    wr32(exp + 0x54, 0x1120u); /* name[1] */
    wr16(exp + 0x60, 0u);
    wr16(exp + 0x62, 1u);
    strcpy((char *)(exp + 0x80), "fake_ue5_dbghelp.dll");
    strcpy((char *)(exp + 0xA0), "dbgcore.MiniDumpReadDumpStream");
    strcpy((char *)(exp + 0xD0), "dbgcore.MiniDumpWriteDump");
    strcpy((char *)(exp + 0x100), "MiniDumpReadDumpStream");
    strcpy((char *)(exp + 0x120), "MiniDumpWriteDump");

    char dll_path[MAX_PATH], dmp_path[MAX_PATH];
    snprintf(dll_path, sizeof dll_path, "%s\\fake_ue5_dbghelp.dll", tmp);
    snprintf(dmp_path, sizeof dmp_path, "%s\\aion2_fwd.dmp", tmp);
    CHECK(write_all_file(dll_path, img, sizeof img), "write fake_ue5_dbghelp.dll");
    HMODULE hfwd = LoadLibraryA(dll_path);
    CHECK(hfwd != NULL, "SIB-DLL-1: LoadLibraryA(fake_ue5_dbghelp.dll)");
    if (hfwd) {
        PFN_MiniDumpWriteDump pfW = (PFN_MiniDumpWriteDump)GetProcAddress(hfwd, "MiniDumpWriteDump");
        PFN_MiniDumpReadDumpStream pfR = (PFN_MiniDumpReadDumpStream)GetProcAddress(hfwd, "MiniDumpReadDumpStream");
        CHECK(pfW != NULL, "SIB-DLL-1: EAT forwarder dbgcore.MiniDumpWriteDump resolved");
        CHECK(pfR != NULL, "SIB-DLL-1: EAT forwarder dbgcore.MiniDumpReadDumpStream resolved");
        if (pfW && pfR) {
            HANDLE hdmp = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hdmp != INVALID_HANDLE_VALUE, "create minidump file");
            if (hdmp != INVALID_HANDLE_VALUE) {
                BOOL wok = pfW(GetCurrentProcess(), GetCurrentProcessId(), hdmp, 0, NULL, NULL, NULL);
                CHECK(wok, "SIB-DLL-1: forwarded MiniDumpWriteDump succeeded");
                DWORD sz = GetFileSize(hdmp, NULL);
                CHECK(sz >= 64, "SIB-DLL-1: minidump non-empty");
                if (wok && sz >= 64) {
                    uint8_t *mbuf = (uint8_t *)malloc(sz);
                    DWORD rd = 0;
                    SetFilePointer(hdmp, 0, NULL, FILE_BEGIN);
                    if (mbuf && ReadFile(hdmp, mbuf, sz, &rd, NULL) && rd == sz) {
                        CHECK(memcmp(mbuf, "MDMP", 4) == 0, "SIB-DLL-1: MDMP header");
                        void *dir = NULL, *stream = NULL;
                        ULONG ssz = 0;
                        CHECK(pfR(mbuf, 7 /* SystemInfoStream */, &dir, &stream, &ssz) && ssz >= 56,
                              "SIB-DLL-1: forwarded MiniDumpReadDumpStream(SystemInfoStream)");
                    }
                    free(mbuf);
                }
                CloseHandle(hdmp);
            }
        }
        FreeLibrary(hfwd);
    }

    /* Check version.cpp file description for dbgcore.dll */
    HMODULE hver = LoadLibraryA("version.dll");
    if (hver) {
        typedef DWORD (WINAPI *PFN_GetFVISizeA)(const char *, DWORD *);
        typedef BOOL  (WINAPI *PFN_GetFVIA)(const char *, DWORD, DWORD, void *);
        typedef BOOL  (WINAPI *PFN_VerQueryA)(const void *, const char *, void **, UINT *);
        PFN_GetFVISizeA pSz = (PFN_GetFVISizeA)GetProcAddress(hver, "GetFileVersionInfoSizeA");
        PFN_GetFVIA pGet = (PFN_GetFVIA)GetProcAddress(hver, "GetFileVersionInfoA");
        PFN_VerQueryA pQ = (PFN_VerQueryA)GetProcAddress(hver, "VerQueryValueA");
        if (pSz && pGet && pQ) {
            DWORD hnd = 0;
            DWORD vsz = pSz("C:\\windows\\system32\\dbgcore.dll", &hnd);
            if (vsz > 0) {
                void *vb = malloc(vsz);
                if (vb && pGet("C:\\windows\\system32\\dbgcore.dll", 0, vsz, vb)) {
                    char *desc = NULL;
                    UINT dlen = 0;
                    if (pQ(vb, "\\StringFileInfo\\040904b0\\FileDescription", (void **)&desc, &dlen) && desc) {
                        CHECK(strcmp(desc, "Windows Core Debugging Helpers") == 0,
                              "SIB-DLL-1: dbgcore.dll FileDescription");
                    }
                }
                free(vb);
            }
        }
    }
}

static void test_sibling_dlls(void)
{
    static const GUID IID_IClassFactory_ = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID IID_IUnknown_      = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID CLSID_UPnPDeviceFinder_ = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
    static const GUID CLSID_AppActMgr_        = { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a,0xb7,0x56,0xea,0x90,0x78,0x94,0x3c } };
    static const GUID CLSID_NetFwPolicy2_     = { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd } };

    /* SIB-DLL-2: upnp.dll */
    HMODULE hupnp = LoadLibraryA("upnp.dll");
    CHECK(hupnp != NULL, "SIB-DLL-2: LoadLibraryA(upnp.dll)");
    if (hupnp) {
        PFN_DllGetClassObject dgco = (PFN_DllGetClassObject)GetProcAddress(hupnp, "DllGetClassObject");
        CHECK(dgco != NULL, "SIB-DLL-2: upnp!DllGetClassObject");
        if (dgco) {
            void *cf = NULL;
            HRESULT hr = dgco(&CLSID_UPnPDeviceFinder_, &IID_IClassFactory_, &cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "SIB-DLL-2: upnp!DllGetClassObject(CLSID_UPnPDeviceFinder)");
            if (cf) ((ULONG (WINAPI **)(void *))(*(void **)cf))[2](cf);
        }
    }

    /* SIB-DLL-4: wbem\wbemprox.dll, wbem\wbemdisp.dll COM InprocServer32 paths + twinui.dll */
    {
        char buf[MAX_PATH];
        DWORD sz = sizeof buf, ty = 0;
        LSTATUS rc = RegGetValueA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Classes\\CLSID\\{4590F811-1D3A-11D0-891F-00AA004B2E24}\\InprocServer32",
            "", RRF_RT_REG_SZ, &ty, buf, &sz);
        CHECK(rc == ERROR_SUCCESS, "SIB-DLL-4: WbemLocator InprocServer32 query");
        if (rc == ERROR_SUCCESS) {
            char *p = strstr(buf, "\\wbem\\wbemprox.dll");
            if (!p) p = strstr(buf, "\\WBEM\\wbemprox.dll");
            CHECK(p != NULL, "SIB-DLL-4: WbemLocator InprocServer32 includes wbem\\wbemprox.dll");
        }
        sz = sizeof buf; ty = 0;
        rc = RegGetValueA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Classes\\CLSID\\{76A64158-CB41-11D1-8B02-00600806D9B6}\\InprocServer32",
            "", RRF_RT_REG_SZ, &ty, buf, &sz);
        CHECK(rc == ERROR_SUCCESS, "SIB-DLL-4: SWbemLocator InprocServer32 query");
        if (rc == ERROR_SUCCESS) {
            char *p = strstr(buf, "\\wbem\\wbemdisp.dll");
            if (!p) p = strstr(buf, "\\WBEM\\wbemdisp.dll");
            CHECK(p != NULL, "SIB-DLL-4: SWbemLocator InprocServer32 includes wbem\\wbemdisp.dll");
        }
    }
    HMODULE htwin = LoadLibraryA("twinui.dll");
    CHECK(htwin != NULL, "SIB-DLL-4: LoadLibraryA(twinui.dll)");
    if (htwin) {
        PFN_DllGetClassObject dgco = (PFN_DllGetClassObject)GetProcAddress(htwin, "DllGetClassObject");
        CHECK(dgco != NULL, "SIB-DLL-4: twinui!DllGetClassObject");
        if (dgco) {
            /* Unaligned GUID pointer check (R1 #2) */
            uint8_t unaligned_c[sizeof(GUID) + 1], unaligned_i[sizeof(GUID) + 1];
            memcpy(unaligned_c + 1, &CLSID_AppActMgr_, sizeof(GUID));
            memcpy(unaligned_i + 1, &IID_IClassFactory_, sizeof(GUID));
            void *cf = NULL;
            HRESULT hr = dgco((const GUID *)(unaligned_c + 1), (const GUID *)(unaligned_i + 1), &cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "SIB-DLL-4: twinui!DllGetClassObject(unaligned CLSID_AppActMgr)");
            if (cf) ((ULONG (WINAPI **)(void *))(*(void **)cf))[2](cf);
        }
    }

    /* SIB-DLL-5: clbcatq.dll (KnownDll + ApiSet) and lpk.dll (KnownDll + all 14 Lpk exports) */
    HMODULE hclb = LoadLibraryA("clbcatq.dll");
    CHECK(hclb != NULL, "SIB-DLL-5: LoadLibraryA(clbcatq.dll)");
    HMODULE hclb_api = LoadLibraryA("ext-ms-win-com-clbcatq-l1-1-0.dll");
    CHECK(hclb_api != NULL, "SIB-DLL-5: LoadLibraryA(ext-ms-win-com-clbcatq-l1-1-0.dll)");
    if (hclb) {
        PFN_DllGetClassObject clb_dgco = (PFN_DllGetClassObject)GetProcAddress(hclb, "DllGetClassObject");
        CHECK(clb_dgco != NULL, "SIB-DLL-5: clbcatq!DllGetClassObject");
        if (clb_dgco) {
            /* R1 #1: clbcatq!DllGetClassObject must NOT expose unrelated global COM CLSIDs */
            void *cf = (void *)(uintptr_t)0x1234;
            HRESULT hr = clb_dgco(&CLSID_NetFwPolicy2_, &IID_IClassFactory_, &cf);
            CHECK(hr == (HRESULT)0x80040111 && cf == NULL, "SIB-DLL-5: clbcatq!DllGetClassObject rejects unrelated CLSID");
        }
        CHECK(GetProcAddress(hclb, "DllCanUnloadNow") != NULL, "SIB-DLL-5: clbcatq!DllCanUnloadNow");
        PFN_GetCatalogObject gco = (PFN_GetCatalogObject)GetProcAddress(hclb, "GetCatalogObject");
        CHECK(gco != NULL, "SIB-DLL-5: clbcatq!GetCatalogObject");
        if (gco) {
            void *p = (void *)(uintptr_t)0x1234;
            HRESULT hr = gco(&IID_IUnknown_, &p);
            CHECK(hr == E_NOINTERFACE && p == NULL, "SIB-DLL-5: clbcatq!GetCatalogObject returns E_NOINTERFACE");
        }
    }

    HMODULE hlpk = LoadLibraryA("lpk.dll");
    CHECK(hlpk != NULL, "SIB-DLL-5: LoadLibraryA(lpk.dll)");
    if (hlpk) {
        static const char *const lpk_names[] = {
            "LpkInitialize", "LpkExtTextOut", "LpkGetCharacterPlacement", "LpkGetTextExtentExPoint",
            "LpkDrawTextEx", "LpkPSMTextOut", "LpkTabbedTextOut", "LpkUseGDIWidthCache",
            "LpkGetEditControl", "LpkpInitializeEditControl", "ftsWordBreak", "LpkEditControl",
            "LpkpEditControlSize", "LpkPresent",
        };
        for (size_t i = 0; i < sizeof(lpk_names) / sizeof(lpk_names[0]); i++) {
            FARPROC fp = GetProcAddress(hlpk, lpk_names[i]);
            CHECK(fp != NULL, lpk_names[i]);
        }
        /* Verify LpkEditControl is the exact shared data table returned by LpkGetEditControl() */
        typedef void *(WINAPI *PFN_LpkGetEditControl)(void);
        PFN_LpkGetEditControl pGetEc = (PFN_LpkGetEditControl)GetProcAddress(hlpk, "LpkGetEditControl");
        void *lpk_tab = (void *)GetProcAddress(hlpk, "LpkEditControl");
        HMODULE hgdi = LoadLibraryA("gdi32.dll");
        void *gdi_tab = hgdi ? (void *)GetProcAddress(hgdi, "LpkEditControl") : NULL;
        CHECK(lpk_tab != NULL && pGetEc != NULL && pGetEc() == lpk_tab && lpk_tab == gdi_tab,
              "SIB-DLL-5: lpk!LpkEditControl matches LpkGetEditControl() and gdi32!LpkEditControl");
    }

    /* SIB-DLL-6: firewallapi.dll COM EAT */
    HMODULE hfw = LoadLibraryA("firewallapi.dll");
    CHECK(hfw != NULL, "SIB-DLL-6: LoadLibraryA(firewallapi.dll)");
    if (hfw) {
        PFN_DllGetClassObject dgco = (PFN_DllGetClassObject)GetProcAddress(hfw, "DllGetClassObject");
        CHECK(dgco != NULL, "SIB-DLL-6: firewallapi!DllGetClassObject");
        if (dgco) {
            uint8_t unaligned_c[sizeof(GUID) + 1], unaligned_i[sizeof(GUID) + 1];
            memcpy(unaligned_c + 1, &CLSID_NetFwPolicy2_, sizeof(GUID));
            memcpy(unaligned_i + 1, &IID_IClassFactory_, sizeof(GUID));
            void *cf = NULL;
            HRESULT hr = dgco((const GUID *)(unaligned_c + 1), (const GUID *)(unaligned_i + 1), &cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "SIB-DLL-6: firewallapi!DllGetClassObject(unaligned CLSID_NetFwPolicy2)");
            if (cf) ((ULONG (WINAPI **)(void *))(*(void **)cf))[2](cf);
        }
    }

    /* SIB-DLL-7: dpapi.dll */
    HMODULE hdp = LoadLibraryA("dpapi.dll");
    CHECK(hdp != NULL, "SIB-DLL-7: LoadLibraryA(dpapi.dll)");
    if (hdp) {
        PFN_CryptProtectMemory pProt = (PFN_CryptProtectMemory)GetProcAddress(hdp, "CryptProtectMemory");
        PFN_CryptProtectMemory pUnprot = (PFN_CryptProtectMemory)GetProcAddress(hdp, "CryptUnprotectMemory");
        PFN_CryptUpdateProtectedState pUpd = (PFN_CryptUpdateProtectedState)GetProcAddress(hdp, "CryptUpdateProtectedState");
        CHECK(pProt != NULL && pUnprot != NULL, "SIB-DLL-7: dpapi!CryptProtectMemory/UnprotectMemory");
        CHECK(GetProcAddress(hdp, "CryptProtectData") != NULL, "SIB-DLL-7: dpapi!CryptProtectData");
        CHECK(GetProcAddress(hdp, "CryptUnprotectData") != NULL, "SIB-DLL-7: dpapi!CryptUnprotectData");
        CHECK(pUpd != NULL, "SIB-DLL-7: dpapi!CryptUpdateProtectedState");
        if (pProt && pUnprot) {
            uint8_t buf[32];
            memcpy(buf, "TitaniaDPAPISecretPayload123456", 32);
            CHECK(pProt(buf, 32, 0), "SIB-DLL-7: dpapi!CryptProtectMemory");
            CHECK(memcmp(buf, "TitaniaDPAPISecretPayload123456", 32) != 0, "SIB-DLL-7: buffer encrypted");
            CHECK(pUnprot(buf, 32, 0), "SIB-DLL-7: dpapi!CryptUnprotectMemory");
            CHECK(memcmp(buf, "TitaniaDPAPISecretPayload123456", 32) == 0, "SIB-DLL-7: buffer decrypted");
        }
        if (pUpd) {
            DWORD unch = 99, rec = 99;
            CHECK(pUpd(NULL, NULL, 0, &unch, &rec) && unch == 0 && rec == 0, "SIB-DLL-7: dpapi!CryptUpdateProtectedState");
        }
    }
}

typedef struct {
    HANDLE ready;
    HANDLE stop;
    DWORD tid;
} BigStackCtx;

static DWORD WINAPI big_stack_thread(void *arg)
{
    BigStackCtx *c = (BigStackCtx *)arg;
    volatile uint8_t buf[1300u * 1024u];
    for (size_t i = 0; i < sizeof buf; i += 4096) buf[i] = (uint8_t)(i >> 12);
    buf[sizeof buf - 1] = 0x5Au;
    c->tid = GetCurrentThreadId();
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 10000);
    return buf[sizeof buf - 1];
}

static void test_dbghelp_uncapped(const char *tmp)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!hdbg) return;

    /* 1. Minidump thread stack > 1 MiB (SIB-ALIM-7) */
    PFN_MiniDumpWriteDump pWrite = (PFN_MiniDumpWriteDump)GetProcAddress(hdbg, "MiniDumpWriteDump");
    PFN_MiniDumpReadDumpStream pRead = (PFN_MiniDumpReadDumpStream)GetProcAddress(hdbg, "MiniDumpReadDumpStream");
    if (pWrite && pRead) {
        BigStackCtx ctx = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        HANDLE ht = CreateThread(NULL, 3u * 1024u * 1024u, big_stack_thread, &ctx, 0, NULL);
        CHECK(ht != NULL, "SIB-ALIM-7: create 3 MiB stack thread");
        if (ht) {
            WaitForSingleObject(ctx.ready, 5000);
            char dmp_path[MAX_PATH];
            snprintf(dmp_path, sizeof dmp_path, "%s\\bigstack.dmp", tmp);
            HANDLE hf = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                BOOL ok = pWrite(GetCurrentProcess(), GetCurrentProcessId(), hf, 0, NULL, NULL, NULL);
                CHECK(ok, "SIB-ALIM-7: MiniDumpWriteDump with >1 MiB thread stack");
                DWORD sz = GetFileSize(hf, NULL);
                uint8_t *mbuf = ok && sz ? (uint8_t *)malloc(sz) : NULL;
                DWORD rd = 0;
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                if (mbuf && ReadFile(hf, mbuf, sz, &rd, NULL) && rd == sz) {
                    void *dir = NULL, *stream = NULL;
                    ULONG ssz = 0;
                    if (pRead(mbuf, 3 /* ThreadListStream */, &dir, &stream, &ssz) && stream && ssz >= 4) {
                        ULONG32 nthr = 0;
                        memcpy(&nthr, stream, 4);
                        ULONG32 got_stack = 0;
                        const uint8_t *tp = (const uint8_t *)stream + 4;
                        for (ULONG32 i = 0; i < nthr && 4 + (i + 1) * sizeof(MD_THREAD_) <= ssz; i++) {
                            MD_THREAD_ mt;
                            memcpy(&mt, tp + i * sizeof(MD_THREAD_), sizeof mt);
                            if (mt.ThreadId == ctx.tid) { got_stack = mt.Stack.Memory.DataSize; break; }
                        }
                        CHECK(got_stack > (1u << 20), "SIB-ALIM-7: worker stack dump > 1 MiB (not truncated)");
                    } else {
                        CHECK(0, "SIB-ALIM-7: ThreadListStream readable");
                    }
                }
                free(mbuf);
                CloseHandle(hf);
            }
            SetEvent(ctx.stop);
            WaitForSingleObject(ht, 5000);
            CloseHandle(ht);
        }
        CloseHandle(ctx.ready);
        CloseHandle(ctx.stop);
    }

    /* 2. RangeMapCreate > 4096 handles & RangeMapWrite > 16 MiB (SIB-ALIM-7) */
    PFN_RangeMapCreate pRmCreate = (PFN_RangeMapCreate)GetProcAddress(hdbg, "RangeMapCreate");
    PFN_RangeMapFree pRmFree = (PFN_RangeMapFree)GetProcAddress(hdbg, "RangeMapFree");
    PFN_RangeMapWrite pRmWrite = (PFN_RangeMapWrite)GetProcAddress(hdbg, "RangeMapWrite");
    PFN_RangeMapRead pRmRead = (PFN_RangeMapRead)GetProcAddress(hdbg, "RangeMapRead");
    if (pRmCreate && pRmFree && pRmWrite && pRmRead) {
        enum { NRM = 4100 };
        void **rms = (void **)calloc(NRM, sizeof(void *));
        int nonnull = 0;
        for (int i = 0; i < NRM; i++) {
            rms[i] = pRmCreate();
            if (rms[i]) nonnull++;
        }
        CHECK(nonnull == NRM, "SIB-ALIM-7: RangeMapCreate > 4096 handles");
        if (rms[0]) {
            DWORD big_sz = 17u * 1024u * 1024u;
            uint8_t *big = (uint8_t *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (big) {
                big[0] = 0x11;
                big[big_sz - 1] = 0xEE;
                DWORD wr = 0, rd = 0;
                uint8_t tail = 0;
                CHECK(pRmWrite(rms[0], 0x10000ULL, big, big_sz, 0, &wr) && wr == big_sz,
                      "SIB-ALIM-7: RangeMapWrite > 16 MiB");
                CHECK(pRmRead(rms[0], 0x10000ULL + big_sz - 1, &tail, 1, 0, &rd) && rd == 1 && tail == 0xEE,
                      "SIB-ALIM-7: RangeMapRead tail of > 16 MiB entry");
                VirtualFree(big, 0, MEM_RELEASE);
            }
        }
        for (int i = 0; i < NRM; i++) if (rms[i]) pRmFree(rms[i]);
        free(rms);
    }

    /* 3. MSF 7.00 PDB with Stream 1 > 4 MiB (SIB-ALIM-7) */
    PFN_SymSrvGetFileIndexInfo pIdx = (PFN_SymSrvGetFileIndexInfo)GetProcAddress(hdbg, "SymSrvGetFileIndexInfo");
    if (pIdx) {
        char pdb_path[MAX_PATH];
        snprintf(pdb_path, sizeof pdb_path, "%s\\big_s1.pdb", tmp);
        HANDLE hf = CreateFileA(pdb_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const uint32_t blk_sz = 4096u;
            const uint32_t s1_blks = 1025u; /* 4 MiB + 4 KiB */
            const uint32_t s1_bytes = s1_blks * blk_sz;
            const uint32_t dir_bytes = 4u + 8u + s1_blks * 4u; /* 4112 bytes -> 2 blocks */
            const uint32_t num_blks = 10u + s1_blks;
            uint8_t page[4096];
            /* Block 0: superblock */
            memset(page, 0, sizeof page);
            memcpy(page, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0", 32);
            wr32(page + 32, blk_sz);
            wr32(page + 36, 1u);
            wr32(page + 40, num_blks);
            wr32(page + 44, dir_bytes);
            wr32(page + 48, 0u);
            wr32(page + 52, 1u); /* blk_map = block 1 */
            DWORD wr = 0;
            WriteFile(hf, page, blk_sz, &wr, NULL);
            /* Block 1: blk_map = [2, 3] */
            memset(page, 0, sizeof page);
            wr32(page + 0, 2u);
            wr32(page + 4, 3u);
            WriteFile(hf, page, blk_sz, &wr, NULL);
            /* Blocks 2..3: directory */
            uint8_t dir_buf[8192];
            memset(dir_buf, 0, sizeof dir_buf);
            wr32(dir_buf + 0, 2u);        /* nstreams = 2 */
            wr32(dir_buf + 4, 0u);        /* stream 0 size = 0 */
            wr32(dir_buf + 8, s1_bytes);  /* stream 1 size = 4 MiB + 4 KiB */
            for (uint32_t i = 0; i < s1_blks; i++) wr32(dir_buf + 12 + i * 4, 10u + i);
            WriteFile(hf, dir_buf, sizeof dir_buf, &wr, NULL);
            /* Block 10: Stream 1 header */
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)10u * blk_sz;
            SetFilePointerEx(hf, off, NULL, FILE_BEGIN);
            memset(page, 0, sizeof page);
            wr32(page + 0, 20000404u);
            wr32(page + 4, 0x12345678u);
            wr32(page + 8, 7u);
            for (int i = 0; i < 16; i++) page[12 + i] = (uint8_t)(0xA0 + i);
            WriteFile(hf, page, blk_sz, &wr, NULL);
            /* Extend file sparsely to num_blks * blk_sz */
            off.QuadPart = (LONGLONG)num_blks * blk_sz;
            SetFilePointerEx(hf, off, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CloseHandle(hf);

            SYMSRV_INDEX_INFO_ info;
            memset(&info, 0, sizeof info);
            info.size_of_struct = sizeof info;
            BOOL ok = pIdx(pdb_path, &info, 0);
            CHECK(ok && info.sig == 0u && info.age == 7u && info.guid.Data1 == 0xA3A2A1A0u && info.guid.Data4[7] == 0xAFu,
                  "SIB-ALIM-7: SymSrvGetFileIndexInfo parses PDB with >4 MiB Stream 1");
        }
    }

    /* 4. SymAddSourceStream > 16 MiB file (SIB-ALIM-7) */
    PFN_SymInitialize pInit = (PFN_SymInitialize)GetProcAddress(hdbg, "SymInitialize");
    PFN_SymCleanup pClean = (PFN_SymCleanup)GetProcAddress(hdbg, "SymCleanup");
    PFN_SymLoadModuleEx pLoad = (PFN_SymLoadModuleEx)GetProcAddress(hdbg, "SymLoadModuleEx");
    PFN_SymAddSourceStream pAddSrc = (PFN_SymAddSourceStream)GetProcAddress(hdbg, "SymAddSourceStream");
    PFN_SymGetSourceFileToken pGetTok = (PFN_SymGetSourceFileToken)GetProcAddress(hdbg, "SymGetSourceFileToken");
    if (pInit && pClean && pLoad && pAddSrc && pGetTok) {
        char src_path[MAX_PATH];
        snprintf(src_path, sizeof src_path, "%s\\big_srcsrv.txt", tmp);
        HANDLE hf = CreateFileA(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            static const char hdr[] = "SRCSRV: ini ------------------------------------------------\r\nSRCSRV: source files ---------------------------------------\r\n";
            static const char tail[] = "\r\nc:\\src\\tail.cpp*repo*tail.cpp*1\r\nSRCSRV: end ------------------------------------------------\r\n";
            DWORD wr = 0;
            WriteFile(hf, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL);
            LARGE_INTEGER off;
            off.QuadPart = 17LL * 1024 * 1024;
            SetFilePointerEx(hf, off, NULL, FILE_BEGIN);
            WriteFile(hf, tail, (DWORD)(sizeof(tail) - 1), &wr, NULL);
            CloseHandle(hf);

            HANDLE hp = (HANDLE)(uintptr_t)0x54321;
            if (pInit(hp, NULL, FALSE)) {
                /* Win11 26100 S143-RP-01: dummy nonexistent module without SYMOPT_DEFERRED_LOADS requires SLMFLAG_VIRTUAL (1) */
                DWORD64 base = pLoad(hp, NULL, "dummy_bigsrc.dll", NULL, 0x40000000ULL, 0x10000, NULL, 1u /* SLMFLAG_VIRTUAL */);
                CHECK(base != 0, "SIB-ALIM-7: SymLoadModuleEx dummy module");
                if (base) {
                    BOOL aok = pAddSrc(hp, base, src_path, NULL, 0);
                    CHECK(aok, "SIB-ALIM-7: SymAddSourceStream > 16 MiB file");
                    void *tok = NULL;
                    DWORD tsz = 0;
                    if (aok) {
                        CHECK(pGetTok(hp, base, "c:\\src\\tail.cpp", &tok, &tsz) && tok && tsz > 0,
                              "SIB-ALIM-7: SymGetSourceFileToken found entry after 17 MiB offset");
                    }
                }
                pClean(hp);
            }
        }
    }
}

static int g_imp_cb_seen = 0;
static void WINAPI on_import_dll(void *param, const char *dll)
{
    (void)param;
    if (dll && _stricmp(dll, "kernel32.dll") == 0) g_imp_cb_seen++;
}

static void test_ntdll_ldr_streaming_260m(const char *tmp)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!hnt) return;
    PFN_LdrVerifyImageMatchesChecksum pVer = (PFN_LdrVerifyImageMatchesChecksum)GetProcAddress(hnt, "LdrVerifyImageMatchesChecksum");
    PFN_LdrVerifyImageMatchesChecksumEx pVerEx = (PFN_LdrVerifyImageMatchesChecksumEx)GetProcAddress(hnt, "LdrVerifyImageMatchesChecksumEx");
    PFN_RtlComputeImportTableHash pHash = (PFN_RtlComputeImportTableHash)GetProcAddress(hnt, "RtlComputeImportTableHash");
    CHECK(pVer && pVerEx && pHash, "SIB-FCAP-3: ntdll exports present");
    if (!pVer || !pVerEx || !pHash) return;

    uint8_t pe[0x1000];
    init_minimal_pe(pe, 1, 0x1000u, 40u, 0x0102u, 0x200u);
    uint8_t *imp = pe + 0x200; /* RVA 0x1000 */
    wr32(imp + 0x00, 0x1040u); /* OriginalFirstThunk */
    wr32(imp + 0x0C, 0x1060u); /* Name */
    wr32(imp + 0x10, 0x1040u); /* FirstThunk */
#ifdef __x86_64__
    wr64(imp + 0x40, 0x1080ULL);
    wr64(imp + 0x48, 0ULL);
#else
    wr32(imp + 0x40, 0x1080u);
    wr32(imp + 0x44, 0u);
#endif
    strcpy((char *)(imp + 0x60), "kernel32.dll");
    wr16(imp + 0x80, 0u);
    strcpy((char *)(imp + 0x82), "GetLastError");

    const uint32_t small_sz = 0x400u;
    const uint32_t big_sz = 260u * 1024u * 1024u; /* > 256 MiB (x64) and > 64 MiB (i386) */

    char small_path[MAX_PATH], big_path[MAX_PATH];
    snprintf(small_path, sizeof small_path, "%s\\small_imp.exe", tmp);
    snprintf(big_path, sizeof big_path, "%s\\sparse_260m.exe", tmp);

    /* Small PE */
    wr32(pe + 0x80 + 0x18 + 0x40, 0u);
    wr32(pe + 0x80 + 0x18 + 0x40, calc_pe_checksum(pe, small_sz, small_sz));
    CHECK(write_all_file(small_path, pe, small_sz), "write small_imp.exe");

    /* 260 MiB sparse PE */
    wr32(pe + 0x80 + 0x18 + 0x40, 0u);
    wr32(pe + 0x80 + 0x18 + 0x40, calc_pe_checksum(pe, small_sz, big_sz));
    HANDLE hbigw = CreateFileA(big_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hbigw != INVALID_HANDLE_VALUE, "create sparse_260m.exe");
    if (hbigw != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hbigw, pe, small_sz, &wr, NULL);
        LARGE_INTEGER end;
        end.QuadPart = (LONGLONG)big_sz;
        SetFilePointerEx(hbigw, end, NULL, FILE_BEGIN);
        SetEndOfFile(hbigw);
        CloseHandle(hbigw);
    }

    HANDLE hsmall = CreateFileA(small_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hbig = CreateFileA(big_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hsmall != INVALID_HANDLE_VALUE && hbig != INVALID_HANDLE_VALUE, "open small & 260 MiB PE");
    if (hsmall != INVALID_HANDLE_VALUE && hbig != INVALID_HANDLE_VALUE) {
        USHORT chars = 0;
        g_imp_cb_seen = 0;
        NTSTATUS_T st = pVer(hbig, on_import_dll, NULL, &chars);
        CHECK(st == 0, "SIB-FCAP-3: LdrVerifyImageMatchesChecksum on 260 MiB PE");
        CHECK(chars == 0x0102u, "SIB-FCAP-3: Characteristics extracted");
        CHECK(g_imp_cb_seen == 1, "SIB-FCAP-3: import callback invoked for kernel32.dll");

        LDR_VERIFY_INFO_ vi;
        memset(&vi, 0, sizeof vi);
        vi.Size = sizeof vi;
        st = pVerEx(hbig, &vi);
        CHECK(st == 0 && vi.ImageCharacteristics == 0x0102u, "SIB-FCAP-3: LdrVerifyImageMatchesChecksumEx on 260 MiB PE");

        char hash_small[16] = { 0 }, hash_big[16] = { 0 };
        NTSTATUS_T st1 = pHash(hsmall, hash_small, 1);
        NTSTATUS_T st2 = pHash(hbig, hash_big, 1);
        CHECK(st1 == 0 && st2 == 0, "SIB-FCAP-3: RtlComputeImportTableHash on 260 MiB PE");
        CHECK(memcmp(hash_small, hash_big, 16) == 0, "SIB-FCAP-3: 260 MiB import hash matches small PE");
    }
    if (hsmall != INVALID_HANDLE_VALUE) CloseHandle(hsmall);
    if (hbig != INVALID_HANDLE_VALUE) CloseHandle(hbig);

    /* R1 #3: Corrupt PE with unterminated import DLL name (fills to EOF with non-NUL) must not crash/abort */
    {
        uint8_t bad_pe[0x400];
        memcpy(bad_pe, pe, sizeof bad_pe);
        memset(bad_pe + 0x260, 'A', sizeof(bad_pe) - 0x260);
        wr32(bad_pe + 0x80 + 0x18 + 0x40, 0u);
        wr32(bad_pe + 0x80 + 0x18 + 0x40, calc_pe_checksum(bad_pe, sizeof bad_pe, sizeof bad_pe));
        char bad_path[MAX_PATH];
        snprintf(bad_path, sizeof bad_path, "%s\\bad_unterm_imp.exe", tmp);
        if (write_all_file(bad_path, bad_pe, sizeof bad_pe)) {
            HANDLE hbad = CreateFileA(bad_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hbad != INVALID_HANDLE_VALUE) {
                g_imp_cb_seen = 0;
                NTSTATUS_T stb = pVer(hbad, on_import_dll, NULL, NULL);
                CHECK(stb == 0 && g_imp_cb_seen == 0, "SIB-FCAP-3 R1#3: unterminated import string skipped safely");
                char hbuf[16] = { 0 };
                CHECK(pHash(hbad, hbuf, 1) == 0, "SIB-FCAP-3 R1#3: RtlComputeImportTableHash handles unterminated name");
                CloseHandle(hbad);
            }
        }
    }
}

int main(void)
{
    char tmp_base[MAX_PATH], tmp[MAX_PATH];
    GetTempPathA(sizeof tmp_base, tmp_base);
    snprintf(tmp, sizeof tmp, "%stitania_aion2_dbgcore_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(tmp, NULL);

    test_dbgcore_and_forwarder(tmp);
    test_sibling_dlls();
    test_dbghelp_uncapped(tmp);
    test_ntdll_ldr_streaming_260m(tmp);

    if (g_fail) {
        fprintf(stderr, "TEST_AION2_DBGCORE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_AION2_DBGCORE_1440 OK\n");
    return 0;
}
