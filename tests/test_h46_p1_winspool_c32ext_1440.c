/* Regression test for Bug Hunt 46 P1:
 *   - H46-UNI-03 (src/winspool.cpp): tt_ScheduleJob removes artificial 2 GiB cap on .SPL streaming
 *   - H46-AV-06  (src/winspool_ext.cpp): fault-safe guest reads/writes across winspool/spoolss/winprint/printui
 *   - H46-AV-05  (src/crypt32_ext.cpp): under-lock STL OOM guards + fault-safe guest reads/writes
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winspool.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (err=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD ePropertyType;
    union {
        BYTE propertyByte;
        LPWSTR propertyString;
        LONG propertyInt32;
        LONGLONG propertyInt64;
        struct {
            DWORD cbBuf;
            void *pBuf;
        } propertyBlob;
    } value;
} T_PRINT_PROP_VAL;

typedef struct {
    LPWSTR propertyName;
    T_PRINT_PROP_VAL propertyValue;
} T_PRINT_NAMED_PROP;

typedef struct {
    DWORD context;
    DWORD client_pid;
} T_PRINT_EXEC_DATA;

typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} T_LRU_CONFIG;

typedef struct {
    DWORD cbSize;
    DWORD PageRequested;
    HANDLE DeviceInfoSet;
    void *DeviceInfoData;
} T_SP_PSP_REQ;

typedef struct {
    void *pDevMode;
    WCHAR *pDatatype, *pParameters, *pDocumentName;
    DWORD JobId;
    WCHAR *pOutputFile, *pPrinterName;
} T_PP_OPEN_DATA;

static int g_lru_walk_hits = 0;
static BOOL WINAPI lru_walk_cb(void *data, void *arg)
{
    (void)arg;
    if (data) g_lru_walk_hits++;
    return TRUE;
}

static int g_lru_removed = 0;
static void WINAPI lru_remove_cb(void *data, void *ctx)
{
    (void)data; (void)ctx;
    g_lru_removed++;
}

static int g_kid_enum_hits = 0;
static BOOL WINAPI kid_enum_cb(const CRYPT_HASH_BLOB *id, DWORD flags, void *res, void *arg,
                               DWORD cprop, DWORD *ids, void **datas, DWORD *lens)
{
    (void)id; (void)flags; (void)res; (void)arg; (void)ids; (void)datas; (void)lens;
    if (cprop > 0) g_kid_enum_hits++;
    return TRUE;
}

static void test_winspool_schedule_job(void)
{
    /* 1. H46-UNI-03: >2 GiB sparse .SPL file must NOT be rejected with ERROR_FILE_NOT_FOUND
     *    by an artificial 2 GiB cap (headless Microsoft Print to PDF fails later in Save dialog
     *    with ERROR_CANCELLED instead). */
    HANDLE hp = NULL;
    CHECK(OpenPrinterW(L"Microsoft Print to PDF", &hp, NULL) && hp != NULL, "OpenPrinterW PDF");
    if (hp) {
        BYTE job_buf[2048];
        DWORD need = 0;
        memset(job_buf, 0, sizeof(job_buf));
        CHECK(AddJobW(hp, 1, job_buf, sizeof(job_buf), &need), "AddJobW PDF");
        ADDJOB_INFO_1W *ji = (ADDJOB_INFO_1W *)job_buf;
        CHECK(ji->Path != NULL && ji->JobId != 0, "AddJobW returned path & id");
        if (ji->Path) {
            HANDLE hf = CreateFileW(ji->Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW >2GiB .SPL");
            if (hf != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER li;
                li.QuadPart = ((LONGLONG)1 << 31) + 4096; /* 2 GiB + 4 KiB sparse */
                CHECK(SetFilePointerEx(hf, li, NULL, FILE_BEGIN), "SetFilePointerEx >2GiB");
                CHECK(SetEndOfFile(hf), "SetEndOfFile >2GiB");
                CloseHandle(hf);
                SetLastError(0);
                BOOL ok = ScheduleJob(hp, ji->JobId);
                DWORD err = GetLastError();
                CHECK(!ok && err == ERROR_CANCELLED,
                      "ScheduleJob >2GiB bypassed artificial cap (reached PDF dialog -> ERROR_CANCELLED, not ERROR_FILE_NOT_FOUND)");
            }
        }
        ClosePrinter(hp);
    }

    /* 2. Normal AddJobW + ScheduleJob streaming on a NUL: printer succeeds end-to-end. */
    PRINTER_INFO_2W pi2;
    memset(&pi2, 0, sizeof(pi2));
    pi2.pPrinterName = L"H46_NulTestPrinter";
    pi2.pPortName = L"NUL:";
    pi2.pDriverName = L"Microsoft Print To PDF";
    pi2.pPrintProcessor = L"winprint";
    pi2.pDatatype = L"RAW";
    HANDLE hnul = AddPrinterW(NULL, 2, (LPBYTE)&pi2);
    CHECK(hnul != NULL, "AddPrinterW NUL:");
    if (hnul) {
        BYTE job_buf[2048];
        DWORD need = 0;
        memset(job_buf, 0, sizeof(job_buf));
        CHECK(AddJobW(hnul, 1, job_buf, sizeof(job_buf), &need), "AddJobW NUL:");
        ADDJOB_INFO_1W *ji = (ADDJOB_INFO_1W *)job_buf;
        HANDLE hf = CreateFileW(ji->Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW small .SPL");
        if (hf != INVALID_HANDLE_VALUE) {
            const char payload[] = "H46-UNI-03 spool stream payload";
            DWORD wr = 0;
            WriteFile(hf, payload, (DWORD)sizeof(payload), &wr, NULL);
            CloseHandle(hf);
            CHECK(ScheduleJob(hnul, ji->JobId), "ScheduleJob NUL: succeeds");
        }
        DeletePrinter(hnul);
        ClosePrinter(hnul);
    }
}

static void test_winspool_ext_fault_safety(BYTE *ro_page, BYTE *na_page)
{
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    HMODULE hss = LoadLibraryW(L"spoolss.dll");
    HMODULE hwp = LoadLibraryW(L"winprint.dll");
    HMODULE hui = LoadLibraryW(L"printui.dll");
    CHECK(hws && hss && hwp && hui, "load winspool/spoolss/winprint/printui");

    /* GetPrintExecutionData */
    typedef BOOL (WINAPI *gped_t)(T_PRINT_EXEC_DATA *);
    gped_t pGped = (gped_t)GetProcAddress(hws, "GetPrintExecutionData");
    CHECK(pGped != NULL, "GetPrintExecutionData export");
    if (pGped) {
        T_PRINT_EXEC_DATA d = { 99, 0 };
        CHECK(pGped(&d) && d.client_pid == GetCurrentProcessId(), "GetPrintExecutionData valid");
        CHECK(!pGped((T_PRINT_EXEC_DATA *)ro_page), "GetPrintExecutionData RO rejected");
        CHECK(!pGped((T_PRINT_EXEC_DATA *)na_page), "GetPrintExecutionData NOACCESS rejected");
    }

    /* EnumMonitorsW / EnumPortsW / EnumPrintProcessorsW / EnumPrinterDriversW / GetPrintProcessorDirectoryW */
    DWORD need = 0, ret = 0;
    BYTE buf[4096];
    CHECK(!EnumMonitorsW(NULL, 2, ro_page, 4096, &need, &ret), "EnumMonitorsW RO buf");
    CHECK(!EnumMonitorsW(NULL, 2, buf, sizeof(buf), (DWORD *)ro_page, &ret), "EnumMonitorsW RO needed");
    CHECK(EnumMonitorsW(NULL, 2, buf, sizeof(buf), &need, &ret) && ret > 0, "EnumMonitorsW valid");

    CHECK(!EnumPortsW(NULL, 2, ro_page, 4096, &need, &ret), "EnumPortsW RO buf");
    CHECK(EnumPortsW(NULL, 2, buf, sizeof(buf), &need, &ret) && ret > 0, "EnumPortsW valid");

    CHECK(!EnumPrintProcessorsW(NULL, NULL, 1, ro_page, 4096, &need, &ret), "EnumPrintProcessorsW RO buf");
    CHECK(EnumPrintProcessorsW(NULL, NULL, 1, buf, sizeof(buf), &need, &ret) && ret > 0, "EnumPrintProcessorsW valid");

    CHECK(!EnumPrinterDriversW(NULL, NULL, 2, ro_page, 4096, &need, &ret), "EnumPrinterDriversW RO buf");
    CHECK(EnumPrinterDriversW(NULL, NULL, 2, buf, sizeof(buf), &need, &ret) && ret > 0, "EnumPrinterDriversW valid");

    CHECK(!GetPrintProcessorDirectoryW(NULL, NULL, 1, ro_page, 4096, &need), "GetPrintProcessorDirectoryW RO buf");
    CHECK(!GetPrintProcessorDirectoryW(NULL, NULL, 1, buf, sizeof(buf), (DWORD *)ro_page), "GetPrintProcessorDirectoryW RO needed");
    CHECK(GetPrintProcessorDirectoryW(NULL, NULL, 1, buf, sizeof(buf), &need) && need > 0, "GetPrintProcessorDirectoryW valid");

    /* AddFormW / SetFormW / AddMonitorW / AddPortExW / AddPrintProvidorW / AddPrinterDriverExW with NOACCESS */
    HANDLE hp = NULL;
    CHECK(OpenPrinterW(L"Microsoft Print to PDF", &hp, NULL) && hp, "OpenPrinterW for form/prop tests");
    if (hp) {
        CHECK(!AddFormW(hp, 1, na_page), "AddFormW NOACCESS");
        CHECK(!SetFormW(hp, L"NoSuchForm", 1, na_page), "SetFormW NOACCESS");
        CHECK(!SetPrinterW(hp, 2, na_page, 0), "SetPrinterW NOACCESS");
        CHECK(!ResetPrinterW(hp, (PRINTER_DEFAULTSW *)na_page), "ResetPrinterW NOACCESS");
        CHECK(!SetJobW(hp, 1, 1, na_page, 0), "SetJobW NOACCESS");

        /* Named job properties valid + RO/NOACCESS */
        typedef DWORD (WINAPI *sjnp_t)(HANDLE, DWORD, const T_PRINT_NAMED_PROP *);
        typedef DWORD (WINAPI *gjnp_t)(HANDLE, DWORD, LPCWSTR, T_PRINT_PROP_VAL *);
        typedef DWORD (WINAPI *ejnp_t)(HANDLE, DWORD, DWORD *, T_PRINT_NAMED_PROP **);
        typedef void  (WINAPI *fpv_t)(T_PRINT_PROP_VAL *);
        typedef void  (WINAPI *fpna_t)(DWORD, T_PRINT_NAMED_PROP **);
        sjnp_t pSjnp = (sjnp_t)GetProcAddress(hws, "SetJobNamedProperty");
        gjnp_t pGjnp = (gjnp_t)GetProcAddress(hws, "GetJobNamedPropertyValue");
        ejnp_t pEjnp = (ejnp_t)GetProcAddress(hws, "EnumJobNamedProperties");
        fpv_t  pFpv  = (fpv_t)GetProcAddress(hws, "FreePrintPropertyValue");
        fpna_t pFpna = (fpna_t)GetProcAddress(hws, "FreePrintNamedPropertyArray");
        if (pSjnp && pGjnp && pEjnp && pFpv && pFpna) {
            BYTE blob_data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            T_PRINT_NAMED_PROP prop;
            memset(&prop, 0, sizeof(prop));
            prop.propertyName = L"H46Blob";
            prop.propertyValue.ePropertyType = 10; /* buffer */
            prop.propertyValue.value.propertyBlob.cbBuf = sizeof(blob_data);
            prop.propertyValue.value.propertyBlob.pBuf = blob_data;
            CHECK(pSjnp(hp, 77, &prop) == ERROR_SUCCESS, "SetJobNamedProperty valid blob");
            CHECK(pSjnp(hp, 77, (const T_PRINT_NAMED_PROP *)na_page) != ERROR_SUCCESS, "SetJobNamedProperty NOACCESS");
            prop.propertyValue.value.propertyBlob.pBuf = na_page;
            CHECK(pSjnp(hp, 77, &prop) != ERROR_SUCCESS, "SetJobNamedProperty NOACCESS blob ptr");

            T_PRINT_PROP_VAL outv;
            memset(&outv, 0, sizeof(outv));
            CHECK(pGjnp(hp, 77, L"H46Blob", (T_PRINT_PROP_VAL *)ro_page) != ERROR_SUCCESS, "GetJobNamedPropertyValue RO");
            CHECK(pGjnp(hp, 77, L"H46Blob", &outv) == ERROR_SUCCESS &&
                  outv.value.propertyBlob.cbBuf == sizeof(blob_data) &&
                  memcmp(outv.value.propertyBlob.pBuf, blob_data, sizeof(blob_data)) == 0,
                  "GetJobNamedPropertyValue valid");
            pFpv((T_PRINT_PROP_VAL *)ro_page); /* must not crash */
            pFpv(&outv);

            DWORD cnt = 0;
            T_PRINT_NAMED_PROP *arr = NULL;
            CHECK(pEjnp(hp, 77, (DWORD *)ro_page, &arr) != ERROR_SUCCESS, "EnumJobNamedProperties RO cnt");
            CHECK(pEjnp(hp, 77, &cnt, &arr) == ERROR_SUCCESS && cnt >= 1 && arr != NULL, "EnumJobNamedProperties valid");
            pFpna(cnt, &arr);
            CHECK(arr == NULL, "FreePrintNamedPropertyArray nulled ptr");
        }

        /* XcvDataW */
        DWORD xneed = 0, xstat = 0;
        CHECK(!XcvDataW(hp, L"MonitorUI", NULL, 0, ro_page, 64, &xneed, &xstat), "XcvDataW RO outData");
        CHECK(!XcvDataW(hp, L"MonitorUI", NULL, 0, buf, 64, (DWORD *)ro_page, &xstat), "XcvDataW RO pcbNeed");
        CHECK(XcvDataW(hp, L"MonitorUI", NULL, 0, buf, 64, &xneed, &xstat) && xstat == ERROR_SUCCESS, "XcvDataW MonitorUI valid");

        ClosePrinter(hp);
    }
    CHECK(!AddMonitorW(NULL, 2, na_page), "AddMonitorW NOACCESS");
    {
        typedef BOOL (WINAPI *apex_t)(LPWSTR, DWORD, LPBYTE, LPWSTR);
        apex_t pApex = (apex_t)GetProcAddress(hws, "AddPortExW");
        CHECK(pApex && !pApex(NULL, 1, na_page, L"Local Port"), "AddPortExW NOACCESS");
    }
    CHECK(!AddPrintProvidorW(NULL, 1, na_page), "AddPrintProvidorW NOACCESS");
    CHECK(!AddPrinterDriverExW(NULL, 2, na_page, 0), "AddPrinterDriverExW NOACCESS");

    /* DEVMODE conversion + AdvancedSetupDialog */
    typedef BOOL (WINAPI *a2w_t)(const void *, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *w2a_t)(const void *, void *, DWORD, DWORD);
    typedef LONG (WINAPI *asd_t)(HWND, HANDLE, void *, void *);
    a2w_t pA2W = (a2w_t)GetProcAddress(hws, "ConvertAnsiDevModeToUnicodeDevmode");
    w2a_t pW2A = (w2a_t)GetProcAddress(hws, "ConvertUnicodeDevModeToAnsiDevmode");
    asd_t pAsd = (asd_t)GetProcAddress(hws, "AdvancedSetupDialog");
    if (pA2W && pW2A && pAsd) {
        DEVMODEA dma;
        DEVMODEW dmw;
        memset(&dma, 0, sizeof(dma));
        memset(&dmw, 0, sizeof(dmw));
        lstrcpynA((char *)dma.dmDeviceName, "TestPrn", CCHDEVICENAME);
        dma.dmSpecVersion = DM_SPECVERSION;
        dma.dmSize = sizeof(DEVMODEA);
        dma.dmFields = DM_COPIES;
        dma.dmCopies = 3;
        CHECK(!pA2W(&dma, ro_page, sizeof(DEVMODEW), 0), "ConvertAnsiDevModeToUnicodeDevmode RO out");
        CHECK(!pA2W(na_page, &dmw, sizeof(DEVMODEW), 0), "ConvertAnsiDevModeToUnicodeDevmode NOACCESS in");
        CHECK(pA2W(&dma, &dmw, sizeof(DEVMODEW), 0) && dmw.dmCopies == 3, "ConvertAnsiDevModeToUnicodeDevmode valid");

        DEVMODEA dma2;
        memset(&dma2, 0, sizeof(dma2));
        CHECK(!pW2A(&dmw, ro_page, sizeof(DEVMODEA), 0), "ConvertUnicodeDevModeToAnsiDevmode RO out");
        CHECK(pW2A(&dmw, &dma2, sizeof(DEVMODEA), 0) && dma2.dmCopies == 3, "ConvertUnicodeDevModeToAnsiDevmode valid");

        CHECK(pAsd(NULL, NULL, na_page, &dma2) == -1, "AdvancedSetupDialog NOACCESS in");
        CHECK(pAsd(NULL, NULL, &dma, ro_page) == -1, "AdvancedSetupDialog RO out");
        memset(&dma2, 0, sizeof(dma2));
        CHECK(pAsd(NULL, NULL, &dma, &dma2) == 1 && dma2.dmCopies == 3, "AdvancedSetupDialog valid");
    }

    /* CreatePrintAsyncNotifyChannel + QueryInterface (non-COMDAT check + RO/NOACCESS) */
    typedef HRESULT (WINAPI *cpanc_t)(LPCWSTR, const GUID *, DWORD, DWORD, void *, void **);
    cpanc_t pCpanc = (cpanc_t)GetProcAddress(hws, "CreatePrintAsyncNotifyChannel");
    if (pCpanc) {
        static const GUID kSchema = { 0x11111111, 0x2222, 0x3333, { 4, 5, 6, 7, 8, 9, 10, 11 } };
        static const GUID kIidUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        void *ch = NULL;
        CHECK(FAILED(pCpanc(L"Microsoft Print to PDF", &kSchema, 0, 0, NULL, (void **)ro_page)), "CreatePrintAsyncNotifyChannel RO out");
        CHECK(FAILED(pCpanc(L"Microsoft Print to PDF", (const GUID *)na_page, 0, 0, NULL, &ch)), "CreatePrintAsyncNotifyChannel NOACCESS guid");
        CHECK(SUCCEEDED(pCpanc(L"Microsoft Print to PDF", &kSchema, 0, 0, NULL, &ch)) && ch != NULL, "CreatePrintAsyncNotifyChannel valid");
        if (ch) {
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG (WINAPI *rel_t)(void *);
            void **vt = *(void ***)ch;
            qi_t qi = (qi_t)vt[0];
            rel_t rel = (rel_t)vt[2];
            void *u = NULL;
            CHECK(qi(ch, &kIidUnk, (void **)ro_page) == E_POINTER, "Channel::QI RO out");
            CHECK(qi(ch, (const GUID *)na_page, &u) == E_INVALIDARG, "Channel::QI NOACCESS iid");
            CHECK(qi(ch, &kIidUnk, &u) == S_OK && u != NULL, "Channel::QI valid");
            if (u) rel(u);
            rel(ch);
        }
    }

    /* spoolss: SplInitializeWinSpoolDrv, CallDrvDevModeConversion, FormatPrinterForRegistryKey */
    typedef BOOL (WINAPI *siwsd_t)(void **);
    typedef BOOL (WINAPI *cdmc_t)(LPCWSTR, LPCWSTR, void *, void **, DWORD *, DWORD, DWORD);
    typedef DWORD (WINAPI *fprk_t)(LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *dfsm_t)(void *);
    siwsd_t pSiwsd = (siwsd_t)GetProcAddress(hss, "SplInitializeWinSpoolDrv");
    cdmc_t  pCdmc  = (cdmc_t)GetProcAddress(hss, "CallDrvDevModeConversion");
    fprk_t  pFprk  = (fprk_t)GetProcAddress(hss, "FormatPrinterForRegistryKey");
    dfsm_t  pDfsm  = (dfsm_t)GetProcAddress(hss, "DllFreeSplMem");
    if (pSiwsd) {
        void *tbl[9];
        CHECK(!pSiwsd((void **)ro_page), "SplInitializeWinSpoolDrv RO");
        CHECK(pSiwsd(tbl) && tbl[0] != NULL, "SplInitializeWinSpoolDrv valid");
    }
    if (pCdmc && pDfsm) {
        void *odm = NULL;
        DWORD osz = 0;
        CHECK(!pCdmc(NULL, L"Microsoft Print to PDF", na_page, &odm, &osz, 0, 0), "CallDrvDevModeConversion NOACCESS in");
        CHECK(!pCdmc(NULL, L"Microsoft Print to PDF", NULL, (void **)ro_page, &osz, 0, 0), "CallDrvDevModeConversion RO out");
        CHECK(pCdmc(NULL, L"Microsoft Print to PDF", NULL, &odm, &osz, 0, 0) && odm && osz == sizeof(DEVMODEW),
              "CallDrvDevModeConversion valid");
        if (odm) pDfsm(odm);
    }
    if (pFprk) {
        WCHAR out[32];
        CHECK(pFprk(L"a\\b", (LPWSTR)ro_page, 32) != ERROR_SUCCESS, "FormatPrinterForRegistryKey RO");
        CHECK(pFprk((LPCWSTR)na_page, out, 32) != ERROR_SUCCESS, "FormatPrinterForRegistryKey NOACCESS");
        CHECK(pFprk(L"a\\b", out, 32) == ERROR_SUCCESS && wcscmp(out, L"a,b") == 0, "FormatPrinterForRegistryKey valid");
    }

    /* winprint: OpenPrintProcessor, GetPrintProcessorCapabilities */
    typedef HANDLE (WINAPI *opp_t)(LPWSTR, void *);
    typedef BOOL (WINAPI *cpp_t)(HANDLE);
    typedef DWORD (WINAPI *gppc_t)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    opp_t  pOpp  = (opp_t)GetProcAddress(hwp, "OpenPrintProcessor");
    cpp_t  pCpp  = (cpp_t)GetProcAddress(hwp, "ClosePrintProcessor");
    gppc_t pGppc = (gppc_t)GetProcAddress(hwp, "GetPrintProcessorCapabilities");
    if (pOpp && pCpp) {
        CHECK(pOpp(L"FILE:", na_page) == NULL, "OpenPrintProcessor NOACCESS");
        T_PP_OPEN_DATA od;
        memset(&od, 0, sizeof(od));
        od.pDatatype = L"RAW";
        HANDLE hpp = pOpp(L"FILE:", &od);
        CHECK(hpp != NULL, "OpenPrintProcessor valid");
        if (hpp) pCpp(hpp);
    }
    if (pGppc) {
        DWORD caps[4] = { 0 };
        DWORD n = 0;
        CHECK(pGppc(L"RAW", 0, ro_page, sizeof(caps), &n) != ERROR_SUCCESS, "GetPrintProcessorCapabilities RO");
        CHECK(pGppc(L"RAW", 0, (LPBYTE)caps, sizeof(caps), &n) == ERROR_SUCCESS && caps[0] == 1, "GetPrintProcessorCapabilities valid");
    }

    /* printui: ConstructPrinterFriendlyName, PrinterPropPageProvider */
    typedef BOOL (WINAPI *cpfn_t)(LPCWSTR, LPWSTR, LPDWORD);
    typedef BOOL (WINAPI *pppp_t)(void *, void *, LPARAM);
    cpfn_t pCpfn = (cpfn_t)GetProcAddress(hui, "ConstructPrinterFriendlyName");
    pppp_t pPppp = (pppp_t)GetProcAddress(hui, "PrinterPropPageProvider");
    if (pCpfn) {
        WCHAR out[64];
        DWORD cch = 64;
        CHECK(!pCpfn(L"MyPrn", (LPWSTR)ro_page, &cch), "ConstructPrinterFriendlyName RO buf");
        CHECK(!pCpfn((LPCWSTR)na_page, out, &cch), "ConstructPrinterFriendlyName NOACCESS src");
        cch = 64;
        CHECK(pCpfn(L"MyPrn", out, &cch) && wcscmp(out, L"MyPrn") == 0, "ConstructPrinterFriendlyName valid");
    }
    if (pPppp) {
        T_SP_PSP_REQ req = { sizeof(T_SP_PSP_REQ), 1, NULL, NULL };
        CHECK(!pPppp(na_page, (void *)test_winspool_schedule_job, 0), "PrinterPropPageProvider NOACCESS");
        CHECK(pPppp(&req, (void *)test_winspool_schedule_job, 0), "PrinterPropPageProvider valid");
    }
}

static void test_crypt32_ext_fault_and_stl(BYTE *ro_page, BYTE *na_page)
{
    HMODULE hc32 = LoadLibraryW(L"crypt32.dll");
    CHECK(hc32 != NULL, "load crypt32.dll");
    if (!hc32) return;

    /* 1. LRU Cache full lifecycle (g_lru_caches, g_lru_entries, c->entries, LruDrain, walk->snap) + RO/NOACCESS */
    typedef BOOL  (WINAPI *clru_t)(void *, void **);
    typedef BOOL  (WINAPI *cent_t)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL  (WINAPI *ins_t)(void *, void *);
    typedef void *(WINAPI *fdat_t)(void *, const CRYPT_DATA_BLOB *, void **);
    typedef void  (WINAPI *walk_t)(void *, BOOL (WINAPI *)(void *, void *), void *);
    typedef DWORD (WINAPI *flsh_t)(void *, DWORD, void *);
    typedef void *(WINAPI *free_t)(void *, DWORD, void *);
    typedef void  (WINAPI *rel_t)(void *);
    clru_t pClru = (clru_t)GetProcAddress(hc32, "I_CryptCreateLruCache");
    cent_t pCent = (cent_t)GetProcAddress(hc32, "I_CryptCreateLruEntry");
    ins_t  pIns  = (ins_t)GetProcAddress(hc32, "I_CryptInsertLruEntry");
    fdat_t pFdat = (fdat_t)GetProcAddress(hc32, "I_CryptFindLruEntryData");
    walk_t pWalk = (walk_t)GetProcAddress(hc32, "I_CryptWalkAllLruCacheEntries");
    flsh_t pFlsh = (flsh_t)GetProcAddress(hc32, "I_CryptFlushLruCache");
    free_t pFree = (free_t)GetProcAddress(hc32, "I_CryptFreeLruCache");
    rel_t  pRel  = (rel_t)GetProcAddress(hc32, "I_CryptReleaseLruEntry");
    if (pClru && pCent && pIns && pFdat && pWalk && pFlsh && pFree && pRel) {
        T_LRU_CONFIG cfg = { 0, NULL, lru_remove_cb, 0, 16 };
        void *cache = NULL;
        CHECK(!pClru(&cfg, (void **)ro_page), "I_CryptCreateLruCache RO out");
        CHECK(!pClru(na_page, &cache), "I_CryptCreateLruCache NOACCESS cfg");
        CHECK(pClru(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache valid");
        if (cache) {
            BYTE k1[4] = { 1, 2, 3, 4 };
            CRYPT_DATA_BLOB b1 = { sizeof(k1), k1 };
            void *e1 = NULL;
            CHECK(!pCent(cache, &b1, (void *)0x1234, (void **)ro_page), "I_CryptCreateLruEntry RO out");
            CHECK(!pCent(cache, (const CRYPT_DATA_BLOB *)na_page, (void *)0x1234, &e1), "I_CryptCreateLruEntry NOACCESS id");
            CHECK(pCent(cache, &b1, (void *)0x1234, &e1) && e1 != NULL, "I_CryptCreateLruEntry valid");
            CHECK(pIns(e1, NULL), "I_CryptInsertLruEntry valid");
            void *ef = NULL;
            CHECK(pFdat(cache, &b1, (void **)ro_page) == NULL, "I_CryptFindLruEntryData RO out");
            CHECK(pFdat(cache, &b1, &ef) == (void *)0x1234 && ef == e1, "I_CryptFindLruEntryData valid");
            if (ef) pRel(ef);
            g_lru_walk_hits = 0;
            pWalk(cache, lru_walk_cb, NULL);
            CHECK(g_lru_walk_hits == 1, "I_CryptWalkAllLruCacheEntries hit 1");
            pRel(e1); /* drop caller ref so Flush drains e1 via intrusive list */
            g_lru_removed = 0;
            pFlsh(cache, 0, NULL);
            CHECK(g_lru_removed == 1, "I_CryptFlushLruCache drained entry");
            /* Insert another entry and drain via FreeLruCache */
            void *e2 = NULL;
            CHECK(pCent(cache, &b1, (void *)0x5678, &e2) && pIns(e2, NULL), "insert e2");
            pRel(e2);
            pFree(cache, 0, NULL);
            CHECK(g_lru_removed == 2, "I_CryptFreeLruCache drained entry");
        }
    }

    /* 2. OSS Global + ASN.1 Module (g_oss_globals, g_asn1_mods, g_asn1_mod_free_slots) */
    typedef DWORD (WINAPI *ioss_t)(ULONG_PTR, DWORD, ULONG_PTR);
    typedef void *(WINAPI *goss_t)(DWORD);
    typedef void  (WINAPI *uoss_t)(DWORD);
    typedef DWORD (WINAPI *iasn_t)(void *, DWORD, void *);
    typedef BOOL  (WINAPI *uasn_t)(DWORD);
    ioss_t pIoss = (ioss_t)GetProcAddress(hc32, "I_CryptInstallOssGlobal");
    goss_t pGoss = (goss_t)GetProcAddress(hc32, "I_CryptGetOssGlobal");
    uoss_t pUoss = (uoss_t)GetProcAddress(hc32, "I_CryptUninstallOssGlobal");
    iasn_t pIasn = (iasn_t)GetProcAddress(hc32, "I_CryptInstallAsn1Module");
    uasn_t pUasn = (uasn_t)GetProcAddress(hc32, "I_CryptUninstallAsn1Module");
    if (pIoss && pGoss && pUoss) {
        DWORD h = pIoss((ULONG_PTR)0xCAFE, 0, 0);
        CHECK(h >= 9 && pGoss(h) == (void *)(ULONG_PTR)0xCAFE, "I_CryptInstall/GetOssGlobal");
        pUoss(h);
    }
    if (pIasn && pUasn) {
        DWORD hm1 = pIasn((void *)(ULONG_PTR)0x1111, 0, NULL);
        CHECK(hm1 > 0 && pUasn(hm1), "I_CryptInstall/UninstallAsn1Module 1");
        DWORD hm2 = pIasn((void *)(ULONG_PTR)0x2222, 0, NULL);
        CHECK(hm2 == hm1 && pUasn(hm2), "I_CryptInstallAsn1Module reused free slot");
    }

    /* 3. Async handle + params (g_async_handles, h->params) + RO/NOACCESS */
    typedef BOOL (WINAPI *cah_t)(DWORD, void **);
    typedef BOOL (WINAPI *sap_t)(void *, const char *, void *, void *);
    typedef BOOL (WINAPI *gap_t)(void *, const char *, void **, void **);
    typedef BOOL (WINAPI *clh_t)(void *);
    cah_t pCah = (cah_t)GetProcAddress(hc32, "CryptCreateAsyncHandle");
    sap_t pSap = (sap_t)GetProcAddress(hc32, "CryptSetAsyncParam");
    gap_t pGap = (gap_t)GetProcAddress(hc32, "CryptGetAsyncParam");
    clh_t pClh = (clh_t)GetProcAddress(hc32, "CryptCloseAsyncHandle");
    if (pCah && pSap && pGap && pClh) {
        void *ha = NULL;
        CHECK(!pCah(0, (void **)ro_page), "CryptCreateAsyncHandle RO out");
        CHECK(pCah(0, &ha) && ha != NULL, "CryptCreateAsyncHandle valid");
        if (ha) {
            CHECK(pSap(ha, "1.2.3.4", (void *)0xBEEF, NULL), "CryptSetAsyncParam add");
            CHECK(pSap(ha, "1.2.3.4", (void *)0xFACE, NULL), "CryptSetAsyncParam replace");
            void *pv = NULL;
            CHECK(!pGap(ha, "1.2.3.4", (void **)ro_page, NULL), "CryptGetAsyncParam RO out");
            CHECK(pGap(ha, "1.2.3.4", &pv, NULL) && pv == (void *)0xFACE, "CryptGetAsyncParam valid");
            CHECK(pClh(ha), "CryptCloseAsyncHandle");
        }
    }

    /* 4. Unordered map inserts (empty bucket_count==1 -> probe >=16) + RO rollback */
    typedef BOOL (WINAPI *oli_t)(const void *, void *, void *, void **, void **);
    typedef void (WINAPI *olr_t)(void *, void *);
    typedef BOOL (WINAPI *idc_t)(ULONG_PTR, DWORD, const void *, DWORD, void *, void **);
    typedef BOOL (WINAPI *udc_t)(void *, DWORD, void *);
    typedef BOOL (WINAPI *rsc_t)(void *, void *, void *, void *, void *);
    typedef BOOL (WINAPI *usc_t)(void *);
    oli_t pOli = (oli_t)GetProcAddress(hc32, "CryptObjectLocatorInitialize");
    olr_t pOlr = (olr_t)GetProcAddress(hc32, "CryptObjectLocatorRelease");
    idc_t pIdc = (idc_t)GetProcAddress(hc32, "CryptInstallDefaultContext");
    udc_t pUdc = (udc_t)GetProcAddress(hc32, "CryptUninstallDefaultContext");
    rsc_t pRsc = (rsc_t)GetProcAddress(hc32, "I_CryptRegisterSmartCardStore");
    usc_t pUsc = (usc_t)GetProcAddress(hc32, "I_CryptUnregisterSmartCardStore");
    if (pOli && pOlr) {
        void *hl = NULL, *ctx = NULL;
        CHECK(!pOli(NULL, NULL, NULL, (void **)ro_page, &ctx), "CryptObjectLocatorInitialize RO");
        CHECK(pOli(NULL, NULL, NULL, &hl, &ctx) && hl != NULL, "CryptObjectLocatorInitialize valid");
        if (hl) pOlr(hl, ctx);
    }
    if (pIdc && pUdc) {
        void *hd = NULL;
        CHECK(!pIdc(1, 1, NULL, 0, NULL, (void **)ro_page), "CryptInstallDefaultContext RO");
        CHECK(pIdc(1, 1, NULL, 0, NULL, &hd) && hd != NULL, "CryptInstallDefaultContext valid");
        if (hd) CHECK(pUdc(hd, 0, NULL), "CryptUninstallDefaultContext valid");
    }
    if (pRsc && pUsc) {
        CHECK(pRsc((void *)0x4321, NULL, NULL, NULL, NULL), "I_CryptRegisterSmartCardStore valid");
        CHECK(pUsc((void *)0x4321), "I_CryptUnregisterSmartCardStore valid");
    }

    /* 5. Key Identifier Properties (Set/Get/Enum/Delete) + RO/NOACCESS */
    BYTE kid_raw[4] = { 0xDE, 0xAD, 0x46, 0x05 };
    CRYPT_HASH_BLOB kid = { sizeof(kid_raw), kid_raw };
    BYTE prop_val[4] = { 0x11, 0x22, 0x33, 0x44 };
    CRYPT_DATA_BLOB pblob = { sizeof(prop_val), prop_val };
    CHECK(!CryptSetKeyIdentifierProperty((const CRYPT_HASH_BLOB *)na_page, 100, 0, NULL, NULL, &pblob),
          "CryptSetKeyIdentifierProperty NOACCESS kid");
    CHECK(!CryptSetKeyIdentifierProperty(&kid, 100, 0, NULL, NULL, na_page),
          "CryptSetKeyIdentifierProperty NOACCESS data");
    CHECK(CryptSetKeyIdentifierProperty(&kid, 100, 0, NULL, NULL, &pblob),
          "CryptSetKeyIdentifierProperty valid");
    DWORD cb = sizeof(prop_val);
    BYTE out_val[8] = { 0 };
    CHECK(!CryptGetKeyIdentifierProperty(&kid, 100, 0, NULL, NULL, ro_page, &cb),
          "CryptGetKeyIdentifierProperty RO data");
    CHECK(!CryptGetKeyIdentifierProperty(&kid, 100, 0, NULL, NULL, out_val, (DWORD *)ro_page),
          "CryptGetKeyIdentifierProperty RO cb");
    cb = sizeof(out_val);
    CHECK(CryptGetKeyIdentifierProperty(&kid, 100, 0, NULL, NULL, out_val, &cb) &&
          cb == sizeof(prop_val) && memcmp(out_val, prop_val, sizeof(prop_val)) == 0,
          "CryptGetKeyIdentifierProperty valid");
    g_kid_enum_hits = 0;
    CHECK(!CryptEnumKeyIdentifierProperties((const CRYPT_HASH_BLOB *)na_page, 100, 0, NULL, NULL, NULL, kid_enum_cb),
          "CryptEnumKeyIdentifierProperties NOACCESS kid");
    CHECK(CryptEnumKeyIdentifierProperties(&kid, 100, 0, NULL, NULL, NULL, kid_enum_cb) && g_kid_enum_hits >= 1,
          "CryptEnumKeyIdentifierProperties valid");
    CHECK(CryptSetKeyIdentifierProperty(&kid, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL),
          "CryptSetKeyIdentifierProperty delete cleanup");

    /* 6. CryptCreateKeyIdentifierFromCSP + I_PFXHMAC + I_CryptGetFileVersion + CertIsWeakHash */
    typedef BOOL (WINAPI *ckic_t)(DWORD, const char *, const void *, DWORD, DWORD, void *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *hmac_t)(const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef BOOL (WINAPI *gfv_t)(const WCHAR *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *iwh_t)(DWORD, const WCHAR *, DWORD, const void *, const FILETIME *, const WCHAR *);
    ckic_t pCkic = (ckic_t)GetProcAddress(hc32, "CryptCreateKeyIdentifierFromCSP");
    hmac_t pHmac = (hmac_t)GetProcAddress(hc32, "I_PFXHMAC");
    gfv_t  pGfv  = (gfv_t)GetProcAddress(hc32, "I_CryptGetFileVersion");
    iwh_t  pIwh  = (iwh_t)GetProcAddress(hc32, "CertIsWeakHash");
    if (pCkic) {
        BYTE h[20] = { 0 };
        DWORD hcb = sizeof(h);
        CHECK(!pCkic(X509_ASN_ENCODING, NULL, na_page, 16, 0, NULL, h, &hcb), "CryptCreateKeyIdentifierFromCSP NOACCESS pv");
        CHECK(!pCkic(X509_ASN_ENCODING, NULL, "abc", 3, 0, NULL, ro_page, &hcb), "CryptCreateKeyIdentifierFromCSP RO hash");
        hcb = sizeof(h);
        CHECK(pCkic(X509_ASN_ENCODING, NULL, "abc", 3, 0, NULL, h, &hcb) && hcb == 20, "CryptCreateKeyIdentifierFromCSP valid");
    }
    if (pHmac) {
        BYTE m[20] = { 0 };
        DWORD mcb = sizeof(m);
        CHECK(!pHmac((const BYTE *)"key", 3, na_page, 4, m, &mcb, 0, 0, 0, 0), "I_PFXHMAC NOACCESS data");
        CHECK(!pHmac((const BYTE *)"key", 3, (const BYTE *)"msg", 3, ro_page, &mcb, 0, 0, 0, 0), "I_PFXHMAC RO mac");
        mcb = sizeof(m);
        CHECK(pHmac((const BYTE *)"key", 3, (const BYTE *)"msg", 3, m, &mcb, 0, 0, 0, 0) && mcb == 20, "I_PFXHMAC valid");
    }
    if (pGfv) {
        DWORD hi = 0, lo = 0;
        CHECK(!pGfv(L"crypt32.dll", (DWORD *)ro_page, &lo), "I_CryptGetFileVersion RO hi");
        CHECK(pGfv(L"crypt32.dll", &hi, &lo) && hi != 0, "I_CryptGetFileVersion valid");
    }
    if (pIwh) {
        CHECK(!pIwh(0, (const WCHAR *)na_page, 0, NULL, NULL, NULL), "CertIsWeakHash NOACCESS");
        CHECK(pIwh(0, L"SHA1", 0, NULL, NULL, NULL), "CertIsWeakHash SHA1");
        CHECK(!pIwh(0, L"SHA256", 0, NULL, NULL, NULL), "CertIsWeakHash SHA256");
    }

    /* 7. CertFindSubjectInSortedCTL / CertCreateCTLEntryFromCertificateContextProperties / CertVerifyCTLUsage / I_PFXDecrypt */
    typedef BOOL (WINAPI *fssc_t)(const CRYPT_DATA_BLOB *, const CTL_CONTEXT *, DWORD, void *, CRYPT_DATA_BLOB *);
    typedef BOOL (WINAPI *cce_t)(const CERT_CONTEXT *, DWORD, const DWORD *, DWORD, void *, CTL_ENTRY *, DWORD *);
    typedef BOOL (WINAPI *pfxd_t)(const char *, const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, const WCHAR *, DWORD);
    fssc_t pFssc = (fssc_t)GetProcAddress(hc32, "CertFindSubjectInSortedCTL");
    cce_t  pCce  = (cce_t)GetProcAddress(hc32, "CertCreateCTLEntryFromCertificateContextProperties");
    pfxd_t pPfxd = (pfxd_t)GetProcAddress(hc32, "I_PFXDecrypt");
    if (pFssc) {
        CHECK(!pFssc((const CRYPT_DATA_BLOB *)na_page, (const CTL_CONTEXT *)na_page, 0, NULL, NULL),
              "CertFindSubjectInSortedCTL NOACCESS");
    }
    if (pCce) {
        BYTE fake_der[4] = { 0x30, 0x02, 0x05, 0x00 };
        CERT_CONTEXT cc;
        memset(&cc, 0, sizeof(cc));
        cc.pbCertEncoded = fake_der;
        cc.cbCertEncoded = sizeof(fake_der);
        BYTE ebuf[sizeof(CTL_ENTRY) + 32];
        DWORD ecb = sizeof(ebuf);
        CHECK(!pCce(&cc, 0, NULL, 0, NULL, (CTL_ENTRY *)ro_page, &ecb),
              "CertCreateCTLEntryFromCertificateContextProperties RO entry");
        ecb = sizeof(ebuf);
        CHECK(pCce(&cc, 0, NULL, 0, NULL, (CTL_ENTRY *)ebuf, &ecb) && ecb == sizeof(CTL_ENTRY) + 20,
              "CertCreateCTLEntryFromCertificateContextProperties valid");
    }
    if (pPfxd) {
        DWORD ocb = 16;
        CHECK(!pPfxd((const char *)na_page, NULL, 0, NULL, 0, ro_page, &ocb, NULL, 0), "I_PFXDecrypt NOACCESS oid");
    }
    CHECK(!CertVerifyCTLUsage(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, na_page, (PCERT_ENHKEY_USAGE)na_page, 0, NULL,
                              (PCTL_VERIFY_USAGE_STATUS)ro_page), "CertVerifyCTLUsage RO/NOACCESS");
}

int main(void)
{
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    test_winspool_schedule_job();
    test_winspool_ext_fault_safety(ro_page, na_page);
    test_crypt32_ext_fault_and_stl(ro_page, na_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_WINSPOOL_C32EXT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_WINSPOOL_C32EXT_1440 OK\n");
    return 0;
}
