/*
 * Regression test for Sweep 124 Wave 4 (S124-OPEN-18..24):
 *   OPEN-18: PdhOpenQueryW/A empty source -> PDH_INVALID_ARGUMENT, missing log file -> PDH_FILE_NOT_FOUND
 *            (while missing parent dir keeps PDH_LOG_FILE_OPEN_ERROR + ERROR_PATH_NOT_FOUND)
 *   OPEN-19: PdhValidatePathW/A/ExW instance on single-instance object -> PDH_CSTATUS_NO_INSTANCE
 *   OPEN-20: PdhMakeCounterPathW/A & PdhParseCounterPathW/A ignore nonzero dwFlags
 *   OPEN-21: DnsValidateName_W/A/UTF8 2nd+ label 63-char off-by-one, 255-octet wire limit, SRV '*' -> 9560
 *   OPEN-22: FCIAddFile typeCompress == 0x000F (tcompBAD) -> erfOper == 2 (QUANTUM stays 5)
 *   OPEN-23: GetExpandedNameW copies input path to out even when file is missing
 *   OPEN-24: QueryServiceStatus zeroes 28B SERVICE_STATUS on ERROR_ACCESS_DENIED
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- OPEN-18, OPEN-19, OPEN-20: pdh.dll ---- */
typedef struct {
    LPWSTR szMachineName;
    LPWSTR szObjectName;
    LPWSTR szInstanceName;
    LPWSTR szParentInstance;
    DWORD  dwInstanceIndex;
    LPWSTR szCounterName;
} PDH_EL_W;

typedef struct {
    LPSTR szMachineName;
    LPSTR szObjectName;
    LPSTR szInstanceName;
    LPSTR szParentInstance;
    DWORD dwInstanceIndex;
    LPSTR szCounterName;
} PDH_EL_A;

static void test_pdh_w4(void)
{
    HMODULE m = LoadLibraryA("pdh.dll");
    CHECK(m != NULL, "LoadLibrary(pdh.dll)");
    if (!m) return;

    typedef LONG (WINAPI *fn_open_w)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_open_a)(LPCSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_close)(HANDLE);
    typedef LONG (WINAPI *fn_val_w)(LPCWSTR);
    typedef LONG (WINAPI *fn_val_a)(LPCSTR);
    typedef LONG (WINAPI *fn_valex_w)(HANDLE, LPCWSTR);
    typedef LONG (WINAPI *fn_make_w)(PDH_EL_W *, LPWSTR, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_make_a)(PDH_EL_A *, LPSTR, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_parse_w)(LPCWSTR, PDH_EL_W *, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_parse_a)(LPCSTR, PDH_EL_A *, DWORD *, DWORD);

    fn_open_w  pOpenW  = (fn_open_w)(void *)GetProcAddress(m, "PdhOpenQueryW");
    fn_open_a  pOpenA  = (fn_open_a)(void *)GetProcAddress(m, "PdhOpenQueryA");
    fn_close   pClose  = (fn_close)(void *)GetProcAddress(m, "PdhCloseQuery");
    fn_val_w   pValW   = (fn_val_w)(void *)GetProcAddress(m, "PdhValidatePathW");
    fn_val_a   pValA   = (fn_val_a)(void *)GetProcAddress(m, "PdhValidatePathA");
    fn_valex_w pValExW = (fn_valex_w)(void *)GetProcAddress(m, "PdhValidatePathExW");
    fn_make_w  pMakeW  = (fn_make_w)(void *)GetProcAddress(m, "PdhMakeCounterPathW");
    fn_make_a  pMakeA  = (fn_make_a)(void *)GetProcAddress(m, "PdhMakeCounterPathA");
    fn_parse_w pParseW = (fn_parse_w)(void *)GetProcAddress(m, "PdhParseCounterPathW");
    fn_parse_a pParseA = (fn_parse_a)(void *)GetProcAddress(m, "PdhParseCounterPathA");

    CHECK(pOpenW && pOpenA && pClose && pValW && pValA && pValExW && pMakeW && pMakeA && pParseW && pParseA,
          "pdh exports resolved");
    if (!(pOpenW && pOpenA && pClose && pValW && pValA && pValExW && pMakeW && pMakeA && pParseW && pParseA))
        return;

    /* OPEN-18: empty data source -> PDH_INVALID_ARGUMENT (0xC0000BBD), handle untouched */
    HANDLE q = NULL;
    LONG st = pOpenW(L"", 42, &q);
    CHECK((DWORD)st == 0xC0000BBDu && q == NULL, "PdhOpenQueryW(L\"\") st=0x%08lx q=%p", (unsigned long)st, q);
    if (q) { pClose(q); q = NULL; }

    st = pOpenA("", 42, &q);
    CHECK((DWORD)st == 0xC0000BBDu && q == NULL, "PdhOpenQueryA(\"\") st=0x%08lx q=%p", (unsigned long)st, q);
    if (q) { pClose(q); q = NULL; }

    /* OPEN-18: missing file in existing dir -> PDH_FILE_NOT_FOUND (0xC0000BD1) */
    st = pOpenW(L"C:\\NoSuchLog_S124_W4.blg", 0, &q);
    CHECK((DWORD)st == 0xC0000BD1u && q == NULL, "PdhOpenQueryW(missing file) st=0x%08lx q=%p", (unsigned long)st, q);

    st = pOpenA("C:\\NoSuchLog_S124_W4.blg", 0, &q);
    CHECK((DWORD)st == 0xC0000BD1u && q == NULL, "PdhOpenQueryA(missing file) st=0x%08lx q=%p", (unsigned long)st, q);

    /* OPEN-18 sibling: missing parent dir keeps PDH_LOG_FILE_OPEN_ERROR (0xC0000BCA) + GLE 3 */
    SetLastError(0);
    st = pOpenW(L"C:\\NoSuchDir_S124_W4\\bad.blg", 0, &q);
    CHECK((DWORD)st == 0xC0000BCAu && GetLastError() == ERROR_PATH_NOT_FOUND && q == NULL,
          "PdhOpenQueryW(missing dir) st=0x%08lx gle=%lu", (unsigned long)st, (unsigned long)GetLastError());

    SetLastError(0);
    st = pOpenA("C:\\NoSuchDir_S124_W4\\bad.blg", 0, &q);
    CHECK((DWORD)st == 0xC0000BCAu && GetLastError() == ERROR_PATH_NOT_FOUND && q == NULL,
          "PdhOpenQueryA(missing dir) st=0x%08lx gle=%lu", (unsigned long)st, (unsigned long)GetLastError());

    /* NULL source still opens realtime query */
    st = pOpenW(NULL, 0, &q);
    CHECK(st == 0 && q != NULL, "PdhOpenQueryW(NULL) st=0x%08lx", (unsigned long)st);
    if (q) CHECK(pClose(q) == 0, "PdhCloseQuery");

    /* OPEN-19: instance on single-instance object -> PDH_CSTATUS_NO_INSTANCE (0x800007D1) */
    st = pValW(L"\\Memory(0)\\Available Bytes");
    CHECK((DWORD)st == 0x800007D1u, "PdhValidatePathW(Memory(0)) st=0x%08lx", (unsigned long)st);
    st = pValA("\\Memory(0)\\Available Bytes");
    CHECK((DWORD)st == 0x800007D1u, "PdhValidatePathA(Memory(0)) st=0x%08lx", (unsigned long)st);
    st = pValExW(NULL, L"\\Memory(0)\\Available Bytes");
    CHECK((DWORD)st == 0x800007D1u, "PdhValidatePathExW(Memory(0)) st=0x%08lx", (unsigned long)st);
    CHECK(pValW(L"\\Memory\\Available Bytes") == 0, "PdhValidatePathW(Memory) valid");
    CHECK((DWORD)pValW(L"\\Memory\\NoSuchCtr_S124") == 0xC0000BB9u, "PdhValidatePathW(missing ctr)");

    /* OPEN-20: PdhMakeCounterPathW/A & PdhParseCounterPathW/A ignore unknown/nonzero dwFlags */
    PDH_EL_W elw;
    memset(&elw, 0, sizeof(elw));
    elw.szObjectName = (LPWSTR)L"Memory";
    elw.szCounterName = (LPWSTR)L"Available Bytes";
    WCHAR wbuf[256];
    DWORD wcch = 256;
    st = pMakeW(&elw, wbuf, &wcch, 4);
    CHECK(st == 0 && wcscmp(wbuf, L"\\Memory\\Available Bytes") == 0,
          "PdhMakeCounterPathW(flags=4) st=0x%08lx", (unsigned long)st);
    wcch = 256;
    st = pMakeW(&elw, wbuf, &wcch, 0x10);
    CHECK(st == 0, "PdhMakeCounterPathW(flags=0x10) st=0x%08lx", (unsigned long)st);

    PDH_EL_A ela;
    memset(&ela, 0, sizeof(ela));
    ela.szObjectName = (LPSTR)"Memory";
    ela.szCounterName = (LPSTR)"Available Bytes";
    char abuf[256];
    DWORD acch = 256;
    st = pMakeA(&ela, abuf, &acch, 4);
    CHECK(st == 0 && strcmp(abuf, "\\Memory\\Available Bytes") == 0,
          "PdhMakeCounterPathA(flags=4) st=0x%08lx", (unsigned long)st);

    BYTE pbuf[1024];
    DWORD psz = sizeof(pbuf);
    st = pParseW(L"\\Memory\\Available Bytes", (PDH_EL_W *)pbuf, &psz, 1);
    CHECK(st == 0 && wcscmp(((PDH_EL_W *)pbuf)->szObjectName, L"Memory") == 0,
          "PdhParseCounterPathW(flags=1) st=0x%08lx", (unsigned long)st);
    psz = sizeof(pbuf);
    st = pParseA("\\Memory\\Available Bytes", (PDH_EL_A *)pbuf, &psz, 1);
    CHECK(st == 0 && strcmp(((PDH_EL_A *)pbuf)->szObjectName, "Memory") == 0,
          "PdhParseCounterPathA(flags=1) st=0x%08lx", (unsigned long)st);
}

/* ---- OPEN-21: dnsapi.dll ---- */
static void test_dnsapi_w4(void)
{
    HMODULE m = LoadLibraryA("dnsapi.dll");
    CHECK(m != NULL, "LoadLibrary(dnsapi.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *fn_val_w)(LPCWSTR, int);
    typedef DWORD (WINAPI *fn_val_a)(LPCSTR, int);
    fn_val_w pValW = (fn_val_w)(void *)GetProcAddress(m, "DnsValidateName_W");
    fn_val_a pValA = (fn_val_a)(void *)GetProcAddress(m, "DnsValidateName_A");
    fn_val_a pValU = (fn_val_a)(void *)GetProcAddress(m, "DnsValidateName_UTF8");
    CHECK(pValW && pValA && pValU, "dnsapi exports resolved");
    if (!(pValW && pValA && pValU)) return;

    WCHAR w63[65], w64[66], w2_63[68], w2_64[69], w3_63[70];
    for (int i = 0; i < 63; i++) w63[i] = L'a';
    w63[63] = 0;
    for (int i = 0; i < 64; i++) w64[i] = L'a';
    w64[64] = 0;

    w2_63[0] = L'a'; w2_63[1] = L'.';
    for (int i = 0; i < 63; i++) w2_63[2 + i] = L'b';
    w2_63[65] = 0;

    w2_64[0] = L'a'; w2_64[1] = L'.';
    for (int i = 0; i < 64; i++) w2_64[2 + i] = L'b';
    w2_64[66] = 0;

    w3_63[0] = L'a'; w3_63[1] = L'.'; w3_63[2] = L'b'; w3_63[3] = L'.';
    for (int i = 0; i < 63; i++) w3_63[4 + i] = L'c';
    w3_63[67] = 0;

    CHECK(pValW(w63, 0) == 0, "63-char 1st label = %lu", (unsigned long)pValW(w63, 0));
    CHECK(pValW(w64, 0) == 123, "64-char 1st label = %lu", (unsigned long)pValW(w64, 0));
    CHECK(pValW(w2_63, 0) == 0, "63-char 2nd label = %lu", (unsigned long)pValW(w2_63, 0));
    CHECK(pValW(w2_64, 0) == 123, "64-char 2nd label = %lu", (unsigned long)pValW(w2_64, 0));
    CHECK(pValW(w3_63, 0) == 0, "63-char 3rd label = %lu", (unsigned long)pValW(w3_63, 0));

    char a2_63[68];
    a2_63[0] = 'a'; a2_63[1] = '.';
    memset(a2_63 + 2, 'b', 63);
    a2_63[65] = 0;
    CHECK(pValA(a2_63, 0) == 0, "DnsValidateName_A 63-char 2nd label = %lu", (unsigned long)pValA(a2_63, 0));
    CHECK(pValU(a2_63, 0) == 0, "DnsValidateName_UTF8 63-char 2nd label = %lu", (unsigned long)pValU(a2_63, 0));

    /* Total wire-length boundaries: 253 no-dot (255 wire) OK, 254 with-dot (255 wire) OK,
     * 254 no-dot (256 wire) 123, 255 no-dot (257 wire) 123, 256 with-dot (257 wire) 123 */
    WCHAR t253[260], t254d[260], t254[260], t255[260], t256[260];
    int pos = 0;
    for (int lbl = 0; lbl < 4; lbl++) {
        int n = (lbl < 3) ? 63 : 61;
        for (int k = 0; k < n; k++) t253[pos++] = (WCHAR)(L'a' + lbl);
        if (lbl < 3) t253[pos++] = L'.';
    }
    t253[pos] = 0; /* 63+1+63+1+63+1+61 = 253 */
    wcscpy(t254d, t253); t254d[253] = L'.'; t254d[254] = 0;
    wcscpy(t254, t253); t254[253] = L'd'; t254[254] = 0;
    wcscpy(t255, t254); t255[254] = L'd'; t255[255] = 0;
    wcscpy(t256, t255); t256[255] = L'.'; t256[256] = 0;

    CHECK(pValW(t253, 0) == 0, "253 no-dot = %lu", (unsigned long)pValW(t253, 0));
    CHECK(pValW(t254d, 0) == 0, "254 with-dot = %lu", (unsigned long)pValW(t254d, 0));
    CHECK(pValW(t254, 0) == 123, "254 no-dot = %lu", (unsigned long)pValW(t254, 0));
    CHECK(pValW(t255, 0) == 123, "255 no-dot = %lu", (unsigned long)pValW(t255, 0));
    CHECK(pValW(t256, 0) == 123, "256 with-dot = %lu", (unsigned long)pValW(t256, 0));

    /* SRV record asterisk check -> DNS_ERROR_INVALID_NAME_CHAR (9560) */
    CHECK(pValW(L"_http._tcp.example.com", 5) == 0, "SRV valid");
    CHECK(pValW(L"http.example.com", 5) == 123, "SRV missing _");
    CHECK(pValW(L"_", 5) == 9556, "SRV bare _");
    CHECK(pValW(L"_a*b.com", 5) == 9560, "SRV asterisk W = %lu", (unsigned long)pValW(L"_a*b.com", 5));
    CHECK(pValA("_a*b.com", 5) == 9560, "SRV asterisk A = %lu", (unsigned long)pValA("_a*b.com", 5));
    CHECK(pValU("_a*b.com", 5) == 9560, "SRV asterisk UTF8 = %lu", (unsigned long)pValU("_a*b.com", 5));
}

/* ---- OPEN-22: cabinet.dll FCIAddFile tcompBAD (0x000F) -> erfOper == 2 ---- */
typedef struct {
    int  erfOper;
    int  erfType;
    BOOL fError;
} ERF_;

typedef struct {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
} CCAB_;

static char g_cab_dir[MAX_PATH];
static int  g_cab_tmp = 0;

static void * __cdecl c_alloc(ULONG cb) { return malloc(cb); }
static void   __cdecl c_free(void *p) { free(p); }
static INT_PTR __cdecl c_open(char *fn, int oflag, int pmode, int *err, void *pv)
{
    (void)pmode; (void)pv;
    DWORD acc = ((oflag & 3) == 0) ? GENERIC_READ : ((oflag & 3) == 1) ? GENERIC_WRITE : (GENERIC_READ | GENERIC_WRITE);
    DWORD disp = (oflag & 0x0100) ? ((oflag & 0x0200) ? CREATE_ALWAYS : OPEN_ALWAYS) : OPEN_EXISTING;
    HANDLE h = CreateFileA(fn, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { *err = (int)GetLastError(); return -1; }
    return (INT_PTR)h;
}
static UINT __cdecl c_read(INT_PTR hf, void *m, UINT cb, int *err, void *pv)
{
    (void)pv; DWORD n = 0;
    if (!ReadFile((HANDLE)hf, m, cb, &n, NULL)) { *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)n;
}
static UINT __cdecl c_write(INT_PTR hf, void *m, UINT cb, int *err, void *pv)
{
    (void)pv; DWORD n = 0;
    if (!WriteFile((HANDLE)hf, m, cb, &n, NULL)) { *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)n;
}
static int __cdecl c_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)hf)) { *err = (int)GetLastError(); return -1; }
    return 0;
}
static LONG __cdecl c_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)pv;
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, (DWORD)seektype);
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { *err = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int __cdecl c_del(char *fn, int *err, void *pv)
{
    (void)pv;
    if (!DeleteFileA(fn)) { *err = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL __cdecl c_temp(char *fn, int cb, void *pv)
{
    (void)pv;
    int n = snprintf(fn, (size_t)cb, "%s\\tmp_%d.cab", g_cab_dir, ++g_cab_tmp);
    return n > 0 && n < cb;
}
static int __cdecl c_placed(CCAB_ *pccab, char *fn, LONG cb, BOOL cont, void *pv)
{
    (void)pccab; (void)fn; (void)cb; (void)cont; (void)pv;
    return 0;
}
static BOOL __cdecl c_nextcab(CCAB_ *pccab, ULONG cbPrev, void *pv)
{
    (void)pccab; (void)cbPrev; (void)pv;
    return TRUE;
}
static LONG __cdecl c_status(UINT type, ULONG cb1, ULONG cb2, void *pv)
{
    (void)type; (void)cb1; (void)cb2; (void)pv;
    return 0;
}
static INT_PTR __cdecl c_openinfo(char *fn, USHORT *pdate, USHORT *ptime, USHORT *pattribs, int *err, void *pv)
{
    *pdate = 0x5821; *ptime = 0; *pattribs = 0x20;
    return c_open(fn, 0, 0, err, pv);
}

static void test_cabinet_w4(const char *tmp_dir)
{
    HMODULE m = LoadLibraryA("cabinet.dll");
    CHECK(m != NULL, "LoadLibrary(cabinet.dll)");
    if (!m) return;

    typedef void *(__cdecl *fn_fci_create)(ERF_ *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, CCAB_ *, void *);
    typedef BOOL  (__cdecl *fn_fci_add)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
    typedef BOOL  (__cdecl *fn_fci_flush)(void *, BOOL, void *, void *);
    typedef BOOL  (__cdecl *fn_fci_destroy)(void *);

    fn_fci_create  pCreate  = (fn_fci_create)(void *)GetProcAddress(m, "FCICreate");
    fn_fci_add     pAdd     = (fn_fci_add)(void *)GetProcAddress(m, "FCIAddFile");
    fn_fci_flush   pFlush   = (fn_fci_flush)(void *)GetProcAddress(m, "FCIFlushCabinet");
    fn_fci_destroy pDestroy = (fn_fci_destroy)(void *)GetProcAddress(m, "FCIDestroy");
    CHECK(pCreate && pAdd && pFlush && pDestroy, "cabinet FCI exports resolved");
    if (!(pCreate && pAdd && pFlush && pDestroy)) return;

    snprintf(g_cab_dir, sizeof(g_cab_dir), "%s", tmp_dir);
    char src1[MAX_PATH];
    snprintf(src1, sizeof(src1), "%s\\f1.txt", tmp_dir);
    HANDLE h = CreateFileA(src1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create f1.txt");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, "Hello CAB plain!", 16, &nw, NULL);
        CloseHandle(h);
    }

    CCAB_ ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 0x7FFFFFFFu;
    ccab.cbFolderThresh = 0x7FFFFFFFu;
    ccab.iCab = 1;
    ccab.iDisk = 1;
    snprintf(ccab.szDisk, sizeof(ccab.szDisk), "DISK1");
    snprintf(ccab.szCab, sizeof(ccab.szCab), "s124_w4.cab");
    snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", tmp_dir);

    ERF_ erf;
    memset(&erf, 0, sizeof(erf));
    void *hfci = pCreate(&erf, (void *)c_placed, (void *)c_alloc, (void *)c_free,
                         (void *)c_open, (void *)c_read, (void *)c_write,
                         (void *)c_close, (void *)c_seek, (void *)c_del,
                         (void *)c_temp, &ccab, NULL);
    CHECK(hfci != NULL && !erf.fError, "FCICreate");
    if (!hfci) return;

    CHECK(pAdd(hfci, src1, (char *)"f1.txt", FALSE, (void *)c_nextcab, (void *)c_status, (void *)c_openinfo, 0),
          "FCIAddFile(NONE)");
    CHECK(pAdd(hfci, src1, (char *)"f2.txt", FALSE, (void *)c_nextcab, (void *)c_status, (void *)c_openinfo, 1),
          "FCIAddFile(MSZIP)");

    /* OPEN-22: typeCompress = 0x000F (tcompBAD) -> FALSE, erfOper == 2 */
    memset(&erf, 0, sizeof(erf));
    BOOL ok_bad = pAdd(hfci, src1, (char *)"f3.txt", FALSE, (void *)c_nextcab, (void *)c_status, (void *)c_openinfo, 0x000F);
    CHECK(!ok_bad && erf.fError && erf.erfOper == 2,
          "FCIAddFile(0x000F tcompBAD) ok=%d fError=%d oper=%d", ok_bad, erf.fError, erf.erfOper);

    /* Keep tcompTYPE_QUANTUM (0x0002) -> erfOper == 5 (FCIERR_BAD_COMPR_TYPE) */
    memset(&erf, 0, sizeof(erf));
    BOOL ok_q = pAdd(hfci, src1, (char *)"f4.txt", FALSE, (void *)c_nextcab, (void *)c_status, (void *)c_openinfo, 0x0002);
    CHECK(!ok_q && erf.fError && erf.erfOper == 5,
          "FCIAddFile(0x0002 QUANTUM) ok=%d fError=%d oper=%d", ok_q, erf.fError, erf.erfOper);

    CHECK(pFlush(hfci, FALSE, (void *)c_nextcab, (void *)c_status), "FCIFlushCabinet");
    CHECK(pDestroy(hfci), "FCIDestroy");

    char cab_path[MAX_PATH];
    snprintf(cab_path, sizeof(cab_path), "%s\\s124_w4.cab", tmp_dir);
    DeleteFileA(cab_path);
    DeleteFileA(src1);
}

/* ---- OPEN-23: lz32.dll GetExpandedNameW copies input on missing file ---- */
static void test_lzexpand_w4(const char *tmp_dir)
{
    HMODULE m = LoadLibraryA("lz32.dll");
    CHECK(m != NULL, "LoadLibrary(lz32.dll)");
    if (!m) return;

    typedef INT (WINAPI *fn_gew)(LPWSTR, LPWSTR);
    typedef INT (WINAPI *fn_gea)(LPSTR, LPSTR);
    fn_gew pGeW = (fn_gew)(void *)GetProcAddress(m, "GetExpandedNameW");
    fn_gea pGeA = (fn_gea)(void *)GetProcAddress(m, "GetExpandedNameA");
    CHECK(pGeW && pGeA, "lz32 exports resolved");
    if (!(pGeW && pGeA)) return;

    WCHAR wdir[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, tmp_dir, -1, wdir, MAX_PATH);

    WCHAR pk_path[MAX_PATH], pl_path[MAX_PATH], ms_path[MAX_PATH];
    _snwprintf(pk_path, MAX_PATH, L"%ls\\foo.tx_", wdir);
    _snwprintf(pl_path, MAX_PATH, L"%ls\\plain.txt", wdir);
    _snwprintf(ms_path, MAX_PATH, L"%ls\\nope.tx_", wdir);

    static const unsigned char szdd[20] = {
        'S','Z','D','D', 0x88, 0xF0, 0x27, 0x33, 'A', 't', 5, 0, 0, 0, 0x1F, 'H','E','L','L','O'
    };
    HANDLE h = CreateFileW(pk_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create foo.tx_");
    if (h != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(h, szdd, sizeof(szdd), &nw, NULL); CloseHandle(h); }
    h = CreateFileW(pl_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create plain.txt");
    if (h != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(h, "PLAIN", 5, &nw, NULL); CloseHandle(h); }

    WCHAR outw[MAX_PATH];
    wcscpy(outw, L"KEEP");
    INT r_pk = pGeW(pk_path, outw);
    const WCHAR *bn = wcsrchr(outw, L'\\');
    CHECK(r_pk == 0 && bn && (wcscmp(bn + 1, L"foo.txT") == 0 || wcscmp(bn + 1, L"foo.txt") == 0),
          "GetExpandedNameW(szdd) r=%d out=%ls", r_pk, bn ? bn + 1 : outw);

    wcscpy(outw, L"KEEP");
    INT r_pl = pGeW(pl_path, outw);
    CHECK(r_pl == 0 && wcscmp(outw, pl_path) == 0, "GetExpandedNameW(plain) r=%d", r_pl);

    /* OPEN-23: missing file still returns 0 AND copies input path into out */
    wcscpy(outw, L"KEEP");
    INT r_ms = pGeW(ms_path, outw);
    CHECK(r_ms == 0 && wcscmp(outw, L"KEEP") != 0 && wcscmp(outw, ms_path) == 0,
          "GetExpandedNameW(missing) r=%d out=%ls", r_ms, outw);

    /* Empty string returns 0 and writes L"" */
    wcscpy(outw, L"KEEP");
    SetLastError(0);
    INT r_emp = pGeW((LPWSTR)L"", outw);
    CHECK(r_emp == 0 && outw[0] == 0 && GetLastError() == ERROR_INVALID_DATA,
          "GetExpandedNameW(empty) r=%d out0=%u gle=%lu", r_emp, (unsigned)outw[0], (unsigned long)GetLastError());

    /* GetExpandedNameA on missing file still returns LZERROR_BADVALUE (-7) */
    char ms_a[MAX_PATH], out_a[MAX_PATH];
    snprintf(ms_a, sizeof(ms_a), "%s\\nope.tx_", tmp_dir);
    strcpy(out_a, "KEEP");
    INT ra_ms = pGeA(ms_a, out_a);
    CHECK(ra_ms == -7 && strcmp(out_a, "KEEP") == 0, "GetExpandedNameA(missing) r=%d", ra_ms);

    DeleteFileW(pk_path);
    DeleteFileW(pl_path);
}

/* ---- OPEN-24: services.cpp QueryServiceStatus zeroes SERVICE_STATUS on ACCESS_DENIED ---- */
static void test_services_w4(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;

    SC_HANDLE hSt = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
    SC_HANDLE hCfg = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_CONFIG);
    CHECK(hSt != NULL && hCfg != NULL, "OpenServiceW(EventLog) st=%p cfg=%p", hSt, hCfg);
    if (hSt && hCfg) {
        SERVICE_STATUS ss;
        memset(&ss, 0xAA, sizeof(ss));
        CHECK(QueryServiceStatus(hSt, &ss) && ss.dwServiceType != 0 && ss.dwCurrentState >= 1 && ss.dwCurrentState <= 7,
              "QueryServiceStatus(hSt) type=%lu state=%lu", (unsigned long)ss.dwServiceType, (unsigned long)ss.dwCurrentState);
        DWORD prev_state = ss.dwCurrentState;

        /* Invalid handle does not crash */
        SetLastError(0);
        CHECK(!QueryServiceStatus(scm, &ss) && GetLastError() == ERROR_INVALID_HANDLE,
              "QueryServiceStatus(scm) gle=%lu", (unsigned long)GetLastError());

        /* OPEN-24: missing SERVICE_QUERY_STATUS right -> FALSE, ERROR_ACCESS_DENIED (5),
         * AND all 28 bytes of SERVICE_STATUS are zeroed by RPC [out] marshaling */
        SetLastError(0);
        BOOL ok_acc = QueryServiceStatus(hCfg, &ss);
        DWORD gle_acc = GetLastError();
        static const SERVICE_STATUS zero_ss = { 0 };
        CHECK(!ok_acc && gle_acc == ERROR_ACCESS_DENIED && memcmp(&ss, &zero_ss, sizeof(ss)) == 0,
              "QueryServiceStatus(hCfg) ok=%d gle=%lu state=%lu (prev=%lu)",
              ok_acc, (unsigned long)gle_acc, (unsigned long)ss.dwCurrentState, (unsigned long)prev_state);

        SERVICE_STATUS_PROCESS ssp;
        memset(&ssp, 0, sizeof(ssp));
        DWORD need = 0;
        CHECK(QueryServiceStatusEx(hSt, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &need) &&
              need == sizeof(ssp) && ssp.dwCurrentState == prev_state && ssp.dwCurrentState != ss.dwCurrentState,
              "QueryServiceStatusEx(hSt) need=%lu ssp=%lu ss=%lu",
              (unsigned long)need, (unsigned long)ssp.dwCurrentState, (unsigned long)ss.dwCurrentState);
    }
    if (hCfg) CloseServiceHandle(hCfg);
    if (hSt) CloseServiceHandle(hSt);
    CloseServiceHandle(scm);
}

int main(void)
{
    char tmp_root[MAX_PATH], tmp_dir[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH - 40, tmp_root);
    if (!n || n >= MAX_PATH - 40) strcpy(tmp_root, ".\\");
    snprintf(tmp_dir, sizeof(tmp_dir), "%ss124w4_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(tmp_dir, NULL);

    test_pdh_w4();
    test_dnsapi_w4();
    test_cabinet_w4(tmp_dir);
    test_lzexpand_w4(tmp_dir);
    test_services_w4();

    RemoveDirectoryA(tmp_dir);

    if (g_fail) {
        fprintf(stderr, "TEST_S124_W4_PDH_DNS_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_S124_W4_PDH_DNS_1440 OK (%d passed)\n", g_pass);
    return 0;
}
