/*
 * Regression tests for P1 Unimplemented Stubs Wave 8:
 *   1. pdh.cpp (S56 P1 #38): PdhSetCounterValue, PdhResetRelogCounterValues, PdhWriteRelogSample, PdhRelogA/W
 *   2. winspool_ext.cpp (S56 P1 #39): Set/Get/Enum/DeleteJobNamedProperty, CreatePrintAsyncNotifyChannel /
 *      RegisterForPrintAsyncNotifications, spoolss CallDrvDevModeConversion & GetJobAttributes
 *   3. eat_grouped_sat.cpp (S56 P1 #40): CredBackupCredentials / CredRestoreCredentials,
 *      LocalGetConditionForString / LocalGetStringForCondition, I_ScQueryServiceConfig,
 *      SetCredentialsAttributesA/W & ChangeAccountPasswordA/W forwarding
 *   4. msisip.cpp (S56 P1 #41): MsiSIPCreateIndirectData, MsiSIPVerifyIndirectData,
 *      MsiSIPPutSignedDataMsg, MsiSIPGetSignedDataMsg, MsiSIPRemoveSignedDataMsg
 *   5. propsys.cpp (S34 P1 #32): MemoryPropertyStore IPersistStream (IsDirty/GetSizeMax/Save/Load),
 *      PropVariantToWinRTPropertyValue & WinRTPropertyValueToPropVariant
 *   6. msxml.cpp (S34 P1 #33): IDispatchEx (GetNextDispID/GetMemberName/GetMemberProperties),
 *      XslProcessor::setStartMode, addParameter (namespaced + node/node-list), addObject (IDispatch)
 *   7. taskschd.cpp (S34 P1 #34): IEventTrigger::get_ValueQueries/put_ValueQueries (+ XML round-trip),
 *      IRegisteredTask::GetRunTimes > 100,000 cap removal
 *   8. taskschd_engine.cpp (S34 P1 #35): TASK_ACTION_SHOW_MESSAGE & TASK_ACTION_COM_HANDLER execution
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <oleauto.h>
#include <objbase.h>
#include <wincred.h>
#include <winsvc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef DISPID_STARTENUM
#define DISPID_STARTENUM ((DISPID)-1)
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =====================================================================
 * 1. PDH: PdhSetCounterValue, PdhWriteRelogSample, PdhRelogA/W
 * ===================================================================== */
typedef LONG PDH_STATUS_T;
typedef struct {
    DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} PDH_RAW_COUNTER_T;
typedef struct {
    DWORD CStatus;
    union {
        LONG longValue;
        double doubleValue;
        LONGLONG largeValue;
        LPCSTR AnsiStringValue;
        LPCWSTR WideStringValue;
    };
} PDH_FMT_COUNTERVALUE_T;
typedef struct {
    LONGLONG StartTime;
    LONGLONG EndTime;
    DWORD SampleCount;
} PDH_TIME_INFO_T;
typedef struct {
    union {
        LPCSTR strLog;
        HANDLE hLog;
    };
    DWORD dwFileFormat;
    DWORD dwFlags;
    DWORD dwMaxSize;
    DWORD dwDefaultLogType;
    PDH_TIME_INFO_T TimeInfo;
    LPCSTR strCaption;
    DWORD dwStatus;
    DWORD dwReserved;
    HANDLE hQuery;
} PDH_RELOG_INFO_A_T;
typedef struct {
    union {
        LPCWSTR strLog;
        HANDLE hLog;
    };
    DWORD dwFileFormat;
    DWORD dwFlags;
    DWORD dwMaxSize;
    DWORD dwDefaultLogType;
    PDH_TIME_INFO_T TimeInfo;
    LPCWSTR strCaption;
    DWORD dwStatus;
    DWORD dwReserved;
    HANDLE hQuery;
} PDH_RELOG_INFO_W_T;

static void test_pdh(const WCHAR *tmp_dir)
{
    HMODULE m = LoadLibraryA("pdh.dll");
    CHECK(m != NULL, "LoadLibrary pdh.dll");
    if (!m) return;

    typedef PDH_STATUS_T (WINAPI *open_q_fn)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef PDH_STATUS_T (WINAPI *close_q_fn)(HANDLE);
    typedef PDH_STATUS_T (WINAPI *add_c_fn)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef PDH_STATUS_T (WINAPI *set_cv_fn)(HANDLE, const PDH_RAW_COUNTER_T *, DWORD);
    typedef VOID (WINAPI *reset_cv_fn)(HANDLE);
    typedef PDH_STATUS_T (WINAPI *get_raw_fn)(HANDLE, DWORD *, PDH_RAW_COUNTER_T *);
    typedef PDH_STATUS_T (WINAPI *get_fmt_fn)(HANDLE, DWORD, DWORD *, PDH_FMT_COUNTERVALUE_T *);
    typedef PDH_STATUS_T (WINAPI *open_log_w_fn)(LPCWSTR, DWORD, DWORD *, HANDLE, DWORD, LPCWSTR, HANDLE *);
    typedef PDH_STATUS_T (WINAPI *close_log_fn)(HANDLE, DWORD);
    typedef PDH_STATUS_T (WINAPI *write_relog_fn)(HANDLE, HANDLE, LONGLONG *);
    typedef PDH_STATUS_T (WINAPI *relog_w_fn)(HANDLE, PDH_RELOG_INFO_W_T *);
    typedef PDH_STATUS_T (WINAPI *relog_a_fn)(HANDLE, PDH_RELOG_INFO_A_T *);

    open_q_fn pOpenQ = (open_q_fn)(void *)GetProcAddress(m, "PdhOpenQueryW");
    close_q_fn pCloseQ = (close_q_fn)(void *)GetProcAddress(m, "PdhCloseQuery");
    add_c_fn pAddC = (add_c_fn)(void *)GetProcAddress(m, "PdhAddCounterW");
    set_cv_fn pSetCV = (set_cv_fn)(void *)GetProcAddress(m, "PdhSetCounterValue");
    reset_cv_fn pResetCV = (reset_cv_fn)(void *)GetProcAddress(m, "PdhResetRelogCounterValues");
    get_raw_fn pGetRaw = (get_raw_fn)(void *)GetProcAddress(m, "PdhGetRawCounterValue");
    get_fmt_fn pGetFmt = (get_fmt_fn)(void *)GetProcAddress(m, "PdhGetFormattedCounterValue");
    open_log_w_fn pOpenLogW = (open_log_w_fn)(void *)GetProcAddress(m, "PdhOpenLogW");
    close_log_fn pCloseLog = (close_log_fn)(void *)GetProcAddress(m, "PdhCloseLog");
    write_relog_fn pWriteRelog = (write_relog_fn)(void *)GetProcAddress(m, "PdhWriteRelogSample");
    relog_w_fn pRelogW = (relog_w_fn)(void *)GetProcAddress(m, "PdhRelogW");
    relog_a_fn pRelogA = (relog_a_fn)(void *)GetProcAddress(m, "PdhRelogA");

    CHECK(pOpenQ && pCloseQ && pAddC && pSetCV && pResetCV && pGetRaw && pGetFmt &&
          pOpenLogW && pCloseLog && pWriteRelog && pRelogW && pRelogA, "pdh exports resolved");
    if (!pOpenQ || !pSetCV || !pWriteRelog || !pRelogW || !pRelogA) return;

    HANDLE hq = NULL, hc = NULL;
    CHECK(pOpenQ(NULL, 0, &hq) == 0 && hq, "PdhOpenQueryW");
    CHECK(pAddC(hq, L"\\Memory\\Available Bytes", 0, &hc) == 0 && hc, "PdhAddCounterW");

    PDH_RAW_COUNTER_T inj = {0};
    inj.CStatus = 0;
    inj.TimeStamp.dwLowDateTime = 0x12345678u;
    inj.TimeStamp.dwHighDateTime = 0x01DB0000u;
    inj.FirstValue = 42424242LL;
    inj.SecondValue = 99LL;
    inj.MultiCount = 3;
    CHECK(pSetCV(hc, &inj, 0) == 0, "PdhSetCounterValue");

    PDH_RAW_COUNTER_T got_raw = {0};
    DWORD ctype = 0;
    CHECK(pGetRaw(hc, &ctype, &got_raw) == 0, "PdhGetRawCounterValue");
    CHECK(got_raw.FirstValue == 42424242LL && got_raw.SecondValue == 99LL &&
          got_raw.MultiCount == 3 && got_raw.TimeStamp.dwLowDateTime == 0x12345678u,
          "PdhSetCounterValue stored raw value (got=%lld)", (long long)got_raw.FirstValue);

    PDH_FMT_COUNTERVALUE_T got_fmt = {0};
    CHECK(pGetFmt(hc, 0x00000400 /* PDH_FMT_LARGE */, &ctype, &got_fmt) == 0 &&
          got_fmt.largeValue == 42424242LL,
          "PdhGetFormattedCounterValue reflects injected value (got=%lld)", (long long)got_fmt.largeValue);

    /* Write relog samples to a CSV log file */
    WCHAR csv_in[MAX_PATH], tsv_out[MAX_PATH], csv_out[MAX_PATH];
    swprintf(csv_in, MAX_PATH, L"%ls\\pdh_in.csv", tmp_dir);
    swprintf(tsv_out, MAX_PATH, L"%ls\\pdh_out.tsv", tmp_dir);
    swprintf(csv_out, MAX_PATH, L"%ls\\pdh_out_a.csv", tmp_dir);

    DWORD log_type = 1 /* PDH_LOG_TYPE_CSV */;
    HANDLE hlog = NULL;
    CHECK(pOpenLogW(csv_in, 0x00020002 /* WRITE|CREATE_ALWAYS */, &log_type, hq, 0, NULL, &hlog) == 0 && hlog,
          "PdhOpenLogW create CSV");
    LONGLONG ts1 = 0x01DB000010000000LL, ts2 = 0x01DB000020000000LL;
    CHECK(pWriteRelog(hlog, hq, &ts1) == 0, "PdhWriteRelogSample #1");
    inj.FirstValue = 84848484LL;
    CHECK(pSetCV(hc, &inj, 0) == 0, "PdhSetCounterValue #2");
    CHECK(pWriteRelog(hlog, hq, &ts2) == 0, "PdhWriteRelogSample #2");
    CHECK(pCloseLog(hlog, 0) == 0, "PdhCloseLog write");

    /* Verify CSV file exists and has both values */
    HANDLE hf = CreateFileW(csv_in, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "pdh_in.csv exists on disk");
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[4096] = {0};
        DWORD rd = 0;
        ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL);
        CloseHandle(hf);
        CHECK(rd > 20 && strstr(buf, "42424242") && strstr(buf, "84848484"),
              "pdh_in.csv contains written samples (rd=%lu)", (unsigned long)rd);
    }

    /* Open CSV for read and relog to TSV via PdhRelogW */
    DWORD rd_type = 1;
    HANDLE hlog_in = NULL;
    CHECK(pOpenLogW(csv_in, 0x00010004 /* READ|OPEN_EXISTING */, &rd_type, NULL, 0, NULL, &hlog_in) == 0 && hlog_in,
          "PdhOpenLogW read CSV");
    PDH_RELOG_INFO_W_T riw = {0};
    riw.strLog = tsv_out;
    riw.dwFileFormat = 2 /* PDH_LOG_TYPE_TSV */;
    riw.dwFlags = 0x00020002;
    /* Win11 26100: PdhRelogW requires a valid hQuery in PDH_RELOG_INFO_W */
    CHECK(pRelogW(hlog_in, &riw) == (PDH_STATUS_T)0xC0000BBCu, "PdhRelogW(hQuery=NULL) -> PDH_INVALID_HANDLE");
    riw.hQuery = hq;
    CHECK(pRelogW(hlog_in, &riw) == 0, "PdhRelogW CSV->TSV");
    CHECK(riw.TimeInfo.SampleCount >= 2, "PdhRelogW SampleCount >= 2 (got=%lu)", (unsigned long)riw.TimeInfo.SampleCount);
    if (riw.hLog) pCloseLog(riw.hLog, 0);

    hf = CreateFileW(tsv_out, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "pdh_out.tsv created by PdhRelogW");
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[4096] = {0};
        DWORD rd = 0;
        ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL);
        CloseHandle(hf);
        CHECK(rd > 20 && strchr(buf, '\t') && strstr(buf, "42424242") && strstr(buf, "84848484"),
              "pdh_out.tsv has tab-separated samples");
    }

    /* Also test PdhRelogA and verify blank lines in CSV are not counted as samples (R1 #11) */
    {
        WCHAR blank_csv[MAX_PATH], blank_out[MAX_PATH];
        swprintf(blank_csv, MAX_PATH, L"%ls\\pdh_blank.csv", tmp_dir);
        swprintf(blank_out, MAX_PATH, L"%ls\\pdh_blank_out.csv", tmp_dir);
        HANDLE bh = CreateFileW(blank_csv, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (bh != INVALID_HANDLE_VALUE) {
            const char *txt = "\"(PDH-CSV 4.0)\",\"\\C\\1\"\r\n\r\n\"01/01/2026 00:00:00.000\",\"11\"\r\n\r\n\"01/01/2026 00:00:01.000\",\"22\"\r\n\r\n";
            DWORD wr = 0;
            WriteFile(bh, txt, (DWORD)strlen(txt), &wr, NULL);
            CloseHandle(bh);
        }
        DWORD bt = 1; HANDLE hbl = NULL;
        CHECK(pOpenLogW(blank_csv, 0x00010004, &bt, NULL, 0, NULL, &hbl) == 0 && hbl, "PdhOpenLogW blank-line CSV");
        if (hbl) {
            PDH_RELOG_INFO_W_T rib = {0};
            rib.strLog = blank_out; rib.dwFileFormat = 1; rib.dwFlags = 0x00020002; rib.hQuery = hq;
            CHECK(pRelogW(hbl, &rib) == 0 && rib.TimeInfo.SampleCount == 2,
                  "PdhRelogW skips blank lines (SampleCount=%lu)", (unsigned long)rib.TimeInfo.SampleCount);
            if (rib.hLog) pCloseLog(rib.hLog, 0);
            pCloseLog(hbl, 0);
        }
        DeleteFileW(blank_csv);
        DeleteFileW(blank_out);
    }
    char csv_out_a[MAX_PATH] = {0};
    WideCharToMultiByte(CP_ACP, 0, csv_out, -1, csv_out_a, MAX_PATH, NULL, NULL);
    PDH_RELOG_INFO_A_T ria = {0};
    ria.strLog = csv_out_a;
    ria.dwFileFormat = 1 /* CSV */;
    ria.dwFlags = 0x00020002;
    ria.hQuery = hq;
    CHECK(pRelogA(hlog_in, &ria) == 0, "PdhRelogA CSV->CSV");
    if (ria.hLog) pCloseLog(ria.hLog, 0);
    pCloseLog(hlog_in, 0);

    /* Reset relog counter values (returns void on Win11 26100) */
    pResetCV(hq);
    CHECK(1, "PdhResetRelogCounterValues");
    pCloseQ(hq);
    DeleteFileW(csv_in);
    DeleteFileW(tsv_out);
    DeleteFileW(csv_out);
}

/* =====================================================================
 * 2. Winspool / Spoolss: JobNamedProperty, PrintAsyncNotify, CallDrvDevModeConversion, GetJobAttributes
 * ===================================================================== */
typedef enum {
    kPropString = 1,
    kPropInt32 = 2,
    kPropInt64 = 3,
    kPropByte = 4,
    kPropBuffer = 10
} EPrintPropType_T;

typedef struct {
    EPrintPropType_T ePropertyType;
    union {
        BYTE propertyByte;
        LPWSTR propertyString;
        LONG propertyInt32;
        LONGLONG propertyInt64;
        struct {
            DWORD cbBuf;
            LPVOID pBuf;
        } propertyBlob;
    } value;
} PrintPropVal_T;

typedef struct {
    LPWSTR propertyName;
    PrintPropVal_T propertyValue;
} PrintNamedProp_T;

static const GUID IID_IPrintAsyncNotifyChannel_T    = { 0x4a5031b1, 0x1f3f, 0x4db0, { 0xa4, 0x62, 0x45, 0x30, 0xed, 0x8b, 0x04, 0x51 } };
static const GUID IID_IPrintAsyncNotifyCallback_T   = { 0x7def34c1, 0x9d92, 0x4c99, { 0xb3, 0xb3, 0xdb, 0x94, 0xa9, 0xd4, 0x19, 0x1b } };
static const GUID IID_IPrintAsyncNotifyDataObject_T = { 0x77cf513e, 0x5d49, 0x4789, { 0x9f, 0x30, 0xd0, 0x82, 0x2b, 0x33, 0x5c, 0x0d } };
static const GUID TEST_NOTIFY_SCHEMA                = { 0x12345678, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };

typedef struct IPrintAsyncNotifyDataObject_T IPrintAsyncNotifyDataObject_T;
typedef struct IPrintAsyncNotifyChannel_T IPrintAsyncNotifyChannel_T;
typedef struct IPrintAsyncNotifyCallback_T IPrintAsyncNotifyCallback_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPrintAsyncNotifyDataObject_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPrintAsyncNotifyDataObject_T *);
    ULONG   (WINAPI *Release)(IPrintAsyncNotifyDataObject_T *);
    HRESULT (WINAPI *AcquireData)(IPrintAsyncNotifyDataObject_T *, BYTE **, ULONG *, GUID **);
    HRESULT (WINAPI *ReleaseData)(IPrintAsyncNotifyDataObject_T *);
} DataObjVtbl_T;
struct IPrintAsyncNotifyDataObject_T { const DataObjVtbl_T *lpVtbl; LONG refs; BYTE payload[32]; ULONG len; GUID schema; };

static HRESULT WINAPI dobj_qi(IPrintAsyncNotifyDataObject_T *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPrintAsyncNotifyDataObject_T)) { s->refs++; *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dobj_ar(IPrintAsyncNotifyDataObject_T *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dobj_rl(IPrintAsyncNotifyDataObject_T *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dobj_acq(IPrintAsyncNotifyDataObject_T *s, BYTE **d, ULONG *n, GUID **t) {
    if (d) *d = s->payload;
    if (n) *n = s->len;
    if (t) *t = &s->schema;
    return S_OK;
}
static HRESULT WINAPI dobj_rel(IPrintAsyncNotifyDataObject_T *s) { (void)s; return S_OK; }
static const DataObjVtbl_T g_dobj_vtbl = { dobj_qi, dobj_ar, dobj_rl, dobj_acq, dobj_rel };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPrintAsyncNotifyChannel_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPrintAsyncNotifyChannel_T *);
    ULONG   (WINAPI *Release)(IPrintAsyncNotifyChannel_T *);
    HRESULT (WINAPI *SendNotification)(IPrintAsyncNotifyChannel_T *, IPrintAsyncNotifyDataObject_T *);
    HRESULT (WINAPI *CloseChannel)(IPrintAsyncNotifyChannel_T *, IPrintAsyncNotifyDataObject_T *);
} ChannelVtbl_T;
struct IPrintAsyncNotifyChannel_T { const ChannelVtbl_T *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPrintAsyncNotifyCallback_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPrintAsyncNotifyCallback_T *);
    ULONG   (WINAPI *Release)(IPrintAsyncNotifyCallback_T *);
    HRESULT (WINAPI *OnEventNotify)(IPrintAsyncNotifyCallback_T *, IPrintAsyncNotifyChannel_T *, IPrintAsyncNotifyDataObject_T *);
    HRESULT (WINAPI *ChannelClosed)(IPrintAsyncNotifyCallback_T *, IPrintAsyncNotifyChannel_T *, IPrintAsyncNotifyDataObject_T *);
} CallbackVtbl_T;
struct IPrintAsyncNotifyCallback_T {
    const CallbackVtbl_T *lpVtbl;
    LONG refs;
    int got_events;
    int got_closed;
    char last_msg[32];
};

static HRESULT WINAPI cb_qi(IPrintAsyncNotifyCallback_T *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPrintAsyncNotifyCallback_T)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb_ar(IPrintAsyncNotifyCallback_T *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cb_rl(IPrintAsyncNotifyCallback_T *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cb_notify(IPrintAsyncNotifyCallback_T *s, IPrintAsyncNotifyChannel_T *ch, IPrintAsyncNotifyDataObject_T *d) {
    (void)ch;
    s->got_events++;
    if (d) {
        BYTE *b = NULL; ULONG n = 0; GUID *t = NULL;
        if (d->lpVtbl->AcquireData(d, &b, &n, &t) == S_OK && b && n) {
            ULONG cp = n < sizeof(s->last_msg) - 1 ? n : sizeof(s->last_msg) - 1;
            memcpy(s->last_msg, b, cp);
            s->last_msg[cp] = 0;
            d->lpVtbl->ReleaseData(d);
        }
    }
    return S_OK;
}
static HRESULT WINAPI cb_closed(IPrintAsyncNotifyCallback_T *s, IPrintAsyncNotifyChannel_T *ch, IPrintAsyncNotifyDataObject_T *d) {
    (void)ch; (void)d;
    s->got_closed++;
    return S_OK;
}
static const CallbackVtbl_T g_cb_vtbl = { cb_qi, cb_ar, cb_rl, cb_notify, cb_closed };

typedef struct {
    DWORD dwJobNumberOfPagesPerSide;
    DWORD dwDrvNumberOfPagesPerSide;
    DWORD dwNupBorderFlags;
    DWORD dwJobPageOrderFlags;
    DWORD dwDrvPageOrderFlags;
    DWORD dwJobNumberOfCopies;
    DWORD dwDrvNumberOfCopies;
    DWORD dwColorOptimization;
    short dmPrintQuality;
    short dmYResolution;
} ATTRIBUTE_INFO_3_T;

static void test_winspool(void)
{
    HMODULE ws = LoadLibraryA("winspool.drv");
    HMODULE ss = LoadLibraryA("spoolss.dll");
    CHECK(ws && ss, "LoadLibrary winspool.drv & spoolss.dll");
    if (!ws || !ss) return;

    typedef BOOL  (WINAPI *open_prn_fn)(LPWSTR, HANDLE *, void *);
    typedef BOOL  (WINAPI *close_prn_fn)(HANDLE);
    typedef DWORD (WINAPI *set_jnp_fn)(HANDLE, DWORD, const PrintNamedProp_T *);
    typedef DWORD (WINAPI *get_jnp_fn)(HANDLE, DWORD, LPCWSTR, PrintPropVal_T *);
    typedef DWORD (WINAPI *enum_jnp_fn)(HANDLE, DWORD, DWORD *, PrintNamedProp_T **);
    typedef DWORD (WINAPI *del_jnp_fn)(HANDLE, DWORD, LPCWSTR);
    typedef void  (WINAPI *free_pv_fn)(PrintPropVal_T *);
    typedef void  (WINAPI *free_arr_fn)(DWORD, PrintNamedProp_T **);
    typedef HRESULT (WINAPI *reg_an_fn)(LPCWSTR, const GUID *, DWORD, DWORD, IPrintAsyncNotifyCallback_T *, HANDLE *);
    typedef HRESULT (WINAPI *unreg_an_fn)(HANDLE);
    typedef HRESULT (WINAPI *create_ch_fn)(LPCWSTR, const GUID *, DWORD, DWORD, IPrintAsyncNotifyCallback_T *, IPrintAsyncNotifyChannel_T **);
    typedef BOOL  (WINAPI *conv_dm_fn)(LPCWSTR, LPCWSTR, void *, void **, DWORD *, DWORD, DWORD);
    typedef BOOL  (WINAPI *get_ja_fn)(LPWSTR, void *, void *);
    typedef void  (WINAPI *free_spl_fn)(void *);

    open_prn_fn pOpenPrn = (open_prn_fn)(void *)GetProcAddress(ws, "OpenPrinterW");
    close_prn_fn pClosePrn = (close_prn_fn)(void *)GetProcAddress(ws, "ClosePrinter");
    set_jnp_fn pSetJnp = (set_jnp_fn)(void *)GetProcAddress(ws, "SetJobNamedProperty");
    get_jnp_fn pGetJnp = (get_jnp_fn)(void *)GetProcAddress(ws, "GetJobNamedPropertyValue");
    enum_jnp_fn pEnumJnp = (enum_jnp_fn)(void *)GetProcAddress(ws, "EnumJobNamedProperties");
    del_jnp_fn pDelJnp = (del_jnp_fn)(void *)GetProcAddress(ws, "DeleteJobNamedProperty");
    free_pv_fn pFreePv = (free_pv_fn)(void *)GetProcAddress(ws, "FreePrintPropertyValue");
    free_arr_fn pFreeArr = (free_arr_fn)(void *)GetProcAddress(ws, "FreePrintNamedPropertyArray");
    reg_an_fn pRegAn = (reg_an_fn)(void *)GetProcAddress(ws, "RegisterForPrintAsyncNotifications");
    unreg_an_fn pUnregAn = (unreg_an_fn)(void *)GetProcAddress(ws, "UnRegisterForPrintAsyncNotifications");
    create_ch_fn pCreateCh = (create_ch_fn)(void *)GetProcAddress(ws, "CreatePrintAsyncNotifyChannel");
    conv_dm_fn pConvDm = (conv_dm_fn)(void *)GetProcAddress(ss, "CallDrvDevModeConversion");
    get_ja_fn pGetJa = (get_ja_fn)(void *)GetProcAddress(ss, "GetJobAttributes");
    free_spl_fn pFreeSpl = (free_spl_fn)(void *)GetProcAddress(ss, "DllFreeSplMem");

    CHECK(pOpenPrn && pSetJnp && pGetJnp && pEnumJnp && pDelJnp && pRegAn && pCreateCh && pConvDm && pGetJa,
          "winspool/spoolss exports resolved");
    if (!pOpenPrn || !pSetJnp || !pRegAn || !pCreateCh || !pConvDm || !pGetJa) return;

    HANDLE hsrv = NULL;
    CHECK(pOpenPrn(NULL, &hsrv, NULL) && hsrv, "OpenPrinterW(NULL)");
    if (hsrv) {
        /* Win11 26100: print-server handle rejected with ERROR_INVALID_PARAMETER (87) */
        PrintNamedProp_T ps = {0};
        ps.propertyName = L"Author";
        ps.propertyValue.ePropertyType = kPropString;
        ps.propertyValue.value.propertyString = L"TitaniaW8";
        PrintPropVal_T tmpv = {0};
        CHECK(pSetJnp(hsrv, 42, &ps) == ERROR_INVALID_PARAMETER, "SetJobNamedProperty(server) -> 87");
        CHECK(pGetJnp(hsrv, 42, L"Author", &tmpv) == ERROR_INVALID_PARAMETER, "GetJobNamedPropertyValue(server) -> 87");
        CHECK(pDelJnp(hsrv, 42, L"Author") == ERROR_INVALID_PARAMETER, "DeleteJobNamedProperty(server) -> 87");
        pClosePrn(hsrv);
    }

    HANDLE hp = NULL;
    WCHAR prn_name[256] = L"Microsoft Print to PDF";
    {
        typedef BOOL (WINAPI *gdp_t)(LPWSTR, LPDWORD);
        gdp_t pGdp = (gdp_t)(void *)GetProcAddress(ws, "GetDefaultPrinterW");
        DWORD cch = 256;
        if (pGdp) pGdp(prn_name, &cch);
    }
    CHECK(pOpenPrn(prn_name, &hp, NULL) && hp, "OpenPrinterW(printer)");
    if (hp) {
        /* Job named properties */
        PrintNamedProp_T p1 = {0};
        p1.propertyName = L"Author";
        p1.propertyValue.ePropertyType = kPropString;
        p1.propertyValue.value.propertyString = L"TitaniaW8";
        CHECK(pSetJnp(hp, 42, &p1) == 0, "SetJobNamedProperty string");

        PrintNamedProp_T p2 = {0};
        p2.propertyName = L"Priority";
        p2.propertyValue.ePropertyType = kPropInt32;
        p2.propertyValue.value.propertyInt32 = 777;
        CHECK(pSetJnp(hp, 42, &p2) == 0, "SetJobNamedProperty int32");

        BYTE blob[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        PrintNamedProp_T p3 = {0};
        p3.propertyName = L"RawBlob";
        p3.propertyValue.ePropertyType = kPropBuffer;
        p3.propertyValue.value.propertyBlob.cbBuf = 4;
        p3.propertyValue.value.propertyBlob.pBuf = blob;
        CHECK(pSetJnp(hp, 42, &p3) == 0, "SetJobNamedProperty buffer");

        PrintPropVal_T outv = {0};
        CHECK(pGetJnp(hp, 42, L"Author", &outv) == 0 && outv.ePropertyType == kPropString &&
              outv.value.propertyString && wcscmp(outv.value.propertyString, L"TitaniaW8") == 0,
              "GetJobNamedPropertyValue string");
        pFreePv(&outv);

        memset(&outv, 0, sizeof(outv));
        CHECK(pGetJnp(hp, 42, L"Priority", &outv) == 0 && outv.ePropertyType == kPropInt32 &&
              outv.value.propertyInt32 == 777, "GetJobNamedPropertyValue int32");
        pFreePv(&outv);

        memset(&outv, 0, sizeof(outv));
        CHECK(pGetJnp(hp, 42, L"RawBlob", &outv) == 0 && outv.ePropertyType == kPropBuffer &&
              outv.value.propertyBlob.cbBuf == 4 && memcmp(outv.value.propertyBlob.pBuf, blob, 4) == 0,
              "GetJobNamedPropertyValue buffer");
        pFreePv(&outv);

        DWORD cnt = 0;
        PrintNamedProp_T *arr = NULL;
        CHECK(pEnumJnp(hp, 42, &cnt, &arr) == 0 && cnt == 3 && arr != NULL,
              "EnumJobNamedProperties count==3 (got=%lu)", (unsigned long)cnt);
        if (arr) pFreeArr(cnt, &arr);

        CHECK(pDelJnp(hp, 42, L"Author") == 0, "DeleteJobNamedProperty");
        CHECK(pGetJnp(hp, 42, L"Author", &outv) == ERROR_FILE_NOT_FOUND, "GetJobNamedPropertyValue after delete");
        pDelJnp(hp, 42, L"Priority");
        pDelJnp(hp, 42, L"RawBlob");
        pClosePrn(hp);
    }

    /* Print async notification pub/sub */
    IPrintAsyncNotifyCallback_T listener = { &g_cb_vtbl, 1, 0, 0, {0} };
    HANDLE hreg = NULL;
    CHECK(pRegAn(L"TestPrnW8", &TEST_NOTIFY_SCHEMA, 0 /* kPerUser */, 1 /* kUniDirectional */, &listener, &hreg) == S_OK && hreg,
          "RegisterForPrintAsyncNotifications");
    IPrintAsyncNotifyChannel_T *ch = NULL;
    CHECK(pCreateCh(L"TestPrnW8", &TEST_NOTIFY_SCHEMA, 0, 1, NULL, &ch) == S_OK && ch,
          "CreatePrintAsyncNotifyChannel");
    if (ch) {
        IPrintAsyncNotifyDataObject_T msg = { &g_dobj_vtbl, 1, "hello-async", 12, TEST_NOTIFY_SCHEMA };
        /* R1 #7: CloseChannel with invalid pData must return E_INVALIDARG without closing the channel */
        CHECK(ch->lpVtbl->CloseChannel(ch, (IPrintAsyncNotifyDataObject_T *)(ULONG_PTR)0x1234) == E_INVALIDARG,
              "CloseChannel(bad pData) returns E_INVALIDARG");
        CHECK(ch->lpVtbl->SendNotification(ch, &msg) == S_OK, "IPrintAsyncNotifyChannel::SendNotification");
        CHECK(listener.got_events == 1 && strcmp(listener.last_msg, "hello-async") == 0,
              "OnEventNotify delivered payload (events=%d msg='%s')", listener.got_events, listener.last_msg);
        CHECK(ch->lpVtbl->CloseChannel(ch, &msg) == S_OK, "IPrintAsyncNotifyChannel::CloseChannel");
        CHECK(listener.got_closed == 1, "ChannelClosed delivered (closed=%d)", listener.got_closed);
        CHECK(ch->lpVtbl->CloseChannel(ch, &msg) == (HRESULT)0x80040008u, "Second CloseChannel returns CHANNEL_ALREADY_CLOSED");
        ch->lpVtbl->Release(ch);
    }
    if (hreg) CHECK(pUnregAn(hreg) == S_OK, "UnRegisterForPrintAsyncNotifications");

    /* CallDrvDevModeConversion (DEVMODEA -> DEVMODEW and DEVMODEW -> DEVMODEW) */
    DEVMODEA dma = {0};
    strcpy((char *)dma.dmDeviceName, "TestPrnA");
    dma.dmSpecVersion = DM_SPECVERSION;
    dma.dmSize = sizeof(DEVMODEA);
    dma.dmFields = DM_ORIENTATION | DM_COPIES | DM_PAPERSIZE;
    dma.dmOrientation = DMORIENT_LANDSCAPE;
    dma.dmCopies = 5;
    dma.dmPaperSize = DMPAPER_A4;

    void *out_dm = NULL;
    DWORD out_sz = 0;
    CHECK(pConvDm(L"winprint", L"TestPrnA", &dma, &out_dm, &out_sz, DM_SPECVERSION, 1 /* CDM_CONVERT */) &&
          out_dm && out_sz >= sizeof(DEVMODEW), "CallDrvDevModeConversion DEVMODEA->DEVMODEW");
    if (out_dm) {
        DEVMODEW *dmw = (DEVMODEW *)out_dm;
        CHECK(dmw->dmSize == sizeof(DEVMODEW) && dmw->dmCopies == 5 &&
              dmw->dmOrientation == DMORIENT_LANDSCAPE && dmw->dmPaperSize == DMPAPER_A4 &&
              wcscmp(dmw->dmDeviceName, L"TestPrnA") == 0,
              "Converted DEVMODEW fields match");
        if (pFreeSpl) pFreeSpl(out_dm);
    }

    /* GetJobAttributes */
    DEVMODEW in_dmw = {0};
    wcscpy(in_dmw.dmDeviceName, L"TestPrnW");
    in_dmw.dmSpecVersion = DM_SPECVERSION;
    in_dmw.dmSize = sizeof(DEVMODEW);
    in_dmw.dmFields = DM_COPIES | DM_PRINTQUALITY | DM_YRESOLUTION;
    in_dmw.dmCopies = 3;
    in_dmw.dmPrintQuality = 600;
    in_dmw.dmYResolution = 600;
    ATTRIBUTE_INFO_3_T attr3 = {0};
    CHECK(pGetJa(L"TestPrnW", &in_dmw, &attr3), "spoolss GetJobAttributes");
    CHECK(attr3.dwJobNumberOfPagesPerSide == 1 && attr3.dwDrvNumberOfPagesPerSide == 1 &&
          attr3.dwJobNumberOfCopies == 3 && attr3.dmPrintQuality == 600,
          "GetJobAttributes populated fields (pages=%lu copies=%lu dpi=%d)",
          (unsigned long)attr3.dwJobNumberOfPagesPerSide,
          (unsigned long)attr3.dwJobNumberOfCopies, (int)attr3.dmPrintQuality);
}

/* =====================================================================
 * 3. eat_grouped_sat: CredBackup/Restore, LocalGetConditionForString/StringForCondition,
 *    I_ScQueryServiceConfig, SetCredentialsAttributes/ChangeAccountPassword
 * ===================================================================== */
static void test_eat_grouped_sat(const WCHAR *tmp_dir)
{
    HMODULE sh = LoadLibraryA("sechost.dll");
    HMODULE sp = LoadLibraryA("sspicli.dll");
    CHECK(sh && sp, "LoadLibrary sechost & sspicli");
    if (!sh || !sp) return;

    typedef BOOL  (WINAPI *cred_bak_fn)(HANDLE, LPCWSTR, void *, DWORD, DWORD);
    typedef BOOL  (WINAPI *cred_res_fn)(LPCWSTR, void *, DWORD, DWORD);
    typedef DWORD (WINAPI *str2cond_fn)(LPCWSTR, LPCWSTR *, BYTE **, ULONG *, void *, void *, void *, DWORD, DWORD);
    typedef DWORD (WINAPI *cond2str_fn)(const BYTE *, ULONG, LPWSTR *, ULONG *, void *, void *, BOOLEAN);
    typedef DWORD (WINAPI *isc_qsc_fn)(SC_HANDLE, void *, ULONG *);
    typedef LONG  (WINAPI *set_ca_w_fn)(void *, ULONG, void *, ULONG);
    typedef LONG  (WINAPI *chg_pw_w_fn)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, BOOLEAN, ULONG, void *);

    cred_bak_fn pCredBak = (cred_bak_fn)(void *)GetProcAddress(sh, "CredBackupCredentials");
    cred_res_fn pCredRes = (cred_res_fn)(void *)GetProcAddress(sh, "CredRestoreCredentials");
    str2cond_fn pStr2Cond = (str2cond_fn)(void *)GetProcAddress(sh, "LocalGetConditionForString");
    cond2str_fn pCond2Str = (cond2str_fn)(void *)GetProcAddress(sh, "LocalGetStringForCondition");
    isc_qsc_fn  pIscQsc   = (isc_qsc_fn)(void *)GetProcAddress(sh, "I_ScQueryServiceConfig");
    set_ca_w_fn pSetCaW   = (set_ca_w_fn)(void *)GetProcAddress(sp, "SetCredentialsAttributesW");
    chg_pw_w_fn pChgPwW   = (chg_pw_w_fn)(void *)GetProcAddress(sp, "ChangeAccountPasswordW");

    CHECK(pCredBak && pCredRes && pStr2Cond && pCond2Str && pIscQsc && pSetCaW && pChgPwW,
          "sechost/sspicli exports resolved");

    /* CredBackupCredentials / CredRestoreCredentials */
    if (pCredBak && pCredRes) {
        const WCHAR *tgt = L"TitaniaW8_CredBackupTarget";
        const char *secret = "SuperSecretW8!";
        CREDENTIALW cw = {0};
        cw.Type = CRED_TYPE_GENERIC;
        cw.TargetName = (LPWSTR)tgt;
        cw.UserName = L"alice_w8";
        cw.CredentialBlob = (LPBYTE)secret;
        cw.CredentialBlobSize = (DWORD)strlen(secret);
        cw.Persist = CRED_PERSIST_LOCAL_MACHINE;
        CHECK(CredWriteW(&cw, 0), "CredWriteW setup");

        WCHAR bak_path[MAX_PATH];
        swprintf(bak_path, MAX_PATH, L"%ls\\cred_w8.bak", tmp_dir);
        BYTE key[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        BYTE bad_key[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
        /* Win11 26100 (S148-RP-22): NULL token fails ERROR_ACCESS_DENIED (5); pass a real process token. */
        SetLastError(0);
        CHECK(!pCredBak(NULL, bak_path, key, sizeof(key), 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "CredBackupCredentials(NULL tok) err=%lu", (unsigned long)GetLastError());
        HANDLE hTok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hTok) && hTok != NULL, "OpenProcessToken");
        TOKEN_PRIVILEGES tp = {0};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(hTok && LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL), "enable SeBackupPrivilege");
        CHECK(pCredBak(hTok, bak_path, key, sizeof(key), 0), "CredBackupCredentials");
        if (hTok) {
            tp.Privileges[0].Attributes = 0;
            AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL);
            CloseHandle(hTok);
        }

        CHECK(CredDeleteW(tgt, CRED_TYPE_GENERIC, 0), "CredDeleteW before restore");
        PCREDENTIALW chk = NULL;
        CHECK(!CredReadW(tgt, CRED_TYPE_GENERIC, 0, &chk), "CredReadW confirms deleted");

        CHECK(!pCredRes(bak_path, bad_key, sizeof(bad_key), 0), "CredRestoreCredentials rejects wrong key");
        CHECK(pCredRes(bak_path, key, sizeof(key), 0), "CredRestoreCredentials with right key");

        PCREDENTIALW got = NULL;
        CHECK(CredReadW(tgt, CRED_TYPE_GENERIC, 0, &got) && got != NULL, "CredReadW after restore");
        if (got) {
            CHECK(got->UserName && wcscmp(got->UserName, L"alice_w8") == 0 &&
                  got->CredentialBlobSize == strlen(secret) &&
                  memcmp(got->CredentialBlob, secret, strlen(secret)) == 0,
                  "Restored credential matches original");
            CredFree(got);
        }
        CredDeleteW(tgt, CRED_TYPE_GENERIC, 0);
        DeleteFileW(bak_path);
    }

    /* LocalGetConditionForString (@36) / LocalGetStringForCondition (@28) — Win11 26100 */
    if (pStr2Cond && pCond2Str) {
        BYTE *bin = NULL;
        ULONG bin_len = 0;
        LPCWSTR end_p = NULL;
        DWORD r1 = pStr2Cond(L"(@User.Dept == \"Eng\")", &end_p, &bin, &bin_len, NULL, NULL, NULL, 0, 0);
        CHECK(r1 == 0 && bin != NULL && bin_len >= 8 && memcmp(bin, "artx", 4) == 0 && end_p != NULL && *end_p == 0,
              "LocalGetConditionForString (r=%lu len=%lu)", (unsigned long)r1, (unsigned long)bin_len);
        if (bin) {
            LPWSTR s_out = NULL;
            ULONG s_len = 0;
            DWORD r2 = pCond2Str(bin, bin_len, &s_out, &s_len, NULL, NULL, FALSE);
            CHECK(r2 == 0 && s_out != NULL && s_len > 0 && wcsstr(s_out, L"@User.Dept") && wcsstr(s_out, L"\"Eng\""),
                  "LocalGetStringForCondition round-trip (r=%lu)", (unsigned long)r2);
            if (s_out) LocalFree(s_out);
            LocalFree(bin);
        }
        /* R1 #5: compound parenthesized condition + i386 pad_len overflow guard */
        BYTE *cmp_bin = NULL; ULONG cmp_len = 0; LPCWSTR cmp_end = NULL;
        DWORD rc1 = pStr2Cond(L"(@User.A == 1) && (@User.B == 2)", &cmp_end, &cmp_bin, &cmp_len, NULL, NULL, NULL, 0, 0);
        CHECK(rc1 == 0 && cmp_bin != NULL && cmp_len >= 8 && memcmp(cmp_bin, "artx", 4) == 0,
              "LocalGetConditionForString compound (r=%lu len=%lu)", (unsigned long)rc1, (unsigned long)cmp_len);
        if (cmp_bin) {
            LPWSTR cmp_str = NULL;
            DWORD rc2 = pCond2Str(cmp_bin, cmp_len, &cmp_str, NULL, NULL, NULL, FALSE);
            CHECK(rc2 == 0 && cmp_str != NULL && wcsstr(cmp_str, L"@User.A") && wcsstr(cmp_str, L"@User.B"),
                  "LocalGetStringForCondition compound round-trip (r=%lu)", (unsigned long)rc2);
            if (cmp_str) LocalFree(cmp_str);
            LocalFree(cmp_bin);
        }
        BYTE dummy4[4] = { 'a', 'r', 't', 'x' };
        LPWSTR ov_str = (LPWSTR)(ULONG_PTR)0x1234;
        CHECK(pCond2Str(dummy4, 0xFFFFFFFDu, &ov_str, NULL, NULL, NULL, FALSE) != 0 && ov_str == NULL,
              "LocalGetStringForCondition rejects 0xFFFFFFFDu overflow len");
        BYTE *bad_bin = NULL; ULONG bad_len = 0; LPCWSTR bad_end = NULL;
        CHECK(pStr2Cond(L"(((invalid", &bad_end, &bad_bin, &bad_len, NULL, NULL, NULL, 0, 0) != 0 && bad_bin == NULL,
              "LocalGetConditionForString rejects invalid syntax");
    }

    /* I_ScQueryServiceConfig */
    if (pIscQsc) {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        CHECK(scm != NULL, "OpenSCManagerW");
        if (scm) {
            SC_HANDLE svc = OpenServiceW(scm, L"Schedule", SERVICE_QUERY_CONFIG);
            if (!svc) svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_CONFIG);
            CHECK(svc != NULL, "OpenServiceW for I_ScQueryServiceConfig");
            if (svc) {
                ULONG sz = 0;
                DWORD r = pIscQsc(svc, NULL, &sz);
                CHECK(r == ERROR_INSUFFICIENT_BUFFER && sz >= sizeof(QUERY_SERVICE_CONFIGW),
                      "I_ScQueryServiceConfig size query (r=%lu sz=%lu)", (unsigned long)r, (unsigned long)sz);
                BYTE *buf = (BYTE *)calloc(1, sz + 16);
                if (buf) {
                    ULONG sz2 = sz;
                    DWORD r2 = pIscQsc(svc, buf, &sz2);
                    QUERY_SERVICE_CONFIGW *qsc = (QUERY_SERVICE_CONFIGW *)buf;
                    CHECK(r2 == 0 && qsc->dwServiceType != 0,
                          "I_ScQueryServiceConfig full query (r=%lu type=%lu)", (unsigned long)r2, (unsigned long)qsc->dwServiceType);
                    free(buf);
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
    }

    /* SetCredentialsAttributesW & ChangeAccountPasswordW forwarding */
    if (pSetCaW && pChgPwW) {
        CHECK(pSetCaW(NULL, 0, NULL, 0) == (LONG)0x80090301 /* SEC_E_INVALID_HANDLE */, "SetCredentialsAttributesW(NULL)");
        uintptr_t fake_cred[2] = { 1, 2 };
        DWORD attr_buf = 0;
        CHECK(pSetCaW(fake_cred, 0, NULL, 4) == (LONG)0x8009035D /* SEC_E_INVALID_PARAMETER */,
              "SetCredentialsAttributesW bad buf");
        CHECK(pSetCaW(fake_cred, 0, &attr_buf, sizeof(attr_buf)) == (LONG)0x80090301 /* SEC_E_INVALID_HANDLE */,
              "SetCredentialsAttributesW fake_cred -> SEC_E_INVALID_HANDLE via schannel");
        HMODULE hSec = LoadLibraryA("secur32.dll");
        typedef LONG (WINAPI *PFN_AcqCredW)(LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, void *, LARGE_INTEGER *);
        typedef LONG (WINAPI *PFN_FreeCred)(void *);
        PFN_AcqCredW pAcq = hSec ? (PFN_AcqCredW)GetProcAddress(hSec, "AcquireCredentialsHandleW") : NULL;
        PFN_FreeCred pFree = hSec ? (PFN_FreeCred)GetProcAddress(hSec, "FreeCredentialsHandle") : NULL;
        CHECK(pAcq && pFree, "secur32 AcquireCredentialsHandleW/FreeCredentialsHandle");
        if (pAcq && pFree) {
            uintptr_t real_cred[2] = { 0, 0 };
            LARGE_INTEGER exp = { 0 };
            LONG acq_r = pAcq(NULL, (LPWSTR)L"Negotiate", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, real_cred, &exp);
            CHECK(acq_r == 0, "AcquireCredentialsHandleW(Negotiate) (r=0x%lx)", (unsigned long)acq_r);
            if (acq_r == 0) {
                CHECK(pSetCaW(real_cred, 0x68 /* SECPKG_CRED_ATTR_UI_INFO */, &attr_buf, sizeof(attr_buf)) == 0,
                      "SetCredentialsAttributesW real cred UI_INFO -> SEC_E_OK via schannel");
                CHECK(pSetCaW(real_cred, 0, &attr_buf, sizeof(attr_buf)) == (LONG)0x80090302 /* SEC_E_UNSUPPORTED_FUNCTION */,
                      "SetCredentialsAttributesW real cred attr=0 -> SEC_E_UNSUPPORTED_FUNCTION via schannel");
                pFree(real_cred);
            }
        }
        CHECK(pChgPwW(L"Negotiate", L"DOM", L"user", L"old", L"new", FALSE, 0, NULL) == (LONG)0x80090302,
              "ChangeAccountPasswordW forwards to schannel");
    }
}

/* =====================================================================
 * 4. MSISIP: MsiSIPCreateIndirectData / VerifyIndirectData / PutSignedDataMsg / GetSignedDataMsg / RemoveSignedDataMsg
 * ===================================================================== */
typedef struct { DWORD cbData; BYTE *pbData; } SIP_BLOB_T;
typedef struct { char *pszObjId; SIP_BLOB_T Parameters; } SIP_ALGID_T;
typedef struct { char *pszObjId; SIP_BLOB_T Value; } SIP_ATTR_T;
typedef struct {
    SIP_ATTR_T Data;
    SIP_ALGID_T DigestAlgorithm;
    SIP_BLOB_T Digest;
} SIP_INDIRECT_DATA_T;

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
    SIP_ALGID_T DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} SIP_SUBJECTINFO_T;
#pragma pack(pop)

static const GUID CLSID_MSI_DB_T = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID GUID_MSI_SIP_T = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_msisip(const WCHAR *tmp_dir)
{
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "LoadLibrary msisip.dll");
    if (!m) return;

    typedef BOOL (WINAPI *ismy_fn)(LPWSTR, GUID *);
    typedef BOOL (WINAPI *create_fn)(SIP_SUBJECTINFO_T *, DWORD *, SIP_INDIRECT_DATA_T *);
    typedef BOOL (WINAPI *verify_fn)(SIP_SUBJECTINFO_T *, SIP_INDIRECT_DATA_T *);
    typedef BOOL (WINAPI *put_fn)(SIP_SUBJECTINFO_T *, DWORD, DWORD *, DWORD, BYTE *);
    typedef BOOL (WINAPI *get_fn)(SIP_SUBJECTINFO_T *, DWORD *, DWORD, DWORD *, BYTE *);
    typedef BOOL (WINAPI *rem_fn)(SIP_SUBJECTINFO_T *, DWORD);

    ismy_fn   pIsMy   = (ismy_fn)(void *)GetProcAddress(m, "MsiSIPIsMyTypeOfFile");
    create_fn pCreate = (create_fn)(void *)GetProcAddress(m, "MsiSIPCreateIndirectData");
    verify_fn pVerify = (verify_fn)(void *)GetProcAddress(m, "MsiSIPVerifyIndirectData");
    put_fn    pPut    = (put_fn)(void *)GetProcAddress(m, "MsiSIPPutSignedDataMsg");
    get_fn    pGet    = (get_fn)(void *)GetProcAddress(m, "MsiSIPGetSignedDataMsg");
    rem_fn    pRem    = (rem_fn)(void *)GetProcAddress(m, "MsiSIPRemoveSignedDataMsg");
    CHECK(pIsMy && pCreate && pVerify && pPut && pGet && pRem, "msisip exports resolved");
    if (!pIsMy || !pCreate || !pVerify || !pPut || !pGet || !pRem) return;

    WCHAR msi_path[MAX_PATH];
    swprintf(msi_path, MAX_PATH, L"%ls\\test_w8.msi", tmp_dir);

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(msi_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg, "StgCreateDocfile for test_w8.msi (hr=%#lx)", (unsigned long)hr);
    if (hr != S_OK || !stg) return;

    CHECK(IStorage_SetClass(stg, &CLSID_MSI_DB_T) == S_OK, "IStorage::SetClass(CLSID_MSI_DB)");
    IStream *s1 = NULL, *s2 = NULL;
    ULONG wr = 0;
    CHECK(IStorage_CreateStream(stg, L"StreamAlpha", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1) == S_OK, "CreateStream Alpha");
    if (s1) { IStream_Write(s1, "HelloMSI-Alpha-1234", 19, &wr); IStream_Release(s1); }
    CHECK(IStorage_CreateStream(stg, L"StreamBeta", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2) == S_OK, "CreateStream Beta");
    if (s2) { IStream_Write(s2, "HelloMSI-Beta-5678", 18, &wr); IStream_Release(s2); }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);

    GUID g = {0};
    CHECK(pIsMy(msi_path, &g) && IsEqualGUID(&g, &GUID_MSI_SIP_T), "MsiSIPIsMyTypeOfFile");

    HCRYPTPROV hprov_aes = 0;
    CHECK(CryptAcquireContextW(&hprov_aes, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextW(PROV_RSA_AES) for SHA-256 MSISIP");

    GUID subj_g = GUID_MSI_SIP_T;
    SIP_SUBJECTINFO_T si = {0};
    si.cbSize = sizeof(si);
    si.pgSubjectType = &subj_g;
    si.pwsFileName = msi_path;
    si.hProv = (ULONG_PTR)hprov_aes;
    si.DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */

    DWORD cb = 0;
    CHECK(pCreate(&si, &cb, NULL) && cb > sizeof(SIP_INDIRECT_DATA_T),
          "MsiSIPCreateIndirectData size query (cb=%lu err=%lu)", (unsigned long)cb, (unsigned long)GetLastError());
    BYTE *ind_buf = (BYTE *)calloc(1, cb + 16);
    SIP_INDIRECT_DATA_T *ind = (SIP_INDIRECT_DATA_T *)ind_buf;
    if (ind) {
        CHECK(pCreate(&si, &cb, ind), "MsiSIPCreateIndirectData fill");
        CHECK(ind->Data.pszObjId && strcmp(ind->Data.pszObjId, "1.3.6.1.4.1.311.2.1.30") == 0,
              "MsiSIPCreateIndirectData SPC_SIPINFO_OBJID");
        CHECK(ind->Digest.cbData == 32 && ind->Digest.pbData != NULL,
              "MsiSIPCreateIndirectData SHA-256 32-byte digest (len=%lu)", (unsigned long)ind->Digest.cbData);
        CHECK(pVerify(&si, ind), "MsiSIPVerifyIndirectData valid");

        /* Put a valid DER SEQUENCE blob as signed data msg */
        BYTE der_sig[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0x05, 0x00, 0x00 };
        der_sig[1] = 14;
        DWORD idx = 99;
        CHECK(pPut(&si, 0x00010001, &idx, sizeof(der_sig), der_sig) && idx == 0,
              "MsiSIPPutSignedDataMsg (err=%lu)", (unsigned long)GetLastError());

        /* Read it back */
        DWORD enc = 0, got_cb = 0;
        CHECK(pGet(&si, &enc, 0, &got_cb, NULL) && got_cb == sizeof(der_sig),
              "MsiSIPGetSignedDataMsg size query (got=%lu)", (unsigned long)got_cb);
        BYTE got_sig[32] = {0};
        CHECK(pGet(&si, &enc, 0, &got_cb, got_sig) && got_cb == sizeof(der_sig) &&
              memcmp(got_sig, der_sig, sizeof(der_sig)) == 0,
              "MsiSIPGetSignedDataMsg matches put bytes");

        /* Digest MUST still verify after \005DigitalSignature was added! */
        CHECK(pVerify(&si, ind), "MsiSIPVerifyIndirectData still valid after PutSignedDataMsg");

        /* Tamper digest -> must fail */
        if (ind->Digest.pbData && ind->Digest.cbData) {
            ind->Digest.pbData[0] ^= 0xFF;
            CHECK(!pVerify(&si, ind), "MsiSIPVerifyIndirectData rejects tampered digest");
        }

        /* Remove signed data msg */
        CHECK(pRem(&si, 0), "MsiSIPRemoveSignedDataMsg");
        got_cb = sizeof(got_sig);
        CHECK(!pGet(&si, &enc, 0, &got_cb, got_sig), "MsiSIPGetSignedDataMsg fails after remove");
        free(ind_buf);
    }
    if (hprov_aes) CryptReleaseContext(hprov_aes, 0);
    DeleteFileW(msi_path);
}

/* =====================================================================
 * 5. Propsys: MemoryPropertyStore IPersistStream & PropVariant <-> WinRT PropertyValue
 * ===================================================================== */
typedef struct { GUID fmtid; DWORD pid; } PROPKEY_T;
static const GUID IID_IPropertyStore_T = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID IID_INamedPropertyStore_T = { 0x71604b0f, 0x97b0, 0x4764, { 0x85, 0x77, 0x2f, 0x13, 0xe9, 0x8a, 0x14, 0x22 } };
static const GUID IID_IPropertyValue_T = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };

typedef struct IPropStore_T IPropStore_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropStore_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropStore_T *);
    ULONG   (WINAPI *Release)(IPropStore_T *);
    HRESULT (WINAPI *GetCount)(IPropStore_T *, DWORD *);
    HRESULT (WINAPI *GetAt)(IPropStore_T *, DWORD, PROPKEY_T *);
    HRESULT (WINAPI *GetValue)(IPropStore_T *, const PROPKEY_T *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(IPropStore_T *, const PROPKEY_T *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(IPropStore_T *);
} IPropStoreVtbl_T;
struct IPropStore_T { const IPropStoreVtbl_T *lpVtbl; };

typedef struct INamedPropStore_T INamedPropStore_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INamedPropStore_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INamedPropStore_T *);
    ULONG   (WINAPI *Release)(INamedPropStore_T *);
    HRESULT (WINAPI *GetNamedValue)(INamedPropStore_T *, LPCWSTR, PROPVARIANT *);
    HRESULT (WINAPI *SetNamedValue)(INamedPropStore_T *, LPCWSTR, const PROPVARIANT *);
    HRESULT (WINAPI *GetNameCount)(INamedPropStore_T *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(INamedPropStore_T *, DWORD, BSTR *);
} INamedPropStoreVtbl_T;
struct INamedPropStore_T { const INamedPropStoreVtbl_T *lpVtbl; };

/* R1 #1: partial-read IStream returning at most 3 bytes per Read() call */
typedef struct SlowStream_T {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *inner;
} SlowStream_T;
static HRESULT WINAPI slow_qi(IStream *s, REFIID r, void **o) { *o = (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISequentialStream)) ? s : NULL; if (*o) { InterlockedIncrement(&((SlowStream_T *)s)->refs); return S_OK; } return E_NOINTERFACE; }
static ULONG WINAPI slow_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((SlowStream_T *)s)->refs); }
static ULONG WINAPI slow_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((SlowStream_T *)s)->refs); }
static HRESULT WINAPI slow_rd(IStream *s, void *pv, ULONG cb, ULONG *rd) {
    SlowStream_T *ss = (SlowStream_T *)s;
    ULONG take = cb > 3 ? 3 : cb;
    return IStream_Read(ss->inner, pv, take, rd);
}
static HRESULT WINAPI slow_wr(IStream *s, const void *pv, ULONG cb, ULONG *wr) { (void)s;(void)pv;(void)cb;(void)wr; return E_NOTIMPL; }
static HRESULT WINAPI slow_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { return IStream_Seek(((SlowStream_T *)s)->inner, d, o, np); }
static HRESULT WINAPI slow_ss(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI slow_ct(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI slow_cm(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI slow_rv(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI slow_lr(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI slow_ur(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI slow_st(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI slow_cl(IStream *s, IStream **o) { (void)s;*o=NULL; return E_NOTIMPL; }
static const IStreamVtbl g_slow_vtbl = { slow_qi, slow_ar, slow_rel, slow_rd, slow_wr, slow_seek, slow_ss, slow_ct, slow_cm, slow_rv, slow_lr, slow_ur, slow_st, slow_cl };

static void test_propsys(void)
{
    HMODULE m = LoadLibraryA("propsys.dll");
    CHECK(m != NULL, "LoadLibrary propsys.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *create_mps_fn)(REFIID, void **);
    typedef HRESULT (WINAPI *pv2wr_fn)(const PROPVARIANT *, REFIID, void **);
    typedef HRESULT (WINAPI *wr2pv_fn)(IUnknown *, PROPVARIANT *);

    create_mps_fn pCreateMps = (create_mps_fn)(void *)GetProcAddress(m, "PSCreateMemoryPropertyStore");
    pv2wr_fn pPv2Wr = (pv2wr_fn)(void *)GetProcAddress(m, "PropVariantToWinRTPropertyValue");
    wr2pv_fn pWr2Pv = (wr2pv_fn)(void *)GetProcAddress(m, "WinRTPropertyValueToPropVariant");
    CHECK(pCreateMps && pPv2Wr && pWr2Pv, "propsys exports resolved");
    if (!pCreateMps || !pPv2Wr || !pWr2Pv) return;

    /* IPersistStream on MemoryPropertyStore */
    IPropStore_T *ps1 = NULL;
    CHECK(pCreateMps(&IID_IPropertyStore_T, (void **)&ps1) == S_OK && ps1, "PSCreateMemoryPropertyStore #1");
    if (ps1) {
        PROPKEY_T k1 = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, 2 };
        PROPKEY_T k2 = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, 4 };
        PROPVARIANT v1, v2, vn;
        PropVariantInit(&v1); v1.vt = VT_UI4; v1.ulVal = 0x12345678u;
        PropVariantInit(&v2); v2.vt = VT_LPWSTR; v2.pwszVal = L"PersistStreamOK";
        PropVariantInit(&vn); vn.vt = VT_LPWSTR; vn.pwszVal = L"NamedValOK";
        CHECK(ps1->lpVtbl->SetValue(ps1, &k1, &v1) == S_OK, "SetValue k1");
        CHECK(ps1->lpVtbl->SetValue(ps1, &k2, &v2) == S_OK, "SetValue k2");

        INamedPropStore_T *nps1 = NULL;
        if (ps1->lpVtbl->QueryInterface(ps1, &IID_INamedPropertyStore_T, (void **)&nps1) == S_OK && nps1) {
            CHECK(nps1->lpVtbl->SetNamedValue(nps1, L"CustomKey", &vn) == S_OK, "SetNamedValue");
            nps1->lpVtbl->Release(nps1);
        }

        IPersistStream *pstm1 = NULL;
        CHECK(ps1->lpVtbl->QueryInterface(ps1, &IID_IPersistStream, (void **)&pstm1) == S_OK && pstm1, "QI IPersistStream");
        if (pstm1) {
            CHECK(IPersistStream_IsDirty(pstm1) == S_OK, "IPersistStream::IsDirty after SetValue");
            ULARGE_INTEGER szmax = {0};
            CHECK(IPersistStream_GetSizeMax(pstm1, &szmax) == S_OK && szmax.QuadPart > 0,
                  "IPersistStream::GetSizeMax > 0 (got=%llu)", (unsigned long long)szmax.QuadPart);

            IStream *mem = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem, "CreateStreamOnHGlobal");
            if (mem) {
                CHECK(IPersistStream_Save(pstm1, mem, TRUE) == S_OK, "IPersistStream::Save");
                CHECK(IPersistStream_IsDirty(pstm1) == S_FALSE, "IsDirty cleared after Save(TRUE)");
                LARGE_INTEGER z = {0};
                IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);

                IPropStore_T *ps2 = NULL;
                CHECK(pCreateMps(&IID_IPropertyStore_T, (void **)&ps2) == S_OK && ps2, "PSCreateMemoryPropertyStore #2");
                if (ps2) {
                    IPersistStream *pstm2 = NULL;
                    CHECK(ps2->lpVtbl->QueryInterface(ps2, &IID_IPersistStream, (void **)&pstm2) == S_OK && pstm2, "QI IPersistStream #2");
                    if (pstm2) {
                        CHECK(IPersistStream_Load(pstm2, mem) == S_OK, "IPersistStream::Load");
                        /* R1 #1: Also verify partial 3-byte-per-Read IStream load has no self-memcpy corruption */
                        IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);
                        SlowStream_T slow = { &g_slow_vtbl, 1, mem };
                        CHECK(IPersistStream_Load(pstm2, (IStream *)&slow) == S_OK, "IPersistStream::Load partial 3-byte reads");
                        PROPVARIANT g1, g2;
                        PropVariantInit(&g1); PropVariantInit(&g2);
                        CHECK(ps2->lpVtbl->GetValue(ps2, &k1, &g1) == S_OK && g1.vt == VT_UI4 && g1.ulVal == 0x12345678u,
                              "Loaded k1 VT_UI4");
                        CHECK(ps2->lpVtbl->GetValue(ps2, &k2, &g2) == S_OK && g2.vt == VT_LPWSTR &&
                              g2.pwszVal && wcscmp(g2.pwszVal, L"PersistStreamOK") == 0,
                              "Loaded k2 VT_LPWSTR");
                        PropVariantClear(&g1); PropVariantClear(&g2);
                        INamedPropStore_T *nps2 = NULL;
                        if (ps2->lpVtbl->QueryInterface(ps2, &IID_INamedPropertyStore_T, (void **)&nps2) == S_OK && nps2) {
                            PROPVARIANT gn; PropVariantInit(&gn);
                            CHECK(nps2->lpVtbl->GetNamedValue(nps2, L"CustomKey", &gn) == S_OK &&
                                  gn.vt == VT_LPWSTR && gn.pwszVal && wcscmp(gn.pwszVal, L"NamedValOK") == 0,
                                  "Loaded named property");
                            PropVariantClear(&gn);
                            nps2->lpVtbl->Release(nps2);
                        }
                        IPersistStream_Release(pstm2);
                    }
                    ps2->lpVtbl->Release(ps2);
                }
                IStream_Release(mem);
            }
            IPersistStream_Release(pstm1);
        }
        ps1->lpVtbl->Release(ps1);
    }

    /* PropVariantToWinRTPropertyValue & WinRTPropertyValueToPropVariant */
    {
        PROPVARIANT in_empty, out_empty;
        PropVariantInit(&in_empty);
        PropVariantInit(&out_empty);
        out_empty.vt = VT_UI4;
        CHECK(pWr2Pv(NULL, &out_empty) == S_OK && out_empty.vt == VT_EMPTY, "WinRTPropertyValueToPropVariant(NULL)->VT_EMPTY");
        IUnknown *wr_empty = (IUnknown *)(ULONG_PTR)0x1234;
        CHECK(pPv2Wr(&in_empty, &IID_IPropertyValue_T, (void **)&wr_empty) == S_OK && wr_empty == NULL,
              "PropVariantToWinRTPropertyValue(VT_EMPTY)->S_OK+NULL (S141-RP-02)");

        /* UI4 */
        PROPVARIANT in_u4, out_u4;
        PropVariantInit(&in_u4); PropVariantInit(&out_u4);
        in_u4.vt = VT_UI4; in_u4.ulVal = 0xCAFEBABEu;
        IUnknown *wr = NULL;
        CHECK(pPv2Wr(&in_u4, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_UI4");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_u4) == S_OK && out_u4.vt == VT_UI4 && out_u4.ulVal == 0xCAFEBABEu,
                  "WinRTPropertyValueToPropVariant VT_UI4");
            IUnknown_Release(wr);
        }

        /* String */
        PROPVARIANT in_s, out_s;
        PropVariantInit(&in_s); PropVariantInit(&out_s);
        in_s.vt = VT_LPWSTR; in_s.pwszVal = L"WinRTBridgeW8";
        wr = NULL;
        CHECK(pPv2Wr(&in_s, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_LPWSTR");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_s) == S_OK && out_s.vt == VT_LPWSTR && out_s.pwszVal &&
                  wcscmp(out_s.pwszVal, L"WinRTBridgeW8") == 0, "WinRTPropertyValueToPropVariant VT_LPWSTR");
            PropVariantClear(&out_s);
            IUnknown_Release(wr);
        }

        /* GUID */
        GUID tg = TEST_NOTIFY_SCHEMA;
        PROPVARIANT in_g, out_g;
        PropVariantInit(&in_g); PropVariantInit(&out_g);
        in_g.vt = VT_CLSID; in_g.puuid = &tg;
        wr = NULL;
        CHECK(pPv2Wr(&in_g, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_CLSID");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_g) == S_OK && out_g.vt == VT_CLSID && out_g.puuid &&
                  IsEqualGUID(out_g.puuid, &tg), "WinRTPropertyValueToPropVariant VT_CLSID");
            PropVariantClear(&out_g);
            IUnknown_Release(wr);
        }

        /* FILETIME / DateTime */
        PROPVARIANT in_ft, out_ft;
        PropVariantInit(&in_ft); PropVariantInit(&out_ft);
        in_ft.vt = VT_FILETIME; in_ft.filetime.dwLowDateTime = 0x11223344u; in_ft.filetime.dwHighDateTime = 0x01DB0100u;
        wr = NULL;
        CHECK(pPv2Wr(&in_ft, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_FILETIME");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_ft) == S_OK && out_ft.vt == VT_FILETIME &&
                  out_ft.filetime.dwLowDateTime == 0x11223344u && out_ft.filetime.dwHighDateTime == 0x01DB0100u,
                  "WinRTPropertyValueToPropVariant VT_FILETIME");
            IUnknown_Release(wr);
        }

        /* VT_VECTOR | VT_UI4 */
        ULONG vals[3] = { 10, 20, 30 };
        PROPVARIANT in_vec, out_vec;
        PropVariantInit(&in_vec); PropVariantInit(&out_vec);
        in_vec.vt = VT_VECTOR | VT_UI4;
        in_vec.caul.cElems = 3;
        in_vec.caul.pElems = vals;
        wr = NULL;
        CHECK(pPv2Wr(&in_vec, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_VECTOR|VT_UI4");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_vec) == S_OK && out_vec.vt == (VT_VECTOR | VT_UI4) &&
                  out_vec.caul.cElems == 3 && out_vec.caul.pElems[0] == 10 && out_vec.caul.pElems[2] == 30,
                  "WinRTPropertyValueToPropVariant VT_VECTOR|VT_UI4");
            PropVariantClear(&out_vec);
            IUnknown_Release(wr);
        }

        /* VT_VECTOR | VT_LPWSTR */
        LPWSTR strs[2] = { L"alpha", L"beta" };
        PROPVARIANT in_sv, out_sv;
        PropVariantInit(&in_sv); PropVariantInit(&out_sv);
        in_sv.vt = VT_VECTOR | VT_LPWSTR;
        in_sv.calpwstr.cElems = 2;
        in_sv.calpwstr.pElems = strs;
        wr = NULL;
        CHECK(pPv2Wr(&in_sv, &IID_IPropertyValue_T, (void **)&wr) == S_OK && wr, "PropVariantToWinRTPropertyValue VT_VECTOR|VT_LPWSTR");
        if (wr) {
            CHECK(pWr2Pv(wr, &out_sv) == S_OK && out_sv.vt == (VT_VECTOR | VT_LPWSTR) &&
                  out_sv.calpwstr.cElems == 2 && wcscmp(out_sv.calpwstr.pElems[0], L"alpha") == 0 &&
                  wcscmp(out_sv.calpwstr.pElems[1], L"beta") == 0,
                  "WinRTPropertyValueToPropVariant VT_VECTOR|VT_LPWSTR");
            PropVariantClear(&out_sv);
            IUnknown_Release(wr);
        }
    }
}

/* =====================================================================
 * 6. MSXML: IDispatchEx enumeration & XslProcessor (setStartMode, addParameter ns/node, addObject)
 * ===================================================================== */
static const GUID CLSID_DOMDocument60_T       = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID CLSID_FTDOMDocument60_T     = { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID CLSID_XSLTemplate60_T       = { 0x88d96a08, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_IXMLDOMDocument_T       = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID IID_IXSLTemplate_T          = { 0x2933bf93, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID IID_IXSLProcessor_T         = { 0x2933bf92, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID IID_IDispatchEx_T           = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9 } };

typedef struct IDispEx_T IDispEx_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispEx_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispEx_T *);
    ULONG   (WINAPI *Release)(IDispEx_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispEx_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispEx_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispEx_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispEx_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispEx_T *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispEx_T *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispEx_T *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispEx_T *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispEx_T *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispEx_T *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispEx_T *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispEx_T *, IUnknown **);
} IDispExVtbl_T;
struct IDispEx_T { const IDispExVtbl_T *lpVtbl; };

/* Minimal guest IDispatch extension object for IXSLProcessor::addObject */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    int calls;
} ExtObj_T;

static HRESULT WINAPI ext_qi(IDispatch *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { IDispatch_AddRef(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ext_ar(IDispatch *s) { return (ULONG)InterlockedIncrement(&((ExtObj_T *)s)->refs); }
static ULONG WINAPI ext_rl(IDispatch *s) { return (ULONG)InterlockedDecrement(&((ExtObj_T *)s)->refs); }
static HRESULT WINAPI ext_gtic(IDispatch *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI ext_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ext_gids(IDispatch *s, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids) {
    (void)s; (void)r; (void)l;
    if (c < 1 || !names[0]) return DISP_E_UNKNOWNNAME;
    if (_wcsicmp(names[0], L"tag") == 0) { ids[0] = 101; return S_OK; }
    if (_wcsicmp(names[0], L"add") == 0) { ids[0] = 102; return S_OK; }
    ids[0] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ext_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) {
    (void)r; (void)l; (void)f; (void)ei; (void)ae;
    ExtObj_T *e = (ExtObj_T *)s;
    e->calls++;
    if (!res) return S_OK;
    VariantInit(res);
    if (id == 101 && dp && dp->cArgs == 1) {
        VARIANT sv; VariantInit(&sv);
        if (VariantChangeType(&sv, &dp->rgvarg[0], 0, VT_BSTR) == S_OK) {
            WCHAR buf[128];
            swprintf(buf, 128, L"[%ls]", sv.bstrVal ? sv.bstrVal : L"");
            res->vt = VT_BSTR;
            res->bstrVal = SysAllocString(buf);
            VariantClear(&sv);
            return S_OK;
        }
    } else if (id == 102 && dp && dp->cArgs == 2) {
        VARIANT a, b; VariantInit(&a); VariantInit(&b);
        if (VariantChangeType(&a, &dp->rgvarg[1], 0, VT_R8) == S_OK &&
            VariantChangeType(&b, &dp->rgvarg[0], 0, VT_R8) == S_OK) {
            res->vt = VT_R8;
            res->dblVal = a.dblVal + b.dblVal;
            return S_OK;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_ext_vtbl = { ext_qi, ext_ar, ext_rl, ext_gtic, ext_gti, ext_gids, ext_inv };

static HRESULT disp_call(IDispatch *d, LPCWSTR name, WORD flags, VARIANT *res, int argc, VARIANT *argv)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { argv, NULL, (UINT)argc, 0 };
    DISPID putid = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp, res, NULL, NULL);
}

static void test_msxml(void)
{
    /* 6a. IDispatchEx on DOMDocument & NodeList */
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(hr == S_OK && doc, "CoCreateInstance DOMDocument60");
    if (!doc) return;

    VARIANT arg, res;
    VariantInit(&arg); VariantInit(&res);
    arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"<root><a/><b>hi</b></root>");
    CHECK(disp_call(doc, L"loadXML", DISPATCH_METHOD, &res, 1, &arg) == S_OK && res.boolVal == VARIANT_TRUE,
          "DOMDocument60 loadXML");
    VariantClear(&arg); VariantClear(&res);

    IDispEx_T *dex = NULL;
    CHECK(IDispatch_QueryInterface(doc, &IID_IDispatchEx_T, (void **)&dex) == S_OK && dex, "QI IDispatchEx on DOMDocument");
    if (dex) {
        /* Win11 26100 (S147-OPEN-15 / S147-RP-25): DOMDocument60::GetNextDispID returns E_NOTIMPL. */
        DISPID id = DISPID_STARTENUM;
        CHECK(dex->lpVtbl->GetNextDispID(dex, 0, id, &id) == E_NOTIMPL,
              "DOMDocument60 IDispatchEx::GetNextDispID -> E_NOTIMPL (S147-RP-25)");
        BSTR qname = SysAllocString(L"nodeName");
        DISPID nn_id = -1;
        CHECK(dex->lpVtbl->GetDispID(dex, qname, 0, &nn_id) == S_OK && nn_id != -1,
              "IDispatchEx::GetDispID(nodeName)");
        SysFreeString(qname);
        if (nn_id != -1) {
            BSTR nm = NULL;
            DWORD props = 0;
            CHECK(dex->lpVtbl->GetMemberName(dex, nn_id, &nm) == S_OK && nm && _wcsicmp(nm, L"nodeName") == 0,
                  "IDispatchEx::GetMemberName(nodeName)");
            CHECK(dex->lpVtbl->GetMemberProperties(dex, nn_id, 0xFFFF, &props) == S_OK && props != 0,
                  "IDispatchEx::GetMemberProperties(nodeName)");
            SysFreeString(nm);
        }
        dex->lpVtbl->Release(dex);
    }

    /* NodeList IDispatchEx dynamic indices */
    VariantInit(&arg); VariantInit(&res);
    arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"/root/*");
    if (disp_call(doc, L"selectNodes", DISPATCH_METHOD, &res, 1, &arg) == S_OK && res.vt == VT_DISPATCH && res.pdispVal) {
        IDispEx_T *ldex = NULL;
        if (IDispatch_QueryInterface(res.pdispVal, &IID_IDispatchEx_T, (void **)&ldex) == S_OK && ldex) {
            DISPID id = DISPID_STARTENUM;
            int found_0 = 0, found_1 = 0, found_len = 0, guard = 0;
            while (ldex->lpVtbl->GetNextDispID(ldex, 0, id, &id) == S_OK && ++guard < 200) {
                BSTR nm = NULL;
                if (ldex->lpVtbl->GetMemberName(ldex, id, &nm) == S_OK && nm) {
                    if (wcscmp(nm, L"0") == 0) found_0 = 1;
                    if (wcscmp(nm, L"1") == 0) found_1 = 1;
                    if (_wcsicmp(nm, L"length") == 0) found_len = 1;
                    SysFreeString(nm);
                }
            }
            CHECK(found_0 && found_1 && found_len,
                  "NodeList IDispatchEx enumerated 0,1,length (%d,%d,%d)", found_0, found_1, found_len);
            ldex->lpVtbl->Release(ldex);
        }
    }
    VariantClear(&arg); VariantClear(&res);

    /* 6b. XslProcessor: setStartMode, addParameter (ns + node + nodelist), addObject */
    IDispatch *xsl = NULL, *tpl = NULL;
    CHECK(CoCreateInstance(&CLSID_FTDOMDocument60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&xsl) == S_OK && xsl,
          "CoCreateInstance FTDOMDocument60");
    CHECK(CoCreateInstance(&CLSID_XSLTemplate60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&tpl) == S_OK && tpl,
          "CoCreateInstance XSLTemplate60");
    if (xsl && tpl) {
        const WCHAR *xslt_src =
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform' "
            L"xmlns:p='urn:p' xmlns:ext='urn:ext'>"
            L"<xsl:output method='text'/>"
            L"<xsl:param name='p:label' select=\"'none'\"/>"
            L"<xsl:param name='extNode'/>"
            L"<xsl:param name='extList'/>"
            L"<xsl:template match='/'>DEFAULT</xsl:template>"
            L"<xsl:template match='/' mode='alt'>"
            L"<xsl:value-of select='$p:label'/>|"
            L"<xsl:value-of select='$extNode'/>|"
            L"<xsl:value-of select='count($extList)'/>|"
            L"<xsl:value-of select='ext:tag(string(/root/b))'/>|"
            L"<xsl:value-of select='ext:add(19, 23)'/>|"
            L"<xsl:for-each select='$extList'><xsl:value-of select='ext:tag(string(.))'/></xsl:for-each>"
            L"</xsl:template>"
            L"</xsl:stylesheet>";
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(xslt_src);
        CHECK(disp_call(xsl, L"loadXML", DISPATCH_METHOD, &res, 1, &arg) == S_OK && res.boolVal == VARIANT_TRUE,
              "XSLT stylesheet loadXML");
        VariantClear(&arg); VariantClear(&res);

        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_DISPATCH; arg.pdispVal = xsl;
        HRESULT shr = disp_call(tpl, L"stylesheet", DISPATCH_PROPERTYPUTREF, &res, 1, &arg);
        if (shr == E_NOTIMPL && sizeof(void *) == 4) {
            /* i386 host without 32-bit libxslt.so.1 (see S140-RP-14) */
            printf("note: skipping XSLT runtime transform on i386 (host 32-bit libxslt.so.1 absent)\n");
        } else {
            CHECK(shr == S_OK, "XSLTemplate::putref_stylesheet (hr=%#lx)", (unsigned long)shr);
            VariantInit(&res);
            CHECK(disp_call(tpl, L"createProcessor", DISPATCH_METHOD, &res, 0, NULL) == S_OK &&
                  res.vt == VT_DISPATCH && res.pdispVal, "createProcessor");
            if (res.vt == VT_DISPATCH && res.pdispVal) {
                IDispatch *proc = res.pdispVal;
                /* input */
                VARIANT vi, vr; VariantInit(&vi); VariantInit(&vr);
                vi.vt = VT_DISPATCH; vi.pdispVal = doc;
                CHECK(disp_call(proc, L"input", DISPATCH_PROPERTYPUT, &vr, 1, &vi) == S_OK, "put_input");

                /* setStartMode("alt", "") */
                VARIANT sm[2]; VariantInit(&sm[0]); VariantInit(&sm[1]);
                sm[1].vt = VT_BSTR; sm[1].bstrVal = SysAllocString(L"alt");
                sm[0].vt = VT_BSTR; sm[0].bstrVal = SysAllocString(L"");
                CHECK(disp_call(proc, L"setStartMode", DISPATCH_METHOD, &vr, 2, sm) == S_OK, "setStartMode('alt')");
                VariantClear(&sm[0]); VariantClear(&sm[1]);

                /* addParameter namespaced: p:label = "NS_OK" in urn:p */
                VARIANT ap[3]; VariantInit(&ap[0]); VariantInit(&ap[1]); VariantInit(&ap[2]);
                ap[2].vt = VT_BSTR; ap[2].bstrVal = SysAllocString(L"label");
                ap[1].vt = VT_BSTR; ap[1].bstrVal = SysAllocString(L"NS_OK");
                ap[0].vt = VT_BSTR; ap[0].bstrVal = SysAllocString(L"urn:p");
                CHECK(disp_call(proc, L"addParameter", DISPATCH_METHOD, &vr, 3, ap) == S_OK, "addParameter namespaced");
                VariantClear(&ap[0]); VariantClear(&ap[1]); VariantClear(&ap[2]);

                /* addParameter node */
                IDispatch *pdoc = NULL;
                CoCreateInstance(&CLSID_DOMDocument60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&pdoc);
                if (pdoc) {
                    VARIANT xa, xr; VariantInit(&xa); VariantInit(&xr);
                    xa.vt = VT_BSTR; xa.bstrVal = SysAllocString(L"<wrap><n>NodeVal</n><i>1</i><i>2</i><i>3</i></wrap>");
                    disp_call(pdoc, L"loadXML", DISPATCH_METHOD, &xr, 1, &xa);
                    VariantClear(&xa); VariantClear(&xr);

                    xa.vt = VT_BSTR; xa.bstrVal = SysAllocString(L"/wrap/n");
                    if (disp_call(pdoc, L"selectSingleNode", DISPATCH_METHOD, &xr, 1, &xa) == S_OK && xr.vt == VT_DISPATCH) {
                        VARIANT np[2]; VariantInit(&np[0]); VariantInit(&np[1]);
                        np[1].vt = VT_BSTR; np[1].bstrVal = SysAllocString(L"extNode");
                        np[0] = xr;
                        CHECK(disp_call(proc, L"addParameter", DISPATCH_METHOD, &vr, 2, np) == S_OK, "addParameter node");
                        VariantClear(&np[1]);
                    }
                    VariantClear(&xa); VariantClear(&xr);

                    xa.vt = VT_BSTR; xa.bstrVal = SysAllocString(L"/wrap/i");
                    if (disp_call(pdoc, L"selectNodes", DISPATCH_METHOD, &xr, 1, &xa) == S_OK && xr.vt == VT_DISPATCH) {
                        VARIANT lp[2]; VariantInit(&lp[0]); VariantInit(&lp[1]);
                        lp[1].vt = VT_BSTR; lp[1].bstrVal = SysAllocString(L"extList");
                        lp[0] = xr;
                        CHECK(disp_call(proc, L"addParameter", DISPATCH_METHOD, &vr, 2, lp) == S_OK, "addParameter nodelist");
                        VariantClear(&lp[1]);
                    }
                    VariantClear(&xa); VariantClear(&xr);
                    IDispatch_Release(pdoc);
                }

                /* addObject */
                ExtObj_T ext = { &g_ext_vtbl, 1, 0 };
                VARIANT ao[2]; VariantInit(&ao[0]); VariantInit(&ao[1]);
                ao[1].vt = VT_DISPATCH; ao[1].pdispVal = (IDispatch *)&ext;
                ao[0].vt = VT_BSTR; ao[0].bstrVal = SysAllocString(L"urn:ext");
                CHECK(disp_call(proc, L"addObject", DISPATCH_METHOD, &vr, 2, ao) == S_OK, "addObject");
                VariantClear(&ao[0]);

                /* transform */
                VariantInit(&vr);
                CHECK(disp_call(proc, L"transform", DISPATCH_METHOD, &vr, 0, NULL) == S_OK &&
                      vr.vt == VT_BOOL && vr.boolVal == VARIANT_TRUE, "IXSLProcessor::transform");
                VariantClear(&vr);

                VariantInit(&vr);
                CHECK(disp_call(proc, L"output", DISPATCH_PROPERTYGET, &vr, 0, NULL) == S_OK &&
                      vr.vt == VT_BSTR && vr.bstrVal &&
                      wcscmp(vr.bstrVal, L"NS_OK|NodeVal|3|[hi]|42|[1][2][3]") == 0,
                      "XSLT output exact (got='%ls')", (vr.vt == VT_BSTR && vr.bstrVal) ? vr.bstrVal : L"<null>");
                CHECK(ext.calls == 5, "addObject extension methods invoked 5 times incl for-each (got=%d)", ext.calls);
                VariantClear(&vr);

                /* R1 #2: 2nd transform() on same compiled stylesheet & processor must keep working */
                VariantInit(&vr);
                CHECK(disp_call(proc, L"transform", DISPATCH_METHOD, &vr, 0, NULL) == S_OK &&
                      vr.vt == VT_BOOL && vr.boolVal == VARIANT_TRUE, "IXSLProcessor::transform #2");
                VariantClear(&vr);
                VariantInit(&vr);
                CHECK(disp_call(proc, L"output", DISPATCH_PROPERTYGET, &vr, 0, NULL) == S_OK &&
                      vr.vt == VT_BSTR && vr.bstrVal &&
                      wcscmp(vr.bstrVal, L"NS_OK|NodeVal|3|[hi]|42|[1][2][3]") == 0 &&
                      ext.calls == 10,
                      "XSLT 2nd transform exact (calls=%d)", ext.calls);
                VariantClear(&vr);

                /* Remove object via addObject(NULL, uri) */
                VariantInit(&ao[0]); VariantInit(&ao[1]);
                ao[1].vt = VT_DISPATCH; ao[1].pdispVal = NULL;
                ao[0].vt = VT_BSTR; ao[0].bstrVal = SysAllocString(L"urn:ext");
                CHECK(disp_call(proc, L"addObject", DISPATCH_METHOD, &vr, 2, ao) == S_OK, "addObject(NULL) removes");
                VariantClear(&ao[0]);

                VariantClear(&res);
            }
        }
    }
    if (tpl) IDispatch_Release(tpl);
    if (xsl) IDispatch_Release(xsl);
    IDispatch_Release(doc);
}

/* =====================================================================
 * 7 & 8. TaskSchd: EventTrigger::ValueQueries, GetRunTimes > 100000,
 *        ShowMessage & ComHandler actions in taskschd_engine
 * ===================================================================== */
static const GUID CLSID_TaskScheduler_T = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID IID_ITaskService_T    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static const GUID IID_IEventTrigger_T   = { 0xd45b0167, 0x9653, 0x4eef, { 0xb9, 0x4f, 0x07, 0x32, 0xca, 0x7a, 0xf2, 0x51 } };
static const GUID IID_IRegisteredTask_T = { 0x9c86f320, 0xdee3, 0x4dd1, { 0xb9, 0x72, 0xa3, 0x03, 0xf2, 0x6b, 0x06, 0x1e } };

typedef struct IRegTask_T IRegTask_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRegTask_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRegTask_T *);
    ULONG   (WINAPI *Release)(IRegTask_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IRegTask_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IRegTask_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IRegTask_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IRegTask_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(IRegTask_T *, BSTR *);
    HRESULT (WINAPI *get_Path)(IRegTask_T *, BSTR *);
    HRESULT (WINAPI *get_State)(IRegTask_T *, int *);
    HRESULT (WINAPI *get_Enabled)(IRegTask_T *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Enabled)(IRegTask_T *, VARIANT_BOOL);
    HRESULT (WINAPI *Run)(IRegTask_T *, VARIANT, IDispatch **);
    HRESULT (WINAPI *RunEx)(IRegTask_T *, VARIANT, LONG, LONG, BSTR, IDispatch **);
    HRESULT (WINAPI *GetInstances)(IRegTask_T *, LONG, IDispatch **);
    HRESULT (WINAPI *get_LastRunTime)(IRegTask_T *, DATE *);
    HRESULT (WINAPI *get_LastTaskResult)(IRegTask_T *, LONG *);
    HRESULT (WINAPI *get_NumberOfMissedRuns)(IRegTask_T *, LONG *);
    HRESULT (WINAPI *get_NextRunTime)(IRegTask_T *, DATE *);
    HRESULT (WINAPI *get_Definition)(IRegTask_T *, IDispatch **);
    HRESULT (WINAPI *get_Xml)(IRegTask_T *, BSTR *);
    HRESULT (WINAPI *GetSecurityDescriptor)(IRegTask_T *, LONG, BSTR *);
    HRESULT (WINAPI *SetSecurityDescriptor)(IRegTask_T *, BSTR, LONG);
    HRESULT (WINAPI *Stop)(IRegTask_T *, LONG);
    HRESULT (WINAPI *GetRunTimes)(IRegTask_T *, const SYSTEMTIME *, const SYSTEMTIME *, DWORD *, SYSTEMTIME **);
} IRegTaskVtbl_T;
struct IRegTask_T { const IRegTaskVtbl_T *lpVtbl; };

typedef struct IEvtTrig_T IEvtTrig_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEvtTrig_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEvtTrig_T *);
    ULONG   (WINAPI *Release)(IEvtTrig_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IEvtTrig_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IEvtTrig_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IEvtTrig_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IEvtTrig_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Type)(IEvtTrig_T *, int *);
    HRESULT (WINAPI *get_Id)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_Id)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_Repetition)(IEvtTrig_T *, IDispatch **);
    HRESULT (WINAPI *put_Repetition)(IEvtTrig_T *, IDispatch *);
    HRESULT (WINAPI *get_ExecutionTimeLimit)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_ExecutionTimeLimit)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_StartBoundary)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_StartBoundary)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_EndBoundary)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_EndBoundary)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_Enabled)(IEvtTrig_T *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Enabled)(IEvtTrig_T *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Subscription)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_Subscription)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_Delay)(IEvtTrig_T *, BSTR *);
    HRESULT (WINAPI *put_Delay)(IEvtTrig_T *, BSTR);
    HRESULT (WINAPI *get_ValueQueries)(IEvtTrig_T *, IDispatch **);
    HRESULT (WINAPI *put_ValueQueries)(IEvtTrig_T *, IDispatch *);
} IEvtTrigVtbl_T;
struct IEvtTrig_T { const IEvtTrigVtbl_T *lpVtbl; };

static void test_taskschd(void)
{
    IDispatch *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler_T, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_T, (void **)&svc);
    CHECK(hr == S_OK && svc, "CoCreateInstance TaskScheduler");
    if (!svc) return;

    VARIANT vr; VariantInit(&vr);
    CHECK(disp_call(svc, L"Connect", DISPATCH_METHOD, &vr, 0, NULL) == S_OK, "ITaskService::Connect");

    /* 7a. IEventTrigger::get_ValueQueries / put_ValueQueries + XML round-trip */
    VARIANT tdv; VariantInit(&tdv);
    VARIANT z; VariantInit(&z); z.vt = VT_I4; z.lVal = 0;
    CHECK(disp_call(svc, L"NewTask", DISPATCH_METHOD, &tdv, 1, &z) == S_OK && tdv.vt == VT_DISPATCH && tdv.pdispVal, "NewTask");
    if (tdv.vt == VT_DISPATCH && tdv.pdispVal) {
        IDispatch *td = tdv.pdispVal;
        VARIANT trigs; VariantInit(&trigs);
        CHECK(disp_call(td, L"Triggers", DISPATCH_PROPERTYGET, &trigs, 0, NULL) == S_OK && trigs.vt == VT_DISPATCH, "get Triggers");
        if (trigs.vt == VT_DISPATCH && trigs.pdispVal) {
            VARIANT etype, trig; VariantInit(&etype); VariantInit(&trig);
            etype.vt = VT_I4; etype.lVal = 0 /* TASK_TRIGGER_EVENT */;
            CHECK(disp_call(trigs.pdispVal, L"Create", DISPATCH_METHOD, &trig, 1, &etype) == S_OK && trig.vt == VT_DISPATCH,
                  "Create EventTrigger");
            if (trig.vt == VT_DISPATCH && trig.pdispVal) {
                IEvtTrig_T *et = NULL;
                CHECK(IDispatch_QueryInterface(trig.pdispVal, &IID_IEventTrigger_T, (void **)&et) == S_OK && et, "QI IEventTrigger");
                if (et) {
                    CHECK(et->lpVtbl->get_ValueQueries(et, NULL) == E_POINTER, "get_ValueQueries(NULL) == E_POINTER");
                    IDispatch *vq = NULL;
                    CHECK(et->lpVtbl->get_ValueQueries(et, &vq) == S_OK && vq != NULL, "get_ValueQueries(&vq)");
                    if (vq) {
                        VARIANT args[2], pr, cnt;
                        VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&pr); VariantInit(&cnt);
                        args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"EvUser");
                        args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"Event/System/Security/@UserID");
                        CHECK(disp_call(vq, L"Create", DISPATCH_METHOD, &pr, 2, args) == S_OK && pr.vt == VT_DISPATCH,
                              "ValueQueries::Create");
                        VariantClear(&args[0]); VariantClear(&args[1]); VariantClear(&pr);

                        CHECK(disp_call(vq, L"Count", DISPATCH_PROPERTYGET, &cnt, 0, NULL) == S_OK && cnt.lVal == 1,
                              "ValueQueries::Count == 1 (got=%ld)", (long)cnt.lVal);
                        VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 1;
                        CHECK(disp_call(vq, L"Item", DISPATCH_PROPERTYGET, &pr, 1, &idx) == S_OK && pr.vt == VT_DISPATCH && pr.pdispVal,
                              "ValueQueries::Item(1)");
                        if (pr.vt == VT_DISPATCH && pr.pdispVal) {
                            VARIANT nm, vl; VariantInit(&nm); VariantInit(&vl);
                            CHECK(disp_call(pr.pdispVal, L"Name", DISPATCH_PROPERTYGET, &nm, 0, NULL) == S_OK &&
                                  nm.vt == VT_BSTR && wcscmp(nm.bstrVal, L"EvUser") == 0, "Pair::Name");
                            CHECK(disp_call(pr.pdispVal, L"Value", DISPATCH_PROPERTYGET, &vl, 0, NULL) == S_OK &&
                                  vl.vt == VT_BSTR && wcscmp(vl.bstrVal, L"Event/System/Security/@UserID") == 0, "Pair::Value");
                            VariantClear(&nm); VariantClear(&vl);
                        }
                        VariantClear(&pr);

                        /* Verify XML contains <ValueQueries> and <Value name="EvUser"> */
                        VARIANT xmlv; VariantInit(&xmlv);
                        CHECK(disp_call(td, L"XmlText", DISPATCH_PROPERTYGET, &xmlv, 0, NULL) == S_OK &&
                              xmlv.vt == VT_BSTR && wcsstr(xmlv.bstrVal, L"<ValueQueries>") &&
                              wcsstr(xmlv.bstrVal, L"EvUser"), "XmlText contains ValueQueries");
                        VariantClear(&xmlv);

                        /* put_ValueQueries(NULL) clears */
                        CHECK(et->lpVtbl->put_ValueQueries(et, NULL) == S_OK, "put_ValueQueries(NULL) == S_OK");
                        CHECK(disp_call(vq, L"Count", DISPATCH_PROPERTYGET, &cnt, 0, NULL) == S_OK && cnt.lVal == 0,
                              "ValueQueries cleared by put_ValueQueries(NULL)");
                        IDispatch_Release(vq);
                    }
                    et->lpVtbl->Release(et);
                }
            }
            VariantClear(&trig);
        }
        VariantClear(&trigs);
    }
    VariantClear(&tdv);

    /* Get root folder for registration tests */
    VARIANT fp, folder; VariantInit(&fp); VariantInit(&folder);
    fp.vt = VT_BSTR; fp.bstrVal = SysAllocString(L"\\");
    CHECK(disp_call(svc, L"GetFolder", DISPATCH_METHOD, &folder, 1, &fp) == S_OK && folder.vt == VT_DISPATCH && folder.pdispVal,
          "GetFolder(\\)");
    VariantClear(&fp);
    if (folder.vt != VT_DISPATCH || !folder.pdispVal) { IDispatch_Release(svc); return; }
    IDispatch *rf = folder.pdispVal;

    /* 7b. IRegisteredTask::GetRunTimes > 100,000 cap removal */
    {
        const WCHAR *xml_big =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Triggers><TimeTrigger>"
            L"<StartBoundary>2026-01-01T00:00:00</StartBoundary>"
            L"<Repetition><Interval>PT1M</Interval></Repetition>"
            L"</TimeTrigger></Triggers>"
            L"<Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>"
            L"</Task>";
        VARIANT a[6], rt;
        for (int i = 0; i < 6; i++) VariantInit(&a[i]);
        VariantInit(&rt);
        a[5].vt = VT_BSTR; a[5].bstrVal = SysAllocString(L"W8_BigRunTimes");
        a[4].vt = VT_BSTR; a[4].bstrVal = SysAllocString(xml_big);
        a[3].vt = VT_I4;   a[3].lVal = 6 /* TASK_CREATE_OR_UPDATE */;
        a[2].vt = VT_EMPTY;
        a[1].vt = VT_EMPTY;
        a[0].vt = VT_I4;   a[0].lVal = 3 /* TASK_LOGON_INTERACTIVE_TOKEN */;
        HRESULT rhr = disp_call(rf, L"RegisterTask", DISPATCH_METHOD, &rt, 6, a);
        CHECK(rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal, "RegisterTask W8_BigRunTimes (hr=%#lx)", (unsigned long)rhr);
        if (rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal) {
            IRegTask_T *task = NULL;
            if (IDispatch_QueryInterface(rt.pdispVal, &IID_IRegisteredTask_T, (void **)&task) == S_OK && task) {
                SYSTEMTIME st = { 2026, 1, 0, 1, 0, 0, 0, 0 };
                SYSTEMTIME en = { 2026, 4, 0, 1, 0, 0, 0, 0 }; /* 90 days * 1440 = 129,600 runs */
                DWORD cnt = 100050;
                SYSTEMTIME *times = NULL;
                HRESULT ghr = task->lpVtbl->GetRunTimes(task, &st, &en, &cnt, &times);
                CHECK(ghr == S_FALSE && cnt == 100050 && times != NULL,
                      "GetRunTimes > 100000 uncap (hr=%#lx cnt=%lu)", (unsigned long)ghr, (unsigned long)cnt);
                if (times) CoTaskMemFree(times);
                task->lpVtbl->Release(task);
            }
        }
        VariantClear(&rt);
        VARIANT del[2]; VariantInit(&del[0]); VariantInit(&del[1]);
        del[1].vt = VT_BSTR; del[1].bstrVal = SysAllocString(L"W8_BigRunTimes");
        del[0].vt = VT_I4;   del[0].lVal = 0;
        disp_call(rf, L"DeleteTask", DISPATCH_METHOD, &vr, 2, del);
        VariantClear(&del[1]);
        for (int i = 0; i < 6; i++) VariantClear(&a[i]);
    }

    /* 8a. TASK_ACTION_SHOW_MESSAGE in taskschd_engine */
    {
        const WCHAR *xml_msg =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Settings><AllowStartOnDemand>true</AllowStartOnDemand></Settings>"
            L"<Actions><ShowMessage><Title>W8Title</Title><Body>W8Body</Body></ShowMessage></Actions>"
            L"</Task>";
        VARIANT a[6], rt;
        for (int i = 0; i < 6; i++) VariantInit(&a[i]);
        VariantInit(&rt);
        a[5].vt = VT_BSTR; a[5].bstrVal = SysAllocString(L"W8_ShowMsg");
        a[4].vt = VT_BSTR; a[4].bstrVal = SysAllocString(xml_msg);
        a[3].vt = VT_I4;   a[3].lVal = 6;
        a[2].vt = VT_EMPTY; a[1].vt = VT_EMPTY;
        a[0].vt = VT_I4;   a[0].lVal = 3;
        HRESULT rhr = disp_call(rf, L"RegisterTask", DISPATCH_METHOD, &rt, 6, a);
        CHECK(rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal, "RegisterTask W8_ShowMsg (hr=%#lx)", (unsigned long)rhr);
        if (rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal) {
            IRegTask_T *task = NULL;
            if (IDispatch_QueryInterface(rt.pdispVal, &IID_IRegisteredTask_T, (void **)&task) == S_OK && task) {
                VARIANT empty; VariantInit(&empty);
                IDispatch *inst = NULL;
                HRESULT run_hr = task->lpVtbl->Run(task, empty, &inst);
                CHECK(run_hr == S_OK, "Run W8_ShowMsg (hr=%#lx)", (unsigned long)run_hr);
                if (inst) IDispatch_Release(inst);
                LONG last_res = (LONG)0x00041301;
                for (int i = 0; i < 60; i++) {
                    task->lpVtbl->get_LastTaskResult(task, &last_res);
                    if (last_res != 0x00041301 && last_res != 0x00041303) break;
                    Sleep(25);
                }
                CHECK(last_res == 0, "ShowMessage action completed S_OK (got=%#lx)", (unsigned long)last_res);
                task->lpVtbl->Release(task);
            }
        }
        VariantClear(&rt);
        VARIANT del[2]; VariantInit(&del[0]); VariantInit(&del[1]);
        del[1].vt = VT_BSTR; del[1].bstrVal = SysAllocString(L"W8_ShowMsg");
        del[0].vt = VT_I4;   del[0].lVal = 0;
        disp_call(rf, L"DeleteTask", DISPATCH_METHOD, &vr, 2, del);
        VariantClear(&del[1]);
        for (int i = 0; i < 6; i++) VariantClear(&a[i]);
    }

    /* 8b. TASK_ACTION_COM_HANDLER in taskschd_engine (verifies CoCreateInstance dispatch -> REGDB_E_CLASSNOTREG, not E_NOTIMPL) */
    {
        const WCHAR *xml_com =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Settings><AllowStartOnDemand>true</AllowStartOnDemand></Settings>"
            L"<Actions><ComHandler>"
            L"<ClassId>{11223344-5566-7788-99AA-BBCCDDEEFF00}</ClassId>"
            L"<Data>hello-com</Data>"
            L"</ComHandler></Actions>"
            L"</Task>";
        VARIANT a[6], rt;
        for (int i = 0; i < 6; i++) VariantInit(&a[i]);
        VariantInit(&rt);
        a[5].vt = VT_BSTR; a[5].bstrVal = SysAllocString(L"W8_ComHandler");
        a[4].vt = VT_BSTR; a[4].bstrVal = SysAllocString(xml_com);
        a[3].vt = VT_I4;   a[3].lVal = 6;
        a[2].vt = VT_EMPTY; a[1].vt = VT_EMPTY;
        a[0].vt = VT_I4;   a[0].lVal = 3;
        HRESULT rhr = disp_call(rf, L"RegisterTask", DISPATCH_METHOD, &rt, 6, a);
        CHECK(rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal, "RegisterTask W8_ComHandler (hr=%#lx)", (unsigned long)rhr);
        if (rhr == S_OK && rt.vt == VT_DISPATCH && rt.pdispVal) {
            IRegTask_T *task = NULL;
            if (IDispatch_QueryInterface(rt.pdispVal, &IID_IRegisteredTask_T, (void **)&task) == S_OK && task) {
                VARIANT empty; VariantInit(&empty);
                IDispatch *inst = NULL;
                HRESULT run_hr = task->lpVtbl->Run(task, empty, &inst);
                CHECK(run_hr == S_OK, "Run W8_ComHandler (hr=%#lx)", (unsigned long)run_hr);
                if (inst) IDispatch_Release(inst);
                LONG last_res = (LONG)0x00041301;
                for (int i = 0; i < 60; i++) {
                    task->lpVtbl->get_LastTaskResult(task, &last_res);
                    if (last_res != 0x00041301 && last_res != 0x00041303) break;
                    Sleep(25);
                }
                CHECK((HRESULT)last_res == REGDB_E_CLASSNOTREG,
                      "ComHandler dispatched CoCreateInstance -> REGDB_E_CLASSNOTREG (got=%#lx)", (unsigned long)last_res);
                task->lpVtbl->Release(task);
            }
        }
        VariantClear(&rt);
        VARIANT del[2]; VariantInit(&del[0]); VariantInit(&del[1]);
        del[1].vt = VT_BSTR; del[1].bstrVal = SysAllocString(L"W8_ComHandler");
        del[0].vt = VT_I4;   del[0].lVal = 0;
        disp_call(rf, L"DeleteTask", DISPATCH_METHOD, &vr, 2, del);
        VariantClear(&del[1]);
        for (int i = 0; i < 6; i++) VariantClear(&a[i]);
    }

    VariantClear(&folder);
    IDispatch_Release(svc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    WCHAR tmp_dir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t l = wcslen(tmp_dir);
    if (l > 0 && tmp_dir[l - 1] == L'\\') tmp_dir[l - 1] = 0;

    test_pdh(tmp_dir);
    test_winspool();
    test_eat_grouped_sat(tmp_dir);
    test_msisip(tmp_dir);
    test_propsys();
    test_msxml();
    test_taskschd();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_STUBS_P1_W8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P1_W8_1440 OK\n");
    return 0;
}
