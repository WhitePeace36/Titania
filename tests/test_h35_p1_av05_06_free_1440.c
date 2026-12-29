/* Regression test for Bug Hunt 35 P1 H35-AV-05 & H35-AV-06 across 6 free files:
 *   1. webservices.cpp:   try_str_reserve/try_alloc_probe on fault/error/URL strings + WsGetFaultErrorDetail Box unwind
 *   2. comdlg.cpp:        try_str_reserve/try_vec_grow in try_peek_{w,a}str_c & IFileOpenDialog::SetFileTypes
 *   3. advpack.cpp:       try_vec_grow/checked_add in compute_reboot_token, SetPerUserSecValuesW, TranslateInfString*, RegInstallA
 *   4. dshow_source.cpp:  Splitter::start_streaming BoxVec unwind across NewSegment + async_reader_load CallRefs
 *   5. media_mv2_dlls.cpp: DriverStoreEnumW / DriverStoreOfflineEnumDriverPackage{W,A} BoxVec/Box unwind across callbacks
 *   6. wlanapi.cpp:       dispatch_wlan_event / on_net_change BoxVec + notification lifecycle
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <commdlg.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1. webservices.cpp (H35-AV-05 + H35-AV-06)
 * ========================================================================= */
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } T_WS_XML_STRING;
typedef struct { ULONG length; WCHAR *chars; } T_WS_STRING;
typedef struct {
    T_WS_XML_STRING *elementLocalName;
    T_WS_XML_STRING *elementNs;
    ULONG type;
    void *typeDescription;
} T_WS_ELEMENT_DESCRIPTION;
typedef struct {
    T_WS_XML_STRING *action;
    T_WS_ELEMENT_DESCRIPTION *detailElementDescription;
} T_WS_FAULT_DETAIL_DESCRIPTION;
typedef HRESULT (WINAPI *fn_ws_read_cb)(void *reader, ULONG type, void *typeState,
                                        ULONG readOption, void *heap, void *val,
                                        ULONG valSize, void *err);
typedef struct {
    ULONG size;
    ULONG alignment;
    fn_ws_read_cb readCallback;
    void *writeCallback;
    void *descriptionData;
    void *defaultValue;
} T_WS_CUSTOM_TYPE_DESCRIPTION;
typedef struct { ULONG scheme; } T_WS_URL;
typedef struct {
    T_WS_URL url;
    T_WS_STRING host;
    USHORT port;
    T_WS_STRING portAsString;
    T_WS_STRING path;
    T_WS_STRING query;
    T_WS_STRING fragment;
} T_WS_HTTP_URL;

static jmp_buf g_ws_jmp;
static int g_ws_cb_calls = 0;

static HRESULT WINAPI ws_read_longjmp_cb(void *reader, ULONG type, void *typeState,
                                         ULONG readOption, void *heap, void *val,
                                         ULONG valSize, void *err)
{
    (void)reader; (void)type; (void)typeState; (void)readOption;
    (void)heap; (void)val; (void)valSize; (void)err;
    g_ws_cb_calls++;
    longjmp(g_ws_jmp, 1);
    return S_OK;
}

static void test_webservices(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "load webservices.dll");
    if (!ws) return;

    typedef HRESULT (WINAPI *pWsCreateError)(void *, ULONG, void **);
    typedef void    (WINAPI *pWsFreeError)(void *);
    typedef HRESULT (WINAPI *pWsCreateHeap)(SIZE_T, SIZE_T, void *, ULONG, void **, void *);
    typedef void    (WINAPI *pWsFreeHeap)(void *);
    typedef HRESULT (WINAPI *pWsAddErrorString)(void *, const T_WS_STRING *);
    typedef HRESULT (WINAPI *pWsSetFaultErrorProperty)(void *, ULONG, const void *, ULONG);
    typedef HRESULT (WINAPI *pWsSetFaultErrorDetail)(void *, const T_WS_ELEMENT_DESCRIPTION *, ULONG, const void *, ULONG);
    typedef HRESULT (WINAPI *pWsGetFaultErrorDetail)(void *, const T_WS_FAULT_DETAIL_DESCRIPTION *, ULONG, void *, void *, ULONG);
    typedef HRESULT (WINAPI *pWsCombineUrl)(const T_WS_STRING *, const T_WS_STRING *, ULONG, void *, T_WS_STRING *, void *);
    typedef HRESULT (WINAPI *pWsEncodeUrl)(const T_WS_URL *, ULONG, void *, T_WS_STRING *, void *);

    pWsCreateError fCreateErr = (pWsCreateError)(void *)GetProcAddress(ws, "WsCreateError");
    pWsFreeError fFreeErr = (pWsFreeError)(void *)GetProcAddress(ws, "WsFreeError");
    pWsCreateHeap fCreateHeap = (pWsCreateHeap)(void *)GetProcAddress(ws, "WsCreateHeap");
    pWsFreeHeap fFreeHeap = (pWsFreeHeap)(void *)GetProcAddress(ws, "WsFreeHeap");
    pWsAddErrorString fAddStr = (pWsAddErrorString)(void *)GetProcAddress(ws, "WsAddErrorString");
    pWsSetFaultErrorProperty fSetFP = (pWsSetFaultErrorProperty)(void *)GetProcAddress(ws, "WsSetFaultErrorProperty");
    pWsSetFaultErrorDetail fSetFD = (pWsSetFaultErrorDetail)(void *)GetProcAddress(ws, "WsSetFaultErrorDetail");
    pWsGetFaultErrorDetail fGetFD = (pWsGetFaultErrorDetail)(void *)GetProcAddress(ws, "WsGetFaultErrorDetail");
    pWsCombineUrl fCombineUrl = (pWsCombineUrl)(void *)GetProcAddress(ws, "WsCombineUrl");
    pWsEncodeUrl fEncodeUrl = (pWsEncodeUrl)(void *)GetProcAddress(ws, "WsEncodeUrl");
    CHECK(fCreateErr && fFreeErr && fCreateHeap && fFreeHeap && fAddStr &&
          fSetFP && fSetFD && fGetFD && fCombineUrl && fEncodeUrl, "webservices exports");
    if (!fCreateErr || !fFreeErr || !fCreateHeap || !fFreeHeap || !fAddStr ||
        !fSetFP || !fSetFD || !fGetFD || !fCombineUrl || !fEncodeUrl) return;

    void *err = NULL, *heap = NULL;
    CHECK(SUCCEEDED(fCreateErr(NULL, 0, &err)) && err, "WsCreateError");
    CHECK(SUCCEEDED(fCreateHeap(131072, 0, NULL, 0, &heap, NULL)) && heap, "WsCreateHeap");

    /* Valid WsAddErrorString + huge length rejection */
    static WCHAR ok_msg[] = L"h35-valid-error-string-longer-than-sso-threshold-1234567890";
    T_WS_STRING s_ok = { (ULONG)(sizeof(ok_msg) / sizeof(WCHAR) - 1), ok_msg };
    CHECK(SUCCEEDED(fAddStr(err, &s_ok)), "WsAddErrorString valid");
    T_WS_STRING s_huge = { 0x7FFFFFFFu, ok_msg };
    CHECK(FAILED(fAddStr(err, &s_huge)), "WsAddErrorString huge length fails cleanly");

    /* WsSetFaultErrorProperty(ACTION=1): valid long action + huge length rejection */
    static const char act_str[] = "http://example.org/h35/very/long/fault/action/exceeding/sso/capacity/0123456789";
    T_WS_XML_STRING act_ok = { (ULONG)(sizeof(act_str) - 1), (BYTE *)act_str, NULL, 0 };
    CHECK(SUCCEEDED(fSetFP(err, 1 /* WS_FAULT_ERROR_PROPERTY_ACTION */, &act_ok, sizeof(act_ok))),
          "WsSetFaultErrorProperty ACTION valid");
    T_WS_XML_STRING act_huge = { 0x7FFFFFFFu, (BYTE *)act_str, NULL, 0 };
    CHECK(FAILED(fSetFP(err, 1, &act_huge, sizeof(act_huge))),
          "WsSetFaultErrorProperty ACTION huge fails cleanly");

    /* WsSetFaultErrorDetail + WsGetFaultErrorDetail normal, huge length, and longjmp unwind */
    static const char elem_name_str[] = "H35LongDetailElementNameExceedingSmallStringOptimizationThreshold0123456789";
    static const char elem_ns_str[] = "http://example.org/h35/namespace/exceeding/small/string/optimization/0123456789";
    T_WS_XML_STRING ename = { (ULONG)(sizeof(elem_name_str) - 1), (BYTE *)elem_name_str, NULL, 0 };
    T_WS_XML_STRING ens = { (ULONG)(sizeof(elem_ns_str) - 1), (BYTE *)elem_ns_str, NULL, 0 };
    T_WS_ELEMENT_DESCRIPTION ed_u32 = { &ename, &ens, 7 /* WS_UINT32_TYPE */, NULL };
    ULONG val_in = 0x12345678u, val_out = 0;
    CHECK(SUCCEEDED(fSetFD(err, &ed_u32, 1 /* WS_WRITE_REQUIRED_VALUE */, &val_in, sizeof(val_in))),
          "WsSetFaultErrorDetail valid");

    T_WS_FAULT_DETAIL_DESCRIPTION fdd_ok = { &act_ok, &ed_u32 };
    CHECK(SUCCEEDED(fGetFD(err, &fdd_ok, 1 /* WS_READ_REQUIRED_VALUE */, heap, &val_out, sizeof(val_out))) &&
          val_out == val_in, "WsGetFaultErrorDetail valid");

    /* Huge lengths on elementLocalName / elementNs / action */
    T_WS_XML_STRING ename_huge = { 0x7FFFFFFFu, (BYTE *)elem_name_str, NULL, 0 };
    T_WS_ELEMENT_DESCRIPTION ed_huge = { &ename_huge, &ens, 7, NULL };
    T_WS_FAULT_DETAIL_DESCRIPTION fdd_huge = { &act_ok, &ed_huge };
    CHECK(FAILED(fGetFD(err, &fdd_huge, 1, heap, &val_out, sizeof(val_out))),
          "WsGetFaultErrorDetail huge localName fails cleanly");

    /* Repeated longjmp unwinds out of WS_CUSTOM_TYPE readCallback inside WsGetFaultErrorDetail */
    T_WS_CUSTOM_TYPE_DESCRIPTION ctd = { sizeof(ULONG), 4, ws_read_longjmp_cb, NULL, NULL, NULL };
    T_WS_ELEMENT_DESCRIPTION ed_custom = { &ename, &ens, 27 /* WS_CUSTOM_TYPE */, &ctd };
    T_WS_FAULT_DETAIL_DESCRIPTION fdd_custom = { &act_ok, &ed_custom };
    g_ws_cb_calls = 0;
    for (int i = 0; i < 32; i++) {
        if (setjmp(g_ws_jmp) == 0) {
            ULONG tmp = 0;
            fGetFD(err, &fdd_custom, 1, heap, &tmp, sizeof(tmp));
            CHECK(0, "WsGetFaultErrorDetail custom cb should have longjmp'd");
        }
    }
    CHECK(g_ws_cb_calls == 32, "WsGetFaultErrorDetail longjmp unwind ran 32 times");

    /* Normal read still succeeds cleanly after 32 unwinds */
    val_out = 0;
    CHECK(SUCCEEDED(fGetFD(err, &fdd_ok, 1, heap, &val_out, sizeof(val_out))) && val_out == val_in,
          "WsGetFaultErrorDetail valid after unwinds");

    /* WsCombineUrl + WsEncodeUrl normal & huge length rejection */
    static WCHAR base_u[] = L"http://example.org/dir/sub/page.html";
    static WCHAR ref_u[] = L"../other/target.html?k=v#frag";
    T_WS_STRING s_base = { (ULONG)(sizeof(base_u) / sizeof(WCHAR) - 1), base_u };
    T_WS_STRING s_ref = { (ULONG)(sizeof(ref_u) / sizeof(WCHAR) - 1), ref_u };
    T_WS_STRING s_res = { 0, NULL };
    CHECK(SUCCEEDED(fCombineUrl(&s_base, &s_ref, 0, heap, &s_res, NULL)) && s_res.length > 0 && s_res.chars,
          "WsCombineUrl valid");
    T_WS_STRING s_ref_huge = { 0x7FFFFFFFu, ref_u };
    CHECK(FAILED(fCombineUrl(&s_base, &s_ref_huge, 0, heap, &s_res, NULL)),
          "WsCombineUrl huge ref fails cleanly");

    T_WS_HTTP_URL hu;
    memset(&hu, 0, sizeof(hu));
    hu.url.scheme = 0; /* WS_URL_HTTP_SCHEME_TYPE */
    hu.host.chars = base_u;
    hu.host.length = 0x7FFFFFFFu;
    CHECK(FAILED(fEncodeUrl(&hu.url, 0, heap, &s_res, NULL)), "WsEncodeUrl huge host fails cleanly");

    fFreeHeap(heap);
    fFreeErr(err);
    FreeLibrary(ws);
}

/* =========================================================================
 * 2. comdlg.cpp (H35-AV-05: try_peek_{w,a}str_c & IFileOpenDialog::SetFileTypes)
 * ========================================================================= */
static const GUID CLSID_FileOpenDialog_ = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
static const GUID IID_IFileDialog_      = { 0x42f85136, 0xdb7e, 0x439c, { 0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8 } };

typedef struct { const WCHAR *pszName; const WCHAR *pszSpec; } T_COMDLG_FILTERSPEC;
typedef struct IFileDialogV_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Show)(void *, HWND);
    HRESULT (WINAPI *SetFileTypes)(void *, UINT, const T_COMDLG_FILTERSPEC *);
    HRESULT (WINAPI *SetFileTypeIndex)(void *, UINT);
    HRESULT (WINAPI *GetFileTypeIndex)(void *, UINT *);
} IFileDialogV_;
typedef struct { const IFileDialogV_ *lpVtbl; } T_IFileDialog;

static void test_comdlg(void)
{
    T_IFileDialog *dlg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog_, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IFileDialog_, (void **)&dlg);
    CHECK(SUCCEEDED(hr) && dlg != NULL, "CoCreateInstance CLSID_FileOpenDialog");
    if (!dlg) return;

    T_COMDLG_FILTERSPEC specs[2] = {
        { L"Long Filter Description Exceeding Small String Optimization Buffer 0123456789", L"*.txt;*.log;*.dat" },
        { L"All Files (*.*)", L"*.*" }
    };
    /* Huge counts must fail cleanly without std::abort() or i386 length_error */
    CHECK(FAILED(dlg->lpVtbl->SetFileTypes(dlg, 0x7FFFFFFFu, specs)), "SetFileTypes huge n=0x7FFFFFFF fails cleanly");
    CHECK(FAILED(dlg->lpVtbl->SetFileTypes(dlg, 0x20000000u, specs)), "SetFileTypes huge n=0x20000000 fails cleanly");
    /* Valid call succeeds */
    CHECK(SUCCEEDED(dlg->lpVtbl->SetFileTypes(dlg, 2, specs)), "SetFileTypes valid");
    UINT idx = 0;
    CHECK(SUCCEEDED(dlg->lpVtbl->SetFileTypeIndex(dlg, 2)), "SetFileTypeIndex(2)");
    CHECK(SUCCEEDED(dlg->lpVtbl->GetFileTypeIndex(dlg, &idx)) && idx == 2, "GetFileTypeIndex == 2");
    dlg->lpVtbl->Release(dlg);
}

/* =========================================================================
 * 3. advpack.cpp (H35-AV-05 + H35-AV-06)
 * ========================================================================= */
typedef struct {
    WCHAR szGUID[59];
    WCHAR szDispName[128];
    WCHAR szLocale[10];
    WCHAR szStub[MAX_PATH * 4];
    WCHAR szVersion[32];
    WCHAR szCompID[128];
    DWORD dwIsInstalled;
    BOOL  bRollback;
} T_PERUSERSECTIONW;

typedef struct { char *pszName; char *pszValue; } T_STRENTRYA;
typedef struct { DWORD cEntries; T_STRENTRYA *pse; } T_STRTABLEA;

static void test_advpack(void)
{
    HMODULE adv = LoadLibraryA("advpack.dll");
    CHECK(adv != NULL, "load advpack.dll");
    if (!adv) return;

    typedef DWORD (WINAPI *pNeedRebootInit)(void);
    typedef BOOL  (WINAPI *pNeedReboot)(DWORD);
    typedef LONG  (WINAPI *pSetPerUserSecValuesW)(T_PERUSERSECTIONW *);
    typedef LONG  (WINAPI *pTranslateInfStringA)(const char *, const char *, const char *, const char *, char *, DWORD, DWORD *, void *);
    typedef LONG  (WINAPI *pTranslateInfStringW)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *, void *);
    typedef LONG  (WINAPI *pRegInstallA)(HMODULE, const char *, const T_STRTABLEA *);
    typedef LONG  (WINAPI *pDelNodeRunDLL32A)(HWND, HINSTANCE, char *, INT);

    pNeedRebootInit fInit = (pNeedRebootInit)(void *)GetProcAddress(adv, "NeedRebootInit");
    pNeedReboot fNeed = (pNeedReboot)(void *)GetProcAddress(adv, "NeedReboot");
    pSetPerUserSecValuesW fSetPU = (pSetPerUserSecValuesW)(void *)GetProcAddress(adv, "SetPerUserSecValuesW");
    pTranslateInfStringA fTransA = (pTranslateInfStringA)(void *)GetProcAddress(adv, "TranslateInfStringA");
    pTranslateInfStringW fTransW = (pTranslateInfStringW)(void *)GetProcAddress(adv, "TranslateInfStringW");
    pRegInstallA fRegInstA = (pRegInstallA)(void *)GetProcAddress(adv, "RegInstallA");
    pDelNodeRunDLL32A fDelA = (pDelNodeRunDLL32A)(void *)GetProcAddress(adv, "DelNodeRunDLL32A");
    CHECK(fInit && fNeed && fSetPU && fTransA && fTransW && fRegInstA && fDelA, "advpack exports");
    if (!fInit || !fNeed || !fSetPU || !fTransA || !fTransW || !fRegInstA || !fDelA) return;

    DWORD tok = fInit();
    CHECK(fNeed(tok) == FALSE, "NeedReboot(NeedRebootInit()) == FALSE");

    /* SetPerUserSecValuesW rollback path (exercises get_sz try_vec_grow + try_str_reserve) */
    T_PERUSERSECTIONW pu;
    memset(&pu, 0, sizeof(pu));
    wcscpy(pu.szGUID, L"{H35-AV05-TEST-GUID-1440}");
    wcscpy(pu.szDispName, L"H35 Test Component Display Name");
    wcscpy(pu.szLocale, L"en-US");
    wcscpy(pu.szStub, L"rundll32.exe test_v1.dll,Entry");
    wcscpy(pu.szVersion, L"1,0,0,0");
    wcscpy(pu.szCompID, L"H35TestComp");
    pu.dwIsInstalled = 1;
    pu.bRollback = FALSE;
    CHECK(fSetPU(&pu) == S_OK, "SetPerUserSecValuesW v1");

    wcscpy(pu.szVersion, L"2,0,0,0");
    wcscpy(pu.szStub, L"rundll32.exe test_v2.dll,Entry");
    pu.bRollback = TRUE;
    CHECK(fSetPU(&pu) == S_OK, "SetPerUserSecValuesW v2 rollback");

    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{H35-AV05-TEST-GUID-1440}",
                      0, KEY_READ, &hk) == ERROR_SUCCESS) {
        WCHAR val[128] = {0};
        DWORD cb = sizeof(val), tp = 0;
        CHECK(RegQueryValueExW(hk, L"OldVersion", NULL, &tp, (BYTE *)val, &cb) == ERROR_SUCCESS &&
              wcscmp(val, L"1,0,0,0") == 0, "SetPerUserSecValuesW saved OldVersion");
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{H35-AV05-TEST-GUID-1440}");
    } else {
        CHECK(0, "SetPerUserSecValuesW registry key created");
    }

    /* TranslateInfStringA/W (exercises wbuf try_vec_grow & get_inf_line_text) */
    char tmp_dir[MAX_PATH] = {0}, inf_a[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(inf_a, sizeof(inf_a), "%sh35_av05_test_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(inf_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        static const char inf_txt[] =
            "[Version]\r\nSignature=\"$Chicago$\"\r\n[DefaultInstall]\r\n[MySec]\r\nMyKey=%MYVAL%\r\n[Strings]\r\nMYVAL=\"HelloH35World\"\r\n";
        DWORD wr = 0;
        WriteFile(hf, inf_txt, (DWORD)(sizeof(inf_txt) - 1), &wr, NULL);
        CloseHandle(hf);
        char out_a[128] = {0};
        DWORD req = 0;
        LONG hr = fTransA(inf_a, "DefaultInstall", "MySec", "MyKey", out_a, sizeof(out_a), &req, NULL);
        CHECK(hr == S_OK && strcmp(out_a, "HelloH35World") == 0, "TranslateInfStringA valid");
        DeleteFileA(inf_a);
    }

    /* RegInstallA huge cEntries fails cleanly */
    T_STRENTRYA dummy_ent = { (char *)"A", (char *)"B" };
    T_STRTABLEA huge_tbl = { 0x7FFFFFFFu, &dummy_ent };
    CHECK(FAILED(fRegInstA(GetModuleHandleA(NULL), "NoSec", &huge_tbl)), "RegInstallA huge cEntries fails cleanly");

    /* DelNodeRunDLL32A empty string fails cleanly */
    CHECK(FAILED(fDelA(NULL, NULL, (char *)"", 0)), "DelNodeRunDLL32A empty fails cleanly");

    FreeLibrary(adv);
}

/* =========================================================================
 * 4. dshow_source.cpp (H35-AV-06: Splitter::start_streaming BoxVec unwind)
 * ========================================================================= */
static const GUID CLSID_TtFFmpegSplitter_ = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01 } };
static const GUID CLSID_AsyncReader_      = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IBaseFilter_        = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IFileSourceFilter_  = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IPin_               = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMemInputPin_       = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct T_IEnumPinsV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} T_IEnumPinsV;
typedef struct { const T_IEnumPinsV *lpVtbl; } T_IEnumPins;

typedef struct T_IPinV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *ReceiveConnection)(void *, void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *ConnectedTo)(void *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(void *, T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *QueryPinInfo)(void *, void *);
    HRESULT (WINAPI *QueryDirection)(void *, int *);
    HRESULT (WINAPI *QueryId)(void *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *EnumMediaTypes)(void *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(void *, void **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(void *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
    HRESULT (WINAPI *NewSegment)(void *, LONGLONG, LONGLONG, double);
} T_IPinV;
typedef struct { const T_IPinV *lpVtbl; } T_IPin;

typedef struct T_IMemInputPinV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAllocator)(void *, void **);
    HRESULT (WINAPI *NotifyAllocator)(void *, void *, BOOL);
    HRESULT (WINAPI *GetAllocatorRequirements)(void *, void *);
    HRESULT (WINAPI *Receive)(void *, void *);
    HRESULT (WINAPI *ReceiveMultiple)(void *, void **, LONG, LONG *);
    HRESULT (WINAPI *ReceiveCanBlock)(void *);
} T_IMemInputPinV;
typedef struct { const T_IMemInputPinV *lpVtbl; } T_IMemInputPin;

typedef struct T_IBaseFilterV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, T_IEnumPins **);
    HRESULT (WINAPI *FindPin)(void *, const WCHAR *, T_IPin **);
} T_IBaseFilterV;
typedef struct { const T_IBaseFilterV *lpVtbl; } T_IBaseFilter;

typedef struct T_IFileSourceFilterV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, const WCHAR *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetCurFile)(void *, WCHAR **, T_AM_MEDIA_TYPE *);
} T_IFileSourceFilterV;
typedef struct { const T_IFileSourceFilterV *lpVtbl; } T_IFileSourceFilter;

typedef struct MockSinkPin {
    const T_IPinV *pin_vtbl;
    const T_IMemInputPinV *mem_vtbl;
    LONG ref;
    T_IPin *peer;
    int do_jmp;
    int new_seg_calls;
} MockSinkPin;

static jmp_buf g_ds_jmp;

static HRESULT WINAPI ms_qi(void *self, REFIID iid, void **out) {
    MockSinkPin *m = (MockSinkPin *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin_)) {
        InterlockedIncrement(&m->ref);
        *out = &m->pin_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IMemInputPin_)) {
        InterlockedIncrement(&m->ref);
        *out = &m->mem_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockSinkPin *)self)->ref); }
static ULONG WINAPI ms_release(void *self) { return (ULONG)InterlockedDecrement(&((MockSinkPin *)self)->ref); }
static HRESULT WINAPI ms_mem_qi(void *self, REFIID iid, void **out) {
    return ms_qi((BYTE *)self - offsetof(MockSinkPin, mem_vtbl), iid, out);
}
static ULONG WINAPI ms_mem_addref(void *self) { return ms_addref((BYTE *)self - offsetof(MockSinkPin, mem_vtbl)); }
static ULONG WINAPI ms_mem_release(void *self) { return ms_release((BYTE *)self - offsetof(MockSinkPin, mem_vtbl)); }
static HRESULT WINAPI ms_recv_conn(void *self, void *conn, const T_AM_MEDIA_TYPE *mt) {
    (void)mt;
    MockSinkPin *m = (MockSinkPin *)self;
    m->peer = (T_IPin *)conn;
    if (m->peer) m->peer->lpVtbl->AddRef(m->peer);
    return S_OK;
}
static HRESULT WINAPI ms_disconnect(void *self) {
    MockSinkPin *m = (MockSinkPin *)self;
    if (m->peer) { m->peer->lpVtbl->Release(m->peer); m->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI ms_conn_to(void *self, void **out) {
    MockSinkPin *m = (MockSinkPin *)self;
    if (!out) return E_POINTER;
    *out = m->peer;
    if (m->peer) { m->peer->lpVtbl->AddRef(m->peer); return S_OK; }
    return (HRESULT)0x80040209u;
}
static HRESULT WINAPI ms_qdir(void *self, int *d) { (void)self; *d = 0 /* PINDIR_INPUT */; return S_OK; }
static HRESULT WINAPI ms_qaccept(void *self, const T_AM_MEDIA_TYPE *mt) { (void)self; (void)mt; return S_OK; }
static HRESULT WINAPI ms_eos(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ms_flush(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ms_new_seg(void *self, LONGLONG s, LONGLONG e, double r) {
    (void)s; (void)e; (void)r;
    MockSinkPin *m = (MockSinkPin *)self;
    m->new_seg_calls++;
    if (m->do_jmp) longjmp(g_ds_jmp, 1);
    return S_OK;
}
static HRESULT WINAPI ms_enot(void) { return E_NOTIMPL; }
static HRESULT WINAPI ms_get_alloc(void *self, void **a) { (void)self; *a = NULL; return (HRESULT)0x8004020Au; }
static HRESULT WINAPI ms_notify_alloc(void *self, void *a, BOOL ro) { (void)self; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI ms_recv(void *self, void *smp) { (void)self; (void)smp; return S_FALSE; }
static HRESULT WINAPI ms_can_block(void *self) { (void)self; return S_FALSE; }

static const T_IPinV g_ms_pin_vtbl = {
    ms_qi, ms_addref, ms_release,
    (void *)ms_enot, ms_recv_conn, ms_disconnect, ms_conn_to,
    (void *)ms_enot, (void *)ms_enot, ms_qdir, (void *)ms_enot,
    ms_qaccept, (void *)ms_enot, (void *)ms_enot,
    ms_eos, ms_flush, ms_flush, ms_new_seg
};
static const T_IMemInputPinV g_ms_mem_vtbl = {
    ms_mem_qi, ms_mem_addref, ms_mem_release,
    ms_get_alloc, ms_notify_alloc, (void *)ms_enot,
    ms_recv, (void *)ms_enot, ms_can_block
};

static T_IPin *find_filter_pin(T_IBaseFilter *f, int want_dir)
{
    T_IEnumPins *ep = NULL;
    if (FAILED(f->lpVtbl->EnumPins(f, &ep)) || !ep) return NULL;
    T_IPin *p = NULL, *res = NULL;
    ULONG got = 0;
    while (ep->lpVtbl->Next(ep, 1, (void **)&p, &got) == S_OK && got == 1) {
        int dir = -1;
        if (SUCCEEDED(p->lpVtbl->QueryDirection(p, &dir)) && dir == want_dir) {
            res = p;
            break;
        }
        p->lpVtbl->Release(p);
    }
    ep->lpVtbl->Release(ep);
    return res;
}

static void test_dshow_source(void)
{
    /* Write a minimal valid 8-bit 8kHz mono PCM WAV file (0.1s silence) */
    WCHAR tmp_dir[MAX_PATH] = {0}, wav_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(wav_path, L"%sh35_av06_test_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    BYTE wav[44 + 800];
    memset(wav, 0, sizeof(wav));
    memcpy(wav + 0, "RIFF", 4);
    *(DWORD *)(wav + 4) = sizeof(wav) - 8;
    memcpy(wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(wav + 16) = 16;
    *(WORD *)(wav + 20) = 1;       /* PCM */
    *(WORD *)(wav + 22) = 1;       /* mono */
    *(DWORD *)(wav + 24) = 8000;   /* sample rate */
    *(DWORD *)(wav + 28) = 8000;   /* byte rate */
    *(WORD *)(wav + 32) = 1;       /* block align */
    *(WORD *)(wav + 34) = 8;       /* bits per sample */
    memcpy(wav + 36, "data", 4);
    *(DWORD *)(wav + 40) = 800;
    memset(wav + 44, 0x80, 800);
    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create test wav");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, wav, sizeof(wav), &wr, NULL);
    CloseHandle(hf);

    T_IBaseFilter *src = NULL, *spl = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&src)) && src,
          "create CLSID_AsyncReader");
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_TtFFmpegSplitter_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&spl)) && spl,
          "create CLSID_TtFFmpegSplitter");
    if (src && spl) {
        T_IFileSourceFilter *fsf = NULL;
        CHECK(SUCCEEDED(src->lpVtbl->QueryInterface(src, &IID_IFileSourceFilter_, (void **)&fsf)) && fsf,
              "QI IFileSourceFilter");
        if (fsf) {
            CHECK(SUCCEEDED(fsf->lpVtbl->Load(fsf, wav_path, NULL)), "AsyncReader Load WAV");
            fsf->lpVtbl->Release(fsf);
        }
        T_IPin *src_out = find_filter_pin(src, 1 /* PINDIR_OUTPUT */);
        T_IPin *spl_in = find_filter_pin(spl, 0 /* PINDIR_INPUT */);
        CHECK(src_out && spl_in, "find AsyncReader out & Splitter in pins");
        if (src_out && spl_in) {
            HRESULT chr = src_out->lpVtbl->Connect(src_out, spl_in, NULL);
            CHECK(SUCCEEDED(chr), "Connect AsyncReader -> Splitter");
            T_IPin *spl_out = find_filter_pin(spl, 1 /* PINDIR_OUTPUT */);
            CHECK(spl_out != NULL, "Splitter created audio output pin");
            if (spl_out) {
                MockSinkPin sink = { &g_ms_pin_vtbl, &g_ms_mem_vtbl, 1, NULL, 1, 0 };
                HRESULT ohr = spl_out->lpVtbl->Connect(spl_out, &sink, NULL);
                CHECK(SUCCEEDED(ohr), "Connect Splitter out -> MockSinkPin");
                if (SUCCEEDED(ohr)) {
                    /* Repeated longjmp unwinds inside NewSegment (Splitter::start_streaming BoxVec) */
                    for (int i = 0; i < 16; i++) {
                        if (setjmp(g_ds_jmp) == 0) {
                            spl->lpVtbl->Pause(spl);
                            CHECK(0, "Splitter::Pause should have longjmp'd in NewSegment");
                        }
                    }
                    CHECK(sink.new_seg_calls == 16, "Splitter::start_streaming longjmp'd 16 times");

                    /* Now allow normal Pause + Stop to verify state_lock_/BoxVec cleanly unwound */
                    sink.do_jmp = 0;
                    CHECK(SUCCEEDED(spl->lpVtbl->Pause(spl)), "Splitter::Pause succeeds after unwinds");
                    CHECK(sink.new_seg_calls == 17, "NewSegment delivered normally after unwinds");
                    CHECK(SUCCEEDED(spl->lpVtbl->Stop(spl)), "Splitter::Stop succeeds");
                    spl_out->lpVtbl->Disconnect(spl_out);
                    sink.pin_vtbl->Disconnect(&sink);
                    CHECK(sink.ref == 1, "MockSinkPin refcount clean (no COM ref leak on unwind)");
                }
                spl_out->lpVtbl->Release(spl_out);
            }
            src_out->lpVtbl->Disconnect(src_out);
            spl_in->lpVtbl->Disconnect(spl_in);
        }
        if (src_out) src_out->lpVtbl->Release(src_out);
        if (spl_in) spl_in->lpVtbl->Release(spl_in);
    }
    if (spl) spl->lpVtbl->Release(spl);
    if (src) src->lpVtbl->Release(src);
    DeleteFileW(wav_path);
}

/* =========================================================================
 * 5. media_mv2_dlls.cpp (H35-AV-06: drvstore EnumW / OfflineEnum{W,A} BoxVec/Box)
 * ========================================================================= */
static jmp_buf g_ds_enum_jmp;
static int g_ds_enum_hits = 0;
static int g_ds_enum_jmp_mode = 0;

static BOOL WINAPI ds_enum_w_cb(HANDLE h, const WCHAR *path, void *info, void *ctx)
{
    (void)h; (void)info; (void)ctx;
    if (path && wcsstr(path, L"h35_long_driver_filename_for_heap.inf")) g_ds_enum_hits++;
    if (g_ds_enum_jmp_mode) longjmp(g_ds_enum_jmp, 1);
    return TRUE;
}
static BOOL WINAPI ds_offline_w_cb(const WCHAR *base, const WCHAR *full, void *ctx)
{
    (void)ctx;
    if (base && full && wcsstr(base, L"h35_long_driver_filename_for_heap.inf") &&
        wcsstr(full, L"h35_long_driver_filename_for_heap.inf"))
        g_ds_enum_hits++;
    if (g_ds_enum_jmp_mode) longjmp(g_ds_enum_jmp, 1);
    return TRUE;
}
static BOOL WINAPI ds_offline_a_cb(const char *base, const char *full, void *ctx)
{
    (void)ctx;
    if (base && full && strstr(base, "h35_long_driver_filename_for_heap.inf") &&
        strstr(full, "h35_long_driver_filename_for_heap.inf"))
        g_ds_enum_hits++;
    if (g_ds_enum_jmp_mode) longjmp(g_ds_enum_jmp, 1);
    return TRUE;
}

static void test_drvstore(void)
{
    HMODULE ds = LoadLibraryA("drvstore.dll");
    CHECK(ds != NULL, "load drvstore.dll");
    if (!ds) return;

    typedef HANDLE (WINAPI *pOpenW)(const WCHAR *, const WCHAR *, DWORD, void *);
    typedef BOOL   (WINAPI *pClose)(HANDLE);
    typedef BOOL   (WINAPI *pEnumW)(HANDLE, DWORD, void *, void *);
    typedef DWORD  (WINAPI *pOffEnumW)(void *, void *, const WCHAR *);
    typedef DWORD  (WINAPI *pOffEnumA)(void *, void *, const char *);

    pOpenW fOpenW = (pOpenW)(void *)GetProcAddress(ds, "DriverStoreOpenW");
    pClose fClose = (pClose)(void *)GetProcAddress(ds, "DriverStoreClose");
    pEnumW fEnumW = (pEnumW)(void *)GetProcAddress(ds, "DriverStoreEnumW");
    pOffEnumW fOffW = (pOffEnumW)(void *)GetProcAddress(ds, "DriverStoreOfflineEnumDriverPackageW");
    pOffEnumA fOffA = (pOffEnumA)(void *)GetProcAddress(ds, "DriverStoreOfflineEnumDriverPackageA");
    CHECK(fOpenW && fClose && fEnumW && fOffW && fOffA, "drvstore exports");
    if (!fOpenW || !fClose || !fEnumW || !fOffW || !fOffA) return;

    WCHAR tmp[MAX_PATH] = {0}, root[MAX_PATH] = {0}, p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], p4[MAX_PATH], inf[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(root, L"%sh35_ds_root_long_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(p1, L"%s\\System32", root);
    wsprintfW(p2, L"%s\\DriverStore", p1);
    wsprintfW(p3, L"%s\\FileRepository", p2);
    wsprintfW(p4, L"%s\\pkg_long_dirname_exceeding_sso_0123456789", p3);
    wsprintfW(inf, L"%s\\h35_long_driver_filename_for_heap.inf", p4);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(p1, NULL);
    CreateDirectoryW(p2, NULL);
    CreateDirectoryW(p3, NULL);
    CreateDirectoryW(p4, NULL);
    HANDLE hf = CreateFileW(inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "[Version]\r\n", 11, &wr, NULL);
        CloseHandle(hf);
    }

    char root_a[MAX_PATH] = {0};
    WideCharToMultiByte(CP_ACP, 0, root, -1, root_a, sizeof(root_a), NULL, NULL);

    HANDLE h = fOpenW(root, NULL, 0, NULL);
    CHECK(h != NULL, "DriverStoreOpenW");
    if (h) {
        /* 1. DriverStoreEnumW normal + 32 longjmp unwinds + normal */
        g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
        CHECK(fEnumW(h, 0, (void *)ds_enum_w_cb, NULL) && g_ds_enum_hits == 1, "DriverStoreEnumW normal");
        g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 1;
        for (int i = 0; i < 32; i++) {
            if (setjmp(g_ds_enum_jmp) == 0) {
                fEnumW(h, 0, (void *)ds_enum_w_cb, NULL);
                CHECK(0, "DriverStoreEnumW should have longjmp'd");
            }
        }
        CHECK(g_ds_enum_hits == 32, "DriverStoreEnumW 32 unwinds");
        g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
        CHECK(fEnumW(h, 0, (void *)ds_enum_w_cb, NULL) && g_ds_enum_hits == 1, "DriverStoreEnumW post-unwind");
        CHECK(fClose(h), "DriverStoreClose");
    }

    /* 2. DriverStoreOfflineEnumDriverPackageW normal + 32 longjmp unwinds + normal */
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
    CHECK(fOffW((void *)ds_offline_w_cb, NULL, root) == ERROR_SUCCESS && g_ds_enum_hits == 1, "OfflineEnumW normal");
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 1;
    for (int i = 0; i < 32; i++) {
        if (setjmp(g_ds_enum_jmp) == 0) {
            fOffW((void *)ds_offline_w_cb, NULL, root);
            CHECK(0, "OfflineEnumW should have longjmp'd");
        }
    }
    CHECK(g_ds_enum_hits == 32, "OfflineEnumW 32 unwinds");
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
    CHECK(fOffW((void *)ds_offline_w_cb, NULL, root) == ERROR_SUCCESS && g_ds_enum_hits == 1, "OfflineEnumW post-unwind");

    /* 3. DriverStoreOfflineEnumDriverPackageA normal + 32 longjmp unwinds + normal */
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
    CHECK(fOffA((void *)ds_offline_a_cb, NULL, root_a) == ERROR_SUCCESS && g_ds_enum_hits == 1, "OfflineEnumA normal");
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 1;
    for (int i = 0; i < 32; i++) {
        if (setjmp(g_ds_enum_jmp) == 0) {
            fOffA((void *)ds_offline_a_cb, NULL, root_a);
            CHECK(0, "OfflineEnumA should have longjmp'd");
        }
    }
    CHECK(g_ds_enum_hits == 32, "OfflineEnumA 32 unwinds");
    g_ds_enum_hits = 0; g_ds_enum_jmp_mode = 0;
    CHECK(fOffA((void *)ds_offline_a_cb, NULL, root_a) == ERROR_SUCCESS && g_ds_enum_hits == 1, "OfflineEnumA post-unwind");

    DeleteFileW(inf);
    RemoveDirectoryW(p4);
    RemoveDirectoryW(p3);
    RemoveDirectoryW(p2);
    RemoveDirectoryW(p1);
    RemoveDirectoryW(root);
    FreeLibrary(ds);
}

/* =========================================================================
 * 6. wlanapi.cpp (H35-AV-06: dispatch_wlan_event / on_net_change BoxVec)
 * ========================================================================= */
static void WINAPI wlan_dummy_cb(void *data, void *ctx) { (void)data; (void)ctx; }

static void test_wlanapi(void)
{
    HMODULE wl = LoadLibraryA("wlanapi.dll");
    CHECK(wl != NULL, "load wlanapi.dll");
    if (!wl) return;

    typedef DWORD (WINAPI *pOpen)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *pClose)(HANDLE, void *);
    typedef DWORD (WINAPI *pReg)(HANDLE, DWORD, BOOL, void *, void *, void *, DWORD *);
    typedef DWORD (WINAPI *pEnum)(HANDLE, void *, void **);
    typedef void  (WINAPI *pFree)(void *);
    typedef DWORD (WINAPI *pScan)(HANDLE, const GUID *, void *, void *, void *);

    pOpen fOpen = (pOpen)(void *)GetProcAddress(wl, "WlanOpenHandle");
    pClose fClose = (pClose)(void *)GetProcAddress(wl, "WlanCloseHandle");
    pReg fReg = (pReg)(void *)GetProcAddress(wl, "WlanRegisterNotification");
    pEnum fEnum = (pEnum)(void *)GetProcAddress(wl, "WlanEnumInterfaces");
    pFree fFree = (pFree)(void *)GetProcAddress(wl, "WlanFreeMemory");
    pScan fScan = (pScan)(void *)GetProcAddress(wl, "WlanScan");
    CHECK(fOpen && fClose && fReg && fEnum && fFree && fScan, "wlanapi exports");
    if (!fOpen || !fClose || !fReg || !fEnum || !fFree || !fScan) return;

    DWORD neg = 0;
    HANDLE h = NULL;
    CHECK(fOpen(2, NULL, &neg, &h) == ERROR_SUCCESS && h != NULL, "WlanOpenHandle");
    if (h) {
        DWORD prev = 0;
        CHECK(fReg(h, 0x8u /* WLAN_NOTIFICATION_SOURCE_ACM */, FALSE, (void *)wlan_dummy_cb, NULL, NULL, &prev) == ERROR_SUCCESS,
              "WlanRegisterNotification register");
        void *list = NULL;
        CHECK(fEnum(h, NULL, &list) == ERROR_SUCCESS && list != NULL, "WlanEnumInterfaces");
        if (list) {
            DWORD count = *(DWORD *)list;
            if (count > 0) {
                const GUID *first_guid = (const GUID *)((BYTE *)list + 8);
                fScan(h, first_guid, NULL, NULL, NULL);
            }
            fFree(list);
        }
        CHECK(fReg(h, 0, FALSE, NULL, NULL, NULL, &prev) == ERROR_SUCCESS, "WlanRegisterNotification unregister");
        CHECK(fClose(h, NULL) == ERROR_SUCCESS, "WlanCloseHandle");
    }
    FreeLibrary(wl);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");
    test_webservices();
    test_comdlg();
    test_advpack();
    test_dshow_source();
    test_drvstore();
    test_wlanapi();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H35_P1_AV05_06_FREE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P1_AV05_06_FREE_1440 OK\n");
    return 0;
}
