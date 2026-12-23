/*
 * Regression test for Wave 1436:
 *   1. wiaservc / IWiaDevMgr & IWiaDevMgr2 & IEnumWIA_DEV_INFO Win11 parity
 *      (EnumDeviceInfo, IEnumWIA_DEV_INFO::GetCount/Next/Skip/Reset/Clone,
 *       SelectDeviceDlg E_POINTER & WIA_S_NO_DEVICE_AVAILABLE, SelectDeviceDlgID,
 *       CreateDevice, pointer safety, wiaservc!ServiceMain non-SCM call).
 *   2. advapi32 eventlog: Application log initial startup record so ReadEventLog
 *      succeeds on a fresh prefix (no skip at eventlog.c:514).
 *   3. wintrust: WTHelperGetKnownUsages dynamically enumerates CRYPT_ENHKEY_USAGE_OID_GROUP_ID
 *      entries via CryptEnumOIDInfo (including CryptRegisterOIDInfo-added EKU OIDs).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- WIA COM vtables matching wia_lh.idl ---- */
static const GUID CLSID_WiaDevMgr_t       = { 0xa1f4e726, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } };
static const GUID IID_IWiaDevMgr_t        = { 0x5eb2502a, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } };
static const GUID CLSID_WiaDevMgr2_t      = { 0xb6c292bc, 0x7c88, 0x41ee, { 0x8b, 0x54, 0x8e, 0xc9, 0x26, 0x17, 0xe5, 0x99 } };
static const GUID IID_IWiaDevMgr2_t       = { 0x79c07cf1, 0xcbdd, 0x41ee, { 0x8e, 0xc3, 0xf0, 0x00, 0x80, 0xca, 0xda, 0x7a } };
static const GUID IID_IEnumWIA_DEV_INFO_t = { 0x5e38b83c, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } };
static const GUID IID_Bogus_t             = { 0x12345678, 0x9abc, 0xdef0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

#define WIA_DEVINFO_ENUM_LOCAL_T    0x00000010L
#define WIA_ERROR_OFFLINE_T         ((HRESULT)0x80210005L)
#define WIA_S_NO_DEVICE_AVAILABLE_T ((HRESULT)0x80210015L)

static void WINAPI dummy_wia_cb_fn(void) {}

typedef struct IEnumWIA_DEV_INFO_v {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *Next)(void *This, ULONG celt, void **rgelt, ULONG *pceltFetched);
    HRESULT (WINAPI *Skip)(void *This, ULONG celt);
    HRESULT (WINAPI *Reset)(void *This);
    HRESULT (WINAPI *Clone)(void *This, void **ppIEnum);
    HRESULT (WINAPI *GetCount)(void *This, ULONG *celt);
} IEnumWIA_DEV_INFO_v;

typedef struct IEnumWIA_DEV_INFO_t { IEnumWIA_DEV_INFO_v *lpVtbl; } IEnumWIA_DEV_INFO_t;

typedef struct IWiaDevMgr_v {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *EnumDeviceInfo)(void *This, LONG lFlag, IEnumWIA_DEV_INFO_t **ppIEnum);
    HRESULT (WINAPI *CreateDevice)(void *This, BSTR bstrDeviceID, void **ppWiaItemRoot);
    HRESULT (WINAPI *SelectDeviceDlg)(void *This, HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID, void **ppItemRoot);
    HRESULT (WINAPI *SelectDeviceDlgID)(void *This, HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID);
    HRESULT (WINAPI *GetImageDlg)(void *This, HWND hwndParent, LONG lDeviceType, LONG lFlags, LONG lIntent, void *pItemRoot, BSTR bstrFilename, GUID *pguidFormat);
    HRESULT (WINAPI *RegisterEventCallbackProgram)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, BSTR bstrCommandline, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon);
    HRESULT (WINAPI *RegisterEventCallbackInterface)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, void *pEventCallback, void **pEventObject);
    HRESULT (WINAPI *RegisterEventCallbackCLSID)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, const GUID *pClsID, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon);
    HRESULT (WINAPI *AddDeviceDlg)(void *This, HWND hwndParent, LONG lFlags);
} IWiaDevMgr_v;

typedef struct IWiaDevMgr_t { IWiaDevMgr_v *lpVtbl; } IWiaDevMgr_t;

typedef struct IWiaDevMgr2_v {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *EnumDeviceInfo)(void *This, LONG lFlags, IEnumWIA_DEV_INFO_t **ppIEnum);
    HRESULT (WINAPI *CreateDevice)(void *This, LONG lFlags, BSTR bstrDeviceID, void **ppWiaItem2Root);
    HRESULT (WINAPI *SelectDeviceDlg)(void *This, HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID, void **ppItemRoot);
    HRESULT (WINAPI *SelectDeviceDlgID)(void *This, HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID);
    HRESULT (WINAPI *RegisterEventCallbackInterface)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, void *pEventCallback, void **pEventObject);
    HRESULT (WINAPI *RegisterEventCallbackProgram)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, BSTR bstrFullAppName, BSTR bstrCommandLineArg, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon);
    HRESULT (WINAPI *RegisterEventCallbackCLSID)(void *This, LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, const GUID *pClsID, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon);
    HRESULT (WINAPI *GetImageDlg)(void *This, LONG lFlags, BSTR bstrDeviceID, HWND hwndParent, BSTR bstrFolderName, BSTR bstrFilename, LONG *plNumFiles, BSTR **ppbstrFilePaths, void **ppItem);
} IWiaDevMgr2_v;

typedef struct IWiaDevMgr2_t { IWiaDevMgr2_v *lpVtbl; } IWiaDevMgr2_t;

static void test_wia_devmgr(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWiaDevMgr_t *mgr = NULL;
    hr = CoCreateInstance(&CLSID_WiaDevMgr_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWiaDevMgr_t, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(WiaDevMgr) hr=%#lx mgr=%p", (unsigned long)hr, (void *)mgr);
    if (mgr) {
        IEnumWIA_DEV_INFO_t *en = NULL;
        hr = mgr->lpVtbl->EnumDeviceInfo(mgr, WIA_DEVINFO_ENUM_LOCAL_T, NULL);
        CHECK(hr == E_POINTER, "EnumDeviceInfo(NULL) want E_POINTER got %#lx", (unsigned long)hr);

        hr = mgr->lpVtbl->EnumDeviceInfo(mgr, WIA_DEVINFO_ENUM_LOCAL_T, &en);
        CHECK(hr == S_OK && en != NULL, "EnumDeviceInfo(&en) hr=%#lx en=%p", (unsigned long)hr, (void *)en);
        if (en) {
            void *qi = (void *)0xdeadbeef;
            hr = en->lpVtbl->QueryInterface(en, &IID_Bogus_t, &qi);
            CHECK(hr == E_NOINTERFACE && qi == NULL, "Enum QI bogus hr=%#lx qi=%p", (unsigned long)hr, qi);

            hr = en->lpVtbl->QueryInterface(en, &IID_IEnumWIA_DEV_INFO_t, &qi);
            CHECK(hr == S_OK && qi != NULL, "Enum QI self hr=%#lx", (unsigned long)hr);
            if (qi) ((IEnumWIA_DEV_INFO_t *)qi)->lpVtbl->Release(qi);

            hr = en->lpVtbl->GetCount(en, NULL);
            CHECK(hr == E_POINTER, "GetCount(NULL) want E_POINTER got %#lx", (unsigned long)hr);

            ULONG count = 1000;
            hr = en->lpVtbl->GetCount(en, &count);
            CHECK(hr == S_OK && count == 0, "GetCount(&count) hr=%#lx count=%lu", (unsigned long)hr, (unsigned long)count);

            void *item[2] = { (void *)1, (void *)2 };
            ULONG fetched = 99;
            CHECK(en->lpVtbl->Next(en, 0, NULL, NULL) == S_OK, "Next(0, NULL, NULL) == S_OK");
            CHECK(en->lpVtbl->Next(en, 1, NULL, &fetched) == E_POINTER, "Next(1, NULL, &f) == E_POINTER");
            CHECK(en->lpVtbl->Next(en, 2, item, NULL) == E_INVALIDARG, "Next(2, item, NULL) == E_INVALIDARG");
            hr = en->lpVtbl->Next(en, 1, item, &fetched);
            CHECK(hr == S_FALSE && fetched == 0, "Next(1) hr=%#lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);

            CHECK(en->lpVtbl->Skip(en, 0) == S_OK, "Skip(0) == S_OK");
            CHECK(en->lpVtbl->Skip(en, 1) == S_FALSE, "Skip(1) == S_FALSE");
            CHECK(en->lpVtbl->Reset(en) == S_OK, "Reset() == S_OK");

            CHECK(en->lpVtbl->Clone(en, NULL) == E_POINTER, "Clone(NULL) == E_POINTER");
            IEnumWIA_DEV_INFO_t *en2 = NULL;
            hr = en->lpVtbl->Clone(en, (void **)&en2);
            CHECK(hr == S_OK && en2 != NULL && en2 != en, "Clone(&en2) hr=%#lx en2=%p", (unsigned long)hr, (void *)en2);
            if (en2) {
                ULONG c2 = 42;
                CHECK(en2->lpVtbl->GetCount(en2, &c2) == S_OK && c2 == 0, "Clone GetCount == 0");
                en2->lpVtbl->Release(en2);
            }
            en->lpVtbl->Release(en);
        }

        void *root = (void *)0xdeadbeef;
        BSTR bstr = (BSTR)0xdeadbeef;
        hr = mgr->lpVtbl->SelectDeviceDlg(mgr, NULL, 0, 0, NULL, NULL);
        CHECK(hr == E_POINTER, "SelectDeviceDlg(NULL root) want E_POINTER got %#lx", (unsigned long)hr);

        hr = mgr->lpVtbl->SelectDeviceDlg(mgr, NULL, 0, 0, &bstr, &root);
        CHECK(hr == WIA_S_NO_DEVICE_AVAILABLE_T && root == NULL && bstr == NULL,
              "SelectDeviceDlg(&root) hr=%#lx root=%p bstr=%p", (unsigned long)hr, root, (void *)bstr);

        CHECK(mgr->lpVtbl->SelectDeviceDlgID(mgr, NULL, 0, 0, NULL) == E_POINTER, "SelectDeviceDlgID(NULL) == E_POINTER");
        bstr = (BSTR)0xdeadbeef;
        hr = mgr->lpVtbl->SelectDeviceDlgID(mgr, NULL, 0, 0, &bstr);
        CHECK(hr == WIA_S_NO_DEVICE_AVAILABLE_T && bstr == NULL, "SelectDeviceDlgID hr=%#lx", (unsigned long)hr);

        CHECK(mgr->lpVtbl->CreateDevice(mgr, NULL, NULL) == E_POINTER, "CreateDevice(NULL, NULL) == E_POINTER");
        root = (void *)0xdeadbeef;
        CHECK(mgr->lpVtbl->CreateDevice(mgr, NULL, &root) == E_INVALIDARG && root == NULL, "CreateDevice(NULL, &root) == E_INVALIDARG");

        void *evobj = (void *)0xdeadbeef;
        hr = mgr->lpVtbl->RegisterEventCallbackInterface(mgr, 0, NULL, NULL, NULL, &evobj);
        CHECK(hr == E_INVALIDARG && evobj == NULL, "RegisterEventCallbackInterface(NULL) hr=%#lx", (unsigned long)hr);

        /* Truncated 3-slot IWiaEventCallback (4th slot on guard page) and NULL 4th slot must return E_INVALIDARG */
        void *guard = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(guard != NULL && VirtualAlloc(guard, 4096, MEM_COMMIT, PAGE_READWRITE) == guard, "alloc guard vtable");
        if (guard) {
            void **vtbl3 = (void **)((char *)guard + 4096 - 3 * sizeof(void *));
            vtbl3[0] = (void *)dummy_wia_cb_fn;
            vtbl3[1] = (void *)dummy_wia_cb_fn;
            vtbl3[2] = (void *)dummy_wia_cb_fn;
            void *cb3_obj = (void *)vtbl3;
            evobj = (void *)0xdeadbeef;
            hr = mgr->lpVtbl->RegisterEventCallbackInterface(mgr, 0, NULL, &IID_Bogus_t, &cb3_obj, &evobj);
            CHECK(hr == E_INVALIDARG && evobj == NULL, "WiaDevMgr 3-slot truncated cb want E_INVALIDARG got %#lx", (unsigned long)hr);

            void *vtbl4_null[4] = { (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, NULL };
            void *cb4n_obj = (void *)vtbl4_null;
            evobj = (void *)0xdeadbeef;
            hr = mgr->lpVtbl->RegisterEventCallbackInterface(mgr, 0, NULL, &IID_Bogus_t, &cb4n_obj, &evobj);
            CHECK(hr == E_INVALIDARG && evobj == NULL, "WiaDevMgr NULL 4th slot cb want E_INVALIDARG got %#lx", (unsigned long)hr);

            void *vtbl4_ok[4] = { (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn };
            void *cb4ok_obj = (void *)vtbl4_ok;
            evobj = (void *)0xdeadbeef;
            hr = mgr->lpVtbl->RegisterEventCallbackInterface(mgr, 0, NULL, &IID_Bogus_t, &cb4ok_obj, &evobj);
            CHECK(hr == WIA_ERROR_OFFLINE_T && evobj == NULL, "WiaDevMgr valid 4-slot cb want WIA_ERROR_OFFLINE got %#lx", (unsigned long)hr);
            VirtualFree(guard, 0, MEM_RELEASE);
        }

        mgr->lpVtbl->Release(mgr);
    }

    /* IWiaDevMgr2 */
    IWiaDevMgr2_t *mgr2 = NULL;
    hr = CoCreateInstance(&CLSID_WiaDevMgr2_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWiaDevMgr2_t, (void **)&mgr2);
    CHECK(hr == REGDB_E_CLASSNOTREG && !mgr2, "WiaDevMgr2 in this process hr=%#lx", (unsigned long)hr);   /* sweep183 q1440.front.WiaDevMgr2.INPROC_SERVER */
    hr = CoCreateInstance(&CLSID_WiaDevMgr2_t, NULL, CLSCTX_LOCAL_SERVER, &IID_IWiaDevMgr2_t, (void **)&mgr2);
    CHECK(hr == S_OK && mgr2 != NULL, "CoCreateInstance(WiaDevMgr2) hr=%#lx mgr2=%p", (unsigned long)hr, (void *)mgr2);
    if (mgr2) {
        IEnumWIA_DEV_INFO_t *en = NULL;
        CHECK(mgr2->lpVtbl->EnumDeviceInfo(mgr2, WIA_DEVINFO_ENUM_LOCAL_T, NULL) == E_POINTER, "WiaDevMgr2::EnumDeviceInfo(NULL)");
        hr = mgr2->lpVtbl->EnumDeviceInfo(mgr2, WIA_DEVINFO_ENUM_LOCAL_T, &en);
        CHECK(hr == S_OK && en != NULL, "WiaDevMgr2::EnumDeviceInfo hr=%#lx", (unsigned long)hr);
        if (en) {
            ULONG cnt = 999;
            CHECK(en->lpVtbl->GetCount(en, &cnt) == S_OK && cnt == 0, "WiaDevMgr2 enum count == 0");
            en->lpVtbl->Release(en);
        }
        void *root = (void *)0xdeadbeef;
        CHECK(mgr2->lpVtbl->SelectDeviceDlg(mgr2, NULL, 0, 0, NULL, NULL) == E_POINTER, "WiaDevMgr2::SelectDeviceDlg(NULL)");
        hr = mgr2->lpVtbl->SelectDeviceDlg(mgr2, NULL, 0, 0, NULL, &root);
        CHECK(hr == WIA_S_NO_DEVICE_AVAILABLE_T && root == NULL, "WiaDevMgr2::SelectDeviceDlg hr=%#lx", (unsigned long)hr);

        void *guard2 = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        if (guard2 && VirtualAlloc(guard2, 4096, MEM_COMMIT, PAGE_READWRITE) == guard2) {
            void **vtbl3 = (void **)((char *)guard2 + 4096 - 3 * sizeof(void *));
            vtbl3[0] = (void *)dummy_wia_cb_fn;
            vtbl3[1] = (void *)dummy_wia_cb_fn;
            vtbl3[2] = (void *)dummy_wia_cb_fn;
            void *cb3_obj = (void *)vtbl3;
            void *evobj = (void *)0xdeadbeef;
            hr = mgr2->lpVtbl->RegisterEventCallbackInterface(mgr2, 0, NULL, &IID_Bogus_t, &cb3_obj, &evobj);
            CHECK(hr == E_INVALIDARG && evobj == NULL, "WiaDevMgr2 3-slot truncated cb want E_INVALIDARG got %#lx", (unsigned long)hr);

            void *vtbl4_ok[4] = { (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn, (void *)dummy_wia_cb_fn };
            void *cb4ok_obj = (void *)vtbl4_ok;
            evobj = (void *)0xdeadbeef;
            hr = mgr2->lpVtbl->RegisterEventCallbackInterface(mgr2, 0, NULL, &IID_Bogus_t, &cb4ok_obj, &evobj);
            CHECK(hr == WIA_ERROR_OFFLINE_T && evobj == NULL, "WiaDevMgr2 valid 4-slot cb want WIA_ERROR_OFFLINE got %#lx", (unsigned long)hr);
            VirtualFree(guard2, 0, MEM_RELEASE);
        }

        LONG nf = 7;
        BSTR *paths = (BSTR *)0xdeadbeef;
        void *item = (void *)0xdeadbeef;
        hr = mgr2->lpVtbl->GetImageDlg(mgr2, 0, NULL, NULL, NULL, NULL, &nf, &paths, &item);
        CHECK(hr == WIA_S_NO_DEVICE_AVAILABLE_T && nf == 0 && paths == NULL && item == NULL,
              "WiaDevMgr2::GetImageDlg hr=%#lx nf=%ld", (unsigned long)hr, (long)nf);

        mgr2->lpVtbl->Release(mgr2);
    }

#ifdef _WIN64
    /* wiaservc.dll is x64-only on Win11; calling ServiceMain outside SCM must return cleanly for all arg shapes */
    HMODULE hwia = LoadLibraryA("wiaservc.dll");
    CHECK(hwia != NULL, "LoadLibraryA(wiaservc.dll)");
    if (hwia) {
        typedef void (WINAPI *svc_main_t)(DWORD, LPWSTR *);
        svc_main_t sm = (svc_main_t)(void *)GetProcAddress(hwia, "ServiceMain");
        CHECK(sm != NULL, "wiaservc!ServiceMain export");
        if (sm) {
            WCHAR svc_name[] = L"stisvc";
            LPWSTR argv_ok[1] = { svc_name };
            LPWSTR argv_null[1] = { NULL };
            LPWSTR argv_bad[1] = { (LPWSTR)(uintptr_t)0x1000 };
            sm(0, NULL);
            sm(1, argv_ok);
            sm(1, NULL);
            sm(1, argv_null);
            sm(1, argv_bad);
            sm(0, NULL); /* repeated call verifies clean state reset */
            g_pass++;
        }
        FreeLibrary(hwia);
    }
#endif

    CoUninitialize();
}

static void test_eventlog_application_seeded(void)
{
    HANDLE h = OpenEventLogA(NULL, "Application");
    CHECK(h != NULL, "OpenEventLogA(Application) gle=%lu", (unsigned long)GetLastError());
    if (!h) return;

    DWORD count = 0;
    CHECK(GetNumberOfEventLogRecords(h, &count) && count >= 1,
          "Application log has initial startup record (count=%lu)", (unsigned long)count);

    BYTE small_buf[sizeof(EVENTLOGRECORD)];
    DWORD rd = 0xdeadbeef, needed = 0xdeadbeef;
    SetLastError(0);
    BOOL ret = ReadEventLogA(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ,
                             0, small_buf, sizeof(small_buf), &rd, &needed);
    CHECK(!ret && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rd == 0 && needed > sizeof(EVENTLOGRECORD),
          "ReadEventLogA small buf ret=%d gle=%lu rd=%lu needed=%lu",
          ret, (unsigned long)GetLastError(), (unsigned long)rd, (unsigned long)needed);

    if (needed > sizeof(EVENTLOGRECORD) && needed < 65536) {
        BYTE *buf = (BYTE *)malloc(needed);
        CHECK(buf != NULL, "malloc(%lu)", (unsigned long)needed);
        if (buf) {
            DWORD req = needed;
            rd = needed = 0xdeadbeef;
            ret = ReadEventLogA(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ,
                                0, buf, req, &rd, &needed);
            EVENTLOGRECORD *rec = (EVENTLOGRECORD *)buf;
            CHECK(ret && rd == req && needed == 0 && rec->Reserved == 0x654c664c && rec->RecordNumber >= 1,
                  "ReadEventLogA full rec ret=%d rd=%lu req=%lu needed=%lu sig=%#lx",
                  ret, (unsigned long)rd, (unsigned long)req, (unsigned long)needed, (unsigned long)rec->Reserved);
            free(buf);
        }
    }
    CloseEventLog(h);
}

typedef struct {
    PCCRYPT_OID_INFO items[128];
    size_t count;
} eku_enum_ctx_t;

static BOOL WINAPI test_eku_enum_cb(PCCRYPT_OID_INFO pInfo, void *pvArg)
{
    eku_enum_ctx_t *ctx = (eku_enum_ctx_t *)pvArg;
    if (ctx && ctx->count < 128) ctx->items[ctx->count++] = pInfo;
    return TRUE;
}

static void test_wintrust_known_usages(void)
{
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    CHECK(hwt != NULL && hcr != NULL, "LoadLibrary wintrust/crypt32");
    if (!hwt || !hcr) {
        if (hwt) FreeLibrary(hwt);
        if (hcr) FreeLibrary(hcr);
        return;
    }

    typedef BOOL (WINAPI *get_usages_t)(DWORD, PCCRYPT_OID_INFO **);
    typedef BOOL (WINAPI *enum_oid_t)(DWORD, DWORD, void *, PFN_CRYPT_ENUM_OID_INFO);
    get_usages_t pGetKnownUsages = (get_usages_t)(void *)GetProcAddress(hwt, "WTHelperGetKnownUsages");
    enum_oid_t pEnumOID = (enum_oid_t)(void *)GetProcAddress(hcr, "CryptEnumOIDInfo");
    CHECK(pGetKnownUsages && pEnumOID, "exports loaded");

    if (pGetKnownUsages && pEnumOID) {
        eku_enum_ctx_t expected;
        memset(&expected, 0, sizeof(expected));
        CHECK(pEnumOID(CRYPT_ENHKEY_USAGE_OID_GROUP_ID, 0, &expected, test_eku_enum_cb),
              "CryptEnumOIDInfo(ENHKEY_USAGE)");
        CHECK(expected.count >= 7, "at least 7 EKU OIDs (got %u)", (unsigned)expected.count);

        PCCRYPT_OID_INFO *usages = NULL;
        SetLastError(0);
        CHECK(!pGetKnownUsages(0, &usages) && GetLastError() == ERROR_INVALID_PARAMETER,
              "WTHelperGetKnownUsages(0) fails INVALID_PARAMETER");
        SetLastError(0);
        CHECK(!pGetKnownUsages(1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "WTHelperGetKnownUsages(1, NULL) fails INVALID_PARAMETER");

        CHECK(pGetKnownUsages(1, &usages) && usages != NULL, "WTHelperGetKnownUsages(1) succeeds");
        if (usages) {
            size_t got = 0;
            int all_match = 1;
            for (PCCRYPT_OID_INFO *p = usages; *p; p++) {
                CHECK((*p)->dwGroupId == CRYPT_ENHKEY_USAGE_OID_GROUP_ID, "EKU group id");
                if (got >= expected.count || *p != expected.items[got]) all_match = 0;
                got++;
            }
            CHECK(got == expected.count && all_match,
                  "WTHelperGetKnownUsages matches CryptEnumOIDInfo 1:1 (got=%u expected=%u match=%d)",
                  (unsigned)got, (unsigned)expected.count, all_match);
            CHECK(pGetKnownUsages(2, &usages) && usages == NULL, "WTHelperGetKnownUsages(2) frees and clears");
            CHECK(pGetKnownUsages(2, &usages), "WTHelperGetKnownUsages(2) on NULL succeeds");
        }
    }

    FreeLibrary(hcr);
    FreeLibrary(hwt);
}

int main(void)
{
    test_wia_devmgr();
    test_eventlog_application_seeded();
    test_wintrust_known_usages();

    printf("test_conf_wia_sched_advapi_1436: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("CONF_WIA_SCHED_ADVAPI_1436 OK\n");
        return 0;
    }
    return 1;
}
