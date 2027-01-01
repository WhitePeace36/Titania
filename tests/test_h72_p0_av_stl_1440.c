/*
 * Regression test for Bug Hunt 72 Domain-2 fixes (Part B):
 *   - H72-AV-03: Alloc-before-probe ordering and single combined multi-map probes
 *     (treeview, rstrtmgr, licensing, snmp_net_ext, shell_ext, user32_shell_legacy_ext, etc.)
 *   - H72-AV-04: Guarded locked STL mutations / map inserts / copies across
 *     dstorage, crypt32, etw, services, dirwatch, pdh, urlmon, fwpuclnt, dhcpcsvc,
 *     ntdll_ktm_syscalls, kernel32_p3_ext, kernelbase_state_ext, p2_launcher_ui_classes,
 *     p3_zero_empty, coremessaging.
 *   - H72-LIM-01: Dynamic GetFullPathNameW growth in Scripting.FileSystemObject
 *     fso_full_path (>1024-char resolution) and unbounded guest string reads across
 *     kernelbase_state_ext, kernelbase_win10_sec, kernel32_p3_ext, t2embed, upnp.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. dstorage custom decompression queue / batch submit sanity ---- */
static const GUID IID_IDStorageFactory_T =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_IDStorageCustomDecompQueue_T =
    { 0x97179b2f, 0x2c21, 0x49ca, { 0x82, 0x91, 0x4e, 0x1b, 0xf4, 0xa1, 0x60, 0xdf } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const void *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, const GUID *, void **);
    void    (WINAPI *SetDebugFlags)(void *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, UINT32);
} DSFactoryVtbl;
typedef struct { DSFactoryVtbl *lpVtbl; } DSFactory;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HANDLE  (WINAPI *GetEvent)(void *);
    HRESULT (WINAPI *GetRequests)(void *, UINT32, void *, UINT32 *);
    HRESULT (WINAPI *SetRequestResults)(void *, UINT32, const void *);
} DSCustomQueueVtbl;
typedef struct { DSCustomQueueVtbl *lpVtbl; } DSCustomQueue;

static void test_dstorage_queue(void)
{
    HMODULE hDs = LoadLibraryA("dstorage.dll");
    CHECK(hDs != NULL, "LoadLibraryA(dstorage.dll)");
    if (!hDs) return;

    typedef HRESULT (WINAPI *getfac_t)(const GUID *, void **);
    getfac_t pGetFac = (getfac_t)GetProcAddress(hDs, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "DStorageGetFactory export");
    if (!pGetFac) { FreeLibrary(hDs); return; }

    DSFactory *fac = NULL;
    HRESULT hr = pGetFac(&IID_IDStorageFactory_T, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        DSCustomQueue *cq = NULL;
        hr = fac->lpVtbl->QueryInterface(fac, &IID_IDStorageCustomDecompQueue_T, (void **)&cq);
        CHECK(hr == S_OK && cq != NULL, "QI IDStorageCustomDecompressionQueue hr=0x%08lx", (unsigned long)hr);
        if (cq) {
            HANDLE ev = cq->lpVtbl->GetEvent(cq);
            CHECK(ev != NULL, "CustomDecompQueue GetEvent");
            if (ev) CloseHandle(ev);
            UINT32 got = 99;
            BYTE reqs[256];
            hr = cq->lpVtbl->GetRequests(cq, 1, reqs, &got);
            CHECK(hr == S_OK && got == 0, "GetRequests empty hr=0x%08lx got=%u", (unsigned long)hr, got);
            cq->lpVtbl->Release(cq);
        }
        fac->lpVtbl->Release(fac);
    }
    FreeLibrary(hDs);
}

/* ---- 2. crypt32 collection add_target, all_of, copy_missing_props, cert_idx_reindex_props ---- */
static void test_crypt32_store_paths(void)
{
    BYTE subj_buf[128];
    DWORD subj_cb = sizeof(subj_buf);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Hunt72Test", CERT_X500_NAME_STR, NULL, subj_buf, &subj_cb, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_cb, subj_buf };
    PCCERT_CONTEXT ss = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(ss != NULL, "CertCreateSelfSignCertificate");
    if (!ss) return;

    HCERTSTORE hColl = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE hMem1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE hMem2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(hColl && hMem1 && hMem2, "CertOpenStore collection/mem");
    if (!hColl || !hMem1 || !hMem2) {
        if (hColl) CertCloseStore(hColl, 0);
        if (hMem1) CertCloseStore(hMem1, 0);
        if (hMem2) CertCloseStore(hMem2, 0);
        CertFreeCertificateContext(ss);
        return;
    }

    CHECK(CertAddStoreToCollection(hColl, hMem1, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 1), "AddStoreToCollection 1");
    CHECK(CertAddStoreToCollection(hColl, hMem2, 0, 0), "AddStoreToCollection 2");

    PCCERT_CONTEXT c1 = NULL;
    CHECK(CertAddEncodedCertificateToStore(hColl, X509_ASN_ENCODING, ss->pbCertEncoded, ss->cbCertEncoded,
                                           CERT_STORE_ADD_ALWAYS, &c1) && c1 != NULL,
          "CertAddEncodedCertificateToStore via collection (add_target)");
    if (c1) {
        /* Set property to exercise cert_idx_reindex_props */
        static const WCHAR kFriendly[] = L"Hunt72TestCert";
        CRYPT_DATA_BLOB fb = { (DWORD)sizeof(kFriendly), (BYTE *)kFriendly };
        CHECK(CertSetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, 0, &fb),
              "CertSetCertificateContextProperty friendly name");

        /* Add duplicate context with different prop into hMem1 via REPLACE_EXISTING_INHERIT_PROPERTIES (copy_missing_props) */
        PCCERT_CONTEXT c2 = CertCreateCertificateContext(X509_ASN_ENCODING, ss->pbCertEncoded, ss->cbCertEncoded);
        CHECK(c2 != NULL, "CertCreateCertificateContext");
        if (c2) {
            static const WCHAR kDesc[] = L"InheritedDesc";
            CRYPT_DATA_BLOB db = { (DWORD)sizeof(kDesc), (BYTE *)kDesc };
            CHECK(CertSetCertificateContextProperty(c2, CERT_DESCRIPTION_PROP_ID, 0, &db), "set desc prop");
            PCCERT_CONTEXT c3 = NULL;
            CHECK(CertAddCertificateContextToStore(hMem1, c2, CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES, &c3) && c3 != NULL,
                  "CertAddCertificateContextToStore REPLACE_EXISTING_INHERIT_PROPERTIES");
            if (c3) {
                DWORD cb = 0;
                CHECK(CertGetCertificateContextProperty(c3, CERT_FRIENDLY_NAME_PROP_ID, NULL, &cb) && cb == sizeof(kFriendly),
                      "inherited friendly name prop cb=%lu", (unsigned long)cb);
                CertFreeCertificateContext(c3);
            }
            CertFreeCertificateContext(c2);
        }
        CertFreeCertificateContext(c1);
    }

    /* Save collection to memory blob to exercise all_of() on collection + memory store */
    CRYPT_DATA_BLOB saved = { 0, NULL };
    CHECK(CertSaveStore(hColl, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &saved, 0),
          "CertSaveStore size query");
    CHECK(saved.cbData > 0, "CertSaveStore cbData=%lu", (unsigned long)saved.cbData);
    if (saved.cbData > 0) {
        saved.pbData = (BYTE *)malloc(saved.cbData);
        CHECK(saved.pbData != NULL, "malloc saved store");
        if (saved.pbData) {
            CHECK(CertSaveStore(hColl, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &saved, 0),
                  "CertSaveStore write");
            free(saved.pbData);
        }
    }

    CertCloseStore(hColl, 0);
    CertCloseStore(hMem1, 0);
    CertCloseStore(hMem2, 0);
    CertFreeCertificateContext(ss);
}

/* ---- 3. ETW (SetTraceCallback/RemoveTraceCallback + StartTraceW/EnableTraceEx2/OpenTraceW) ---- */
static void WINAPI dummy_etw_cb(void *ev) { (void)ev; }

static void test_etw_paths(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hAdv) return;

    typedef ULONG (WINAPI *setcb_t)(const GUID *, void *);
    typedef ULONG (WINAPI *remcb_t)(const GUID *);
    typedef ULONG (WINAPI *start_t)(ULONG64 *, const WCHAR *, void *);
    typedef ULONG (WINAPI *ctrl_t)(ULONG64, const WCHAR *, void *, ULONG);
    typedef ULONG (WINAPI *en2_t)(ULONG64, const GUID *, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, void *);
    setcb_t pSetCb = (setcb_t)GetProcAddress(hAdv, "SetTraceCallback");
    remcb_t pRemCb = (remcb_t)GetProcAddress(hAdv, "RemoveTraceCallback");
    start_t pStart = (start_t)GetProcAddress(hAdv, "StartTraceW");
    ctrl_t  pCtrl  = (ctrl_t)GetProcAddress(hAdv, "ControlTraceW");
    en2_t   pEn2   = (en2_t)GetProcAddress(hAdv, "EnableTraceEx2");

    CHECK(pSetCb && pRemCb && pStart && pCtrl && pEn2, "ETW exports");
    if (pSetCb && pRemCb) {
        GUID g = { 0x72a1b2c3, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
        CHECK(pSetCb(&g, (void *)dummy_etw_cb) == ERROR_SUCCESS, "SetTraceCallback");
        CHECK(pRemCb(&g) == ERROR_SUCCESS, "RemoveTraceCallback");
    }
    if (pStart && pCtrl && pEn2) {
        /* EVENT_TRACE_PROPERTIES buffer */
        BYTE prop_buf[1024];
        memset(prop_buf, 0, sizeof(prop_buf));
        *(ULONG *)(prop_buf + 0)  = sizeof(prop_buf); /* Wnode.BufferSize */
        *(ULONG *)(prop_buf + 44) = 0x00020000u;      /* WNODE_FLAG_TRACED_GUID */
        *(ULONG *)(prop_buf + 64) = 0x00000100u;      /* EVENT_TRACE_REAL_TIME_MODE */
        *(ULONG *)(prop_buf + 116) = 120;             /* LoggerNameOffset */
        ULONG64 sh = 0;
        ULONG rc = pStart(&sh, L"Hunt72EtwSess", prop_buf);
        CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW rc=%lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS && sh) {
            GUID prov = { 0x72deadbe, 0xef01, 0x2345, { 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45 } };
            CHECK(pEn2(sh, &prov, 1 /* EVENT_CONTROL_CODE_ENABLE_PROVIDER */, 4, 0xFF, 0, 0, NULL) == ERROR_SUCCESS,
                  "EnableTraceEx2");
            CHECK(pCtrl(sh, NULL, prop_buf, 1 /* EVENT_TRACE_CONTROL_STOP */) == ERROR_SUCCESS,
                  "ControlTraceW STOP");
        }
    }
    FreeLibrary(hAdv);
}

/* ---- 4. Services / DirWatch / PDH / UrlMon / TreeView / RstrtMgr ---- */
static void test_dirwatch_pdh_urlmon_tv_rm(void)
{
    /* 4a. DirWatch: async ReadDirectoryChangesW + CancelIo */
    WCHAR tmp_dir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    if (tlen > 0) {
        WCHAR sub[MAX_PATH];
        _snwprintf(sub, MAX_PATH, L"%sh72_dw_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(sub, NULL);
        HANDLE hd = CreateFileW(sub, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW dir for ReadDirectoryChangesW");
        if (hd != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            BYTE dw_buf[1024];
            DWORD bytes = 0;
            BOOL ok = ReadDirectoryChangesW(hd, dw_buf, sizeof(dw_buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, &bytes, &ov, NULL);
            CHECK(ok != FALSE, "ReadDirectoryChangesW async ok=%d err=%lu", ok, (unsigned long)GetLastError());
            CancelIo(hd);
            if (ov.hEvent) CloseHandle(ov.hEvent);
            CloseHandle(hd);
        }
        RemoveDirectoryW(sub);
    }

    /* 4b. PDH: PdhPlaEnumCollectionsA/W */
    HMODULE hPdh = LoadLibraryA("pdh.dll");
    CHECK(hPdh != NULL, "LoadLibraryA(pdh.dll)");
    if (hPdh) {
        typedef LONG (WINAPI *enuma_t)(const char *, DWORD *, char *);
        typedef LONG (WINAPI *enumw_t)(const WCHAR *, DWORD *, WCHAR *);
        enuma_t pEnumA = (enuma_t)GetProcAddress(hPdh, "PdhPlaEnumCollectionsA");
        enumw_t pEnumW = (enumw_t)GetProcAddress(hPdh, "PdhPlaEnumCollectionsW");
        CHECK(pEnumA && pEnumW, "PdhPlaEnumCollectionsA/W exports");
        if (pEnumA && pEnumW) {
            DWORD cchA = 0, cchW = 0;
            LONG stA = pEnumA(NULL, &cchA, NULL);
            LONG stW = pEnumW(NULL, &cchW, NULL);
            CHECK(stA == 0 || stA == (LONG)0x800007D2L /* PDH_MORE_DATA */, "PdhPlaEnumCollectionsA st=0x%08lx", (unsigned long)stA);
            CHECK(stW == 0 || stW == (LONG)0x800007D2L /* PDH_MORE_DATA */, "PdhPlaEnumCollectionsW st=0x%08lx", (unsigned long)stW);
        }
        FreeLibrary(hPdh);
    }

    /* 4c. UrlMon: IInternetZoneManager::SetZoneCustomPolicy + GetZoneCustomPolicy */
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    CHECK(hUrl != NULL, "LoadLibraryA(urlmon.dll)");
    if (hUrl) {
        typedef HRESULT (WINAPI *czm_t)(void *, void **, DWORD);
        czm_t pCZM = (czm_t)GetProcAddress(hUrl, "CoInternetCreateZoneManager");
        CHECK(pCZM != NULL, "CoInternetCreateZoneManager export");
        if (pCZM) {
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetZoneAttributes)(void *, DWORD, void *);
                HRESULT (WINAPI *SetZoneAttributes)(void *, DWORD, void *);
                HRESULT (WINAPI *GetZoneCustomPolicy)(void *, DWORD, const GUID *, BYTE **, DWORD *, DWORD);
                HRESULT (WINAPI *SetZoneCustomPolicy)(void *, DWORD, const GUID *, BYTE *, DWORD, DWORD);
            } ZMVtbl;
            typedef struct { ZMVtbl *lpVtbl; } ZMObj;
            ZMObj *zm = NULL;
            HRESULT hr = pCZM(NULL, (void **)&zm, 0);
            CHECK(hr == S_OK && zm != NULL, "CoInternetCreateZoneManager hr=0x%08lx", (unsigned long)hr);
            if (zm) {
                GUID gk = { 0x72112233, 0x4455, 0x6677, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
                BYTE pol[4] = { 1, 2, 3, 4 };
                hr = zm->lpVtbl->SetZoneCustomPolicy(zm, 3 /* URLZONE_INTERNET */, &gk, pol, sizeof(pol), 0);
                CHECK(hr == S_OK, "SetZoneCustomPolicy hr=0x%08lx", (unsigned long)hr);
                BYTE *outp = NULL;
                DWORD outsz = 0;
                hr = zm->lpVtbl->GetZoneCustomPolicy(zm, 3, &gk, &outp, &outsz, 0);
                CHECK(hr == S_OK && outp && outsz == 4 && memcmp(outp, pol, 4) == 0,
                      "GetZoneCustomPolicy hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)outsz);
                if (outp) CoTaskMemFree(outp);
                zm->lpVtbl->Release(zm);
            }
        }
        FreeLibrary(hUrl);
    }

    /* 4d. TreeView: insert items (g_tv_live_nodes before t->live probe) */
    HMODULE hCc = LoadLibraryA("comctl32.dll");
    if (hCc) {
        typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
        icce_t pIcce = (icce_t)GetProcAddress(hCc, "InitCommonControlsEx");
        if (pIcce) {
            INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
            pIcce(&icc);
        }
        HWND hTv = CreateWindowExW(0, L"SysTreeView32", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(hTv != NULL, "CreateWindowExW SysTreeView32");
        if (hTv) {
            TVINSERTSTRUCTW tvis;
            memset(&tvis, 0, sizeof(tvis));
            tvis.hParent = TVI_ROOT;
            tvis.hInsertAfter = TVI_LAST;
            tvis.item.mask = TVIF_TEXT;
            tvis.item.pszText = (LPWSTR)L"Hunt72Node1";
            HTREEITEM h1 = (HTREEITEM)SendMessageW(hTv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
            tvis.hParent = h1;
            tvis.item.pszText = (LPWSTR)L"Hunt72Node2";
            HTREEITEM h2 = (HTREEITEM)SendMessageW(hTv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
            LRESULT cnt = SendMessageW(hTv, TVM_GETCOUNT, 0, 0);
            CHECK(h1 != NULL && h2 != NULL && cnt == 2, "TreeView insert h1=%p h2=%p cnt=%ld", (void *)h1, (void *)h2, (long)cnt);
            DestroyWindow(hTv);
        }
        FreeLibrary(hCc);
    }

    /* 4e. RstrtMgr: RmStartSession / RmEndSession (combined rm_handles + rm_sessions_by_key probe) */
    HMODULE hRm = LoadLibraryA("rstrtmgr.dll");
    if (hRm) {
        typedef DWORD (WINAPI *rmstart_t)(DWORD *, DWORD, WCHAR *);
        typedef DWORD (WINAPI *rmend_t)(DWORD);
        rmstart_t pRmStart = (rmstart_t)GetProcAddress(hRm, "RmStartSession");
        rmend_t   pRmEnd   = (rmend_t)GetProcAddress(hRm, "RmEndSession");
        if (pRmStart && pRmEnd) {
            DWORD h = 0;
            WCHAR key[64] = { 0 };
            DWORD rc = pRmStart(&h, 0, key);
            CHECK(rc == ERROR_SUCCESS, "RmStartSession rc=%lu", (unsigned long)rc);
            if (rc == ERROR_SUCCESS) CHECK(pRmEnd(h) == ERROR_SUCCESS, "RmEndSession");
        }
        FreeLibrary(hRm);
    }
}

/* ---- 5. fso_full_path > 1024-char dynamic GetFullPathNameW resolution ---- */
static const GUID CLSID_FileSystemObject_T =
    { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };

static void test_fso_full_path_long(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IDispatch *disp = NULL;
    hr = CoCreateInstance(&CLSID_FileSystemObject_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "CoCreateInstance(FileSystemObject) hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        LPOLESTR meth = (LPOLESTR)L"GetAbsolutePathName";
        DISPID dispid = 0;
        hr = disp->lpVtbl->GetIDsOfNames(disp, &IID_NULL, &meth, 1, 0, &dispid);
        CHECK(hr == S_OK, "FSO GetIDsOfNames(GetAbsolutePathName) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            /* Build a >1300-char relative path with a\..\ segment to verify actual GetFullPathNameW resolution */
            WCHAR rel[1600];
            size_t pos = 0;
            for (int i = 0; i < 65; i++) {
                memcpy(rel + pos, L"seg1234567890123456\\", 20 * sizeof(WCHAR));
                pos += 20;
            }
            memcpy(rel + pos, L"drop\\..\\final.txt", 18 * sizeof(WCHAR));
            pos += 17;
            rel[pos] = 0;

            BSTR bIn = SysAllocString(rel);
            CHECK(bIn != NULL, "SysAllocString long rel path");
            if (bIn) {
                VARIANT arg, res;
                VariantInit(&arg);
                VariantInit(&res);
                arg.vt = VT_BSTR;
                arg.bstrVal = bIn;
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                hr = disp->lpVtbl->Invoke(disp, dispid, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal != NULL,
                      "FSO GetAbsolutePathName(>1300) hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
                if (hr == S_OK && res.vt == VT_BSTR && res.bstrVal) {
                    size_t rlen = wcslen(res.bstrVal);
                    CHECK(rlen > 1024, "resolved len > 1024 (got %zu)", rlen);
                    CHECK(res.bstrVal[1] == L':' && res.bstrVal[2] == L'\\', "resolved starts with drive root");
                    CHECK(wcsstr(res.bstrVal, L"\\..\\") == NULL, "resolved normalized '..' segment");
                    CHECK(rlen >= 9 && wcscmp(res.bstrVal + rlen - 9, L"final.txt") == 0, "resolved ends with final.txt");
                }
                VariantClear(&res);
                SysFreeString(bIn);
            }
        }
        disp->lpVtbl->Release(disp);
    }
    CoUninitialize();
}

/* ---- 6. Long guest strings across kernelbase_state_ext, kernelbase_win10_sec, t2embed ---- */
static void test_long_guest_strings(void)
{
    /* 6a. kernelbase_state_ext: QuirkIsEnabledForPackage (>256), ForceSyncFgPolicyInternal (>256), GetAppliedGPOListInternalA/W (>260) */
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    CHECK(hKb != NULL, "GetModuleHandleA(kernelbase.dll)");
    if (hKb) {
        WCHAR long_w[600];
        char  long_a[600];
        for (int i = 0; i < 512; i++) { long_w[i] = L'A' + (i % 26); long_a[i] = 'a' + (i % 26); }
        long_w[512] = 0;
        long_a[512] = 0;

        typedef LONG (WINAPI *quirk_t)(const WCHAR *, ULONG_PTR, ULONG, BOOL *);
        quirk_t pQuirk = (quirk_t)GetProcAddress(hKb, "QuirkIsEnabledForPackage");
        CHECK(pQuirk != NULL, "QuirkIsEnabledForPackage export");
        if (pQuirk) {
            BOOL en = TRUE;
            LONG rc = pQuirk(long_w, 1, 0, &en);
            CHECK(rc == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForPackage(512 chars) rc=%ld en=%d", rc, en);
        }

        typedef DWORD (WINAPI *fsync_t)(const WCHAR *);
        typedef DWORD (WINAPI *gnext_t)(const WCHAR *, void *);
        fsync_t pFSync = (fsync_t)GetProcAddress(hKb, "ForceSyncFgPolicyInternal");
        gnext_t pGNext = (gnext_t)GetProcAddress(hKb, "GetNextFgPolicyRefreshInfoInternal");
        CHECK(pFSync && pGNext, "ForceSyncFgPolicyInternal / GetNextFgPolicyRefreshInfoInternal exports");
        if (pFSync && pGNext) {
            DWORD rc1 = pFSync(long_w);
            DWORD info[2] = { 0, 0 };
            DWORD rc2 = pGNext(long_w, info);
            CHECK(rc1 == ERROR_SUCCESS && rc2 == ERROR_SUCCESS && info[0] == 4u && info[1] == 1u,
                  "FG policy >256-char SID rc1=%lu rc2=%lu reason=%lu mode=%lu",
                  (unsigned long)rc1, (unsigned long)rc2, (unsigned long)info[0], (unsigned long)info[1]);
        }

        typedef DWORD (WINAPI *gpoa_t)(DWORD, const char *, void *, const GUID *, void **);
        typedef DWORD (WINAPI *gpow_t)(DWORD, const WCHAR *, void *, const GUID *, void **);
        gpoa_t pGpoA = (gpoa_t)GetProcAddress(hKb, "GetAppliedGPOListInternalA");
        gpow_t pGpoW = (gpow_t)GetProcAddress(hKb, "GetAppliedGPOListInternalW");
        if (pGpoA && pGpoW) {
            GUID ext = { 0x35378EAC, 0x683F, 0x11D2, { 0xA8, 0x9A, 0x00, 0xC0, 0x4F, 0xBB, 0xCF, 0xA2 } };
            void *lst = (void *)(uintptr_t)0x1234;
            CHECK(pGpoA(0, long_a, NULL, &ext, &lst) == ERROR_SUCCESS && lst == NULL, "GetAppliedGPOListInternalA >260");
            lst = (void *)(uintptr_t)0x1234;
            CHECK(pGpoW(0, long_w, NULL, &ext, &lst) == ERROR_SUCCESS && lst == NULL, "GetAppliedGPOListInternalW >260");
        }

        /* 6b. kernelbase_win10_sec: GetProcAddressForCaller (>4096) and QueryOptionalDelayLoadedAPI (>512 / >4096) */
        char *huge_sym = (char *)malloc(5000);
        CHECK(huge_sym != NULL, "malloc huge_sym");
        if (huge_sym) {
            memset(huge_sym, 'X', 4999);
            huge_sym[4999] = 0;

            typedef void *(WINAPI *gpac_t)(HMODULE, const char *, const void *);
            gpac_t pGpac = (gpac_t)GetProcAddress(hKb, "GetProcAddressForCaller");
            CHECK(pGpac != NULL, "GetProcAddressForCaller export");
            if (pGpac) {
                SetLastError(0);
                void *fp = pGpac(hKb, huge_sym, NULL);
                DWORD le = GetLastError();
                CHECK(fp == NULL && le == ERROR_PROC_NOT_FOUND,
                      "GetProcAddressForCaller(4999) fp=%p le=%lu (want ERROR_PROC_NOT_FOUND=127)", fp, (unsigned long)le);
            }

            typedef BOOL (WINAPI *qodl_t)(HMODULE, const char *, const char *, DWORD);
            qodl_t pQodl = (qodl_t)GetProcAddress(hKb, "QueryOptionalDelayLoadedAPI");
            CHECK(pQodl != NULL, "QueryOptionalDelayLoadedAPI export");
            if (pQodl) {
                char long_dll[700];
                memset(long_dll, 'z', 650);
                memcpy(long_dll + 650, ".dll", 5);
                SetLastError(0);
                BOOL ok = pQodl(NULL, long_dll, huge_sym, 0);
                DWORD le = GetLastError();
                CHECK(!ok && le != ERROR_INVALID_PARAMETER,
                      "QueryOptionalDelayLoadedAPI(>512 dll, >4096 proc) ok=%d le=%lu (must not reject on cap)", ok, (unsigned long)le);
            }
            free(huge_sym);
        }

        /* LoadEnclaveImageW (>32768-char path passes directly to CreateFileW without cap/wbuf) */
        typedef BOOL (WINAPI *leiw_t)(void *, const WCHAR *);
        leiw_t pLeiw = (leiw_t)GetProcAddress(hKb, "LoadEnclaveImageW");
        if (pLeiw) {
            size_t n = 33000;
            WCHAR *long_img = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            CHECK(long_img != NULL, "malloc long_img");
            if (long_img) {
                long_img[0] = L'C'; long_img[1] = L':'; long_img[2] = L'\\';
                for (size_t i = 3; i < n; i++) long_img[i] = (i % 64 == 0) ? L'\\' : L'a';
                long_img[n] = 0;
                int dummy_enc = 0;
                SetLastError(0);
                BOOL ok = pLeiw(&dummy_enc, long_img);
                DWORD le = GetLastError();
                CHECK(!ok && le != ERROR_INVALID_PARAMETER,
                      "LoadEnclaveImageW(33000) ok=%d le=%lu (must not reject on 32768 cap)", ok, (unsigned long)le);
                free(long_img);
            }
        }
    }

    /* 6c. t2embed: TTEnableEmbeddingForFacename / TTIsEmbeddingEnabledForFacename (>256 chars, mixed-case in-place lower) */
    HMODULE hT2 = LoadLibraryA("t2embed.dll");
    CHECK(hT2 != NULL, "LoadLibraryA(t2embed.dll)");
    if (hT2) {
        typedef LONG (WINAPI *t2en_t)(LPCSTR, BOOL);
        typedef LONG (WINAPI *t2is_t)(LPCSTR, BOOL *);
        t2en_t pEn = (t2en_t)GetProcAddress(hT2, "TTEnableEmbeddingForFacename");
        t2is_t pIs = (t2is_t)GetProcAddress(hT2, "TTIsEmbeddingEnabledForFacename");
        CHECK(pEn && pIs, "t2embed facename exports");
        if (pEn && pIs) {
            char long_face[400], long_face_lo[400];
            for (int i = 0; i < 350; i++) {
                long_face[i] = (i & 1) ? 'F' : 'g';
                long_face_lo[i] = (i & 1) ? 'f' : 'g';
            }
            long_face[350] = 0;
            long_face_lo[350] = 0;
            BOOL enabled = TRUE;
            CHECK(pEn(long_face, FALSE) == 0, "TTEnableEmbeddingForFacename(350 mixed, FALSE)");
            CHECK(pIs(long_face_lo, &enabled) == 0 && enabled == FALSE, "TTIsEmbeddingEnabledForFacename(350 lower) == FALSE");
            CHECK(pEn(long_face_lo, TRUE) == 0, "TTEnableEmbeddingForFacename(350 lower, TRUE)");
            CHECK(pIs(long_face, &enabled) == 0 && enabled == TRUE, "TTIsEmbeddingEnabledForFacename(350 mixed) == TRUE");
        }
        FreeLibrary(hT2);
    }
}

/* ---- 7. fwpuclnt zero-alloc FwpmEngineClose0 sub drain + KTM MoveFileTransactedW ---- */
static void WINAPI dummy_fwp_sub_cb(void *ctx, const void *ch) { (void)ctx; (void)ch; }

static void test_fwpuclnt_and_ktm_move(void)
{
    HMODULE hFwp = LoadLibraryA("fwpuclnt.dll");
    if (hFwp) {
        typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *close_t)(HANDLE);
        typedef DWORD (WINAPI *sub_t)(HANDLE, const void *, void *, void *, HANDLE *);
        open_t  pOpen  = (open_t)GetProcAddress(hFwp, "FwpmEngineOpen0");
        close_t pClose = (close_t)GetProcAddress(hFwp, "FwpmEngineClose0");
        sub_t   pSub   = (sub_t)GetProcAddress(hFwp, "FwpmProviderSubscribeChanges0");
        if (pOpen && pClose && pSub) {
            HANDLE eng = NULL;
            DWORD rc = pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
            CHECK(rc == 0 && eng != NULL, "FwpmEngineOpen0 rc=0x%08lx", (unsigned long)rc);
            if (rc == 0 && eng) {
                /* FWPM_PROVIDER_SUBSCRIPTION0: { void *enumTemplate; UINT32 flags; GUID sessionKey; } */
                struct { void *tmpl; UINT32 flags; GUID sk; } sub_desc;
                memset(&sub_desc, 0, sizeof(sub_desc));
                HANDLE hSub = NULL;
                rc = pSub(eng, &sub_desc, (void *)dummy_fwp_sub_cb, NULL, &hSub);
                CHECK(rc == 0 && hSub != NULL, "FwpmProviderSubscribeChanges0 rc=0x%08lx", (unsigned long)rc);
                /* Close engine directly while subscription is still active to exercise stack-local drain loop */
                rc = pClose(eng);
                CHECK(rc == 0, "FwpmEngineClose0 draining active sub rc=0x%08lx", (unsigned long)rc);
            }
        }
        FreeLibrary(hFwp);
    }

    HMODULE hKtm = LoadLibraryA("ktmw32.dll");
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (hKtm && hK32) {
        typedef HANDLE (WINAPI *ct_t)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *);
        typedef BOOL   (WINAPI *rb_t)(HANDLE);
        typedef BOOL   (WINAPI *mft_t)(const WCHAR *, const WCHAR *, void *, void *, DWORD, HANDLE);
        ct_t  pCT  = (ct_t)GetProcAddress(hKtm, "CreateTransaction");
        rb_t  pRB  = (rb_t)GetProcAddress(hKtm, "RollbackTransaction");
        mft_t pMFT = (mft_t)GetProcAddress(hK32, "MoveFileTransactedW");
        if (pCT && pRB && pMFT) {
            WCHAR tmp[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tmp) > 0) {
                _snwprintf(src, MAX_PATH, L"%sh72_tx_src_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
                _snwprintf(dst, MAX_PATH, L"%sh72_tx_dst_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
                HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, "tx", 2, &w, NULL);
                    CloseHandle(hf);
                    HANDLE tx = pCT(NULL, NULL, 0, 0, 0, 0, NULL);
                    CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction");
                    if (tx && tx != INVALID_HANDLE_VALUE) {
                        BOOL mok = pMFT(src, dst, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx);
                        CHECK(mok != FALSE, "MoveFileTransactedW ok=%d err=%lu", mok, (unsigned long)GetLastError());
                        CHECK(pRB(tx) != FALSE, "RollbackTransaction");
                        CloseHandle(tx);
                    }
                    DeleteFileW(src);
                    DeleteFileW(dst);
                }
            }
        }
        FreeLibrary(hKtm);
    }
}

int main(void)
{
    test_dstorage_queue();
    test_crypt32_store_paths();
    test_etw_paths();
    test_dirwatch_pdh_urlmon_tv_rm();
    test_fso_full_path_long();
    test_long_guest_strings();
    test_fwpuclnt_and_ktm_move();

    if (g_fail) {
        fprintf(stderr, "TEST_H72_P0_AV_STL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H72_P0_AV_STL_1440 OK\n");
    return 0;
}
