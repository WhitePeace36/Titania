/*
 * Bug Hunt 32 P1/P2 Canonical Helper Unification regression test (w1440-h32-unify-p1p2):
 *   1. H32-UNIFY-01: user32_xproc (tt::Box<T>) cross-process WM_SETTEXT / WM_GETTEXT (>36000 chars).
 *   2. H32-UNIFY-03: tt_peek_guest_wstr / tt_peek_guest_astr / tt_peek_guest_wstr_n across all 6 migrated callers:
 *      - advapi32_sec_audit_ext (CveEventWrite, ObjectDeleteAuditAlarmA)
 *      - fwpuclnt (FwpmEngineOpen0)
 *      - hlink (HlinkCreateFromString + IHlink::GetStringReference)
 *      - p3_nobuiltin_c (chakra JsPointerToString / JsGetPropertyIdFromName, npptools Set/GetStringInBlob)
 *      - p4_tail_w2 (inetcpl.cpl GetAddSitesDisplayUrl, ClearMyTracksByProcessW, SiteCert_RunFromCmdLine)
 *      - wevtapi (EvtCreateRenderContext, EvtCreateBookmark, EvtQuery ISO-8601 FILETIME, EvtOpenChannelEnum reg enum)
 *      covering valid, long (>32768-char), NULL, and faulting (PAGE_NOACCESS) guest strings.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_noaccess(void)
{
    void *p = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL, "VirtualAlloc PAGE_NOACCESS");
    return p;
}

static WCHAR *alloc_long_wstr(size_t n, WCHAR fill)
{
    WCHAR *p = (WCHAR *)calloc(n + 1, sizeof(WCHAR));
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) p[i] = fill;
    p[n] = 0;
    return p;
}

static char *alloc_long_astr(size_t n, char fill)
{
    char *p = (char *)calloc(n + 1, 1);
    if (!p) return NULL;
    memset(p, fill, n);
    p[n] = 0;
    return p;
}

/* ============================================================================
 * 1. advapi32_sec_audit_ext (CveEventWrite + ObjectDeleteAuditAlarmA)
 * ============================================================================ */
static void test_advapi32_sec_audit(void *noacc)
{
    typedef LONG (WINAPI *pfn_CveEventWrite)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pfn_ObjDelAuditA)(LPCSTR, PVOID, BOOL);

    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary(advapi32.dll)");
    if (!h) return;

    pfn_CveEventWrite pCve = (pfn_CveEventWrite)(void *)GetProcAddress(h, "CveEventWrite");
    pfn_ObjDelAuditA pDelA = (pfn_ObjDelAuditA)(void *)GetProcAddress(h, "ObjectDeleteAuditAlarmA");
    CHECK(pCve != NULL && pDelA != NULL, "advapi32 exports CveEventWrite/ObjectDeleteAuditAlarmA");
    if (!pCve || !pDelA) return;

    CHECK(pCve(L"CVE-2026-0001", L"ok") == ERROR_SUCCESS, "CveEventWrite valid");
    CHECK(pCve(NULL, L"ok") == ERROR_INVALID_PARAMETER, "CveEventWrite NULL");
    CHECK(pCve((LPCWSTR)noacc, L"ok") == ERROR_INVALID_PARAMETER, "CveEventWrite faulting id");
    CHECK(pCve(L"CVE-2026-0001", (LPCWSTR)noacc) == ERROR_INVALID_PARAMETER, "CveEventWrite faulting details");

    WCHAR *long_w = alloc_long_wstr(36000, L'C');
    CHECK(long_w != NULL, "alloc long_w");
    if (long_w) {
        CHECK(pCve(long_w, long_w) == ERROR_SUCCESS, "CveEventWrite >32768-char");
        free(long_w);
    }

    CHECK(pDelA("Subsys", (PVOID)0x1234, TRUE) != FALSE, "ObjectDeleteAuditAlarmA valid");
    SetLastError(0);
    CHECK(pDelA(NULL, (PVOID)0x1234, TRUE) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "ObjectDeleteAuditAlarmA NULL");
    SetLastError(0);
    CHECK(pDelA((LPCSTR)noacc, (PVOID)0x1234, TRUE) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "ObjectDeleteAuditAlarmA faulting");

    char *long_a = alloc_long_astr(36000, 'A');
    CHECK(long_a != NULL, "alloc long_a");
    if (long_a) {
        CHECK(pDelA(long_a, (PVOID)0x1234, TRUE) != FALSE, "ObjectDeleteAuditAlarmA >32768-char");
        free(long_a);
    }
}

/* ============================================================================
 * 2. fwpuclnt (FwpmEngineOpen0 + FwpmEngineClose0)
 * ============================================================================ */
typedef struct {
    WCHAR *name;
    WCHAR *description;
} FWPM_DISPLAY_DATA0_T;

typedef struct {
    GUID sessionKey;
    FWPM_DISPLAY_DATA0_T displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    DWORD processId;
    void *sid;
    WCHAR *username;
    BOOL kernelMode;
} FWPM_SESSION0_T;

static void test_fwpuclnt(void *noacc)
{
    typedef DWORD (WINAPI *pfn_Open)(const WCHAR *, UINT32, void *, const FWPM_SESSION0_T *, HANDLE *);
    typedef DWORD (WINAPI *pfn_Close)(HANDLE);

    HMODULE h = LoadLibraryA("fwpuclnt.dll");
    CHECK(h != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (!h) return;

    pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(h, "FwpmEngineOpen0");
    pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(h, "FwpmEngineClose0");
    CHECK(pOpen != NULL && pClose != NULL, "fwpuclnt exports");
    if (!pOpen || !pClose) { FreeLibrary(h); return; }

    HANDLE eng = NULL;
    CHECK(pOpen((const WCHAR *)noacc, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0x80320035u,
          "FwpmEngineOpen0 faulting serverName -> FWP_E_INVALID_PARAMETER");

    FWPM_SESSION0_T sess;
    memset(&sess, 0, sizeof(sess));
    sess.displayData.name = (WCHAR *)noacc;
    CHECK(pOpen(NULL, 10, NULL, &sess, &eng) == 0x80320035u,
          "FwpmEngineOpen0 faulting displayData.name -> FWP_E_INVALID_PARAMETER");

    WCHAR *long_w = alloc_long_wstr(36000, L'F');
    CHECK(long_w != NULL, "alloc fwpuclnt long_w");
    if (long_w) {
        memset(&sess, 0, sizeof(sess));
        sess.displayData.name = long_w;
        sess.displayData.description = long_w;
        DWORD rc = pOpen(NULL, 10, NULL, &sess, &eng);
        CHECK(rc == 0 && eng != NULL, "FwpmEngineOpen0 >32768-char rc=0x%lx", (unsigned long)rc);
        if (eng) CHECK(pClose(eng) == 0, "FwpmEngineClose0");
        free(long_w);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 3. hlink (HlinkCreateFromString + IHlink::GetStringReference)
 * ============================================================================ */
static const GUID kIID_IHlink = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

typedef struct IHlinkVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetHlinkSite)(void *, void *, DWORD);
    HRESULT (WINAPI *GetHlinkSite)(void *, void **, DWORD *);
    HRESULT (WINAPI *SetMonikerReference)(void *, DWORD, void *, const WCHAR *);
    HRESULT (WINAPI *GetMonikerReference)(void *, DWORD, void **, WCHAR **);
    HRESULT (WINAPI *SetStringReference)(void *, DWORD, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetStringReference)(void *, DWORD, WCHAR **, WCHAR **);
} IHlinkVtbl_T;

typedef struct { IHlinkVtbl_T *lpVtbl; } IHlink_T;

static void test_hlink(void *noacc)
{
    typedef HRESULT (WINAPI *pfn_CoInit)(void *, DWORD);
    typedef void    (WINAPI *pfn_CoUninit)(void);
    typedef void    (WINAPI *pfn_CoFree)(void *);
    typedef HRESULT (WINAPI *pfn_Create)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, void *, const GUID *, void **);

    HMODULE hole = LoadLibraryA("ole32.dll");
    pfn_CoInit   pCoInit   = hole ? (pfn_CoInit)(void *)GetProcAddress(hole, "CoInitializeEx") : NULL;
    pfn_CoUninit pCoUninit = hole ? (pfn_CoUninit)(void *)GetProcAddress(hole, "CoUninitialize") : NULL;
    pfn_CoFree   pCoFree   = hole ? (pfn_CoFree)(void *)GetProcAddress(hole, "CoTaskMemFree") : NULL;
    CHECK(pCoInit && pCoUninit && pCoFree, "ole32 exports");
    if (!pCoInit || !pCoUninit || !pCoFree) { if (hole) FreeLibrary(hole); return; }

    HRESULT co = pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    HMODULE h = LoadLibraryA("hlink.dll");
    CHECK(h != NULL, "LoadLibrary(hlink.dll)");
    if (!h) { if (SUCCEEDED(co)) pCoUninit(); FreeLibrary(hole); return; }

    pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(h, "HlinkCreateFromString");
    CHECK(pCreate != NULL, "HlinkCreateFromString export");
    if (pCreate) {
        IHlink_T *hl = NULL;
        CHECK(pCreate((const WCHAR *)noacc, NULL, NULL, NULL, 0, NULL, &kIID_IHlink, (void **)&hl) == E_INVALIDARG,
              "HlinkCreateFromString faulting target");
        CHECK(pCreate(L"https://example.com", (const WCHAR *)noacc, NULL, NULL, 0, NULL, &kIID_IHlink, (void **)&hl) == E_INVALIDARG,
              "HlinkCreateFromString faulting location");

        size_t n = 36000;
        WCHAR *long_url = (WCHAR *)calloc(n + 32, sizeof(WCHAR));
        CHECK(long_url != NULL, "alloc long_url");
        if (long_url) {
            wcscpy(long_url, L"https://example.com/");
            size_t pfx = wcslen(long_url);
            for (size_t i = 0; i < n; i++) long_url[pfx + i] = L'x';
            long_url[pfx + n] = 0;

            hl = NULL;
            HRESULT hr = pCreate(long_url, L"frag1", L"Friendly", NULL, 0, NULL, &kIID_IHlink, (void **)&hl);
            CHECK(SUCCEEDED(hr) && hl != NULL, "HlinkCreateFromString >32768-char hr=0x%08lx", (unsigned long)hr);
            if (hl) {
                WCHAR *tgt = NULL, *loc = NULL;
                hr = hl->lpVtbl->GetStringReference(hl, 1 /* HLINKGETREF_ABSOLUTE */, &tgt, &loc);
                CHECK(SUCCEEDED(hr) && tgt != NULL && wcslen(tgt) == pfx + n && loc != NULL && wcscmp(loc, L"frag1") == 0,
                      "IHlink::GetStringReference >32768-char len=%lu", (unsigned long)(tgt ? wcslen(tgt) : 0));
                if (tgt) pCoFree(tgt);
                if (loc) pCoFree(loc);
                hl->lpVtbl->Release(hl);
            }
            free(long_url);
        }
    }
    FreeLibrary(h);
    if (SUCCEEDED(co)) pCoUninit();
    FreeLibrary(hole);
}

/* ============================================================================
 * 4. p3_nobuiltin_c (chakra.dll + npptools.dll)
 * ============================================================================ */
static void test_p3_nobuiltin_c(void *noacc)
{
    /* 4a. chakra.dll: JsPointerToString (wstr_n) & JsGetPropertyIdFromName (wstr) */
    HMODULE hc = LoadLibraryA("chakra.dll");
    CHECK(hc != NULL, "LoadLibrary(chakra.dll)");
    if (hc) {
        typedef DWORD (WINAPI *pfn_CreateRt)(DWORD, void *, void **);
        typedef DWORD (WINAPI *pfn_DisposeRt)(void *);
        typedef DWORD (WINAPI *pfn_CreateCtx)(void *, void **);
        typedef DWORD (WINAPI *pfn_SetCtx)(void *);
        typedef DWORD (WINAPI *pfn_PtrToStr)(const WCHAR *, size_t, void **);
        typedef DWORD (WINAPI *pfn_StrToPtr)(void *, const WCHAR **, size_t *);
        typedef DWORD (WINAPI *pfn_PropId)(const WCHAR *, void **);

        pfn_CreateRt  pCreateRt  = (pfn_CreateRt)(void *)GetProcAddress(hc, "JsCreateRuntime");
        pfn_DisposeRt pDisposeRt = (pfn_DisposeRt)(void *)GetProcAddress(hc, "JsDisposeRuntime");
        pfn_CreateCtx pCreateCtx = (pfn_CreateCtx)(void *)GetProcAddress(hc, "JsCreateContext");
        pfn_SetCtx    pSetCtx    = (pfn_SetCtx)(void *)GetProcAddress(hc, "JsSetCurrentContext");
        pfn_PtrToStr  pPtrToStr  = (pfn_PtrToStr)(void *)GetProcAddress(hc, "JsPointerToString");
        pfn_StrToPtr  pStrToPtr  = (pfn_StrToPtr)(void *)GetProcAddress(hc, "JsStringToPointer");
        pfn_PropId    pPropId    = (pfn_PropId)(void *)GetProcAddress(hc, "JsGetPropertyIdFromName");
        CHECK(pCreateRt && pDisposeRt && pCreateCtx && pSetCtx && pPtrToStr && pStrToPtr && pPropId, "chakra exports");
        if (pCreateRt && pDisposeRt && pCreateCtx && pSetCtx && pPtrToStr && pStrToPtr && pPropId) {
            void *rt = NULL, *ctx = NULL;
            CHECK(pCreateRt(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
            if (rt) {
                CHECK(pCreateCtx(rt, &ctx) == 0 && ctx != NULL, "JsCreateContext");
                if (ctx && pSetCtx(ctx) == 0) {
                    void *val = NULL, *pid = NULL;
                    CHECK(pPtrToStr((const WCHAR *)noacc, 16, &val) == 0x10001u, "JsPointerToString faulting");
                    CHECK(pPropId((const WCHAR *)noacc, &pid) == 0x10001u, "JsGetPropertyIdFromName faulting");

                    WCHAR *long_w = alloc_long_wstr(36000, L'J');
                    CHECK(long_w != NULL, "alloc chakra long_w");
                    if (long_w) {
                        long_w[35999] = L'Z';
                        CHECK(pPtrToStr(long_w, 36000, &val) == 0 && val != NULL, "JsPointerToString >32768-char");
                        const WCHAR *outp = NULL;
                        size_t outl = 0;
                        CHECK(pStrToPtr(val, &outp, &outl) == 0 && outl == 36000 && outp && outp[35999] == L'Z',
                              "JsStringToPointer >32768-char len=%lu", (unsigned long)outl);
                        CHECK(pPropId(long_w, &pid) == 0 && pid != NULL, "JsGetPropertyIdFromName >32768-char");
                        free(long_w);
                    }
                    pSetCtx(NULL);
                }
                pDisposeRt(rt);
            }
        }
        FreeLibrary(hc);
    }

    /* 4b. npptools.dll: SetStringInBlob / GetStringFromBlob (astr) */
    HMODULE hn = LoadLibraryA("npptools.dll");
    CHECK(hn != NULL, "LoadLibrary(npptools.dll)");
    if (hn) {
        typedef DWORD (WINAPI *pfn_CreateBlob)(void **);
        typedef DWORD (WINAPI *pfn_DestroyBlob)(void *);
        typedef DWORD (WINAPI *pfn_SetStr)(void *, const char *, const char *, const char *, const char *);
        typedef DWORD (WINAPI *pfn_GetStr)(void *, const char *, const char *, const char *, const char **);

        pfn_CreateBlob  pNew = (pfn_CreateBlob)(void *)GetProcAddress(hn, "CreateBlob");
        pfn_DestroyBlob pDel = (pfn_DestroyBlob)(void *)GetProcAddress(hn, "DestroyBlob");
        pfn_SetStr      pSet = (pfn_SetStr)(void *)GetProcAddress(hn, "SetStringInBlob");
        pfn_GetStr      pGet = (pfn_GetStr)(void *)GetProcAddress(hn, "GetStringFromBlob");
        CHECK(pNew && pDel && pSet && pGet, "npptools exports");
        if (pNew && pDel && pSet && pGet) {
            void *blob = NULL;
            CHECK(pNew(&blob) == 0 && blob != NULL, "CreateBlob");
            if (blob) {
                CHECK(pSet(blob, (const char *)noacc, "cat", "tag", "val") != 0, "SetStringInBlob faulting owner");
                CHECK(pSet(blob, "own", "cat", "tag", (const char *)noacc) != 0, "SetStringInBlob faulting val");

                char *long_a = alloc_long_astr(36000, 'N');
                CHECK(long_a != NULL, "alloc npptools long_a");
                if (long_a) {
                    long_a[35999] = 'Q';
                    CHECK(pSet(blob, "own", "cat", "tag", long_a) == 0, "SetStringInBlob >32768-char");
                    const char *got = NULL;
                    CHECK(pGet(blob, "own", "cat", "tag", &got) == 0 && got != NULL &&
                          strlen(got) == 36000 && got[35999] == 'Q',
                          "GetStringFromBlob >32768-char");
                    free(long_a);
                }
                pDel(blob);
            }
        }
        FreeLibrary(hn);
    }
}

/* ============================================================================
 * 5. p4_tail_w2 (inetcpl.cpl GetAddSitesDisplayUrl, ClearMyTracksByProcessW, SiteCert_RunFromCmdLine)
 * ============================================================================ */
static void test_p4_tail_w2(void *noacc)
{
    HMODULE h = LoadLibraryA("inetcpl.cpl");
    CHECK(h != NULL, "LoadLibrary(inetcpl.cpl)");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_AddSites)(LPCWSTR, LPWSTR, DWORD *);
    typedef void    (WINAPI *pfn_Clear)(HWND, HINSTANCE, LPCWSTR, int);
    typedef void    (WINAPI *pfn_SiteCert)(HWND, HINSTANCE, LPCSTR, int);

    pfn_AddSites pAdd   = (pfn_AddSites)(void *)GetProcAddress(h, "GetAddSitesDisplayUrl");
    pfn_Clear    pClear = (pfn_Clear)(void *)GetProcAddress(h, "ClearMyTracksByProcessW");
    pfn_SiteCert pCert  = (pfn_SiteCert)(void *)GetProcAddress(h, "SiteCert_RunFromCmdLine");
    CHECK(pAdd && pClear && pCert, "inetcpl.cpl exports");
    if (pAdd && pClear && pCert) {
        WCHAR buf[128];
        DWORD sz = 128;
        CHECK(pAdd(L"  HTTPS://Example.COM/a/b?c=1  ", buf, &sz) == S_OK && wcscmp(buf, L"https://example.com") == 0,
              "GetAddSitesDisplayUrl valid");
        sz = 128;
        CHECK(pAdd(NULL, buf, &sz) == E_INVALIDARG, "GetAddSitesDisplayUrl NULL");
        sz = 128;
        CHECK(pAdd((LPCWSTR)noacc, buf, &sz) == E_INVALIDARG, "GetAddSitesDisplayUrl faulting");

        size_t n = 36000;
        WCHAR *long_url = (WCHAR *)calloc(n + 32, sizeof(WCHAR));
        CHECK(long_url != NULL, "alloc inetcpl long_url");
        if (long_url) {
            wcscpy(long_url, L"HTTPS://Sub.Example.COM/");
            size_t pfx = wcslen(long_url);
            for (size_t i = 0; i < n; i++) long_url[pfx + i] = L'p';
            long_url[pfx + n] = 0;
            sz = 128;
            CHECK(pAdd(long_url, buf, &sz) == S_OK && wcscmp(buf, L"https://sub.example.com") == 0,
                  "GetAddSitesDisplayUrl >32768-char");
            free(long_url);
        }

        pClear(NULL, NULL, NULL, 0);
        pClear(NULL, NULL, (LPCWSTR)noacc, 0);
        pCert(NULL, NULL, NULL, 0);
        pCert(NULL, NULL, (LPCSTR)noacc, 0);
        char *long_a = alloc_long_astr(36000, 'z');
        if (long_a) {
            pCert(NULL, NULL, long_a, 0);
            free(long_a);
        }
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 6. wevtapi (tt_peek_guest_wstr, tt_reg_list_keys, TT_FT_EPOCH_SEC / tt_unix_sec_to_ft100)
 * ============================================================================ */
static void test_wevtapi(void *noacc)
{
    HMODULE h = LoadLibraryA("wevtapi.dll");
    CHECK(h != NULL, "LoadLibrary(wevtapi.dll)");
    if (!h) return;

    typedef HANDLE (WINAPI *pfn_CreateRC)(DWORD, const WCHAR **, DWORD);
    typedef HANDLE (WINAPI *pfn_CreateBM)(LPCWSTR);
    typedef HANDLE (WINAPI *pfn_Query)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *pfn_OpenChEnum)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *pfn_NextCh)(HANDLE, DWORD, LPWSTR, DWORD *);
    typedef BOOL   (WINAPI *pfn_Close)(HANDLE);

    pfn_CreateRC   pRC    = (pfn_CreateRC)(void *)GetProcAddress(h, "EvtCreateRenderContext");
    pfn_CreateBM   pBM    = (pfn_CreateBM)(void *)GetProcAddress(h, "EvtCreateBookmark");
    pfn_Query      pQuery = (pfn_Query)(void *)GetProcAddress(h, "EvtQuery");
    pfn_OpenChEnum pChEn  = (pfn_OpenChEnum)(void *)GetProcAddress(h, "EvtOpenChannelEnum");
    pfn_NextCh     pNext  = (pfn_NextCh)(void *)GetProcAddress(h, "EvtNextChannelPath");
    pfn_Close      pClose = (pfn_Close)(void *)GetProcAddress(h, "EvtClose");
    CHECK(pRC && pBM && pQuery && pChEn && pNext && pClose, "wevtapi exports");
    if (!pRC || !pBM || !pQuery || !pChEn || !pNext || !pClose) { FreeLibrary(h); return; }

    /* 6a. Faulting & >32768-char XPath in EvtCreateRenderContext */
    const WCHAR *bad_path = (const WCHAR *)noacc;
    SetLastError(0);
    CHECK(pRC(1, &bad_path, 0 /* EvtRenderContextValues */) == NULL && GetLastError() == ERROR_NOACCESS,
          "EvtCreateRenderContext faulting -> ERROR_NOACCESS (gle=%lu)", (unsigned long)GetLastError());

    size_t xlen = 36000;
    WCHAR *long_xpath = (WCHAR *)calloc(xlen + 64, sizeof(WCHAR));
    CHECK(long_xpath != NULL, "alloc long_xpath");
    if (long_xpath) {
        wcscpy(long_xpath, L"Event/EventData/Data[@Name='");
        size_t pfx = wcslen(long_xpath);
        for (size_t i = 0; i < xlen; i++) long_xpath[pfx + i] = L'k';
        wcscpy(long_xpath + pfx + xlen, L"']");
        const WCHAR *xp = long_xpath;
        HANDLE rc = pRC(1, &xp, 0);
        CHECK(rc != NULL, "EvtCreateRenderContext >32768-char gle=%lu", (unsigned long)GetLastError());
        if (rc) pClose(rc);
        free(long_xpath);
    }

    /* 6b. Faulting & >32768-char XML in EvtCreateBookmark */
    SetLastError(0);
    CHECK(pBM((LPCWSTR)noacc) == NULL && GetLastError() == ERROR_NOACCESS,
          "EvtCreateBookmark faulting -> ERROR_NOACCESS (gle=%lu)", (unsigned long)GetLastError());

    WCHAR *long_bm = (WCHAR *)calloc(37000, sizeof(WCHAR));
    CHECK(long_bm != NULL, "alloc long_bm");
    if (long_bm) {
        wcscpy(long_bm, L"<BookmarkList>");
        size_t pos = wcslen(long_bm);
        for (size_t i = 0; i < 36000; i++) long_bm[pos++] = L' ';
        wcscpy(long_bm + pos, L"<Bookmark Channel='Application' RecordId='1' IsCurrent='true'/></BookmarkList>");
        HANDLE bm = pBM(long_bm);
        CHECK(bm != NULL, "EvtCreateBookmark >32768-char gle=%lu", (unsigned long)GetLastError());
        if (bm) pClose(bm);
        free(long_bm);
    }

    /* 6c. EvtQuery ISO-8601 FILETIME (TT_FT_EPOCH_SEC / tt_unix_sec_to_ft100) */
    HANDLE q1 = pQuery(NULL, L"Application", L"*[System[TimeCreated[@SystemTime>='2024-01-01T00:00:00.1234567Z']]]", 1);
    CHECK(q1 != NULL, "EvtQuery valid ISO-8601 TimeCreated gle=%lu", (unsigned long)GetLastError());
    if (q1) pClose(q1);
    HANDLE q2 = pQuery(NULL, L"Application", L"*[System[TimeCreated[@SystemTime>='1600-01-01T00:00:00Z']]]", 1);
    if (q2) pClose(q2);

    /* 6d. EvtOpenChannelEnum registry subkey snapshot via tt_reg_list_keys (H32-UNIFY-08) */
    WCHAR ch_name[220];
    wcscpy(ch_name, L"TT-H32-Unify-RegEnum-");
    size_t base_len = wcslen(ch_name);
    for (size_t i = base_len; i < 200; i++) ch_name[i] = L'A' + (WCHAR)(i % 26);
    ch_name[200] = 0;

    WCHAR reg_path[320];
    swprintf(reg_path, 320, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\%ls", ch_name);
    HKEY hk = NULL;
    LONG rrc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, reg_path, 0, NULL, REG_OPTION_VOLATILE, KEY_WRITE, NULL, &hk, NULL);
    if (rrc == ERROR_SUCCESS && hk) {
        RegCloseKey(hk);
        HANDLE en = pChEn(NULL, 0);
        CHECK(en != NULL, "EvtOpenChannelEnum gle=%lu", (unsigned long)GetLastError());
        int found = 0;
        if (en) {
            WCHAR out[512];
            for (;;) {
                DWORD used = 0;
                if (!pNext(en, 512, out, &used)) break;
                if (wcscmp(out, ch_name) == 0) { found = 1; break; }
            }
            pClose(en);
        }
        CHECK(found == 1, "EvtOpenChannelEnum found 200-char test channel via tt_reg_list_keys");
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, reg_path);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 7. user32_xproc (tt::Box<T>) cross-process WM_SETTEXT / WM_GETTEXT (>36000 chars)
 * ============================================================================ */
static const WCHAR kXprocClass[] = L"TT_H32_Unify_XprocWnd";

static int run_xproc_child(const char *ev_ready_name, const char *ev_done_name)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = kXprocClass;
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, kXprocClass, L"InitTitle", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_done  = OpenEventA(SYNCHRONIZE, FALSE, ev_done_name);
    if (ev_ready) {
        SetEvent(ev_ready);
        CloseHandle(ev_ready);
    }
    if (hw && ev_done) {
        for (;;) {
            DWORD w = MsgWaitForMultipleObjects(1, &ev_done, FALSE, 5000, QS_ALLINPUT);
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        }
    }
    if (hw) DestroyWindow(hw);
    if (ev_done) CloseHandle(ev_done);
    return 0;
}

static void test_user32_xproc(void)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready_name[96], ev_done_name[96];
    snprintf(ev_ready_name, sizeof(ev_ready_name), "Local\\TT_H32_Unify_Ready_%lu", (unsigned long)pid);
    snprintf(ev_done_name, sizeof(ev_done_name), "Local\\TT_H32_Unify_Done_%lu", (unsigned long)pid);

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done  = CreateEventA(NULL, TRUE, FALSE, ev_done_name);
    CHECK(ev_ready != NULL && ev_done != NULL, "xproc events");
    if (!ev_ready || !ev_done) {
        if (ev_ready) CloseHandle(ev_ready);
        if (ev_done) CloseHandle(ev_done);
        return;
    }

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 256];
    snprintf(cmd, sizeof(cmd), "\"%s\" --xproc-child %s %s", exe, ev_ready_name, ev_done_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok != FALSE, "CreateProcessA xproc child gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "xproc child ready");
        HWND target = FindWindowW(kXprocClass, L"InitTitle");
        CHECK(target != NULL, "FindWindowW xproc child");
        if (target) {
            const size_t n = 36000;
            WCHAR *long_w = alloc_long_wstr(n, L'X');
            WCHAR *out_w = (WCHAR *)calloc(n + 16, sizeof(WCHAR));
            CHECK(long_w != NULL && out_w != NULL, "alloc xproc buffers");
            if (long_w && out_w) {
                long_w[0] = L'S';
                long_w[n - 1] = L'E';
                LRESULT set_r = SendMessageW(target, WM_SETTEXT, 0, (LPARAM)long_w);
                CHECK(set_r == TRUE, "xproc WM_SETTEXT >32768-char r=%ld", (long)set_r);
                LRESULT got_n = SendMessageW(target, WM_GETTEXT, (WPARAM)(n + 16), (LPARAM)out_w);
                CHECK((size_t)got_n == n && out_w[0] == L'S' && out_w[n - 1] == L'E',
                      "xproc WM_GETTEXT >32768-char got=%ld", (long)got_n);
            }
            free(long_w);
            free(out_w);
        }
        SetEvent(ev_done);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--xproc-child") == 0)
        return run_xproc_child(argv[2], argv[3]);

    void *noacc = alloc_noaccess();
    if (!noacc) return 1;

    test_advapi32_sec_audit(noacc);
    test_fwpuclnt(noacc);
    test_hlink(noacc);
    test_p3_nobuiltin_c(noacc);
    test_p4_tail_w2(noacc);
    test_wevtapi(noacc);
    test_user32_xproc();

    VirtualFree(noacc, 0, MEM_RELEASE);
    if (g_fails == 0) {
        printf("TEST_H32_UNIFY_P1P2_1440 OK\n");
        return 0;
    }
    printf("TEST_H32_UNIFY_P1P2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
