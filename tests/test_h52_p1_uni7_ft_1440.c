/*
 * Focused regression test for Wave w-h52-p1-uni7-ft:
 *   1. H52-UNI-07 / H52-UNI-08: Uncapped (>4096 char) guest string probing across
 *      avrt, version, tapi32, netapi32, shell32_menu, atl (+ >64 nesting depth in IRegistrar),
 *      comsvcs, combase, tdh, utildll, xpssvcs, ncrypt.
 *   2. H52-COM-08: Chained-SEH destroy(void*) COM teardown for dshow OutputPin,
 *      mftransform Transform, and mshtml DocExtensionsImpl.
 *   3. H52-DLK-09: imm, winmm_driver, and marshal (StdMarshal + FTM + CoLockObjectExternal)
 *      lifecycle with heap alloc/free outside tt::NoStop / tt::NoSuspend.
 *   4. Aion 2 Defect #3: TITANIA_FRAME_TRACE=1 smoke (frame_trace ring cache + active_wait).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static WCHAR *make_long_wstr(size_t n, WCHAR ch)
{
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) p[i] = ch;
    p[n] = 0;
    return p;
}

static char *make_long_astr(size_t n, char ch)
{
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memset(p, ch, n);
    p[n] = 0;
    return p;
}

/* ---- 1. H52-UNI-07 + H52-UNI-08: >4096-char strings & >64-depth ATL RGS ---- */

static void test_avrt_long(void)
{
    HMODULE h = LoadLibraryA("avrt.dll");
    CHECK(h != NULL, "LoadLibrary avrt.dll");
    if (!h) return;
    typedef HANDLE (WINAPI *avw_t)(LPCWSTR, DWORD *);
    typedef HANDLE (WINAPI *ava_t)(LPCSTR, DWORD *);
    typedef BOOL   (WINAPI *avrev_t)(HANDLE);
    avw_t pW = (avw_t)GetProcAddress(h, "AvSetMmThreadCharacteristicsW");
    ava_t pA = (ava_t)GetProcAddress(h, "AvSetMmThreadCharacteristicsA");
    avrev_t pRev = (avrev_t)GetProcAddress(h, "AvRevertMmThreadCharacteristics");
    CHECK(pW && pA && pRev, "avrt exports");
    if (!pW || !pA || !pRev) { FreeLibrary(h); return; }

    DWORD idx = 0;
    HANDLE tok = pW(L"Games", &idx);
    CHECK(tok != NULL, "AvSetMmThreadCharacteristicsW(Games)");
    if (tok) pRev(tok);

    WCHAR *lw = make_long_wstr(5000, L'A');
    char  *la = make_long_astr(5000, 'B');
    SetLastError(0);
    HANDLE h1 = pW(lw, &idx);
    DWORD e1 = GetLastError();
    CHECK(h1 == NULL && e1 == 1550 /* ERROR_INVALID_TASK_NAME */,
          "AvSetMmThreadCharacteristicsW(5000) h=%p err=%lu", h1, (unsigned long)e1);

    SetLastError(0);
    HANDLE h2 = pA(la, &idx);
    DWORD e2 = GetLastError();
    CHECK(h2 == NULL && e2 == 1550 /* ERROR_INVALID_TASK_NAME */,
          "AvSetMmThreadCharacteristicsA(5000) h=%p err=%lu", h2, (unsigned long)e2);

    free(lw);
    free(la);
    FreeLibrary(h);
}

static void test_version_long(void)
{
    HMODULE h = LoadLibraryA("version.dll");
    CHECK(h != NULL, "LoadLibrary version.dll");
    if (!h) return;
    typedef DWORD (WINAPI *gvisw_t)(LPCWSTR, DWORD *);
    typedef BOOL  (WINAPI *gviw_t)(LPCWSTR, DWORD, DWORD, void *);
    typedef BOOL  (WINAPI *vqvw_t)(const void *, LPCWSTR, void **, UINT *);
    typedef BOOL  (WINAPI *vqva_t)(const void *, LPCSTR, void **, UINT *);
    gvisw_t pSzW = (gvisw_t)GetProcAddress(h, "GetFileVersionInfoSizeW");
    gviw_t  pViW = (gviw_t)GetProcAddress(h, "GetFileVersionInfoW");
    vqvw_t  pQvW = (vqvw_t)GetProcAddress(h, "VerQueryValueW");
    vqva_t  pQvA = (vqva_t)GetProcAddress(h, "VerQueryValueA");
    CHECK(pSzW && pViW && pQvW && pQvA, "version exports");
    if (!pSzW || !pViW || !pQvW || !pQvA) { FreeLibrary(h); return; }

    DWORD dummy = 0;
    DWORD sz = pSzW(L"kernel32.dll", &dummy);
    CHECK(sz > 0, "GetFileVersionInfoSizeW(kernel32.dll)=%lu", (unsigned long)sz);
    if (sz > 0) {
        void *blk = malloc(sz);
        CHECK(blk && pViW(L"kernel32.dll", 0, sz, blk), "GetFileVersionInfoW(kernel32.dll)");
        if (blk) {
            WCHAR *lw = make_long_wstr(5000, L'X');
            char  *la = make_long_astr(5000, 'Y');
            lw[0] = L'\\';
            la[0] = '\\';
            void *val = NULL;
            UINT vlen = 99;
            SetLastError(0);
            BOOL okW = pQvW(blk, lw, &val, &vlen);
            DWORD eW = GetLastError();
            /* Must reach tree lookup (ERROR_RESOURCE_TYPE_NOT_FOUND=1813), NOT artificial cap ERROR_INVALID_PARAMETER=87 */
            CHECK(!okW && eW == 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */,
                  "VerQueryValueW(5000) ok=%d err=%lu", okW, (unsigned long)eW);

            SetLastError(0);
            BOOL okA = pQvA(blk, la, &val, &vlen);
            DWORD eA = GetLastError();
            CHECK(!okA && eA == 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */,
                  "VerQueryValueA(5000) ok=%d err=%lu", okA, (unsigned long)eA);

            free(lw);
            free(la);
            free(blk);
        }
    }
    FreeLibrary(h);
}

static void test_tapi32_long(void)
{
    HMODULE h = LoadLibraryA("tapi32.dll");
    CHECK(h != NULL, "LoadLibrary tapi32.dll");
    if (!h) return;
    typedef LONG (WINAPI *trmcw_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *lgidw_t)(DWORD, DWORD, DWORD, DWORD, void *, LPCWSTR);
    trmcw_t pMake = (trmcw_t)GetProcAddress(h, "tapiRequestMakeCallW");
    lgidw_t pIdW  = (lgidw_t)GetProcAddress(h, "lineGetIDW");
    CHECK(pMake && pIdW, "tapi32 exports");
    if (pMake && pIdW) {
        WCHAR *lw = make_long_wstr(5000, L'5');
        LONG r1 = pMake(lw, NULL, NULL, NULL);
        /* TAPIERR_NOREQUESTRECIPIENT (-2), NOT TAPIERR_INVALDESTADDRESS (-4) */
        CHECK(r1 == -2L, "tapiRequestMakeCallW(5000) -> %ld (want -2)", (long)r1);

        BYTE varbuf[64] = { 0 };
        DWORD total = sizeof(varbuf);
        memcpy(varbuf, &total, sizeof(total));
        LONG r2 = pIdW(0, 0, 0, 0, varbuf, lw);
        /* LINEERR_INVALLINEHANDLE (0x8000002B), NOT LINEERR_INVALPOINTER (0x80000035) */
        CHECK(r2 != (LONG)0x80000035u, "lineGetIDW(5000) -> 0x%08lx (must not be INVALPOINTER)", (unsigned long)r2);
        free(lw);
    }
    FreeLibrary(h);
}

typedef struct {
    LPWSTR usri1_name;
    LPWSTR usri1_password;
    DWORD  usri1_password_age;
    DWORD  usri1_priv;
    LPWSTR usri1_home_dir;
    LPWSTR usri1_comment;
    DWORD  usri1_flags;
    LPWSTR usri1_script_path;
} MY_USER_INFO_1;

static void test_netapi32_long(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibrary netapi32.dll");
    if (!h) return;
    typedef DWORD (WINAPI *nua_t)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *nud_t)(LPCWSTR, LPCWSTR);
    nua_t pAdd = (nua_t)GetProcAddress(h, "NetUserAdd");
    nud_t pDel = (nud_t)GetProcAddress(h, "NetUserDel");
    CHECK(pAdd && pDel, "netapi32 NetUserAdd/Del");
    if (pAdd && pDel) {
        WCHAR *long_name = make_long_wstr(5000, L'U');
        WCHAR *long_cmt  = make_long_wstr(5000, L'C');
        DWORD parm_err = 0;

        /* 5000-char username must fail with NERR_BadUsername (2202), NOT ERROR_NOACCESS (998) */
        MY_USER_INFO_1 u = { 0 };
        u.usri1_name = long_name;
        u.usri1_password = L"Pass123!";
        u.usri1_priv = 1;
        DWORD r1 = pAdd(NULL, 1, (LPBYTE)&u, &parm_err);
        CHECK(r1 == 2202u /* NERR_BadUsername */, "NetUserAdd(5000-char name) -> %lu (want 2202)", (unsigned long)r1);

        /* Valid username with 5000-char comment must succeed (0), NOT fail 1024-char cap */
        u.usri1_name = L"h52_uni7_usr";
        u.usri1_comment = long_cmt;
        DWORD r2 = pAdd(NULL, 1, (LPBYTE)&u, &parm_err);
        CHECK(r2 == 0u, "NetUserAdd(5000-char comment) -> %lu", (unsigned long)r2);
        if (r2 == 0u) pDel(NULL, L"h52_uni7_usr");

        free(long_name);
        free(long_cmt);
    }
    FreeLibrary(h);
}

static void test_shell32_menu_and_misc_long(void)
{
    /* shell32_menu: IContextMenu::InvokeCommand with 5000-char verb */
    HMODULE hs = LoadLibraryA("shell32.dll");
    if (hs) {
        typedef HRESULT (WINAPI *shgdf_t)(IShellFolder **);
        shgdf_t pDesk = (shgdf_t)GetProcAddress(hs, "SHGetDesktopFolder");
        if (pDesk) {
            IShellFolder *sf = NULL;
            if (SUCCEEDED(pDesk(&sf)) && sf) {
                IContextMenu *cm = NULL;
                HRESULT hr = sf->lpVtbl->CreateViewObject(sf, NULL, &IID_IContextMenu, (void **)&cm);
                if (SUCCEEDED(hr) && cm) {
                    WCHAR *lw = make_long_wstr(5000, L'v');
                    char  *la = make_long_astr(5000, 'v');
                    CMINVOKECOMMANDINFOEX ci = { 0 };
                    ci.cbSize = sizeof(ci);
                    ci.fMask = 0x00004000u /* CMIC_MASK_UNICODE */;
                    ci.lpVerbW = lw;
                    ci.lpVerb = la;
                    HRESULT r1 = cm->lpVtbl->InvokeCommand(cm, (CMINVOKECOMMANDINFO *)&ci);
                    CHECK(r1 == E_INVALIDARG, "IContextMenu::InvokeCommand(5000-char W verb) hr=0x%08lx", (unsigned long)r1);
                    CMINVOKECOMMANDINFO ca = { 0 };
                    ca.cbSize = sizeof(ca);
                    ca.lpVerb = la;
                    HRESULT r2 = cm->lpVtbl->InvokeCommand(cm, &ca);
                    CHECK(r2 == E_INVALIDARG, "IContextMenu::InvokeCommand(5000-char A verb) hr=0x%08lx", (unsigned long)r2);
                    free(lw);
                    free(la);
                    cm->lpVtbl->Release(cm);
                }
                sf->lpVtbl->Release(sf);
            }
        }
        FreeLibrary(hs);
    }

    /* utildll: GetAssociatedPortName with >4096-char device name ending in (COM9) */
    HMODULE hu = LoadLibraryA("utildll.dll");
    if (hu) {
        typedef BOOL (WINAPI *gapn_t)(LPCWSTR, LPWSTR, ULONG);
        gapn_t pGapn = (gapn_t)GetProcAddress(hu, "GetAssociatedPortName");
        if (pGapn) {
            WCHAR *lw = make_long_wstr(4500, L'D');
            memcpy(lw + 4494, L"(COM9)", 6 * sizeof(WCHAR));
            WCHAR port[32] = { 0 };
            BOOL ok = pGapn(lw, port, 32);
            CHECK(ok && wcscmp(port, L"COM9") == 0, "GetAssociatedPortName(4500) ok=%d port=%ls", ok, port);
            free(lw);
        }
        FreeLibrary(hu);
    }

    /* comsvcs: ComSvcsLogError with 5000-char wszInfo */
    HMODULE hc = LoadLibraryA("comsvcs.dll");
    if (hc) {
        typedef HRESULT (WINAPI *csle_t)(HRESULT, int, LPCWSTR, BOOL);
        csle_t pLog = (csle_t)GetProcAddress(hc, "ComSvcsLogError");
        if (pLog) {
            WCHAR *lw = make_long_wstr(5000, L'E');
            HRESULT hr = pLog(E_FAIL, 1, lw, FALSE);
            CHECK(hr == S_OK, "ComSvcsLogError(5000) hr=0x%08lx", (unsigned long)hr);
            free(lw);
        }
        FreeLibrary(hc);
    }

    /* combase: CoAddComDependencyOnPackage with 5000-char packageFullName */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *cadp_t)(LPCWSTR);
        cadp_t pCadp = (cadp_t)GetProcAddress(hcb, "CoAddComDependencyOnPackage");
        if (pCadp) {
            WCHAR *lw = make_long_wstr(5000, L'P');
            HRESULT hr = pCadp(lw);
            CHECK(hr == S_OK, "CoAddComDependencyOnPackage(5000) hr=0x%08lx", (unsigned long)hr);
            free(lw);
        }
        FreeLibrary(hcb);
    }

    /* tdh: TdhEnumerateRemoteWBEMProviders with 5000-char machine name -> ERROR_NOT_FOUND (1168), not 87 */
    HMODULE ht = LoadLibraryA("tdh.dll");
    if (ht) {
        typedef ULONG (WINAPI *terwp_t)(LPCWSTR, void *, ULONG *);
        terwp_t pEnum = (terwp_t)GetProcAddress(ht, "TdhEnumerateRemoteWBEMProviders");
        if (pEnum) {
            WCHAR *lw = make_long_wstr(5000, L'M');
            ULONG sz = 0;
            ULONG r = pEnum(lw, NULL, &sz);
            CHECK(r == 1168u /* ERROR_NOT_FOUND */, "TdhEnumerateRemoteWBEMProviders(5000) -> %lu", (unsigned long)r);
            free(lw);
        }
        FreeLibrary(ht);
    }

    /* xpssvcs: DDLogHelper with 5000-char message -> S_OK */
    HMODULE hx = LoadLibraryA("xpssvcs.dll");
    if (hx) {
        typedef HRESULT (WINAPI *ddlh_t)(LPCWSTR);
        ddlh_t pLog = (ddlh_t)GetProcAddress(hx, "DDLogHelper");
        if (pLog) {
            WCHAR *lw = make_long_wstr(5000, L'L');
            HRESULT hr = pLog(lw);
            CHECK(hr == S_OK, "DDLogHelper(5000) hr=0x%08lx", (unsigned long)hr);
            free(lw);
        }
        FreeLibrary(hx);
    }

    /* ncrypt: NCryptOpenStorageProvider with 5000-char provider name -> STATUS_NOT_FOUND (0xC0000225), not NTE_INVALID_PARAMETER */
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    if (hn) {
        typedef LONG (WINAPI *nosp_t)(ULONG_PTR *, LPCWSTR, DWORD);
        nosp_t pOpen = (nosp_t)GetProcAddress(hn, "NCryptOpenStorageProvider");
        if (pOpen) {
            WCHAR *lw = make_long_wstr(5000, L'K');
            ULONG_PTR prov = 0;
            LONG r = pOpen(&prov, lw, 0);
            CHECK((DWORD)r == 0xC0000225u, "NCryptOpenStorageProvider(5000) -> 0x%08lx", (unsigned long)r);
            free(lw);
        }
        FreeLibrary(hn);
    }
}

/* Mock IStream for AtlIPersistStreamInit_Save */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
} MockStream;

static HRESULT WINAPI ms_qi(IStream *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ms_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MockStream *)s)->refs); }
static ULONG   WINAPI ms_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT WINAPI ms_rd(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; memset(pv, 0, cb); if (pcb) *pcb = cb; return S_OK; }
static HRESULT WINAPI ms_wr(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; if (pcb) *pcb = cb; return S_OK; }

typedef struct {
    LPCWSTR szDesc;
    DISPID dispid;
    const CLSID *pclsidPropPage;
    const IID *piidDispatch;
    DWORD dwOffsetData;
    DWORD dwSizeData;
    VARTYPE vt;
} MY_ATL_PROPMAP_ENTRY;

typedef struct IRegistrar_v IRegistrar_v;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRegistrar_v *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRegistrar_v *);
    ULONG   (WINAPI *Release)(IRegistrar_v *);
    HRESULT (WINAPI *AddReplacement)(IRegistrar_v *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *ClearReplacements)(IRegistrar_v *);
    HRESULT (WINAPI *ResourceRegisterSz)(IRegistrar_v *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *ResourceUnregisterSz)(IRegistrar_v *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *FileRegister)(IRegistrar_v *, LPCWSTR);
    HRESULT (WINAPI *FileUnregister)(IRegistrar_v *, LPCWSTR);
    HRESULT (WINAPI *StringRegister)(IRegistrar_v *, LPCWSTR);
    HRESULT (WINAPI *StringUnregister)(IRegistrar_v *, LPCWSTR);
} IRegistrarVtbl_v;
struct IRegistrar_v { const IRegistrarVtbl_v *lpVtbl; };

static void test_atl_long_and_depth(void)
{
    HMODULE h = LoadLibraryA("atl.dll");
    CHECK(h != NULL, "LoadLibrary atl.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *save_t)(IStream *, BOOL, MY_ATL_PROPMAP_ENTRY *, void *, IUnknown *);
    save_t pSave = (save_t)GetProcAddress(h, "AtlIPersistStreamInit_Save");
    CHECK(pSave != NULL, "AtlIPersistStreamInit_Save export");
    if (pSave) {
        static const IStreamVtbl vtbl = { ms_qi, ms_ar, ms_rl, ms_rd, ms_wr };
        MockStream stm = { &vtbl, 1 };
        WCHAR *long_desc = make_long_wstr(5000, L'P');
        CLSID dummy_clsid = { 1, 2, 3, { 4,5,6,7,8,9,10,11 } };
        DWORD val = 0x12345678u;
        MY_ATL_PROPMAP_ENTRY map[2] = {
            { long_desc, 1, &dummy_clsid, NULL, 0, sizeof(DWORD), VT_UI4 },
            { NULL, 0, NULL, NULL, 0, 0, 0 }
        };
        HRESULT hr = pSave((IStream *)&stm, FALSE, map, &val, NULL);
        CHECK(hr == S_OK, "AtlIPersistStreamInit_Save(5000-char szDesc) hr=0x%08lx", (unsigned long)hr);
        free(long_desc);
    }

    /* H52-UNI-08: >64 nested blocks in ATL RGS (depth 70) */
    static const CLSID CLSID_Registrar = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D,0xCD,0x00,0xA0,0xC9,0x03,0x91,0xD3 } };
    static const IID IID_IRegistrar    = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D,0xCD,0x00,0xA0,0xC9,0x03,0x91,0xD3 } };
    IRegistrar_v *reg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Registrar, NULL, CLSCTX_INPROC_SERVER, &IID_IRegistrar, (void **)&reg);
    CHECK(SUCCEEDED(hr) && reg != NULL, "CoCreateInstance(CLSID_Registrar) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && reg) {
        /* 70 nested Delete blocks under HKCU: exercises parser depth >64 cleanly without writing keys */
        char script[4096];
        size_t pos = 0;
        pos += (size_t)snprintf(script + pos, sizeof(script) - pos, "HKCU { Delete _h52_depth_test { ");
        for (int i = 0; i < 70; i++)
            pos += (size_t)snprintf(script + pos, sizeof(script) - pos, "k%d { ", i);
        for (int i = 0; i < 72; i++)
            pos += (size_t)snprintf(script + pos, sizeof(script) - pos, "} ");
        WCHAR wscript[4096];
        for (size_t i = 0; i <= pos; i++) wscript[i] = (WCHAR)(unsigned char)script[i];
        HRESULT rhr = reg->lpVtbl->StringRegister(reg, wscript);
        CHECK(rhr == S_OK, "IRegistrar::StringRegister(depth 70) hr=0x%08lx", (unsigned long)rhr);
        reg->lpVtbl->Release(reg);
    }
    FreeLibrary(h);
}

/* ---- 2. H52-COM-08: OutputPin / Transform / DocExtensionsImpl teardown ---- */

static void test_com_teardown(void)
{
    /* mftransform Transform (CLSID_CResamplerMediaObject) */
    static const CLSID CLSID_Resampler = { 0xF447B69E, 0x1884, 0x4A7E, { 0x80,0x55,0x34,0x6F,0x74,0xD6,0xED,0xB3 } };
    static const IID IID_IMFTransform  = { 0xBF94C121, 0x5B05, 0x4E6F, { 0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D } };
    IUnknown *mft = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Resampler, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(Resampler MFT) hr=0x%08lx", (unsigned long)hr);
    if (mft) mft->lpVtbl->Release(mft);

    /* mshtml DocExtensionsImpl (CLSID_HTMLDocument) */
    static const CLSID CLSID_HtmlDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    IUnknown *doc = NULL;
    hr = CoCreateInstance(&CLSID_HtmlDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (doc) doc->lpVtbl->Release(doc);

    /* dshow OutputPin (CLSID_AsyncReader has an OutputPin) */
    static const CLSID CLSID_AsyncReader = { 0xE436EBB5, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
    IUnknown *flt = NULL;
    hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(AsyncReader) hr=0x%08lx", (unsigned long)hr);
    if (flt) flt->lpVtbl->Release(flt);
}

/* ---- 3. H52-DLK-09: imm / winmm_driver / marshal lifecycle ---- */

static BOOL CALLBACK enum_imc_cb(HANDLE himc, LPARAM lp)
{
    (void)himc;
    (*(int *)lp)++;
    return TRUE;
}

static void test_dlk09_lifecycles(void)
{
    /* imm.cpp */
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibrary imm32.dll");
    if (himm) {
        typedef HANDLE (WINAPI *ic_t)(void);
        typedef BOOL   (WINAPI *id_t)(HANDLE);
        typedef BOOL   (WINAPI *ie_t)(DWORD, BOOL (CALLBACK *)(HANDLE, LPARAM), LPARAM);
        ic_t pCreate  = (ic_t)GetProcAddress(himm, "ImmCreateContext");
        id_t pDestroy = (id_t)GetProcAddress(himm, "ImmDestroyContext");
        ie_t pEnum    = (ie_t)GetProcAddress(himm, "ImmEnumInputContext");
        CHECK(pCreate && pDestroy && pEnum, "imm32 exports");
        if (pCreate && pDestroy && pEnum) {
            HANDLE c = pCreate();
            CHECK(c != NULL, "ImmCreateContext");
            int cnt = 0;
            BOOL ok = pEnum(0, enum_imc_cb, (LPARAM)&cnt);
            CHECK(ok && cnt >= 1, "ImmEnumInputContext ok=%d cnt=%d", ok, cnt);
            if (c) CHECK(pDestroy(c), "ImmDestroyContext");
        }
        FreeLibrary(himm);
    }

    /* winmm_driver.cpp */
    HMODULE hwmm = LoadLibraryA("winmm.dll");
    CHECK(hwmm != NULL, "LoadLibrary winmm.dll");
    if (hwmm) {
        typedef HANDLE (WINAPI *od_t)(LPCWSTR, LPCWSTR, LPARAM);
        od_t pOpen = (od_t)GetProcAddress(hwmm, "OpenDriver");
        CHECK(pOpen != NULL, "OpenDriver export");
        if (pOpen) {
            HANDLE d = pOpen(L"nonexistent_h52_drv.dll", NULL, 0);
            CHECK(d == NULL, "OpenDriver(nonexistent) -> NULL");
        }
        FreeLibrary(hwmm);
    }

    /* marshal.cpp: StdMarshal + CoLockObjectExternal + FTM */
    static const CLSID CLSID_Resampler = { 0xF447B69E, 0x1884, 0x4A7E, { 0x80,0x55,0x34,0x6F,0x74,0xD6,0xED,0xB3 } };
    IUnknown *obj = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Resampler, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&obj);
    CHECK(SUCCEEDED(hr) && obj != NULL, "marshal target object");
    if (obj) {
        IStream *stm = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, obj, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && stm) {
            IUnknown *unm = NULL;
            hr = CoGetInterfaceAndReleaseStream(stm, &IID_IUnknown, (void **)&unm);
            CHECK(SUCCEEDED(hr) && unm != NULL, "CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
            if (unm) unm->lpVtbl->Release(unm);
        }
        hr = CoLockObjectExternal(obj, TRUE, FALSE);
        CHECK(SUCCEEDED(hr), "CoLockObjectExternal(TRUE) hr=0x%08lx", (unsigned long)hr);
        hr = CoLockObjectExternal(obj, FALSE, TRUE);
        CHECK(SUCCEEDED(hr), "CoLockObjectExternal(FALSE) hr=0x%08lx", (unsigned long)hr);
        hr = CoDisconnectObject(obj, 0);
        CHECK(SUCCEEDED(hr), "CoDisconnectObject hr=0x%08lx", (unsigned long)hr);

        /* FTM smoke */
        IUnknown *ftm = NULL;
        hr = CoCreateFreeThreadedMarshaler(obj, &ftm);
        CHECK(SUCCEEDED(hr) && ftm != NULL, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
        if (ftm) ftm->lpVtbl->Release(ftm);
        obj->lpVtbl->Release(obj);
    }
}

/* ---- 4. frame_trace smoke under TITANIA_FRAME_TRACE=1 ---- */

static void test_frame_trace_smoke(void)
{
    /* Exercise timed_wait (ActiveWaitGuard) + Sleep(0) zero-sleep + brief compute under TITANIA_FRAME_TRACE=1 */
    for (int i = 0; i < 4; i++) {
        Sleep(0);
        Sleep(6);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_avrt_long();
    test_version_long();
    test_tapi32_long();
    test_netapi32_long();
    test_shell32_menu_and_misc_long();
    test_atl_long_and_depth();
    test_com_teardown();
    test_dlk09_lifecycles();
    test_frame_trace_smoke();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H52_P1_UNI7_FT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H52_P1_UNI7_FT_1440 OK\n");
    return 0;
}
