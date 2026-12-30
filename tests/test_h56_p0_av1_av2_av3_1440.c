/*
 * Focused regression tests for Hunt 56 P0/P1:
 *   1. H56-UNW-01 (dwrite_layout.cpp): DrawGuestBuf always_inline ctor/dtor so UnwindUndo
 *      records caller frame (ellipsis sign + large text layout Draw without UAF/double-free).
 *   2. H56-AV-01 + H56-AV-05 (dbghelp.cpp): SymGetLineFromName{,64} snapshots guest strings
 *      before sym_lock and publishes *line/*disp via tt_probe_poke_copy; unmapped file_name/
 *      mod_name returns FALSE/ERROR_INVALID_PARAMETER without crashing or deadlocking sym_lock.
 *   3. H56-AV-02 (atl, cryptnet, cryptui, snmp_net_ext, toolbar, trayicon, wintrust_cat) +
 *      H56-AV-05 & H56-UNI-02 (snmp_net_ext): single-snapshot guest reads, no 4/8/16 KiB
 *      WSDXML string truncation, WinSnmp VBL/PDU create/dup/set.
 *   4. H56-AV-03 + H56-ABI-01 (iocp, ntdll_syscalls_ext, ntdll_thread, spawn):
 *      - NtCreateThreadEx / NtCreateThread / NtCreateUserProcess reject OBJ_PERMANENT (0x10)
 *        with STATUS_PRIVILEGE_NOT_HELD (0xC0000061) when SeCreatePermanentPrivilege is absent.
 *      - NtCreateIoCompletion / NtOpenIoCompletion / NtCreateThreadEx / NtCreateThread /
 *        NtCreateUserProcess handle unmapped/PAGE_GUARD guest buffers fault-safely.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <dwrite.h>
#include <commctrl.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD ((NTSTATUS)0xC0000061L)
#endif
#ifndef OBJ_PERMANENT
#define OBJ_PERMANENT 0x00000010UL
#endif

typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;
typedef struct { ULONG_PTR Attribute; SIZE_T Size; PVOID ValuePtr; SIZE_T *ReturnLength; } PS_ATTR_;
typedef struct { SIZE_T TotalLength; PS_ATTR_ Attrs[1]; } PS_ATTR_LIST1_;
typedef struct {
    SIZE_T Size;
    ULONG State;
#ifdef _WIN64
    ULONG pad0;
#endif
    union {
        struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
        BYTE pad[sizeof(void *) == 8 ? 72 : 64];
    };
} PS_CREATE_INFO_;

/* ---- 1. H56-UNW-01: DWrite DrawGuestBuf always_inline ---- */
typedef struct {
    IDWriteTextRenderer iface;
    LONG refs;
    int draws;
    int inline_draws;
} TestRenderer;

static HRESULT WINAPI tr_qi(IDWriteTextRenderer *self, REFIID riid, void **out) { (void)riid; *out = self; ((TestRenderer *)self)->refs++; return S_OK; }
static ULONG   WINAPI tr_add(IDWriteTextRenderer *self) { return ++((TestRenderer *)self)->refs; }
static ULONG   WINAPI tr_rel(IDWriteTextRenderer *self) { return --((TestRenderer *)self)->refs; }
static HRESULT WINAPI tr_px_disabled(IDWriteTextRenderer *self, void *ctx, BOOL *out) { (void)self; (void)ctx; *out = FALSE; return S_OK; }
static HRESULT WINAPI tr_transform(IDWriteTextRenderer *self, void *ctx, DWRITE_MATRIX *m) { (void)self; (void)ctx; memset(m, 0, sizeof(*m)); m->m11 = 1.0f; m->m22 = 1.0f; return S_OK; }
static HRESULT WINAPI tr_ppd(IDWriteTextRenderer *self, void *ctx, FLOAT *out) { (void)self; (void)ctx; *out = 1.0f; return S_OK; }
static HRESULT WINAPI tr_draw_glyph(IDWriteTextRenderer *self, void *ctx, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE m,
                                    const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, IUnknown *eff)
{
    (void)ctx; (void)x; (void)y; (void)m; (void)run; (void)desc; (void)eff;
    ((TestRenderer *)self)->draws++;
    return S_OK;
}
static HRESULT WINAPI tr_draw_ul(IDWriteTextRenderer *self, void *ctx, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *eff) { (void)self; (void)ctx; (void)x; (void)y; (void)u; (void)eff; return S_OK; }
static HRESULT WINAPI tr_draw_st(IDWriteTextRenderer *self, void *ctx, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, IUnknown *eff) { (void)self; (void)ctx; (void)x; (void)y; (void)s; (void)eff; return S_OK; }
static HRESULT WINAPI tr_draw_inline(IDWriteTextRenderer *self, void *ctx, FLOAT x, FLOAT y, IDWriteInlineObject *obj, BOOL sw, BOOL rtl, IUnknown *eff)
{
    (void)ctx; (void)x; (void)y; (void)obj; (void)sw; (void)rtl; (void)eff;
    ((TestRenderer *)self)->inline_draws++;
    return S_OK;
}

static IDWriteTextRendererVtbl g_tr_vtbl = {
    tr_qi, tr_add, tr_rel,
    tr_px_disabled, tr_transform, tr_ppd,
    tr_draw_glyph, tr_draw_ul, tr_draw_st, tr_draw_inline
};

static void test_dwrite_draw_guest_buf(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                         DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat hr=0x%lx", (unsigned long)hr);
    if (!fmt) { IDWriteFactory_Release(fac); return; }

    /* Large string (>1024 B glyph buffers) to exercise DrawGuestBuf heap fallback + ellipsis sign */
    WCHAR big[600];
    for (int i = 0; i < 599; i++) big[i] = (WCHAR)(L'A' + (i % 26));
    big[599] = 0;

    IDWriteTextLayout *lay = NULL;
    hr = IDWriteFactory_CreateTextLayout(fac, big, 599, fmt, 120.0f, 30.0f, &lay);
    CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout hr=0x%lx", (unsigned long)hr);

    IDWriteInlineObject *ell = NULL;
    hr = IDWriteFactory_CreateEllipsisTrimmingSign(fac, fmt, &ell);
    CHECK(SUCCEEDED(hr) && ell != NULL, "CreateEllipsisTrimmingSign hr=0x%lx", (unsigned long)hr);

    if (lay && ell) {
        TestRenderer tr = { { &g_tr_vtbl }, 1, 0, 0 };
        /* Direct EllipsisSign::Draw exercises DrawGuestBuf<256> */
        hr = IDWriteInlineObject_Draw(ell, NULL, &tr.iface, 0.0f, 0.0f, FALSE, FALSE, NULL);
        CHECK(SUCCEEDED(hr), "EllipsisSign::Draw hr=0x%lx", (unsigned long)hr);
        /* TextLayout::Draw with large text exercises DrawGuestBuf<1024> + heap path */
        hr = IDWriteTextLayout_Draw(lay, NULL, &tr.iface, 0.0f, 0.0f);
        CHECK(SUCCEEDED(hr) && tr.draws > 0, "TextLayout::Draw hr=0x%lx draws=%d", (unsigned long)hr, tr.draws);
    }

    if (ell) IDWriteInlineObject_Release(ell);
    if (lay) IDWriteTextLayout_Release(lay);
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(fac);
}

/* ---- 2. H56-AV-01: dbghelp SymGetLineFromName{,64} ---- */
typedef struct {
    DWORD SizeOfStruct;
    PVOID Key;
    DWORD LineNumber;
    PCHAR FileName;
    DWORD64 Address;
} LINE64_;

static void test_dbghelp_line_from_name(void *noaccess, void *readonly)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibrary(dbghelp.dll)");
    if (!hdbg) return;

    typedef BOOL (WINAPI *sym_init_t)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *sym_clean_t)(HANDLE);
    typedef BOOL (WINAPI *sym_line64_t)(HANDLE, const char *, const char *, DWORD, LONG *, LINE64_ *);
    sym_init_t pInit = (sym_init_t)GetProcAddress(hdbg, "SymInitialize");
    sym_clean_t pClean = (sym_clean_t)GetProcAddress(hdbg, "SymCleanup");
    sym_line64_t pLine64 = (sym_line64_t)GetProcAddress(hdbg, "SymGetLineFromName64");
    CHECK(pInit && pClean && pLine64, "dbghelp exports");
    if (!pInit || !pClean || !pLine64) return;

    HANDLE self = GetCurrentProcess();
    CHECK(pInit(self, NULL, FALSE), "SymInitialize");

    LINE64_ ln;
    memset(&ln, 0, sizeof(ln));
    ln.SizeOfStruct = sizeof(ln);
    LONG disp = 0;

    /* Unmapped file_name: must return FALSE + ERROR_INVALID_PARAMETER without crashing or deadlocking sym_lock */
    SetLastError(0);
    BOOL ok = pLine64(self, NULL, (const char *)noaccess, 1, &disp, &ln);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER, "SymGetLineFromName64 bad file_name: ok=%d gle=%lu", (int)ok, (unsigned long)gle);

    /* Unmapped mod_name: must also return FALSE + ERROR_INVALID_PARAMETER */
    SetLastError(0);
    ok = pLine64(self, (const char *)noaccess, "foo.c", 1, &disp, &ln);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER, "SymGetLineFromName64 bad mod_name: ok=%d gle=%lu", (int)ok, (unsigned long)gle);

    /* Read-only output line struct */
    SetLastError(0);
    ok = pLine64(self, NULL, "foo.c", 1, &disp, (LINE64_ *)readonly);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER, "SymGetLineFromName64 ro line: ok=%d gle=%lu", (int)ok, (unsigned long)gle);

    /* Prove sym_lock is still acquirable */
    SetLastError(0);
    ok = pLine64(self, NULL, "nonexistent_h56.c", 1, &disp, &ln);
    CHECK(!ok, "SymGetLineFromName64 post-fault lock check");
    CHECK(pClean(self), "SymCleanup after fault checks");
}

/* ---- 3a. H56-AV-02: atl!AtlModuleGetClassObject ---- */
typedef struct {
    const GUID *pclsid;
    void *pfnUpdateRegistry;
    void *pfnGetClassObject;
    void *pfnCreateInstance;
    void *pCF;
    DWORD dwRegister;
    void *pfnGetObjectDescription;
    void *pfnGetCategoryMap;
    void *pfnObjectMain;
} ATL_ENTRY_;
typedef struct {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    ATL_ENTRY_ *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csStaticDataInit;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    void *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    void *m_pTermFuncs;
} ATL_MOD_;

static void test_atl_get_class_object(void *noaccess)
{
    HMODULE hatl = LoadLibraryA("atl.dll");
    CHECK(hatl != NULL, "LoadLibrary(atl.dll)");
    if (!hatl) return;
    typedef HRESULT (WINAPI *amgco_t)(void *, const GUID *, const GUID *, void **);
    amgco_t pFn = (amgco_t)GetProcAddress(hatl, "AtlModuleGetClassObject");
    CHECK(pFn != NULL, "AtlModuleGetClassObject");
    if (!pFn) return;

    ATL_ENTRY_ entries[2];
    memset(entries, 0, sizeof(entries));
    entries[0].pclsid = (const GUID *)noaccess;

    ATL_MOD_ mod;
    memset(&mod, 0, sizeof(mod));
    mod.cbSize = sizeof(mod);
    mod.m_pObjMap = entries;

    GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    void *out = (void *)(uintptr_t)0xdeadbeef;
    HRESULT hr = pFn(&mod, &g, &g, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "AtlModuleGetClassObject bad pclsid hr=0x%lx out=%p", (unsigned long)hr, out);

    entries[0].pclsid = &g;
    hr = pFn(&mod, &g, &g, &out);
    CHECK(hr == CLASS_E_CLASSNOTAVAILABLE, "AtlModuleGetClassObject null fn hr=0x%lx", (unsigned long)hr);
}

/* ---- 3b. H56-AV-02: cryptnet!CryptRetrieveObjectByUrlW ---- */
static void test_cryptnet_aux_info(void *noaccess)
{
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    CHECK(hcn != NULL, "LoadLibrary(cryptnet.dll)");
    if (!hcn) return;
    typedef BOOL (WINAPI *ret_t)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, PCRYPT_CREDENTIALS, LPVOID, PCRYPT_RETRIEVE_AUX_INFO);
    ret_t pRet = (ret_t)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
    CHECK(pRet != NULL, "CryptRetrieveObjectByUrlW");
    if (!pRet) return;

    CRYPT_RETRIEVE_AUX_INFO aux;
    memset(&aux, 0, sizeof(aux));
    aux.cbSize = sizeof(aux);
    aux.pLastSyncTime = (FILETIME *)noaccess;
    aux.pftCacheResync = (FILETIME *)noaccess;
    void *obj = (void *)(uintptr_t)0x1234;
    BOOL ok = pRet(L"file:///nonexistent_h56_path_xyz", NULL, CRYPT_CACHE_ONLY_RETRIEVAL, 100, &obj, NULL, NULL, NULL, &aux);
    CHECK(!ok && obj == NULL, "CryptRetrieveObjectByUrlW bad aux ptrs ok=%d obj=%p", (int)ok, obj);
}

/* ---- 3c. H56-AV-02: cryptui!CryptUIWizExport CRL/CTL ---- */
typedef struct {
    DWORD dwSize;
    LPCWSTR pwszExportFileName;
    DWORD dwSubjectChoice;
    union {
        PCCERT_CONTEXT pCertContext;
        PCCTL_CONTEXT pCTLContext;
        PCCRL_CONTEXT pCRLContext;
        HCERTSTORE hCertStore;
    };
    DWORD cStores;
    HCERTSTORE *rghStores;
} EXPORT_INFO_;

static void test_cryptui_crl_ctl(void *noaccess)
{
    HMODULE hcui = LoadLibraryA("cryptui.dll");
    CHECK(hcui != NULL, "LoadLibrary(cryptui.dll)");
    if (!hcui) return;
    typedef BOOL (WINAPI *exp_t)(DWORD, HWND, LPCWSTR, const EXPORT_INFO_ *, void *);
    exp_t pExp = (exp_t)GetProcAddress(hcui, "CryptUIWizExport");
    CHECK(pExp != NULL, "CryptUIWizExport");
    if (!pExp) return;

    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h56", 0, tmpfile);

    /* Bad pbCrlEncoded -> FALSE + E_INVALIDARG without crash */
    CRL_CONTEXT bad_crl;
    memset(&bad_crl, 0, sizeof(bad_crl));
    bad_crl.pbCrlEncoded = (BYTE *)noaccess;
    bad_crl.cbCrlEncoded = 16;

    EXPORT_INFO_ ei;
    memset(&ei, 0, sizeof(ei));
    ei.dwSize = sizeof(ei);
    ei.pwszExportFileName = tmpfile;
    ei.dwSubjectChoice = 3; /* CRYPTUI_WIZ_EXPORT_CRL */
    ei.pCRLContext = &bad_crl;
    SetLastError(0);
    BOOL ok = pExp(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &ei, NULL);
    CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG, "CryptUIWizExport bad CRL ok=%d gle=0x%lx", (int)ok, (unsigned long)GetLastError());

    /* Valid CRL bytes -> succeeds and writes exact bytes */
    BYTE crl_bytes[8] = { 0x30, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
    bad_crl.pbCrlEncoded = crl_bytes;
    bad_crl.cbCrlEncoded = sizeof(crl_bytes);
    ok = pExp(1, NULL, NULL, &ei, NULL);
    CHECK(ok, "CryptUIWizExport valid CRL gle=0x%lx", (unsigned long)GetLastError());

    /* Bad pbCtlEncoded -> FALSE + E_INVALIDARG without crash */
    CTL_CONTEXT bad_ctl;
    memset(&bad_ctl, 0, sizeof(bad_ctl));
    bad_ctl.pbCtlEncoded = (BYTE *)noaccess;
    bad_ctl.cbCtlEncoded = 16;
    ei.dwSubjectChoice = 2; /* CRYPTUI_WIZ_EXPORT_CTL */
    ei.pCTLContext = &bad_ctl;
    SetLastError(0);
    ok = pExp(1, NULL, NULL, &ei, NULL);
    CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG, "CryptUIWizExport bad CTL ok=%d gle=0x%lx", (int)ok, (unsigned long)GetLastError());

    DeleteFileW(tmpfile);
}

/* ---- 3d. H56-AV-02 + H56-UNI-02 + H56-AV-05: snmp_net_ext (WSDXML + WinSnmp) ---- */
typedef struct WSDXML_NS_ {
    const WCHAR *Uri;
    const WCHAR *PreferredPrefix;
    void *Names;
    WORD NamesCount;
    WORD Encoding;
} WSDXML_NS_;
typedef struct WSDXML_NM_ {
    WSDXML_NS_ *Space;
    WCHAR *LocalName;
} WSDXML_NM_;
typedef struct WSDXML_ND_ {
    int32_t Type;
    void *Parent;
    struct WSDXML_ND_ *Next;
} WSDXML_ND_;
typedef struct WSDXML_EL_ {
    WSDXML_ND_ Node;
    WSDXML_NM_ *Name;
    void *FirstAttribute;
    WSDXML_ND_ *FirstChild;
    void *PrefixMappings;
} WSDXML_EL_;

static void test_wsdxml_and_winsnmp(void *noaccess)
{
    HMODULE hwsd = LoadLibraryA("wsdapi.dll");
    CHECK(hwsd != NULL, "LoadLibrary(wsdapi.dll)");
    if (hwsd) {
        typedef HRESULT (WINAPI *build_t)(WSDXML_NM_ *, const WCHAR *, WSDXML_EL_ **);
        typedef HRESULT (WINAPI *getval_t)(const WCHAR *, const WCHAR *, WSDXML_EL_ *, const WCHAR **);
        typedef HRESULT (WINAPI *clean_t)(WSDXML_EL_ *);
        typedef HRESULT (WINAPI *cmp_t)(const WSDXML_NM_ *, const WSDXML_NM_ *);
        build_t pBuild = (build_t)GetProcAddress(hwsd, "WSDXMLBuildAnyForSingleElement");
        getval_t pGetVal = (getval_t)GetProcAddress(hwsd, "WSDXMLGetValueFromAny");
        clean_t pClean = (clean_t)GetProcAddress(hwsd, "WSDXMLCleanupElement");
        cmp_t pCmp = (cmp_t)GetProcAddress(hwsd, "WSDXMLCompareNames");
        CHECK(pBuild && pGetVal && pClean && pCmp, "wsdapi exports");
        if (pBuild && pGetVal && pClean && pCmp) {
            /* H56-UNI-02: >20,000 WCHAR text and >10,000 WCHAR namespace URI (exceeds old 8192/16384 caps) */
            const size_t uri_len = 10000;
            const size_t txt_len = 20500;
            WCHAR *long_uri = (WCHAR *)malloc((uri_len + 1) * sizeof(WCHAR));
            WCHAR *long_txt = (WCHAR *)malloc((txt_len + 1) * sizeof(WCHAR));
            CHECK(long_uri && long_txt, "malloc long wsdxml strings");
            if (long_uri && long_txt) {
                for (size_t i = 0; i < uri_len; i++) long_uri[i] = (WCHAR)(L'a' + (i % 26));
                long_uri[uri_len] = 0;
                for (size_t i = 0; i < txt_len; i++) long_txt[i] = (WCHAR)(L'0' + (i % 10));
                long_txt[txt_len] = 0;

                WSDXML_NS_ ns = { long_uri, L"p", NULL, 0, 1 };
                WSDXML_NM_ nm = { &ns, (WCHAR *)L"LongElem" };
                WSDXML_EL_ *el = NULL;
                HRESULT hr = pBuild(&nm, long_txt, &el);
                CHECK(SUCCEEDED(hr) && el != NULL, "WSDXMLBuildAnyForSingleElement >20K hr=0x%lx", (unsigned long)hr);
                if (el) {
                    const WCHAR *got = NULL;
                    hr = pGetVal(long_uri, L"LongElem", el, &got);
                    CHECK(SUCCEEDED(hr) && got != NULL && wcslen(got) == txt_len && got[txt_len - 1] == long_txt[txt_len - 1],
                          "WSDXMLGetValueFromAny untruncated len=%zu (want %zu) hr=0x%lx",
                          got ? wcslen(got) : 0u, txt_len, (unsigned long)hr);
                    pClean(el);
                }
            }
            free(long_uri);
            free(long_txt);

            /* H56-AV-02: unmapped sub-pointers rejected safely */
            WSDXML_NM_ bad_nm = { (WSDXML_NS_ *)noaccess, (WCHAR *)L"X" };
            WSDXML_EL_ *el = NULL;
            HRESULT hr = pBuild(&bad_nm, L"v", &el);
            CHECK(hr == E_INVALIDARG && el == NULL, "WSDXMLBuildAny bad Space hr=0x%lx", (unsigned long)hr);
            hr = pCmp(&bad_nm, &bad_nm);
            CHECK(hr == E_INVALIDARG, "WSDXMLCompareNames bad Space hr=0x%lx", (unsigned long)hr);
        }
    }

    /* H56-AV-05: WinSnmp VBL create/dup/set/free */
    HMODULE hws = LoadLibraryA("wsnmp32.dll");
    CHECK(hws != NULL, "LoadLibrary(wsnmp32.dll)");
    if (hws) {
        typedef DWORD (WINAPI *st_t)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef HANDLE (WINAPI *open_t)(HWND, UINT);
        typedef HANDLE (WINAPI *cvbl_t)(HANDLE, const void *, const void *);
        typedef HANDLE (WINAPI *dvbl_t)(HANDLE, HANDLE);
        typedef DWORD (WINAPI *svb_t)(HANDLE, DWORD, const void *, const void *);
        typedef DWORD (WINAPI *cnt_t)(HANDLE);
        typedef DWORD (WINAPI *free_t)(HANDLE);
        typedef DWORD (WINAPI *clean_t)(void);
        st_t pSt = (st_t)GetProcAddress(hws, "SnmpStartup");
        open_t pOpen = (open_t)GetProcAddress(hws, "SnmpOpen");
        cvbl_t pCvbl = (cvbl_t)GetProcAddress(hws, "SnmpCreateVbl");
        dvbl_t pDvbl = (dvbl_t)GetProcAddress(hws, "SnmpDuplicateVbl");
        svb_t pSvb = (svb_t)GetProcAddress(hws, "SnmpSetVb");
        cnt_t pCnt = (cnt_t)GetProcAddress(hws, "SnmpCountVbl");
        free_t pFvbl = (free_t)GetProcAddress(hws, "SnmpFreeVbl");
        free_t pClose = (free_t)GetProcAddress(hws, "SnmpClose");
        clean_t pClean = (clean_t)GetProcAddress(hws, "SnmpCleanup");
        if (pSt && pOpen && pCvbl && pDvbl && pSvb && pCnt && pFvbl && pClose && pClean) {
            DWORD a, b, c, d, e;
            CHECK(pSt(&a, &b, &c, &d, &e) == 1, "SnmpStartup");
            HANDLE sess = pOpen(NULL, 0);
            CHECK(sess != NULL, "SnmpOpen");
            if (sess) {
                uint32_t oid_nums[3] = { 1, 3, 6 };
                struct { uint32_t len; uint32_t *ptr; } oid = { 3, oid_nums };
                HANDLE vbl = pCvbl(sess, &oid, NULL);
                CHECK(vbl != NULL, "SnmpCreateVbl");
                if (vbl) {
                    CHECK(pSvb(vbl, 0, &oid, NULL) == 2, "SnmpSetVb append");
                    HANDLE dup = pDvbl(sess, vbl);
                    CHECK(dup != NULL && pCnt(dup) == 2, "SnmpDuplicateVbl count");
                    if (dup) pFvbl(dup);
                    pFvbl(vbl);
                }
                pClose(sess);
            }
            pClean();
        }
    }
}

/* ---- 3e. H56-AV-02: toolbar.cpp ---- */
static void test_toolbar(void *readonly)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibrary(comctl32.dll)");
    if (!hcc) return;
    typedef BOOL (WINAPI *icc_t)(const INITCOMMONCONTROLSEX *);
    icc_t pIcc = (icc_t)GetProcAddress(hcc, "InitCommonControlsEx");
    if (pIcc) {
        INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_BAR_CLASSES };
        pIcc(&ic);
    }
    HWND tb = CreateWindowExW(0, L"ToolbarWindow32", L"", WS_POPUP, 0, 0, 200, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tb != NULL, "CreateWindowExW(ToolbarWindow32)");
    if (!tb) return;

    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    TBBUTTON btn;
    memset(&btn, 0, sizeof(btn));
    btn.idCommand = 101;
    btn.fsState = TBSTATE_ENABLED;
    btn.fsStyle = BTNS_BUTTON;
    btn.iString = -1;
    SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&btn);

    /* Button without own text + read-only pszText must not crash */
    TBBUTTONINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.dwMask = TBIF_COMMAND | TBIF_TEXT;
    bi.pszText = (LPWSTR)readonly;
    bi.cchText = 16;
    LRESULT idx = SendMessageW(tb, TB_GETBUTTONINFOW, 101, (LPARAM)&bi);
    CHECK(idx == 0 && bi.idCommand == 101, "TB_GETBUTTONINFOW ro pszText idx=%ld cmd=%d", (long)idx, bi.idCommand);

    /* Valid buffer */
    WCHAR buf[16] = L"XXXX";
    bi.pszText = buf;
    bi.cchText = 16;
    idx = SendMessageW(tb, TB_GETBUTTONINFOW, 101, (LPARAM)&bi);
    CHECK(idx == 0 && buf[0] == 0, "TB_GETBUTTONINFOW empty text zeroed");

    DestroyWindow(tb);
}

/* ---- 3f. H56-AV-02: trayicon.cpp ---- */
static void test_trayicon(void *guard_pair)
{
    /* Place a minimal V1-sized NOTIFYICONDATAW right at the end of a readable page before PAGE_NOACCESS */
    BYTE *page0 = (BYTE *)guard_pair;
    const size_t v1_sz = offsetof(NOTIFYICONDATAW, szTip) + 64 * sizeof(WCHAR);
    NOTIFYICONDATAW *nid = (NOTIFYICONDATAW *)(page0 + 4096 - v1_sz);
    memset(nid, 0, v1_sz);
    nid->cbSize = (DWORD)v1_sz;
    nid->hWnd = (HWND)(uintptr_t)0x1234;
    nid->uID = 1;
    nid->uFlags = NIF_TIP;
    wcscpy(nid->szTip, L"h56tip");

    /* NIM_DELETE on non-existent icon returns FALSE cleanly without touching past page0 */
    BOOL ok = Shell_NotifyIconW(NIM_DELETE, nid);
    CHECK(!ok, "Shell_NotifyIconW V1 at page boundary did not fault");

    /* Shell_NotifyIconGetRect with read-only RECT -> E_INVALIDARG */
    HMODULE hs32 = LoadLibraryA("shell32.dll");
    if (hs32) {
        typedef HRESULT (WINAPI *getrect_t)(const void *, RECT *);
        getrect_t pGr = (getrect_t)GetProcAddress(hs32, "Shell_NotifyIconGetRect");
        if (pGr) {
            struct { DWORD cb; HWND hw; UINT id; GUID g; } id = { 0 };
            id.cb = sizeof(id);
            HRESULT hr = pGr(&id, (RECT *)(page0 + 4096));
            CHECK(hr == E_INVALIDARG, "Shell_NotifyIconGetRect unmapped rect hr=0x%lx", (unsigned long)hr);
        }
    }
}

/* ---- 3g. H56-AV-02: wintrust_cat.cpp ---- */
static void test_wintrust(void *noaccess)
{
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    CHECK(hwt != NULL, "LoadLibrary(wintrust.dll)");
    if (!hwt) return;
    typedef const WCHAR *(WINAPI *getfn_t)(WINTRUST_DATA *);
    typedef HANDLE (WINAPI *getfh_t)(WINTRUST_DATA *);
    typedef LONG (WINAPI *spinit_t)(void *);
    getfn_t pGetFn = (getfn_t)GetProcAddress(hwt, "WTHelperGetFileName");
    getfh_t pGetFh = (getfh_t)GetProcAddress(hwt, "WTHelperGetFileHandle");
    spinit_t pSpInit = (spinit_t)GetProcAddress(hwt, "SoftpubInitialize");
    CHECK(pGetFn && pGetFh && pSpInit, "wintrust exports");
    if (!pGetFn || !pGetFh || !pSpInit) return;

    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = (WINTRUST_FILE_INFO *)noaccess;
    const WCHAR *fn = pGetFn(&wd);
    HANDLE fh = pGetFh(&wd);
    CHECK(fn != NULL && fn[0] == 0, "WTHelperGetFileName bad pFile");
    CHECK(fh == INVALID_HANDLE_VALUE, "WTHelperGetFileHandle bad pFile");

    WINTRUST_FILE_INFO fi;
    memset(&fi, 0, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = L"C:\\h56.exe";
    fi.hFile = (HANDLE)(uintptr_t)0x55;
    wd.pFile = &fi;
    CHECK(pGetFn(&wd) == fi.pcwszFilePath, "WTHelperGetFileName valid");
    CHECK(pGetFh(&wd) == fi.hFile, "WTHelperGetFileHandle valid");

    /* SoftpubInitialize with bad padwTrustStepErrors */
    CRYPT_PROVIDER_DATA pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbStruct = sizeof(pd);
    pd.padwTrustStepErrors = (DWORD *)noaccess;
    LONG r = pSpInit(&pd);
    CHECK(r == 1 /* S_FALSE */, "SoftpubInitialize bad padwTrustStepErrors r=%ld", (long)r);
}

/* ---- 4. H56-AV-03 + H56-ABI-01: Core NT create syscalls ---- */
static DWORD WINAPI dummy_thread_proc(void *p) { return (DWORD)(uintptr_t)p; }

static void test_nt_syscalls(void *noaccess)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!hnt) return;

    typedef NTSTATUS (WINAPI *nt_ciocp_t)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
    typedef NTSTATUS (WINAPI *nt_oiocp_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef NTSTATUS (WINAPI *nt_ctex_t)(HANDLE *, ACCESS_MASK, OA_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
    typedef NTSTATUS (WINAPI *nt_ct_t)(HANDLE *, ACCESS_MASK, OA_ *, HANDLE, CID_ *, const void *, const void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *nt_cup_t)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, OA_ *, OA_ *, ULONG, ULONG, const void *, PS_CREATE_INFO_ *, const void *);

    nt_ciocp_t pCIocp = (nt_ciocp_t)GetProcAddress(hnt, "NtCreateIoCompletion");
    nt_oiocp_t pOIocp = (nt_oiocp_t)GetProcAddress(hnt, "NtOpenIoCompletion");
    nt_ctex_t  pCTEx  = (nt_ctex_t)GetProcAddress(hnt, "NtCreateThreadEx");
    nt_ct_t    pCT    = (nt_ct_t)GetProcAddress(hnt, "NtCreateThread");
    nt_cup_t   pCUP   = (nt_cup_t)GetProcAddress(hnt, "NtCreateUserProcess");
    CHECK(pCIocp && pOIocp && pCTEx && pCT && pCUP, "ntdll syscall exports");

    OA_ perm_oa;
    memset(&perm_oa, 0, sizeof(perm_oa));
    perm_oa.Length = sizeof(perm_oa);
    perm_oa.Attributes = OBJ_PERMANENT;

    /* 4a. NtCreateIoCompletion / NtOpenIoCompletion */
    if (pCIocp && pOIocp) {
        HANDLE h = NULL;
        NTSTATUS st = pCIocp(&h, 0x1F0003u, (OA_ *)noaccess, 0);
        CHECK(st == STATUS_ACCESS_VIOLATION, "NtCreateIoCompletion bad OA st=0x%lx", (unsigned long)st);

        st = pCIocp(&h, 0x1F0003u, &perm_oa, 0);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "NtCreateIoCompletion OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        WCHAR nm_buf[64];
        swprintf(nm_buf, 64, L"\\BaseNamedObjects\\h56_iocp_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ us = { (USHORT)(wcslen(nm_buf) * sizeof(WCHAR)), (USHORT)((wcslen(nm_buf) + 1) * sizeof(WCHAR)), nm_buf };
        OA_ oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        st = pCIocp(&h, 0x1F0003u, &oa, 0);
        CHECK(st == STATUS_SUCCESS && h != NULL, "NtCreateIoCompletion named st=0x%lx", (unsigned long)st);
        if (st == STATUS_SUCCESS && h) {
            HANDLE h2 = NULL;
            NTSTATUS st2 = pOIocp(&h2, 0x1F0003u, &oa);
            CHECK(st2 == STATUS_SUCCESS && h2 != NULL, "NtOpenIoCompletion named st=0x%lx", (unsigned long)st2);
            if (h2) CloseHandle(h2);
            CloseHandle(h);
        }
    }

    /* 4b. H56-ABI-01 + H56-AV-03: NtCreateThreadEx */
    if (pCTEx) {
        HANDLE th = NULL;
        /* Bad attrs pointer takes precedence over OBJ_PERMANENT */
        NTSTATUS st = pCTEx(&th, THREAD_ALL_ACCESS, &perm_oa, GetCurrentProcess(), (void *)dummy_thread_proc, NULL, 0, 0, 0, 0, noaccess);
        CHECK(st == STATUS_ACCESS_VIOLATION && th == NULL, "NtCreateThreadEx bad attrs vs OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        st = pCTEx(&th, THREAD_ALL_ACCESS, &perm_oa, GetCurrentProcess(), (void *)dummy_thread_proc, NULL, 0, 0, 0, 0, NULL);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD && th == NULL, "NtCreateThreadEx OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        /* PAGE_GUARD on AttributeList -> STATUS_GUARD_PAGE_VIOLATION */
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (gp) {
            st = pCTEx(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)dummy_thread_proc, NULL, 0, 0, 0, 0, gp);
            CHECK(st == STATUS_GUARD_PAGE_VIOLATION, "NtCreateThreadEx PAGE_GUARD attrs st=0x%lx", (unsigned long)st);
            VirtualFree(gp, 0, MEM_RELEASE);
        }

        /* Valid NtCreateThreadEx still succeeds */
        st = pCTEx(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)dummy_thread_proc, (void *)(uintptr_t)42, 0, 0, 0, 0, NULL);
        CHECK(st == STATUS_SUCCESS && th != NULL, "NtCreateThreadEx valid st=0x%lx", (unsigned long)st);
        if (th) {
            WaitForSingleObject(th, 5000);
            DWORD code = 0;
            GetExitCodeThread(th, &code);
            CHECK(code == 42, "NtCreateThreadEx exit code=%lu", (unsigned long)code);
            CloseHandle(th);
        }
    }

    /* 4c. H56-ABI-01 + H56-AV-03: NtCreateThread */
    if (pCT) {
        HANDLE th = NULL;
        CID_ cid = { 0 };
        BYTE ctx[1024];
        memset(ctx, 0, sizeof(ctx));
        void *init_teb[5] = { 0 };

        NTSTATUS st = pCT(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), &cid, noaccess, init_teb, TRUE);
        CHECK(st == STATUS_ACCESS_VIOLATION, "NtCreateThread bad ctx st=0x%lx", (unsigned long)st);

        st = pCT(&th, THREAD_ALL_ACCESS, &perm_oa, GetCurrentProcess(), &cid, ctx, init_teb, TRUE);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "NtCreateThread OBJ_PERMANENT st=0x%lx", (unsigned long)st);
    }

    /* 4d. H56-ABI-01 + H56-AV-03: NtCreateUserProcess */
    if (pCUP) {
        HANDLE hp = NULL, ht = NULL;
        PS_CREATE_INFO_ ci;
        memset(&ci, 0, sizeof(ci));
        ci.Size = sizeof(ci);
        ci.State = 0; /* PsCreateInitialState */

        /* Minimal valid ProcessParameters + AttributeList */
        BYTE rupp[1024];
        memset(rupp, 0, sizeof(rupp));
        ((ULONG *)rupp)[0] = sizeof(rupp); /* MaximumLength */
        ((ULONG *)rupp)[1] = 512;          /* Length */
        ((ULONG *)rupp)[2] = 1;            /* RTL_USER_PROC_PARAMS_NORMALIZED */
        WCHAR img_nt[] = L"\\??\\C:\\Windows\\System32\\cmd.exe";
        PS_ATTR_LIST1_ al;
        memset(&al, 0, sizeof(al));
        al.TotalLength = sizeof(al);
        al.Attrs[0].Attribute = 0x00020005u; /* PS_ATTRIBUTE_IMAGE_NAME */
        al.Attrs[0].Size = sizeof(img_nt) - sizeof(WCHAR);
        al.Attrs[0].ValuePtr = img_nt;

        /* Bad ProcessParameters / AttributeList take precedence over OBJ_PERMANENT */
        NTSTATUS st = pCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &perm_oa, NULL, 0, 0, noaccess, &ci, &al);
        CHECK(st == STATUS_ACCESS_VIOLATION, "NtCreateUserProcess bad ProcessParameters vs OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        st = pCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &perm_oa, NULL, 0, 0, rupp, &ci, noaccess);
        CHECK(st == STATUS_ACCESS_VIOLATION, "NtCreateUserProcess bad AttributeList vs OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        /* Valid params + ProcessObjectAttributes OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD */
        st = pCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &perm_oa, NULL, 0, 0, rupp, &ci, &al);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "NtCreateUserProcess proc OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        /* Valid params + ThreadObjectAttributes OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD */
        st = pCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, &perm_oa, 0, 0, rupp, &ci, &al);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "NtCreateUserProcess thr OBJ_PERMANENT st=0x%lx", (unsigned long)st);

        /* Unmapped ProcessParameters without OBJ_PERMANENT -> STATUS_ACCESS_VIOLATION */
        st = pCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, noaccess, &ci, &al);
        CHECK(st == STATUS_ACCESS_VIOLATION, "NtCreateUserProcess bad ProcessParameters st=0x%lx", (unsigned long)st);
    }
}

int main(void)
{
    /* Allocate 2 adjacent pages: page0=RW, page1=NOACCESS; plus a RO page */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *ro   = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL && ro != NULL, "VirtualAlloc test pages");
    if (!pair || !ro) return 1;
    DWORD oldp = 0;
    VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    void *noaccess = pair + 4096;

    test_dwrite_draw_guest_buf();
    test_dbghelp_line_from_name(noaccess, ro);
    test_atl_get_class_object(noaccess);
    test_cryptnet_aux_info(noaccess);
    test_cryptui_crl_ctl(noaccess);
    test_wsdxml_and_winsnmp(noaccess);
    test_toolbar(ro);
    test_trayicon(pair);
    test_wintrust(noaccess);
    test_nt_syscalls(noaccess);

    VirtualFree(pair, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H56_P0_AV1_AV2_AV3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H56_P0_AV1_AV2_AV3_1440 OK\n");
    return 0;
}
