/* Regression tests for wave 620: 12 secondary Wine conformance crashes + siblings. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1 & 2. DirectWrite: unregistered loaders + EllipsisSign non-NULL locale
 * ========================================================================= */

static const GUID IID_IDWriteFactory_t = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const HRESULT DWRITE_E_ALREADYREGISTERED_t = (HRESULT)0x88985006;

typedef struct DW_GlyphOffset { float advanceOffset, ascenderOffset; } DW_GlyphOffset;
typedef struct DW_GlyphRun {
    void *fontFace; float fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const float *glyphAdvances; const DW_GlyphOffset *glyphOffsets;
    BOOL isSideways; UINT32 bidiLevel;
} DW_GlyphRun;
typedef struct DW_GlyphRunDesc {
    const WCHAR *localeName; const WCHAR *string; UINT32 stringLength;
    const UINT16 *clusterMap; UINT32 textPosition;
} DW_GlyphRunDesc;

typedef struct DW_Factory DW_Factory;
typedef struct DW_FactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(DW_Factory *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DW_Factory *);
    ULONG   (WINAPI *Release)(DW_Factory *);
    HRESULT (WINAPI *GetSystemFontCollection)(DW_Factory *, void **, BOOL);
    HRESULT (WINAPI *CreateCustomFontCollection)(DW_Factory *, void *, const void *, UINT32, void **);
    HRESULT (WINAPI *RegisterFontCollectionLoader)(DW_Factory *, void *);
    HRESULT (WINAPI *UnregisterFontCollectionLoader)(DW_Factory *, void *);
    HRESULT (WINAPI *CreateFontFileReference)(DW_Factory *, const WCHAR *, const FILETIME *, void **);
    HRESULT (WINAPI *CreateCustomFontFileReference)(DW_Factory *, const void *, UINT32, void *, void **);
    HRESULT (WINAPI *CreateFontFace)(DW_Factory *, int, UINT32, void *const *, UINT32, int, void **);
    HRESULT (WINAPI *CreateRenderingParams)(DW_Factory *, void **);
    HRESULT (WINAPI *CreateMonitorRenderingParams)(DW_Factory *, HMONITOR, void **);
    HRESULT (WINAPI *CreateCustomRenderingParams)(DW_Factory *, float, float, float, int, int, void **);
    HRESULT (WINAPI *RegisterFontFileLoader)(DW_Factory *, void *);
    HRESULT (WINAPI *UnregisterFontFileLoader)(DW_Factory *, void *);
    HRESULT (WINAPI *CreateTextFormat)(DW_Factory *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
    HRESULT (WINAPI *CreateTypography)(DW_Factory *, void **);
    HRESULT (WINAPI *GetGdiInterop)(DW_Factory *, void **);
    HRESULT (WINAPI *CreateTextLayout)(DW_Factory *, const WCHAR *, UINT32, void *, float, float, void **);
    HRESULT (WINAPI *CreateGdiCompatibleTextLayout)(DW_Factory *, const WCHAR *, UINT32, void *, float, float, float, const void *, BOOL, void **);
    HRESULT (WINAPI *CreateEllipsisTrimmingSign)(DW_Factory *, void *, void **);
} DW_FactoryVtbl;
struct DW_Factory { const DW_FactoryVtbl *lpVtbl; };

typedef struct DW_InlineObj DW_InlineObj;
typedef struct DW_InlineObjVtbl {
    HRESULT (WINAPI *QueryInterface)(DW_InlineObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DW_InlineObj *);
    ULONG   (WINAPI *Release)(DW_InlineObj *);
    HRESULT (WINAPI *Draw)(DW_InlineObj *, void *, void *, float, float, BOOL, BOOL, IUnknown *);
} DW_InlineObjVtbl;
struct DW_InlineObj { const DW_InlineObjVtbl *lpVtbl; };

typedef struct DummyLoader { const void *lpVtbl; LONG ref; } DummyLoader;
static HRESULT WINAPI dummy_qi(void *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_addref(void *t) { return (ULONG)InterlockedIncrement(&((DummyLoader *)t)->ref); }
static ULONG WINAPI dummy_release(void *t) { return (ULONG)InterlockedDecrement(&((DummyLoader *)t)->ref); }
static HRESULT WINAPI dummy_enum(void *t, void *f, const void *k, UINT32 s, void **e) { (void)t; (void)f; (void)k; (void)s; *e = NULL; return E_FAIL; }
static const void *dummy_loader_vtbl[4] = { (void *)dummy_qi, (void *)dummy_addref, (void *)dummy_release, (void *)dummy_enum };

typedef struct TestRenderer {
    const void *lpVtbl;
    int draw_calls;
    int locale_nonnull;
    WCHAR got_locale[64];
} TestRenderer;
static HRESULT WINAPI tr_qi(void *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tr_addref(void *t) { (void)t; return 2; }
static ULONG WINAPI tr_release(void *t) { (void)t; return 1; }
static HRESULT WINAPI tr_nosnap(void *t, void *c, BOOL *d) { (void)t; (void)c; *d = TRUE; return S_OK; }
static HRESULT WINAPI tr_xform(void *t, void *c, float *m) { (void)t; (void)c; m[0]=1;m[1]=0;m[2]=0;m[3]=1;m[4]=0;m[5]=0; return S_OK; }
static HRESULT WINAPI tr_ppd(void *t, void *c, float *p) { (void)t; (void)c; *p = 1.0f; return S_OK; }
static HRESULT WINAPI tr_draw_glyphs(void *t, void *ctx, float x, float y, int mm, const DW_GlyphRun *run, const DW_GlyphRunDesc *desc, IUnknown *eff)
{
    TestRenderer *tr = (TestRenderer *)t;
    (void)ctx; (void)x; (void)y; (void)mm; (void)run; (void)eff;
    tr->draw_calls++;
    if (desc && desc->localeName) {
        tr->locale_nonnull = 1;
        lstrcpynW(tr->got_locale, desc->localeName, 64);
    }
    return S_OK;
}
static HRESULT WINAPI tr_noop(void *t, void *c, float x, float y, const void *u, IUnknown *e) { (void)t;(void)c;(void)x;(void)y;(void)u;(void)e; return S_OK; }
static HRESULT WINAPI tr_inl(void *t, void *c, float x, float y, void *o, BOOL s, BOOL r, IUnknown *e) { (void)t;(void)c;(void)x;(void)y;(void)o;(void)s;(void)r;(void)e; return S_OK; }
static const void *tr_vtbl[10] = {
    (void *)tr_qi, (void *)tr_addref, (void *)tr_release,
    (void *)tr_nosnap, (void *)tr_xform, (void *)tr_ppd,
    (void *)tr_draw_glyphs, (void *)tr_noop, (void *)tr_noop, (void *)tr_inl
};

static void test_dwrite(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL, "LoadLibrary(dwrite) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *DWriteCreateFactory_t)(int, REFIID, void **);
    DWriteCreateFactory_t pCreate = (DWriteCreateFactory_t)(void *)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    DW_Factory *fac = NULL;
    HRESULT hr = pCreate(0, &IID_IDWriteFactory_t, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    DummyLoader col_loader = { dummy_loader_vtbl, 1 };
    DummyLoader unreg_loader = { dummy_loader_vtbl, 1 };
    void *out = (void *)(ULONG_PTR)0xdeadbeef;

    /* Unregistered collection loader -> E_INVALIDARG and *out == NULL */
    hr = fac->lpVtbl->CreateCustomFontCollection(fac, &unreg_loader, "k", 1, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "unreg col loader hr=0x%08lx out=%p", (unsigned long)hr, out);

    /* Poisoned pointer 0xdeadbeef must NOT be dereferenced */
    out = (void *)(ULONG_PTR)0xdeadbeef;
    hr = fac->lpVtbl->CreateCustomFontCollection(fac, (void *)(ULONG_PTR)0xdeadbeef, "k", 1, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "deadbeef col loader hr=0x%08lx out=%p", (unsigned long)hr, out);

    /* Sibling: unregistered file loader + 0xdeadbeef -> E_INVALIDARG and *out == NULL */
    out = (void *)(ULONG_PTR)0xdeadbeef;
    hr = fac->lpVtbl->CreateCustomFontFileReference(fac, "k", 1, &unreg_loader, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "unreg file loader hr=0x%08lx out=%p", (unsigned long)hr, out);

    out = (void *)(ULONG_PTR)0xdeadbeef;
    hr = fac->lpVtbl->CreateCustomFontFileReference(fac, "k", 1, (void *)(ULONG_PTR)0xdeadbeef, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "deadbeef file loader hr=0x%08lx out=%p", (unsigned long)hr, out);

    /* Separate registration lists for collection vs file loaders */
    hr = fac->lpVtbl->RegisterFontCollectionLoader(fac, &col_loader);
    CHECK(hr == S_OK, "RegisterFontCollectionLoader hr=0x%08lx", (unsigned long)hr);
    hr = fac->lpVtbl->RegisterFontCollectionLoader(fac, &col_loader);
    CHECK(hr == DWRITE_E_ALREADYREGISTERED_t, "dup RegisterFontCollectionLoader hr=0x%08lx", (unsigned long)hr);
    hr = fac->lpVtbl->UnregisterFontFileLoader(fac, &col_loader);
    CHECK(hr == E_INVALIDARG, "UnregisterFontFileLoader on col loader hr=0x%08lx", (unsigned long)hr);
    hr = fac->lpVtbl->UnregisterFontCollectionLoader(fac, &col_loader);
    CHECK(hr == S_OK, "UnregisterFontCollectionLoader hr=0x%08lx", (unsigned long)hr);

    /* EllipsisSign::Draw must supply non-NULL localeName */
    void *fmt = NULL;
    hr = fac->lpVtbl->CreateTextFormat(fac, L"Arial", NULL, 400, 0, 5, 12.0f, L"en-US", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (fmt) {
        DW_InlineObj *sign = NULL;
        hr = fac->lpVtbl->CreateEllipsisTrimmingSign(fac, fmt, (void **)&sign);
        CHECK(hr == S_OK && sign != NULL, "CreateEllipsisTrimmingSign hr=0x%08lx", (unsigned long)hr);
        if (sign) {
            TestRenderer tr;
            memset(&tr, 0, sizeof(tr));
            tr.lpVtbl = tr_vtbl;
            hr = sign->lpVtbl->Draw(sign, NULL, &tr, 0.0f, 0.0f, FALSE, FALSE, NULL);
            CHECK(hr == S_OK, "EllipsisSign::Draw hr=0x%08lx", (unsigned long)hr);
            CHECK(tr.draw_calls == 1 && tr.locale_nonnull == 1, "EllipsisSign locale nonnull=%d calls=%d", tr.locale_nonnull, tr.draw_calls);
            CHECK(lstrcmpW(tr.got_locale, L"en-us") == 0, "EllipsisSign locale mismatch");
            sign->lpVtbl->Release(sign);
        }
        ((IUnknown *)fmt)->lpVtbl->Release((IUnknown *)fmt);
    }

    fac->lpVtbl->Release(fac);
}

/* =========================================================================
 * 3. RichEdit: IRichEditOle::GetClipboardData
 * ========================================================================= */

typedef struct RE_CharRange { LONG cpMin, cpMax; } RE_CharRange;
typedef struct RE_IRichEditOle RE_IRichEditOle;
typedef struct RE_IRichEditOleVtbl {
    HRESULT (WINAPI *QueryInterface)(RE_IRichEditOle *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(RE_IRichEditOle *);
    ULONG   (WINAPI *Release)(RE_IRichEditOle *);
    HRESULT (WINAPI *GetClientSite)(RE_IRichEditOle *, void **);
    LONG    (WINAPI *GetObjectCount)(RE_IRichEditOle *);
    LONG    (WINAPI *GetLinkCount)(RE_IRichEditOle *);
    HRESULT (WINAPI *GetObject)(RE_IRichEditOle *, LONG, void *, DWORD);
    HRESULT (WINAPI *InsertObject)(RE_IRichEditOle *, void *);
    HRESULT (WINAPI *ConvertObject)(RE_IRichEditOle *, LONG, REFCLSID, LPCSTR);
    HRESULT (WINAPI *ActivateAs)(RE_IRichEditOle *, REFCLSID, REFCLSID);
    HRESULT (WINAPI *SetHostNames)(RE_IRichEditOle *, LPCSTR, LPCSTR);
    HRESULT (WINAPI *SetLinkAvailable)(RE_IRichEditOle *, LONG, BOOL);
    HRESULT (WINAPI *SetDvaspect)(RE_IRichEditOle *, LONG, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(RE_IRichEditOle *, LONG);
    HRESULT (WINAPI *SaveCompleted)(RE_IRichEditOle *, LONG, void *);
    HRESULT (WINAPI *InPlaceDeactivate)(RE_IRichEditOle *);
    HRESULT (WINAPI *ContextSensitiveHelp)(RE_IRichEditOle *, BOOL);
    HRESULT (WINAPI *GetClipboardData)(RE_IRichEditOle *, RE_CharRange *, DWORD, IDataObject **);
    HRESULT (WINAPI *ImportDataObject)(RE_IRichEditOle *, IDataObject *, CLIPFORMAT, HGLOBAL);
} RE_IRichEditOleVtbl;
struct RE_IRichEditOle { const RE_IRichEditOleVtbl *lpVtbl; };

static void test_richedit(void)
{
    HMODULE mod = LoadLibraryA("riched20.dll");
    CHECK(mod != NULL, "LoadLibrary(riched20) failed");
    if (!mod) return;
    HWND hwnd = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW(RichEdit20W) failed");
    if (!hwnd) return;

    SendMessageW(hwnd, WM_SETTEXT, 0, (LPARAM)L"abc\xfffc" L"d\xfffc" L"efg");
    RE_IRichEditOle *reole = NULL;
    SendMessageW(hwnd, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&reole);
    CHECK(reole != NULL, "EM_GETOLEINTERFACE returned NULL");
    if (reole) {
        RE_CharRange cr = { 0, 11 };
        IDataObject *dobj = NULL;
        HRESULT hr = reole->lpVtbl->GetClipboardData(reole, &cr, 1, NULL);
        CHECK(hr == E_INVALIDARG, "GetClipboardData(NULL) hr=0x%08lx", (unsigned long)hr);

        hr = reole->lpVtbl->GetClipboardData(reole, &cr, 1, &dobj);
        CHECK(hr == S_OK && dobj != NULL, "GetClipboardData hr=0x%08lx dobj=%p", (unsigned long)hr, dobj);
        if (dobj) {
            FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm;
            memset(&sm, 0, sizeof(sm));
            hr = IDataObject_GetData(dobj, &fe, &sm);
            CHECK(hr == S_OK && sm.tymed == TYMED_HGLOBAL && sm.hGlobal != NULL, "IDataObject::GetData hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && sm.hGlobal) {
                const WCHAR *s = (const WCHAR *)GlobalLock(sm.hGlobal);
                CHECK(s != NULL && lstrcmpW(s, L"abc d efg") == 0, "clipboard text mismatch");
                GlobalUnlock(sm.hGlobal);
                ReleaseStgMedium(&sm);
            }
            fe.cfFormat = CF_BITMAP;
            CHECK(IDataObject_QueryGetData(dobj, &fe) == DV_E_FORMATETC, "QueryGetData bad fmt");
            fe.cfFormat = CF_UNICODETEXT; fe.tymed = TYMED_ISTREAM;
            CHECK(IDataObject_QueryGetData(dobj, &fe) == DV_E_TYMED, "QueryGetData bad tymed");
            fe.tymed = TYMED_HGLOBAL; fe.dwAspect = DVASPECT_ICON;
            CHECK(IDataObject_QueryGetData(dobj, &fe) == DV_E_DVASPECT, "QueryGetData bad aspect");
            fe.dwAspect = DVASPECT_CONTENT; fe.lindex = 0;
            CHECK(IDataObject_QueryGetData(dobj, &fe) == DV_E_LINDEX, "QueryGetData bad lindex");

            /* M4: GetCanonicalFormatEtc copies *in -> *out with ptd = NULL */
            fe.lindex = -1;
            FORMATETC fe_out;
            memset(&fe_out, 0xaa, sizeof(fe_out));
            hr = IDataObject_GetCanonicalFormatEtc(dobj, &fe, &fe_out);
            CHECK(hr == DATA_S_SAMEFORMATETC && fe_out.cfFormat == CF_UNICODETEXT && fe_out.ptd == NULL && fe_out.lindex == -1,
                  "GetCanonicalFormatEtc hr=0x%08lx fmt=%u ptd=%p", (unsigned long)hr, fe_out.cfFormat, fe_out.ptd);

            /* M4: IEnumFORMATETC::Next(celt > 1, ..., NULL) -> E_INVALIDARG */
            IEnumFORMATETC *en = NULL;
            hr = IDataObject_EnumFormatEtc(dobj, DATADIR_GET, &en);
            CHECK(hr == S_OK && en != NULL, "EnumFormatEtc hr=0x%08lx", (unsigned long)hr);
            if (en) {
                FORMATETC arr[2];
                CHECK(IEnumFORMATETC_Next(en, 2, arr, NULL) == E_INVALIDARG, "EnumFormatEtc::Next(2, arr, NULL) expected E_INVALIDARG");
                ULONG got = 0;
                CHECK(IEnumFORMATETC_Next(en, 2, arr, &got) == S_OK && got == 2, "EnumFormatEtc::Next(2, arr, &got) got=%lu", (unsigned long)got);
                IEnumFORMATETC_Release(en);
            }
            IDataObject_Release(dobj);
        }
        /* M4: bad chrg pointer probed safely */
        dobj = (IDataObject *)(ULONG_PTR)0xdeadbeef;
        hr = reole->lpVtbl->GetClipboardData(reole, (RE_CharRange *)(ULONG_PTR)0x1000, 1, &dobj);
        CHECK(hr == E_INVALIDARG && dobj == NULL, "GetClipboardData(bad chrg) hr=0x%08lx dobj=%p", (unsigned long)hr, dobj);
        reole->lpVtbl->Release(reole);
    }
    DestroyWindow(hwnd);
}

/* =========================================================================
 * 4. MSI: virtual _Storages table + CFB sub-storage persistence
 * ========================================================================= */

static void test_msi_storages(void)
{
    HMODULE mod = LoadLibraryA("msi.dll");
    CHECK(mod != NULL, "LoadLibrary(msi) failed");
    if (!mod) return;
    typedef UINT (WINAPI *MsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *MsiDatabaseOpenViewA_t)(DWORD, LPCSTR, DWORD *);
    typedef UINT (WINAPI *MsiViewExecute_t)(DWORD, DWORD);
    typedef UINT (WINAPI *MsiViewFetch_t)(DWORD, DWORD *);
    typedef UINT (WINAPI *MsiViewClose_t)(DWORD);
    typedef UINT (WINAPI *MsiViewGetColumnInfo_t)(DWORD, int, DWORD *);
    typedef DWORD (WINAPI *MsiCreateRecord_t)(UINT);
    typedef UINT (WINAPI *MsiRecordSetStringA_t)(DWORD, UINT, LPCSTR);
    typedef UINT (WINAPI *MsiRecordGetStringA_t)(DWORD, UINT, LPSTR, DWORD *);
    typedef UINT (WINAPI *MsiRecordSetStreamA_t)(DWORD, UINT, LPCSTR);
    typedef UINT (WINAPI *MsiRecordReadStream_t)(DWORD, UINT, char *, DWORD *);
    typedef UINT (WINAPI *MsiDatabaseCommit_t)(DWORD);
    typedef int  (WINAPI *MsiDatabaseIsTablePersistentA_t)(DWORD, LPCSTR);
    typedef UINT (WINAPI *MsiCloseHandle_t)(DWORD);

    MsiOpenDatabaseW_t pOpenDb = (MsiOpenDatabaseW_t)(void *)GetProcAddress(mod, "MsiOpenDatabaseW");
    MsiDatabaseOpenViewA_t pOpenView = (MsiDatabaseOpenViewA_t)(void *)GetProcAddress(mod, "MsiDatabaseOpenViewA");
    MsiViewExecute_t pExec = (MsiViewExecute_t)(void *)GetProcAddress(mod, "MsiViewExecute");
    MsiViewFetch_t pFetch = (MsiViewFetch_t)(void *)GetProcAddress(mod, "MsiViewFetch");
    MsiViewClose_t pViewClose = (MsiViewClose_t)(void *)GetProcAddress(mod, "MsiViewClose");
    MsiViewGetColumnInfo_t pColInfo = (MsiViewGetColumnInfo_t)(void *)GetProcAddress(mod, "MsiViewGetColumnInfo");
    MsiCreateRecord_t pCreateRec = (MsiCreateRecord_t)(void *)GetProcAddress(mod, "MsiCreateRecord");
    MsiRecordSetStringA_t pSetStr = (MsiRecordSetStringA_t)(void *)GetProcAddress(mod, "MsiRecordSetStringA");
    MsiRecordGetStringA_t pGetStr = (MsiRecordGetStringA_t)(void *)GetProcAddress(mod, "MsiRecordGetStringA");
    MsiRecordSetStreamA_t pSetStm = (MsiRecordSetStreamA_t)(void *)GetProcAddress(mod, "MsiRecordSetStreamA");
    MsiRecordReadStream_t pReadStm = (MsiRecordReadStream_t)(void *)GetProcAddress(mod, "MsiRecordReadStream");
    MsiDatabaseCommit_t pCommit = (MsiDatabaseCommit_t)(void *)GetProcAddress(mod, "MsiDatabaseCommit");
    MsiDatabaseIsTablePersistentA_t pIsPers = (MsiDatabaseIsTablePersistentA_t)(void *)GetProcAddress(mod, "MsiDatabaseIsTablePersistentA");
    MsiCloseHandle_t pClose = (MsiCloseHandle_t)(void *)GetProcAddress(mod, "MsiCloseHandle");
    if (!pOpenDb || !pOpenView || !pExec || !pFetch || !pViewClose || !pColInfo || !pCreateRec || !pSetStr || !pGetStr || !pSetStm || !pReadStm || !pCommit || !pIsPers || !pClose) {
        CHECK(0, "missing MSI exports");
        return;
    }

    WCHAR tmpdir[MAX_PATH], msipath[MAX_PATH], subw[MAX_PATH];
    char suba[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(msipath, L"%ssec620_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(subw, L"%ssec620_sub_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, subw, -1, suba, MAX_PATH, NULL, NULL);

    IStorage *sub_stg = NULL;
    IStream *sub_stm = NULL;
    HRESULT hr = StgCreateDocfile(subw, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &sub_stg);
    CHECK(hr == S_OK && sub_stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (sub_stg) {
        hr = IStorage_CreateStream(sub_stg, L"storage.bin", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub_stm);
        if (sub_stm) {
            ULONG wr = 0;
            IStream_Write(sub_stm, "stgdata", 8, &wr);
            IStream_Release(sub_stm);
        }
        IStorage_Release(sub_stg);
    }

    DWORD hdb = 0, hv = 0, hr_rec = 0;
    UINT r = pOpenDb(msipath, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
    CHECK(r == ERROR_SUCCESS, "MsiOpenDatabaseW r=%u", r);
    if (r == ERROR_SUCCESS) {
        /* M2: virtual tables report MSICONDITION_NONE (2) */
        CHECK(pIsPers(hdb, "_Storages") == 2, "IsTablePersistent(_Storages)=%d", pIsPers(hdb, "_Storages"));
        CHECK(pIsPers(hdb, "_Streams") == 2, "IsTablePersistent(_Streams)=%d", pIsPers(hdb, "_Streams"));
        CHECK(pIsPers(hdb, "_Tables") == 2, "IsTablePersistent(_Tables)=%d", pIsPers(hdb, "_Tables"));
        CHECK(pIsPers(hdb, "_Columns") == 2, "IsTablePersistent(_Columns)=%d", pIsPers(hdb, "_Columns"));

        r = pOpenView(hdb, "SELECT * FROM `_Storages`", &hv);
        CHECK(r == ERROR_SUCCESS, "OpenView _Storages r=%u", r);
        if (r == ERROR_SUCCESS) {
            DWORD htypes = 0;
            r = pColInfo(hv, 1 /* MSICOLINFO_TYPES */, &htypes);
            CHECK(r == ERROR_SUCCESS, "MsiViewGetColumnInfo r=%u", r);
            if (htypes) {
                char t1[32] = "", t2[32] = "";
                DWORD s1 = sizeof(t1), s2 = sizeof(t2);
                pGetStr(htypes, 1, t1, &s1);
                pGetStr(htypes, 2, t2, &s2);
                CHECK(strcmp(t1, "s62") == 0 && strcmp(t2, "V0") == 0, "col types %s / %s", t1, t2);
                pClose(htypes);
            }
            pClose(hv);
        }

        hr_rec = pCreateRec(2);
        pSetStr(hr_rec, 1, "stgname");
        r = pSetStm(hr_rec, 2, suba);
        CHECK(r == ERROR_SUCCESS, "MsiRecordSetStreamA r=%u", r);
        r = pOpenView(hdb, "INSERT INTO `_Storages` (`Name`, `Data`) VALUES (?, ?)", &hv);
        CHECK(r == ERROR_SUCCESS, "OpenView INSERT _Storages r=%u", r);
        if (r == ERROR_SUCCESS) {
            r = pExec(hv, hr_rec);
            CHECK(r == ERROR_SUCCESS, "Execute INSERT _Storages r=%u", r);
            /* M2: case-insensitive CFB name collision rejected */
            pSetStr(hr_rec, 1, "STGNAME");
            r = pExec(hv, hr_rec);
            CHECK(r != ERROR_SUCCESS, "case-insensitive duplicate _Storages insert unexpectedly succeeded");
            pViewClose(hv);
            pClose(hv);
        }
        pClose(hr_rec);

        r = pOpenView(hdb, "SELECT `Name`, `Data` FROM `_Storages`", &hv);
        CHECK(r == ERROR_SUCCESS, "OpenView SELECT _Storages r=%u", r);
        if (r == ERROR_SUCCESS) {
            r = pExec(hv, 0);
            CHECK(r == ERROR_SUCCESS, "Execute SELECT _Storages r=%u", r);
            DWORD f = 0;
            r = pFetch(hv, &f);
            CHECK(r == ERROR_SUCCESS, "Fetch _Storages r=%u", r);
            if (f) {
                char nm[64] = "", buf[32] = "apple";
                DWORD nsz = sizeof(nm), bsz = sizeof(buf);
                pGetStr(f, 1, nm, &nsz);
                CHECK(strcmp(nm, "stgname") == 0, "storage name=%s", nm);
                /* M2: MsiRecordGetString on Field::STORAGE returns 1804 (ERROR_INVALID_DATATYPE) */
                DWORD str_sz = sizeof(buf);
                UINT gr = pGetStr(f, 2, buf, &str_sz);
                CHECK(gr == 1804 /* ERROR_INVALID_DATATYPE */, "MsiRecordGetString on _Storages.Data r=%u", gr);
                r = pReadStm(f, 2, buf, &bsz);
                CHECK(r == ERROR_INVALID_DATA && bsz == 0 && strcmp(buf, "apple") == 0,
                      "MsiRecordReadStream on _Storages r=%u bsz=%lu buf=%s", r, (unsigned long)bsz, buf);
                pClose(f);
            }
            pViewClose(hv);
            pClose(hv);
        }
        CHECK(pCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit failed");
        pClose(hdb);
    }

    IStorage *stg = NULL, *inner = NULL;
    hr = StgOpenStorage(msipath, NULL, STGM_DIRECT | STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgOpenStorage hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        hr = IStorage_OpenStorage(stg, L"stgname", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &inner);
        CHECK(hr == S_OK && inner != NULL, "IStorage::OpenStorage(stgname) hr=0x%08lx", (unsigned long)hr);
        if (inner) {
            IStream *stm = NULL;
            hr = IStorage_OpenStream(inner, L"storage.bin", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "IStorage::OpenStream hr=0x%08lx", (unsigned long)hr);
            if (stm) {
                char buf[32] = "";
                ULONG rd = 0;
                hr = IStream_Read(stm, buf, sizeof(buf), &rd);
                CHECK(hr == S_OK && rd == 8 && strcmp(buf, "stgdata") == 0, "substream data=%s rd=%lu", buf, (unsigned long)rd);
                IStream_Release(stm);
            }
            IStorage_Release(inner);
        }
        IStorage_Release(stg);
    }
    DeleteFileW(subw);
    DeleteFileW(msipath);
}

/* =========================================================================
 * 5. WMI (wbemprox): Win32_Process GetMethod / ExecMethod
 * ========================================================================= */

static const GUID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID IID_IWbemLocator_t  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

typedef struct W_Loc W_Loc;
typedef struct W_Svc W_Svc;
typedef struct W_Obj W_Obj;
typedef struct W_Qual W_Qual;

typedef struct W_QualVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Qual *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Qual *);
    ULONG   (WINAPI *Release)(W_Qual *);
    HRESULT (WINAPI *Get)(W_Qual *, LPCWSTR, LONG, VARIANT *, LONG *);
} W_QualVtbl;
struct W_Qual { const W_QualVtbl *lpVtbl; };

typedef struct W_ObjVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Obj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Obj *);
    ULONG   (WINAPI *Release)(W_Obj *);
    HRESULT (WINAPI *GetQualifierSet)(W_Obj *, W_Qual **);
    HRESULT (WINAPI *Get)(W_Obj *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *Put)(W_Obj *, LPCWSTR, LONG, VARIANT *, LONG);
    HRESULT (WINAPI *Delete)(W_Obj *, LPCWSTR);
    HRESULT (WINAPI *GetNames)(W_Obj *, LPCWSTR, LONG, VARIANT *, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(W_Obj *, LONG);
    HRESULT (WINAPI *Next)(W_Obj *, LONG, BSTR *, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *EndEnumeration)(W_Obj *);
    HRESULT (WINAPI *GetPropertyQualifierSet)(W_Obj *, LPCWSTR, W_Qual **);
    HRESULT (WINAPI *Clone)(W_Obj *, W_Obj **);
    HRESULT (WINAPI *GetObjectText)(W_Obj *, LONG, BSTR *);
    HRESULT (WINAPI *SpawnDerivedClass)(W_Obj *, LONG, W_Obj **);
    HRESULT (WINAPI *SpawnInstance)(W_Obj *, LONG, W_Obj **);
    HRESULT (WINAPI *CompareTo)(W_Obj *, LONG, W_Obj *);
    HRESULT (WINAPI *GetPropertyOrigin)(W_Obj *, LPCWSTR, BSTR *);
    HRESULT (WINAPI *InheritsFrom)(W_Obj *, LPCWSTR);
    HRESULT (WINAPI *GetMethod)(W_Obj *, LPCWSTR, LONG, W_Obj **, W_Obj **);
} W_ObjVtbl;
struct W_Obj { const W_ObjVtbl *lpVtbl; };

typedef struct W_SvcVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Svc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Svc *);
    ULONG   (WINAPI *Release)(W_Svc *);
    HRESULT (WINAPI *OpenNamespace)(W_Svc *, BSTR, LONG, void *, W_Svc **, void **);
    HRESULT (WINAPI *CancelAsyncCall)(W_Svc *, void *);
    HRESULT (WINAPI *QueryObjectSink)(W_Svc *, LONG, void **);
    HRESULT (WINAPI *GetObject)(W_Svc *, BSTR, LONG, void *, W_Obj **, void **);
    HRESULT (WINAPI *GetObjectAsync)(W_Svc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *PutClass)(W_Svc *, W_Obj *, LONG, void *, void **);
    HRESULT (WINAPI *PutClassAsync)(W_Svc *, W_Obj *, LONG, void *, void *);
    HRESULT (WINAPI *DeleteClass)(W_Svc *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *DeleteClassAsync)(W_Svc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *CreateClassEnum)(W_Svc *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *CreateClassEnumAsync)(W_Svc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *PutInstance)(W_Svc *, W_Obj *, LONG, void *, void **);
    HRESULT (WINAPI *PutInstanceAsync)(W_Svc *, W_Obj *, LONG, void *, void *);
    HRESULT (WINAPI *DeleteInstance)(W_Svc *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *DeleteInstanceAsync)(W_Svc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *CreateInstanceEnum)(W_Svc *, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *CreateInstanceEnumAsync)(W_Svc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecQuery)(W_Svc *, BSTR, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *ExecQueryAsync)(W_Svc *, BSTR, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecNotificationQuery)(W_Svc *, BSTR, BSTR, LONG, void *, void **);
    HRESULT (WINAPI *ExecNotificationQueryAsync)(W_Svc *, BSTR, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecMethod)(W_Svc *, BSTR, BSTR, LONG, void *, W_Obj *, W_Obj **, void **);
} W_SvcVtbl;
struct W_Svc { const W_SvcVtbl *lpVtbl; };

typedef struct W_LocVtbl {
    HRESULT (WINAPI *QueryInterface)(W_Loc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Loc *);
    ULONG   (WINAPI *Release)(W_Loc *);
    HRESULT (WINAPI *ConnectServer)(W_Loc *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, W_Svc **);
} W_LocVtbl;
struct W_Loc { const W_LocVtbl *lpVtbl; };

static void test_wmi_methods(void)
{
    W_Loc *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    W_Svc *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR cls = SysAllocString(L"Win32_Process");
        W_Obj *proc = NULL;
        hr = svc->lpVtbl->GetObject(svc, cls, 0, NULL, &proc, NULL);
        CHECK(hr == S_OK && proc != NULL, "GetObject(Win32_Process) hr=0x%08lx", (unsigned long)hr);
        if (proc) {
            W_Obj *in = (W_Obj *)(ULONG_PTR)0xdeadbeef, *out = (W_Obj *)(ULONG_PTR)0xdeadbeef;
            hr = proc->lpVtbl->GetMethod(proc, L"unknown", 0, &in, &out);
            CHECK(hr == (HRESULT)0x80041002 /* WBEM_E_NOT_FOUND */ && !in && !out, "GetMethod(unknown) hr=0x%08lx", (unsigned long)hr);

            hr = proc->lpVtbl->GetMethod(proc, L"", 0, &in, &out);
            CHECK(hr == (HRESULT)0x80041008 /* WBEM_E_INVALID_PARAMETER */, "GetMethod(empty) hr=0x%08lx", (unsigned long)hr);

            hr = proc->lpVtbl->GetMethod(proc, L"Create", 0, &in, &out);
            CHECK(hr == S_OK && in != NULL && out != NULL, "GetMethod(Create) hr=0x%08lx", (unsigned long)hr);
            if (in) {
                W_Obj *params = NULL, *res = NULL;
                hr = in->lpVtbl->SpawnInstance(in, 0, &params);
                CHECK(hr == S_OK && params != NULL, "SpawnInstance(Create) hr=0x%08lx", (unsigned long)hr);
                if (params) {
                    BSTR m = SysAllocString(L"Create");
                    hr = svc->lpVtbl->ExecMethod(svc, cls, m, 0, NULL, params, &res, NULL);
                    SysFreeString(m);
                    CHECK(hr == S_OK && res != NULL, "ExecMethod(Create empty) hr=0x%08lx", (unsigned long)hr);
                    if (res) {
                        VARIANT rv; VariantInit(&rv);
                        hr = res->lpVtbl->Get(res, L"ReturnValue", 0, &rv, NULL, NULL);
                        CHECK(hr == S_OK && V_VT(&rv) == VT_I4 && V_I4(&rv) == 21, "Create empty rv=%ld", (long)V_I4(&rv));
                        VariantClear(&rv);
                        res->lpVtbl->Release(res);
                    }
                    params->lpVtbl->Release(params);
                }
                in->lpVtbl->Release(in);
            }
            if (out) out->lpVtbl->Release(out);

            in = (W_Obj *)(ULONG_PTR)0xdeadbeef;
            hr = proc->lpVtbl->GetMethod(proc, L"getowner", 0, &in, NULL);
            CHECK(hr == S_OK && in == NULL, "GetMethod(getowner) hr=0x%08lx in=%p", (unsigned long)hr, in);

            WCHAR pbuf[128];
            wsprintfW(pbuf, L"Win32_Process.Handle=\"%lu\"", (unsigned long)GetCurrentProcessId());
            BSTR inst = SysAllocString(pbuf);
            BSTR m_owner = SysAllocString(L"GetOwner");
            W_Obj *res = NULL;
            hr = svc->lpVtbl->ExecMethod(svc, inst, m_owner, 0, NULL, NULL, &res, NULL);
            CHECK(hr == S_OK && res != NULL, "ExecMethod(GetOwner) hr=0x%08lx", (unsigned long)hr);
            if (res) {
                VARIANT rv; VariantInit(&rv);
                res->lpVtbl->Get(res, L"ReturnValue", 0, &rv, NULL, NULL);
                CHECK(V_VT(&rv) == VT_I4 && V_I4(&rv) == 0, "GetOwner rv=%ld", (long)V_I4(&rv));
                VariantClear(&rv);
                W_Qual *q = NULL;
                hr = res->lpVtbl->GetPropertyQualifierSet(res, L"User", &q);
                CHECK(hr == S_OK && q != NULL, "GetPropertyQualifierSet(User) hr=0x%08lx", (unsigned long)hr);
                if (q) {
                    VARIANT idv; LONG fl = 0; VariantInit(&idv);
                    hr = q->lpVtbl->Get(q, L"ID", 0, &idv, &fl);
                    CHECK(hr == S_OK && V_VT(&idv) == VT_I4 && V_I4(&idv) == 0, "User ID qual hr=0x%08lx", (unsigned long)hr);
                    VariantClear(&idv);
                    q->lpVtbl->Release(q);
                }
                res->lpVtbl->Release(res);
            }
            SysFreeString(m_owner);

            BSTR m_sid = SysAllocString(L"GetOwnerSid");
            res = NULL;
            hr = svc->lpVtbl->ExecMethod(svc, inst, m_sid, 0, NULL, NULL, &res, NULL);
            CHECK(hr == S_OK && res != NULL, "ExecMethod(GetOwnerSid) hr=0x%08lx", (unsigned long)hr);
            if (res) {
                VARIANT sv; VariantInit(&sv);
                hr = res->lpVtbl->Get(res, L"Sid", 0, &sv, NULL, NULL);
                CHECK(hr == S_OK && V_VT(&sv) == VT_BSTR && V_BSTR(&sv) && V_BSTR(&sv)[0] == L'S', "GetOwnerSid bad sid");
                VariantClear(&sv);
                res->lpVtbl->Release(res);
            }
            SysFreeString(m_sid);

            /* M3: GetMethod on instance -> WBEM_E_ILLEGAL_OPERATION; instance methods on class path rejected */
            W_Obj *inst_obj = NULL;
            hr = svc->lpVtbl->GetObject(svc, inst, 0, NULL, &inst_obj, NULL);
            CHECK(hr == S_OK && inst_obj != NULL, "GetObject(instance) hr=0x%08lx", (unsigned long)hr);
            if (inst_obj) {
                in = NULL; out = NULL;
                hr = inst_obj->lpVtbl->GetMethod(inst_obj, L"Create", 0, &in, &out);
                CHECK(hr == (HRESULT)0x8004101E /* WBEM_E_ILLEGAL_OPERATION */, "instance GetMethod hr=0x%08lx", (unsigned long)hr);
                inst_obj->lpVtbl->Release(inst_obj);
            }
            BSTR m_bad_own = SysAllocString(L"GetOwner");
            res = NULL;
            hr = svc->lpVtbl->ExecMethod(svc, cls, m_bad_own, 0, NULL, NULL, &res, NULL);
            CHECK(hr == (HRESULT)0x8004102E /* WBEM_E_INVALID_METHOD */ && !res, "ExecMethod(class, GetOwner) hr=0x%08lx", (unsigned long)hr);
            SysFreeString(m_bad_own);
            hr = proc->lpVtbl->GetMethod(proc, (LPCWSTR)(ULONG_PTR)0x1000, 0, &in, &out);
            CHECK(hr == (HRESULT)0x80041008 /* WBEM_E_INVALID_PARAMETER */, "GetMethod(bad ptr) hr=0x%08lx", (unsigned long)hr);

            SysFreeString(inst);
            proc->lpVtbl->Release(proc);
        }
        SysFreeString(cls);
        svc->lpVtbl->Release(svc);
    }
    loc->lpVtbl->Release(loc);
}

/* =========================================================================
 * 6. Clipboard: cross-process sharing (CF_TEXT, registered, METAFILEPICT, EMF, PALETTE)
 * ========================================================================= */

static int run_clip_child(void)
{
    UINT fmt = RegisterClipboardFormatA("sec_crash_620_fmt");
    /* M1: GetClipboardSequenceNumber syncs cross-process SHM clipboard */
    CHECK(GetClipboardSequenceNumber() > 0, "child GetClipboardSequenceNumber() == 0");
    CHECK(OpenClipboard(NULL), "child OpenClipboard failed");
    HANDLE h = GetClipboardData(CF_TEXT);
    CHECK(h != NULL && !(GlobalFlags(h) & GMEM_MOVEABLE), "child CF_TEXT fixed check failed h=%p", h);
    if (h) {
        const char *p = (const char *)GlobalLock(h);
        CHECK(p != NULL && strcmp(p, "hello_620") == 0, "child CF_TEXT data mismatch");
        GlobalUnlock(h);
    }
    h = GetClipboardData(fmt);
    CHECK(h != NULL && !(GlobalFlags(h) & GMEM_MOVEABLE), "child reg fmt check failed h=%p", h);
    if (h) {
        const char *p = (const char *)GlobalLock(h);
        CHECK(p != NULL && strcmp(p, "hello_620") == 0, "child reg fmt data mismatch");
        GlobalUnlock(h);
    }
    h = GetClipboardData(CF_METAFILEPICT);
    CHECK(h != NULL && !(GlobalFlags(h) & GMEM_MOVEABLE), "child CF_METAFILEPICT fixed check failed");
    if (h) {
        METAFILEPICT *mp = (METAFILEPICT *)h;
        CHECK(GetObjectType(mp->hMF) == OBJ_METAFILE, "child CF_METAFILEPICT hMF=%p", mp->hMF);
    }
    h = GetClipboardData(CF_ENHMETAFILE);
    CHECK(h != NULL && GetObjectType(h) == OBJ_ENHMETAFILE, "child CF_ENHMETAFILE h=%p", h);
    h = GetClipboardData(CF_PALETTE);
    CHECK(h != NULL && GetObjectType(h) == OBJ_PAL, "child CF_PALETTE h=%p", h);
    if (h) {
        PALETTEENTRY pe;
        memset(&pe, 0, sizeof(pe));
        CHECK(GetPaletteEntries((HPALETTE)h, 0, 1, &pe) == 1 && pe.peRed == 0x12 && pe.peGreen == 0x34 && pe.peBlue == 0x56,
              "child palette entry mismatch");
    }
    CloseClipboard();
    return g_fail ? 1 : 0;
}

static void test_clipboard_xproc(void)
{
    UINT fmt = RegisterClipboardFormatA("sec_crash_620_fmt");
    HWND owner = CreateWindowExA(0, "STATIC", "", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(OpenClipboard(owner), "parent OpenClipboard failed");
    EmptyClipboard();

    HGLOBAL g1 = GlobalAlloc(GMEM_MOVEABLE, 10);
    memcpy(GlobalLock(g1), "hello_620", 10); GlobalUnlock(g1);
    SetClipboardData(CF_TEXT, g1);

    HGLOBAL g2 = GlobalAlloc(GMEM_MOVEABLE, 10);
    memcpy(GlobalLock(g2), "hello_620", 10); GlobalUnlock(g2);
    SetClipboardData(fmt, g2);

    HDC mdc = CreateMetaFileA(NULL);
    MoveToEx(mdc, 0, 0, NULL); LineTo(mdc, 5, 5);
    HMETAFILE hmf = CloseMetaFile(mdc);
    HGLOBAL gmp = GlobalAlloc(GMEM_MOVEABLE, sizeof(METAFILEPICT));
    METAFILEPICT *mp = (METAFILEPICT *)GlobalLock(gmp);
    mp->mm = MM_ANISOTROPIC; mp->xExt = 10; mp->yExt = 10; mp->hMF = hmf;
    GlobalUnlock(gmp);
    SetClipboardData(CF_METAFILEPICT, gmp);

    HDC edc = CreateEnhMetaFileA(NULL, NULL, NULL, NULL);
    MoveToEx(edc, 0, 0, NULL); LineTo(edc, 5, 5);
    HENHMETAFILE hemf = CloseEnhMetaFile(edc);
    SetClipboardData(CF_ENHMETAFILE, hemf);

    LOGPALETTE lp;
    lp.palVersion = 0x0300; lp.palNumEntries = 1;
    lp.palPalEntry[0].peRed = 0x12; lp.palPalEntry[0].peGreen = 0x34; lp.palPalEntry[0].peBlue = 0x56; lp.palPalEntry[0].peFlags = 0;
    SetClipboardData(CF_PALETTE, CreatePalette(&lp));
    CloseClipboard();

    /* H2: same-process CloseClipboard must NOT self-import SHM and wipe clip_owner */
    CHECK(IsClipboardFormatAvailable(CF_TEXT), "parent CF_TEXT lost after CloseClipboard");
    CHECK(GetClipboardOwner() == owner, "parent clip_owner wiped after CloseClipboard (%p vs %p)", GetClipboardOwner(), owner);

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" clip_child", exe);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(clip_child) failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "clip_child exited with %lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (owner) DestroyWindow(owner);
}

/* =========================================================================
 * 7 & 8. WebServices: SOAP 1.1 WS_FAULT_TYPE + xmlns attr->ns
 * ========================================================================= */

typedef struct WS_XML_STRING_t { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_t;
typedef struct WS_STRING_t { ULONG length; WCHAR *chars; } WS_STRING_t;
typedef struct WS_XML_TEXT_t { int textType; } WS_XML_TEXT_t;
typedef struct WS_XML_UTF8_TEXT_t { WS_XML_TEXT_t text; WS_XML_STRING_t value; } WS_XML_UTF8_TEXT_t;
typedef struct WS_XML_ATTRIBUTE_t {
    BYTE singleQuote, isXmlNs;
    WS_XML_STRING_t *prefix, *localName, *ns;
    WS_XML_TEXT_t *value;
} WS_XML_ATTRIBUTE_t;
typedef struct WS_XML_NODE_t { int nodeType; } WS_XML_NODE_t;
typedef struct WS_XML_ELEMENT_NODE_t {
    WS_XML_NODE_t node;
    WS_XML_STRING_t *prefix, *localName, *ns;
    ULONG attributeCount;
    WS_XML_ATTRIBUTE_t **attributes;
    BOOL isEmpty;
} WS_XML_ELEMENT_NODE_t;
typedef struct WS_XML_READER_TEXT_ENCODING_t { int encodingType; int charSet; } WS_XML_READER_TEXT_ENCODING_t;
typedef struct WS_XML_READER_BUFFER_INPUT_t { int inputType; void *encodedData; ULONG encodedDataSize; } WS_XML_READER_BUFFER_INPUT_t;
typedef struct WS_ELEMENT_DESCRIPTION_t { WS_XML_STRING_t *elementLocalName, *elementNs; int type; void *typeDescription; } WS_ELEMENT_DESCRIPTION_t;
typedef struct WS_XML_QNAME_t { WS_XML_STRING_t localName, ns; } WS_XML_QNAME_t;
typedef struct WS_FAULT_CODE_t { WS_XML_QNAME_t value; struct WS_FAULT_CODE_t *subCode; } WS_FAULT_CODE_t;
typedef struct WS_FAULT_REASON_t { WS_STRING_t text, lang; } WS_FAULT_REASON_t;
typedef struct WS_FAULT_t {
    WS_FAULT_CODE_t *code; WS_FAULT_REASON_t *reasons; ULONG reasonCount;
    WS_STRING_t actor, node; void *detail;
} WS_FAULT_t;

static void test_webservices(void)
{
    HMODULE mod = LoadLibraryA("webservices.dll");
    CHECK(mod != NULL, "LoadLibrary(webservices) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *WsCreateReader_t)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *WsFreeReader_t)(void *);
    typedef HRESULT (WINAPI *WsSetInput_t)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsReadToStartElement_t)(void *, const WS_XML_STRING_t *, const WS_XML_STRING_t *, BOOL *, void *);
    typedef HRESULT (WINAPI *WsGetReaderNode_t)(void *, const WS_XML_NODE_t **, void *);
    typedef HRESULT (WINAPI *WsCreateHeap_t)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef void    (WINAPI *WsFreeHeap_t)(void *);
    typedef HRESULT (WINAPI *WsCreateMessage_t)(int, int, const void *, ULONG, void **, void *);
    typedef void    (WINAPI *WsFreeMessage_t)(void *);
    typedef HRESULT (WINAPI *WsReadEnvelopeStart_t)(void *, void *, void *, void *, void *);
    typedef HRESULT (WINAPI *WsReadBody_t)(void *, const WS_ELEMENT_DESCRIPTION_t *, int, void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsReadEnvelopeEnd_t)(void *, void *);

    WsCreateReader_t pCreateReader = (WsCreateReader_t)(void *)GetProcAddress(mod, "WsCreateReader");
    WsFreeReader_t pFreeReader = (WsFreeReader_t)(void *)GetProcAddress(mod, "WsFreeReader");
    WsSetInput_t pSetInput = (WsSetInput_t)(void *)GetProcAddress(mod, "WsSetInput");
    WsReadToStartElement_t pReadToStart = (WsReadToStartElement_t)(void *)GetProcAddress(mod, "WsReadToStartElement");
    WsGetReaderNode_t pGetNode = (WsGetReaderNode_t)(void *)GetProcAddress(mod, "WsGetReaderNode");
    WsCreateHeap_t pCreateHeap = (WsCreateHeap_t)(void *)GetProcAddress(mod, "WsCreateHeap");
    WsFreeHeap_t pFreeHeap = (WsFreeHeap_t)(void *)GetProcAddress(mod, "WsFreeHeap");
    WsCreateMessage_t pCreateMsg = (WsCreateMessage_t)(void *)GetProcAddress(mod, "WsCreateMessage");
    WsFreeMessage_t pFreeMsg = (WsFreeMessage_t)(void *)GetProcAddress(mod, "WsFreeMessage");
    WsReadEnvelopeStart_t pReadEnvStart = (WsReadEnvelopeStart_t)(void *)GetProcAddress(mod, "WsReadEnvelopeStart");
    WsReadBody_t pReadBody = (WsReadBody_t)(void *)GetProcAddress(mod, "WsReadBody");
    WsReadEnvelopeEnd_t pReadEnvEnd = (WsReadEnvelopeEnd_t)(void *)GetProcAddress(mod, "WsReadEnvelopeEnd");
    if (!pCreateReader || !pFreeReader || !pSetInput || !pReadToStart || !pGetNode || !pCreateHeap || !pFreeHeap || !pCreateMsg || !pFreeMsg || !pReadEnvStart || !pReadBody || !pReadEnvEnd) {
        CHECK(0, "missing webservices exports");
        return;
    }

    void *reader = NULL, *heap = NULL;
    CHECK(pCreateReader(NULL, 0, &reader, NULL) == S_OK && reader, "WsCreateReader failed");
    CHECK(pCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap, "WsCreateHeap failed");
    if (!reader || !heap) return;

    /* 8. xmlns attribute exposes namespace URI in attr->ns and empty UTF-8 text in attr->value */
    const char *xml = "<t xmlns:prefix='ns'></t>";
    WS_XML_READER_TEXT_ENCODING_t enc = { 1 /* TEXT */, 1 /* UTF8 */ };
    WS_XML_READER_BUFFER_INPUT_t inp = { 1 /* BUFFER */, (void *)xml, (ULONG)strlen(xml) };
    CHECK(pSetInput(reader, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput(xmlns) failed");
    CHECK(pReadToStart(reader, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement failed");
    const WS_XML_NODE_t *node = NULL;
    CHECK(pGetNode(reader, &node, NULL) == S_OK && node != NULL, "WsGetReaderNode failed");
    if (node) {
        const WS_XML_ELEMENT_NODE_t *el = (const WS_XML_ELEMENT_NODE_t *)node;
        CHECK(el->ns != NULL && el->ns->length == 0 && el->ns->bytes != NULL, "elem->ns->bytes NULL");
        CHECK(el->attributeCount == 1 && el->attributes != NULL, "attr count=%lu", (unsigned long)el->attributeCount);
        if (el->attributeCount == 1 && el->attributes) {
            WS_XML_ATTRIBUTE_t *a = el->attributes[0];
            CHECK(a->isXmlNs == 1 && a->singleQuote == 1, "xmlns flags mismatch");
            CHECK(a->ns != NULL && a->ns->length == 2 && a->ns->bytes != NULL && memcmp(a->ns->bytes, "ns", 2) == 0,
                  "xmlns attr->ns mismatch len=%lu bytes=%p", a->ns ? (unsigned long)a->ns->length : 0ul, a->ns ? (void *)a->ns->bytes : NULL);
            WS_XML_UTF8_TEXT_t *txt = (WS_XML_UTF8_TEXT_t *)a->value;
            CHECK(txt != NULL && txt->text.textType == 1 /* UTF8 */ && txt->value.length == 0 && txt->value.bytes == NULL,
                  "xmlns attr->value mismatch");
        }
    }

    /* 7. SOAP 1.1 WsReadBody with WS_FAULT_TYPE and NULL typeDescription */
    const char *faultxml =
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>bad req</faultstring></s:Fault></s:Body>"
        "</s:Envelope>";
    void *msg = NULL;
    CHECK(pCreateMsg(1 /* SOAP_1_1 */, 2 /* ADDR_0_9 */, NULL, 0, &msg, NULL) == S_OK && msg, "WsCreateMessage failed");
    if (msg) {
        inp.encodedData = (void *)faultxml; inp.encodedDataSize = (ULONG)strlen(faultxml);
        CHECK(pSetInput(reader, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput(fault) failed");
        CHECK(pReadEnvStart(msg, reader, NULL, NULL, NULL) == S_OK, "WsReadEnvelopeStart failed");
        WS_ELEMENT_DESCRIPTION_t fdesc = { NULL, NULL, 29 /* WS_FAULT_TYPE */, NULL };
        WS_FAULT_t fault;
        memset(&fault, 0, sizeof(fault));
        HRESULT hr = pReadBody(msg, &fdesc, 1 /* WS_READ_REQUIRED_VALUE */, heap, &fault, sizeof(fault), NULL);
        CHECK(hr == S_OK && fault.code != NULL, "WsReadBody(SOAP 1.1 fault) hr=0x%08lx code=%p", (unsigned long)hr, (void *)fault.code);
        if (fault.code) {
            CHECK(fault.code->value.localName.length == 6 && memcmp(fault.code->value.localName.bytes, "Client", 6) == 0, "faultcode mismatch");
        }
        CHECK(fault.reasonCount == 1 && fault.reasons != NULL && fault.reasons[0].text.length == 7, "faultstring mismatch");
        pReadEnvEnd(msg, NULL);
        pFreeMsg(msg);
    }

    /* Invalid SOAP 1.1 fault missing <faultcode> -> WS_E_INVALID_FORMAT (0x803D0000) */
    const char *badfault =
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<s:Body><s:Fault><faultstring>no code</faultstring></s:Fault></s:Body>"
        "</s:Envelope>";
    msg = NULL;
    if (pCreateMsg(1, 2, NULL, 0, &msg, NULL) == S_OK && msg) {
        inp.encodedData = (void *)badfault; inp.encodedDataSize = (ULONG)strlen(badfault);
        pSetInput(reader, &enc, &inp, NULL, 0, NULL);
        pReadEnvStart(msg, reader, NULL, NULL, NULL);
        WS_ELEMENT_DESCRIPTION_t fdesc = { NULL, NULL, 29 /* WS_FAULT_TYPE */, NULL };
        WS_FAULT_t fault;
        memset(&fault, 0, sizeof(fault));
        HRESULT hr = pReadBody(msg, &fdesc, 1, heap, &fault, sizeof(fault), NULL);
        CHECK(hr == (HRESULT)0x803D0000 /* WS_E_INVALID_FORMAT */, "bad fault hr=0x%08lx", (unsigned long)hr);
        pFreeMsg(msg);
    }

    pFreeReader(reader);
    pFreeHeap(heap);
}

/* =========================================================================
 * 9. OLE32: cross-apartment unmarshaled proxy exposes IClientSecurity/IMarshal/IMultiQI
 * ========================================================================= */

static LONG g_cf_refs = 0;
static HRESULT WINAPI tcf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = iface;
        IClassFactory_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcf_addref(IClassFactory *iface) { (void)iface; return (ULONG)InterlockedIncrement(&g_cf_refs); }
static ULONG WINAPI tcf_release(IClassFactory *iface) { (void)iface; return (ULONG)InterlockedDecrement(&g_cf_refs); }
static HRESULT WINAPI tcf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface; (void)outer; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI tcf_lock(IClassFactory *iface, BOOL lock) { (void)iface; (void)lock; return S_OK; }
static const IClassFactoryVtbl tcf_vtbl = { tcf_qi, tcf_addref, tcf_release, tcf_create, tcf_lock };
static IClassFactory g_tcf = { (IClassFactoryVtbl *)&tcf_vtbl };

typedef struct HostArg { IStream *stm; HANDLE ready, done; } HostArg;
static DWORD WINAPI host_sta_thread(LPVOID p)
{
    HostArg *a = (HostArg *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT hr = CoMarshalInterface(a->stm, &IID_IClassFactory, (IUnknown *)&g_tcf, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK, "CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
    SetEvent(a->ready);
    DWORD idx;   /* an STA whose object is called has to pump: on Windows the calls below hang otherwise */
    hr = CoWaitForMultipleHandles(0, 15000, 1, &a->done, &idx);
    CHECK(hr == S_OK, "CoWaitForMultipleHandles hr=0x%08lx", (unsigned long)hr);
    CoUninitialize();
    return 0;
}

static void test_ole32_proxy(void)
{
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal failed");
    if (!stm) return;
    g_cf_refs = 0;
    HostArg arg = { stm, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, host_sta_thread, &arg, 0, NULL);
    WaitForSingleObject(arg.ready, 10000);

    LARGE_INTEGER zero; zero.QuadPart = 0;
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    IClassFactory *proxy = NULL;
    HRESULT hr = CoUnmarshalInterface(stm, &IID_IClassFactory, (void **)&proxy);
    IStream_Release(stm);
    CHECK(hr == S_OK && proxy != NULL, "CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
    if (proxy) {
        IUnknown *u = NULL; IMarshal *mar = NULL; IClientSecurity *cs = NULL; IMultiQI *mqi = NULL;
        CHECK(IClassFactory_QueryInterface(proxy, &IID_IUnknown, (void **)&u) == S_OK && u, "QI IUnknown");
        CHECK(IClassFactory_QueryInterface(proxy, &IID_IMarshal, (void **)&mar) == S_OK && mar, "QI IMarshal");
        CHECK(IClassFactory_QueryInterface(proxy, &IID_IClientSecurity, (void **)&cs) == S_OK && cs, "QI IClientSecurity");
        CHECK(IClassFactory_QueryInterface(proxy, &IID_IMultiQI, (void **)&mqi) == S_OK && mqi, "QI IMultiQI");
        if (cs) {
            DWORD authn = 0, authz = 0, level = 0, imp = 0, caps = 0;
            OLECHAR *princ = NULL;
            void *authinfo = NULL;
            CHECK(IClientSecurity_QueryBlanket(cs, (IUnknown *)proxy, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK, "QueryBlanket(all NULL)");
            CHECK(IClientSecurity_QueryBlanket(cs, (IUnknown *)mar, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_NOINTERFACE, "QueryBlanket(local IMarshal)");
            CHECK(IClientSecurity_QueryBlanket(cs, (IUnknown *)&g_tcf, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG, "QueryBlanket(unrelated ptr)");
            CHECK(IClientSecurity_QueryBlanket(cs, (IUnknown *)proxy, &authn, &authz, &princ, &level, &imp, &authinfo, &caps) == S_OK, "QueryBlanket(proxy)");
            CHECK(IClientSecurity_SetBlanket(cs, (IUnknown *)proxy, authn, authz, (OLECHAR *)L"sec620_princ", level, RPC_C_IMP_LEVEL_IMPERSONATE, authinfo, caps) == S_OK, "SetBlanket(proxy)");
            CHECK(IClientSecurity_SetBlanket(cs, (IUnknown *)mar, authn, authz, princ, level, imp, authinfo, caps) == E_NOINTERFACE, "SetBlanket(local IMarshal)");
            CHECK(IClientSecurity_SetBlanket(cs, (IUnknown *)proxy, 0xdeadbeef, authz, princ, level, imp, authinfo, caps) == E_INVALIDARG, "SetBlanket(0xdeadbeef)");
            /* H3: bad pServerPrincName probed safely */
            CHECK(IClientSecurity_SetBlanket(cs, (IUnknown *)proxy, authn, authz, (OLECHAR *)(ULONG_PTR)0x1000, level, imp, authinfo, caps) == E_INVALIDARG, "SetBlanket(bad princ ptr)");
            /* L3: CopyProxy preserves blanket settings */
            IUnknown *copy = NULL;
            CHECK(IClientSecurity_CopyProxy(cs, (IUnknown *)proxy, &copy) == S_OK && copy != NULL, "CopyProxy(proxy)");
            if (copy) {
                IClientSecurity *cs2 = NULL;
                if (IUnknown_QueryInterface(copy, &IID_IClientSecurity, (void **)&cs2) == S_OK && cs2) {
                    OLECHAR *princ2 = NULL;
                    CHECK(IClientSecurity_QueryBlanket(cs2, copy, NULL, NULL, &princ2, NULL, NULL, NULL, NULL) == S_OK &&
                          princ2 && lstrcmpW(princ2, L"sec620_princ") == 0, "CopyProxy blanket princ mismatch");
                    CoTaskMemFree(princ2);
                    IClientSecurity_Release(cs2);
                }
                IUnknown_Release(copy);
            }
            CoTaskMemFree(princ);
        }
        if (mqi) {
            /* H3: unprobed pMQIs array rejected safely */
            CHECK(IMultiQI_QueryMultipleInterfaces(mqi, 1, (MULTI_QI *)(ULONG_PTR)0x1000) == E_INVALIDARG, "IMultiQI bad pMQIs ptr");
        }
        /* H3: re-marshaling proxy forwards real target; CoDisconnectObject in another apartment than the object's changes
         * nothing (Windows 11 10.0.26100: sweep269 discon.object_in_STA.client_in_STA.the_client_disconnects.*) */
        IStream *stm2 = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm2) == S_OK && stm2) {
            CHECK(CoMarshalInterface(stm2, &IID_IClassFactory, (IUnknown *)proxy, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "re-marshal proxy");
            CHECK(CoDisconnectObject((IUnknown *)&g_tcf, 0) == S_OK, "CoDisconnectObject(real target)");
            IStream_Seek(stm2, zero, STREAM_SEEK_SET, NULL);
            IClassFactory *p2 = NULL;
            hr = CoUnmarshalInterface(stm2, &IID_IClassFactory, (void **)&p2);
            CHECK(hr == S_OK && p2 && p2 != (IClassFactory *)&g_tcf, "re-marshaled proxy: hr=0x%08lx p2=%p", (unsigned long)hr, (void *)p2);
            if (p2) {
                CHECK(IClassFactory_LockServer(p2, FALSE) == S_OK, "LockServer through the re-marshaled proxy");
                IClassFactory_Release(p2);
            }
            IStream_Release(stm2);
        }
        /* H1: lazy IUnknown -> IClassFactory QI keeps target immutable and refcounts balanced */
        void *pv = NULL;
        CHECK(IClassFactory_CreateInstance(proxy, NULL, &IID_IUnknown, &pv) == E_NOINTERFACE, "CreateInstance delegation");
        if (mqi) IMultiQI_Release(mqi);
        if (cs) IClientSecurity_Release(cs);
        if (mar) IMarshal_Release(mar);
        if (u) IUnknown_Release(u);
        IClassFactory_Release(proxy);
    }
    CHECK(g_cf_refs == 0, "server refcount leaked: %ld", (long)g_cf_refs);
    SetEvent(arg.done);
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    CloseHandle(arg.ready);
    CloseHandle(arg.done);

    /* H1: unmarshal as IID_IUnknown first, then lazily QI IID_IClassFactory */
    IStream *stm_u = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm_u) == S_OK && stm_u) {
        HostArg arg2 = { stm_u, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL) };
        HANDLE th2 = CreateThread(NULL, 0, host_sta_thread, &arg2, 0, NULL);
        WaitForSingleObject(arg2.ready, 10000);
        IStream_Seek(stm_u, zero, STREAM_SEEK_SET, NULL);
        IUnknown *pu = NULL;
        hr = CoUnmarshalInterface(stm_u, &IID_IUnknown, (void **)&pu);
        IStream_Release(stm_u);
        CHECK(hr == S_OK && pu != NULL, "CoUnmarshalInterface(IUnknown) hr=0x%08lx", (unsigned long)hr);
        if (pu) {
            IClassFactory *pcf = NULL;
            CHECK(IUnknown_QueryInterface(pu, &IID_IClassFactory, (void **)&pcf) == S_OK && pcf != NULL, "lazy QI IClassFactory");
            if (pcf) {
                CHECK(IClassFactory_LockServer(pcf, FALSE) == S_OK, "lazy cf_target LockServer");
                IClassFactory_Release(pcf);
            }
            IUnknown_Release(pu);
        }
        CHECK(g_cf_refs == 0, "lazy cf_target refcount leaked: %ld", (long)g_cf_refs);
        SetEvent(arg2.done);
        WaitForSingleObject(th2, 10000);
        CloseHandle(th2);
        CloseHandle(arg2.ready);
        CloseHandle(arg2.done);
    }
}

/* =========================================================================
 * 10, 11, 12. GDI+: write-only GdipGetDC, indexed CloneBitmapArea, EMF in WmfFile, zero *out
 * ========================================================================= */

typedef struct GP_StartupInput { UINT32 ver; void *cb; BOOL no_bg, no_ext; } GP_StartupInput;

static void test_gdiplus(void)
{
    HMODULE mod = LoadLibraryA("gdiplus.dll");
    CHECK(mod != NULL, "LoadLibrary(gdiplus) failed");
    if (!mod) return;
    typedef int (WINAPI *GdiplusStartup_t)(ULONG_PTR *, const GP_StartupInput *, void *);
    typedef void (WINAPI *GdiplusShutdown_t)(ULONG_PTR);
    typedef int (WINAPI *GdipCreateBitmapFromScan0_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *GdipGetImageGraphicsContext_t)(void *, void **);
    typedef int (WINAPI *GdipGraphicsClear_t)(void *, DWORD);
    typedef int (WINAPI *GdipGetDC_t)(void *, HDC *);
    typedef int (WINAPI *GdipReleaseDC_t)(void *, HDC);
    typedef int (WINAPI *GdipDeleteGraphics_t)(void *);
    typedef int (WINAPI *GdipCloneBitmapAreaI_t)(INT, INT, INT, INT, INT, void *, void **);
    typedef int (WINAPI *GdipBitmapGetPixel_t)(void *, INT, INT, DWORD *);
    typedef int (WINAPI *GdipDisposeImage_t)(void *);
    typedef int (WINAPI *GdipCreateMetafileFromWmfFile_t)(const WCHAR *, const void *, void **);

    GdiplusStartup_t pStart = (GdiplusStartup_t)(void *)GetProcAddress(mod, "GdiplusStartup");
    GdiplusShutdown_t pStop = (GdiplusShutdown_t)(void *)GetProcAddress(mod, "GdiplusShutdown");
    GdipCreateBitmapFromScan0_t pFromScan0 = (GdipCreateBitmapFromScan0_t)(void *)GetProcAddress(mod, "GdipCreateBitmapFromScan0");
    GdipGetImageGraphicsContext_t pGetGfx = (GdipGetImageGraphicsContext_t)(void *)GetProcAddress(mod, "GdipGetImageGraphicsContext");
    GdipGraphicsClear_t pClear = (GdipGraphicsClear_t)(void *)GetProcAddress(mod, "GdipGraphicsClear");
    GdipGetDC_t pGetDC = (GdipGetDC_t)(void *)GetProcAddress(mod, "GdipGetDC");
    GdipReleaseDC_t pRelDC = (GdipReleaseDC_t)(void *)GetProcAddress(mod, "GdipReleaseDC");
    GdipDeleteGraphics_t pDelGfx = (GdipDeleteGraphics_t)(void *)GetProcAddress(mod, "GdipDeleteGraphics");
    GdipCloneBitmapAreaI_t pCloneArea = (GdipCloneBitmapAreaI_t)(void *)GetProcAddress(mod, "GdipCloneBitmapAreaI");
    GdipBitmapGetPixel_t pGetPx = (GdipBitmapGetPixel_t)(void *)GetProcAddress(mod, "GdipBitmapGetPixel");
    GdipDisposeImage_t pDispose = (GdipDisposeImage_t)(void *)GetProcAddress(mod, "GdipDisposeImage");
    GdipCreateMetafileFromWmfFile_t pWmfFile = (GdipCreateMetafileFromWmfFile_t)(void *)GetProcAddress(mod, "GdipCreateMetafileFromWmfFile");
    if (!pStart || !pStop || !pFromScan0 || !pGetGfx || !pClear || !pGetDC || !pRelDC || !pDelGfx || !pCloneArea || !pGetPx || !pDispose || !pWmfFile) {
        CHECK(0, "missing gdiplus exports");
        return;
    }

    ULONG_PTR tok = 0;
    GP_StartupInput si = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 10a. Unmapped scan0 = (BYTE*)1 must NOT be dereferenced when nothing is drawn to HDC */
    void *bmp = NULL, *gfx = NULL;
    HDC hdc = NULL;
    CHECK(pFromScan0(4, 4, 12, 0x21808 /* 24bppRGB */, (BYTE *)(ULONG_PTR)1, &bmp) == 0 && bmp, "FromScan0(1) failed");
    CHECK(pGetGfx(bmp, &gfx) == 0 && gfx, "GetImageGraphicsContext(1) failed");
    CHECK(pGetDC(gfx, &hdc) == 0 && hdc, "GdipGetDC(1) failed");
    CHECK(GetPixel(hdc, 0, 0) == 0x0c0b0d, "GdipGetDC sentinel color=0x%06lx", (unsigned long)GetPixel(hdc, 0, 0));
    CHECK(pRelDC(gfx, hdc) == 0, "GdipReleaseDC(1) failed");
    pDelGfx(gfx);
    pDispose(bmp);

    /* 10b. Real bitmap write-only HDC merges only pixels differing from 0x0c0b0d */
    BYTE bits[48];
    memset(bits, 0, sizeof(bits));
    CHECK(pFromScan0(4, 4, 12, 0x21808, bits, &bmp) == 0, "FromScan0(bits) failed");
    CHECK(pGetGfx(bmp, &gfx) == 0, "GetGfx(bits) failed");
    CHECK(pClear(gfx, 0xff686868u) == 0, "Clear failed");
    CHECK(pGetDC(gfx, &hdc) == 0, "GetDC(bits) failed");
    CHECK(GetPixel(hdc, 0, 0) == 0x0c0b0d, "sentinel color(bits)=0x%06lx", (unsigned long)GetPixel(hdc, 0, 0));
    SetPixel(hdc, 0, 0, 0x797979);
    SetPixel(hdc, 1, 0, 0x0c0b0d);
    CHECK(pRelDC(gfx, hdc) == 0, "RelDC(bits) failed");
    pDelGfx(gfx);
    CHECK(bits[0] == 0x79 && bits[3] == 0x68, "write-back bits[0]=0x%02x bits[3]=0x%02x", bits[0], bits[3]);
    pDispose(bmp);

    /* 11. GdipCloneBitmapAreaI quantizing 32bppARGB -> 8bpp/4bpp/1bppIndexed + zero *out on error */
    DWORD argb[4] = { 0xffff0000u, 0xff00ff00u, 0xff0000ffu, 0xffffffffu };
    CHECK(pFromScan0(2, 2, 8, 0x26200a /* 32bppARGB */, (BYTE *)argb, &bmp) == 0, "FromScan0(32bpp) failed");
    int idx_fmts[3] = { 0x30803 /* 8bpp */, 0x30402 /* 4bpp */, 0x30101 /* 1bpp */ };
    for (int i = 0; i < 3; i++) {
        void *copy = (void *)(ULONG_PTR)0xdeadbeef;
        int st = pCloneArea(0, 0, 2, 2, idx_fmts[i], bmp, &copy);
        CHECK(st == 0 && copy != NULL, "CloneBitmapAreaI fmt=0x%x st=%d", idx_fmts[i], st);
        if (st == 0 && copy) {
            DWORD c = 0;
            CHECK(pGetPx(copy, 1, 1, &c) == 0 && c == 0xffffffffu, "cloned white pixel=0x%08lx fmt=0x%x", (unsigned long)c, idx_fmts[i]);
            pDispose(copy);
        }
    }
    void *bad = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(pCloneArea(0, 0, 2, 2, 0xdead, bmp, &bad) == 3 /* OutOfMemory */ && bad == NULL, "CloneBitmapAreaI bad fmt out=%p", bad);
    pDispose(bmp);

    /* 12. GdipCreateMetafileFromWmfFile accepts EMF + zeroes *out on missing file */
    WCHAR tmpdir[MAX_PATH], emfpath[MAX_PATH], miss[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(emfpath, L"%ssec620_%lu.emf", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(miss, L"%ssec620_missing_%lu.emf", tmpdir, (unsigned long)GetCurrentProcessId());
    HDC edc = CreateEnhMetaFileW(NULL, emfpath, NULL, NULL);
    MoveToEx(edc, 0, 0, NULL); LineTo(edc, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(edc);
    if (hemf) DeleteEnhMetaFile(hemf);

    void *mf = (void *)(ULONG_PTR)0xdeadbeef;
    int st = pWmfFile(emfpath, NULL, &mf);
    CHECK(st == 0 && mf != NULL, "CreateMetafileFromWmfFile(EMF) st=%d mf=%p", st, mf);
    if (mf) pDispose(mf);
    DeleteFileW(emfpath);

    mf = (void *)(ULONG_PTR)0xdeadbeef;
    st = pWmfFile(miss, NULL, &mf);
    CHECK(st == 1 /* GenericError */ && mf == NULL, "CreateMetafileFromWmfFile(missing) st=%d mf=%p", st, mf);

    /* M5: sibling GDI+ constructors zero *out on NULL first argument */
    typedef int (WINAPI *GdipLoadImageFromFile_t)(const WCHAR *, void **);
    typedef int (WINAPI *GdipCreateBitmapFromFile_t)(const WCHAR *, void **);
    typedef int (WINAPI *GdipCreateBitmapFromGdiDib_t)(const void *, void *, void **);
    typedef int (WINAPI *GdipCloneMatrix_t)(void *, void **);
    typedef int (WINAPI *GdipCreateFontFamilyFromName_t)(const WCHAR *, void *, void **);
    GdipLoadImageFromFile_t pLoadFile = (GdipLoadImageFromFile_t)(void *)GetProcAddress(mod, "GdipLoadImageFromFile");
    GdipCreateBitmapFromFile_t pBmpFile = (GdipCreateBitmapFromFile_t)(void *)GetProcAddress(mod, "GdipCreateBitmapFromFile");
    GdipCreateBitmapFromGdiDib_t pFromDib = (GdipCreateBitmapFromGdiDib_t)(void *)GetProcAddress(mod, "GdipCreateBitmapFromGdiDib");
    GdipCloneMatrix_t pCloneMat = (GdipCloneMatrix_t)(void *)GetProcAddress(mod, "GdipCloneMatrix");
    GdipCreateFontFamilyFromName_t pFontFam = (GdipCreateFontFamilyFromName_t)(void *)GetProcAddress(mod, "GdipCreateFontFamilyFromName");
    /* Windows GDI+: LoadImageFromFile/CreateBitmapFromFile preserve *out on NULL name (InvalidParameter) and zero *out on missing file */
    if (pLoadFile) {
        bad = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(pLoadFile(NULL, &bad) == 2 && bad == (void *)(ULONG_PTR)0xdeadbeef, "LoadImageFromFile(NULL) out=%p", bad);
        CHECK(pLoadFile(L"C:\\__titania_no_such_620__.png", &bad) == 3 && bad == NULL, "LoadImageFromFile(missing) out=%p", bad);
    }
    if (pBmpFile) {
        bad = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(pBmpFile(NULL, &bad) == 2 && bad == (void *)(ULONG_PTR)0xdeadbeef, "CreateBitmapFromFile(NULL) out=%p", bad);
        CHECK(pBmpFile(L"C:\\__titania_no_such_620__.png", &bad) == 2 && bad == NULL, "CreateBitmapFromFile(missing) out=%p", bad);
    }
    if (pFromDib)  { bad = (void *)(ULONG_PTR)0xdeadbeef; CHECK(pFromDib(NULL, NULL, &bad) == 2 && bad == NULL, "CreateBitmapFromGdiDib(NULL) out=%p", bad); }
    if (pCloneMat) { bad = (void *)(ULONG_PTR)0xdeadbeef; CHECK(pCloneMat(NULL, &bad) == 2 && bad == NULL, "CloneMatrix(NULL) out=%p", bad); }
    if (pFontFam)  { bad = (void *)(ULONG_PTR)0xdeadbeef; CHECK(pFontFam(NULL, NULL, &bad) == 2 && bad == NULL, "CreateFontFamilyFromName(NULL) out=%p", bad); }

    pStop(tok);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "clip_child") == 0)
        return run_clip_child();

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_dwrite();
    test_richedit();
    test_msi_storages();
    test_wmi_methods();
    test_clipboard_xproc();
    test_webservices();
    test_ole32_proxy();
    test_gdiplus();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "SEC_CRASH_620 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("SEC_CRASH_620 OK\n");
    return 0;
}
