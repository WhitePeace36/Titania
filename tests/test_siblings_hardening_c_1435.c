/*
 * Wave 1435 regression test: systemic guest COM vtable validation
 * (tt_probe_com_iface(..., true)), off-lock tt::AppCall, WIC over-reporting
 * IStream::Read/Write bounds, and LogonUserA LOGON32_PROVIDER_VIRTUAL Win11 parity.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <vfw.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

/* Dummy COM method targets so slots 0..N-1 can be selectively populated or left NULL. */
static HRESULT WINAPI dummy_qi(void *t, const GUID *iid, void **out)
{
    (void)t; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_ar(void *t) { (void)t; return 2; }
static ULONG WINAPI dummy_rl(void *t) { (void)t; return 1; }
static HRESULT WINAPI dummy_ok(void *t) { (void)t; return S_OK; }

typedef struct { void **vtbl; } FakeCom;

/* Allocates a 1-page NOACCESS address for unmapped-vtable testing. */
static void *alloc_unmapped_ptr(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x1000;
}

/* ---------------- 1. shell32_pidl ---------------- */
static void test_shell32_pidl(void *unmapped)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "load shell32");
    if (!sh) return;

    typedef HRESULT (WINAPI *pILSaveToStream)(IStream *, LPCITEMIDLIST);
    typedef HRESULT (WINAPI *pILLoadFromStreamEx)(IStream *, LPITEMIDLIST *);
    typedef HRESULT (WINAPI *pSHGetIDListFromObject)(IUnknown *, LPITEMIDLIST *);
    typedef HRESULT (WINAPI *pSHGetItemFromObject)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pSHCreateItemFromRelativeName)(IShellItem *, LPCWSTR, IBindCtx *, REFIID, void **);
    typedef HRESULT (WINAPI *pSHSetTempProp)(IShellItem *, const PROPERTYKEY *, const PROPVARIANT *);
    typedef HRESULT (WINAPI *pSHGetTempProp)(IShellItem *, const PROPERTYKEY *, PROPVARIANT *);
    typedef HRESULT (WINAPI *pSHCreateArrayFromDO)(IDataObject *, REFIID, void **);
    typedef HRESULT (WINAPI *pSHBindToObject)(IShellFolder *, LPCITEMIDLIST, IBindCtx *, REFIID, void **);

    pILSaveToStream fSave = (pILSaveToStream)GetProcAddress(sh, "ILSaveToStream");
    pILLoadFromStreamEx fLoad = (pILLoadFromStreamEx)GetProcAddress(sh, "ILLoadFromStreamEx");
    pSHGetIDListFromObject fGetIdl = (pSHGetIDListFromObject)GetProcAddress(sh, "SHGetIDListFromObject");
    pSHGetItemFromObject fGetItem = (pSHGetItemFromObject)GetProcAddress(sh, "SHGetItemFromObject");
    pSHCreateItemFromRelativeName fFromRel = (pSHCreateItemFromRelativeName)GetProcAddress(sh, "SHCreateItemFromRelativeName");
    pSHSetTempProp fSetProp = (pSHSetTempProp)GetProcAddress(sh, "SHSetTemporaryPropertyForItem");
    pSHGetTempProp fGetProp = (pSHGetTempProp)GetProcAddress(sh, "SHGetTemporaryPropertyForItem");
    pSHCreateArrayFromDO fArrDO = (pSHCreateArrayFromDO)GetProcAddress(sh, "SHCreateShellItemArrayFromDataObject");
    pSHBindToObject fBind = (pSHBindToObject)GetProcAddress(sh, "SHBindToObject");

    FakeCom bad_vtbl = { (void **)unmapped };
    void *null_s4[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, NULL, NULL, NULL, NULL };
    void *null_s3[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, NULL, NULL, NULL, NULL, NULL };
    void *null_s0[8] = { NULL, (void *)dummy_ar, (void *)dummy_rl, NULL, NULL, NULL, NULL, NULL };
    void *null_s5[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, (void *)dummy_ok, NULL, NULL, NULL };
    FakeCom fc_s4 = { null_s4 };
    FakeCom fc_s3 = { null_s3 };
    FakeCom fc_s0 = { null_s0 };
    FakeCom fc_s5 = { null_s5 };

    /* Minimal valid desktop PIDL (2-byte terminator). */
    WORD desk_pidl = 0;
    LPITEMIDLIST out_pidl = NULL;
    void *out_obj = NULL;

    if (fSave) {
        CHECK(fSave((IStream *)&bad_vtbl, (LPCITEMIDLIST)&desk_pidl) == E_INVALIDARG, "ILSaveToStream unmapped vtbl");
        CHECK(fSave((IStream *)&fc_s4, (LPCITEMIDLIST)&desk_pidl) == E_INVALIDARG, "ILSaveToStream NULL Write slot");
    }
    if (fLoad) {
        CHECK(fLoad((IStream *)&bad_vtbl, &out_pidl) == E_INVALIDARG && out_pidl == NULL, "ILLoadFromStreamEx unmapped vtbl");
        CHECK(fLoad((IStream *)&fc_s3, &out_pidl) == E_INVALIDARG && out_pidl == NULL, "ILLoadFromStreamEx NULL Read slot");
    }
    if (fSave && fLoad) {
        IStream *mem = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem) {
            LARGE_INTEGER zero = { 0 };
            CHECK(fSave(mem, (LPCITEMIDLIST)&desk_pidl) == S_OK, "ILSaveToStream valid round-trip");
            IStream_Seek(mem, zero, STREAM_SEEK_SET, NULL);
            out_pidl = NULL;
            CHECK(fLoad(mem, &out_pidl) == S_OK && out_pidl != NULL, "ILLoadFromStreamEx valid round-trip");
            if (out_pidl) CoTaskMemFree(out_pidl);
            IStream_Release(mem);
        }
    }
    if (fGetIdl) {
        CHECK(fGetIdl((IUnknown *)&bad_vtbl, &out_pidl) == E_NOINTERFACE, "SHGetIDListFromObject unmapped vtbl");
        CHECK(fGetIdl((IUnknown *)&fc_s0, &out_pidl) == E_NOINTERFACE, "SHGetIDListFromObject NULL QI slot");
    }
    if (fGetItem) {
        CHECK(fGetItem((IUnknown *)&bad_vtbl, &IID_IUnknown, &out_obj) == E_INVALIDARG, "SHGetItemFromObject unmapped vtbl");
        CHECK(fGetItem((IUnknown *)&fc_s0, &IID_IUnknown, &out_obj) == E_INVALIDARG, "SHGetItemFromObject NULL QI slot");
    }
    if (fFromRel) {
        CHECK(fFromRel((IShellItem *)&fc_s5, L"x", NULL, &IID_IShellItem, &out_obj) == E_INVALIDARG, "SHCreateItemFromRelativeName NULL GetDisplayName");
    }
    if (fSetProp && fGetProp) {
        PROPERTYKEY pk = { 0 };
        PROPVARIANT pv = { 0 };
        CHECK(fSetProp((IShellItem *)&fc_s5, &pk, &pv) == E_INVALIDARG, "SHSetTemporaryPropertyForItem NULL GetDisplayName");
        CHECK(fGetProp((IShellItem *)&fc_s5, &pk, &pv) == E_INVALIDARG, "SHGetTemporaryPropertyForItem NULL GetDisplayName");
    }
    if (fArrDO) {
        CHECK(fArrDO((IDataObject *)&fc_s3, &IID_IUnknown, &out_obj) == E_INVALIDARG, "SHCreateShellItemArrayFromDataObject NULL GetData");
    }
    if (fBind) {
        BYTE child_pidl[6] = { 4, 0, 'a', 0, 0, 0 };
        CHECK(fBind((IShellFolder *)&fc_s5, (LPCITEMIDLIST)child_pidl, NULL, &IID_IUnknown, &out_obj) == E_INVALIDARG, "SHBindToObject NULL BindToObject");
    }
    FreeLibrary(sh);
}

/* ---------------- 2. uiautomation ---------------- */
static void test_uiautomation(void *unmapped)
{
    HMODULE uia = LoadLibraryA("uiautomationcore.dll");
    CHECK(uia != NULL, "load uiautomationcore");
    if (!uia) return;

    typedef HRESULT (WINAPI *pUiaNodeFromProvider)(void *, void **);
    typedef HRESULT (WINAPI *pUiaRaiseAutomationEvent)(void *, int);
    typedef LRESULT (WINAPI *pUiaReturnRawElementProvider)(HWND, WPARAM, LPARAM, void *);
    typedef HRESULT (WINAPI *pUiaDisconnectProvider)(void *);
    typedef HRESULT (WINAPI *pUiaProviderFromIAccessible)(void *, LONG, DWORD, void **);

    pUiaNodeFromProvider fNode = (pUiaNodeFromProvider)GetProcAddress(uia, "UiaNodeFromProvider");
    pUiaRaiseAutomationEvent fRaise = (pUiaRaiseAutomationEvent)GetProcAddress(uia, "UiaRaiseAutomationEvent");
    pUiaReturnRawElementProvider fRet = (pUiaReturnRawElementProvider)GetProcAddress(uia, "UiaReturnRawElementProvider");
    pUiaDisconnectProvider fDisc = (pUiaDisconnectProvider)GetProcAddress(uia, "UiaDisconnectProvider");
    pUiaProviderFromIAccessible fFromAcc = (pUiaProviderFromIAccessible)GetProcAddress(uia, "UiaProviderFromIAccessible");

    FakeCom bad_vtbl = { (void **)unmapped };
    void *null_s3[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, NULL, NULL, NULL, NULL, NULL };
    void *null_s6[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, (void *)dummy_ok, (void *)dummy_ok, NULL, NULL };
    FakeCom fc_s3 = { null_s3 };
    FakeCom fc_s6 = { null_s6 };
    void *node = NULL;
    void *prov = NULL;

    if (fNode) {
        CHECK(fNode(&bad_vtbl, &node) == E_INVALIDARG && node == NULL, "UiaNodeFromProvider unmapped vtbl");
        CHECK(fNode(&fc_s3, &node) == E_INVALIDARG && node == NULL, "UiaNodeFromProvider NULL slot 3");
        CHECK(fNode(&fc_s6, &node) == E_INVALIDARG && node == NULL, "UiaNodeFromProvider NULL slot 6");
    }
    if (fRaise) {
        CHECK(fRaise(&bad_vtbl, 20000) == E_INVALIDARG, "UiaRaiseAutomationEvent unmapped vtbl");
        CHECK(fRaise(&fc_s3, 20000) == E_INVALIDARG, "UiaRaiseAutomationEvent NULL slot 3");
    }
    if (fRet) {
        CHECK(fRet(NULL, 0, -25 /* UiaRootObjectId */, &bad_vtbl) == 0, "UiaReturnRawElementProvider unmapped vtbl");
        CHECK(fRet(NULL, 0, -25, &fc_s3) == 0, "UiaReturnRawElementProvider NULL slot 3");
    }
    if (fDisc) {
        CHECK(fDisc(&bad_vtbl) == E_INVALIDARG, "UiaDisconnectProvider unmapped vtbl");
    }
    if (fFromAcc) {
        CHECK(fFromAcc(&fc_s3, 0, 0, &prov) == E_INVALIDARG && prov == NULL, "UiaProviderFromIAccessible NULL slot");
    }
    FreeLibrary(uia);
}

/* ---------------- 3. wic & wic_codecs (incl. over-reporting IStream) ---------------- */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    int read_calls;
    int write_calls;
} OverReportStream;

static HRESULT WINAPI ors_qi(IStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = iface;
        IStream_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ors_ar(IStream *iface) { return InterlockedIncrement(&((OverReportStream *)iface)->refs); }
static ULONG WINAPI ors_rl(IStream *iface) { return InterlockedDecrement(&((OverReportStream *)iface)->refs); }
static HRESULT WINAPI ors_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    OverReportStream *s = (OverReportStream *)iface;
    s->read_calls++;
    if (cb > 0 && pv) memset(pv, 0, cb);
    /* Deliberately over-report far beyond cb! */
    if (pcbRead) *pcbRead = (s->read_calls == 1) ? 0x7fffffffu : 0u;
    return (s->read_calls == 1) ? S_OK : S_FALSE;
}
static HRESULT WINAPI ors_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    OverReportStream *s = (OverReportStream *)iface;
    (void)pv; (void)cb;
    s->write_calls++;
    /* Deliberately over-report far beyond cb! */
    if (pcbWritten) *pcbWritten = 0x7fffffffu;
    return S_OK;
}
static HRESULT WINAPI ors_seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    (void)iface; (void)move; (void)origin;
    if (np) np->QuadPart = (origin == STREAM_SEEK_END) ? 16 : 0;
    return S_OK;
}
static HRESULT WINAPI ors_setsize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT WINAPI ors_copyto(IStream *iface, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr) { (void)iface; (void)pstm; (void)cb; (void)rd; (void)wr; return E_NOTIMPL; }
static HRESULT WINAPI ors_commit(IStream *iface, DWORD f) { (void)iface; (void)f; return S_OK; }
static HRESULT WINAPI ors_revert(IStream *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI ors_lock(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)iface; (void)a; (void)b; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ors_unlock(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)iface; (void)a; (void)b; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ors_stat(IStream *iface, STATSTG *st, DWORD f) { (void)iface; (void)f; if (st) { memset(st, 0, sizeof(*st)); st->cbSize.QuadPart = 16; } return S_OK; }
static HRESULT WINAPI ors_clone(IStream *iface, IStream **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ors_vtbl = {
    ors_qi, ors_ar, ors_rl, ors_read, ors_write, ors_seek, ors_setsize,
    ors_copyto, ors_commit, ors_revert, ors_lock, ors_unlock, ors_stat, ors_clone
};

static void test_wic(void *unmapped)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory");
    if (!fac) return;

    FakeCom bad_vtbl = { (void **)unmapped };
    void *null_s5[14] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, (void *)dummy_ok, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    void *null_s7[10] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, (void *)dummy_ok, (void *)dummy_ok, (void *)dummy_ok, NULL, NULL, NULL };
    FakeCom fc_s5 = { null_s5 };
    FakeCom fc_s7 = { null_s7 };

    IWICBitmapDecoder *dec = NULL;
    CHECK(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)&bad_vtbl, NULL, WICDecodeMetadataCacheOnDemand, &dec) == E_INVALIDARG && !dec,
          "WIC CreateDecoderFromStream unmapped vtbl");
    CHECK(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)&fc_s5, NULL, WICDecodeMetadataCacheOnDemand, &dec) == E_INVALIDARG && !dec,
          "WIC CreateDecoderFromStream NULL Seek slot");

    IWICBitmap *bmp = NULL;
    CHECK(IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)&fc_s7, WICBitmapCacheOnLoad, &bmp) == E_INVALIDARG && !bmp,
          "WIC CreateBitmapFromSource NULL CopyPixels slot");

    IWICStream *wstm = NULL;
    if (IWICImagingFactory_CreateStream(fac, &wstm) == S_OK && wstm) {
        CHECK(IWICStream_InitializeFromIStream(wstm, (IStream *)&fc_s5) == E_INVALIDARG, "IWICStream InitializeFromIStream NULL Seek");
        CHECK(IWICStream_InitializeFromIStreamRegion(wstm, (IStream *)&bad_vtbl, (ULARGE_INTEGER){{0}}, (ULARGE_INTEGER){{16}}) == E_INVALIDARG,
              "IWICStream InitializeFromIStreamRegion bad vtbl");

        OverReportStream ors = { &g_ors_vtbl, 1, 0, 0 };
        CHECK(IWICStream_InitializeFromIStreamRegion(wstm, (IStream *)&ors, (ULARGE_INTEGER){{0}}, (ULARGE_INTEGER){{8}}) == S_OK,
              "IWICStream InitializeFromIStreamRegion valid over-reporter");
        BYTE rbuf[8] = { 0 };
        ULONG got = 0;
        CHECK(IWICStream_Read(wstm, rbuf, sizeof(rbuf), &got) == S_OK && got <= sizeof(rbuf),
              "IWICStream REGION Read clamps over-reporting inner stream");
        ULONG wrote = 0;
        CHECK(IWICStream_Write(wstm, rbuf, sizeof(rbuf), &wrote) == S_OK && wrote <= sizeof(rbuf),
              "IWICStream REGION Write clamps over-reporting inner stream");
        IWICStream_Release(wstm);
    }

    /* Over-reporting IStream in CreateDecoderFromStream & Encoder Commit */
    OverReportStream ors2 = { &g_ors_vtbl, 1, 0, 0 };
    dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)&ors2, NULL, WICDecodeMetadataCacheOnDemand, &dec);
    CHECK(FAILED(hr) && !dec, "WIC CreateDecoderFromStream handles over-reporting IStream safely");

    IWICBitmapEncoder *enc = NULL;
    if (IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &enc) == S_OK && enc) {
        CHECK(IWICBitmapEncoder_Initialize(enc, (IStream *)&fc_s5, WICBitmapEncoderNoCache) == E_INVALIDARG,
              "WIC Encoder Initialize NULL Seek");
        OverReportStream ors3 = { &g_ors_vtbl, 1, 0, 0 };
        if (IWICBitmapEncoder_Initialize(enc, (IStream *)&ors3, WICBitmapEncoderNoCache) == S_OK) {
            IWICBitmapFrameEncode *fe = NULL;
            if (IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL) == S_OK && fe) {
                CHECK(IWICBitmapFrameEncode_Initialize(fe, (IPropertyBag2 *)&bad_vtbl) == E_INVALIDARG,
                      "WIC FrameEncode Initialize bad IPropertyBag2");
                CHECK(IWICBitmapFrameEncode_Initialize(fe, NULL) == S_OK, "WIC FrameEncode Initialize NULL");
                IWICBitmapFrameEncode_SetSize(fe, 1, 1);
                WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
                IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
                BYTE px[4] = { 0x11, 0x22, 0x33, 0 };
                IWICBitmapFrameEncode_WritePixels(fe, 1, 4, 4, px);
                IWICBitmapFrameEncode_Commit(fe);
                CHECK(IWICBitmapEncoder_Commit(enc) == S_OK && ors3.write_calls == 1,
                      "WIC Encoder Commit clamps over-reporting IStream::Write without underflow");
                IWICBitmapFrameEncode_Release(fe);
            }
        }
        IWICBitmapEncoder_Release(enc);
    }

    IWICImagingFactory_Release(fac);
}

/* ---------------- 4. avifil32 ---------------- */
static void test_avifil32(void *unmapped)
{
    HMODULE avi = LoadLibraryA("avifil32.dll");
    CHECK(avi != NULL, "load avifil32");
    if (!avi) return;

    typedef HRESULT (WINAPI *pAVIFileInfoW)(PAVIFILE, AVIFILEINFOW *, LONG);
    typedef HRESULT (WINAPI *pAVIFileGetStream)(PAVIFILE, PAVISTREAM *, DWORD, LONG);
    typedef HRESULT (WINAPI *pAVIFileEndRecord)(PAVIFILE);
    typedef HRESULT (WINAPI *pAVIStreamInfoW)(PAVISTREAM, AVISTREAMINFOW *, LONG);
    typedef HRESULT (WINAPI *pAVIStreamRead)(PAVISTREAM, LONG, LONG, LPVOID, LONG, LONG *, LONG *);
    typedef HRESULT (WINAPI *pAVIMakeFileFromStreams)(PAVIFILE *, int, PAVISTREAM *);
    typedef HRESULT (WINAPI *pAVIPutFileOnClipboard)(PAVIFILE);
    typedef HRESULT (WINAPI *pEditStreamSetInfoW)(PAVISTREAM, AVISTREAMINFOW *, LONG);

    pAVIFileInfoW fFileInfo = (pAVIFileInfoW)GetProcAddress(avi, "AVIFileInfoW");
    pAVIFileGetStream fGetStm = (pAVIFileGetStream)GetProcAddress(avi, "AVIFileGetStream");
    pAVIFileEndRecord fEndRec = (pAVIFileEndRecord)GetProcAddress(avi, "AVIFileEndRecord");
    pAVIStreamInfoW fStmInfo = (pAVIStreamInfoW)GetProcAddress(avi, "AVIStreamInfoW");
    pAVIStreamRead fStmRead = (pAVIStreamRead)GetProcAddress(avi, "AVIStreamRead");
    pAVIMakeFileFromStreams fMake = (pAVIMakeFileFromStreams)GetProcAddress(avi, "AVIMakeFileFromStreams");
    pAVIPutFileOnClipboard fPutClip = (pAVIPutFileOnClipboard)GetProcAddress(avi, "AVIPutFileOnClipboard");
    pEditStreamSetInfoW fSetInfo = (pEditStreamSetInfoW)GetProcAddress(avi, "EditStreamSetInfoW");

    FakeCom bad_vtbl = { (void **)unmapped };
    /* Slot 0..2 valid (so legacy 1-slot avi_vtable_ok would pass), higher slots NULL! */
    void *null_s3[16] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, NULL };
    void *null_s8[16] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok,
                          (void *)dummy_ok, (void *)dummy_ok, (void *)dummy_ok, (void *)dummy_ok, NULL };
    FakeCom fc_s3 = { null_s3 };
    FakeCom fc_s8 = { null_s8 };

    AVIFILEINFOW fi = { 0 };
    AVISTREAMINFOW si = { 0 };
    PAVISTREAM pstm = NULL;
    PAVIFILE pfile = NULL;

    if (fFileInfo) {
        CHECK(fFileInfo((PAVIFILE)&bad_vtbl, &fi, sizeof(fi)) == AVIERR_BADHANDLE, "AVIFileInfoW unmapped vtbl");
        CHECK(fFileInfo((PAVIFILE)&fc_s3, &fi, sizeof(fi)) == AVIERR_BADHANDLE, "AVIFileInfoW NULL Info slot");
    }
    if (fGetStm) {
        CHECK(fGetStm((PAVIFILE)&fc_s3, &pstm, 0, 0) == AVIERR_BADHANDLE, "AVIFileGetStream NULL GetStream slot");
    }
    if (fEndRec) {
        CHECK(fEndRec((PAVIFILE)&fc_s8) == AVIERR_BADHANDLE, "AVIFileEndRecord NULL EndRecord slot");
    }
    if (fStmInfo) {
        CHECK(fStmInfo((PAVISTREAM)&fc_s3, &si, sizeof(si)) == AVIERR_BADHANDLE, "AVIStreamInfoW NULL Info slot");
    }
    if (fStmRead) {
        CHECK(fStmRead((PAVISTREAM)&fc_s8, 0, 1, NULL, 0, NULL, NULL) == AVIERR_BADHANDLE, "AVIStreamRead NULL Read slot");
    }
    if (fMake) {
        PAVISTREAM arr[1] = { (PAVISTREAM)&fc_s3 };
        CHECK(fMake(&pfile, 1, arr) == AVIERR_BADHANDLE, "AVIMakeFileFromStreams NULL stream Info slot");
    }
    if (fPutClip) {
        CHECK(fPutClip((PAVIFILE)&bad_vtbl) == AVIERR_BADHANDLE, "AVIPutFileOnClipboard unmapped vtbl");
    }
    if (fSetInfo) {
        CHECK(fSetInfo((PAVISTREAM)&fc_s8, &si, sizeof(si)) == AVIERR_BADHANDLE, "EditStreamSetInfoW NULL SetInfo slot");
    }
    FreeLibrary(avi);
}

/* ---------------- 5. atl ---------------- */
static void test_atl(void *unmapped)
{
    HMODULE atl = LoadLibraryA("atl.dll");
    CHECK(atl != NULL, "load atl");
    if (!atl) return;

    typedef HRESULT (WINAPI *pAtlAdvise)(IUnknown *, IUnknown *, REFIID, DWORD *);
    typedef HRESULT (WINAPI *pAtlUnadvise)(IUnknown *, REFIID, DWORD);
    typedef IUnknown *(WINAPI *pAtlComPtrAssign)(IUnknown **, IUnknown *);
    typedef HRESULT (WINAPI *pAtlPersistLoad)(IStream *, void *, void *, IUnknown *);
    typedef HRESULT (WINAPI *pAtlPersistSave)(IStream *, BOOL, void *, void *, IUnknown *);
    typedef HRESULT (WINAPI *pAtlAxAttachControl)(IUnknown *, HWND, IUnknown **);
    typedef HRESULT (WINAPI *pAtlGetObjSrc)(IUnknown *, GUID *, IID *, WORD *, WORD *);

    pAtlAdvise fAdv = (pAtlAdvise)GetProcAddress(atl, "AtlAdvise");
    pAtlUnadvise fUnadv = (pAtlUnadvise)GetProcAddress(atl, "AtlUnadvise");
    pAtlComPtrAssign fAssign = (pAtlComPtrAssign)GetProcAddress(atl, "AtlComPtrAssign");
    pAtlPersistLoad fPLoad = (pAtlPersistLoad)GetProcAddress(atl, "AtlIPersistStreamInit_Load");
    pAtlPersistSave fPSave = (pAtlPersistSave)GetProcAddress(atl, "AtlIPersistStreamInit_Save");
    pAtlAxAttachControl fAxAtt = (pAtlAxAttachControl)GetProcAddress(atl, "AtlAxAttachControl");
    pAtlGetObjSrc fSrc = (pAtlGetObjSrc)GetProcAddress(atl, "AtlGetObjectSourceInterface");

    FakeCom bad_vtbl = { (void **)unmapped };
    void *null_s3[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, NULL };
    void *null_s4[8] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, (void *)dummy_ok, NULL };
    FakeCom fc_s3 = { null_s3 };
    FakeCom fc_s4 = { null_s4 };

    DWORD cookie = 0;
    if (fAdv) {
        CHECK(fAdv((IUnknown *)&bad_vtbl, (IUnknown *)&fc_s3, &IID_IUnknown, &cookie) == E_INVALIDARG, "AtlAdvise unmapped vtbl");
    }
    if (fUnadv) {
        CHECK(fUnadv((IUnknown *)&bad_vtbl, &IID_IUnknown, 1) == E_INVALIDARG, "AtlUnadvise unmapped vtbl");
    }
    if (fAssign) {
        IUnknown *p = NULL;
        CHECK(fAssign(&p, (IUnknown *)&bad_vtbl) == NULL && p == NULL, "AtlComPtrAssign unmapped vtbl");
    }
    char dummy_map[64] = { 0 };
    char dummy_obj[64] = { 0 };
    if (fPLoad) {
        CHECK(fPLoad((IStream *)&fc_s3, dummy_map, dummy_obj, NULL) == E_INVALIDARG, "AtlIPersistStreamInit_Load NULL Read slot");
    }
    if (fPSave) {
        CHECK(fPSave((IStream *)&fc_s4, FALSE, dummy_map, dummy_obj, NULL) == E_INVALIDARG, "AtlIPersistStreamInit_Save NULL Write slot");
    }
    if (fAxAtt) {
        CHECK(fAxAtt((IUnknown *)&bad_vtbl, NULL, NULL) == E_INVALIDARG, "AtlAxAttachControl unmapped vtbl");
    }
    if (fSrc) {
        GUID libid = { 0 }, iid = { 0 };
        WORD maj = 0, min = 0;
        CHECK(fSrc((IUnknown *)&bad_vtbl, &libid, &iid, &maj, &min) == E_INVALIDARG, "AtlGetObjectSourceInterface unmapped vtbl");
    }
    FreeLibrary(atl);
}

/* ---------------- 6. msxml ---------------- */
static const CLSID CLSID_DOMDoc30_ = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const IID IID_DOMDoc_       = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };

typedef struct IMinDomDoc IMinDomDoc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinDomDoc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinDomDoc *);
    ULONG   (WINAPI *Release)(IMinDomDoc *);
    void *disp[4];
    void *node[36];
    void *doc_pre[15];
    HRESULT (WINAPI *load)(IMinDomDoc *, VARIANT, VARIANT_BOOL *);
    void *doc_mid[6];
    HRESULT (WINAPI *loadXML)(IMinDomDoc *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *save)(IMinDomDoc *, VARIANT);
} IMinDomDocVtbl;
struct IMinDomDoc { const IMinDomDocVtbl *lpVtbl; };

static void test_msxml(void *unmapped)
{
    IMinDomDoc *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDoc30_, NULL, CLSCTX_INPROC_SERVER, &IID_DOMDoc_, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance MSXML DOMDocument30");
    if (!doc) return;

    FakeCom bad_vtbl = { (void **)unmapped };
    void *null_s0[8] = { NULL, (void *)dummy_ar, (void *)dummy_rl, NULL };
    FakeCom fc_s0 = { null_s0 };

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&bad_vtbl;
    VARIANT_BOOL ok = VARIANT_TRUE;
    CHECK(doc->lpVtbl->load(doc, v, &ok) == E_INVALIDARG && ok == VARIANT_FALSE, "MSXML load(bad vtbl)");
    CHECK(doc->lpVtbl->save(doc, v) == E_INVALIDARG, "MSXML save(bad vtbl)");

    v.punkVal = (IUnknown *)&fc_s0;
    CHECK(doc->lpVtbl->load(doc, v, &ok) == E_INVALIDARG, "MSXML load(NULL QI slot)");
    CHECK(doc->lpVtbl->save(doc, v) == E_INVALIDARG, "MSXML save(NULL QI slot)");

    IPersistStreamInit *psi = NULL;
    if (doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
        CHECK(IPersistStreamInit_Load(psi, (IStream *)&bad_vtbl) == E_INVALIDARG, "MSXML IPersistStreamInit::Load(bad vtbl)");
        CHECK(IPersistStreamInit_Save(psi, (IStream *)&bad_vtbl, FALSE) == E_INVALIDARG, "MSXML IPersistStreamInit::Save(bad vtbl)");
        IPersistStreamInit_Release(psi);
    }

    IObjectWithSite *ows = NULL;
    if (doc->lpVtbl->QueryInterface(doc, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows) {
        CHECK(IObjectWithSite_SetSite(ows, (IUnknown *)&bad_vtbl) == E_INVALIDARG, "MSXML SetSite(bad vtbl)");
        IObjectWithSite_Release(ows);
    }

    doc->lpVtbl->Release(doc);
}

/* ---------------- 7. security_access (LogonUserA LOGON32_PROVIDER_VIRTUAL) ---------------- */
static void test_security_logon(void)
{
    HANDLE tok = (HANDLE)(uintptr_t)0xdeadbeef;
    SetLastError(0x12345678);
    BOOL ok = LogonUserA("System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_VIRTUAL, &tok);
    CHECK(!ok && tok == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "LogonUserA LOGON32_PROVIDER_VIRTUAL returns ERROR_ACCESS_DENIED (5)");

    char uname[256] = { 0 };
    DWORD ulen = sizeof(uname);
    if (GetUserNameA(uname, &ulen) && uname[0]) {
        tok = NULL;
        SetLastError(0xdeadbeef);
        ok = LogonUserA(uname, ".", "pw", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok);
        CHECK(ok && tok != NULL && GetLastError() == ERROR_SUCCESS,
              "LogonUserA current user clears LastError to 0 on success");
        if (tok) CloseHandle(tok);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *unmapped = alloc_unmapped_ptr();

    test_shell32_pidl(unmapped);
    test_uiautomation(unmapped);
    test_wic(unmapped);
    test_avifil32(unmapped);
    test_atl(unmapped);
    test_msxml(unmapped);
    test_security_logon();

    CoUninitialize();
    printf("siblings_hardening_c_1435: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("SIBLINGS_HARDENING_C_1435 OK\n");
    return g_fail ? 1 : 0;
}
