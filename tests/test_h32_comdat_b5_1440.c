/*
 * Hunt 32 P1 COMDAT tt_peek_table elimination regression test (w1440-h32-comdat-b5):
 * Verifies valid, NULL, PAGE_READONLY, and PAGE_NOACCESS pointer handling and rollback
 * across non-COMDAT probe/poke paths in:
 *   1. src/windows_storage.cpp (RandomAccessStreamReference, CompletedOpenReadOp,
 *      CompletedWsAsyncAction, StorageItemObj::FileTearOff, WsInspectableVecViewObj,
 *      WsInspectableIterObj, EnumShellItemsObj)
 *   2. src/dwrite_fontset.cpp (FontDownloadQueue::AddListener, FontFaceReference,
 *      FontSet / FontSet1 / FontSet4, FontSetBuilder2::AddFont)
 *   3. src/oleaut32_typelib.cpp (StdDispatch::GetTypeInfo)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro = NULL;

/* ---- VEH helper for expected AVs (CreateFromStream Win11 fault parity) ---- */
static volatile int g_expect_av = 0;
static volatile DWORD g_caught_code = 0;
static jmp_buf g_av_jmp;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        g_expect_av = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. windows_storage.cpp
 * ========================================================================= */
typedef void *HSTRING_;

static const GUID kIID_IActivationFactory =
    { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IRasRefStatics =
    { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98,0x6f,0xef,0x3b,0x1a,0x07,0xa9,0x64 } };
static const GUID kIID_IStorageFolderStatics =
    { 0x08f327ff, 0x85d5, 0x48b9, { 0xae,0xe9,0x28,0x51,0x1e,0x33,0x9f,0x9f } };
static const GUID kIID_IStorageFile =
    { 0xfa3f6186, 0x4214, 0x428c, { 0xa6,0x4c,0x14,0xc9,0xac,0x73,0x15,0xea } };
static const GUID kIID_IStorageFolder =
    { 0x72d1cb78, 0xb3ef, 0x4f75, { 0xa8,0x0b,0x6f,0xd9,0xda,0xe2,0x94,0x4b } };
static const GUID kIID_IVectorView_StorageFile =
    { 0x80646519, 0x5e2a, 0x595d, { 0xa8,0xcd,0x2a,0x24,0xb4,0x06,0x7f,0x1b } };
static const GUID kIID_IIterable_StorageFile =
    { 0x9ac00304, 0x83ea, 0x5688, { 0x87,0xb6,0xae,0x38,0xaa,0xb6,0x5d,0x0b } };
static const GUID kIID_IEnumShellItems_T =
    { 0x70629033, 0xe363, 0x4a28, { 0xa5,0x67,0x0d,0xb7,0x80,0x06,0xe6,0xd7 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActFactoryVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *CreateFromFile)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
} IRasRefStaticsVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *OpenReadAsync)(void *, void **);
} IRasRefVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *);
} IAsyncActionVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *GetFolderFromPathAsync)(void *, HSTRING_, void **);
} IStorageFolderStaticsVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *CreateFileAsyncDefault)(void *, HSTRING_, void **);
    HRESULT (WINAPI *CreateFileAsync)(void *, HSTRING_, int, void **);
    void *CreateFolderAsyncDefault, *CreateFolderAsync;
    void *GetFileAsync, *GetFolderAsync, *GetItemAsync;
    HRESULT (WINAPI *GetFilesAsync)(void *, void **);
    void *GetFoldersAsync, *GetItemsAsync;
} IStorageFolderVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void *get_FileType, *get_ContentType, *OpenAsync;
    HRESULT (WINAPI *OpenTransactedWriteAsync)(void *, void **);
    HRESULT (WINAPI *CopyDefault)(void *, void *, void **);
    HRESULT (WINAPI *CopyName)(void *, void *, HSTRING_, void **);
    HRESULT (WINAPI *CopyOverload)(void *, void *, HSTRING_, int, void **);
    HRESULT (WINAPI *CopyAndReplaceAsync)(void *, void *, void **);
    void *MoveDefault, *MoveName, *MoveOverload;
    HRESULT (WINAPI *MoveAndReplaceAsync)(void *, void *, void **);
} IStorageFileVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    void *IndexOf, *GetMany;
} IVecViewVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *First)(void *, void **);
} IIterableVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_Current)(void *, void **);
    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
    void *GetMany;
} IIteratorVtbl_;

/* Completed handler mock with refcount tracking */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int invoked;
} TestAsyncHandler;

static HRESULT WINAPI ah_qi(void *iface, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((TestAsyncHandler *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ah_addref(void *iface) { return (ULONG)InterlockedIncrement(&((TestAsyncHandler *)iface)->refs); }
static ULONG WINAPI ah_release(void *iface) { return (ULONG)InterlockedDecrement(&((TestAsyncHandler *)iface)->refs); }
static HRESULT WINAPI ah_invoke(void *iface, void *op, int status)
{
    (void)op; (void)status;
    ((TestAsyncHandler *)iface)->invoked++;
    return S_OK;
}
static const struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, int);
} g_ah_vtbl = { ah_qi, ah_addref, ah_release, ah_invoke };

/* Minimal IEnumIDList mock returning 1 real PIDL (for EnumShellItemsFromEnumFullIdList) */
typedef struct {
    const IEnumIDListVtbl *lpVtbl;
    LONG refs;
    int pos;
    LPITEMIDLIST pidl;
} MockEnumIDList;

static HRESULT WINAPI me_qi(IEnumIDList *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumIDList)) {
        IEnumIDList_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI me_addref(IEnumIDList *iface) { return (ULONG)InterlockedIncrement(&((MockEnumIDList *)iface)->refs); }
static ULONG WINAPI me_release(IEnumIDList *iface) { return (ULONG)InterlockedDecrement(&((MockEnumIDList *)iface)->refs); }
static HRESULT WINAPI me_next(IEnumIDList *iface, ULONG celt, PITEMID_CHILD *rgelt, ULONG *fetched)
{
    MockEnumIDList *m = (MockEnumIDList *)iface;
    if (fetched) *fetched = 0;
    if (!celt || !rgelt) return E_INVALIDARG;
    if (m->pos > 0 || !m->pidl) return S_FALSE;
    rgelt[0] = ILClone(m->pidl);
    if (!rgelt[0]) return E_OUTOFMEMORY;
    m->pos = 1;
    if (fetched) *fetched = 1;
    return celt == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI me_skip(IEnumIDList *iface, ULONG celt) { ((MockEnumIDList *)iface)->pos += (int)celt; return S_OK; }
static HRESULT WINAPI me_reset(IEnumIDList *iface) { ((MockEnumIDList *)iface)->pos = 0; return S_OK; }
static HRESULT WINAPI me_clone(IEnumIDList *iface, IEnumIDList **ppenum)
{
    if (!ppenum) return E_POINTER;
    IEnumIDList_AddRef(iface);
    *ppenum = iface;
    return S_OK;
}
static const IEnumIDListVtbl g_me_vtbl = { me_qi, me_addref, me_release, me_next, me_skip, me_reset, me_clone };

static void test_windows_storage(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *roinit_t)(int);
    typedef void (WINAPI *rouninit_t)(void);
    typedef HRESULT (WINAPI *roaf_t)(HSTRING_, const GUID *, void **);
    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    roinit_t pRoInit = (roinit_t)(void *)GetProcAddress(cb, "RoInitialize");
    rouninit_t pRoUninit = (rouninit_t)(void *)GetProcAddress(cb, "RoUninitialize");
    roaf_t pRoAf = (roaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    wcs_t pWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoAf && pWcs && pWds, "combase exports");
    if (!pRoInit || !pRoUninit || !pRoAf || !pWcs || !pWds) return;

    pRoInit(1);

    /* 1a. RandomAccessStreamReference::CreateFromStream + OpenReadAsync + CompletedOpenReadOp */
    HSTRING_ cls = NULL;
    void *af = NULL, *rrs = NULL, *imaf = NULL, *im = NULL;
    CHECK(pWcs(L"Windows.Storage.Streams.RandomAccessStreamReference", 51, &cls) == S_OK, "WCS RasRef");
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &af) == S_OK && af, "RoAF RasRef");
    pWds(cls);
    if (af) {
        CHECK(((IUnknown *)af)->lpVtbl->QueryInterface((IUnknown *)af, &kIID_IRasRefStatics, &rrs) == S_OK && rrs, "QI IRasRefStatics");
        ((IUnknown *)af)->lpVtbl->Release((IUnknown *)af);
    }
    CHECK(pWcs(L"Windows.Storage.Streams.InMemoryRandomAccessStream", 50, &cls) == S_OK, "WCS InMemRas");
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &imaf) == S_OK && imaf, "RoAF InMemRas");
    pWds(cls);
    if (imaf) {
        CHECK((*(IActFactoryVtbl_ **)imaf)->ActivateInstance(imaf, &im) == S_OK && im, "Activate InMemRas");
        ((IUnknown *)imaf)->lpVtbl->Release((IUnknown *)imaf);
    }
    if (rrs && im) {
        IRasRefStaticsVtbl_ *rv = *(IRasRefStaticsVtbl_ **)rrs;
        void *rr = (void *)0x1;
        CHECK(rv->CreateFromStream(rrs, NULL, &rr) == E_POINTER && rr == NULL, "CreateFromStream(NULL)");
        CHECK(rv->CreateFromFile(rrs, NULL, (void **)g_ro) == E_POINTER, "CreateFromFile(RO)");
        CHECK(rv->CreateFromFile(rrs, NULL, NULL) == E_POINTER, "CreateFromFile(NULL out)");
        CHECK(rv->CreateFromUri(rrs, NULL, (void **)g_ro) == E_POINTER, "CreateFromUri(RO)");

        /* Win11 fault parity: CreateFromStream with RO out or NOACCESS stream raises AV */
        g_caught_code = 0;
        if (setjmp(g_av_jmp) == 0) {
            g_expect_av = 1;
            rv->CreateFromStream(rrs, im, (void **)g_ro);
            g_expect_av = 0;
        }
        CHECK(g_caught_code == STATUS_ACCESS_VIOLATION, "CreateFromStream(RO out) AV code=%#lx", (unsigned long)g_caught_code);

        g_caught_code = 0;
        if (setjmp(g_av_jmp) == 0) {
            g_expect_av = 1;
            rv->CreateFromStream(rrs, g_noaccess, &rr);
            g_expect_av = 0;
        }
        CHECK(g_caught_code == STATUS_ACCESS_VIOLATION, "CreateFromStream(NOACCESS stream) AV code=%#lx", (unsigned long)g_caught_code);

        /* Valid CreateFromStream + OpenReadAsync + CompletedOpenReadOp::get_Completed/GetResults */
        rr = NULL;
        CHECK(rv->CreateFromStream(rrs, im, &rr) == S_OK && rr != NULL, "CreateFromStream(valid)");
        if (rr) {
            IRasRefVtbl_ *refv = *(IRasRefVtbl_ **)rr;
            CHECK(refv->OpenReadAsync(rr, NULL) == E_POINTER, "OpenReadAsync(NULL)");
            CHECK(refv->OpenReadAsync(rr, (void **)g_ro) == E_POINTER, "OpenReadAsync(RO)");
            CHECK(refv->OpenReadAsync(rr, (void **)g_noaccess) == E_POINTER, "OpenReadAsync(NOACCESS)");

            void *op = NULL;
            CHECK(refv->OpenReadAsync(rr, &op) == S_OK && op != NULL, "OpenReadAsync(valid)");
            if (op) {
                IAsyncOpVtbl_ *opv = *(IAsyncOpVtbl_ **)op;
                TestAsyncHandler ah = { &g_ah_vtbl, 1, 0 };
                CHECK(opv->put_Completed(op, &ah) == S_OK && ah.invoked == 1, "OpenReadOp put_Completed");
                CHECK(opv->get_Completed(op, NULL) == E_POINTER, "OpenReadOp get_Completed(NULL)");
                CHECK(opv->get_Completed(op, (void **)g_ro) == E_POINTER, "OpenReadOp get_Completed(RO)");
                CHECK(opv->get_Completed(op, (void **)g_noaccess) == E_POINTER, "OpenReadOp get_Completed(NOACCESS)");
                void *got_h = NULL;
                CHECK(opv->get_Completed(op, &got_h) == S_OK && got_h == &ah, "OpenReadOp get_Completed(valid)");
                if (got_h) ((IUnknown *)got_h)->lpVtbl->Release((IUnknown *)got_h);

                CHECK(opv->GetResults(op, NULL) == E_POINTER, "OpenReadOp GetResults(NULL)");
                CHECK(opv->GetResults(op, (void **)g_ro) == E_POINTER, "OpenReadOp GetResults(RO)");
                CHECK(opv->GetResults(op, (void **)g_noaccess) == E_POINTER, "OpenReadOp GetResults(NOACCESS)");
                void *res_stm = NULL;
                CHECK(opv->GetResults(op, &res_stm) == S_OK && res_stm != NULL, "OpenReadOp GetResults(valid)");
                if (res_stm) ((IUnknown *)res_stm)->lpVtbl->Release((IUnknown *)res_stm);
                ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
                CHECK(ah.refs == 1, "OpenReadOp handler refs=%ld", (long)ah.refs);
            }
            ((IUnknown *)rr)->lpVtbl->Release((IUnknown *)rr);
        }
    }
    if (im) ((IUnknown *)im)->lpVtbl->Release((IUnknown *)im);
    if (rrs) ((IUnknown *)rrs)->lpVtbl->Release((IUnknown *)rrs);

    /* 1b. StorageFolder + StorageFile (Copy/Move/OpenTransactedWrite/CompletedWsAsyncAction) + VecView/Iter */
    WCHAR tmp_dir[MAX_PATH], sub_dir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    if (tlen > 0 && tlen < MAX_PATH - 40) {
        swprintf(sub_dir, MAX_PATH, L"%scomdat_b5_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(sub_dir, NULL);

        void *sfaf = NULL, *sfs = NULL;
        CHECK(pWcs(L"Windows.Storage.StorageFolder", 29, &cls) == S_OK, "WCS StorageFolder");
        CHECK(pRoAf(cls, &kIID_IActivationFactory, &sfaf) == S_OK && sfaf, "RoAF StorageFolder");
        pWds(cls);
        if (sfaf) {
            CHECK(((IUnknown *)sfaf)->lpVtbl->QueryInterface((IUnknown *)sfaf, &kIID_IStorageFolderStatics, &sfs) == S_OK && sfs, "QI IStorageFolderStatics");
            ((IUnknown *)sfaf)->lpVtbl->Release((IUnknown *)sfaf);
        }
        if (sfs) {
            HSTRING_ hdir = NULL;
            pWcs(sub_dir, (UINT32)lstrlenW(sub_dir), &hdir);
            void *fop = NULL, *folder_insp = NULL, *folder = NULL;
            HRESULT hr = (*(IStorageFolderStaticsVtbl_ **)sfs)->GetFolderFromPathAsync(sfs, hdir, &fop);
            pWds(hdir);
            CHECK(hr == S_OK && fop, "GetFolderFromPathAsync hr=%#lx", (unsigned long)hr);
            if (fop) {
                CHECK((*(IAsyncOpVtbl_ **)fop)->GetResults(fop, &folder_insp) == S_OK && folder_insp, "GetFolder GetResults");
                ((IUnknown *)fop)->lpVtbl->Release((IUnknown *)fop);
            }
            if (folder_insp) {
                CHECK(((IUnknown *)folder_insp)->lpVtbl->QueryInterface((IUnknown *)folder_insp, &kIID_IStorageFolder, &folder) == S_OK && folder, "QI IStorageFolder");
                ((IUnknown *)folder_insp)->lpVtbl->Release((IUnknown *)folder_insp);
            }
            if (folder) {
                IStorageFolderVtbl_ *fv = *(IStorageFolderVtbl_ **)folder;
                HSTRING_ h1 = NULL, h2 = NULL, h3 = NULL;
                pWcs(L"a.txt", 5, &h1);
                pWcs(L"b.txt", 5, &h2);
                pWcs(L"c.txt", 5, &h3);
                void *op1 = NULL, *op2 = NULL, *f1_insp = NULL, *f2_insp = NULL, *f1 = NULL, *f2 = NULL;
                CHECK(fv->CreateFileAsync(folder, h1, 1 /* ReplaceExisting */, &op1) == S_OK && op1, "CreateFile a.txt");
                CHECK(fv->CreateFileAsync(folder, h2, 1 /* ReplaceExisting */, &op2) == S_OK && op2, "CreateFile b.txt");
                if (op1) { (*(IAsyncOpVtbl_ **)op1)->GetResults(op1, &f1_insp); ((IUnknown *)op1)->lpVtbl->Release((IUnknown *)op1); }
                if (op2) { (*(IAsyncOpVtbl_ **)op2)->GetResults(op2, &f2_insp); ((IUnknown *)op2)->lpVtbl->Release((IUnknown *)op2); }
                if (f1_insp) { ((IUnknown *)f1_insp)->lpVtbl->QueryInterface((IUnknown *)f1_insp, &kIID_IStorageFile, &f1); ((IUnknown *)f1_insp)->lpVtbl->Release((IUnknown *)f1_insp); }
                if (f2_insp) { ((IUnknown *)f2_insp)->lpVtbl->QueryInterface((IUnknown *)f2_insp, &kIID_IStorageFile, &f2); ((IUnknown *)f2_insp)->lpVtbl->Release((IUnknown *)f2_insp); }

                if (f1 && f2) {
                    IStorageFileVtbl_ *sfv = *(IStorageFileVtbl_ **)f1;
                    /* OpenTransactedWriteAsync: NULL/RO/NOACCESS/valid */
                    CHECK(sfv->OpenTransactedWriteAsync(f1, NULL) == E_POINTER, "OpenTx(NULL)");
                    CHECK(sfv->OpenTransactedWriteAsync(f1, (void **)g_ro) == E_POINTER, "OpenTx(RO)");
                    void *txop = NULL;
                    CHECK(sfv->OpenTransactedWriteAsync(f1, &txop) == S_OK && txop, "OpenTx(valid)");
                    if (txop) ((IUnknown *)txop)->lpVtbl->Release((IUnknown *)txop);

                    /* CopyOverload: RO + valid */
                    CHECK(sfv->CopyOverload(f1, folder, h3, 1, (void **)g_ro) == E_POINTER, "CopyOverload(RO)");
                    void *cpop = NULL;
                    CHECK(sfv->CopyOverload(f1, folder, h3, 1, &cpop) == S_OK && cpop, "CopyOverload(valid)");
                    if (cpop) ((IUnknown *)cpop)->lpVtbl->Release((IUnknown *)cpop);

                    /* CopyAndReplaceAsync + CompletedWsAsyncAction::get_Completed */
                    CHECK(sfv->CopyAndReplaceAsync(f1, f2, (void **)g_ro) == E_POINTER, "CopyAndReplace(RO)");
                    void *crop = NULL;
                    CHECK(sfv->CopyAndReplaceAsync(f1, f2, &crop) == S_OK && crop, "CopyAndReplace(valid)");
                    if (crop) {
                        IAsyncActionVtbl_ *av = *(IAsyncActionVtbl_ **)crop;
                        TestAsyncHandler ah2 = { &g_ah_vtbl, 1, 0 };
                        CHECK(av->put_Completed(crop, &ah2) == S_OK && ah2.invoked == 1, "AsyncAction put_Completed");
                        CHECK(av->get_Completed(crop, NULL) == E_POINTER, "AsyncAction get_Completed(NULL)");
                        CHECK(av->get_Completed(crop, (void **)g_ro) == E_POINTER, "AsyncAction get_Completed(RO)");
                        void *gh = NULL;
                        CHECK(av->get_Completed(crop, &gh) == S_OK && gh == &ah2, "AsyncAction get_Completed(valid)");
                        if (gh) ((IUnknown *)gh)->lpVtbl->Release((IUnknown *)gh);
                        ((IUnknown *)crop)->lpVtbl->Release((IUnknown *)crop);
                        CHECK(ah2.refs == 1, "AsyncAction handler refs=%ld", (long)ah2.refs);
                    }

                    /* MoveAndReplaceAsync: RO + valid */
                    CHECK(sfv->MoveAndReplaceAsync(f1, f2, (void **)g_ro) == E_POINTER, "MoveAndReplace(RO)");
                    void *mvop = NULL;
                    CHECK(sfv->MoveAndReplaceAsync(f1, f2, &mvop) == S_OK && mvop, "MoveAndReplace(valid)");
                    if (mvop) ((IUnknown *)mvop)->lpVtbl->Release((IUnknown *)mvop);
                }
                if (f1) ((IUnknown *)f1)->lpVtbl->Release((IUnknown *)f1);
                if (f2) ((IUnknown *)f2)->lpVtbl->Release((IUnknown *)f2);
                pWds(h1); pWds(h2); pWds(h3);

                /* GetFilesAsync -> WsInspectableVecViewObj::GetAt + WsInspectableIterObj::get_Current */
                void *gfop = NULL, *vec_insp = NULL, *vec = NULL, *iter_ab = NULL, *itor = NULL;
                CHECK(fv->GetFilesAsync(folder, &gfop) == S_OK && gfop, "GetFilesAsync");
                if (gfop) { (*(IAsyncOpVtbl_ **)gfop)->GetResults(gfop, &vec_insp); ((IUnknown *)gfop)->lpVtbl->Release((IUnknown *)gfop); }
                if (vec_insp) {
                    ((IUnknown *)vec_insp)->lpVtbl->QueryInterface((IUnknown *)vec_insp, &kIID_IVectorView_StorageFile, &vec);
                    ((IUnknown *)vec_insp)->lpVtbl->QueryInterface((IUnknown *)vec_insp, &kIID_IIterable_StorageFile, &iter_ab);
                    ((IUnknown *)vec_insp)->lpVtbl->Release((IUnknown *)vec_insp);
                }
                if (vec) {
                    IVecViewVtbl_ *vv = *(IVecViewVtbl_ **)vec;
                    uint32_t sz = 0;
                    CHECK(vv->get_Size(vec, &sz) == S_OK && sz >= 1, "VecView get_Size=%u", sz);
                    CHECK(vv->GetAt(vec, 0, NULL) == E_POINTER, "VecView GetAt(NULL)");
                    CHECK(vv->GetAt(vec, 0, (void **)g_ro) == E_POINTER, "VecView GetAt(RO)");
                    CHECK(vv->GetAt(vec, 0, (void **)g_noaccess) == E_POINTER, "VecView GetAt(NOACCESS)");
                    void *item0 = NULL;
                    CHECK(vv->GetAt(vec, 0, &item0) == S_OK && item0 != NULL, "VecView GetAt(valid)");
                    if (item0) ((IUnknown *)item0)->lpVtbl->Release((IUnknown *)item0);
                    ((IUnknown *)vec)->lpVtbl->Release((IUnknown *)vec);
                }
                if (iter_ab) {
                    CHECK((*(IIterableVtbl_ **)iter_ab)->First(iter_ab, &itor) == S_OK && itor, "Iterable First");
                    ((IUnknown *)iter_ab)->lpVtbl->Release((IUnknown *)iter_ab);
                }
                if (itor) {
                    IIteratorVtbl_ *iv = *(IIteratorVtbl_ **)itor;
                    CHECK(iv->get_Current(itor, NULL) == E_POINTER, "Iter get_Current(NULL)");
                    CHECK(iv->get_Current(itor, (void **)g_ro) == E_POINTER, "Iter get_Current(RO)");
                    CHECK(iv->get_Current(itor, (void **)g_noaccess) == E_POINTER, "Iter get_Current(NOACCESS)");
                    void *cur = NULL;
                    CHECK(iv->get_Current(itor, &cur) == S_OK && cur != NULL, "Iter get_Current(valid)");
                    if (cur) ((IUnknown *)cur)->lpVtbl->Release((IUnknown *)cur);
                    ((IUnknown *)itor)->lpVtbl->Release((IUnknown *)itor);
                }
                ((IUnknown *)folder)->lpVtbl->Release((IUnknown *)folder);
            }
            ((IUnknown *)sfs)->lpVtbl->Release((IUnknown *)sfs);
        }

        /* Clean up temp files & dir */
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%s\\a.txt", sub_dir); DeleteFileW(p);
        swprintf(p, MAX_PATH, L"%s\\b.txt", sub_dir); DeleteFileW(p);
        swprintf(p, MAX_PATH, L"%s\\c.txt", sub_dir); DeleteFileW(p);
        RemoveDirectoryW(sub_dir);
    }

    /* 1c. EnumShellItemsObj::Next + Clone */
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "load windows.storage.dll");
    if (hws) {
        typedef HRESULT (WINAPI *enum_si_fn)(IEnumIDList *, REFIID, void **);
        enum_si_fn pEnumSI = (enum_si_fn)(void *)GetProcAddress(hws, "EnumShellItemsFromEnumFullIdList");
        CHECK(pEnumSI != NULL, "EnumShellItemsFromEnumFullIdList export");
        LPITEMIDLIST pidl = NULL;
        SHParseDisplayName(L"C:\\", NULL, &pidl, 0, NULL);
        if (pEnumSI && pidl) {
            MockEnumIDList me = { &g_me_vtbl, 1, 0, pidl };
            IEnumShellItems *esi = NULL;
            HRESULT hr = pEnumSI((IEnumIDList *)&me, &kIID_IEnumShellItems_T, (void **)&esi);
            CHECK(hr == S_OK && esi != NULL, "EnumShellItemsFromEnumFullIdList hr=%#lx", (unsigned long)hr);
            if (esi) {
                IShellItem *si = NULL;
                ULONG fetched = 0;
                CHECK(IEnumShellItems_Next(esi, 1, NULL, &fetched) == E_POINTER || FAILED(IEnumShellItems_Next(esi, 1, NULL, &fetched)), "EnumSI Next(NULL rgelt)");
                CHECK(IEnumShellItems_Next(esi, 1, (IShellItem **)g_ro, &fetched) == E_POINTER, "EnumSI Next(RO rgelt)");
                CHECK(IEnumShellItems_Next(esi, 1, &si, (ULONG *)g_ro) == E_POINTER, "EnumSI Next(RO fetched)");
                IEnumShellItems_Reset(esi);
                CHECK(IEnumShellItems_Next(esi, 1, &si, &fetched) == S_OK && fetched == 1 && si != NULL, "EnumSI Next(valid)");
                if (si) IShellItem_Release(si);

                CHECK(IEnumShellItems_Clone(esi, NULL) == E_POINTER, "EnumSI Clone(NULL)");
                CHECK(IEnumShellItems_Clone(esi, (IEnumShellItems **)g_ro) == E_POINTER, "EnumSI Clone(RO)");
                IEnumShellItems *cl = NULL;
                CHECK(IEnumShellItems_Clone(esi, &cl) == S_OK && cl != NULL, "EnumSI Clone(valid)");
                if (cl) IEnumShellItems_Release(cl);
                IEnumShellItems_Release(esi);
            }
            ILFree(pidl);
        }
    }

    pRoUninit();
}

/* =========================================================================
 * 2. dwrite_fontset.cpp
 * ========================================================================= */
typedef struct {
    IDWriteFontDownloadListener iface;
    LONG refs;
} TestDlListener;

static HRESULT STDMETHODCALLTYPE dl_qi(IDWriteFontDownloadListener *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontDownloadListener)) {
        IDWriteFontDownloadListener_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dl_addref(IDWriteFontDownloadListener *iface) { return (ULONG)InterlockedIncrement(&((TestDlListener *)iface)->refs); }
static ULONG STDMETHODCALLTYPE dl_release(IDWriteFontDownloadListener *iface) { return (ULONG)InterlockedDecrement(&((TestDlListener *)iface)->refs); }
static void STDMETHODCALLTYPE dl_completed(IDWriteFontDownloadListener *iface, IDWriteFontDownloadQueue *q, IUnknown *ctx, HRESULT hr)
{ (void)iface; (void)q; (void)ctx; (void)hr; }
static IDWriteFontDownloadListenerVtbl g_dl_vtbl = { dl_qi, dl_addref, dl_release, dl_completed };

static void test_dwrite_fontset(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "load dwrite.dll");
    if (!hdw) return;

    typedef HRESULT (WINAPI *dw_create_fn)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_fn pCreate = (dw_create_fn)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory6 *f6 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory6, (IUnknown **)&f6);
    CHECK(hr == S_OK && f6 != NULL, "DWriteCreateFactory(IDWriteFactory6) hr=%#lx", (unsigned long)hr);
    if (!f6) return;

    /* 2a. FontDownloadQueue::AddListener */
    IDWriteFontDownloadQueue *q = NULL;
    CHECK(IDWriteFactory3_GetFontDownloadQueue((IDWriteFactory3 *)f6, &q) == S_OK && q, "GetFontDownloadQueue");
    if (q) {
        TestDlListener dl = { { &g_dl_vtbl }, 1 };
        UINT32 tok = 0;
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, NULL) == E_INVALIDARG, "AddListener(NULL tok)");
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, (UINT32 *)g_ro) == E_INVALIDARG, "AddListener(RO tok)");
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, (UINT32 *)g_noaccess) == E_INVALIDARG, "AddListener(NOACCESS tok)");
        CHECK(dl.refs == 1, "AddListener(bad tok) no ref leak refs=%ld", (long)dl.refs);
        CHECK(IDWriteFontDownloadQueue_AddListener(q, (IDWriteFontDownloadListener *)g_noaccess, &tok) == E_INVALIDARG, "AddListener(NOACCESS listener)");
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, &tok) == S_OK && tok != 0, "AddListener(valid)");
        CHECK(IDWriteFontDownloadQueue_RemoveListener(q, tok) == S_OK, "RemoveListener(valid)");
        CHECK(dl.refs == 1, "RemoveListener refs=%ld", (long)dl.refs);
        IDWriteFontDownloadQueue_Release(q);
    }

    /* 2b. System IDWriteFontSet / IDWriteFontSet1 / IDWriteFontSet4 + IDWriteFontFaceReference / 1 */
    IDWriteFontSet *fs = NULL;
    CHECK(IDWriteFactory3_GetSystemFontSet((IDWriteFactory3 *)f6, &fs) == S_OK && fs, "GetSystemFontSet");
    if (fs) {
        UINT32 cnt = IDWriteFontSet_GetFontCount(fs);
        CHECK(cnt > 0, "SystemFontSet count=%u", cnt);

        /* FontSet::GetFontFaceReference */
        CHECK(IDWriteFontSet_GetFontFaceReference(fs, 0, NULL) == E_INVALIDARG, "FS GetFontFaceRef(NULL)");
        CHECK(IDWriteFontSet_GetFontFaceReference(fs, 0, (IDWriteFontFaceReference **)g_ro) == E_INVALIDARG, "FS GetFontFaceRef(RO)");
        IDWriteFontFaceReference *ref0 = NULL;
        CHECK(IDWriteFontSet_GetFontFaceReference(fs, 0, &ref0) == S_OK && ref0, "FS GetFontFaceRef(valid)");

        if (ref0) {
            /* FontFaceReference::CreateFontFaceWithSimulations, GetFontFile, GetFileTime */
            CHECK(IDWriteFontFaceReference_CreateFontFaceWithSimulations(ref0, DWRITE_FONT_SIMULATIONS_NONE, NULL) == E_INVALIDARG, "FFR CreateFontFace(NULL)");
            CHECK(IDWriteFontFaceReference_CreateFontFaceWithSimulations(ref0, DWRITE_FONT_SIMULATIONS_NONE, (IDWriteFontFace3 **)g_ro) == E_INVALIDARG, "FFR CreateFontFace(RO)");
            IDWriteFontFace3 *ff3 = NULL;
            CHECK(IDWriteFontFaceReference_CreateFontFace(ref0, &ff3) == S_OK && ff3, "FFR CreateFontFace(valid)");

            CHECK(IDWriteFontFaceReference_GetFontFile(ref0, NULL) == E_INVALIDARG, "FFR GetFontFile(NULL)");
            CHECK(IDWriteFontFaceReference_GetFontFile(ref0, (IDWriteFontFile **)g_ro) == E_INVALIDARG, "FFR GetFontFile(RO)");
            IDWriteFontFile *ffile = NULL;
            CHECK(IDWriteFontFaceReference_GetFontFile(ref0, &ffile) == S_OK && ffile, "FFR GetFontFile(valid)");

            CHECK(IDWriteFontFaceReference_GetFileTime(ref0, NULL) == E_INVALIDARG, "FFR GetFileTime(NULL)");
            CHECK(IDWriteFontFaceReference_GetFileTime(ref0, (FILETIME *)g_ro) == E_INVALIDARG, "FFR GetFileTime(RO)");
            FILETIME ft = { 0, 0 };
            CHECK(IDWriteFontFaceReference_GetFileTime(ref0, &ft) == S_OK, "FFR GetFileTime(valid)");

            /* IDWriteFontFaceReference1::CreateFontFace */
            IDWriteFontFaceReference1 *ref1 = NULL;
            CHECK(IDWriteFontFaceReference_QueryInterface(ref0, &IID_IDWriteFontFaceReference1, (void **)&ref1) == S_OK && ref1, "QI FFR1");
            if (ref1) {
                CHECK(IDWriteFontFaceReference1_CreateFontFace(ref1, NULL) == E_INVALIDARG, "FFR1 CreateFontFace(NULL)");
                CHECK(IDWriteFontFaceReference1_CreateFontFace(ref1, (IDWriteFontFace5 **)g_ro) == E_INVALIDARG, "FFR1 CreateFontFace(RO)");
                IDWriteFontFace5 *ff5 = NULL;
                CHECK(IDWriteFontFaceReference1_CreateFontFace(ref1, &ff5) == S_OK && ff5, "FFR1 CreateFontFace(valid)");
                if (ff5) IDWriteFontFace5_Release(ff5);
                IDWriteFontFaceReference1_Release(ref1);
            }

            /* FontSet::FindFontFaceReference & FindFontFace */
            UINT32 idx = 0; BOOL exists = FALSE;
            CHECK(IDWriteFontSet_FindFontFaceReference(fs, ref0, (UINT32 *)g_ro, &exists) == E_INVALIDARG, "FindFFR(RO idx)");
            CHECK(IDWriteFontSet_FindFontFaceReference(fs, ref0, &idx, (BOOL *)g_ro) == E_INVALIDARG, "FindFFR(RO exists)");
            CHECK(IDWriteFontSet_FindFontFaceReference(fs, ref0, &idx, &exists) == S_OK && exists && idx == 0, "FindFFR(valid)");

            if (ff3) {
                CHECK(IDWriteFontSet_FindFontFace(fs, (IDWriteFontFace *)ff3, (UINT32 *)g_ro, &exists) == E_INVALIDARG, "FindFF(RO idx)");
                CHECK(IDWriteFontSet_FindFontFace(fs, (IDWriteFontFace *)ff3, &idx, (BOOL *)g_ro) == E_INVALIDARG, "FindFF(RO exists)");
                CHECK(IDWriteFontSet_FindFontFace(fs, (IDWriteFontFace *)ff3, &idx, &exists) == S_OK && exists && idx == 0, "FindFF(valid)");
                IDWriteFontFace3_Release(ff3);
            }

            /* 2c. FontSetBuilder2::AddFont */
            IDWriteFontSetBuilder2 *b2 = NULL;
            CHECK(IDWriteFactory6_CreateFontSetBuilder(f6, &b2) == S_OK && b2, "CreateFontSetBuilder2");
            if (b2 && ffile) {
                DWRITE_FONT_AXIS_VALUE av = { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f };
                DWRITE_FONT_AXIS_RANGE ar = { DWRITE_FONT_AXIS_TAG_WEIGHT, 100.0f, 900.0f };
                CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE,
                    (const DWRITE_FONT_AXIS_VALUE *)g_noaccess, 1, NULL, 0, NULL, 0) == E_INVALIDARG, "AddFont(NOACCESS values)");
                CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE,
                    NULL, 0, (const DWRITE_FONT_AXIS_RANGE *)g_noaccess, 1, NULL, 0) == E_INVALIDARG, "AddFont(NOACCESS ranges)");
                CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE,
                    &av, 1, &ar, 1, NULL, 0) == S_OK, "AddFont(valid)");
            }
            if (b2) IDWriteFontSetBuilder2_Release(b2);
            if (ffile) IDWriteFontFile_Release(ffile);
            IDWriteFontFaceReference_Release(ref0);
        }

        /* 2d. IDWriteFontSet1 & IDWriteFontSet4 methods */
        IDWriteFontSet1 *fs1 = NULL;
        CHECK(IDWriteFontSet_QueryInterface(fs, &IID_IDWriteFontSet1, (void **)&fs1) == S_OK && fs1, "QI FontSet1");
        if (fs1) {
            DWRITE_FONT_AXIS_VALUE av = { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f };
            DWRITE_FONT_AXIS_RANGE ar = { DWRITE_FONT_AXIS_TAG_WEIGHT, 100.0f, 900.0f };
            UINT32 idx0 = 0, out_idx[4] = {0}, actual = 0;
            IDWriteFontSet1 *sub = NULL;

            /* GetMatchingFonts(prop, axis_values) */
            CHECK(IDWriteFontSet1_GetMatchingFonts(fs1, NULL, (const DWRITE_FONT_AXIS_VALUE *)g_noaccess, 1, &sub) == E_INVALIDARG, "FS1 GetMatching(NOACCESS av)");
            CHECK(IDWriteFontSet1_GetMatchingFonts(fs1, NULL, &av, 1, (IDWriteFontSet1 **)g_ro) == E_INVALIDARG, "FS1 GetMatching(RO out)");
            CHECK(IDWriteFontSet1_GetMatchingFonts(fs1, NULL, &av, 1, &sub) == S_OK && sub, "FS1 GetMatching(valid)");
            if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

            /* GetFirstFontResources */
            CHECK(IDWriteFontSet1_GetFirstFontResources(fs1, NULL) == E_INVALIDARG, "FS1 GetFirstRes(NULL)");
            CHECK(IDWriteFontSet1_GetFirstFontResources(fs1, (IDWriteFontSet1 **)g_ro) == E_INVALIDARG, "FS1 GetFirstRes(RO)");
            CHECK(IDWriteFontSet1_GetFirstFontResources(fs1, &sub) == S_OK && sub, "FS1 GetFirstRes(valid)");
            if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

            /* GetFilteredFonts(indices) */
            CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, (const UINT32 *)g_noaccess, 1, &sub) == E_INVALIDARG, "FS1 GetFilteredIdx(NOACCESS)");
            CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, &idx0, 1, (IDWriteFontSet1 **)g_ro) == E_INVALIDARG, "FS1 GetFilteredIdx(RO)");
            CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, &idx0, 1, &sub) == S_OK && sub, "FS1 GetFilteredIdx(valid)");
            if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

            /* GetFilteredFonts(axis_ranges) */
            CHECK(IDWriteFontSet1_GetFilteredFonts_(fs1, (const DWRITE_FONT_AXIS_RANGE *)g_noaccess, 1, TRUE, &sub) == E_INVALIDARG, "FS1 GetFilteredRng(NOACCESS)");
            CHECK(IDWriteFontSet1_GetFilteredFonts_(fs1, &ar, 1, TRUE, (IDWriteFontSet1 **)g_ro) == E_INVALIDARG, "FS1 GetFilteredRng(RO)");
            CHECK(IDWriteFontSet1_GetFilteredFonts_(fs1, &ar, 1, TRUE, &sub) == S_OK && sub, "FS1 GetFilteredRng(valid)");
            if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

            /* GetFilteredFontIndices(axis_ranges) */
            CHECK(IDWriteFontSet1_GetFilteredFontIndices_(fs1, (const DWRITE_FONT_AXIS_RANGE *)g_noaccess, 1, TRUE, out_idx, 4, &actual) == E_INVALIDARG, "FS1 GetFilteredIndices(NOACCESS)");
            CHECK(IDWriteFontSet1_GetFilteredFontIndices_(fs1, &ar, 1, TRUE, out_idx, 4, (UINT32 *)g_ro) == E_INVALIDARG, "FS1 GetFilteredIndices(RO actual)");
            hr = IDWriteFontSet1_GetFilteredFontIndices_(fs1, &ar, 1, TRUE, out_idx, 4, &actual);
            CHECK(hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "FS1 GetFilteredIndices(valid) hr=%#lx", (unsigned long)hr);

            /* GetFontFaceReference1, CreateFontResource, CreateFontFace */
            IDWriteFontFaceReference1 *fr1 = NULL;
            CHECK(IDWriteFontSet1_GetFontFaceReference(fs1, 0, (IDWriteFontFaceReference1 **)g_ro) == E_INVALIDARG, "FS1 GetFFR1(RO)");
            CHECK(IDWriteFontSet1_GetFontFaceReference(fs1, 0, &fr1) == S_OK && fr1, "FS1 GetFFR1(valid)");
            if (fr1) IDWriteFontFaceReference1_Release(fr1);

            IDWriteFontResource *fres = NULL;
            CHECK(IDWriteFontSet1_CreateFontResource(fs1, 0, (IDWriteFontResource **)g_ro) == E_INVALIDARG, "FS1 CreateRes(RO)");
            CHECK(IDWriteFontSet1_CreateFontResource(fs1, 0, &fres) == S_OK && fres, "FS1 CreateRes(valid)");
            if (fres) IDWriteFontResource_Release(fres);

            IDWriteFontFace5 *ff5 = NULL;
            CHECK(IDWriteFontSet1_CreateFontFace(fs1, 0, (IDWriteFontFace5 **)g_ro) == E_INVALIDARG, "FS1 CreateFF(RO)");
            CHECK(IDWriteFontSet1_CreateFontFace(fs1, 0, &ff5) == S_OK && ff5, "FS1 CreateFF(valid)");
            if (ff5) IDWriteFontFace5_Release(ff5);

            IDWriteFontSet1_Release(fs1);
        }

        IDWriteFontSet4 *fs4 = NULL;
        CHECK(IDWriteFontSet_QueryInterface(fs, &IID_IDWriteFontSet4, (void **)&fs4) == S_OK && fs4, "QI FontSet4");
        if (fs4) {
            DWRITE_FONT_AXIS_VALUE av = { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f };
            IDWriteFontSet4 *sub4 = NULL;
            CHECK(IDWriteFontSet4_GetMatchingFonts(fs4, L"Arial", (const DWRITE_FONT_AXIS_VALUE *)g_noaccess, 1, 0, &sub4) == E_INVALIDARG, "FS4 GetMatching(NOACCESS)");
            CHECK(IDWriteFontSet4_GetMatchingFonts(fs4, L"Arial", &av, 1, 0, (IDWriteFontSet4 **)g_ro) == E_INVALIDARG, "FS4 GetMatching(RO)");
            CHECK(IDWriteFontSet4_GetMatchingFonts(fs4, L"Arial", &av, 1, 0, &sub4) == S_OK && sub4, "FS4 GetMatching(valid)");
            if (sub4) IDWriteFontSet4_Release(sub4);
            IDWriteFontSet4_Release(fs4);
        }

        IDWriteFontSet_Release(fs);
    }

    IDWriteFactory6_Release(f6);
}

/* =========================================================================
 * 3. oleaut32_typelib.cpp (StdDispatch::GetTypeInfo)
 * ========================================================================= */
typedef struct {
    const void *const *lpVtbl;
    LONG refs;
} MockTypeInfo;

static HRESULT WINAPI mti_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        InterlockedIncrement(&((MockTypeInfo *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(void *iface) { return (ULONG)InterlockedIncrement(&((MockTypeInfo *)iface)->refs); }
static ULONG WINAPI mti_release(void *iface) { return (ULONG)InterlockedDecrement(&((MockTypeInfo *)iface)->refs); }
static HRESULT WINAPI mti_getidsofnames(void *iface, LPOLESTR *names, UINT c, MEMBERID *ids)
{ (void)iface; (void)names; (void)c; (void)ids; return S_OK; }
static HRESULT WINAPI mti_invoke(void *iface, void *inst, MEMBERID id, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)iface; (void)inst; (void)id; (void)fl; (void)dp; (void)res; (void)ei; (void)ae; return S_OK; }

static const void *const g_mti_vtbl[22] = {
    (const void *)mti_qi,
    (const void *)mti_addref,
    (const void *)mti_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (const void *)mti_getidsofnames,
    (const void *)mti_invoke,
};

static void test_oleaut32_typelib(void)
{
    MockTypeInfo mti = { g_mti_vtbl, 1 };
    IUnknown *unk = NULL;
    HRESULT hr = CreateStdDispatch(NULL, (void *)1, (ITypeInfo *)&mti, &unk);
    CHECK(hr == S_OK && unk != NULL, "CreateStdDispatch hr=%#lx", (unsigned long)hr);
    if (!unk) return;

    IDispatch *disp = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "StdDispatch QI IDispatch hr=%#lx", (unsigned long)hr);
    if (disp) {
        LONG refs_before = mti.refs;
        ITypeInfo *got = (ITypeInfo *)0x1;
        CHECK(IDispatch_GetTypeInfo(disp, 0, 0, NULL) == E_INVALIDARG, "StdDispatch::GetTypeInfo(NULL)");
        CHECK(IDispatch_GetTypeInfo(disp, 0, 0, (ITypeInfo **)g_ro) == E_POINTER, "StdDispatch::GetTypeInfo(RO)");
        CHECK(IDispatch_GetTypeInfo(disp, 0, 0, (ITypeInfo **)g_noaccess) == E_POINTER, "StdDispatch::GetTypeInfo(NOACCESS)");
        CHECK(mti.refs == refs_before, "StdDispatch::GetTypeInfo(bad out) no ref leak refs=%ld expected=%ld", (long)mti.refs, (long)refs_before);

        CHECK(IDispatch_GetTypeInfo(disp, 1, 0, &got) == DISP_E_BADINDEX && got == NULL, "StdDispatch::GetTypeInfo(bad idx)");

        got = NULL;
        CHECK(IDispatch_GetTypeInfo(disp, 0, 0, &got) == S_OK && got == (ITypeInfo *)&mti, "StdDispatch::GetTypeInfo(valid)");
        CHECK(mti.refs == refs_before + 1, "StdDispatch::GetTypeInfo(valid) refcount=%ld", (long)mti.refs);
        if (got) ITypeInfo_Release(got);
        CHECK(mti.refs == refs_before, "StdDispatch::GetTypeInfo after release=%ld", (long)mti.refs);

        IDispatch_Release(disp);
    }
    IUnknown_Release(unk);
    CHECK(mti.refs == 1, "MockTypeInfo final refs=%ld", (long)mti.refs);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro != NULL, "VirtualAlloc guard pages");
    if (!g_noaccess || !g_ro) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_windows_storage();
    test_dwrite_fontset();
    test_oleaut32_typelib();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H32_COMDAT_B5_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H32_COMDAT_B5_1440 OK (%d checks)\n", g_pass);
    return 0;
}
