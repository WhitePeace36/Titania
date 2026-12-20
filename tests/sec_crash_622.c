/*
 * Regression suite for Wave 622 secondary conformance crashes:
 *   1. windows.applicationmodel: PackageManager::FindPackages non-empty Package + StorageFolder/IStorageItem
 *   2. windows.media.speech: singleton factories + SynthesizeTextToStreamAsync / SynthesizeSsmlToStreamAsync
 *   3. wintypes: DataWriter DetachBuffer default capacity, StoreAsync -> InMemoryRandomAccessStream, Close/DetachStream
 *   4. uiautomationcore: UiaNodeFromProvider get_ProviderOptions check + UiaGetPropertyValue(ProviderDescription) format
 *   5. imm32: ImmGetCandidateListW / ImmGetCandidateListA / ImmGetCandidateListCountW reading hCandInfo
 *   6. shell32: ShellFolderViewDual3 GetTypeInfo + ShellWindows Register/OnNavigate/FindWindowSW/Revoke + DesktopDispatch IWebBrowser2/ITypeInfo
 *   7. shell32: CLSID_MyComputer COM registration (IShellFolder + IPersistFolder)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <exdisp.h>
#include <shldisp.h>
#include <imm.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef LPCWSTR (WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_, REFIID, void **);

static pfn_RoInitialize pRoInitialize;
static pfn_RoUninitialize pRoUninitialize;
static pfn_WindowsCreateString pWinCreateStr;
static pfn_WindowsDeleteString pWinDeleteStr;
static pfn_WindowsGetStringRawBuffer pWinRawStr;
static pfn_RoGetActivationFactory pRoGetFactory;

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    if (pWinCreateStr) pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

/* Common WinRT GUIDs & minimal C vtables */
static const GUID MY_IID_IActivationFactory      = {0x00000035,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID MY_IID_IPackageManager         = {0x9a7d4b65,0x5e8f,0x4fc7,{0xa2,0xe5,0x7f,0x69,0x25,0xcb,0x8b,0x53}};
static const GUID MY_IID_IStorageItem            = {0x4207a996,0xca2f,0x42f7,{0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30}};
static const GUID MY_IID_ISpeechSynthesizer      = {0xce9f7c76,0x97f4,0x4ced,{0xad,0x68,0xd5,0x1c,0x45,0x8e,0x45,0xc6}};
static const GUID MY_IID_IAsyncOp_SSStream       = {0xdf9d48ad,0x9cea,0x560c,{0x9e,0xdc,0xcb,0x88,0x52,0xcb,0x55,0xe3}};
static const GUID MY_IID_IVectorView_MediaMarker = {0xb543562c,0x02b1,0x5824,{0x80,0xa8,0x98,0x54,0x13,0x0c,0xda,0xdd}};
static const GUID MY_IID_IDataWriterFactory      = {0x338c67c2,0x8b84,0x4c2b,{0x9c,0x50,0x7b,0x87,0x67,0x84,0x7a,0x1f}};
static const GUID MY_IID_IBufferByteAccess       = {0x905a0fef,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda}};
static const GUID MY_IID_IRandomAccessStream     = {0x905a0fe1,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda}};
static const GUID MY_IID_IInputStream            = {0x905a0fe2,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda}};
static const GUID MY_IID_IOutputStream           = {0x905a0fe6,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda}};

#define INSP_SLOTS(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *); \
    HRESULT (WINAPI *GetIids)(T *, ULONG *, GUID **); \
    HRESULT (WINAPI *GetRuntimeClassName)(T *, HSTRING_ *); \
    HRESULT (WINAPI *GetTrustLevel)(T *, int *);

typedef struct IActFac_c IActFac_c;
typedef struct { INSP_SLOTS(IActFac_c) HRESULT (WINAPI *ActivateInstance)(IActFac_c *, void **); } IActFac_Vtbl;
struct IActFac_c { const IActFac_Vtbl *lpVtbl; };

typedef struct IItor_c IItor_c;
typedef struct {
    INSP_SLOTS(IItor_c)
    HRESULT (WINAPI *get_Current)(IItor_c *, void **);
    HRESULT (WINAPI *get_HasCurrent)(IItor_c *, BYTE *);
    HRESULT (WINAPI *MoveNext)(IItor_c *, BYTE *);
} IItor_Vtbl;
struct IItor_c { const IItor_Vtbl *lpVtbl; };

typedef struct IItbl_c IItbl_c;
typedef struct { INSP_SLOTS(IItbl_c) HRESULT (WINAPI *First)(IItbl_c *, IItor_c **); } IItbl_Vtbl;
struct IItbl_c { const IItbl_Vtbl *lpVtbl; };

typedef struct IPkgMgr_c IPkgMgr_c;
typedef struct {
    INSP_SLOTS(IPkgMgr_c)
    void *pad[5];
    HRESULT (WINAPI *FindPackages)(IPkgMgr_c *, IItbl_c **);
} IPkgMgr_Vtbl;
struct IPkgMgr_c { const IPkgMgr_Vtbl *lpVtbl; };

typedef struct IPkg_c IPkg_c;
typedef struct {
    INSP_SLOTS(IPkg_c)
    HRESULT (WINAPI *get_Id)(IPkg_c *, void **);
    HRESULT (WINAPI *get_InstalledLocation)(IPkg_c *, IUnknown **);
} IPkg_Vtbl;
struct IPkg_c { const IPkg_Vtbl *lpVtbl; };

typedef struct IStgItem_c IStgItem_c;
typedef struct {
    INSP_SLOTS(IStgItem_c)
    void *pad[5];
    HRESULT (WINAPI *get_Name)(IStgItem_c *, HSTRING_ *);
    HRESULT (WINAPI *get_Path)(IStgItem_c *, HSTRING_ *);
} IStgItem_Vtbl;
struct IStgItem_c { const IStgItem_Vtbl *lpVtbl; };

/* ---- 1. windows.applicationmodel: PackageManager::FindPackages ---- */
static void test_appmodel(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Management.Deployment.PackageManager");
    IActFac_c *fac = NULL;
    HRESULT hr = pRoGetFactory(cls, &MY_IID_IActivationFactory, (void **)&fac);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && fac, "appmodel: RoGetActivationFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    IUnknown *inst = NULL;
    hr = fac->lpVtbl->ActivateInstance(fac, (void **)&inst);
    fac->lpVtbl->Release(fac);
    CHECK(hr == S_OK && inst, "appmodel: ActivateInstance hr=%#lx", (unsigned long)hr);
    if (!inst) return;

    IPkgMgr_c *pm = NULL;
    hr = IUnknown_QueryInterface(inst, &MY_IID_IPackageManager, (void **)&pm);
    IUnknown_Release(inst);
    CHECK(hr == S_OK && pm, "appmodel: QI IPackageManager hr=%#lx", (unsigned long)hr);
    if (!pm) return;

    IItbl_c *pkgs = NULL;
    hr = pm->lpVtbl->FindPackages(pm, &pkgs);
    CHECK(hr == S_OK && pkgs, "appmodel: FindPackages hr=%#lx", (unsigned long)hr);
    if (pkgs) {
        IItor_c *it = NULL;
        hr = pkgs->lpVtbl->First(pkgs, &it);
        CHECK(hr == S_OK && it, "appmodel: First hr=%#lx", (unsigned long)hr);
        if (it) {
            IPkg_c *pkg = NULL;
            hr = it->lpVtbl->get_Current(it, (void **)&pkg);
            CHECK(hr == S_OK && pkg, "appmodel: get_Current hr=%#lx", (unsigned long)hr);
            if (pkg) {
                IUnknown *folder = NULL;
                hr = pkg->lpVtbl->get_InstalledLocation(pkg, &folder);
                CHECK(hr == S_OK && folder, "appmodel: get_InstalledLocation hr=%#lx", (unsigned long)hr);
                if (folder) {
                    IStgItem_c *si = NULL;
                    hr = IUnknown_QueryInterface(folder, &MY_IID_IStorageItem, (void **)&si);
                    CHECK(hr == S_OK && si, "appmodel: QI IStorageItem hr=%#lx", (unsigned long)hr);
                    if (si) {
                        HSTRING_ path = NULL;
                        hr = si->lpVtbl->get_Path(si, &path);
                        CHECK(hr == S_OK && path && pWinRawStr(path, NULL)[0] != 0, "appmodel: get_Path hr=%#lx", (unsigned long)hr);
                        if (path) pWinDeleteStr(path);
                        CHECK(si->lpVtbl->Release(si) == 1, "appmodel: StorageItem release");
                    }
                    CHECK(IUnknown_Release(folder) == 0, "appmodel: StorageFolder release");
                }
                pkg->lpVtbl->Release(pkg);
            }
            CHECK(it->lpVtbl->Release(it) == 0, "appmodel: iterator release");
        }
        CHECK(pkgs->lpVtbl->Release(pkgs) == 0, "appmodel: iterable release");
    }
    pm->lpVtbl->Release(pm);
}

/* ---- 2. windows.media.speech: singleton factories & SynthesizeTextToStreamAsync ---- */
typedef struct ISpeechSynth_c ISpeechSynth_c;
typedef struct {
    INSP_SLOTS(ISpeechSynth_c)
    HRESULT (WINAPI *SynthesizeTextToStreamAsync)(ISpeechSynth_c *, HSTRING_, void **);
    HRESULT (WINAPI *SynthesizeSsmlToStreamAsync)(ISpeechSynth_c *, HSTRING_, void **);
} ISpeechSynth_Vtbl;
struct ISpeechSynth_c { const ISpeechSynth_Vtbl *lpVtbl; };

typedef struct IAsyncOpPtr_c IAsyncOpPtr_c;
typedef struct {
    INSP_SLOTS(IAsyncOpPtr_c)
    HRESULT (WINAPI *put_Completed)(IAsyncOpPtr_c *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncOpPtr_c *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncOpPtr_c *, void **);
} IAsyncOpPtr_Vtbl;
struct IAsyncOpPtr_c { const IAsyncOpPtr_Vtbl *lpVtbl; };

typedef struct IAsyncOpProg_c IAsyncOpProg_c;
typedef struct {
    INSP_SLOTS(IAsyncOpProg_c)
    void *pad[4];
    HRESULT (WINAPI *GetResults)(IAsyncOpProg_c *, void **);
} IAsyncOpProg_Vtbl;
struct IAsyncOpProg_c { const IAsyncOpProg_Vtbl *lpVtbl; };

typedef struct IBuf_c IBuf_c;
typedef struct {
    INSP_SLOTS(IBuf_c)
    HRESULT (WINAPI *get_Capacity)(IBuf_c *, UINT32 *);
    HRESULT (WINAPI *get_Length)(IBuf_c *, UINT32 *);
    HRESULT (WINAPI *put_Length)(IBuf_c *, UINT32);
} IBuf_Vtbl;
struct IBuf_c { const IBuf_Vtbl *lpVtbl; };

typedef struct IBufFac_c IBufFac_c;
typedef struct { INSP_SLOTS(IBufFac_c) HRESULT (WINAPI *Create)(IBufFac_c *, UINT32, IBuf_c **); } IBufFac_Vtbl;
struct IBufFac_c { const IBufFac_Vtbl *lpVtbl; };

typedef struct IBufBA_c IBufBA_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBufBA_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBufBA_c *);
    ULONG   (WINAPI *Release)(IBufBA_c *);
    HRESULT (WINAPI *Buffer)(IBufBA_c *, BYTE **);
} IBufBA_Vtbl;
struct IBufBA_c { const IBufBA_Vtbl *lpVtbl; };

typedef struct IRas_c IRas_c;
typedef struct {
    INSP_SLOTS(IRas_c)
    HRESULT (WINAPI *get_Size)(IRas_c *, UINT64 *);
    HRESULT (WINAPI *put_Size)(IRas_c *, UINT64);
    HRESULT (WINAPI *GetInputStreamAt)(IRas_c *, UINT64, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(IRas_c *, UINT64, void **);
    HRESULT (WINAPI *get_Position)(IRas_c *, UINT64 *);
    HRESULT (WINAPI *Seek)(IRas_c *, UINT64);
} IRas_Vtbl;
struct IRas_c { const IRas_Vtbl *lpVtbl; };

typedef struct IInStm_c IInStm_c;
typedef struct {
    INSP_SLOTS(IInStm_c)
    HRESULT (WINAPI *ReadAsync)(IInStm_c *, IBuf_c *, UINT32, UINT32, IAsyncOpProg_c **);
} IInStm_Vtbl;
struct IInStm_c { const IInStm_Vtbl *lpVtbl; };

typedef struct ISss_c ISss_c;
typedef struct {
    INSP_SLOTS(ISss_c)
    HRESULT (WINAPI *get_Markers)(ISss_c *, IUnknown **);
} ISss_Vtbl;
struct ISss_c { const ISss_Vtbl *lpVtbl; };

static void test_speech(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Media.SpeechSynthesis.SpeechSynthesizer");
    HSTRING_ cls_rec = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
    IActFac_c *f1 = NULL, *f2 = NULL, *f3 = NULL;
    CHECK(pRoGetFactory(cls, &MY_IID_IActivationFactory, (void **)&f1) == S_OK && f1, "speech: factory1");
    CHECK(pRoGetFactory(cls, &MY_IID_IActivationFactory, (void **)&f2) == S_OK && f2 == f1, "speech: singleton factory1==factory2");
    CHECK(pRoGetFactory(cls_rec, &MY_IID_IActivationFactory, (void **)&f3) == S_OK && f3 && f3 != f1, "speech: recognizer factory distinct");
    pWinDeleteStr(cls);
    pWinDeleteStr(cls_rec);
    if (f3) CHECK(f3->lpVtbl->Release(f3) == 1, "speech: recognizer singleton ref==1");
    if (f2) CHECK(f2->lpVtbl->Release(f2) == 2, "speech: synth ref after f2 release==2");
    if (!f1) return;

    IUnknown *inst = NULL;
    CHECK(f1->lpVtbl->ActivateInstance(f1, (void **)&inst) == S_OK && inst, "speech: ActivateInstance");
    CHECK(f1->lpVtbl->Release(f1) == 1, "speech: synth singleton ref==1");
    /* H4: extra Release() on static singleton factory must floor at 1 (no UAF/delete) */
    CHECK(f1->lpVtbl->Release(f1) == 1, "speech: synth singleton extra release floors at 1");
    {
        HSTRING_ cls2 = mk_hstr(L"Windows.Media.SpeechSynthesis.SpeechSynthesizer");
        IActFac_c *f_again = NULL;
        CHECK(pRoGetFactory(cls2, &MY_IID_IActivationFactory, (void **)&f_again) == S_OK && f_again == f1, "speech: synth singleton alive after extra release");
        pWinDeleteStr(cls2);
        if (f_again) CHECK(f_again->lpVtbl->Release(f_again) == 1, "speech: synth singleton re-release==1");
    }
    if (!inst) return;

    ISpeechSynth_c *syn = NULL;
    CHECK(IUnknown_QueryInterface(inst, &MY_IID_ISpeechSynthesizer, (void **)&syn) == S_OK && syn, "speech: QI ISpeechSynthesizer");
    IUnknown_Release(inst);
    if (!syn) return;

    IAsyncOpPtr_c *op = NULL;
    CHECK(syn->lpVtbl->SynthesizeTextToStreamAsync(syn, NULL, (void **)&op) == S_OK && op, "speech: Synthesize(NULL)");
    if (op) { op->lpVtbl->Release(op); op = NULL; }

    HSTRING_ txt = mk_hstr(L"Hello Titania");
    CHECK(syn->lpVtbl->SynthesizeTextToStreamAsync(syn, txt, (void **)&op) == S_OK && op, "speech: Synthesize(text)");
    pWinDeleteStr(txt);
    if (op) {
        IUnknown *q = NULL;
        CHECK(op->lpVtbl->QueryInterface(op, &MY_IID_IAsyncOp_SSStream, (void **)&q) == S_OK && q, "speech: op QI IAsyncOp<SSStream>");
        if (q) IUnknown_Release(q);

        ISss_c *ss = NULL;
        CHECK(op->lpVtbl->GetResults(op, (void **)&ss) == S_OK && ss, "speech: GetResults #1");
        ISss_c *ss2 = (ISss_c *)(uintptr_t)0xdeadbeef;
        CHECK(op->lpVtbl->GetResults(op, (void **)&ss2) == S_OK && ss2 == NULL, "speech: GetResults #2 -> NULL");
        if (ss) {
            IRas_c *ras = NULL;
            UINT64 sz = 0;
            CHECK(ss->lpVtbl->QueryInterface(ss, &MY_IID_IRandomAccessStream, (void **)&ras) == S_OK && ras, "speech: QI IRAS");
            if (ras) {
                CHECK(ras->lpVtbl->get_Size(ras, &sz) == S_OK && sz > 0, "speech: stream size=%llu", (unsigned long long)sz);
                ras->lpVtbl->Release(ras);
            }
            IUnknown *markers = NULL;
            CHECK(ss->lpVtbl->get_Markers(ss, &markers) == S_OK && markers, "speech: get_Markers");
            if (markers) {
                IUnknown *mv = NULL;
                CHECK(IUnknown_QueryInterface(markers, &MY_IID_IVectorView_MediaMarker, (void **)&mv) == S_OK && mv, "speech: markers QI IVectorView");
                if (mv) IUnknown_Release(mv);
                CHECK(IUnknown_Release(markers) == 0, "speech: markers release");
            }
            CHECK(ss->lpVtbl->Release(ss) == 0, "speech: ss release == 0");
        }
        op->lpVtbl->Release(op);
    }
    syn->lpVtbl->Release(syn);
}

/* ---- 3. wintypes: DataWriter + InMemoryRandomAccessStream ---- */
typedef struct IAsyncOpU32_c IAsyncOpU32_c;
typedef struct {
    INSP_SLOTS(IAsyncOpU32_c)
    void *pad[2];
    HRESULT (WINAPI *GetResults)(IAsyncOpU32_c *, UINT32 *);
} IAsyncOpU32_Vtbl;
struct IAsyncOpU32_c { const IAsyncOpU32_Vtbl *lpVtbl; };

typedef struct IDataWriter_c IDataWriter_c;
typedef struct {
    INSP_SLOTS(IDataWriter_c)
    void *pad0[5]; /* UnstoredBufferLength, UnicodeEncoding get/put, ByteOrder get/put */
    HRESULT (WINAPI *WriteByte)(IDataWriter_c *, BYTE);
    HRESULT (WINAPI *WriteBytes)(IDataWriter_c *, UINT32, const BYTE *);
    void *pad1[16]; /* WriteBuffer..MeasureString (16 slots) */
    HRESULT (WINAPI *StoreAsync)(IDataWriter_c *, IAsyncOpU32_c **);
    HRESULT (WINAPI *FlushAsync)(IDataWriter_c *, void **);
    HRESULT (WINAPI *DetachBuffer)(IDataWriter_c *, IBuf_c **);
    HRESULT (WINAPI *DetachStream)(IDataWriter_c *, IUnknown **);
} IDataWriter_Vtbl;
struct IDataWriter_c { const IDataWriter_Vtbl *lpVtbl; };

typedef struct IDataWriterFac_c IDataWriterFac_c;
typedef struct { INSP_SLOTS(IDataWriterFac_c) HRESULT (WINAPI *CreateDataWriter)(IDataWriterFac_c *, IUnknown *, IDataWriter_c **); } IDataWriterFac_Vtbl;
struct IDataWriterFac_c { const IDataWriterFac_Vtbl *lpVtbl; };

static void test_wintypes_datawriter(void)
{
    HSTRING_ cls_dw = mk_hstr(L"Windows.Storage.Streams.DataWriter");
    HSTRING_ cls_ms = mk_hstr(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
    IDataWriterFac_c *dwf = NULL;
    IActFac_c *msf = NULL;
    CHECK(pRoGetFactory(cls_dw, &MY_IID_IDataWriterFactory, (void **)&dwf) == S_OK && dwf, "wintypes: DataWriterFactory");
    CHECK(pRoGetFactory(cls_ms, &MY_IID_IActivationFactory, (void **)&msf) == S_OK && msf, "wintypes: InMemoryRAS factory");
    pWinDeleteStr(cls_dw);
    pWinDeleteStr(cls_ms);
    if (!dwf || !msf) {
        if (dwf) dwf->lpVtbl->Release(dwf);
        if (msf) msf->lpVtbl->Release(msf);
        return;
    }

    IUnknown *ms_unk = NULL;
    IRas_c *ras = NULL;
    IUnknown *out_stm = NULL;
    CHECK(msf->lpVtbl->ActivateInstance(msf, (void **)&ms_unk) == S_OK && ms_unk, "wintypes: activate InMemoryRAS");
    if (ms_unk) {
        CHECK(IUnknown_QueryInterface(ms_unk, &MY_IID_IRandomAccessStream, (void **)&ras) == S_OK && ras, "wintypes: QI IRAS");
        IUnknown_Release(ms_unk);
    }
    if (ras) {
        CHECK(ras->lpVtbl->QueryInterface(ras, &MY_IID_IOutputStream, (void **)&out_stm) == S_OK && out_stm, "wintypes: QI IOutputStream");
        IDataWriter_c *dw = NULL;
        CHECK(dwf->lpVtbl->CreateDataWriter(dwf, out_stm, &dw) == S_OK && dw, "wintypes: CreateDataWriter");
        if (out_stm) IUnknown_Release(out_stm);
        if (dw) {
            IBuf_c *buf = NULL;
            UINT32 cap = 0, len = 99;
            CHECK(dw->lpVtbl->DetachBuffer(dw, &buf) == S_OK && buf, "wintypes: DetachBuffer empty");
            if (buf) {
                CHECK(buf->lpVtbl->get_Capacity(buf, &cap) == S_OK && cap > 0 && cap <= 16384, "wintypes: default cap=%u", cap);
                CHECK(buf->lpVtbl->get_Length(buf, &len) == S_OK && len == 0, "wintypes: empty len=%u", len);
                buf->lpVtbl->Release(buf);
                buf = NULL;
            }
            const BYTE data9[9] = { 1,2,3,4,5,6,7,8,0x42 };
            CHECK(dw->lpVtbl->WriteBytes(dw, 8, data9) == S_OK, "wintypes: WriteBytes(8)");
            IAsyncOpU32_c *sop = NULL;
            CHECK(dw->lpVtbl->StoreAsync(dw, &sop) == S_OK && sop, "wintypes: StoreAsync(8)");
            UINT32 written = 0;
            if (sop) {
                CHECK(sop->lpVtbl->GetResults(sop, &written) == S_OK && written == 8, "wintypes: stored=%u", written);
                sop->lpVtbl->Release(sop);
            }
            CHECK(dw->lpVtbl->WriteBytes(dw, 1, data9 + 8) == S_OK, "wintypes: WriteBytes(1)");
            CHECK(dw->lpVtbl->StoreAsync(dw, &sop) == S_OK && sop, "wintypes: StoreAsync(1)");
            if (sop) {
                CHECK(sop->lpVtbl->GetResults(sop, &written) == S_OK && written == 1, "wintypes: stored2=%u", written);
                sop->lpVtbl->Release(sop);
            }
            {
                IUnknown *fop = NULL;
                CHECK(dw->lpVtbl->FlushAsync(dw, (void **)&fop) == S_OK && fop, "wintypes: FlushAsync");
                if (fop) IUnknown_Release(fop);
            }
            CHECK(dw->lpVtbl->DetachBuffer(dw, &buf) == S_OK && buf, "wintypes: DetachBuffer after store");
            UINT64 sz = 0;
            CHECK(ras->lpVtbl->get_Size(ras, &sz) == S_OK && sz == 9, "wintypes: stream size=%llu", (unsigned long long)sz);
            IInStm_c *in_stm = NULL;
            CHECK(ras->lpVtbl->QueryInterface(ras, &MY_IID_IInputStream, (void **)&in_stm) == S_OK && in_stm, "wintypes: QI IInputStream");
            if (in_stm && buf) {
                CHECK(ras->lpVtbl->Seek(ras, 0) == S_OK, "wintypes: Seek(0)");
                IAsyncOpProg_c *rop = NULL;
                CHECK(in_stm->lpVtbl->ReadAsync(in_stm, buf, 9, 0, &rop) == S_OK && rop, "wintypes: ReadAsync(9)");
                if (rop) {
                    IBuf_c *rbuf = NULL;
                    CHECK(rop->lpVtbl->GetResults(rop, (void **)&rbuf) == S_OK && rbuf, "wintypes: ReadAsync GetResults");
                    rop->lpVtbl->Release(rop);
                    if (rbuf) {
                        UINT32 rlen = 0;
                        CHECK(rbuf->lpVtbl->get_Length(rbuf, &rlen) == S_OK && rlen == 9, "wintypes: read len=%u", rlen);
                        IBufBA_c *ba = NULL;
                        BYTE *ptr = NULL;
                        if (rbuf->lpVtbl->QueryInterface(rbuf, &MY_IID_IBufferByteAccess, (void **)&ba) == S_OK && ba) {
                            CHECK(ba->lpVtbl->Buffer(ba, &ptr) == S_OK && ptr && memcmp(ptr, data9, 9) == 0, "wintypes: read bytes match");
                            ba->lpVtbl->Release(ba);
                        }
                        rbuf->lpVtbl->Release(rbuf);
                    }
                }
            }
            CHECK(dw->lpVtbl->Release(dw) == 0, "wintypes: DataWriter release");
            /* Releasing DataWriter closes the owned stream */
            if (in_stm && buf) {
                IAsyncOpProg_c *rop2 = NULL;
                CHECK(in_stm->lpVtbl->ReadAsync(in_stm, buf, 1, 0, &rop2) == (HRESULT)0x80000013 /* RO_E_CLOSED */,
                      "wintypes: ReadAsync after DataWriter release -> RO_E_CLOSED");
                if (rop2) rop2->lpVtbl->Release(rop2);
            }
            if (buf) buf->lpVtbl->Release(buf);
            if (in_stm) in_stm->lpVtbl->Release(in_stm);
        }
        ras->lpVtbl->Release(ras);
    }

    /* DetachStream -> StoreAsync/FlushAsync return ERROR_INVALID_OPERATION (0x800710DD) */
    IDataWriter_c *dw2 = NULL;
    CHECK(dwf->lpVtbl->CreateDataWriter(dwf, NULL, &dw2) == S_OK && dw2, "wintypes: CreateDataWriter(NULL)");
    if (dw2) {
        IAsyncOpU32_c *sop = NULL;
        void *fop = NULL;
        CHECK(dw2->lpVtbl->StoreAsync(dw2, &sop) == HRESULT_FROM_WIN32(ERROR_INVALID_OPERATION), "wintypes: StoreAsync detached");
        CHECK(dw2->lpVtbl->FlushAsync(dw2, &fop) == HRESULT_FROM_WIN32(ERROR_INVALID_OPERATION), "wintypes: FlushAsync detached");
        dw2->lpVtbl->Release(dw2);
    }
    msf->lpVtbl->Release(msf);
    CHECK(dwf->lpVtbl->Release(dwf) == 1, "wintypes: DataWriterFactory singleton ref==1");
    CHECK(dwf->lpVtbl->Release(dwf) == 1, "wintypes: DataWriterFactory extra release floors at 1");
}

/* ---- 4. uiautomationcore: UiaNodeFromProvider & ProviderDescription ---- */
typedef struct FakeUiaProv {
    void **vtbl;
    LONG refs;
    int opts;
} FakeUiaProv;

static HRESULT WINAPI uia_qi(FakeUiaProv *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI uia_ar(FakeUiaProv *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI uia_rl(FakeUiaProv *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI uia_opts(FakeUiaProv *s, int *out)
{
    if (!s->opts) return E_NOTIMPL;
    *out = s->opts;
    return S_OK;
}
static HRESULT WINAPI uia_pat(FakeUiaProv *s, int id, IUnknown **o) { (void)s; (void)id; *o = NULL; return S_OK; }
static HRESULT WINAPI uia_prop(FakeUiaProv *s, int pid, VARIANT *v)
{
    (void)s;
    VariantInit(v);
    if (pid == 30107 /* UIA_ProviderDescriptionPropertyId */) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"Provider");
    }
    return S_OK;
}
static HRESULT WINAPI uia_host(FakeUiaProv *s, void **o) { (void)s; *o = NULL; return S_OK; }
static void *g_uia_vtbl[7] = {
    (void *)uia_qi, (void *)uia_ar, (void *)uia_rl,
    (void *)uia_opts, (void *)uia_pat, (void *)uia_prop, (void *)uia_host
};

static void test_uiautomation(void)
{
    HMODULE h = LoadLibraryA("uiautomationcore.dll");
    CHECK(h != NULL, "uia: LoadLibrary");
    if (!h) return;
    typedef HRESULT (WINAPI *from_prov_t)(void *, void **);
    typedef HRESULT (WINAPI *get_prop_t)(void *, int, VARIANT *);
    typedef BOOL    (WINAPI *rel_t)(void *);
    from_prov_t pFromProv = (from_prov_t)(void *)GetProcAddress(h, "UiaNodeFromProvider");
    get_prop_t pGetProp = (get_prop_t)(void *)GetProcAddress(h, "UiaGetPropertyValue");
    rel_t pRel = (rel_t)(void *)GetProcAddress(h, "UiaNodeRelease");
    CHECK(pFromProv && pGetProp && pRel, "uia: exports");
    if (!pFromProv || !pGetProp || !pRel) { FreeLibrary(h); return; }

    FakeUiaProv prov = { g_uia_vtbl, 1, 0 };
    void *node = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pFromProv(&prov, &node) == E_NOTIMPL && node == NULL, "uia: UiaNodeFromProvider fails when get_ProviderOptions fails");

    prov.opts = 2 /* ProviderOptions_ServerSideProvider */;
    CHECK(pFromProv(&prov, &node) == S_OK && node != NULL && prov.refs == 2, "uia: UiaNodeFromProvider ok");
    if (node) {
        VARIANT v; VariantInit(&v);
        CHECK(pGetProp(node, 30107, &v) == S_OK && v.vt == VT_BSTR && v.bstrVal != NULL, "uia: ProviderDescription BSTR");
        if (v.vt == VT_BSTR && v.bstrVal) {
            WCHAR expect_pid[64];
            swprintf(expect_pid, 64, L"pid:%lu,providerId:0x0 ", (unsigned long)GetCurrentProcessId());
            CHECK(wcsstr(v.bstrVal, expect_pid) != NULL, "uia: ProviderDescription prefix");
            CHECK(wcsstr(v.bstrVal, L"Main(parent link):Provider (") != NULL, "uia: ProviderDescription body");
        }
        VariantClear(&v);
        CHECK(pRel(node), "uia: UiaNodeRelease");
        CHECK(prov.refs == 1, "uia: provider ref restored");
    }
    FreeLibrary(h);
}

/* ---- 5. imm32: ImmGetCandidateListW / ImmGetCandidateListA / ImmGetCandidateListCountW ---- */
typedef struct {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    union { LOGFONTA A; LOGFONTW W; } lfFont;
    COMPOSITIONFORM cfCompForm;
    CANDIDATEFORM cfCandForm[4];
    HIMCC hCompStr;
    HIMCC hCandInfo;
    HIMCC hGuideLine;
    HIMCC hPrivate;
    DWORD dwNumMsgBuf;
    HIMCC hMsgBuf;
    DWORD fdwInit;
    DWORD dwReserve[3];
} MY_INPUTCONTEXT;

typedef struct {
    DWORD dwSize;
    DWORD dwCount;
    DWORD dwOffset[32];
    DWORD dwPrivateSize;
    DWORD dwPrivateOffset;
} MY_CANDIDATEINFO;

static void test_imm32_candlist(void)
{
    HMODULE h = LoadLibraryA("imm32.dll");
    CHECK(h != NULL, "imm32: LoadLibrary");
    if (!h) return;
    typedef HIMC  (WINAPI *create_t)(void);
    typedef BOOL  (WINAPI *destroy_t)(HIMC);
    typedef MY_INPUTCONTEXT *(WINAPI *lock_imc_t)(HIMC);
    typedef BOOL  (WINAPI *unlock_imc_t)(HIMC);
    typedef HIMCC (WINAPI *resize_imcc_t)(HIMCC, DWORD);
    typedef void *(WINAPI *lock_imcc_t)(HIMCC);
    typedef BOOL  (WINAPI *unlock_imcc_t)(HIMCC);
    typedef DWORD (WINAPI *get_cl_t)(HIMC, DWORD, LPCANDIDATELIST, DWORD);
    typedef DWORD (WINAPI *get_clc_t)(HIMC, LPDWORD);

    create_t      pCreate  = (create_t)(void *)GetProcAddress(h, "ImmCreateContext");
    destroy_t     pDestroy = (destroy_t)(void *)GetProcAddress(h, "ImmDestroyContext");
    lock_imc_t    pLockImc = (lock_imc_t)(void *)GetProcAddress(h, "ImmLockIMC");
    unlock_imc_t  pUnlImc  = (unlock_imc_t)(void *)GetProcAddress(h, "ImmUnlockIMC");
    resize_imcc_t pResize  = (resize_imcc_t)(void *)GetProcAddress(h, "ImmReSizeIMCC");
    lock_imcc_t   pLockC   = (lock_imcc_t)(void *)GetProcAddress(h, "ImmLockIMCC");
    unlock_imcc_t pUnlC    = (unlock_imcc_t)(void *)GetProcAddress(h, "ImmUnlockIMCC");
    get_cl_t      pGetW    = (get_cl_t)(void *)GetProcAddress(h, "ImmGetCandidateListW");
    get_cl_t      pGetA    = (get_cl_t)(void *)GetProcAddress(h, "ImmGetCandidateListA");
    get_clc_t     pCntW    = (get_clc_t)(void *)GetProcAddress(h, "ImmGetCandidateListCountW");
    get_clc_t     pCntA    = (get_clc_t)(void *)GetProcAddress(h, "ImmGetCandidateListCountA");
    CHECK(pCreate && pDestroy && pLockImc && pUnlImc && pResize && pLockC && pUnlC && pGetW && pGetA && pCntW && pCntA, "imm32: exports");
    if (!pCreate || !pLockImc || !pResize || !pLockC || !pGetW || !pGetA || !pCntW || !pCntA) { FreeLibrary(h); return; }

    /* Win11: ImmLockIMC on a non-default HIMC requires a thread IME window (created with a window). */
    HWND tmp = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    HIMC himc = pCreate();
    CHECK(himc != NULL, "imm32: ImmCreateContext");
    if (himc) {
        /* H3: fresh context (before ImmLockIMC) returns sizeof(CANDIDATEINFO)==144, count==0 */
        DWORD lcnt = 99;
        CHECK(pCntW(himc, &lcnt) == sizeof(MY_CANDIDATEINFO) && lcnt == 0, "imm32: fresh ImmGetCandidateListCountW == 144");
        lcnt = 99;
        CHECK(pCntA(himc, &lcnt) == sizeof(MY_CANDIDATEINFO) && lcnt == 0, "imm32: fresh ImmGetCandidateListCountA == 144");

        MY_INPUTCONTEXT *ctx = pLockImc(himc);
        CHECK(ctx != NULL && ctx->hCandInfo != NULL, "imm32: ImmLockIMC");
        if (ctx && ctx->hCandInfo) {
            BYTE expectW[512]; memset(expectW, 0, sizeof(expectW));
            CANDIDATELIST *cl = (CANDIDATELIST *)expectW;
            cl->dwSize = offsetof(CANDIDATELIST, dwOffset[2]) + 32 * sizeof(WCHAR);
            cl->dwStyle = 0xdeadbeef;
            cl->dwCount = 2;
            cl->dwSelection = 3;
            cl->dwPageStart = 4;
            cl->dwPageSize = 5;
            cl->dwOffset[0] = offsetof(CANDIDATELIST, dwOffset[2]) + 2 * sizeof(WCHAR);
            cl->dwOffset[1] = offsetof(CANDIDATELIST, dwOffset[2]) + 16 * sizeof(WCHAR);
            wcscpy((WCHAR *)(expectW + cl->dwOffset[0]), L"Candidate 1");
            wcscpy((WCHAR *)(expectW + cl->dwOffset[1]), L"Candidate 2");

            ctx->hCandInfo = pResize(ctx->hCandInfo, sizeof(MY_CANDIDATEINFO) + sizeof(expectW));
            CHECK(ctx->hCandInfo != NULL, "imm32: ImmReSizeIMCC");
            MY_CANDIDATEINFO *ci = (MY_CANDIDATEINFO *)pLockC(ctx->hCandInfo);
            CHECK(ci != NULL, "imm32: ImmLockIMCC");
            if (ci) {
                ci->dwCount = 1;
                ci->dwOffset[0] = sizeof(MY_CANDIDATEINFO);
                memcpy(ci + 1, expectW, sizeof(expectW));
                pUnlC(ctx->hCandInfo);
            }

            BYTE buf[512];
            memset(buf, 0xcd, sizeof(buf));
            CHECK(pGetW(himc, 0, NULL, 0) == 96, "imm32: ImmGetCandidateListW size == 96");
            CHECK(pGetW(himc, 1, NULL, 0) == 0, "imm32: ImmGetCandidateListW oob index == 0");
            CHECK(pGetW(himc, 0, (LPCANDIDATELIST)buf, sizeof(buf)) == 96, "imm32: ImmGetCandidateListW copy == 96");
            CANDIDATELIST *outW = (CANDIDATELIST *)buf;
            CHECK(outW->dwSize == 96 && outW->dwCount == 2 &&
                  wcscmp((const WCHAR *)(buf + outW->dwOffset[0]), L"Candidate 1") == 0 &&
                  wcscmp((const WCHAR *)(buf + outW->dwOffset[1]), L"Candidate 2") == 0,
                  "imm32: ImmGetCandidateListW contents");

            memset(buf, 0xcd, sizeof(buf));
            CHECK(pGetA(himc, 0, NULL, 0) == 56, "imm32: ImmGetCandidateListA size == 56");
            CHECK(pGetA(himc, 0, (LPCANDIDATELIST)buf, sizeof(buf)) == 56, "imm32: ImmGetCandidateListA copy == 56");
            CANDIDATELIST *outA = (CANDIDATELIST *)buf;
            CHECK(outA->dwSize == 56 && outA->dwCount == 2 &&
                  strcmp((const char *)(buf + outA->dwOffset[0]), "Candidate 1") == 0 &&
                  strcmp((const char *)(buf + outA->dwOffset[1]), "Candidate 2") == 0,
                  "imm32: ImmGetCandidateListA contents");

            lcnt = 0;
            CHECK(pCntW(himc, &lcnt) == sizeof(MY_CANDIDATEINFO) + 96 && lcnt == 1, "imm32: ImmGetCandidateListCountW == 240");
            lcnt = 0;
            CHECK(pCntA(himc, &lcnt) == sizeof(MY_CANDIDATEINFO) + 56 && lcnt == 1, "imm32: ImmGetCandidateListCountA == 200");

            /* H3: corrupt dwCount > 32 must be rejected cleanly */
            ci = (MY_CANDIDATEINFO *)pLockC(ctx->hCandInfo);
            if (ci) {
                ci->dwCount = 0xcdcdcdcd;
                pUnlC(ctx->hCandInfo);
                lcnt = 99;
                CHECK(pCntW(himc, &lcnt) == 0 && lcnt == 0, "imm32: corrupt dwCount -> CountW == 0");
                lcnt = 99;
                CHECK(pCntA(himc, &lcnt) == 0 && lcnt == 0, "imm32: corrupt dwCount -> CountA == 0");
            }
            /* H2: huge candidate dwCount must not overflow or OOM */
            ci = (MY_CANDIDATEINFO *)pLockC(ctx->hCandInfo);
            if (ci) {
                ci->dwCount = 1;
                CANDIDATELIST *bad = (CANDIDATELIST *)(ci + 1);
                bad->dwCount = 0x20000000;
                pUnlC(ctx->hCandInfo);
                CHECK(pGetW(himc, 0, NULL, 0) == 0, "imm32: huge cl->dwCount rejected");
            }
        }
        if (ctx) pUnlImc(himc);
        pDestroy(himc);
    }
    if (tmp) DestroyWindow(tmp);
    FreeLibrary(h);
}

/* ---- 6 & 7. shell32: ShellFolderViewDual3, ShellWindows, CLSID_MyComputer ---- */
static const GUID MY_CLSID_MyComputer       = {0x20d04fe0,0x3aea,0x1069,{0xa2,0xd8,0x08,0x00,0x2b,0x30,0x30,0x9d}};
static const GUID MY_CLSID_ShellFolderView  = {0x62112aa1,0xebe4,0x11cf,{0xa5,0xfb,0x00,0x20,0xaf,0xe7,0x29,0x2d}};
static const GUID MY_IID_IShellFolderViewDual3 = {0x29ec8e6c,0x46d3,0x411f,{0xba,0xaa,0x61,0x1a,0x6c,0x9c,0xac,0x66}};

static void test_shell_dispatch_and_mycomputer(void)
{
    /* 7. CLSID_MyComputer */
    IShellFolder *sf = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_MyComputer, NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder, (void **)&sf);
    CHECK(hr == S_OK && sf != NULL, "shell32: CoCreateInstance(CLSID_MyComputer) hr=%#lx", (unsigned long)hr);
    if (sf) {
        IPersistFolder *pf = NULL;
        CHECK(IShellFolder_QueryInterface(sf, &IID_IPersistFolder, (void **)&pf) == S_OK && pf, "shell32: MyComputer QI IPersistFolder");
        if (pf) {
            CLSID cid; memset(&cid, 0, sizeof(cid));
            CHECK(IPersistFolder_GetClassID(pf, &cid) == S_OK && IsEqualGUID(&cid, &MY_CLSID_MyComputer), "shell32: MyComputer GetClassID");
            IPersistFolder_Release(pf);
        }
        IShellFolder_Release(sf);
    }

    /* 6a. ShellFolderViewDual3 GetTypeInfo */
    IDispatch *sfvd = NULL;
    hr = CoCreateInstance(&MY_CLSID_ShellFolderView, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sfvd);
    CHECK(hr == S_OK && sfvd != NULL, "shell32: CoCreateInstance(ShellFolderView) hr=%#lx", (unsigned long)hr);
    if (sfvd) {
        UINT cnt = 99;
        ITypeInfo *ti = NULL;
        CHECK(IDispatch_GetTypeInfoCount(sfvd, &cnt) == S_OK && cnt == 1, "shell32: SFVD GetTypeInfoCount=%u", cnt);
        CHECK(IDispatch_GetTypeInfo(sfvd, 0, LOCALE_SYSTEM_DEFAULT, &ti) == S_OK && ti != NULL, "shell32: SFVD GetTypeInfo");
        if (ti) {
            TYPEATTR *ta = NULL;
            CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, &MY_IID_IShellFolderViewDual3),
                  "shell32: SFVD TypeAttr guid == IShellFolderViewDual3");
            if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
            ITypeInfo_Release(ti);
        }
        IDispatch_Release(sfvd);
    }
}

int main(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        pRoInitialize = (pfn_RoInitialize)(void *)GetProcAddress(hcb, "RoInitialize");
        pRoUninitialize = (pfn_RoUninitialize)(void *)GetProcAddress(hcb, "RoUninitialize");
        pWinCreateStr = (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString");
        pWinDeleteStr = (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString");
        pWinRawStr = (pfn_WindowsGetStringRawBuffer)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
        pRoGetFactory = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    }
    CHECK(pRoInitialize && pRoUninitialize && pWinCreateStr && pWinDeleteStr && pWinRawStr && pRoGetFactory, "combase WinRT exports");
    if (pRoInitialize) pRoInitialize(1 /* RO_INIT_MULTITHREADED */);

    if (pRoGetFactory) {
        test_appmodel();
        test_speech();
        test_wintypes_datawriter();
    }
    test_uiautomation();
    test_imm32_candlist();
    test_shell_dispatch_and_mycomputer();

    if (pRoUninitialize) pRoUninitialize();
    if (hcb) FreeLibrary(hcb);

    if (g_failures) {
        fprintf(stderr, "SEC_CRASH_622 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("SEC_CRASH_622 OK\n");
    return 0;
}
