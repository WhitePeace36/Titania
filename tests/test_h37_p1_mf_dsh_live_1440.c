/*
 * Regression tests for Hunt 37 P1 batch (w1440-h37-p1-mf-dsh-live):
 *  1. H37-AV-02 (src/util/live_com.h): LiveSet::add / LiveCom::publish across rehash boundaries
 *     (1->13->29->59->127) via DWrite FontFile & OLE Storage Stream LiveCom objects.
 *  2. H37-UNIFY-02 (src/dsound.cpp): DirectSoundBufferConfig IPersistStream & IDirectMusicObject
 *     fault-safe out-pointer probes with zero RW->RO page-straddling partial clobbers.
 *  3. H37-PERF-05 & H37-SC-09 (src/mfformat.cpp & src/mf_ext_asf.cpp):
 *     - MFHeapAlloc/MFHeapFree, MFCopyImage (packed, +stride, -stride), MFCalculateBitmapImageSize,
 *       MFCreateVideoMediaTypeFromBitMapInfoHeader (RO/NOACCESS safe).
 *     - EVR VideoMixer DeleteInputStream single-pass compaction & z-order compaction,
 *       tear-off QI/AddRef/Release & VideoProcessor/Presenter fault-safe probes.
 *     - ASF Profile/StreamConfig/MutualExclusion/StreamPrioritization/Splitter/Multiplexer/
 *       Indexer/StreamSelector out-pointer probes & lock-free StreamConfig stream numbers.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD d1;
    WORD d2, d3;
    BYTE d4[8];
} G16;

static int g16_eq(const G16 *a, const G16 *b)
{
    return memcmp(a, b, 16) == 0;
}

static const G16 kIID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const G16 kCLSID_DSBufConfig       = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0,0x7b,0x32,0x49,0xdb,0xbb,0x33,0xc2 } };
static const G16 kIID_IPersistStream      = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const G16 kIID_IDirectMusicObject  = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const G16 kIID_IMFTransform        = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const G16 kIID_IMFVideoPresenter   = { 0x29aff080, 0x182a, 0x4a5d, { 0xaf,0x3b,0x44,0x8f,0x3a,0x63,0x46,0xcb } };
static const G16 kIID_IMFVideoMixerCtrl2  = { 0x8459616d, 0x966e, 0x4930, { 0xb6,0x58,0x54,0xfa,0x7e,0x5a,0x16,0xd3 } };
static const G16 kIID_IMFVideoProcessor   = { 0x6ab0000c, 0xfece, 0x4d1f, { 0xa2,0xac,0xa9,0x57,0x35,0x30,0x65,0x6e } };
static const G16 kIID_IMFVideoDisplayCtrl = { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1,0xb2,0x18,0x1e,0x03,0xb1,0x07,0x7a } };
static const G16 kIID_IMFGetService       = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const G16 kIID_IMFClockStateSink   = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1,0x78,0x8a,0x5e,0x09,0xc3,0x65,0x9f } };
static const G16 kIID_ID3DDevMgr9         = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75 } };
static const G16 kMR_VIDEO_ACCEL_SVC      = { 0xefef5175, 0x5c7d, 0x4ce2, { 0xbb,0xbd,0x34,0xff,0x8b,0xca,0x65,0x54 } };
static const G16 kMFVideoFormat_RGB32     = { 22, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const G16 kMFMediaType_Video       = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const G16 kIID_IDWriteFactory      = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };

typedef struct IUnkVtbl {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;
typedef struct IUnk { const IUnkVtbl *vt; } IUnk;

/* ---- 1. H37-AV-02: LiveCom::publish / LiveSet::add rehash stress ---- */
typedef struct IDWriteFactoryVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[4];
    HRESULT (WINAPI *CreateFontFileReference)(void *, const WCHAR *, const FILETIME *, void **);
    void *pad2[14];
    HRESULT (WINAPI *CreateNumberSubstitution)(void *, UINT32, const WCHAR *, BOOL, void **);
} IDWriteFactoryVtbl_t;
typedef struct { const IDWriteFactoryVtbl_t *vt; } IDWriteFactory_t;

static void test_live_com_rehash(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "load dwrite.dll");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(UINT32, const G16 *, void **);
    dw_create_t pCreate = (dw_create_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;
    IDWriteFactory_t *fac = NULL;
    HRESULT hr = pCreate(0, &kIID_IDWriteFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory S_OK");
    if (!fac) return;

    /* NumberSubst inherits tt::LiveCom<NumberSubst, IDWriteNumberSubstitution>:
     * Create 160 live objects simultaneously to cross LiveSet::map rehash steps 1->13->29->59->127->257. */
    enum { N = 160 };
    IUnk *objs[N];
    memset(objs, 0, sizeof(objs));
    int created = 0;
    for (int i = 0; i < N; i++) {
        hr = fac->vt->CreateNumberSubstitution(fac, 0, L"en-US", FALSE, (void **)&objs[i]);
        if (hr == S_OK && objs[i]) created++;
    }
    CHECK(created == N, "LiveCom publish across 1->13->29->59->127->257 rehashes");
    for (int i = 0; i < N; i++) {
        if (objs[i]) objs[i]->vt->Release(objs[i]);
    }
    fac->vt->Release(fac);
}

/* ---- 2. H37-UNIFY-02: dsound BufferConfig out-pointer probes ---- */
typedef struct {
    DWORD dwSize, dwValidData;
    G16 guidObject, guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS, dwVersionLS;
    WCHAR wszName[64], wszCategory[64], wszFileName[260];
    int64_t llMemLength;
    BYTE *pbMemData;
    void *pStream;
} DMUS_OBJECTDESC_t;

typedef struct IPersistStreamVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, G16 *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, uint64_t *);
} IPersistStreamVtbl_t;
typedef struct { const IPersistStreamVtbl_t *vt; } IPersistStream_t;

typedef struct IDmObjVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDescriptor)(void *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *SetDescriptor)(void *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *ParseDescriptor)(void *, void *, DMUS_OBJECTDESC_t *);
} IDmObjVtbl_t;
typedef struct { const IDmObjVtbl_t *vt; } IDmObj_t;

static int all_byte(const BYTE *p, size_t n, BYTE v)
{
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

static void test_dsound_probes(BYTE *rw_page, BYTE *ro_page, BYTE *na_page)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ole != NULL && ds != NULL, "load ole32/dsound");
    if (!ole || !ds) return;
    typedef HRESULT (WINAPI *co_init_t)(void *, DWORD);
    typedef HRESULT (WINAPI *co_create_t)(const G16 *, void *, DWORD, const G16 *, void **);
    co_init_t pCoInit = (co_init_t)GetProcAddress(ole, "CoInitializeEx");
    co_create_t pCoCreate = (co_create_t)GetProcAddress(ole, "CoCreateInstance");
    if (pCoInit) pCoInit(NULL, 0);
    CHECK(pCoCreate != NULL, "CoCreateInstance");
    if (!pCoCreate) return;

    IPersistStream_t *ps = NULL;
    HRESULT hr = pCoCreate(&kCLSID_DSBufConfig, NULL, 1, &kIID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "CoCreateInstance DirectSoundBufferConfig");
    if (!ps) return;

    /* QI fault safety */
    void *dummy = NULL;
    CHECK(ps->vt->QI(ps, (const G16 *)na_page, &dummy) == E_POINTER, "BufferConfig QI bad riid");
    CHECK(ps->vt->QI(ps, &kIID_IUnknown, (void **)ro_page) == E_POINTER, "BufferConfig QI RO out");
    CHECK(ps->vt->QI(ps, &kIID_IUnknown, (void **)na_page) == E_POINTER, "BufferConfig QI NOACCESS out");

    /* GetClassID: NULL, NOACCESS, RO, RW->RO straddle (0 partial clobber), valid */
    CHECK(ps->vt->GetClassID(ps, NULL) == E_POINTER, "GetClassID NULL");
    CHECK(ps->vt->GetClassID(ps, (G16 *)na_page) == E_POINTER, "GetClassID NOACCESS");
    CHECK(ps->vt->GetClassID(ps, (G16 *)ro_page) == E_POINTER, "GetClassID RO");
    memset(rw_page + 4096 - 16, 0xA5, 16);
    CHECK(ps->vt->GetClassID(ps, (G16 *)(ro_page - 8)) == E_POINTER, "GetClassID RW->RO straddle");
    CHECK(all_byte(ro_page - 8, 8, 0xA5), "GetClassID RW->RO zero partial clobber");
    G16 cid;
    memset(&cid, 0, sizeof(cid));
    CHECK(ps->vt->GetClassID(ps, &cid) == S_OK && g16_eq(&cid, &kCLSID_DSBufConfig), "GetClassID valid");

    /* GetSizeMax: NULL, NOACCESS, RO, RW->RO straddle (0 partial clobber), valid */
    CHECK(ps->vt->GetSizeMax(ps, NULL) == E_POINTER, "GetSizeMax NULL");
    CHECK(ps->vt->GetSizeMax(ps, (uint64_t *)na_page) == E_POINTER, "GetSizeMax NOACCESS");
    CHECK(ps->vt->GetSizeMax(ps, (uint64_t *)ro_page) == E_POINTER, "GetSizeMax RO");
    memset(rw_page + 4096 - 8, 0xA5, 8);
    CHECK(ps->vt->GetSizeMax(ps, (uint64_t *)(ro_page - 4)) == E_POINTER, "GetSizeMax RW->RO straddle");
    CHECK(all_byte(ro_page - 4, 4, 0xA5), "GetSizeMax RW->RO zero partial clobber");
    uint64_t sz = 999;
    CHECK(ps->vt->GetSizeMax(ps, &sz) == S_OK && sz == 0, "GetSizeMax valid");

    /* IDirectMusicObject tear-off: GetDescriptor / SetDescriptor / ParseDescriptor */
    IDmObj_t *dm = NULL;
    hr = ps->vt->QI(ps, &kIID_IDirectMusicObject, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "QI IDirectMusicObject");
    if (dm) {
        CHECK(dm->vt->QI(dm, (const G16 *)na_page, &dummy) == E_POINTER, "DmObj QI bad riid");
        CHECK(dm->vt->QI(dm, &kIID_IUnknown, (void **)ro_page) == E_POINTER, "DmObj QI RO out");

        CHECK(dm->vt->GetDescriptor(dm, NULL) == E_POINTER, "GetDescriptor NULL");
        CHECK(dm->vt->GetDescriptor(dm, (DMUS_OBJECTDESC_t *)na_page) == E_POINTER, "GetDescriptor NOACCESS");
        /* Straddle RW->RO: dwSize on RW page, tail on RO page */
        BYTE *strad = ro_page - 64;
        memset(strad, 0xA5, 64);
        *(DWORD *)strad = sizeof(DMUS_OBJECTDESC_t);
        CHECK(dm->vt->GetDescriptor(dm, (DMUS_OBJECTDESC_t *)strad) == E_POINTER, "GetDescriptor RW->RO straddle");
        CHECK(all_byte(strad + 4, 60, 0xA5), "GetDescriptor RW->RO zero partial clobber");

        DMUS_OBJECTDESC_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        CHECK(dm->vt->GetDescriptor(dm, &desc) == S_OK && g16_eq(&desc.guidClass, &kCLSID_DSBufConfig), "GetDescriptor valid");

        /* SetDescriptor fault safety */
        CHECK(dm->vt->SetDescriptor(dm, NULL) == E_POINTER, "SetDescriptor NULL");
        CHECK(dm->vt->SetDescriptor(dm, (DMUS_OBJECTDESC_t *)na_page) == E_POINTER, "SetDescriptor NOACCESS");
        /* RO input with unsupported dwValidData bit -> would write back stripped dwValidData -> E_POINTER */
        DWORD old_prot = 0;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
        DMUS_OBJECTDESC_t *ro_desc = (DMUS_OBJECTDESC_t *)ro_page;
        memset(ro_desc, 0, sizeof(*ro_desc));
        ro_desc->dwSize = sizeof(*ro_desc);
        ro_desc->dwValidData = 0x80000000u;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
        CHECK(dm->vt->SetDescriptor(dm, ro_desc) == E_POINTER, "SetDescriptor RO stripped writeback");

        desc.dwValidData = 0x80000004u; /* NAME + unsupported bit */
        desc.wszName[0] = L'A'; desc.wszName[1] = 0;
        CHECK(dm->vt->SetDescriptor(dm, &desc) == S_FALSE && desc.dwValidData == 0x4u, "SetDescriptor valid stripped");

        /* ParseDescriptor RW->RO zero partial clobber */
        CHECK(dm->vt->ParseDescriptor(dm, ps, (DMUS_OBJECTDESC_t *)na_page) == E_POINTER, "ParseDescriptor NOACCESS");
        memset(strad, 0xA5, 64);
        *(DWORD *)strad = sizeof(DMUS_OBJECTDESC_t);
        CHECK(dm->vt->ParseDescriptor(dm, ps, (DMUS_OBJECTDESC_t *)strad) == E_POINTER, "ParseDescriptor RW->RO straddle");
        CHECK(all_byte(strad + 4, 60, 0xA5), "ParseDescriptor RW->RO zero partial clobber");

        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        CHECK(dm->vt->ParseDescriptor(dm, ps, &desc) == S_OK && g16_eq(&desc.guidClass, &kCLSID_DSBufConfig), "ParseDescriptor valid");

        dm->vt->Release(dm);
    }
    ps->vt->Release(ps);
}

/* ---- 3. H37-PERF-05 & H37-SC-09: mfformat & EVR mixer/presenter ---- */
typedef struct IMFTVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamLimits)(void *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamIDs)(void *, DWORD, DWORD *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, void *);
    HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, void *);
    HRESULT (WINAPI *GetAttributes)(void *, void **);
    HRESULT (WINAPI *GetInputStreamAttributes)(void *, DWORD, void **);
    HRESULT (WINAPI *GetOutputStreamAttributes)(void *, DWORD, void **);
    HRESULT (WINAPI *DeleteInputStream)(void *, DWORD);
    HRESULT (WINAPI *AddInputStreams)(void *, DWORD, DWORD *);
} IMFTVtbl_t;
typedef struct { const IMFTVtbl_t *vt; } IMFT_t;

typedef struct IMFMixerCtrl2Vtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetStreamZOrder)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetStreamZOrder)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetStreamOutputRect)(void *, DWORD, const float *);
    HRESULT (WINAPI *GetStreamOutputRect)(void *, DWORD, float *);
    HRESULT (WINAPI *SetMixingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetMixingPrefs)(void *, DWORD *);
} IMFMixerCtrl2Vtbl_t;
typedef struct { const IMFMixerCtrl2Vtbl_t *vt; } IMFMixerCtrl2_t;

typedef struct IMFVideoProcVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAvailableVideoProcessorModes)(void *, UINT *, G16 **);
    HRESULT (WINAPI *GetVideoProcessorCaps)(void *, G16 *, void *);
    HRESULT (WINAPI *GetVideoProcessorMode)(void *, G16 *);
    HRESULT (WINAPI *SetVideoProcessorMode)(void *, G16 *);
    HRESULT (WINAPI *GetProcAmpRange)(void *, DWORD, void *);
    HRESULT (WINAPI *GetProcAmpValues)(void *, DWORD, void *);
    HRESULT (WINAPI *SetProcAmpValues)(void *, DWORD, void *);
    HRESULT (WINAPI *GetFilteringRange)(void *, DWORD, void *);
    HRESULT (WINAPI *GetFilteringValue)(void *, DWORD, void *);
    HRESULT (WINAPI *SetFilteringValue)(void *, DWORD, void *);
    HRESULT (WINAPI *GetBackgroundColor)(void *, DWORD *);
    HRESULT (WINAPI *SetBackgroundColor)(void *, DWORD);
} IMFVideoProcVtbl_t;
typedef struct { const IMFVideoProcVtbl_t *vt; } IMFVideoProc_t;

typedef struct IMFClockSinkVtbl_t {
    HRESULT (WINAPI *QI)(void *, const G16 *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnClockStart)(void *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *OnClockStop)(void *, LONGLONG);
    HRESULT (WINAPI *OnClockPause)(void *, LONGLONG);
    HRESULT (WINAPI *OnClockRestart)(void *, LONGLONG);
    HRESULT (WINAPI *OnClockSetRate)(void *, LONGLONG, float);
} IMFClockSinkVtbl_t;
typedef struct { const IMFClockSinkVtbl_t *vt; } IMFClockSink_t;

static void test_mfformat_and_evr(BYTE *ro_page, BYTE *na_page)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(mfp != NULL && evr != NULL, "load mfplat/evr");
    if (!mfp || !evr) return;

    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    typedef void *(WINAPI *mf_alloc_t)(SIZE_T, ULONG, char *, int, int);
    typedef void (WINAPI *mf_free_t)(void *);
    typedef HRESULT (WINAPI *mf_copy_img_t)(BYTE *, LONG, const BYTE *, LONG, DWORD, DWORD);
    typedef HRESULT (WINAPI *mf_from_bih_t)(const void *, DWORD, DWORD, DWORD, ULONGLONG, ULONGLONG, ULONGLONG, DWORD, void **);
    typedef HRESULT (WINAPI *mf_calc_bih_t)(const BITMAPINFOHEADER *, UINT, UINT *, BOOL *);
    typedef HRESULT (WINAPI *evr_create_mp_t)(void *, void *, const G16 *, void **, const G16 *, void **);

    mf_start_t pStart = (mf_start_t)GetProcAddress(mfp, "MFStartup");
    mf_shut_t pShut = (mf_shut_t)GetProcAddress(mfp, "MFShutdown");
    mf_alloc_t pAlloc = (mf_alloc_t)GetProcAddress(mfp, "MFHeapAlloc");
    mf_free_t pFree = (mf_free_t)GetProcAddress(mfp, "MFHeapFree");
    mf_copy_img_t pCopy = (mf_copy_img_t)GetProcAddress(mfp, "MFCopyImage");
    mf_from_bih_t pFromBih = (mf_from_bih_t)GetProcAddress(mfp, "MFCreateVideoMediaTypeFromBitMapInfoHeader");
    mf_calc_bih_t pCalcBih = (mf_calc_bih_t)GetProcAddress(mfp, "MFCalculateBitmapImageSize");
    evr_create_mp_t pCreateMP = (evr_create_mp_t)GetProcAddress(evr, "MFCreateVideoMixerAndPresenter");

    CHECK(pStart && pShut && pAlloc && pFree && pCopy && pFromBih && pCalcBih && pCreateMP, "resolve mfplat/evr exports");
    if (!pStart || !pAlloc || !pFree || !pCopy || !pFromBih || !pCalcBih || !pCreateMP) return;

    CHECK(pStart(0x00020070u, 0) == S_OK, "MFStartup");

    /* MFHeapAlloc / MFHeapFree (0-spill ms_abi forwarding) */
    BYTE *hb = (BYTE *)pAlloc(256, 8 /* HEAP_ZERO_MEMORY */, NULL, 0, 0);
    CHECK(hb != NULL && all_byte(hb, 256, 0), "MFHeapAlloc zeroed");
    pFree(hb);
    pFree(NULL);

    /* MFCopyImage: packed, strided, negative stride, empty, NULL */
    BYTE src[64], dst[64];
    for (int i = 0; i < 64; i++) src[i] = (BYTE)(i + 1);
    memset(dst, 0, sizeof(dst));
    CHECK(pCopy(NULL, 8, src, 8, 8, 4) == E_POINTER, "MFCopyImage NULL");
    CHECK(pCopy(dst, 8, src, 8, 8, 0) == S_OK, "MFCopyImage 0 lines");
    CHECK(pCopy(dst, 8, src, 8, 8, 4) == S_OK && memcmp(dst, src, 32) == 0, "MFCopyImage packed");
    memset(dst, 0, sizeof(dst));
    CHECK(pCopy(dst, 16, src, 12, 8, 3) == S_OK &&
          memcmp(dst, src, 8) == 0 && memcmp(dst + 16, src + 12, 8) == 0 && memcmp(dst + 32, src + 24, 8) == 0,
          "MFCopyImage strided");
    memset(dst, 0, sizeof(dst));
    CHECK(pCopy(dst + 24, -8, src, 8, 8, 4) == S_OK &&
          memcmp(dst + 24, src, 8) == 0 && memcmp(dst, src + 24, 8) == 0, "MFCopyImage neg stride");

    /* MFCreateVideoMediaTypeFromBitMapInfoHeader: E_FAIL + safe on RO/NOACCESS out */
    void *sentinel = (void *)(uintptr_t)0x1234;
    CHECK(pFromBih(NULL, 0, 0, 0, 0, 0, 0, 0, &sentinel) == E_FAIL && sentinel == NULL, "FromBIH valid out cleared");
    CHECK(pFromBih(NULL, 0, 0, 0, 0, 0, 0, 0, (void **)ro_page) == E_FAIL, "FromBIH RO out");
    CHECK(pFromBih(NULL, 0, 0, 0, 0, 0, 0, 0, (void **)na_page) == E_FAIL, "FromBIH NOACCESS out");

    /* MFCalculateBitmapImageSize */
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 16; bih.biHeight = 8; bih.biPlanes = 1; bih.biBitCount = 32; bih.biCompression = 0;
    UINT img_sz = 0; BOOL known = FALSE;
    CHECK(pCalcBih(&bih, sizeof(bih), &img_sz, &known) == S_OK && img_sz == 512 && known == TRUE, "CalcBIH RGB32");

    /* EVR VideoMixer & VideoPresenter: H37-SC-09 DeleteInputStream + tear-off QI/AddRef/Release + MfLock */
    IMFT_t *mixer = NULL;
    IMFClockSink_t *pres = NULL;
    HRESULT hr = pCreateMP(NULL, NULL, &kIID_IMFTransform, (void **)&mixer, &kIID_IMFVideoPresenter, (void **)&pres);
    CHECK(hr == S_OK && mixer && pres, "MFCreateVideoMixerAndPresenter");
    if (mixer && pres) {
        DWORD add_ids[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(mixer->vt->AddInputStreams(mixer, 8, add_ids) == S_OK, "EVR AddInputStreams 1..8");
        CHECK(mixer->vt->DeleteInputStream(mixer, 0) == (HRESULT)0xC00D36B3u /* MF_E_INVALIDSTREAMNUMBER */, "DeleteInputStream(0)");
        CHECK(mixer->vt->DeleteInputStream(mixer, 2) == S_OK, "DeleteInputStream(2)");
        CHECK(mixer->vt->DeleteInputStream(mixer, 5) == S_OK, "DeleteInputStream(5)");
        CHECK(mixer->vt->DeleteInputStream(mixer, 3) == S_OK, "DeleteInputStream(3)");
        DWORD in_n = 0, out_n = 0;
        CHECK(mixer->vt->GetStreamCount(mixer, &in_n, &out_n) == S_OK && in_n == 6 && out_n == 1, "EVR stream count == 6");
        DWORD ids[16] = { 0 }, oid = 99;
        CHECK(mixer->vt->GetStreamIDs(mixer, 16, ids, 1, &oid) == S_OK, "EVR GetStreamIDs");
        CHECK(ids[0] == 0 && ids[1] == 1 && ids[2] == 4 && ids[3] == 6 && ids[4] == 7 && ids[5] == 8 && oid == 0,
              "EVR DeleteInputStream single-pass compaction preserves exact ID order");

        /* Check z-orders compacted to 0..5 */
        IMFMixerCtrl2_t *mc = NULL;
        CHECK(mixer->vt->QI(mixer, &kIID_IMFVideoMixerCtrl2, (void **)&mc) == S_OK && mc != NULL, "Mixer QI Ctrl2");
        if (mc) {
            DWORD expected_ids[6] = { 0, 1, 4, 6, 7, 8 };
            for (DWORD i = 0; i < 6; i++) {
                DWORD z = 99;
                CHECK(mc->vt->GetStreamZOrder(mc, expected_ids[i], &z) == S_OK && z == i, "EVR compacted zorder");
            }
            /* Tear-off QI fault safety */
            void *tmp = NULL;
            CHECK(mc->vt->QI(mc, (const G16 *)na_page, &tmp) == E_POINTER, "MixerCtrl QI bad riid");
            CHECK(mc->vt->QI(mc, &kIID_IUnknown, (void **)ro_page) == E_POINTER, "MixerCtrl QI RO out");
            mc->vt->AddRef(mc);
            mc->vt->Release(mc);
            mc->vt->Release(mc);
        }

        /* VideoProcessor probes + MfLock */
        IMFVideoProc_t *vp = NULL;
        CHECK(mixer->vt->QI(mixer, &kIID_IMFVideoProcessor, (void **)&vp) == S_OK && vp != NULL, "Mixer QI VideoProc");
        if (vp) {
            CHECK(vp->vt->SetVideoProcessorMode(vp, (G16 *)na_page) == E_POINTER, "SetVideoProcessorMode NOACCESS");
            CHECK(vp->vt->SetFilteringValue(vp, 1, na_page) == E_POINTER, "SetFilteringValue NOACCESS");
            CHECK(vp->vt->SetProcAmpValues(vp, 1, na_page) == E_POINTER, "SetProcAmpValues NOACCESS");
            CHECK(vp->vt->GetVideoProcessorCaps(vp, (G16 *)na_page, ro_page) == E_POINTER, "GetVideoProcessorCaps NOACCESS");
            CHECK(vp->vt->SetBackgroundColor(vp, 0x112233u) == S_OK, "SetBackgroundColor");
            DWORD bg = 0;
            CHECK(vp->vt->GetBackgroundColor(vp, &bg) == S_OK && bg == 0x112233u, "GetBackgroundColor");
            vp->vt->Release(vp);
        }

        /* Presenter clock sink & tear-off QI */
        CHECK(pres->vt->OnClockStart(pres, 0, 0) == S_OK, "Pres OnClockStart");
        CHECK(pres->vt->OnClockPause(pres, 0) == S_OK, "Pres OnClockPause");
        CHECK(pres->vt->OnClockRestart(pres, 0) == S_OK, "Pres OnClockRestart");
        CHECK(pres->vt->OnClockSetRate(pres, 0, 1.5f) == S_OK, "Pres OnClockSetRate");
        CHECK(pres->vt->OnClockStop(pres, 0) == S_OK, "Pres OnClockStop");
        void *tmp = NULL;
        CHECK(pres->vt->QI(pres, &kIID_IMFVideoDisplayCtrl, (void **)ro_page) == E_POINTER, "Pres QI RO out");
        CHECK(pres->vt->QI(pres, (const G16 *)na_page, &tmp) == E_POINTER, "Pres QI bad riid");
        IUnk *gs = NULL;
        CHECK(pres->vt->QI(pres, &kIID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "Pres QI GetService");
        if (gs) {
            typedef HRESULT (WINAPI *get_svc_t)(void *, const G16 *, const G16 *, void **);
            get_svc_t pGS = ((get_svc_t *)gs->vt)[3];
            CHECK(pGS(gs, &kMR_VIDEO_ACCEL_SVC, &kIID_ID3DDevMgr9, (void **)ro_page) == E_POINTER, "Pres GetService RO out");
            CHECK(pGS(gs, (const G16 *)na_page, &kIID_ID3DDevMgr9, &tmp) == E_INVALIDARG, "Pres GetService bad svc");
            gs->vt->Release(gs);
        }
        pres->vt->Release(pres);
        mixer->vt->Release(mixer);
    }

    /* ---- 4. H37-PERF-05: mf_ext_asf out-probes, AsfLock, atomic StreamNumber ---- */
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mf != NULL, "load mf.dll");
    if (mf) {
        typedef HRESULT (WINAPI *create_1_t)(void **);
        typedef HRESULT (WINAPI *create_sel_t)(void *, void **);
        typedef HRESULT (WINAPI *create_mt_sub_t)(const G16 *, void **);
        create_1_t pProf = (create_1_t)GetProcAddress(mf, "MFCreateASFProfile");
        create_1_t pCI   = (create_1_t)GetProcAddress(mf, "MFCreateASFContentInfo");
        create_1_t pSpl  = (create_1_t)GetProcAddress(mf, "MFCreateASFSplitter");
        create_1_t pMux  = (create_1_t)GetProcAddress(mf, "MFCreateASFMultiplexer");
        create_1_t pIdx  = (create_1_t)GetProcAddress(mf, "MFCreateASFIndexer");
        create_sel_t pSel = (create_sel_t)GetProcAddress(mf, "MFCreateASFStreamSelector");
        create_mt_sub_t pMTSub = (create_mt_sub_t)GetProcAddress(mfp, "MFCreateVideoMediaTypeFromSubtype");

        CHECK(pProf && pCI && pSpl && pMux && pIdx && pSel && pMTSub, "resolve mf ASF exports");
        if (pProf && pCI && pSpl && pMux && pIdx && pSel && pMTSub) {
            /* asf_probe_out_ptr fault safety */
            CHECK(pProf((void **)ro_page) == E_POINTER, "MFCreateASFProfile RO out");
            CHECK(pProf((void **)na_page) == E_POINTER, "MFCreateASFProfile NOACCESS out");
            CHECK(pCI((void **)ro_page) == E_POINTER, "MFCreateASFContentInfo RO out");
            CHECK(pSpl((void **)ro_page) == E_POINTER, "MFCreateASFSplitter RO out");
            CHECK(pMux((void **)ro_page) == E_POINTER, "MFCreateASFMultiplexer RO out");
            CHECK(pIdx((void **)ro_page) == E_POINTER, "MFCreateASFIndexer RO out");

            /* Profile + StreamConfig atomic stream number + Clone + MutualExclusion + StreamPrioritization */
            IUnk *prof = NULL, *mt = NULL;
            CHECK(pProf((void **)&prof) == S_OK && prof != NULL, "MFCreateASFProfile S_OK");
            CHECK(pMTSub(&kMFVideoFormat_RGB32, (void **)&mt) == S_OK && mt != NULL, "MFCreateVideoMediaTypeFromSubtype");
            if (prof && mt) {
                /* IMFASFProfile inherits IMFAttributes (33 slots: 0..32), then:
                 * 33 GetStreamCount, 34 GetStream, 35 GetStreamByNumber, 36 SetStream, 37 RemoveStream,
                 * 38 CreateStream, 39 GetMutualExclusionCount, 40 GetMutualExclusion, 41 AddMutualExclusion,
                 * 42 RemoveMutualExclusion, 43 CreateMutualExclusion, 44 GetStreamPrioritization,
                 * 45 AddStreamPrioritization, 46 RemoveStreamPrioritization, 47 CreateStreamPrioritization, 48 Clone */
                void *const *pvt = (void *const *)prof->vt;
                typedef HRESULT (WINAPI *create_st_t)(void *, void *, void **);
                typedef HRESULT (WINAPI *set_st_t)(void *, void *);
                typedef HRESULT (WINAPI *create_me_t)(void *, void **);
                typedef HRESULT (WINAPI *create_sp_t)(void *, void **);
                typedef HRESULT (WINAPI *clone_t)(void *, void **);
                IUnk *sc = NULL;
                CHECK(((create_st_t)pvt[38])(prof, mt, (void **)ro_page) == E_POINTER, "Profile::CreateStream RO out");
                CHECK(((create_st_t)pvt[38])(prof, mt, (void **)&sc) == S_OK && sc != NULL, "Profile::CreateStream");
                if (sc) {
                    /* IMFASFStreamConfig: 33 GetStreamType, 34 GetStreamNumber, 35 SetStreamNumber, ..., 42 Clone */
                    void *const *svt = (void *const *)sc->vt;
                    typedef WORD (WINAPI *get_sn_t)(void *);
                    typedef HRESULT (WINAPI *set_sn_t)(void *, WORD);
                    CHECK(((set_sn_t)svt[35])(sc, 7) == S_OK, "StreamConfig::SetStreamNumber(7)");
                    CHECK(((get_sn_t)svt[34])(sc) == 7, "StreamConfig::GetStreamNumber()==7");
                    CHECK(((set_sn_t)svt[35])(sc, 0) != S_OK, "StreamConfig::SetStreamNumber(0) fails");
                    CHECK(((set_sn_t)svt[35])(sc, 200) != S_OK, "StreamConfig::SetStreamNumber(200) fails");
                    CHECK(((get_sn_t)svt[34])(sc) == 7, "StreamConfig::GetStreamNumber still 7");
                    CHECK(((clone_t)svt[42])(sc, (void **)ro_page) == E_POINTER, "StreamConfig::Clone RO out");
                    IUnk *sc2 = NULL;
                    CHECK(((clone_t)svt[42])(sc, (void **)&sc2) == S_OK && sc2 != NULL, "StreamConfig::Clone");
                    if (sc2) {
                        CHECK(((get_sn_t)((void *const *)sc2->vt)[34])(sc2) == 7, "cloned StreamNumber==7");
                        sc2->vt->Release(sc2);
                    }
                    CHECK(((set_st_t)pvt[36])(prof, sc) == S_OK, "Profile::SetStream");
                    sc->vt->Release(sc);
                }

                /* MutualExclusion AsfLock + Clone */
                IUnk *me = NULL;
                CHECK(((create_me_t)pvt[43])(prof, (void **)&me) == S_OK && me != NULL, "Profile::CreateMutualExclusion");
                if (me) {
                    void *const *mvt = (void *const *)me->vt;
                    typedef HRESULT (WINAPI *get_cnt_t)(void *, DWORD *);
                    typedef HRESULT (WINAPI *add_rec_t)(void *, DWORD *);
                    typedef HRESULT (WINAPI *rem_rec_t)(void *, DWORD);
                    DWORD r0 = 99, cnt = 99;
                    CHECK(((add_rec_t)mvt[10])(me, &r0) == S_OK && r0 == 0, "ME::AddRecord");
                    CHECK(((get_cnt_t)mvt[5])(me, &cnt) == S_OK && cnt == 1, "ME::GetRecordCount==1");
                    CHECK(((rem_rec_t)mvt[9])(me, 0) == S_OK, "ME::RemoveRecord");
                    CHECK(((clone_t)mvt[11])(me, (void **)ro_page) == E_POINTER, "ME::Clone RO out");
                    me->vt->Release(me);
                }

                /* StreamPrioritization AsfLock + RemoveStream single-pass shift + Clone */
                IUnk *sp = NULL;
                CHECK(((create_sp_t)pvt[47])(prof, (void **)&sp) == S_OK && sp != NULL, "Profile::CreateStreamPrioritization");
                if (sp) {
                    void *const *p2vt = (void *const *)sp->vt;
                    typedef HRESULT (WINAPI *add_st_t)(void *, WORD, WORD);
                    typedef HRESULT (WINAPI *get_st_t)(void *, DWORD, WORD *, WORD *);
                    typedef HRESULT (WINAPI *rem_st_t)(void *, DWORD);
                    CHECK(((add_st_t)p2vt[5])(sp, 1, 0) == S_OK, "SP::AddStream(1)");
                    CHECK(((add_st_t)p2vt[5])(sp, 2, 1) == S_OK, "SP::AddStream(2)");
                    CHECK(((add_st_t)p2vt[5])(sp, 3, 0) == S_OK, "SP::AddStream(3)");
                    CHECK(((rem_st_t)p2vt[6])(sp, 1) == S_OK, "SP::RemoveStream(1)");
                    WORD sn = 0, fl = 99;
                    CHECK(((get_st_t)p2vt[4])(sp, 1, &sn, &fl) == S_OK && sn == 3 && fl == 0, "SP::RemoveStream preserved order");
                    CHECK(((clone_t)p2vt[7])(sp, (void **)ro_page) == E_POINTER, "SP::Clone RO out");
                    sp->vt->Release(sp);
                }

                /* StreamSelector AsfLock + tt_poke probes */
                IUnk *sel = NULL;
                CHECK(pSel(prof, (void **)&sel) == S_OK && sel != NULL, "MFCreateASFStreamSelector");
                if (sel) {
                    void *const *lvt = (void *const *)sel->vt;
                    typedef HRESULT (WINAPI *get_u32_t)(void *, DWORD *);
                    typedef HRESULT (WINAPI *set_ov_t)(void *, DWORD, int);
                    typedef HRESULT (WINAPI *get_ov_t)(void *, DWORD, int *);
                    typedef HRESULT (WINAPI *get_mx_t)(void *, DWORD, DWORD, void **);
                    DWORD scnt = 0;
                    CHECK(((get_u32_t)lvt[3])(sel, (DWORD *)ro_page) == E_POINTER, "Selector::GetStreamCount RO");
                    CHECK(((get_u32_t)lvt[3])(sel, &scnt) == S_OK && scnt == 1, "Selector::GetStreamCount==1");
                    /* Non-destructive out-param probe on error + zero RW->RO partial clobber */
                    typedef HRESULT (WINAPI *get_osc_t)(void *, DWORD, DWORD *);
                    typedef HRESULT (WINAPI *get_osn_t)(void *, DWORD, WORD *);
                    DWORD keep_sentinel = 0xCAFEBABEu;
                    CHECK(((get_osc_t)lvt[5])(sel, 99, &keep_sentinel) != S_OK && keep_sentinel == 0xCAFEBABEu,
                          "Selector::GetOutputStreamCount invalid index leaves out untouched");
                    *(ro_page - 1) = 0xA5;
                    CHECK(((get_osn_t)lvt[6])(sel, 0, (WORD *)(ro_page - 1)) == E_INVALIDARG && *(ro_page - 1) == 0xA5,
                          "Selector::GetOutputStreamNumbers RW->RO zero partial clobber");
                    CHECK(((set_ov_t)lvt[9])(sel, 0, 1) == S_OK, "Selector::SetOutputOverride");
                    int ov = -1;
                    CHECK(((get_ov_t)lvt[8])(sel, 0, &ov) == S_OK && ov == 1, "Selector::GetOutputOverride==1");
                    CHECK(((get_mx_t)lvt[11])(sel, 0, 0, (void **)ro_page) == E_POINTER, "Selector::GetOutputMutex RO");
                    sel->vt->Release(sel);
                }

                /* Splitter / Multiplexer / Indexer AsfLock + flags */
                IUnk *spl = NULL, *mux = NULL, *idx = NULL;
                CHECK(pSpl((void **)&spl) == S_OK && spl, "CreateSplitter");
                CHECK(pMux((void **)&mux) == S_OK && mux, "CreateMux");
                CHECK(pIdx((void **)&idx) == S_OK && idx, "CreateIndexer");
                if (spl) {
                    void *const *sv = (void *const *)spl->vt;
                    typedef HRESULT (WINAPI *sf_t)(void *, DWORD);
                    typedef HRESULT (WINAPI *gf_t)(void *, DWORD *);
                    DWORD f = 0;
                    CHECK(((sf_t)sv[4])(spl, 1) == S_OK && ((gf_t)sv[5])(spl, &f) == S_OK && f == 1, "Splitter Set/GetFlags");
                    CHECK(((gf_t)sv[5])(spl, (DWORD *)ro_page) == E_POINTER, "Splitter GetFlags RO");
                    spl->vt->Release(spl);
                }
                if (mux) {
                    void *const *mv = (void *const *)mux->vt;
                    typedef HRESULT (WINAPI *sf_t)(void *, DWORD);
                    typedef HRESULT (WINAPI *gf_t)(void *, DWORD *);
                    DWORD f = 0;
                    CHECK(((sf_t)mv[4])(mux, 1) == S_OK && ((gf_t)mv[5])(mux, &f) == S_OK && f == 1, "Mux Set/GetFlags");
                    CHECK(((sf_t)mv[11])(mux, 5000) == S_OK, "Mux SetSyncTolerance");
                    mux->vt->Release(mux);
                }
                if (idx) {
                    void *const *iv = (void *const *)idx->vt;
                    typedef HRESULT (WINAPI *sf_t)(void *, DWORD);
                    typedef HRESULT (WINAPI *gf_t)(void *, DWORD *);
                    DWORD f = 0;
                    CHECK(((sf_t)iv[3])(idx, 1) == S_OK && ((gf_t)iv[4])(idx, &f) == S_OK && f == 1, "Indexer Set/GetFlags");
                    idx->vt->Release(idx);
                }

                mt->vt->Release(mt);
                prof->vt->Release(prof);
            }
        }
    }

    pShut();
}

int main(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (!pages) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
    CHECK(VirtualProtect(pages + 8192, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

    test_live_com_rehash();
    test_dsound_probes(pages, pages + 4096, pages + 8192);
    test_mfformat_and_evr(pages + 4096, pages + 8192);

    VirtualFree(pages, 0, MEM_RELEASE);
    if (g_fail == 0) {
        printf("TEST_H37_P1_MF_DSH_LIVE_1440 OK\n");
        return 0;
    }
    printf("TEST_H37_P1_MF_DSH_LIVE_1440 FAILED (%d)\n", g_fail);
    return 1;
}
