/*
 * Regression test for Hunt 46 P0 H46-AV-01, Hunt 45 P0 H45-MA-01/H45-MA-05 (src/dshow_classes.cpp)
 * and Hunt 46 P1 H46-AV-04 (src/ntdll_memstream.cpp):
 *   1. FileWriterSink::GetCurFile: upfront out-pointer probing, no post-writeback *ppszFileName re-read
 *      into CoTaskMemFree when safe_mt_copy or final poke fails (concurrent guest overwrite / RO flip).
 *   2. MediaDetImpl::put_Filter & put_Filename: <2 GiB guest-heap staging for "Source" and path strings.
 *   3. DmoWrapperFilter::drain_outputs: <2 GiB guest-heap staging for GetBuffer(&samples[i]) and
 *      ProcessOutput(..., bufs, &status) arrays on non-LAA i386.
 *   4. COM QueryInterface IID StackGuid (<2 GiB on non-LAA i386) on AMMultiMediaStream & pin connect.
 *   5. ntdll Rtl*MemoryStream: <2 GiB read-only guest vtables, valid ops, PAGE_NOACCESS/PAGE_READONLY
 *      fault safety across all exports, RefCount rollback on QI failure, and concurrent s->Current
 *      double-fetch TOCTOU stress test.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <strmif.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static int ptr_is_guest_low(const void *p)
{
#ifdef __x86_64__
    return p != NULL;
#else
    return p != NULL && ((uintptr_t)p < 0x80000000u);
#endif
}

/* ================================================================== GUIDs */
static const GUID kCLSID_FileWriter      = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_MediaDet        = { 0x65bd0711, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kIID_IMediaDet         = { 0x65bd0710, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kCLSID_DMOWrapper      = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20 } };
static const GUID kIID_IDMOWrapper       = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f,0xc8,0xe3,0x2c,0xa0,0x49,0x30,0xc2 } };
static const GUID kIID_IMediaObject      = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID kCLSID_TestDMO1440     = { 0x77144046, 0x1234, 0x4567, { 0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };
static const GUID kCLSID_AMMultiMediaStm = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID kIID_IAMMultiMediaStm  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID kIID_IFileSinkFilter   = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b,0xce,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID kIID_IBaseFilter       = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IPin              = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMemInputPin      = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMemAllocator     = { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaSample      = { 0x56a8689a, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IEnumPins         = { 0x56a86892, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IStream           = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISeqStream        = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID kMT_Audio              = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kSub_PCM               = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kFmt_None              = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4,0x3f,0x00,0xa0,0xc9,0x22,0x31,0x96 } };
static const GUID kIID_UnknownFake       = { 0xdead4601, 0xbeef, 0x4321, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

/* ================================================================== 1. FileWriterSink::GetCurFile (H46-AV-01) */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = normal, 1 = clobber *fn_slot & flip mt_page RO, 2 = flip fn_page RO */
    WCHAR **fn_slot;
    void *mt_page;
    void *fn_page;
    int saw_fn_null_in_addref;
} HostileMtUnk;

static HRESULT WINAPI hmt_qi(IUnknown *u, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { IUnknown_AddRef(u); *out = u; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hmt_addref(IUnknown *u)
{
    HostileMtUnk *self = (HostileMtUnk *)u;
    LONG r = InterlockedIncrement(&self->refs);
    if (self->mode == 1) {
        DWORD oldp = 0;
        self->saw_fn_null_in_addref = (self->fn_slot && *self->fn_slot == NULL);
        /* Clobber *ppszFileName with a bogus non-heap pointer and flip pmt RO so GetCurFile
         * fails after safe_mt_copy. Old code passed *ppszFileName (0xDEAD0000) to CoTaskMemFree! */
        if (self->fn_slot) *self->fn_slot = (WCHAR *)(uintptr_t)0xDEAD0000u;
        if (self->mt_page) VirtualProtect(self->mt_page, 4096, PAGE_READONLY, &oldp);
    } else if (self->mode == 2) {
        DWORD oldp = 0;
        self->saw_fn_null_in_addref = (self->fn_slot && *self->fn_slot == NULL);
        if (self->fn_page) VirtualProtect(self->fn_page, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)r;
}
static ULONG WINAPI hmt_release(IUnknown *u)
{
    HostileMtUnk *self = (HostileMtUnk *)u;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static const IUnknownVtbl g_hmt_vtbl = { hmt_qi, hmt_addref, hmt_release };

static void test_filewriter_getcurfile(void)
{
    IFileSinkFilter *sink = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSinkFilter, (void **)&sink);
    CHECK(hr == S_OK && sink != NULL, "CoCreateInstance FileWriter hr=%#lx", (unsigned long)hr);
    if (!sink) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *rw_mt_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rw_fn_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    HostileMtUnk hmt;
    memset(&hmt, 0, sizeof(hmt));
    hmt.lpVtbl = &g_hmt_vtbl;
    hmt.refs = 1;

    BYTE fmt_blob[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    AM_MEDIA_TYPE mt_in;
    memset(&mt_in, 0, sizeof(mt_in));
    mt_in.majortype = kMT_Audio;
    mt_in.subtype = kSub_PCM;
    mt_in.formattype = kFmt_None;
    mt_in.cbFormat = sizeof(fmt_blob);
    mt_in.pbFormat = fmt_blob;
    mt_in.pUnk = (IUnknown *)&hmt;

    hr = IFileSinkFilter_SetFileName(sink, L"C:\\temp\\h46_test.bin", &mt_in);
    CHECK(hr == S_OK, "SetFileName hr=%#lx", (unsigned long)hr);
    LONG base_refs = hmt.refs;
    CHECK(base_refs == 2, "SetFileName AddRef'd pUnk refs=%ld", (long)base_refs);

    /* Valid GetCurFile */
    WCHAR *fn = NULL;
    AM_MEDIA_TYPE mt_out;
    memset(&mt_out, 0, sizeof(mt_out));
    hr = IFileSinkFilter_GetCurFile(sink, &fn, &mt_out);
    CHECK(hr == S_OK && fn != NULL && wcscmp(fn, L"C:\\temp\\h46_test.bin") == 0,
          "valid GetCurFile hr=%#lx fn=%p", (unsigned long)hr, (void *)fn);
    CHECK(mt_out.cbFormat == sizeof(fmt_blob) && mt_out.pbFormat != NULL &&
          memcmp(mt_out.pbFormat, fmt_blob, sizeof(fmt_blob)) == 0,
          "valid GetCurFile format copied");
    CHECK(mt_out.pUnk == (IUnknown *)&hmt && hmt.refs == base_refs + 1, "valid GetCurFile pUnk refs=%ld", (long)hmt.refs);
    if (fn) CoTaskMemFree(fn);
    if (mt_out.pbFormat) CoTaskMemFree(mt_out.pbFormat);
    if (mt_out.pUnk) IUnknown_Release(mt_out.pUnk);
    CHECK(hmt.refs == base_refs, "post-valid cleanup refs=%ld", (long)hmt.refs);

    /* Upfront RO / NOACCESS probes */
    CHECK(IFileSinkFilter_GetCurFile(sink, NULL, NULL) == E_POINTER, "GetCurFile NULL -> E_POINTER");
    CHECK(IFileSinkFilter_GetCurFile(sink, (WCHAR **)ro_page, NULL) == E_POINTER, "GetCurFile RO fn -> E_POINTER");
    fn = (WCHAR *)(uintptr_t)0x1234u;
    CHECK(IFileSinkFilter_GetCurFile(sink, &fn, (AM_MEDIA_TYPE *)ro_page) == E_POINTER && fn == NULL,
          "GetCurFile RO pmt -> E_POINTER & *fn==NULL");
    CHECK(IFileSinkFilter_GetCurFile(sink, &fn, (AM_MEDIA_TYPE *)na_page) == E_POINTER && fn == NULL,
          "GetCurFile NOACCESS pmt -> E_POINTER & *fn==NULL");
    CHECK(hmt.refs == base_refs, "no ref leak after upfront probe failure refs=%ld", (long)hmt.refs);

    /* H46-AV-01 core repro: pUnk->AddRef clobbers *ppszFileName to 0xDEAD0000 and flips pmt RO */
    WCHAR **fn_slot = (WCHAR **)rw_fn_page;
    *fn_slot = (WCHAR *)(uintptr_t)0x5678u;
    hmt.mode = 1;
    hmt.fn_slot = fn_slot;
    hmt.mt_page = rw_mt_page;
    hmt.saw_fn_null_in_addref = 0;
    hr = IFileSinkFilter_GetCurFile(sink, fn_slot, (AM_MEDIA_TYPE *)rw_mt_page);
    CHECK(hr == E_POINTER, "GetCurFile pmt RO-flip during AddRef hr=%#lx (expected E_POINTER)", (unsigned long)hr);
    CHECK(hmt.saw_fn_null_in_addref == 1, "GetCurFile did not pre-publish fn before safe_mt_copy");
    CHECK(hmt.refs == base_refs, "GetCurFile rolled back pUnk ref on pmt poke fault refs=%ld (expected %ld)",
          (long)hmt.refs, (long)base_refs);
    VirtualProtect(rw_mt_page, 4096, PAGE_READWRITE, &oldp);

    /* H46-AV-01 rollback on *ppszFileName RO-flip during AddRef */
    *fn_slot = (WCHAR *)(uintptr_t)0x9ABCu;
    hmt.mode = 2;
    hmt.fn_page = rw_fn_page;
    hmt.saw_fn_null_in_addref = 0;
    hr = IFileSinkFilter_GetCurFile(sink, fn_slot, (AM_MEDIA_TYPE *)rw_mt_page);
    CHECK(hr == E_POINTER, "GetCurFile fn RO-flip during AddRef hr=%#lx (expected E_POINTER)", (unsigned long)hr);
    CHECK(hmt.saw_fn_null_in_addref == 1, "GetCurFile kept *fn==NULL during AddRef (mode 2)");
    CHECK(hmt.refs == base_refs, "GetCurFile rolled back pUnk ref on fn poke fault refs=%ld (expected %ld)",
          (long)hmt.refs, (long)base_refs);
    CHECK(((AM_MEDIA_TYPE *)rw_mt_page)->pbFormat == NULL && ((AM_MEDIA_TYPE *)rw_mt_page)->pUnk == NULL,
          "GetCurFile zeroed pmt on fn poke rollback");
    VirtualProtect(rw_fn_page, 4096, PAGE_READWRITE, &oldp);

    hmt.mode = 0;
    IFileSinkFilter_Release(sink);
    CHECK(hmt.refs == 1, "FileWriter Release dropped pUnk ref refs=%ld", (long)hmt.refs);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(rw_mt_page, 0, MEM_RELEASE);
    VirtualFree(rw_fn_page, 0, MEM_RELEASE);
}

/* ================================================================== 2. MediaDetImpl <2 GiB staging (H45-MA-01) */
typedef struct IMediaDetT IMediaDetT;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaDetT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaDetT *);
    ULONG   (WINAPI *Release)(IMediaDetT *);
    HRESULT (WINAPI *get_Filter)(IMediaDetT *, IUnknown **);
    HRESULT (WINAPI *put_Filter)(IMediaDetT *, IUnknown *);
    HRESULT (WINAPI *get_OutputStreams)(IMediaDetT *, LONG *);
    HRESULT (WINAPI *get_CurrentStream)(IMediaDetT *, LONG *);
    HRESULT (WINAPI *put_CurrentStream)(IMediaDetT *, LONG);
    HRESULT (WINAPI *get_StreamType)(IMediaDetT *, GUID *);
    HRESULT (WINAPI *get_StreamTypeB)(IMediaDetT *, BSTR *);
    HRESULT (WINAPI *get_StreamLength)(IMediaDetT *, double *);
    HRESULT (WINAPI *get_Filename)(IMediaDetT *, BSTR *);
    HRESULT (WINAPI *put_Filename)(IMediaDetT *, BSTR);
} IMediaDetVtblT;
struct IMediaDetT { const IMediaDetVtblT *lpVtbl; };

typedef struct {
    const IBaseFilterVtbl *lpVtbl;
    LONG refs;
    int saw_join;
    int name_guest_low;
    int name_is_source;
} MockDetFilter;

static HRESULT WINAPI mdf_qi(IBaseFilter *f, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IBaseFilter)) {
        IBaseFilter_AddRef(f); *out = f; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdf_addref(IBaseFilter *f) { return (ULONG)InterlockedIncrement(&((MockDetFilter *)f)->refs); }
static ULONG WINAPI mdf_release(IBaseFilter *f) { return (ULONG)InterlockedDecrement(&((MockDetFilter *)f)->refs); }
static HRESULT WINAPI mdf_get_clsid(IBaseFilter *f, CLSID *c) { (void)f; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mdf_stop(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mdf_pause(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mdf_run(IBaseFilter *f, REFERENCE_TIME t) { (void)f; (void)t; return S_OK; }
static HRESULT WINAPI mdf_get_state(IBaseFilter *f, DWORD ms, FILTER_STATE *st) { (void)f; (void)ms; if (st) *st = State_Stopped; return S_OK; }
static HRESULT WINAPI mdf_set_sync(IBaseFilter *f, IReferenceClock *c) { (void)f; (void)c; return S_OK; }
static HRESULT WINAPI mdf_get_sync(IBaseFilter *f, IReferenceClock **c) { (void)f; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mdf_enum_pins(IBaseFilter *f, IEnumPins **ep) { (void)f; if (ep) *ep = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdf_find_pin(IBaseFilter *f, LPCWSTR id, IPin **p) { (void)f; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdf_qfi(IBaseFilter *f, FILTER_INFO *info) { (void)f; if (info) memset(info, 0, sizeof(*info)); return S_OK; }
static HRESULT WINAPI mdf_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR name)
{
    MockDetFilter *self = (MockDetFilter *)f;
    (void)g;
    if (name) {
        self->saw_join++;
        self->name_guest_low = ptr_is_guest_low(name);
        self->name_is_source = (wcscmp(name, L"Source") == 0);
    }
    return S_OK;
}
static HRESULT WINAPI mdf_qvi(IBaseFilter *f, LPWSTR *v) { (void)f; if (v) *v = NULL; return E_NOTIMPL; }
static const IBaseFilterVtbl g_mdf_vtbl = {
    mdf_qi, mdf_addref, mdf_release, mdf_get_clsid,
    mdf_stop, mdf_pause, mdf_run, mdf_get_state, mdf_set_sync, mdf_get_sync,
    mdf_enum_pins, mdf_find_pin, mdf_qfi, mdf_join, mdf_qvi
};

static void test_mediadet_guest_low(void)
{
    IMediaDetT *det = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaDet, (void **)&det);
    CHECK(hr == S_OK && det != NULL, "CoCreateInstance MediaDet hr=%#lx", (unsigned long)hr);
    if (!det) return;

    MockDetFilter mf;
    memset(&mf, 0, sizeof(mf));
    mf.lpVtbl = &g_mdf_vtbl;
    mf.refs = 1;

    hr = det->lpVtbl->put_Filter(det, (IUnknown *)&mf);
    CHECK(hr == S_OK, "MediaDet::put_Filter hr=%#lx", (unsigned long)hr);
    CHECK(mf.saw_join >= 1 && mf.name_guest_low && mf.name_is_source,
          "MediaDet::put_Filter JoinFilterGraph saw=%d low=%d src=%d",
          mf.saw_join, mf.name_guest_low, mf.name_is_source);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(det->lpVtbl->get_Filename(det, (BSTR *)ro_page) == E_POINTER, "MediaDet::get_Filename RO -> E_POINTER");

    /* put_Filename with nonexistent path exercises <2 GiB path + "Source" staging safely */
    BSTR bogus = SysAllocString(L"C:\\nonexistent_h46_1440_file.avi");
    hr = det->lpVtbl->put_Filename(det, bogus);
    CHECK(FAILED(hr), "MediaDet::put_Filename nonexistent failed cleanly hr=%#lx", (unsigned long)hr);
    SysFreeString(bogus);

    det->lpVtbl->Release(det);
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 3. DmoWrapperFilter::drain_outputs <2 GiB (H45-MA-01) */
typedef struct T_IDMOWrapper T_IDMOWrapper;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDMOWrapper *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDMOWrapper *);
    ULONG   (WINAPI *Release)(T_IDMOWrapper *);
    HRESULT (WINAPI *Init)(T_IDMOWrapper *, REFCLSID, REFCLSID);
} T_IDMOWrapperVtbl;
struct T_IDMOWrapper { const T_IDMOWrapperVtbl *lpVtbl; };

typedef struct T_IMediaBuffer T_IMediaBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaBuffer *);
    ULONG   (WINAPI *Release)(T_IMediaBuffer *);
    HRESULT (WINAPI *SetLength)(T_IMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_IMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(T_IMediaBuffer *, BYTE **, DWORD *);
} T_IMediaBufferVtbl;
struct T_IMediaBuffer { const T_IMediaBufferVtbl *lpVtbl; };

typedef struct {
    T_IMediaBuffer *pBuffer;
    DWORD dwStatus;
    REFERENCE_TIME rtTimestamp;
    REFERENCE_TIME rtTimelength;
} T_DMO_OUTPUT_DATA_BUFFER;

typedef struct T_IMediaObject T_IMediaObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObject *);
    ULONG   (WINAPI *Release)(T_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObject *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(T_IMediaObject *, DWORD, DWORD, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetOutputType)(T_IMediaObject *, DWORD, DWORD, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetInputType)(T_IMediaObject *, DWORD, const AM_MEDIA_TYPE *, DWORD);
    HRESULT (WINAPI *SetOutputType)(T_IMediaObject *, DWORD, const AM_MEDIA_TYPE *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(T_IMediaObject *, DWORD, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetOutputCurrentType)(T_IMediaObject *, DWORD, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetInputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(T_IMediaObject *, DWORD, REFERENCE_TIME *);
    HRESULT (WINAPI *SetInputMaxLatency)(T_IMediaObject *, DWORD, REFERENCE_TIME);
    HRESULT (WINAPI *Flush)(T_IMediaObject *);
    HRESULT (WINAPI *Discontinuity)(T_IMediaObject *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *FreeStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *GetInputStatus)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(T_IMediaObject *, DWORD, T_IMediaBuffer *, DWORD, REFERENCE_TIME, REFERENCE_TIME);
    HRESULT (WINAPI *ProcessOutput)(T_IMediaObject *, DWORD, DWORD, T_DMO_OUTPUT_DATA_BUFFER *, DWORD *);
    HRESULT (WINAPI *Lock)(T_IMediaObject *, LONG);
} T_IMediaObjectVtbl;
struct T_IMediaObject { const T_IMediaObjectVtbl *lpVtbl; };

static int g_dmo_saw_process_out = 0;
static int g_dmo_bufs_guest_low = 0;
static int g_dmo_status_guest_low = 0;
static int g_alloc_saw_getbuf = 0;
static int g_alloc_sample_slot_low = 0;
static int g_down_saw_receive = 0;
static int g_down_qi_iid_low = 0;
static int g_dmo_has_data = 0;
static IUnknown *g_dmo2_outer = NULL;
static LONG g_dmo2_inner_refs = 0;

static HRESULT WINAPI dmo2_mo_qi(T_IMediaObject *m, REFIID iid, void **out) { (void)m; return IUnknown_QueryInterface(g_dmo2_outer, iid, out); }
static ULONG   WINAPI dmo2_mo_addref(T_IMediaObject *m) { (void)m; return IUnknown_AddRef(g_dmo2_outer); }
static ULONG   WINAPI dmo2_mo_release(T_IMediaObject *m) { (void)m; return IUnknown_Release(g_dmo2_outer); }
static HRESULT WINAPI dmo2_get_cnt(T_IMediaObject *m, DWORD *ni, DWORD *no) { (void)m; *ni = 1; *no = 1; return S_OK; }
static HRESULT WINAPI dmo2_in_info(T_IMediaObject *m, DWORD i, DWORD *f) { (void)m; (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI dmo2_out_info(T_IMediaObject *m, DWORD i, DWORD *f) { (void)m; (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI dmo2_get_type(T_IMediaObject *m, DWORD i, DWORD t, AM_MEDIA_TYPE *mt)
{
    (void)m; (void)i;
    if (t > 0) return (HRESULT)0x80040207u; /* DMO_E_NO_MORE_ITEMS */
    if (mt) {
        memset(mt, 0, sizeof(*mt));
        mt->majortype = kMT_Audio;
        mt->subtype = kSub_PCM;
        mt->formattype = kFmt_None;
        mt->lSampleSize = 64;
    }
    return S_OK;
}
static HRESULT WINAPI dmo2_set_type(T_IMediaObject *m, DWORD i, const AM_MEDIA_TYPE *mt, DWORD f) { (void)m; (void)i; (void)mt; (void)f; return S_OK; }
static HRESULT WINAPI dmo2_cur_type(T_IMediaObject *m, DWORD i, AM_MEDIA_TYPE *mt) { return dmo2_get_type(m, i, 0, mt); }
static HRESULT WINAPI dmo2_in_sz(T_IMediaObject *m, DWORD i, DWORD *s, DWORD *la, DWORD *al) { (void)m; (void)i; *s = 64; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dmo2_out_sz(T_IMediaObject *m, DWORD i, DWORD *s, DWORD *al) { (void)m; (void)i; *s = 64; *al = 1; return S_OK; }
static HRESULT WINAPI dmo2_get_lat(T_IMediaObject *m, DWORD i, REFERENCE_TIME *t) { (void)m; (void)i; *t = 0; return S_OK; }
static HRESULT WINAPI dmo2_set_lat(T_IMediaObject *m, DWORD i, REFERENCE_TIME t) { (void)m; (void)i; (void)t; return S_OK; }
static HRESULT WINAPI dmo2_ok0(T_IMediaObject *m) { (void)m; return S_OK; }
static HRESULT WINAPI dmo2_disc(T_IMediaObject *m, DWORD i) { (void)m; (void)i; return S_OK; }
static HRESULT WINAPI dmo2_in_st(T_IMediaObject *m, DWORD i, DWORD *f) { (void)m; (void)i; *f = 1; return S_OK; }
static HRESULT WINAPI dmo2_proc_in(T_IMediaObject *m, DWORD i, T_IMediaBuffer *b, DWORD f, REFERENCE_TIME ts, REFERENCE_TIME tl)
{
    (void)m; (void)i; (void)b; (void)f; (void)ts; (void)tl;
    g_dmo_has_data = 1;
    return S_OK;
}
static HRESULT WINAPI dmo2_proc_out(T_IMediaObject *m, DWORD flags, DWORD cnt, T_DMO_OUTPUT_DATA_BUFFER *bufs, DWORD *status)
{
    (void)m; (void)flags;
    g_dmo_saw_process_out++;
    g_dmo_bufs_guest_low = ptr_is_guest_low(bufs);
    g_dmo_status_guest_low = ptr_is_guest_low(status);
    if (status) *status = 0;
    if (g_dmo_has_data && cnt >= 1 && bufs && bufs[0].pBuffer) {
        BYTE *ptr = NULL;
        DWORD len = 0;
        if (bufs[0].pBuffer->lpVtbl->GetBufferAndLength(bufs[0].pBuffer, &ptr, &len) == S_OK && ptr) {
            memcpy(ptr, "H46DMO!", 8);
            bufs[0].pBuffer->lpVtbl->SetLength(bufs[0].pBuffer, 8);
        }
        bufs[0].dwStatus = 0;
        g_dmo_has_data = 0;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT WINAPI dmo2_lock(T_IMediaObject *m, LONG l) { (void)m; (void)l; return S_OK; }
static const T_IMediaObjectVtbl g_dmo2_mo_vtbl = {
    dmo2_mo_qi, dmo2_mo_addref, dmo2_mo_release,
    dmo2_get_cnt, dmo2_in_info, dmo2_out_info,
    dmo2_get_type, dmo2_get_type, dmo2_set_type, dmo2_set_type,
    dmo2_cur_type, dmo2_cur_type, dmo2_in_sz, dmo2_out_sz,
    dmo2_get_lat, dmo2_set_lat, dmo2_ok0, dmo2_disc,
    dmo2_ok0, dmo2_ok0, dmo2_in_st, dmo2_proc_in, dmo2_proc_out, dmo2_lock
};
static T_IMediaObject g_dmo2_mo = { &g_dmo2_mo_vtbl };

static HRESULT WINAPI dmo2_inner_qi(IUnknown *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&g_dmo2_inner_refs); *out = i; return S_OK; }
    if (IsEqualGUID(iid, &kIID_IMediaObject)) { IUnknown_AddRef(g_dmo2_outer); *out = &g_dmo2_mo; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmo2_inner_addref(IUnknown *i) { (void)i; return (ULONG)InterlockedIncrement(&g_dmo2_inner_refs); }
static ULONG WINAPI dmo2_inner_release(IUnknown *i) { (void)i; return (ULONG)InterlockedDecrement(&g_dmo2_inner_refs); }
static const IUnknownVtbl g_dmo2_inner_vtbl = { dmo2_inner_qi, dmo2_inner_addref, dmo2_inner_release };
static IUnknown g_dmo2_inner = { (IUnknownVtbl *)&g_dmo2_inner_vtbl };

static HRESULT WINAPI dmo2_cf_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = f; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmo2_cf_addref(IClassFactory *f) { (void)f; return 2; }
static ULONG WINAPI dmo2_cf_release(IClassFactory *f) { (void)f; return 1; }
static HRESULT WINAPI dmo2_cf_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out)
{
    (void)f; (void)iid;
    g_dmo2_outer = outer;
    g_dmo2_inner_refs = 1;
    *out = &g_dmo2_inner;
    return S_OK;
}
static HRESULT WINAPI dmo2_cf_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl g_dmo2_cf_vtbl = { dmo2_cf_qi, dmo2_cf_addref, dmo2_cf_release, dmo2_cf_create, dmo2_cf_lock };
static IClassFactory g_dmo2_cf = { (IClassFactoryVtbl *)&g_dmo2_cf_vtbl };

/* Minimal guest IMediaSample + IMemAllocator + downstream IPin/IMemInputPin */
typedef struct {
    const IMediaSampleVtbl *lpVtbl;
    LONG refs;
    BYTE data[128];
    LONG actual;
} MockSample;

static HRESULT WINAPI ms_qi(IMediaSample *s, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IMediaSample)) { IMediaSample_AddRef(s); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI ms_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT WINAPI ms_getptr(IMediaSample *s, BYTE **p) { *p = ((MockSample *)s)->data; return S_OK; }
static LONG WINAPI ms_getsize(IMediaSample *s) { (void)s; return 128; }
static HRESULT WINAPI ms_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; *a = 0; *b = 1000; return S_OK; }
static HRESULT WINAPI ms_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ms_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ms_ispre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms_setpre(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI ms_getact(IMediaSample *s) { return ((MockSample *)s)->actual; }
static HRESULT WINAPI ms_setact(IMediaSample *s, LONG n) { ((MockSample *)s)->actual = n; return S_OK; }
static HRESULT WINAPI ms_getmt(IMediaSample *s, AM_MEDIA_TYPE **mt) { (void)s; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI ms_setmt(IMediaSample *s, AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI ms_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ms_getmtt(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; *a = 0; *b = 0; return E_NOTIMPL; }
static HRESULT WINAPI ms_setmtt(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static const IMediaSampleVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_getptr, ms_getsize, ms_gettime, ms_settime,
    ms_issync, ms_setsync, ms_ispre, ms_setpre, ms_getact, ms_setact,
    ms_getmt, ms_setmt, ms_isdisc, ms_setdisc, ms_getmtt, ms_setmtt
};
static MockSample g_in_sample  = { &g_ms_vtbl, 10, { 1,2,3,4 }, 4 };
static MockSample g_out_sample = { &g_ms_vtbl, 10, { 0 }, 0 };

typedef struct { const IMemAllocatorVtbl *lpVtbl; LONG refs; } MockAlloc;
static HRESULT WINAPI ma_qi(IMemAllocator *a, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IMemAllocator)) { IMemAllocator_AddRef(a); *out = a; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(IMemAllocator *a) { return (ULONG)InterlockedIncrement(&((MockAlloc *)a)->refs); }
static ULONG WINAPI ma_release(IMemAllocator *a) { return (ULONG)InterlockedDecrement(&((MockAlloc *)a)->refs); }
static HRESULT WINAPI ma_setprop(IMemAllocator *a, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act) { (void)a; if (act && req) *act = *req; return S_OK; }
static HRESULT WINAPI ma_getprop(IMemAllocator *a, ALLOCATOR_PROPERTIES *p) { (void)a; if (p) { p->cBuffers = 1; p->cbBuffer = 128; p->cbAlign = 1; p->cbPrefix = 0; } return S_OK; }
static HRESULT WINAPI ma_commit(IMemAllocator *a) { (void)a; return S_OK; }
static HRESULT WINAPI ma_decommit(IMemAllocator *a) { (void)a; return S_OK; }
static HRESULT WINAPI ma_getbuf(IMemAllocator *a, IMediaSample **ppBuf, REFERENCE_TIME *s, REFERENCE_TIME *e, DWORD f)
{
    (void)a; (void)s; (void)e; (void)f;
    g_alloc_saw_getbuf++;
    g_alloc_sample_slot_low = ptr_is_guest_low(ppBuf);
    IMediaSample_AddRef((IMediaSample *)&g_out_sample);
    *ppBuf = (IMediaSample *)&g_out_sample;
    return S_OK;
}
static HRESULT WINAPI ma_relbuf(IMemAllocator *a, IMediaSample *b) { (void)a; (void)b; return S_OK; }
static const IMemAllocatorVtbl g_ma_vtbl = {
    ma_qi, ma_addref, ma_release, ma_setprop, ma_getprop, ma_commit, ma_decommit, ma_getbuf, ma_relbuf
};
static MockAlloc g_mock_alloc = { &g_ma_vtbl, 10 };

typedef struct {
    const IPinVtbl *pin_vtbl;
    const IMemInputPinVtbl *mip_vtbl;
    LONG refs;
    IPin *peer;
    PIN_DIRECTION dir;
} MockDownPin;

static HRESULT WINAPI mdp_qi(IPin *p, REFIID riid, void **out)
{
    MockDownPin *self = (MockDownPin *)p;
    if (IsEqualGUID(riid, &kIID_IMemInputPin)) {
        g_down_qi_iid_low = ptr_is_guest_low(riid);
        InterlockedIncrement(&self->refs);
        *out = &self->mip_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IPin)) {
        InterlockedIncrement(&self->refs);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdp_addref(IPin *p) { return (ULONG)InterlockedIncrement(&((MockDownPin *)p)->refs); }
static ULONG WINAPI mdp_release(IPin *p) { return (ULONG)InterlockedDecrement(&((MockDownPin *)p)->refs); }
static HRESULT WINAPI mdp_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mdp_recvconn(IPin *p, IPin *conn, const AM_MEDIA_TYPE *mt) { (void)mt; ((MockDownPin *)p)->peer = conn; return S_OK; }
static HRESULT WINAPI mdp_disc(IPin *p) { ((MockDownPin *)p)->peer = NULL; return S_OK; }
static HRESULT WINAPI mdp_connto(IPin *p, IPin **o) { *o = ((MockDownPin *)p)->peer; if (*o) IPin_AddRef(*o); return *o ? S_OK : (HRESULT)0x80040209u; }
static HRESULT WINAPI mdp_connmt(IPin *p, AM_MEDIA_TYPE *mt) { (void)p; memset(mt, 0, sizeof(*mt)); return S_OK; }
static HRESULT WINAPI mdp_qpi(IPin *p, PIN_INFO *pi) { memset(pi, 0, sizeof(*pi)); pi->dir = ((MockDownPin *)p)->dir; return S_OK; }
static HRESULT WINAPI mdp_qdir(IPin *p, PIN_DIRECTION *d) { *d = ((MockDownPin *)p)->dir; return S_OK; }
static HRESULT WINAPI mdp_qid(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdp_qacc(IPin *p, const AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI mdp_emt(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdp_qic(IPin *p, IPin **a, ULONG *n) { (void)p; (void)a; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI mdp_ok0(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mdp_newseg(IPin *p, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)p; (void)a; (void)b; (void)r; return S_OK; }
static const IPinVtbl g_mdp_pin_vtbl = {
    mdp_qi, mdp_addref, mdp_release, mdp_connect, mdp_recvconn, mdp_disc, mdp_connto, mdp_connmt,
    mdp_qpi, mdp_qdir, mdp_qid, mdp_qacc, mdp_emt, mdp_qic, mdp_ok0, mdp_ok0, mdp_ok0, mdp_newseg
};

static MockDownPin *mip_to_self(IMemInputPin *m) { return (MockDownPin *)((char *)m - offsetof(MockDownPin, mip_vtbl)); }
static HRESULT WINAPI mdm_qi(IMemInputPin *m, REFIID riid, void **out) { return mdp_qi((IPin *)mip_to_self(m), riid, out); }
static ULONG WINAPI mdm_addref(IMemInputPin *m) { return mdp_addref((IPin *)mip_to_self(m)); }
static ULONG WINAPI mdm_release(IMemInputPin *m) { return mdp_release((IPin *)mip_to_self(m)); }
static HRESULT WINAPI mdm_getalloc(IMemInputPin *m, IMemAllocator **a)
{
    (void)m;
    IMemAllocator_AddRef((IMemAllocator *)&g_mock_alloc);
    *a = (IMemAllocator *)&g_mock_alloc;
    return S_OK;
}
static HRESULT WINAPI mdm_notify(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI mdm_getreq(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI mdm_recv(IMemInputPin *m, IMediaSample *s) { (void)m; (void)s; g_down_saw_receive++; return S_OK; }
static HRESULT WINAPI mdm_recvm(IMemInputPin *m, IMediaSample **s, LONG n, LONG *done) { (void)m; (void)s; if (done) *done = n; return S_OK; }
static HRESULT WINAPI mdm_canblock(IMemInputPin *m) { (void)m; return S_FALSE; }
static const IMemInputPinVtbl g_mdp_mip_vtbl = {
    mdm_qi, mdm_addref, mdm_release, mdm_getalloc, mdm_notify, mdm_getreq, mdm_recv, mdm_recvm, mdm_canblock
};
static MockDownPin g_down_pin = { &g_mdp_pin_vtbl, &g_mdp_mip_vtbl, 10, NULL, PINDIR_INPUT };
static MockDownPin g_up_pin   = { &g_mdp_pin_vtbl, &g_mdp_mip_vtbl, 10, NULL, PINDIR_OUTPUT };

static void test_dmowrapper_drain_outputs(void)
{
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_TestDMO1440, (IUnknown *)&g_dmo2_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject TestDMO1440 hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IBaseFilter *flt = NULL;
    hr = CoCreateInstance(&kCLSID_DMOWrapper, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance DMOWrapper hr=%#lx", (unsigned long)hr);
    if (flt) {
        T_IDMOWrapper *wrap = NULL;
        hr = IBaseFilter_QueryInterface(flt, &kIID_IDMOWrapper, (void **)&wrap);
        if (SUCCEEDED(hr) && wrap) {
            static const GUID kZeroGuid = { 0 };
            hr = wrap->lpVtbl->Init(wrap, &kCLSID_TestDMO1440, &kZeroGuid);
            CHECK(hr == S_OK, "DMOWrapper::Init hr=%#lx", (unsigned long)hr);

            IPin *in0 = NULL, *out0 = NULL;
            IBaseFilter_FindPin(flt, L"in0", &in0);
            IBaseFilter_FindPin(flt, L"out0", &out0);
            CHECK(in0 != NULL && out0 != NULL, "DMOWrapper pins in0=%p out0=%p", (void *)in0, (void *)out0);

            if (in0 && out0) {
                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = kMT_Audio;
                mt.subtype = kSub_PCM;
                mt.formattype = kFmt_None;
                mt.lSampleSize = 64;

                /* Connect input pin (g_up_pin reports PINDIR_OUTPUT), connect out0 to g_down_pin (PINDIR_INPUT) */
                hr = IPin_ReceiveConnection(in0, (IPin *)&g_up_pin, &mt);
                CHECK(hr == S_OK, "in0->ReceiveConnection hr=%#lx", (unsigned long)hr);
                hr = IPin_Connect(out0, (IPin *)&g_down_pin, &mt);
                CHECK(hr == S_OK, "out0->Connect hr=%#lx", (unsigned long)hr);
                CHECK(g_down_qi_iid_low == 1, "out0->Connect QI(IID_IMemInputPin) IID is <2 GiB");

                hr = IBaseFilter_Pause(flt);
                CHECK(hr == S_OK, "DMOWrapper Pause hr=%#lx", (unsigned long)hr);

                IMemInputPin *in_mip = NULL;
                hr = IPin_QueryInterface(in0, &kIID_IMemInputPin, (void **)&in_mip);
                CHECK(hr == S_OK && in_mip != NULL, "in0 QI IMemInputPin hr=%#lx", (unsigned long)hr);
                if (in_mip) {
                    hr = IMemInputPin_Receive(in_mip, (IMediaSample *)&g_in_sample);
                    CHECK(hr == S_OK, "in0->Receive hr=%#lx", (unsigned long)hr);
                    CHECK(g_alloc_saw_getbuf >= 1 && g_alloc_sample_slot_low == 1,
                          "drain_outputs GetBuffer(&samples[i]) saw=%d low=%d",
                          g_alloc_saw_getbuf, g_alloc_sample_slot_low);
                    CHECK(g_dmo_saw_process_out >= 1 && g_dmo_bufs_guest_low == 1 && g_dmo_status_guest_low == 1,
                          "drain_outputs ProcessOutput(bufs,&status) saw=%d bufs_low=%d status_low=%d",
                          g_dmo_saw_process_out, g_dmo_bufs_guest_low, g_dmo_status_guest_low);
                    CHECK(g_down_saw_receive >= 1, "downstream received output sample (%d)", g_down_saw_receive);
                    IMemInputPin_Release(in_mip);
                }
                IBaseFilter_Stop(flt);
                IPin_Disconnect(out0);
                IPin_Disconnect(in0);
            }
            if (in0) IPin_Release(in0);
            if (out0) IPin_Release(out0);
            wrap->lpVtbl->Release(wrap);
        }
        IBaseFilter_Release(flt);
    }
    CoRevokeClassObject(cookie);
}

/* ================================================================== 4. AMMultiMediaStream StackGuid + <2 GiB AddFilter (H45-MA-01/MA-05) */
typedef struct T_IAMMMS T_IAMMMS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMMMS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMMMS *);
    ULONG   (WINAPI *Release)(T_IAMMMS *);
    HRESULT (WINAPI *GetInformation)(T_IAMMMS *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetMediaStream)(T_IAMMMS *, REFCLSID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IAMMMS *, LONG, void **);
    HRESULT (WINAPI *GetState)(T_IAMMMS *, DWORD *);
    HRESULT (WINAPI *SetState)(T_IAMMMS *, DWORD);
    HRESULT (WINAPI *GetTime)(T_IAMMMS *, REFERENCE_TIME *);
    HRESULT (WINAPI *GetDuration)(T_IAMMMS *, REFERENCE_TIME *);
    HRESULT (WINAPI *Seek)(T_IAMMMS *, REFERENCE_TIME);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(T_IAMMMS *, HANDLE *);
    HRESULT (WINAPI *Initialize)(T_IAMMMS *, DWORD, DWORD, IGraphBuilder *);
} T_IAMMMSVtbl;
struct T_IAMMMS { const T_IAMMMSVtbl *lpVtbl; };

typedef struct {
    const IGraphBuilderVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int qi_all_low;
    int add_calls;
    int add_name_low;
} MockGraph;

static HRESULT WINAPI mg_qi(IGraphBuilder *g, REFIID riid, void **out)
{
    MockGraph *self = (MockGraph *)g;
    self->qi_calls++;
    if (!ptr_is_guest_low(riid)) self->qi_all_low = 0;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mg_addref(IGraphBuilder *g) { return (ULONG)InterlockedIncrement(&((MockGraph *)g)->refs); }
static ULONG WINAPI mg_release(IGraphBuilder *g) { return (ULONG)InterlockedDecrement(&((MockGraph *)g)->refs); }
static HRESULT WINAPI mg_addflt(IGraphBuilder *g, IBaseFilter *f, LPCWSTR name)
{
    MockGraph *self = (MockGraph *)g;
    (void)f;
    self->add_calls++;
    self->add_name_low = ptr_is_guest_low(name);
    return S_OK;
}
static HRESULT WINAPI mg_stub(IGraphBuilder *g) { (void)g; return E_NOTIMPL; }
static const IGraphBuilderVtbl g_mg_vtbl = {
    mg_qi, mg_addref, mg_release, mg_addflt,
    (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub,
    (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub,
    (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub
};

static void test_ammms_stackguid_and_name(void)
{
    T_IAMMMS *mms = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMMultiMediaStm, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMMultiMediaStm, (void **)&mms);
    CHECK(hr == S_OK && mms != NULL, "CoCreateInstance AMMultiMediaStream hr=%#lx", (unsigned long)hr);
    if (!mms) return;

    MockGraph mg;
    memset(&mg, 0, sizeof(mg));
    mg.lpVtbl = &g_mg_vtbl;
    mg.refs = 1;
    mg.qi_all_low = 1;

    hr = mms->lpVtbl->Initialize(mms, 0, 0, (IGraphBuilder *)&mg);
    CHECK(hr == S_OK, "AMMultiMediaStream::Initialize hr=%#lx", (unsigned long)hr);
    CHECK(mg.qi_calls >= 2 && mg.qi_all_low == 1, "AMMultiMediaStream QI IIDs all <2 GiB (calls=%d low=%d)",
          mg.qi_calls, mg.qi_all_low);
    CHECK(mg.add_calls == 1 && mg.add_name_low == 1, "AMMultiMediaStream AddFilter name <2 GiB (calls=%d low=%d)",
          mg.add_calls, mg.add_name_low);

    mms->lpVtbl->Release(mms);
}

/* ================================================================== 5. ntdll Rtl*MemoryStream (H46-AV-04) */
typedef struct T_STATSTG {
    WCHAR *pwcsName;
    DWORD type;
    ULONGLONG cbSize;
    FILETIME mtime;
    FILETIME ctime;
    FILETIME atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits;
    DWORD reserved;
} T_STATSTG;

struct T_IStream;
typedef struct T_IStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(struct T_IStream *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct T_IStream *);
    ULONG   (WINAPI *Release)(struct T_IStream *);
    HRESULT (WINAPI *Read)(struct T_IStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct T_IStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct T_IStream *, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *SetSize)(struct T_IStream *, uint64_t);
    HRESULT (WINAPI *CopyTo)(struct T_IStream *, struct T_IStream *, uint64_t, uint64_t *, uint64_t *);
    HRESULT (WINAPI *Commit)(struct T_IStream *, DWORD);
    HRESULT (WINAPI *Revert)(struct T_IStream *);
    HRESULT (WINAPI *LockRegion)(struct T_IStream *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *UnlockRegion)(struct T_IStream *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *Stat)(struct T_IStream *, T_STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(struct T_IStream *, struct T_IStream **);
} T_IStreamVtbl;

typedef struct T_IStream { const T_IStreamVtbl *lpVtbl; } T_IStream;
typedef struct T_RTL_MEMORY_STREAM T_RTL_MEMORY_STREAM;
typedef void (WINAPI *T_FINAL_RELEASE_FN)(T_RTL_MEMORY_STREAM *);
struct T_RTL_MEMORY_STREAM {
    const T_IStreamVtbl *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    T_FINAL_RELEASE_FN FinalRelease;
    HANDLE ProcessHandle;
};

typedef void    (WINAPI *fn_RtlInitMemoryStream)(T_RTL_MEMORY_STREAM *);
typedef void    (WINAPI *fn_RtlInitOopMemoryStream)(T_RTL_MEMORY_STREAM *);
typedef void    (WINAPI *fn_RtlFinalReleaseOop)(T_RTL_MEMORY_STREAM *);
typedef HRESULT (WINAPI *fn_RtlQIMemStream)(T_IStream *, const GUID *, void **);
typedef ULONG   (WINAPI *fn_RtlAddRefMemStream)(T_IStream *);
typedef ULONG   (WINAPI *fn_RtlReleaseMemStream)(T_IStream *);
typedef HRESULT (WINAPI *fn_RtlReadMemStream)(T_IStream *, void *, ULONG, ULONG *);
typedef HRESULT (WINAPI *fn_RtlWriteMemStream)(T_IStream *, const void *, ULONG, ULONG *);
typedef HRESULT (WINAPI *fn_RtlSeekMemStream)(T_IStream *, int64_t, DWORD, uint64_t *);
typedef HRESULT (WINAPI *fn_RtlCopyMemStreamTo)(T_IStream *, T_IStream *, uint64_t, uint64_t *, uint64_t *);
typedef HRESULT (WINAPI *fn_RtlStatMemStream)(T_IStream *, T_STATSTG *, DWORD);
typedef HRESULT (WINAPI *fn_RtlCloneMemStream)(T_IStream *, T_IStream **);

typedef struct {
    T_RTL_MEMORY_STREAM *stream;
    BYTE *valid_begin;
    BYTE *valid_end;
    BYTE *bad_addr;
    volatile LONG stop;
} RaceArgs;

static DWORD WINAPI memstream_race_thread(void *arg)
{
    RaceArgs *a = (RaceArgs *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->stream->Current = (i & 1) ? a->bad_addr : a->valid_begin;
        if ((i & 7) == 0) {
            a->stream->End = (i & 8) ? a->valid_end : a->bad_addr + 64;
        }
        i++;
    }
    return 0;
}

static void test_ntdll_memstream(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    fn_RtlInitMemoryStream     pInit     = (fn_RtlInitMemoryStream)GetProcAddress(nt, "RtlInitMemoryStream");
    fn_RtlInitOopMemoryStream  pInitOop  = (fn_RtlInitOopMemoryStream)GetProcAddress(nt, "RtlInitOutOfProcessMemoryStream");
    fn_RtlFinalReleaseOop      pFinalOop = (fn_RtlFinalReleaseOop)GetProcAddress(nt, "RtlFinalReleaseOutOfProcessMemoryStream");
    fn_RtlQIMemStream          pQI       = (fn_RtlQIMemStream)GetProcAddress(nt, "RtlQueryInterfaceMemoryStream");
    fn_RtlAddRefMemStream      pAddRef   = (fn_RtlAddRefMemStream)GetProcAddress(nt, "RtlAddRefMemoryStream");
    fn_RtlReleaseMemStream     pRelease  = (fn_RtlReleaseMemStream)GetProcAddress(nt, "RtlReleaseMemoryStream");
    fn_RtlReadMemStream        pRead     = (fn_RtlReadMemStream)GetProcAddress(nt, "RtlReadMemoryStream");
    fn_RtlReadMemStream        pReadOop  = (fn_RtlReadMemStream)GetProcAddress(nt, "RtlReadOutOfProcessMemoryStream");
    fn_RtlWriteMemStream       pWrite    = (fn_RtlWriteMemStream)GetProcAddress(nt, "RtlWriteMemoryStream");
    fn_RtlSeekMemStream        pSeek     = (fn_RtlSeekMemStream)GetProcAddress(nt, "RtlSeekMemoryStream");
    fn_RtlCopyMemStreamTo      pCopyTo   = (fn_RtlCopyMemStreamTo)GetProcAddress(nt, "RtlCopyMemoryStreamTo");
    fn_RtlStatMemStream        pStat     = (fn_RtlStatMemStream)GetProcAddress(nt, "RtlStatMemoryStream");
    fn_RtlCloneMemStream       pClone    = (fn_RtlCloneMemStream)GetProcAddress(nt, "RtlCloneMemoryStream");
    CHECK(pInit && pInitOop && pFinalOop && pQI && pAddRef && pRelease &&
          pRead && pReadOop && pWrite && pSeek && pCopyTo && pStat && pClone,
          "all Rtl*MemoryStream exports resolved");
    if (!pInit || !pQI || !pRead || !pWrite || !pSeek || !pStat || !pClone) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    /* Valid Init + <2 GiB read-only vtable check */
    T_RTL_MEMORY_STREAM s, oop;
    memset(&s, 0xCC, sizeof(s));
    memset(&oop, 0xCC, sizeof(oop));
    pInit(&s);
    pInitOop(&oop);
    CHECK(s.Vtbl != NULL && ptr_is_guest_low(s.Vtbl), "inproc Vtbl is non-NULL & <2 GiB (%p)", (const void *)s.Vtbl);
    CHECK(oop.Vtbl != NULL && ptr_is_guest_low(oop.Vtbl), "oop Vtbl is non-NULL & <2 GiB (%p)", (const void *)oop.Vtbl);
    CHECK(oop.FinalRelease != NULL && ptr_is_guest_low((const void *)oop.FinalRelease),
          "oop FinalRelease is <2 GiB (%p)", (const void *)oop.FinalRelease);

    /* Valid QI / AddRef / Release / Read / Seek / Stat / Write / Clone */
    BYTE payload[32];
    for (int i = 0; i < 32; ++i) payload[i] = (BYTE)(0x40 + i);
    s.Begin = payload;
    s.Current = payload;
    s.End = payload + sizeof(payload);
    s.RefCount = 1;

    void *out_obj = (void *)(uintptr_t)0x1234u;
    CHECK(pQI((T_IStream *)&s, &kIID_IStream, &out_obj) == S_OK && out_obj == &s && s.RefCount == 2,
          "QI(IStream) ok & RefCount=2 (got %ld)", (long)s.RefCount);
    CHECK(pQI((T_IStream *)&s, &kIID_ISeqStream, &out_obj) == S_OK && s.RefCount == 3, "QI(ISeqStream)");
    CHECK(pQI((T_IStream *)&s, &kIID_UnknownFake, &out_obj) == E_NOINTERFACE && out_obj == NULL && s.RefCount == 3,
          "QI(unknown) E_NOINTERFACE & *ppv==NULL");

    /* Fault-safe QI: RO ppvObject must NOT leak RefCount */
    CHECK(pQI((T_IStream *)&s, &kIID_IStream, (void **)ro_page) == E_POINTER && s.RefCount == 3,
          "QI RO ppvObject -> E_POINTER, RefCount unchanged (%ld)", (long)s.RefCount);
    CHECK(pQI((T_IStream *)&s, (const GUID *)na_page, &out_obj) == E_INVALIDARG && s.RefCount == 3,
          "QI NOACCESS riid -> E_INVALIDARG");
    CHECK(pQI((T_IStream *)ro_page, &kIID_IStream, &out_obj) == E_INVALIDARG,
          "QI RO This -> E_INVALIDARG");

    /* Valid Read + Seek + Stat + Write + Clone */
    BYTE rbuf[32] = { 0 };
    ULONG got = 99;
    CHECK(pRead((T_IStream *)&s, rbuf, 12, &got) == S_OK && got == 12 && memcmp(rbuf, payload, 12) == 0,
          "Read 12 bytes ok (got=%lu)", (unsigned long)got);
    uint64_t pos = 999;
    CHECK(pSeek((T_IStream *)&s, 4, 1 /* CUR */, &pos) == S_OK && pos == 16, "Seek CUR +4 -> 16 (got %llu)", (unsigned long long)pos);
    CHECK(pSeek((T_IStream *)&s, -100, 1, &pos) == E_INVALIDARG, "Seek underflow -> E_INVALIDARG");
    T_STATSTG st;
    memset(&st, 0xAA, sizeof(st));
    CHECK(pStat((T_IStream *)&s, &st, 1) == S_OK && st.type == 2 && st.cbSize == 32,
          "Stat ok type=%lu size=%llu", (unsigned long)st.type, (unsigned long long)st.cbSize);
    ULONG wr = 77;
    CHECK(pWrite((T_IStream *)&s, payload, 4, &wr) == E_NOTIMPL && wr == 0, "Write -> E_NOTIMPL & *written=0");
    T_IStream *cl = (T_IStream *)(uintptr_t)0x5555u;
    CHECK(pClone((T_IStream *)&s, &cl) == E_NOTIMPL && cl == NULL, "Clone -> E_NOTIMPL & *clone=NULL");

    /* Valid OOP Read with current-process pseudo-handle (-1) */
    oop.Begin = payload;
    oop.Current = payload;
    oop.End = payload + sizeof(payload);
    oop.ProcessHandle = GetCurrentProcess();
    oop.RefCount = 1;
    memset(rbuf, 0, sizeof(rbuf));
    got = 0;
    CHECK(pReadOop((T_IStream *)&oop, rbuf, 16, &got) == S_OK && got == 16 && memcmp(rbuf, payload, 16) == 0,
          "RtlReadOutOfProcessMemoryStream ok (got=%lu)", (unsigned long)got);
    CHECK(pRelease((T_IStream *)&oop) == 0 && oop.ProcessHandle == NULL,
          "OOP Release cleared ProcessHandle without closing pseudo-handle");

    /* PAGE_NOACCESS / PAGE_READONLY fault safety across all exports */
    pInit((T_RTL_MEMORY_STREAM *)na_page);
    pInit((T_RTL_MEMORY_STREAM *)ro_page);
    pInitOop((T_RTL_MEMORY_STREAM *)ro_page);
    pFinalOop((T_RTL_MEMORY_STREAM *)na_page);
    pFinalOop((T_RTL_MEMORY_STREAM *)ro_page);
    CHECK(pAddRef((T_IStream *)na_page) == 0 && pAddRef((T_IStream *)ro_page) == 0, "AddRef bad ptr -> 0");
    CHECK(pRelease((T_IStream *)na_page) == 0 && pRelease((T_IStream *)ro_page) == 0, "Release bad ptr -> 0");
    CHECK(pRead((T_IStream *)&s, rbuf, 4, (ULONG *)ro_page) == E_POINTER, "Read RO BytesRead -> E_POINTER");
    CHECK(pRead((T_IStream *)&s, ro_page, 4, &got) == E_POINTER, "Read RO Buffer -> E_POINTER");
    CHECK(pRead((T_IStream *)&s, na_page, 4, &got) == E_POINTER, "Read NOACCESS Buffer -> E_POINTER");
    CHECK(pRead((T_IStream *)ro_page, rbuf, 4, &got) == E_INVALIDARG, "Read RO This -> E_INVALIDARG");
    CHECK(pWrite((T_IStream *)&s, payload, 4, (ULONG *)ro_page) == E_NOTIMPL, "Write RO BytesWritten safe");
    CHECK(pSeek((T_IStream *)ro_page, 0, 0, &pos) == E_INVALIDARG, "Seek RO This -> E_INVALIDARG");
    CHECK(pSeek((T_IStream *)&s, 0, 0, (uint64_t *)ro_page) == E_POINTER, "Seek RO ResultOffset -> E_POINTER");
    CHECK(pStat((T_IStream *)na_page, &st, 0) == E_INVALIDARG, "Stat NOACCESS This -> E_INVALIDARG");
    CHECK(pStat((T_IStream *)&s, (T_STATSTG *)ro_page, 0) == E_POINTER, "Stat RO Stats -> E_POINTER");
    CHECK(pClone((T_IStream *)&s, (T_IStream **)ro_page) == E_NOTIMPL, "Clone RO ResultStream safe");
    CHECK(pCopyTo((T_IStream *)&s, (T_IStream *)na_page, 4, (uint64_t *)ro_page, NULL) == E_POINTER,
          "CopyTo RO BytesRead -> E_POINTER");

    /* >4096-byte overlapping RtlReadMemoryStream (dst > src, dst - src < n): must preserve tail */
    {
        enum { kOvLen = 8192, kOvShift = 128 };
        BYTE *ov_buf = (BYTE *)VirtualAlloc(NULL, kOvLen + kOvShift + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *ov_ref = (BYTE *)malloc(kOvLen);
        CHECK(ov_buf != NULL && ov_ref != NULL, "alloc >4KiB overlap buffers");
        if (ov_buf && ov_ref) {
            for (size_t i = 0; i < kOvLen; ++i) {
                BYTE v = (BYTE)((i * 37u + (i >> 8) * 13u + 7u) & 0xFFu);
                ov_buf[i] = v;
                ov_ref[i] = v;
            }
            T_RTL_MEMORY_STREAM ov_s;
            pInit(&ov_s);
            ov_s.Begin = ov_buf;
            ov_s.Current = ov_buf;
            ov_s.End = ov_buf + kOvLen;
            ov_s.RefCount = 1;
            ULONG ov_got = 0;
            HRESULT ohr = pRead((T_IStream *)&ov_s, ov_buf + kOvShift, kOvLen, &ov_got);
            CHECK(ohr == S_OK && ov_got == kOvLen &&
                  memcmp(ov_buf + kOvShift, ov_ref, kOvLen) == 0,
                  ">4KiB overlapping Read (dst>src) hr=%#lx got=%lu intact=%d",
                  (unsigned long)ohr, (unsigned long)ov_got,
                  memcmp(ov_buf + kOvShift, ov_ref, kOvLen) == 0);
        }
        if (ov_ref) free(ov_ref);
        if (ov_buf) VirtualFree(ov_buf, 0, MEM_RELEASE);
    }

    /* Reading from s.Current pointing to PAGE_NOACCESS -> HRESULT_FROM_NT(STATUS_ACCESS_VIOLATION) */
    T_RTL_MEMORY_STREAM bad_s;
    pInit(&bad_s);
    bad_s.Begin = (BYTE *)na_page;
    bad_s.Current = (BYTE *)na_page;
    bad_s.End = (BYTE *)na_page + 64;
    bad_s.RefCount = 1;
    HRESULT rhr = pRead((T_IStream *)&bad_s, rbuf, 16, &got);
    CHECK(rhr == (HRESULT)0xD0000005u && bad_s.Current == (BYTE *)na_page,
          "Read from PAGE_NOACCESS stream hr=%#lx (expected 0xD0000005)", (unsigned long)rhr);

    /* Concurrent s->Current / s->End mutation stress test (double-fetch TOCTOU) */
    T_RTL_MEMORY_STREAM race_s;
    pInit(&race_s);
    race_s.Begin = payload;
    race_s.Current = payload;
    race_s.End = payload + sizeof(payload);
    race_s.RefCount = 1;
    RaceArgs ra = { &race_s, payload, payload + sizeof(payload), (BYTE *)na_page, 0 };
    HANDLE th = CreateThread(NULL, 0, memstream_race_thread, &ra, 0, NULL);
    CHECK(th != NULL, "CreateThread for memstream TOCTOU stress");
    if (th) {
        for (int i = 0; i < 4000; ++i) {
            (void)pRead((T_IStream *)&race_s, rbuf, 16, &got);
            (void)pSeek((T_IStream *)&race_s, 0, 0, &pos);
            (void)pStat((T_IStream *)&race_s, &st, 1);
        }
        InterlockedExchange(&ra.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(1, "survived 4000 concurrent s->Current/End mutation iterations");
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_filewriter_getcurfile();
    test_mediadet_guest_low();
    test_dmowrapper_drain_outputs();
    test_ammms_stackguid_and_name();
    test_ntdll_memstream();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H46_P0_DSHCLS_MEMSTR_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H46_P0_DSHCLS_MEMSTR_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
