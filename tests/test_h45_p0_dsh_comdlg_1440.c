/*
 * Regression tests for Hunt 45 P0/P1 dshow_source & comdlg fixes:
 *   - H45-MA-02: FileSource::GetCurFile & AsyncReader::{RequestAllocator,WaitForNext,Length,Request,SyncReadAligned}
 *                guest out-pointer probing/poke, sample_range int64->LONG truncation & negative pos, SEH unwind
 *   - H45-MA-01: Splitter::io_read & Splitter::open <2 GiB guest pointer staging on non-LAA i386
 *   - H45-DSE-04: Splitter::demux ignoring EOF/unwound stream queue size (no total>=4096 deadlock) + tt_cond_wait_look
 *   - H45-GGU-05: SaveDialog::ApplyProperties <2 GiB PROPVARIANT staging on non-LAA i386
 *   - H45-DSE-05: SaveDialog::ApplyProperties armed UnwindUndo across PropVariantClear (normal + unwind + chained SEH)
 *                 and DialogBase::handle_headless_command SelfPin across re-entrant guest callbacks
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shobjidl.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

#ifndef VFW_E_BUFFER_OVERFLOW
#define VFW_E_BUFFER_OVERFLOW ((HRESULT)0x8004020DL)
#endif
#ifndef VFW_E_SAMPLE_TIME_NOT_SET
#define VFW_E_SAMPLE_TIME_NOT_SET ((HRESULT)0x80040249L)
#endif
#ifndef VFW_E_NOT_CONNECTED
#define VFW_E_NOT_CONNECTED ((HRESULT)0x80040209L)
#endif

DEFINE_GUID(T_CLSID_AsyncReader,      0xe436ebb5, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b,0x51,0x0e,0x2f,0x6a,0x77,0x42,0x01);
DEFINE_GUID(T_IID_IBaseFilter,        0x56a86895, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IFileSourceFilter,  0x56a868a6, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IPin,               0x56a86891, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IMemInputPin,       0x56a8689d, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IMemAllocator,      0x56a8689c, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IMediaSample,       0x56a8689a, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IAsyncReader,       0x56a868aa, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_MEDIATYPE_Stream,       0xe436eb83, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_MEDIASUBTYPE_Avi,       0xe436eb88, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEFINE_GUID(T_IID_IPropertyStore,     0x886d8eeb, 0x8cf2, 0x4446, 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99);
DEFINE_GUID(T_IID_IShellItem2,        0x7e9fb0d3, 0x919f, 0x4307, 0xab,0x2e,0x9b,0x18,0x60,0x31,0x0c,0x93);
DEFINE_GUID(T_IID_IFileDialogControlEvents, 0x36116642, 0xd713, 0x4b97, 0x9b,0x83,0x74,0x84,0xa9,0xd0,0x04,0x33);

typedef LONGLONG T_REFTIME;

typedef struct T_AM_MEDIA_TYPE {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct T_ALLOCATOR_PROPERTIES {
    LONG cBuffers;
    LONG cbBuffer;
    LONG cbAlign;
    LONG cbPrefix;
} T_ALLOCATOR_PROPERTIES;

typedef struct T_IBaseFilterV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, T_REFTIME);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, void **);
    HRESULT (WINAPI *FindPin)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(void *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(void *, LPWSTR *);
} T_IBaseFilterV;
typedef struct { const T_IBaseFilterV *lpVtbl; } T_IBaseFilter;

typedef struct T_IFileSourceFilterV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, LPCWSTR, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetCurFile)(void *, LPWSTR *, T_AM_MEDIA_TYPE *);
} T_IFileSourceFilterV;
typedef struct { const T_IFileSourceFilterV *lpVtbl; } T_IFileSourceFilter;

typedef struct T_IPinV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *ReceiveConnection)(void *, void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *ConnectedTo)(void *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(void *, T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *QueryPinInfo)(void *, void *);
    HRESULT (WINAPI *QueryDirection)(void *, int *);
    HRESULT (WINAPI *QueryId)(void *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(void *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *EnumMediaTypes)(void *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(void *, void **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(void *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
    HRESULT (WINAPI *NewSegment)(void *, T_REFTIME, T_REFTIME, double);
} T_IPinV;
typedef struct { const T_IPinV *lpVtbl; } T_IPin;

typedef struct T_IMemInputPinV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAllocator)(void *, void **);
    HRESULT (WINAPI *NotifyAllocator)(void *, void *, BOOL);
    HRESULT (WINAPI *GetAllocatorRequirements)(void *, T_ALLOCATOR_PROPERTIES *);
    HRESULT (WINAPI *Receive)(void *, void *);
    HRESULT (WINAPI *ReceiveMultiple)(void *, void **, LONG, LONG *);
    HRESULT (WINAPI *ReceiveCanBlock)(void *);
} T_IMemInputPinV;
typedef struct { const T_IMemInputPinV *lpVtbl; } T_IMemInputPin;

typedef struct T_IMemAllocatorV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperties)(void *, T_ALLOCATOR_PROPERTIES *, T_ALLOCATOR_PROPERTIES *);
    HRESULT (WINAPI *GetProperties)(void *, T_ALLOCATOR_PROPERTIES *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *Decommit)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, void **, T_REFTIME *, T_REFTIME *, DWORD);
    HRESULT (WINAPI *ReleaseBuffer)(void *, void *);
} T_IMemAllocatorV;
typedef struct { const T_IMemAllocatorV *lpVtbl; } T_IMemAllocator;

typedef struct T_IMediaSampleV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPointer)(void *, BYTE **);
    LONG    (WINAPI *GetSize)(void *);
    HRESULT (WINAPI *GetTime)(void *, T_REFTIME *, T_REFTIME *);
    HRESULT (WINAPI *SetTime)(void *, T_REFTIME *, T_REFTIME *);
    HRESULT (WINAPI *IsSyncPoint)(void *);
    HRESULT (WINAPI *SetSyncPoint)(void *, BOOL);
    HRESULT (WINAPI *IsPreroll)(void *);
    HRESULT (WINAPI *SetPreroll)(void *, BOOL);
    LONG    (WINAPI *GetActualDataLength)(void *);
    HRESULT (WINAPI *SetActualDataLength)(void *, LONG);
    HRESULT (WINAPI *GetMediaType)(void *, T_AM_MEDIA_TYPE **);
    HRESULT (WINAPI *SetMediaType)(void *, T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *IsDiscontinuity)(void *);
    HRESULT (WINAPI *SetDiscontinuity)(void *, BOOL);
    HRESULT (WINAPI *GetMediaTime)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *SetMediaTime)(void *, LONGLONG *, LONGLONG *);
} T_IMediaSampleV;
typedef struct { const T_IMediaSampleV *lpVtbl; } T_IMediaSample;

typedef struct T_IAsyncReaderV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RequestAllocator)(void *, void *, T_ALLOCATOR_PROPERTIES *, void **);
    HRESULT (WINAPI *Request)(void *, void *, DWORD_PTR);
    HRESULT (WINAPI *WaitForNext)(void *, DWORD, void **, DWORD_PTR *);
    HRESULT (WINAPI *SyncReadAligned)(void *, void *);
    HRESULT (WINAPI *SyncRead)(void *, LONGLONG, LONG, BYTE *);
    HRESULT (WINAPI *Length)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
} T_IAsyncReaderV;
typedef struct { const T_IAsyncReaderV *lpVtbl; } T_IAsyncReader;

/* ================================================================
 * 1. H45-MA-02: FileSource::GetCurFile & AsyncReader tests
 * ================================================================ */

static jmp_buf g_jmp;

typedef struct TrackUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int addref_jmp;
    int release_jmp;
    int release_calls;
} TrackUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { s->lpVtbl->AddRef(s); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s) {
    TrackUnk *u = (TrackUnk *)s;
    if (u->addref_jmp) { u->addref_jmp = 0; longjmp(g_jmp, 1); }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI tu_release(IUnknown *s) {
    TrackUnk *u = (TrackUnk *)s;
    InterlockedIncrement((LONG *)&u->release_calls);
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->release_jmp) { u->release_jmp = 0; longjmp(g_jmp, 2); }
    return r;
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct MockSample {
    const T_IMediaSampleV *lpVtbl;
    LONG refs;
    BYTE buf[64];
    LONG sz;
    LONG actual;
    T_REFTIME st, en;
} MockSample;

static HRESULT WINAPI smp_qi(void *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMediaSample)) {
        InterlockedIncrement(&((MockSample *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI smp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI smp_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT WINAPI smp_getptr(void *s, BYTE **p) { *p = ((MockSample *)s)->buf; return S_OK; }
static LONG WINAPI smp_getsize(void *s) { return ((MockSample *)s)->sz; }
static HRESULT WINAPI smp_gettime(void *s, T_REFTIME *a, T_REFTIME *b) { *a = ((MockSample *)s)->st; *b = ((MockSample *)s)->en; return S_OK; }
static HRESULT WINAPI smp_settime(void *s, T_REFTIME *a, T_REFTIME *b) { ((MockSample *)s)->st = a ? *a : 0; ((MockSample *)s)->en = b ? *b : 0; return S_OK; }
static HRESULT WINAPI smp_issync(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI smp_setsync(void *s, BOOL b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI smp_ispre(void *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI smp_setpre(void *s, BOOL b) { (void)s; (void)b; return S_OK; }
static LONG WINAPI smp_getact(void *s) { return ((MockSample *)s)->actual; }
static HRESULT WINAPI smp_setact(void *s, LONG n) { ((MockSample *)s)->actual = n; return S_OK; }
static HRESULT WINAPI smp_getmt(void *s, T_AM_MEDIA_TYPE **mt) { (void)s; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI smp_setmt(void *s, T_AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI smp_isdisc(void *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI smp_setdisc(void *s, BOOL b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI smp_getmtime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI smp_setmtime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }

static const T_IMediaSampleV g_smp_vtbl = {
    smp_qi, smp_addref, smp_release,
    smp_getptr, smp_getsize, smp_gettime, smp_settime,
    smp_issync, smp_setsync, smp_ispre, smp_setpre,
    smp_getact, smp_setact, smp_getmt, smp_setmt,
    smp_isdisc, smp_setdisc, smp_getmtime, smp_setmtime
};

typedef struct MockAlloc {
    const T_IMemAllocatorV *lpVtbl;
    LONG refs;
    int setprops_calls;
} MockAlloc;
static HRESULT WINAPI ma_qi(void *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMemAllocator)) {
        InterlockedIncrement(&((MockAlloc *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockAlloc *)s)->refs); }
static ULONG WINAPI ma_release(void *s) { return (ULONG)InterlockedDecrement(&((MockAlloc *)s)->refs); }
static HRESULT WINAPI ma_setprops(void *s, T_ALLOCATOR_PROPERTIES *req, T_ALLOCATOR_PROPERTIES *got) {
    ((MockAlloc *)s)->setprops_calls++;
    if (got && req) *got = *req;
    return S_OK;
}
static HRESULT WINAPI ma_getprops(void *s, T_ALLOCATOR_PROPERTIES *p) { (void)s; memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI ma_commit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ma_decommit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ma_getbuf(void *s, void **b, T_REFTIME *a, T_REFTIME *c, DWORD f) { (void)s; (void)b; (void)a; (void)c; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ma_relbuf(void *s, void *b) { (void)s; (void)b; return S_OK; }
static const T_IMemAllocatorV g_ma_vtbl = {
    ma_qi, ma_addref, ma_release, ma_setprops, ma_getprops, ma_commit, ma_decommit, ma_getbuf, ma_relbuf
};

static void test_dshow_ma02(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (!ro) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    /* Create a tiny temp file for AsyncReader */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h45", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (hf != INVALID_HANDLE_VALUE) {
        const char data[32] = "0123456789ABCDEF0123456789ABCDEF";
        DWORD nw = 0;
        WriteFile(hf, data, sizeof data, &nw, NULL);
        CloseHandle(hf);
    }

    T_IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance AsyncReader hr=%#lx", hr);
    if (!flt) goto done_file;

    T_IFileSourceFilter *fs = NULL;
    hr = flt->lpVtbl->QueryInterface(flt, &T_IID_IFileSourceFilter, (void **)&fs);
    CHECK(hr == S_OK && fs, "QI IFileSourceFilter hr=%#lx", hr);

    /* Unloaded GetCurFile with RO out pointers */
    CHECK(fs->lpVtbl->GetCurFile(fs, (LPWSTR *)ro, NULL) == E_POINTER, "GetCurFile unloaded RO file");
    LPWSTR out_name = (LPWSTR)(uintptr_t)0xdead;
    CHECK(fs->lpVtbl->GetCurFile(fs, &out_name, (T_AM_MEDIA_TYPE *)ro) == E_POINTER, "GetCurFile unloaded RO mt");

    /* Load with custom pUnk + pbFormat */
    TrackUnk unk = { &g_tu_vtbl, 1, 0, 0, 0 };
    BYTE fmt_data[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    T_AM_MEDIA_TYPE in_mt;
    memset(&in_mt, 0, sizeof in_mt);
    in_mt.majortype = T_MEDIATYPE_Stream;
    in_mt.bFixedSizeSamples = TRUE;
    in_mt.lSampleSize = 1;
    in_mt.pUnk = (IUnknown *)&unk;
    in_mt.cbFormat = sizeof fmt_data;
    in_mt.pbFormat = fmt_data;
    hr = fs->lpVtbl->Load(fs, tmpfile, &in_mt);
    CHECK(hr == S_OK, "FileSource::Load hr=%#lx", hr);
    LONG refs_after_load = unk.refs;
    CHECK(refs_after_load == 2, "pUnk refs after Load=%ld (want 2)", refs_after_load);

    /* Loaded GetCurFile with RO file / RO mt: must fail with E_POINTER and NOT leak pUnk ref */
    CHECK(fs->lpVtbl->GetCurFile(fs, (LPWSTR *)ro, NULL) == E_POINTER, "GetCurFile loaded RO file");
    CHECK(fs->lpVtbl->GetCurFile(fs, &out_name, (T_AM_MEDIA_TYPE *)ro) == E_POINTER, "GetCurFile loaded RO mt");
    CHECK(unk.refs == refs_after_load, "pUnk refs unchanged after RO GetCurFile: %ld vs %ld", unk.refs, refs_after_load);

    /* GetCurFile SEH unwind inside pUnk->AddRef() */
    unk.addref_jmp = 1;
    out_name = NULL;
    T_AM_MEDIA_TYPE got_mt;
    memset(&got_mt, 0, sizeof got_mt);
    if (setjmp(g_jmp) == 0) {
        fs->lpVtbl->GetCurFile(fs, &out_name, &got_mt);
        CHECK(0, "GetCurFile should have unwound");
    }
    CHECK(out_name == NULL && got_mt.pbFormat == NULL, "GetCurFile unwind did not write outputs");
    CHECK(unk.refs == refs_after_load, "pUnk refs unchanged after GetCurFile unwind");

    /* Normal GetCurFile still succeeds */
    hr = fs->lpVtbl->GetCurFile(fs, &out_name, &got_mt);
    CHECK(hr == S_OK && out_name && wcscmp(out_name, tmpfile) == 0, "GetCurFile normal hr=%#lx", hr);
    CHECK(got_mt.cbFormat == sizeof fmt_data && got_mt.pbFormat && memcmp(got_mt.pbFormat, fmt_data, sizeof fmt_data) == 0, "GetCurFile format");
    CHECK(got_mt.pUnk == (IUnknown *)&unk && unk.refs == refs_after_load + 1, "GetCurFile pUnk AddRef");
    if (got_mt.pUnk) got_mt.pUnk->lpVtbl->Release(got_mt.pUnk);
    if (got_mt.pbFormat) CoTaskMemFree(got_mt.pbFormat);
    if (out_name) CoTaskMemFree(out_name);

    /* Query output pin -> IAsyncReader */
    T_IPin *pin = NULL;
    hr = flt->lpVtbl->FindPin(flt, L"Output", (void **)&pin);
    CHECK(hr == S_OK && pin, "FindPin Output hr=%#lx", hr);
    T_IAsyncReader *ar = NULL;
    if (pin) {
        hr = pin->lpVtbl->QueryInterface(pin, &T_IID_IAsyncReader, (void **)&ar);
        CHECK(hr == S_OK && ar, "QI IAsyncReader hr=%#lx", hr);
    }
    if (ar) {
        /* Length RO / unmapped */
        LONGLONG tot = 0, avail = 0;
        CHECK(ar->lpVtbl->Length(ar, (LONGLONG *)ro, &avail) == E_POINTER, "Length RO total");
        CHECK(ar->lpVtbl->Length(ar, &tot, (LONGLONG *)ro) == E_POINTER, "Length RO avail");
        CHECK(ar->lpVtbl->Length(ar, (LONGLONG *)(uintptr_t)0x1000, &avail) == E_POINTER, "Length bad total");
        CHECK(ar->lpVtbl->Length(ar, &tot, &avail) == S_OK && tot == 32 && avail == 32, "Length valid tot=%lld", (long long)tot);

        /* RequestAllocator RO / bad pointers */
        T_ALLOCATOR_PROPERTIES props = { 2, 64, 1, 0 };
        MockAlloc ma = { &g_ma_vtbl, 1, 0 };
        void *act = NULL;
        CHECK(ar->lpVtbl->RequestAllocator(ar, &ma, (T_ALLOCATOR_PROPERTIES *)(uintptr_t)0x1000, &act) == E_POINTER, "ReqAlloc bad props");
        CHECK(ar->lpVtbl->RequestAllocator(ar, &ma, &props, (void **)ro) == E_POINTER, "ReqAlloc RO actual");
        CHECK(ma.setprops_calls == 0 && ma.refs == 1, "ReqAlloc RO actual did not call preferred or leak ref");
        CHECK(ar->lpVtbl->RequestAllocator(ar, &ma, &props, &act) == S_OK && act == &ma && ma.refs == 2, "ReqAlloc preferred valid");
        if (act) ((T_IMemAllocator *)act)->lpVtbl->Release(act);

        /* sample_range bounds checks: negative pos, en < st, int64->LONG truncation */
        MockSample smp;
        memset(&smp, 0, sizeof smp);
        smp.lpVtbl = &g_smp_vtbl;
        smp.refs = 1;
        smp.sz = 32;

        /* Negative st */
        smp.st = -10000000LL; smp.en = 40000000LL;
        CHECK(ar->lpVtbl->SyncReadAligned(ar, &smp) == E_INVALIDARG, "SyncReadAligned negative st");
        CHECK(ar->lpVtbl->Request(ar, &smp, 1) == E_INVALIDARG, "Request negative st");

        /* en < st */
        smp.st = 40000000LL; smp.en = 10000000LL;
        CHECK(ar->lpVtbl->SyncReadAligned(ar, &smp) == VFW_E_BUFFER_OVERFLOW, "SyncReadAligned en<st");

        /* int64 -> LONG truncation: (en - st)/10000000 == 0x100000004LL (truncates to 4 <= 32!) */
        smp.st = 0; smp.en = 0x100000004LL * 10000000LL;
        CHECK(ar->lpVtbl->SyncReadAligned(ar, &smp) == VFW_E_BUFFER_OVERFLOW, "SyncReadAligned int64->LONG trunc (+4)");
        CHECK(ar->lpVtbl->Request(ar, &smp, 2) == VFW_E_BUFFER_OVERFLOW, "Request int64->LONG trunc (+4)");

        /* int64 -> LONG truncation: (en - st)/10000000 == 0x100000000LL (truncates to 0 <= 32!) */
        smp.st = 0; smp.en = 0x100000000LL * 10000000LL;
        CHECK(ar->lpVtbl->SyncReadAligned(ar, &smp) == VFW_E_BUFFER_OVERFLOW, "SyncReadAligned int64->LONG trunc (+0)");

        /* Valid Request + WaitForNext RO out-pointer protection + normal WaitForNext */
        smp.st = 0; smp.en = 8 * 10000000LL;
        CHECK(ar->lpVtbl->Request(ar, &smp, 0x1234) == S_OK && smp.refs == 2, "Request valid");
        void *got_s = NULL;
        DWORD_PTR got_u = 0;
        CHECK(ar->lpVtbl->WaitForNext(ar, 0, (void **)ro, &got_u) == E_POINTER, "WaitForNext RO sample");
        CHECK(ar->lpVtbl->WaitForNext(ar, 0, &got_s, (DWORD_PTR *)ro) == E_POINTER, "WaitForNext RO user");
        CHECK(smp.refs == 2, "WaitForNext RO failure kept queued sample alive");
        CHECK(ar->lpVtbl->WaitForNext(ar, 100, &got_s, &got_u) == S_OK && got_s == &smp && got_u == 0x1234, "WaitForNext valid");
        CHECK(memcmp(smp.buf, "01234567", 8) == 0 && smp.actual == 8, "Request read exact bytes");
        if (got_s) ((T_IMediaSample *)got_s)->lpVtbl->Release(got_s);
        CHECK(smp.refs == 1, "MockSample refs back to 1");

        ar->lpVtbl->Release(ar);
    }
    if (pin) pin->lpVtbl->Release(pin);
    fs->lpVtbl->Release(fs);
    flt->lpVtbl->Release(flt);
    CHECK(unk.refs == 1, "pUnk released when AsyncReaderFilter destroyed: refs=%ld", unk.refs);

done_file:
    DeleteFileW(tmpfile);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================
 * 2. H45-MA-01 & H45-DSE-04: Splitter <2GiB SyncRead + EOF-stream non-deadlock
 * ================================================================ */

static void wr16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr4c(BYTE *p, const char *s) { memcpy(p, s, 4); }

/* Build a valid 2-stream uncompressed AVI in memory:
 * Stream 0: 4x4 RGB24 (48 bytes/frame), n_vid frames
 * Stream 1: PCM 8kHz 1ch 16-bit (320 bytes/chunk), 1 chunk per vid_per_aud video frames + tail_aud at end. */
static BYTE *build_test_avi(size_t *out_len, int n_vid, int vid_per_aud, int tail_aud, int *out_aud_total)
{
    int n_aud = n_vid / vid_per_aud + tail_aud;
    *out_aud_total = n_aud;
    const uint32_t vframe_sz = 48;   /* 4x4 RGB24, 12-byte stride * 4 */
    const uint32_t achunk_sz = 320;  /* 160 samples * 2 bytes */
    const uint32_t movi_data = (uint32_t)n_vid * (8 + vframe_sz) + (uint32_t)n_aud * (8 + achunk_sz);

    /* Sizes:
     * avih: 8 + 56 = 64
     * strl0 (video): 12 + (8+56) + (8+40) = 124
     * strl1 (audio): 12 + (8+56) + (8+18) = 102
     * hdrl LIST: 12 + 64 + 124 + 102 = 302
     * movi LIST: 12 + movi_data
     * RIFF: 12 + 302 + (12 + movi_data) */
    const uint32_t hdrl_payload = 4 + 64 + 124 + 102;
    const uint32_t movi_payload = 4 + movi_data;
    const uint32_t riff_payload = 4 + (8 + hdrl_payload) + (8 + movi_payload);
    size_t total = 8 + riff_payload;
    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return NULL;
    BYTE *p = buf;

    wr4c(p, "RIFF"); wr32(p + 4, riff_payload); wr4c(p + 8, "AVI "); p += 12;
    wr4c(p, "LIST"); wr32(p + 4, hdrl_payload); wr4c(p + 8, "hdrl"); p += 12;

    /* avih */
    wr4c(p, "avih"); wr32(p + 4, 56);
    wr32(p + 8 + 0, 33333);             /* dwMicroSecPerFrame */
    wr32(p + 8 + 4, 200000);            /* dwMaxBytesPerSec */
    wr32(p + 8 + 12, 0);                /* dwFlags */
    wr32(p + 8 + 16, (uint32_t)n_vid);  /* dwTotalFrames */
    wr32(p + 8 + 24, 2);                /* dwStreams */
    wr32(p + 8 + 28, 4096);             /* dwSuggestedBufferSize */
    wr32(p + 8 + 32, 4);                /* dwWidth */
    wr32(p + 8 + 36, 4);                /* dwHeight */
    p += 8 + 56;

    /* strl video */
    wr4c(p, "LIST"); wr32(p + 4, 4 + 64 + 48); wr4c(p + 8, "strl"); p += 12;
    wr4c(p, "strh"); wr32(p + 4, 56);
    wr4c(p + 8 + 0, "vids"); wr4c(p + 8 + 4, "DIB ");
    wr32(p + 8 + 20, 1);                /* dwScale */
    wr32(p + 8 + 24, 30);               /* dwRate */
    wr32(p + 8 + 32, (uint32_t)n_vid);  /* dwLength */
    wr32(p + 8 + 36, vframe_sz);        /* dwSuggestedBufferSize */
    wr32(p + 8 + 44, vframe_sz);        /* dwSampleSize */
    wr16(p + 8 + 52, 4); wr16(p + 8 + 54, 4);
    p += 8 + 56;
    wr4c(p, "strf"); wr32(p + 4, 40);
    wr32(p + 8 + 0, 40);                /* biSize */
    wr32(p + 8 + 4, 4);                 /* biWidth */
    wr32(p + 8 + 8, 4);                 /* biHeight */
    wr16(p + 8 + 12, 1);                /* biPlanes */
    wr16(p + 8 + 14, 24);               /* biBitCount */
    wr32(p + 8 + 16, 0);                /* BI_RGB */
    wr32(p + 8 + 20, vframe_sz);        /* biSizeImage */
    p += 8 + 40;

    /* strl audio */
    wr4c(p, "LIST"); wr32(p + 4, 4 + 64 + 26); wr4c(p + 8, "strl"); p += 12;
    wr4c(p, "strh"); wr32(p + 4, 56);
    wr4c(p + 8 + 0, "auds");
    wr32(p + 8 + 20, 1);                /* dwScale */
    wr32(p + 8 + 24, 8000);             /* dwRate */
    wr32(p + 8 + 32, (uint32_t)(n_aud * 160));
    wr32(p + 8 + 36, achunk_sz);
    wr32(p + 8 + 44, 2);                /* dwSampleSize */
    p += 8 + 56;
    wr4c(p, "strf"); wr32(p + 4, 18);
    wr16(p + 8 + 0, 1);                 /* WAVE_FORMAT_PCM */
    wr16(p + 8 + 2, 1);                 /* nChannels */
    wr32(p + 8 + 4, 8000);              /* nSamplesPerSec */
    wr32(p + 8 + 8, 16000);             /* nAvgBytesPerSec */
    wr16(p + 8 + 12, 2);                /* nBlockAlign */
    wr16(p + 8 + 14, 16);               /* wBitsPerSample */
    wr16(p + 8 + 16, 0);                /* cbSize */
    p += 8 + 18;

    /* movi */
    wr4c(p, "LIST"); wr32(p + 4, movi_payload); wr4c(p + 8, "movi"); p += 12;
    int a_emitted = 0;
    for (int i = 0; i < n_vid; i++) {
        wr4c(p, "00dc"); wr32(p + 4, vframe_sz);
        memset(p + 8, (BYTE)(i & 0xFF), vframe_sz);
        p += 8 + vframe_sz;
        if ((i + 1) % vid_per_aud == 0) {
            wr4c(p, "01wb"); wr32(p + 4, achunk_sz);
            p += 8 + achunk_sz;
            a_emitted++;
        }
    }
    for (int i = 0; i < tail_aud; i++) {
        wr4c(p, "01wb"); wr32(p + 4, achunk_sz);
        p += 8 + achunk_sz;
        a_emitted++;
    }
    (void)a_emitted;
    *out_len = total;
    return buf;
}

typedef struct MemSourcePin {
    const T_IPinV *pin_vtbl;
    const T_IAsyncReaderV *ar_vtbl;
    LONG refs;
    const BYTE *data;
    size_t len;
    T_IPin *peer;
    LONG sync_reads;
    LONG bad_high_ptrs;
} MemSourcePin;

static HRESULT WINAPI msp_qi(void *self, REFIID iid, void **out) {
    MemSourcePin *m = (MemSourcePin *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IPin)) {
        InterlockedIncrement(&m->refs); *out = &m->pin_vtbl; return S_OK;
    }
    if (IsEqualGUID(iid, &T_IID_IAsyncReader)) {
        InterlockedIncrement(&m->refs); *out = &m->ar_vtbl; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MemSourcePin *)s)->refs); }
static ULONG WINAPI msp_release(void *s) { return (ULONG)InterlockedDecrement(&((MemSourcePin *)s)->refs); }
static HRESULT WINAPI msp_connect(void *s, void *r, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI msp_recv_conn(void *s, void *r, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI msp_disconn(void *s) {
    MemSourcePin *m = (MemSourcePin *)s;
    if (m->peer) { m->peer->lpVtbl->Release(m->peer); m->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI msp_conn_to(void *s, void **out) {
    MemSourcePin *m = (MemSourcePin *)s;
    if (!out) return E_POINTER;
    *out = m->peer;
    if (m->peer) { m->peer->lpVtbl->AddRef(m->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI msp_cmt(void *s, T_AM_MEDIA_TYPE *mt) { (void)s; memset(mt, 0, sizeof *mt); mt->majortype = T_MEDIATYPE_Stream; return S_OK; }
static HRESULT WINAPI msp_qinfo(void *s, void *i) { (void)s; memset(i, 0, 272); return S_OK; }
static HRESULT WINAPI msp_qdir(void *s, int *d) { (void)s; *d = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI msp_qid(void *s, LPWSTR *id) { (void)s; *id = (LPWSTR)CoTaskMemAlloc(16); if (*id) wcscpy(*id, L"Out"); return *id ? S_OK : E_OUTOFMEMORY; }
static HRESULT WINAPI msp_qacc(void *s, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI msp_emt(void *s, void **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msp_qic(void *s, void **a, ULONG *n) { (void)s; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI msp_eos(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_bf(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ef(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ns(void *s, T_REFTIME a, T_REFTIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static MemSourcePin *msp_from_ar(void *ar) { return (MemSourcePin *)((BYTE *)ar - offsetof(MemSourcePin, ar_vtbl)); }
static HRESULT WINAPI mar_qi(void *s, REFIID iid, void **out) { return msp_qi(msp_from_ar(s), iid, out); }
static ULONG WINAPI mar_addref(void *s) { return msp_addref(msp_from_ar(s)); }
static ULONG WINAPI mar_release(void *s) { return msp_release(msp_from_ar(s)); }
static HRESULT WINAPI mar_reqalloc(void *s, void *p, T_ALLOCATOR_PROPERTIES *pr, void **a) { (void)s; (void)p; (void)pr; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mar_req(void *s, void *smp, DWORD_PTR u) { (void)s; (void)smp; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_wait(void *s, DWORD t, void **smp, DWORD_PTR *u) { (void)s; (void)t; (void)smp; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_sra(void *s, void *smp) { (void)s; (void)smp; return E_NOTIMPL; }
static HRESULT WINAPI mar_syncread(void *s, LONGLONG pos, LONG len, BYTE *buf) {
    MemSourcePin *m = msp_from_ar(s);
    InterlockedIncrement(&m->sync_reads);
    if (!buf) return E_POINTER;
#if !defined(_WIN64)
    if ((uintptr_t)buf >= 0x80000000u)
        InterlockedIncrement(&m->bad_high_ptrs);
#endif
    if (pos < 0 || len < 0) return E_INVALIDARG;
    if ((size_t)pos >= m->len) return S_FALSE;
    size_t avail = m->len - (size_t)pos;
    if ((size_t)len > avail) {
        memcpy(buf, m->data + pos, avail);
        return S_FALSE;
    }
    memcpy(buf, m->data + pos, (size_t)len);
    return S_OK;
}
static HRESULT WINAPI mar_len(void *s, LONGLONG *tot, LONGLONG *avail) {
    MemSourcePin *m = msp_from_ar(s);
    if (!tot || !avail) return E_POINTER;
#if !defined(_WIN64)
    if ((uintptr_t)tot >= 0x80000000u || (uintptr_t)avail >= 0x80000000u)
        InterlockedIncrement(&m->bad_high_ptrs);
#endif
    *tot = (LONGLONG)m->len;
    *avail = (LONGLONG)m->len;
    return S_OK;
}
static HRESULT WINAPI mar_bf(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mar_ef(void *s) { (void)s; return S_OK; }

static const T_IPinV g_msp_pin_vtbl = {
    msp_qi, msp_addref, msp_release, msp_connect, msp_recv_conn, msp_disconn,
    msp_conn_to, msp_cmt, msp_qinfo, msp_qdir, msp_qid, msp_qacc, msp_emt,
    msp_qic, msp_eos, msp_bf, msp_ef, msp_ns
};
static const T_IAsyncReaderV g_msp_ar_vtbl = {
    mar_qi, mar_addref, mar_release, mar_reqalloc, mar_req, mar_wait,
    mar_sra, mar_syncread, mar_len, mar_bf, mar_ef
};

typedef struct SinkPin {
    const T_IPinV *pin_vtbl;
    const T_IMemInputPinV *mem_vtbl;
    LONG refs;
    T_IPin *peer;
    int exit_on_first;
    HANDLE wait_ev;
    HANDLE eos_ev;
    LONG recv_count;
    LONG eos_count;
} SinkPin;

static HRESULT WINAPI sp_qi(void *self, REFIID iid, void **out) {
    SinkPin *m = (SinkPin *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IPin)) {
        InterlockedIncrement(&m->refs); *out = &m->pin_vtbl; return S_OK;
    }
    if (IsEqualGUID(iid, &T_IID_IMemInputPin)) {
        InterlockedIncrement(&m->refs); *out = &m->mem_vtbl; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(void *s) { return (ULONG)InterlockedIncrement(&((SinkPin *)s)->refs); }
static ULONG WINAPI sp_release(void *s) { return (ULONG)InterlockedDecrement(&((SinkPin *)s)->refs); }
static HRESULT WINAPI sp_connect(void *s, void *r, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI sp_recv_conn(void *s, void *conn, const T_AM_MEDIA_TYPE *mt) {
    (void)mt;
    SinkPin *m = (SinkPin *)s;
    m->peer = (T_IPin *)conn;
    if (m->peer) m->peer->lpVtbl->AddRef(m->peer);
    return S_OK;
}
static HRESULT WINAPI sp_disconn(void *s) {
    SinkPin *m = (SinkPin *)s;
    if (m->peer) { m->peer->lpVtbl->Release(m->peer); m->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI sp_conn_to(void *s, void **out) {
    SinkPin *m = (SinkPin *)s;
    if (!out) return E_POINTER;
    *out = m->peer;
    if (m->peer) { m->peer->lpVtbl->AddRef(m->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI sp_cmt(void *s, T_AM_MEDIA_TYPE *mt) { (void)s; memset(mt, 0, sizeof *mt); return S_OK; }
static HRESULT WINAPI sp_qinfo(void *s, void *i) { (void)s; memset(i, 0, 272); return S_OK; }
static HRESULT WINAPI sp_qdir(void *s, int *d) { (void)s; *d = 0 /* PINDIR_INPUT */; return S_OK; }
static HRESULT WINAPI sp_qid(void *s, LPWSTR *id) { (void)s; *id = (LPWSTR)CoTaskMemAlloc(16); if (*id) wcscpy(*id, L"In"); return *id ? S_OK : E_OUTOFMEMORY; }
static HRESULT WINAPI sp_qacc(void *s, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI sp_emt(void *s, void **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_qic(void *s, void **a, ULONG *n) { (void)s; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sp_eos(void *s) {
    SinkPin *m = (SinkPin *)s;
    InterlockedIncrement(&m->eos_count);
    if (m->eos_ev) SetEvent(m->eos_ev);
    return S_OK;
}
static HRESULT WINAPI sp_bf(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_ef(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_ns(void *s, T_REFTIME a, T_REFTIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static SinkPin *sp_from_mem(void *mem) { return (SinkPin *)((BYTE *)mem - offsetof(SinkPin, mem_vtbl)); }
static HRESULT WINAPI sm_qi(void *s, REFIID iid, void **out) { return sp_qi(sp_from_mem(s), iid, out); }
static ULONG WINAPI sm_addref(void *s) { return sp_addref(sp_from_mem(s)); }
static ULONG WINAPI sm_release(void *s) { return sp_release(sp_from_mem(s)); }
static HRESULT WINAPI sm_getalloc(void *s, void **a) { (void)s; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sm_notifyalloc(void *s, void *a, BOOL ro) { (void)s; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI sm_req(void *s, T_ALLOCATOR_PROPERTIES *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI sm_recv(void *s, void *smp) {
    (void)smp;
    SinkPin *m = sp_from_mem(s);
    LONG c = InterlockedIncrement(&m->recv_count);
    if (m->exit_on_first && c == 1) {
        if (m->wait_ev) WaitForSingleObject(m->wait_ev, 5000);
        /* Exit this stream thread while video->q_ still holds >=4096 queued packets:
         * thread_undo marks o->eof_ = true without draining o->q_. */
        ExitThread(0);
    }
    return S_OK;
}
static HRESULT WINAPI sm_recv_mult(void *s, void **smps, LONG n, LONG *done) {
    LONG i = 0;
    for (; i < n; i++) if (sm_recv(s, smps[i]) != S_OK) break;
    if (done) *done = i;
    return S_OK;
}
static HRESULT WINAPI sm_canblock(void *s) { (void)s; return S_FALSE; }

static const T_IPinV g_sp_pin_vtbl = {
    sp_qi, sp_addref, sp_release, sp_connect, sp_recv_conn, sp_disconn,
    sp_conn_to, sp_cmt, sp_qinfo, sp_qdir, sp_qid, sp_qacc, sp_emt,
    sp_qic, sp_eos, sp_bf, sp_ef, sp_ns
};
static const T_IMemInputPinV g_sp_mem_vtbl = {
    sm_qi, sm_addref, sm_release, sm_getalloc, sm_notifyalloc, sm_req,
    sm_recv, sm_recv_mult, sm_canblock
};

static void test_splitter_ma01_dse04(void)
{
    size_t avi_len = 0;
    int aud_total = 0;
    BYTE *avi = build_test_avi(&avi_len, 4200, 40, 8, &aud_total);
    CHECK(avi != NULL && avi_len > 0, "build_test_avi");
    if (!avi) return;

    T_IBaseFilter *spl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&spl);
    CHECK(hr == S_OK && spl, "CoCreateInstance Splitter hr=%#lx", hr);
    if (!spl) { free(avi); return; }

    T_IPin *in_pin = NULL;
    hr = spl->lpVtbl->FindPin(spl, L"Input", (void **)&in_pin);
    CHECK(hr == S_OK && in_pin, "Splitter FindPin Input hr=%#lx", hr);

    MemSourcePin src;
    memset(&src, 0, sizeof src);
    src.pin_vtbl = &g_msp_pin_vtbl;
    src.ar_vtbl = &g_msp_ar_vtbl;
    src.refs = 1;
    src.data = avi;
    src.len = avi_len;

    T_AM_MEDIA_TYPE smt;
    memset(&smt, 0, sizeof smt);
    smt.majortype = T_MEDIATYPE_Stream;
    smt.subtype = T_MEDIASUBTYPE_Avi;

    hr = in_pin->lpVtbl->ReceiveConnection(in_pin, &src.pin_vtbl, &smt);
    CHECK(hr == S_OK, "Splitter ReceiveConnection hr=%#lx", hr);
    CHECK(src.sync_reads > 0, "Splitter performed SyncRead calls: %ld", src.sync_reads);
    CHECK(src.bad_high_ptrs == 0, "H45-MA-01: Splitter passed >=2GiB ptr to guest Length/SyncRead (%ld times)", src.bad_high_ptrs);

    T_IPin *vpin = NULL, *apin = NULL;
    CHECK(spl->lpVtbl->FindPin(spl, L"Video", (void **)&vpin) == S_OK && vpin, "FindPin Video");
    CHECK(spl->lpVtbl->FindPin(spl, L"Audio", (void **)&apin) == S_OK && apin, "FindPin Audio");

    if (vpin && apin) {
        SinkPin vsink, asink;
        memset(&vsink, 0, sizeof vsink);
        memset(&asink, 0, sizeof asink);
        vsink.pin_vtbl = &g_sp_pin_vtbl; vsink.mem_vtbl = &g_sp_mem_vtbl; vsink.refs = 1;
        asink.pin_vtbl = &g_sp_pin_vtbl; asink.mem_vtbl = &g_sp_mem_vtbl; asink.refs = 1;
        vsink.exit_on_first = 1;
        vsink.wait_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        asink.eos_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

        CHECK(vpin->lpVtbl->Connect(vpin, &vsink.pin_vtbl, NULL) == S_OK, "Connect Video");
        CHECK(apin->lpVtbl->Connect(apin, &asink.pin_vtbl, NULL) == S_OK, "Connect Audio");

        CHECK(spl->lpVtbl->Run(spl, 0) == S_OK, "Splitter Run");

        /* Wait until demux has filled video->q_ towards 4096 (audio has received >= 90 chunks) */
        DWORD t0 = GetTickCount();
        while (asink.recv_count < 90 && GetTickCount() - t0 < 4000) Sleep(10);
        Sleep(80); /* ensure demux enters wait at total >= 4096 */
        CHECK(vsink.recv_count == 1, "Video sink blocked on first frame (got %ld)", vsink.recv_count);

        /* Unblock video sink -> calls ExitThread(0) leaving video->q_ full with eof_=true */
        SetEvent(vsink.wait_ev);

        /* Without H45-DSE-04 fix, demux deadlocks forever because video->q_.size() >= 4096! */
        DWORD w = WaitForSingleObject(asink.eos_ev, 5000);
        CHECK(w == WAIT_OBJECT_0 && asink.eos_count == 1,
              "H45-DSE-04: Audio reached EOS after Video thread exited (w=%lu eos=%ld aud_recv=%ld/%d)",
              w, asink.eos_count, asink.recv_count, aud_total);
        CHECK(asink.recv_count >= aud_total - 2, "Audio received tail chunks: %ld (expected ~%d)", asink.recv_count, aud_total);
        CHECK(src.bad_high_ptrs == 0, "H45-MA-01: zero >=2GiB SyncRead ptrs during demux (%ld)", src.bad_high_ptrs);

        CHECK(spl->lpVtbl->Stop(spl) == S_OK, "Splitter Stop");

        vpin->lpVtbl->Disconnect(vpin);
        vsink.pin_vtbl->Disconnect(&vsink.pin_vtbl);
        apin->lpVtbl->Disconnect(apin);
        asink.pin_vtbl->Disconnect(&asink.pin_vtbl);
        CloseHandle(vsink.wait_ev);
        CloseHandle(asink.eos_ev);
    }
    if (vpin) vpin->lpVtbl->Release(vpin);
    if (apin) apin->lpVtbl->Release(apin);
    in_pin->lpVtbl->Disconnect(in_pin);
    in_pin->lpVtbl->Release(in_pin);
    spl->lpVtbl->Release(spl);
    free(avi);
}

/* ================================================================
 * 3. H45-GGU-05 & H45-DSE-05: SaveDialog::ApplyProperties
 * ================================================================ */

typedef struct T_IPropertyStoreV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, PROPERTYKEY *);
    HRESULT (WINAPI *GetValue)(void *, const PROPERTYKEY *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(void *, const PROPERTYKEY *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(void *);
} T_IPropertyStoreV;

typedef struct MockPropStore {
    const T_IPropertyStoreV *lpVtbl;
    LONG refs;
    int is_dst;
    int set_jmp;
    int bad_high_pv;
    int commit_calls;
    int set_calls;
    TrackUnk *val_unk;
} MockPropStore;

static HRESULT WINAPI mps_qi(void *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IPropertyStore)) {
        InterlockedIncrement(&((MockPropStore *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mps_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPropStore *)s)->refs); }
static ULONG WINAPI mps_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPropStore *)s)->refs); }
static HRESULT WINAPI mps_getcount(void *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI mps_getat(void *s, DWORD i, PROPERTYKEY *pk) {
    (void)s; memset(pk, 0, sizeof *pk); pk->pid = 100 + i; return S_OK;
}
static HRESULT WINAPI mps_getvalue(void *s, const PROPERTYKEY *pk, PROPVARIANT *pv) {
    (void)pk;
    MockPropStore *m = (MockPropStore *)s;
    if (!pv) return E_POINTER;
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u)
        m->bad_high_pv++;
#endif
    memset(pv, 0, sizeof *pv);
    if (m->val_unk) {
        pv->vt = VT_UNKNOWN;
        pv->punkVal = (IUnknown *)m->val_unk;
        m->val_unk->lpVtbl->AddRef((IUnknown *)m->val_unk);
    } else {
        pv->vt = VT_UI4;
        pv->ulVal = 0xCAFE;
    }
    return S_OK;
}
static HRESULT WINAPI mps_setvalue(void *s, const PROPERTYKEY *pk, const PROPVARIANT *pv) {
    (void)pk;
    MockPropStore *m = (MockPropStore *)s;
    m->set_calls++;
    if (!pv) return E_POINTER;
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u)
        m->bad_high_pv++;
#endif
    if (m->set_jmp) { m->set_jmp = 0; longjmp(g_jmp, 3); }
    return S_OK;
}
static HRESULT WINAPI mps_commit(void *s) { ((MockPropStore *)s)->commit_calls++; return S_OK; }
static const T_IPropertyStoreV g_mps_vtbl = {
    mps_qi, mps_addref, mps_release, mps_getcount, mps_getat, mps_getvalue, mps_setvalue, mps_commit
};

typedef struct T_IShellItem2V {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, LPWSTR *);
    HRESULT (WINAPI *GetAttributes)(void *, ULONG, ULONG *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
    HRESULT (WINAPI *GetPropertyStore)(void *, DWORD, REFIID, void **);
} T_IShellItem2V;

typedef struct MockShellItem2 {
    const T_IShellItem2V *lpVtbl;
    LONG refs;
    MockPropStore *dst_ps;
} MockShellItem2;

static HRESULT WINAPI msi_qi(void *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IShellItem) || IsEqualIID(iid, &T_IID_IShellItem2)) {
        InterlockedIncrement(&((MockShellItem2 *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msi_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockShellItem2 *)s)->refs); }
static ULONG WINAPI msi_release(void *s) { return (ULONG)InterlockedDecrement(&((MockShellItem2 *)s)->refs); }
static HRESULT WINAPI msi_bind(void *s, void *a, REFGUID b, REFIID c, void **d) { (void)s;(void)a;(void)b;(void)c;*d=NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_parent(void *s, void **p) { (void)s;*p=NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_disp(void *s, DWORD a, LPWSTR *p) { (void)s;(void)a;*p=NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_attr(void *s, ULONG a, ULONG *b) { (void)s;(void)a;*b=0; return S_OK; }
static HRESULT WINAPI msi_cmp(void *s, void *a, DWORD b, int *c) { (void)s;(void)a;(void)b;*c=0; return S_OK; }
static HRESULT WINAPI msi_getps(void *s, DWORD flags, REFIID iid, void **out) {
    (void)flags;
    MockShellItem2 *m = (MockShellItem2 *)s;
    return m->dst_ps->lpVtbl->QueryInterface(m->dst_ps, iid, out);
}
static const T_IShellItem2V g_msi_vtbl = {
    msi_qi, msi_addref, msi_release, msi_bind, msi_parent, msi_disp, msi_attr, msi_cmp, msi_getps
};

static void test_comdlg_apply_properties(void)
{
    IFileSaveDialog *sd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&sd);
    CHECK(hr == S_OK && sd, "CoCreateInstance FileSaveDialog hr=%#lx", hr);
    if (!sd) return;

    /* Case A: Normal ApplyProperties with VT_UNKNOWN + <2GiB PROPVARIANT check */
    TrackUnk u1 = { &g_tu_vtbl, 1, 0, 0, 0 };
    MockPropStore src = { &g_mps_vtbl, 1, 0, 0, 0, 0, 0, &u1 };
    MockPropStore dst = { &g_mps_vtbl, 1, 1, 0, 0, 0, 0, NULL };
    MockShellItem2 si = { &g_msi_vtbl, 1, &dst };

    hr = IFileSaveDialog_ApplyProperties(sd, (IShellItem *)&si, (IPropertyStore *)&src, NULL, NULL);
    CHECK(hr == S_OK, "ApplyProperties normal hr=%#lx", hr);
    CHECK(src.bad_high_pv == 0 && dst.bad_high_pv == 0,
          "H45-GGU-05: ApplyProperties passed >=2GiB PROPVARIANT* (src=%d dst=%d)", src.bad_high_pv, dst.bad_high_pv);
    CHECK(dst.set_calls == 1 && dst.commit_calls == 1, "ApplyProperties set=%d commit=%d", dst.set_calls, dst.commit_calls);
    CHECK(u1.refs == 1 && u1.release_calls == 1, "ApplyProperties cleared VT_UNKNOWN once (refs=%ld rels=%d)", u1.refs, u1.release_calls);
    CHECK(src.refs == 1 && dst.refs == 1 && si.refs == 1, "ApplyProperties released COM refs (src=%ld dst=%ld si=%ld)", src.refs, dst.refs, si.refs);

    /* Case B: SEH unwind in dst->SetValue -> pv_undo clears VT_UNKNOWN and frees pv */
    TrackUnk u2 = { &g_tu_vtbl, 1, 0, 0, 0 };
    src.val_unk = &u2;
    dst.set_jmp = 1;
    if (setjmp(g_jmp) == 0) {
        IFileSaveDialog_ApplyProperties(sd, (IShellItem *)&si, (IPropertyStore *)&src, NULL, NULL);
        CHECK(0, "ApplyProperties SetValue should have unwound");
    }
    CHECK(u2.refs == 1 && u2.release_calls == 1, "ApplyProperties unwind cleared VT_UNKNOWN (refs=%ld rels=%d)", u2.refs, u2.release_calls);
    CHECK(src.refs == 1 && dst.refs == 1 && si.refs == 1, "ApplyProperties unwind released COM refs (src=%ld dst=%ld si=%ld)", src.refs, dst.refs, si.refs);

    /* Case C: Normal-path SEH inside tt_PropVariantClear (guest Release unwinds) -> NO double-release! */
    TrackUnk u3 = { &g_tu_vtbl, 1, 0, 1, 0 };
    src.val_unk = &u3;
    dst.set_jmp = 0;
    if (setjmp(g_jmp) == 0) {
        IFileSaveDialog_ApplyProperties(sd, (IShellItem *)&si, (IPropertyStore *)&src, NULL, NULL);
        CHECK(0, "ApplyProperties PropVariantClear should have unwound");
    }
    CHECK(u3.refs == 1 && u3.release_calls == 1,
          "H45-DSE-05: PropVariantClear normal-path unwind released VT_UNKNOWN exactly once (refs=%ld rels=%d)",
          u3.refs, u3.release_calls);
    CHECK(src.refs == 1 && dst.refs == 1 && si.refs == 1, "Case C released COM refs");

    /* Case D: Chained SEH (dst->SetValue unwinds -> pv_undo clears -> guest Release unwinds again!) */
    TrackUnk u4 = { &g_tu_vtbl, 1, 0, 1, 0 };
    src.val_unk = &u4;
    dst.set_jmp = 1;
    if (setjmp(g_jmp) == 0) {
        IFileSaveDialog_ApplyProperties(sd, (IShellItem *)&si, (IPropertyStore *)&src, NULL, NULL);
        CHECK(0, "ApplyProperties chained SEH should have unwound");
    }
    CHECK(u4.refs == 1 && u4.release_calls == 1,
          "H45-DSE-05: chained SEH released VT_UNKNOWN exactly once (refs=%ld rels=%d)",
          u4.refs, u4.release_calls);
    CHECK(src.refs == 1 && dst.refs == 1 && si.refs == 1, "Case D released COM refs");

    CHECK(IFileSaveDialog_Release(sd) == 0, "FileSaveDialog final release");
}

/* ================================================================
 * 4. H45-DSE-05: handle_headless_command SelfPin across callbacks
 * ================================================================ */

typedef struct HeadlessCmdEvents {
    IFileDialogEvents ev_iface;
    IFileDialogControlEvents ctrl_iface;
    LONG refs;
    IFileOpenDialog *dlg;
    HWND dlg_hwnd;
    int btn_calls;
    int chk_calls;
    int type_calls;
    int released_external;
} HeadlessCmdEvents;

static HRESULT WINAPI hce_qi(IFileDialogEvents *s, REFIID iid, void **out) {
    HeadlessCmdEvents *e = (HeadlessCmdEvents *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileDialogEvents)) {
        InterlockedIncrement(&e->refs); *out = &e->ev_iface; return S_OK;
    }
    if (IsEqualIID(iid, &T_IID_IFileDialogControlEvents)) {
        InterlockedIncrement(&e->refs); *out = &e->ctrl_iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hce_addref(IFileDialogEvents *s) { return (ULONG)InterlockedIncrement(&((HeadlessCmdEvents *)s)->refs); }
static ULONG WINAPI hce_release(IFileDialogEvents *s) { return (ULONG)InterlockedDecrement(&((HeadlessCmdEvents *)s)->refs); }
static HRESULT WINAPI hce_on_file_ok(IFileDialogEvents *s, IFileDialog *fd) { (void)s; (void)fd; return S_OK; }
static HRESULT WINAPI hce_on_fchanging(IFileDialogEvents *s, IFileDialog *fd, IShellItem *si) { (void)s; (void)fd; (void)si; return S_OK; }
static HRESULT WINAPI hce_on_fchange(IFileDialogEvents *s, IFileDialog *fd) {
    HeadlessCmdEvents *e = (HeadlessCmdEvents *)s;
    IOleWindow *ow = NULL;
    if (SUCCEEDED(IFileDialog_QueryInterface(fd, &IID_IOleWindow, (void **)&ow))) {
        HWND hw = NULL;
        if (SUCCEEDED(IOleWindow_GetWindow(ow, &hw)) && hw) {
            e->dlg_hwnd = hw;
            /* Trigger PushButton (100), CheckButton (101), and filetype ComboBox (0x0470) */
            PostMessageW(hw, WM_COMMAND, MAKEWPARAM(100, BN_CLICKED), 0);
            PostMessageW(hw, WM_COMMAND, MAKEWPARAM(101, BN_CLICKED), 0);
            HWND cb = GetDlgItem(hw, 0x0470);
            if (cb) {
                SendMessageW(cb, CB_SETCURSEL, 1, 0);
                PostMessageW(hw, WM_COMMAND, MAKEWPARAM(0x0470, CBN_SELCHANGE), (LPARAM)cb);
            }
            PostMessageW(hw, WM_COMMAND, IDCANCEL, 0);
        }
        IOleWindow_Release(ow);
    }
    return S_OK;
}
static HRESULT WINAPI hce_on_sel(IFileDialogEvents *s, IFileDialog *fd) { (void)s; (void)fd; return S_OK; }
static HRESULT WINAPI hce_on_share(IFileDialogEvents *s, IFileDialog *fd, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r) { (void)s;(void)fd;(void)si;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI hce_on_type(IFileDialogEvents *s, IFileDialog *fd) {
    HeadlessCmdEvents *e = (HeadlessCmdEvents *)s;
    e->type_calls++;
    UINT idx = 0;
    IFileDialog_GetFileTypeIndex(fd, &idx);
    return S_OK;
}
static HRESULT WINAPI hce_on_over(IFileDialogEvents *s, IFileDialog *fd, IShellItem *si, FDE_OVERWRITE_RESPONSE *r) { (void)s;(void)fd;(void)si;(void)r; return E_NOTIMPL; }

static HeadlessCmdEvents *hce_from_ctrl(IFileDialogControlEvents *c) {
    return (HeadlessCmdEvents *)((BYTE *)c - offsetof(HeadlessCmdEvents, ctrl_iface));
}
static HRESULT WINAPI hcc_qi(IFileDialogControlEvents *c, REFIID iid, void **out) { return hce_qi(&hce_from_ctrl(c)->ev_iface, iid, out); }
static ULONG WINAPI hcc_addref(IFileDialogControlEvents *c) { return hce_addref(&hce_from_ctrl(c)->ev_iface); }
static ULONG WINAPI hcc_release(IFileDialogControlEvents *c) { return hce_release(&hce_from_ctrl(c)->ev_iface); }
static HRESULT WINAPI hcc_item_sel(IFileDialogControlEvents *c, IFileDialogCustomize *fdc, DWORD cid, DWORD iid) { (void)c;(void)fdc;(void)cid;(void)iid; return S_OK; }
static HRESULT WINAPI hcc_btn(IFileDialogControlEvents *c, IFileDialogCustomize *fdc, DWORD cid) {
    HeadlessCmdEvents *e = hce_from_ctrl(c);
    e->btn_calls++;
    if (!e->released_external && e->dlg) {
        /* Drop caller's external reference inside handle_headless_command callback */
        e->released_external = 1;
        IFileOpenDialog_Release(e->dlg);
        e->dlg = NULL;
    }
    /* Dialog must stay alive (SelfPin) */
    CDCONTROLSTATEF st = 0;
    IFileDialogCustomize_GetControlState(fdc, cid, &st);
    return S_OK;
}
static HRESULT WINAPI hcc_chk(IFileDialogControlEvents *c, IFileDialogCustomize *fdc, DWORD cid, BOOL checked) {
    (void)checked;
    HeadlessCmdEvents *e = hce_from_ctrl(c);
    e->chk_calls++;
    BOOL cur = FALSE;
    IFileDialogCustomize_GetCheckButtonState(fdc, cid, &cur);
    return S_OK;
}
static HRESULT WINAPI hcc_act(IFileDialogControlEvents *c, IFileDialogCustomize *fdc, DWORD cid) { (void)c;(void)fdc;(void)cid; return S_OK; }

static const IFileDialogEventsVtbl g_hce_vtbl = {
    hce_qi, hce_addref, hce_release,
    hce_on_file_ok, hce_on_fchanging, hce_on_fchange,
    hce_on_sel, hce_on_share, hce_on_type, hce_on_over
};
static const IFileDialogControlEventsVtbl g_hcc_vtbl = {
    hcc_qi, hcc_addref, hcc_release,
    hcc_item_sel, hcc_btn, hcc_chk, hcc_act
};

static void test_comdlg_headless_cmd_selfpin(void)
{
    IFileOpenDialog *fd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fd);
    CHECK(hr == S_OK && fd, "CoCreateInstance FileOpenDialog hr=%#lx", hr);
    if (!fd) return;

    COMDLG_FILTERSPEC specs[2] = { { L"Text", L"*.txt" }, { L"Bin", L"*.bin" } };
    CHECK(IFileOpenDialog_SetFileTypes(fd, 2, specs) == S_OK, "SetFileTypes");

    IFileDialogCustomize *cust = NULL;
    CHECK(IFileOpenDialog_QueryInterface(fd, &IID_IFileDialogCustomize, (void **)&cust) == S_OK && cust, "QI Customize");
    if (cust) {
        CHECK(IFileDialogCustomize_AddPushButton(cust, 100, L"Go") == S_OK, "AddPushButton");
        CHECK(IFileDialogCustomize_AddCheckButton(cust, 101, L"Chk", FALSE) == S_OK, "AddCheckButton");
        IFileDialogCustomize_Release(cust);
    }

    HeadlessCmdEvents ev;
    memset(&ev, 0, sizeof ev);
    ev.ev_iface.lpVtbl = (IFileDialogEventsVtbl *)&g_hce_vtbl;
    ev.ctrl_iface.lpVtbl = (IFileDialogControlEventsVtbl *)&g_hcc_vtbl;
    ev.refs = 1;
    ev.dlg = fd;

    DWORD cookie = 0;
    CHECK(IFileOpenDialog_Advise(fd, &ev.ev_iface, &cookie) == S_OK, "Advise");

    /* Run headless Show(): callbacks drop external ref on fd inside handle_headless_command */
    hr = IFileOpenDialog_Show(fd, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Headless Show hr=%#lx", hr);
    CHECK(ev.btn_calls == 1 && ev.chk_calls == 1 && ev.type_calls >= 2,
          "Headless commands fired: btn=%d chk=%d type=%d", ev.btn_calls, ev.chk_calls, ev.type_calls);
    CHECK(ev.released_external == 1, "External ref was dropped inside OnButtonClicked");
    if (ev.dlg) IFileOpenDialog_Release(ev.dlg);
    CHECK(ev.refs == 1, "Event sink refcount restored: %ld", ev.refs);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", hr);

    test_dshow_ma02();
    test_splitter_ma01_dse04();
    test_comdlg_apply_properties();
    test_comdlg_headless_cmd_selfpin();

    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "TEST_H45_P0_DSH_COMDLG_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H45_P0_DSH_COMDLG_1440 OK\n");
    return 0;
}
