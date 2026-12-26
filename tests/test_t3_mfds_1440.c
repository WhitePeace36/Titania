/*
 * Tier 3 MF/DShow/RTWorkQ + Hunt-15 Media Siblings Regression Tests:
 *   - SIB-H15P4-2:  StreamByteStream::data_of & ByteStreamIStream::CopyTo spoofed vtable rejection
 *   - SIB-H15P5-3:  SelfPin across guest AppCalls in DirectShow & WMVCore (AudioRenderer::Load,
 *                   MediaStreamFilter::JoinFilterGraph, AMDirectDrawStream::SetDirectDraw,
 *                   WriterFileSink::OnHeader/OnDataUnit)
 *   - SIB-H15P5-10: FilterInfoImpl::{get_VendorInfo,get_Filename} unprobed WCHAR* & fs SEH leak
 *   - SIB-H15P5-11: Post-AppCall VirtualProtect(PAGE_NOACCESS) out-ptr poke (mfsource/quartz/wmvcore)
 *   - SIB-H15P5-15: Ctor guest AddRef SEH unwind refcount safety (rtworkq AsyncResult,
 *                   mfsource PresentationDescriptor, mfsinks Grabber)
 *   - SIB-H15P6-24: mftransform ProcessOutput audio/video & vp_sw_convert Lock S_OK+NULL Unlock/FIFO
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0314401u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION) {
        g_seh_code = code;
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define RUN_GUARDED(out_code, stmt) do { \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_seh_armed, 1); \
    if (setjmp(g_seh_jmp) == 0) { \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } \
    (out_code) = g_seh_code; \
} while (0)

/* ---- Local GUIDs & minimal COM interfaces ---- */
static const GUID T_CLSID_DSoundRender       = { 0x79376820, 0x07d0, 0x11cf, { 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAMMultiMediaStream  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_MSPID_PrimaryVideo       = { 0xa35ff56a, 0x9fda, 0x11d0, { 0x8f,0xdf,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IAMDirectDrawStream  = { 0xf4104fcf, 0x9a70, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IDirectDraw          = { 0x6c14db80, 0xa733, 0x11ce, { 0xa5,0x21,0x00,0x20,0xaf,0x0b,0xe5,0x60 } };
static const GUID T_CLSID_FilterGraph        = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IFilterInfo          = { 0x56a868ba, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_ICollection          = { 0x56a868b8, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IFilterGraph         = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMediaEventSink      = { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IWMWriter            = { 0x96406bd4, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMWriterFileSink    = { 0x96406be5, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_GUID_NULL                = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID T_CLSID_CResampler         = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3 } };
static const GUID T_CLSID_AsyncReader        = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_TtFFmpegSplitter   = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b,0x51,0x0e,0x2f,0x6a,0x77,0x42,0x01 } };
static const GUID T_IID_IAMDirectSound       = { 0x546f4260, 0xd53e, 0x11cf, { 0xb3,0xf0,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID T_IID_IMFSampleGrabberCb2  = { 0xca86aa50, 0xc46e, 0x429e, { 0xab,0x27,0x16,0xd6,0xac,0x68,0x44,0xcb } };

/* Minimal IAMMultiMediaStream / IDirectDrawMediaStream / IFilterInfo / WMVCore vtables */
typedef struct T_IAMMultiMediaStream T_IAMMultiMediaStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMMultiMediaStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMMultiMediaStream *);
    ULONG   (WINAPI *Release)(T_IAMMultiMediaStream *);
    HRESULT (WINAPI *GetInformation)(T_IAMMultiMediaStream *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetMediaStream)(T_IAMMultiMediaStream *, REFCLSID, IUnknown **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IAMMultiMediaStream *, LONG, IUnknown **);
    HRESULT (WINAPI *GetState)(T_IAMMultiMediaStream *, DWORD *);
    HRESULT (WINAPI *SetState)(T_IAMMultiMediaStream *, DWORD);
    HRESULT (WINAPI *GetTime)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *Seek)(T_IAMMultiMediaStream *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(T_IAMMultiMediaStream *, HANDLE *);
    HRESULT (WINAPI *Initialize)(T_IAMMultiMediaStream *, DWORD, DWORD, IFilterGraph *);
    HRESULT (WINAPI *GetFilterGraph)(T_IAMMultiMediaStream *, IGraphBuilder **);
    HRESULT (WINAPI *GetFilter)(T_IAMMultiMediaStream *, IBaseFilter **);
    HRESULT (WINAPI *AddMediaStream)(T_IAMMultiMediaStream *, IUnknown *, const GUID *, DWORD, IUnknown **);
} T_IAMMultiMediaStreamVtbl;
struct T_IAMMultiMediaStream { const T_IAMMultiMediaStreamVtbl *lpVtbl; };

typedef struct T_IDDMediaStream T_IDDMediaStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDDMediaStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDDMediaStream *);
    ULONG   (WINAPI *Release)(T_IDDMediaStream *);
    HRESULT (WINAPI *GetMultiMediaStream)(T_IDDMediaStream *, IUnknown **);
    HRESULT (WINAPI *GetInformation)(T_IDDMediaStream *, GUID *, DWORD *);
    HRESULT (WINAPI *SetSameFormat)(T_IDDMediaStream *, IUnknown *, DWORD);
    HRESULT (WINAPI *AllocateSample)(T_IDDMediaStream *, DWORD, IUnknown **);
    HRESULT (WINAPI *CreateSharedSample)(T_IDDMediaStream *, IUnknown *, DWORD, IUnknown **);
    HRESULT (WINAPI *SendEndOfStream)(T_IDDMediaStream *, DWORD);
    HRESULT (WINAPI *GetFormat)(T_IDDMediaStream *, void *, void *, void *, DWORD *);
    HRESULT (WINAPI *SetFormat)(T_IDDMediaStream *, const void *, void *);
    HRESULT (WINAPI *GetDirectDraw)(T_IDDMediaStream *, IUnknown **);
    HRESULT (WINAPI *SetDirectDraw)(T_IDDMediaStream *, IUnknown *);
} T_IDDMediaStreamVtbl;
struct T_IDDMediaStream { const T_IDDMediaStreamVtbl *lpVtbl; };

typedef struct T_IFilterInfo T_IFilterInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IFilterInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IFilterInfo *);
    ULONG   (WINAPI *Release)(T_IFilterInfo *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IFilterInfo *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IFilterInfo *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IFilterInfo *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IFilterInfo *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *FindPin)(T_IFilterInfo *, BSTR, IDispatch **);
    HRESULT (WINAPI *get_Name)(T_IFilterInfo *, BSTR *);
    HRESULT (WINAPI *get_VendorInfo)(T_IFilterInfo *, BSTR *);
    HRESULT (WINAPI *get_Filter)(T_IFilterInfo *, IUnknown **);
    HRESULT (WINAPI *get_Pins)(T_IFilterInfo *, IDispatch **);
    HRESULT (WINAPI *get_IsFileSource)(T_IFilterInfo *, LONG *);
    HRESULT (WINAPI *get_Filename)(T_IFilterInfo *, BSTR *);
    HRESULT (WINAPI *put_Filename)(T_IFilterInfo *, BSTR);
} T_IFilterInfoVtbl;
struct T_IFilterInfo { const T_IFilterInfoVtbl *lpVtbl; };

typedef struct T_ICollection T_ICollection;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ICollection *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ICollection *);
    ULONG   (WINAPI *Release)(T_ICollection *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ICollection *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ICollection *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ICollection *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ICollection *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Count)(T_ICollection *, LONG *);
    HRESULT (WINAPI *Item)(T_ICollection *, LONG, IUnknown **);
} T_ICollectionVtbl;
struct T_ICollection { const T_ICollectionVtbl *lpVtbl; };

typedef struct T_IMediaControl T_IMediaControl; /* unused */
typedef struct T_IFilterGraphDisp T_IFilterGraphDisp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IFilterGraphDisp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IFilterGraphDisp *);
    ULONG   (WINAPI *Release)(T_IFilterGraphDisp *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IFilterGraphDisp *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IFilterGraphDisp *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IFilterGraphDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IFilterGraphDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_FilterCollection)(T_IFilterGraphDisp *, IDispatch **);
} T_IFilterGraphDispVtbl;
struct T_IFilterGraphDisp { const T_IFilterGraphDispVtbl *lpVtbl; };
static const GUID T_IID_IMediaControl = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

typedef struct T_INSSBuffer T_INSSBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_INSSBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_INSSBuffer *);
    ULONG   (WINAPI *Release)(T_INSSBuffer *);
    HRESULT (WINAPI *GetLength)(T_INSSBuffer *, DWORD *);
    HRESULT (WINAPI *SetLength)(T_INSSBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_INSSBuffer *, DWORD *);
    HRESULT (WINAPI *GetBuffer)(T_INSSBuffer *, BYTE **);
    HRESULT (WINAPI *GetBufferAndLength)(T_INSSBuffer *, BYTE **, DWORD *);
} T_INSSBufferVtbl;
struct T_INSSBuffer { const T_INSSBufferVtbl *lpVtbl; };

typedef struct T_IWMWriterFileSink T_IWMWriterFileSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMWriterFileSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMWriterFileSink *);
    ULONG   (WINAPI *Release)(T_IWMWriterFileSink *);
    HRESULT (WINAPI *OnHeader)(T_IWMWriterFileSink *, T_INSSBuffer *);
    HRESULT (WINAPI *IsRealTime)(T_IWMWriterFileSink *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(T_IWMWriterFileSink *, DWORD, T_INSSBuffer **);
    HRESULT (WINAPI *OnDataUnit)(T_IWMWriterFileSink *, T_INSSBuffer *);
    HRESULT (WINAPI *OnEndWriting)(T_IWMWriterFileSink *);
    HRESULT (WINAPI *Open)(T_IWMWriterFileSink *, const WCHAR *);
} T_IWMWriterFileSinkVtbl;
struct T_IWMWriterFileSink { const T_IWMWriterFileSinkVtbl *lpVtbl; };

/* ==================================================================
 * 1. SIB-H15P4-2: Spoofed vtable downcast in ByteStreamIStream::CopyTo
 *    & StreamByteStream::data_of
 * ================================================================== */
typedef struct {
    IStream iface;
    void *fake_field0;
    void *fake_field1;
    void *fake_field2;
    void *fake_field3;
} SpoofStream;

typedef struct {
    IStream iface;
    volatile LONG ref;
    BYTE data[16];
    ULONG pos;
    void *protect_page;
} MemIStream;

static HRESULT WINAPI ms_qi(IStream *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISequentialStream)) {
        *o = t; IStream_AddRef(t); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IStream *t) { return (ULONG)InterlockedIncrement(&((MemIStream *)t)->ref); }
static ULONG WINAPI ms_release(IStream *t) { return (ULONG)InterlockedDecrement(&((MemIStream *)t)->ref); }
static HRESULT WINAPI ms_read(IStream *t, void *pv, ULONG cb, ULONG *rd)
{
    MemIStream *m = (MemIStream *)t;
    if (m->protect_page) { DWORD old; VirtualProtect(m->protect_page, 4096, PAGE_NOACCESS, &old); }
    ULONG avail = m->pos < sizeof(m->data) ? (ULONG)(sizeof(m->data) - m->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->data + m->pos, n);
    m->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI ms_write(IStream *t, const void *pv, ULONG cb, ULONG *wr)
{
    (void)t; (void)pv;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(IStream *t, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    MemIStream *m = (MemIStream *)t;
    LONGLONG p = origin == STREAM_SEEK_SET ? move.QuadPart : (origin == STREAM_SEEK_CUR ? (LONGLONG)m->pos + move.QuadPart : (LONGLONG)sizeof(m->data) + move.QuadPart);
    if (p < 0) p = 0;
    if (p > (LONGLONG)sizeof(m->data)) p = (LONGLONG)sizeof(m->data);
    m->pos = (ULONG)p;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_setsize(IStream *t, ULARGE_INTEGER l) { (void)t; (void)l; return S_OK; }
static HRESULT WINAPI ms_copyto(IStream *t, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)t; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(IStream *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI ms_revert(IStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI ms_lock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(IStream *t, STATSTG *st, DWORD f)
{
    MemIStream *m = (MemIStream *)t;
    (void)f;
    if (m->protect_page) { DWORD old; VirtualProtect(m->protect_page, 4096, PAGE_NOACCESS, &old); }
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(m->data);
    return S_OK;
}
static HRESULT WINAPI ms_clone(IStream *t, IStream **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek, ms_setsize,
    ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

static void test_sib_h15p4_2_and_p5_11_mfsource(void)
{
    HMODULE hmf = GetModuleHandleW(L"mfplat.dll");
    if (!hmf) hmf = LoadLibraryW(L"mfplat.dll");
    typedef HRESULT (WINAPI *bs_on_stm_t)(IStream *, IMFByteStream **);
    typedef HRESULT (WINAPI *stm_on_bs_t)(IMFByteStream *, IStream **);
    bs_on_stm_t pBsOnStm = hmf ? (bs_on_stm_t)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream") : NULL;
    stm_on_bs_t pStmOnBs = hmf ? (stm_on_bs_t)GetProcAddress(hmf, "MFCreateStreamOnMFByteStream") : NULL;
    CHECK(pBsOnStm && pStmOnBs, "mfplat stream wrapper exports");
    if (!pBsOnStm || !pStmOnBs) return;
    MemIStream backing = { { &g_ms_vtbl }, 1, "0123456789abcdef", 0, NULL };
    IMFByteStream *bs = NULL;
    IStream *stm = NULL;
    HRESULT hr = pBsOnStm(&backing.iface, &bs);
    CHECK(hr == S_OK && bs != NULL, "MFCreateMFByteStreamOnStream hr=%#lx", (unsigned long)hr);
    if (!bs) return;
    hr = pStmOnBs(bs, &stm);
    CHECK(hr == S_OK && stm != NULL, "MFCreateStreamOnMFByteStream hr=%#lx", (unsigned long)hr);
    if (stm) {
        /* SIB-H15P4-2: Forge an IStream copying ByteStreamIStream's vtable with an unmapped bs_ pointer */
        SpoofStream spoof;
        spoof.iface.lpVtbl = stm->lpVtbl;
        spoof.fake_field0 = (void *)(uintptr_t)0x11110000u;
        spoof.fake_field1 = (void *)(uintptr_t)0x11110000u;
        spoof.fake_field2 = (void *)(uintptr_t)0x11110000u;
        spoof.fake_field3 = (void *)(uintptr_t)0x11110000u;
        ULARGE_INTEGER cb = { .QuadPart = 4 }, rd = { .QuadPart = 0 }, wr = { .QuadPart = 0 };
        DWORD code = 0;
        RUN_GUARDED(code, hr = IStream_CopyTo(stm, &spoof.iface, cb, &rd, &wr));
        CHECK(code == 0, "SIB-H15P4-2: CopyTo with spoofed ByteStreamIStream vtable must not fault (code=%#lx)", (unsigned long)code);
        CHECK(FAILED(hr), "SIB-H15P4-2: CopyTo with spoofed vtable must fail (hr=%#lx)", (unsigned long)hr);
        IStream_Release(stm);
    }

    /* SIB-H15P5-11: StreamByteStream::GetCapabilities / Read with out-ptr protected mid-AppCall */
    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page");
    if (page) {
        DWORD old = 0, code = 0;
        backing.protect_page = page;
        RUN_GUARDED(code, hr = IMFByteStream_GetCapabilities(bs, (DWORD *)page));
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        CHECK(code == 0 && hr == E_POINTER, "SIB-H15P5-11: StreamByteStream::GetCapabilities poke fail hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);

        BYTE rbuf[8] = { 0 };
        backing.pos = 0;
        RUN_GUARDED(code, hr = IMFByteStream_Read(bs, rbuf, 4, (ULONG *)page));
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        CHECK(code == 0 && hr == E_POINTER, "SIB-H15P5-11: StreamByteStream::Read poke fail hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
        backing.protect_page = NULL;
        VirtualFree(page, 0, MEM_RELEASE);
    }
    IMFByteStream_Release(bs);
    CHECK(backing.ref == 1, "backing MemIStream ref balanced (%ld)", (long)backing.ref);
}

/* ==================================================================
 * 2. SIB-H15P5-3: Re-entrant self-release during guest AppCall
 * ================================================================== */
typedef struct {
    IPropertyBag iface;
    volatile LONG ref;
    IUnknown *target;
} DropBag;
static HRESULT WINAPI db_qi(IPropertyBag *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyBag)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI db_addref(IPropertyBag *t) { return (ULONG)InterlockedIncrement(&((DropBag *)t)->ref); }
static ULONG WINAPI db_release(IPropertyBag *t) { return (ULONG)InterlockedDecrement(&((DropBag *)t)->ref); }
static HRESULT WINAPI db_read(IPropertyBag *t, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{
    DropBag *b = (DropBag *)t;
    (void)name; (void)log;
    if (b->target) {
        IUnknown *u = b->target;
        b->target = NULL;
        IUnknown_Release(u);   /* drops caller's last ref to AudioRenderer! */
    }
    v->vt = VT_BSTR;
    v->bstrVal = SysAllocString(L"{00000000-0000-0000-0000-000000000000}");
    return S_OK;
}
static HRESULT WINAPI db_write(IPropertyBag *t, LPCOLESTR n, VARIANT *v) { (void)t; (void)n; (void)v; return S_OK; }
static IPropertyBagVtbl g_db_vtbl = { db_qi, db_addref, db_release, db_read, db_write };

typedef struct {
    IUnknown iface;
    volatile LONG ref;
    IUnknown *target;
    int mode; /* 0 = JoinFilterGraph, 1 = SetDirectDraw */
} DropUnk;
static HRESULT WINAPI du_qi(IUnknown *t, REFIID r, void **o)
{
    DropUnk *d = (DropUnk *)t;
    (void)r;
    if (d->target) {
        IUnknown *u = d->target;
        d->target = NULL;
        IUnknown_Release(u);
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((DropUnk *)t)->ref); }
static ULONG WINAPI du_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((DropUnk *)t)->ref); }
static IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };

typedef struct {
    T_INSSBuffer iface;
    volatile LONG ref;
    IUnknown *target;
    BYTE buf[16];
} DropNssBuf;
static HRESULT WINAPI dn_qi(T_INSSBuffer *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG WINAPI dn_addref(T_INSSBuffer *t) { return (ULONG)InterlockedIncrement(&((DropNssBuf *)t)->ref); }
static ULONG WINAPI dn_release(T_INSSBuffer *t) { return (ULONG)InterlockedDecrement(&((DropNssBuf *)t)->ref); }
static HRESULT WINAPI dn_getlen(T_INSSBuffer *t, DWORD *l) { (void)t; *l = 16; return S_OK; }
static HRESULT WINAPI dn_setlen(T_INSSBuffer *t, DWORD l) { (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dn_getmax(T_INSSBuffer *t, DWORD *l) { (void)t; *l = 16; return S_OK; }
static HRESULT WINAPI dn_getbuf(T_INSSBuffer *t, BYTE **b) { *b = ((DropNssBuf *)t)->buf; return S_OK; }
static HRESULT WINAPI dn_getbuflen(T_INSSBuffer *t, BYTE **b, DWORD *l)
{
    DropNssBuf *d = (DropNssBuf *)t;
    if (d->target) {
        IUnknown *u = d->target;
        d->target = NULL;
        IUnknown_Release(u);
    }
    *b = d->buf;
    *l = sizeof(d->buf);
    return S_OK;
}
static const T_INSSBufferVtbl g_dn_vtbl = { dn_qi, dn_addref, dn_release, dn_getlen, dn_setlen, dn_getmax, dn_getbuf, dn_getbuflen };

static void test_sib_h15p5_3_selfpin(void)
{
    /* 2A. AudioRenderer::PersistPropBagTearOff::Load self-release */
    IPersistPropertyBag *ppb = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistPropertyBag, (void **)&ppb);
    CHECK(hr == S_OK && ppb != NULL, "CoCreateInstance DSoundRender IPersistPropertyBag hr=%#lx", (unsigned long)hr);
    if (ppb) {
        DropBag bag = { { &g_db_vtbl }, 1, (IUnknown *)ppb };
        DWORD code = 0;
        RUN_GUARDED(code, hr = IPersistPropertyBag_Load(ppb, &bag.iface, NULL));
        CHECK(code == 0 && hr == S_OK && bag.target == NULL, "SIB-H15P5-3: AudioRenderer::Load self-pin hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
    }

    /* 2B. AMDirectDrawStreamImpl::SetDirectDraw self-release */
    T_IAMMultiMediaStream *mm = NULL;
    hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&mm);
    if (hr == S_OK && mm) {
        IUnknown *vs = NULL;
        if (mm->lpVtbl->Initialize(mm, 0, 0, NULL) == S_OK &&
            mm->lpVtbl->AddMediaStream(mm, NULL, &T_MSPID_PrimaryVideo, 0, &vs) == S_OK && vs) {
            T_IDDMediaStream *dds = NULL;
            if (IUnknown_QueryInterface(vs, &T_IID_IAMDirectDrawStream, (void **)&dds) == S_OK && dds) {
                IUnknown_Release(vs); vs = NULL;
                /* Drop mm too? mm holds vs; instead test WriterFileSink & MediaStreamFilter where target ref reaches 0 */
                DropUnk du = { { &g_du_vtbl }, 1, (IUnknown *)dds, 1 };
                DWORD code = 0;
                RUN_GUARDED(code, hr = dds->lpVtbl->SetDirectDraw(dds, &du.iface));
                CHECK(code == 0 && hr == E_NOINTERFACE && du.target == NULL, "SIB-H15P5-3: SetDirectDraw self-pin hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
            }
            if (vs) IUnknown_Release(vs);
        }
        mm->lpVtbl->Release(mm);
    }

    /* 2C. WMVCore WriterFileSink::OnHeader & OnDataUnit self-release */
    HMODULE hwm = LoadLibraryW(L"wmvcore.dll");
    if (hwm) {
        typedef HRESULT (WINAPI *cwf_t)(T_IWMWriterFileSink **);
        cwf_t pCreateFileSink = (cwf_t)GetProcAddress(hwm, "WMCreateWriterFileSink");
        if (pCreateFileSink) {
            T_IWMWriterFileSink *fs = NULL;
            if (pCreateFileSink(&fs) == S_OK && fs) {
                DropNssBuf buf = { { &g_dn_vtbl }, 1, (IUnknown *)fs, { 1, 2, 3, 4 } };
                DWORD code = 0;
                RUN_GUARDED(code, hr = fs->lpVtbl->OnHeader(fs, &buf.iface));
                CHECK(code == 0 && hr == S_OK && buf.target == NULL, "SIB-H15P5-3: WriterFileSink::OnHeader self-pin hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
            }
            fs = NULL;
            if (pCreateFileSink(&fs) == S_OK && fs) {
                DropNssBuf buf = { { &g_dn_vtbl }, 1, (IUnknown *)fs, { 5, 6, 7, 8 } };
                DWORD code = 0;
                RUN_GUARDED(code, hr = fs->lpVtbl->OnDataUnit(fs, &buf.iface));
                CHECK(code == 0 && hr == S_OK && buf.target == NULL, "SIB-H15P5-3: WriterFileSink::OnDataUnit self-pin hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
            }
        }
    }
}

/* ==================================================================
 * 3. SIB-H15P5-10 & SIB-H15P5-11 (quartz): FilterInfoImpl
 * ================================================================== */
typedef struct {
    IBaseFilter filter;
    IFileSourceFilter fsrc;
    volatile LONG ref;
    int bad_vendor;
    int bad_filename;
    int raise_curfile;
    void *protect_page;
} BadInfoFilter;

static HRESULT WINAPI bf_qi(IBaseFilter *t, REFIID r, void **o)
{
    BadInfoFilter *f = (BadInfoFilter *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IMediaFilter) || IsEqualIID(r, &IID_IBaseFilter)) {
        *o = &f->filter; InterlockedIncrement(&f->ref); return S_OK;
    }
    if (IsEqualIID(r, &IID_IFileSourceFilter)) {
        *o = &f->fsrc; InterlockedIncrement(&f->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bf_addref(IBaseFilter *t) { return (ULONG)InterlockedIncrement(&((BadInfoFilter *)t)->ref); }
static ULONG WINAPI bf_release(IBaseFilter *t) { return (ULONG)InterlockedDecrement(&((BadInfoFilter *)t)->ref); }
static HRESULT WINAPI bf_getclsid(IBaseFilter *t, CLSID *c) { (void)t; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI bf_stop(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI bf_pause(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI bf_run(IBaseFilter *t, REFERENCE_TIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI bf_getstate(IBaseFilter *t, DWORD ms, FILTER_STATE *s) { (void)t; (void)ms; *s = State_Stopped; return S_OK; }
static HRESULT WINAPI bf_setsync(IBaseFilter *t, IReferenceClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI bf_getsync(IBaseFilter *t, IReferenceClock **c) { (void)t; *c = NULL; return S_OK; }
static HRESULT WINAPI bf_enumpins(IBaseFilter *t, IEnumPins **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI bf_findpin(IBaseFilter *t, LPCWSTR id, IPin **p) { (void)t; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI bf_qfi(IBaseFilter *t, FILTER_INFO *fi)
{
    (void)t;
    memset(fi, 0, sizeof(*fi));
    lstrcpyW(fi->achName, L"BadInfo");
    return S_OK;
}
static HRESULT WINAPI bf_join(IBaseFilter *t, IFilterGraph *g, LPCWSTR n) { (void)t; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI bf_qvi(IBaseFilter *t, LPWSTR *v)
{
    BadInfoFilter *f = (BadInfoFilter *)t;
    if (f->protect_page) { DWORD old; VirtualProtect(f->protect_page, 4096, PAGE_NOACCESS, &old); }
    if (f->bad_vendor) { *v = (LPWSTR)(uintptr_t)0x00001234u; return S_OK; }
    *v = (LPWSTR)CoTaskMemAlloc(16);
    if (*v) lstrcpyW(*v, L"Vendor");
    return S_OK;
}
static IBaseFilterVtbl g_bf_vtbl = {
    bf_qi, bf_addref, bf_release, bf_getclsid, bf_stop, bf_pause, bf_run,
    bf_getstate, bf_setsync, bf_getsync, bf_enumpins, bf_findpin, bf_qfi, bf_join, bf_qvi
};

static BadInfoFilter *bf_from_fsrc(IFileSourceFilter *t)
{
    return (BadInfoFilter *)((BYTE *)t - offsetof(BadInfoFilter, fsrc));
}
static HRESULT WINAPI bfs_qi(IFileSourceFilter *t, REFIID r, void **o) { return bf_qi(&bf_from_fsrc(t)->filter, r, o); }
static ULONG WINAPI bfs_addref(IFileSourceFilter *t) { return bf_addref(&bf_from_fsrc(t)->filter); }
static ULONG WINAPI bfs_release(IFileSourceFilter *t) { return bf_release(&bf_from_fsrc(t)->filter); }
static HRESULT WINAPI bfs_load(IFileSourceFilter *t, LPCOLESTR fn, const AM_MEDIA_TYPE *mt) { (void)t; (void)fn; (void)mt; return S_OK; }
static HRESULT WINAPI bfs_getcur(IFileSourceFilter *t, LPOLESTR *fn, AM_MEDIA_TYPE *mt)
{
    BadInfoFilter *f = bf_from_fsrc(t);
    (void)mt;
    if (f->raise_curfile) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (f->protect_page) { DWORD old; VirtualProtect(f->protect_page, 4096, PAGE_NOACCESS, &old); }
    if (f->bad_filename) { *fn = (LPOLESTR)(uintptr_t)0x00001234u; return S_OK; }
    *fn = (LPOLESTR)CoTaskMemAlloc(16);
    if (*fn) lstrcpyW(*fn, L"a.wav");
    return S_OK;
}
static IFileSourceFilterVtbl g_bfs_vtbl = { bfs_qi, bfs_addref, bfs_release, bfs_load, bfs_getcur };

static void test_sib_h15p5_10_quartz_filterinfo(void)
{
    IFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "Create FilterGraph hr=%#lx", (unsigned long)hr);
    if (!fg) return;

    BadInfoFilter bf = { { &g_bf_vtbl }, { &g_bfs_vtbl }, 1, 0, 0, 0, NULL };
    hr = IFilterGraph_AddFilter(fg, &bf.filter, L"BadInfo");
    CHECK(hr == S_OK, "AddFilter hr=%#lx", (unsigned long)hr);

    /* Query IMediaControl -> get_FilterCollection -> ICollection::Item(0) -> IFilterInfo */
    IMediaControl *mc = NULL;
    hr = IFilterGraph_QueryInterface(fg, &T_IID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "QI IMediaControl on FilterGraph hr=%#lx", (unsigned long)hr);
    if (mc) {
        IDispatch *col_disp = NULL;
        hr = IMediaControl_get_FilterCollection(mc, &col_disp);
        CHECK(hr == S_OK && col_disp != NULL, "get_FilterCollection hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && col_disp) {
            T_ICollection *col = NULL;
            hr = IDispatch_QueryInterface(col_disp, &T_IID_ICollection, (void **)&col);
            if (hr == S_OK && col) {
                IUnknown *item = NULL;
                hr = col->lpVtbl->Item(col, 0, &item);
                if (hr == S_OK && item) {
                    T_IFilterInfo *fi = NULL;
                    hr = IUnknown_QueryInterface(item, &T_IID_IFilterInfo, (void **)&fi);
                    CHECK(hr == S_OK && fi != NULL, "QI IFilterInfo hr=%#lx", (unsigned long)hr);
                    if (fi) {
                        BSTR b = NULL;
                        DWORD code = 0;
                        /* 3A. Unprobed WCHAR* from QueryVendorInfo */
                        bf.bad_vendor = 1;
                        RUN_GUARDED(code, hr = fi->lpVtbl->get_VendorInfo(fi, &b));
                        bf.bad_vendor = 0;
                        CHECK(code == 0 && FAILED(hr), "SIB-H15P5-10: get_VendorInfo bad ptr hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
                        if (b) { SysFreeString(b); b = NULL; }

                        /* 3B. Unprobed WCHAR* from GetCurFile */
                        bf.bad_filename = 1;
                        RUN_GUARDED(code, hr = fi->lpVtbl->get_Filename(fi, &b));
                        bf.bad_filename = 0;
                        CHECK(code == 0 && FAILED(hr), "SIB-H15P5-10: get_Filename bad ptr hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
                        if (b) { SysFreeString(b); b = NULL; }

                        /* 3C. SEH unwind inside GetCurFile must not leak fs ref */
                        LONG ref_before = bf.ref;
                        bf.raise_curfile = 1;
                        RUN_GUARDED(code, hr = fi->lpVtbl->get_Filename(fi, &b));
                        bf.raise_curfile = 0;
                        CHECK(code == TEST_SEH_CODE, "SIB-H15P5-10: get_Filename SEH caught (code=%#lx)", (unsigned long)code);
                        CHECK(bf.ref == ref_before, "SIB-H15P5-10: get_Filename SEH must not leak fs ref (%ld != %ld)", (long)bf.ref, (long)ref_before);

                        /* 3D. Post-AppCall PAGE_NOACCESS on *out in get_VendorInfo & get_Filename */
                        void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                        if (page) {
                            DWORD old = 0;
                            bf.protect_page = page;
                            RUN_GUARDED(code, hr = fi->lpVtbl->get_VendorInfo(fi, (BSTR *)page));
                            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                            CHECK(code == 0 && hr == E_POINTER, "SIB-H15P5-10/11: get_VendorInfo poke fail hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);

                            RUN_GUARDED(code, hr = fi->lpVtbl->get_Filename(fi, (BSTR *)page));
                            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                            CHECK(code == 0 && hr == E_POINTER, "SIB-H15P5-10/11: get_Filename poke fail hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
                            bf.protect_page = NULL;
                            VirtualFree(page, 0, MEM_RELEASE);
                        }
                        fi->lpVtbl->Release(fi);
                    }
                    IUnknown_Release(item);
                }
                col->lpVtbl->Release(col);
            }
            IDispatch_Release(col_disp);
        }
        IMediaControl_Release(mc);
    }
    IFilterGraph_RemoveFilter(fg, &bf.filter);
    IFilterGraph_Release(fg);
    CHECK(bf.ref == 1, "BadInfoFilter ref balanced (%ld)", (long)bf.ref);
}

/* ==================================================================
 * 4. SIB-H15P5-15: Ctor guest AddRef SEH unwind leak (rtworkq & mfsource)
 * ================================================================== */
typedef struct {
    IUnknown iface;
    volatile LONG ref;
    int raise_addref;
} SehUnk;
static HRESULT WINAPI su_qi(IUnknown *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = t; IUnknown_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(IUnknown *t)
{
    SehUnk *s = (SehUnk *)t;
    if (s->raise_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->ref);
}
static ULONG WINAPI su_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((SehUnk *)t)->ref); }
static IUnknownVtbl g_su_vtbl = { su_qi, su_addref, su_release };

static void test_sib_h15p5_15_ctor_addref_seh(void)
{
    /* 4A. MFCreateAsyncResult (rtworkq AsyncResult): 1st obj retained, 2nd state AddRef raises -> 1st obj must NOT leak */
    SehUnk obj = { { &g_su_vtbl }, 1, 0 };
    SehUnk st  = { { &g_su_vtbl }, 1, 1 };
    IMFAsyncResult *ar = NULL;
    DWORD code = 0;
    HRESULT hr = S_OK;
    RUN_GUARDED(code, hr = MFCreateAsyncResult(&obj.iface, NULL, &st.iface, &ar));
    CHECK(code == TEST_SEH_CODE, "SIB-H15P5-15: MFCreateAsyncResult SEH caught (code=%#lx)", (unsigned long)code);
    CHECK(obj.ref == 1, "SIB-H15P5-15: AsyncResult ctor SEH must not leak obj ref (%ld)", (long)obj.ref);

    /* 4B. MFCreatePresentationDescriptor: 1st sd retained, 2nd sd AddRef raises -> 1st sd must NOT leak */
    SehUnk sd0 = { { &g_su_vtbl }, 1, 0 };
    SehUnk sd1 = { { &g_su_vtbl }, 1, 1 };
    IMFStreamDescriptor *sds[2] = { (IMFStreamDescriptor *)&sd0.iface, (IMFStreamDescriptor *)&sd1.iface };
    IMFPresentationDescriptor *pd = NULL;
    RUN_GUARDED(code, hr = MFCreatePresentationDescriptor(2, sds, &pd));
    CHECK(code == TEST_SEH_CODE, "SIB-H15P5-15: MFCreatePresentationDescriptor SEH caught (code=%#lx)", (unsigned long)code);
    CHECK(sd0.ref == 1, "SIB-H15P5-15: PresentationDescriptor ctor SEH must not leak sd0 ref (%ld)", (long)sd0.ref);
    (void)hr;
}

/* ==================================================================
 * 5. SIB-H15P6-24: mftransform ProcessOutput Lock returns S_OK + NULL
 *    must still Unlock() and must NOT lose audio FIFO samples
 * ================================================================== */
typedef struct {
    IMFMediaBuffer iface;
    volatile LONG ref;
    volatile LONG locks;
    DWORD max_len;
    DWORD cur_len;
} NullLockBuf;
static HRESULT WINAPI nl_qi(IMFMediaBuffer *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) { *o = t; IMFMediaBuffer_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nl_addref(IMFMediaBuffer *t) { return (ULONG)InterlockedIncrement(&((NullLockBuf *)t)->ref); }
static ULONG WINAPI nl_release(IMFMediaBuffer *t) { return (ULONG)InterlockedDecrement(&((NullLockBuf *)t)->ref); }
static HRESULT WINAPI nl_lock(IMFMediaBuffer *t, BYTE **pp, DWORD *mx, DWORD *cur)
{
    NullLockBuf *b = (NullLockBuf *)t;
    InterlockedIncrement(&b->locks);
    if (pp) *pp = NULL;
    if (mx) *mx = b->max_len;
    if (cur) *cur = b->cur_len;
    return S_OK;
}
static HRESULT WINAPI nl_unlock(IMFMediaBuffer *t)
{
    InterlockedDecrement(&((NullLockBuf *)t)->locks);
    return S_OK;
}
static HRESULT WINAPI nl_getcur(IMFMediaBuffer *t, DWORD *l) { *l = ((NullLockBuf *)t)->cur_len; return S_OK; }
static HRESULT WINAPI nl_setcur(IMFMediaBuffer *t, DWORD l) { ((NullLockBuf *)t)->cur_len = l; return S_OK; }
static HRESULT WINAPI nl_getmax(IMFMediaBuffer *t, DWORD *l) { *l = ((NullLockBuf *)t)->max_len; return S_OK; }
static IMFMediaBufferVtbl g_nl_vtbl = { nl_qi, nl_addref, nl_release, nl_lock, nl_unlock, nl_getcur, nl_setcur, nl_getmax };

static void test_sib_h15p6_24_mft_null_lock(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CResampler, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance CResampler hr=%#lx", (unsigned long)hr);
    if (!mft) return;

    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);
    CHECK(IMFTransform_SetInputType(mft, 0, mt, 0) == S_OK, "Resampler SetInputType");
    CHECK(IMFTransform_SetOutputType(mft, 0, mt, 0) == S_OK, "Resampler SetOutputType");
    IMFMediaType_Release(mt);

    /* Feed 256 bytes of known PCM data into resampler */
    IMFSample *in_s = NULL;
    IMFMediaBuffer *in_b = NULL;
    MFCreateSample(&in_s);
    MFCreateMemoryBuffer(256, &in_b);
    BYTE *p = NULL;
    if (IMFMediaBuffer_Lock(in_b, &p, NULL, NULL) == S_OK && p) {
        memset(p, 0x5A, 256);
        IMFMediaBuffer_Unlock(in_b);
    }
    IMFMediaBuffer_SetCurrentLength(in_b, 256);
    IMFSample_AddBuffer(in_s, in_b);
    IMFSample_SetSampleTime(in_s, 0);
    CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == S_OK, "Resampler ProcessInput");
    IMFMediaBuffer_Release(in_b);
    IMFSample_Release(in_s);

    /* Call ProcessOutput with NullLockBuf (Lock returns S_OK + NULL) -> must fail E_POINTER, Unlock, AND preserve FIFO! */
    NullLockBuf nlb = { { &g_nl_vtbl }, 1, 0, 4096, 0 };
    IMFSample *bad_out = NULL;
    MFCreateSample(&bad_out);
    IMFSample_AddBuffer(bad_out, &nlb.iface);
    MFT_OUTPUT_DATA_BUFFER odb = { 0, bad_out, 0, NULL };
    DWORD st = 0, code = 0;
    RUN_GUARDED(code, hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st));
    CHECK(code == 0 && hr == E_POINTER, "SIB-H15P6-24: audio ProcessOutput NULL dp hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
    CHECK(nlb.locks == 0, "SIB-H15P6-24: NullLockBuf lock count must be 0 (%ld)", (long)nlb.locks);
    IMFSample_Release(bad_out);

    /* Now call ProcessOutput with a REAL buffer -> FIFO data must still be present (not lost)! */
    IMFSample *good_out = NULL;
    IMFMediaBuffer *good_b = NULL;
    MFCreateSample(&good_out);
    MFCreateMemoryBuffer(4096, &good_b);
    IMFSample_AddBuffer(good_out, good_b);
    odb.pSample = good_out;
    odb.dwStatus = 0;
    odb.pEvents = NULL;
    hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
    DWORD got_len = 0;
    IMFMediaBuffer_GetCurrentLength(good_b, &got_len);
    CHECK(hr == S_OK && got_len == 256, "SIB-H15P6-24: audio FIFO preserved after NULL dp failure (hr=%#lx len=%lu)", (unsigned long)hr, (unsigned long)got_len);
    IMFMediaBuffer_Release(good_b);
    IMFSample_Release(good_out);
    IMFTransform_Release(mft);
}

/* ==================================================================
 * 6. Review follow-up pins:
 *    - create_grabber ActivateObject SEH unwind (no type/cb ref leak)
 *    - SplitFilter::Run self_pin across Commit() re-entrant Release
 *    - IAMDirectSound GetDirectSoundInterface/GetSecondaryBufferInterface
 * ================================================================== */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    volatile LONG ref;
    int raise_qi_cb2;
} SehGrabCb;
static HRESULT WINAPI sgc_qi(IMFSampleGrabberSinkCallback *t, REFIID r, void **o)
{
    SehGrabCb *c = (SehGrabCb *)t;
    if (c->raise_qi_cb2 && IsEqualIID(r, &T_IID_IMFSampleGrabberCb2))
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClockStateSink) ||
        IsEqualIID(r, &IID_IMFSampleGrabberSinkCallback)) {
        *o = t; InterlockedIncrement(&c->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sgc_addref(IMFSampleGrabberSinkCallback *t) { return (ULONG)InterlockedIncrement(&((SehGrabCb *)t)->ref); }
static ULONG WINAPI sgc_release(IMFSampleGrabberSinkCallback *t) { return (ULONG)InterlockedDecrement(&((SehGrabCb *)t)->ref); }
static HRESULT WINAPI sgc_cs1(IMFSampleGrabberSinkCallback *t, MFTIME a, LONGLONG b) { (void)t; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI sgc_cs2(IMFSampleGrabberSinkCallback *t, MFTIME a) { (void)t; (void)a; return S_OK; }
static HRESULT WINAPI sgc_cs3(IMFSampleGrabberSinkCallback *t, MFTIME a, float b) { (void)t; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI sgc_setclk(IMFSampleGrabberSinkCallback *t, IMFPresentationClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI sgc_proc(IMFSampleGrabberSinkCallback *t, REFGUID g, DWORD f, LONGLONG ts, LONGLONG d, const BYTE *b, DWORD sz)
{ (void)t; (void)g; (void)f; (void)ts; (void)d; (void)b; (void)sz; return S_OK; }
static HRESULT WINAPI sgc_shut(IMFSampleGrabberSinkCallback *t) { (void)t; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_sgc_vtbl = {
    sgc_qi, sgc_addref, sgc_release, sgc_cs1, sgc_cs2, sgc_cs2, sgc_cs2, sgc_cs3, sgc_setclk, sgc_proc, sgc_shut
};

typedef struct {
    IMemAllocator alloc;
    IPin pin;
    IMemInputPin mip;
    volatile LONG ref;
    IBaseFilter *drop_target;
} DropCommitPin;

static DropCommitPin *dcp_from_pin(IPin *p) { return (DropCommitPin *)((BYTE *)p - offsetof(DropCommitPin, pin)); }
static DropCommitPin *dcp_from_mip(IMemInputPin *m) { return (DropCommitPin *)((BYTE *)m - offsetof(DropCommitPin, mip)); }

static HRESULT WINAPI dcp_a_qi(IMemAllocator *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMemAllocator)) { *o = t; InterlockedIncrement(&((DropCommitPin *)t)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcp_a_addref(IMemAllocator *t) { return (ULONG)InterlockedIncrement(&((DropCommitPin *)t)->ref); }
static ULONG WINAPI dcp_a_release(IMemAllocator *t) { return (ULONG)InterlockedDecrement(&((DropCommitPin *)t)->ref); }
static HRESULT WINAPI dcp_a_setprop(IMemAllocator *t, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{ (void)t; if (act && req) *act = *req; return S_OK; }
static HRESULT WINAPI dcp_a_getprop(IMemAllocator *t, ALLOCATOR_PROPERTIES *p) { (void)t; if (p) memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI dcp_a_commit(IMemAllocator *t)
{
    DropCommitPin *d = (DropCommitPin *)t;
    if (d->drop_target) {
        IBaseFilter *f = d->drop_target;
        d->drop_target = NULL;
        IBaseFilter_Release(f);   /* drops caller's last ref to Splitter during Splitter::Run -> Pause -> Commit! */
    }
    return E_FAIL;
}
static HRESULT WINAPI dcp_a_decommit(IMemAllocator *t) { (void)t; return S_OK; }
static HRESULT WINAPI dcp_a_getbuf(IMemAllocator *t, IMediaSample **s, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{ (void)t; (void)s; (void)a; (void)b; (void)f; return E_FAIL; }
static HRESULT WINAPI dcp_a_relbuf(IMemAllocator *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }
static IMemAllocatorVtbl g_dcp_alloc_vtbl = {
    dcp_a_qi, dcp_a_addref, dcp_a_release, dcp_a_setprop, dcp_a_getprop, dcp_a_commit, dcp_a_decommit, dcp_a_getbuf, dcp_a_relbuf
};

static HRESULT WINAPI dcp_p_qi(IPin *t, REFIID r, void **o)
{
    DropCommitPin *d = dcp_from_pin(t);
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = &d->pin; InterlockedIncrement(&d->ref); return S_OK; }
    if (IsEqualIID(r, &IID_IMemInputPin)) { *o = &d->mip; InterlockedIncrement(&d->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcp_p_addref(IPin *t) { return (ULONG)InterlockedIncrement(&dcp_from_pin(t)->ref); }
static ULONG WINAPI dcp_p_release(IPin *t) { return (ULONG)InterlockedDecrement(&dcp_from_pin(t)->ref); }
static HRESULT WINAPI dcp_p_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dcp_p_rconn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI dcp_p_disc(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dcp_p_cto(IPin *t, IPin **p) { (void)t; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dcp_p_cmt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dcp_p_qinfo(IPin *t, PIN_INFO *i) { (void)t; memset(i, 0, sizeof(*i)); i->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI dcp_p_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI dcp_p_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dcp_p_qa(IPin *t, const AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI dcp_p_emt(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dcp_p_qic(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dcp_p_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dcp_p_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dcp_p_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dcp_p_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_dcp_pin_vtbl = {
    dcp_p_qi, dcp_p_addref, dcp_p_release, dcp_p_conn, dcp_p_rconn, dcp_p_disc, dcp_p_cto,
    dcp_p_cmt, dcp_p_qinfo, dcp_p_qdir, dcp_p_qid, dcp_p_qa, dcp_p_emt, dcp_p_qic,
    dcp_p_eos, dcp_p_bf, dcp_p_ef, dcp_p_ns
};

static HRESULT WINAPI dcp_m_qi(IMemInputPin *t, REFIID r, void **o) { return dcp_p_qi(&dcp_from_mip(t)->pin, r, o); }
static ULONG WINAPI dcp_m_addref(IMemInputPin *t) { return (ULONG)InterlockedIncrement(&dcp_from_mip(t)->ref); }
static ULONG WINAPI dcp_m_release(IMemInputPin *t) { return (ULONG)InterlockedDecrement(&dcp_from_mip(t)->ref); }
static HRESULT WINAPI dcp_m_geta(IMemInputPin *t, IMemAllocator **a)
{
    DropCommitPin *d = dcp_from_mip(t);
    *a = &d->alloc;
    InterlockedIncrement(&d->ref);
    return S_OK;
}
static HRESULT WINAPI dcp_m_notifa(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI dcp_m_getreq(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; if (p) memset(p, 0, sizeof(*p)); return E_NOTIMPL; }
static HRESULT WINAPI dcp_m_recv(IMemInputPin *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI dcp_m_recvm(IMemInputPin *t, IMediaSample **s, LONG n, LONG *p) { (void)t; (void)s; (void)n; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI dcp_m_rblock(IMemInputPin *t) { (void)t; return S_FALSE; }
static IMemInputPinVtbl g_dcp_mip_vtbl = {
    dcp_m_qi, dcp_m_addref, dcp_m_release, dcp_m_geta, dcp_m_notifa, dcp_m_getreq, dcp_m_recv, dcp_m_recvm, dcp_m_rblock
};

typedef struct T_IAMDirectSound T_IAMDirectSound;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMDirectSound *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMDirectSound *);
    ULONG   (WINAPI *Release)(T_IAMDirectSound *);
    HRESULT (WINAPI *GetDirectSoundInterface)(T_IAMDirectSound *, void **);
    HRESULT (WINAPI *GetPrimaryBufferInterface)(T_IAMDirectSound *, void **);
    HRESULT (WINAPI *GetSecondaryBufferInterface)(T_IAMDirectSound *, void **);
    HRESULT (WINAPI *ReleaseDirectSoundInterface)(T_IAMDirectSound *, void *);
    HRESULT (WINAPI *ReleasePrimaryBufferInterface)(T_IAMDirectSound *, void *);
    HRESULT (WINAPI *ReleaseSecondaryBufferInterface)(T_IAMDirectSound *, void *);
} T_IAMDirectSoundVtbl;
struct T_IAMDirectSound { const T_IAMDirectSoundVtbl *lpVtbl; };

static const GUID T_IID_IWMSyncReader2 = { 0xfaed3d21, 0x1b6b, 0x4af7, { 0x8c, 0xb6, 0x3e, 0x18, 0x9b, 0xbc, 0x18, 0x7b } };

typedef struct T_IWMAllocEx T_IWMAllocEx;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMAllocEx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMAllocEx *);
    ULONG   (WINAPI *Release)(T_IWMAllocEx *);
    HRESULT (WINAPI *AllocateForStreamEx)(T_IWMAllocEx *, WORD, DWORD, void **, DWORD, ULONGLONG, ULONGLONG, void *);
    HRESULT (WINAPI *AllocateForOutputEx)(T_IWMAllocEx *, DWORD, DWORD, void **, DWORD, ULONGLONG, ULONGLONG, void *);
} T_IWMAllocExVtbl;
struct T_IWMAllocEx { const T_IWMAllocExVtbl *lpVtbl; volatile LONG ref; };

static HRESULT WINAPI wm_a_qi(T_IWMAllocEx *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = t; InterlockedIncrement(&t->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wm_a_addref(T_IWMAllocEx *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI wm_a_release(T_IWMAllocEx *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static HRESULT WINAPI wm_a_stream(T_IWMAllocEx *t, WORD s, DWORD sz, void **b, DWORD f, ULONGLONG ts, ULONGLONG d, void *c)
{ (void)t; (void)s; (void)sz; (void)b; (void)f; (void)ts; (void)d; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI wm_a_out(T_IWMAllocEx *t, DWORD o, DWORD sz, void **b, DWORD f, ULONGLONG ts, ULONGLONG d, void *c)
{ (void)t; (void)o; (void)sz; (void)b; (void)f; (void)ts; (void)d; (void)c; return E_NOTIMPL; }
static const T_IWMAllocExVtbl g_wm_alloc_vtbl = { wm_a_qi, wm_a_addref, wm_a_release, wm_a_stream, wm_a_out };

typedef struct T_IWMSyncReader2 T_IWMSyncReader2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMSyncReader2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMSyncReader2 *);
    ULONG   (WINAPI *Release)(T_IWMSyncReader2 *);
    HRESULT (WINAPI *Open)(T_IWMSyncReader2 *, const WCHAR *);
    HRESULT (WINAPI *Close)(T_IWMSyncReader2 *);
    void   *pad1[2]; /* SetRange, SetRangeByFrame */
    HRESULT (WINAPI *GetNextSample)(T_IWMSyncReader2 *, WORD, void **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *);
    void   *pad2[18]; /* 16 remaining IWMSyncReader slots + SetRangeByTimecode + SetRangeByFrameEx */
    HRESULT (WINAPI *SetAllocateForOutput)(T_IWMSyncReader2 *, DWORD, T_IWMAllocEx *);
} T_IWMSyncReader2Vtbl;
struct T_IWMSyncReader2 { const T_IWMSyncReader2Vtbl *lpVtbl; };

static void test_rev_followups(void)
{
    /* 6A. create_grabber ActivateObject SEH unwind inside QI(IMFSampleGrabberSinkCallback2) */
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    SehGrabCb gcb = { { &g_sgc_vtbl }, 1, 0 };
    IMFActivate *act = NULL;
    HRESULT hr = MFCreateSampleGrabberSinkActivate(mt, &gcb.iface, &act);
    CHECK(hr == S_OK && act != NULL, "MFCreateSampleGrabberSinkActivate hr=%#lx", (unsigned long)hr);
    if (act) {
        LONG cb_before = gcb.ref;
        gcb.raise_qi_cb2 = 1;
        IMFMediaSink *sink = NULL;
        DWORD code = 0;
        RUN_GUARDED(code, hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink));
        gcb.raise_qi_cb2 = 0;
        CHECK(code == TEST_SEH_CODE && sink == NULL, "rev#1: create_grabber SEH caught (code=%#lx)", (unsigned long)code);
        CHECK(gcb.ref == cb_before, "rev#1: create_grabber SEH must not leak cb ref (%ld != %ld)", (long)gcb.ref, (long)cb_before);
        IMFActivate_Release(act);
    }
    IMFMediaType_Release(mt);
    CHECK(gcb.ref == 1, "rev#1: grabber cb ref balanced (%ld)", (long)gcb.ref);

    /* 6B. SplitFilter::Run self_pin across Commit() re-entrant Release */
    WCHAR wav_path[MAX_PATH];
    GetTempPathW(MAX_PATH, wav_path);
    lstrcatW(wav_path, L"t3_mfds_split_run.wav");
    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE wav[44 + 64];
        memset(wav, 0, sizeof(wav));
        memcpy(wav, "RIFF", 4);
        *(DWORD *)(wav + 4) = 36 + 64;
        memcpy(wav + 8, "WAVEfmt ", 8);
        *(DWORD *)(wav + 16) = 16;
        *(WORD *)(wav + 20) = 1;       /* PCM */
        *(WORD *)(wav + 22) = 1;       /* 1 ch */
        *(DWORD *)(wav + 24) = 8000;   /* 8 kHz */
        *(DWORD *)(wav + 28) = 16000;  /* avg bytes/sec */
        *(WORD *)(wav + 32) = 2;       /* block align */
        *(WORD *)(wav + 34) = 16;      /* 16-bit */
        memcpy(wav + 36, "data", 4);
        *(DWORD *)(wav + 40) = 64;
        DWORD wr = 0;
        WriteFile(hf, wav, sizeof(wav), &wr, NULL);
        CloseHandle(hf);

        IBaseFilter *src = NULL, *spl = NULL;
        IFileSourceFilter *fsf = NULL;
        if (CoCreateInstance(&T_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src) == S_OK &&
            IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf) == S_OK &&
            IFileSourceFilter_Load(fsf, wav_path, NULL) == S_OK &&
            CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl) == S_OK) {
            IEnumPins *ep_src = NULL, *ep_spl = NULL;
            IPin *src_out = NULL, *spl_in = NULL, *spl_out = NULL;
            if (IBaseFilter_EnumPins(src, &ep_src) == S_OK) { IEnumPins_Next(ep_src, 1, &src_out, NULL); IEnumPins_Release(ep_src); }
            if (IBaseFilter_EnumPins(spl, &ep_spl) == S_OK) { IEnumPins_Next(ep_spl, 1, &spl_in, NULL); IEnumPins_Release(ep_spl); }
            if (src_out && spl_in && IPin_Connect(src_out, spl_in, NULL) == S_OK) {
                IEnumPins *ep2 = NULL;
                if (IBaseFilter_EnumPins(spl, &ep2) == S_OK) {
                    IPin *p = NULL;
                    while (IEnumPins_Next(ep2, 1, &p, NULL) == S_OK) {
                        PIN_DIRECTION dir = PINDIR_INPUT;
                        IPin_QueryDirection(p, &dir);
                        if (dir == PINDIR_OUTPUT && !spl_out) spl_out = p;
                        else IPin_Release(p);
                    }
                    IEnumPins_Release(ep2);
                }
                if (spl_out) {
                    DropCommitPin dcp = { { &g_dcp_alloc_vtbl }, { &g_dcp_pin_vtbl }, { &g_dcp_mip_vtbl }, 1, NULL };
                    if (IPin_Connect(spl_out, &dcp.pin, NULL) == S_OK) {
                        IPin_Release(spl_out); spl_out = NULL;
                        IPin_Release(spl_in); spl_in = NULL;
                        IPin_Release(src_out); src_out = NULL;
                        IBaseFilter_Release(src); src = NULL;
                        IFileSourceFilter_Release(fsf); fsf = NULL;
                        /* Only `spl` holds the last ref to Splitter now; Commit() drops it mid-Run()! */
                        dcp.drop_target = spl;
                        DWORD code = 0;
                        RUN_GUARDED(code, hr = IBaseFilter_Run(spl, 0));
                        CHECK(code == 0 && dcp.drop_target == NULL, "rev#4: SplitFilter::Run self-pin survived Commit Release (hr=%#lx code=%#lx)", (unsigned long)hr, (unsigned long)code);
                        spl = NULL;
                    }
                }
            }
            if (spl_out) IPin_Release(spl_out);
            if (spl_in) IPin_Release(spl_in);
            if (src_out) IPin_Release(src_out);
            if (spl) IBaseFilter_Release(spl);
        }
        if (fsf) IFileSourceFilter_Release(fsf);
        if (src) IBaseFilter_Release(src);

        /* 6D. SyncReader::GetNextSample stream_out poke failure must not leak app_box/r.smp */
        HMODULE hwmv = LoadLibraryA("wmvcore.dll");
        if (hwmv) {
            typedef HRESULT (WINAPI *pWMCreateSyncReader_t)(IUnknown *, DWORD, void **);
            pWMCreateSyncReader_t pCreate = (pWMCreateSyncReader_t)(void *)GetProcAddress(hwmv, "WMCreateSyncReader");
            if (pCreate) {
                T_IWMSyncReader2 *sr = NULL, *sr2 = NULL;
                if (pCreate(NULL, 0, (void **)&sr) == S_OK && sr) {
                    if (sr->lpVtbl->QueryInterface(sr, &T_IID_IWMSyncReader2, (void **)&sr2) == S_OK && sr2) {
                        if (sr2->lpVtbl->Open(sr2, wav_path) == S_OK) {
                            T_IWMAllocEx alloc = { &g_wm_alloc_vtbl, 1 };
                            CHECK(sr2->lpVtbl->SetAllocateForOutput(sr2, 0, &alloc) == S_OK, "rev#3: SetAllocateForOutput");
                            void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                            if (bad_page) {
                                void *smp = NULL;
                                ULONGLONG ts = 0, dur = 0;
                                DWORD flags = 0, code = 0;
                                RUN_GUARDED(code, hr = sr2->lpVtbl->GetNextSample(sr2, 1, &smp, &ts, &dur, &flags, NULL, (WORD *)bad_page));
                                CHECK(code == 0 && hr == E_POINTER && smp == NULL,
                                      "rev#3: GetNextSample stream_out PAGE_NOACCESS hr=%#lx code=%#lx", (unsigned long)hr, (unsigned long)code);
                                VirtualFree(bad_page, 0, MEM_RELEASE);
                            }
                            sr2->lpVtbl->Close(sr2);
                            CHECK(alloc.ref == 1, "rev#3: SyncReader::GetNextSample must not leak app_box (%ld)", (long)alloc.ref);
                        }
                        sr2->lpVtbl->Release(sr2);
                    }
                    sr->lpVtbl->Release(sr);
                }
            }
            FreeLibrary(hwmv);
        }
        DeleteFileW(wav_path);
    }

    /* 6C. AudioRenderer IAMDirectSound sanity (not connected & NULL out-ptr) */
    T_IAMDirectSound *amds = NULL;
    hr = CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMDirectSound, (void **)&amds);
    if (hr == S_OK && amds) {
        void *p = (void *)(uintptr_t)0xdead;
        CHECK(amds->lpVtbl->GetDirectSoundInterface(amds, NULL) == E_POINTER, "rev#5: AmDSound NULL");
        CHECK(amds->lpVtbl->GetDirectSoundInterface(amds, &p) == VFW_E_NOT_CONNECTED && p == NULL, "rev#5: AmDSound disconnected");
        CHECK(amds->lpVtbl->GetSecondaryBufferInterface(amds, &p) == VFW_E_NOT_CONNECTED && p == NULL, "rev#5: AmDSound buf disconnected");
        amds->lpVtbl->Release(amds);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_sib_h15p4_2_and_p5_11_mfsource();
    test_sib_h15p5_3_selfpin();
    test_sib_h15p5_10_quartz_filterinfo();
    test_sib_h15p5_15_ctor_addref_seh();
    test_sib_h15p6_24_mft_null_lock();
    test_rev_followups();

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        fprintf(stderr, "TEST_T3_MFDS_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_T3_MFDS_1440 OK\n");
    return 0;
}
