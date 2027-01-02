/*
 * Focused dual-arch regression test for Bug Hunt 86 Domain 4 P1/P2/P3 (w-h86-p1-wsi1):
 *   - H86-WSI-01 (P1): wmvcore.cpp WmCore::open() stages off core_.lock (guest IStream callbacks
 *     re-entering IWMSyncReader::GetStreamCount/GetOutputCount/Close do not deadlock).
 *   - H86-WSI-02 (P1) + H86-WSI-06 (P2): dshow_classes.cpp PullSplitterFilter::parse_avi extracts
 *     WAVE_FORMAT_EXTENSIBLE (0xFFFE, cbSize >= 22) SubFormat (and falls back when cbSize < 22);
 *     ACMWrapper drops acm_mu_ across acmStream* calls (Receive + EndFlush + Disconnect/Stop).
 *   - H86-WSI-03 (P1): mftransform.cpp ProcessOutput drops lock_ across guest IMFSample/IMFMediaBuffer
 *     calls (guest ConvertToContiguousBuffer/Lock re-entering GetOutputStatus/GetInputStatus).
 *   - H86-WSI-04 (P1): mfreader.cpp SourceReader::SetCurrentMediaType drops io_lock_ across guest
 *     IMFMediaType calls (guest GetGUID re-entering GetCurrentMediaType & Flush).
 *   - H86-WSI-05 (P1): quartz.cpp find_iface<I>() & DS_FWD / VideoWindow::F / put_MessageDrain /
 *     get_FullScreenMode use CallRefs + AppCall + com_release_safe + tt_poke (SEH unwind leaks
 *     zero COM refs; get_FullScreenMode handles NULL/RO out-ptr cleanly).
 *   - H86-WSI-06 (P2): mfsource.cpp MediaSource::open_wav_fallback requires cbSize >= 22 for 0xFFFE
 *     (under --noffmpeg / TITANIA_FFMPEG=0).
 *   - H86-WSI-07 (P2) + H86-AV-10 (P2): mfsinks.cpp / dwrite.cpp / dwrite_layout.cpp fault-safe
 *     out-pointer writes (NULL / PAGE_READONLY) with zero COM ref leaks.
 *   - H86-WSI-08 (P3): gdi_text.cpp glyph rasterization path stays healthy on standard text.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <mmreg.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* ============================================================================
 * 1. H86-WSI-01: wmvcore.cpp WmCore::open() off core_.lock (reentrant IStream)
 * ============================================================================ */
typedef struct IWMSyncReader_T IWMSyncReader_T;
typedef struct IWMSyncReaderVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader_T *);
    ULONG   (WINAPI *Release)(IWMSyncReader_T *);
    HRESULT (WINAPI *Open)(IWMSyncReader_T *, const WCHAR *);
    HRESULT (WINAPI *Close)(IWMSyncReader_T *);
    HRESULT (WINAPI *SetRange)(IWMSyncReader_T *, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(IWMSyncReader_T *, WORD, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(IWMSyncReader_T *, WORD, void **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *);
    HRESULT (WINAPI *SetStreamsSelected)(IWMSyncReader_T *, WORD, WORD *, int *);
    HRESULT (WINAPI *GetStreamSelected)(IWMSyncReader_T *, WORD, int *);
    HRESULT (WINAPI *SetReadStreamSamples)(IWMSyncReader_T *, WORD, BOOL);
    HRESULT (WINAPI *GetReadStreamSamples)(IWMSyncReader_T *, WORD, BOOL *);
    HRESULT (WINAPI *GetOutputSetting)(IWMSyncReader_T *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetOutputSetting)(IWMSyncReader_T *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetOutputCount)(IWMSyncReader_T *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(IWMSyncReader_T *, DWORD, void **);
    HRESULT (WINAPI *SetOutputProps)(IWMSyncReader_T *, DWORD, void *);
    HRESULT (WINAPI *GetOutputFormatCount)(IWMSyncReader_T *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(IWMSyncReader_T *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetOutputNumberForStream)(IWMSyncReader_T *, WORD, DWORD *);
    HRESULT (WINAPI *GetStreamNumberForOutput)(IWMSyncReader_T *, DWORD, WORD *);
    HRESULT (WINAPI *GetMaxOutputSampleSize)(IWMSyncReader_T *, DWORD, DWORD *);
    HRESULT (WINAPI *GetMaxStreamSampleSize)(IWMSyncReader_T *, WORD, DWORD *);
    HRESULT (WINAPI *OpenStream)(IWMSyncReader_T *, IStream *);
} IWMSyncReaderVtbl_T;
struct IWMSyncReader_T { const IWMSyncReaderVtbl_T *lpVtbl; };

typedef struct ReentrantStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IWMSyncReader_T *reader;
    int reentered;
    BYTE data[64];
    ULONG pos;
} ReentrantStream;

static HRESULT WINAPI rstm_QI(IStream *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = This;
        InterlockedIncrement(&((ReentrantStream *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rstm_AddRef(IStream *This) { return (ULONG)InterlockedIncrement(&((ReentrantStream *)This)->refs); }
static ULONG WINAPI rstm_Release(IStream *This) { return (ULONG)InterlockedDecrement(&((ReentrantStream *)This)->refs); }
static HRESULT WINAPI rstm_Read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentrantStream *s = (ReentrantStream *)This;
    if (!s->reentered && s->reader) {
        s->reentered = 1;
        /* Previously deadlocked because WmCore::open() held core_.lock across IStream::Read! */
        DWORD oc = 99;
        (void)s->reader->lpVtbl->GetOutputCount(s->reader, &oc);
    }
    ULONG avail = s->pos < sizeof(s->data) ? (ULONG)(sizeof(s->data) - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI rstm_Write(IStream *This, const void *pv, ULONG cb, ULONG *pcb) { (void)This; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI rstm_Seek(IStream *This, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    ReentrantStream *s = (ReentrantStream *)This;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : (origin == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)sizeof(s->data));
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = np > (LONGLONG)sizeof(s->data) ? (ULONG)sizeof(s->data) : (ULONG)np;
    if (newpos) newpos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI rstm_SetSize(IStream *This, ULARGE_INTEGER sz) { (void)This; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI rstm_CopyTo(IStream *This, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)This; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI rstm_Commit(IStream *This, DWORD f) { (void)This; (void)f; return S_OK; }
static HRESULT WINAPI rstm_Revert(IStream *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI rstm_LockRegion(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI rstm_UnlockRegion(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI rstm_Stat(IStream *This, STATSTG *st, DWORD f)
{
    (void)f;
    ReentrantStream *s = (ReentrantStream *)This;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(s->data);
    return S_OK;
}
static HRESULT WINAPI rstm_Clone(IStream *This, IStream **pp) { (void)This; if (pp) *pp = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_rstm_vtbl = {
    rstm_QI, rstm_AddRef, rstm_Release, rstm_Read, rstm_Write, rstm_Seek, rstm_SetSize,
    rstm_CopyTo, rstm_Commit, rstm_Revert, rstm_LockRegion, rstm_UnlockRegion, rstm_Stat, rstm_Clone
};

static void test_wmvcore_open_reentrant(void)
{
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibrary(wmvcore.dll) failed");
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_WMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader_T **);
    pfn_WMCreateSyncReader fn = (pfn_WMCreateSyncReader)GetProcAddress(hm, "WMCreateSyncReader");
    CHECK(fn != NULL, "WMCreateSyncReader missing");
    if (!fn) { FreeLibrary(hm); return; }

    IWMSyncReader_T *rdr = NULL;
    HRESULT hr = fn(NULL, 0, &rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "WMCreateSyncReader hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rdr) {
        ReentrantStream st;
        memset(&st, 0, sizeof(st));
        st.lpVtbl = &g_rstm_vtbl;
        st.refs = 1;
        st.reader = rdr;
        hr = rdr->lpVtbl->OpenStream(rdr, (IStream *)&st);
        /* Invalid/short bytes return error, key assertion is zero deadlock + refcount clean! */
        CHECK(FAILED(hr), "expected OpenStream failure on dummy bytes, got 0x%08lx", (unsigned long)hr);
        CHECK(st.reentered == 1, "IStream::Read reentrancy was not exercised");
        CHECK(st.refs == 1, "IStream ref leak after failed OpenStream: refs=%ld", (long)st.refs);
        rdr->lpVtbl->Close(rdr);
        rdr->lpVtbl->Release(rdr);
    }
    FreeLibrary(hm);
}

/* ============================================================================
 * 2. H86-WSI-06: PullSplitterFilter::parse_avi WAVE_FORMAT_EXTENSIBLE (0xFFFE)
 * ============================================================================ */
typedef struct MemAsyncPin {
    const IPinVtbl *pin_vtbl;
    const IAsyncReaderVtbl *rdr_vtbl;
    LONG refs;
    const BYTE *buf;
    size_t len;
    IPin *peer;
} MemAsyncPin;

static MemAsyncPin *map_from_rdr(IAsyncReader *r)
{
    return (MemAsyncPin *)((BYTE *)r - offsetof(MemAsyncPin, rdr_vtbl));
}
static HRESULT WINAPI map_QI(IPin *This, REFIID riid, void **out)
{
    MemAsyncPin *m = (MemAsyncPin *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *out = &m->pin_vtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IAsyncReader)) {
        *out = &m->rdr_vtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI map_AddRef(IPin *This) { return (ULONG)InterlockedIncrement(&((MemAsyncPin *)This)->refs); }
static ULONG WINAPI map_Release(IPin *This) { return (ULONG)InterlockedDecrement(&((MemAsyncPin *)This)->refs); }
static HRESULT WINAPI map_Connect(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI map_ReceiveConnection(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI map_Disconnect(IPin *This) { ((MemAsyncPin *)This)->peer = NULL; return S_OK; }
static HRESULT WINAPI map_ConnectedTo(IPin *This, IPin **p)
{
    MemAsyncPin *m = (MemAsyncPin *)This;
    if (!p) return E_POINTER;
    *p = m->peer;
    if (*p) IPin_AddRef(*p);
    return *p ? S_OK : VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI map_ConnectionMediaType(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI map_QueryPinInfo(IPin *This, PIN_INFO *info)
{
    (void)This;
    if (!info) return E_POINTER;
    memset(info, 0, sizeof(*info));
    info->dir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI map_QueryDirection(IPin *This, PIN_DIRECTION *dir) { (void)This; if (!dir) return E_POINTER; *dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI map_QueryId(IPin *This, LPWSTR *id) { (void)This; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI map_QueryAccept(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI map_EnumMediaTypes(IPin *This, IEnumMediaTypes **e) { (void)This; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI map_QueryInternalConnections(IPin *This, IPin **p, ULONG *n) { (void)This; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI map_EndOfStream(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI map_BeginFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI map_EndFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI map_NewSegment(IPin *This, REFERENCE_TIME a, REFERENCE_TIME b, double c) { (void)This; (void)a; (void)b; (void)c; return S_OK; }

static HRESULT WINAPI mar_QI(IAsyncReader *This, REFIID riid, void **out) { return map_QI((IPin *)map_from_rdr(This), riid, out); }
static ULONG WINAPI mar_AddRef(IAsyncReader *This) { return map_AddRef((IPin *)map_from_rdr(This)); }
static ULONG WINAPI mar_Release(IAsyncReader *This) { return map_Release((IPin *)map_from_rdr(This)); }
static HRESULT WINAPI mar_RequestAllocator(IAsyncReader *This, IMemAllocator *p, ALLOCATOR_PROPERTIES *pr, IMemAllocator **a) { (void)This; (void)p; (void)pr; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mar_Request(IAsyncReader *This, IMediaSample *s, DWORD_PTR u) { (void)This; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_WaitForNext(IAsyncReader *This, DWORD t, IMediaSample **s, DWORD_PTR *u) { (void)This; (void)t; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_SyncReadAligned(IAsyncReader *This, IMediaSample *s) { (void)This; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mar_SyncRead(IAsyncReader *This, LONGLONG pos, LONG len, BYTE *buf)
{
    MemAsyncPin *m = map_from_rdr(This);
    if (pos < 0 || len < 0 || (size_t)pos > m->len) return E_FAIL;
    size_t avail = m->len - (size_t)pos;
    size_t take = (size_t)len <= avail ? (size_t)len : avail;
    if (take) memcpy(buf, m->buf + pos, take);
    return take == (size_t)len ? S_OK : S_FALSE;
}
static HRESULT WINAPI mar_Length(IAsyncReader *This, LONGLONG *tot, LONGLONG *avail)
{
    MemAsyncPin *m = map_from_rdr(This);
    if (tot) *tot = (LONGLONG)m->len;
    if (avail) *avail = (LONGLONG)m->len;
    return S_OK;
}
static HRESULT WINAPI mar_BeginFlush(IAsyncReader *This) { (void)This; return S_OK; }
static HRESULT WINAPI mar_EndFlush(IAsyncReader *This) { (void)This; return S_OK; }

static const IPinVtbl g_map_vtbl = {
    map_QI, map_AddRef, map_Release, map_Connect, map_ReceiveConnection, map_Disconnect,
    map_ConnectedTo, map_ConnectionMediaType, map_QueryPinInfo, map_QueryDirection, map_QueryId,
    map_QueryAccept, map_EnumMediaTypes, map_QueryInternalConnections, map_EndOfStream,
    map_BeginFlush, map_EndFlush, map_NewSegment
};
static const IAsyncReaderVtbl g_mar_vtbl = {
    mar_QI, mar_AddRef, mar_Release, mar_RequestAllocator, mar_Request, mar_WaitForNext,
    mar_SyncReadAligned, mar_SyncRead, mar_Length, mar_BeginFlush, mar_EndFlush
};

static size_t build_avi_0xfffe(BYTE *dst, WORD cbSize, const GUID *subformat)
{
    /* Minimal RIFF AVI with one auds strl containing 40-byte WAVEFORMATEXTENSIBLE strf + movi */
    BYTE *p = dst;
    memcpy(p, "RIFF", 4); wr32(p + 4, 0); memcpy(p + 8, "AVI ", 4); p += 12;
    BYTE *hdrl = p;
    memcpy(p, "LIST", 4); wr32(p + 4, 0); memcpy(p + 8, "hdrl", 4); p += 12;
    BYTE *strl = p;
    memcpy(p, "LIST", 4); wr32(p + 4, 0); memcpy(p + 8, "strl", 4); p += 12;
    /* strh (56 bytes) */
    memcpy(p, "strh", 4); wr32(p + 4, 56);
    memset(p + 8, 0, 56);
    memcpy(p + 8, "auds", 4);
    wr32(p + 8 + 20, 1);     /* dwScale */
    wr32(p + 8 + 24, 48000); /* dwRate */
    wr32(p + 8 + 32, 4);     /* dwLength */
    p += 8 + 56;
    /* strf (40 bytes WAVEFORMATEXTENSIBLE) */
    memcpy(p, "strf", 4); wr32(p + 4, 40);
    BYTE *wf = p + 8;
    memset(wf, 0, 40);
    wr16(wf + 0, 0xFFFE);    /* wFormatTag = WAVE_FORMAT_EXTENSIBLE */
    wr16(wf + 2, 2);         /* nChannels */
    wr32(wf + 4, 48000);     /* nSamplesPerSec */
    wr32(wf + 8, 48000 * 8); /* nAvgBytesPerSec */
    wr16(wf + 12, 8);        /* nBlockAlign */
    wr16(wf + 14, 32);       /* wBitsPerSample */
    wr16(wf + 16, cbSize);   /* cbSize */
    wr16(wf + 18, 32);       /* wValidBitsPerSample */
    wr32(wf + 20, 3);        /* dwChannelMask = SPEAKER_FRONT_LEFT|RIGHT */
    memcpy(wf + 24, subformat, 16);
    p += 8 + 40;
    wr32(strl + 4, (DWORD)(p - (strl + 8)));
    wr32(hdrl + 4, (DWORD)(p - (hdrl + 8)));
    /* LIST movi with one 00wb chunk */
    BYTE *movi = p;
    memcpy(p, "LIST", 4); wr32(p + 4, 0); memcpy(p + 8, "movi", 4); p += 12;
    memcpy(p, "00wb", 4); wr32(p + 4, 16); memset(p + 8, 0, 16); p += 8 + 16;
    wr32(movi + 4, (DWORD)(p - (movi + 8)));
    wr32(dst + 4, (DWORD)(p - (dst + 8)));
    return (size_t)(p - dst);
}

static void check_avi_splitter_0xfffe_case(WORD cbSize, const GUID *expected_sub, const char *label)
{
    static const GUID kIeeeFloat = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    BYTE avi[512];
    size_t avi_len = build_avi_0xfffe(avi, cbSize, &kIeeeFloat);

    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AviSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "%s: CoCreateInstance(CLSID_AviSplitter) hr=0x%08lx", label, (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    IEnumPins *ep = NULL;
    hr = IBaseFilter_EnumPins(flt, &ep);
    CHECK(SUCCEEDED(hr) && ep != NULL, "%s: EnumPins hr=0x%08lx", label, (unsigned long)hr);
    IPin *in_pin = NULL;
    if (SUCCEEDED(hr) && ep) {
        ULONG got = 0;
        hr = IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "%s: missing input pin", label);
    if (in_pin) {
        MemAsyncPin src;
        memset(&src, 0, sizeof(src));
        src.pin_vtbl = &g_map_vtbl;
        src.rdr_vtbl = &g_mar_vtbl;
        src.refs = 1;
        src.buf = avi;
        src.len = avi_len;
        src.peer = in_pin;

        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Stream;
        mt.subtype = MEDIASUBTYPE_Avi;
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&src.pin_vtbl, &mt);
        CHECK(SUCCEEDED(hr), "%s: ReceiveConnection hr=0x%08lx", label, (unsigned long)hr);

        if (SUCCEEDED(hr)) {
            IEnumPins *ep2 = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(flt, &ep2)) && ep2) {
                IPin *p = NULL; ULONG got = 0;
                int found_out = 0;
                while (IEnumPins_Next(ep2, 1, &p, &got) == S_OK && got == 1) {
                    PIN_DIRECTION dir = PINDIR_INPUT;
                    IPin_QueryDirection(p, &dir);
                    if (dir == PINDIR_OUTPUT) {
                        found_out = 1;
                        IEnumMediaTypes *emt = NULL;
                        if (SUCCEEDED(IPin_EnumMediaTypes(p, &emt)) && emt) {
                            AM_MEDIA_TYPE *pmt = NULL; ULONG mg = 0;
                            if (IEnumMediaTypes_Next(emt, 1, &pmt, &mg) == S_OK && mg == 1 && pmt) {
                                CHECK(IsEqualGUID(&pmt->subtype, expected_sub),
                                      "%s: unexpected subtype d1=0x%08lx (expected 0x%08lx)",
                                      label, (unsigned long)pmt->subtype.Data1, (unsigned long)expected_sub->Data1);
                                if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                                CoTaskMemFree(pmt);
                            } else {
                                CHECK(0, "%s: output pin had no media type", label);
                            }
                            IEnumMediaTypes_Release(emt);
                        }
                    }
                    IPin_Release(p);
                }
                CHECK(found_out == 1, "%s: no output pin created", label);
                IEnumPins_Release(ep2);
            }
            IPin_Disconnect(in_pin);
        }
        IPin_Release(in_pin);
        CHECK(src.refs == 1, "%s: MemAsyncPin ref leak refs=%ld", label, (long)src.refs);
    }
    IBaseFilter_Release(flt);
}

static void test_dshow_avi_0xfffe(void)
{
    static const GUID kIeeeFloat = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static const GUID kExtTag    = { 0x0000FFFE, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    check_avi_splitter_0xfffe_case(22, &kIeeeFloat, "avi_0xfffe_cb22");
    check_avi_splitter_0xfffe_case(0, &kExtTag, "avi_0xfffe_cb0");
}

/* ============================================================================
 * 3. H86-WSI-03: mftransform.cpp ProcessOutput drops lock_ across guest sample
 * ============================================================================ */
typedef struct ReentrantMftBuf {
    const IMFMediaBufferVtbl *lpVtbl;
    LONG refs;
    IMFTransform *mft;
    int reentered;
    int flush_on_lock;
    BYTE pixels[4 * 4 * 4];
} ReentrantMftBuf;

static HRESULT WINAPI rmb_QI(IMFMediaBuffer *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        *out = This; InterlockedIncrement(&((ReentrantMftBuf *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rmb_AddRef(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((ReentrantMftBuf *)This)->refs); }
static ULONG WINAPI rmb_Release(IMFMediaBuffer *This) { return (ULONG)InterlockedDecrement(&((ReentrantMftBuf *)This)->refs); }
static HRESULT WINAPI rmb_Lock(IMFMediaBuffer *This, BYTE **pp, DWORD *pmax, DWORD *pcur)
{
    ReentrantMftBuf *b = (ReentrantMftBuf *)This;
    if (!b->reentered && b->mft) {
        b->reentered = 1;
        /* Previously deadlocked because ProcessOutput held lock_ across b->Lock()! */
        if (b->flush_on_lock) {
            HRESULT hr = IMFTransform_ProcessMessage(b->mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
            CHECK(SUCCEEDED(hr), "reentrant FLUSH hr=0x%08lx", (unsigned long)hr);
        } else {
            DWORD fl = 0;
            HRESULT hr = IMFTransform_GetOutputStatus(b->mft, &fl);
            CHECK(SUCCEEDED(hr) || hr == E_NOTIMPL, "reentrant GetOutputStatus hr=0x%08lx", (unsigned long)hr);
        }
    }
    if (pp) *pp = b->pixels;
    if (pmax) *pmax = sizeof(b->pixels);
    if (pcur) *pcur = sizeof(b->pixels);
    return S_OK;
}
static HRESULT WINAPI rmb_Unlock(IMFMediaBuffer *This) { (void)This; return S_OK; }
static HRESULT WINAPI rmb_GetCurrentLength(IMFMediaBuffer *This, DWORD *len) { if (!len) return E_POINTER; *len = sizeof(((ReentrantMftBuf *)This)->pixels); return S_OK; }
static HRESULT WINAPI rmb_SetCurrentLength(IMFMediaBuffer *This, DWORD len) { (void)This; (void)len; return S_OK; }
static HRESULT WINAPI rmb_GetMaxLength(IMFMediaBuffer *This, DWORD *len) { if (!len) return E_POINTER; *len = sizeof(((ReentrantMftBuf *)This)->pixels); return S_OK; }
static const IMFMediaBufferVtbl g_rmb_vtbl = {
    rmb_QI, rmb_AddRef, rmb_Release, rmb_Lock, rmb_Unlock, rmb_GetCurrentLength, rmb_SetCurrentLength, rmb_GetMaxLength
};

static void test_mft_process_output_reentrant(void)
{
    /* CLSID_VideoProcessorMFT: {88753b26-5b24-49bd-b2e7-0c445c78c982} */
    static const GUID kCLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(VideoProcessorMFT) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !mft) return;

    IMFMediaType *mt = NULL;
    hr = MFCreateMediaType(&mt);
    CHECK(SUCCEEDED(hr) && mt != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)4 << 32) | 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, 2);
        hr = IMFTransform_SetInputType(mft, 0, mt, 0);
        CHECK(SUCCEEDED(hr), "VideoProcessorMFT SetInputType hr=0x%08lx", (unsigned long)hr);
        hr = IMFTransform_SetOutputType(mft, 0, mt, 0);
        CHECK(SUCCEEDED(hr), "VideoProcessorMFT SetOutputType hr=0x%08lx", (unsigned long)hr);

        IMFSample *in_s = NULL;
        hr = MFCreateSample(&in_s);
        CHECK(SUCCEEDED(hr) && in_s != NULL, "MFCreateSample hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && in_s) {
            ReentrantMftBuf rbuf;
            memset(&rbuf, 0, sizeof(rbuf));
            rbuf.lpVtbl = &g_rmb_vtbl;
            rbuf.refs = 1;
            rbuf.mft = mft;
            memset(rbuf.pixels, 0x5A, sizeof(rbuf.pixels));
            IMFSample_AddBuffer(in_s, (IMFMediaBuffer *)&rbuf);
            IMFSample_SetSampleTime(in_s, 10000);
            IMFSample_SetSampleDuration(in_s, 333333);

            hr = IMFTransform_ProcessInput(mft, 0, in_s, 0);
            CHECK(SUCCEEDED(hr), "ProcessInput hr=0x%08lx", (unsigned long)hr);

            IMFSample *out_s = NULL;
            IMFMediaBuffer *out_b = NULL;
            MFCreateSample(&out_s);
            MFCreateMemoryBuffer(4 * 4 * 4, &out_b);
            if (out_s && out_b) {
                IMFSample_AddBuffer(out_s, out_b);
                MFT_OUTPUT_DATA_BUFFER odb;
                memset(&odb, 0, sizeof(odb));
                odb.dwStreamID = 0;
                odb.pSample = out_s;
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
                CHECK(SUCCEEDED(hr), "ProcessOutput hr=0x%08lx", (unsigned long)hr);
                CHECK(rbuf.reentered == 1, "IMFMediaBuffer::Lock reentrancy was not exercised");

                /* Reentrant FLUSH while lock_ is dropped must invalidate the staged sample (stream_gen_). */
                rbuf.reentered = 0;
                rbuf.flush_on_lock = 1;
                hr = IMFTransform_ProcessInput(mft, 0, in_s, 0);
                CHECK(SUCCEEDED(hr), "ProcessInput (flush test) hr=0x%08lx", (unsigned long)hr);
                memset(&odb, 0, sizeof(odb));
                odb.dwStreamID = 0;
                odb.pSample = out_s;
                st = 0;
                hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
                CHECK(hr == MF_E_TRANSFORM_NEED_MORE_INPUT, "ProcessOutput after mid-Lock FLUSH expected NEED_MORE_INPUT, got 0x%08lx", (unsigned long)hr);
                CHECK(rbuf.reentered == 1, "reentrant FLUSH inside Lock was not exercised");
            }
            if (out_b) IMFMediaBuffer_Release(out_b);
            if (out_s) IMFSample_Release(out_s);
            IMFSample_Release(in_s);
            CHECK(rbuf.refs == 1, "ReentrantMftBuf ref leak: refs=%ld", (long)rbuf.refs);
        }
        IMFMediaType_Release(mt);
    }
    IMFTransform_Release(mft);
}

/* ============================================================================
 * 4. H86-WSI-04: mfreader.cpp SetCurrentMediaType drops io_lock_ across guest MT
 * ============================================================================ */
static BOOL write_wav_file(const WCHAR *path, BOOL extensible, WORD cbSize)
{
    BYTE wav[128];
    memset(wav, 0, sizeof(wav));
    DWORD fmt_sz = extensible ? 40 : 16;
    DWORD data_sz = 32;
    BYTE *p = wav;
    memcpy(p, "RIFF", 4); wr32(p + 4, 4 + 8 + fmt_sz + 8 + data_sz); memcpy(p + 8, "WAVE", 4); p += 12;
    memcpy(p, "fmt ", 4); wr32(p + 4, fmt_sz); p += 8;
    wr16(p + 0, extensible ? 0xFFFE : 1);
    wr16(p + 2, 2);
    wr32(p + 4, 44100);
    wr32(p + 8, 44100 * 4);
    wr16(p + 12, 4);
    wr16(p + 14, 16);
    if (extensible) {
        wr16(p + 16, cbSize);
        wr16(p + 18, 16);
        wr32(p + 20, 3);
        memcpy(p + 24, &MFAudioFormat_PCM, 16);
    }
    p += fmt_sz;
    memcpy(p, "data", 4); wr32(p + 4, data_sz); p += 8 + data_sz;

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0;
    BOOL ok = WriteFile(hf, wav, (DWORD)(p - wav), &nw, NULL) && nw == (DWORD)(p - wav);
    CloseHandle(hf);
    return ok;
}

typedef struct ReentrantMediaType {
    const IMFMediaTypeVtbl *lpVtbl;
    LONG refs;
    IMFMediaType *inner;
    IMFSourceReader *reader;
    int reentered;
} ReentrantMediaType;

static HRESULT WINAPI rmt_QI(IMFMediaType *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFMediaType)) {
        *out = This; InterlockedIncrement(&((ReentrantMediaType *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rmt_AddRef(IMFMediaType *This) { return (ULONG)InterlockedIncrement(&((ReentrantMediaType *)This)->refs); }
static ULONG WINAPI rmt_Release(IMFMediaType *This) { return (ULONG)InterlockedDecrement(&((ReentrantMediaType *)This)->refs); }
static HRESULT WINAPI rmt_GetItem(IMFMediaType *T, REFGUID k, PROPVARIANT *v) { return IMFMediaType_GetItem(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_GetItemType(IMFMediaType *T, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFMediaType_GetItemType(((ReentrantMediaType *)T)->inner, k, t); }
static HRESULT WINAPI rmt_CompareItem(IMFMediaType *T, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFMediaType_CompareItem(((ReentrantMediaType *)T)->inner, k, v, r); }
static HRESULT WINAPI rmt_Compare(IMFMediaType *T, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFMediaType_Compare(((ReentrantMediaType *)T)->inner, o, m, r); }
static HRESULT WINAPI rmt_GetUINT32(IMFMediaType *T, REFGUID k, UINT32 *v) { return IMFMediaType_GetUINT32(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_GetUINT64(IMFMediaType *T, REFGUID k, UINT64 *v) { return IMFMediaType_GetUINT64(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_GetDouble(IMFMediaType *T, REFGUID k, double *v) { return IMFMediaType_GetDouble(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_GetGUID(IMFMediaType *T, REFGUID k, GUID *v)
{
    ReentrantMediaType *m = (ReentrantMediaType *)T;
    if (!m->reentered && m->reader) {
        m->reentered = 1;
        /* Previously deadlocked because SetCurrentMediaType held io_lock_ across type->GetGUID! */
        HRESULT fhr = IMFSourceReader_Flush(m->reader, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM);
        CHECK(SUCCEEDED(fhr), "reentrant SourceReader::Flush hr=0x%08lx", (unsigned long)fhr);
    }
    return IMFMediaType_GetGUID(m->inner, k, v);
}
static HRESULT WINAPI rmt_GetStringLength(IMFMediaType *T, REFGUID k, UINT32 *v) { return IMFMediaType_GetStringLength(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_GetString(IMFMediaType *T, REFGUID k, LPWSTR s, UINT32 c, UINT32 *n) { return IMFMediaType_GetString(((ReentrantMediaType *)T)->inner, k, s, c, n); }
static HRESULT WINAPI rmt_GetAllocatedString(IMFMediaType *T, REFGUID k, LPWSTR *s, UINT32 *n) { return IMFMediaType_GetAllocatedString(((ReentrantMediaType *)T)->inner, k, s, n); }
static HRESULT WINAPI rmt_GetBlobSize(IMFMediaType *T, REFGUID k, UINT32 *n) { return IMFMediaType_GetBlobSize(((ReentrantMediaType *)T)->inner, k, n); }
static HRESULT WINAPI rmt_GetBlob(IMFMediaType *T, REFGUID k, UINT8 *b, UINT32 c, UINT32 *n) { return IMFMediaType_GetBlob(((ReentrantMediaType *)T)->inner, k, b, c, n); }
static HRESULT WINAPI rmt_GetAllocatedBlob(IMFMediaType *T, REFGUID k, UINT8 **b, UINT32 *n) { return IMFMediaType_GetAllocatedBlob(((ReentrantMediaType *)T)->inner, k, b, n); }
static HRESULT WINAPI rmt_GetUnknown(IMFMediaType *T, REFGUID k, REFIID i, LPVOID *o) { return IMFMediaType_GetUnknown(((ReentrantMediaType *)T)->inner, k, i, o); }
static HRESULT WINAPI rmt_SetItem(IMFMediaType *T, REFGUID k, REFPROPVARIANT v) { return IMFMediaType_SetItem(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_DeleteItem(IMFMediaType *T, REFGUID k) { return IMFMediaType_DeleteItem(((ReentrantMediaType *)T)->inner, k); }
static HRESULT WINAPI rmt_DeleteAllItems(IMFMediaType *T) { return IMFMediaType_DeleteAllItems(((ReentrantMediaType *)T)->inner); }
static HRESULT WINAPI rmt_SetUINT32(IMFMediaType *T, REFGUID k, UINT32 v) { return IMFMediaType_SetUINT32(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_SetUINT64(IMFMediaType *T, REFGUID k, UINT64 v) { return IMFMediaType_SetUINT64(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_SetDouble(IMFMediaType *T, REFGUID k, double v) { return IMFMediaType_SetDouble(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_SetGUID(IMFMediaType *T, REFGUID k, REFGUID v) { return IMFMediaType_SetGUID(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_SetString(IMFMediaType *T, REFGUID k, LPCWSTR v) { return IMFMediaType_SetString(((ReentrantMediaType *)T)->inner, k, v); }
static HRESULT WINAPI rmt_SetBlob(IMFMediaType *T, REFGUID k, const UINT8 *b, UINT32 c) { return IMFMediaType_SetBlob(((ReentrantMediaType *)T)->inner, k, b, c); }
static HRESULT WINAPI rmt_SetUnknown(IMFMediaType *T, REFGUID k, IUnknown *u) { return IMFMediaType_SetUnknown(((ReentrantMediaType *)T)->inner, k, u); }
static HRESULT WINAPI rmt_LockStore(IMFMediaType *T) { return IMFMediaType_LockStore(((ReentrantMediaType *)T)->inner); }
static HRESULT WINAPI rmt_UnlockStore(IMFMediaType *T) { return IMFMediaType_UnlockStore(((ReentrantMediaType *)T)->inner); }
static HRESULT WINAPI rmt_GetCount(IMFMediaType *T, UINT32 *c) { return IMFMediaType_GetCount(((ReentrantMediaType *)T)->inner, c); }
static HRESULT WINAPI rmt_GetItemByIndex(IMFMediaType *T, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFMediaType_GetItemByIndex(((ReentrantMediaType *)T)->inner, i, k, v); }
static HRESULT WINAPI rmt_CopyAllItems(IMFMediaType *T, IMFAttributes *d) { return IMFMediaType_CopyAllItems(((ReentrantMediaType *)T)->inner, d); }
static HRESULT WINAPI rmt_GetMajorType(IMFMediaType *T, GUID *g) { return IMFMediaType_GetMajorType(((ReentrantMediaType *)T)->inner, g); }
static HRESULT WINAPI rmt_IsCompressedFormat(IMFMediaType *T, BOOL *c) { return IMFMediaType_IsCompressedFormat(((ReentrantMediaType *)T)->inner, c); }
static HRESULT WINAPI rmt_IsEqual(IMFMediaType *T, IMFMediaType *o, DWORD *f) { return IMFMediaType_IsEqual(((ReentrantMediaType *)T)->inner, o, f); }
static HRESULT WINAPI rmt_GetRepresentation(IMFMediaType *T, GUID g, LPVOID *r) { return IMFMediaType_GetRepresentation(((ReentrantMediaType *)T)->inner, g, r); }
static HRESULT WINAPI rmt_FreeRepresentation(IMFMediaType *T, GUID g, LPVOID r) { return IMFMediaType_FreeRepresentation(((ReentrantMediaType *)T)->inner, g, r); }
static const IMFMediaTypeVtbl g_rmt_vtbl = {
    rmt_QI, rmt_AddRef, rmt_Release, rmt_GetItem, rmt_GetItemType, rmt_CompareItem, rmt_Compare,
    rmt_GetUINT32, rmt_GetUINT64, rmt_GetDouble, rmt_GetGUID, rmt_GetStringLength, rmt_GetString,
    rmt_GetAllocatedString, rmt_GetBlobSize, rmt_GetBlob, rmt_GetAllocatedBlob, rmt_GetUnknown,
    rmt_SetItem, rmt_DeleteItem, rmt_DeleteAllItems, rmt_SetUINT32, rmt_SetUINT64, rmt_SetDouble,
    rmt_SetGUID, rmt_SetString, rmt_SetBlob, rmt_SetUnknown, rmt_LockStore, rmt_UnlockStore,
    rmt_GetCount, rmt_GetItemByIndex, rmt_CopyAllItems, rmt_GetMajorType, rmt_IsCompressedFormat,
    rmt_IsEqual, rmt_GetRepresentation, rmt_FreeRepresentation
};

static void test_mfreader_set_type_reentrant(void)
{
    WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(wav_path, L"%sh86_wsi1_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_wav_file(wav_path, FALSE, 0), "write_wav_file failed");

    IMFSourceReader *rdr = NULL;
    HRESULT hr = MFCreateSourceReaderFromURL(wav_path, NULL, &rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "MFCreateSourceReaderFromURL hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rdr) {
        IMFMediaType *inner = NULL;
        hr = MFCreateMediaType(&inner);
        CHECK(SUCCEEDED(hr) && inner != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && inner) {
            IMFMediaType_SetGUID(inner, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(inner, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            ReentrantMediaType rmt;
            memset(&rmt, 0, sizeof(rmt));
            rmt.lpVtbl = &g_rmt_vtbl;
            rmt.refs = 1;
            rmt.inner = inner;
            rmt.reader = rdr;

            hr = IMFSourceReader_SetCurrentMediaType(rdr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, (IMFMediaType *)&rmt);
            CHECK(SUCCEEDED(hr), "SetCurrentMediaType hr=0x%08lx", (unsigned long)hr);
            CHECK(rmt.reentered == 1, "IMFMediaType::GetGUID reentrancy was not exercised");
            CHECK(rmt.refs == 1, "ReentrantMediaType ref leak: refs=%ld", (long)rmt.refs);
            IMFMediaType_Release(inner);
        }
        IMFSourceReader_Release(rdr);
    }
    DeleteFileW(wav_path);
}

/* ============================================================================
 * 5. H86-WSI-05: quartz.cpp DS_FWD / VideoWindow SEH unwind + get_FullScreenMode
 * ============================================================================ */
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static LONG CALLBACK h86_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0483836u) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct SehAudioVideoFilter {
    const IBaseFilterVtbl *flt_vtbl;
    const IBasicAudioVtbl *aud_vtbl;
    const IVideoWindowVtbl *vw_vtbl;
    LONG refs;
    LONG aud_refs;
    LONG vw_refs;
    int raise_on_call;
} SehAudioVideoFilter;

static SehAudioVideoFilter *sav_from_aud(IBasicAudio *a) { return (SehAudioVideoFilter *)((BYTE *)a - offsetof(SehAudioVideoFilter, aud_vtbl)); }
static SehAudioVideoFilter *sav_from_vw(IVideoWindow *v) { return (SehAudioVideoFilter *)((BYTE *)v - offsetof(SehAudioVideoFilter, vw_vtbl)); }

static HRESULT WINAPI sav_QI(IBaseFilter *This, REFIID riid, void **out)
{
    SehAudioVideoFilter *f = (SehAudioVideoFilter *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IMediaFilter) || IsEqualIID(riid, &IID_IBaseFilter)) {
        *out = &f->flt_vtbl; InterlockedIncrement(&f->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IBasicAudio)) {
        *out = &f->aud_vtbl; InterlockedIncrement(&f->aud_refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IVideoWindow)) {
        *out = &f->vw_vtbl; InterlockedIncrement(&f->vw_refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sav_AddRef(IBaseFilter *This) { return (ULONG)InterlockedIncrement(&((SehAudioVideoFilter *)This)->refs); }
static ULONG WINAPI sav_Release(IBaseFilter *This) { return (ULONG)InterlockedDecrement(&((SehAudioVideoFilter *)This)->refs); }
static HRESULT WINAPI sav_GetClassID(IBaseFilter *T, CLSID *c) { (void)T; if (!c) return E_POINTER; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI sav_Stop(IBaseFilter *T) { (void)T; return S_OK; }
static HRESULT WINAPI sav_Pause(IBaseFilter *T) { (void)T; return S_OK; }
static HRESULT WINAPI sav_Run(IBaseFilter *T, REFERENCE_TIME t) { (void)T; (void)t; return S_OK; }
static HRESULT WINAPI sav_GetState(IBaseFilter *T, DWORD ms, FILTER_STATE *s) { (void)T; (void)ms; if (s) *s = State_Stopped; return S_OK; }
static HRESULT WINAPI sav_SetSyncSource(IBaseFilter *T, IReferenceClock *c) { (void)T; (void)c; return S_OK; }
static HRESULT WINAPI sav_GetSyncSource(IBaseFilter *T, IReferenceClock **c) { (void)T; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI sav_EnumPins(IBaseFilter *T, IEnumPins **e) { (void)T; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sav_FindPin(IBaseFilter *T, LPCWSTR id, IPin **p) { (void)T; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sav_QueryFilterInfo(IBaseFilter *T, FILTER_INFO *i) { (void)T; if (!i) return E_POINTER; memset(i, 0, sizeof(*i)); return S_OK; }
static HRESULT WINAPI sav_JoinFilterGraph(IBaseFilter *T, IFilterGraph *g, LPCWSTR n) { (void)T; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI sav_QueryVendorInfo(IBaseFilter *T, LPWSTR *s) { (void)T; if (s) *s = NULL; return E_NOTIMPL; }

static HRESULT WINAPI sava_QI(IBasicAudio *T, REFIID r, void **o) { return sav_QI((IBaseFilter *)sav_from_aud(T), r, o); }
static ULONG WINAPI sava_AddRef(IBasicAudio *T) { return (ULONG)InterlockedIncrement(&sav_from_aud(T)->aud_refs); }
static ULONG WINAPI sava_Release(IBasicAudio *T) { return (ULONG)InterlockedDecrement(&sav_from_aud(T)->aud_refs); }
static HRESULT WINAPI sava_GetTypeInfoCount(IBasicAudio *T, UINT *n) { (void)T; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI sava_GetTypeInfo(IBasicAudio *T, UINT i, LCID l, ITypeInfo **p) { (void)T; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sava_GetIDsOfNames(IBasicAudio *T, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)T; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI sava_Invoke(IBasicAudio *T, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)T; (void)d; (void)r; (void)l; (void)w; (void)p; (void)res; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI sava_put_Volume(IBasicAudio *T, LONG v)
{
    (void)v;
    if (sav_from_aud(T)->raise_on_call) RaiseException(0xE0483836u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI sava_get_Volume(IBasicAudio *T, LONG *v) { (void)T; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI sava_put_Balance(IBasicAudio *T, LONG v) { (void)T; (void)v; return S_OK; }
static HRESULT WINAPI sava_get_Balance(IBasicAudio *T, LONG *v) { (void)T; if (v) *v = 0; return S_OK; }

static HRESULT WINAPI savv_QI(IVideoWindow *T, REFIID r, void **o) { return sav_QI((IBaseFilter *)sav_from_vw(T), r, o); }
static ULONG WINAPI savv_AddRef(IVideoWindow *T) { return (ULONG)InterlockedIncrement(&sav_from_vw(T)->vw_refs); }
static ULONG WINAPI savv_Release(IVideoWindow *T) { return (ULONG)InterlockedDecrement(&sav_from_vw(T)->vw_refs); }
static HRESULT WINAPI savv_stub0(IVideoWindow *T, ...) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI savv_put_Visible(IVideoWindow *T, LONG v)
{
    (void)v;
    if (sav_from_vw(T)->raise_on_call) RaiseException(0xE0483836u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI savv_put_MessageDrain(IVideoWindow *T, OAHWND v)
{
    (void)v;
    if (sav_from_vw(T)->raise_on_call) RaiseException(0xE0483836u, 0, 0, NULL);
    return S_OK;
}

static const IBaseFilterVtbl g_sav_flt_vtbl = {
    sav_QI, sav_AddRef, sav_Release, sav_GetClassID, sav_Stop, sav_Pause, sav_Run,
    sav_GetState, sav_SetSyncSource, sav_GetSyncSource, sav_EnumPins, sav_FindPin,
    sav_QueryFilterInfo, sav_JoinFilterGraph, sav_QueryVendorInfo
};
static const IBasicAudioVtbl g_sav_aud_vtbl = {
    sava_QI, sava_AddRef, sava_Release, sava_GetTypeInfoCount, sava_GetTypeInfo,
    sava_GetIDsOfNames, sava_Invoke, sava_put_Volume, sava_get_Volume, sava_put_Balance, sava_get_Balance
};

static void test_quartz_forwarders_seh(void)
{
    IVideoWindowVtbl vw_vtbl;
    memset(&vw_vtbl, 0, sizeof(vw_vtbl));
    for (size_t k = 0; k < sizeof(vw_vtbl) / sizeof(void *); ++k)
        ((void **)&vw_vtbl)[k] = (void *)savv_stub0;
    vw_vtbl.QueryInterface = savv_QI;
    vw_vtbl.AddRef = savv_AddRef;
    vw_vtbl.Release = savv_Release;
    vw_vtbl.put_Visible = savv_put_Visible;
    vw_vtbl.put_MessageDrain = savv_put_MessageDrain;

    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(SUCCEEDED(hr) && gb != NULL, "CoCreateInstance(CLSID_FilterGraph) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !gb) return;

    SehAudioVideoFilter flt;
    memset(&flt, 0, sizeof(flt));
    flt.flt_vtbl = &g_sav_flt_vtbl;
    flt.aud_vtbl = &g_sav_aud_vtbl;
    flt.vw_vtbl = &vw_vtbl;
    flt.refs = 1;
    flt.raise_on_call = 1;

    hr = IGraphBuilder_AddFilter(gb, (IBaseFilter *)&flt.flt_vtbl, L"SehFlt");
    CHECK(SUCCEEDED(hr), "AddFilter hr=0x%08lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, h86_veh);
    IBasicAudio *ba = NULL;
    IVideoWindow *vw = NULL;
    if (SUCCEEDED(IGraphBuilder_QueryInterface(gb, &IID_IBasicAudio, (void **)&ba)) && ba) {
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)IBasicAudio_put_Volume(ba, -100);
            CHECK(0, "IBasicAudio::put_Volume did not raise");
        }
        g_seh_armed = 0;
        CHECK(flt.aud_refs == 0, "DS_FWD SEH unwind leaked IBasicAudio ref: aud_refs=%ld", (long)flt.aud_refs);
        IBasicAudio_Release(ba);
    } else {
        CHECK(0, "QI(IBasicAudio) failed");
    }

    if (SUCCEEDED(IGraphBuilder_QueryInterface(gb, &IID_IVideoWindow, (void **)&vw)) && vw) {
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)IVideoWindow_put_Visible(vw, -1);
            CHECK(0, "IVideoWindow::put_Visible did not raise");
        }
        g_seh_armed = 0;
        CHECK(flt.vw_refs == 0, "VideoWindow::F SEH unwind leaked IVideoWindow ref: vw_refs=%ld", (long)flt.vw_refs);

        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)IVideoWindow_put_MessageDrain(vw, (OAHWND)0);
            CHECK(0, "IVideoWindow::put_MessageDrain did not raise");
        }
        g_seh_armed = 0;
        CHECK(flt.vw_refs == 0, "put_MessageDrain SEH unwind leaked IVideoWindow ref: vw_refs=%ld", (long)flt.vw_refs);

        /* get_FullScreenMode NULL and read-only out-ptr */
        hr = IVideoWindow_get_FullScreenMode(vw, NULL);
        CHECK(hr == E_POINTER, "get_FullScreenMode(NULL) hr=0x%08lx", (unsigned long)hr);
        hr = IVideoWindow_get_FullScreenMode(vw, (LONG *)g_ro_page);
        CHECK(hr == E_POINTER, "get_FullScreenMode(RO) hr=0x%08lx", (unsigned long)hr);
        LONG fs = 42;
        hr = IVideoWindow_get_FullScreenMode(vw, &fs);
        CHECK(hr == S_OK && fs == 0, "get_FullScreenMode(&fs) hr=0x%08lx fs=%ld", (unsigned long)hr, (long)fs);
        CHECK(flt.vw_refs == 0, "get_FullScreenMode leaked IVideoWindow ref: vw_refs=%ld", (long)flt.vw_refs);
        IVideoWindow_Release(vw);
    } else {
        CHECK(0, "QI(IVideoWindow) failed");
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    IGraphBuilder_RemoveFilter(gb, (IBaseFilter *)&flt.flt_vtbl);
    IGraphBuilder_Release(gb);
    CHECK(flt.refs == 1, "SehAudioVideoFilter ref leak: refs=%ld", (long)flt.refs);
}

/* ============================================================================
 * 6. H86-WSI-07: mfsinks.cpp fault-safe pokes (NULL / PAGE_READONLY, 0 leaks)
 * ============================================================================ */
typedef struct DummyGrabberCb {
    const IMFSampleGrabberSinkCallbackVtbl *lpVtbl;
    LONG refs;
} DummyGrabberCb;

static HRESULT WINAPI dgc_QI(IMFSampleGrabberSinkCallback *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClockStateSink) || IsEqualIID(r, &IID_IMFSampleGrabberSinkCallback)) {
        *o = T; InterlockedIncrement(&((DummyGrabberCb *)T)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dgc_AddRef(IMFSampleGrabberSinkCallback *T) { return (ULONG)InterlockedIncrement(&((DummyGrabberCb *)T)->refs); }
static ULONG WINAPI dgc_Release(IMFSampleGrabberSinkCallback *T) { return (ULONG)InterlockedDecrement(&((DummyGrabberCb *)T)->refs); }
static HRESULT WINAPI dgc_OnClockStart(IMFSampleGrabberSinkCallback *T, MFTIME a, LONGLONG b) { (void)T; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dgc_OnClockStop(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T; (void)a; return S_OK; }
static HRESULT WINAPI dgc_OnClockPause(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T; (void)a; return S_OK; }
static HRESULT WINAPI dgc_OnClockRestart(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T; (void)a; return S_OK; }
static HRESULT WINAPI dgc_OnClockSetRate(IMFSampleGrabberSinkCallback *T, MFTIME a, float b) { (void)T; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dgc_OnSetPresentationClock(IMFSampleGrabberSinkCallback *T, IMFPresentationClock *c) { (void)T; (void)c; return S_OK; }
static HRESULT WINAPI dgc_OnProcessSample(IMFSampleGrabberSinkCallback *T, REFGUID m, DWORD f, LONGLONG ts, LONGLONG d, const BYTE *b, DWORD sz) { (void)T; (void)m; (void)f; (void)ts; (void)d; (void)b; (void)sz; return S_OK; }
static HRESULT WINAPI dgc_OnShutdown(IMFSampleGrabberSinkCallback *T) { (void)T; return S_OK; }
static const IMFSampleGrabberSinkCallbackVtbl g_dgc_vtbl = {
    dgc_QI, dgc_AddRef, dgc_Release, dgc_OnClockStart, dgc_OnClockStop, dgc_OnClockPause,
    dgc_OnClockRestart, dgc_OnClockSetRate, dgc_OnSetPresentationClock, dgc_OnProcessSample, dgc_OnShutdown
};

static void test_mfsinks_fault_safe_pokes(void)
{
    IMFMediaType *mt = NULL;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    DummyGrabberCb cb = { &g_dgc_vtbl, 1 };

    HRESULT hr = MFCreateMediaType(&mt);
    CHECK(SUCCEEDED(hr) && mt, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !mt) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);

    hr = MFCreateSampleGrabberSinkActivate(mt, (IMFSampleGrabberSinkCallback *)&cb, &act);
    CHECK(SUCCEEDED(hr) && act, "MFCreateSampleGrabberSinkActivate hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && act) {
        hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
        CHECK(SUCCEEDED(hr) && sink, "ActivateObject(IMFMediaSink) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sink) {
            IMFMediaSink_AddRef(sink);
            ULONG ref_before = IMFMediaSink_Release(sink);
            CHECK(IMFMediaSink_GetCharacteristics(sink, (DWORD *)g_ro_page) == E_POINTER, "GetCharacteristics(RO) failed");
            CHECK(IMFMediaSink_AddStreamSink(sink, 1, NULL, (IMFStreamSink **)g_ro_page) == E_POINTER, "AddStreamSink(RO) failed");
            CHECK(IMFMediaSink_GetStreamSinkCount(sink, (DWORD *)g_ro_page) == E_POINTER, "GetStreamSinkCount(RO) failed");
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, (IMFStreamSink **)g_ro_page) == E_POINTER, "GetStreamSinkByIndex(RO) failed");
            CHECK(IMFMediaSink_GetStreamSinkById(sink, 0, (IMFStreamSink **)g_ro_page) == E_POINTER, "GetStreamSinkById(RO) failed");

            IMFStreamSink *ss = NULL;
            hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
            CHECK(SUCCEEDED(hr) && ss, "GetStreamSinkByIndex(0) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ss) {
                CHECK(IMFStreamSink_GetMediaSink(ss, (IMFMediaSink **)g_ro_page) == E_POINTER, "StreamSink::GetMediaSink(RO) failed");
                CHECK(IMFStreamSink_GetIdentifier(ss, (DWORD *)g_ro_page) == E_POINTER, "StreamSink::GetIdentifier(RO) failed");
                CHECK(IMFStreamSink_GetMediaTypeHandler(ss, (IMFMediaTypeHandler **)g_ro_page) == E_POINTER, "StreamSink::GetMediaTypeHandler(RO) failed");
                IMFStreamSink_Release(ss);
            }
            IMFMediaSink_AddRef(sink);
            ULONG ref_after = IMFMediaSink_Release(sink);
            CHECK(ref_after == ref_before, "IMFMediaSink ref delta after RO pokes: before=%lu after=%lu",
                  (unsigned long)ref_before, (unsigned long)ref_after);
            IMFActivate_ShutdownObject(act);
            IMFActivate_Release(act);
            act = NULL;
            ULONG rem = IMFMediaSink_Release(sink);
            CHECK(rem == 0, "IMFMediaSink leaked refs after ShutdownObject+Release: rem=%lu", (unsigned long)rem);
        }
        if (act) IMFActivate_Release(act);
    }
    IMFMediaType_Release(mt);
    CHECK(cb.refs == 1, "DummyGrabberCb ref leak: refs=%ld", (long)cb.refs);
}

/* ============================================================================
 * 7. H86-WSI-07 + H86-AV-10 + H86-WSI-08: dwrite, dwrite_layout, gdi_text
 * ============================================================================ */
typedef struct IDWFactory3_T IDWFactory3_T;
typedef struct IDWFontFaceRef_T IDWFontFaceRef_T;

typedef struct IDWFontFaceRefVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IDWFontFaceRef_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDWFontFaceRef_T *);
    ULONG   (WINAPI *Release)(IDWFontFaceRef_T *);
    HRESULT (WINAPI *CreateFontFace)(IDWFontFaceRef_T *, void **);
    HRESULT (WINAPI *CreateFontFaceWithSimulations)(IDWFontFaceRef_T *, int, void **);
} IDWFontFaceRefVtbl_T;
struct IDWFontFaceRef_T { const IDWFontFaceRefVtbl_T *lpVtbl; };

static void test_dwrite_and_gdi(void)
{
    /* dwrite: FaceRefTearOff::CreateFontFace / CreateFontFaceWithSimulations fault-safe out-ptr */
    static const GUID kIID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
    static const GUID kIID_IDWriteFontFaceReference = { 0x5e7fa7ca, 0xdde3, 0x424c, { 0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd } };
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll) failed");
    if (dw) {
        typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(int, REFIID, IUnknown **);
        pfn_DWriteCreateFactory fn = (pfn_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory");
        CHECK(fn != NULL, "DWriteCreateFactory missing");
        IUnknown *fac = NULL;
        if (fn && SUCCEEDED(fn(0, &kIID_IDWriteFactory3, &fac)) && fac) {
            /* IDWriteFactory::GetSystemFontCollection is slot 3, CreateTextFormat is slot 15, CreateTextLayout is slot 18 */
            void **fvt = *(void ***)fac;
            typedef HRESULT (WINAPI *pfn_GetSysCol)(IUnknown *, IUnknown **, BOOL);
            typedef HRESULT (WINAPI *pfn_CreateFmt)(IUnknown *, const WCHAR *, IUnknown *, int, int, int, float, const WCHAR *, IUnknown **);
            typedef HRESULT (WINAPI *pfn_CreateLayout)(IUnknown *, const WCHAR *, UINT32, IUnknown *, float, float, IUnknown **);
            IUnknown *col = NULL;
            int checked_fref = 0;
            HRESULT hr = ((pfn_GetSysCol)fvt[3])(fac, &col, FALSE);
            if (SUCCEEDED(hr) && col) {
                /* IDWriteFontCollection::GetFontFamily is slot 4 -> IDWriteFontList::GetFont is slot 5 -> IDWriteFont::CreateFontFace is slot 13 */
                void **cvt = *(void ***)col;
                typedef HRESULT (WINAPI *pfn_GetFam)(IUnknown *, UINT32, IUnknown **);
                IUnknown *fam = NULL;
                if (SUCCEEDED(((pfn_GetFam)cvt[4])(col, 0, &fam)) && fam) {
                    void **fmvt = *(void ***)fam;
                    typedef HRESULT (WINAPI *pfn_GetFont)(IUnknown *, UINT32, IUnknown **);
                    IUnknown *font = NULL;
                    if (SUCCEEDED(((pfn_GetFont)fmvt[5])(fam, 0, &font)) && font) {
                        void **fntvt = *(void ***)font;
                        typedef HRESULT (WINAPI *pfn_CreateFace)(IUnknown *, IUnknown **);
                        IUnknown *face = NULL;
                        if (SUCCEEDED(((pfn_CreateFace)fntvt[13])(font, &face)) && face) {
                            IDWFontFaceRef_T *fref = NULL;
                            if (SUCCEEDED(IUnknown_QueryInterface(face, &kIID_IDWriteFontFaceReference, (void **)&fref)) && fref) {
                                checked_fref = 1;
                                CHECK(fref->lpVtbl->CreateFontFace(fref, NULL) == E_INVALIDARG, "CreateFontFace(NULL)");
                                CHECK(fref->lpVtbl->CreateFontFace(fref, (void **)g_ro_page) == E_POINTER, "CreateFontFace(RO)");
                                CHECK(fref->lpVtbl->CreateFontFaceWithSimulations(fref, 0, NULL) == E_INVALIDARG, "CreateFontFaceWithSimulations(NULL)");
                                CHECK(fref->lpVtbl->CreateFontFaceWithSimulations(fref, 0, (void **)g_ro_page) == E_POINTER, "CreateFontFaceWithSimulations(RO)");
                                IUnknown *ff2 = NULL;
                                hr = fref->lpVtbl->CreateFontFace(fref, (void **)&ff2);
                                CHECK(SUCCEEDED(hr) && ff2 != NULL, "CreateFontFace(valid) hr=0x%08lx", (unsigned long)hr);
                                if (ff2) IUnknown_Release(ff2);
                                fref->lpVtbl->Release(fref);
                            }
                            IUnknown_Release(face);
                        }
                        IUnknown_Release(font);
                    }
                    IUnknown_Release(fam);
                }
                IUnknown_Release(col);
            }
            CHECK(checked_fref == 1, "FaceRefTearOff checks did not run");
            /* Exercise IDWriteTextLayout analysis (dwrite_layout.cpp AnalysisSource) */
            IUnknown *fmt = NULL, *lay = NULL;
            if (SUCCEEDED(((pfn_CreateFmt)fvt[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &fmt)) && fmt) {
                hr = ((pfn_CreateLayout)fvt[18])(fac, L"Hello H86 WSI", 13, fmt, 200.0f, 100.0f, &lay);
                CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout hr=0x%08lx", (unsigned long)hr);
                if (lay) {
                    /* IDWriteTextLayout::GetMetrics is slot 60 */
                    void **lvt = *(void ***)lay;
                    typedef HRESULT (WINAPI *pfn_GetMetrics)(IUnknown *, void *);
                    float metrics[16] = { 0 };
                    hr = ((pfn_GetMetrics)lvt[60])(lay, metrics);
                    CHECK(SUCCEEDED(hr), "IDWriteTextLayout::GetMetrics hr=0x%08lx", (unsigned long)hr);
                    IUnknown_Release(lay);
                }
                IUnknown_Release(fmt);
            }
            IUnknown_Release(fac);
        }
        FreeLibrary(dw);
    }

    /* H86-WSI-08: gdi_text glyph rasterization sanity */
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 64, 32);
    HGDIOBJ oldb = SelectObject(hdc, bmp);
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    HGDIOBJ oldf = SelectObject(hdc, hf);
    CHECK(TextOutW(hdc, 2, 2, L"H86", 3) != FALSE, "TextOutW failed");
    SelectObject(hdc, oldf);
    SelectObject(hdc, oldb);
    DeleteObject(hf);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ============================================================================
 * 8. H86-WSI-06 (--noffmpeg): mfsource.cpp open_wav_fallback 0xFFFE cbSize>=22
 * ============================================================================ */
static void test_mfsource_wav_0xfffe_noffmpeg(void)
{
    WCHAR tmp_dir[MAX_PATH], p_good[MAX_PATH], p_bad[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(p_good, L"%sh86_0xfffe_ok_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(p_bad,  L"%sh86_0xfffe_bad_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_wav_file(p_good, TRUE, 22), "write good 0xFFFE wav failed");
    CHECK(write_wav_file(p_bad, TRUE, 0), "write bad 0xFFFE wav failed");

    IMFSourceResolver *sr = NULL;
    HRESULT hr = MFCreateSourceResolver(&sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sr) {
        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(sr, p_good, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "mfsource 0xFFFE cbSize=22 failed hr=0x%08lx", (unsigned long)hr);
        if (unk) {
            IMFMediaSource *ms = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
                IMFMediaSource_Shutdown(ms);
                IMFMediaSource_Release(ms);
            }
            IUnknown_Release(unk);
        }

        ot = MF_OBJECT_INVALID;
        unk = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(sr, p_bad, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &unk);
        CHECK(FAILED(hr) && unk == NULL, "mfsource 0xFFFE cbSize=0 should fail, got hr=0x%08lx", (unsigned long)hr);
        if (unk) IUnknown_Release(unk);

        IMFSourceResolver_Release(sr);
    }
    DeleteFileW(p_good);
    DeleteFileW(p_bad);
}

int main(int argc, char **argv)
{
    int noffmpeg = (argc > 1 && strcmp(argv[1], "--noffmpeg") == 0);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc RO page failed");
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%08lx", (unsigned long)hr);

    if (noffmpeg) {
        test_mfsource_wav_0xfffe_noffmpeg();
    } else {
        test_wmvcore_open_reentrant();
        test_dshow_avi_0xfffe();
        test_mft_process_output_reentrant();
        test_mfreader_set_type_reentrant();
        test_quartz_forwarders_seh();
        test_mfsinks_fault_safe_pokes();
        test_dwrite_and_gdi();
    }

    MFShutdown();
    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("%s\n", noffmpeg ? "TEST_H86_P1_WSI1_1440 WAV OK" : "TEST_H86_P1_WSI1_1440 OK");
        return 0;
    }
    fprintf(stderr, "TOTAL FAILURES: %d\n", g_fails);
    return 1;
}
